"""A write is decided on the resource as it is stored and on what it makes of it."""

from __future__ import annotations

import json
import logging
import math
import random
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum
from typing import Any

import pytest

from access_gate import (
    REQUEST_SCHEMA_VERSION,
    ActionAttribute,
    AttributePolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    ErrorMode,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    RequestSchema,
    RequestSchemaError,
    RequestSchemaPolicy,
    Resource,
    ResourceAttribute,
    RolePolicy,
    ShadowAuthorizationEngine,
    ShadowComparison,
    ShadowOutcome,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
    lint_policies,
    write_requests,
)
from access_gate.observability import LoggingAuditSink
from access_gate.proofs import Invariant, prove
from access_gate.testing import PolicyCase, run_policy_cases
from access_gate.writes import _alike

UPDATE = "document:update"
CREATE = "document:create"
EDITOR = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})


class Sink:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


def document(identifier: str | None = "1", **attributes: object) -> Resource:
    return Resource("document", identifier, {"tenant_id": "acme", "owner_id": "7", **attributes})


def editors(*more: Any, **options: Any) -> AuthorizationEngine:
    """Editors write the documents of their own tenant, unless one of ``more`` denies it."""

    return AuthorizationEngine(
        [TenantBoundaryPolicy(), *more, RolePolicy({"editor"}, actions={UPDATE, CREATE})], **options
    )


def denies(condition: Any, name: str, **options: Any) -> AttributePolicy:
    options.setdefault("actions", {UPDATE})
    return AttributePolicy(condition, name=name, match_effect=Effect.DENY, **options)


def test_both_states_have_to_be_allowed() -> None:
    engine = editors()
    ours, theirs = document(), document(tenant_id="globex")

    def allowed(before: Resource | None, after: Resource) -> bool:
        return engine.authorize_write(EDITOR, UPDATE, before, after).allowed

    assert allowed(ours, document(status="draft"))
    # The request that decide() cannot see through: it is asked about our document.
    assert engine.authorize(EDITOR, UPDATE, ours).allowed
    assert not allowed(ours, theirs)
    # And neither can another tenant's document be brought over.
    assert not allowed(theirs, ours)
    assert not allowed(theirs, theirs)
    assert allowed(None, ours) and not allowed(None, theirs)


def test_an_owner_cannot_give_a_document_away() -> None:
    owners = AuthorizationEngine([OwnerPolicy(actions={UPDATE})])

    assert owners.authorize_write(EDITOR, UPDATE, document(), document(title="x")).allowed
    given_away = owners.authorize_write(EDITOR, UPDATE, document(), document(owner_id="8"))

    assert (given_away.allowed, given_away.metadata["resource_state"]) == (False, "written")


def test_a_write_is_audited_once_about_the_state_that_settled_it() -> None:
    sink = Sink()
    engine = editors(audit_sink=sink, policy_set_id="set-1")
    ours, theirs = document(), document(tenant_id="globex")

    def audited(before: Resource | None, after: Resource) -> tuple[Any, ...]:
        decision = engine.authorize_write(EDITOR, UPDATE, before, after)
        ((request, recorded),) = sink.records
        sink.records.clear()
        assert recorded == decision and decision.metadata["policy_set_id"] == "set-1"
        assert request.subject is EDITOR and request.action == UPDATE
        about = "before" if request.resource is before else "after"
        assert request.resource is (before if about == "before" else after)
        return decision.allowed, decision.policy, decision.metadata["resource_state"], about

    assert audited(ours, document(status="draft")) == (True, "role", "written", "after")
    assert audited(ours, theirs) == (False, "tenant_boundary", "written", "after")
    # The first denial settles it: the state after it is not asked about.
    assert audited(theirs, ours) == (False, "tenant_boundary", "stored", "before")
    assert audited(theirs, theirs) == (False, "tenant_boundary", "stored", "before")
    assert audited(None, ours) == (True, "role", "written", "after")
    assert audited(None, theirs) == (False, "tenant_boundary", "written", "after")


def test_what_is_denied_as_it_is_stored_is_not_decided_as_it_is_written() -> None:
    seen: list[object] = []

    def look(request: AuthorizationRequest) -> Decision | None:
        assert request.resource is not None
        seen.append(request.resource.attributes["status"])
        return Decision.deny("Locked.") if seen == ["locked"] else Decision.allow("Fine.")

    engine = AuthorizationEngine([FunctionPolicy("look", look)])

    engine.authorize_write(EDITOR, UPDATE, document(status="locked"), document(status="open"))
    assert seen == ["locked"]
    engine.authorize_write(EDITOR, UPDATE, document(status="a"), document(status="b"))
    assert seen == ["locked", "a", "b"]


# -- what the policies are told of the write ------------------------------------------------------


class Field(str, Enum):
    STATUS = "status"
    TITLE = "title"


class Bare:
    """Equal to nothing, itself included."""

    def __eq__(self, other: object) -> bool:
        raise RuntimeError("not comparable")

    __hash__ = None  # type: ignore[assignment]


def changes(before: Resource, after: Resource, *named: str) -> tuple[str, ...]:
    """The names in the request about the written state."""

    stored, written = write_requests(EDITOR, UPDATE, before, after, changed=named)
    for request in (stored, written):
        assert set(request.action_attributes) == {"changed", "previous"}
        assert request.action_attributes["previous"] == before.attributes
    assert stored.action_attributes["changed"] == ()
    assert stored.resource is before and written.resource is after
    names = written.action_attributes["changed"]
    assert isinstance(names, tuple) and list(names) == sorted(set(names))
    return names


NOON = datetime(2027, 1, 1, 12, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("before", "after", "same"),
    [
        ("draft", "draft", True),
        ("draft", "Draft", False),
        ("draft", None, False),
        (None, None, True),
        ("status", Field.STATUS, True),
        (1, 1, True),
        # As the policies compare: a number is its value, and a boolean is none.
        (1, 1.0, True),
        (1, True, False),
        (1, "1", False),
        (Decimal("1.0"), Decimal("1.00"), True),
        (NOON, NOON.astimezone(timezone(timedelta(hours=2))), True),
        (NOON, NOON.replace(tzinfo=None), False),
        (["a", "b"], ("a", "b"), True),
        (["a", "b"], ["b", "a"], False),
        (["a"], {"a"}, False),
        ({"a", "b"}, frozenset({"b", "a"}), True),
        ({"a": {"b": 1}}, {"a": {"b": 1}}, True),
        ({"a": {"b": 1}}, {"a": {"b": 2}}, False),
        ({"a": 1}, {"a": 1, "b": None}, False),
        # What cannot be compared may have changed.
        (math.nan, float("nan"), False),
        ([math.nan], [float("nan")], False),
        (Bare(), Bare(), False),
    ],
)
def test_an_attribute_that_differs_is_changed(before: object, after: object, same: bool) -> None:
    held, given = document(value=before), document(value=after)

    assert changes(held, given) == (() if same else ("value",))
    assert changes(given, held) == (() if same else ("value",))


def test_the_very_same_value_is_no_change() -> None:
    for odd in (Bare(), math.nan):
        assert changes(document(value=odd), document(value=odd)) == ()


def test_an_attribute_that_only_one_state_has_is_changed() -> None:
    assert changes(document(), document(status=None)) == ("status",)
    assert changes(document(status=None), document()) == ("status",)


def test_what_you_name_is_changed_as_well() -> None:
    moved = document(tenant_id="globex")

    assert changes(document(), moved, "title") == ("tenant_id", "title")
    assert changes(document(), moved, "title", "title", "tenant_id") == ("tenant_id", "title")
    assert changes(document(), document(), Field.TITLE) == ("title",)
    # The text, not a member that would be "Field.TITLE" in a log.
    (name,) = changes(document(), document(), Field.TITLE)
    assert type(name) is str
    for names in ({"title"}, frozenset({"title"}), ["title"], {"title": 1}, {"title": 1}.keys()):
        engine = editors(denies(ActionAttribute("changed").contains("title"), "no titles"))
        assert not engine.authorize_write(
            EDITOR, UPDATE, document(), document(), changed=names
        ).allowed


def test_the_names_of_attributes_are_told_as_text() -> None:
    one, other = (Resource("document", "1", {Field.TITLE: title}) for title in ("a", "b"))

    (name,) = changes(one, other)
    assert name == "title" and type(name) is str


def test_another_identifier_is_a_change() -> None:
    renamed = Resource("document", "2", document().attributes)

    assert changes(document(), renamed) == ("id",)
    assert changes(document(None), document("1")) == ("id",)
    assert changes(document(None), document(None)) == ()


def test_a_rule_for_the_fields_that_someone_may_change() -> None:
    engine = editors(
        denies(
            ~ActionAttribute("changed").subset_of(["title", "body", "status"]),
            "only the text",
        )
    )

    def allowed(after: Resource, *changed: str) -> bool:
        return engine.authorize_write(EDITOR, UPDATE, document(), after, changed=changed).allowed

    assert allowed(document()) and allowed(document(), "title", "body")
    assert allowed(document(status="published"), "title")
    assert not allowed(document(owner_id="8")) and not allowed(document(), "price")
    assert not allowed(Resource("document", "2", document().attributes))


def test_a_rule_for_the_steps_that_a_document_may_take() -> None:
    status, was = ResourceAttribute("status"), ActionAttribute("previous.status")
    steps = (was.equals("draft") & status.equals("review")) | (
        was.equals("review") & status.is_in(["draft", "public"])
    )
    engine = editors(
        denies(ActionAttribute("changed").contains("status") & ~steps, "the steps of a document")
    )

    allowed = {
        (before, after)
        for before in ("draft", "review", "public")
        for after in ("draft", "review", "public")
        if engine.authorize_write(
            EDITOR, UPDATE, document(status=before), document(status=after), changed=["title"]
        ).allowed
    }

    unchanged = {("draft", "draft"), ("review", "review"), ("public", "public")}
    assert allowed == unchanged | {("draft", "review"), ("review", "draft"), ("review", "public")}


def test_a_new_resource_has_neither_attribute() -> None:
    (request,) = write_requests(EDITOR, CREATE, None, document())

    assert request.resource == document() and dict(request.action_attributes) == {}
    # So a rule that reads one cannot be evaluated, and denies.
    fixed = ActionAttribute("changed").contains("owner_id")
    engine = editors(denies(fixed, "the owner stays", actions=None))
    decision = engine.authorize_write(EDITOR, CREATE, None, document())
    assert (decision.allowed, decision.policy) == (False, "the owner stays")
    assert editors(denies(fixed, "x")).authorize_write(EDITOR, CREATE, None, document()).allowed


def test_the_other_parts_of_the_request_are_in_both() -> None:
    requests = write_requests(
        EDITOR,
        UPDATE,
        document(),
        document(status="draft"),
        context={"mfa": True},
        action_attributes={"reason": "typo"},
    )

    for request in requests:
        assert (request.subject, request.action) == (EDITOR, UPDATE)
        assert dict(request.context) == {"mfa": True}
        assert request.action_attributes["reason"] == "typo"
    assert write_requests(EDITOR, UPDATE, document(), document())[0].context == {}


@pytest.mark.parametrize("name", ["changed", "previous"])
@pytest.mark.parametrize("before", [None, document()])
def test_what_a_write_says_of_itself_cannot_be_given(name: str, before: Resource | None) -> None:
    for ask in (editors().authorize_write, editors().enforce_write, write_requests):
        with pytest.raises(ValueError, match=f"action_attributes has '{name}'"):
            ask(EDITOR, UPDATE, before, document(), action_attributes={name: ()})


@pytest.mark.parametrize(
    ("before", "after", "changed", "error", "message"),
    [
        (document(), None, (), TypeError, "A delete makes none: decide it on the stored"),
        ({"id": 1}, document(), (), TypeError, "before must be the stored Resource, or None"),
        (document(), Resource("folder", "1"), (), ValueError, "resources of one kind"),
        (document(), document(), "title", TypeError, "a collection of names, not a string"),
        (document(), document(), Field.TITLE, TypeError, "a collection of names, not a string"),
        (document(), document(), 5, TypeError, "a collection of names"),
        (document(), document(), (name for name in ["title"]), TypeError, "a collection of"),
        (document(), document(), ["title", 5], TypeError, "only non-empty strings"),
        (document(), document(), [""], TypeError, "only non-empty strings"),
        (None, document(), ["title"], ValueError, "creates the resource changes nothing"),
        (None, document(), "title", TypeError, "a collection of names"),
    ],
)
def test_arguments_that_make_no_sense(
    before: Any, after: Any, changed: Any, error: type[Exception], message: str
) -> None:
    sink = Sink()
    for ask in (
        editors(audit_sink=sink).authorize_write,
        editors(audit_sink=sink).enforce_write,
        write_requests,
    ):
        with pytest.raises(error, match=message):
            ask(EDITOR, UPDATE, before, after, changed=changed)
    assert sink.records == []


# -- the same as deciding each state ---------------------------------------------------------------


def test_the_requests_are_those_that_are_decided() -> None:
    seen: list[AuthorizationRequest] = []

    def note(request: AuthorizationRequest) -> Decision:
        seen.append(request)
        return Decision.allow("Fine.")

    given: Any = (EDITOR, UPDATE, document(), document(tenant_id="b"))
    options: Any = {"changed": ["title"], "context": {"a": 1}, "action_attributes": {"b": 2}}
    AuthorizationEngine([FunctionPolicy("note", note)]).authorize_write(*given, **options)

    assert tuple(seen) == write_requests(*given, **options)


def test_a_write_in_a_table_of_cases() -> None:
    stored, written = write_requests(EDITOR, UPDATE, document(), document(tenant_id="globex"))

    report = run_policy_cases(
        editors(),
        [
            PolicyCase(stored, True, name="ours may be changed"),
            PolicyCase(written, False, "tenant_boundary", name="and not moved"),
        ],
    )
    assert report.ok, report.describe()
    assert not editors().explain(written).decision.allowed


def test_a_write_is_allowed_exactly_when_each_state_is() -> None:
    rng = random.Random(4)
    seen = {True: 0, False: 0}
    values = ["7", "8", None]

    def drawn() -> Resource:
        attributes = {name: rng.choice(values) for name in "abc" if rng.random() < 0.8}
        return Resource("document", rng.choice(["1", "1", "2"]), attributes)

    def operand() -> Any:
        source = rng.choice([ResourceAttribute, ActionAttribute])
        return source(("previous." if source is ActionAttribute else "") + rng.choice("abc"))

    def condition() -> Any:
        if rng.random() < 0.3:
            names = rng.sample(["a", "b", "c", "id", "title"], rng.randint(1, 4))
            return ActionAttribute("changed").subset_of(names)
        first = operand().equals(rng.choice(["7", "8", operand()]))
        return ~first if rng.random() < 0.3 else first

    for _ in range(2_000):
        policies = [
            AttributePolicy(
                condition(),
                name=f"p{index}",
                match_effect=rng.choice([Effect.ALLOW, Effect.ALLOW, Effect.DENY]),
                on_no_match=MissEffect.ABSTAIN,
                on_indeterminate=rng.choice(list(MissEffect)),
            )
            for index in range(rng.randint(1, 3))
        ]
        engine = AuthorizationEngine(policies)
        before, after = rng.choice([None, drawn(), drawn()]), drawn()
        named = () if before is None else rng.choice([(), ("title",)])
        if before is None:
            expected = [engine.authorize(EDITOR, UPDATE, after)]
        else:
            differing = {
                name
                for name in "abc"
                if before.attributes.get(name, "no") != after.attributes.get(name, "no")
            } | ({"id"} if before.identifier != after.identifier else set())
            expected = [
                engine.authorize(
                    EDITOR,
                    UPDATE,
                    state,
                    action_attributes={"changed": sorted(names), "previous": before.attributes},
                )
                for state, names in ((before, set()), (after, differing | set(named)))
            ]

        decision = engine.authorize_write(EDITOR, UPDATE, before, after, changed=named)

        allowed = all(item.allowed for item in expected)
        settled = expected[-1] if allowed else next(i for i in expected if not i.allowed)
        assert decision.allowed is allowed
        assert (decision.reason, decision.policy) == (settled.reason, settled.policy)
        seen[allowed] += 1
    assert min(seen.values()) > 200


# -- a request schema that says an action writes ---------------------------------------------------

KINDS = {
    "document": {
        "attributes": {
            "tenant_id": "string",
            "owner_id": "string",
            "status": {"enum": ["draft", "public"]},
        }
    },
    "folder": {"attributes": {"tenant_id": "string", "path": "string"}},
}


def declared(resources: Any = KINDS, **action: Any) -> RequestSchema:
    """What a request to update a document holds."""

    action = {"resource": "document", "attributes": {}, **action}
    action = {name: value for name, value in action.items() if value is not None}
    whole = {"schema_version": REQUEST_SCHEMA_VERSION, "actions": {UPDATE: action}}
    return RequestSchema(whole if resources is None else {**whole, "resources": resources})


def problems(schema: RequestSchema, resource: Resource | None = None, **attributes: object) -> Any:
    """What is wrong with the action attributes of a request, by their names."""

    request = AuthorizationRequest(
        EDITOR, UPDATE, resource or document(status="draft"), {}, attributes
    )
    prefix = "action.attributes."
    return [
        (found.path.removeprefix(prefix), found.problem) for found in schema.violations(request)
    ]


def test_an_action_that_writes_has_both_attributes() -> None:
    before, after = document(status="draft"), document(status="public")

    def decided(schema: RequestSchema) -> Decision:
        engine = editors(RequestSchemaPolicy(schema))
        return engine.authorize_write(EDITOR, UPDATE, before, after, changed=["title"])

    refused = decided(declared())
    assert (refused.allowed, refused.policy) == (False, "request_schema")
    assert problems(declared(), changed=(), previous={}) == [
        ("changed", "unknown"),
        ("previous", "unknown"),
    ]
    assert decided(declared(writes=True)).allowed
    # A new resource has neither, and the action is still what it is.
    assert problems(declared(writes=True)) == []
    assert problems(declared(writes=False), changed=()) == [("changed", "unknown")]
    assert declared(writes=True).to_dict()["actions"] == {
        UPDATE: {"resource": "document", "attributes": {}, "writes": True}
    }


def test_the_previous_state_is_one_of_the_kind_of_resource() -> None:
    schema = declared(writes=True)
    whole = {"tenant_id": "a", "owner_id": "7", "status": "draft"}

    assert problems(schema, previous=whole) == []
    assert problems(schema, previous={**whole, "status": "x"}) == [("previous.status", "value")]
    assert problems(schema, previous={**whole, "path": "x"}) == [("previous.path", "unknown")]
    assert problems(schema, previous={"tenant_id": 5, "owner_id": "7"}) == [
        ("previous.tenant_id", "type"),
        ("previous.status", "missing"),
    ]
    assert problems(schema, previous=None) == [("previous", "type")]
    assert problems(schema, changed="title") == [("changed", "type")]
    assert problems(schema, changed=["title", 5]) == [("changed[]", "type")]


@pytest.mark.parametrize("resource", [["document", "folder"], ["folder", None, "document"], None])
def test_of_several_kinds_only_the_names_are_known(resource: object) -> None:
    schema = declared(writes=True, resource=resource)

    for previous in ({}, {"path": 5, "status": None}, {"owner_id": [], "tenant_id": object()}):
        assert problems(schema, previous=previous) == []
    assert problems(schema, previous={"statsu": "draft"}) == [("previous.statsu", "unknown")]


def test_one_kind_beside_no_resource_is_one_kind() -> None:
    schema = declared(writes=True, resource=["folder", None])

    folder = Resource("folder", "1", {"tenant_id": "a", "path": "/"})
    assert problems(schema, folder, previous=folder.attributes) == []
    assert problems(schema, folder, previous={"tenant_id": "a"}) == [("previous.path", "missing")]


@pytest.mark.parametrize(
    "resources",
    [
        None,
        {"document": {}},
        {"document": KINDS["document"], "folder": {}},
        {"document": KINDS["document"], "folder": {"attributes": {}, "open": True}},
    ],
)
def test_what_is_not_said_of_a_kind_is_not_checked(resources: Any) -> None:
    schema = declared(resources, writes=True, resource=None)

    assert problems(schema, previous={"anything": object()}, changed=["title"]) == []


def test_what_the_action_says_itself_counts() -> None:
    names = {"type": "array", "items": {"enum": ["title", "status"]}, "optional": True}
    schema = declared(writes=True, attributes={"changed": names, "reason": "string"})

    assert problems(schema, reason="typo", changed=["title", "status"]) == []
    assert problems(schema, reason="typo", changed=["owner_id"]) == [("changed[]", "value")]
    assert problems(schema, changed=[]) == [("reason", "missing")]
    assert problems(schema, reason="typo", other=1) == [("other", "unknown")]
    # And of what it leaves out, only these two are known.
    for more in ({"attributes": None}, {"open": True}):
        schema = declared(writes=True, **more)
        assert problems(schema, other=1, changed=["x"]) == []
        assert problems(schema, other=1, changed="x") == [("changed", "type")]


@pytest.mark.parametrize(
    ("action", "message"),
    [
        ({"writes": "yes"}, "writes must be true or false."),
        ({"writes": True, "resource": [None]}, "writes needs a resource: a write is decided on"),
    ],
)
def test_an_action_that_cannot_write(action: Any, message: str) -> None:
    with pytest.raises(RequestSchemaError) as caught:
        declared(**action)

    assert str(caught.value).startswith(f"actions.document:update.{message}")


def test_the_linter_knows_the_previous_state() -> None:
    changed, was = ActionAttribute("changed"), ActionAttribute("previous.status")

    def found(condition: Any) -> list[str]:
        findings = lint_policies([denies(condition, "x")], schema=declared(writes=True))
        return [f"{item.code}: {item.message}" for item in findings if item.path]

    assert found(changed.contains("title") & was.equals("draft")) == []
    assert found(ActionAttribute("previous.statsu").equals("draft")) == [
        "undeclared-attribute: The request schema declares no action.attributes.previous.statsu. "
        "Did you mean action.attributes.previous.status?"
    ]
    assert found(ActionAttribute("chnaged").contains("title")) == [
        "undeclared-attribute: The request schema declares no action.attributes.chnaged. "
        "Did you mean action.attributes.changed?"
    ]
    assert found(was.equals("drafft")) == [
        "undeclared-value: The request schema does not list this value for "
        "action.attributes.previous.status. Did you mean 'draft'?"
    ]
    assert found(changed.equals("title")) == [
        "type-mismatch: action.attributes.changed is a list, which never equals text. Use contains."
    ]


def test_it_can_be_proved_that_no_write_moves_a_document_to_another_tenant() -> None:
    elsewhere = ResourceAttribute("tenant_id").not_equals(SubjectAttribute("tenant_id"))
    invariant = Invariant(
        "documents stay in their tenant", expect="deny", actions=[UPDATE, CREATE], when=elsewhere
    )

    proof = prove(editors(), [invariant])
    assert proof.ok, proof.describe()
    # A set that forgets the boundary for one of them moves, or creates, a document there.
    for action in (UPDATE, CREATE):
        engine = AuthorizationEngine(
            [TenantBoundaryPolicy(actions={UPDATE, CREATE} - {action}), RolePolicy({"editor"})]
        )
        (result,) = prove(engine, [invariant]).results
        assert result.counterexample is not None and result.counterexample.action == action


# -- enforcement, audit and errors -----------------------------------------------------------------


def test_enforcing_a_write() -> None:
    engine = editors()

    decision = engine.enforce_write(EDITOR, UPDATE, document(), document(status="draft"))
    assert decision.allowed and decision.metadata["resource_state"] == "written"

    with pytest.raises(AuthorizationDenied, match="Cross-tenant access") as denied:
        engine.enforce_write(EDITOR, UPDATE, document(), document(tenant_id="globex"))
    assert denied.value.decision.metadata["resource_state"] == "written"

    options: Any = {
        "changed": ["title"],
        "context": {"mfa": True},
        "action_attributes": {"reason": "typo"},
    }
    seen: list[AuthorizationRequest] = []

    def note(request: AuthorizationRequest) -> Decision:
        seen.append(request)
        return Decision.allow("Fine.")

    noting = AuthorizationEngine([FunctionPolicy("note", note)])
    noting.enforce_write(EDITOR, UPDATE, document(), document(), **options)
    assert tuple(seen) == write_requests(EDITOR, UPDATE, document(), document(), **options)


class Broken:
    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        raise OSError("disk full")


def test_a_write_that_cannot_be_audited() -> None:
    def write(mode: ErrorMode) -> Decision:
        engine = editors(audit_sink=Broken(), audit_error_mode=mode)
        return engine.authorize_write(EDITOR, UPDATE, document(), document())

    refused = write(ErrorMode.DENY)
    assert (refused.allowed, refused.policy) == (False, "access_gate.audit")
    assert write(ErrorMode.IGNORE).allowed
    with pytest.raises(OSError, match="disk full"):
        write(ErrorMode.RAISE)


def test_a_policy_that_fails_denies_the_write() -> None:
    def fail(request: AuthorizationRequest) -> Decision | None:
        if request.action_attributes["changed"]:
            raise RuntimeError("bug")
        return None

    broken = FunctionPolicy("broken", fail)
    written = document(status="draft")

    decision = editors(broken).authorize_write(EDITOR, UPDATE, document(), written)
    assert (decision.allowed, decision.policy) == (False, "broken")
    assert decision.metadata["resource_state"] == "written"
    with pytest.raises(RuntimeError, match="bug"):
        editors(broken, policy_error_mode=ErrorMode.RAISE).authorize_write(
            EDITOR, UPDATE, document(), written
        )


def test_a_policy_cannot_say_which_state_it_is() -> None:
    def misled(request: AuthorizationRequest) -> Decision:
        return Decision.allow("Fine.", metadata={"resource_state": "stored", "note": "kept"})

    engine = AuthorizationEngine([FunctionPolicy("misled", misled)])

    decision = engine.authorize_write(EDITOR, UPDATE, document(), document())
    assert dict(decision.metadata) == {"resource_state": "written", "note": "kept"}


def test_a_candidate_is_compared_on_each_state() -> None:
    comparisons: list[ShadowComparison] = []
    sink = Sink()
    everyone = RolePolicy({"editor"}, actions={UPDATE, CREATE})
    shadow = ShadowAuthorizationEngine(
        [TenantBoundaryPolicy(), everyone],
        candidate=AuthorizationEngine([everyone]),
        observer=comparisons.append,
        report_matches=True,
        audit_sink=sink,
    )

    def outcomes(before: Resource | None, after: Resource) -> list[tuple[Any, ...]]:
        comparisons.clear()
        shadow.authorize_write(EDITOR, UPDATE, before, after)
        return [
            (item.outcome, item.enforced.metadata["resource_state"], item.request.resource)
            for item in comparisons
        ]

    ours, theirs = document(), document(tenant_id="globex")
    match, wider = ShadowOutcome.MATCH, ShadowOutcome.WOULD_ALLOW
    assert outcomes(ours, theirs) == [(match, "stored", ours), (wider, "written", theirs)]
    assert outcomes(theirs, ours) == [(wider, "stored", theirs)]
    assert outcomes(None, theirs) == [(wider, "written", theirs)]
    assert len(sink.records) == 3


def test_a_candidate_that_fails_changes_nothing() -> None:
    def fail(request: AuthorizationRequest) -> Decision:
        raise RuntimeError("bug")

    def observe(comparison: ShadowComparison) -> None:
        raise RuntimeError("another")

    shadow = ShadowAuthorizationEngine(
        [RolePolicy({"editor"})],
        candidate=AuthorizationEngine(
            [FunctionPolicy("fail", fail)], policy_error_mode=ErrorMode.RAISE
        ),
        observer=observe,
    )

    assert shadow.authorize_write(EDITOR, UPDATE, document(), document()).allowed
    assert shadow.summary()["candidate_error"] == 2


# -- the audit line --------------------------------------------------------------------------------


@pytest.fixture
def logged(caplog: pytest.LogCaptureFixture) -> Callable[[], dict[str, Any]]:
    caplog.set_level(logging.INFO, "access_gate")

    def last() -> dict[str, Any]:
        prefix, _, text = caplog.records[-1].getMessage().partition(" ")
        assert prefix == "AUTHZ"
        caplog.clear()
        event = json.loads(text)
        assert isinstance(event, dict)
        return event

    return last


def test_the_audit_line_of_a_write(logged: Callable[[], dict[str, Any]]) -> None:
    engine = editors(audit_sink=LoggingAuditSink())

    def line(before: Resource | None, after: Resource, *changed: str) -> tuple[Any, ...]:
        engine.authorize_write(EDITOR, UPDATE, before, after, changed=changed)
        event = logged()
        assert "SECRET" not in json.dumps(event)
        return event["effect"], event["resource_state"], event.get("changed")

    ours, theirs = document(note="SECRET-1"), document(tenant_id="globex", note="SECRET-2")
    assert line(ours, theirs, "title") == ("deny", "written", ["note", "tenant_id", "title"])
    assert line(ours, document(note="SECRET-3")) == ("allow", "written", ["note"])
    # Nothing is changed yet in the state that is stored, and there is nothing to say of it.
    assert line(theirs, ours) == ("deny", "stored", None)
    assert line(ours, ours) == ("allow", "written", None)
    assert line(None, ours) == ("allow", "written", None)

    engine.authorize(EDITOR, UPDATE, ours, action_attributes={"changed": ["title"]})
    assert logged().keys().isdisjoint({"changed", "resource_state"})


def test_the_names_in_the_audit_line_are_bounded(logged: Callable[[], dict[str, Any]]) -> None:
    engine = editors(audit_sink=LoggingAuditSink())

    def names(changed: list[str]) -> Any:
        engine.authorize_write(EDITOR, UPDATE, document(), document(), changed=changed)
        return logged()["changed"]

    hundred = [f"field_{number:03}" for number in range(100)]
    assert names(hundred) == hundred
    # Whoever reads the line can see that there is more.
    assert names([*hundred, "x"]) == [*hundred, "..."]
    assert names(["a\nAUTHZ {}", "b" * 2_000]) == ["aAUTHZ {}", "b" * 500]


@pytest.mark.parametrize("state", ["draft", "STORED", 1, None, ["stored"]])
def test_other_metadata_of_that_name_are_not_logged(
    state: object, logged: Callable[[], dict[str, Any]]
) -> None:
    def said(request: AuthorizationRequest) -> Decision:
        return Decision.allow("Fine.", metadata={"resource_state": state})

    engine = AuthorizationEngine([FunctionPolicy("x", said)], audit_sink=LoggingAuditSink())

    engine.authorize(EDITOR, UPDATE, document(), action_attributes={"changed": ["title"]})
    assert logged().keys().isdisjoint({"changed", "resource_state"})


@pytest.mark.parametrize(
    "one, other",
    [
        ({"a": 1}, {"a": True}),
        ({"a": 1}, {"a": 1, "b": 2}),
        ({"a": 1}, {"b": 1}),
        ({"a": 1}, ["a"]),
        ({"a": 1}, None),
        ([1, 2], [2, 1]),
        ([1], [1, 1]),
        ([{"a": [1]}], [{"a": [1.0]}]),
        (["a", "b"], "ab"),
        ([], None),
        (1, 1.0),
        (0, False),
        ("", None),
        (math.nan, 1.0),
    ],
)
def test_values_of_a_column_that_are_not_alike(one: object, other: object) -> None:
    """The adapters tell a policy that such a column has changed."""

    assert not _alike(one, other) and not _alike(other, one)
    assert _alike(one, one) and _alike(other, other)
    assert _alike({"x": [one, other]}, {"x": (one, other)})

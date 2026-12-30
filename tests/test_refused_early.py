"""A write that is refused before it happens would be refused whatever it stores."""

from __future__ import annotations

import logging
import random
from dataclasses import replace
from typing import Any

import pytest
import request_schemas as drawn
import test_filtering_schema as stored_as
from test_proofs_schema import REFS
from test_proofs_schema import policy as drawn_policy

hypothesis = pytest.importorskip("hypothesis")

from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402
from random_policies import (  # noqa: E402
    ATTRIBUTES,
    INTEGERS,
    STRINGS,
    UUIDS,
    cases,
    values,
)

from access_gate import (  # noqa: E402
    ActionAttribute,
    AllOf,
    AnyOf,
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    ContextAttribute,
    Decision,
    Effect,
    ErrorMode,
    FieldType,
    FunctionPolicy,
    MissEffect,
    Not,
    OwnerPolicy,
    RequestSchema,
    RequestSchemaPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceSchema,
    RoleActionsPolicy,
    RolePolicy,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.abac import AttributeRef, AttributeSource, Literal  # noqa: E402
from access_gate.filtering import _refused_anyway  # noqa: E402

# What a stored row can hold in each column, as the resource has it.
POOLS: dict[str, tuple[ResourceField, list[Any]]] = {
    "s1": (ResourceField("s1", FieldType.STRING), [*STRINGS, None]),
    "s2": (ResourceField("s2", FieldType.STRING, nullable=False), STRINGS),
    "i1": (ResourceField("i1", FieldType.INTEGER), [*INTEGERS, None]),
    "i2": (ResourceField("i2", FieldType.INTEGER, nullable=False), INTEGERS),
    "b1": (ResourceField("b1", FieldType.BOOLEAN), [True, False, None]),
    "owner": (
        ResourceField("owner", FieldType.INTEGER_TEXT),
        [*(str(number) for number in INTEGERS), None],
    ),
    "uid": (ResourceField("uid", FieldType.UUID_TEXT), [*map(str, UUIDS), None]),
    "tenant": (ResourceField("tenant", FieldType.STRING), ["a", "b", "", "A", None]),
    "team": (ResourceField("team", FieldType.STRING), ["a", "b", "42", "", None]),
}
LISTS: dict[str, tuple[ResourceField, list[Any]]] = {
    "readers": (ResourceField("readers", FieldType.INTEGER_TEXT, many=True), ["1", "2", "42"]),
    "labels": (ResourceField("labels", FieldType.STRING, many=True), ["a", "b", "", "x"]),
    "numbers": (ResourceField("numbers", FieldType.INTEGER, nullable=False, many=True), INTEGERS),
    "flags": (ResourceField("flags", FieldType.BOOLEAN, many=True), [True, False]),
    "uids": (ResourceField("uids", FieldType.UUID_TEXT, many=True), [*map(str, UUIDS)]),
}
ROWS = ResourceSchema(
    kind="doc",
    attributes={name: column for name, (column, _) in {**POOLS, **LISTS}.items()},
    identifier=ResourceField("id", FieldType.INTEGER_TEXT, nullable=False),
    absent=frozenset({"gone"}),
)
assert set(ROWS.attributes) == set(ATTRIBUTES)


def row(rng: random.Random, identifier: str) -> Resource:
    attributes = {name: rng.choice(pool) for name, (_, pool) in POOLS.items()}
    for name, (_, pool) in LISTS.items():
        attributes[name] = [rng.choice(pool) for _ in range(rng.randrange(4))]
    return Resource("doc", identifier, attributes)


@st.composite
def said_of_the_write(draw: st.DrawFn) -> Any:
    """A condition on what changes, or on what there was."""

    name = draw(st.sampled_from(ATTRIBUTES))
    changed, previous = ActionAttribute("changed"), ActionAttribute(f"previous.{name}")
    condition = draw(
        st.sampled_from(
            [
                changed.contains(name),
                changed.subset_of(["s1", name]),
                changed.exists(),
                changed.equals(name),
                previous.exists(),
                previous.equals(ResourceAttribute(name)),
                previous.equals(SubjectAttribute("x")),
                previous.is_in(ContextAttribute("c1")),
                AttributeRef(AttributeSource.ACTION, "attributes").exists(),
                ActionAttribute("previous").equals(Literal({"s1": "a"})),
                ActionAttribute("previouss").exists(),
            ]
        )
    )
    return ~condition if draw(st.booleans()) else condition


@st.composite
def writes(draw: st.DrawFn) -> tuple[Any, ...]:
    policies, subject, context, action_attributes, action = draw(cases())
    said = []
    for policy in policies:
        if type(policy) is AttributePolicy and draw(st.booleans()):
            joined = draw(st.sampled_from([AllOf, AnyOf]))
            policy = AttributePolicy(
                joined(policy.condition, draw(said_of_the_write())),
                name=policy.name,
                actions=policy.actions,
                match_effect=policy.match_effect,
                on_no_match=policy.on_no_match,
                on_indeterminate=policy.on_indeterminate,
            )
        said.append(policy)
    return said, subject, context, action_attributes, action


SETTINGS = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@SETTINGS
@given(case=writes(), seed=st.integers(0, 2**32))
def test_whatever_is_stored_would_be_refused(case: Any, seed: int) -> None:
    policies, subject, context, action_attributes, action = case
    engine = AuthorizationEngine(policies)
    asked = AuthorizationRequest(subject, action, None, context, action_attributes)
    refused = _refused_anyway(engine, asked, ROWS)
    if refused is None:
        return
    request, decision = refused
    assert not decision.allowed and request.resource == Resource("doc")
    rng = random.Random(seed)
    for number in range(20):
        after = row(rng, "42")
        before = row(rng, "42") if number % 2 else None
        found = engine.authorize_write(
            subject,
            action,
            before,
            after,
            context=context,
            action_attributes=action_attributes,
        )
        assert not found.allowed, (before, after)


OPEN = AttributePolicy(AttributeRef(AttributeSource.ACTION, "name").exists(), name="open")
anything = st.builds(
    Resource,
    st.sampled_from(["doc", "folder"]),
    st.sampled_from(["42", "1", None]),
    st.dictionaries(st.sampled_from([*ATTRIBUTES, "gone", "tenant_id", "owner_id"]), values),
)


@SETTINGS
@given(case=writes(), before=anything, after=anything)
def test_nothing_is_assumed_of_a_resource_that_the_application_makes(
    case: Any, before: Resource, after: Resource
) -> None:
    policies, subject, context, action_attributes, action = case
    engine = AuthorizationEngine(policies)
    asked = AuthorizationRequest(subject, action, None, context, action_attributes)
    if _refused_anyway(engine, asked, ROWS, is_described=False) is None:
        return
    before = replace(before, kind=after.kind)
    for stored in (None, before):
        assert not engine.authorize_write(
            subject,
            action,
            stored,
            after,
            context=context,
            action_attributes=action_attributes,
        ).allowed


def declared_anew(rng: random.Random, document: dict[str, Any]) -> dict[str, Any]:
    """The schema, some of whose actions say themselves what a write has, and require it."""

    known = {"changed": {"type": "array", "items": "string"}, "previous": "object"}
    for about in document.get("actions", {}).values():
        if rng.random() < 0.6:
            names = rng.sample(sorted(known), rng.randint(1, 2))
            about.setdefault("attributes", {}).update({name: known[name] for name in names})
    return document


@pytest.mark.parametrize("seed", range(4))
def test_a_schema_of_requests_refuses_early_what_it_would_refuse_anyway(seed: int) -> None:
    rng = random.Random(seed)
    seen = dict.fromkeys(("refused", "allowed", "allowed what has to say what it changes"), 0)
    for _ in range(400):
        document = declared_anew(rng, stored_as.with_lists(rng, drawn.document(rng)))
        request = drawn.request(rng, document)
        if request.resource is None:
            continue
        schema = stored_as.columns(rng, document, request.resource.kind)
        if rng.random() < 0.1:
            request = drawn.request(rng, {})
        attributes = {
            name: value
            for name, value in request.action_attributes.items()
            if name not in ("changed", "previous")
        }
        checking = RequestSchemaPolicy(RequestSchema(document), enforce=rng.random() < 0.9)
        rules = [
            drawn_policy(rng, rng.sample(REFS, 3), index) for index in range(rng.randint(0, 2))
        ]
        engine = AuthorizationEngine([checking, *rules, OPEN])
        asked = replace(request, resource=None, action_attributes=attributes)
        refused = _refused_anyway(engine, asked, schema)
        required = document.get("actions", {}).get(request.action, {}).get("attributes", {})
        allowed = False
        for number in range(20):
            before = stored_as.row(rng, schema) if number % 3 else None
            allowed |= engine.authorize_write(
                request.subject,
                request.action,
                before,
                stored_as.row(rng, schema),
                context=request.context,
                action_attributes=attributes,
            ).allowed
        assert not (allowed and refused), (document, request)
        seen["refused"] += refused is not None
        seen["allowed"] += allowed
        seen["allowed what has to say what it changes"] += allowed and "changed" in required
    assert min(seen.values()) > 10, seen


# -- Who is refused, and by what ------------------------------------------------------

PAPERS = ResourceSchema(
    kind="paper",
    attributes={
        "tenant_id": ResourceField("tenant", FieldType.STRING),
        "owner_id": ResourceField("owner", FieldType.INTEGER_TEXT),
        "level": ResourceField("level", FieldType.INTEGER),
        "status": ResourceField("status", FieldType.STRING, nullable=False),
    },
    absent=frozenset({"legacy"}),
)
ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme", "level": 3})
STRAY = Subject("9")
S, R, A, C = SubjectAttribute, ResourceAttribute, ActionAttribute, ContextAttribute
IS_READ = {"actions": ["read"]}


def refusal(
    subject: Subject, *policies: Any, described: bool = True, **options: Any
) -> Decision | None:
    engine = AuthorizationEngine(policies, policy_set_id="set-1", **options)
    asked = AuthorizationRequest(subject, "write", None, {"network": "office"})
    found = _refused_anyway(engine, asked, PAPERS, is_described=described)
    if found is None:
        return None
    request, decision = found
    assert request == replace(asked, resource=Resource("paper"))
    assert decision.metadata["policy_set_id"] == "set-1"
    return decision


def rule(condition: Any, **options: Any) -> AttributePolicy:
    return AttributePolicy(condition, name="rule", **options)


@pytest.mark.parametrize("described", [True, False])
@pytest.mark.parametrize(
    ("subject", "policies", "name"),
    [
        (Subject("", authenticated=False), [AuthenticatedPolicy(name="user")], "user"),
        (STRAY, [RolePolicy({"editor"}, name="role")], "role"),
        (STRAY, [RoleActionsPolicy({"editor": {"write"}}, name="roles")], "roles"),
        (ANN, [RolePolicy({"editor"}, name="role", **IS_READ)], "access_gate.default_deny"),
        (ANN, [], "access_gate.default_deny"),
        (ANN, [rule(S("level").greater_than(3))], "rule"),
        (ANN, [rule(C("network").equals("home") & R("status").equals("draft"))], "rule"),
        # The rule says no, whatever the first one would say.
        (ANN, [OwnerPolicy(), rule(S("level").greater_than(3))], "rule"),
        # The one denies, and the other is not asked.
        (
            ANN,
            [
                rule(C("network").equals("office"), match_effect=Effect.DENY),
                RolePolicy({"x"}, name="role"),
            ],
            "rule",
        ),
        (ANN, [rule(~(A("changed").exists() | S("level").exists()))], "rule"),
    ],
)
def test_who_lacks_what_no_resource_could_make_up_for(
    subject: Subject, policies: list[Any], name: str, described: bool
) -> None:
    decision = refusal(subject, *policies, described=described)

    assert decision is not None and decision.policy == name


@pytest.mark.parametrize(
    ("subject", "policies", "name"),
    [
        (STRAY, [TenantBoundaryPolicy(name="tenant"), RolePolicy({"x"}, name="role")], "tenant"),
        (Subject("", authenticated=False), [OwnerPolicy(name="owner")], "owner"),
        # No number is more than a text, and what is absent is never there.
        (ANN, [rule(R("level").greater_than("high"))], "rule"),
        (ANN, [rule(R("legacy").equals(True))], "rule"),
        (ANN, [rule(R("status").does_not_exist())], "rule"),
        (ANN, [rule(AttributeRef(AttributeSource.RESOURCE, "kind").equals("folder"))], "rule"),
    ],
)
def test_what_only_the_schema_says_is_nothing_that_the_application_has_to_keep_to(
    subject: Subject, policies: list[Any], name: str
) -> None:
    decision = refusal(subject, *policies)

    assert decision is not None and decision.policy == name
    assert refusal(subject, policies[0], described=False) is None


@pytest.mark.parametrize("described", [True, False])
@pytest.mark.parametrize(
    "policies",
    [
        [RolePolicy({"editor"})],
        [OwnerPolicy(), TenantBoundaryPolicy()],
        [rule(R("status").equals("draft"))],
        [rule(~R("status").equals("draft"), match_effect=Effect.DENY), AuthenticatedPolicy()],
        [rule(A("changed").subset_of(["status"]))],
        [rule(A("previous.status").equals("draft"))],
        [rule(A("previous.status").equals("draft"), match_effect=Effect.DENY), OwnerPolicy()],
        [rule(AttributeRef(AttributeSource.ACTION, "attributes").exists())],
        # What a policy of one's own would say is not known, nor that of an
        # attribute that the schema does not have.
        [FunctionPolicy("own", lambda request: Decision.deny("No.", policy="own"))],
        [rule(R("unknown").equals(1))],
    ],
)
def test_who_may_be_allowed_is_not_refused(policies: list[Any], described: bool) -> None:
    assert refusal(ANN, *policies, described=described) is None


def test_an_object_that_lacks_something_may_be_what_is_allowed() -> None:
    def neither(attribute: str) -> AttributePolicy:
        """Denies whatever the value is, and has nothing to say if there is none."""

        return rule(
            R(attribute).is_in(["low", "high", 1]),
            match_effect=Effect.DENY,
            on_no_match=MissEffect.DENY,
            on_indeterminate=MissEffect.ABSTAIN,
        )

    editors = RolePolicy({"editor"})
    above = rule(
        R("level").greater_than(3),
        match_effect=Effect.DENY,
        on_no_match=MissEffect.DENY,
        on_indeterminate=MissEffect.ABSTAIN,
    )
    engine = AuthorizationEngine([above, editors])
    paper = Resource("paper", "1", {"level": None})
    assert engine.authorize_write(ANN, "write", None, paper).allowed
    assert refusal(ANN, above, editors) is None
    # A status always has a value, and in a list of values null is no match.
    for attribute in ("status", "level"):
        decision = refusal(ANN, neither(attribute), editors)
        assert decision is not None and decision.policy == "rule"


def test_an_attribute_of_the_action_that_only_looks_like_it() -> None:
    # Not the names of what a write changes: the application would have set them.
    for name in ("changes", "changed_by", "previously"):
        assert refusal(ANN, rule(A(name).exists())) is not None
        assert refusal(ANN, rule(Not(A(name).exists()))) is None


def test_a_policy_that_fails() -> None:
    class Broken(Exception):
        pass

    def broken(self: object, request: AuthorizationRequest) -> Decision:
        raise Broken

    policies = [RolePolicy({"editor"}, name="role"), rule(S("level").greater_than(3))]
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(RolePolicy, "evaluate", broken)
        denied = refusal(ANN, *policies)
        assert denied is not None and denied.policy == "role"
        assert denied.metadata["error_type"] == "Broken"
        ignored = refusal(ANN, *policies, policy_error_mode=ErrorMode.IGNORE)
        assert ignored is not None and ignored.policy == "rule"
        assert ignored.metadata["ignored_policy_errors"] == ("role",)
        with pytest.raises(Broken):
            refusal(ANN, *policies, policy_error_mode=ErrorMode.RAISE)


def test_a_strategy_of_ones_own_is_not_foreseen() -> None:
    class First:
        def combine(self, request: AuthorizationRequest, decisions: Any) -> Decision:
            return next(iter(decisions))

    engine = AuthorizationEngine([RolePolicy({"x"}, name="role")], strategy=First())
    asked = AuthorizationRequest(ANN, "write")
    assert _refused_anyway(engine, asked, PAPERS) is None


def test_a_request_that_the_schema_of_requests_does_not_know() -> None:
    def declared(**attributes: Any) -> RequestSchemaPolicy:
        return RequestSchemaPolicy(
            RequestSchema(
                {
                    "schema_version": "access_gate.request_schema.v1",
                    "context": {"attributes": {"network": {"type": "string"}}},
                    "resources": {"paper": {"attributes": attributes}},
                    "actions": {"write": {"resource": "paper", "writes": True}},
                }
            )
        )

    text = {"type": ["string", "null"]}
    level = {"type": ["integer", "null"]}
    right = declared(tenant_id=text, owner_id=text, status=text, level=level)
    wrong = declared(tenant_id=text, status=text, level=level)
    editors = RolePolicy({"editor"}, on_miss=MissEffect.ABSTAIN)

    assert refusal(ANN, right, editors) is None
    # No paper of this schema has only those: each has an owner, too.
    decision = refusal(ANN, wrong, editors)
    assert decision is not None and decision.policy == "request_schema"
    assert refusal(ANN, wrong, editors, described=False) is None


def test_what_a_write_changes_is_not_missing_before_it_happened(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def declared(enforce: bool = True, **attributes: Any) -> RequestSchemaPolicy:
        action = {"writes": True, "attributes": attributes}
        document = {
            "schema_version": "access_gate.request_schema.v1",
            "actions": {"write": {"resource": "paper", **action}},
        }
        return RequestSchemaPolicy(RequestSchema(document), enforce=enforce)

    editors = RolePolicy({"editor"})
    known = {"changed": {"type": "array", "items": "string"}, "previous": "object"}
    assert refusal(ANN, declared(**known), editors) is None
    paper = Resource("paper", "1", {"level": 1})
    engine = AuthorizationEngine([declared(**known), editors])
    assert engine.authorize_write(ANN, "write", paper, paper).allowed

    # What nobody but the application can say is missing, and only that is named.
    decision = refusal(ANN, declared(**known, channel="string"), editors)
    assert decision is not None and decision.policy == "request_schema"
    assert [each["path"] for each in decision.metadata["violations"]] == [
        "action.attributes.channel"
    ]
    # Where the schema is only tried out, the decision logs it, and nothing before it.
    caplog.clear()
    caplog.set_level(logging.DEBUG)
    trying = declared(enforce=False, channel="string")
    assert refusal(ANN, trying, editors) is None and caplog.records == []
    assert AuthorizationEngine([trying, editors]).authorize_write(ANN, "write", None, paper).allowed
    assert len(caplog.records) == 1

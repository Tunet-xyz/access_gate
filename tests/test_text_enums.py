"""A member of a text enum is its text: to the policies, and to all that reads them.

Django's ``TextChoices``, ``StrEnum`` and ``class Role(str, Enum)`` have members
that equal their text in Python. A row from the database has the text, and the
object that the application has just made has the member. What is decided must
not depend on which of the two it is.
"""

from __future__ import annotations

import enum
import json
import logging
import random
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import fields, is_dataclass, replace
from functools import cache
from types import SimpleNamespace
from typing import Any, cast

import pytest
import request_schemas as drawn
import small_worlds as small
from django.db import models
from django.utils.safestring import mark_safe

from access_gate import (
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    ErrorMode,
    FieldType,
    FilterNotSupported,
    MissEffect,
    OwnerPolicy,
    RequestSchema,
    RequestSchemaPolicy,
    Resource,
    ResourceField,
    ResourceSchema,
    RoleActionsPolicy,
    RoleHierarchy,
    RolePolicy,
    SessionAssurancePolicy,
    StepOutcome,
    Subject,
    TenantBoundaryPolicy,
    dumps_policy,
    lint_policies,
    policy_fingerprint,
    session_challenge,
)
from access_gate.abac import (
    ActionAttribute,
    AllOf,
    AnyOf,
    AttributeRef,
    AttributeSource,
    Comparison,
    ConditionState,
    ContextAttribute,
    Literal,
    Not,
    OperatorRegistry,
    ResourceAttribute,
    SubjectAttribute,
)
from access_gate.adapters.django import default_subject_resolver
from access_gate.observability import CallbackMetricsSink, LoggingAuditSink
from access_gate.proofs import PROVED, Invariant, prove
from access_gate.testing import (
    PolicyCase,
    compare_policy_sets,
    policy_coverage,
    run_policy_cases,
)


class Role(str, enum.Enum):
    ADMIN = "admin"
    EDITOR = "editor"
    SUSPENDED = "suspended"


class Status(str, enum.Enum):
    DRAFT = "draft"
    ARCHIVED = "archived"


class Act(str, enum.Enum):
    READ = "document.read"
    EDIT = "document.edit"


class Kind(str, enum.Enum):
    DOCUMENT = "document"


class Tagged(str):
    """A subclass that adds nothing, as ``SafeString`` and ``Markup`` are to a comparison."""


@cache
def _text_enum(text: str) -> str:
    return cast(str, enum.Enum("Word", {"MEMBER": text}, type=str).MEMBER)  # type: ignore[attr-defined]


@cache
def _text_choices(text: str) -> str:
    class Word(models.TextChoices):
        MEMBER = text, "A label"

    return Word.MEMBER


@cache
def _str_enum(text: str) -> str:
    if sys.version_info < (3, 11):
        pytest.skip("StrEnum came with Python 3.11")
    return cast(str, enum.StrEnum("Word", {"MEMBER": text}).MEMBER)  # type: ignore[attr-defined]


MAKERS: dict[str, Callable[[str], str]] = {
    "(str, Enum)": _text_enum,
    "StrEnum": _str_enum,
    "TextChoices": _text_choices,
    "SafeString": mark_safe,
    "subclass": Tagged,
}
makers = pytest.mark.parametrize("make", MAKERS.values(), ids=MAKERS)


def told(value: Any, make: Callable[[str], str]) -> Any:
    """``value`` with every text in it as ``make`` gives it, names included."""

    if isinstance(value, str):
        return make(value)
    if isinstance(value, Mapping):
        return {told(name, make): told(held, make) for name, held in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return type(value)(told(item, make) for item in value)
    return value


def request_told(request: AuthorizationRequest, make: Callable[[str], str]) -> AuthorizationRequest:
    subject, resource = request.subject, request.resource
    return AuthorizationRequest(
        Subject(
            make(subject.identifier),
            authenticated=subject.authenticated,
            roles=told(subject.roles, make),
            attributes=told(subject.attributes, make),
        ),
        make(request.action),
        None
        if resource is None
        else Resource(
            make(resource.kind),
            told(resource.identifier, make),
            told(resource.attributes, make),
        ),
        context=told(request.context, make),
        action_attributes=told(request.action_attributes, make),
    )


def condition_told(condition: Any, make: Callable[[str], str]) -> Any:
    if isinstance(condition, AllOf | AnyOf):
        return type(condition)(*(condition_told(item, make) for item in condition.conditions))
    if isinstance(condition, Not):
        return Not(condition_told(condition.condition, make))
    assert isinstance(condition, Comparison)
    left, right = (operand_told(each, make) for each in (condition.left, condition.right))
    return Comparison(left, make(condition.operator), right)


def operand_told(operand: Any, make: Callable[[str], str]) -> Any:
    if isinstance(operand, Literal):
        return Literal(told(operand.value, make))
    if not isinstance(operand, AttributeRef):
        return operand
    if not operand.path.startswith("attributes."):
        return AttributeRef(operand.source, make(operand.path))
    refer = {
        AttributeSource.SUBJECT: SubjectAttribute,
        AttributeSource.RESOURCE: ResourceAttribute,
        AttributeSource.ACTION: ActionAttribute,
        AttributeSource.CONTEXT: ContextAttribute,
    }[operand.source]
    path = operand.path.removeprefix("attributes.")
    return refer(make(path if refer is not ContextAttribute else operand.path))


def policy_told(policy: Any, make: Callable[[str], str]) -> Any:
    """The same policy, written with members of text enums."""

    common = {"actions": told(policy.actions, make), "name": make(policy.name)}
    if isinstance(policy, AttributePolicy):
        return AttributePolicy(
            condition_told(policy.condition, make),
            match_effect=policy.match_effect,
            on_no_match=policy.on_no_match,
            on_indeterminate=policy.on_indeterminate,
            **common,
        )
    if isinstance(policy, RolePolicy | RoleActionsPolicy):
        above = policy.hierarchy and RoleHierarchy(told(policy.hierarchy.to_dict(), make))
        if isinstance(policy, RoleActionsPolicy):
            return RoleActionsPolicy(
                told(policy.grants, make),
                on_miss=policy.on_miss,
                hierarchy=above,
                name=make(policy.name),
            )
        return RolePolicy(
            told(policy.required_roles, make),
            require_all=policy.require_all,
            on_miss=policy.on_miss,
            hierarchy=above,
            **common,
        )
    if isinstance(policy, OwnerPolicy):
        return OwnerPolicy(
            owner_attribute=make(policy.owner_attribute), on_miss=policy.on_miss, **common
        )
    if isinstance(policy, TenantBoundaryPolicy):
        return TenantBoundaryPolicy(
            subject_attribute=make(policy.subject_attribute),
            resource_attribute=make(policy.resource_attribute),
            **common,
        )
    if isinstance(policy, AuthenticatedPolicy):
        return AuthenticatedPolicy(**common)
    assert isinstance(policy, SessionAssurancePolicy)
    return policy


def kinds_of_text(value: object) -> Iterator[type]:
    """The class of each text that a policy holds, at any depth."""

    if isinstance(value, str):
        yield type(value)
    elif isinstance(value, Mapping):
        for name, held in value.items():
            yield from kinds_of_text(name)
            yield from kinds_of_text(held)
    elif isinstance(value, tuple | list | set | frozenset):
        for item in value:
            yield from kinds_of_text(item)
    elif isinstance(value, RoleHierarchy):
        yield from kinds_of_text(value.to_dict())
        yield from kinds_of_text(value.roles)
    elif is_dataclass(value):
        for field in fields(value):
            yield from kinds_of_text(getattr(value, field.name))


OWN = {str, Effect, MissEffect, AttributeSource}


# -- what is decided ------------------------------------------------------------------------------


@makers
@pytest.mark.parametrize("seed", range(6))
def test_nothing_is_decided_differently(make: Callable[[str], str], seed: int) -> None:
    """Every text in the policies and in the requests, of every policy class there is."""

    rng = random.Random(seed)
    effects = set()
    for _ in range(12):
        world = small.mixed(rng, 3_000, sessions=rng.random() < 0.3)
        policies = world.policies(rng, 4)
        if rng.random() < 0.5:
            policies.append(AuthenticatedPolicy(name="signed in"))  # So that a denial counts.
        written = [policy_told(policy, make) for policy in policies]
        engine, same = AuthorizationEngine(policies), AuthorizationEngine(written)
        requests = [each for action in world.actions for each in world.requests(action) or ()]
        for request in rng.sample(requests, min(60, len(requests))):
            decision = engine.decide(request)
            effects.add(decision.effect)
            other = request_told(request, make)
            assert engine.decide(other) == decision, (policies, request)
            assert same.decide(request) == decision, (policies, request)
            assert same.decide(other) == decision, (policies, request)
            assert engine.explain(other).describe() == engine.explain(request).describe()
    assert effects == set(Effect)


@makers
def test_a_policy_holds_the_text(make: Callable[[str], str]) -> None:
    """So its document, its fingerprint and what is said of it are the same."""

    rng = random.Random(1)
    seen, dumped = set(), 0
    for _ in range(150):
        for policy in small.mixed(rng, 3_000, sessions=rng.random() < 0.5).policies(rng, 4):
            written = policy_told(policy, make)
            seen.add(type(policy))
            assert set(kinds_of_text(written)) <= OWN
            if not isinstance(policy, AttributePolicy):
                assert written == policy
            else:
                assert written.condition == policy.condition
                assert written.to_dict() == policy.to_dict()
                if "frozenset" not in repr(policy.to_dict()):  # For which JSON has no form.
                    dumped += 1
                    assert dumps_policy(written) == dumps_policy(policy)
                    assert policy_fingerprint(written) == policy_fingerprint(policy)
            assert repr(lint_policies([written])) == repr(lint_policies([policy]))
    assert len(seen) == 7 and dumped > 20


@makers
def test_a_literal_holds_the_text_at_every_depth(make: Callable[[str], str]) -> None:
    for value in ("a", ["a", 1], {"a": {"b": ["c", {"d": None}]}}, {"a", "b"}, ("a", ("b",))):
        literal = Literal(told(value, make))
        assert literal == Literal(value) and set(kinds_of_text(literal)) == {str}


OPERATORS = OperatorRegistry()
LISTED = ["archived", "deleted"]


@makers
@pytest.mark.parametrize(
    ("operator", "left", "right", "expected"),
    [
        ("eq", "archived", "archived", True),
        ("eq", "archived", "Archived", False),
        ("neq", "archived", "archived", False),
        ("in", "archived", LISTED, True),
        ("not_in", "archived", LISTED, False),
        ("in", "draft", LISTED, False),
        ("contains", LISTED, "archived", True),
        ("not_contains", LISTED, "archived", False),
        ("contains", ["archived", 1, None], "archived", True),
        ("intersects", LISTED, ["archived", "x"], True),
        ("intersects", LISTED, ["x", 1], False),
        ("intersects", ["archived", ["x"]], ["archived"], True),
        ("subset_of", ["archived"], LISTED, True),
        ("superset_of", LISTED, ["archived", "x"], False),
        ("eq", LISTED, LISTED, True),
        ("eq", {"a": {"b": ["c"]}}, {"a": {"b": ["c"]}}, True),
        ("eq", {"a": "b"}, {"a": "c"}, False),
        ("eq", {"a": "b"}, {"b": "b"}, False),
        ("in", ("a", "b"), [("a", "b")], True),
        ("contains", {"a": 1}, "a", True),
        ("eq", {"a", "b"}, {"a", "b"}, True),
        # Text is no bytes, no number and nothing.
        ("eq", "1", 1, False),
        ("eq", "a", b"a", False),
        ("eq", "", None, False),
    ],
)
def test_every_operator_compares_the_text(
    make: Callable[[str], str], operator: str, left: Any, right: Any, expected: bool
) -> None:
    for one in (left, told(left, make)):
        for other in (right, told(right, make)):
            assert OPERATORS.evaluate(operator, one, other) is expected


@makers
def test_text_has_no_size_and_is_no_list(make: Callable[[str], str]) -> None:
    for operator, left, right in (("gt", "2", "1"), ("contains", "admin", "a"), ("in", "a", "ab")):
        with pytest.raises(TypeError):
            OPERATORS.evaluate(operator, make(left), make(right))


def test_members_of_different_enums_with_one_text_are_the_same() -> None:
    class Other(str, enum.Enum):
        GONE = "archived"

    condition = SubjectAttribute("a").equals(ResourceAttribute("a"))
    request = AuthorizationRequest(
        Subject("u", attributes={"a": Status.ARCHIVED}), "x", Resource("d", None, {"a": Other.GONE})
    )

    assert condition.evaluate(request, OPERATORS).state is ConditionState.MATCH


def test_a_class_that_says_what_it_equals_is_not_asked() -> None:
    """Two texts are equal if they have the same characters."""

    class Loose(str):
        def __eq__(self, other: object) -> bool:
            return True

        def __ne__(self, other: object) -> bool:
            return False

        def __hash__(self) -> int:
            return 1

        def __int__(self) -> int:
            return 5

    for operator, one, other, expected in (
        ("eq", Loose("a"), "b", False),
        ("eq", Loose("a"), "a", True),
        ("in", Loose("a"), ["b", "c"], False),
        ("in", Loose("a"), ["b", "a"], True),
        ("contains", [Loose("a")], "b", False),
        ("intersects", [Loose("a"), "c"], ["b"], False),
        ("intersects", [Loose("a"), "c"], ["a"], True),
        ("subset_of", [Loose("a")], ["b"], False),
        ("eq", (Loose("a"),), ("b",), False),
        ("eq", [Loose("a")], ["a"], True),
        # Python asks the right side first when its class is a subclass of the left's.
        ("eq", "b", Loose("a"), False),
        ("eq", "a", Loose("a"), True),
        ("in", "b", [Loose("a")], False),
        ("contains", ["b"], Loose("a"), False),
        ("intersects", ["b"], [Loose("a")], False),
        ("subset_of", ["b"], [Loose("a")], False),
        ("eq", ["b"], [Loose("a")], False),
        ("eq", {"k": "b"}, {"k": Loose("a")}, False),
    ):
        assert OPERATORS.evaluate(operator, one, other) is expected, (operator, one, other)
    owned = AuthorizationEngine([OwnerPolicy()])
    walled = AuthorizationEngine([AuthenticatedPolicy(), TenantBoundaryPolicy()])
    for mine, yours in ((str, Loose), (Loose, str), (Loose, Loose)):
        subject = Subject(mine("me"), attributes={"tenant_id": mine("ours")})
        for owner, tenant in (("me", "ours"), ("you", "theirs")):
            held = {"owner_id": yours(owner), "tenant_id": yours(tenant)}
            document = Resource("d", None, held)
            assert owned.authorize(subject, "x", document).allowed is (owner == "me")
            assert walled.authorize(subject, "x", document).allowed is (tenant == "ours")

    rows = owned.resource_filter(Subject(Loose("7")), "x", ROWS)
    assert rows.predicate == owned.resource_filter(Subject("7"), "x", ROWS).predicate

    subject = Subject("me")
    drafts = AuthorizationEngine(
        [AttributePolicy(ResourceAttribute("status").equals("draft"), name="drafts")]
    )
    rows = drafts.resource_filter(subject, "x", STATUSES)
    for status, expected in (("draft", True), ("secret", False)):
        row = Resource("document", "1", {"status": Loose(status)})
        assert rows.matches(row) is drafts.authorize(subject, "x", row).allowed is expected


def test_the_request_keeps_what_the_application_passed() -> None:
    """A policy in Python can still ask for the member itself."""

    request = AuthorizationRequest(
        Subject("u", roles=[Role.ADMIN]), Act.READ, Resource("d", None, {"status": Status.DRAFT})
    )

    assert request.resource is not None
    assert request.resource.attributes["status"] is Status.DRAFT
    assert request.action is Act.READ and [*request.subject.roles] == [Role.ADMIN]


def test_a_rule_about_a_status_holds_before_and_after_it_is_stored() -> None:
    """What this is about: the deny rule, for the new object and for the row."""

    engine = AuthorizationEngine(
        [
            RolePolicy([Role.EDITOR], name="editors"),
            AttributePolicy(
                ResourceAttribute("status").equals("archived"),
                match_effect=Effect.DENY,
                name="archived",
            ),
            AttributePolicy(
                AttributeRef(AttributeSource.SUBJECT, "roles").contains(Role.SUSPENDED),
                match_effect=Effect.DENY,
                name="suspended",
            ),
        ]
    )

    def ask(status: str, *roles: str) -> str | None:
        subject = Subject("u", roles=["editor", *roles])
        decision = engine.authorize(subject, "x", Resource("d", None, {"status": status}))
        return None if decision.allowed else decision.policy

    for archived in ("archived", Status.ARCHIVED):
        assert ask(archived) == "archived"
    for draft in ("draft", Status.DRAFT):
        assert ask(draft) is None
        for suspended in ("suspended", Role.SUSPENDED):
            assert ask(draft, suspended) == "suspended"


def test_many_members_are_compared_without_a_call_for_each(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from access_gate import abac

    def fail(*args: object) -> None:
        raise AssertionError("A member was compared on its own.")

    roles = [_text_enum(f"role-{number}") for number in range(60)]
    for name in ("_equal", "_exact_key", "_reject_nested_nan", "_exact_key_set"):
        monkeypatch.setattr(abac, name, fail)
    for held in (roles, tuple(roles), frozenset(roles), {*roles, "role-60"}):
        assert OPERATORS.evaluate("contains", held, "role-7")
        assert OPERATORS.evaluate("not_contains", held, "other")
        assert OPERATORS.evaluate("intersects", held, ["other", "role-7"])
        assert OPERATORS.evaluate("superset_of", held, (roles[7], "role-8"))


# -- what is read, shown and logged ---------------------------------------------------------------


@makers
@pytest.mark.parametrize("seed", range(4))
def test_a_request_schema_finds_the_same(make: Callable[[str], str], seed: int) -> None:
    rng = random.Random(seed)
    wrong = 0
    for _ in range(80):
        document = drawn.document(rng)
        schema, same = RequestSchema(document), RequestSchema(told(document, make))
        assert same == schema and same.to_dict() == schema.to_dict()
        assert repr(same.violations) and hash(same) == hash(schema)
        for given in (document, {}):
            request = drawn.request(rng, given)
            other = request_told(request, make)
            found = schema.violations(request)
            wrong += bool(found)
            for one in (request, other):
                assert schema.violations(one) == found
                assert same.violations(one) == found
            policy = RequestSchemaPolicy(schema)
            assert policy.evaluate(other) == policy.evaluate(request)
    assert wrong > 40


def test_a_schema_can_be_written_with_the_enums_of_the_application() -> None:
    schema = RequestSchema.from_dict(
        {
            "schema_version": "access_gate.request_schema.v1",
            "subject": {"roles": [*Role]},
            "resources": {Kind.DOCUMENT: {"attributes": {"status": {"enum": [*Status]}}}},
            "actions": {act: {"resource": Kind.DOCUMENT} for act in Act},
        }
    )

    assert set(kinds_of_text([schema.roles, schema.resource_kinds, schema.actions])) == {str}
    assert json.dumps(schema.to_dict()["actions"]) == json.dumps(
        {"document.read": {"resource": "document"}, "document.edit": {"resource": "document"}}
    )
    (found,) = lint_policies(
        [AttributePolicy(ResourceAttribute("status").equals("archivd"), name="p")],
        schema=schema,
    )[:1]
    assert "Did you mean 'archived'?" in found.message
    (found, *_) = schema.violations(
        AuthorizationRequest(Subject("u"), Act.READ, Resource("document", None, {"status": "x"}))
    )
    assert found.message == "resource.attributes.status is not one of the values the schema lists."


def test_a_name_that_is_not_declared_is_shown_as_its_text() -> None:
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "subject": {"roles": ["admin"]},
            "actions": {"document.reed": {}},
        }
    )

    found = schema.violations(AuthorizationRequest(Subject("u", roles=[Role.EDITOR]), Act.READ))

    assert [item.message for item in found] == [
        "The schema declares no action 'document.read'. Did you mean 'document.reed'?",
        "The schema declares no role 'editor'.",
    ]


def test_a_name_that_is_no_text_is_shown_as_well_as_can_be() -> None:
    """Inside a value, a mapping of the application can have any keys."""

    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {
                "attributes": {
                    "sizes": {"type": "object", "attributes": {"10": "number", "admin": "number"}}
                }
            },
        }
    )
    names = ["10", 1, ("a", 2), None, Role.ADMIN, Role.EDITOR]
    sizes = dict.fromkeys(names, 1)

    found = schema.violations(AuthorizationRequest(Subject("u"), "x", context={"sizes": sizes}))

    assert [item.message for item in found] == [
        "The schema declares no context.sizes.1. Did you mean context.sizes.10?",
        """The schema declares no context.sizes."('a', 2)".""",
        "The schema declares no context.sizes.None.",
        "The schema declares no context.sizes.editor.",
    ]


STATUSES = ResourceSchema("document", {"status": ResourceField("status", FieldType.STRING)})
ROWS = ResourceSchema(
    "document",
    {
        "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT),
        "tenant_id": ResourceField("tenant_id", FieldType.STRING),
        "status": ResourceField("status", FieldType.STRING, nullable=True),
        "key": ResourceField("key", FieldType.UUID_TEXT),
    },
    identifier=ResourceField("id", FieldType.INTEGER_TEXT),
)


@makers
def test_a_list_filter_is_the_same_and_holds_the_text(make: Callable[[str], str]) -> None:
    """A database driver need not know what to do with a member."""

    key = "00000000-0000-0000-0000-000000000005"
    status = ResourceAttribute("status")
    subject = Subject("7", roles=["editor"], attributes={"tenant_id": "acme", "sees": ["draft"]})
    document = Resource(
        "document", "1", {"owner_id": "7", "tenant_id": "acme", "status": "draft", "key": key}
    )
    for policies in (
        [OwnerPolicy()],
        [RolePolicy(["editor"]), TenantBoundaryPolicy()],
        [AttributePolicy(status.equals("draft"), name="p")],
        [AttributePolicy(status.is_not_in(["archived", "deleted"]), name="p")],
        [AttributePolicy(SubjectAttribute("sees").contains(status), name="p")],
        [AttributePolicy(ResourceAttribute("key").equals(key), name="p")],
        [AttributePolicy(AttributeRef(AttributeSource.RESOURCE, "id").equals("1"), name="p")],
    ):
        engine = AuthorizationEngine(policies)
        same = AuthorizationEngine([policy_told(policy, make) for policy in policies])
        rows = engine.resource_filter(subject, "document.read", ROWS)
        request = request_told(AuthorizationRequest(subject, "document.read", document), make)
        for each in (engine, same):
            other = each.resource_filter(request.subject, request.action, ROWS)
            assert other.predicate == rows.predicate
            assert set(kinds_of_text(other.predicate)) <= {str, FieldType}
            assert request.resource is not None
            assert other.matches(document) and other.matches(request.resource)


@makers
def test_an_invariant_holds_the_text(make: Callable[[str], str]) -> None:
    roles = AttributeRef(AttributeSource.SUBJECT, "roles")
    invariant = Invariant(
        make("only admins delete"),
        expect="deny",
        actions=[make("document.delete")],
        when=Not(roles.contains(make("admin"))),
    )
    engine = AuthorizationEngine([RolePolicy([make("admin")], actions=[make("document.delete")])])

    (result,) = prove(engine, [invariant]).results

    assert set(kinds_of_text(invariant)) <= OWN
    # Nothing is taken for granted: a member is no other text to one part than to the next.
    assert result.status == PROVED and result.assumptions == ()


def test_a_name_that_is_nobodys_is_proved_for_members_too() -> None:
    """The proof says "every request", so it has to hold for a request that has members."""

    name = AttributeRef(AttributeSource.ACTION, "name")
    engine = AuthorizationEngine(
        [
            AuthenticatedPolicy(),
            AttributePolicy(name.equals("document.read"), match_effect=Effect.DENY, name="no"),
        ]
    )
    rule = Invariant("nobody reads", expect="deny", actions=["document.read"])

    (result,) = prove(engine, [rule]).results

    assert result.status == PROVED and result.assumptions == ()
    assert not engine.authorize(Subject("u"), Act.READ).allowed


@makers
def test_what_is_logged_and_counted_is_the_text(
    make: Callable[[str], str], caplog: pytest.LogCaptureFixture
) -> None:
    counted: list[tuple[str, ...]] = []
    metrics = CallbackMetricsSink(lambda *labels: counted.append(labels))
    request = AuthorizationRequest(
        Subject("u"), "document.read", Resource("document", "1", {"owner_id": "u"})
    )
    lines = []
    for each in (request, request_told(request, make)):
        for sink in (LoggingAuditSink(), metrics):
            engine = AuthorizationEngine([OwnerPolicy(name="owners")], audit_sink=sink)
            with caplog.at_level(logging.INFO, logger="access_gate.audit"):
                assert engine.decide(each).allowed
        lines.append(caplog.records[-1].getMessage())

    engine = AuthorizationEngine([Hours(make)], audit_sink=metrics)
    assert engine.authorize(Subject("u"), "in").allowed

    assert [*map(str, counted.pop())] == ["allow", "in", "office hours"]
    assert lines[0] == lines[1]
    assert (
        [*map(str, counted[0])] == [*map(str, counted[1])] == ["allow", "document.read", "owners"]
    )


def test_a_test_case_is_named_by_the_text() -> None:
    case = PolicyCase.deny(Subject("u"), Act.EDIT)

    assert case.label == "deny document.edit for u"
    assert PolicyCase.allow(Subject(Role.EDITOR), "x").label == "allow x for editor"
    assert type(PolicyCase.deny(Subject("u"), "x", name=Act.EDIT).label) is str


class Field(str, enum.Enum):
    STATUS = "status"
    OWNER = "owner_id"
    CITY = "address.city"


@makers
def test_an_attribute_can_be_named_by_a_member(make: Callable[[str], str]) -> None:
    """In f-strings a member of ``(str, Enum)`` is ``"Field.STATUS"`` since Python 3.11."""

    for refer, path in (
        (SubjectAttribute, "subject.attributes.address.city"),
        (ResourceAttribute, "resource.attributes.address.city"),
        (ActionAttribute, "action.attributes.address.city"),
        (ContextAttribute, "context.address.city"),
    ):
        reference = refer(make("address.city"))
        assert reference == refer("address.city") and reference.label == path
        assert set(kinds_of_text(reference)) == {str, AttributeSource}
        assert reference.to_dict() == refer("address.city").to_dict()
    reference = AttributeRef(AttributeSource.RESOURCE, make("attributes.status"))
    assert reference.label == "resource.attributes.status"
    for wrong in ("", ".", "a..b", "a."):
        with pytest.raises(ValueError, match="non-empty dot-separated segments"):
            ResourceAttribute(make(wrong))


def test_a_deny_rule_about_an_attribute_that_is_named_by_a_member_denies() -> None:
    """It looked for the attribute ``Field``, found none, and abstained."""

    archived = AttributePolicy(
        ResourceAttribute(Field.STATUS).equals(Status.ARCHIVED),
        name="archived",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
        on_indeterminate=MissEffect.ABSTAIN,
    )
    engine = AuthorizationEngine([archived, OwnerPolicy(owner_attribute=Field.OWNER)])

    for status, allowed in ((Status.DRAFT, True), (Status.ARCHIVED, False), ("archived", False)):
        for name in (Field.STATUS, "status"):
            document = Resource("document", "1", {name: status, "owner_id": "7"})
            assert engine.authorize(Subject("7"), Act.EDIT, document).allowed is allowed


@makers
def test_an_operator_can_be_named_by_a_member(make: Callable[[str], str]) -> None:
    def below(left: str, right: str) -> bool:
        return left.startswith(right)

    registry = OperatorRegistry({make("below"): below})
    comparison = Comparison(ResourceAttribute("path"), make("below"), Literal("/a"))
    file = Resource("file", None, {"path": "/a/b"})

    result = comparison.evaluate(AuthorizationRequest(Subject("u"), "x", file), registry)

    assert result.state is ConditionState.MATCH
    assert set(map(type, registry.names)) == {str}
    assert set(kinds_of_text(comparison)) == {str, AttributeSource}


@makers
def test_a_filter_schema_can_be_written_with_members(make: Callable[[str], str]) -> None:
    written = ResourceSchema(
        make("document"),
        {
            make(name): ResourceField(make(column.column), column.type, column.nullable)
            for name, column in ROWS.attributes.items()
        },
        identifier=ROWS.identifier,
        absent=[make("legacy")],
    )

    assert written == replace(ROWS, absent=frozenset({"legacy"}))
    assert set(kinds_of_text(written)) == {str, FieldType}


class Hours:
    """A policy of the application's own, which goes by a member of one of its enums."""

    actions: frozenset[str] | None = None

    def __init__(self, make: Callable[[str], str], *, fails: bool = False) -> None:
        self.name, self.reason = make("office hours"), make("The office is open.")
        self.fails = fails

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if self.fails:
            raise RuntimeError("The clock is down.")
        return Decision.allow(self.reason, policy=self.name) if request.action == "in" else None


def said_about(make: Callable[[str], str]) -> list[object]:
    """What the tools tell a developer of such a policy."""

    signed_in = AuthenticatedPolicy(name="signed in", actions=["in"])
    engine = AuthorizationEngine([Hours(make), signed_in])
    choosy = Hours(make)
    choosy.actions = frozenset({"in"})
    failing = AuthorizationEngine([Hours(make, fails=True), signed_in])
    ignoring = AuthorizationEngine(
        [Hours(make, fails=True), signed_in], policy_error_mode=ErrorMode.IGNORE
    )
    user = Subject("u")
    cases = [
        PolicyCase.allow(user, "in", policy=make("office hours"), name=make("the usual")),
        PolicyCase.allow(user, "in", policy=make("signed in")),
        PolicyCase.deny(user, "in"),
        PolicyCase.deny(user, "out"),
    ]
    engines = (engine, AuthorizationEngine([choosy, signed_in]), failing, ignoring)
    traces = [each.explain(case.request) for each in engines for case in cases]
    reports = [run_policy_cases(each, cases) for each in engines]
    before = AuthorizationEngine([signed_in])
    closed = AuthorizationEngine([AuthenticatedPolicy(name="signed in", actions=["out"])])
    comparisons = [
        compare_policy_sets(old, new, cases)
        for old, new in ((before, engine), (engine, before), (failing, engine), (engine, closed))
    ]
    choosy.actions = frozenset({make("inn")})
    declared = RequestSchema(
        {"schema_version": "access_gate.request_schema.v1", "actions": {"in": {}, "out": {}}}
    )
    rows = engine.resource_filter(user, "in", ROWS, resource_independent=[make("office hours")])
    with pytest.raises(FilterNotSupported) as unfiltered:
        engine.resource_filter(user, "in", ROWS)
    nobody = Invariant("nobody leaves", expect="deny", actions=["out"])
    (proof,) = prove(engine, [nobody]).results
    return [
        [trace.steps for trace in traces],
        [trace.describe() for trace in traces],
        [json.dumps(trace.to_dict()) for trace in traces],
        [trace.decision.metadata.get("ignored_policy_errors") for trace in traces],
        [(report.describe(), report.unexercised, report.outcomes) for report in reports],
        [policy_coverage(each, cases).to_dict() for each in engines],
        policy_coverage(engine, cases).describe(),
        lint_policies([choosy], schema=declared),
        [json.dumps(comparison.to_dict()) for comparison in comparisons],
        [comparison.describe() for comparison in comparisons],
        (rows.predicate, rows.describe()),
        (str(unfiltered.value), unfiltered.value.policy),
        (proof.status, proof.limits),
    ]


@makers
def test_a_policy_of_ones_own_goes_by_its_text(make: Callable[[str], str]) -> None:
    """``str()`` of the member is another name, which no other part of the trace has."""

    said, expected = said_about(make), said_about(str)

    for one, other in zip(said, expected, strict=True):
        assert repr(one) == repr(other)
    assert set(kinds_of_text([said[0], said[3]])) == {str, StepOutcome}
    first = cast(list[str], said[1])[0]
    assert first.startswith("ALLOW in: The office is open. [office hours]\n  allow ")
    assert "Policy 'office hours'" in str(said[-1])
    outcomes = {step.outcome for steps in cast(list[Any], said[0]) for step in steps}
    assert StepOutcome.NOT_APPLICABLE in outcomes and StepOutcome.ERROR in outcomes
    assert "was allowed (office hours: The office is open.), now denied" in str(said)
    assert "The request schema declares no action 'inn'. Did you mean 'in'?" in str(said)


def test_two_policies_that_go_by_one_text_are_refused() -> None:
    class Unlike(str):
        def __eq__(self, other: object) -> bool:
            return False

        __hash__ = str.__hash__

    for make in (_text_enum, _text_choices, mark_safe, Unlike):
        with pytest.raises(ValueError, match="names must be unique"):
            AuthorizationEngine([Hours(str), Hours(make)])


@makers
def test_a_challenge_of_ones_own_policy_is_the_text(make: Callable[[str], str]) -> None:
    denied = Decision.deny(
        "A code is needed.",
        metadata={
            "assurance_failure": make("code_required"),
            "challenge": {"action": make("step_up"), "methods": [make("otp"), "otp"]},
        },
    )

    challenge = session_challenge(denied)

    assert challenge is not None and set(kinds_of_text(challenge)) == {str}
    assert (challenge.action, challenge.reason) == ("step_up", "code_required")
    assert challenge.methods == ("otp",)


def test_a_django_user_has_the_roles_that_its_members_say() -> None:
    """``str(Role.ADMIN)`` is ``"Role.ADMIN"``, which is no role."""

    class Label:
        """Something that is no text, but has one."""

        def __str__(self) -> str:
            return "auditor"

    user = SimpleNamespace(
        pk=Tagged("7"),
        is_authenticated=True,
        access_gate_roles=[Role.ADMIN, "editor", Label(), None, ""],
    )

    subject = default_subject_resolver(cast(Any, SimpleNamespace(user=user)))

    assert subject.identifier == "7" and subject.roles == {"admin", "editor", "auditor"}
    assert set(kinds_of_text([subject.identifier, subject.roles])) == {str}
    user.access_gate_roles = Role.ADMIN
    alone = default_subject_resolver(cast(Any, SimpleNamespace(user=user)))
    assert alone.roles == {"admin"}


def test_a_custom_operator_is_given_the_member_of_the_request() -> None:
    """It gets the value as it is, and a literal as the document has it."""

    seen: list[object] = []

    def note(left: object, right: object) -> bool:
        seen.extend((left, right))
        return left == right

    condition = ContextAttribute("status").compare("note", Status.DRAFT)
    policy = AttributePolicy(condition, name="p", operators=OperatorRegistry({"note": note}))
    request = replace(AuthorizationRequest(Subject("u"), "x"), context={"status": Status.DRAFT})

    assert AuthorizationEngine([policy]).decide(request).allowed
    assert seen[0] is Status.DRAFT and seen[1] == "draft" and type(seen[1]) is str

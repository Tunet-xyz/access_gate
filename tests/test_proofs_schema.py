"""Proofs about the requests that conform to a schema."""

from __future__ import annotations

import json
import logging
import math
import random
import sys
from typing import Any

import pytest
import request_schemas as drawn

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    RequestSchema,
    RequestSchemaPolicy,
    RolePolicy,
    Subject,
)
from access_gate._proof_requests import SMALL_LISTS_ASSUMED
from access_gate.abac import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    Condition,
    ConditionState,
    ContextAttribute,
    Effect,
    Literal,
    Not,
    ResourceAttribute,
    SubjectAttribute,
    _frozen_builtin_registry,
)
from access_gate.policies import AuthenticatedPolicy, MissEffect
from access_gate.proofs import (
    PROVED,
    UNKNOWN,
    VIOLATED,
    Invariant,
    ProofResult,
    compare_exactly,
    prove,
)

S, R, A, C = (
    AttributeSource.SUBJECT,
    AttributeSource.RESOURCE,
    AttributeSource.ACTION,
    AttributeSource.CONTEXT,
)
OPERATORS = _frozen_builtin_registry()
ROLES = AttributeRef(S, "roles")
KIND = AttributeRef(R, "kind")
OWNER = ResourceAttribute("owner_id")
STATUS = ResourceAttribute("status")
DOCUMENT: dict[str, Any] = {
    "schema_version": "access_gate.request_schema.v1",
    "subject": {
        "roles": ["editor", "admin", "auditor"],
        "attributes": {"tenant": "string", "level": {"type": "integer", "optional": True}},
    },
    "resources": {
        "document": {
            "attributes": {
                "tenant": "string",
                "owner_id": "string",
                "status": {"enum": ["draft", "published", "archived"]},
                "folder": {
                    "type": "object",
                    "attributes": {"path": "string", "locked": {"type": "boolean"}},
                },
            }
        },
        "invoice": {"attributes": {"amount": "number", "owner_id": "string"}},
    },
    "actions": {
        "document.read": {"resource": "document"},
        "document.edit": {"resource": "document"},
        "document.create": {"resource": None},
        "invoice.pay": {"resource": "invoice"},
        "invoice.read": {"resource": "invoice"},
    },
    "context": {"attributes": {"mfa": "boolean"}},
}
SCHEMA = RequestSchema(DOCUMENT)


def engine(*policies: object) -> AuthorizationEngine:
    return AuthorizationEngine(policies)  # type: ignore[arg-type]


def one(policies: AuthorizationEngine, invariant: Invariant, **options: Any) -> ProofResult:
    options.setdefault("schema", SCHEMA)
    (result,) = prove(policies, [invariant], **options).results
    return result


def deny(condition: Condition, name: str = "deny", **options: Any) -> AttributePolicy:
    options.setdefault("on_indeterminate", MissEffect.ABSTAIN)
    return AttributePolicy(condition, match_effect=Effect.DENY, name=name, **options)


def grant(condition: Condition, name: str = "grant", **options: Any) -> AttributePolicy:
    return AttributePolicy(condition, name=name, on_no_match=MissEffect.ABSTAIN, **options)


# -- what a schema changes -----------------------------------------------------------------------


def test_requests_that_do_not_conform_are_left_out() -> None:
    policies = engine(
        grant(ROLES.contains("editor"), actions=["document.edit"]),
        # Says nothing when there is no status.
        deny(STATUS.equals("archived"), actions=["document.edit"]),
    )
    frozen = Invariant(
        "an archived document is not edited",
        expect="deny",
        actions=["document.edit"],
        when=Not(STATUS.is_in(["draft", "published"])),
    )
    unarchived = Invariant(
        "a document without a status is not edited",
        expect="deny",
        actions=["document.edit"],
        when=STATUS.does_not_exist(),
    )

    without = one(policies, frozen, schema=None)
    assert without.status == VIOLATED and without.assumptions == ()
    status = without.counterexample.resource.attributes["status"]  # type: ignore[union-attr]
    assert status not in ("draft", "published", "archived")

    with_schema = one(policies, frozen)
    assert with_schema.proved and not with_schema.vacuous
    assert (
        "Requests that do not conform to the request schema are left out"
        in (with_schema.assumptions[0])
    )
    # No request lacks a status, so there is nothing for this one to hold for.
    assert one(policies, unarchived).vacuous
    assert one(policies, unarchived, schema=None).status == VIOLATED


def test_a_counterexample_is_a_whole_request() -> None:
    policies = engine(grant(ROLES.contains("editor"), actions=["document.edit"]))

    result = one(
        policies,
        Invariant("locked", expect="deny", when=ResourceAttribute("folder.locked").equals(True)),
    )

    assert result.status == VIOLATED
    request = result.counterexample
    assert request is not None and SCHEMA.violations(request) == ()
    assert request.resource is not None and request.resource.kind == "document"
    assert set(request.resource.attributes) == {"tenant", "owner_id", "status", "folder"}
    assert set(request.resource.attributes["folder"]) == {"path", "locked"}  # type: ignore[call-overload]
    assert request.subject.attributes.keys() == {"tenant"} and request.context == {"mfa": False}
    assert json.dumps(result.to_dict()) and policies.decide(request).allowed


def test_a_counterexample_with_values_that_json_has_no_form_for() -> None:
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {
                "attributes": {
                    "id": "uuid",
                    "price": "decimal",
                    "due": "date",
                    "at": "datetime",
                    "tags": {"type": "array", "items": "string"},
                }
            },
        }
    )
    policies = engine(grant(ContextAttribute("price").exists()))

    result = one(policies, Invariant("nothing", expect="deny"), schema=schema)

    request = result.counterexample
    assert request is not None and schema.violations(request) == ()
    assert result.to_dict()["counterexample"]["context"] == {  # type: ignore[index, call-overload]
        "tags": [],
        **{name: str(request.context[name]) for name in ("id", "price", "due", "at")},
    }
    assert json.dumps(result.to_dict())


def test_what_an_object_requires_is_there_whenever_the_object_is() -> None:
    folder = {
        "type": ["object", "null"],
        "attributes": {
            "path": "string",
            "locked": "boolean",
            "note": {"type": "string", "optional": True},
        },
    }
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "resources": {"document": {"attributes": {"folder": folder}}},
        }
    )
    path, locked, note = (
        ResourceAttribute(f"folder.{name}") for name in ("path", "locked", "note")
    )
    policies = engine(grant(ROLES.contains("editor")))

    def possible(*conditions: Condition) -> bool:
        rule = Invariant("never", expect="deny", when=AllOf(*conditions))
        return not one(policies, rule, schema=schema).vacuous

    assert possible(path.exists(), locked.exists(), note.exists())
    assert possible(path.exists(), note.does_not_exist())
    assert possible(path.does_not_exist(), locked.does_not_exist(), note.does_not_exist())
    assert not possible(path.exists(), locked.does_not_exist())
    assert not possible(path.does_not_exist(), locked.exists())
    assert not possible(path.does_not_exist(), note.exists())
    # Of a document, not only of a request without a resource: its folder is null.
    assert possible(KIND.equals("document"), path.does_not_exist())
    assert not one(policies, Invariant("never", expect="deny"), schema=schema).proved


def test_what_is_below_an_object_is_missing_when_there_is_no_object() -> None:
    def always(folder: object) -> ProofResult:
        schema = RequestSchema(
            {
                "schema_version": "access_gate.request_schema.v1",
                "context": {"attributes": {"folder": folder}},
            }
        )
        path = ContextAttribute("folder.path")
        policies = engine(
            grant(path.equals("/"), name="root", on_indeterminate=MissEffect.ABSTAIN),
            grant(path.not_equals("/"), name="other", on_indeterminate=MissEffect.ABSTAIN),
        )
        return one(policies, Invariant("always", expect="allow"), schema=schema)

    inner = {"path": "string"}
    assert always({"type": "object", "attributes": inner}).proved
    for folder, value in (
        ({"type": ["object", "null"], "attributes": inner}, {"folder": None}),
        ({"type": ["object", "string"], "attributes": inner}, {"folder": "text"}),
        ({"type": "object", "attributes": inner, "optional": True}, {}),
    ):
        result = always(folder)
        assert result.status == VIOLATED and result.counterexample is not None
        assert dict(result.counterexample.context) == value


@pytest.mark.parametrize(
    ("declared", "value"),
    [
        ("any", math.nan),
        ("array", (math.nan,)),
        ({"type": "array", "items": "any"}, (math.nan,)),
        ({"type": "array", "items": {"type": "array"}}, ((math.nan,),)),
        ("object", None),
        ({"type": "object", "attributes": {"a": "string"}, "open": True}, None),
        (
            {"type": "object", "attributes": {"a": "string", "b": "any"}},
            {"b": math.nan, "a": "text"},
        ),
        ({"type": "object", "attributes": {"a": {"type": "array"}}}, {"a": (math.nan,)}),
    ],
)
def test_a_nan_is_tried_wherever_the_schema_lets_it_be(declared: object, value: object) -> None:
    # Equal or not equal, every value is allowed but one that cannot be compared.
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {"attributes": {"x": declared}},
        }
    )
    x = ContextAttribute("x")
    policies = engine(
        grant(x.equals("a"), name="equal", on_indeterminate=MissEffect.ABSTAIN),
        grant(x.not_equals("a"), name="other", on_indeterminate=MissEffect.ABSTAIN),
    )

    result = one(policies, Invariant("always", expect="allow"), schema=schema)

    assert result.status == VIOLATED and result.counterexample is not None
    found = result.counterexample.context["x"]
    assert "nan" in repr(found) and schema.violations(result.counterexample) == ()
    if value is not None:
        assert repr(found if isinstance(found, float | tuple) else dict(found)) == repr(value)  # type: ignore[call-overload]


@pytest.mark.parametrize(
    "declared",
    [
        "number",
        {"type": ["string", "null"]},
        {"enum": [1, "a"]},
        {"type": "array", "items": "number"},
        {"type": "object", "attributes": {"a": "number", "b": {"type": "array", "items": "date"}}},
    ],
)
def test_a_nan_is_not_tried_where_it_does_not_conform(declared: object) -> None:
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {"attributes": {"x": declared}},
        }
    )
    x = ContextAttribute("x")
    policies = engine(grant(x.equals("a"), name="equal"), grant(x.not_equals("a"), name="other"))

    assert one(policies, Invariant("always", expect="allow"), schema=schema).proved


def test_a_required_attribute_is_not_left_out_of_an_object_that_is_given() -> None:
    document = SCHEMA._kinds["document"]  # type: ignore[index]
    given = {"tenant": "t", "owner_id": "o", "status": "draft", "folder": {"path": "/"}}

    whole = document.complete(given, {})

    assert whole is not None and set(whole["folder"]) == {"path", "locked"}  # type: ignore[call-overload]
    assert document.complete(given, {"folder": {"locked": None}}) is None


def test_a_counterexample_conforms_where_one_attribute_is_read_inside_another() -> None:
    """Such a request is searched for, and an object that is tried is tried for several."""

    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "resources": {"document": {}},
            "context": {
                "attributes": {"box": {"type": "object", "attributes": {"a": {"enum": ["x"]}}}}
            },
        }
    )
    box, whole = ContextAttribute("box"), ResourceAttribute("whole")
    policies = engine(
        AuthenticatedPolicy(name="signed in"),
        deny(box.not_equals(whole), name="another box"),
        deny(ResourceAttribute("whole.part").equals(1), name="part"),
    )

    for expect in ("allow", "deny"):
        for when in (None, box.equals(whole), box.not_equals(whole), whole.exists()):
            result = one(policies, Invariant("rule", expect=expect, when=when), schema=schema)
            if result.status == UNKNOWN:
                continue
            assert result.status == VIOLATED and result.counterexample is not None
            assert schema.violations(result.counterexample) == ()
            assert result.counterexample.context["box"] == {"a": "x"}


def test_only_a_subject_that_is_not_signed_in_lacks_a_required_attribute() -> None:
    tenant = SubjectAttribute("tenant")
    # No policy asks whether the subject is authenticated.
    policies = engine(grant(tenant.does_not_exist(), actions=["document.create"]))
    invariant = Invariant("nobody creates", expect="deny", actions=["document.create"])

    result = one(policies, invariant)

    assert result.status == VIOLATED and result.counterexample is not None
    assert not result.counterexample.subject.authenticated
    signed_in = Invariant(
        "nobody signed in creates",
        expect="deny",
        actions=["document.create"],
        when=AttributeRef(S, "authenticated").equals(True),
    )
    assert one(policies, signed_in).proved
    assert one(policies, signed_in, schema=None).status == VIOLATED


def test_the_kinds_and_actions_there_are() -> None:
    policies = engine(
        grant(KIND.equals("invoice"), "read invoices", actions=["invoice.read"]),
        grant(KIND.equals("document"), "read documents", actions=["document.read"]),
    )

    def denied(action: str, when: Condition) -> ProofResult:
        return one(policies, Invariant("i", expect="allow", actions=[action], when=when))

    everything = Comparison(Literal(1), "eq", Literal(1))
    # Each action has resources of one kind, which the policy allows.
    assert denied("invoice.read", everything).proved
    assert denied("document.read", KIND.equals("document")).proved
    assert denied("document.read", KIND.equals("invoice")).vacuous
    assert denied("document.raed", everything).vacuous
    # Every action there is, and no other: the two that no policy names are denied.
    whole = one(policies, Invariant("all", expect="allow"))
    assert whole.status == VIOLATED
    assert whole.counterexample.action in SCHEMA.actions  # type: ignore[union-attr, operator]


def test_kinds_that_the_policies_tell_apart_are_all_tried() -> None:
    def schema(*kinds: str) -> RequestSchema:
        return RequestSchema(
            {
                "schema_version": "access_gate.request_schema.v1",
                "resources": {kind: {"attributes": {"tenant": "string"}} for kind in kinds},
            }
        )

    kinds = ["document", "invoice", "receipt", "voucher"]
    policies = engine(grant(KIND.is_in(["document", "invoice"])), deny(KIND.equals("invoice")))

    def expected(answer: str, when: Condition) -> ProofResult:
        return one(policies, Invariant("i", expect=answer, when=when), schema=schema(*kinds))

    assert expected("allow", KIND.equals("document")).proved
    assert expected("deny", KIND.not_equals("document")).proved
    # Three kinds are named, so each is a case of its own, and so is one of the rest.
    for kind in ("invoice", "receipt"):
        broken = expected("allow", KIND.equals(kind))
        assert broken.status == VIOLATED
        assert broken.counterexample.resource.kind == kind  # type: ignore[union-attr]
    rest = expected("allow", KIND.is_not_in(["document", "invoice", "receipt"]))
    assert rest.counterexample.resource.kind == "voucher"  # type: ignore[union-attr]

    # Of kinds that are all the same the first by name, in each run.
    tenant = ResourceAttribute("tenant")
    alike = one(
        engine(deny(tenant.exists())),
        Invariant("i", expect="allow", when=tenant.exists()),
        schema=schema("quote", "order", "album", "photo", "track"),
    )
    assert alike.counterexample.resource.kind == "album"  # type: ignore[union-attr]


def test_kinds_that_only_another_attribute_lists_are_told_apart() -> None:
    about = ContextAttribute("about")
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "resources": {kind: {"attributes": {}} for kind in ("document", "invoice", "receipt")},
            "context": {"attributes": {"about": {"enum": ["invoice", "nothing"]}}},
        }
    )
    policies = engine(grant(about.equals(KIND)))

    result = one(policies, Invariant("nobody", expect="deny"), schema=schema)

    assert result.status == VIOLATED
    assert result.counterexample.resource.kind == "invoice"  # type: ignore[union-attr]
    other = Invariant("others", expect="deny", when=KIND.not_equals("invoice"))
    assert one(policies, other, schema=schema).proved


@pytest.mark.parametrize(
    "folders",
    [
        # What holds the attribute can be absent, or no object, in one of two kinds.
        ({"optional": False}, {"optional": True}),
        ({"type": "object"}, {"type": ["object", "null"]}),
    ],
)
def test_kinds_that_differ_in_what_holds_an_attribute_are_told_apart(
    folders: tuple[dict[str, Any], dict[str, Any]],
) -> None:
    names = ["document", "invoice"]
    path = ResourceAttribute("folder.path")
    # A grant for every folder there is.
    policies = engine(grant(path.equals("/")), grant(path.not_equals("/"), "others"))
    for kinds in (names, names[::-1]):
        always, sometimes = (
            {
                "attributes": {
                    "folder": {"type": "object", "attributes": {"path": "string"}} | folder
                }
            }
            for folder in folders
        )
        schema = RequestSchema(
            {
                "schema_version": "access_gate.request_schema.v1",
                "resources": {kinds[0]: always, kinds[1]: sometimes},
                "actions": {"read": {"resource": names}},
            }
        )
        result = one(policies, Invariant("i", expect="allow"), schema=schema)
        assert result.status == VIOLATED
        assert result.counterexample.resource.kind == kinds[1]  # type: ignore[union-attr]


def test_two_attributes_that_are_both_true_or_false() -> None:
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {"attributes": {"managed": "boolean", "expected": "boolean"}},
        }
    )
    managed, expected = ContextAttribute("managed"), ContextAttribute("expected")
    policies = engine(grant(managed.equals(expected)))

    alike = Invariant("i", expect="allow", when=managed.equals(expected))
    same = one(policies, alike, schema=schema)
    # Both true and both false are allowed: one request stands for the two.
    assert same.proved and same.requests_applied == 1
    for value in (True, False):
        both = AllOf(managed.equals(expected), managed.equals(value))
        found = one(policies, Invariant("i", expect="deny", when=both), schema=schema)
        assert found.status == VIOLATED
        assert set(found.counterexample.context.values()) == {value}  # type: ignore[union-attr]
    differ = one(policies, Invariant("i", expect="allow"), schema=schema)
    assert differ.status == VIOLATED
    context = differ.counterexample.context  # type: ignore[union-attr]
    assert {context["managed"], context["expected"]} == {True, False}


@pytest.mark.parametrize(
    "kind",
    [
        "string",
        "integer",
        "number",
        "uuid",
        "decimal",
        "date",
        {"enum": ["a", False, 1]},
        {"enum": [True, False, "a"]},
        {"enum": ["a", "b", "c", None]},
    ],
)
def test_three_attributes_that_are_all_different(kind: object) -> None:
    names = ["asked_by", "approved_by", "paid_by"]
    first, second, third = map(ContextAttribute, names)
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {"attributes": dict.fromkeys(names, kind)},
        }
    )
    different = AllOf(first.not_equals(second), second.not_equals(third), third.not_equals(first))
    result = one(engine(grant(different)), Invariant("i", expect="deny"), schema=schema)

    assert result.status == VIOLATED
    assert len({*result.counterexample.context.values()}) == 3  # type: ignore[union-attr]


def test_a_case_that_cannot_be_is_not_counted_against_the_limit() -> None:
    # The owner is required: a document has two (the one asked about, another).
    policies = engine(grant(OWNER.equals("u-1"), actions=["document.read"]))
    invariant = Invariant(
        "i", expect="deny", actions=["document.read"], when=OWNER.not_equals("u-1")
    )
    assert one(policies, invariant, max_requests=2).proved
    assert one(policies, invariant, max_requests=1).status == UNKNOWN


def test_roles_that_nobody_has() -> None:
    policies = engine(RolePolicy(["editr"], actions=["document.edit"]))

    result = one(policies, Invariant("nobody edits", expect="deny", actions=["document.edit"]))

    assert result.proved
    assert (
        one(
            policies,
            Invariant("nobody edits", expect="deny", actions=["document.edit"]),
            schema=None,
        ).status
        == VIOLATED
    )
    # Of the roles that no policy names one stands for all.
    named = one(
        engine(grant(ROLES.subset_of(["admin"]), actions=["document.create"])),
        Invariant("only admins", expect="deny", when=Not(ROLES.subset_of(["admin"]))),
    )
    assert named.proved and named.requests_applied


def test_a_type_can_settle_what_a_proof_otherwise_assumes() -> None:
    subject, resource = SubjectAttribute("tenant"), ResourceAttribute("tenant")
    policies = engine(
        grant(ROLES.contains("editor"), actions=["document.read"]),
        deny(subject.not_equals(resource), on_indeterminate=MissEffect.DENY),
    )
    wall = Invariant("the tenant wall", expect="deny", when=subject.not_equals(resource))

    assert any(
        "compared with each other" in text for text in one(policies, wall, schema=None).assumptions
    )
    assert not any("compared with each other" in text for text in one(policies, wall).assumptions)

    listed = json.loads(json.dumps(DOCUMENT))
    listed["subject"]["attributes"]["tenant"] = "array"
    listed["resources"]["document"]["attributes"]["tenant"] = ["array", "string"]
    lists = one(
        policies,
        wall,
        schema=RequestSchema(
            {
                **listed,
                "resources": {
                    "document": {
                        "attributes": {"tenant": {"type": ["array", "string"]}},
                        "open": True,
                    },
                    "invoice": {"open": True},
                },
            }
        ),
    )
    assert lists.status == UNKNOWN and "can hold lists or objects" in lists.limits[0]


@pytest.mark.parametrize(
    ("items", "assumed"),
    [("any", True), ("number", True), ("string", False), ({"enum": ["a", 1]}, False)],
)
def test_lists_that_can_take_too_many_comparisons_are_left_out(items: Any, assumed: bool) -> None:
    """Only of numbers can a caller choose many that have one hash."""

    tags, others = ResourceAttribute("tags"), ResourceAttribute("others")
    declared = {"type": "array", "items": items}
    attributes = {"tags": declared, "others": declared}
    schema = RequestSchema(
        {
            "schema_version": DOCUMENT["schema_version"],
            "resources": {"document": {"attributes": attributes}},
        }
    )

    def assumes(*conditions: Condition) -> bool:
        without_the_last = Invariant("no", expect="deny", when=Not(conditions[-1]))
        result = one(engine(grant(AllOf(*conditions))), without_the_last, schema=schema)
        assert result.proved
        return SMALL_LISTS_ASSUMED in result.assumptions

    has_a, has_b = tags.contains("a"), tags.intersects(["b"])
    assert assumes(has_b, has_a) is assumes(tags.intersects(others), has_a) is assumed
    # No list is compared as a whole, or no other condition is about that list.
    assert not assumes(tags.contains("b"), has_a) and not assumes(has_b)


def test_whole_numbers_between_two_bounds() -> None:
    level = SubjectAttribute("level")
    policies = engine(
        grant(ROLES.contains("editor"), actions=["document.create"]),
        deny(level.equals(2)),
    )
    between = Invariant(
        "between one and three",
        expect="deny",
        actions=["document.create"],
        when=AllOf(level.greater_than(1), level.less_than(3)),
    )

    assert one(policies, between).proved  # Two is the only whole number there.
    assert one(policies, between, schema=None).status == VIOLATED


def test_two_whole_numbers_between_two_bounds() -> None:
    left, right = ResourceAttribute("left"), ResourceAttribute("right")
    attributes = {"left": "integer", "right": "integer"}
    schema = RequestSchema(
        {
            "schema_version": DOCUMENT["schema_version"],
            "resources": {"pair": {"attributes": attributes}},
        }
    )

    def between(low: int, high: int) -> ProofResult:
        inside = [
            part
            for side in (left, right)
            for part in (side.greater_than(low), side.less_than(high))
        ]
        both = grant(AllOf(*inside, left.not_equals(right)))
        return one(engine(both), Invariant("none", expect="deny"), schema=schema)

    for low, high in ((-3, 0), (0, 3), (-2, 1)):
        found = between(low, high).counterexample
        assert found is not None and found.resource is not None
        assert set(found.resource.attributes.values()) == {low + 1, low + 2}
    assert between(-3, -1).proved and between(1, 3).proved  # There is only one.


def test_a_value_that_only_one_of_two_attributes_lists() -> None:
    left, right = ResourceAttribute("left"), ResourceAttribute("right")
    for other in ("any", {"type": ["string", "boolean"]}):
        attributes = {"left": other, "right": {"enum": ["p", "q"]}}
        schema = RequestSchema(
            {
                "schema_version": DOCUMENT["schema_version"],
                "resources": {"pair": {"attributes": attributes}},
            }
        )
        never = Invariant("never", expect="deny")
        found = one(engine(grant(left.equals(right))), never, schema=schema).counterexample
        assert found is not None and found.resource is not None
        assert found.resource.attributes["left"] == found.resource.attributes["right"] == "p"


def test_an_action_that_only_another_attribute_lists() -> None:
    asked = ContextAttribute("asked")
    given = {"context": {"attributes": {"asked": {"enum": ["archive", "read"]}}}}
    schema = RequestSchema({"schema_version": DOCUMENT["schema_version"], **given})
    policies = engine(grant(AttributeRef(A, "name").equals(asked)))
    found = one(policies, Invariant("never", expect="deny"), schema=schema).counterexample
    assert found is not None and found.action == found.context["asked"]


def test_numbers_beyond_the_largest_float() -> None:
    largest = sys.float_info.max
    level = SubjectAttribute("level")
    policies = engine(grant(level.exists(), actions=["document.create"]))

    def proof(number: float, **options: Any) -> ProofResult:
        beyond = Invariant("beyond", expect="deny", when=level.greater_than(number))
        return one(policies, beyond, **options)

    for options in ({}, {"schema": None}):
        found = proof(largest, **options)
        assert found.status == VIOLATED and found.counterexample is not None
        assert found.counterexample.subject.attributes["level"] > largest  # type: ignore[operator]
        assert proof(math.inf, **options).vacuous
        next_to_it = AllOf(level.greater_than(largest), level.less_than(int(largest) + 1))
        assert one(policies, Invariant("x", expect="deny", when=next_to_it), **options).vacuous


def test_a_text_that_no_policy_names() -> None:
    """Also when the policies name what the prover would have taken for one."""

    names = [f"other-{index}" for index in range(50, 300)]
    known = AnyOf(SubjectAttribute("tenant").is_in(names), Not(SubjectAttribute("tenant").exists()))
    policies = engine(grant(ROLES.contains("editor"), actions=["document.create"]), deny(known))

    result = one(policies, Invariant("nobody", expect="deny"))

    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.subject.attributes["tenant"] not in names


@pytest.mark.parametrize("index", range(1, 13))
def test_a_name_in_use_is_not_taken_for_another(index: int) -> None:
    """Whatever number the prover's own names begin with."""

    name = f"other-{index}"
    everything = Invariant("everything", expect="allow")

    role = engine(RolePolicy({name}))
    someone = Invariant("a role", expect="allow", when=Not(ROLES.subset_of([])))
    assert one(role, someone, schema=None).status == VIOLATED

    action = engine(AttributePolicy(AttributeRef(S, "id").exists(), actions=[name]))
    assert one(action, everything, schema=None).status == VIOLATED

    # Neither value listed for the two: a third one, which only the owner can have.
    listed = {
        "schema_version": "access_gate.request_schema.v1",
        "context": {
            "attributes": {
                "one": {"enum": [name]},
                "two": {"enum": [f"other-{index + 1}"]},
                "owner": "string",
            }
        },
    }
    owner = ContextAttribute("owner")
    neither = [owner.not_equals(ContextAttribute(other)) for other in ("one", "two")]
    result = one(
        engine(grant(AllOf(*neither))),
        Invariant("neither", expect="deny", when=AllOf(*neither)),
        schema=RequestSchema(listed),
    )
    assert result.status == VIOLATED


def test_a_number_in_use_is_not_taken_for_another() -> None:
    size, low, high = (ContextAttribute(name) for name in ("size", "low", "high"))
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {
                "attributes": {"size": "integer", "low": {"enum": [1]}, "high": {"enum": [2]}}
            },
        }
    )
    known = engine(grant(size.is_not_in([1, 2, 4])))
    (result,) = prove(known, [Invariant("none", expect="deny")], schema=schema).results
    assert result.status == VIOLATED
    assert result.counterexample.context["size"] not in (1, 2, 4)  # type: ignore[union-attr]

    # Neither of the two values listed: a third one, which only the size can have.
    neither = AllOf(size.not_equals(low), size.not_equals(high))
    other = Invariant("neither", expect="deny", when=neither)
    assert one(engine(grant(neither)), other, schema=schema).status == VIOLATED


# -- the policy that enforces the schema ---------------------------------------------------------


def test_an_engine_that_enforces_its_schema_needs_no_assumption(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    policy = RequestSchemaPolicy(SCHEMA)
    policies = [
        grant(ROLES.contains("editor"), actions=["document.edit"]),
        deny(STATUS.equals("archived"), actions=["document.edit"]),
    ]
    frozen = Invariant(
        "an archived document is not edited",
        expect="deny",
        actions=["document.edit"],
        when=Not(STATUS.is_in(["draft", "published"])),
    )
    editors = Invariant(
        "an editor edits a draft",
        expect="allow",
        actions=["document.edit"],
        when=AllOf(ROLES.contains("editor"), STATUS.equals("draft")),
    )

    enforced = one(engine(policy, *policies), frozen, schema=None)
    assert enforced.proved and enforced.assumptions == ()
    allowed = one(engine(policy, *policies), editors, schema=None)
    assert allowed.proved and allowed.assumptions == (
        "Requests that do not conform to the request schema are left out: the engine denies them.",
    )
    # One that only logs denies nothing, so its schema is not taken for granted.
    logging_only = engine(RequestSchemaPolicy(SCHEMA, enforce=False), *policies)
    assert one(logging_only, frozen, schema=None).status == VIOLATED
    given = one(logging_only, frozen)
    assert (
        given.proved and "a RequestSchemaPolicy in the engine denies them" in given.assumptions[0]
    )
    # The engine denies by another schema than the one that is asked about.
    other = engine(RequestSchemaPolicy(RequestSchema({**DOCUMENT, "context": {}})), *policies)
    unclear = one(other, frozen)
    assert unclear.status == UNKNOWN
    assert unclear.limits == (
        "Policy 'request_schema' denies by a request schema that is not this one.",
    )
    # None of the requests that were tried is the application's: nothing is logged.
    assert caplog.records == [] and policy._logged == set()


def test_only_schemas_are_accepted() -> None:
    with pytest.raises(TypeError, match="schema must be a RequestSchema"):
        prove(engine(), [], schema=DOCUMENT)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="schema must be a RequestSchema"):
        compare_exactly(engine(), engine(), schema=DOCUMENT)  # type: ignore[arg-type]


# -- comparing two policy sets -------------------------------------------------------------------


def test_two_sets_that_differ_only_for_requests_there_are_not() -> None:
    before = engine(grant(STATUS.equals("published"), actions=["document.read"]))
    after = engine(
        grant(STATUS.is_not_in(["draft", "archived"]), actions=["document.read"]),
        grant(KIND.equals("folder"), "folders", actions=["document.read"]),
    )

    assert compare_exactly(before, after).relation == "wider"
    same = compare_exactly(before, after, schema=SCHEMA)

    assert same.relation == "equivalent" and same.exact
    assert [item.action for item in same.actions] == ["document.read", None]
    assert "are left out" in same.actions[0].assumptions[0]


def test_comparing_engines_that_enforce_a_schema() -> None:
    rule = grant(STATUS.equals("published"), actions=["document.read"])
    wider = grant(STATUS.is_not_in(["draft", "archived"]), actions=["document.read"])
    checked = RequestSchemaPolicy(SCHEMA)

    both = compare_exactly(engine(checked, rule), engine(wider, checked))
    assert both.relation == "equivalent" and both.exact
    assert all(item.assumptions == () for item in both.actions)

    # The policy is new: what does not conform is denied now.
    added = compare_exactly(engine(rule), engine(rule, checked))
    assert added.relation == "narrower" and not added.exact
    lost = added.narrowed[0].newly_denied
    assert lost is not None and SCHEMA.violations(lost)
    # A request that conforms shows what else changed.
    also = grant(STATUS.equals("draft"), "drafts", actions=["document.read"])
    more = compare_exactly(engine(rule), engine(rule, also, checked))
    assert more.relation == "incomparable"
    gained = more.widened[0].newly_allowed
    assert gained is not None and SCHEMA.violations(gained) == ()


def test_a_schema_that_one_engine_enforces_is_not_taken_for_both() -> None:
    drafts = grant(STATUS.equals("draft"), "drafts", actions=["document.read"])
    # Not a document there can be, so only an engine without the schema allows it.
    gone = grant(STATUS.equals("gone"), "gone", actions=["document.read"])
    checked, unchecked = engine(RequestSchemaPolicy(SCHEMA), drafts, gone), engine(drafts, gone)

    for before, after, relation in (
        (checked, unchecked, "wider"),
        (unchecked, checked, "narrower"),
    ):
        found = compare_exactly(before, after)
        assert found.relation == relation
        assert not any(
            "request schema" in text for item in found.actions for text in item.assumptions
        )


def test_the_limit_is_for_all_the_resource_kinds_of_an_action_together() -> None:
    named = grant(KIND.is_in(["document", "invoice"]))
    limited = compare_exactly(engine(named), engine(named), schema=SCHEMA, max_requests=2)

    assert [item.requests_checked for item in limited.actions] == [2] * len(limited.actions)
    assert not any(item.exact for item in limited.actions)
    whole = compare_exactly(engine(named), engine(named), schema=SCHEMA, max_requests=3)
    assert [item.requests_checked for item in whole.actions] == [3] * len(whole.actions)
    assert whole.exact

    # No resource, a document and an invoice: the last of the three is the one.
    last = Invariant("invoices", expect="deny", when=KIND.equals("invoice"))
    rest = [grant(KIND.equals("invoice")), deny(KIND.equals("document"))]
    assert one(engine(*rest), last, max_requests=3).status == VIOLATED
    assert one(engine(*rest), last, max_requests=2).status == UNKNOWN


def test_actions_that_look_the_same_are_compared_once() -> None:
    before, after = (
        engine(AuthenticatedPolicy()),
        engine(AuthenticatedPolicy(), deny(KIND.exists())),
    )

    result = compare_exactly(before, after, schema=SCHEMA)

    (every,) = result.actions
    assert every.action is None and every.relation == "narrower" and every.exact
    # A document, no resource and an invoice, each for a subject that is signed in or not.
    assert every.requests_checked == 6


# -- brute force ---------------------------------------------------------------------------------

PATHS = [
    (S, "attributes.a"), (S, "attributes.b"), (S, "attributes.a.b"), (S, "id"),
    (S, "authenticated"), (R, "attributes.a"), (R, "attributes.b"), (R, "attributes.c"),
    (R, "attributes.b.a"), (R, "attributes.b.c"), (R, "kind"), (R, "id"), (A, "name"),
    (A, "attributes.a"), (A, "attributes.previous.a"), (A, "attributes.previous.b"),
    (C, "a"), (C, "b"), (C, "c.a"), (C, "c.b"),
]  # fmt: skip
REFS = [AttributeRef(source, path) for source, path in PATHS]
CONSTANTS = ["x", "y", "", "doc", "inv", "read", 0, 1, 2, 2.5, 3, True, False, None, math.inf]


def comparison(rng: random.Random, refs: list[AttributeRef]) -> Comparison:
    ref = rng.choice([*refs, ROLES])
    if ref is ROLES:
        operator = rng.choice(["contains", "not_contains", "intersects", "subset_of", "eq"])
        value: object = rng.choice(drawn.ROLES)
        if not operator.endswith("contains"):
            value = rng.sample(drawn.ROLES, rng.randint(0, 2))
        return Comparison(ref, operator, Literal(value))
    roll = rng.random()
    if roll < 0.15:
        return Comparison(ref, rng.choice(["exists", "not_exists"]), None)
    if roll < 0.45:
        return Comparison(ref, rng.choice(["eq", "neq"]), Literal(rng.choice(CONSTANTS)))
    if roll < 0.6:
        values = rng.sample(CONSTANTS, rng.randint(0, 3))
        return Comparison(ref, rng.choice(["in", "not_in"]), Literal(values))
    if roll < 0.75:
        return Comparison(
            ref, rng.choice(["gt", "gte", "lt", "lte"]), Literal(rng.choice([0, 1, 2, 2.5, "x"]))
        )
    if ref.path == "name":
        return ref.equals(rng.choice(drawn.ACTIONS))
    others = [item for item in refs if item.path != "name"] or [ref]
    return Comparison(ref, rng.choice(["eq", "neq"]), rng.choice(others))


def condition(rng: random.Random, refs: list[AttributeRef], depth: int = 0) -> Condition:
    roll = rng.random()
    if depth >= 2 or roll < 0.55:
        return comparison(rng, refs)
    if roll < 0.68:
        return Not(condition(rng, refs, depth + 1))
    group = AllOf if roll < 0.86 else AnyOf
    return group(*(condition(rng, refs, depth + 1) for _ in range(rng.randint(1, 3))))


def policy(rng: random.Random, refs: list[AttributeRef], index: int) -> object:
    actions = None if rng.random() < 0.4 else rng.sample(drawn.ACTIONS, rng.randint(1, 2))
    roll = rng.random()
    if roll < 0.12:
        return RolePolicy(
            rng.sample(drawn.ROLES, rng.randint(1, 2)),
            actions=actions,
            on_miss=rng.choice(list(MissEffect)),
            name=f"p{index}",
        )
    if roll < 0.18:
        return AuthenticatedPolicy(actions=actions, name=f"p{index}")
    return AttributePolicy(
        condition(rng, refs),
        actions=actions,
        match_effect=rng.choice(list(Effect)),
        on_no_match=rng.choice([None, *MissEffect]),
        on_indeterminate=rng.choice(list(MissEffect)),
        name=f"p{index}",
    )


def invariant(rng: random.Random, refs: list[AttributeRef]) -> Invariant:
    return Invariant(
        "random",
        expect=rng.choice(list(Effect)),
        actions=None if rng.random() < 0.4 else rng.sample(drawn.ACTIONS, rng.randint(1, 2)),
        when=None if rng.random() < 0.2 else condition(rng, refs),
    )


def applies(rule: Invariant, request: AuthorizationRequest) -> bool:
    if rule.actions is not None and request.action not in rule.actions:
        return False
    return rule.when is None or rule.when.evaluate(request, OPERATORS).state is ConditionState.MATCH


@pytest.mark.parametrize("seed", range(8))
def test_what_is_proved_holds_for_conforming_requests_drawn_at_random(seed: int) -> None:
    rng = random.Random(seed)
    statuses: dict[str, int] = {}
    for _ in range(60):
        document = drawn.document(rng)
        schema = RequestSchema(document)
        refs = rng.sample(REFS, rng.randint(2, 4))
        policies = engine(*(policy(rng, refs, index) for index in range(rng.randint(1, 3))))
        rule = invariant(rng, refs)

        result = one(policies, rule, schema=schema, max_requests=20_000)

        statuses[result.status] = statuses.get(result.status, 0) + 1
        if result.status == VIOLATED:
            request = result.counterexample
            assert request is not None and applies(rule, request)
            assert drawn.request_conforms(document, request), (document, request)
            assert policies.decide(request).effect is not rule.expect
        elif result.status == PROVED:
            enforcing = engine(*policies.policies, RequestSchemaPolicy(schema))
            for _ in range(150):
                request = drawn.request(rng, document)
                if applies(rule, request):
                    assert not result.vacuous, (document, rule.to_dict(), request)
                    assert policies.decide(request).effect is rule.expect, (
                        document,
                        rule.to_dict(),
                        request,
                    )
                if rule.expect is Effect.DENY:
                    # With the policy in the engine, for every other request too.
                    odd = drawn.request(rng, {})
                    assert not applies(rule, odd) or not enforcing.decide(odd).allowed
        else:
            assert result.limits
    assert statuses[PROVED] > 5 and statuses[VIOLATED] > 10


def texts(value: object) -> set[str]:
    """Every text in a document, at any depth."""

    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return {text for item in value for text in texts(item)}
    return {value} if isinstance(value, str) else set()


@pytest.mark.parametrize("seed", range(6))
def test_the_answer_is_exact_for_a_schema_whose_requests_can_all_be_listed(seed: int) -> None:
    """Proved if, and only if, none of all the requests there are breaks the invariant."""

    rng = random.Random(1000 + seed)
    settled = 0
    for _ in range(80):
        document = drawn.document(rng, finite=True)
        # One attribute inside another is not analysed, and here there is none.
        inside = ("attributes.a.b", "attributes.b.a", "attributes.b.c", "c.a", "c.b")
        refs = rng.sample([ref for ref in REFS if ref.path not in inside], rng.randint(2, 4))
        policies = engine(*(policy(rng, refs, index) for index in range(rng.randint(1, 3))))
        rule = invariant(rng, refs)
        identifiers = ["someone"]
        if any(ref.path == "id" for ref in refs):
            # Those that a comparison can tell apart, and two that none names.
            named = texts(rule.to_dict()) | texts(document)
            for item in policies.policies:
                named |= texts(item.to_dict()) if isinstance(item, AttributePolicy) else set()
            values = {value for value in (*CONSTANTS, *drawn.ENUM_VALUES) if value}
            identifiers = ["", "someone", "another", *sorted(named & values)]
        actions = [name for name in document["actions"] if name in (rule.actions or drawn.ACTIONS)]
        listed = [drawn.every_request(document, name, identifiers, 4_000) for name in actions]
        if None in listed:
            continue
        result = one(policies, rule, schema=RequestSchema(document), max_requests=50_000)
        if result.status == UNKNOWN:
            continue

        covered = [item for items in listed for item in items or () if applies(rule, item)]
        broken = any(policies.decide(item).effect is not rule.expect for item in covered)

        settled += 1
        assert result.status == (VIOLATED if broken else PROVED), (document, rule.to_dict())
        assert result.vacuous == (not covered)
    assert settled > 25


@pytest.mark.parametrize("seed", range(4))
def test_an_exact_comparison_holds_for_conforming_requests_drawn_at_random(seed: int) -> None:
    rng = random.Random(2000 + seed)
    exact = 0
    for _ in range(40):
        document = drawn.document(rng)
        schema = RequestSchema(document)
        refs = rng.sample(REFS, rng.randint(2, 3))
        shared = [policy(rng, refs, index) for index in range(rng.randint(1, 2))]
        before = engine(*shared)
        after = engine(*shared[: rng.randint(0, 2)], policy(rng, refs, 9))

        result = compare_exactly(before, after, schema=schema, max_requests=5_000)

        for item in result.actions:
            for request, now in ((item.newly_allowed, True), (item.newly_denied, False)):
                if request is not None:
                    assert drawn.request_conforms(document, request)
                    assert after.decide(request).allowed is now
                    assert before.decide(request).allowed is not now
        by_action = {item.action: item for item in result.actions}
        for _ in range(150):
            request = drawn.request(rng, document)
            item = by_action.get(request.action) or by_action.get(None)
            assert item is not None, (document, request)
            was, now = before.decide(request).allowed, after.decide(request).allowed
            if item.exact and item.relation != "incomparable":
                exact += 1
                if now and not was:
                    assert item.relation == "wider", (document, request)
                if was and not now:
                    assert item.relation == "narrower", (document, request)
    assert exact > 500


def test_the_requests_drawn_here_conform_and_the_schema_agrees() -> None:
    """The second implementation, the generator and the schema itself are one opinion."""

    rng = random.Random(7)
    changed = 0
    for _ in range(400):
        document = drawn.document(rng, finite=rng.random() < 0.2)
        schema = RequestSchema(document)
        for _ in range(5):
            request = drawn.request(rng, document)
            assert drawn.request_conforms(document, request), (document, request)
            assert schema.violations(request) == (), (document, request)
            other = drawn.request(rng, rng.choice([{}, drawn.document(rng)]))
            mixed = AuthorizationRequest(
                rng.choice([request.subject, other.subject, Subject("x", roles=["ghost"])]),
                rng.choice([request.action, other.action]),
                rng.choice([request.resource, other.resource]),
                rng.choice([request.context, other.context]),
                rng.choice([request.action_attributes, other.action_attributes]),
            )
            agreed = drawn.request_conforms(document, mixed)
            assert (schema.violations(mixed) == ()) is agreed, (document, mixed)
            changed += not agreed
    assert changed > 500

"""Static checks of a policy set against a request schema."""

from __future__ import annotations

import itertools
import json
import random
from collections.abc import Collection
from typing import Any

import pytest
import request_schemas as drawn
from test_proofs_schema import DOCUMENT as SHOP
from test_proofs_schema import REFS, comparison, policy

from access_gate import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthorizationEngine,
    AuthorizationRequest,
    Comparison,
    ContextAttribute,
    Effect,
    FunctionPolicy,
    Literal,
    MissEffect,
    Not,
    OperatorRegistry,
    OwnerPolicy,
    PolicyFinding,
    RequestSchema,
    RequestSchemaPolicy,
    ResourceAttribute,
    RoleHierarchy,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
    lint_policies,
)
from access_gate.abac import MISSING, ConditionState, _equal
from access_gate.analysis import LINT_CODES, _Analysis
from access_gate.request_schema import MAX_SCHEMA_ENTRIES

S, R, A, C = (
    SubjectAttribute,
    ResourceAttribute,
    lambda path: AttributeRef(AttributeSource.ACTION, f"attributes.{path}"),
    ContextAttribute,
)
ROLES = AttributeRef(AttributeSource.SUBJECT, "roles")
SUBJECT = AttributeRef(AttributeSource.SUBJECT, "id")
AUTHENTICATED = AttributeRef(AttributeSource.SUBJECT, "authenticated")
KIND = AttributeRef(AttributeSource.RESOURCE, "kind")
ACTION = AttributeRef(AttributeSource.ACTION, "name")

DOCUMENT: dict[str, Any] = {
    "schema_version": "access_gate.request_schema.v1",
    "subject": {
        "roles": ["editor", "admin"],
        "attributes": {
            "tenant_id": "string",
            "level": {"type": "integer", "optional": True},
            "department": {"enum": ["engineering", "legal"]},
            "teams": {"type": "array", "items": "string"},
        },
    },
    "resources": {
        "document": {
            "attributes": {
                "owner_id": "string",
                "author_pk": "integer",
                "legal_hold": {"type": "boolean", "optional": True},
                "status": {"enum": ["draft", "published", "archived"]},
                "tags": {"type": "array", "items": {"enum": ["public", "secret"]}},
                "tenant": "uuid",
                "price": "decimal",
                "expires_at": "datetime",
                "region": {"enum": ["eu", "us"]},
                "note": {"type": ["string", "null"]},
                "folder": {
                    "type": "object",
                    "attributes": {"path": "string", "depth": "integer"},
                },
            }
        },
        "invoice": {
            "attributes": {"amount": "number", "status": {"enum": ["open", "paid"]}},
        },
    },
    "actions": {
        "document.read": {"resource": "document", "attributes": {}},
        "document.create": {"resource": None},
        "document.delete": {"resource": "document", "attributes": {"reason": "string"}},
        "invoice.pay": {"resource": "invoice"},
    },
    "context": {
        "attributes": {
            "mfa": "boolean",
            "device": {"type": "object", "attributes": {"trusted": "boolean"}},
        }
    },
}
SCHEMA = RequestSchema(DOCUMENT)
READ = ("document.read",)
NOTHING_ELSE = ("condition-never-matches", "always-denies", "action-never-allowed")


def deny(condition: Any, actions: Any = READ, name: str = "rule", **options: Any) -> Any:
    options.setdefault("on_indeterminate", MissEffect.ABSTAIN)
    return AttributePolicy(
        condition, actions=actions, name=name, match_effect=Effect.DENY, **options
    )


def grant(condition: Any, actions: Any = READ, name: str = "grant", **options: Any) -> Any:
    return AttributePolicy(
        condition, actions=actions, name=name, on_no_match=MissEffect.ABSTAIN, **options
    )


def found(*policies: Any, schema: RequestSchema | None = SCHEMA) -> list[PolicyFinding]:
    """What the schema shows, without what follows from it for the whole policy."""

    return [
        finding
        for finding in lint_policies(policies, schema=schema)
        if finding.code not in (*NOTHING_ELSE, "deny-rule-skips-unknown", "grant-by-exclusion")
    ]


def test_that_an_attribute_is_required_makes_no_guard_superfluous() -> None:
    # A policy can be there for the request that does not conform.
    def codes(condition: Any, schema: RequestSchema | None) -> list[str]:
        return [finding.code for finding in lint_policies([deny(condition)], schema=schema)]

    for condition in (
        R("status").equals("archived"),
        R("folder.path").equals("/"),
        C("mfa").equals(False),
        S("department").not_equals("legal"),
        R("status").does_not_exist(),
        Not(R("owner_id").exists()),
    ):
        assert codes(condition, SCHEMA) == codes(condition, None)
    assert "deny-rule-skips-unknown" in codes(R("status").equals("archived"), SCHEMA)


def test_a_rule_against_all_values_but_one_that_there_is_not_denies_everything() -> None:
    # Meant to deny every region but one, which the schema does not list.
    policy = deny(R("region").not_equals("asia"), on_indeterminate=MissEffect.DENY)

    messages = {item.code: item.message for item in lint_policies([policy], schema=SCHEMA)}
    assert messages["always-denies"] == (
        "The condition matches or cannot be evaluated, and both deny, "
        "so the policy denies every request for 'document.read'."
    )
    assert "always-denies" not in {item.code for item in lint_policies([policy])}


def test_two_attributes_that_have_only_null_in_common_are_never_equal() -> None:
    nullable = {"type": ["string", "null"]}
    other = {"type": ["integer", "null"]}
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "subject": {
                "attributes": {"team": nullable, "teams": {"type": "array", "items": nullable}}
            },
            "context": {"attributes": {"team": other, "teams": {"type": "array", "items": other}}},
        }
    )
    one, many = (S("team"), C("team")), (S("teams"), C("teams"))
    unknown = AuthorizationRequest(
        Subject("u", attributes={"team": None, "teams": [None]}),
        "document.read",
        context={"team": None, "teams": [None]},
    )
    for condition in (
        one[0].equals(one[1]),
        many[0].contains(one[1]),
        one[0].is_in(many[1]),
        many[0].intersects(many[1]),
    ):
        # Two nulls are two facts that are not known, not one that is shared.
        assert condition.evaluate(unknown, OperatorRegistry()).state.value == "indeterminate"
        finding, whole = lint_policies([grant(condition)], schema=schema)
        assert (finding.code, whole.code) == ("type-mismatch", "condition-never-matches")
        assert finding.message.endswith("so they are never equal.")


# --- names ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        (
            R("legl_hold").exists(),
            "The request schema declares no resource.attributes.legl_hold. "
            "Did you mean resource.attributes.legal_hold?",
        ),
        (
            R("Status").equals("draft"),
            "The request schema declares no resource.attributes.Status. "
            "Did you mean resource.attributes.status?",
        ),
        (
            C("device.trustd").equals(False),
            "The request schema declares no context.device.trustd. "
            "Did you mean context.device.trusted?",
        ),
        (
            R("folder.pth").equals("/"),
            "The request schema declares no resource.attributes.folder.pth. "
            "Did you mean resource.attributes.folder.path?",
        ),
        # Right name, wrong part of the request.
        (
            C("level").greater_than(3),
            "The request schema declares no context.level. Did you mean subject.attributes.level?",
        ),
        (
            C("reason").equals("x"),
            "The request schema declares no context.reason. Did you mean action.attributes.reason?",
        ),
        (
            S("reason").equals("x"),
            "The request schema declares no subject.attributes.reason. "
            "Did you mean action.attributes.reason?",
        ),
        (
            S("mfa").equals(True),
            "The request schema declares no subject.attributes.mfa. Did you mean context.mfa?",
        ),
        (
            C("trusted").equals(True),
            "The request schema declares no context.trusted. Did you mean context.device.trusted?",
        ),
        (
            S("legal_hold").equals(True),
            "The request schema declares no subject.attributes.legal_hold. "
            "Did you mean resource.attributes.legal_hold?",
        ),
        # The first name that is wrong is the one to correct.
        (
            R("foldr.path").equals("/"),
            "The request schema declares no resource.attributes.foldr.path. "
            "Did you mean resource.attributes.folder?",
        ),
        (
            R("amount").greater_than(3),
            "The request schema declares resource.attributes.amount for resources of the kind "
            "'invoice' only.",
        ),
        (
            A("reason").equals("x"),
            "The request schema declares action.attributes.reason for requests for "
            "'document.delete' only.",
        ),
        # Not an attribute, but a part of the request of its own.
        (
            S("roles").contains("admin"),
            "The request schema declares no subject.attributes.roles. Did you mean subject.roles?",
        ),
        (
            R("id").equals("x"),
            "The request schema declares no resource.attributes.id. Did you mean resource.id?",
        ),
        (S("name").equals("x"), "The request schema declares no subject.attributes.name."),
        # Text has nothing below it.
        (
            R("owner_id.name").equals("x"),
            "The request schema declares no resource.attributes.owner_id.name.",
        ),
    ],
)
def test_an_attribute_that_no_request_has(condition: Comparison, message: str) -> None:
    (finding,) = found(deny(condition))

    assert (finding.code, finding.path) == ("undeclared-attribute", "condition.left")
    assert finding.message == message and finding.severity == "warning"
    assert "condition-never-matches" in [
        item.code for item in lint_policies([deny(condition)], schema=SCHEMA)
    ]


def test_a_deny_rule_with_a_misspelled_attribute_has_no_effect_and_is_said_to() -> None:
    hold = deny(R("legl_hold").equals(True), name="legal hold")

    assert [(item.code, item.policy) for item in lint_policies([hold], schema=SCHEMA)] == [
        ("undeclared-attribute", "legal hold"),
        ("condition-never-matches", "legal hold"),
        ("action-never-allowed", "legal hold"),
    ]
    assert lint_policies([hold], schema=SCHEMA)[1].message.endswith("the policy has no effect.")
    # Without the schema there is nothing to see.
    assert "undeclared-attribute" not in [item.code for item in lint_policies([hold])]


def test_requests_without_a_resource() -> None:
    (finding,) = found(deny(R("owner_id").equals(SUBJECT), actions=["document.create"]))

    assert finding.code == "undeclared-attribute"
    assert finding.message == (
        "The request schema has no resource in these requests, so there is no "
        "resource.attributes.owner_id."
    )


def test_an_attribute_counts_for_the_actions_of_the_policy() -> None:
    amount = R("amount").greater_than(3)

    assert found(deny(amount, actions=["invoice.pay"])) == []
    assert found(deny(amount, actions=["invoice.pay", "document.read"])) == []
    assert found(deny(amount, actions=None)) == []
    assert found(deny(R("status").equals("paid"), actions=None)) == []
    assert [item.code for item in found(deny(R("status").equals("paid")))] == ["undeclared-value"]


def test_every_place_a_name_can_stand() -> None:
    wrong = R("statu")
    policies = [
        deny(AllOf(R("status").exists(), Not(AnyOf(wrong.equals(1), C("mfa").equals(True))))),
        deny(Comparison(R("owner_id"), "eq", wrong)),
        deny(Comparison(Literal("x"), "eq", wrong)),
        deny(wrong.does_not_exist()),
    ]

    assert [found(item)[0].path for item in policies] == [
        "condition.conditions[1].condition.conditions[0].left",
        "condition.right",
        "condition.right",
        "condition.left",
    ]
    (always,) = [
        item
        for item in lint_policies([policies[3]], schema=SCHEMA)
        if item.code == "condition-always-matches"
    ]
    assert "matches every request" in always.message


def test_a_name_beside_a_custom_operator_is_checked_and_the_rest_is_not() -> None:
    operators = OperatorRegistry({"like": lambda left, right: True})
    wrong = deny(Comparison(R("statu"), "like", Literal(5)), operators=operators)
    fine = deny(Comparison(R("status"), "like", Literal(5)), operators=operators)

    assert [item.code for item in found(wrong)] == ["undeclared-attribute"]
    assert found(fine) == []
    assert _Analysis(wrong, itertools.count(), SCHEMA._scope(None)).states == {"indeterminate"}


@pytest.mark.parametrize(
    ("policies", "messages"),
    [
        (
            [deny(R("status").exists(), actions=["document.raed", "document.read"])],
            [
                "The request schema declares no action 'document.raed'. "
                "Did you mean 'document.read'?"
            ],
        ),
        (
            [RolePolicy({"admin"}, actions={"zzz"})],
            ["The request schema declares no action 'zzz'."],
        ),
        (
            [FunctionPolicy("code", lambda request: None, actions={"document.pay"})],
            # The kind is not enough: the closest name wins.
            ["The request schema declares no action 'document.pay'. Did you mean 'document.read'?"],
        ),
    ],
)
def test_an_action_there_is_not(policies: list[Any], messages: list[str]) -> None:
    findings = [item for item in found(*policies) if item.code == "undeclared-action"]

    assert [item.message for item in findings] == messages
    assert findings[0].policy == policies[0].name and findings[0].path is None


# --- values ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("condition", "path", "message"),
    [
        (
            R("status").equals("archved"),
            "condition.right",
            "The request schema does not list this value for resource.attributes.status. "
            "Did you mean 'archived'?",
        ),
        (
            Comparison(Literal("Archived"), "eq", R("status")),
            "condition.left",
            "The request schema does not list this value for resource.attributes.status. "
            "Did you mean 'archived'?",
        ),
        (
            R("region").not_equals("zz"),
            "condition.right",
            "The request schema does not list this value for resource.attributes.region. "
            "It lists 'eu', 'us'.",
        ),
        (
            ROLES.contains("admn"),
            "condition.right",
            "The request schema declares no such role. Did you mean 'admin'?",
        ),
        (
            Comparison(Literal("viewer"), "in", ROLES),
            "condition.left",
            "The request schema declares no such role. It lists 'admin', 'editor'.",
        ),
        (
            ROLES.intersects(["editor", "admn"]),
            "condition.right.value[1]",
            "The request schema declares no such role. Did you mean 'admin'?",
        ),
        (
            R("tags").contains("secrt"),
            "condition.right",
            "The request schema does not list this value for an item of "
            "resource.attributes.tags. Did you mean 'secret'?",
        ),
        (
            # Of a whole list, the item because of which it is never equal.
            R("tags").equals(["public", "secrt"]),
            "condition.right.value[1]",
            "The request schema does not list this value for an item of "
            "resource.attributes.tags. Did you mean 'secret'?",
        ),
        (
            ROLES.equals(frozenset({"admin", "editr"})),
            "condition.right",
            "The request schema declares no such role. Did you mean 'editor'?",
        ),
        (
            KIND.equals("documnt"),
            "condition.right",
            "The request schema declares no such resource kind. Did you mean 'document'?",
        ),
        (
            KIND.equals("invoice"),
            "condition.right",
            "By the request schema, no request the policy is asked about has a resource of "
            "this kind: they have 'document'.",
        ),
        (
            ACTION.equals("document.delete"),
            "condition.right",
            "The policy is for 'document.read', and never for this action.",
        ),
        (
            ACTION.equals("document.raed"),
            "condition.right",
            "The request schema declares no such action. Did you mean 'document.read'?",
        ),
        (
            R("folder").contains("pth"),
            "condition.right",
            "The request schema does not list this value for an item of "
            "resource.attributes.folder. Did you mean 'path'?",
        ),
    ],
)
def test_a_value_that_is_not_listed(condition: Comparison, path: str, message: str) -> None:
    (finding,) = found(deny(condition))

    assert (finding.code, finding.path, finding.message) == ("undeclared-value", path, message)


@pytest.mark.parametrize(("count", "shown"), [(8, True), (9, False)])
def test_a_short_list_of_values_is_shown(count: int, shown: bool) -> None:
    sizes = {**DOCUMENT, "context": {"attributes": {"size": {"enum": list(range(count))}}}}
    (finding,) = found(deny(C("size").equals(100)), schema=RequestSchema(sizes))

    listed = f" It lists {', '.join(map(str, range(count)))}." if shown else ""
    assert finding.message == (
        f"The request schema does not list this value for context.size.{listed}"
    )


def test_there_can_be_no_roles_at_all() -> None:
    schema = RequestSchema({**DOCUMENT, "subject": {"roles": []}})
    (finding,) = found(deny(ROLES.contains("admin")), schema=schema)

    assert finding.message == "The request schema declares no such role."


def test_each_value_of_a_list_is_checked() -> None:
    some = found(deny(R("status").is_in(["draft", "archved", "gone"])))
    all_shown = found(deny(R("status").is_in([f"v{index}" for index in range(5)])))
    many = found(deny(R("status").is_in([f"v{index}" for index in range(9)])))
    unordered = found(deny(R("status").is_in({"draft", "archved"})))

    assert [item.path for item in some] == ["condition.right.value[1]", "condition.right.value[2]"]
    assert [item.path for item in many] == [
        *(f"condition.right.value[{index}]" for index in range(5)),
        "condition.right",
    ]
    assert many[-1].message == (
        "The request schema does not list 4 more values of this list for "
        "resource.attributes.status."
    )
    assert [item.path for item in all_shown] == [item.path for item in many[:-1]]
    assert [item.path for item in unordered] == ["condition.right"]


def states(condition: Any, actions: Any = READ) -> set[str]:
    return set(
        _Analysis(
            deny(condition, actions),
            itertools.count(),
            SCHEMA._scope(None if actions is None else frozenset(actions)),
        ).states
    )


def test_what_follows_for_the_comparison() -> None:
    never, always, either = (
        {"no_match", "indeterminate"},
        {"match", "indeterminate"},
        {"match", "no_match", "indeterminate"},
    )
    status, tags = R("status"), R("tags")

    assert states(status.equals("gone")) == never and states(status.not_equals("gone")) == always
    assert states(status.is_in(["gone"])) == never and states(status.is_not_in(["gone"])) == always
    assert states(status.is_in(["gone", "draft"])) == either
    assert states(status.is_in([])) == never and states(status.is_not_in([])) == always
    assert states(tags.contains("gone")) == never and states(tags.does_not_contain("x")) == always
    assert states(tags.intersects(["gone"])) == never == states(tags.intersects([]))
    assert states(tags.intersects(["gone", "public"])) == either
    assert states(tags.superset_of(["gone", "public"])) == never
    assert states(tags.superset_of([])) == either  # Always, if it is there at all.
    assert states(tags.subset_of(["gone"])) == either  # An empty list is.
    assert states(Comparison(Literal(["gone"]), "subset_of", tags)) == never
    assert states(Comparison(Literal(["gone"]), "superset_of", tags)) == either
    assert states(R("price").greater_than(5)) == {"indeterminate"}
    assert states(R("owner_id").contains("x")) == {"indeterminate"}
    assert states(R("statu").equals("x")) == {"indeterminate"}
    assert states(R("statu").exists()) == {"no_match"}
    assert states(R("status").exists()) == {"match", "no_match"}


def test_an_empty_list_is_reported_with_and_without_a_schema() -> None:
    for schema in (SCHEMA, None):
        cases = {
            R("status").is_in([]): "never matches when resource.attributes.status is present.",
            R("status").is_not_in([]): "always matches when resource.attributes.status is present.",
            R("tags").intersects([]): "never matches.",
        }
        for condition, end in cases.items():
            (finding,) = found(deny(condition), schema=schema)
            assert finding.code == "constant-comparison" and finding.path == "condition"
            assert finding.message == f"The list is empty, so this comparison {end}"
        assert found(deny(R("tags").superset_of([])), schema=schema) == []


# --- types ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("condition", "path", "message"),
    [
        (
            R("author_pk").equals(SUBJECT),
            "condition",
            "resource.attributes.author_pk is an integer and subject.id is text, so they are "
            "never equal.",
        ),
        (
            R("author_pk").equals("5"),
            "condition.right",
            "resource.attributes.author_pk is an integer, which never equals text.",
        ),
        (
            S("level").is_in(["1", "2", "3"]),
            "condition.right",
            "subject.attributes.level is an integer, which never equals text.",
        ),
        (
            S("level").is_in([1, 2, "3"]),
            "condition.right.value[2]",
            "subject.attributes.level is an integer, which never equals text.",
        ),
        (
            ROLES.equals("admin"),
            "condition.right",
            "subject.roles is a set, which never equals text. "
            "Use contains, intersects, subset_of or superset_of.",
        ),
        (
            ROLES.is_in(["admin", "editor"]),
            "condition.right",
            "subject.roles is a set, which never equals text. "
            "Use contains, intersects, subset_of or superset_of.",
        ),
        (
            ROLES.equals(["admin"]),
            "condition.right",
            "subject.roles is a set, which never equals a list. "
            "Use contains, intersects, subset_of or superset_of.",
        ),
        (
            ROLES.contains(5),
            "condition.right",
            "An item of subject.roles is text, which never equals an integer.",
        ),
        (
            R("tags").equals("secret"),
            "condition.right",
            "resource.attributes.tags is a list, which never equals text. Use contains.",
        ),
        (
            R("tags").is_in(["secret"]),
            "condition.right.value[0]",
            "resource.attributes.tags is a list, which never equals text. Use intersects.",
        ),
        (
            R("tags").equals(["public", 5]),
            "condition.right.value[1]",
            "An item of resource.attributes.tags is text, which never equals an integer.",
        ),
        (
            R("tags").equals(["public", ["secret"]]),
            "condition.right.value[1]",
            "An item of resource.attributes.tags is text, which never equals a list.",
        ),
        (
            R("tags").is_in([["public"], ["public", 5]]),
            "condition.right.value[1]",
            "resource.attributes.tags never equals this list: no request has one with these items.",
        ),
        (
            R("tenant").equals("0190-…"),
            "condition.right",
            "resource.attributes.tenant is a UUID object, which never equals text. No policy "
            "document can hold one: pass it as text or as a number.",
        ),
        (
            R("tenant").equals(S("tenant_id")),
            "condition",
            "resource.attributes.tenant is a UUID object and subject.attributes.tenant_id is "
            "text, so they are never equal.",
        ),
        (
            R("price").greater_than(5),
            "condition.left",
            "The operator 'gt' compares numbers, and resource.attributes.price is a Decimal "
            "object. Pass an integer, in the smallest unit for example.",
        ),
        (
            Comparison(Literal(5), "lt", R("expires_at")),
            "condition.right",
            "The operator 'lt' compares numbers, and resource.attributes.expires_at is a "
            "datetime object. Pass seconds since the epoch, for example.",
        ),
        (
            C("mfa").greater_than(0),
            "condition.left",
            "The operator 'gt' compares numbers, and context.mfa is a boolean.",
        ),
        (
            C("mfa").equals("true"),
            "condition.right",
            "context.mfa is a boolean, which never equals text.",
        ),
        (
            C("mfa").equals(1),
            "condition.right",
            "context.mfa is a boolean, which never equals an integer.",
        ),
        (
            AUTHENTICATED.equals("true"),
            "condition.right",
            "subject.authenticated is a boolean, which never equals text.",
        ),
        (
            R("owner_id").contains("x"),
            "condition.left",
            "The operator 'contains' needs a list, and resource.attributes.owner_id is text.",
        ),
        (
            SUBJECT.is_in(R("owner_id")),
            "condition.right",
            "The operator 'in' needs a list, and resource.attributes.owner_id is text.",
        ),
        (
            R("author_pk").is_in(S("teams")),
            "condition",
            "resource.attributes.author_pk is an integer and an item of "
            "subject.attributes.teams is text, so they are never equal.",
        ),
        (
            S("teams").contains(R("author_pk")),
            "condition",
            "resource.attributes.author_pk is an integer and an item of "
            "subject.attributes.teams is text, so they are never equal.",
        ),
        (
            R("region").equals(S("department")),
            "condition",
            "The request schema lists no value for resource.attributes.region that it also "
            "lists for subject.attributes.department, so they are never equal.",
        ),
        (
            R("region").equals(R("author_pk")),
            "condition",
            "resource.attributes.region is text and resource.attributes.author_pk is an "
            "integer, so they are never equal.",
        ),
        (
            R("note").equals(5),
            "condition.right",
            "resource.attributes.note is text or null, which never equals an integer.",
        ),
        (
            R("owner_id").equals(b"x"),
            "condition.right",
            "resource.attributes.owner_id is text, which never equals a value of the type bytes.",
        ),
    ],
)
def test_a_comparison_that_the_types_rule_out(
    condition: Comparison, path: str, message: str
) -> None:
    (finding,) = found(deny(condition))

    assert (finding.code, finding.path, finding.message) == ("type-mismatch", path, message)


def test_the_item_is_named_wherever_it_is_in_a_literal_list() -> None:
    lists = {"type": "array", "items": {"type": "array", "items": "string"}}
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "resources": {
                "a": {"attributes": {"x": {"type": "array", "items": "string"}, "pairs": lists}},
                "b": {"attributes": {"x": {"type": "array", "items": "integer"}, "pairs": lists}},
            },
        }
    )

    def reported(condition: Any) -> tuple[str | None, str]:
        (finding,) = found(deny(condition, None), schema=schema)
        assert finding.code == "type-mismatch"
        return finding.path, finding.message

    text = "An item of resource.attributes.pairs is text, which never equals an integer."
    pairs = R("pairs")
    assert reported(pairs.equals([["a"], ["b", 2]])) == ("condition.right.value[1][1]", text)
    assert reported(pairs.contains(["b", 2])) == ("condition.right.value[1]", text)
    assert reported(pairs.equals([["a"], frozenset({2})])) == ("condition.right.value[1]", text)
    assert reported(pairs.equals(frozenset({("b", 2)}))) == ("condition.right", text)
    # Each kind has some of these items, and neither has all of them.
    assert found(deny(R("x").equals(["a"]), None), schema=schema) == []
    assert reported(R("x").equals(["a", 1])) == (
        "condition.right",
        "resource.attributes.x never equals this list: no request has one with these items.",
    )


def test_both_operands_can_be_wrong() -> None:
    both = found(deny(R("expires_at").less_than(C("mfa"))))
    lists = found(deny(R("owner_id").intersects(S("tenant_id"))))

    assert [item.path for item in both] == ["condition.left", "condition.right"]
    assert [item.path for item in lists] == ["condition.left", "condition.right"]


@pytest.mark.parametrize(
    "condition",
    [
        R("owner_id").equals(SUBJECT),
        R("status").is_in(["draft", "published"]),
        R("author_pk").equals(5.0),
        R("author_pk").less_than(S("level")),
        R("author_pk").equals(R("folder.depth")),
        R("folder.depth").greater_than_or_equal(2.5),
        SUBJECT.is_in(S("teams")),
        S("teams").intersects(["a", "b"]),
        R("tags").equals(["secret", "public"]),
        R("tags").subset_of(["public"]),
        R("folder").contains("path"),
        R("folder").equals({"path": "/", "depth": 1}),
        R("tenant").equals(R("tenant")),
        ROLES.contains("admin"),
        ROLES.intersects(S("teams")),
        C("method").equals("GET"),
        C("session_assurance").exists(),
        C("scopes").contains("documents:read"),
        KIND.equals("document"),
        # Guards against what cannot be are no mistake.
        R("owner_id").equals(None),
        R("status").is_in(["draft", None]),
        R("owner_id").does_not_exist(),
        S("level").exists(),
    ],
)
def test_comparisons_that_can_go_either_way_are_not_reported(condition: Comparison) -> None:
    findings = [item for item in found(deny(condition)) if item.code != "self-comparison"]

    assert findings == [] and "match" in states(condition)


def test_an_integer_can_be_the_number_of_another_attribute() -> None:
    for condition in (R("amount").equals(S("level")), S("level").not_equals(R("amount"))):
        assert found(deny(condition, ["invoice.pay"])) == []


def test_what_is_known_without_a_schema() -> None:
    known = [
        ROLES.equals("admin"),
        ROLES.equals(["admin"]),
        ROLES.contains(5),
        SUBJECT.equals(5),
        SUBJECT.contains("x"),
        AUTHENTICATED.equals("true"),
        KIND.equals(5),
        AttributeRef(AttributeSource.RESOURCE, "id").greater_than(5),
    ]
    unknown = [
        R("legl_hold").exists(),
        R("status").equals("anything"),
        R("status").contains("anything"),
        ROLES.contains("anybody"),
        KIND.equals("anything"),
        ACTION.equals("anything"),
        SUBJECT.equals(R("owner_id")),
        SUBJECT.is_in(R("approvers")),
    ]

    assert [found(deny(item), schema=None)[0].code for item in known] == ["type-mismatch"] * 8
    assert [found(deny(item, actions=None), schema=None) for item in unknown] == [[]] * 8


def test_no_literal_of_a_policy_is_in_a_message() -> None:
    secret = "s3cr3t"
    policies = [
        deny(condition, name=f"p{index}")
        for index, condition in enumerate(
            [
                R("status").equals(secret),
                R("status").is_in([secret, "draft"]),
                R("author_pk").equals(secret),
                ROLES.contains(secret),
                KIND.equals(secret),
                R("tags").equals([secret]),
                R("folder").equals({secret: secret}),
            ]
        )
    ]

    messages = " ".join(item.message for item in lint_policies(policies, schema=SCHEMA))

    assert "undeclared" not in messages and secret not in messages and "'draft'" in messages


# --- policies written in Python -------------------------------------------------------------


def test_the_names_given_to_ready_made_policies() -> None:
    hierarchy = RoleHierarchy({"admin": {"editor"}, "editor": {"viewer"}, "rooot": {"admin"}})
    policies = [
        RolePolicy({"admn"}, actions=READ, name="typo"),
        RolePolicy({"viewer"}, actions=READ, name="inherited", hierarchy=hierarchy),
        RolePolicy({"viewer"}, actions=READ, name="not inherited"),
        OwnerPolicy(actions=READ, owner_attribute="author_pk", name="integer owner"),
        OwnerPolicy(actions=READ, owner_attribute="ownr_id", name="misspelled owner"),
        OwnerPolicy(actions={"document.create"}, name="nothing to own"),
        OwnerPolicy(actions=READ, name="fine"),
        TenantBoundaryPolicy(subject_attribute="tenant", resource_attribute="tenant"),
        SessionAssurancePolicy(actions=READ, context_key="evidence"),
        SessionAssurancePolicy(actions=READ, name="fine too"),
    ]

    assert [(item.code, item.policy, item.message) for item in found(*policies)] == [
        (
            "undeclared-value",
            "typo",
            "The request schema declares no role 'admn'. Did you mean 'admin'?",
        ),
        ("undeclared-value", "inherited", "The request schema declares no role 'rooot'."),
        (
            "undeclared-value",
            "not inherited",
            "The request schema declares no role 'viewer'.",
        ),
        (
            "type-mismatch",
            "integer owner",
            "The policy compares resource.attributes.author_pk as text, and it is an integer.",
        ),
        (
            "undeclared-attribute",
            "misspelled owner",
            "The request schema declares no resource.attributes.ownr_id. "
            "Did you mean resource.attributes.owner_id?",
        ),
        (
            "undeclared-attribute",
            "nothing to own",
            "The request schema has no resource in these requests, so there is no "
            "resource.attributes.owner_id.",
        ),
        (
            "undeclared-attribute",
            "tenant_boundary",
            "The request schema declares no subject.attributes.tenant. "
            "Did you mean subject.attributes.tenant_id?",
        ),
        (
            "type-mismatch",
            "tenant_boundary",
            "The policy compares resource.attributes.tenant as text, and it is a UUID object.",
        ),
        (
            "undeclared-attribute",
            "session_assurance",
            "The request schema declares no context.evidence. Did you mean context.device?",
        ),
    ]
    assert found(*policies, schema=None) == []


def test_a_subclass_or_another_policy_is_not_judged() -> None:
    class Mine(RolePolicy):
        pass

    class Odd:
        name = "odd"

        def __init__(self, actions: object) -> None:
            self.actions = actions

        def evaluate(self, request: AuthorizationRequest) -> None:
            return None

    wrong = "document.raed"
    assert found(Mine({"admn"}, actions=READ)) == []
    assert [item.code for item in found(Odd(frozenset({wrong})))] == ["undeclared-action"]
    # The engine reads nothing else as actions, and asks such a policy about every one.
    for actions in (wrong, [wrong], frozenset({wrong, 3}), frozenset({wrong, ""}), None):
        assert found(Odd(actions)) == [], actions


# --- the schema of the engine ---------------------------------------------------------------


def test_the_schema_of_a_policy_in_the_set_is_used() -> None:
    wrong = deny(R("legl_hold").exists())

    for policy_ in (RequestSchemaPolicy(SCHEMA), RequestSchemaPolicy(SCHEMA, enforce=False)):
        assert [item.code for item in found(policy_, wrong, schema=None)] == [
            "undeclared-attribute"
        ]
        # It never allows, so it does not hide that nothing does.
        assert "action-never-allowed" in [item.code for item in lint_policies([wrong, policy_])]
    other = RequestSchema({**DOCUMENT, "resources": {"document": {}}, "actions": {}})
    assert found(RequestSchemaPolicy(SCHEMA), wrong, schema=other)[0].code == "undeclared-action"


def test_only_a_schema_is_accepted() -> None:
    with pytest.raises(TypeError, match="schema must be a RequestSchema"):
        lint_policies([], schema=DOCUMENT)  # type: ignore[arg-type]


def test_a_set_that_fits_its_schema_has_no_findings() -> None:
    policies = [
        AttributePolicy(ROLES.contains("admin"), actions=["document.edit"], name="admins"),
        AttributePolicy(
            AllOf(ROLES.contains("editor"), R("status").equals("draft")),
            actions=["document.edit"],
            name="editors",
            on_no_match=MissEffect.ABSTAIN,
        ),
        AttributePolicy(
            S("tenant").not_equals(R("tenant")),
            actions=["document.read", "document.edit"],
            match_effect=Effect.DENY,
            name="tenants",
        ),
        AttributePolicy(R("folder.locked").equals(False), actions=["document.read"], name="open"),
    ]

    assert lint_policies(policies, schema=RequestSchema(SHOP)) == ()


def test_large_sets_and_schemas_take_a_moment_only() -> None:
    kinds = {
        f"kind{index}": {"attributes": {f"a{number}": "string" for number in range(9)}}
        for index in range(1_000)
    }
    actions = {f"action{index}": {"resource": f"kind{index}"} for index in range(1_000)}
    schema = RequestSchema(
        {"schema_version": DOCUMENT["schema_version"], "resources": kinds, "actions": actions}
    )
    policies = [
        deny(
            AllOf(R("a1").equals("x"), R("b1").equals("y")),
            actions=[f"action{index}"],
            name=f"p{index}",
        )
        for index in range(1_000)
    ]

    findings = found(*policies, schema=schema)

    assert len(findings) == 1_000 and MAX_SCHEMA_ENTRIES > 10_000
    assert {item.path for item in findings} == {"condition.conditions[1].left"}


# --- every finding is true ------------------------------------------------------------------


def _located(policy_: AttributePolicy, path: str) -> tuple[Any, Any]:
    """The comparison at a path, and what the rest of the path leads to in it."""

    node: Any = policy_.condition
    steps = path.removeprefix("condition").strip(".").split(".")
    while steps and steps[0].startswith("condition"):
        step = steps.pop(0)
        node = (
            node.condition
            if step == "condition"
            else node.conditions[int(step.removeprefix("conditions[").removesuffix("]"))]
        )
    side = steps[0] if steps and steps[0] in ("left", "right") else None
    indexes = steps[1].removeprefix("value[").removesuffix("]").split("][") if steps[1:] else []
    return node, None if side is None else (side, [int(index) for index in indexes])


def _members(value: object, levels: int) -> list[object]:
    """What is so many levels down in a value: itself, its items, their items."""

    found = [value]
    for _ in range(levels):
        found = [
            item
            for held in found
            if isinstance(held, Collection) and not isinstance(held, str | bytes)
            for item in held
        ]
    return found


def _same(one: object, two: object) -> bool:
    try:
        return _equal(one, two)
    except ValueError:  # A NaN is equal to nothing.
        return False


def _holds(finding: PolicyFinding, policy_: AttributePolicy, request: AuthorizationRequest) -> None:
    """Whether what a finding says of a comparison is true for one conforming request."""

    if finding.path is None:
        return
    node, place = _located(policy_, finding.path)
    if type(node) is not Comparison:
        return
    left = node.left.resolve(request)
    right = None if node.right is None else node.right.resolve(request)
    if finding.code == "undeclared-attribute":
        assert (left if place[0] == "left" else right) is MISSING
    elif finding.code in ("undeclared-value", "type-mismatch"):
        state = node.evaluate(request, policy_.operators).state
        if place is None or MISSING in (left, right):
            assert state is not ConditionState.MATCH or node.operator in (
                "neq", "not_in", "not_contains", "subset_of", "superset_of",
            )  # fmt: skip
            return
        side, indexes = place
        value, other = (left, right) if side == "left" else (right, left)
        operand = node.left if side == "left" else node.right
        if type(operand) is not Literal:
            # An attribute of a type that the operator does not take.
            assert state is ConditionState.INDETERMINATE
            return
        if node.operator in ("eq", "neq"):
            levels = 0  # The literal is compared with the attribute,
        elif node.operator in ("intersects", "subset_of", "superset_of"):
            levels = 0  # and here each item of one with those of the other.
            if not indexes:
                return  # One finding for several values of a list.
        elif (side == "right") == (node.operator in ("in", "not_in")):
            levels = -1  # Here the attribute is looked for in the literal,
            if not indexes:
                return
        else:
            levels = 1  # and here the literal in the attribute.
        for index in indexes:
            value = value[index]
        for member in _members(other, levels + len(indexes)):
            assert not _same(value, member)


@pytest.mark.parametrize("seed", range(8))
def test_every_finding_is_true_of_every_request_that_conforms(seed: int) -> None:
    rng = random.Random(seed)
    seen: dict[str, int] = {}
    for _ in range(60):
        document = drawn.document(rng)
        schema = RequestSchema(document)
        refs = rng.sample(REFS, rng.randint(2, 4))
        policies = [
            item
            for index in range(rng.randint(1, 3))
            if type(item := _with_lists(rng, refs, index)) is AttributePolicy
        ]
        findings = lint_policies(policies, schema=schema)
        for finding in findings:
            assert finding.code in LINT_CODES
            seen[finding.code] = seen.get(finding.code, 0) + 1
        requests = [drawn.request(rng, document) for _ in range(80)]
        by_name = {item.name: item for item in policies}
        for item in policies:
            scope = schema._scope(item.actions)
            analysis = _Analysis(item, itertools.count(), scope)
            for request in requests:
                if item.actions is not None and request.action not in item.actions:
                    continue
                state = item.condition.evaluate(request, item.operators).state
                assert state.value in analysis.states, (document, item.to_dict(), request)
        for finding in findings:
            item = by_name[finding.policy]
            for request in requests:
                if item.actions is not None and request.action not in item.actions:
                    continue
                state = item.condition.evaluate(request, item.operators).state
                decision = item.evaluate(request)
                context = (document, item.to_dict(), finding, request)
                if finding.code == "condition-never-matches":
                    assert state is not ConditionState.MATCH, context
                elif finding.code == "condition-always-matches":
                    assert state is ConditionState.MATCH, context
                elif finding.code == "always-denies":
                    assert decision is not None and not decision.allowed, context
                elif finding.code == "action-never-allowed":
                    if request.action == finding.message.split("'")[1]:
                        engine = AuthorizationEngine(policies)
                        assert not engine.decide(request).allowed, context
                elif finding.code == "grant-shadowed-by-deny":
                    scope_ = finding.message.split(": whenever")[0]
                    if (
                        decision is not None
                        and decision.allowed
                        and (" for " not in scope_ or f"'{request.action}'" in scope_)
                    ):
                        other = by_name[str(finding.related)].evaluate(request)
                        assert other is not None and not other.allowed, context
                else:
                    _holds(finding, item, request)
    for code in ("undeclared-attribute", "undeclared-value", "type-mismatch"):
        assert seen.get(code, 0) > 1, seen


@pytest.mark.parametrize("seed", range(4))
def test_places_in_lists_of_lists_are_true_of_every_request(seed: int) -> None:
    schema = RequestSchema(
        {
            "schema_version": "access_gate.request_schema.v1",
            "context": {
                "attributes": {
                    "pairs": {
                        "type": "array",
                        "items": {"type": "array", "items": {"enum": ["a", "b", 1]}},
                    }
                }
            },
        }
    )
    rng = random.Random(seed)

    def drawn_list(items: list[Any], levels: int) -> Any:
        if levels == 0 or (rng.random() < 0.1 and None in items):
            return rng.choice(items)
        return [drawn_list(items, levels - 1) for _ in range(rng.randint(0, 3))]

    values = [drawn_list(["a", "b", 1], 2) for _ in range(60)]
    requests = [
        AuthorizationRequest(Subject("u-1"), "read", context={"pairs": value}) for value in values
    ]
    assert not any(schema.violations(request) for request in requests)
    operators = ["eq", "neq", "in", "not_in", "contains", "not_contains"]
    depths = set()
    for _ in range(400):
        literal = Literal(drawn_list(["a", "b", "c", 1, 2, None], rng.randint(1, 3)))
        pair: list[Any] = [C("pairs"), literal]
        if rng.random() < 0.5:
            pair.reverse()
        operator = rng.choice([*operators, "intersects", "subset_of", "superset_of"])
        looked_at = AttributePolicy(Comparison(pair[0], operator, pair[1]), name="p")
        for finding in lint_policies([looked_at], schema=schema):
            if finding.code in ("undeclared-value", "type-mismatch"):
                place = _located(looked_at, finding.path)[1]
                depths.add((operator, len(place[1])))
                for request in requests:
                    _holds(finding, looked_at, request)
    # A place can be as deep as the attribute itself.
    assert {("eq", 1), ("eq", 2), ("contains", 1), ("in", 1), ("intersects", 1)} <= depths


def _with_lists(rng: random.Random, refs: list[AttributeRef], index: int) -> object:
    """A policy that sometimes also reads an attribute as a list."""

    drawn_policy = policy(rng, refs, index)
    if type(drawn_policy) is not AttributePolicy or rng.random() < 0.5:
        return drawn_policy
    one, two = rng.choice(refs), rng.choice([*refs, ROLES])
    values = rng.sample(["x", "y", "", 0, 1, 2.5, True, None, ("x",), {"a": 1}], rng.randint(0, 3))
    operator = rng.choice(["intersects", "subset_of", "superset_of", "contains", "in", "eq", "neq"])
    pair = [
        one,
        rng.choice([two, Literal(values), Literal(rng.choice(["x", 1, ("x",), {"a": 1}]))]),
    ]
    if rng.random() < 0.3:
        pair.reverse()
    extra = Comparison(pair[0], operator, pair[1])
    condition = rng.choice([extra, AllOf(extra, comparison(rng, refs)), Not(extra)])
    return AttributePolicy(
        condition,
        actions=drawn_policy.actions,
        match_effect=drawn_policy.match_effect,
        on_no_match=drawn_policy.on_no_match,
        on_indeterminate=drawn_policy.on_indeterminate,
        name=drawn_policy.name,
    )


def test_a_mistake_in_one_place_is_found_in_a_real_policy_set() -> None:
    """Misspell each name and value of a set in turn: the linter finds every one."""

    policies = [
        AttributePolicy(
            AllOf(
                ROLES.contains("editor"),
                R("status").is_in(["draft", "published"]),
                R("folder.locked").equals(False),
            ),
            actions=["document.edit"],
            name="editors",
        ),
        AttributePolicy(
            AnyOf(S("tenant").not_equals(R("tenant")), C("mfa").equals(False)),
            actions=["document.read"],
            match_effect=Effect.DENY,
            name="wall",
        ),
        AttributePolicy(KIND.equals("invoice"), actions=["invoice.pay"], name="pay"),
    ]
    schema = RequestSchema(SHOP)
    before = [json.loads(json.dumps(item.to_dict())) for item in policies]

    def places(node: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        if isinstance(node, dict):
            return [
                place
                for key, item in node.items()
                if key in ("condition", "conditions", "left", "right", "path", "value", "actions")
                for place in places(item, (*path, key))
            ]
        if isinstance(node, list):
            return [p for index, item in enumerate(node) for p in places(item, (*path, index))]
        return [path] if isinstance(node, str) and node not in ("roles", "kind") else []

    checked = 0
    for number, document in enumerate(before):
        for place in places(document):
            changed = json.loads(json.dumps(document))
            target = changed
            for step in place[:-1]:
                target = target[step]
            name = target[place[-1]]
            target[place[-1]] = name[:-2] + name[-1]  # Leave out one letter.
            wrong = [*policies]
            wrong[number] = AttributePolicy.from_dict(changed)
            codes = [item.code for item in lint_policies(wrong, schema=schema)]
            assert any(code.startswith("undeclared") for code in codes), (name, place, codes)
            checked += 1
    assert checked == 12

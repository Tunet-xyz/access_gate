"""A resource filter matches a resource exactly when the engine would allow it."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

import pytest

from access_gate import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationEngine,
    Comparison,
    ContextAttribute,
    Decision,
    Effect,
    ErrorMode,
    FieldType,
    FilterNotSupported,
    FunctionPolicy,
    Literal,
    MissEffect,
    Not,
    OperatorRegistry,
    OwnerPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    RoleHierarchy,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
    filtering,
)
from access_gate.abac import AttributeRef, AttributeSource
from access_gate.filtering import (
    ALWAYS,
    NEVER,
    AllTests,
    AnyTest,
    FieldTest,
    resource_filter,
)
from access_gate.strategies import DenyOverrides

READ = "document:read"
OWNER = ResourceField("owner_id", FieldType.INTEGER_TEXT)
STATUS = ResourceField("status", FieldType.STRING, nullable=False)
TENANT = ResourceField("tenant_id", FieldType.STRING)
LEVEL = ResourceField("level", FieldType.INTEGER)
PUBLIC = ResourceField("public", FieldType.BOOLEAN)
TOKEN = ResourceField("token", FieldType.UUID_TEXT)
SCHEMA = ResourceSchema(
    kind="document",
    attributes={
        "owner_id": OWNER,
        "status": STATUS,
        "tenant_id": TENANT,
        "level": LEVEL,
        "public": PUBLIC,
        "token": TOKEN,
    },
    identifier=ResourceField("id", FieldType.INTEGER_TEXT, nullable=False),
    absent=frozenset({"legacy"}),
)
ALICE = Subject("7", roles=frozenset({"member"}), attributes={"tenant_id": "acme", "level": 2})
UUID_ONE = str(uuid.UUID(int=0xABCDEF))


def document(identifier: int = 1, **changes: object) -> Resource:
    attributes: dict[str, object] = {
        "owner_id": "9",
        "status": "published",
        "tenant_id": "acme",
        "level": 2,
        "public": False,
        "token": UUID_ONE,
    }
    attributes.update(changes)
    return Resource("document", str(identifier), attributes)


DOCUMENTS = (
    document(1, owner_id="7"),
    document(2, owner_id="8"),
    document(3, owner_id=None, status="draft"),
    document(4, tenant_id="other", public=True),
    document(5, tenant_id=None, level=None, public=None, token=None),
    document(6, level=5, status="archived", owner_id="7"),
    document(7, level=-1, tenant_id="", status=""),
    document(8, owner_id="8", status="draft", level=3, public=True),
)


def agrees(
    engine: AuthorizationEngine,
    subject: Subject = ALICE,
    *,
    context: Mapping[str, object] | None = None,
    action: str = READ,
) -> ResourceFilter:
    """Build the filter and check it against the engine for every document."""

    rows = engine.resource_filter(subject, action, SCHEMA, context=context)
    for resource in DOCUMENTS:
        allowed = engine.authorize(subject, action, resource, context=context).allowed
        assert rows.matches(resource) is allowed, (resource.identifier, rows.describe())
    return rows


def matched(rows: ResourceFilter) -> list[str]:
    return [resource.identifier for resource in DOCUMENTS if rows.matches(resource)]


# -- the built-in policies ----------------------------------------------------


def test_an_owner_sees_their_own_rows() -> None:
    rows = agrees(AuthorizationEngine([OwnerPolicy()]))

    assert rows.predicate == FieldTest("owner_id", OWNER, "eq", 7, False)
    assert matched(rows) == ["1", "6"]
    assert rows.action == READ and rows.schema is SCHEMA


def test_a_subject_who_is_not_signed_in_owns_nothing() -> None:
    # An identifier alone is not ownership: OwnerPolicy needs an authenticated subject.
    engine = AuthorizationEngine([OwnerPolicy()])

    assert agrees(engine, Subject("7", authenticated=False)).is_never
    assert agrees(engine, Subject("", authenticated=False)).is_never


def test_an_owner_whose_identifier_cannot_be_a_stored_key_owns_nothing() -> None:
    engine = AuthorizationEngine([OwnerPolicy()])

    for identifier in ("alice", "07", "+7", "7 ", str(2**70)):
        assert agrees(engine, Subject(identifier)).is_never


def test_owner_or_role_is_a_union() -> None:
    engine = AuthorizationEngine(
        [
            OwnerPolicy(on_miss=MissEffect.ABSTAIN),
            RolePolicy({"auditor"}, on_miss=MissEffect.ABSTAIN),
        ]
    )

    assert matched(agrees(engine)) == ["1", "6"]
    assert agrees(engine, Subject("9", roles=frozenset({"auditor"}))).is_always


def test_an_owner_policy_that_denies_on_a_miss_removes_everything_else() -> None:
    engine = AuthorizationEngine(
        [OwnerPolicy(on_miss=MissEffect.DENY), RolePolicy({"member"})]
    )

    assert matched(agrees(engine)) == ["1", "6"]


def test_the_tenant_boundary_removes_other_tenants_rows() -> None:
    engine = AuthorizationEngine([TenantBoundaryPolicy(), AuthenticatedPolicy()])

    rows = agrees(engine)

    assert rows.predicate == FieldTest("tenant_id", TENANT, "eq", "acme", False)
    assert matched(rows) == ["1", "2", "3", "6", "8"]
    # No tenant, an empty tenant, or a tenant that is not text: nothing.
    for tenant in (None, "", 5):
        nobody = Subject("7", attributes={"tenant_id": tenant})
        assert agrees(engine, nobody).is_never
    assert agrees(engine, Subject("7")).is_never


def test_the_tenant_boundary_alone_allows_nothing() -> None:
    assert agrees(AuthorizationEngine([TenantBoundaryPolicy()])).is_never


def test_policies_for_other_actions_do_not_take_part() -> None:
    engine = AuthorizationEngine(
        [
            OwnerPolicy(actions={"document:write"}),
            TenantBoundaryPolicy(actions={"document:write"}),
            AttributePolicy(
                Comparison(ResourceAttribute("status"), "eq", Literal("draft")),
                actions={"document:write"},
                name="drafts",
            ),
            RolePolicy({"member"}, actions={READ}),
        ]
    )

    assert agrees(engine).is_always
    assert matched(agrees(engine, action="document:write")) == []


@pytest.mark.parametrize(
    ("policy", "remain"),
    [
        (OwnerPolicy(actions={READ, "document:write"}), ["1", "6"]),
        (TenantBoundaryPolicy(actions={READ, "document:write"}), ["1", "2", "3", "6", "8"]),
        (
            AttributePolicy(
                Comparison(ResourceAttribute("status"), "eq", Literal("draft")),
                actions={READ, "document:write"},
                name="drafts",
            ),
            ["3", "8"],
        ),
    ],
)
def test_a_policy_for_this_action_among_others_takes_part(policy: Any, remain: list[str]) -> None:
    engine = AuthorizationEngine([policy, AuthenticatedPolicy()])

    assert matched(agrees(engine)) == remain
    assert agrees(engine, action="document:delete").is_always


def test_roles_are_expanded_through_the_policys_hierarchy() -> None:
    hierarchy = RoleHierarchy({"admin": ["member"]})
    engine = AuthorizationEngine([RolePolicy({"member"}, hierarchy=hierarchy)])

    assert agrees(engine, Subject("1", roles=frozenset({"admin"}))).is_always
    assert agrees(engine, Subject("1", roles=frozenset({"guest"}))).is_never


def test_session_assurance_decides_once_for_every_row() -> None:
    engine = AuthorizationEngine(
        [SessionAssurancePolicy(clock=lambda: 1_000.0), AuthenticatedPolicy()]
    )
    trusted = {
        "session_assurance": {
            "schema": "session-armor.assurance/v1",
            "status": "trusted",
            "subject_id": "7",
            "verified_at": 990,
            "authenticated_at": 900,
        }
    }

    assert agrees(engine, context={}).is_never
    rows = engine.resource_filter(ALICE, READ, SCHEMA, context=trusted)
    allowed = engine.authorize(ALICE, READ, DOCUMENTS[0], context=trusted).allowed
    assert rows.is_always is allowed


def test_no_policy_and_no_allow_mean_nothing() -> None:
    assert agrees(AuthorizationEngine([])).is_never
    deny_only = AttributePolicy(
        Comparison(ResourceAttribute("status"), "eq", Literal("draft")),
        match_effect=Effect.DENY,
        name="no-drafts",
    )
    assert agrees(AuthorizationEngine([deny_only])).is_never


# -- attribute policies -------------------------------------------------------


def rule(condition: object, **options: object) -> AttributePolicy:
    options.setdefault("name", "rule")
    return AttributePolicy(condition, **options)  # type: ignore[arg-type]


def only(condition: object, **options: object) -> ResourceFilter:
    return agrees(AuthorizationEngine([rule(condition, **options)]))


def test_equality_with_a_literal_and_with_the_subject() -> None:
    assert matched(only(Comparison(ResourceAttribute("status"), "eq", Literal("draft")))) == [
        "3",
        "8",
    ]
    same_tenant = Comparison(ResourceAttribute("tenant_id"), "eq", SubjectAttribute("tenant_id"))
    assert matched(only(same_tenant)) == ["1", "2", "3", "6", "8"]
    # The known value on the left reads the same.
    assert matched(only(Comparison(Literal("draft"), "eq", ResourceAttribute("status")))) == [
        "3",
        "8",
    ]


def test_inequality_never_matches_a_missing_value_by_accident() -> None:
    rows = only(Comparison(ResourceAttribute("tenant_id"), "neq", Literal("acme")))

    # A null tenant is not "acme", and the engine's neq says so: None != "acme".
    assert matched(rows) == ["4", "5", "7"]


def test_membership_in_a_list() -> None:
    rows = only(Comparison(ResourceAttribute("status"), "in", Literal(["draft", "archived", 3])))

    assert matched(rows) == ["3", "6", "8"]
    assert rows.predicate == FieldTest("status", STATUS, "in", ("archived", "draft"), False)
    assert only(Comparison(ResourceAttribute("status"), "in", Literal([]))).is_never
    assert matched(
        only(Comparison(ResourceAttribute("status"), "not_in", Literal(["published"])))
    ) == ["3", "6", "7", "8"]


def test_a_list_from_the_subject_and_contains() -> None:
    engine = AuthorizationEngine(
        [rule(Comparison(SubjectAttribute("tenants"), "contains", ResourceAttribute("tenant_id")))]
    )
    subject = Subject("7", attributes={"tenants": ["acme", "other"]})

    assert matched(agrees(engine, subject)) == ["1", "2", "3", "4", "6", "8"]
    # The attribute is absent for this subject: indeterminate, so nothing.
    assert agrees(engine, ALICE).is_never


@pytest.mark.parametrize("negated", [False, True])
@pytest.mark.parametrize("from_the_list", [False, True])
def test_a_null_in_the_subjects_list_is_no_row_without_a_tenant(
    from_the_list: bool, negated: bool
) -> None:
    tenants, tenant = SubjectAttribute("tenants"), ResourceAttribute("tenant_id")
    condition = (
        Comparison(tenants, "not_contains" if negated else "contains", tenant)
        if from_the_list
        else Comparison(tenant, "not_in" if negated else "in", tenants)
    )
    engine = AuthorizationEngine([rule(condition)])

    for listed in (["acme", None], [None], [None, None]):
        rows = agrees(engine, Subject("7", attributes={"tenants": listed}))
        assert "5" not in matched(rows)
        assert ("1" in matched(rows)) is (("acme" in listed) is not negated)
    # Without a null in the list, "not among them" is true of a row without a tenant.
    rows = agrees(engine, Subject("7", attributes={"tenants": ["acme"]}))
    assert ("5" in matched(rows)) is negated
    # A list in the policy says itself whether null is meant.
    named = only(Comparison(tenant, "not_in" if negated else "in", Literal(["acme", None])))
    assert ("5" in matched(named)) is not negated


def test_ordering_on_an_integer_column() -> None:
    at_least = only(Comparison(ResourceAttribute("level"), "gte", SubjectAttribute("level")))
    assert matched(at_least) == ["1", "2", "3", "4", "6", "8"]
    assert matched(only(Comparison(ResourceAttribute("level"), "lt", Literal(2.5)))) == [
        "1",
        "2",
        "3",
        "4",
        "7",
    ]
    # Mirrored when the stored value is on the right: 3 <= level.
    assert matched(only(Comparison(Literal(3), "lte", ResourceAttribute("level")))) == ["6", "8"]


def test_booleans_are_not_numbers() -> None:
    assert matched(only(Comparison(ResourceAttribute("public"), "eq", Literal(True)))) == [
        "4",
        "8",
    ]
    assert only(Comparison(ResourceAttribute("public"), "eq", Literal(1))).is_never
    assert only(Comparison(ResourceAttribute("level"), "eq", Literal(True))).is_never


def test_uuid_text_compares_in_its_canonical_form_only() -> None:
    assert matched(only(Comparison(ResourceAttribute("token"), "eq", Literal(UUID_ONE)))) == [
        "1",
        "2",
        "3",
        "4",
        "6",
        "7",
        "8",
    ]
    for other_form in (UUID_ONE.upper(), UUID_ONE.replace("-", ""), "not-a-uuid"):
        assert only(Comparison(ResourceAttribute("token"), "eq", Literal(other_form))).is_never


def test_text_that_no_column_can_hold_is_in_none() -> None:
    # JSON can have half of a surrogate pair. A database driver raises an error
    # for it, where the engine just finds that it is no row's tenant.
    half = "acme\ud83d"
    tenant = ResourceAttribute("tenant_id")

    assert only(Comparison(tenant, "eq", Literal(half))).is_never
    assert only(Comparison(tenant, "in", Literal([half, "other"]))).predicate == FieldTest(
        "tenant_id", TENANT, "eq", "other", False
    )
    assert len(matched(only(Comparison(tenant, "neq", Literal(half))))) == len(DOCUMENTS)
    boundary = AuthorizationEngine([TenantBoundaryPolicy(), AuthenticatedPolicy()])
    assert agrees(boundary, Subject("7", attributes={"tenant_id": half})).is_never


def test_the_identifier_and_the_kind_can_be_read() -> None:
    identifier = AttributeRef(AttributeSource.RESOURCE, "id")
    kind = AttributeRef(AttributeSource.RESOURCE, "kind")

    assert matched(only(Comparison(identifier, "in", Literal(["2", "5", "x"])))) == ["2", "5"]
    assert only(Comparison(kind, "eq", Literal("document"))).is_always
    assert only(Comparison(kind, "eq", Literal("invoice"))).is_never


def test_exists_follows_the_schema() -> None:
    # A declared attribute is always present, even when its value is None.
    assert only(Comparison(ResourceAttribute("tenant_id"), "exists")).is_always
    assert only(Comparison(ResourceAttribute("legacy"), "exists")).is_never
    assert only(Comparison(ResourceAttribute("legacy"), "not_exists")).is_always


def test_and_or_not_combine() -> None:
    mine = Comparison(ResourceAttribute("owner_id"), "eq", Literal("7"))
    draft = Comparison(ResourceAttribute("status"), "eq", Literal("draft"))
    public = Comparison(ResourceAttribute("public"), "eq", Literal(True))

    assert matched(only(AllOf(mine, Not(draft)))) == ["1", "6"]
    assert matched(only(AnyOf(mine, public))) == ["1", "4", "6", "8"]
    assert matched(only(Not(AnyOf(mine, draft)))) == ["2", "4", "5", "7"]
    assert isinstance(only(AllOf(mine, Not(draft))).predicate, AllTests)
    assert isinstance(only(AnyOf(mine, public)).predicate, AnyTest)


def test_a_deny_rule_carves_rows_out_of_an_allow() -> None:
    engine = AuthorizationEngine(
        [
            RolePolicy({"member"}),
            rule(
                Comparison(ResourceAttribute("status"), "eq", Literal("draft")),
                match_effect=Effect.DENY,
                name="no-drafts",
            ),
        ]
    )

    assert matched(agrees(engine)) == ["1", "2", "4", "5", "6", "7"]


@pytest.mark.parametrize("no_match", [None, MissEffect.DENY, MissEffect.ABSTAIN])
@pytest.mark.parametrize("indeterminate", [MissEffect.DENY, MissEffect.ABSTAIN])
@pytest.mark.parametrize("effect", [Effect.ALLOW, Effect.DENY])
def test_every_miss_setting_agrees_with_the_engine(
    no_match: MissEffect | None, indeterminate: MissEffect, effect: Effect
) -> None:
    conditions = (
        Comparison(ResourceAttribute("level"), "gt", Literal(1)),
        Comparison(ResourceAttribute("tenant_id"), "in", SubjectAttribute("tenants")),
        Comparison(ResourceAttribute("legacy"), "eq", Literal("x")),
        Not(Comparison(ResourceAttribute("level"), "lte", ContextAttribute("limit"))),
    )
    for condition in conditions:
        engine = AuthorizationEngine(
            [
                RolePolicy({"member"}),
                rule(
                    condition,
                    match_effect=effect,
                    on_no_match=no_match,
                    on_indeterminate=indeterminate,
                ),
            ]
        )
        for context in ({}, {"limit": 2}):
            agrees(engine, context=context)
            agrees(engine, Subject("7", attributes={"tenants": ["acme", None]}), context=context)


def test_a_null_compared_for_order_is_indeterminate_not_a_match() -> None:
    engine = AuthorizationEngine(
        [
            RolePolicy({"member"}),
            rule(
                Comparison(ResourceAttribute("level"), "lt", Literal(10)),
                match_effect=Effect.DENY,
                on_indeterminate=MissEffect.ABSTAIN,
            ),
        ]
    )

    # Only the row whose level is null is neither matched nor denied.
    assert matched(agrees(engine)) == ["5"]


# -- what cannot be filtered --------------------------------------------------


def unsupported(engine: AuthorizationEngine, **options: object) -> FilterNotSupported:
    with pytest.raises(FilterNotSupported) as caught:
        engine.resource_filter(ALICE, READ, SCHEMA, **options)  # type: ignore[arg-type]
    return caught.value


def test_a_custom_policy_is_refused_unless_it_is_declared_resource_independent() -> None:
    def office_hours(request: object) -> Decision | None:
        return Decision.allow("Inside office hours.", policy="hours")

    engine = AuthorizationEngine([FunctionPolicy("hours", office_hours)])

    error = unsupported(engine)
    assert error.policy == "hours" and "resource_independent" in str(error)
    rows = engine.resource_filter(ALICE, READ, SCHEMA, resource_independent={"hours"})
    assert rows.is_always and engine.authorize(ALICE, READ, DOCUMENTS[0]).allowed


def test_a_resource_independent_policy_that_raises_follows_the_error_mode() -> None:
    def broken(request: object) -> Decision | None:
        raise RuntimeError("boom")

    policies = [FunctionPolicy("broken", broken), AuthenticatedPolicy()]

    denies = AuthorizationEngine(policies)
    assert denies.resource_filter(ALICE, READ, SCHEMA, resource_independent=["broken"]).is_never
    ignores = AuthorizationEngine(policies, policy_error_mode=ErrorMode.IGNORE)
    assert ignores.resource_filter(ALICE, READ, SCHEMA, resource_independent=["broken"]).is_always
    raises = AuthorizationEngine(policies, policy_error_mode=ErrorMode.RAISE)
    with pytest.raises(RuntimeError, match="boom"):
        raises.resource_filter(ALICE, READ, SCHEMA, resource_independent=["broken"])
    for engine in (denies, ignores):
        assert engine.resource_filter(
            ALICE, READ, SCHEMA, resource_independent=["broken"]
        ).matches(DOCUMENTS[0]) is engine.authorize(ALICE, READ, DOCUMENTS[0]).allowed


def test_a_policy_subclass_is_not_trusted_to_behave_like_its_parent() -> None:
    class Custom(OwnerPolicy):
        pass

    assert unsupported(AuthorizationEngine([Custom()])).policy == "owner"


def test_comparing_two_stored_attributes_is_refused() -> None:
    engine = AuthorizationEngine(
        [rule(Comparison(ResourceAttribute("owner_id"), "eq", ResourceAttribute("tenant_id")))]
    )

    assert "two resource attributes" in str(unsupported(engine))


def test_an_attribute_the_schema_does_not_declare_is_refused() -> None:
    for policy in (
        rule(Comparison(ResourceAttribute("secret"), "eq", Literal("x"))),
        OwnerPolicy(owner_attribute="created_by"),
        TenantBoundaryPolicy(resource_attribute="org"),
    ):
        error = unsupported(AuthorizationEngine([policy, AuthenticatedPolicy()]))
        assert "does not declare" in str(error)
    # Also when the subject could not have matched anyway: the schema is wrong.
    engine = AuthorizationEngine([OwnerPolicy(owner_attribute="created_by")])
    with pytest.raises(FilterNotSupported, match="does not declare"):
        engine.resource_filter(Subject("", authenticated=False), READ, SCHEMA)


def test_an_attribute_declared_absent_never_matches_an_owner_or_a_tenant() -> None:
    owner = AuthorizationEngine([OwnerPolicy(owner_attribute="legacy")])
    tenant = AuthorizationEngine(
        [TenantBoundaryPolicy(resource_attribute="legacy"), AuthenticatedPolicy()]
    )

    assert agrees(owner).is_never and agrees(tenant).is_never


def test_a_custom_operator_on_a_stored_attribute_is_refused() -> None:
    operators = OperatorRegistry()
    operators.register("starts_with", lambda left, right: str(left).startswith(str(right)))
    replaced = OperatorRegistry()
    replaced.register("eq", lambda left, right: True, replace=True)

    custom = AuthorizationEngine(
        [
            AttributePolicy(
                Comparison(ResourceAttribute("status"), "starts_with", Literal("pub")),
                operators=operators,
                name="rule",
            )
        ]
    )
    overridden = AuthorizationEngine(
        [
            AttributePolicy(
                Comparison(ResourceAttribute("status"), "eq", Literal("pub")),
                operators=replaced,
                name="rule",
            )
        ]
    )

    assert "operator" in str(unsupported(custom))
    assert "operator" in str(unsupported(overridden))


def test_a_custom_operator_between_known_values_is_evaluated() -> None:
    operators = OperatorRegistry()
    operators.register("starts_with", lambda left, right: str(left).startswith(str(right)))
    engine = AuthorizationEngine(
        [
            AttributePolicy(
                Comparison(SubjectAttribute("tenant_id"), "starts_with", Literal("ac")),
                operators=operators,
                name="rule",
            )
        ]
    )

    assert agrees(engine).is_always
    assert agrees(engine, Subject("7", attributes={"tenant_id": "zeta"})).is_never


def test_too_many_values_are_refused() -> None:
    engine = AuthorizationEngine(
        [rule(Comparison(ResourceAttribute("status"), "in", Literal([str(n) for n in range(6)])))]
    )

    assert "the limit is 5" in str(unsupported(engine, max_in_values=5))
    assert not engine.resource_filter(ALICE, READ, SCHEMA, max_in_values=6).is_never


def test_another_strategy_is_refused() -> None:
    class Strict(DenyOverrides):
        pass

    engine = AuthorizationEngine([AuthenticatedPolicy()], strategy=Strict())

    assert "deny-overrides" in str(unsupported(engine))


def test_a_deeper_path_into_a_stored_value_is_handled_like_the_engine() -> None:
    # A stored scalar has nothing below it: the engine finds the path missing.
    engine = AuthorizationEngine(
        [rule(Comparison(ResourceAttribute("status.code"), "eq", Literal("x")))]
    )

    assert agrees(engine).is_never


# -- arguments ----------------------------------------------------------------


def test_arguments_are_checked() -> None:
    engine = AuthorizationEngine([AuthenticatedPolicy(name="signed-in")])

    with pytest.raises(TypeError, match="AuthorizationEngine"):
        resource_filter(object(), ALICE, READ, SCHEMA)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ResourceSchema"):
        engine.resource_filter(ALICE, READ, {"owner_id": OWNER})  # type: ignore[arg-type]
    for bad in (0, 10_001, True, 2.5):
        with pytest.raises(ValueError, match="max_in_values"):
            engine.resource_filter(ALICE, READ, SCHEMA, max_in_values=bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="collection of policy names"):
        engine.resource_filter(ALICE, READ, SCHEMA, resource_independent="signed-in")
    with pytest.raises(ValueError, match="names no policy"):
        engine.resource_filter(ALICE, READ, SCHEMA, resource_independent=["typo"])


def test_building_a_filter_is_not_audited() -> None:
    events: list[object] = []

    class Sink:
        def record(self, request: object, decision: object) -> None:
            events.append(decision)

    engine = AuthorizationEngine([OwnerPolicy()], audit_sink=Sink())

    engine.resource_filter(ALICE, READ, SCHEMA)

    assert events == []


# -- the schema ---------------------------------------------------------------


def test_a_schema_is_validated_and_frozen() -> None:
    with pytest.raises(TypeError, match="kind"):
        ResourceSchema(kind="", attributes={})
    with pytest.raises(TypeError, match="ResourceField"):
        ResourceSchema(kind="d", attributes={"a": "column"})  # type: ignore[dict-item]
    with pytest.raises(TypeError, match="ResourceField"):
        ResourceSchema(kind="d", attributes=["a"])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="attribute name"):
        ResourceSchema(kind="d", attributes={"": OWNER})
    with pytest.raises(TypeError, match="identifier"):
        ResourceSchema(kind="d", attributes={}, identifier="id")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="text form"):
        ResourceSchema(kind="d", attributes={}, identifier=LEVEL)
    with pytest.raises(TypeError, match="not a string"):
        ResourceSchema(kind="d", attributes={}, absent="legacy")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="absent attribute name"):
        ResourceSchema(kind="d", attributes={}, absent=frozenset({""}))
    with pytest.raises(ValueError, match="both declared and absent"):
        ResourceSchema(kind="d", attributes={"a": OWNER}, absent=frozenset({"a"}))
    with pytest.raises(TypeError, match="column"):
        ResourceField("", FieldType.STRING)
    with pytest.raises(TypeError, match="FieldType"):
        ResourceField("a", "string")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="nullable"):
        ResourceField("a", FieldType.STRING, nullable=1)  # type: ignore[arg-type]

    source = {"a": OWNER}
    schema = ResourceSchema(kind="d", attributes=source, absent=["old"])  # type: ignore[arg-type]
    source["b"] = STATUS
    assert set(schema.attributes) == {"a"} and schema.absent == frozenset({"old"})
    with pytest.raises(TypeError):
        schema.attributes["c"] = STATUS  # type: ignore[index]


# -- matches() and describe() -------------------------------------------------


def test_matches_refuses_a_resource_that_does_not_fit_the_schema() -> None:
    rows = AuthorizationEngine([OwnerPolicy()]).resource_filter(ALICE, READ, SCHEMA)

    with pytest.raises(TypeError, match="Resource"):
        rows.matches({"owner_id": "7"})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="'document' resources"):
        rows.matches(Resource("invoice", "1", {"owner_id": "7"}))
    with pytest.raises(ValueError, match="does not carry"):
        rows.matches(Resource("document", "1", {}))
    for wrong in (7, "seven", "07", True):
        with pytest.raises(ValueError, match="integer_text"):
            rows.matches(document(owner_id=wrong))
    by_status = AuthorizationEngine(
        [rule(Comparison(ResourceAttribute("status"), "eq", Literal("draft")))]
    ).resource_filter(ALICE, READ, SCHEMA)
    with pytest.raises(ValueError, match="string"):
        by_status.matches(document(status=None))  # declared not nullable


def test_matches_checks_the_whole_resource_not_only_what_the_filter_reads() -> None:
    # The filter reads owner_id only; a resource that is wrong elsewhere is
    # still one the database and decide() would see differently.
    rows = AuthorizationEngine([OwnerPolicy()]).resource_filter(ALICE, READ, SCHEMA)
    attributes = dict(document(owner_id="7").attributes)

    assert rows.matches(Resource("document", "1", attributes))
    assert rows.matches(Resource("document", "1", {**attributes, "extra": object()}))
    with pytest.raises(ValueError, match="does not carry the attribute 'level'"):
        rows.matches(
            Resource("document", "1", {k: v for k, v in attributes.items() if k != "level"})
        )
    with pytest.raises(ValueError, match=r"resource\.attributes\.level .*integer"):
        rows.matches(Resource("document", "1", {**attributes, "level": "2"}))
    with pytest.raises(ValueError, match="declares absent"):
        rows.matches(Resource("document", "1", {**attributes, "legacy": True}))
    for identifier in (None, "one", "01"):
        with pytest.raises(ValueError, match=r"resource\.id"):
            rows.matches(Resource("document", identifier, attributes))
    never = AuthorizationEngine([]).resource_filter(ALICE, READ, SCHEMA)
    with pytest.raises(ValueError, match="does not carry"):
        never.matches(Resource("document", "1", {}))


def test_describe_shows_the_shape_and_no_value() -> None:
    engine = AuthorizationEngine(
        [
            OwnerPolicy(),
            rule(
                AllOf(
                    Comparison(ResourceAttribute("status"), "in", Literal(["secret-a", "b"])),
                    Comparison(ResourceAttribute("level"), "gte", Literal(424242)),
                )
            ),
        ]
    )

    text = engine.resource_filter(ALICE, READ, SCHEMA).describe()

    assert "owner_id" in text and "status" in text and "level" in text
    assert "secret-a" not in text and "424242" not in text and "7" not in text
    assert AuthorizationEngine([]).resource_filter(ALICE, READ, SCHEMA).describe() == "never"
    assert (
        AuthorizationEngine([AuthenticatedPolicy()])
        .resource_filter(ALICE, READ, SCHEMA)
        .describe()
        == "always"
    )
    assert ALWAYS != NEVER


# -- edges of the translation -------------------------------------------------


@pytest.mark.parametrize(
    ("operator", "bound", "expected"),
    [
        ("gt", float("inf"), []),
        ("lt", float("inf"), ["1", "2", "3", "4", "6", "7", "8"]),
        ("gt", float("-inf"), ["1", "2", "3", "4", "6", "7", "8"]),
        ("lte", float("-inf"), []),
        ("gte", 2**70, []),
        ("lt", 2**70, ["1", "2", "3", "4", "6", "7", "8"]),
        ("gt", -(2**70), ["1", "2", "3", "4", "6", "7", "8"]),
        ("lte", -(2**70), []),
        ("gt", 2.5, ["6", "8"]),
        ("gte", 2.5, ["6", "8"]),
        ("lte", 2.5, ["1", "2", "3", "4", "7"]),
        ("gte", 3.0, ["6", "8"]),
    ],
)
def test_bounds_no_integer_column_can_hold(
    operator: str, bound: float, expected: list[str]
) -> None:
    rows = only(Comparison(ResourceAttribute("level"), operator, Literal(bound)))

    # Document 5 has no level: an ordering with a null is indeterminate.
    assert matched(rows) == expected


def test_a_number_that_is_not_a_number_orders_nothing() -> None:
    assert only(Comparison(ResourceAttribute("level"), "gt", Literal(float("nan")))).is_never
    assert only(Comparison(ResourceAttribute("level"), "eq", Literal(float("nan")))).is_never
    assert only(Comparison(ResourceAttribute("level"), "gt", Literal("2"))).is_never


def test_presence_of_a_nullable_value_is_a_null_test() -> None:
    # neq with a missing known value is indeterminate; with None it is "is not null".
    rows = only(Comparison(ResourceAttribute("tenant_id"), "neq", Literal(None)))

    assert rows.predicate == FieldTest("tenant_id", TENANT, "any", None, False)
    assert matched(rows) == ["1", "2", "3", "4", "6", "7", "8"]
    assert rows.describe() == "tenant_id is not null"
    is_null = only(Comparison(ResourceAttribute("tenant_id"), "eq", Literal(None)))
    assert matched(is_null) == ["5"] and is_null.describe() == "tenant_id is null"
    # A column that cannot be null is never equal to None.
    assert only(Comparison(ResourceAttribute("status"), "eq", Literal(None))).is_never
    assert only(Comparison(ResourceAttribute("status"), "neq", Literal(None))).is_always


def test_a_test_and_its_complement_cancel_only_when_no_row_escapes_both() -> None:
    # status cannot be null: "equal or not equal" is every row, and is dropped.
    by_status = AuthorizationEngine(
        [
            RolePolicy({"member"}),
            rule(
                Comparison(ResourceAttribute("status"), "eq", Literal("draft")),
                on_no_match=MissEffect.ABSTAIN,
                on_indeterminate=MissEffect.DENY,
            ),
        ]
    )
    assert agrees(by_status).is_always

    # level can be null, and a null is neither above nor at most 2: those rows
    # are indeterminate, and stay out.
    by_level = AuthorizationEngine(
        [
            RolePolicy({"member"}),
            rule(
                Comparison(ResourceAttribute("level"), "gt", Literal(2)),
                on_no_match=MissEffect.ABSTAIN,
                on_indeterminate=MissEffect.DENY,
            ),
        ]
    )
    rows = agrees(by_level)
    assert matched(rows) == ["1", "2", "3", "4", "6", "7", "8"]
    assert rows.describe() == "level is not null"

    # The same two tests where a policy makes them.
    level = ResourceAttribute("level")
    rows = only(AnyOf(level.greater_than(2), Not(level.greater_than(2))))
    assert matched(rows) == ["1", "2", "3", "4", "6", "7", "8"]
    assert rows.describe() == "(level gt ? or level lte ?)"


def test_a_filter_has_no_clause_that_is_always_true() -> None:
    """A condition of several tests, of which none can be indeterminate."""

    status, public = ResourceAttribute("status"), ResourceAttribute("public")
    several = [
        AllOf(status.equals("draft"), public.equals(True)),
        AnyOf(status.equals("draft"), Not(public.equals(True))),
        Not(AllOf(AnyOf(status.equals("draft"), public.equals(True)), status.not_equals("x"))),
    ]
    for condition in several:
        rows = agrees(
            AuthorizationEngine(
                [RolePolicy({"member"}), rule(condition, on_no_match=MissEffect.ABSTAIN)]
            )
        )
        assert rows.is_always


def test_a_column_that_can_be_null_is_asked_about_once() -> None:
    """The other test of it holds only where it is not null, which is asked already."""

    status, level, tenant = map(ResourceAttribute, ("status", "level", "tenant_id"))
    above, draft = level.greater_than(2), status.equals("draft")
    subject = replace(ALICE, attributes={**ALICE.attributes, "former": None})
    moved = tenant.not_equals(SubjectAttribute("former"))
    expected = {
        AllOf(draft, above): "(status ne ? or level is not null)",
        AllOf(above, draft): "(status ne ? or level is not null)",
        AnyOf(draft, above): "(status eq ? or level is not null)",
        Not(AnyOf(draft, above)): "(status eq ? or level is not null)",
        AllOf(draft, AnyOf(draft, above)): "always",
        # Two of them: one can decide where the other has no outcome.
        AllOf(moved, above): "(level lte ? or (tenant_id is not null and level is not null))",
    }
    for condition, described in expected.items():
        rows = agrees(
            AuthorizationEngine(
                [RolePolicy({"member"}), rule(condition, on_no_match=MissEffect.ABSTAIN)]
            ),
            subject,
        )
        assert rows.describe() == described


@pytest.mark.parametrize(
    ("effect", "on_no_match", "on_indeterminate", "left"),
    [
        (Effect.ALLOW, MissEffect.ABSTAIN, MissEffect.ABSTAIN, "always"),
        (Effect.ALLOW, MissEffect.ABSTAIN, MissEffect.DENY, "level is not null"),
        (Effect.ALLOW, MissEffect.DENY, MissEffect.ABSTAIN, "(level gt ? or level is null)"),
        (Effect.ALLOW, MissEffect.DENY, MissEffect.DENY, "level gt ?"),
        (Effect.DENY, MissEffect.ABSTAIN, MissEffect.ABSTAIN, "(level lte ? or level is null)"),
        (Effect.DENY, MissEffect.ABSTAIN, MissEffect.DENY, "level lte ?"),
        (Effect.DENY, MissEffect.DENY, MissEffect.ABSTAIN, "level is null"),
        (Effect.DENY, MissEffect.DENY, MissEffect.DENY, "never"),
    ],
)
def test_what_is_left_are_the_outcomes_that_do_not_deny(
    effect: Effect, on_no_match: MissEffect, on_indeterminate: MissEffect, left: str
) -> None:
    """level > 2 matches, does not match, and is indeterminate for a null."""

    policy = rule(
        ResourceAttribute("level").greater_than(2),
        match_effect=effect,
        on_no_match=on_no_match,
        on_indeterminate=on_indeterminate,
    )
    rows = agrees(AuthorizationEngine([RolePolicy({"member"}), policy]))
    assert rows.describe() == left


def test_reading_the_identifier_needs_an_identifier_column() -> None:
    without = ResourceSchema(kind="document", attributes={"owner_id": OWNER})
    by_id = rule(Comparison(AttributeRef(AttributeSource.RESOURCE, "id"), "eq", Literal("1")))

    with pytest.raises(FilterNotSupported, match="declares no identifier"):
        AuthorizationEngine([by_id]).resource_filter(ALICE, READ, without)


def test_paths_the_engine_finds_missing_are_missing_here_too() -> None:
    for path in ("id.part", "kind.part", "owner", "other.thing"):
        reference = AttributeRef(AttributeSource.RESOURCE, path)
        assert only(Comparison(reference, "exists")).is_never
        assert only(Comparison(reference, "eq", Literal("x"))).is_never


def test_the_whole_attributes_mapping_cannot_be_compared() -> None:
    engine = AuthorizationEngine(
        [rule(Comparison(AttributeRef(AttributeSource.RESOURCE, "attributes"), "exists"))]
    )

    assert "whole resource.attributes" in str(unsupported(engine))


def test_custom_condition_and_operand_types_are_refused() -> None:
    class Loud(Comparison):
        pass

    class Shifted(Literal):
        pass

    condition = AuthorizationEngine(
        [rule(Loud(ResourceAttribute("status"), "eq", Literal("draft")))]
    )
    operand = AuthorizationEngine(
        [rule(Comparison(ResourceAttribute("status"), "eq", Shifted("draft")))]
    )

    assert "Loud condition" in str(unsupported(condition))
    assert "Shifted operand" in str(unsupported(operand))


def test_a_resource_independent_policy_with_an_invalid_result_follows_the_error_mode() -> None:
    def nonsense(request: object) -> Decision | None:
        return "allow"  # type: ignore[return-value]

    policies = [FunctionPolicy("nonsense", nonsense), AuthenticatedPolicy()]

    for mode, expected in ((ErrorMode.DENY, False), (ErrorMode.IGNORE, True)):
        engine = AuthorizationEngine(policies, policy_error_mode=mode)
        rows = engine.resource_filter(ALICE, READ, SCHEMA, resource_independent=["nonsense"])
        assert rows.is_always is expected
        assert engine.authorize(ALICE, READ, DOCUMENTS[0]).allowed is expected


def test_a_tenant_that_is_a_string_subclass_is_its_text() -> None:
    class Tagged(str):
        def __eq__(self, other: object) -> bool:
            return True

        __hash__ = str.__hash__

    engine = AuthorizationEngine([TenantBoundaryPolicy(), AuthenticatedPolicy()])
    subject = Subject("7", attributes={"tenant_id": Tagged("acme")})

    rows = agrees(engine, subject)

    assert rows.describe() == "tenant_id eq ?"
    assert isinstance(rows.predicate, FieldTest) and type(rows.predicate.value) is str


class Aloof(str):
    """A text that is different from everything, if one asks it."""

    def __eq__(self, other: object) -> bool:
        return False

    def __ne__(self, other: object) -> bool:
        return True

    __hash__ = str.__hash__


@pytest.mark.parametrize(
    ("condition", "aloof", "plain"),
    [
        (ResourceAttribute("status").equals(SubjectAttribute("own")), Aloof("draft"), "draft"),
        (ResourceAttribute("owner_id").equals(SubjectAttribute("own")), Aloof("7"), "7"),
        (
            ResourceAttribute("status").is_in(SubjectAttribute("own")),
            [Aloof("draft"), "archived"],
            ["draft", "archived"],
        ),
        (
            ResourceAttribute("readers").superset_of(SubjectAttribute("own")),
            [Aloof("ada"), "bob"],
            ["ada", "bob"],
        ),
    ],
)
def test_a_text_is_its_characters_whatever_its_class_says(
    condition: Comparison, aloof: object, plain: object
) -> None:
    engine = AuthorizationEngine([rule(condition)])
    readers = ResourceField("readers", FieldType.STRING, many=True)
    schema = replace(SCHEMA, attributes={**SCHEMA.attributes, "readers": readers})

    filters = [
        engine.resource_filter(Subject("7", attributes={"own": own}), READ, schema)
        for own in (aloof, plain)
    ]

    assert filters[0].predicate == filters[1].predicate
    assert not filters[0].is_never


ABOVE_THREE = ResourceAttribute("level").greater_than(3)


@pytest.mark.parametrize(
    ("rule", "wrong", "condition"),
    [
        (
            "_order_rows",
            lambda right: lambda operator, known: right(operator.removesuffix("e"), known),
            ResourceAttribute("level").greater_than_or_equal(3),
        ),
        (
            "_listed_rows",
            lambda right: lambda column_type, values, most: right(column_type, [*values][1:], most),
            ResourceAttribute("status").is_in(["archived", "draft"]),
        ),
        (
            "_targets",
            lambda right: lambda column_type, values, most: right(column_type, [*values][1:], most),
            ResourceAttribute("readers").intersects(["ada", "bob"]),
        ),
        # One of many values that a list has to hold.
        (
            "_in_order",
            lambda right: lambda targets: right(targets)[1:],
            ResourceAttribute("readers").superset_of(["ada", "bob", "cyd", "dee", "eve", "flo"]),
        ),
        # A row with another text, which the comparison itself does not show:
        # it is as good a row as the right one.
        (
            "_equal_target",
            lambda right: lambda column_type, known: right(column_type, known.lower()),
            ResourceAttribute("status").equals("Draft"),
        ),
        # A null is neither above nor below: the policy says what comes of it.
        (
            "_Tri",
            lambda right: lambda match, no_match, either: right(match, no_match, ALWAYS),
            ABOVE_THREE,
        ),
        (
            "_Tri",
            lambda right: lambda match, no_match, either: right(match, ALWAYS, either),
            ABOVE_THREE,
        ),
    ],
)
def test_a_filter_that_disagrees_with_the_engine_is_never_given(
    monkeypatch: pytest.MonkeyPatch,
    rule: str,
    wrong: Callable[[Any], Any],
    condition: Comparison,
) -> None:
    """The filter states the operators' rules once more, and is held against them each time."""

    readers = ResourceField("readers", FieldType.STRING, nullable=False, many=True)
    schema = replace(SCHEMA, attributes={**SCHEMA.attributes, "readers": readers})
    engine = AuthorizationEngine([AttributePolicy(condition, actions={READ}, name="rule")])
    assert not engine.resource_filter(ALICE, READ, schema).is_never

    monkeypatch.setattr(filtering, rule, wrong(getattr(filtering, rule)))

    with pytest.raises(FilterNotSupported, match="This is a defect in AccessGate"):
        engine.resource_filter(ALICE, READ, schema)

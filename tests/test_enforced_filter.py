"""enforce_filter(): a filter that is also an audited decision about the list."""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from enum import Enum
from importlib import import_module
from itertools import product
from operator import attrgetter
from typing import Any

import pytest

from access_gate import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthenticatedPolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    ContextAttribute,
    Decision,
    Effect,
    ErrorMode,
    FieldType,
    FilterNotSupported,
    FunctionPolicy,
    MissEffect,
    Not,
    OwnerPolicy,
    RequestSchema,
    RequestSchemaPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.filtering import MAX_IN_VALUES, enforce_filter

READ = "document:read"
R, U = ResourceAttribute, SubjectAttribute
DOCUMENTS = ResourceSchema(
    kind="document",
    attributes={
        "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT),
        "tenant_id": ResourceField("tenant_id", FieldType.STRING),
        "status": ResourceField("status", FieldType.STRING, nullable=False),
        "level": ResourceField("level", FieldType.INTEGER),
        "groups": ResourceField("groups", FieldType.STRING, nullable=False, many=True),
    },
    identifier=ResourceField("id", FieldType.INTEGER_TEXT, nullable=False),
    absent=frozenset({"legacy"}),
)
ANN = Subject(
    "7",
    roles=frozenset({"member"}),
    attributes={"tenant_id": "acme", "groups": ["staff"], "department": "finance", "clearance": 3},
)
NOBODY = Subject("", authenticated=False)


class Trail:
    """An audit sink that keeps what it is told."""

    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


def asked(
    policies: list[Any], subject: Subject = ANN, *, context: Mapping[str, object] | None = None
) -> tuple[ResourceFilter | None, Decision]:
    """The filter, or None for a refusal, and the one decision that was audited."""

    trail = Trail()
    engine = AuthorizationEngine(policies, audit_sink=trail)
    rows: ResourceFilter | None = None
    refused: Decision | None = None
    try:
        rows = engine.enforce_filter(subject, READ, DOCUMENTS, context=context)
    except AuthorizationDenied as denied:
        refused = denied.decision
    [(_, decision)] = trail.records
    assert decision.allowed is (rows is not None)
    if refused is not None:
        assert refused == decision
        # Only who may see nothing is ever refused.
        assert engine.resource_filter(subject, READ, DOCUMENTS, context=context).is_never
    else:
        assert rows == engine.resource_filter(subject, READ, DOCUMENTS, context=context)
    assert len(trail.records) == 1
    return rows, decision


def rule(condition: Any, name: str = "rule", **options: Any) -> AttributePolicy:
    return AttributePolicy(condition, name=name, **options)


# == the list is given =======================================================


@pytest.mark.parametrize(
    ("policies", "extent"),
    [
        ([AuthenticatedPolicy()], "all"),
        ([OwnerPolicy()], "some"),
        ([rule(R("status").equals("published"))], "some"),
        # Ann belongs to no group that this could be about.
        ([rule(R("groups").intersects(U("none_yet")))], "none"),
    ],
)
def test_the_decision_says_how_much_of_the_list_there_is(policies: list[Any], extent: str) -> None:
    ann = Subject("7", attributes={"none_yet": []})

    rows, decision = asked(policies, ann)

    assert rows is not None
    assert (rows.is_always, rows.is_never) == (extent == "all", extent == "none")
    assert decision.effect is Effect.ALLOW
    assert decision.policy == "access_gate.filter"
    assert dict(decision.metadata) == {"rows": extent}


def test_the_audited_request_is_about_the_kind_and_no_resource() -> None:
    trail = Trail()
    engine = AuthorizationEngine([OwnerPolicy()], audit_sink=trail, policy_set_id="set-1")

    engine.enforce_filter(
        ANN,
        READ,
        DOCUMENTS,
        context={"path": "/documents"},
        action_attributes={"export": True},
    )

    [(request, decision)] = trail.records
    assert (request.subject, request.action) == (ANN, READ)
    assert request.resource == Resource("document")
    assert dict(request.context) == {"path": "/documents"}
    assert dict(request.action_attributes) == {"export": True}
    assert dict(decision.metadata) == {"rows": "some", "policy_set_id": "set-1"}


def test_the_function_and_the_method_are_the_same() -> None:
    engine = AuthorizationEngine([OwnerPolicy()])

    assert enforce_filter(engine, ANN, READ, DOCUMENTS) == engine.enforce_filter(
        ANN, READ, DOCUMENTS
    )


def test_a_public_list_needs_nobody_to_be_signed_in() -> None:
    rows, decision = asked([rule(R("status").equals("published"))], NOBODY)

    assert rows is not None and not rows.is_never
    assert dict(decision.metadata) == {"rows": "some"}


@pytest.mark.parametrize(
    "condition",
    [
        # A member of no group yet, and one of a group with nothing in it.
        R("groups").intersects(U("groups")),
        R("groups").contains(U("team")),
        R("status").is_in(U("groups")),
        # No row can be both, which says nothing about Ann.
        AllOf(R("owner_id").equals("7"), Not(R("owner_id").equals("7"))),
        # A number is never the text of a status.
        R("status").equals(5),
    ],
)
def test_whoever_may_see_resources_and_has_none_gets_an_empty_list(condition: Any) -> None:
    ann = Subject("7", attributes={"groups": [], "team": 5})

    rows, decision = asked([rule(condition)], ann)

    assert rows is not None and rows.is_never
    assert dict(decision.metadata) == {"rows": "none"}


def test_a_filter_that_no_row_can_meet_may_still_say_some() -> None:
    """The word is about the filter. What it finds, only the database knows."""

    rows, decision = asked([TenantBoundaryPolicy(), rule(R("tenant_id").equals("globex"))])

    assert rows is not None and not rows.is_never
    assert dict(decision.metadata) == {"rows": "some"}


def test_policies_that_exclude_each_other_give_an_empty_list() -> None:
    policies = [
        rule(R("level").equals(1), "one"),
        rule(R("level").not_equals(1), "not one"),
    ]

    rows, decision = asked(policies)

    assert rows is not None and rows.is_never
    assert dict(decision.metadata) == {"rows": "none"}


# == the list is refused =====================================================


def test_an_unverified_session_is_refused_with_its_challenge() -> None:
    rows, decision = asked([SessionAssurancePolicy(), OwnerPolicy()], NOBODY)

    assert rows is None
    assert decision.policy == "session_assurance"
    assert decision.metadata["challenge"] == {"action": "sign_in"}


def test_a_missing_role_is_refused_with_the_reason_of_that_policy() -> None:
    rows, decision = asked([OwnerPolicy(), RolePolicy({"auditor"})])

    assert rows is None
    assert (decision.policy, decision.reason) == (
        "role",
        "The subject lacks a required role.",
    )


def test_a_subject_without_a_tenant_is_refused() -> None:
    policies = [TenantBoundaryPolicy(), AuthenticatedPolicy()]

    assert asked(policies)[0] is not None
    rows, decision = asked(policies, Subject("7"))

    assert rows is None
    assert (decision.policy, decision.reason) == ("tenant_boundary", "Tenant scope is missing.")


def test_what_a_condition_asks_of_the_subject_is_refused_with_its_evaluation() -> None:
    finance = rule(AllOf(R("status").equals("open"), U("department").equals("finance")), "finance")

    assert asked([finance])[0] is not None
    rows, decision = asked([finance], Subject("8", attributes={"department": "sales"}))

    assert rows is None
    assert decision.policy == "finance"
    assert decision.metadata["condition_state"] == "no_match"


def test_a_missing_attribute_of_the_subject_is_named_and_not_one_of_the_resource() -> None:
    rows, decision = asked([rule(R("groups").intersects(U("groups")))], Subject("8"))

    assert rows is None
    assert decision.metadata["condition_state"] == "indeterminate"
    evaluation = decision.metadata["evaluation"]
    assert isinstance(evaluation, Mapping)
    assert evaluation["issue"] == "missing_right_operand"
    assert evaluation["right"] == "subject.attributes.groups"

    # Nor the identifier of the resource, which a list has none of either.
    identifier = AttributeRef(AttributeSource.RESOURCE, "id")
    _, decision = asked([rule(identifier.is_in(U("pinned")))], Subject("8"))
    evaluation = decision.metadata["evaluation"]
    assert isinstance(evaluation, Mapping)
    assert evaluation["right"] == "subject.attributes.pinned"


def test_a_schema_needs_no_identifier() -> None:
    notes = ResourceSchema("note", {"tenant_id": ResourceField("tenant_id", FieldType.STRING)})
    engine = AuthorizationEngine([TenantBoundaryPolicy(), AuthenticatedPolicy()])

    assert not engine.enforce_filter(ANN, READ, notes).is_never
    with pytest.raises(AuthorizationDenied) as refused:
        engine.enforce_filter(Subject("8"), READ, notes)
    assert refused.value.decision.reason == "Tenant scope is missing."


@pytest.mark.parametrize(
    ("condition", "attributes"),
    [
        (R("level").less_than(U("clearance")), {"clearance": "high"}),
        (R("groups").intersects(U("groups")), {"groups": "staff"}),
        (R("status").is_in(U("statuses")), {"statuses": 5}),
    ],
)
def test_an_attribute_that_no_resource_can_be_compared_with_is_refused(
    condition: Any, attributes: dict[str, object]
) -> None:
    """That is a mistake in the subject's data, which an empty list would hide."""

    rows, decision = asked([rule(condition)], Subject("7", attributes=attributes))

    assert rows is None
    assert decision.metadata["condition_state"] == "indeterminate"


def test_the_first_policy_that_denies_the_subject_is_reported() -> None:
    policies = [
        rule(R("status").equals("published"), "first"),
        rule(ContextAttribute("office").equals(True), "second"),
        RolePolicy({"auditor"}),
    ]

    _, decision = asked(policies, context={"office": False})

    assert decision.policy == "second"


def test_a_deny_rule_about_the_subject_is_refused() -> None:
    blocked = rule(
        U("blocked").equals(True),
        "blocked",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
        on_indeterminate=MissEffect.ABSTAIN,
    )

    assert asked([blocked, OwnerPolicy()])[0] is not None
    rows, decision = asked([blocked, OwnerPolicy()], Subject("7", attributes={"blocked": True}))

    assert rows is None
    assert decision.policy == "blocked"


@pytest.mark.parametrize(
    "policies",
    [
        [],
        [RolePolicy({"auditor"}, on_miss=MissEffect.ABSTAIN)],
        [OwnerPolicy(actions={"document:write"})],
        [rule(R("status").equals("published"), actions={"document:write"})],
        [TenantBoundaryPolicy()],
        [
            rule(
                U("department").equals("sales"),
                on_no_match=MissEffect.ABSTAIN,
                on_indeterminate=MissEffect.ABSTAIN,
            )
        ],
    ],
)
def test_an_action_that_no_policy_allows_is_refused(policies: list[Any]) -> None:
    rows, decision = asked(policies)

    assert rows is None
    assert decision.policy == "access_gate.default_deny"


@pytest.mark.parametrize("policy", [OwnerPolicy(), OwnerPolicy(on_miss=MissEffect.ABSTAIN)])
def test_nobody_owns_nothing_and_is_refused(policy: OwnerPolicy) -> None:
    rows, decision = asked([policy], NOBODY)

    assert rows is None
    assert decision.policy in {"owner", "access_gate.default_deny"}


def test_whoever_is_not_signed_in_gets_no_empty_list() -> None:
    anonymous = Subject("", authenticated=False, attributes={"groups": []})

    rows, decision = asked([rule(R("groups").intersects(U("groups")))], anonymous)

    assert rows is None
    assert decision.policy == "access_gate.default_deny"


def test_an_attribute_that_no_resource_carries_is_no_reason_to_expect_any() -> None:
    policies = [OwnerPolicy(owner_attribute="legacy")]

    rows, decision = asked(policies)

    assert rows is None
    assert decision.policy == "owner"


# == policies that are asked once ============================================


def test_a_policy_of_ones_own_refuses_with_its_own_decision() -> None:
    calls: list[str] = []

    def hours(request: AuthorizationRequest) -> Decision:
        calls.append(request.action)
        return Decision.deny("Closed.", policy="hours", metadata={"opens": 9})

    trail = Trail()
    engine = AuthorizationEngine([OwnerPolicy(), FunctionPolicy("hours", hours)], audit_sink=trail)

    with pytest.raises(AuthorizationDenied, match="Closed"):
        engine.enforce_filter(ANN, READ, DOCUMENTS, resource_independent={"hours"})

    assert calls == [READ]
    [(_, decision)] = trail.records
    assert decision == Decision.deny("Closed.", policy="hours", metadata={"opens": 9})


def test_a_policy_that_fails_follows_the_error_mode() -> None:
    def broken(request: AuthorizationRequest) -> Decision:
        raise ConnectionError("no answer")

    policies = [OwnerPolicy(), FunctionPolicy("remote", broken)]

    def engine(mode: ErrorMode, trail: Trail) -> AuthorizationEngine:
        return AuthorizationEngine(policies, audit_sink=trail, policy_error_mode=mode)

    trail = Trail()
    with pytest.raises(AuthorizationDenied):
        engine(ErrorMode.DENY, trail).enforce_filter(
            ANN, READ, DOCUMENTS, resource_independent=["remote"]
        )
    [(request, refused)] = trail.records
    assert refused.policy == "remote"
    assert dict(refused.metadata) == {"error_type": "ConnectionError"}
    # In the words of the engine, for one resource.
    assert refused == AuthorizationEngine(policies[1:]).decide(request)

    trail = Trail()
    rows = engine(ErrorMode.IGNORE, trail).enforce_filter(
        ANN, READ, DOCUMENTS, resource_independent=["remote"]
    )
    assert not rows.is_never
    [(_, allowed)] = trail.records
    assert dict(allowed.metadata) == {"rows": "some", "ignored_policy_errors": ("remote",)}

    trail = Trail()
    with pytest.raises(ConnectionError):
        engine(ErrorMode.RAISE, trail).enforce_filter(
            ANN, READ, DOCUMENTS, resource_independent=["remote"]
        )
    assert trail.records == []


def test_texts_of_an_enum_are_text() -> None:
    """In the decision as well, where a sink might write what they are."""

    class Name(str, Enum):
        READ = "document:read"
        REMOTE = "remote"
        DOCUMENT = "document"
        STATUS = "status"

    class Remote:
        name = Name.REMOTE

        def evaluate(self, request: AuthorizationRequest) -> Decision:
            raise ConnectionError("no answer")

    trail = Trail()
    engine = AuthorizationEngine(
        [
            Remote(),
            rule(R(Name.STATUS).equals("published"), actions={Name.READ}),
        ],
        audit_sink=trail,
        policy_error_mode=ErrorMode.IGNORE,
    )
    columns = {Name.STATUS: ResourceField("status", FieldType.STRING)}

    rows = engine.enforce_filter(
        ANN, Name.READ, ResourceSchema(Name.DOCUMENT, columns), resource_independent=[Name.REMOTE]
    )

    assert rows.describe() == "status eq ?"
    [(_, decision)] = trail.records
    [ignored] = decision.metadata["ignored_policy_errors"]  # type: ignore[misc]
    assert (ignored, type(ignored)) == ("remote", str)


ENTRIES = [
    ("access_gate.filtering", "resource_filter"),
    ("access_gate.filtering", "enforce_filter"),
    ("access_gate.engine", "AuthorizationEngine.resource_filter"),
    ("access_gate.engine", "AuthorizationEngine.enforce_filter"),
    ("access_gate.policy_source", "ManagedPolicySet.resource_filter"),
    ("access_gate.policy_source", "ManagedPolicySet.enforce_filter"),
    ("access_gate.adapters.django", "DjangoAuthorizer.resource_filter"),
    ("access_gate.adapters.django", "DjangoAuthorizer.aresource_filter"),
    ("access_gate.adapters.django", "DjangoAuthorizer.require_filter"),
    ("access_gate.adapters.drf", "FilteredAction"),
    ("access_gate.adapters.drf", "filtered_action"),
    ("access_gate.adapters.fastapi", "FastAPIAuthorizer.resource_filter"),
    ("access_gate.adapters.fastapi", "FastAPIAuthorizer.require_filter"),
    ("access_gate.adapters.flask", "FlaskAuthorizer.resource_filter"),
    ("access_gate.adapters.flask", "FlaskAuthorizer.require_filter"),
]


@pytest.mark.parametrize(("module", "name"), ENTRIES, ids=[name for _, name in ENTRIES])
def test_every_way_to_a_filter_has_the_same_options(module: str, name: str) -> None:
    pytest.importorskip({"drf": "rest_framework"}.get(module.rpartition(".")[2], "access_gate"))
    try:
        entry = attrgetter(name)(import_module(module))
    except ImportError as missing:
        pytest.skip(str(missing))
    options = inspect.signature(entry).parameters

    assert options["resource_independent"].default == ()
    assert options["max_in_values"].default == MAX_IN_VALUES


# == the request schema ======================================================

SCHEMA = RequestSchema(
    {
        "schema_version": "access_gate.request_schema.v1",
        "subject": {
            "attributes": {
                "department": {"type": "string", "enum": ["finance"]},
                "groups": {"type": "array", "items": "string", "optional": True},
                "tenant_id": {"type": "string", "optional": True},
                "clearance": {"type": "integer", "optional": True},
            }
        },
        "resources": {
            "document": {
                "attributes": {
                    "owner_id": {"type": ["string", "null"]},
                    "tenant_id": {"type": ["string", "null"]},
                    "status": {"type": "string", "enum": ["draft", "published"]},
                    "level": {"type": ["integer", "null"]},
                    "groups": {"type": "array", "items": "string"},
                    "legacy": {"type": "string", "optional": True},
                }
            }
        },
    }
)


def test_a_subject_that_does_not_conform_is_refused_with_the_violation() -> None:
    policies = [RequestSchemaPolicy(SCHEMA), OwnerPolicy()]

    assert asked(policies)[0] is not None
    rows, decision = asked(policies, Subject("7", attributes={"department": "sales"}))

    assert rows is None
    assert decision.policy == "request_schema"
    [violation] = decision.metadata["violations"]  # type: ignore[misc]
    assert violation["path"] == "subject.attributes.department"


# == what cannot be asked ====================================================


def test_policies_that_make_no_filter_raise_and_nothing_is_audited() -> None:
    trail = Trail()
    custom = FunctionPolicy("custom", lambda request: None)
    engine = AuthorizationEngine([custom], audit_sink=trail)

    with pytest.raises(FilterNotSupported, match="custom"):
        engine.enforce_filter(ANN, READ, DOCUMENTS)

    assert trail.records == []


@pytest.mark.parametrize(
    "options",
    [
        {"schema": object()},
        {"resource_independent": "owner"},
        {"action": ""},
    ],
)
def test_wrong_arguments_raise(options: dict[str, Any]) -> None:
    engine = AuthorizationEngine([OwnerPolicy()])
    given = {"action": READ, "schema": DOCUMENTS, **options}

    with pytest.raises(TypeError):
        engine.enforce_filter(ANN, given.pop("action"), given.pop("schema"), **given)


# == the audit sink ==========================================================


class Full:
    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        raise OSError("disk full")


def test_a_list_that_cannot_be_audited_is_refused() -> None:
    def engine(mode: ErrorMode) -> AuthorizationEngine:
        return AuthorizationEngine([OwnerPolicy()], audit_sink=Full(), audit_error_mode=mode)

    with pytest.raises(AuthorizationDenied) as refused:
        engine(ErrorMode.DENY).enforce_filter(ANN, READ, DOCUMENTS)
    assert refused.value.decision.policy == "access_gate.audit"
    with pytest.raises(OSError, match="disk full"):
        engine(ErrorMode.RAISE).enforce_filter(ANN, READ, DOCUMENTS)
    assert not engine(ErrorMode.IGNORE).enforce_filter(ANN, READ, DOCUMENTS).is_never


# == other engines ===========================================================


def test_a_shadow_engine_decides_lists_by_its_own_policies_alone() -> None:
    from access_gate import ShadowAuthorizationEngine

    trail = Trail()
    seen: list[object] = []
    shadow = ShadowAuthorizationEngine(
        [OwnerPolicy()],
        candidate=AuthorizationEngine([RolePolicy({"auditor"})]),
        observer=seen.append,
        report_matches=True,
        audit_sink=trail,
    )

    rows = shadow.enforce_filter(ANN, READ, DOCUMENTS)

    assert rows == AuthorizationEngine([OwnerPolicy()]).resource_filter(ANN, READ, DOCUMENTS)
    assert len(trail.records) == 1
    # Two filters can differ and match the same rows, so nothing is compared.
    assert seen == []


# == every combination of small policies =====================================

PIECES: dict[str, Any] = {
    "owner": lambda: OwnerPolicy(on_miss=MissEffect.ABSTAIN),
    "owner only": OwnerPolicy,
    "tenant": TenantBoundaryPolicy,
    "auditor": lambda: RolePolicy({"auditor"}, on_miss=MissEffect.ABSTAIN),
    "member": lambda: RolePolicy({"member"}, name="member"),
    "shared": lambda: rule(
        R("groups").intersects(U("groups")),
        "shared",
        on_no_match=MissEffect.ABSTAIN,
        on_indeterminate=MissEffect.ABSTAIN,
    ),
    "finance": lambda: rule(
        AnyOf(U("department").equals("finance"), R("status").equals("published")), "finance"
    ),
    "not archived": lambda: rule(
        R("status").equals("archived"),
        "archived",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
        on_indeterminate=MissEffect.ABSTAIN,
    ),
}
SUBJECTS = [
    ANN,
    NOBODY,
    Subject("8"),
    Subject("8", roles=frozenset({"auditor"}), attributes={"tenant_id": "acme"}),
    Subject("9", roles=frozenset({"member"}), attributes={"tenant_id": "", "groups": []}),
    Subject("7", attributes={"department": "sales", "groups": ["staff"], "tenant_id": "globex"}),
]
RESOURCES = [
    Resource(
        "document",
        "1",
        {
            "owner_id": owner,
            "tenant_id": tenant,
            "status": status,
            "level": 1,
            "groups": groups,
        },
    )
    for owner, tenant, status, groups in product(
        ("7", "8", None), ("acme", "globex", None), ("published", "archived"), ((), ("staff",))
    )
]


@pytest.mark.parametrize("subject", SUBJECTS, ids=range(len(SUBJECTS)))
def test_only_who_may_see_no_resource_is_refused(subject: Subject) -> None:
    names = sorted(PIECES)
    for first, second, third in product(names, repeat=3):
        if len({first, second, third}) == 2:
            continue  # Two and one: the same as two different ones.
        policies = [PIECES[name]() for name in dict.fromkeys((first, second, third))]
        if len({policy.name for policy in policies}) < len(policies):
            continue
        engine = AuthorizationEngine(policies)
        visible = [
            resource for resource in RESOURCES if engine.authorize(subject, READ, resource).allowed
        ]

        rows, decision = asked(policies, subject)

        if visible:
            assert rows is not None, (first, second, third)
            assert [resource for resource in RESOURCES if rows.matches(resource)] == visible
        elif rows is None and decision.policy != "access_gate.default_deny":
            # The policy that is blamed denies the subject every resource.
            [blamed] = [policy for policy in policies if policy.name == decision.policy]
            for resource in RESOURCES:
                verdict = blamed.evaluate(AuthorizationRequest(subject, READ, resource))
                assert verdict is not None and not verdict.allowed

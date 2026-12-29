"""Proving invariants of a policy set for every request."""

from __future__ import annotations

import json
import math
import random
from itertools import combinations

import pytest

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Resource,
    Subject,
)
from access_gate._proof_requests import _between, _gaps
from access_gate.abac import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    ConditionState,
    ContextAttribute,
    Effect,
    Literal,
    Not,
    OperatorRegistry,
    ResourceAttribute,
    SubjectAttribute,
    _frozen_builtin_registry,
    loads_policy,
)
from access_gate.engine import ErrorMode
from access_gate.policies import (
    AuthenticatedPolicy,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)
from access_gate.proofs import (
    INVARIANT_SCHEMA_VERSION,
    PROVED,
    UNKNOWN,
    VIOLATED,
    Invariant,
    InvariantError,
    ProofResult,
    _plain,
    compare_exactly,
    invariants_from_dict,
    prove,
)

S, R, A, C = (
    AttributeSource.SUBJECT,
    AttributeSource.RESOURCE,
    AttributeSource.ACTION,
    AttributeSource.CONTEXT,
)
ROLES = AttributeRef(S, "roles")
AUTHENTICATED = AttributeRef(S, "authenticated")
TENANT = SubjectAttribute("tenant"), ResourceAttribute("tenant")
STATUS = SubjectAttribute("status")
AMOUNT = ResourceAttribute("amount")
OPERATORS = _frozen_builtin_registry()


def engine(*policies: object, **options: object) -> AuthorizationEngine:
    return AuthorizationEngine(policies, **options)  # type: ignore[arg-type]


def one(policies: AuthorizationEngine, invariant: Invariant, **options: object) -> ProofResult:
    (result,) = prove(policies, [invariant], **options).results  # type: ignore[arg-type]
    return result


def breaks(policies: AuthorizationEngine, result: ProofResult) -> bool:
    """Whether the counterexample is a real request that really breaks the invariant."""

    request, invariant = result.counterexample, result.invariant
    assert request is not None
    assert invariant.actions is None or request.action in invariant.actions
    if invariant.when is not None:
        assert invariant.when.evaluate(request, OPERATORS).state is ConditionState.MATCH
    return policies.decide(request).effect is not invariant.expect


SHOP = engine(
    AttributePolicy(ROLES.contains("admin"), actions=["document:delete"], name="admins delete"),
    AttributePolicy(
        ROLES.intersects(["editor", "admin"]), actions=["document:edit"], name="editors edit"
    ),
    AttributePolicy(TENANT[0].not_equals(TENANT[1]), match_effect=Effect.DENY, name="tenant wall"),
    AttributePolicy(
        STATUS.is_in(["suspended", "banned"]), match_effect=Effect.DENY, name="suspended"
    ),
    AttributePolicy(AMOUNT.less_than(1000), actions=["payment:approve"], name="small payments"),
    AuthenticatedPolicy(actions=["document:read"]),
)


# -- the three answers ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "invariant",
    [
        Invariant(
            "only admins delete",
            expect="deny",
            actions=["document:delete"],
            when=Not(ROLES.contains("admin")),
        ),
        Invariant("the tenant wall holds", expect="deny", when=TENANT[0].not_equals(TENANT[1])),
        Invariant(
            "a suspended account does nothing", expect="deny", when=STATUS.equals("suspended")
        ),
        Invariant(
            "large payments are not approved here",
            expect=Effect.DENY,
            actions=["payment:approve"],
            when=AMOUNT.greater_than_or_equal(1000),
        ),
        Invariant("an action nobody named is denied", expect="deny", actions=["launch"]),
        Invariant(
            "nobody reads without signing in",
            expect="deny",
            actions=["document:read"],
            when=AUTHENTICATED.equals(False),
        ),
    ],
    ids=lambda invariant: invariant.name,
)
def test_an_invariant_that_holds_is_proved(invariant: Invariant) -> None:
    result = one(SHOP, invariant)

    assert (result.status, result.proved, result.vacuous) == (PROVED, True, False)
    assert result.counterexample is None and result.limits == ()
    assert 0 < result.requests_applied <= result.requests_checked


def test_an_invariant_that_does_not_hold_comes_with_a_real_request() -> None:
    editors = one(
        SHOP,
        Invariant(
            "only admins edit",
            expect="deny",
            actions=["document:edit"],
            when=Not(ROLES.contains("admin")),
        ),
    )
    assert editors.status == VIOLATED and breaks(SHOP, editors)
    assert editors.counterexample.subject.roles == {"editor"}  # type: ignore[union-attr]
    assert editors.decision is not None and editors.decision.policy == "editors edit"

    # An admin of another tenant, or with no tenant at all, is stopped by the wall.
    admins = one(
        SHOP,
        Invariant(
            "admins always delete",
            expect="allow",
            actions=["document:delete"],
            when=ROLES.contains("admin"),
        ),
    )
    assert admins.status == VIOLATED and breaks(SHOP, admins)
    assert admins.decision.policy == "tenant wall"  # type: ignore[union-attr]

    # One past the limit is found, not only values far from it.
    off_by_one = one(
        SHOP,
        Invariant(
            "payments from 999 up are refused",
            expect="deny",
            actions=["payment:approve"],
            when=AMOUNT.greater_than_or_equal(999),
        ),
    )
    assert off_by_one.status == VIOLATED and breaks(SHOP, off_by_one)
    assert off_by_one.counterexample.resource.attributes["amount"] == 999  # type: ignore[union-attr]


def test_the_default_deny_is_proved_and_an_allow_everything_is_not() -> None:
    nothing = engine()
    assert one(nothing, Invariant("all is denied", expect="deny")).proved
    assert one(nothing, Invariant("something is allowed", expect="allow")).status == VIOLATED

    open_door = (
        engine(AttributePolicy(Literal(1).equals(1), name="open"))
        if False
        else engine(AttributePolicy(Comparison(Literal(1), "eq", Literal(1)), name="open"))
    )
    assert one(open_door, Invariant("all is allowed", expect="allow")).proved
    assert one(open_door, Invariant("all is denied", expect="deny")).status == VIOLATED


def test_an_invariant_that_applies_to_nothing_is_proved_and_says_so() -> None:
    never = Invariant(
        "contradiction",
        expect="allow",
        when=AllOf(STATUS.equals("a"), STATUS.equals("b")),
    )
    result = one(SHOP, never)
    assert result.proved and result.vacuous and result.requests_applied == 0
    assert result.to_dict()["vacuous"] is True


def test_an_absent_attribute_does_not_meet_a_comparison_and_must_be_named() -> None:
    # Without a tenant on either side the wall's condition cannot be
    # evaluated; the policy denies then (on_indeterminate), which this proves.
    absent = Invariant(
        "no tenant, no access",
        expect="deny",
        when=AnyOf(TENANT[0].does_not_exist(), TENANT[1].does_not_exist()),
    )
    assert one(SHOP, absent).proved

    lenient = engine(
        AttributePolicy(
            TENANT[0].not_equals(TENANT[1]),
            match_effect=Effect.DENY,
            on_indeterminate=MissEffect.ABSTAIN,
            name="lenient wall",
        ),
        AuthenticatedPolicy(),
    )
    result = one(lenient, absent)
    assert result.status == VIOLATED and breaks(lenient, result)


# -- what a request can hold ---------------------------------------------------------------------


def test_numbers_are_tried_at_below_between_and_above_every_bound() -> None:
    assert _gaps([]) == [0] and _gaps([], 3) == [0, 1, 2]
    assert _gaps([10]) == [0, 11]
    assert _gaps([0, 1]) == [-1, 0.5, 2]
    # Nothing lies between neighbouring floats, below minus infinity or above infinity.
    assert _between(1.0, math.nextafter(1.0, 2.0), 1) == []
    assert _between(None, -math.inf, 1) == _between(math.inf, None, 1) == []
    assert _between(-math.inf, 5, 1) == [0] and _between(-math.inf, -5, 2) == [-7, -6]
    assert _between(5, math.inf, 2) == [6, 7]
    # Integers no float can hold are still told apart.
    huge = 10**400
    assert _between(huge, huge + 2, 1) == [huge + 1]
    assert _between(huge, None, 2) == [huge + 1, huge + 2]
    assert _between(huge, huge + 1, 1) == [] and _between(2**53, 2**53 + 1, 1) == []
    # As many as there are, where these are fewer than are asked for.
    near = [math.nextafter(1.0, 2.0)]
    near.append(math.nextafter(near[0], 2.0))
    assert _between(1.0, math.nextafter(near[1], 2.0), 5) == near
    assert _between(2**53, 2**53 + 3, 5) == [2**53 + 1, 2**53 + 2]

    banded = engine(
        AttributePolicy(
            AllOf(AMOUNT.greater_than(10), AMOUNT.less_than_or_equal(20)), name="in the band"
        )
    )
    inside = Invariant(
        "inside", expect="allow", when=AllOf(AMOUNT.greater_than(10), AMOUNT.less_than(20))
    )
    assert one(banded, inside).proved
    edge = one(banded, Invariant("from ten", expect="allow", when=AMOUNT.greater_than_or_equal(10)))
    assert edge.status == VIOLATED and breaks(banded, edge)
    text = one(banded, Invariant("text is no amount", expect="deny", when=AMOUNT.equals("15")))
    assert text.proved


def test_values_that_no_comparison_can_evaluate_are_tried() -> None:
    # A NaN makes every comparison indeterminate; this policy then abstains
    # and the allow below it stands.
    fragile = engine(
        AttributePolicy(
            STATUS.not_equals("active"),
            match_effect=Effect.DENY,
            on_indeterminate=MissEffect.ABSTAIN,
            name="inactive",
        ),
        AuthenticatedPolicy(),
    )
    result = one(
        fragile,
        Invariant("only active accounts", expect="deny", when=Not(STATUS.equals("active"))),
    )
    # ``when`` is itself indeterminate for a NaN, so it does not apply there.
    assert result.proved
    present = one(
        fragile,
        Invariant(
            "a status is required",
            expect="deny",
            when=Not(AllOf(STATUS.exists(), STATUS.equals("active"))),
        ),
    )
    assert present.status == VIOLATED and breaks(fragile, present)


def test_two_attributes_compared_with_each_other() -> None:
    owner = engine(
        AttributePolicy(AttributeRef(S, "id").equals(ResourceAttribute("owner")), name="owners")
    )
    strangers = Invariant(
        "not the owner",
        expect="deny",
        when=AttributeRef(S, "id").not_equals(ResourceAttribute("owner")),
    )
    result = one(owner, strangers)
    # Whatever the owner is, only text can equal an identifier.
    assert result.proved and result.assumptions == ()
    free = one(
        engine(AttributePolicy(TENANT[0].equals(TENANT[1]), name="same tenant")),
        Invariant("another tenant", expect="deny", when=TENANT[0].not_equals(TENANT[1])),
    )
    assert free.proved and "compared with each other" in free.assumptions[0]

    # An empty owner equals the empty identifier of a subject that is not signed in.
    anonymous = one(owner, Invariant("signed out", expect="deny", when=AUTHENTICATED.equals(False)))
    assert anonymous.status == VIOLATED and breaks(owner, anonymous)
    assert anonymous.counterexample.subject.identifier == ""  # type: ignore[union-attr]

    # Two absent facts are not equal: null on both sides is indeterminate.
    nulls = engine(AttributePolicy(TENANT[0].equals(TENANT[1]), name="same tenant"))
    both_null = Invariant(
        "null tenants",
        expect="deny",
        when=AllOf(TENANT[0].equals(None), TENANT[1].equals(None)),
    )
    assert one(nulls, both_null).proved


def test_roles_are_tried_in_every_combination_a_policy_can_tell_apart() -> None:
    staff = engine(
        RolePolicy(["editor", "admin"], actions=["edit"], name="staff"),
        RolePolicy(["admin", "auditor"], actions=["export"], require_all=True, name="both"),
        AttributePolicy(ROLES.subset_of(["viewer"]), actions=["view"], name="viewers only"),
    )
    assert one(
        staff,
        Invariant(
            "edit needs a role",
            expect="deny",
            actions=["edit"],
            when=Not(ROLES.intersects(["editor", "admin"])),
        ),
    ).proved
    assert one(
        staff,
        Invariant(
            "export needs both",
            expect="deny",
            actions=["export"],
            when=Not(ROLES.superset_of(["admin", "auditor"])),
        ),
    ).proved
    lone = one(
        staff,
        Invariant(
            "admins export", expect="allow", actions=["export"], when=ROLES.contains("admin")
        ),
    )
    assert lone.status == VIOLATED and "auditor" not in lone.counterexample.subject.roles  # type: ignore[union-attr]
    # A role no policy names matters to subset_of.
    extra = one(
        staff,
        Invariant("viewers view", expect="allow", actions=["view"], when=ROLES.contains("viewer")),
    )
    assert extra.status == VIOLATED and breaks(staff, extra)
    assert len(extra.counterexample.subject.roles) == 2  # type: ignore[union-attr]


def test_an_action_no_policy_names_stands_for_every_other_action() -> None:
    wide = engine(AttributePolicy(ROLES.contains("admin"), name="admins do anything"))
    result = one(wide, Invariant("only named actions", expect="deny", when=ROLES.contains("admin")))
    assert result.status == VIOLATED and breaks(wide, result)

    by_name = engine(
        AttributePolicy(AttributeRef(A, "name").is_in(["read", "list"]), name="reading")
    )
    assert one(by_name, Invariant("writes are denied", expect="deny", actions=["write"])).proved
    assert one(
        by_name, Invariant("reads are allowed", expect="allow", actions=["read", "list"])
    ).proved
    other = one(by_name, Invariant("all is allowed", expect="allow"))
    assert other.status == VIOLATED and other.counterexample.action not in ("read", "list")  # type: ignore[union-attr]


def test_a_request_without_a_resource_is_one_of_the_cases() -> None:
    kinds = engine(
        AttributePolicy(
            AttributeRef(R, "kind").not_equals("secret"),
            on_indeterminate=MissEffect.ABSTAIN,
            name="not secret",
        )
    )
    assert one(
        kinds, Invariant("secrets", expect="deny", when=AttributeRef(R, "kind").equals("secret"))
    ).proved
    assert one(
        kinds,
        Invariant("no resource", expect="deny", when=AttributeRef(R, "kind").does_not_exist()),
    ).proved
    assert one(
        kinds,
        Invariant(
            "anything else", expect="allow", when=AttributeRef(R, "kind").not_equals("secret")
        ),
    ).proved


def test_nested_context_and_action_attributes() -> None:
    zoned = engine(
        AttributePolicy(
            AllOf(
                ContextAttribute("network.zone").equals("office"),
                AttributeRef(A, "attributes.risk").less_than(3),
            ),
            name="low risk from the office",
        )
    )
    assert one(
        zoned,
        Invariant(
            "elsewhere", expect="deny", when=Not(ContextAttribute("network.zone").equals("office"))
        ),
    ).proved
    result = one(
        zoned,
        Invariant("office", expect="allow", when=ContextAttribute("network.zone").equals("office")),
    )
    assert result.status == VIOLATED and breaks(zoned, result)


# -- unknown, never proved -----------------------------------------------------------------------


class _Custom:
    def evaluate(self, request, operators):  # type: ignore[no-untyped-def]
        return STATUS.equals("ok").evaluate(request, operators)

    def to_dict(self) -> dict[str, object]:
        return {"type": "custom"}


class _Strategy:
    def combine(self, request, decisions):  # type: ignore[no-untyped-def]
        return Decision.deny("no", policy="strategy")


class _Engine(AuthorizationEngine):
    pass


def _unknown_cases() -> list[tuple[str, AuthorizationEngine, str]]:
    registry = OperatorRegistry({"eq": lambda left, right: True})
    ok = AttributePolicy(STATUS.equals("ok"), name="ok")
    return [
        ("a function", engine(FunctionPolicy("fn", lambda request: None)), "FunctionPolicy"),
        ("a custom condition", engine(AttributePolicy(_Custom(), name="custom")), "_Custom"),  # type: ignore[arg-type]
        (
            "a custom operator",
            engine(AttributePolicy(STATUS.equals("ok"), operators=registry, name="odd")),
            "custom operator 'eq'",
        ),
        ("another strategy", engine(ok, strategy=_Strategy()), "_Strategy"),  # type: ignore[arg-type]
        ("an engine subclass", _Engine([ok]), "_Engine"),
        # A name with a dot in it, which is no path for a condition.
        ("an owner.id", engine(OwnerPolicy(owner_attribute="owner.id")), "a dot in its name"),
        (
            "an org.id",
            engine(TenantBoundaryPolicy(subject_attribute="org.id")),
            "a dot in its name",
        ),
        (
            "a session under a.b",
            engine(SessionAssurancePolicy(context_key="a.b")),
            "a name with a dot in it",
        ),
        (
            "a session that a condition reads",
            engine(
                SessionAssurancePolicy(),
                AttributePolicy(ContextAttribute("session_assurance").contains("x"), name="keys"),
            ),
            "compares the evidence of a session",
        ),
        (
            "an attribute inside another",
            engine(
                AttributePolicy(
                    AllOf(ContextAttribute("a").equals(1), ContextAttribute("a.b").equals(1)),
                    name="n",
                )
            ),
            "one lies inside the other",
        ),
        (
            "all attributes as one value",
            engine(AttributePolicy(AttributeRef(S, "attributes").equals(1), name="whole")),
            "read as one value",
        ),
        (
            "a list compared for equality",
            engine(AttributePolicy(STATUS.equals(["a", "b"]), name="l")),
            "not a single value",
        ),
        (
            "roles compared with an attribute",
            engine(AttributePolicy(ROLES.equals(ResourceAttribute("roles")), name="rr")),
            "taken as one value",
        ),
        (
            "roles looked for in an attribute",
            engine(AttributePolicy(ROLES.is_in(ResourceAttribute("roles")), name="rr")),
            "a list inside a list",
        ),
        (
            "a list looked for in a list",
            engine(AttributePolicy(SubjectAttribute("groups").contains(["a"]), name="g")),
            "other than a single value",
        ),
        (
            "a list of lists",
            engine(AttributePolicy(SubjectAttribute("groups").intersects([["a"]]), name="g")),
            "other than a list of values",
        ),
        (
            "a list that is also one value",
            engine(
                AttributePolicy(
                    AllOf(
                        SubjectAttribute("groups").contains("a"),
                        SubjectAttribute("groups").equals(ResourceAttribute("groups")),
                    ),
                    name="g",
                )
            ),
            "is also compared as one value",
        ),
    ]


@pytest.mark.parametrize(
    ("policies", "expected"),
    [case[1:] for case in _unknown_cases()],
    ids=[case[0] for case in _unknown_cases()],
)
def test_what_cannot_be_worked_out_for_every_request_is_never_proved(
    policies: AuthorizationEngine, expected: str
) -> None:
    result = one(
        policies,
        Invariant(
            "an action nobody named",
            expect="deny",
            actions=["launch"],
            when=Not(STATUS.equals("ok")),
        ),
    )

    assert result.status in (UNKNOWN, VIOLATED)
    if result.status == UNKNOWN:
        assert any(expected in limit for limit in result.limits), result.limits
        assert not result.proved and result.counterexample is None
    else:
        assert breaks(policies, result)


def test_a_counterexample_is_still_found_among_policies_that_are_not_analysed() -> None:
    def fn(allows) -> AuthorizationEngine:  # type: ignore[no-untyped-def]
        return engine(
            FunctionPolicy(
                "fn", lambda request: Decision.allow("fn", policy="fn") if allows(request) else None
            )
        )

    # The invariant alone cannot tell the two apart. The function does, and
    # each value that something names is tried.
    status = Invariant("a or b", expect="deny", when=STATUS.is_in(["a", "b"]))
    for value in ("a", "b"):
        picky = fn(lambda request, value=value: request.subject.attributes["status"] == value)
        result = one(picky, status)
        assert result.status == VIOLATED and breaks(picky, result)
        assert result.counterexample.subject.attributes["status"] == value  # type: ignore[union-attr]

    # So is every set of the roles that are named, and one that is not.
    staff = Invariant("staff", expect="deny", when=ROLES.intersects(["admin", "editor"]))
    for size in (1, 2, 3):
        crowd = fn(lambda request, size=size: len(request.subject.roles) == size)
        result = one(crowd, staff)
        assert result.status == VIOLATED and breaks(crowd, result)

    # What nothing but the function reads is not found, and that is not hidden.
    hidden = fn(lambda request: "vip" in request.subject.attributes)
    assert one(hidden, status).status == UNKNOWN
    assert one(hidden, status, max_requests=1).status == UNKNOWN


def test_a_policy_for_another_action_does_not_stand_in_the_way() -> None:
    mixed = engine(
        FunctionPolicy("fn", lambda request: None, actions=["export"]),
        AttributePolicy(ROLES.contains("admin"), actions=["delete"], name="admins"),
    )
    assert one(
        mixed,
        Invariant("delete", expect="deny", actions=["delete"], when=Not(ROLES.contains("admin"))),
    ).proved
    assert one(mixed, Invariant("export", expect="deny", actions=["export"])).status == UNKNOWN
    assert (
        one(mixed, Invariant("anything", expect="deny", when=Not(ROLES.contains("admin")))).status
        == UNKNOWN
    )


def test_too_many_cases_is_unknown_and_a_counterexample_can_still_turn_up() -> None:
    # Eight attributes that must all differ from each other.
    names = [SubjectAttribute(f"a{index}") for index in range(8)]
    wide = engine(
        AttributePolicy(
            AllOf(*(one.not_equals(other) for one, other in combinations(names, 2))), name="wide"
        )
    )
    never = Invariant("never", expect="deny", when=names[0].equals("x"))
    result = one(wide, never, max_requests=40)
    assert result.status == UNKNOWN and 0 < result.requests_checked <= 40
    assert "more cases to look at than max_requests allows, which is 40" in result.limits[-1]
    assert "subject.attributes.a0, subject.attributes.a1" in result.limits[-1]
    found = one(wide, Invariant("always", expect="allow"), max_requests=5)
    assert found.status == VIOLATED and breaks(wide, found)
    # There are enough by default, and one of them is all different.
    found = one(wide, never)
    assert found.status == VIOLATED and breaks(wide, found)

    # Attributes on their own do not multiply, however many there are.
    long = engine(
        AttributePolicy(
            AllOf(*(SubjectAttribute(f"a{index}").equals(index) for index in range(40))),
            name="long",
        )
    )
    first = Not(SubjectAttribute("a0").equals(0))
    assert one(long, Invariant("never", expect="deny", when=first), max_requests=500).proved

    for bad in (0, -1, True, 1.5, "10"):
        with pytest.raises(ValueError):
            prove(wide, [], max_requests=bad)  # type: ignore[arg-type]


def test_a_policy_that_raises_allows_nothing() -> None:
    def explode(request):  # type: ignore[no-untyped-def]
        raise RuntimeError("boom")

    for mode in ErrorMode:
        failing = engine(FunctionPolicy("fn", explode), policy_error_mode=mode)
        result = one(failing, Invariant("all is denied", expect="deny"))
        # Never proved (a function is not analysed), and never a counterexample.
        assert result.status == UNKNOWN
        allowed = one(failing, Invariant("all is allowed", expect="allow"))
        assert allowed.status == VIOLATED
        assert (allowed.decision is None) == (mode is ErrorMode.RAISE)
        assert "decision" in allowed.to_dict() or mode is ErrorMode.RAISE


def test_nothing_is_audited_and_the_engine_is_left_alone() -> None:
    seen: list[object] = []

    class Sink:
        def record(self, request, decision) -> None:  # type: ignore[no-untyped-def]
            seen.append(decision)

    audited = engine(AuthenticatedPolicy(), audit_sink=Sink())
    assert one(
        audited, Invariant("signed in", expect="allow", when=AUTHENTICATED.equals(True))
    ).proved
    assert seen == []
    audited.decide(AuthorizationRequest(Subject("u"), "read"))
    assert len(seen) == 1


# -- documents -----------------------------------------------------------------------------------


def test_invariants_are_read_from_a_document_and_written_back() -> None:
    document = {
        "schema_version": INVARIANT_SCHEMA_VERSION,
        "invariants": [
            {
                "name": "only admins delete",
                "description": "for the auditors",
                "actions": ["document:delete"],
                "when": Not(ROLES.contains("admin")).to_dict(),
                "expect": "deny",
            },
            {"name": "launch", "actions": ["launch"], "expect": "deny"},
            {
                "name": "everything",
                "expect": "deny",
                "actions": None,
                "when": None,
                "trusted_session": True,
            },
        ],
    }
    first, second, third = invariants_from_dict(json.loads(json.dumps(document)))

    assert (first.name, first.expect, first.actions) == (
        "only admins delete",
        Effect.DENY,
        {"document:delete"},
    )
    assert first.to_dict()["when"] == document["invariants"][0]["when"]  # type: ignore[index]
    assert second.when is None and third.actions is None
    # About every session unless it says otherwise, and it says so in a document too.
    assert [each.trusted_session for each in (first, second, third)] == [False, False, True]
    for each in (first, second, third):
        assert Invariant.from_dict(each.to_dict()).to_dict() == each.to_dict()
        assert Invariant.from_dict(each.to_dict()).trusted_session is each.trusted_session
    assert prove(SHOP, [first, second]).ok


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must be an object"),
        ({"invariants": []}, "schema_version"),
        ({"schema_version": 1, "invariants": [{}]}, "schema_version"),
        ({"schema_version": INVARIANT_SCHEMA_VERSION}, "non-empty array"),
        ({"schema_version": INVARIANT_SCHEMA_VERSION, "invariants": []}, "non-empty array"),
        ({"schema_version": INVARIANT_SCHEMA_VERSION, "invariants": [1], "x": 1}, "unknown fields"),
        (
            {"schema_version": INVARIANT_SCHEMA_VERSION, "invariants": [1]},
            "index 0: an invariant must be an object",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny", "extra": 1}],
            },
            "unknown invariant fields",
        ),
        (
            {"schema_version": INVARIANT_SCHEMA_VERSION, "invariants": [{"expect": "deny"}]},
            "needs a name",
        ),
        (
            {"schema_version": INVARIANT_SCHEMA_VERSION, "invariants": [{"name": "a"}]},
            "'allow' or 'deny'",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "maybe"}],
            },
            "'allow' or 'deny'",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny", "actions": "read"}],
            },
            "array of names",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny", "actions": []}],
            },
            "at least one",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny", "actions": [""]}],
            },
            "at least one",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny", "when": 5}],
            },
            "condition object",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny", "when": {"type": "nope"}}],
            },
            "when:",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny"}, {"name": "a", "expect": "allow"}],
            },
            "unique",
        ),
        (
            {
                "schema_version": INVARIANT_SCHEMA_VERSION,
                "invariants": [{"name": "a", "expect": "deny"}] * 1001,
            },
            "at most 1000",
        ),
    ],
)
def test_a_document_that_is_not_valid_is_refused(document: object, message: str) -> None:
    with pytest.raises(InvariantError, match=message):
        invariants_from_dict(document)


def test_an_invariant_validates_what_it_is_given() -> None:
    for options in (
        {"name": ""},
        {"name": "x" * 257},
        {"name": 5},
        {"expect": "perhaps"},
        {"actions": "read"},
        {"actions": [1]},
        {"when": "a condition"},
        {"trusted_session": 1},
    ):
        values: dict[str, object] = {"name": "n", "expect": "deny", **options}
        name = values.pop("name")
        with pytest.raises(InvariantError):
            Invariant(name, **values)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        prove(object(), [])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        prove(SHOP, ["not an invariant"])  # type: ignore[list-item]
    assert prove(SHOP, []).ok


def test_the_report_is_plain_data() -> None:
    report = prove(
        SHOP,
        [
            Invariant("launch", expect="deny", actions=["launch"]),
            Invariant(
                "launch allowed", expect="allow", actions=["launch"], when=AMOUNT.equals(math.inf)
            ),
            Invariant("fn", expect="deny", when=_Custom()),  # type: ignore[arg-type]
        ],
    )
    document = json.loads(json.dumps(report.to_dict()))

    assert (report.ok, len(report.violated), len(report.unknown)) == (False, 1, 1)
    proved, violated, unknown = document["results"]
    assert (proved["status"], violated["status"], unknown["status"]) == (PROVED, VIOLATED, UNKNOWN)
    assert violated["counterexample"]["resource"]["attributes"]["amount"] == "inf"
    assert violated["decision"]["effect"] == "deny"
    assert "counterexample" not in proved and unknown["limits"]


def test_a_policy_loaded_from_a_file_is_analysed_like_one_built_in_python() -> None:
    # Loading gives a policy a registry of its own: its built-in operators
    # must still be known as built in.
    wall = loads_policy(
        json.dumps(
            AttributePolicy(
                TENANT[0].not_equals(TENANT[1]), match_effect=Effect.DENY, name="wall"
            ).to_dict()
        )
    )
    result = one(
        engine(wall), Invariant("wall", expect="deny", when=TENANT[0].not_equals(TENANT[1]))
    )
    assert result.proved


# -- brute force ---------------------------------------------------------------------------------

_REFS = [
    SubjectAttribute("tenant"),
    ResourceAttribute("tenant"),
    SubjectAttribute("level"),
    ResourceAttribute("owner"),
    ResourceAttribute("amount"),
    AttributeRef(S, "id"),
    AUTHENTICATED,
    AttributeRef(R, "kind"),
    AttributeRef(R, "id"),
    ContextAttribute("mfa"),
    ContextAttribute("net.zone"),
    AttributeRef(A, "name"),
    AttributeRef(A, "attributes.risk"),
    ROLES,
]
_SCALARS = [
    "a",
    "b",
    "",
    0,
    1,
    1.0,
    2,
    10,
    10.5,
    -3,
    True,
    False,
    None,
    "admin",
    "read",
    "doc",
    math.inf,
    2**70,
]
_ROLE_NAMES = ["admin", "editor", "viewer"]
_ACTIONS = ["read", "write", "delete"]
_WILD = [
    *_SCALARS, "c", "zz", 3, 5, 10.25, 11, -4, 1e308, -math.inf, math.nan, 0.5, 2**70 + 1,
    2**70 - 1,
    float(2**70), 9.999999, 10.500000000000002, 10.499999999999998, 1e-320, ("a",), ("a", "b"), (),
    frozenset({"a"}), {"a": 1}, {}, (1, 2), b"a", (math.nan,), ("admin",), [None],
]  # fmt: skip


def _comparison(rng: random.Random) -> Comparison:
    ref = rng.choice(_REFS)
    roll = rng.random()
    if ref is ROLES:
        if rng.random() < 0.2:
            return Comparison(Literal(rng.choice(_ROLE_NAMES)), "in", ref)
        operator = rng.choice(
            ["contains", "not_contains", "intersects", "subset_of", "superset_of", "eq", "in", "gt"]
        )
        single = operator in ("contains", "not_contains")
        value = rng.choice(_ROLE_NAMES) if single else rng.sample(_ROLE_NAMES, rng.randint(0, 3))
        return Comparison(ref, operator, Literal(value))
    if roll < 0.12:
        return Comparison(ref, rng.choice(["exists", "not_exists"]), None)
    if roll < 0.45:
        pair = [ref, Literal(rng.choice(_SCALARS))]
        if rng.random() < 0.2:
            pair.reverse()
        return Comparison(pair[0], rng.choice(["eq", "neq"]), pair[1])
    if roll < 0.62:
        members = rng.sample(_SCALARS, rng.randint(0, 3))
        return Comparison(ref, rng.choice(["in", "not_in"]), Literal(members))
    if roll < 0.8:
        pair = [ref, Literal(rng.choice([0, 1, 2, 10, 10.5, -3, math.inf, 2**70, "a", True]))]
        if rng.random() < 0.25:
            pair.reverse()
        return Comparison(pair[0], rng.choice(["gt", "gte", "lt", "lte"]), pair[1])
    if ref.source is A and ref.path == "name":
        return Comparison(ref, "eq", Literal(rng.choice(_ACTIONS)))
    other = rng.choice([found for found in _REFS if found is not ROLES and found.path != "name"])
    return Comparison(ref, rng.choice(["eq", "neq"]), other)


def _condition(rng: random.Random, depth: int = 0):  # type: ignore[no-untyped-def]
    roll = rng.random()
    if depth >= 2 or roll < 0.5:
        return _comparison(rng)
    if roll < 0.65:
        return Not(_condition(rng, depth + 1))
    group = AllOf if roll < 0.85 else AnyOf
    return group(*(_condition(rng, depth + 1) for _ in range(rng.randint(1, 3))))


def _policy(rng: random.Random, index: int):  # type: ignore[no-untyped-def]
    roll = rng.random()
    actions = None if rng.random() < 0.4 else rng.sample(_ACTIONS, rng.randint(1, 2))
    if roll < 0.12:
        return RolePolicy(
            rng.sample(_ROLE_NAMES, rng.randint(1, 2)),
            actions=actions,
            require_all=rng.random() < 0.3,
            on_miss=rng.choice(list(MissEffect)),
            name=f"p{index}",
        )
    if roll < 0.2:
        return AuthenticatedPolicy(actions=actions, name=f"p{index}")
    return AttributePolicy(
        _condition(rng),
        actions=actions,
        match_effect=rng.choice(list(Effect)),
        on_no_match=rng.choice([None, *MissEffect]),
        on_indeterminate=rng.choice(list(MissEffect)),
        name=f"p{index}",
    )


def _request(rng: random.Random) -> AuthorizationRequest:
    def bag(names: list[str]) -> dict[str, object]:
        return {name: rng.choice(_WILD) for name in names if rng.random() < 0.75}

    authenticated = rng.random() < 0.8
    identifier = (
        rng.choice(["a", "b", "u1", "admin", "doc"]) if authenticated or rng.random() < 0.5 else ""
    )
    subject = Subject(
        identifier,
        authenticated=authenticated,
        roles=rng.sample([*_ROLE_NAMES, "x", "y"], rng.randint(0, 4)),
        attributes=bag(["tenant", "level"]),
    )
    resource = None
    if rng.random() < 0.85:
        resource = Resource(
            rng.choice(["doc", "a", "b", "file"]),
            rng.choice([None, "a", "b", "", "r1"]),
            bag(["tenant", "owner", "amount"]),
        )
    context = bag(["mfa"])
    if rng.random() < 0.7:
        context["net"] = rng.choice(
            [{"zone": rng.choice(_WILD)}, {}, "a", None, {"zone": {"zone": 1}}]
        )
    action = rng.choice([*_ACTIONS, "other", "admin", "a"])
    return AuthorizationRequest(subject, action, resource, context, bag(["risk"]))


@pytest.mark.parametrize("seed", range(6))
def test_a_proved_invariant_holds_for_requests_drawn_at_random(seed: int) -> None:
    """The check the whole feature rests on.

    Random policies from the analysed kinds, a random invariant, and then
    requests that hold anything: values next to every bound, collections,
    NaNs, missing parts. A proved invariant must hold for each of them, a
    vacuous one must apply to none, and a counterexample must be real.
    """

    rng = random.Random(seed)
    proved = 0
    for _ in range(40):
        policies = engine(*(_policy(rng, index) for index in range(rng.randint(1, 4))))
        invariant = Invariant(
            "random",
            expect=rng.choice(list(Effect)),
            actions=None
            if rng.random() < 0.5
            else rng.sample([*_ACTIONS, "other"], rng.randint(1, 2)),
            when=None if rng.random() < 0.25 else _condition(rng),
        )
        result = one(policies, invariant, max_requests=20_000)
        if result.status == VIOLATED:
            assert breaks(policies, result)
            continue
        if result.status != PROVED:
            continue
        proved += 1
        for _ in range(300):
            request = _request(rng)
            if invariant.actions is not None and request.action not in invariant.actions:
                continue
            if (
                invariant.when is not None
                and invariant.when.evaluate(request, OPERATORS).state is not ConditionState.MATCH
            ):
                continue
            assert not result.vacuous, (invariant.to_dict(), request)
            assert policies.decide(request).effect is invariant.expect, (
                invariant.to_dict(),
                request,
            )
    assert proved > 5


# -- the remaining corners -----------------------------------------------------------------------


class _Operand:
    label = "odd"

    def resolve(self, request):  # type: ignore[no-untyped-def]
        return "ok"

    def to_dict(self) -> dict[str, object]:
        return {"value": "ok"}


class _Raises:
    def evaluate(self, request, operators):  # type: ignore[no-untyped-def]
        raise RuntimeError("boom")

    def to_dict(self) -> dict[str, object]:
        return {"type": "raises"}


def test_operands_and_literals_that_are_not_analysed_are_never_proved() -> None:
    launch = Invariant("launch", expect="deny", actions=["launch"])
    cases = [
        (Comparison(_Operand(), "eq", Literal("ok")), "operand of type _Operand"),  # type: ignore[arg-type]
        (Comparison(STATUS, "eq", _Operand()), "operand of type _Operand"),  # type: ignore[arg-type]
        (STATUS.is_in([["a"], "b"]), "other than a list of values"),
    ]
    for condition, expected in cases:
        # A deny rule: nothing is allowed, so no request can break the invariant.
        odd = AttributePolicy(condition, match_effect=Effect.DENY, name="odd")
        result = one(engine(odd), launch)
        assert result.status == UNKNOWN and expected in result.limits[0], result.limits

    # A registry without the operator: the comparison is never evaluated, for
    # any request, and that is known.
    bare = OperatorRegistry(include_builtins=False)
    silent = engine(AttributePolicy(STATUS.equals("ok"), operators=bare, name="never"))
    assert one(silent, Invariant("nothing", expect="deny")).proved

    raising = one(SHOP, Invariant("raises", expect="deny", when=_Raises()))  # type: ignore[arg-type]
    assert raising.status == UNKNOWN
    assert any("condition that raised" in limit for limit in raising.limits)


def test_a_condition_that_raises_for_one_request_is_asked_about_the_next() -> None:
    class RaisesAtFirst(_Raises):
        asked = 0

        def evaluate(self, request, operators):  # type: ignore[no-untyped-def]
            self.asked += 1
            if self.asked > 2:
                return STATUS.exists().evaluate(request, operators)
            return super().evaluate(request, operators)

    anyone = engine(AttributePolicy(STATUS.exists(), on_no_match=MissEffect.ABSTAIN, name="any"))
    never = Invariant("never", expect="deny", when=RaisesAtFirst())  # type: ignore[arg-type]
    result = one(anyone, never)

    assert result.status == VIOLATED and result.requests_checked > 2


def test_role_names_are_found_at_any_depth_of_a_literal() -> None:
    # The subject's roles as a whole, looked for in a list of role sets.
    exact = engine(
        AttributePolicy(
            Comparison(ROLES, "in", Literal([frozenset({"auditor", "reader"}), frozenset()])),
            name="exact sets",
        )
    )
    result = one(exact, Invariant("auditors", expect="deny", when=ROLES.contains("auditor")))
    assert result.status == VIOLATED and breaks(exact, result)
    assert result.counterexample.subject.roles == {"auditor", "reader"}  # type: ignore[union-attr]

    keyed = engine(AttributePolicy(ROLES.intersects({"owner": 1, "admin": 2}), name="keys"))
    assert one(keyed, Invariant("owners", expect="allow", when=ROLES.contains("owner"))).proved


def test_sets_in_a_counterexample_are_written_as_lists() -> None:
    tagged = engine(AttributePolicy(STATUS.equals("ok"), name="ok"))
    result = one(tagged, Invariant("ok", expect="deny", when=STATUS.equals("ok")))
    assert result.status == VIOLATED
    document = result.to_dict()
    assert json.loads(json.dumps(document))["counterexample"]["subject"]["roles"] == []

    # Every value a request can hold, in an order of its own for a set.
    held = {"set": frozenset({"b", "a", 2}), "in": [{"x"}], "nan": math.nan, "up": math.inf}
    assert _plain(held) == {"set": ["a", "b", 2], "in": [["x"]], "nan": "nan", "up": "inf"}
    assert json.dumps(_plain([1.5, True, None, -math.inf]), allow_nan=False)


# -- two policy sets, compared for every request ---------------------------------------------


def test_two_policy_sets_are_compared_action_by_action() -> None:
    before = engine(
        AttributePolicy(ROLES.contains("admin"), actions=["delete"], name="admins"),
        AttributePolicy(ROLES.intersects(["editor", "admin"]), actions=["edit"], name="editors"),
        AttributePolicy(AMOUNT.less_than(1000), actions=["pay"], name="pay"),
        AuthenticatedPolicy(actions=["read"]),
    )
    after = engine(
        AttributePolicy(ROLES.intersects(["admin", "lead"]), actions=["delete"], name="admins"),
        AttributePolicy(ROLES.contains("admin"), actions=["edit"], name="editors"),
        AttributePolicy(
            AllOf(AMOUNT.less_than(2000), AMOUNT.greater_than(10)), actions=["pay"], name="pay"
        ),
        # Written another way, deciding the same.
        AttributePolicy(AUTHENTICATED.equals(True), actions=["read"], name="signed in"),
    )

    comparison = compare_exactly(before, after)

    found = {item.action: item for item in comparison.actions}
    assert [item.action for item in comparison.actions] == ["delete", "edit", "pay", "read", None]
    assert {action: item.relation for action, item in found.items()} == {
        "delete": "wider",
        "edit": "narrower",
        "pay": "incomparable",
        "read": "equivalent",
        None: "equivalent",
    }
    assert comparison.exact and comparison.relation == "incomparable"
    assert all(item.exact and not item.limits for item in comparison.actions)
    assert [item.action for item in comparison.widened] == ["delete", "pay"]
    assert [item.action for item in comparison.narrowed] == ["edit", "pay"]
    assert comparison.unsettled == ()

    lead = found["delete"].newly_allowed
    assert lead is not None and found["delete"].newly_denied is None
    assert not before.decide(lead).allowed and after.decide(lead).allowed
    editor = found["edit"].newly_denied
    assert editor is not None
    assert before.decide(editor).allowed and not after.decide(editor).allowed
    assert found["pay"].newly_allowed.resource.attributes["amount"] == 1000  # type: ignore[union-attr]
    assert found["pay"].newly_denied.resource.attributes["amount"] <= 10  # type: ignore[union-attr]

    document = json.loads(json.dumps(comparison.to_dict()))
    assert (document["relation"], document["exact"]) == ("incomparable", True)
    assert document["actions"][0]["newly_allowed"]["subject"]["roles"] == ["lead"]
    assert "newly_denied" not in document["actions"][0]

    assert compare_exactly(before, before).relation == "equivalent"
    assert compare_exactly(after, before).relation == "incomparable"
    assert compare_exactly(engine(), before).relation == "wider"
    assert compare_exactly(before, engine()).relation == "narrower"
    assert compare_exactly(engine(), engine()).exact


def test_a_policy_for_every_action_changes_every_action() -> None:
    before = engine(AttributePolicy(ROLES.contains("admin"), actions=["delete"], name="admins"))
    after = engine(
        *before.policies,
        AttributePolicy(STATUS.equals("suspended"), match_effect=Effect.DENY, name="suspended"),
        AttributePolicy(AttributeRef(A, "name").equals("ping"), name="ping"),
    )
    comparison = compare_exactly(before, after)

    assert {item.action: item.relation for item in comparison.actions} == {
        "delete": "narrower",
        "ping": "wider",
        None: "equivalent",
    }
    assert comparison.exact and comparison.relation == "incomparable"


def test_what_is_not_worked_out_for_every_request_is_not_called_equivalent() -> None:
    def groups(name: str) -> FunctionPolicy:
        def member(request: AuthorizationRequest) -> Decision | None:
            held = request.subject.attributes.get("groups", ())
            return Decision.allow("a member", policy="groups") if name in held else None  # type: ignore[operator]

        return FunctionPolicy("groups", member, actions=["read"])

    pay = AttributePolicy(AMOUNT.less_than(10), actions=["pay"], name="pay")
    comparison = compare_exactly(engine(groups("staff"), pay), engine(groups("crew"), pay))
    paid, read, other = comparison.actions

    # The two differ, for a subject in one group and not the other, and no
    # request that was tried shows it.
    assert (read.relation, read.exact) == ("equivalent", False)
    assert "is a FunctionPolicy" in read.limits[0]
    assert (paid.exact, other.exact) == (True, True)
    assert comparison.relation == "equivalent" and not comparison.exact
    assert comparison.unsettled == (read,)

    # A difference that is found is real, and a second one may be hidden.
    wider = compare_exactly(engine(groups("staff")), engine(groups("staff"), AuthenticatedPolicy()))
    assert wider.relation == "wider" and not wider.exact
    assert [(item.relation, item.exact) for item in wider.actions] == [
        ("wider", False),
        ("wider", True),
    ]
    # What a proof takes for granted, a comparison does too, and only where it matters.
    wall = AttributePolicy(TENANT[0].equals(TENANT[1]), actions=["read"], name="own tenant")
    walls = compare_exactly(engine(wall, pay), engine(wall, pay))
    assert [(item.exact, len(item.assumptions)) for item in walls.actions] == [
        (True, 0),
        (True, 1),
        (True, 0),
    ]
    assert "compared with each other" in walls.actions[1].assumptions[0]
    # Both kinds found: nothing is left to rule out.
    opaque = FunctionPolicy("fn", lambda request: None, actions=["read"])
    both = compare_exactly(
        engine(opaque, AttributePolicy(STATUS.equals("a"), actions=["read"], name="a")),
        engine(opaque, AttributePolicy(STATUS.equals("b"), actions=["read"], name="b")),
    )
    assert both.actions[0].relation == "incomparable" and both.actions[0].exact
    assert both.actions[0].limits == () and both.exact

    limited = compare_exactly(SHOP, SHOP, max_requests=3)
    assert limited.relation == "equivalent" and not limited.exact
    assert any("max_requests allows, which is 3" in text for text in limited.actions[0].limits)

    for wrong in ((object(), SHOP), (SHOP, object())):
        with pytest.raises(TypeError):
            compare_exactly(*wrong)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        compare_exactly(SHOP, SHOP, max_requests=0)


@pytest.mark.parametrize("seed", range(4))
def test_an_exact_comparison_holds_for_requests_drawn_at_random(seed: int) -> None:
    rng = random.Random(1000 + seed)
    settled = 0
    for _ in range(25):
        policies = [_policy(rng, index) for index in range(rng.randint(1, 4))]
        changed = list(policies)
        for number in range(rng.randint(0, 2)):
            roll = rng.random()
            if roll < 0.5 and changed:
                changed[rng.randrange(len(changed))] = _policy(rng, 10 + number)
            elif roll < 0.75:
                changed.append(_policy(rng, 10 + number))
            elif changed:
                changed.pop(rng.randrange(len(changed)))
        before, after = engine(*policies), engine(*changed)
        comparison = compare_exactly(before, after, max_requests=3_000)
        by_action = {item.action: item for item in comparison.actions}

        for item in comparison.actions:
            for request, was in ((item.newly_allowed, False), (item.newly_denied, True)):
                if request is not None:
                    assert before.decide(request).allowed is was
                    assert after.decide(request).allowed is not was
        for _ in range(200):
            request = _request(rng)
            item = by_action.get(request.action, by_action[None])
            if not item.exact:
                continue
            settled += 1
            was, now = before.decide(request).allowed, after.decide(request).allowed
            if now and not was:
                assert item.newly_allowed is not None, (item.to_dict(), request)
            if was and not now:
                assert item.newly_denied is not None, (item.to_dict(), request)
    assert settled > 500

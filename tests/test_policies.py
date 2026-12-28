from __future__ import annotations

import math
from typing import Any

import pytest

from access_gate import (
    SESSION_ASSURANCE_CONTEXT_KEY,
    SESSION_ASSURANCE_SCHEMA,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    MissEffect,
    OwnerPolicy,
    Resource,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    TenantBoundaryPolicy,
    impersonator,
    session_challenge,
)


def _session_context(now: float = 100.0, **overrides: object) -> dict[str, object]:
    evidence: dict[str, object] = {
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
        "reason": "validated",
        "subject_identifier": "1",
        "session_identifier": "session-token",
        "established_at": 1.0,
        "verified_at": now,
        "last_activity_at": now,
        "binding_factors": ["ip", "user_agent"],
        "claims_bound": True,
    }
    evidence.update(overrides)
    return {"session_assurance": evidence}


def test_session_assurance_policy_abstains_for_fresh_matching_evidence() -> None:
    policy = SessionAssurancePolicy(clock=lambda: 100.0)
    request = AuthorizationRequest(Subject("1"), "read", context=_session_context())
    assert policy.evaluate(request) is None


@pytest.mark.parametrize(
    ("context", "failure"),
    [
        ({}, "missing"),
        (_session_context(schema="invented"), "unsupported_schema"),
        (_session_context(status="unverified"), "untrusted"),
        (_session_context(subject_identifier="2"), "subject_mismatch"),
        (_session_context(session_identifier=""), "missing_session_identifier"),
        (_session_context(session_identifier="x" * 513), "missing_session_identifier"),
        (_session_context(established_at=None), "invalid_verification_time"),
        (_session_context(verified_at="now"), "invalid_verification_time"),
        (_session_context(established_at=math.nan), "invalid_verification_time"),
        (_session_context(verified_at=math.inf), "invalid_verification_time"),
        (_session_context(verified_at=math.nan), "invalid_verification_time"),
        (_session_context(last_activity_at=-math.inf), "invalid_verification_time"),
        (_session_context(established_at=-1.0), "invalid_verification_time"),
        (
            _session_context(
                established_at=0.0,
                last_activity_at=0.0,
                verified_at=0.0,
            ),
            "stale_verification",
        ),
        (_session_context(verified_at=200.0), "future_verification"),
        (_session_context(established_at=106.0), "invalid_session_timeline"),
        (_session_context(last_activity_at=106.0), "invalid_session_timeline"),
        (_session_context(binding_factors=[]), "binding_required"),
        (_session_context(binding_factors=["ip", "ip"]), "binding_required"),
        (_session_context(binding_factors=["x" * 65]), "binding_required"),
        (_session_context(claims_bound=False), "claim_binding_required"),
    ],
)
def test_session_assurance_policy_denies_malformed_or_untrusted_evidence(
    context: dict[str, object], failure: str
) -> None:
    policy = SessionAssurancePolicy(clock=lambda: 100.0)
    request = AuthorizationRequest(Subject("1"), "read", context=context)
    decision = policy.evaluate(request)
    assert decision is not None
    assert not decision.allowed
    assert decision.metadata["assurance_failure"] == failure


def test_session_assurance_policy_denies_an_unauthenticated_subject() -> None:
    policy = SessionAssurancePolicy(clock=lambda: 100.0)
    request = AuthorizationRequest(
        Subject("1", authenticated=False), "read", context=_session_context()
    )
    decision = policy.evaluate(request)
    assert decision is not None
    assert decision.metadata["assurance_failure"] == "unauthenticated_subject"


@pytest.mark.parametrize("clock_value", [math.nan, math.inf, -1.0, True])
def test_session_assurance_policy_denies_an_invalid_clock(clock_value: object) -> None:
    policy = SessionAssurancePolicy(clock=lambda: clock_value)  # type: ignore[arg-type,return-value]
    request = AuthorizationRequest(Subject("1"), "read", context=_session_context())
    decision = policy.evaluate(request)
    assert decision is not None
    assert decision.metadata["assurance_failure"] == "invalid_verification_time"


@pytest.mark.parametrize(
    "settings",
    [
        {"max_verification_age": 0},
        {"max_verification_age": 3601},
        {"max_verification_age": True},
        {"clock_skew": -1},
        {"clock_skew": 3601},
    ],
)
def test_session_assurance_windows_are_bounded(settings: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="secure range"):
        SessionAssurancePolicy(**settings)  # type: ignore[arg-type]


def test_session_assurance_contract_constants_name_the_evidence() -> None:
    assert SESSION_ASSURANCE_SCHEMA == "session-armor.assurance/v1"
    assert SESSION_ASSURANCE_CONTEXT_KEY == "session_assurance"
    assert SessionAssurancePolicy().context_key == SESSION_ASSURANCE_CONTEXT_KEY


def _assurance_failure(policy: SessionAssurancePolicy, **evidence: object) -> object:
    decision = policy.evaluate(
        AuthorizationRequest(Subject("1"), "read", context=_session_context(**evidence))
    )
    return None if decision is None else decision.metadata["assurance_failure"]


def test_max_session_age_denies_an_old_sign_in_however_fresh_its_verification() -> None:
    policy = SessionAssurancePolicy(max_session_age=60, clock=lambda: 100.0)

    # Established 99 seconds ago and verified this instant.
    assert _assurance_failure(policy) == "session_too_old"
    assert _assurance_failure(policy, established_at=39.9) == "session_too_old"
    assert _assurance_failure(policy, established_at=40.0) is None
    # The default never limits the session's age.
    assert _assurance_failure(SessionAssurancePolicy(clock=lambda: 100.0)) is None


# --- impersonated sessions --------------------------------------------------------------------

_IMPERSONATED = {
    "impersonator": "staff-7",
    "impersonation_expires_at": 900.0,
    "established_at": 95.0,
}


def test_an_impersonated_session_is_a_session_until_something_is_asked_about_the_user() -> None:
    plain = SessionAssurancePolicy(clock=lambda: 100.0)

    assert _assurance_failure(plain, **_IMPERSONATED) is None
    # Evidence that names nobody, as before SessionArmor had impersonation.
    assert _assurance_failure(plain, impersonator=None) is None


@pytest.mark.parametrize(
    "asked",
    [
        {"max_session_age": 60},
        {"required_authentication_methods": {"otp"}},
        {"max_authentication_age": 300},
    ],
)
def test_it_meets_nothing_about_how_or_when_the_user_authenticated(asked: dict[str, Any]) -> None:
    policy = SessionAssurancePolicy(clock=lambda: 100.0, **asked)
    decision = policy.evaluate(
        AuthorizationRequest(Subject("1"), "read", context=_session_context(**_IMPERSONATED))
    )

    # Started five seconds ago, which would be a recent sign-in if it were one.
    assert decision is not None
    assert decision.metadata["assurance_failure"] == "impersonation_not_allowed"
    # Nothing the impersonator can do clears it.
    assert session_challenge(decision) is None


def test_allow_impersonation_false_denies_it_and_true_judges_it_like_any_session() -> None:
    never = SessionAssurancePolicy(clock=lambda: 100.0, allow_impersonation=False)
    assert _assurance_failure(never, **_IMPERSONATED) == "impersonation_not_allowed"
    assert _assurance_failure(never) is None  # the user's own session

    allowed = SessionAssurancePolicy(
        clock=lambda: 100.0, max_session_age=60, allow_impersonation=True
    )
    assert _assurance_failure(allowed, **_IMPERSONATED) is None
    # Judged like any session: it still proved no method.
    methods = SessionAssurancePolicy(
        clock=lambda: 100.0, required_authentication_methods={"otp"}, allow_impersonation=True
    )
    assert _assurance_failure(methods, **_IMPERSONATED) == "authentication_method_required"

    for wrong in (1, "no", 0):
        with pytest.raises(TypeError, match="allow_impersonation"):
            SessionAssurancePolicy(allow_impersonation=wrong)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["", "1", 7, ["staff-7"], "x" * 513, True])
def test_an_impersonator_evidence_could_not_name_is_denied(value: object) -> None:
    # "1" is the subject: nobody impersonates themselves.
    policy = SessionAssurancePolicy(clock=lambda: 100.0, allow_impersonation=True)
    evidence = {**_IMPERSONATED, "impersonator": value}

    assert _assurance_failure(policy, **evidence) == "invalid_impersonation_evidence"


@pytest.mark.parametrize(
    "changed",
    [
        {"impersonation_expires_at": None},  # an impersonation always ends
        {"impersonation_expires_at": "soon"},
        {"impersonation_expires_at": float("inf")},
        {"impersonation_expires_at": True},
        {"impersonator": None},  # a deadline with nobody named
        {"authentication": {"otp": 96.0}},  # it proved nothing of the user's
        {"authentication": [["otp", 96.0]]},
    ],
)
def test_impersonation_evidence_sessionarmor_would_not_write_is_denied(
    changed: dict[str, object],
) -> None:
    # Whatever the policy accepts: such evidence describes no session.
    for allow in (None, True, False):
        policy = SessionAssurancePolicy(clock=lambda: 100.0, allow_impersonation=allow)
        failure = _assurance_failure(policy, **{**_IMPERSONATED, **changed})
        assert failure == "invalid_impersonation_evidence", (allow, changed)


def test_evidence_of_an_impersonation_does_not_outlive_its_deadline() -> None:
    def failure(expires: float, **options: Any) -> str | None:
        policy = SessionAssurancePolicy(clock=lambda: 100.0, **options)
        return _assurance_failure(policy, **{**_IMPERSONATED, "impersonation_expires_at": expires})

    assert failure(100.0, clock_skew=0) is None and failure(99.0, clock_skew=1) is None
    assert failure(99.0, clock_skew=0) == "impersonation_expired"
    assert failure(98.0, clock_skew=1, allow_impersonation=True) == "impersonation_expired"
    assert failure(50.0) == "impersonation_expired"  # whatever the default skew
    decision = SessionAssurancePolicy(clock=lambda: 100.0).evaluate(
        AuthorizationRequest(
            Subject("1"),
            "read",
            context=_session_context(**{**_IMPERSONATED, "impersonation_expires_at": 50.0}),
        )
    )
    assert decision is not None and session_challenge(decision) is None


def test_the_helper_names_the_impersonator_only_from_evidence_it_can_read() -> None:
    def named(**evidence: object) -> str | None:
        return impersonator(
            AuthorizationRequest(Subject("1"), "read", context=_session_context(**evidence))
        )

    assert named(**_IMPERSONATED) == "staff-7"
    assert named() is None
    assert named(**_IMPERSONATED, status="unverified") is None
    assert named(**_IMPERSONATED, schema="other/v1") is None
    assert named(**_IMPERSONATED, subject_identifier="2") is None
    assert named(**{**_IMPERSONATED, "impersonator": "1"}) is None
    assert named(**{**_IMPERSONATED, "impersonator": 7}) is None
    assert named(impersonator="staff-7") is None  # no deadline: not SessionArmor's evidence
    assert impersonator(AuthorizationRequest(Subject("1"), "read")) is None
    assert (
        impersonator(AuthorizationRequest(Subject("1"), "read", context={"session_assurance": 5}))
        is None
    )


def test_stale_verification_is_reported_before_session_age() -> None:
    policy = SessionAssurancePolicy(max_session_age=60, clock=lambda: 200.0)
    assert _assurance_failure(policy) == "stale_verification"


@pytest.mark.parametrize("value", [0, -1, 31_536_001, True, 1.5, "60"])
def test_max_session_age_is_bounded(value: object) -> None:
    with pytest.raises(ValueError, match="secure range"):
        SessionAssurancePolicy(max_session_age=value)  # type: ignore[arg-type]


def test_required_binding_factors_must_all_be_bound() -> None:
    policy = SessionAssurancePolicy(required_binding_factors={"ip", "mtls"}, clock=lambda: 100.0)

    assert _assurance_failure(policy) == "binding_factor_required"
    assert _assurance_failure(policy, binding_factors=["mtls"]) == "binding_factor_required"
    assert _assurance_failure(policy, binding_factors=("user_agent", "mtls", "ip")) is None
    assert policy.required_binding_factors == frozenset({"ip", "mtls"})


def test_required_binding_factors_apply_even_when_binding_is_otherwise_optional() -> None:
    policy = SessionAssurancePolicy(
        require_binding=False, required_binding_factors=["ip"], clock=lambda: 100.0
    )

    assert _assurance_failure(policy) is None
    assert _assurance_failure(policy, binding_factors=[]) == "binding_required"
    assert _assurance_failure(policy, binding_factors="ip") == "binding_required"
    assert _assurance_failure(policy, binding_factors=["user_agent"]) == "binding_factor_required"


def test_optional_binding_still_ignores_factors_it_does_not_need() -> None:
    policy = SessionAssurancePolicy(require_binding=False, clock=lambda: 100.0)
    assert _assurance_failure(policy, binding_factors=5) is None
    assert _assurance_failure(policy, binding_factors=None) is None


@pytest.mark.parametrize(
    ("factors", "error"),
    [
        ("ip", TypeError),
        ([""], TypeError),
        ([1], TypeError),
        (["x" * 65], ValueError),
        ([f"factor-{index}" for index in range(33)], ValueError),
    ],
)
def test_required_binding_factors_are_validated(
    factors: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        SessionAssurancePolicy(required_binding_factors=factors)  # type: ignore[arg-type]


def test_session_assurance_policy_cannot_grant_by_itself() -> None:
    engine = AuthorizationEngine([SessionAssurancePolicy(clock=lambda: 100.0)])
    decision = engine.authorize(Subject("1"), "read", context=_session_context())
    assert not decision.allowed


def test_role_names_are_matched_exactly() -> None:
    engine = AuthorizationEngine([RolePolicy({"admin"})])

    decision = engine.authorize(Subject("1", roles=frozenset({"administrator"})), "read")

    assert not decision.allowed


def test_role_policy_can_require_all_roles() -> None:
    policy = RolePolicy({"reviewer", "publisher"}, require_all=True)

    denied = AuthorizationEngine([policy]).authorize(
        Subject("1", roles=frozenset({"reviewer"})),
        "publish",
    )
    allowed = AuthorizationEngine([policy]).authorize(
        Subject("1", roles=frozenset({"reviewer", "publisher"})),
        "publish",
    )

    assert not denied.allowed
    assert allowed.allowed


def test_role_policy_rejects_empty_or_malformed_configuration() -> None:
    with pytest.raises(ValueError, match="at least one"):
        RolePolicy([], require_all=True)
    with pytest.raises(TypeError, match="collection"):
        RolePolicy("admin")
    with pytest.raises(TypeError, match="non-empty strings"):
        RolePolicy({"admin", ""})
    with pytest.raises(ValueError, match="at least one"):
        RolePolicy({"admin"}, actions=[])
    with pytest.raises(TypeError, match="collection"):
        RolePolicy({"admin"}, actions="read")
    with pytest.raises(TypeError, match="policy name"):
        RolePolicy({"admin"}, name="")
    with pytest.raises(TypeError, match="boolean"):
        RolePolicy({"admin"}, require_all="yes")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="MissEffect"):
        RolePolicy({"admin"}, on_miss="deny")  # type: ignore[arg-type]


def test_relationship_policy_configuration_is_validated() -> None:
    with pytest.raises(TypeError, match="owner_attribute"):
        OwnerPolicy(owner_attribute="")
    with pytest.raises(TypeError, match="subject_attribute"):
        TenantBoundaryPolicy(subject_attribute="")
    with pytest.raises(TypeError, match="resource_attribute"):
        TenantBoundaryPolicy(resource_attribute="")
    with pytest.raises(TypeError, match="MissEffect"):
        OwnerPolicy(on_miss="deny")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="maximum item count"):
        RolePolicy({f"role-{index}" for index in range(4_097)})


def test_owner_policy_requires_authenticated_exact_string_identity() -> None:
    engine = AuthorizationEngine([OwnerPolicy()])

    anonymous = engine.authorize(
        Subject("", authenticated=False),
        "record.read",
        Resource("record", attributes={"owner_id": ""}),
    )
    wrong_type = engine.authorize(
        Subject("7"),
        "record.read",
        Resource("record", attributes={"owner_id": 7}),
    )

    assert not anonymous.allowed
    assert not wrong_type.allowed


def test_tenant_boundary_rejects_cross_type_identifiers() -> None:
    engine = AuthorizationEngine([TenantBoundaryPolicy(), RolePolicy({"reader"})])

    decision = engine.authorize(
        Subject("1", roles={"reader"}, attributes={"tenant_id": "7"}),
        "record.read",
        Resource("record", attributes={"tenant_id": 7}),
    )

    assert not decision.allowed
    assert decision.policy == "tenant_boundary"
    assert decision.reason == "Tenant scope is invalid."

    empty = engine.authorize(
        Subject("1", roles={"reader"}, attributes={"tenant_id": ""}),
        "record.read",
        Resource("record", attributes={"tenant_id": ""}),
    )
    assert not empty.allowed
    assert empty.reason == "Tenant scope is invalid."


def test_untargeted_action_abstains_and_remains_default_denied() -> None:
    engine = AuthorizationEngine([RolePolicy({"admin"}, actions={"users.read"})])

    decision = engine.authorize(
        Subject("1", roles=frozenset({"admin"})),
        "users.delete",
    )

    assert not decision.allowed
    assert decision.policy == "access_gate.default_deny"


def test_role_miss_can_abstain_for_alternative_grants() -> None:
    role = RolePolicy({"admin"}, on_miss=MissEffect.ABSTAIN)
    owner = OwnerPolicy()
    engine = AuthorizationEngine([role, owner])

    decision = engine.authorize(
        Subject("user-7"),
        "record.update",
        Resource("record", "7", {"owner_id": "user-7"}),
    )

    assert decision.allowed
    assert decision.policy == "owner"


def test_tenant_match_needs_a_separate_grant() -> None:
    boundary = TenantBoundaryPolicy()
    subject = Subject("1", attributes={"tenant_id": "a"})
    resource = Resource("record", "1", {"tenant_id": "a"})

    decision = AuthorizationEngine([boundary]).authorize(subject, "read", resource)

    assert not decision.allowed
    assert decision.policy == "access_gate.default_deny"


def test_tenant_mismatch_overrides_a_role_grant() -> None:
    engine = AuthorizationEngine([TenantBoundaryPolicy(), RolePolicy({"reader"})])
    subject = Subject("1", roles=frozenset({"reader"}), attributes={"tenant_id": "a"})
    resource = Resource("record", "1", {"tenant_id": "b"})

    decision = engine.authorize(subject, "read", resource)

    assert not decision.allowed
    assert decision.policy == "tenant_boundary"


def test_missing_tenant_scope_denies() -> None:
    engine = AuthorizationEngine([TenantBoundaryPolicy(), RolePolicy({"reader"})])
    subject = Subject("1", roles=frozenset({"reader"}))

    decision = engine.authorize(subject, "read", Resource("record", "1"))

    assert not decision.allowed
    assert decision.reason == "Tenant scope is missing."


def test_authenticated_policy_denies_anonymous_subject() -> None:
    engine = AuthorizationEngine([AuthenticatedPolicy()])

    decision = engine.authorize(Subject("", authenticated=False), "profile.read")

    assert not decision.allowed


def test_authenticated_policy_allows_authenticated_subject_for_targeted_actions() -> None:
    engine = AuthorizationEngine([AuthenticatedPolicy(actions={"profile.read"})])

    allowed = engine.authorize(Subject("1"), "profile.read")
    untargeted = AuthenticatedPolicy(actions={"profile.read"}).evaluate(
        AuthorizationRequest(Subject("1"), "profile.delete")
    )

    assert allowed.allowed
    assert allowed.policy == "authenticated"
    assert untargeted is None

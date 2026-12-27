"""Authentication-method requirements and the challenge a session denial carries."""

from __future__ import annotations

import math

import pytest

from access_gate import (
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    FunctionPolicy,
    SessionAssurancePolicy,
    SessionChallenge,
    Subject,
    session_challenge,
)
from access_gate.challenge import SIGN_IN, STEP_UP

NOW = 10_000.0


def evidence(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
        "reason": "validated",
        "subject_identifier": "1",
        "session_identifier": "session-token",
        "established_at": NOW - 3_600,
        "verified_at": NOW,
        "last_activity_at": NOW,
        "binding_factors": ["ip", "user_agent"],
        "claims_bound": True,
        "authentication": {"pwd": NOW - 3_600},
    }
    record.update(overrides)
    return {"session_assurance": record}


def policy(**options: object) -> SessionAssurancePolicy:
    return SessionAssurancePolicy(clock=lambda: NOW, **options)  # type: ignore[arg-type]


def decide(rule: SessionAssurancePolicy, subject: Subject | None = None, **overrides: object):
    return rule.evaluate(
        AuthorizationRequest(subject or Subject("1"), "pay", context=evidence(**overrides))
    )


def failure(rule: SessionAssurancePolicy, **overrides: object) -> object:
    decision = decide(rule, **overrides)
    return None if decision is None else decision.metadata["assurance_failure"]


# --- the requirement ------------------------------------------------------------------------


def test_a_required_method_must_be_listed_in_the_evidence() -> None:
    rule = policy(required_authentication_methods={"otp", "pwd"})

    assert failure(rule, authentication={"pwd": NOW - 3_600, "otp": NOW - 5}) is None
    assert failure(rule) == "authentication_method_required"
    assert failure(rule, authentication={}) == "authentication_method_required"
    assert failure(rule, authentication={"otp": NOW}) == "authentication_method_required"
    # The policy without the requirement does not look at the list at all.
    assert failure(policy(), authentication="nonsense") is None


def test_evidence_that_predates_the_list_never_meets_a_requirement() -> None:
    record = evidence()["session_assurance"]
    del record["authentication"]  # type: ignore[attr-defined]
    request = AuthorizationRequest(Subject("1"), "pay", context={"session_assurance": record})

    by_method = policy(required_authentication_methods={"pwd"}).evaluate(request)
    by_age = policy(max_authentication_age=86_400).evaluate(request)

    assert by_method is not None and by_age is not None
    assert by_method.metadata["assurance_failure"] == "authentication_method_required"
    assert by_age.metadata["assurance_failure"] == "recent_authentication_required"
    assert policy().evaluate(request) is None


def test_each_required_method_must_be_recent_enough() -> None:
    rule = policy(required_authentication_methods={"otp", "pwd"}, max_authentication_age=300)

    fresh = {"pwd": NOW - 300, "otp": NOW - 1}
    assert failure(rule, authentication=fresh) is None
    stale = decide(rule, authentication={"pwd": NOW - 301, "otp": NOW - 1})
    assert stale is not None
    assert stale.metadata["assurance_failure"] == "recent_authentication_required"
    assert session_challenge(stale) == SessionChallenge(
        action=STEP_UP, reason="recent_authentication_required", methods=("pwd",), max_age=300
    )
    # Another, fresher method does not stand in for a required one.
    assert failure(
        rule, authentication={"pwd": NOW - 301, "otp": NOW - 301, "hwk": NOW}
    ) == "recent_authentication_required"


def test_an_age_without_methods_is_measured_from_the_latest_proof() -> None:
    rule = policy(max_authentication_age=300)

    assert failure(rule, authentication={"pwd": NOW - 3_600, "otp": NOW - 300}) is None
    denied = decide(rule, authentication={"pwd": NOW - 3_600, "otp": NOW - 301})
    assert denied is not None
    assert session_challenge(denied) == SessionChallenge(
        action=STEP_UP, reason="recent_authentication_required", methods=(), max_age=300
    )
    assert failure(rule, authentication={}) == "recent_authentication_required"


@pytest.mark.parametrize(
    "listed",
    [
        "pwd",
        ["pwd"],
        {"PWD": NOW},
        {"": NOW},
        {1: NOW},
        {"pwd": "now"},
        {"pwd": True},
        {"pwd": None},
        {"pwd": math.nan},
        {"pwd": -1.0},
        {"pwd": NOW - 3_606},  # before the session, beyond the clock skew
        {"pwd": NOW + 6},  # after the verification that reports it
        {f"m{index:02d}": NOW for index in range(17)},
        # A required method that is fine does not excuse a malformed entry.
        {"otp": NOW, "pwd": NOW, "x y": NOW},
    ],
)
def test_malformed_or_impossible_method_evidence_is_denied(listed: object) -> None:
    for rule in (
        policy(required_authentication_methods={"pwd"}),
        policy(max_authentication_age=86_400),
    ):
        denied = decide(rule, authentication=listed)
        assert denied is not None
        assert denied.metadata["assurance_failure"] == "invalid_authentication_evidence"
        # Nothing the user can do clears a fault in the evidence.
        assert session_challenge(denied) is None


def test_times_within_the_clock_skew_of_the_session_are_accepted() -> None:
    rule = policy(required_authentication_methods={"pwd"})

    assert failure(rule, authentication={"pwd": NOW - 3_605}) is None
    assert failure(rule, authentication={"pwd": NOW + 5}) is None


def test_the_session_checks_come_before_the_authentication_checks() -> None:
    rule = policy(required_authentication_methods={"otp"}, max_session_age=60)

    assert failure(rule) == "session_too_old"
    assert failure(rule, status="unverified") == "untrusted"
    assert failure(rule, established_at=NOW - 10, authentication={}) == (
        "authentication_method_required"
    )
    assert failure(rule, established_at=NOW - 10, claims_bound=False) == "claim_binding_required"


@pytest.mark.parametrize(
    "options",
    [
        {"max_authentication_age": 0},
        {"max_authentication_age": 31_536_001},
        {"max_authentication_age": True},
        {"max_authentication_age": 300.0},
        {"required_authentication_methods": ["OTP"]},
        {"required_authentication_methods": ["one time"]},
        {"required_authentication_methods": ["x" * 65]},
        {"required_authentication_methods": [f"m{index}" for index in range(17)]},
    ],
)
def test_requirements_no_evidence_could_meet_are_refused(options: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        SessionAssurancePolicy(**options)  # type: ignore[arg-type]


def test_method_requirements_must_be_a_collection_of_names() -> None:
    for wrong in ("otp", [1], [""]):
        with pytest.raises((TypeError, ValueError)):
            SessionAssurancePolicy(required_authentication_methods=wrong)  # type: ignore[arg-type]
    rule = SessionAssurancePolicy(required_authentication_methods=["otp", "otp"])
    assert rule.required_authentication_methods == frozenset({"otp"})
    assert rule.max_authentication_age is None


# --- the challenge --------------------------------------------------------------------------


def test_one_challenge_names_missing_and_stale_methods_together() -> None:
    rule = policy(required_authentication_methods={"otp", "pwd", "hwk"}, max_authentication_age=300)

    denied = decide(rule, authentication={"pwd": NOW - 3_600, "otp": NOW - 5})

    assert session_challenge(denied) == SessionChallenge(  # type: ignore[arg-type]
        action=STEP_UP,
        reason="authentication_method_required",
        methods=("hwk", "pwd"),
        max_age=300,
    )


@pytest.mark.parametrize("reason", ["exempt_path", "not_evaluated", "session_evaluation_error"])
def test_evidence_the_integration_did_not_verify_is_not_a_sign_in_challenge(reason: str) -> None:
    denied = decide(policy(), status="unverified", reason=reason)

    assert denied is not None and denied.metadata["assurance_failure"] == "untrusted"
    # Signing in again would not help: the path is exempt or the middleware did not run.
    assert session_challenge(denied) is None
    for cleared_by_signing_in in ("unauthenticated", "idle_timeout", "fingerprint_mismatch", None):
        again = decide(policy(), status="unverified", reason=cleared_by_signing_in)
        assert session_challenge(again) == SessionChallenge(  # type: ignore[arg-type]
            action=SIGN_IN, reason="untrusted"
        )


def test_a_missing_method_asks_for_exactly_what_is_missing() -> None:
    rule = policy(required_authentication_methods={"otp", "pwd", "hwk"}, max_authentication_age=600)

    denied = decide(rule, authentication={"pwd": NOW - 60})

    assert denied is not None
    challenge = session_challenge(denied)
    assert challenge == SessionChallenge(
        action="step_up",
        reason="authentication_method_required",
        methods=("hwk", "otp"),
        max_age=600,
    )
    assert challenge is not None and challenge.to_dict() == {
        "action": "step_up",
        "reason": "authentication_method_required",
        "methods": ["hwk", "otp"],
        "max_age": 600,
    }
    no_age = policy(required_authentication_methods={"otp"}).evaluate(
        AuthorizationRequest(Subject("1"), "pay", context=evidence())
    )
    assert no_age is not None
    assert no_age.metadata["challenge"] == {"action": "step_up", "methods": ("otp",)}
    without_age = session_challenge(no_age)
    assert without_age is not None and without_age.to_dict() == {
        "action": "step_up",
        "reason": "authentication_method_required",
        "methods": ["otp"],
    }


def test_no_trusted_session_or_too_old_a_sign_in_asks_for_a_sign_in() -> None:
    rule = policy(max_session_age=600)

    anonymous = decide(rule, Subject("", authenticated=False))
    untrusted = decide(rule, status="unverified")
    old = decide(rule)

    assert session_challenge(anonymous) == SessionChallenge(  # type: ignore[arg-type]
        action=SIGN_IN, reason="unauthenticated_subject"
    )
    assert session_challenge(untrusted) == SessionChallenge(  # type: ignore[arg-type]
        action=SIGN_IN, reason="untrusted"
    )
    challenge = session_challenge(old)  # type: ignore[arg-type]
    assert challenge == SessionChallenge(action=SIGN_IN, reason="session_too_old", max_age=600)
    assert challenge is not None and challenge.to_dict() == {
        "action": "sign_in",
        "reason": "session_too_old",
        "max_age": 600,
    }


@pytest.mark.parametrize(
    "overrides",
    [
        {"schema": "invented"},
        {"subject_identifier": "2"},
        {"session_identifier": ""},
        {"verified_at": NOW - 31},
        {"verified_at": NOW + 6, "last_activity_at": NOW + 6},
        {"binding_factors": []},
        {"claims_bound": False},
    ],
)
def test_a_fault_in_the_integration_carries_no_challenge(overrides: dict[str, object]) -> None:
    denied = decide(policy(), **overrides)

    assert denied is not None and "challenge" not in denied.metadata
    assert session_challenge(denied) is None


def test_the_challenge_survives_the_engine_and_is_absent_from_other_decisions() -> None:
    engine = AuthorizationEngine(
        [policy(required_authentication_methods={"otp"}), AuthenticatedPolicy()]
    )
    subject = Subject("1")

    denied = engine.authorize(subject, "pay", context=evidence())
    allowed = engine.authorize(
        subject, "pay", context=evidence(authentication={"pwd": NOW - 9, "otp": NOW - 1})
    )
    unrelated = AuthorizationEngine([FunctionPolicy("never", lambda _request: None)]).authorize(
        subject, "pay"
    )

    assert session_challenge(denied) == SessionChallenge(
        action=STEP_UP, reason="authentication_method_required", methods=("otp",)
    )
    assert allowed.allowed and session_challenge(allowed) is None
    assert not unrelated.allowed and session_challenge(unrelated) is None
    assert denied.to_dict()["metadata"]["challenge"] == {  # type: ignore[index]
        "action": "step_up",
        "methods": ["otp"],
    }


@pytest.mark.parametrize(
    "metadata",
    [
        {"challenge": {"action": "step_up", "methods": ["otp"]}},  # no assurance_failure
        {"assurance_failure": "", "challenge": {"action": "sign_in"}},
        {"assurance_failure": 5, "challenge": {"action": "sign_in"}},
        {"assurance_failure": "x", "challenge": "sign_in"},
        {"assurance_failure": "x", "challenge": {"action": "pay_me"}},
        {"assurance_failure": "x", "challenge": {"action": "step_up", "methods": "otp"}},
        {"assurance_failure": "x", "challenge": {"action": "step_up", "methods": ["OTP"]}},
        {"assurance_failure": "x", "challenge": {"action": "step_up", "methods": [1]}},
        {
            "assurance_failure": "x",
            "challenge": {"action": "step_up", "methods": [f"m{i}" for i in range(17)]},
        },
        {"assurance_failure": "x", "challenge": {"action": "sign_in", "methods": ["otp"]}},
        {"assurance_failure": "x", "challenge": {"action": "step_up", "max_age": 0}},
        {"assurance_failure": "x", "challenge": {"action": "step_up", "max_age": True}},
        {"assurance_failure": "x", "challenge": {"action": "step_up", "max_age": 1.5}},
        {"assurance_failure": "x", "challenge": {"action": "step_up", "max_age": 31_536_001}},
    ],
)
def test_metadata_that_is_not_exactly_a_challenge_is_not_one(metadata: dict[str, object]) -> None:
    assert session_challenge(Decision.deny("no", policy="custom", metadata=metadata)) is None


def test_a_custom_policy_can_issue_a_well_formed_challenge_and_an_allow_never_has_one() -> None:
    metadata = {
        "assurance_failure": "device_check",
        "challenge": {"action": "step_up", "methods": ["hwk", "hwk"], "max_age": 60},
    }

    assert session_challenge(Decision.deny("no", policy="custom", metadata=metadata)) == (
        SessionChallenge(action=STEP_UP, reason="device_check", methods=("hwk",), max_age=60)
    )
    assert session_challenge(Decision.allow("yes", policy="custom", metadata=metadata)) is None
    with pytest.raises(TypeError, match="Decision"):
        session_challenge({"metadata": metadata})  # type: ignore[arg-type]

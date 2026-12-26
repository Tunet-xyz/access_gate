"""Shadow evaluation reports what a candidate would decide and never decides."""

from __future__ import annotations

import logging
import threading

import pytest

from access_gate import (
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    FunctionPolicy,
    RolePolicy,
    ShadowAuthorizationEngine,
    ShadowComparison,
    ShadowOutcome,
    Subject,
)

READ = "report.read"
ADMIN = Subject("admin-1", roles=frozenset({"admin"}))
ANALYST = Subject("analyst-1", roles=frozenset({"analyst"}))
GUEST = Subject("guest-1")


class Recorder:
    def __init__(self) -> None:
        self.comparisons: list[ShadowComparison] = []

    def __call__(self, comparison: ShadowComparison) -> None:
        self.comparisons.append(comparison)


class Sink:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


def raising(name: str = "broken") -> FunctionPolicy:
    def evaluate(request: AuthorizationRequest) -> Decision | None:
        raise RuntimeError("candidate bug")

    return FunctionPolicy(name, evaluate)


def engine(candidate: AuthorizationEngine, **options: object) -> ShadowAuthorizationEngine:
    return ShadowAuthorizationEngine(
        [RolePolicy({"admin"}, actions={READ})],
        candidate=candidate,
        **options,  # type: ignore[arg-type]
    )


WIDER = AuthorizationEngine([RolePolicy({"admin", "analyst"}, actions={READ})])
NARROWER = AuthorizationEngine([RolePolicy({"owner"}, actions={READ})])


def test_the_enforced_decision_is_returned_whatever_the_candidate_decides() -> None:
    observer = Recorder()
    shadow = engine(WIDER, observer=observer)

    assert shadow.authorize(ADMIN, READ).allowed is True
    assert shadow.authorize(ANALYST, READ).allowed is False
    assert shadow.authorize(GUEST, READ).allowed is False

    (comparison,) = observer.comparisons
    assert comparison.outcome is ShadowOutcome.WOULD_ALLOW
    assert comparison.agrees is False
    assert comparison.request.subject == ANALYST
    assert comparison.enforced.allowed is False
    assert comparison.candidate is not None and comparison.candidate.allowed is True
    assert comparison.error_type is None
    assert shadow.summary() == {
        "match": 2,
        "would_allow": 1,
        "would_deny": 0,
        "candidate_error": 0,
        "compared": 3,
        "decided": 3,
    }


def test_a_candidate_that_removes_access_is_reported_and_not_enforced() -> None:
    observer = Recorder()
    shadow = engine(NARROWER, observer=observer)

    assert shadow.authorize(ADMIN, READ).allowed is True

    (comparison,) = observer.comparisons
    assert comparison.outcome is ShadowOutcome.WOULD_DENY
    assert comparison.candidate is not None and comparison.candidate.allowed is False
    assert shadow.summary()["would_deny"] == 1


@pytest.mark.parametrize("mode", [ErrorMode.RAISE, ErrorMode.DENY])
def test_a_failing_candidate_never_fails_or_changes_the_request(mode: ErrorMode) -> None:
    observer = Recorder()
    candidate = AuthorizationEngine([raising()], policy_error_mode=mode)
    shadow = engine(candidate, observer=observer)

    assert shadow.authorize(ADMIN, READ).allowed is True

    (comparison,) = observer.comparisons
    if mode is ErrorMode.RAISE:
        assert comparison.outcome is ShadowOutcome.CANDIDATE_ERROR
        assert comparison.candidate is None
        assert comparison.error_type == "RuntimeError"
        assert shadow.summary()["candidate_error"] == 1
    else:
        assert comparison.outcome is ShadowOutcome.WOULD_DENY
        assert comparison.error_type is None


def test_a_failing_observer_is_logged_and_never_fails_the_request(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def observer(comparison: ShadowComparison) -> None:
        raise RuntimeError("metrics backend down")

    shadow = engine(WIDER, observer=observer)

    with caplog.at_level(logging.WARNING, logger="access_gate.shadow"):
        decision = shadow.authorize(ANALYST, READ)

    assert decision.allowed is False
    assert [record.message for record in caplog.records] == ["Shadow evaluation failed"]
    assert shadow.summary()["would_allow"] == 1


def test_matches_are_reported_only_on_request() -> None:
    quiet, verbose = Recorder(), Recorder()

    engine(WIDER, observer=quiet).authorize(ADMIN, READ)
    engine(WIDER, observer=verbose, report_matches=True).authorize(ADMIN, READ)

    assert quiet.comparisons == []
    (comparison,) = verbose.comparisons
    assert comparison.outcome is ShadowOutcome.MATCH
    assert comparison.agrees is True


def test_differences_are_counted_without_an_observer() -> None:
    shadow = engine(WIDER)

    shadow.authorize(ANALYST, READ)

    assert shadow.summary()["would_allow"] == 1
    shadow.reset_summary()
    assert shadow.summary() == {
        "match": 0,
        "would_allow": 0,
        "would_deny": 0,
        "candidate_error": 0,
        "compared": 0,
        "decided": 0,
    }


def test_sampling_evaluates_the_candidate_on_every_nth_decision() -> None:
    calls: list[str] = []

    def counting(request: AuthorizationRequest) -> Decision | None:
        calls.append(request.subject.identifier)
        return None

    candidate = AuthorizationEngine([FunctionPolicy("counting", counting)])
    shadow = engine(candidate, sample_every=3)

    for index in range(7):
        shadow.authorize(Subject(f"user-{index}"), READ)

    assert calls == ["user-2", "user-5"]
    assert shadow.summary()["compared"] == 2
    assert shadow.summary()["decided"] == 7


def test_only_the_enforced_decision_is_audited_and_carries_the_policy_set() -> None:
    sink = Sink()
    shadow = engine(WIDER, audit_sink=sink, policy_set_id="enforced-v1")

    decision = shadow.authorize(ANALYST, READ)

    assert [recorded for _request, recorded in sink.records] == [decision]
    assert decision.metadata["policy_set_id"] == "enforced-v1"
    assert "shadow" not in str(dict(decision.metadata)).lower()


def test_every_entry_point_is_shadowed_and_enforce_still_raises() -> None:
    observer = Recorder()
    shadow = engine(WIDER, observer=observer)
    request = AuthorizationRequest(ANALYST, READ)

    shadow.decide(request)
    shadow.decide_many([request, request])
    with pytest.raises(AuthorizationDenied):
        shadow.enforce(request)
    shadow.record_denial(request, Decision.deny("resolver failed", policy="resolver"))

    assert len(observer.comparisons) == 4
    assert shadow.summary()["decided"] == 4


def test_an_enforced_engine_that_raises_is_not_shadowed() -> None:
    observer = Recorder()
    shadow = ShadowAuthorizationEngine(
        [raising("enforced_broken")],
        candidate=WIDER,
        observer=observer,
        policy_error_mode=ErrorMode.RAISE,
    )

    with pytest.raises(RuntimeError, match="candidate bug"):
        shadow.authorize(ADMIN, READ)

    assert observer.comparisons == []
    assert shadow.summary()["decided"] == 0


def test_engine_options_reach_the_enforced_engine() -> None:
    shadow = ShadowAuthorizationEngine(
        [raising("enforced_broken"), RolePolicy({"admin"}, actions={READ})],
        candidate=WIDER,
        policy_error_mode=ErrorMode.IGNORE,
        strategy_error_mode=ErrorMode.RAISE,
        audit_error_mode=ErrorMode.RAISE,
    )

    decision = shadow.authorize(ADMIN, READ)

    assert decision.allowed is True
    assert decision.metadata["ignored_policy_errors"] == ("enforced_broken",)
    assert shadow.candidate is WIDER
    assert shadow.audit_sink is None
    assert len(shadow.policies) == 2


def test_the_candidate_must_be_a_plain_engine_without_an_audit_sink() -> None:
    with pytest.raises(TypeError, match="candidate must be an AuthorizationEngine"):
        engine(object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="must not be a shadow engine"):
        engine(engine(WIDER))
    audited = AuthorizationEngine([RolePolicy({"admin"}, actions={READ})], audit_sink=Sink())
    with pytest.raises(ValueError, match="must not have an audit sink"):
        engine(audited)
    assert audited.audit_sink is not None


@pytest.mark.parametrize(
    "options, error",
    [
        ({"observer": "log"}, TypeError),
        ({"report_matches": 1}, TypeError),
        ({"sample_every": True}, TypeError),
        ({"sample_every": 1.0}, TypeError),
        ({"sample_every": 0}, ValueError),
        ({"sample_every": 1_000_001}, ValueError),
    ],
)
def test_options_are_validated(options: dict[str, object], error: type[Exception]) -> None:
    with pytest.raises(error):
        engine(WIDER, **options)


def test_the_sampling_bounds_are_accepted() -> None:
    assert engine(WIDER, sample_every=1).summary()["decided"] == 0
    assert engine(WIDER, sample_every=1_000_000).summary()["decided"] == 0


def test_counts_stay_exact_under_concurrent_decisions() -> None:
    shadow = engine(WIDER)

    def work() -> None:
        for _ in range(200):
            shadow.authorize(ANALYST, READ)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert shadow.summary()["would_allow"] == 1_600
    assert shadow.summary()["decided"] == 1_600

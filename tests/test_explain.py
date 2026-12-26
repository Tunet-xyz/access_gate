"""engine.explain() reports the decide() decision and every policy's part in it."""

from __future__ import annotations

import pytest

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    DecisionTrace,
    ErrorMode,
    FunctionPolicy,
    PolicyStep,
    Resource,
    RolePolicy,
    ShadowAuthorizationEngine,
    StepOutcome,
    Subject,
    TenantBoundaryPolicy,
)

READ, WRITE = "report.read", "report.write"
ADMIN = Subject("admin-1", roles=frozenset({"admin"}), attributes={"tenant_id": "t1"})
GUEST = Subject("guest-1", attributes={"tenant_id": "t1"})
OWN = Resource("report", "r1", attributes={"tenant_id": "t1"})
FOREIGN = Resource("report", "r2", attributes={"tenant_id": "t2"})


class Sink:
    def __init__(self) -> None:
        self.records: list[Decision] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append(decision)


def broken(request: AuthorizationRequest) -> Decision | None:
    raise RuntimeError("secret detail")


def policies() -> list[object]:
    return [
        TenantBoundaryPolicy(),
        RolePolicy({"admin"}, actions={READ}),
        RolePolicy({"editor"}, actions={WRITE}, name="editors_write"),
    ]


def outcomes(trace: DecisionTrace) -> dict[str, str]:
    return {step.policy: step.outcome.value for step in trace.steps}


def test_an_allow_names_the_allowing_policy_and_every_other_step() -> None:
    engine = AuthorizationEngine(policies())  # type: ignore[arg-type]

    trace = engine.explain(AuthorizationRequest(ADMIN, READ, OWN))

    assert trace.decision.allowed is True
    assert outcomes(trace) == {
        "tenant_boundary": "abstain",
        "role": "allow",
        "editors_write": "not_applicable",
    }
    assert [step.policy for step in trace.steps] == ["tenant_boundary", "role", "editors_write"]
    assert trace.decisive == trace.steps[1]
    assert trace.steps[1].reason == trace.decision.reason


def test_a_deny_override_shows_the_allow_it_overrode() -> None:
    engine = AuthorizationEngine(policies())  # type: ignore[arg-type]

    trace = engine.explain(AuthorizationRequest(ADMIN, READ, FOREIGN))

    assert trace.decision.allowed is False
    assert outcomes(trace)["tenant_boundary"] == "deny"
    assert outcomes(trace)["role"] == "allow"
    assert trace.decisive is not None and trace.decisive.policy == "tenant_boundary"


def test_default_deny_has_no_decisive_step_and_shows_who_abstained() -> None:
    engine = AuthorizationEngine(policies())  # type: ignore[arg-type]

    trace = engine.explain(AuthorizationRequest(GUEST, "report.export", OWN))

    assert trace.decision.policy == "access_gate.default_deny"
    assert trace.decisive is None
    assert outcomes(trace) == {
        "tenant_boundary": "abstain",
        "role": "not_applicable",
        "editors_write": "not_applicable",
    }


def test_the_explained_decision_is_the_decided_one() -> None:
    engine = AuthorizationEngine(policies(), policy_set_id="set-1")  # type: ignore[arg-type]

    for subject, action, resource in [
        (ADMIN, READ, OWN),
        (ADMIN, READ, FOREIGN),
        (GUEST, READ, OWN),
        (ADMIN, WRITE, OWN),
        (ADMIN, "unknown.action", None),
    ]:
        request = AuthorizationRequest(subject, action, resource)
        assert engine.explain(request).decision == engine.decide(request)
    assert engine.explain(AuthorizationRequest(ADMIN, READ, OWN)).decision.metadata[
        "policy_set_id"
    ] == "set-1"


def test_explaining_is_never_audited_or_shadowed() -> None:
    sink = Sink()
    seen: list[object] = []
    engine = ShadowAuthorizationEngine(
        policies(),  # type: ignore[arg-type]
        candidate=AuthorizationEngine([]),
        observer=seen.append,
        report_matches=True,
        audit_sink=sink,
    )

    trace = engine.explain(AuthorizationRequest(ADMIN, READ, OWN))

    assert trace.decision.allowed is True
    assert sink.records == [] and seen == []
    assert engine.summary()["decided"] == 0
    engine.decide(AuthorizationRequest(ADMIN, READ, OWN))
    assert len(sink.records) == 1 and len(seen) == 1


def test_a_failing_policy_is_an_error_step_that_denies_by_default() -> None:
    engine = AuthorizationEngine(
        [FunctionPolicy("broken", broken), RolePolicy({"admin"}, actions={READ})]
    )

    trace = engine.explain(AuthorizationRequest(ADMIN, READ))

    assert trace.decision.allowed is False
    assert trace.steps[0] == PolicyStep(
        "broken", StepOutcome.ERROR, "A policy failed during evaluation.", "RuntimeError"
    )
    assert trace.decisive == trace.steps[0]
    assert outcomes(trace)["role"] == "allow"
    assert "secret detail" not in trace.describe() + str(trace.to_dict())


def test_an_ignored_failure_is_an_error_step_and_stays_in_the_decision() -> None:
    engine = AuthorizationEngine(
        [FunctionPolicy("broken", broken), RolePolicy({"admin"}, actions={READ})],
        policy_error_mode=ErrorMode.IGNORE,
    )

    trace = engine.explain(AuthorizationRequest(ADMIN, READ))

    assert trace.decision.allowed is True
    assert trace.steps[0].outcome is StepOutcome.ERROR
    assert trace.steps[0].reason == "A policy failed during evaluation and was ignored."
    assert trace.decision.metadata["ignored_policy_errors"] == ("broken",)
    assert trace.decisive == trace.steps[1]


def test_raise_mode_raises_from_explain_as_from_decide() -> None:
    engine = AuthorizationEngine(
        [FunctionPolicy("broken", broken)], policy_error_mode=ErrorMode.RAISE
    )

    with pytest.raises(RuntimeError, match="secret detail"):
        engine.explain(AuthorizationRequest(ADMIN, READ))


def test_a_policy_returning_an_invalid_value_is_an_error_step() -> None:
    engine = AuthorizationEngine([FunctionPolicy("truthy", lambda request: True)])  # type: ignore[arg-type,return-value]

    trace = engine.explain(AuthorizationRequest(ADMIN, READ))

    assert trace.steps[0].outcome is StepOutcome.ERROR
    assert trace.steps[0].error_type == "TypeError"
    assert trace.decision.allowed is False


def test_a_strategy_failure_is_the_decision_without_a_decisive_step() -> None:
    class Broken:
        def combine(self, request: AuthorizationRequest, decisions: object) -> Decision:
            raise RuntimeError("strategy bug")

    engine = AuthorizationEngine([RolePolicy({"admin"}, actions={READ})], strategy=Broken())

    trace = engine.explain(AuthorizationRequest(ADMIN, READ))

    assert trace.decision.policy == "access_gate.strategy"
    assert trace.decisive is None
    assert outcomes(trace) == {"role": "allow"}


def test_an_engine_without_policies_explains_default_deny() -> None:
    trace = AuthorizationEngine([]).explain(AuthorizationRequest(ADMIN, READ))

    assert trace.steps == ()
    assert trace.decision.allowed is False


def test_explain_requires_a_request() -> None:
    with pytest.raises(TypeError, match="explain requires an AuthorizationRequest"):
        AuthorizationEngine([]).explain("report.read")  # type: ignore[arg-type]


def test_the_description_and_dictionary_hold_reasons_and_no_attributes() -> None:
    engine = AuthorizationEngine(policies())  # type: ignore[arg-type]
    secretive = Subject(
        "admin-1", roles=frozenset({"admin"}), attributes={"tenant_id": "t9-secret"}
    )

    trace = engine.explain(AuthorizationRequest(secretive, READ, FOREIGN))
    text = trace.describe()

    assert text.splitlines()[0].startswith("DENY report.read: ")
    assert text.splitlines()[0].endswith("[tenant_boundary]")
    assert "  deny           tenant_boundary: " in text
    assert "  allow          role: " in text
    assert "  not_applicable editors_write" in text
    assert "t9-secret" not in text and "t9-secret" not in str(trace.to_dict())
    assert trace.to_dict()["steps"][2] == {  # type: ignore[index]
        "policy": "editors_write",
        "outcome": "not_applicable",
        "reason": None,
        "error_type": None,
    }
    assert trace.to_dict()["decision"] == trace.decision.to_dict()

    allowed = engine.explain(AuthorizationRequest(ADMIN, READ, OWN)).describe()
    assert allowed.splitlines()[0].startswith("ALLOW report.read: ")
    denied = AuthorizationEngine([]).explain(AuthorizationRequest(ADMIN, READ)).describe()
    assert denied == "DENY report.read: No policy allowed the request. [access_gate.default_deny]"

"""Table-driven tests for a policy set, with a report of policies no case exercised.

Nothing here is needed at runtime. Use it from your test suite::

    from access_gate.testing import PolicyCase, assert_policy_cases

    def test_report_policies():
        assert_policy_cases(
            engine,
            [
                PolicyCase.allow(admin, "report.read", report),
                PolicyCase.deny(guest, "report.read", report, policy="tenant_boundary"),
            ],
            require_exercised=True,
        )
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .engine import AuthorizationEngine
from .trace import DecisionTrace, StepOutcome
from .types import AuthorizationRequest, Resource, Subject


@dataclass(frozen=True, slots=True)
class PolicyCase:
    """One request and the decision the policy set must reach for it.

    ``policy`` optionally names the policy that must decide it, so a denial is
    not accepted when it comes from the wrong rule (or from default deny).
    """

    request: AuthorizationRequest
    allowed: bool
    policy: str | None = None
    name: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.request, AuthorizationRequest):
            raise TypeError("PolicyCase.request must be an AuthorizationRequest.")
        if not isinstance(self.allowed, bool):
            raise TypeError("PolicyCase.allowed must be a boolean.")
        if self.policy is not None and (not isinstance(self.policy, str) or not self.policy):
            raise TypeError("PolicyCase.policy must be a non-empty string or None.")
        if not isinstance(self.name, str):
            raise TypeError("PolicyCase.name must be a string.")

    @classmethod
    def allow(
        cls,
        subject: Subject,
        action: str,
        resource: Resource | None = None,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
        policy: str | None = None,
        name: str = "",
    ) -> PolicyCase:
        return cls(
            _request(subject, action, resource, context, action_attributes), True, policy, name
        )

    @classmethod
    def deny(
        cls,
        subject: Subject,
        action: str,
        resource: Resource | None = None,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
        policy: str | None = None,
        name: str = "",
    ) -> PolicyCase:
        return cls(
            _request(subject, action, resource, context, action_attributes), False, policy, name
        )

    @property
    def label(self) -> str:
        expected = "allow" if self.allowed else "deny"
        request = self.request
        return self.name or f"{expected} {request.action} for {request.subject.identifier}"


def _request(
    subject: Subject,
    action: str,
    resource: Resource | None,
    context: Mapping[str, object] | None,
    action_attributes: Mapping[str, object] | None,
) -> AuthorizationRequest:
    return AuthorizationRequest(
        subject=subject,
        action=action,
        resource=resource,
        context=context or {},
        action_attributes=action_attributes or {},
    )


@dataclass(frozen=True, slots=True)
class PolicyCaseFailure:
    """A case whose decision was not the expected one, with the full trace."""

    index: int
    case: PolicyCase
    trace: DecisionTrace
    message: str


@dataclass(frozen=True, slots=True)
class PolicyTestReport:
    """What running a table of cases against an engine found."""

    cases: int
    failures: tuple[PolicyCaseFailure, ...]
    #: Policies that neither allowed nor denied in any case: untested rules.
    unexercised: tuple[str, ...]
    #: For each policy, the outcomes it produced across all cases.
    outcomes: Mapping[str, frozenset[str]]

    @property
    def ok(self) -> bool:
        return not self.failures

    def describe(self) -> str:
        lines = [f"{self.cases} case(s), {len(self.failures)} failure(s)."]
        for failure in self.failures:
            lines.append(f"Case {failure.index} ({failure.case.label}): {failure.message}")
            lines.extend("  " + line for line in failure.trace.describe().splitlines())
        if self.unexercised:
            lines.append(
                "No case made these policies allow or deny: " + ", ".join(self.unexercised) + "."
            )
        return "\n".join(lines)


def run_policy_cases(engine: AuthorizationEngine, cases: Iterable[PolicyCase]) -> PolicyTestReport:
    """Decide every case with ``engine.explain()`` and report the differences.

    Nothing is audited or enforced. A policy that raises counts as exercised
    only by the cases in which it allowed or denied.
    """

    if not isinstance(engine, AuthorizationEngine):
        raise TypeError("run_policy_cases requires an AuthorizationEngine.")
    outcomes: dict[str, set[str]] = {str(policy.name): set() for policy in engine.policies}
    failures: list[PolicyCaseFailure] = []
    count = 0
    for index, case in enumerate(cases, start=1):
        if not isinstance(case, PolicyCase):
            raise TypeError("Every case must be a PolicyCase.")
        count += 1
        trace = engine.explain(case.request)
        for step in trace.steps:
            outcomes[step.policy].add(step.outcome.value)
        decision = trace.decision
        expected = "allow" if case.allowed else "deny"
        if decision.allowed is not case.allowed:
            found = "allowed" if decision.allowed else "denied"
            message = f"expected {expected}, but the request was {found}: {decision.reason}"
        elif case.policy is not None and decision.policy != case.policy:
            message = (
                f"expected {case.policy} to decide, but {decision.policy or 'no policy'} did: "
                f"{decision.reason}"
            )
        else:
            continue
        failures.append(PolicyCaseFailure(index, case, trace, message))
    decided = {StepOutcome.ALLOW.value, StepOutcome.DENY.value}
    return PolicyTestReport(
        cases=count,
        failures=tuple(failures),
        unexercised=tuple(name for name, seen in outcomes.items() if not seen & decided),
        outcomes={name: frozenset(seen) for name, seen in outcomes.items()},
    )


def assert_policy_cases(
    engine: AuthorizationEngine,
    cases: Iterable[PolicyCase],
    *,
    require_exercised: bool = False,
) -> PolicyTestReport:
    """Raise ``AssertionError`` with each failing case's trace; return the report.

    With ``require_exercised`` it also fails when a policy never allowed or
    denied in any case, so a rule cannot ship without a test that reaches it.
    """

    report = run_policy_cases(engine, cases)
    if report.failures or (require_exercised and report.unexercised):
        raise AssertionError(report.describe())
    return report

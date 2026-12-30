"""A record of how each policy contributed to one decision."""

from __future__ import annotations

import warnings
from dataclasses import dataclass
from enum import Enum

from .types import AuthorizationRequest, Decision, _plain_text


class StepOutcome(str, Enum):
    """What one policy did for one request."""

    ALLOW = "allow"
    DENY = "deny"
    #: The policy ran and returned no decision: its conditions did not match.
    ABSTAIN = "abstain"
    #: The policy raised. ``ErrorMode`` decided whether that denied or was ignored.
    ERROR = "error"
    #: The policy is limited to other actions, so it was not evaluated.
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True, slots=True)
class PolicyStep:
    """One policy's part in a decision."""

    policy: str
    outcome: StepOutcome
    reason: str | None = None
    error_type: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "policy": self.policy,
            "outcome": self.outcome.value,
            "reason": self.reason,
            "error_type": self.error_type,
        }


@dataclass(frozen=True, slots=True)
class DecisionTrace:
    """The decision an engine reaches for a request, and every policy's step.

    ``steps`` lists every policy of the engine in evaluation order.
    """

    request: AuthorizationRequest
    decision: Decision
    steps: tuple[PolicyStep, ...]

    def __bool__(self) -> bool:
        warnings.warn(
            "A DecisionTrace used as a boolean is true even when the decision denies; test "
            "trace.decision.allowed instead. AccessGate 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True

    @property
    def decisive(self) -> PolicyStep | None:
        """The step of the policy the decision names, if a policy decided."""

        for step in self.steps:
            if step.policy == self.decision.policy and step.outcome in (
                StepOutcome.ALLOW,
                StepOutcome.DENY,
                StepOutcome.ERROR,
            ):
                return step
        return None

    def describe(self) -> str:
        """A multi-line, human-readable account. It holds reasons, never attributes."""

        decision = self.decision
        effect = "ALLOW" if decision.allowed else "DENY"
        lines = [
            f"{effect} {_plain_text(self.request.action)}: {_plain_text(decision.reason)}"
            + (f" [{_plain_text(decision.policy)}]" if decision.policy else "")
        ]
        for step in self.steps:
            detail = step.error_type if step.outcome is StepOutcome.ERROR else step.reason
            lines.append(
                f"  {step.outcome.value:<14} {step.policy}" + (f": {detail}" if detail else "")
            )
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "decision": self.decision.to_dict(),
            "steps": [step.to_dict() for step in self.steps],
        }

"""Compare a candidate policy set with the enforced one before it is enforced."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import Enum

from .engine import AuthorizationEngine, ErrorMode
from .protocols import AuditSink, DecisionStrategy, Policy
from .types import AuthorizationRequest, Decision

logger = logging.getLogger("access_gate.shadow")


class ShadowOutcome(str, Enum):
    """How the candidate's decision relates to the enforced one."""

    MATCH = "match"
    #: The candidate would allow what is denied today: a wider grant.
    WOULD_ALLOW = "would_allow"
    #: The candidate would deny what is allowed today: a user loses access.
    WOULD_DENY = "would_deny"
    #: The candidate raised. Under enforcement this would be a denial or an error.
    CANDIDATE_ERROR = "candidate_error"


@dataclass(frozen=True, slots=True)
class ShadowComparison:
    """One request, the decision that was enforced, and what the candidate decided."""

    request: AuthorizationRequest
    enforced: Decision
    candidate: Decision | None
    outcome: ShadowOutcome
    error_type: str | None = None

    @property
    def agrees(self) -> bool:
        return self.outcome is ShadowOutcome.MATCH


ShadowObserver = Callable[[ShadowComparison], None]


class ShadowAuthorizationEngine(AuthorizationEngine):
    """An engine that also evaluates a candidate engine and reports the difference.

    The policies given here are the ones enforced: every decision returned,
    audited and raised comes from them alone. ``candidate`` is evaluated on the
    same request afterwards, and nothing it returns or raises, nor anything the
    ``observer`` raises, can change the outcome. Use it to see what a new
    policy set would decide on real traffic before enforcing it.
    """

    def __init__(
        self,
        policies: Iterable[Policy],
        *,
        candidate: AuthorizationEngine,
        observer: ShadowObserver | None = None,
        report_matches: bool = False,
        sample_every: int = 1,
        strategy: DecisionStrategy | None = None,
        audit_sink: AuditSink | None = None,
        policy_error_mode: ErrorMode = ErrorMode.DENY,
        strategy_error_mode: ErrorMode = ErrorMode.DENY,
        audit_error_mode: ErrorMode = ErrorMode.DENY,
        policy_set_id: str | None = None,
    ) -> None:
        super().__init__(
            policies,
            strategy=strategy,
            audit_sink=audit_sink,
            policy_error_mode=policy_error_mode,
            strategy_error_mode=strategy_error_mode,
            audit_error_mode=audit_error_mode,
            policy_set_id=policy_set_id,
        )
        if not isinstance(candidate, AuthorizationEngine):
            raise TypeError("candidate must be an AuthorizationEngine.")
        if isinstance(candidate, ShadowAuthorizationEngine):
            raise TypeError("candidate must not be a shadow engine itself.")
        if candidate.audit_sink is not None:
            # Its decisions are not enforced, so they must not reach an audit
            # trail that records what was.
            raise ValueError("The candidate engine must not have an audit sink.")
        if observer is not None and not callable(observer):
            raise TypeError("observer must be callable.")
        if not isinstance(report_matches, bool):
            raise TypeError("report_matches must be a boolean.")
        if isinstance(sample_every, bool) or not isinstance(sample_every, int):
            raise TypeError("sample_every must be an integer.")
        if not 1 <= sample_every <= 1_000_000:
            raise ValueError("sample_every must be between 1 and 1000000.")
        self._candidate = candidate
        self._observer = observer
        self._report_matches = report_matches
        self._sample_every = sample_every
        self._lock = threading.Lock()
        self._seen = 0
        self._counts = dict.fromkeys(ShadowOutcome, 0)

    @property
    def candidate(self) -> AuthorizationEngine:
        return self._candidate

    def decide(self, request: AuthorizationRequest) -> Decision:
        decision = super().decide(request)
        self._observe(request, decision)
        return decision

    def _decide_state(self, request: AuthorizationRequest, state: str) -> Decision:
        decision = super()._decide_state(request, state)
        self._observe(request, decision)
        return decision

    def _observe(self, request: AuthorizationRequest, decision: Decision) -> None:
        try:
            self._shadow(request, decision)
        except Exception:
            # Shadowing is an observation. It never becomes the request's failure.
            logger.warning("Shadow evaluation failed", exc_info=True)

    def summary(self) -> dict[str, int]:
        """Counts of each outcome since the engine was created or last reset."""

        with self._lock:
            counts = {outcome.value: count for outcome, count in self._counts.items()}
            counts["compared"] = sum(self._counts.values())
            counts["decided"] = self._seen
        return counts

    def reset_summary(self) -> None:
        with self._lock:
            self._seen = 0
            self._counts = dict.fromkeys(ShadowOutcome, 0)

    def _shadow(self, request: AuthorizationRequest, enforced: Decision) -> None:
        with self._lock:
            self._seen += 1
            sampled = self._seen % self._sample_every == 0
        if not sampled:
            return
        candidate: Decision | None = None
        error_type: str | None = None
        try:
            candidate = self._candidate.decide(request)
        except Exception as error:
            error_type = type(error).__name__
        if candidate is None:
            outcome = ShadowOutcome.CANDIDATE_ERROR
        elif candidate.allowed == enforced.allowed:
            outcome = ShadowOutcome.MATCH
        elif candidate.allowed:
            outcome = ShadowOutcome.WOULD_ALLOW
        else:
            outcome = ShadowOutcome.WOULD_DENY
        with self._lock:
            self._counts[outcome] += 1
        if self._observer is None or (outcome is ShadowOutcome.MATCH and not self._report_matches):
            return
        self._observer(ShadowComparison(request, enforced, candidate, outcome, error_type))

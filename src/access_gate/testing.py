"""Table-driven tests for a policy set, with a report of what no case exercised.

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

``policy_coverage()`` goes further than "was this policy reached": it reports
every comparison and group of a declarative policy that no case made true, or
no case made false.

``compare_policy_sets()`` decides the same cases with two policy sets and
reports the cases they decide differently: what a change to the policies does
to requests you know.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import NoReturn

from .abac import (
    AllOf,
    AnyOf,
    AttributePolicy,
    Comparison,
    Condition,
    ConditionResult,
    ConditionState,
    Not,
    OperatorRegistry,
)
from .engine import AuthorizationEngine
from .integrity import policy_fingerprint
from .request_schema import RequestSchema, RequestSchemaPolicy
from .trace import DecisionTrace, StepOutcome
from .types import AuthorizationRequest, Decision, Resource, Subject, _plain_text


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
        action, subject = self.request.action, self.request.subject.identifier
        return _plain_text(
            self.name or f"{expected} {_plain_text(action)} for {_plain_text(subject)}"
        )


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

    def __bool__(self) -> bool:
        warnings.warn(
            "A PolicyTestReport used as a boolean is true even when cases failed; test "
            "report.ok instead. AccessGate 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True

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


def run_policy_cases(
    engine: AuthorizationEngine,
    cases: Iterable[PolicyCase],
    *,
    schema: RequestSchema | None = None,
) -> PolicyTestReport:
    """Decide every case with ``engine.explain()`` and report the differences.

    Nothing is audited or enforced. A policy that raises counts as exercised
    only by the cases in which it allowed or denied.

    With ``schema``, a case whose request does not conform to it fails as
    well: a case that misspells an attribute is denied, and says nothing of
    the rule it was written for. Without ``schema``, that of a
    :class:`RequestSchemaPolicy` in the engine is used. A case may name that
    policy, and then its request has to be one that the policy denies.
    """

    if not isinstance(engine, AuthorizationEngine):
        raise TypeError("run_policy_cases requires an AuthorizationEngine.")
    if schema is not None and not isinstance(schema, RequestSchema):
        raise TypeError("schema must be a RequestSchema.")
    checking = [policy for policy in engine.policies if type(policy) is RequestSchemaPolicy]
    if schema is None and checking:
        schema = checking[0].schema
    enforcing = {policy.name for policy in checking if policy.enforce}
    outcomes: dict[str, set[str]] = {name: set() for name in _named(engine)}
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
        violations = (
            () if schema is None or case.policy in enforcing else schema.violations(case.request)
        )
        if violations:
            # First, because it explains whatever else is not as expected.
            message = "the request does not conform to the request schema: " + " ".join(
                violation.message for violation in violations
            )
        elif decision.allowed is not case.allowed:
            found = "allowed" if decision.allowed else "denied"
            message = (
                f"expected {expected}, but the request was {found}: {_plain_text(decision.reason)}"
            )
        elif case.policy is not None and decision.policy != case.policy:
            message = (
                f"expected {_plain_text(case.policy)} to decide, but {_who(decision)} did: "
                f"{_plain_text(decision.reason)}"
            )
        else:
            continue
        failures.append(PolicyCaseFailure(index, case, trace, message))
    decided = {StepOutcome.ALLOW.value, StepOutcome.DENY.value}
    only_logging = {policy.name for policy in checking} - enforcing
    return PolicyTestReport(
        cases=count,
        failures=tuple(failures),
        unexercised=tuple(
            name
            for name, seen in outcomes.items()
            if not seen & decided and name not in only_logging
        ),
        outcomes={name: frozenset(seen) for name, seen in outcomes.items()},
    )


def assert_policy_cases(
    engine: AuthorizationEngine,
    cases: Iterable[PolicyCase],
    *,
    require_exercised: bool = False,
    min_coverage: float | None = None,
    schema: RequestSchema | None = None,
) -> PolicyTestReport:
    """Raise ``AssertionError`` with each failing case's trace; return the report.

    With ``require_exercised`` it also fails when a policy never allowed or
    denied in any case, so a rule cannot ship without a test that reaches it.
    With ``min_coverage`` (a percentage, 0 to 100) it also fails when
    ``policy_coverage()`` of the same cases is lower. ``schema`` is as for
    :func:`run_policy_cases`.
    """

    if min_coverage is not None:
        _percentage(min_coverage)
        cases = tuple(cases)
    report = run_policy_cases(engine, cases, schema=schema)
    if report.failures or (require_exercised and report.unexercised):
        raise AssertionError(report.describe())
    if min_coverage is not None:
        coverage = policy_coverage(engine, cases)
        if not coverage.meets(min_coverage):
            raise AssertionError(
                f"Policy coverage is below {min_coverage:g}%.\n" + coverage.describe()
            )
    return report


# --- comparing two policy sets ---------------------------------------------------------------

#: The request was denied before and is allowed now: access was widened.
NEWLY_ALLOWED = "newly_allowed"
#: The request was allowed before and is denied now: someone loses access.
NEWLY_DENIED = "newly_denied"
#: The outcome is the same, but another policy (or none) now decides it.
DECIDED_DIFFERENTLY = "decided_differently"


@dataclass(frozen=True, slots=True)
class PolicyCaseChange:
    """A case that two policy sets decide differently, with both traces."""

    index: int
    case: PolicyCase
    kind: str
    before: DecisionTrace
    after: DecisionTrace

    @property
    def message(self) -> str:
        old, new = self.before.decision, self.after.decision
        if self.kind == DECIDED_DIFFERENTLY:
            outcome = "allowed" if new.allowed else "denied"
            return f"still {outcome}, but decided by {_who(new)} instead of {_who(old)}"
        was, now = ("denied", "allowed") if new.allowed else ("allowed", "denied")
        return (
            f"was {was} ({_who(old)}: {_plain_text(old.reason)}), "
            f"now {now} ({_who(new)}: {_plain_text(new.reason)})"
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "case": self.case.label,
            "kind": self.kind,
            "message": self.message,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class PolicySetComparison:
    """What differs between two policy sets, and the cases they decide differently.

    ``added``, ``removed`` and ``changed`` name policies. ``changed`` holds the
    declarative policies whose fingerprint differs; a policy written in code
    cannot be compared and is listed in ``uncompared`` unless both sets hold
    the same object. No difference in the cases means only that these cases
    are decided alike, not that the two sets are equivalent.
    """

    cases: int
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[str, ...]
    uncompared: tuple[str, ...]
    #: The policies both sets hold are in another order.
    reordered: bool
    changes: tuple[PolicyCaseChange, ...]

    def __bool__(self) -> NoReturn:
        raise TypeError(
            "A PolicySetComparison is no yes or no; test comparison.same_outcomes or "
            "comparison.same_policies."
        )

    def _of(self, kind: str) -> tuple[PolicyCaseChange, ...]:
        return tuple(change for change in self.changes if change.kind == kind)

    @property
    def newly_allowed(self) -> tuple[PolicyCaseChange, ...]:
        return self._of(NEWLY_ALLOWED)

    @property
    def newly_denied(self) -> tuple[PolicyCaseChange, ...]:
        return self._of(NEWLY_DENIED)

    @property
    def decided_differently(self) -> tuple[PolicyCaseChange, ...]:
        return self._of(DECIDED_DIFFERENTLY)

    @property
    def same_outcomes(self) -> bool:
        """Every case is allowed or denied as before, whichever policy decides it."""

        return not self.newly_allowed and not self.newly_denied

    @property
    def same_policies(self) -> bool:
        return not (self.added or self.removed or self.changed or self.uncompared or self.reordered)

    def describe(self) -> str:
        lines = []
        for title, names in (
            ("Added", self.added),
            ("Removed", self.removed),
            ("Changed", self.changed),
            ("Not compared (not declarative)", self.uncompared),
        ):
            if names:
                lines.append(f"{title}: {', '.join(names)}.")
        if self.reordered:
            lines.append("The policies are in another order.")
        if self.same_policies:
            lines.append("The two policy sets hold the same policies in the same order.")
        lines.append(
            f"{self.cases} case(s): {len(self.newly_allowed)} newly allowed, "
            f"{len(self.newly_denied)} newly denied, "
            f"{len(self.decided_differently)} decided by another policy."
        )
        for change in self.changes:
            lines.append(f"Case {change.index} ({change.case.label}): {change.message}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "policies": {
                "added": list(self.added),
                "removed": list(self.removed),
                "changed": list(self.changed),
                "uncompared": list(self.uncompared),
                "reordered": self.reordered,
            },
            "cases": self.cases,
            "newly_allowed": len(self.newly_allowed),
            "newly_denied": len(self.newly_denied),
            "decided_differently": len(self.decided_differently),
            "changes": [change.to_dict() for change in self.changes],
        }


def _who(decision: Decision) -> str:
    """The policy that decided, for a message."""

    return _plain_text(decision.policy or "no policy")


def _named(engine: AuthorizationEngine) -> dict[str, object]:
    return {_plain_text(policy.name): policy for policy in engine.policies}


def compare_policy_sets(
    before: AuthorizationEngine,
    after: AuthorizationEngine,
    cases: Iterable[PolicyCase] = (),
) -> PolicySetComparison:
    """Decide every case with both engines and report what differs.

    ``before`` is the policy set in use and ``after`` the one proposed. Each
    case's request is decided with ``explain()`` by both; nothing is audited
    or enforced, and what a case expects is not looked at (``run_policy_cases``
    does that). A request denied before and allowed after is ``newly_allowed``:
    the change widens access for it.
    """

    for engine in (before, after):
        if not isinstance(engine, AuthorizationEngine):
            raise TypeError("compare_policy_sets requires two AuthorizationEngine objects.")
    old, new = _named(before), _named(after)
    changed: list[str] = []
    uncompared: list[str] = []
    for name, policy in new.items():
        if name not in old or old[name] is policy:
            continue
        previous = old[name]
        if isinstance(policy, AttributePolicy) and isinstance(previous, AttributePolicy):
            if policy_fingerprint(policy) != policy_fingerprint(previous):
                changed.append(name)
        else:
            uncompared.append(name)
    kept_before = [name for name in old if name in new]
    kept_after = [name for name in new if name in old]

    changes: list[PolicyCaseChange] = []
    count = 0
    for index, case in enumerate(cases, start=1):
        if not isinstance(case, PolicyCase):
            raise TypeError("Every case must be a PolicyCase.")
        count += 1
        was, now = before.explain(case.request), after.explain(case.request)
        if was.decision.allowed is not now.decision.allowed:
            kind = NEWLY_ALLOWED if now.decision.allowed else NEWLY_DENIED
        elif was.decision.policy != now.decision.policy:
            kind = DECIDED_DIFFERENTLY
        else:
            continue
        changes.append(PolicyCaseChange(index, case, kind, was, now))
    return PolicySetComparison(
        cases=count,
        added=tuple(name for name in new if name not in old),
        removed=tuple(name for name in old if name not in new),
        changed=tuple(changed),
        uncompared=tuple(uncompared),
        reordered=kept_before != kept_after,
        changes=tuple(changes),
    )


# --- coverage --------------------------------------------------------------------------------

_TRUE = ConditionState.MATCH.value
_FALSE = ConditionState.NO_MATCH.value
_UNKNOWN = ConditionState.INDETERMINATE.value
_DECIDED = frozenset({StepOutcome.ALLOW.value, StepOutcome.DENY.value})


def _percentage(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("A coverage percentage must be a number.")
    if not 0 <= value <= 100:  # also refuses NaN
        raise ValueError("A coverage percentage must be between 0 and 100.")
    return float(value)


@dataclass(frozen=True, slots=True)
class ConditionCoverage:
    """What the cases did with one comparison or group of a declarative policy.

    ``pointer`` is the JSON Pointer of the condition in the policy's document
    (``/condition/conditions/1``). ``description`` names the attributes and the
    operator and never a literal's value. ``states`` holds the outcomes seen:
    ``match``, ``no_match`` and ``indeterminate``.
    """

    pointer: str
    kind: str
    description: str
    evaluated: int
    states: frozenset[str]

    @property
    def counted(self) -> bool:
        """A negation is not counted: it is its child, reversed."""

        return self.kind != "not"

    @property
    def missing(self) -> tuple[str, ...]:
        """Of ``match`` and ``no_match``, the outcomes no case produced."""

        if not self.counted:
            return ()
        return tuple(state for state in (_TRUE, _FALSE) if state not in self.states)

    def to_dict(self) -> dict[str, object]:
        return {
            "pointer": self.pointer,
            "kind": self.kind,
            "description": self.description,
            "evaluated": self.evaluated,
            "states": sorted(self.states),
            "missing": list(self.missing),
        }


@dataclass(frozen=True, slots=True)
class PolicyCoverage:
    """One policy's coverage.

    ``conditions`` is empty for a policy written in Python (a ``FunctionPolicy``,
    a ``RolePolicy`` or your own class): its branches are code, which a Python
    coverage tool measures. Such a policy is one point, covered when a case
    made it allow or deny.
    """

    policy: str
    #: The cases in which the engine evaluated the policy.
    evaluated: int
    outcomes: frozenset[str]
    conditions: tuple[ConditionCoverage, ...]
    #: True when the policy compares an attribute that can be missing, the cases
    #: reached the policy, and none of them left it unable to evaluate.
    indeterminate_untested: bool = False

    @property
    def declarative(self) -> bool:
        return bool(self.conditions)

    @property
    def total(self) -> int:
        if not self.conditions:
            return 1
        return 2 * sum(1 for condition in self.conditions if condition.counted)

    @property
    def covered(self) -> int:
        if not self.conditions:
            return 1 if self.outcomes & _DECIDED else 0
        return sum(2 - len(condition.missing) for condition in self.conditions if condition.counted)

    def to_dict(self) -> dict[str, object]:
        return {
            "policy": self.policy,
            "declarative": self.declarative,
            "evaluated": self.evaluated,
            "outcomes": sorted(self.outcomes),
            "covered": self.covered,
            "total": self.total,
            "indeterminate_untested": self.indeterminate_untested,
            "conditions": [condition.to_dict() for condition in self.conditions],
        }


@dataclass(frozen=True, slots=True)
class PolicyCoverageReport:
    """Which parts of a policy set a table of cases reached.

    A point is one outcome of one condition: every comparison and every
    ``all_of`` or ``any_of`` group of a declarative policy should be seen to
    match and seen not to match. A policy written in Python is one point.
    """

    cases: int
    policies: tuple[PolicyCoverage, ...]

    def __bool__(self) -> NoReturn:
        raise TypeError("A PolicyCoverageReport is no yes or no; test report.meets(minimum).")

    @property
    def total(self) -> int:
        return sum(policy.total for policy in self.policies)

    @property
    def covered(self) -> int:
        return sum(policy.covered for policy in self.policies)

    @property
    def percent(self) -> float:
        """Covered points as a percentage; 100 for an engine with no policy."""

        total = self.total
        return 100.0 if not total else self.covered * 100 / total

    def meets(self, minimum: float) -> bool:
        """Whether the coverage is at least ``minimum`` percent, compared exactly."""

        return self.covered * 100 >= _percentage(minimum) * self.total

    def describe(self) -> str:
        """A multi-line account. It holds names, pointers and operators, never values."""

        # Rounded down, so 99.96% is never printed as 100.0%.
        shown = int(self.percent * 10) / 10
        lines = [
            f"Coverage: {self.covered} of {self.total} point(s) ({shown:.1f}%) "
            f"from {self.cases} case(s)."
        ]
        for policy in self.policies:
            if policy.covered == policy.total:
                continue
            if not policy.evaluated:
                lines.append(f"{policy.policy}: no case uses an action it applies to.")
                continue
            if not policy.declarative:
                lines.append(f"{policy.policy}: no case made it allow or deny.")
                continue
            lines.append(f"{policy.policy}: {policy.covered} of {policy.total}")
            for condition in policy.conditions:
                if not condition.missing:
                    continue
                if not condition.evaluated:
                    gap = "never evaluated"
                else:
                    gap = " and ".join(
                        "never matched" if state == _TRUE else "always matched"
                        for state in condition.missing
                    )
                lines.append(f"  {condition.pointer} ({condition.description}): {gap}")
        untested = [policy.policy for policy in self.policies if policy.indeterminate_untested]
        if untested:
            lines.append(
                "No case left out an attribute these policies compare, so what they do "
                "when one is missing is untested: " + ", ".join(untested) + "."
            )
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "cases": self.cases,
            "covered": self.covered,
            "total": self.total,
            "percent": self.percent,
            "policies": [policy.to_dict() for policy in self.policies],
        }


class _Node:
    __slots__ = ("description", "evaluated", "fallible", "kind", "pointer", "states")

    def __init__(self, pointer: str, kind: str, description: str, fallible: bool) -> None:
        self.pointer = pointer
        self.kind = kind
        self.description = description
        #: A comparison that is indeterminate when an attribute it reads is missing.
        self.fallible = fallible
        self.evaluated = 0
        self.states: set[str] = set()


class _Probe:
    """A condition that records the state the real condition returned."""

    __slots__ = ("_condition", "_node")

    def __init__(self, condition: Condition, node: _Node) -> None:
        self._condition = condition
        self._node = node

    def evaluate(
        self, request: AuthorizationRequest, operators: OperatorRegistry
    ) -> ConditionResult:
        result = self._condition.evaluate(request, operators)
        if isinstance(result, ConditionResult):
            self._node.evaluated += 1
            self._node.states.add(result.state.value)
        return result

    def to_dict(self) -> dict[str, object]:  # pragma: no cover - a probe is never serialized
        return self._condition.to_dict()


def _describe(condition: Condition) -> tuple[str, str]:
    if type(condition) is Comparison:
        text = f"{condition.left.label} {condition.operator}"
        if condition.right is not None:
            text += f" {condition.right.label}"
        return "comparison", text
    if type(condition) is AllOf:
        return "all_of", f"all of {len(condition.conditions)}"
    if type(condition) is AnyOf:
        return "any_of", f"any of {len(condition.conditions)}"
    if type(condition) is Not:
        return "not", "not"
    return "custom", type(condition).__name__


def _instrument(condition: Condition, pointer: str, nodes: list[_Node]) -> Condition:
    """Rebuild the tree with a probe around every node.

    The library's own ``AllOf``, ``AnyOf`` and ``Not`` evaluate the probed
    children, so what is recorded is what an evaluation really reaches: a
    condition after one that already settled its group is not evaluated.
    """

    kind, description = _describe(condition)
    node = _Node(
        pointer,
        kind,
        description,
        type(condition) is Comparison and condition.operator not in ("exists", "not_exists"),
    )
    nodes.append(node)
    rebuilt: Condition = condition
    if type(condition) is AllOf or type(condition) is AnyOf:
        rebuilt = type(condition)(
            *(
                _instrument(child, f"{pointer}/conditions/{index}", nodes)
                for index, child in enumerate(condition.conditions)
            )
        )
    elif type(condition) is Not:
        rebuilt = Not(_instrument(condition.condition, f"{pointer}/condition", nodes))
    return _Probe(rebuilt, node)


def _indeterminate_untested(nodes: Sequence[_Node]) -> bool:
    if not nodes or not nodes[0].evaluated:
        return False
    return _UNKNOWN not in nodes[0].states and any(node.fallible for node in nodes)


def policy_coverage(
    engine: AuthorizationEngine, cases: Iterable[PolicyCase]
) -> PolicyCoverageReport:
    """Report which conditions of the engine's policies the cases reached.

    Every case is decided with ``engine.explain()``; nothing is audited or
    enforced. For each ``AttributePolicy`` the engine evaluated for a case, its
    condition is evaluated once more with a recorder around every comparison
    and group, by the same code and in the same order as the engine does it.
    A policy that raised for a case is not measured for that case. Expected
    decisions are not checked here: use ``run_policy_cases()`` for that.
    """

    if not isinstance(engine, AuthorizationEngine):
        raise TypeError("policy_coverage requires an AuthorizationEngine.")
    policies = engine.policies
    names = [_plain_text(policy.name) for policy in policies]
    evaluated = dict.fromkeys(names, 0)
    outcomes: dict[str, set[str]] = {name: set() for name in names}
    nodes: dict[str, list[_Node]] = {}
    probes: dict[str, tuple[Condition, OperatorRegistry]] = {}
    for name, policy in zip(names, policies, strict=True):
        if isinstance(policy, AttributePolicy):
            nodes[name] = []
            probes[name] = (
                _instrument(policy.condition, "/condition", nodes[name]),
                policy.operators,
            )
    count = 0
    for case in cases:
        if not isinstance(case, PolicyCase):
            raise TypeError("Every case must be a PolicyCase.")
        count += 1
        for step in engine.explain(case.request).steps:
            if step.outcome is StepOutcome.NOT_APPLICABLE:
                continue
            evaluated[step.policy] += 1
            outcomes[step.policy].add(step.outcome.value)
            probe = probes.get(step.policy)
            if probe is not None and step.outcome is not StepOutcome.ERROR:
                probe[0].evaluate(case.request, probe[1])
    return PolicyCoverageReport(
        cases=count,
        policies=tuple(
            PolicyCoverage(
                policy=name,
                evaluated=evaluated[name],
                outcomes=frozenset(outcomes[name]),
                conditions=tuple(
                    ConditionCoverage(
                        node.pointer,
                        node.kind,
                        node.description,
                        node.evaluated,
                        frozenset(node.states),
                    )
                    for node in nodes.get(name, ())
                ),
                indeterminate_untested=_indeterminate_untested(nodes.get(name, ())),
            )
            for name in names
        ),
    )

"""Static checks of a policy set: mistakes found without a request.

``lint_policies()`` reads policies and reports what is true of them for every
request: a condition that can never match, a path that can never resolve, a
grant that a deny rule always overrides. Nothing is evaluated against live
data, no custom operator or condition is called, and a finding never changes
what the engine decides.

Every finding is a claim about all requests, so the analysis only says what it
can show. It follows the evaluator's three states (match, no match,
indeterminate), treats anything it cannot see into (a custom condition, a
custom operator, a policy that is not an ``AttributePolicy``) as able to do
anything, and so misses mistakes rather than inventing them. No finding does
not mean the policies are right: test them with ``access_gate.testing``.

Findings that compare policies with each other assume the default
deny-overrides strategy.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from itertools import count
from types import MappingProxyType
from typing import Final, cast

from .abac import (
    _BUILTIN_OPERATORS,
    _UNHASHABLE,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    Condition,
    Literal,
    Not,
    OperatorRegistry,
    _exact_key,
)
from .policies import MissEffect
from .types import Effect

__all__ = ["LINT_CODES", "LINT_NOTES", "MAX_LINT_POLICIES", "PolicyFinding", "lint_policies"]

#: The most policies one call compares with each other.
MAX_LINT_POLICIES: Final = 2_000

#: Every code ``lint_policies()`` reports, with what it means.
LINT_CODES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "unresolvable-path": "An attribute path that no request can resolve.",
        "constant-comparison": "A comparison with the same result for every request.",
        "self-comparison": "An attribute compared with itself.",
        "contradiction": "Conditions required together that can never all match.",
        "condition-never-matches": "A policy whose condition can never match.",
        "condition-always-matches": "A policy whose condition matches every request.",
        "always-denies": "A policy that denies every request for its actions.",
        "deny-rule-skips-unknown": (
            "A deny rule that abstains when its condition cannot be evaluated, so a "
            "request with a missing attribute passes it."
        ),
        "grants-every-action": "A policy that can allow and is not limited to named actions.",
        "grant-by-exclusion": (
            "A grant whose condition asks only that values differ or are absent, so every "
            "other value is allowed, a null included."
        ),
        "duplicate-name": "Two policies with the same name.",
        "duplicate-rule": "Two policies that differ only in name.",
        "grant-shadowed-by-deny": (
            "A grant that never takes effect, because another policy denies whenever "
            "it matches."
        ),
        "action-never-allowed": "An action that only deny rules apply to, so nothing allows it.",
    }
)

#: The codes that are notes: a choice to review, which may well be intended.
#: Every other code is a warning: something in the policies cannot do what it
#: was written to do.
LINT_NOTES: Final = frozenset(
    {"deny-rule-skips-unknown", "grants-every-action", "grant-by-exclusion"}
)

# Comparisons that say what a value must be, and those that say what it must not be.
_INCLUDING: Final = frozenset(
    {"eq", "in", "contains", "intersects", "subset_of", "superset_of", "exists"}
)
_EXCLUDING: Final = frozenset({"neq", "not_in", "not_contains", "not_exists"})

_MATCH: Final = "match"
_NO_MATCH: Final = "no_match"
_INDETERMINATE: Final = "indeterminate"
_ANY_STATE: Final = frozenset({_MATCH, _NO_MATCH, _INDETERMINATE})

_ALLOW: Final = "allow"
_DENY: Final = "deny"
_ABSTAIN: Final = "abstain"

# When one of a pair matches, the other is evaluated on the same operands by
# the same rules and does not match.
_COMPLEMENT: Final[Mapping[str, str]] = MappingProxyType(
    {
        "eq": "neq",
        "neq": "eq",
        "in": "not_in",
        "not_in": "in",
        "contains": "not_contains",
        "not_contains": "contains",
        "gt": "lte",
        "lte": "gt",
        "gte": "lt",
        "lt": "gte",
    }
)

# What a request always carries, and which of those hold further attributes.
_ROOTS: Final[Mapping[AttributeSource, Mapping[str, bool]]] = MappingProxyType(
    {
        AttributeSource.SUBJECT: {
            "id": False,
            "authenticated": False,
            "roles": False,
            "attributes": True,
        },
        AttributeSource.RESOURCE: {"id": False, "kind": False, "attributes": True},
        AttributeSource.ACTION: {"name": False, "attributes": True},
    }
)

# One value of every kind an attribute can hold. A built-in operator that
# fails for all of them beside a literal fails for every value beside it.
_SAMPLES: Final = (
    None,
    True,
    0,
    1.5,
    "",
    "a",
    b"a",
    (),
    ("a", 1),
    frozenset({"a"}),
    MappingProxyType({"a": 1}),
)

_NEVER: Final = "never"
_ALWAYS: Final = "always"
_MAYBE: Final = "maybe"

_Key = tuple[object, ...]


@dataclass(frozen=True, slots=True)
class PolicyFinding:
    """One thing ``lint_policies()`` found.

    ``code`` is one of ``LINT_CODES``. ``policy`` is the name of the policy the
    finding is about, ``path`` the place in its document
    (``condition.conditions[1]``) when the finding is about one part of it, and
    ``related`` the name of the other policy involved, if any. ``message``
    states the finding in a sentence; it quotes names and paths from the
    policies and no literal value. ``severity`` is ``"warning"`` for something
    that cannot do what it was written to do, and ``"note"`` for a choice to
    review (the codes in ``LINT_NOTES``).
    """

    code: str
    policy: str
    message: str
    path: str | None = None
    related: str | None = None

    @property
    def severity(self) -> str:
        return "note" if self.code in LINT_NOTES else "warning"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "policy": self.policy,
            "message": self.message,
            "path": self.path,
            "related": self.related,
        }


class _Analysis:
    """What is known of one ``AttributePolicy`` for every request."""

    def __init__(self, policy: AttributePolicy, opaque: Iterator[int]) -> None:
        self.policy = policy
        self.findings: list[PolicyFinding] = []
        self._opaque = opaque
        self.key, self.states = self._condition(policy.condition, "condition")
        self.outcomes = frozenset(self._outcome(state) for state in self.states)
        # Everything that matches whenever the whole condition does.
        self.conjuncts = _conjuncts(self.key)

    def _outcome(self, state: str) -> str:
        policy = self.policy
        if state == _MATCH:
            return _ALLOW if policy.match_effect is Effect.ALLOW else _DENY
        miss = policy.on_no_match if state == _NO_MATCH else policy.on_indeterminate
        return _DENY if miss is MissEffect.DENY else _ABSTAIN

    def _report(self, code: str, message: str, path: str | None = None) -> None:
        self.findings.append(PolicyFinding(code, self.policy.name, message, path))

    def _unknown(self) -> tuple[_Key, frozenset[str]]:
        # Never equal to another key: nothing is concluded from it.
        return ("opaque", next(self._opaque)), _ANY_STATE

    def _condition(self, condition: Condition, path: str) -> tuple[_Key, frozenset[str]]:
        # Exact types only: a subclass may evaluate differently.
        kind = type(condition)
        if kind is Comparison:
            return self._comparison(cast(Comparison, condition), path)
        if kind is Not:
            key, states = self._condition(cast(Not, condition).condition, f"{path}.condition")
            flipped = frozenset(
                {_MATCH: _NO_MATCH, _NO_MATCH: _MATCH}.get(state, state) for state in states
            )
            return _negated(key), flipped
        if kind is AllOf or kind is AnyOf:
            return self._group(cast("AllOf | AnyOf", condition), path)
        return self._unknown()

    def _group(self, condition: AllOf | AnyOf, path: str) -> tuple[_Key, frozenset[str]]:
        every = type(condition) is AllOf
        parts = [
            self._condition(child, f"{path}.conditions[{index}]")
            for index, child in enumerate(condition.conditions)
        ]
        keys = frozenset(key for key, _ in parts)
        # AllOf: no match if any part does not match, else indeterminate if any
        # part is, else match. AnyOf is the same with match and no match
        # exchanged. Parts are taken as independent, which can only add states.
        decisive, other = (_NO_MATCH, _MATCH) if every else (_MATCH, _NO_MATCH)
        states: set[str] = set()
        if any(decisive in part for _, part in parts):
            states.add(decisive)
        if all(other in part for _, part in parts):
            states.add(other)
        if all(part - {decisive} for _, part in parts) and any(
            _INDETERMINATE in part for _, part in parts
        ):
            states.add(_INDETERMINATE)
        key: _Key = ("all" if every else "any", keys)
        if every and _MATCH in states:
            for part_key in keys:
                if _implies_no_match(keys - {part_key}, part_key):
                    states.discard(_MATCH)
                    self._report(
                        "contradiction",
                        "These conditions are required together and can never all match.",
                        path,
                    )
                    break
        return key, frozenset(states)

    def _comparison(self, comparison: Comparison, path: str) -> tuple[_Key, frozenset[str]]:
        operator = comparison.operator
        existence = operator in {"exists", "not_exists"}
        registry: OperatorRegistry = self.policy.operators
        if not existence and not registry.contains(operator):
            self._report(
                "constant-comparison",
                f"The operator {operator!r} is not registered, so this comparison can "
                "never be evaluated.",
                path,
            )
            return self._unknown()[0], frozenset({_INDETERMINATE})
        builtin = existence or (
            registry._operators.get(operator) is _BUILTIN_OPERATORS.get(operator)
        )
        left = self._operand(comparison.left)
        right = None if comparison.right is None else self._operand(comparison.right)
        if not builtin or left is None or (right is None and not existence):
            return self._unknown()
        left_key, left_presence = left
        key: _Key = ("cmp", operator, left_key, None if right is None else right[0])

        if existence:
            if left_presence == _MAYBE:
                return key, frozenset({_MATCH, _NO_MATCH})
            present = left_presence == _ALWAYS
            state = _MATCH if present == (operator == "exists") else _NO_MATCH
            if present:
                self._report(
                    "constant-comparison",
                    f"{comparison.left.label} is always present, so this comparison "
                    f"{'always' if state == _MATCH else 'never'} matches.",
                    path,
                )
            else:
                self._unresolvable(comparison.left, f"{path}.left")
            return key, frozenset({state})

        right_key, right_presence = cast("tuple[_Key, str]", right)
        unresolvable = False
        for operand, presence, side in (
            (comparison.left, left_presence, "left"),
            (comparison.right, right_presence, "right"),
        ):
            if presence == _NEVER:
                self._unresolvable(operand, f"{path}.{side}")
                unresolvable = True
        if unresolvable:
            return key, frozenset({_INDETERMINATE})

        left_literal = type(comparison.left) is Literal
        right_literal = type(comparison.right) is Literal
        evaluate = _BUILTIN_OPERATORS[operator]
        if left_literal and right_literal:
            state = _applied(
                evaluate,
                cast(Literal, comparison.left).value,
                cast(Literal, comparison.right).value,
            )
            self._report(
                "constant-comparison",
                "Both operands are literals, so this comparison "
                + {
                    _MATCH: "always matches.",
                    _NO_MATCH: "never matches.",
                    _INDETERMINATE: "can never be evaluated.",
                }[state],
                path,
            )
            return key, frozenset({state})
        if left_literal or right_literal:
            literal = cast(Literal, comparison.left if left_literal else comparison.right)
            if all(
                _applied(
                    evaluate,
                    literal.value if left_literal else sample,
                    sample if left_literal else literal.value,
                )
                == _INDETERMINATE
                for sample in _SAMPLES
            ):
                self._report(
                    "constant-comparison",
                    f"The operator {operator!r} cannot be applied to this literal "
                    f"({_kind(literal.value)}), so this comparison can never be evaluated.",
                    path,
                )
                return key, frozenset({_INDETERMINATE})
        elif left_key == right_key:
            self._report(
                "self-comparison",
                f"{comparison.left.label} is compared with itself.",
                path,
            )
        return key, _ANY_STATE

    def _operand(self, operand: object) -> tuple[_Key, str] | None:
        """The operand's key and whether it is present, or None if unknown."""

        if type(operand) is Literal:
            exact = _exact_key(operand.value)
            if exact is _UNHASHABLE:
                return ("literal", "unhashable", next(self._opaque)), _ALWAYS
            return ("literal", exact), _ALWAYS
        if type(operand) is AttributeRef:
            return ("ref", operand.source.value, operand.path), _presence(operand)
        return None

    def _unresolvable(self, operand: object, path: str) -> None:
        operand = cast(AttributeRef, operand)  # Only a reference can be absent.
        source = operand.source.value
        roots = _ROOTS[operand.source]
        first = operand.path.split(".")[0]
        if first in roots:
            detail = f"{source}.{first} holds one value and has nothing below it."
        else:
            names = ", ".join(f"{source}.{name}" for name in roots)
            detail = (
                f"A request carries {names}. Did you mean {source}.attributes.{operand.path}?"
            )
        self._report("unresolvable-path", f"{operand.label} can never resolve. {detail}", path)


def _presence(reference: AttributeRef) -> str:
    roots = _ROOTS.get(reference.source)
    if roots is None:  # The context is whatever the application passes.
        return _MAYBE
    first, *rest = reference.path.split(".")
    if first not in roots or (rest and not roots[first]):
        return _NEVER
    if reference.source is AttributeSource.RESOURCE or rest:
        return _MAYBE  # A request may carry no resource, or not this attribute.
    return _ALWAYS


def _applied(evaluate: Callable[[object, object], bool], left: object, right: object) -> str:
    try:
        matched = evaluate(left, right)
    except Exception:
        return _INDETERMINATE
    return _MATCH if matched else _NO_MATCH


def _kind(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, int | float):
        return "a number"
    if isinstance(value, str | bytes):
        return "text"
    if isinstance(value, Mapping):
        return "an object"
    if isinstance(value, Collection):
        return "a list"
    return type(value).__name__


def _negated(key: _Key) -> _Key:
    if key[0] == "not":
        return cast(_Key, key[1])
    if key[0] == "cmp" and key[1] in _COMPLEMENT:
        return ("cmp", _COMPLEMENT[str(key[1])], key[2], key[3])
    return ("not", key)


def _conjuncts(key: _Key) -> frozenset[_Key]:
    if key[0] != "all":
        return frozenset({key})
    parts = cast("frozenset[_Key]", key[1])
    return frozenset(inner for part in parts for inner in _conjuncts(part))


def _implies_match(known: frozenset[_Key], key: _Key) -> bool:
    """Whether ``key`` matches whenever everything in ``known`` does."""

    if key in known:
        return True
    if key[0] in {"all", "any"}:
        parts = cast("frozenset[_Key]", key[1])
        combine = all if key[0] == "all" else any
        return combine(_implies_match(known, part) for part in parts)
    if key[0] == "not":
        return _implies_no_match(known, cast(_Key, key[1]))
    if key[0] == "cmp" and key[1] in _COMPLEMENT:
        # Its complement was evaluated on the same operands and did not match.
        return _implies_no_match(known, _negated(key))
    return False


def _implies_no_match(known: frozenset[_Key], key: _Key) -> bool:
    """Whether ``key`` does not match whenever everything in ``known`` does."""

    if _negated(key) in known:
        return True
    if key[0] in {"all", "any"}:
        parts = cast("frozenset[_Key]", key[1])
        combine = any if key[0] == "all" else all
        return combine(_implies_no_match(known, part) for part in parts)
    if key[0] == "not":
        return _implies_match(known, cast(_Key, key[1]))
    if key[0] == "cmp" and key[1] == "eq":
        # Something equal to one literal is not equal to a different one. A
        # literal's key is equal exactly when the built-in eq says so.
        mine = (key[2], key[3])
        for other in known:
            if other[:2] != ("cmp", "eq"):
                continue
            theirs = (other[2], other[3])
            for subject, value in (mine, mine[::-1]):
                for same, differs in (theirs, theirs[::-1]):
                    if (
                        subject == same
                        and _is_literal(value)
                        and _is_literal(differs)
                        and value != differs
                    ):
                        return True
    return False


def _is_literal(key: object) -> bool:
    # Two items: an unhashable literal carries a third and is never compared.
    return isinstance(key, tuple) and len(key) == 2 and key[0] == "literal"


def _scope(actions: Collection[str] | None) -> str:
    if actions is None:
        return "every action"
    names = sorted(actions)
    shown = ", ".join(repr(name) for name in names[:5])
    return shown if len(names) <= 5 else f"{shown} and {len(names) - 5} more"


def _policy_findings(analysis: _Analysis) -> list[PolicyFinding]:
    policy = analysis.policy
    scope = _scope(policy.actions)
    found = list(analysis.findings)

    def report(code: str, message: str) -> None:
        found.append(PolicyFinding(code, policy.name, message))

    states, outcomes = analysis.states, analysis.outcomes
    if states == {_MATCH}:
        verb = "allows" if policy.match_effect is Effect.ALLOW else "denies"
        report(
            "condition-always-matches",
            f"The condition matches every request, so the policy {verb} every request "
            f"for {scope}.",
        )
    elif _MATCH not in states:
        if outcomes == {_DENY}:
            result = f"so the policy denies every request for {scope}."
        elif outcomes == {_ABSTAIN}:
            result = "so the policy has no effect."
        else:
            result = "so the policy can only deny or abstain."
        report("condition-never-matches", f"The condition can never match, {result}")
    elif outcomes == {_DENY}:
        report(
            "always-denies",
            "A match, a miss and a condition that cannot be evaluated all deny, so the "
            f"policy denies every request for {scope}.",
        )
    if (
        policy.match_effect is Effect.DENY
        and policy.on_indeterminate is MissEffect.ABSTAIN
        and _MATCH in states
        and _INDETERMINATE in states
    ):
        report(
            "deny-rule-skips-unknown",
            "This deny rule abstains when its condition cannot be evaluated, so a "
            "request with a missing or malformed attribute passes it. Use "
            "on_indeterminate deny unless that is intended.",
        )
    if (
        policy.match_effect is Effect.ALLOW
        and _MATCH in states
        and states != {_MATCH}
        and _by_exclusion(policy.condition)
    ):
        report(
            "grant-by-exclusion",
            "The policy allows when its condition matches, and the condition asks only "
            "that values differ or are absent. Every other value is allowed, a null "
            "included. Require what the request must be, and exclude with a deny rule.",
        )
    if policy.actions is None and _ALLOW in outcomes:
        report(
            "grants-every-action",
            "The policy can allow and names no actions, so it can allow any action, "
            "including ones added later.",
        )
    return found


def _by_exclusion(condition: Condition, negated: bool = False) -> bool:
    """Whether the condition can match without any value being what it must be.

    ``department neq "contractor"`` matches for every other department and
    for a null. A condition that also requires something, as in ``all_of``
    with a role, does not count; neither does an ordered comparison or an
    operator this analysis does not know.
    """

    kind = type(condition)
    if kind is Comparison:
        operator = cast(Comparison, condition).operator
        return operator in (_INCLUDING if negated else _EXCLUDING)
    if kind is Not:
        return _by_exclusion(cast(Not, condition).condition, not negated)
    if kind is AllOf or kind is AnyOf:
        children = [
            _by_exclusion(child, negated) for child in cast(AllOf, condition).conditions
        ]
        # Negated, a group swaps: not(all_of) matches when any member fails.
        return all(children) if (kind is AllOf) is not negated else any(children)
    return False


def _denies_whenever(grant: _Analysis, other: _Analysis) -> bool:
    """Whether ``other`` denies every request ``grant`` allows."""

    if other.outcomes == {_DENY}:
        return True
    policy = other.policy
    if policy.match_effect is Effect.DENY and _implies_match(grant.conjuncts, other.key):
        return True
    return policy.on_no_match is MissEffect.DENY and _implies_no_match(
        grant.conjuncts, other.key
    )


def _shared_actions(
    grant: AttributePolicy, other: AttributePolicy
) -> tuple[bool, frozenset[str] | None]:
    """Whether the two share an action, and which of the grant's (None: all)."""

    if other.actions is None:
        return True, None
    if grant.actions is None:
        return True, other.actions
    shared = grant.actions & other.actions
    return bool(shared), None if shared == grant.actions else shared


def lint_policies(policies: Iterable[object]) -> tuple[PolicyFinding, ...]:
    """Report what is wrong with ``policies`` for every request.

    ``policies`` is the engine's whole list, in order. ``AttributePolicy``
    objects are analysed; any other policy is taken to be able to allow or deny
    anything, so it is never the subject of a finding and it silences
    ``action-never-allowed``. Findings come in policy order, each policy's own
    before those that compare it with another. The codes are in ``LINT_CODES``.

    Raises ``TypeError`` for a list that is not policies and ``ValueError`` for
    more than ``MAX_LINT_POLICIES``.
    """

    if isinstance(policies, str | bytes | Mapping):
        raise TypeError("policies must be an iterable of policies.")
    listed = list(policies)
    if len(listed) > MAX_LINT_POLICIES:
        raise ValueError(f"lint_policies compares at most {MAX_LINT_POLICIES} policies.")
    for policy in listed:
        if not callable(getattr(policy, "evaluate", None)):
            raise TypeError("policies must be an iterable of policies.")

    opaque = count()
    analysed = [
        _Analysis(policy, opaque)
        for policy in listed
        if type(policy) is AttributePolicy
    ]
    complete = len(analysed) == len(listed)
    findings: list[PolicyFinding] = []
    first_named: dict[str, int] = {}
    rules: dict[object, str] = {}
    for index, analysis in enumerate(analysed):
        policy = analysis.policy
        findings.extend(_policy_findings(analysis))

        if policy.name in first_named:
            findings.append(
                PolicyFinding(
                    "duplicate-name",
                    policy.name,
                    f"The name {policy.name!r} is used by more than one policy, so a "
                    "decision or an audit record cannot say which one decided.",
                )
            )
        else:
            first_named[policy.name] = index
        rule = (
            policy.actions,
            policy.match_effect,
            policy.on_no_match,
            policy.on_indeterminate,
            analysis.key,
        )
        if rule in rules and rules[rule] != policy.name:
            findings.append(
                PolicyFinding(
                    "duplicate-rule",
                    policy.name,
                    f"The policy is the same rule as {rules[rule]!r} under another name.",
                    related=rules[rule],
                )
            )
        else:
            rules.setdefault(rule, policy.name)

        if _ALLOW not in analysis.outcomes:
            continue
        for other in analysed:
            if other is analysis:
                continue
            overlap, partial = _shared_actions(policy, other.policy)
            if not overlap or not _denies_whenever(analysis, other):
                continue
            where = "" if partial is None else f" for {_scope(partial)}"
            findings.append(
                PolicyFinding(
                    "grant-shadowed-by-deny",
                    policy.name,
                    f"The policy can never allow{where}: whenever its condition "
                    f"matches, {other.policy.name!r} denies, and a denial overrides.",
                    related=other.policy.name,
                )
            )

    if complete:
        named = sorted({action for item in analysed for action in item.policy.actions or ()})
        for action in named:
            applicable = [
                item
                for item in analysed
                if item.policy.actions is None or action in item.policy.actions
            ]
            # A grant that cannot take effect has its own finding; this one is
            # for an action that was given deny rules and nothing else.
            if all(item.policy.match_effect is Effect.DENY for item in applicable):
                owner = next(item for item in applicable if item.policy.actions is not None)
                findings.append(
                    PolicyFinding(
                        "action-never-allowed",
                        owner.policy.name,
                        f"Only deny rules apply to {action!r}: no policy can allow it, "
                        "so every request for it is denied.",
                    )
                )
    return tuple(findings)

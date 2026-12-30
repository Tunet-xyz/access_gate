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

What it can show depends on what is known of a request. By itself that is
little: every request has a subject with text for an identifier. With a
:class:`~access_gate.RequestSchema` it is every name, type and listed value the
application declares, and a finding is a claim about the requests that conform
to the schema.

Findings that compare policies with each other assume the default
deny-overrides strategy.
"""

from __future__ import annotations

import json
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
    _is_ordinary_enum,
    _kinds,
)
from .policies import (
    MissEffect,
    OwnerPolicy,
    RoleActionsPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)
from .request_schema import (
    _NO_SCHEMA,
    _TYPES,
    RequestSchema,
    RequestSchemaPolicy,
    _Declared,
    _did_you_mean,
    _in_words,
    _Scope,
    _suggestion,
    _type_of,
    _walk,
)
from .types import Effect, _as_text, _plain_text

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
        "type-mismatch": (
            "A comparison that the types or the listed values of its operands rule out, such "
            "as an integer that is to equal text."
        ),
        "undeclared-attribute": "An attribute that the request schema does not declare.",
        "undeclared-value": (
            "A role, resource kind, action name or other value that the request schema does "
            "not list."
        ),
        "undeclared-action": "A policy for an action that the request schema does not declare.",
        "enum-literal": (
            "A comparison with a member of an ordinary Enum, which equals only itself and not "
            "its value."
        ),
    }
)

#: The codes that are notes: a choice to review, which may well be intended.
#: Every other code is a warning: something in the policies cannot do what it
#: was written to do.
LINT_NOTES: Final = frozenset(
    {"deny-rule-skips-unknown", "grants-every-action", "grant-by-exclusion", "enum-literal"}
)

# Comparisons that say what a value must be, and those that say what it must not be.
_INCLUDING: Final = frozenset(
    {"eq", "in", "contains", "intersects", "subset_of", "superset_of", "exists"}
)
_EXCLUDING: Final = frozenset({"neq", "not_in", "not_contains", "not_exists"})
_ORDERING: Final = frozenset({"gt", "gte", "lt", "lte"})
_SET_OPERATORS: Final = frozenset({"intersects", "subset_of", "superset_of"})
#: The most values of one list that are reported one by one.
_MAX_REPORTED_VALUES: Final = 5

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
    policies, names and values from the request schema, and no literal value
    of a policy. ``severity`` is ``"warning"`` for something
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


@dataclass(frozen=True, slots=True)
class _Side:
    """One operand of a comparison."""

    operand: Literal | AttributeRef
    path: str
    key: _Key
    presence: str
    #: What an attribute can hold. Nothing for a literal, and for an attribute
    #: that no request has.
    declared: tuple[_Declared, ...] = ()

    @property
    def literal(self) -> bool:
        return type(self.operand) is Literal

    @property
    def value(self) -> object:
        return cast(Literal, self.operand).value

    @property
    def label(self) -> str:
        return self.operand.label


class _Analysis:
    """What is known of one ``AttributePolicy`` for every request."""

    def __init__(
        self, policy: AttributePolicy, opaque: Iterator[int], scope: _Scope | None = None
    ) -> None:
        self.policy = policy
        self.findings: list[PolicyFinding] = []
        self._opaque = opaque
        self._scope = _NO_SCHEMA._scope(policy.actions) if scope is None else scope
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
        left = self._operand(comparison.left, f"{path}.left")
        right = self._operand(comparison.right, f"{path}.right")
        absent = [side for side in (left, right) if side is not None and side.presence == _NEVER]
        for side in absent:
            self._absent(cast(AttributeRef, side.operand), side.path)
        if left is None or (right is None and not existence):
            return self._unknown()
        key: _Key = ("cmp", operator, left.key, None if right is None else right.key)

        if existence:
            if left.presence == _MAYBE:
                return key, frozenset({_MATCH, _NO_MATCH})
            present = left.presence == _ALWAYS
            state = _MATCH if present == (operator == "exists") else _NO_MATCH
            if present:
                self._report(
                    "constant-comparison",
                    f"{left.label} is always present, so this comparison "
                    f"{'always' if state == _MATCH else 'never'} matches.",
                    path,
                )
            return key, frozenset({state})
        if absent:
            # Whatever the operator is: it is not asked about a missing value.
            return key, frozenset({_INDETERMINATE})
        if not builtin:
            return self._unknown()

        right = cast(_Side, right)
        evaluate = _BUILTIN_OPERATORS[operator]
        if left.literal and right.literal:
            state = _applied(evaluate, left.value, right.value)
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
        if left.literal or right.literal:
            literal = left.value if left.literal else right.value
            unnamed = _unnamed(literal)
            if all(
                _applied(
                    evaluate,
                    unnamed if left.literal else sample,
                    sample if left.literal else unnamed,
                )
                == _INDETERMINATE
                for sample in _SAMPLES
            ):
                self._report(
                    "constant-comparison",
                    f"The operator {operator!r} cannot be applied to this literal "
                    f"({_kind(literal)}), so this comparison can never be evaluated.",
                    path,
                )
                return key, frozenset({_INDETERMINATE})
        elif left.key == right.key:
            self._report(
                "self-comparison",
                f"{left.label} is compared with itself.",
                path,
            )
            return key, _ANY_STATE
        return key, self._typed(operator, left, right, path)

    def _operand(self, operand: object, path: str) -> _Side | None:
        """The operand and what is known of it, or None if nothing is."""

        if type(operand) is Literal:
            exact = _exact_key(operand.value)
            key: _Key = (
                ("literal", "unhashable", next(self._opaque))
                if exact is _UNHASHABLE
                else ("literal", exact)
            )
            return _Side(operand, path, key, _ALWAYS)
        if type(operand) is AttributeRef:
            presence = _presence(operand)
            declared: tuple[_Declared, ...] = ()
            if presence != _NEVER:
                declared = self._scope.find(operand.source, operand.path).declared
                # That the schema requires an attribute does not make it
                # _ALWAYS: a policy may guard against a request that lacks it.
                presence = presence if declared else _NEVER
            return _Side(
                operand, path, ("ref", operand.source.value, operand.path), presence, declared
            )
        return None

    def _absent(self, operand: AttributeRef, path: str) -> None:
        """Report an attribute that no request has."""

        source = operand.source.value
        if _presence(operand) == _NEVER:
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
        else:
            message = _undeclared(self._scope, operand.source, operand.path)
            self._report("undeclared-attribute", message, path)

    # -- the types and values of attributes ---------------------------------------------------

    def _typed(self, operator: str, left: _Side, right: _Side, path: str) -> frozenset[str]:
        """The states that the types and the listed values leave.

        A comparison with null is taken as a guard. That the schema makes one
        unnecessary is no mistake.
        """

        never = frozenset({_MATCH if operator in _EXCLUDING else _NO_MATCH, _INDETERMINATE})
        if operator in _ORDERING:
            wrong = [
                side
                for side in (left, right)
                if side.declared and not any(item.can_be_number() for item in side.declared)
            ]
            for side in wrong:
                words = _words(side.declared)
                advice = ""
                if "date" in words:
                    advice = " Pass seconds since the epoch, for example."
                elif "Decimal" in words:
                    advice = " Pass an integer, in the smallest unit for example."
                self._report(
                    "type-mismatch",
                    f"The operator {operator!r} compares numbers, and {side.label} is "
                    f"{words}.{advice}",
                    side.path,
                )
            return frozenset({_INDETERMINATE}) if wrong else _ANY_STATE
        if operator in {"eq", "neq"}:
            if left.literal or right.literal:
                side, literal = (right, left) if left.literal else (left, right)
                refused = self._refused(side, side.declared, literal.value, literal.path, operator)
                return never if refused else _ANY_STATE
            if self._differ(left, left.declared, right, right.declared, path):
                return never
            return _ANY_STATE
        if operator in _SET_OPERATORS:
            return self._sets(operator, left, right, path, never)

        container, item = (left, right) if operator.endswith("contains") else (right, left)
        if container.literal:
            values = _items(container.value)
            if not values:
                self._report(
                    "constant-comparison",
                    "The list is empty, so this comparison "
                    + ("always matches" if operator in _EXCLUDING else "never matches")
                    + f" when {item.label} is present.",
                    path,
                )
                return never
            refused_values = self._refused_values(item, item.declared, container, operator)
            return never if refused_values == len(values) else _ANY_STATE
        members = self._members(container, operator)
        if not members:
            return frozenset({_INDETERMINATE})
        if item.literal:
            refused = self._refused(container, members, item.value, item.path, operator)
            return never if refused else _ANY_STATE
        return never if self._differ(item, item.declared, container, members, path) else _ANY_STATE

    def _sets(
        self, operator: str, left: _Side, right: _Side, path: str, never: frozenset[str]
    ) -> frozenset[str]:
        members = {
            side.path: self._members(side, operator) for side in (left, right) if not side.literal
        }
        if not all(members.values()):
            return frozenset({_INDETERMINATE})
        if not left.literal and not right.literal:
            differ = self._differ(left, members[left.path], right, members[right.path], path)
            # An empty set is a subset of every set.
            return never if differ and operator == "intersects" else _ANY_STATE
        side, literal = (right, left) if left.literal else (left, right)
        values = _items(literal.value)
        if not values and operator == "intersects":
            self._report(
                "constant-comparison", "The list is empty, so this comparison never matches.", path
            )
            return never
        refused = self._refused_values(side, members[side.path], literal, operator)
        if operator == "intersects":
            impossible = refused == len(values)
        else:
            # Every value of the smaller set has to be in the larger one.
            smaller = left if operator == "subset_of" else right
            impossible = smaller.literal and refused > 0
        return never if impossible else _ANY_STATE

    def _members(self, side: _Side, operator: str) -> tuple[_Declared, ...]:
        """What the items of an attribute can be; reported if it has none."""

        members = tuple(member for item in side.declared for member in item.members())
        if not members:
            self._report(
                "type-mismatch",
                f"The operator {operator!r} needs a list, and {side.label} is "
                f"{_words(side.declared)}.",
                side.path,
            )
        return members

    def _differ(
        self,
        left: _Side,
        mine: tuple[_Declared, ...],
        right: _Side,
        theirs: tuple[_Declared, ...],
        path: str,
    ) -> bool:
        """Report two attributes that never have the same value (or the same item)."""

        if any(one.can_equal(other) for one in mine for other in theirs):
            return False
        if any(one.values and other.values for one in mine for other in theirs):
            message = (
                f"The request schema lists no value for {_part(left, mine)} that it also lists "
                f"for {_part(right, theirs)}, so they are never equal."
            )
        else:
            first, second = _part(left, mine, "An"), _part(right, theirs)
            message = (
                f"{first} is {_words(mine)} and {second} is {_words(theirs)}, so they are "
                "never equal."
            )
        self._report("type-mismatch", message, path)
        return True

    def _refused(
        self,
        side: _Side,
        declared: tuple[_Declared, ...],
        value: object,
        path: str,
        operator: str,
    ) -> bool:
        """Report a literal that an attribute (or an item of it) never equals."""

        reason = _reason(declared, value)
        if reason is not None:
            declared, value, path = _inside(declared, value, path, reason)
        if reason == "value":
            self._report("undeclared-value", self._unlisted(side, declared, value), path)
        elif reason == "type":
            self._report("type-mismatch", self._mistyped(side, declared, value, operator), path)
        else:
            self._enums(_items(value) if isinstance(value, tuple | frozenset) else (value,), path)
        return reason is not None

    def _refused_values(
        self, side: _Side, declared: tuple[_Declared, ...], container: _Side, operator: str
    ) -> int:
        """Report the values of a literal list that an attribute never has."""

        values = _items(container.value)
        ordered = isinstance(container.value, tuple)
        reasons = [_reason(declared, value) for value in values]
        mistyped = [index for index, reason in enumerate(reasons) if reason == "type"]
        if mistyped:
            # One mistake, however long the list is.
            first = mistyped[0]
            self._report(
                "type-mismatch",
                self._mistyped(side, declared, values[first], operator),
                f"{container.path}.value[{first}]"
                if ordered and len(mistyped) == 1
                else container.path,
            )
        unlisted = [index for index, reason in enumerate(reasons) if reason == "value"]
        for index in unlisted[:_MAX_REPORTED_VALUES]:
            self._report(
                "undeclared-value",
                self._unlisted(side, declared, values[index]),
                f"{container.path}.value[{index}]" if ordered else container.path,
            )
        if len(unlisted) > _MAX_REPORTED_VALUES:
            self._report(
                "undeclared-value",
                f"The request schema does not list {len(unlisted) - _MAX_REPORTED_VALUES} more "
                f"values of this list for {_part(side, declared)}.",
                container.path,
            )
        if not mistyped:
            self._enums(values, container.path)
        return len(mistyped) + len(unlisted)

    def _enums(self, values: Iterable[object], path: str) -> None:
        """Note members of ordinary enums, unless another value stands beside them."""

        kinds = _kinds(values)
        if kinds and str not in kinds:
            names = ", ".join(sorted(kind.__name__ for kind in kinds))
            self._report(
                "enum-literal",
                f"A member of {names} equals only itself. A request that has its value does not "
                "match, and no policy document can hold the member. Compare with its value, or "
                "derive the class from str or int as well.",
                path,
            )

    def _mistyped(
        self, side: _Side, declared: tuple[_Declared, ...], value: object, operator: str
    ) -> str:
        words = _words(declared)
        kind = _type_of(value)
        # Bytes and the like never equal text.
        other = f"a value of the type {type(value).__name__}" if kind is None else _TYPES[kind][0]
        whole = declared is side.declared
        advice = " Pass its value." if _is_ordinary_enum(type(value)) else ""
        if whole and any(item.unordered for item in declared):
            words = "a set"
            advice = " Use contains, intersects, subset_of or superset_of."
        elif whole and words == "a list" and kind != "array":
            advice = " Use intersects." if operator in {"in", "not_in"} else " Use contains."
        elif all(item.types is not None and item.types <= _PYTHON_ONLY for item in declared):
            advice = " No policy document can hold one: pass it as text or as a number."
        subject = _part(side, declared, "An")
        if words == other:
            return f"{subject} never equals this list: no request has one with these items."
        return f"{subject} is {words}, which never equals {other}.{advice}"

    def _unlisted(self, side: _Side, declared: tuple[_Declared, ...], value: object) -> str:
        label = side.label
        schema = self._scope.schema
        listed = [item for entry in declared for item in entry.values or ()]
        if label == "resource.kind" and value in (schema.resource_kinds or ()):
            return (
                "By the request schema, no request the policy is asked about has a resource "
                f"of this kind: they have {_scope([str(item) for item in listed])}."
            )
        if label == "action.name" and value in (schema.actions or ()):
            return f"The policy is for {_scope(self.policy.actions)}, and never for this action."
        if label in _NAMED:
            message = f"The request schema declares no such {_NAMED[label]}."
        else:
            message = f"The request schema does not list this value for {_part(side, declared)}."
        names = sorted({item for item in listed if type(item) is str})
        close = _suggestion(value, names) if type(value) is str else None
        if close is None and 0 < len(listed) <= 8:
            shown = ", ".join(sorted({_quoted(item) for item in listed}))
            return f"{message} It lists {shown}."
        return message + _did_you_mean(close)


def _part(side: _Side, declared: tuple[_Declared, ...], article: str = "an") -> str:
    """What ``declared`` describes: the attribute, or what is in the list it holds."""

    return side.label if declared is side.declared else f"{article} item of {side.label}"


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


def _unnamed(literal: object) -> object:
    """``literal`` with an object of its own for each member of an ordinary enum.

    An operator fails beside it for the same samples. Beside the member it would
    also warn that the policy compares it with text, which only a sample is.
    """

    if isinstance(literal, tuple | frozenset):
        return type(literal)(map(_unnamed, literal))
    return object() if _is_ordinary_enum(type(literal)) else literal


def _applied(evaluate: Callable[[object, object], bool], left: object, right: object) -> str:
    try:
        matched = evaluate(left, right)
    except Exception:
        return _INDETERMINATE
    return _MATCH if matched else _NO_MATCH


#: The types whose values no policy document can hold.
_PYTHON_ONLY: Final = frozenset({"uuid", "decimal", "date", "datetime"})
#: What a value of these is called.
_NAMED: Final[Mapping[str, str]] = MappingProxyType(
    {"subject.roles": "role", "resource.kind": "resource kind", "action.name": "action"}
)


def _words(declared: Iterable[_Declared]) -> str:
    """The types of an attribute in words."""

    return _in_words(name for item in declared for name in item.types or ())


def _quoted(value: object) -> str:
    return repr(value) if isinstance(value, str) else json.dumps(value)


def _items(value: object) -> tuple[object, ...]:
    """The values of a literal list, a set in the same order each time."""

    if isinstance(value, tuple):
        return value
    return tuple(sorted(cast("Collection[object]", value), key=repr))


def _reason(declared: Collection[_Declared], value: object) -> str | None:
    """Why none of ``declared`` equals a literal: "type", "value" or, if one can, None."""

    if value is None:
        return None
    reasons = {item.refuses(value) for item in declared}
    if None in reasons:
        return None
    return "value" if "value" in reasons else "type"


def _inside(
    declared: tuple[_Declared, ...], value: object, path: str, reason: str
) -> tuple[tuple[_Declared, ...], object, str]:
    """For a literal list that an attribute never equals: the first item it never has.

    The list itself when there is no such item, but one kind of resource lacks
    one of them and another kind another.
    """

    place: str | None = f"{path}.value"
    while isinstance(value, tuple | frozenset):
        ordered = isinstance(value, tuple)
        items = tuple(
            item.items
            for item in declared
            if item.items is not None and not (ordered and item.unordered)
        )
        wrong = [
            (index, item)
            for index, item in enumerate(_items(value))
            if items and _reason(items, item) == reason
        ]
        if not wrong:
            break
        (index, value), declared = wrong[0], items
        # What is in a set has no place.
        place = f"{place}[{index}]" if ordered and place is not None else None
        path = place or path
    return declared, value, path


def _undeclared(scope: _Scope, source: AttributeSource, path: str) -> str:
    """What to say of an attribute that no request of ``scope`` has."""

    label = f"{source.value}.{path}"
    if source is AttributeSource.RESOURCE and scope.named_kinds == frozenset():
        return f"The request schema has no resource in these requests, so there is no {label}."
    others = scope.elsewhere(source, path)
    if others:
        what = "resources of the kind" if source is AttributeSource.RESOURCE else "requests for"
        return f"The request schema declares {label} for {what} {_scope(others)} only."
    close = scope.near(source, path)
    return f"The request schema declares no {label}." + (
        "" if close is None else f" Did you mean {close}?"
    )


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
            (
                "A match, a miss and a condition that cannot be evaluated all deny"
                if _NO_MATCH in states
                else "The condition matches or cannot be evaluated, and both deny"
            )
            + f", so the policy denies every request for {scope}.",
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


def _actions(policy: object) -> frozenset[str] | None:
    """The actions a policy is asked about, as the engine reads them. ``None``: every one."""

    actions = getattr(policy, "actions", None)
    if (
        isinstance(actions, frozenset)
        and actions
        and all(isinstance(action, str) and action for action in actions)
    ):
        return frozenset(map(_plain_text, actions))
    return None


def _undeclared_actions(policy: object, schema: RequestSchema) -> Iterator[PolicyFinding]:
    known = schema.actions
    if known is None:
        return
    for action in sorted((_actions(policy) or frozenset()) - known):
        yield PolicyFinding(
            "undeclared-action",
            _name(policy),
            f"The request schema declares no action {action!r}."
            + _did_you_mean(_suggestion(action, known)),
        )


def _name(policy: object) -> str:
    return _as_text(getattr(policy, "name", type(policy).__name__))


def _python_policy_findings(policy: object, scope: _Scope) -> list[PolicyFinding]:
    """What the schema shows of the policies AccessGate has beside ``AttributePolicy``."""

    kind = type(policy)
    found: list[PolicyFinding] = []

    def report(code: str, message: str) -> None:
        found.append(PolicyFinding(code, _name(policy), message))

    def text(source: AttributeSource, attribute: str) -> None:
        declared = _walk(scope.roots(source), ["attributes", attribute]).declared
        path = f"attributes.{attribute}"
        if not declared:
            report("undeclared-attribute", _undeclared(scope, source, path))
        elif not any(item.types is None or "string" in item.types for item in declared):
            report(
                "type-mismatch",
                f"The policy compares {source.value}.{path} as text, and it is {_words(declared)}.",
            )

    if kind is RolePolicy or kind is RoleActionsPolicy:
        roles = cast(RolePolicy | RoleActionsPolicy, policy)
        known = scope.schema.roles
        if known is not None:
            held = known
            named = (
                roles.required_roles if isinstance(roles, RolePolicy) else frozenset(roles.grants)
            )
            if roles.hierarchy is not None:
                # A role that is only ever inherited need not be declared.
                held, named = roles.hierarchy.expand(known), named | roles.hierarchy.roles
            for role in sorted(named - held):
                report(
                    "undeclared-value",
                    f"The request schema declares no role {role!r}."
                    + _did_you_mean(_suggestion(role, held)),
                )
    elif kind is OwnerPolicy:
        text(AttributeSource.RESOURCE, cast(OwnerPolicy, policy).owner_attribute)
    elif kind is TenantBoundaryPolicy:
        tenant = cast(TenantBoundaryPolicy, policy)
        text(AttributeSource.SUBJECT, tenant.subject_attribute)
        text(AttributeSource.RESOURCE, tenant.resource_attribute)
    elif kind is SessionAssurancePolicy:
        key = cast(SessionAssurancePolicy, policy).context_key
        if not _walk(scope.roots(AttributeSource.CONTEXT), [key]).declared:
            report("undeclared-attribute", _undeclared(scope, AttributeSource.CONTEXT, key))
    return found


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


def lint_policies(
    policies: Iterable[object], *, schema: RequestSchema | None = None
) -> tuple[PolicyFinding, ...]:
    """Report what is wrong with ``policies`` for every request.

    ``policies`` is the engine's whole list, in order. ``AttributePolicy``
    objects are analysed; any other policy is taken to be able to allow or deny
    anything, and it silences ``action-never-allowed``. Findings come in policy
    order, each policy's own before those that compare it with another. The
    codes are in ``LINT_CODES``.

    ``schema`` says what the application's requests hold. With it, the names,
    values and types in the policies that no such request has are reported,
    also those that ``RolePolicy``, ``RoleActionsPolicy``, ``OwnerPolicy``,
    ``TenantBoundaryPolicy`` and ``SessionAssurancePolicy`` were given. Without
    it, the schema of a ``RequestSchemaPolicy`` in the list is used, if there is
    one.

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
    if schema is None:
        checking = (policy for policy in listed if type(policy) is RequestSchemaPolicy)
        schema = next((policy.schema for policy in checking), _NO_SCHEMA)
    elif not isinstance(schema, RequestSchema):
        raise TypeError("schema must be a RequestSchema.")

    opaque = count()
    scopes: dict[frozenset[str] | None, _Scope] = {}
    for policy in listed:
        actions = _actions(policy)
        if actions not in scopes:
            scopes[actions] = schema._scope(actions)
    analyses = [
        _Analysis(policy, opaque, scopes[_actions(policy)])
        if type(policy) is AttributePolicy
        else None
        for policy in listed
    ]
    analysed = [analysis for analysis in analyses if analysis is not None]
    # Beside those, only a policy that never allows leaves nothing unknown.
    complete = all(type(policy) in (AttributePolicy, RequestSchemaPolicy) for policy in listed)
    findings: list[PolicyFinding] = []
    named: set[str] = set()
    rules: dict[object, str] = {}
    for listed_policy, analysis in zip(listed, analyses, strict=True):
        findings.extend(_undeclared_actions(listed_policy, schema))
        if analysis is None:
            findings.extend(_python_policy_findings(listed_policy, scopes[_actions(listed_policy)]))
            continue
        policy = analysis.policy
        findings.extend(_policy_findings(analysis))

        if policy.name in named:
            findings.append(
                PolicyFinding(
                    "duplicate-name",
                    policy.name,
                    f"The name {policy.name!r} is used by more than one policy, so a "
                    "decision or an audit record cannot say which one decided.",
                )
            )
        else:
            named.add(policy.name)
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
        for action in sorted({name for item in analysed for name in item.policy.actions or ()}):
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

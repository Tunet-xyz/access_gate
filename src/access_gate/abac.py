"""Safe, declarative attribute-based access control primitives."""

from __future__ import annotations

import json
import re
import sys
import warnings
from cmath import isnan as _complex_isnan
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum, EnumMeta
from importlib.resources import files
from inspect import isawaitable
from math import isfinite, isnan
from operator import attrgetter
from types import MappingProxyType
from typing import Final, Protocol, cast, runtime_checkable

from .policies import (
    AuthenticatedPolicy,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    RoleActionsPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)
from .types import (
    AuthorizationRequest,
    Decision,
    Effect,
    _freeze_value,
    _FrozenMapping,
    _plain_text,
    _warn_of_flags,
)

POLICY_SCHEMA_VERSION = "access_gate.policy.v1"
_OPERATOR_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
MAX_POLICY_DOCUMENT_CHARS = 1_000_000
MAX_POLICY_CONDITION_DEPTH = 64
MAX_POLICY_CONDITION_NODES = 4_096
MAX_POLICY_LITERAL_NODES = 100_000
MAX_COLLECTION_ITEMS = 10_000
MAX_FALLBACK_COMPARISONS = 100_000
# A set of up to this many members is built without counting what it costs.
_UNCOUNTED_SET_ITEMS = 64
# A serialized condition nests two containers per all_of/any_of level, then an
# operand object and a literal of up to MAX_POLICY_CONDITION_DEPTH levels.
_MAX_CONDITION_DOCUMENT_DEPTH = (
    2 * (MAX_POLICY_CONDITION_DEPTH - 1) + 2 + MAX_POLICY_CONDITION_DEPTH
)


class PolicySchemaError(ValueError):
    """Raised when a serialized policy is malformed or unsupported."""


def _thaw_policy_value(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _thaw_policy_value(child) for key, child in value.items()}
    if isinstance(value, tuple | list):
        return [_thaw_policy_value(child) for child in value]
    if isinstance(value, frozenset | set):
        return value
    return value


class AttributeSource(str, Enum):
    """A namespace from which an ABAC operand is resolved."""

    SUBJECT = "subject"
    RESOURCE = "resource"
    ACTION = "action"
    CONTEXT = "context"


class ConditionState(str, Enum):
    """Tri-state condition outcome used to preserve fail-closed semantics."""

    MATCH = "match"
    NO_MATCH = "no_match"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True, slots=True)
class ConditionResult:
    """A condition outcome that never contains resolved attribute values."""

    state: ConditionState
    reason: str
    metadata: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Policies and combinators branch on identity with these states, so any
        # other value would fall through to their match path.
        if not isinstance(self.state, ConditionState):
            raise TypeError("ConditionResult.state must be a ConditionState value.")

    @property
    def matched(self) -> bool:
        return self.state is ConditionState.MATCH

    def __bool__(self) -> bool:
        warnings.warn(
            "A ConditionResult used as a boolean is true whatever its state; test "
            "result.matched or result.state instead. AccessGate 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True


class _Missing:
    """What an operand gives for an attribute that the request does not have."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "MISSING"

    def __bool__(self) -> bool:
        warnings.warn(
            "MISSING used as a boolean is true, although the attribute is not there; test "
            "`value is MISSING` first. AccessGate 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True


MISSING = _Missing()
_UNSET_OPERAND = object()
ResolvedValue = object | _Missing
OperatorFunction = Callable[[object, object], bool]


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _reject_nan(value: object) -> None:
    if isinstance(value, float):
        if isnan(value):
            raise ValueError("NaN is not a comparable authorization value.")
    elif isinstance(value, Decimal | complex) and (
        value.is_nan() if isinstance(value, Decimal) else _complex_isnan(value)
    ):
        # A Decimal NaN (DecimalField, Decimal("nan") from input) or a complex
        # NaN compares unequal to everything, just like a float NaN.
        raise ValueError("NaN is not a comparable authorization value.")


# Exact scalar types that cannot be or hold a NaN; skipping them keeps the scan
# below cheap for the usual collections of strings and integers.
_NAN_FREE_SCALAR_TYPES = frozenset({str, int, bool, bytes, type(None)})


def _reject_nested_nan(*members: Iterable[object]) -> None:
    """Reject a NaN anywhere a built-in comparison could reach it.

    Comparisons stop at the first decisive member, so a NaN met only while
    scanning made the result depend on member order. Every member is checked
    first instead, at every depth ``_equal`` descends into (sequences, sets,
    mapping keys and values), so any NaN makes the comparison indeterminate.
    """

    pending: list[object] = []
    for collection in members:
        pending.extend(collection)
    seen: set[int] = set()
    while pending:
        value = pending.pop()
        if type(value) in _NAN_FREE_SCALAR_TYPES:
            continue
        if isinstance(value, tuple | list | frozenset | set | Mapping):
            # Check each container once: values passed straight to a registry
            # are not snapshotted and may share or even contain themselves.
            if id(value) in seen:
                continue
            seen.add(id(value))
            pending.extend(value)
            if isinstance(value, Mapping):
                pending.extend(value.values())
        else:
            _reject_nan(value)


# Exact types that answer for their members only. Python's own ``in`` and set
# operations ask a member's ``==``, which is what ``_equal`` answers for two
# values of one type in _NAN_FREE_SCALAR_TYPES. The functions below take that way
# for collections of one such type, as lists of roles, scopes, tags and ids are.
_PLAIN_COLLECTION_TYPES = frozenset({tuple, frozenset, list, set})


_LISTS: Final = (tuple, list, frozenset, set)
_BY_CHARACTERS: Final[tuple[object, object]] = (str.__eq__, str.__hash__)


def _is_text(kind: type) -> bool:
    """Whether Python itself compares values of ``kind`` by their characters.

    It does for the members of a text enum, and not for a subclass of ``str``
    with an ``__eq__`` of its own.
    """

    return kind is str or (kind.__eq__, kind.__hash__) == _BY_CHARACTERS


def _is_ordinary_enum(kind: type) -> bool:
    """Whether it is an enum whose members are neither text nor numbers."""

    return isinstance(kind, EnumMeta) and not issubclass(kind, (str, int, float))


def _kinds(values: Iterable[object]) -> set[type]:
    """The ordinary enums of these values, and ``str`` for all others together but null."""

    types = set(map(type, values)) - {type(None)}
    return {kind if _is_ordinary_enum(kind) else str for kind in types}


def _named(kinds: set[type]) -> str:
    """What ``_kinds()`` found, in words."""

    names = sorted(f"a member of {kind.__module__}.{kind.__qualname__}" for kind in kinds - {str})
    return " or ".join(names + ["a plain value"] * (str in kinds))


def _outside() -> int:
    """The ``stacklevel`` at which a warning is about the line that called this package."""

    frame, level = sys._getframe(1), 1
    while frame.f_back and f"{frame.f_globals.get('__name__')}.".startswith(f"{__package__}."):
        frame, level = frame.f_back, level + 1
    return level


def _apart(left: Iterable[object], right: Iterable[object]) -> bool:
    """False, since these are not equal, and a warning if they never can be.

    A member of an ordinary enum equals only itself. So a rule that denies what
    is "archived" lets an object with State.ARCHIVED pass, and a rule that
    allows what is not "archived" allows it.
    """

    mine, theirs = _kinds(left), _kinds(right)
    if mine and theirs and mine.isdisjoint(theirs):
        # "a member of ..." comes before "a plain value" in the alphabet, too.
        one, other = sorted((_named(mine), _named(theirs)))
        warnings.warn(
            f"A condition compares {one} with {other}. A member of an ordinary Enum equals only "
            "itself, not its value: pass its value, or derive the class from str or int as "
            "well. AccessGate 2.0 will find the comparison indeterminate.",
            FutureWarning,
            stacklevel=_outside(),
        )
    return False


def _equals(left: object, right: object) -> bool:
    left_type, right_type = type(left), type(right)
    if left_type in _NAN_FREE_SCALAR_TYPES and right_type in _NAN_FREE_SCALAR_TYPES:
        return left_type is right_type and left == right
    if isinstance(left, str) and isinstance(right, str):
        return _plain_text(left) == _plain_text(right)
    _reject_nested_nan((left, right))
    equal = _equal(left, right)
    if equal or (left_type is right_type and left_type not in _PLAIN_COLLECTION_TYPES):
        return equal
    return _apart(
        left if isinstance(left, _LISTS) else (left,),
        right if isinstance(right, _LISTS) else (right,),
    )


def _equal(left: object, right: object, budget: _ComparisonBudget | None = None) -> bool:
    _reject_nan(left)
    _reject_nan(right)
    if _is_number(left) and _is_number(right):
        return bool(left == right)
    if isinstance(left, str) and isinstance(right, str):
        return _plain_text(left) == _plain_text(right)
    if type(left) is not type(right):
        return False
    if not isinstance(left, tuple | list | Mapping | frozenset | set):
        return bool(left == right)
    if budget is None:
        budget = _ComparisonBudget()
    # Containers keep the same type-aware semantics as top-level values
    # (``[True]`` never equals ``[1]``). A hashable container's exact key
    # encodes exactly that, and is computed once per operator call.
    if isinstance(left, tuple | frozenset):
        left_key = _exact_key(left, budget)
        if left_key is not _UNHASHABLE:
            right_key = _exact_key(right, budget)
            if right_key is not _UNHASHABLE:
                return left_key == right_key
    if isinstance(left, tuple | list):
        items = cast(Sequence[object], right)
        return len(left) == len(items) and all(
            _equal(a, b, budget) for a, b in zip(left, items, strict=True)
        )
    if isinstance(left, Mapping):
        mapping = cast(Mapping[object, object], right)
        return _same_members(left, mapping, budget) and all(
            _equal(value, mapping[key], budget) for key, value in left.items()
        )
    return _same_members(left, cast(Collection[object], right), budget)


def _collection(value: object) -> Collection[object] | Mapping[object, object] | None:
    if isinstance(value, str | bytes | bytearray):
        return None
    if isinstance(value, Mapping):
        return cast(Mapping[object, object], value)
    if isinstance(value, Collection):
        return cast(Collection[object], value)
    return None


def _required_collection(
    value: object,
    *,
    operand: str,
) -> Collection[object] | Mapping[object, object]:
    values = _collection(value)
    if values is None:
        raise TypeError(f"{operand} operand must be a non-string collection.")
    if len(values) > MAX_COLLECTION_ITEMS:
        raise ValueError(f"{operand} operand exceeds the collection size limit.")
    return values


_UNHASHABLE = object()


class _ComparisonBudget:
    """Cost accounting shared by every nested comparison of one operator call.

    Hashable container keys are memoized by identity (holding the container, so
    its id cannot be reused), and every member-by-member fallback draws on one
    budget, so nested values cannot multiply the per-level limit.
    """

    __slots__ = ("keys", "remaining")

    def __init__(self) -> None:
        self.keys: dict[int, tuple[object, object]] = {}
        self.remaining = MAX_FALLBACK_COMPARISONS

    def charge(self, comparisons: int) -> None:
        self.remaining -= comparisons
        if self.remaining < 0:
            raise ValueError("Collection comparison exceeds the safe comparison limit.")


def _exact_key(value: object, budget: _ComparisonBudget | None = None) -> object:
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int | float):
        if isinstance(value, float) and isnan(value):
            return _UNHASHABLE
        return ("number", value)
    if isinstance(value, str):
        # One key for a member of a text enum and for its text, as in ``_equal``.
        return (str, _plain_text(value))
    if isinstance(value, bytes):
        return (type(value), value)
    if value is None:
        return ("none", None)
    if isinstance(value, tuple | frozenset):
        if budget is None:
            budget = _ComparisonBudget()
        cached = budget.keys.get(id(value))
        if cached is not None and cached[0] is value:
            return cached[1]
        key = _container_key(value, budget)
        budget.keys[id(value)] = (value, key)
        return key
    if isinstance(value, Mapping | list | set):
        # Unhashable containers keep the capped member-by-member comparison.
        return _UNHASHABLE
    try:
        _reject_nan(value)
        hash(value)
    except (TypeError, ValueError):
        # Unhashable values and NaNs are compared member by member, where
        # ``_equal`` rejects a NaN.
        return _UNHASHABLE
    # Other hashable values (UUID, date, Enum, Decimal) compare by exact type
    # and ``==``, as ``_equal`` does.
    return (type(value), value)


def _container_key(
    value: tuple[object, ...] | frozenset[object], budget: _ComparisonBudget
) -> object:
    keys: list[object] = []
    for item in value:
        key = _exact_key(item, budget)
        if key is _UNHASHABLE:
            return _UNHASHABLE
        keys.append(key)
    if isinstance(value, tuple):
        return (type(value), tuple(keys))
    _count_collisions(keys, budget)
    return (type(value), frozenset(keys))


def _count_collisions(keys: list[object], budget: _ComparisonBudget) -> None:
    """Count the comparisons a set of these keys costs, before it is built.

    A new member is compared with every member that has its hash. The hash of a
    number is the same in every process, and all multiples of ``2**61 - 1`` have
    one hash, so a caller who chooses the numbers of a list could make each
    comparison cost the square of its length. The hash of a string is secret.
    """

    if len(keys) <= _UNCOUNTED_SET_ITEMS:
        return
    hashes = [hash(key) for key in keys]
    if len(set(hashes)) == len(hashes):
        return
    met: dict[int, list[object]] = {}
    for number, key in zip(hashes, keys, strict=True):
        same_hash = met.setdefault(number, [])
        for position, other in enumerate(same_hash):
            if key == other:
                budget.charge(position)
                break
        else:
            budget.charge(len(same_hash))
            same_hash.append(key)


def _exact_key_set(
    values: Collection[object] | Mapping[object, object],
    budget: _ComparisonBudget,
) -> set[object] | None:
    keys: list[object] = []
    for value in values:
        key = _exact_key(value, budget)
        if key is _UNHASHABLE:
            return None
        keys.append(key)
    _count_collisions(keys, budget)
    return set(keys)


def _same_members(
    left: Collection[object] | Mapping[object, object],
    right: Collection[object] | Mapping[object, object],
    budget: _ComparisonBudget,
) -> bool:
    if len(left) != len(right):
        return False
    left_keys = _exact_key_set(left, budget)
    right_keys = _exact_key_set(right, budget)
    if left_keys is not None and right_keys is not None:
        return left_keys == right_keys
    # One budget covers every nested fallback of the operator call.
    budget.charge(len(left) * len(right))
    return all(any(_equal(item, other, budget) for other in right) for item in left)


def _plain_sets(
    left: object, right: object
) -> tuple[frozenset[object], frozenset[object]] | None:
    """Two collections as sets, if Python compares their members as ``_equal`` does.

    Only for members whose hashes a caller cannot choose to be the same: see
    :func:`_count_collisions`. The hash of a smaller integer is its own value.
    """

    if type(left) not in _PLAIN_COLLECTION_TYPES or type(right) not in _PLAIN_COLLECTION_TYPES:
        return None
    both = (cast(Collection[object], left), cast(Collection[object], right))
    if max(map(len, both)) > MAX_COLLECTION_ITEMS:
        return None
    member_types = {*map(type, both[0]), *map(type, both[1])}
    if member_types == {int}:
        limit = sys.hash_info.modulus
        for values in cast(tuple[Collection[int], Collection[int]], both):
            if values and not (-limit < min(values) and max(values) < limit):
                return None
    elif not all(map(_is_text, member_types)):
        return None
    return frozenset(both[0]), frozenset(both[1])


def _contains(container: object, member: object) -> bool:
    member_type = type(member)
    if type(container) in _PLAIN_COLLECTION_TYPES:
        members = cast(Collection[object], container)
        if len(members) <= MAX_COLLECTION_ITEMS:
            if member_type in _NAN_FREE_SCALAR_TYPES and {member_type}.issuperset(
                map(type, members)
            ):
                return member in members
            if _is_text(member_type) and all(map(_is_text, {*map(type, members)})):
                return member in members
    values = _required_collection(container, operand="collection")
    _reject_nested_nan(values, (member,))
    budget = _ComparisonBudget()
    found = any(_equal(candidate, member, budget) for candidate in values)
    return found or _apart(values, (member,))


def _intersects(left: object, right: object) -> bool:
    plain = _plain_sets(left, right)
    if plain is not None:
        return not plain[0].isdisjoint(plain[1])
    left_values = _required_collection(left, operand="left")
    right_values = _required_collection(right, operand="right")
    _reject_nested_nan(left_values, right_values)
    budget = _ComparisonBudget()
    left_keys = _exact_key_set(left_values, budget)
    right_keys = _exact_key_set(right_values, budget)
    if left_keys is not None and right_keys is not None:
        shared = not left_keys.isdisjoint(right_keys)
    else:
        budget.charge(len(left_values) * len(right_values))
        shared = any(_equal(a, b, budget) for a in left_values for b in right_values)
    return shared or _apart(left_values, right_values)


def _subset_of(left: object, right: object) -> bool:
    plain = _plain_sets(left, right)
    if plain is not None:
        return plain[0] <= plain[1]
    left_values = _required_collection(left, operand="left")
    right_values = _required_collection(right, operand="right")
    _reject_nested_nan(left_values, right_values)
    budget = _ComparisonBudget()
    left_keys = _exact_key_set(left_values, budget)
    right_keys = _exact_key_set(right_values, budget)
    if left_keys is not None and right_keys is not None:
        held = left_keys <= right_keys
    else:
        budget.charge(len(left_values) * len(right_values))
        held = all(
            any(_equal(item, candidate, budget) for candidate in right_values)
            for item in left_values
        )
    return held or _apart(left_values, right_values)


def _ordered(left: object, right: object, operation: str) -> bool:
    if type(left) is not int or type(right) is not int:
        if not (_is_number(left) and _is_number(right)):
            raise TypeError("Ordered comparisons require int or float operands.")
        _reject_nan(left)
        _reject_nan(right)
    left_number = cast(float, left)
    right_number = cast(float, right)
    if operation == "gt":
        return left_number > right_number
    if operation == "gte":
        return left_number >= right_number
    if operation == "lt":
        return left_number < right_number
    return left_number <= right_number


# One function object per built-in operator, whichever registry holds it: the
# linter and the prover know a built-in by identity, also in a policy that was
# loaded from a file and so has a registry of its own.
_BUILTIN_FUNCTIONS: Final[Mapping[str, OperatorFunction]] = MappingProxyType(
    {
        "eq": _equals,
        "neq": lambda left, right: not _equals(left, right),
        "in": lambda left, right: _contains(right, left),
        "not_in": lambda left, right: not _contains(right, left),
        "contains": _contains,
        "not_contains": lambda left, right: not _contains(left, right),
        "intersects": _intersects,
        "subset_of": _subset_of,
        "superset_of": lambda left, right: _subset_of(right, left),
        "gt": lambda left, right: _ordered(left, right, "gt"),
        "gte": lambda left, right: _ordered(left, right, "gte"),
        "lt": lambda left, right: _ordered(left, right, "lt"),
        "lte": lambda left, right: _ordered(left, right, "lte"),
    }
)


def _builtins() -> dict[str, OperatorFunction]:
    return dict(_BUILTIN_FUNCTIONS)


class OperatorRegistry:
    """A named collection of comparison callables.

    Registries are copied into each policy, so application customization cannot
    mutate a process-wide global operator table.
    """

    def __init__(
        self,
        operators: Mapping[str, OperatorFunction] | None = None,
        *,
        include_builtins: bool = True,
        frozen: bool = False,
    ) -> None:
        self._frozen = False
        self._operators = _builtins() if include_builtins else {}
        if operators is not None:
            for name, evaluator in operators.items():
                self.register(name, evaluator, replace=True)
        self._frozen = frozen

    def register(
        self,
        name: str,
        evaluator: OperatorFunction,
        *,
        replace: bool = False,
    ) -> None:
        if self._frozen:
            raise TypeError("A frozen operator registry cannot be modified.")
        if not _OPERATOR_NAME.fullmatch(name):
            raise ValueError("Operator names must use lowercase letters, digits, and underscores.")
        if name in {"exists", "not_exists"}:
            raise ValueError(f"{name!r} is reserved by the condition evaluator.")
        if name in self._operators and not replace:
            raise ValueError(f"Operator {name!r} is already registered.")
        if not callable(evaluator):
            raise TypeError("Operator evaluators must be callable.")
        self._operators[_plain_text(name)] = evaluator

    def contains(self, name: str) -> bool:
        return name in {"exists", "not_exists"} or name in self._operators

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(sorted((*self._operators, "exists", "not_exists")))

    @property
    def frozen(self) -> bool:
        return self._frozen

    def evaluate(self, name: str, left: object, right: object) -> bool:
        try:
            evaluator = self._operators[name]
        except KeyError as error:
            raise KeyError(f"Unknown ABAC operator: {name}") from error
        result = evaluator(left, right)
        if type(result) is bool:
            return result
        if isawaitable(result):
            close = getattr(result, "close", None)
            if callable(close):
                close()
            raise TypeError("ABAC operators must be synchronous.")
        raise TypeError("ABAC operators must return a boolean.")

    def copy(self, *, frozen: bool = False) -> OperatorRegistry:
        return OperatorRegistry(self._operators, include_builtins=False, frozen=frozen)


_BUILTIN_OPERATORS: Mapping[str, OperatorFunction] = MappingProxyType(_builtins())
_LIST_OPERATORS: Final = frozenset(
    {"in", "not_in", "contains", "not_contains", "intersects", "subset_of", "superset_of"}
)


def _holds_null(values: object) -> bool:
    if type(values) is frozenset or type(values) is set:
        return None in values
    return any(item is None for item in cast(Collection[object], values))


def _rests_on_null(operator: str, matched: bool, left: object, right: object) -> bool:
    """Whether a list operator's answer takes a null on each side for the same thing.

    For a built-in operator and the values of two attributes; ``matched`` is
    what the operator made of them. A null is a fact that is not known, and a
    list that was read across an empty relation holds one: a person without a
    team and a document without a team do not have a team in common.
    """

    if operator in {"contains", "not_contains"}:
        return right is None and _holds_null(left)
    if operator in {"in", "not_in"}:
        return left is None and _holds_null(right)
    if not matched:
        return False
    if operator == "intersects":
        if not (_holds_null(left) and _holds_null(right)):
            return False
        known = [item for item in cast(Collection[object], left) if item is not None]
        return not _intersects(known, right)
    return _holds_null(left if operator == "subset_of" else right)


def _frozen_builtin_registry() -> OperatorRegistry:
    """Return ``OperatorRegistry().copy(frozen=True)`` without re-validating.

    The built-in names are constants that already satisfy ``register()``; each
    policy still receives its own frozen registry.
    """

    registry = OperatorRegistry(include_builtins=False)
    registry._operators.update(_BUILTIN_OPERATORS)
    registry._frozen = True
    return registry


@runtime_checkable
class Operand(Protocol):
    def resolve(self, request: AuthorizationRequest) -> ResolvedValue: ...

    def to_dict(self) -> dict[str, object]: ...

    @property
    def label(self) -> str: ...


def _plain(value: object) -> object:
    """``value``, a frozen one, with plain text for each member of a text enum in it."""

    if isinstance(value, str):
        return _plain_text(value)
    if isinstance(value, Mapping):
        return _FrozenMapping({_plain(key): _plain(held) for key, held in value.items()})
    if isinstance(value, tuple):
        return tuple(map(_plain, value))
    if isinstance(value, frozenset):
        return frozenset(map(_plain, value))
    return value


@dataclass(frozen=True, slots=True)
class Literal:
    """A literal condition operand.

    It is what a policy document can hold of it: a member of a text enum is
    stored as its text.
    """

    value: object

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "value",
            _plain(_freeze_value(self.value, field_name="literal.value")),
        )

    def resolve(self, request: AuthorizationRequest) -> ResolvedValue:
        del request
        return self.value

    def to_dict(self) -> dict[str, object]:
        return {"value": _thaw_policy_value(self.value)}

    @property
    def label(self) -> str:
        return "literal"


# What the first segment of a path reads, where that is not the context itself.
_SUBJECT_PARTS: Final = {
    "id": attrgetter("identifier"),
    "authenticated": attrgetter("authenticated"),
    "roles": attrgetter("roles"),
    "attributes": attrgetter("attributes"),
}
_RESOURCE_PARTS: Final = {
    "id": attrgetter("identifier"),
    "kind": attrgetter("kind"),
    "attributes": attrgetter("attributes"),
}
_ACTION_PARTS: Final = {
    "name": attrgetter("action"),
    "attributes": attrgetter("action_attributes"),
}


@dataclass(frozen=True, slots=True)
class AttributeRef:
    """A mapping-only attribute reference; object attribute access is never used."""

    source: AttributeSource
    path: str

    def __post_init__(self) -> None:
        if not isinstance(self.path, str):
            raise TypeError("An attribute path is text. Pass the value of an Enum member.")
        if not self.path or any(not part for part in self.path.split(".")):
            raise ValueError("Attribute paths must contain non-empty dot-separated segments.")
        object.__setattr__(self, "path", _plain_text(self.path))

    def __eq__(self, other: object) -> bool:
        if other.__class__ is self.__class__:
            return self.source is other.source and self.path == other.path
        if other is not None and not hasattr(other, "resolve"):
            # No condition, but a plain False, or True for !=. `a != 1 and b` is b alone.
            warnings.warn(
                "An attribute compared with == or != gives False or True, not a condition; "
                "write .equals(...) or .not_equals(...).",
                FutureWarning,
                stacklevel=2,
            )
        return NotImplemented

    def __bool__(self) -> bool:
        warnings.warn(
            "An attribute used as a boolean is always true, whatever it holds in a request; "
            "compare it, as in .equals(True), and test `is not None` for one that may be "
            "absent. AccessGate 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True

    @property
    def label(self) -> str:
        return f"{self.source._value_}.{self.path}"

    def to_dict(self) -> dict[str, object]:
        return {"source": self.source.value, "path": self.path}

    def resolve(self, request: AuthorizationRequest) -> ResolvedValue:
        segments = self.path.split(".")
        source = self.source
        current: object
        if source is AttributeSource.CONTEXT:
            current = request.context
        else:
            holder: object
            if source is AttributeSource.SUBJECT:
                holder, parts = request.subject, _SUBJECT_PARTS
            elif source is AttributeSource.RESOURCE:
                holder, parts = request.resource, _RESOURCE_PARTS
            else:
                holder, parts = request, _ACTION_PARTS
            part = parts.get(segments.pop(0))
            if part is None or holder is None:
                return MISSING
            current = part(holder)
        for segment in segments:
            if type(current) is _FrozenMapping:
                current = current.get(segment, MISSING)
            elif not isinstance(current, Mapping) or segment not in current:
                return MISSING
            else:
                current = cast(Mapping[str, object], current)[segment]
        return current

    def compare(self, operator: str, other: Operand | object = _UNSET_OPERAND) -> Comparison:
        right = None if other is _UNSET_OPERAND else _operand(other)
        return Comparison(self, operator, right)

    def equals(self, other: Operand | object) -> Comparison:
        return self.compare("eq", other)

    def not_equals(self, other: Operand | object) -> Comparison:
        return self.compare("neq", other)

    def is_in(self, other: Operand | object) -> Comparison:
        return self.compare("in", other)

    def is_not_in(self, other: Operand | object) -> Comparison:
        return self.compare("not_in", other)

    def contains(self, other: Operand | object) -> Comparison:
        return self.compare("contains", other)

    def does_not_contain(self, other: Operand | object) -> Comparison:
        return self.compare("not_contains", other)

    def intersects(self, other: Operand | object) -> Comparison:
        return self.compare("intersects", other)

    def subset_of(self, other: Operand | object) -> Comparison:
        return self.compare("subset_of", other)

    def superset_of(self, other: Operand | object) -> Comparison:
        return self.compare("superset_of", other)

    def greater_than(self, other: Operand | object) -> Comparison:
        return self.compare("gt", other)

    def greater_than_or_equal(self, other: Operand | object) -> Comparison:
        return self.compare("gte", other)

    def less_than(self, other: Operand | object) -> Comparison:
        return self.compare("lt", other)

    def less_than_or_equal(self, other: Operand | object) -> Comparison:
        return self.compare("lte", other)

    def exists(self) -> Comparison:
        return self.compare("exists")

    def does_not_exist(self) -> Comparison:
        return self.compare("not_exists")


def _attribute(source: AttributeSource, path: str) -> AttributeRef:
    # In an f-string a member of an enum can be "Field.STATUS", whatever its value is.
    return AttributeRef(source, f"attributes.{AttributeRef(source, path).path}")


def SubjectAttribute(path: str) -> AttributeRef:
    return _attribute(AttributeSource.SUBJECT, path)


def ResourceAttribute(path: str) -> AttributeRef:
    return _attribute(AttributeSource.RESOURCE, path)


def ActionAttribute(path: str) -> AttributeRef:
    return _attribute(AttributeSource.ACTION, path)


def ContextAttribute(path: str) -> AttributeRef:
    return AttributeRef(AttributeSource.CONTEXT, path)


#: The parts of a request that every one has, whatever attributes the application adds.
SUBJECT_ID: Final = AttributeRef(AttributeSource.SUBJECT, "id")
SUBJECT_AUTHENTICATED: Final = AttributeRef(AttributeSource.SUBJECT, "authenticated")
SUBJECT_ROLES: Final = AttributeRef(AttributeSource.SUBJECT, "roles")
RESOURCE_ID: Final = AttributeRef(AttributeSource.RESOURCE, "id")
RESOURCE_KIND: Final = AttributeRef(AttributeSource.RESOURCE, "kind")
ACTION_NAME: Final = AttributeRef(AttributeSource.ACTION, "name")


class Condition(Protocol):
    def evaluate(
        self,
        request: AuthorizationRequest,
        operators: OperatorRegistry,
    ) -> ConditionResult: ...

    def to_dict(self) -> dict[str, object]: ...


# Exact built-in scalars never satisfy the Operand protocol. Subclasses, bool
# included, are not listed and keep the runtime protocol check.
_SCALAR_LITERAL_TYPES = frozenset({str, int, float, bytes, type(None)})


def _operand(value: Operand | object) -> Operand:
    # Skip the runtime protocol check, which inspects every protocol member, for
    # the two built-in operand classes and for exact scalar literals.
    value_type = type(value)
    if value_type is AttributeRef or value_type is Literal:
        return cast(Operand, value)
    if value_type in _SCALAR_LITERAL_TYPES:
        return Literal(value)
    if isinstance(value, Operand):
        return value
    return Literal(value)


def _result(
    state: ConditionState,
    reason: str,
    **metadata: object,
) -> ConditionResult:
    return ConditionResult(state, reason, MappingProxyType(metadata))


def _condition(value: object, taken: str) -> Condition:
    """``value``, if it is a condition; else a ``TypeError`` that says what to write.

    Each of these would otherwise be found out later, some only when a
    request comes: a policy that cannot be evaluated denies.
    """

    if isinstance(value, _Joining):
        return cast(Condition, value)
    if isinstance(value, bool):
        wrong = (
            f"{value}. An attribute compared with == or != gives False or True: write "
            ".equals(...) or .not_equals(...). So does `not`: write ~ or Not(...)."
        )
    elif isinstance(value, AttributeRef):
        wrong = f"the attribute {value.label} alone. Say what it has to be, as in .equals(True)."
    elif isinstance(value, _POLICIES):
        wrong = (
            f"the policy {value.name!r}. Write the rule as a condition, as in "
            "SUBJECT_ROLES.contains('editor'), or give the engine both policies."
        )
    elif isinstance(value, list | tuple | set | frozenset):
        wrong = (
            f"a {type(value).__name__}. Join the conditions first: AllOf(*conditions) or "
            "AnyOf(*conditions)."
        )
    elif not callable(getattr(value, "evaluate", None)):
        wrong = f"an object of type {type(value).__name__}."
    else:
        return cast(Condition, value)
    raise TypeError(f"{taken}, not {wrong}")


def _parts(group: type[AllOf] | type[AnyOf], value: object) -> tuple[Condition, ...]:
    """What ``value`` adds to such a group: its own conditions, if it is one already."""

    if type(value) is group:
        return value.conditions
    return (_condition(value, "& and | join conditions"),)


class _Joining:
    """``&``, ``|`` and ``~`` for the conditions of this package.

    Python's ``and``, ``or`` and ``not`` cannot be given a meaning: they ask
    for a truth value, and leave one of two conditions out.
    """

    __slots__ = ()

    def __and__(self, other: Condition) -> AllOf:
        return AllOf(*_parts(AllOf, self), *_parts(AllOf, other))

    def __rand__(self, other: Condition) -> AllOf:
        return AllOf(*_parts(AllOf, other), *_parts(AllOf, self))

    def __or__(self, other: Condition) -> AnyOf:
        return AnyOf(*_parts(AnyOf, self), *_parts(AnyOf, other))

    def __ror__(self, other: Condition) -> AnyOf:
        return AnyOf(*_parts(AnyOf, other), *_parts(AnyOf, self))

    def __invert__(self) -> Not:
        return Not(cast(Condition, self))

    def __bool__(self) -> bool:
        warnings.warn(
            "A condition used as a boolean is always true, so `and`, `or` and `not` lose a "
            "part of the rule; join conditions with &, | and ~, and test `is not None` for "
            "one that may be absent. AccessGate 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True


@dataclass(frozen=True, slots=True)
class Comparison(_Joining):
    """Compare two operands using a named, registry-controlled operator."""

    left: Operand
    operator: str
    right: Operand | None = None

    def __post_init__(self) -> None:
        if not _OPERATOR_NAME.fullmatch(self.operator):
            raise ValueError("Operator names must use lowercase letters, digits, and underscores.")
        if self.operator not in {"exists", "not_exists"} and self.right is None:
            raise ValueError(f"Operator {self.operator!r} requires a right operand.")
        if self.operator in {"exists", "not_exists"} and self.right is not None:
            raise ValueError(f"Operator {self.operator!r} does not accept a right operand.")
        object.__setattr__(self, "operator", _plain_text(self.operator))

    def evaluate(
        self,
        request: AuthorizationRequest,
        operators: OperatorRegistry,
    ) -> ConditionResult:
        left_value = self.left.resolve(request)
        metadata = {"operator": self.operator, "left": self.left.label}
        if self.right is not None:
            metadata["right"] = self.right.label

        if self.operator == "exists":
            state = ConditionState.NO_MATCH if left_value is MISSING else ConditionState.MATCH
            return _result(state, "Attribute existence was evaluated.", **metadata)
        if self.operator == "not_exists":
            state = ConditionState.MATCH if left_value is MISSING else ConditionState.NO_MATCH
            return _result(state, "Attribute absence was evaluated.", **metadata)
        if left_value is MISSING:
            return _result(
                ConditionState.INDETERMINATE,
                "A required left attribute is missing.",
                issue="missing_left_operand",
                **metadata,
            )

        if self.right is None:  # Defensive against corrupted/deserialized objects.
            return _result(
                ConditionState.INDETERMINATE,
                "The condition is missing a required operand.",
                issue="missing_configured_operand",
                **metadata,
            )
        right_value = self.right.resolve(request)
        if right_value is MISSING:
            return _result(
                ConditionState.INDETERMINATE,
                "A required right attribute is missing.",
                issue="missing_right_operand",
                **metadata,
            )
        if (
            left_value is None
            and right_value is None
            and not isinstance(self.left, Literal)
            and not isinstance(self.right, Literal)
        ):
            # Two absent facts never establish a relationship; compare with an
            # explicit null literal when null is the intended value.
            return _result(
                ConditionState.INDETERMINATE,
                "Both compared attributes are null.",
                issue="null_operands",
                **metadata,
            )
        if not operators.contains(self.operator):
            return _result(
                ConditionState.INDETERMINATE,
                "The condition references an unknown operator.",
                issue="unknown_operator",
                **metadata,
            )
        try:
            matched = operators.evaluate(self.operator, left_value, right_value)
            only_null = (
                self.operator in _LIST_OPERATORS
                and not isinstance(self.right, Literal)
                and not isinstance(self.left, Literal)
                and operators._operators.get(self.operator) is _BUILTIN_OPERATORS[self.operator]
                and _rests_on_null(self.operator, matched, left_value, right_value)
            )
        except Exception as error:
            return _result(
                ConditionState.INDETERMINATE,
                "The condition operator failed.",
                issue="operator_error",
                error_type=type(error).__name__,
                **metadata,
            )
        if only_null:
            # The same rule for a list: what two attributes share has to be known.
            return _result(
                ConditionState.INDETERMINATE,
                "The compared attributes have only a null in common.",
                issue="null_operands",
                **metadata,
            )
        state = ConditionState.MATCH if matched else ConditionState.NO_MATCH
        return ConditionResult(
            state, "Attribute comparison was evaluated.", MappingProxyType(metadata)
        )

    def to_dict(self) -> dict[str, object]:
        document: dict[str, object] = {
            "type": "comparison",
            "operator": self.operator,
            "left": self.left.to_dict(),
        }
        if self.right is not None:
            document["right"] = self.right.to_dict()
        return document


@dataclass(frozen=True, slots=True, init=False)
class AllOf(_Joining):
    """Every one of the conditions; ``a & b`` makes one too."""

    conditions: tuple[Condition, ...]

    def __init__(self, *conditions: Condition) -> None:
        if not conditions:
            raise ValueError("AllOf requires at least one condition.")
        checked = tuple(_condition(condition, "AllOf takes conditions") for condition in conditions)
        object.__setattr__(self, "conditions", checked)

    def evaluate(
        self,
        request: AuthorizationRequest,
        operators: OperatorRegistry,
    ) -> ConditionResult:
        states: list[str] = []
        indeterminate = False
        for condition in self.conditions:
            result = condition.evaluate(request, operators)
            states.append(result.state._value_)
            if result.state is ConditionState.NO_MATCH:
                return _result(
                    ConditionState.NO_MATCH,
                    "At least one required condition did not match.",
                    children=tuple(states),
                )
            if result.state is ConditionState.INDETERMINATE:
                indeterminate = True
        if indeterminate:
            return _result(
                ConditionState.INDETERMINATE,
                "A required condition was indeterminate.",
                children=tuple(states),
            )
        return _result(
            ConditionState.MATCH,
            "All required conditions matched.",
            children=tuple(states),
        )

    def to_dict(self) -> dict[str, object]:
        return {"type": "all_of", "conditions": [item.to_dict() for item in self.conditions]}


@dataclass(frozen=True, slots=True, init=False)
class AnyOf(_Joining):
    """One of the conditions, or more; ``a | b`` makes one too."""

    conditions: tuple[Condition, ...]

    def __init__(self, *conditions: Condition) -> None:
        if not conditions:
            raise ValueError("AnyOf requires at least one condition.")
        checked = tuple(_condition(condition, "AnyOf takes conditions") for condition in conditions)
        object.__setattr__(self, "conditions", checked)

    def evaluate(
        self,
        request: AuthorizationRequest,
        operators: OperatorRegistry,
    ) -> ConditionResult:
        states: list[str] = []
        indeterminate = False
        for condition in self.conditions:
            result = condition.evaluate(request, operators)
            states.append(result.state._value_)
            if result.state is ConditionState.MATCH:
                return _result(
                    ConditionState.MATCH,
                    "At least one condition matched.",
                    children=tuple(states),
                )
            if result.state is ConditionState.INDETERMINATE:
                indeterminate = True
        if indeterminate:
            return _result(
                ConditionState.INDETERMINATE,
                "An alternative condition was indeterminate.",
                children=tuple(states),
            )
        return _result(
            ConditionState.NO_MATCH,
            "No alternative condition matched.",
            children=tuple(states),
        )

    def to_dict(self) -> dict[str, object]:
        return {"type": "any_of", "conditions": [item.to_dict() for item in self.conditions]}


@dataclass(frozen=True, slots=True)
class Not(_Joining):
    """The opposite of a condition; ``~a`` makes one too.

    What is indeterminate stays so: a missing fact never becomes a match.
    """

    condition: Condition

    def __post_init__(self) -> None:
        _condition(self.condition, "Not takes a condition")

    def evaluate(
        self,
        request: AuthorizationRequest,
        operators: OperatorRegistry,
    ) -> ConditionResult:
        child = self.condition.evaluate(request, operators)
        if child.state is ConditionState.INDETERMINATE:
            return _result(
                ConditionState.INDETERMINATE,
                "A negated condition was indeterminate.",
                child=child.state.value,
            )
        state = (
            ConditionState.NO_MATCH
            if child.state is ConditionState.MATCH
            else ConditionState.MATCH
        )
        return _result(state, "A condition result was negated.", child=child.state.value)

    def to_dict(self) -> dict[str, object]:
        return {"type": "not", "condition": self.condition.to_dict()}


@dataclass(frozen=True, slots=True, init=False)
class AttributePolicy:
    """A declarative ABAC policy with explicit no-match and error behaviour."""

    condition: Condition
    actions: frozenset[str] | None
    match_effect: Effect
    on_no_match: MissEffect
    on_indeterminate: MissEffect
    name: str
    operators: OperatorRegistry
    include_policy_document_in_metadata: bool
    _condition_document: Mapping[str, object]

    def __init__(
        self,
        condition: Condition,
        *,
        actions: Collection[str] | None = None,
        match_effect: Effect = Effect.ALLOW,
        on_no_match: MissEffect | None = None,
        on_indeterminate: MissEffect = MissEffect.DENY,
        name: str = "attribute",
        operators: OperatorRegistry | None = None,
        include_policy_document_in_metadata: bool = False,
    ) -> None:
        if on_no_match is None:
            on_no_match = MissEffect.DENY if match_effect is Effect.ALLOW else MissEffect.ABSTAIN
        if not isinstance(match_effect, Effect):
            raise TypeError("match_effect must be an Effect value.")
        if not isinstance(on_no_match, MissEffect):
            raise TypeError("on_no_match must be a MissEffect value.")
        if not isinstance(on_indeterminate, MissEffect):
            raise TypeError("on_indeterminate must be a MissEffect value.")
        if not isinstance(name, str) or not name:
            raise TypeError("policy name must be a non-empty string.")
        if not isinstance(include_policy_document_in_metadata, bool):
            raise TypeError("include_policy_document_in_metadata must be a boolean.")
        if isinstance(actions, str):
            raise TypeError("actions must be a collection of names, not a string.")
        normalized_actions = None
        if actions is not None:
            _warn_of_flags(actions, "actions", stacklevel=3)
            normalized_actions = frozenset(actions)
            if not normalized_actions:
                raise ValueError("actions must contain at least one action when provided.")
            if len(normalized_actions) > MAX_POLICY_CONDITION_NODES:
                raise ValueError("actions exceeds the maximum item count.")
            if not all(isinstance(action, str) and action for action in normalized_actions):
                raise TypeError("actions must contain only non-empty strings.")
            normalized_actions = frozenset(map(_plain_text, normalized_actions))
        _condition(condition, "AttributePolicy takes a condition")
        try:
            condition_document = condition.to_dict()
        except RecursionError as error:
            raise PolicySchemaError("condition exceeds the maximum nesting depth.") from error
        if not isinstance(condition_document, Mapping):
            raise TypeError("condition.to_dict() must return a mapping.")
        _validate_condition_complexity(condition_document)
        frozen_document = _freeze_value(
            condition_document,
            field_name="condition document",
            max_depth=_MAX_CONDITION_DOCUMENT_DEPTH,
        )
        if not isinstance(frozen_document, Mapping):
            raise TypeError("condition.to_dict() must return a mapping.")
        object.__setattr__(self, "condition", condition)
        object.__setattr__(self, "actions", normalized_actions)
        object.__setattr__(self, "match_effect", match_effect)
        object.__setattr__(self, "on_no_match", on_no_match)
        object.__setattr__(self, "on_indeterminate", on_indeterminate)
        object.__setattr__(self, "name", _plain_text(name))
        object.__setattr__(
            self,
            "operators",
            operators.copy(frozen=True) if operators else _frozen_builtin_registry(),
        )
        object.__setattr__(
            self,
            "include_policy_document_in_metadata",
            include_policy_document_in_metadata,
        )
        object.__setattr__(self, "_condition_document", frozen_document)

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if self.actions is not None and request.action not in self.actions:
            return None
        result = self.condition.evaluate(request, self.operators)
        if type(result) is not ConditionResult:
            if isawaitable(result):
                close = getattr(result, "close", None)
                if callable(close):
                    close()
                raise TypeError("ABAC conditions must be synchronous.")
            if not isinstance(result, ConditionResult):
                raise TypeError("ABAC conditions must return a ConditionResult.")
        state, evaluation = result.state, result.metadata
        if type(evaluation) is not MappingProxyType:
            # From a condition of the application's own: anything else than a
            # mapping is a failure, whatever the state.
            evaluation = dict(evaluation)
        if (
            state is ConditionState.INDETERMINATE
            and self.on_indeterminate is MissEffect.ABSTAIN
            or state is ConditionState.NO_MATCH
            and self.on_no_match is MissEffect.ABSTAIN
        ):
            return None
        metadata: dict[str, object] = {
            "condition_state": state._value_,
            "evaluation": dict(evaluation),
        }
        if self.include_policy_document_in_metadata:
            metadata["condition"] = self._condition_document
        if state is ConditionState.INDETERMINATE:
            return Decision.deny(
                "The attribute condition could not be safely evaluated.",
                policy=self.name,
                metadata=metadata,
            )
        if state is ConditionState.NO_MATCH:
            return Decision.deny(
                "The attribute condition did not match.",
                policy=self.name,
                metadata=metadata,
            )
        if self.match_effect is Effect.DENY:
            return Decision.deny(
                "The attribute condition matched a deny rule.",
                policy=self.name,
                metadata=metadata,
            )
        return Decision.allow(
            "The attribute condition matched.",
            policy=self.name,
            metadata=metadata,
        )

    def to_dict(self) -> dict[str, object]:
        condition = _thaw_policy_value(self._condition_document)
        if not isinstance(condition, dict):  # pragma: no cover - constructor invariant
            raise TypeError("The cached condition document is invalid.")
        return {
            "schema_version": POLICY_SCHEMA_VERSION,
            "type": "attribute_policy",
            "name": self.name,
            "actions": None if self.actions is None else sorted(self.actions),
            "match_effect": self.match_effect.value,
            "on_no_match": self.on_no_match.value,
            "on_indeterminate": self.on_indeterminate.value,
            "condition": condition,
        }

    @classmethod
    def from_dict(
        cls,
        document: Mapping[str, object],
        *,
        operators: OperatorRegistry | None = None,
    ) -> AttributePolicy:
        return attribute_policy_from_dict(document, operators=operators)


# What a condition is mistaken for: the policies of this package.
_POLICIES: Final = (
    AttributePolicy,
    AuthenticatedPolicy,
    FunctionPolicy,
    OwnerPolicy,
    RoleActionsPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)


def _mapping(value: object, field_name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise PolicySchemaError(f"{field_name} must be an object with string keys.")
    return cast(Mapping[str, object], value)


def _string(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise PolicySchemaError(f"{field_name} must be a non-empty string.")
    return value


def _check_keys(
    document: Mapping[str, object],
    *,
    allowed: Collection[str],
    field_name: str,
) -> None:
    extras = sorted(set(document) - set(allowed))
    if extras:
        raise PolicySchemaError(f"{field_name} contains unknown fields: {', '.join(extras)}")


def _validate_condition_complexity(condition: Mapping[str, object]) -> None:
    stack: list[tuple[object, int]] = [(condition, 1)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_POLICY_CONDITION_NODES:
            raise PolicySchemaError("condition exceeds the maximum node count.")
        if depth > MAX_POLICY_CONDITION_DEPTH:
            raise PolicySchemaError("condition exceeds the maximum nesting depth.")
        if not isinstance(current, Mapping):
            continue
        condition_type = current.get("type")
        if not isinstance(condition_type, str):
            continue
        if condition_type == "not":
            stack.append((current.get("condition"), depth + 1))
        elif condition_type in {"all_of", "any_of"}:
            children = current.get("conditions")
            if isinstance(children, Sequence) and not isinstance(children, str | bytes):
                stack.extend((child, depth + 1) for child in children)


def _validate_serialized_literal(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    seen: set[int] = set()
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_POLICY_LITERAL_NODES:
            raise PolicySchemaError("literal value exceeds the maximum node count.")
        if depth > MAX_POLICY_CONDITION_DEPTH:
            raise PolicySchemaError("literal value exceeds the maximum nesting depth.")
        if current is None or isinstance(current, str | bool | int):
            continue
        if isinstance(current, float):
            if not isfinite(current):
                raise PolicySchemaError("literal numbers must be finite.")
            continue
        if isinstance(current, Mapping):
            identity = id(current)
            if identity in seen:
                raise PolicySchemaError(
                    "literal values must not contain shared or cyclic containers."
                )
            seen.add(identity)
            if not all(isinstance(key, str) for key in current):
                raise PolicySchemaError("literal object keys must be strings.")
            stack.extend((child, depth + 1) for child in current.values())
            continue
        if isinstance(current, list):
            identity = id(current)
            if identity in seen:
                raise PolicySchemaError(
                    "literal values must not contain shared or cyclic containers."
                )
            seen.add(identity)
            stack.extend((child, depth + 1) for child in current)
            continue
        raise PolicySchemaError("literal values must contain only JSON-compatible data.")


def _validate_lossless_literals(document: object) -> None:
    """Reject literals that a JSON round trip would load as different values.

    JSON turns object keys that are not text into text. And a custom operand or
    operator may tell a ``str`` subclass from the plain text it is reloaded as,
    where a :class:`Literal` holds plain text from the start.
    """

    stack: list[object] = [document]
    while stack:
        current = stack.pop()
        if isinstance(current, list):
            stack.extend(current)
            continue
        if not isinstance(current, dict):
            continue
        if set(current) != {"value"}:
            stack.extend(current.values())
            continue
        values: list[object] = [current["value"]]
        while values:
            item = values.pop()
            if isinstance(item, dict):
                if not all(type(key) is str for key in item):
                    raise PolicySchemaError("literal object keys must be plain str values.")
                values.extend(item.values())
            elif isinstance(item, list):
                values.extend(item)
            elif isinstance(item, str) and type(item) is not str:
                raise PolicySchemaError("literal strings must be plain str values.")


def operand_from_dict(document: Mapping[str, object]) -> Operand:
    has_source = "source" in document
    has_value = "value" in document
    if has_source == has_value:
        raise PolicySchemaError("An operand must contain exactly one of source or value.")
    if has_value:
        _check_keys(document, allowed={"value"}, field_name="operand")
        value = document["value"]
        _validate_serialized_literal(value)
        try:
            return Literal(value)
        except (TypeError, ValueError) as error:
            raise PolicySchemaError("literal value could not be safely normalized.") from error
    _check_keys(document, allowed={"source", "path"}, field_name="operand")
    try:
        source = AttributeSource(_string(document.get("source"), "operand.source"))
    except ValueError as error:
        raise PolicySchemaError("operand.source is not supported.") from error
    path = _string(document.get("path"), "operand.path")
    try:
        return AttributeRef(source, path)
    except ValueError as error:
        raise PolicySchemaError(str(error)) from error


def condition_from_dict(document: Mapping[str, object]) -> Condition:
    _validate_condition_complexity(document)
    return _condition_from_dict(document)


def _condition_from_dict(document: Mapping[str, object]) -> Condition:
    condition_type = _string(document.get("type"), "condition.type")
    if condition_type == "comparison":
        _check_keys(
            document,
            allowed={"type", "operator", "left", "right"},
            field_name="comparison condition",
        )
        left = operand_from_dict(_mapping(document.get("left"), "condition.left"))
        operator = _string(document.get("operator"), "condition.operator")
        right = (
            None
            if "right" not in document
            else operand_from_dict(_mapping(document["right"], "condition.right"))
        )
        try:
            return Comparison(left, operator, right)
        except ValueError as error:
            raise PolicySchemaError(str(error)) from error
    if condition_type in {"all_of", "any_of"}:
        _check_keys(
            document,
            allowed={"type", "conditions"},
            field_name=f"{condition_type} condition",
        )
        raw_conditions = document.get("conditions")
        if not isinstance(raw_conditions, Sequence) or isinstance(raw_conditions, str | bytes):
            raise PolicySchemaError("condition.conditions must be an array.")
        children = tuple(
            _condition_from_dict(_mapping(item, "condition.conditions[]"))
            for item in raw_conditions
        )
        try:
            return AllOf(*children) if condition_type == "all_of" else AnyOf(*children)
        except ValueError as error:
            raise PolicySchemaError(str(error)) from error
    if condition_type == "not":
        _check_keys(
            document,
            allowed={"type", "condition"},
            field_name="not condition",
        )
        return Not(_condition_from_dict(_mapping(document.get("condition"), "condition.condition")))
    raise PolicySchemaError(f"Unsupported condition type: {condition_type}")


def _condition_operators(condition: Condition) -> tuple[str, ...]:
    if isinstance(condition, Comparison):
        return (condition.operator,)
    if isinstance(condition, AllOf | AnyOf):
        return tuple(name for child in condition.conditions for name in _condition_operators(child))
    if isinstance(condition, Not):
        return _condition_operators(condition.condition)
    return ()


def attribute_policy_from_dict(
    document: Mapping[str, object],
    *,
    operators: OperatorRegistry | None = None,
) -> AttributePolicy:
    _check_keys(
        document,
        allowed={
            "schema_version",
            "type",
            "name",
            "actions",
            "match_effect",
            "on_no_match",
            "on_indeterminate",
            "condition",
        },
        field_name="policy",
    )
    if document.get("schema_version") != POLICY_SCHEMA_VERSION:
        raise PolicySchemaError(f"schema_version must be {POLICY_SCHEMA_VERSION!r}.")
    if document.get("type") != "attribute_policy":
        raise PolicySchemaError("type must be 'attribute_policy'.")
    registry = operators or OperatorRegistry()
    condition_document = _mapping(document.get("condition"), "condition")
    condition = condition_from_dict(condition_document)
    unknown = sorted(
        name for name in _condition_operators(condition) if not registry.contains(name)
    )
    if unknown:
        raise PolicySchemaError(f"Unknown operators: {', '.join(unknown)}")

    if "actions" not in document:
        raise PolicySchemaError("actions is required; use null to target every action.")
    raw_actions = document["actions"]
    actions: Collection[str] | None
    if raw_actions is None:
        actions = None
    elif isinstance(raw_actions, Sequence) and not isinstance(raw_actions, str | bytes):
        if not raw_actions:
            raise PolicySchemaError("actions must contain at least one action when provided.")
        if len(raw_actions) > MAX_POLICY_CONDITION_NODES:
            raise PolicySchemaError("actions exceeds the maximum item count.")
        if not all(isinstance(action, str) and action for action in raw_actions):
            raise PolicySchemaError("actions must contain only non-empty strings.")
        actions = cast(Sequence[str], raw_actions)
        if len(set(actions)) != len(actions):
            raise PolicySchemaError("actions must not contain duplicates.")
    else:
        raise PolicySchemaError("actions must be null or an array of strings.")
    try:
        match_effect = Effect(_string(document.get("match_effect"), "match_effect"))
        on_no_match = MissEffect(_string(document.get("on_no_match"), "on_no_match"))
        on_indeterminate = MissEffect(
            _string(document.get("on_indeterminate"), "on_indeterminate")
        )
    except ValueError as error:
        raise PolicySchemaError("A policy effect value is unsupported.") from error
    try:
        return AttributePolicy(
            condition,
            actions=actions,
            match_effect=match_effect,
            on_no_match=on_no_match,
            on_indeterminate=on_indeterminate,
            name=_string(document.get("name"), "name"),
            operators=registry,
        )
    except PolicySchemaError:
        raise
    except (TypeError, ValueError) as error:
        raise PolicySchemaError("The policy could not be safely normalized.") from error


def dumps_policy(policy: AttributePolicy, *, indent: int | None = 2) -> str:
    try:
        document = policy.to_dict()
        _validate_lossless_literals(document)
        return json.dumps(document, ensure_ascii=False, indent=indent, sort_keys=True)
    except (TypeError, ValueError) as error:
        raise PolicySchemaError(
            "The policy contains a value that is not JSON serializable."
        ) from error


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _reject_duplicate_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"Duplicate JSON object key: {key}")
        value[key] = item
    return value


def loads_policy(document: str, *, operators: OperatorRegistry | None = None) -> AttributePolicy:
    if not isinstance(document, str):
        raise TypeError("policy document must be a string.")
    if len(document) > MAX_POLICY_DOCUMENT_CHARS:
        raise PolicySchemaError("The policy document exceeds the size limit.")
    try:
        value = json.loads(
            document,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_object,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise PolicySchemaError("The policy document is not valid JSON.") from error
    return attribute_policy_from_dict(_mapping(value, "policy"), operators=operators)


def load_policy_schema() -> dict[str, object]:
    """Load a fresh copy of the packaged ABAC policy JSON Schema."""

    schema_text = files("access_gate").joinpath("schema/abac-policy-v1.json").read_text(
        encoding="utf-8"
    )
    return dict(_mapping(json.loads(schema_text), "policy schema"))

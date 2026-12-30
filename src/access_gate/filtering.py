"""Turn an engine's policies into a filter over resources.

``decide()`` answers "may this subject do this to this resource?". A list view
asks the other question: "which resources may this subject do this to?".
Fetching every row and deciding each one does not scale, and a hand-written
query drifts from the policies. :func:`resource_filter` evaluates the policies
with the subject, action and context known and the resource unknown, and
returns what is left: a condition on the resource's stored attributes that a
database can apply.

The filter is built to agree with ``decide()`` for every resource the schema
describes: it matches a resource exactly when ``decide()`` would allow it.
Whatever cannot be translated with that certainty (a custom policy, a custom
operator, an attribute the schema does not declare) raises
:class:`FilterNotSupported`; nothing is approximated.
"""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from enum import Enum
from itertools import islice
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, NoReturn, cast

from .abac import (
    _BUILTIN_OPERATORS,
    _LIST_OPERATORS,
    MAX_COLLECTION_ITEMS,
    MISSING,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    Condition,
    ConditionState,
    Literal,
    Not,
    Operand,
    OperatorRegistry,
    _ComparisonBudget,
    _exact_key_set,
    _rests_on_null,
)
from .engine import AuthorizationEngine, ErrorMode, _failed
from .exceptions import AuthorizationDenied
from .policies import (
    AuthenticatedPolicy,
    MissEffect,
    OwnerPolicy,
    RoleActionsPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)
from .protocols import Policy
from .request_schema import (
    _NOT_DESCRIBED,
    RequestSchemaPolicy,
    SchemaViolation,
    _Check,
    _Declared,
)
from .strategies import DenyOverrides
from .types import (
    _FILTER_POLICY,
    AuthorizationRequest,
    Decision,
    Effect,
    Resource,
    Subject,
    _as_text,
    _plain_text,
)
from .writes import _CHANGED, _PREVIOUS

__all__ = [
    "ALWAYS",
    "NEVER",
    "AllTests",
    "AnyTest",
    "Constant",
    "FieldTest",
    "FieldType",
    "FilterNotSupported",
    "Predicate",
    "ResourceField",
    "ResourceFilter",
    "ResourceSchema",
    "enforce_filter",
    "resource_filter",
]

MAX_IN_VALUES: Final = 1_000
# A stored list that has to hold all of these values takes a test for each.
_MAX_REQUIRED_VALUES: Final = 100
# The most that a list of 10,000 integers of 64 bits takes from the budget the
# engine has for one comparison: at most ten of them have the same hash.
_COST_OF_A_STORED_LIST: Final = 90_000
_INT64_MIN: Final = -(2**63)
_INT64_MAX: Final = 2**63 - 1
_CANONICAL_INTEGER: Final = re.compile(r"(?:0|-?[1-9][0-9]*)")
_CANONICAL_OBJECT_ID: Final = re.compile(r"[0-9a-f]{24}")
_MAX_NAME: Final = 256


class FilterNotSupported(Exception):
    """The policies cannot be turned into a filter certain to agree with ``decide()``.

    ``policy`` names the policy that could not be translated, when there is one.
    Decide each resource with the engine instead, or change the policy.
    """

    def __init__(self, message: str, *, policy: str | None = None) -> None:
        self.policy = policy
        super().__init__(message if policy is None else f"Policy {policy!r}: {message}")


class FieldType(str, Enum):
    """How a stored column appears as a resource attribute.

    The attribute value a per-resource check sees and the stored value the
    filter compares must be the same value in these two forms, or the filter
    and ``decide()`` disagree.
    """

    STRING = "string"
    """A text column; the attribute is that ``str``."""
    INTEGER = "integer"
    """An integer column; the attribute is that ``int``."""
    BOOLEAN = "boolean"
    """A boolean column; the attribute is that ``bool``."""
    INTEGER_TEXT = "integer_text"
    """An integer column; the attribute is ``str(value)``, as for ``str(user.pk)``."""
    UUID_TEXT = "uuid_text"
    """A UUID column; the attribute is ``str(value)``: lower case, with hyphens."""
    OBJECT_ID_TEXT = "object_id_text"
    """An ``ObjectId`` of MongoDB; the attribute is ``str(value)``: 24 hexadecimal digits."""


_TEXT_TYPES: Final = frozenset(
    {
        FieldType.STRING,
        FieldType.INTEGER_TEXT,
        FieldType.UUID_TEXT,
        FieldType.OBJECT_ID_TEXT,
    }
)


def _name(value: object, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_NAME:
        raise TypeError(f"{what} must be a non-empty string of at most {_MAX_NAME} characters.")
    return _plain_text(value)


@dataclass(frozen=True, slots=True)
class ResourceField:
    """One stored column: its name for the translator, its type, and whether it can be null.

    With ``many=True`` the attribute is a list of values of that type: the
    people a document is shared with, its groups, its labels. ``column`` then
    names what holds them, an array or related rows. The list has no null in
    it, and its order does not count.

    Declare ``nullable=False`` only for a column the database itself keeps
    non-null. A null in a column declared non-null is not matched correctly.
    """

    column: str
    type: FieldType
    nullable: bool = True
    many: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "column", _name(self.column, "column"))
        if not isinstance(self.type, FieldType):
            raise TypeError("type must be a FieldType value.")
        if not isinstance(self.nullable, bool):
            raise TypeError("nullable must be a boolean.")
        if not isinstance(self.many, bool):
            raise TypeError("many must be a boolean.")


@dataclass(frozen=True, slots=True)
class ResourceSchema:
    """What every resource of one kind carries, and where each value is stored.

    ``attributes`` maps each ``resource.attributes`` key to its column. Every
    resource of this kind that the application passes to ``decide()`` must
    carry exactly these keys with the stored values (``None`` for a null).
    ``identifier`` is the column behind ``resource.id``, when policies read it.
    ``absent`` names attribute keys the resources of this kind never carry;
    policies that read one see a missing attribute, as ``decide()`` does. A
    policy that reads any other attribute cannot be filtered.
    """

    kind: str
    attributes: Mapping[str, ResourceField]
    identifier: ResourceField | None = None
    absent: frozenset[str] = field(default_factory=frozenset)

    if TYPE_CHECKING:
        # Each of these becomes a frozenset, except a text.
        def __init__(
            self,
            kind: str,
            attributes: Mapping[str, ResourceField],
            identifier: ResourceField | None = None,
            absent: AbstractSet[str] | list[str] | tuple[str, ...] = frozenset(),
        ) -> None: ...

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", _name(self.kind, "kind"))
        if not isinstance(self.attributes, Mapping):
            raise TypeError("attributes must map attribute names to ResourceField values.")
        attributes = {
            _name(name, "attribute name"): column for name, column in self.attributes.items()
        }
        for column in attributes.values():
            if not isinstance(column, ResourceField):
                raise TypeError("attributes must map attribute names to ResourceField values.")
        if self.identifier is not None:
            if not isinstance(self.identifier, ResourceField):
                raise TypeError("identifier must be a ResourceField or None.")
            if self.identifier.type not in _TEXT_TYPES or self.identifier.many:
                raise ValueError(
                    "identifier must have a text form: resource.id is always a string."
                )
        if isinstance(self.absent, str):
            raise TypeError("absent must be a collection of attribute names, not a string.")
        absent = frozenset(_name(name, "absent attribute name") for name in self.absent)
        if absent & attributes.keys():
            raise ValueError("An attribute cannot be both declared and absent.")
        object.__setattr__(self, "attributes", MappingProxyType(attributes))
        object.__setattr__(self, "absent", absent)

    def resource(self, stored: Mapping[str, object], identifier: object = None) -> Resource:
        """The resource that a row with these stored values is to the policies.

        ``stored`` holds the value of each declared attribute as its column
        stores it, and ``identifier`` that of the key: the integer ``7``
        where the attribute is the text ``"7"``, a ``uuid.UUID``, MongoDB's
        ``ObjectId``, ``None`` for a null, a list (or any other iterable) for
        a field that holds many. What else ``stored`` holds is left out. A
        value that is missing or that its column cannot store raises
        ``ValueError``. A row that is not stored yet has no ``identifier``.

        Build the resources you pass to ``decide()`` with it, and they have
        the form that the filter takes them to have.
        """

        if not isinstance(stored, Mapping):
            raise TypeError("stored must map attribute names to stored values.")
        attributes: dict[str, object] = {}
        for name, column in self.attributes.items():
            if name not in stored:
                raise ValueError(f"stored has no value for the attribute {name!r}.")
            attributes[name] = _attribute_value(column, stored[name], f"The value of {name!r}")
        identity: object
        if identifier is None:
            identity = None
        elif self.identifier is not None:
            identity = _attribute_value(self.identifier, identifier, "The identifier")
        elif isinstance(identifier, str):
            identity = identifier
        elif isinstance(identifier, uuid.UUID):
            identity = str(identifier)
        elif isinstance(identifier, int) and not isinstance(identifier, bool):
            identity = str(int(identifier))
        else:
            identity = _object_id_text(identifier)
            if identity is _NOTHING:
                raise ValueError(
                    "The identifier must be a string, an integer, a UUID, an ObjectId or None."
                )
        return Resource(self.kind, cast("str | None", identity), attributes)


# -- the filter: a condition on stored values --------------------------------


@dataclass(frozen=True, slots=True)
class Constant:
    """A filter that matches every resource (``ALWAYS``) or none (``NEVER``)."""

    value: bool


ALWAYS: Final = Constant(True)
NEVER: Final = Constant(False)

_COMPLEMENT: Final = MappingProxyType(
    {
        "eq": "ne",
        "ne": "eq",
        "in": "not_in",
        "not_in": "in",
        "gt": "lte",
        "lte": "gt",
        "gte": "lt",
        "lt": "gte",
        "any": "none",
        "none": "any",
        "overlaps": "disjoint",
        "disjoint": "overlaps",
        "within": "beyond",
        "beyond": "within",
    }
)
_OF_LISTS: Final = frozenset({"overlaps", "disjoint", "within", "beyond"})
_WITH_VALUES: Final = _OF_LISTS | {"in", "not_in"}


@dataclass(frozen=True, slots=True)
class FieldTest:
    """One test of one stored column.

    ``operator`` is ``eq``, ``ne``, ``in``, ``not_in``, ``gt``, ``gte``,
    ``lt``, ``lte``, ``any`` (every non-null value) or ``none`` (no non-null
    value). ``value`` is in the column's own type (an ``int`` for
    ``INTEGER_TEXT``, a ``uuid.UUID`` for ``UUID_TEXT``, the 12 ``bytes`` of an
    ``OBJECT_ID_TEXT``), a tuple of such values for ``in`` and ``not_in``, and
    ``None`` for ``any`` and ``none``.

    A field that holds many has tests of its own, each with a tuple of values:
    ``overlaps`` (its list has one of them, or more), ``disjoint`` (it has
    none of them), ``within`` (it has nothing but them, and may be empty) and
    ``beyond`` (it has something else). Of the others it has only ``any`` and
    ``none``, which ask whether there is a list, not whether it is empty.

    The operator speaks for non-null values only. A null matches exactly when
    ``matches_null`` is true, whatever the operator; so ``ne`` and ``not_in``
    do not match a null unless ``matches_null`` says so. ``attribute`` is the
    ``resource.attributes`` key, or ``None`` for ``resource.id``.
    """

    attribute: str | None
    field: ResourceField
    operator: str
    value: object
    matches_null: bool


@dataclass(frozen=True, slots=True)
class AllTests:
    """Matches when every part matches."""

    parts: tuple[Predicate, ...]


@dataclass(frozen=True, slots=True)
class AnyTest:
    """Matches when at least one part matches."""

    parts: tuple[Predicate, ...]


Predicate = Constant | FieldTest | AllTests | AnyTest


def _test(
    attribute: str | None,
    column: ResourceField,
    operator: str,
    value: object,
    matches_null: bool,
) -> Predicate:
    matches_null = matches_null and column.nullable
    if operator == "none":
        return FieldTest(attribute, column, "none", None, True) if matches_null else NEVER
    if operator == "any":
        if matches_null or not column.nullable:
            return ALWAYS
        return FieldTest(attribute, column, "any", None, False)
    return FieldTest(attribute, column, operator, value, matches_null)


def _known_by(part: Predicate) -> object:
    """What two parts of a filter have in common exactly when they ask the same."""

    if isinstance(part, FieldTest):
        return part.attribute, part.operator, part.matches_null, part.value
    return type(part), *map(_known_by, cast("AllTests | AnyTest", part).parts)


def _known_opposite(part: FieldTest) -> object:
    """What ``_known_by()`` says of the test that holds where this one does not."""

    matches_null = part.field.nullable and not part.matches_null
    return part.attribute, _COMPLEMENT[part.operator], matches_null, part.value


def _flatten(
    parts: tuple[Predicate, ...], combined: type[AllTests] | type[AnyTest], identity: Constant
) -> Predicate:
    if len(parts) == 1:
        return parts[0]
    kept: list[Predicate] = []
    seen: set[object] = set()
    pending = list(reversed(parts))
    while pending:
        part = pending.pop()
        if isinstance(part, Constant):
            if part.value is not identity.value:
                return part
        elif isinstance(part, combined):
            pending.extend(reversed(part.parts))
        elif not kept:
            kept.append(part)
        else:
            if not seen:
                seen.add(_known_by(kept[0]))
            known = _known_by(part)
            if known in seen:
                continue
            # A test together with its exact complement: X or not X is every
            # row, X and not X is none. Keeps "status = ? or status <> ?" on a
            # column that cannot be null out of the query.
            if isinstance(part, FieldTest) and _known_opposite(part) in seen:
                return NEVER if identity.value else ALWAYS
            seen.add(known)
            kept.append(part)
    if len(kept) < 2:
        return kept[0] if kept else identity
    return combined(tuple(kept))


def _all(*parts: Predicate) -> Predicate:
    return _flatten(parts, AllTests, ALWAYS)


def _any(*parts: Predicate) -> Predicate:
    return _flatten(parts, AnyTest, NEVER)


def _negate(predicate: Predicate) -> Predicate:
    if isinstance(predicate, Constant):
        return NEVER if predicate.value else ALWAYS
    if isinstance(predicate, FieldTest):
        return _test(
            predicate.attribute,
            predicate.field,
            _COMPLEMENT[predicate.operator],
            predicate.value,
            not predicate.matches_null,
        )
    if isinstance(predicate, AllTests):
        return _any(*(_negate(part) for part in predicate.parts))
    return _all(*(_negate(part) for part in predicate.parts))


def _holds(predicate: Predicate, stored: Callable[[FieldTest], object]) -> bool:
    """Evaluate a filter in Python. ``stored`` returns a test's column value."""

    if isinstance(predicate, FieldTest):
        return _passes(predicate, stored(predicate))
    if isinstance(predicate, Constant):
        return predicate.value
    if isinstance(predicate, AllTests):
        return all(_holds(part, stored) for part in predicate.parts)
    return any(_holds(part, stored) for part in predicate.parts)


def _is_met(predicate: Predicate, value: object) -> bool:
    """Whether a filter with tests of one column matches a row that holds ``value``."""

    if isinstance(predicate, FieldTest):
        return _passes(predicate, value)
    return _holds(predicate, lambda _test: value)


def _passes(predicate: FieldTest, value: object) -> bool:
    """Whether a column value passes a test."""

    if value is None:
        return predicate.matches_null
    operator = predicate.operator
    if operator == "any":
        return True
    if operator == "none":
        return False
    if operator == "eq":
        return value == predicate.value
    if operator == "ne":
        return value != predicate.value
    if operator in _WITH_VALUES:
        values = cast(tuple[object, ...], predicate.value)
        if operator == "in":
            return value in values
        if operator == "not_in":
            return value not in values
        held = frozenset(cast(tuple[object, ...], value))
        if operator == "overlaps":
            return not held.isdisjoint(values)
        if operator == "disjoint":
            return held.isdisjoint(values)
        return held.issubset(values) is (operator == "within")
    left, right = cast(int, value), cast(int, predicate.value)
    if operator == "gt":
        return left > right
    if operator == "gte":
        return left >= right
    if operator == "lt":
        return left < right
    return left <= right


def _in_range(value: int) -> bool:
    return _INT64_MIN <= value <= _INT64_MAX


def _fitting(values: object, bits: int) -> list[object]:
    """The values of a test without the integers that so many bits cannot hold.

    PostgreSQL refuses to compare an array with an item that is none of its type.
    """

    return [
        value
        for value in cast(tuple[object, ...], values)
        if not isinstance(value, int) or -(2 ** (bits - 1)) <= value < 2 ** (bits - 1)
    ]


def _hexadecimal(text: object) -> str:
    """A text as ``HEX()`` writes its UTF-8 form: the same for no other text.

    For a database that can take different texts for the same.
    """

    return cast(str, text).encode().hex().upper()


_NOTHING: Final = object()


def _stored_item(column_type: FieldType, value: object) -> object:
    """The column value behind one attribute value that is no null, or ``_NOTHING``."""

    if column_type is FieldType.INTEGER:
        # Unlike a number a policy names, an attribute is the integer itself.
        return value if type(value) is int and _in_range(value) else _NOTHING
    return _equal_target(column_type, value)


def _object_id_text(stored: object) -> object:
    """The text of an ``ObjectId``, known by its 12 bytes, or ``_NOTHING``."""

    own = getattr(stored, "binary", None)
    return own.hex() if isinstance(own, bytes) and len(own) == 12 else _NOTHING


def _attribute_item(column_type: FieldType, stored: object) -> object:
    """The attribute value behind one stored value that is no null, or ``_NOTHING``."""

    if isinstance(stored, Enum) and not isinstance(stored, str | int):
        # An object holds the member, and policies compare its value.
        stored = stored.value
    if isinstance(stored, int) and not isinstance(stored, bool):
        # A driver may have a class of its own for them, as MongoDB's has.
        stored = int(stored)
    if column_type is FieldType.INTEGER_TEXT:
        return str(stored) if type(stored) is int and _in_range(stored) else _NOTHING
    if column_type is FieldType.UUID_TEXT:
        return str(stored) if isinstance(stored, uuid.UUID) else _NOTHING
    if column_type is FieldType.OBJECT_ID_TEXT:
        return _object_id_text(stored)
    return _stored_item(column_type, stored)


def _read_back(column_type: FieldType, target: object) -> object:
    """The attribute value of a row that holds what ``_stored_item()`` returned."""

    if column_type is FieldType.OBJECT_ID_TEXT:
        return cast(bytes, target).hex()
    return _attribute_item(column_type, target)


def _converted(
    column: ResourceField,
    value: object,
    what: str,
    item: Callable[[FieldType, object], object],
    form: str,
) -> object:
    """``value`` with ``item`` applied to it, or to each value in a list of them."""

    found: object = _NOTHING
    if value is None:
        found = None if column.nullable else _NOTHING
    elif not column.many:
        found = item(column.type, value)
    elif isinstance(value, Iterable) and not isinstance(value, str | bytes | Mapping):
        items = tuple(item(column.type, one) for one in islice(value, MAX_COLLECTION_ITEMS + 1))
        if len(items) > MAX_COLLECTION_ITEMS:
            raise ValueError(
                f"{what} has more than {MAX_COLLECTION_ITEMS:,} items, "
                "which is more than a policy compares."
            )
        if all(one is not _NOTHING for one in items):
            found = items
    if found is _NOTHING:
        several = "a list of " if column.many else ""
        raise ValueError(f"{what} {form} ({several}{column.type.value}).")
    return found


def _stored_value(column: ResourceField, value: object, what: str) -> object:
    """The column value behind a resource attribute value, or ``ValueError``."""

    return _converted(
        column, value, what, _stored_item, "does not have the form its schema declares"
    )


def _attribute_value(column: ResourceField, stored: object, what: str) -> object:
    """The resource attribute value behind a column value, or ``ValueError``."""

    return _converted(
        column, stored, what, _attribute_item, "is not one that its column stores"
    )


def _equal_target(column_type: FieldType, known: object) -> object:
    """The one column value whose attribute form equals ``known``, or ``_NOTHING``.

    Mirrors the built-in ``eq``: values of different types are never equal,
    except that integers and floats compare by number.
    """

    if column_type is FieldType.STRING:
        if not isinstance(known, str):
            return _NOTHING
        known = _plain_text(known)
        try:
            known.encode()
        except UnicodeEncodeError:
            # Half of a surrogate pair, as JSON may have it. No column stores
            # that, and to compare one with it is an error in every driver.
            return _NOTHING
        return known
    if column_type is FieldType.BOOLEAN:
        return known if type(known) is bool else _NOTHING
    if column_type is FieldType.INTEGER:
        if isinstance(known, bool) or not isinstance(known, int | float):
            return _NOTHING
        if isinstance(known, float) and not (math.isfinite(known) and known.is_integer()):
            return _NOTHING
        number = int(known)
        return number if _in_range(number) else _NOTHING
    if not isinstance(known, str):
        return _NOTHING
    known = _plain_text(known)
    if column_type is FieldType.INTEGER_TEXT:
        if _CANONICAL_INTEGER.fullmatch(known) is None or len(known) > 20:
            return _NOTHING
        number = int(known)
        return number if _in_range(number) else _NOTHING
    if column_type is FieldType.OBJECT_ID_TEXT:
        return bytes.fromhex(known) if _CANONICAL_OBJECT_ID.fullmatch(known) else _NOTHING
    try:
        identifier = uuid.UUID(known)
    except ValueError:
        return _NOTHING
    return identifier if str(identifier) == known else _NOTHING


_Rows = tuple[str, object]
_NO_ROWS: Final[_Rows] = ("none", None)
_ALL_ROWS: Final[_Rows] = ("any", None)


def _order_rows(operator: str, known: int | float) -> _Rows:
    """The integers ``x`` for which ``x <operator> known`` holds, as one test."""

    upward = operator in {"gt", "gte"}
    if isinstance(known, float):
        if math.isinf(known):
            return _NO_ROWS if upward == (known > 0) else _ALL_ROWS
        if not known.is_integer():
            floor = math.floor(known)
            operator, bound = ("gt", floor) if upward else ("lt", floor + 1)
        else:
            bound = int(known)
    else:
        bound = int(known)
    if bound > _INT64_MAX:
        return _NO_ROWS if upward else _ALL_ROWS
    if bound < _INT64_MIN:
        return _ALL_ROWS if upward else _NO_ROWS
    return (operator, bound)


def _in_order(targets: Iterable[object]) -> tuple[object, ...]:
    """The values of one column in an order that is always the same."""

    return tuple(sorted(cast(Iterable[int], targets)))


def _targets(
    column_type: FieldType, values: Iterable[object], max_in_values: int
) -> tuple[object, ...]:
    """The column values whose attribute form equals one of ``values``."""

    targets = {_equal_target(column_type, value) for value in values}
    targets.discard(_NOTHING)
    if len(targets) > max_in_values:
        raise FilterNotSupported(
            f"it compares a stored attribute with {len(targets)} values; "
            f"the limit is {max_in_values}."
        )
    return _in_order(targets)


def _listed_rows(column_type: FieldType, values: Iterable[object], max_in_values: int) -> _Rows:
    """The column values whose attribute form equals one of ``values``, as one test."""

    targets = _targets(column_type, values, max_in_values)
    if len(targets) > 1:
        return ("in", targets)
    return ("eq", targets[0]) if targets else _NO_ROWS


# -- partial evaluation -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Tri:
    """A condition's outcome for an unknown resource: where it matches, where
    it does not, and where it does one or the other. Everywhere else it is
    indeterminate."""

    match: Predicate
    no_match: Predicate
    determinate: Predicate


def _settled(children: list[_Tri], deciding: list[Predicate]) -> Predicate:
    """Where a group has an outcome: one child decides it, or each of them has one.

    ``deciding`` says where each child decides it.
    """

    unsure = [n for n, child in enumerate(children) if child.determinate is not ALWAYS]
    if len(unsure) == 1:
        # Where that child decides, it has an outcome, and so have the others.
        deciding = [part for n, part in enumerate(deciding) if n != unsure[0]]
    return _any(*deciding, _all(*(child.determinate for child in children)))


_MATCH: Final = _Tri(ALWAYS, NEVER, ALWAYS)
_NO_MATCH: Final = _Tri(NEVER, ALWAYS, ALWAYS)
_INDETERMINATE: Final = _Tri(NEVER, NEVER, NEVER)
_CONSTANT: Final = MappingProxyType(
    {
        ConditionState.MATCH: _MATCH,
        ConditionState.NO_MATCH: _NO_MATCH,
        ConditionState.INDETERMINATE: _INDETERMINATE,
    }
)
_NEGATED: Final = MappingProxyType({"neq": "eq", "not_in": "in", "not_contains": "contains"})
_FLIPPED: Final = MappingProxyType({"gt": "lt", "gte": "lte", "lt": "gt", "lte": "gte"})
# The same for a stored list; eq and intersects read alike from both sides.
_FLIPPED_LISTS: Final = MappingProxyType(
    {
        "in": "contains",
        "contains": "in",
        "subset_of": "superset_of",
        "superset_of": "subset_of",
    }
)


@dataclass(frozen=True, slots=True)
class _Known:
    value: object
    literal: bool


@dataclass(frozen=True, slots=True)
class _Stored:
    attribute: str | None
    column: ResourceField


# Each can ask a stored list for all of the known values.
_OF_ALL: Final = frozenset({"subset_of", "superset_of"})
_Sample = tuple[object, object]
_MANY: Final = 2**40 + 7
# Two attribute values that a policy will hardly name, each with the column
# value behind it. The first is false to Python where the type has such a value.
_STRANGERS: Final[Mapping[FieldType, tuple[_Sample, _Sample]]] = MappingProxyType(
    {
        FieldType.STRING: (("", ""), ("someone's", "someone's")),
        FieldType.BOOLEAN: ((False, False), (True, True)),
        FieldType.INTEGER: ((0, 0), (_MANY, _MANY)),
        FieldType.INTEGER_TEXT: (("0", 0), (str(_MANY), _MANY)),
        FieldType.UUID_TEXT: (
            (str(uuid.UUID(int=0)), uuid.UUID(int=0)),
            (str(uuid.UUID(int=_MANY)), uuid.UUID(int=_MANY)),
        ),
        FieldType.OBJECT_ID_TEXT: (
            (bytes(12).hex(), bytes(12)),
            (b"twelve bytes".hex(), b"twelve bytes"),
        ),
    }
)


def _sample_value(column: ResourceField) -> object:
    _, (value, _) = _STRANGERS[column.type]
    return (value,) if column.many else value


def _samples(operator: str, column: ResourceField, known: object) -> Iterator[_Sample]:
    """Attribute values unlike the known one and like it, each with its column value.

    The first is a null, if the column has any.
    """

    named = [known]
    if isinstance(known, Collection) and not isinstance(known, str | bytes):
        named = list(known)
        if operator not in _OF_ALL or len(named) > _MAX_REQUIRED_VALUES:
            del named[2:-2]
    pairs = list(_STRANGERS[column.type])
    for value in named:
        if column.type is FieldType.INTEGER:
            if (
                isinstance(value, int | float)
                and not isinstance(value, bool)
                and math.isfinite(value)
            ):
                near = math.floor(value)
                around = (near - 1, near, near + 1) if value is known else (near,)
                pairs.extend((number, number) for number in around if _in_range(number))
            continue
        if isinstance(value, str):
            value = _plain_text(value)
        target = _stored_item(column.type, value)
        if target is not _NOTHING:
            # What a row with that column value would be to the engine.
            if _read_back(column.type, target) != value:
                raise _disagreement("the column value of an attribute value")
            pairs.append((value, target))
    if column.nullable:
        yield None, None
    if not column.many:
        yield from pairs
        return

    def lists(zero: object, stranger: object, *others: object) -> list[tuple[object, ...]]:
        few = others if len(others) < 5 else (*others[:2], *others[-2:])
        found = [(zero,), (), *((one,) for one in few), (*others[:1], stranger), others]
        if operator in _OF_ALL:
            found += (tuple(other for other in others if other != one) for one in few)
        return [*found, (zero, *others, stranger)]

    values, targets = zip(*pairs, strict=True)
    yield from zip(lists(*values), lists(*targets), strict=True)


def _sample_resource(schema: ResourceSchema) -> Resource:
    """A resource that has everything, whatever it is."""

    identifier = None if schema.identifier is None else _sample_value(schema.identifier)
    return Resource(
        schema.kind,
        cast("str | None", identifier),
        {name: _sample_value(column) for name, column in schema.attributes.items()},
    )


class _Evaluator:
    def __init__(
        self,
        schema: ResourceSchema,
        probe: AuthorizationRequest,
        operators: OperatorRegistry,
        max_in_values: int,
    ) -> None:
        self.schema = schema
        self.probe = probe
        self.operators = operators
        self.max_in_values = max_in_values

    def condition(self, condition: Condition) -> _Tri:
        kind = type(condition)
        if kind is Comparison:
            return self._comparison(cast(Comparison, condition))
        if kind is AllOf or kind is AnyOf:
            group = cast("AllOf | AnyOf", condition)
            children = [self.condition(child) for child in group.conditions]
            matches = [child.match for child in children]
            misses = [child.no_match for child in children]
            if kind is AllOf:
                return _Tri(_all(*matches), _any(*misses), _settled(children, misses))
            return _Tri(_any(*matches), _all(*misses), _settled(children, matches))
        if kind is Not:
            child = self.condition(cast(Not, condition).condition)
            return _Tri(child.no_match, child.match, child.determinate)
        raise FilterNotSupported(f"a {kind.__name__} condition cannot be turned into a filter.")

    def _operand(self, operand: Operand) -> _Known | _Stored:
        kind = type(operand)
        if kind is Literal:
            return _Known(cast(Literal, operand).value, True)
        if kind is not AttributeRef:
            raise FilterNotSupported(f"a {kind.__name__} operand cannot be turned into a filter.")
        reference = cast(AttributeRef, operand)
        if reference.source is not AttributeSource.RESOURCE:
            return _Known(reference.resolve(self.probe), False)
        segments = reference.path.split(".")
        root = segments[0]
        if root == "kind":
            return _Known(self.schema.kind if len(segments) == 1 else MISSING, False)
        if root == "id":
            if self.schema.identifier is None:
                raise FilterNotSupported(
                    "it reads resource.id, and the schema declares no identifier column."
                )
            # An identifier is a string or None, so nothing lies below it.
            return _Stored(None, self.schema.identifier) if len(segments) == 1 else _missing()
        if root != "attributes":
            return _missing()
        if len(segments) == 1:
            raise FilterNotSupported("it compares the whole resource.attributes mapping.")
        name = segments[1]
        if name in self.schema.absent:
            return _missing()
        column = self.schema.attributes.get(name)
        if column is None:
            raise FilterNotSupported(
                f"it reads resource.attributes.{name}, which the schema does not declare."
            )
        # A declared attribute is a scalar or a list, so nothing lies below it either.
        return _Stored(name, column) if len(segments) == 2 else _missing()

    def _comparison(self, comparison: Comparison) -> _Tri:
        left = self._operand(comparison.left)
        right = None if comparison.right is None else self._operand(comparison.right)
        if not isinstance(left, _Stored) and not isinstance(right, _Stored):
            # Nothing here depends on the stored resource: evaluate it for real.
            return _CONSTANT[comparison.evaluate(self.probe, self.operators).state]
        operator = comparison.operator
        if operator in {"exists", "not_exists"}:
            # A declared attribute is always present, null or not.
            return _MATCH if operator == "exists" else _NO_MATCH
        if isinstance(left, _Stored) and isinstance(right, _Stored):
            raise FilterNotSupported(
                "it compares two resource attributes with each other, which is not supported."
            )
        if right is None:  # Comparison() refuses this; kept for a corrupted object.
            return _INDETERMINATE
        stored_on_left = isinstance(left, _Stored)
        stored = cast(_Stored, left if stored_on_left else right)
        known = cast(_Known, right if stored_on_left else left)
        if known.value is MISSING or not self.operators.contains(operator):
            return _INDETERMINATE
        if self.operators._operators.get(operator) is not _BUILTIN_OPERATORS.get(operator):
            raise FilterNotSupported(
                f"the operator {operator!r} is not a built-in one, so it cannot be "
                "applied to a stored attribute."
            )
        return self._stored_comparison(operator, stored, known, stored_on_left)

    def _state(
        self, operator: str, attribute_value: object, known: _Known, stored_on_left: bool
    ) -> ConditionState:
        """What the real operator makes of one attribute value."""

        if attribute_value is None and known.value is None and not known.literal:
            return ConditionState.INDETERMINATE
        left, right = (
            (attribute_value, known.value) if stored_on_left else (known.value, attribute_value)
        )
        try:
            matched = self.operators.evaluate(operator, left, right)
            if (
                operator in _LIST_OPERATORS
                and not known.literal
                and _rests_on_null(operator, matched, left, right)
            ):
                return ConditionState.INDETERMINATE
        except FutureWarning as warning:
            # The application has made it an error. Then the comparison fails
            # for some stored lists and not for others, and says why.
            raise FilterNotSupported(str(warning)) from None
        except Exception:
            return ConditionState.INDETERMINATE
        return ConditionState.MATCH if matched else ConditionState.NO_MATCH

    def _stored_comparison(
        self, operator: str, stored: _Stored, known: _Known, stored_on_left: bool
    ) -> _Tri:
        """Where a comparison of a stored attribute with a known value holds.

        _restated() has the built-in operators' rules once more, for stored
        values. If the two ever disagree on a sample, there is no filter at all.
        """

        column = stored.column
        samples = [
            (target, self._state(operator, value, known, stored_on_left))
            for value, target in _samples(operator, column, known.value)
        ]
        states = [state for _, state in samples]
        null_state = states.pop(0) if column.nullable else ConditionState.INDETERMINATE
        result = self._restated(operator, stored, known, stored_on_left, null_state, states[0])
        for target, state in samples:
            matches = state is ConditionState.MATCH
            misses = state is ConditionState.NO_MATCH
            if (
                _is_met(result.match, target) is not matches
                or _is_met(result.no_match, target) is not misses
                or _is_met(result.determinate, target) is not (matches or misses)
            ):
                raise _disagreement(f"the filter for operator {operator!r}")
        return result

    def _restated(
        self,
        operator: str,
        stored: _Stored,
        known: _Known,
        stored_on_left: bool,
        null_state: ConditionState,
        some_state: ConditionState,
    ) -> _Tri:
        column = stored.column
        null_matches = null_state is ConditionState.MATCH
        null_differs = null_state is ConditionState.NO_MATCH

        def test(row: _Rows, matches_null: bool) -> Predicate:
            return _test(stored.attribute, column, *row, matches_null)

        # Whether a built-in operator fails never depends on which non-null
        # scalar it is given, only on its type and on the other operand; nor on
        # which list, if _list_rows() lets that other operand pass.
        if some_state is ConditionState.INDETERMINATE:
            return _Tri(
                test(_NO_ROWS, null_matches),
                test(_NO_ROWS, null_differs),
                test(_NO_ROWS, null_matches or null_differs),
            )
        determinate = test(_ALL_ROWS, null_matches or null_differs)
        positive = _NEGATED.get(operator, operator)
        rows = (
            self._list_rows(positive, column, known, stored_on_left)
            if column.many
            else [self._rows(positive, column, known, stored_on_left)]
        )
        negated = operator in _NEGATED
        if negated:
            null_matches, null_differs = null_differs, null_matches
        # Where each of these tests holds, and where one of them does not.
        holds = _all(*(test(row, null_matches) for row in rows))
        fails = _any(*(test((_COMPLEMENT[name], value), null_differs) for name, value in rows))
        return _Tri(fails, holds, determinate) if negated else _Tri(holds, fails, determinate)

    def _list_rows(
        self, operator: str, column: ResourceField, known: _Known, stored_on_left: bool
    ) -> list[_Rows]:
        """The stored lists for which the comparison matches: those that pass each test."""

        if not stored_on_left:
            operator = _FLIPPED_LISTS.get(operator, operator)
        if operator in {"eq", "in"}:
            others = [known.value] if operator == "eq" else cast(Iterable[object], known.value)
            if any(isinstance(other, tuple | frozenset) for other in others):
                raise FilterNotSupported(
                    "it compares a stored list with a list as a whole. Use contains, "
                    "intersects, subset_of or superset_of."
                )
            return [_NO_ROWS]
        if operator == "contains":
            values = [known.value]
        else:
            values = list(cast(Collection[object], known.value))
            # The engine bounds what a comparison of two lists may cost, and
            # one of too many comparisons fails. Which stored list is one too
            # many no query can tell, so none may be.
            budget = _ComparisonBudget()
            if (
                _exact_key_set(values, budget) is None
                or budget.remaining < _COST_OF_A_STORED_LIST
            ):
                raise FilterNotSupported(
                    "it compares a stored list with values that the engine cannot compare "
                    "with every list."
                )
        if operator == "superset_of":
            required = {_equal_target(column.type, value) for value in values}
            if _NOTHING in required:
                return [_NO_ROWS]
            if len(required) > _MAX_REQUIRED_VALUES:
                raise FilterNotSupported(
                    f"it requires {len(required)} values in a stored list; "
                    f"the limit is {_MAX_REQUIRED_VALUES}."
                )
            return [("overlaps", (value,)) for value in _in_order(required)] or [_ALL_ROWS]
        targets = _targets(column.type, values, self.max_in_values)
        if operator == "subset_of":
            return [("within", targets)]
        return [("overlaps", targets) if targets else _NO_ROWS]

    def _rows(
        self, operator: str, column: ResourceField, known: _Known, stored_on_left: bool
    ) -> _Rows:
        """The non-null column values for which the comparison matches."""

        if operator == "eq":
            target = _equal_target(column.type, known.value)
            return _NO_ROWS if target is _NOTHING else ("eq", target)
        if (operator == "in" and stored_on_left) or (operator == "contains" and not stored_on_left):
            return _listed_rows(
                column.type, cast(Collection[object], known.value), self.max_in_values
            )
        if operator in _FLIPPED and column.type is FieldType.INTEGER:
            direction = operator if stored_on_left else _FLIPPED[operator]
            return _order_rows(direction, cast("int | float", known.value))
        # Every other built-in needs a collection where the stored scalar is,
        # or numbers where it is text, and fails for every row; _stored_comparison
        # has already seen that.
        raise FilterNotSupported(  # pragma: no cover - unreachable for built-ins
            f"the operator {operator!r} cannot be applied to a stored attribute."
        )


def _disagreement(what: str) -> FilterNotSupported:
    return FilterNotSupported(
        f"{what} disagreed with the operator itself on a sample value. This is a defect in "
        "AccessGate: please report it."
    )


def _missing() -> _Known:
    return _Known(MISSING, False)


# Stands for the text that a resource holds where a policy asks for that text.
_WANTED: Final = object()
# For a test that is about no column.
_NO_COLUMN: Final = ResourceField("none", FieldType.BOOLEAN)


def _either_way(attribute: str | None, column: ResourceField) -> Predicate:
    """A test of its own that some resources pass, and others do not."""

    return FieldTest(attribute, column, "eq", object(), False)


class _Hopeful(_Evaluator):
    """What the conditions come to if a resource can hold whatever they ask for."""

    def _stored_comparison(
        self, operator: str, stored: _Stored, known: _Known, stored_on_left: bool
    ) -> _Tri:
        if super()._stored_comparison(operator, stored, known, stored_on_left) == _INDETERMINATE:
            # What it is compared with is no value for this operator at all.
            return _INDETERMINATE
        test = _either_way(stored.attribute, stored.column)
        return _Tri(test, _negate(test), ALWAYS)


class _BeforeAWrite(_Evaluator):
    """What the conditions come to for a write of which nothing is known yet: not what
    it will change, nor whether there is anything that it changes."""

    def _comparison(self, comparison: Comparison) -> _Tri:
        if any(map(self._is_open, (comparison.left, comparison.right))):
            # Any of the three outcomes: tests that have nothing to do with each other.
            return _Tri(*(_either_way(None, _NO_COLUMN) for _ in range(3)))
        return super()._comparison(comparison)

    def _is_open(self, operand: Operand | None) -> bool:
        if type(operand) is not AttributeRef or operand.source is not AttributeSource.ACTION:
            return False
        first, *further = operand.path.split(".")
        return first == "attributes" and (not further or further[0] in {_CHANGED, _PREVIOUS})


class _BeforeAnyWrite(_BeforeAWrite):
    """The same if nothing is known of the resource, either."""

    def _is_open(self, operand: Operand | None) -> bool:
        return super()._is_open(operand) or (
            type(operand) is AttributeRef and operand.source is AttributeSource.RESOURCE
        )


# -- policies -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _PolicyPart:
    """Where one policy allows, and where it does not deny."""

    allows: Predicate
    permits: Predicate
    # Whether it would say the same of any other resource.
    final: bool = False
    # What it said, if it denied them all without looking at one.
    denial: Decision | None = None


def _denies(denial: Decision) -> _PolicyPart:
    return _PolicyPart(NEVER, NEVER, final=True, denial=denial)


_ABSTAINS: Final = _PolicyPart(NEVER, ALWAYS, final=True)
_ALLOWS: Final = _PolicyPart(ALWAYS, ALWAYS, final=True)
# It failed, and ErrorMode.IGNORE makes that an abstention that is reported.
_IGNORED: Final = _PolicyPart(NEVER, ALWAYS, final=True)
# Nothing can be said of it without a resource.
_UNKNOWN: Final = _PolicyPart(_either_way(None, _NO_COLUMN), _either_way(None, _NO_COLUMN), True)
_RESOURCE_INDEPENDENT: Final = (
    RolePolicy,
    RoleActionsPolicy,
    AuthenticatedPolicy,
    SessionAssurancePolicy,
)


def _attribute_policy(
    policy: AttributePolicy,
    schema: ResourceSchema,
    probe: AuthorizationRequest,
    max_in: int,
    evaluator: type[_Evaluator],
) -> _PolicyPart:
    if policy.actions is not None and probe.action not in policy.actions:
        return _ABSTAINS
    outcome = evaluator(schema, probe, policy.operators, max_in).condition(policy.condition)
    no_match_denies = policy.on_no_match is MissEffect.DENY
    indeterminate_denies = policy.on_indeterminate is MissEffect.DENY
    # Each resource has one of three outcomes; what is left are those that do
    # not deny, in the form that takes the fewest tests.
    if policy.match_effect is Effect.DENY:
        if no_match_denies:
            permits = NEVER if indeterminate_denies else _negate(outcome.determinate)
        else:
            permits = outcome.no_match if indeterminate_denies else _negate(outcome.match)
        return _PolicyPart(NEVER, permits)
    if no_match_denies:
        permits = outcome.match if indeterminate_denies else _negate(outcome.no_match)
    else:
        permits = outcome.determinate if indeterminate_denies else ALWAYS
    return _PolicyPart(outcome.match, permits)


def _text_equals(
    schema: ResourceSchema, attribute: str, value: object, policy: str
) -> Predicate:
    column = schema.attributes.get(attribute)
    if column is None:
        if attribute in schema.absent:
            return NEVER
        raise FilterNotSupported(
            f"it reads resource.attributes.{attribute}, which the schema does not declare.",
            policy=policy,
        )
    if column.many or column.type not in _TEXT_TYPES:
        # The policy requires a string attribute; this one never is.
        return NEVER
    if value is _WANTED:
        return _either_way(attribute, column)
    target = _equal_target(column.type, value)
    return NEVER if target is _NOTHING else _test(attribute, column, "eq", target, False)


def _owner_policy(
    policy: OwnerPolicy, schema: ResourceSchema, subject: Subject, hopeful: bool
) -> _PolicyPart:
    owned: Predicate = NEVER
    if subject.authenticated and subject.identifier:
        value = _WANTED if hopeful else subject.identifier
        owned = _text_equals(schema, policy.owner_attribute, value, policy.name)
    elif policy.owner_attribute not in schema.attributes and (
        policy.owner_attribute not in schema.absent
    ):
        _text_equals(schema, policy.owner_attribute, "", policy.name)
    return _PolicyPart(owned, ALWAYS if policy.on_miss is MissEffect.ABSTAIN else owned)


def _tenant_policy(
    policy: TenantBoundaryPolicy, schema: ResourceSchema, subject: Subject, hopeful: bool
) -> _PolicyPart:
    tenant = subject.attributes.get(policy.subject_attribute)
    if not isinstance(tenant, str) or not tenant:
        _text_equals(schema, policy.resource_attribute, "", policy.name)
        return _PolicyPart(NEVER, NEVER)
    value = _WANTED if hopeful else tenant
    same = _text_equals(schema, policy.resource_attribute, value, policy.name)
    return _PolicyPart(NEVER, same)


# What an action that writes has only when it is decided.
_KNOWN_LATER: Final = frozenset(f"action.attributes.{name}" for name in (_CHANGED, _PREVIOUS))


def _conforming(
    attribute: str, column: ResourceField, declared: _Declared, max_in: int
) -> Predicate:
    """Where the stored value is one that the request schema declares."""

    def conforms(value: object) -> bool:
        check = _Check(False)
        declared.check(value, attribute, check)
        return not check.found

    _, (sample, _) = _STRANGERS[column.type]
    if column.many:
        items = declared.items
        if not conforms(()):
            rows = _NO_ROWS
        elif items is not None and items.values is not None:
            rows = ("within", _targets(column.type, items.values, max_in))
        else:
            rows = _ALL_ROWS if conforms((sample,)) else ("within", ())
    elif declared.values is not None:
        rows = _listed_rows(column.type, declared.values, max_in)
    else:
        # Without a list of values only the type counts, and a column has one.
        rows = _ALL_ROWS if conforms(sample) else _NO_ROWS
    return _test(attribute, column, *rows, matches_null=conforms(None))


def _request_schema_policy(
    policy: RequestSchemaPolicy,
    schema: ResourceSchema,
    probe: AuthorizationRequest,
    max_in: int,
    before_a_write: bool,
) -> _PolicyPart:
    """Where the request conforms to the request schema."""

    if before_a_write and not policy.enforce:
        # It only logs, and does so when the write is decided.
        return _ABSTAINS
    kinds = policy.schema._kinds
    described = _NOT_DESCRIBED if kinds is None else kinds.get(schema.kind, _NOT_DESCRIBED)
    unknown = described.declared.keys() - schema.attributes.keys() - schema.absent
    if unknown and policy.enforce:
        raise FilterNotSupported(
            f"it checks resource.attributes.{min(unknown)}, which the schema does not declare. "
            "Declare its column, or name it in absent if resources of this kind never carry it."
        )
    parts: list[Predicate] = []
    # Attributes that conform in no resource, each with a value it can have.
    wrong: dict[str, object] = {}
    for name, column in schema.attributes.items():
        declared = described.declared.get(name)
        if declared is None:
            part: Predicate = ALWAYS if described.open else NEVER
        else:
            part = _conforming(name, column, declared, max_in)
        if part == NEVER:
            wrong[name] = _sample_value(column)
        parts.append(part)

    def violations(suggest: bool) -> list[SchemaViolation]:
        """What is wrong whichever resource it is."""

        check = _Check(suggest)
        policy.schema._check_beside_resource(probe, check)
        described.check(wrong, "resource.attributes", check, required=False)
        for name, declared in described.declared.items():
            if name in schema.absent and not declared.optional:
                check.missing(f"resource.attributes.{name}")
        if before_a_write:
            # What is not known yet is not missing.
            return [each for each in check.found if each.path not in _KNOWN_LATER]
        return check.found

    found = violations(False)
    if found:
        # Nothing else tells why a list is empty.
        policy._log(probe.action, found, lambda: violations(True))
    if not policy.enforce:
        return _ABSTAINS
    return _denies(policy._denial(found)) if found else _PolicyPart(NEVER, _all(*parts))


def _constant_policy(
    engine: AuthorizationEngine, policy: Policy, probe: AuthorizationRequest
) -> _PolicyPart:
    """A policy that does not read the resource decides once for every row."""

    try:
        decision = policy.evaluate(probe)
        if decision is not None and not isinstance(decision, Decision):
            raise TypeError("A policy returned an invalid decision value.")
    except Exception as error:
        if engine._policy_error_mode is ErrorMode.RAISE:
            raise
        if engine._policy_error_mode is ErrorMode.IGNORE:
            return _IGNORED
        decision = _failed(policy, error)
    if decision is None:
        return _ABSTAINS
    return _ALLOWS if decision.effect is Effect.ALLOW else _denies(decision)


@dataclass(frozen=True, slots=True)
class ResourceFilter:
    """Which resources of one kind a subject may perform one action on.

    ``predicate`` is the condition on stored values; a framework adapter turns
    it into a query. ``is_always`` and ``is_never`` tell the two cases that
    need no query condition, or no query at all.
    """

    schema: ResourceSchema
    action: str
    predicate: Predicate

    def __bool__(self) -> NoReturn:
        raise TypeError(
            "A ResourceFilter is no yes or no; apply it to a query, or test rows.is_never, "
            "rows.is_always or rows.matches(resource)."
        )

    @property
    def is_always(self) -> bool:
        return self.predicate == ALWAYS

    @property
    def is_never(self) -> bool:
        return self.predicate == NEVER

    def matches(self, resource: Resource) -> bool:
        """Whether the filter matches ``resource``, evaluated in Python.

        For tests, and for checking rows again when the database compares less
        strictly than Python does, by a collation that the adapters for Django
        and SQLAlchemy do not know of. Raises
        ``ValueError`` for a resource that does not fit the schema, whether or
        not this filter reads the part that does not fit: a resource built
        differently from the schema is one ``decide()`` and the database see
        differently.
        """

        if not isinstance(resource, Resource):
            raise TypeError("matches requires a Resource.")
        if resource.kind != self.schema.kind:
            raise ValueError(f"The filter is for {self.schema.kind!r} resources.")
        for name, column in self.schema.attributes.items():
            if name not in resource.attributes:
                raise ValueError(
                    f"The resource does not carry the attribute {name!r} its schema declares."
                )
            _stored_value(column, resource.attributes[name], f"resource.attributes.{name}")
        for name in self.schema.absent:
            if name in resource.attributes:
                raise ValueError(
                    f"The resource carries the attribute {name!r}, which its schema "
                    "declares absent."
                )
        if self.schema.identifier is not None:
            _stored_value(self.schema.identifier, resource.identifier, "resource.id")

        def stored(test: FieldTest) -> object:
            if test.attribute is None:
                return _stored_value(test.field, resource.identifier, "resource.id")
            return _stored_value(
                test.field,
                resource.attributes[test.attribute],
                f"resource.attributes.{test.attribute}",
            )

        return _holds(self.predicate, stored)

    def describe(self) -> str:
        """The filter's shape without its values, safe to log."""

        return _describe(self.predicate)


def _describe(predicate: Predicate) -> str:
    if isinstance(predicate, Constant):
        return "always" if predicate.value else "never"
    if isinstance(predicate, FieldTest):
        name = "id" if predicate.attribute is None else predicate.attribute
        if predicate.operator == "none":
            return f"{name} is null"
        if predicate.operator == "any":
            return f"{name} is not null"
        size = (
            f"[{len(cast(tuple[object, ...], predicate.value))}]"
            if predicate.operator in _WITH_VALUES
            else ""
        )
        text = f"{name} {predicate.operator} ?{size}"
        return f"({text} or {name} is null)" if predicate.matches_null else text
    joiner = " and " if isinstance(predicate, AllTests) else " or "
    return "(" + joiner.join(_describe(part) for part in predicate.parts) + ")"


def resource_filter(
    engine: AuthorizationEngine,
    subject: Subject,
    action: str,
    schema: ResourceSchema,
    *,
    context: Mapping[str, object] | None = None,
    action_attributes: Mapping[str, object] | None = None,
    resource_independent: Collection[str] = (),
    max_in_values: int = MAX_IN_VALUES,
) -> ResourceFilter:
    """Return the filter that matches the resources ``subject`` may ``action``.

    For every resource that fits ``schema``, the filter matches exactly when
    ``engine.decide()`` would allow the same subject, action and context on
    it. Building the filter is not a decision: nothing is sent to the audit
    sink.

    Supported: the default deny-overrides strategy; ``AttributePolicy`` with
    built-in operators; ``RolePolicy``, ``RoleActionsPolicy``,
    ``AuthenticatedPolicy``, ``SessionAssurancePolicy``, ``OwnerPolicy``,
    ``TenantBoundaryPolicy`` and ``RequestSchemaPolicy``.
    Any other policy raises :class:`FilterNotSupported`, unless its name is in
    ``resource_independent``: your statement that the policy never reads the
    resource, so one evaluation speaks for every row. If that statement is
    wrong, the filter is wrong.
    """

    rows, _, _ = _build(
        engine,
        subject,
        action,
        schema,
        context,
        action_attributes,
        resource_independent,
        max_in_values,
    )
    return rows


def enforce_filter(
    engine: AuthorizationEngine,
    subject: Subject,
    action: str,
    schema: ResourceSchema,
    *,
    context: Mapping[str, object] | None = None,
    action_attributes: Mapping[str, object] | None = None,
    resource_independent: Collection[str] = (),
    max_in_values: int = MAX_IN_VALUES,
) -> ResourceFilter:
    """Decide whether the subject gets a list at all, and return its filter.

    The filter is that of :func:`resource_filter`. What this adds is the
    decision that belongs to an attempt to list: it is audited, and a subject
    who is refused the list gets no empty one instead, but an
    :class:`~access_gate.AuthorizationDenied`. That is a subject who may see
    nothing, and not for what the resources hold:

    - a policy denies the subject whatever the resource is: the session is not
      verified, a role is missing, the subject belongs to no tenant. The denial
      is that policy's own, with its reason and its metadata;
    - or no policy allows the action on any resource;
    - or nobody is signed in.

    Someone who may see resources and has none yet, such as a member of a
    group that shares nothing, gets the filter, and with it an empty list.

    The audited request has a resource with the schema's kind and nothing
    else. When the subject gets the list, the decision is an allow of the
    policy ``access_gate.filter``, and its metadata say under ``rows`` whether
    the filter lets through ``"all"``, ``"some"`` or ``"none"`` of the
    resources. It cannot say that the filter was applied: that is up to the
    caller.
    """

    rows, probe, parts = _build(
        engine,
        subject,
        action,
        schema,
        context,
        action_attributes,
        resource_independent,
        max_in_values,
    )
    decision = None
    if rows.is_never:
        hopeful = (
            (policy, part)
            if part.final
            else (policy, _policy(policy, schema, probe, max_in_values, _Hopeful))
            for policy, part in parts
        )
        decision = _refusal(engine, probe, schema, hopeful)
        if decision is None and not subject.authenticated:
            decision = engine._strategy.combine(probe, ())
    if decision is None:
        extent = "all" if rows.is_always else "none" if rows.is_never else "some"
        decision = Decision.allow(
            "The policies decide which resources are listed.",
            policy=_FILTER_POLICY,
            metadata={"rows": extent},
        )
    ignored = [_as_text(policy.name) for policy, part in parts if part is _IGNORED]
    decision = engine._record(probe, engine._annotate(decision, ignored_policy_errors=ignored))
    if not decision.allowed:
        raise AuthorizationDenied(decision)
    return rows


def _request(
    subject: Subject,
    action: str,
    schema: ResourceSchema,
    context: Mapping[str, object] | None,
    action_attributes: Mapping[str, object] | None,
) -> AuthorizationRequest:
    """The question a filter answers: of the resource only the kind is known."""

    if not isinstance(schema, ResourceSchema):
        raise TypeError("schema must be a ResourceSchema.")
    return AuthorizationRequest(
        subject=subject,
        action=action,
        resource=Resource(kind=schema.kind),
        context=context or {},
        action_attributes=action_attributes or {},
    )


def _check_options(resource_independent: Collection[str], max_in_values: int) -> None:
    if (
        isinstance(max_in_values, bool)
        or not isinstance(max_in_values, int)
        or not 1 <= max_in_values <= 10_000
    ):
        raise ValueError("max_in_values must be an integer from 1 to 10000.")
    if isinstance(resource_independent, str):
        raise TypeError("resource_independent must be a collection of policy names.")


@dataclass(frozen=True, slots=True)
class _Listing:
    """A list that a framework adapter asks the engine about, for whoever asks for it."""

    action: str
    schema: ResourceSchema
    resource_independent: Collection[str] = ()
    max_in_values: int = MAX_IN_VALUES

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or not self.action:
            raise TypeError("A filter needs a non-empty action string.")
        if not isinstance(self.schema, ResourceSchema):
            raise TypeError("schema must be a ResourceSchema.")
        _check_options(self.resource_independent, self.max_in_values)

    def resource(self) -> Resource:
        return Resource(self.schema.kind)

    def nothing(self) -> ResourceFilter:
        return ResourceFilter(self.schema, self.action, NEVER)

    def rows(
        self, engine: AuthorizationEngine, request: AuthorizationRequest
    ) -> ResourceFilter:
        return engine.resource_filter(
            request.subject,
            self.action,
            self.schema,
            context=request.context,
            action_attributes=request.action_attributes,
            resource_independent=self.resource_independent,
            max_in_values=self.max_in_values,
        )

    def enforced(
        self, engine: AuthorizationEngine, request: AuthorizationRequest
    ) -> ResourceFilter | Decision:
        """The filter, or the audited denial."""

        try:
            return engine.enforce_filter(
                request.subject,
                self.action,
                self.schema,
                context=request.context,
                action_attributes=request.action_attributes,
                resource_independent=self.resource_independent,
                max_in_values=self.max_in_values,
            )
        except AuthorizationDenied as refused:
            return refused.decision


def _build(
    engine: AuthorizationEngine,
    subject: Subject,
    action: str,
    schema: ResourceSchema,
    context: Mapping[str, object] | None,
    action_attributes: Mapping[str, object] | None,
    resource_independent: Collection[str],
    max_in_values: int,
) -> tuple[ResourceFilter, AuthorizationRequest, list[tuple[Policy, _PolicyPart]]]:
    """The filter, the request it answers and what each policy has to do with it."""

    if not isinstance(engine, AuthorizationEngine):
        raise TypeError("A filter requires an AuthorizationEngine.")
    probe = _request(subject, action, schema, context, action_attributes)
    _check_options(resource_independent, max_in_values)
    independent = frozenset(resource_independent)
    unknown = independent - {_plain_text(policy.name) for policy in engine.policies}
    if unknown:
        raise ValueError(f"resource_independent names no policy of this engine: {sorted(unknown)}")
    if type(engine._strategy) is not DenyOverrides:
        raise FilterNotSupported("only the default deny-overrides strategy can be filtered.")
    parts: list[tuple[Policy, _PolicyPart]] = []
    for policy in engine._policies_for_action(action):
        name = _plain_text(policy.name)
        try:
            if name in independent or type(policy) in _RESOURCE_INDEPENDENT:
                part = _constant_policy(engine, policy, probe)
            else:
                part = _policy(policy, schema, probe, max_in_values)
        except FilterNotSupported as error:
            if error.policy is not None:
                raise
            raise FilterNotSupported(str(error), policy=name) from None
        parts.append((policy, part))
    # Deny-overrides: no policy denies, and at least one allows.
    permits = [part.permits for _, part in parts]
    predicate = _all(*permits, _any(*(part.allows for _, part in parts)))
    return ResourceFilter(schema, action, predicate), probe, parts


def _policy(
    policy: Policy,
    schema: ResourceSchema,
    probe: AuthorizationRequest,
    max_in_values: int,
    evaluator: type[_Evaluator] = _Evaluator,
) -> _PolicyPart:
    kind, hopeful = type(policy), issubclass(evaluator, _Hopeful)
    if kind is AttributePolicy:
        return _attribute_policy(
            cast(AttributePolicy, policy), schema, probe, max_in_values, evaluator
        )
    if kind is RequestSchemaPolicy:
        before_a_write = issubclass(evaluator, _BeforeAWrite)
        return _request_schema_policy(
            cast(RequestSchemaPolicy, policy), schema, probe, max_in_values, before_a_write
        )
    if kind is OwnerPolicy:
        owner = cast(OwnerPolicy, policy)
        asked = owner.actions is None or probe.action in owner.actions
        return _owner_policy(owner, schema, probe.subject, hopeful) if asked else _ABSTAINS
    if kind is TenantBoundaryPolicy:
        tenant = cast(TenantBoundaryPolicy, policy)
        asked = tenant.actions is None or probe.action in tenant.actions
        return _tenant_policy(tenant, schema, probe.subject, hopeful) if asked else _ABSTAINS
    raise FilterNotSupported(
        f"a {kind.__name__} cannot be turned into a filter. If it never reads "
        "the resource, name it in resource_independent."
    )


def _refusal(
    engine: AuthorizationEngine,
    probe: AuthorizationRequest,
    schema: ResourceSchema,
    parts: Iterable[tuple[Policy, _PolicyPart]],
) -> Decision | None:
    """Why a subject may do nothing, or ``None`` if that is for what the resources hold.

    ``parts`` says of each policy what it can come to. If it denies whatever a
    resource holds, it has something against the subject; and if no policy
    allows any, none allows the action.
    """

    allowed = False
    for policy, part in parts:
        if part.permits == NEVER:
            # Asked about a resource that lacks nothing, a policy tells what
            # the subject lacks.
            denial = part.denial
            if denial is None:
                denial = policy.evaluate(replace(probe, resource=_sample_resource(schema)))
            return denial
        allowed = allowed or part.allows != NEVER
    return None if allowed else engine._strategy.combine(probe, ())


def _refused_anyway(
    engine: AuthorizationEngine,
    asked: AuthorizationRequest,
    schema: ResourceSchema,
    *,
    is_described: bool = True,
) -> tuple[AuthorizationRequest, Decision] | None:
    """The denial that a write gets whatever it stores, and the request that is about.

    ``None`` if it may be allowed. That is a first answer, before anything has
    happened: what the write stores is still to be decided. ``is_described``
    says whether ``schema`` is what the resources come from. An application
    that makes them itself can have others.
    """

    if type(engine._strategy) is not DenyOverrides:
        return None
    probe = replace(asked, resource=Resource(schema.kind))
    known = schema if is_described else ResourceSchema(schema.kind, {})
    evaluator = _BeforeAWrite if is_described else _BeforeAnyWrite
    parts: list[tuple[Policy, _PolicyPart]] = []
    for policy in engine._policies_for_action(asked.action):
        try:
            if type(policy) in _RESOURCE_INDEPENDENT:
                part = _constant_policy(engine, policy, probe)
            elif type(policy) is RequestSchemaPolicy and not is_described:
                part = _UNKNOWN
            else:
                part = _policy(policy, known, probe, MAX_IN_VALUES, evaluator)
        except FilterNotSupported:
            # Such as one that reads an attribute that the schema does not know.
            part = _UNKNOWN
        parts.append((policy, part))
    decision = _refusal(engine, probe, known, parts)
    if decision is None or decision.allowed:
        return None
    ignored = [_as_text(policy.name) for policy, part in parts if part is _IGNORED]
    return probe, engine._annotate(decision, ignored_policy_errors=ignored)

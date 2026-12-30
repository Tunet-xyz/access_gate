"""Say what a request can hold, so that a mistake in a policy or a request is found.

A policy names attributes, roles, actions and values as text, and a mistake in
one is not an error. ``legl_hold exists`` is never true. ``level eq "5"`` is
false for every number. A deny rule with either never denies, and nothing says
so. A :class:`RequestSchema` declares what the application puts into its
requests: which roles, resource kinds and actions there are, and the name, the
type and, if they are known, the values of each attribute. With it,

* ``lint_policies(policies, schema=...)`` reports the names, values and types
  in a policy set that no request has;
* :class:`RequestSchemaPolicy` denies, or logs, a request that is not what the
  policies were checked against;
* ``access_gate.proofs.prove(..., schema=...)`` leaves out requests there
  cannot be.

A schema has as much as you want to say. What it leaves out is not checked.
"""

from __future__ import annotations

import json
import logging
import math
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
from difflib import get_close_matches
from types import MappingProxyType
from typing import Final, cast
from uuid import UUID

from .abac import (
    MAX_POLICY_DOCUMENT_CHARS,
    AttributeSource,
    _exact_key,
    _reject_duplicate_json_object,
    _reject_json_constant,
)
from .policies import SESSION_ASSURANCE_CONTEXT_KEY
from .types import AuthorizationRequest, Decision, _as_text, _plain_text
from .writes import _CHANGED, _PREVIOUS

__all__ = [
    "MAX_VIOLATIONS",
    "REQUEST_SCHEMA_VERSION",
    "RequestSchema",
    "RequestSchemaError",
    "RequestSchemaPolicy",
    "SchemaViolation",
]

REQUEST_SCHEMA_VERSION: Final = "access_gate.request_schema.v1"

#: The most names and values one schema declares, and how deep objects and
#: lists nest in it.
MAX_SCHEMA_ENTRIES: Final = 20_000
MAX_SCHEMA_DEPTH: Final = 16
#: The most violations reported for one request.
MAX_VIOLATIONS: Final = 20
_MAX_NAME: Final = 256
_MAX_SHOWN: Final = 100
_MAX_DESCRIPTION: Final = 2_000
_MAX_LOGGED: Final = 1_000

_STRING: Final = "string"
_INTEGER: Final = "integer"
_NUMBER: Final = "number"
_BOOLEAN: Final = "boolean"
_NULL: Final = "null"
_ARRAY: Final = "array"
_OBJECT: Final = "object"
_ANY: Final = "any"

#: Every type, how a message names it, and a value of it.
_TYPES: Final[Mapping[str, tuple[str, object]]] = MappingProxyType(
    {
        _STRING: ("text", "text"),
        _INTEGER: ("an integer", 0),
        _NUMBER: ("a number", 0),
        _BOOLEAN: ("a boolean", False),
        _NULL: ("null", None),
        _ARRAY: ("a list", ()),
        _OBJECT: ("an object", MappingProxyType({})),
        "uuid": ("a UUID object", UUID(int=0)),
        "decimal": ("a Decimal object", Decimal(0)),
        "date": ("a date object", date(2000, 1, 1)),
        "datetime": ("a datetime object", datetime(2000, 1, 1, tzinfo=timezone.utc)),
    }
)
_SCALARS: Final = frozenset({_STRING, _INTEGER, _NUMBER, _BOOLEAN, _NULL})
# Python objects that an application can pass and no policy file can hold. A
# policy can compare one only with another of its type, and can order none of
# them. A datetime is a date as well, so it comes first.
_PYTHON_TYPES: Final[tuple[tuple[type, str], ...]] = (
    (UUID, "uuid"),
    (Decimal, "decimal"),
    (datetime, "datetime"),
    (date, "date"),
)

# The types that say all there is to say about a value, for a quick answer.
_EXACT_TYPES: Final[Mapping[type, str]] = {
    str: _STRING,
    type(None): _NULL,
    bool: _BOOLEAN,
    int: _INTEGER,
    tuple: _ARRAY,
    frozenset: _ARRAY,
}

_logger = logging.getLogger("access_gate.request_schema")


class RequestSchemaError(ValueError):
    """A request schema document is not valid."""


def _shown(name: object) -> str:
    """A name in a message: quoted, in one line, and not too long."""

    text = _as_text(name)
    return repr(text if len(text) <= _MAX_SHOWN else text[: _MAX_SHOWN - 3] + "...")


def _segment(name: object) -> str:
    """A name in a path. A request can have any text in one, so a strange one is quoted."""

    text = _as_text(name)
    plain = text.isprintable() and " " not in text and 0 < len(text) <= _MAX_SHOWN
    return text if plain else _shown(text)


def _suggestion(name: str, known: Iterable[str]) -> str | None:
    """The known name that ``name`` most likely stands for."""

    names = sorted(known)
    lowered = {item.casefold(): item for item in names}
    if name.casefold() in lowered:
        return lowered[name.casefold()]
    found = get_close_matches(name[:_MAX_NAME], names, n=1, cutoff=0.6)
    return found[0] if found else None


def _did_you_mean(close: str | None) -> str:
    return "" if close is None else f" Did you mean {close!r}?"


def _type_of(value: object) -> str | None:
    """The type a value in a request has for the policies.

    ``None`` for a value of any other type, and for NaN.
    """

    if isinstance(value, str):
        return _STRING
    if value is None:
        return _NULL
    if isinstance(value, bool):
        return _BOOLEAN
    if isinstance(value, int):
        return _INTEGER
    if isinstance(value, float):
        return None if math.isnan(value) else _NUMBER
    if isinstance(value, Mapping):
        return _OBJECT
    if isinstance(value, tuple | list | frozenset | set):
        return _ARRAY
    if isinstance(value, Decimal) and value.is_nan():
        return None
    for python_type, name in _PYTHON_TYPES:
        if isinstance(value, python_type):
            return name
    return None


def _is_one_of(value: object, types: frozenset[str]) -> bool:
    kind = _EXACT_TYPES.get(type(value)) or _type_of(value)
    if kind in types:
        return True
    # Policies compare numbers by value: 5 and 5.0 are the same to them.
    if kind == _INTEGER:
        return _NUMBER in types
    return kind == _NUMBER and _INTEGER in types and cast(float, value).is_integer()


def _in_words(types: Iterable[str]) -> str:
    named = frozenset(types)
    return " or ".join(words for name, (words, _) in _TYPES.items() if name in named)


def _mistyped(path: str, value: object, types: frozenset[str]) -> str:
    kind = _type_of(value)
    if kind is not None:
        actual = _TYPES[kind][0]
    elif isinstance(value, float | Decimal):
        actual = "NaN"
    else:
        actual = f"a value of the type {type(value).__name__}"
    return f"{path} is {actual}, not {_in_words(types)}."


@dataclass(frozen=True, slots=True)
class SchemaViolation:
    """One way in which a request is not what its schema says.

    ``path`` names the part of the request. ``problem`` is ``"missing"``,
    ``"unknown"`` (not declared), ``"type"`` or ``"value"`` (not one of those
    listed). ``message`` says it in a sentence, which has names and types in
    it and never the value of an attribute.
    """

    path: str
    problem: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "problem": self.problem, "message": self.message}


class _Check:
    """Collects what is wrong with one request."""

    def __init__(self, suggest: bool) -> None:
        self.found: list[SchemaViolation] = []
        self.suggest = suggest

    @property
    def full(self) -> bool:
        return len(self.found) >= MAX_VIOLATIONS

    def add(self, path: str, problem: str, message: str) -> None:
        if not self.full:
            self.found.append(SchemaViolation(path, problem, message))

    def missing(self, path: str) -> None:
        self.add(path, "missing", f"{path} is missing.")

    def undeclared(self, path: str, what: str, name: str, known: Iterable[str]) -> None:
        close = _suggestion(name, known) if self.suggest else None
        self.add(
            path, "unknown", f"The schema declares no {what} {_shown(name)}.{_did_you_mean(close)}"
        )


@dataclass(frozen=True, slots=True)
class _Declared:
    """What one attribute can hold. Without ``types`` that is anything."""

    types: frozenset[str] | None = None
    optional: bool = False
    values: tuple[object, ...] | None = None
    keys: frozenset[object] | None = None
    items: _Declared | None = None
    attributes: _Attributes | None = None
    #: A set, which never equals a list: only ``subject.roles``.
    unordered: bool = False

    def check(self, value: object, path: str, check: _Check) -> None:
        if self.types is None:
            return
        if not _is_one_of(value, self.types):
            check.add(path, "type", _mistyped(path, value, self.types))
        elif self.keys is not None:
            if _exact_key(value) not in self.keys:
                check.add(path, "value", f"{path} is not one of the values the schema lists.")
        elif self.attributes is not None and isinstance(value, Mapping):
            self.attributes.check(cast("Mapping[str, object]", value), path, check)
        elif self.items is not None and isinstance(value, tuple | list | frozenset | set):
            before = len(check.found)
            for item in value:
                self.items.check(item, f"{path}[]", check)
                if len(check.found) > before:
                    break  # One wrong item says enough about a list.

    def refuses(self, value: object) -> str | None:
        """Why this attribute never equals ``value``: its "type", or the "value"."""

        if self.types is None:
            return None
        if not _is_one_of(value, self.types):
            return "type"
        if self.keys is not None:
            return None if _exact_key(value) in self.keys else "value"
        if isinstance(value, tuple | list | frozenset | set):
            if self.unordered and not isinstance(value, frozenset | set):
                return "type"
            if self.items is not None:
                reasons = {self.items.refuses(item) for item in value}
                return "type" if "type" in reasons else "value" if "value" in reasons else None
        return None

    def can_be_number(self) -> bool:
        return self.types is None or bool(self.types & {_INTEGER, _NUMBER})

    def can_equal(self, other: _Declared) -> bool:
        """Whether this attribute can have the value the other one has.

        Two nulls do not count: a policy that compares two attributes takes
        them for facts that are not known, and never for equal ones.
        """

        if self.types is None or other.types is None:
            return True
        for one, two in ((self, other), (other, self)):
            if one.values is not None:
                return any(value is not None and two.refuses(value) is None for value in one.values)
        if self.can_be_number() and other.can_be_number():
            return True
        return bool((self.types & other.types) - {_NULL})

    def members(self) -> tuple[_Declared, ...]:
        """What an item can be when a policy reads this attribute as a collection.

        Nothing if it is not one. The items of an object are its names.
        """

        if self.types is None:
            return (_ANYTHING,)
        found: list[_Declared] = []
        if _ARRAY in self.types:
            found.append(self.items or _ANYTHING)
        if _OBJECT in self.types:
            inner = self.attributes
            found.append(_named(None if inner is None or inner.open else inner.declared))
        return tuple(found)

    def sample(self, absent: _Absent) -> object:
        """A value to stand for any, which has nothing at the ``absent`` paths."""

        if self.types is None:
            return None
        if self.values is not None:
            return self.values[0]
        for name, (_, value) in _TYPES.items():
            if name in self.types and name != _OBJECT:
                return value
        found = {} if self.attributes is None else self.attributes.complete({}, absent)
        return _IMPOSSIBLE if found is None else found

    def with_nan(self) -> object:
        """A value that has a NaN somewhere in it, so that no policy can compare it."""

        if self.types is None:
            return math.nan
        if _ARRAY in self.types:
            item = math.nan if self.items is None else self.items.with_nan()
            if item is not _IMPOSSIBLE:
                return (item,)
        if _OBJECT in self.types:
            inner = self.attributes or _NOT_DESCRIBED
            for name, declared in (*inner.declared.items(), *(_FURTHER if inner.open else ())):
                value = declared.with_nan()
                if value is not _IMPOSSIBLE:
                    return inner.complete({name: value}, {}) or {}
        return _IMPOSSIBLE


_ABSENT: Final = object()
_ANYTHING: Final = _Declared()
_TEXT: Final = _Declared(frozenset({_STRING}))
_IMPOSSIBLE: Final = object()
#: One more attribute, for an object that can have any. No path leads to an
#: attribute with a dot in its name.
_FURTHER: Final = ((".", _ANYTHING),)

#: Paths that have nothing at them, as nested names: ``None`` is the end of one.
_Absent = Mapping[str, "Mapping[str, object] | None"]


def _named(names: Iterable[str] | None) -> _Declared:
    """Text, which is one of ``names`` unless that is ``None``."""

    if names is None:
        return _TEXT
    values = tuple(sorted(names))
    return _Declared(frozenset({_STRING}), values=values, keys=frozenset(map(_exact_key, values)))


@dataclass(frozen=True, slots=True)
class _Attributes:
    """Attributes by name. ``open``: there can be others."""

    declared: Mapping[str, _Declared]
    open: bool = False

    def check(
        self, given: Mapping[str, object], path: str, check: _Check, *, required: bool = True
    ) -> None:
        found = 0
        for name, declared in self.declared.items():
            value = given.get(name, _ABSENT)
            if value is not _ABSENT:
                found += 1
                declared.check(value, f"{path}.{name}", check)
            elif required and not declared.optional:
                check.missing(f"{path}.{name}")
        if self.open or found == len(given):
            return
        for name in given:
            if check.full:
                return
            if name not in self.declared:
                where = f"{path}.{_segment(name)}"
                close = _suggestion(_as_text(name), self.declared) if check.suggest else None
                check.add(
                    where,
                    "unknown",
                    f"The schema declares no {where}."
                    + ("" if close is None else f" Did you mean {path}.{close}?"),
                )

    def complete(
        self, given: Mapping[str, object], absent: _Absent, *, required: bool = True
    ) -> dict[str, object] | None:
        """``given`` and what is required beside it. None if that is at an ``absent`` path."""

        whole = dict(given)
        for name, declared in self.declared.items():
            below = cast("_Absent | None", absent.get(name, {}))
            if name in given:
                value, inner = given[name], declared.attributes
                if isinstance(value, dict) and inner is not None:
                    value = inner.complete(value, below or {})
                    if value is None:
                        return None
                    whole[name] = value
            elif required and not declared.optional:
                value = _IMPOSSIBLE if below is None else declared.sample(below)
                if value is _IMPOSSIBLE:
                    return None
                whole[name] = value
        return whole


#: Attributes that nothing is said about.
_NOT_DESCRIBED: Final = _Attributes(MappingProxyType({}), open=True)


@dataclass(frozen=True, slots=True)
class _Action:
    """What requests for one action carry. ``kinds`` is ``None`` if that is not said."""

    kinds: frozenset[str | None] | None
    attributes: _Attributes


# -- reading a document --------------------------------------------------------------------------


class _Reader:
    """Reads one document, and says where in it something is wrong."""

    def __init__(self) -> None:
        self.entries = 0

    def count(self, more: int, where: str) -> None:
        self.entries += more
        if self.entries > MAX_SCHEMA_ENTRIES:
            raise RequestSchemaError(
                f"{where}: a schema has at most {MAX_SCHEMA_ENTRIES} names and values."
            )

    def fields(self, value: object, where: str, allowed: tuple[str, ...]) -> Mapping[str, object]:
        """An object that has only the ``allowed`` fields."""

        if not isinstance(value, Mapping):
            raise RequestSchemaError(f"{where} must be an object.")
        for name in value:
            if name not in allowed:
                raise RequestSchemaError(
                    f"{where} has an unknown field {_shown(name)}."
                    + _did_you_mean(_suggestion(str(name), allowed))
                )
        description = value.get("description", "")
        if not isinstance(description, str) or len(description) > _MAX_DESCRIPTION:
            raise RequestSchemaError(
                f"{where}.description must be text of at most {_MAX_DESCRIPTION} characters."
            )
        return cast("Mapping[str, object]", value)

    def named(self, value: object, where: str) -> Mapping[str, object]:
        """An object whose fields are names of the application's own."""

        if not isinstance(value, Mapping):
            raise RequestSchemaError(f"{where} must be an object.")
        self.count(len(value), where)
        return {self.name(name, where): held for name, held in value.items()}

    def name(self, name: object, where: str) -> str:
        if not isinstance(name, str) or not name or len(name) > _MAX_NAME:
            raise RequestSchemaError(
                f"{where}: a name must be text of 1 to {_MAX_NAME} characters."
            )
        return _plain_text(name)

    def boolean(self, document: Mapping[str, object], name: str, where: str) -> bool:
        value = document.get(name, False)
        if not isinstance(value, bool):
            raise RequestSchemaError(f"{where}.{name} must be true or false.")
        return value

    def attributes(self, document: Mapping[str, object], where: str, depth: int = 1) -> _Attributes:
        opened = self.boolean(document, "open", where)
        if "attributes" not in document:
            if "open" in document and not opened:
                raise RequestSchemaError(f"{where}.open cannot be false without attributes.")
            return _NOT_DESCRIBED
        declared = {}
        for name, value in self.named(document["attributes"], f"{where}.attributes").items():
            if "." in name:
                raise RequestSchemaError(
                    f"{where}.attributes: {_shown(name)} has a dot in it, so no path in a policy "
                    "can name it. For an object, declare its attributes under it."
                )
            declared[name] = self.declared(value, f"{where}.attributes.{_segment(name)}", depth)
        return _Attributes(MappingProxyType(declared), opened)

    def declared(self, value: object, where: str, depth: int) -> _Declared:
        if depth > MAX_SCHEMA_DEPTH:
            raise RequestSchemaError(f"{where} is nested more than {MAX_SCHEMA_DEPTH} deep.")
        if isinstance(value, str):
            return _Declared(self._types(value, where))
        document = self.fields(
            value,
            where,
            ("type", "enum", "optional", "items", "attributes", "open", "description"),
        )
        optional = self.boolean(document, "optional", where)
        types = self._types(document["type"], f"{where}.type") if "type" in document else None
        if "enum" in document:
            if document.get("type") == _ANY or document.keys() & {"items", "attributes", "open"}:
                raise RequestSchemaError(f"{where}.enum goes with a type only.")
            values = self._values(document["enum"], types, where)
            return _Declared(
                frozenset(cast(str, _type_of(item)) for item in values),
                optional,
                values,
                frozenset(map(_exact_key, values)),
            )
        if "type" not in document:
            raise RequestSchemaError(f"{where} needs a type or an enum.")
        items = None
        if "items" in document:
            if types is None or _ARRAY not in types:
                raise RequestSchemaError(f"{where}.items needs the type 'array'.")
            items = self.declared(document["items"], f"{where}.items", depth + 1)
            if items.optional:
                raise RequestSchemaError(f"{where}.items cannot be optional.")
        attributes = None
        if document.keys() & {"attributes", "open"}:
            if types is None or _OBJECT not in types:
                raise RequestSchemaError(f"{where}.attributes and open need the type 'object'.")
            found = self.attributes(document, where, depth + 1)
            attributes = None if found is _NOT_DESCRIBED else found
        return _Declared(types, optional, items=items, attributes=attributes)

    def _types(self, value: object, where: str) -> frozenset[str] | None:
        if value == _ANY:
            return None
        names = [value] if isinstance(value, str) else value
        if not isinstance(names, list | tuple) or not names:
            raise RequestSchemaError(f"{where} must be a type or a list of types.")
        for name in names:
            if name == _ANY:
                raise RequestSchemaError(f"{where}: 'any' stands alone.")
            if not isinstance(name, str) or name not in _TYPES:
                raise RequestSchemaError(
                    f"{where}: {_shown(name)} is not a type. The types are "
                    f"{', '.join(_TYPES)} and any."
                )
        if len(set(names)) != len(names):
            raise RequestSchemaError(f"{where} has a type twice.")
        return frozenset(names)

    def _values(
        self, value: object, types: frozenset[str] | None, where: str
    ) -> tuple[object, ...]:
        if not isinstance(value, list | tuple) or not value:
            raise RequestSchemaError(f"{where}.enum must be a list of values.")
        self.count(len(value), f"{where}.enum")
        for item in value:
            if _type_of(item) not in _SCALARS or item in (math.inf, -math.inf):
                raise RequestSchemaError(
                    f"{where}.enum can have only text, numbers, booleans and null."
                )
            if types is not None and not _is_one_of(item, types):
                raise RequestSchemaError(
                    f"{where}.enum has a value that is not {_in_words(types)}."
                )
        for name in types or ():
            # Only the listed values count, so a type beside them that none of
            # them has (a null that was forgotten) says what is not so.
            if not any(_is_one_of(item, frozenset({name})) for item in value):
                raise RequestSchemaError(
                    f"{where}.enum has no value that is {_in_words([name])}: add it to the "
                    "enum, or take the type out."
                )
        if len(set(map(_exact_key, value))) != len(value):
            raise RequestSchemaError(f"{where}.enum has a value twice.")
        return tuple(_plain_text(item) if isinstance(item, str) else item for item in value)

    def action(self, value: object, where: str, kinds: Mapping[str, _Attributes] | None) -> _Action:
        document = self.fields(
            value, where, ("resource", "writes", "attributes", "open", "description")
        )
        found: frozenset[str | None] | None = None
        if "resource" in document:
            given = document["resource"]
            listed: list[str | None] = []
            for kind in given if isinstance(given, list | tuple) else (given,):
                if kind is None:
                    listed.append(None)
                    continue
                name = self.name(kind, f"{where}.resource")
                if kinds is not None and name not in kinds:
                    raise RequestSchemaError(
                        f"{where}.resource names {_shown(name)}, which is not one of the "
                        f"resources.{_did_you_mean(_suggestion(name, kinds))}"
                    )
                listed.append(name)
            if not listed:
                raise RequestSchemaError(
                    f"{where}.resource cannot be an empty list: for a request without a "
                    "resource it is null."
                )
            found = frozenset(listed)
        attributes = self.attributes(document, where)
        if self.boolean(document, "writes", where):
            if found == frozenset({None}):
                raise RequestSchemaError(
                    f"{where}.writes needs a resource: a write is decided on what it makes of one."
                )
            attributes = _of_a_write(attributes, found, kinds)
        return _Action(found, attributes)


def _of_a_write(
    attributes: _Attributes,
    names: frozenset[str | None] | None,
    kinds: Mapping[str, _Attributes] | None,
) -> _Attributes:
    """The ``attributes`` of an action, and the two that the decision on a write adds."""

    previous: _Attributes | None = None
    if kinds is not None:
        previous = _of_any_kind(
            [found for name, found in kinds.items() if names is None or name in names]
        )
    of_the_write = {
        _CHANGED: _Declared(frozenset({_ARRAY}), optional=True, items=_TEXT),
        _PREVIOUS: _Declared(frozenset({_OBJECT}), optional=True, attributes=previous),
    }
    return _Attributes(MappingProxyType({**of_the_write, **attributes.declared}), attributes.open)


def _of_any_kind(kinds: Sequence[_Attributes]) -> _Attributes | None:
    """The attributes of a resource of one of these ``kinds``: of several, only the names."""

    if not kinds or any(kind is _NOT_DESCRIBED for kind in kinds):
        return None
    if len(kinds) == 1:
        return kinds[0]
    names = {name for kind in kinds for name in kind.declared}
    declared = dict.fromkeys(sorted(names), _Declared(optional=True))
    return _Attributes(MappingProxyType(declared), any(kind.open for kind in kinds))


# -- the schema ----------------------------------------------------------------------------------

# What AccessGate's own adapters put into the context: the web frameworks'
# method, path and session evidence, and the MCP server's agent and scopes.
_ADAPTER_CONTEXT: Final[Mapping[str, _Declared]] = MappingProxyType(
    {
        "method": _Declared(frozenset({_STRING}), optional=True),
        "path": _Declared(frozenset({_STRING}), optional=True),
        SESSION_ASSURANCE_CONTEXT_KEY: _Declared(frozenset({_OBJECT}), optional=True),
        "agent": _Declared(frozenset({_STRING}), optional=True),
        "scopes": _Declared(frozenset({_ARRAY}), optional=True, items=_TEXT),
    }
)


class RequestSchema:
    """What the requests of an application hold.

    The document has the shape of a request::

        {
          "schema_version": "access_gate.request_schema.v1",
          "subject": {
            "roles": ["editor", "admin"],
            "attributes": {"tenant_id": "string", "level": {"type": "integer", "optional": true}}
          },
          "resources": {
            "document": {
              "attributes": {
                "owner_id": "string",
                "status": {"enum": ["draft", "published", "archived"]}
              }
            }
          },
          "actions": {
            "document.read": {"resource": "document"},
            "document.create": {"resource": null}
          },
          "context": {"attributes": {"mfa": "boolean"}}
        }

    Every part is optional, and what is left out is not checked. An attribute
    is in every request unless it is ``optional``; a subject that is not
    authenticated can lack any. There are no attributes beside the declared
    ones unless ``open`` is true next to them. ``docs/request-schema.md`` has
    every field.

    Raises :class:`RequestSchemaError` for a document that is not valid.
    """

    __slots__ = ("_actions", "_context", "_document", "_kinds", "_roles", "_subject")

    _roles: frozenset[str] | None
    _subject: _Attributes
    _kinds: Mapping[str, _Attributes] | None
    _actions: Mapping[str, _Action] | None
    _context: _Attributes
    _document: Mapping[str, object]

    def __init__(self, document: Mapping[str, object]) -> None:
        reader = _Reader()
        whole = reader.fields(
            document,
            "the request schema",
            (
                "$schema",
                "schema_version",
                "description",
                "subject",
                "resources",
                "actions",
                "context",
            ),
        )
        if whole.get("schema_version") != REQUEST_SCHEMA_VERSION:
            raise RequestSchemaError(f"schema_version must be {REQUEST_SCHEMA_VERSION!r}.")

        self._roles = None
        self._subject = _NOT_DESCRIBED
        if "subject" in whole:
            about = reader.fields(
                whole["subject"], "subject", ("roles", "attributes", "open", "description")
            )
            self._subject = reader.attributes(about, "subject")
            if "roles" in about:
                roles = about["roles"]
                if not isinstance(roles, list | tuple):
                    raise RequestSchemaError("subject.roles must be a list of names.")
                reader.count(len(roles), "subject.roles")
                self._roles = frozenset(reader.name(role, "subject.roles") for role in roles)
                if len(self._roles) != len(roles):
                    raise RequestSchemaError("subject.roles has a role twice.")

        self._kinds = None
        if "resources" in whole:
            kinds = {}
            for name, value in reader.named(whole["resources"], "resources").items():
                where = f"resources.{_segment(name)}"
                kinds[name] = reader.attributes(
                    reader.fields(value, where, ("attributes", "open", "description")), where
                )
            self._kinds = MappingProxyType(kinds)

        self._actions = None
        if "actions" in whole:
            self._actions = MappingProxyType(
                {
                    name: reader.action(value, f"actions.{_segment(name)}", self._kinds)
                    for name, value in reader.named(whole["actions"], "actions").items()
                }
            )

        self._context = _NOT_DESCRIBED
        if "context" in whole:
            found = reader.attributes(
                reader.fields(whole["context"], "context", ("attributes", "open", "description")),
                "context",
            )
            if found is not _NOT_DESCRIBED:
                self._context = _Attributes(
                    MappingProxyType({**_ADAPTER_CONTEXT, **found.declared}), found.open
                )
        self._document = json.loads(
            json.dumps({name: value for name, value in whole.items() if name != "$schema"})
        )

    @classmethod
    def from_dict(cls, document: Mapping[str, object]) -> RequestSchema:
        """Read a schema document."""

        return cls(document)

    @classmethod
    def loads(cls, text: str) -> RequestSchema:
        """Read a schema document from JSON text."""

        if not isinstance(text, str):
            raise TypeError("the request schema must be a string.")
        if len(text) > MAX_POLICY_DOCUMENT_CHARS:
            raise RequestSchemaError("the request schema exceeds the size limit.")
        try:
            document = json.loads(
                text,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_json_object,
            )
        except (RecursionError, ValueError) as error:
            raise RequestSchemaError(f"the request schema is not valid JSON: {error}") from None
        return cls(document)

    def to_dict(self) -> dict[str, object]:
        """The document this schema was read from, without ``"$schema"``."""

        return cast("dict[str, object]", json.loads(json.dumps(self._document)))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, RequestSchema) and self._document == other._document

    def __hash__(self) -> int:
        return hash(json.dumps(self._document, sort_keys=True))

    def __repr__(self) -> str:
        parts = [
            f"{len(names)} {what}"
            for what, names in (
                ("role(s)", self.roles),
                ("resource kind(s)", self.resource_kinds),
                ("action(s)", self.actions),
            )
            if names is not None
        ]
        return f"<RequestSchema: {', '.join(parts) or 'no names'}>"

    @property
    def roles(self) -> frozenset[str] | None:
        """Every role there is, or ``None`` when the schema does not say."""

        return self._roles

    @property
    def resource_kinds(self) -> frozenset[str] | None:
        """Every resource kind there is, or ``None`` when the schema does not say."""

        return None if self._kinds is None else frozenset(self._kinds)

    @property
    def actions(self) -> frozenset[str] | None:
        """Every action there is, or ``None`` when the schema does not say."""

        return None if self._actions is None else frozenset(self._actions)

    def violations(self, request: AuthorizationRequest) -> tuple[SchemaViolation, ...]:
        """How ``request`` differs from the schema: empty when it conforms.

        At most ``MAX_VIOLATIONS`` are returned.
        """

        return self._violations(request, suggest=True)

    def _violations(
        self, request: AuthorizationRequest, *, suggest: bool = False
    ) -> tuple[SchemaViolation, ...]:
        # A request can have many names that are not declared, and looking for a
        # similar one takes time: that is done only for people to read.
        check = _Check(suggest)
        self._check_beside_resource(request, check)
        resource = request.resource
        if resource is not None and self._kinds is not None and resource.kind in self._kinds:
            self._kinds[resource.kind].check(resource.attributes, "resource.attributes", check)
        return tuple(check.found)

    def _check_beside_resource(self, request: AuthorizationRequest, check: _Check) -> None:
        """Everything but the attributes of the resource."""

        subject, resource = request.subject, request.resource
        kind = None if resource is None else resource.kind
        action = None
        if self._actions is not None:
            action = self._actions.get(request.action)
            if action is None:
                check.undeclared("action", "action", request.action, self._actions)
        if self._roles is not None and not subject.roles <= self._roles:
            for role in sorted(subject.roles - self._roles)[:MAX_VIOLATIONS]:
                check.undeclared("subject.roles", "role", role, self._roles)
        self._subject.check(
            subject.attributes, "subject.attributes", check, required=subject.authenticated
        )
        if kind is not None and self._kinds is not None and kind not in self._kinds:
            check.undeclared("resource.kind", "resource kind", kind, self._kinds)
        elif action is not None and action.kinds is not None and kind not in action.kinds:
            if kind is None:
                check.add("resource", "missing", "A request for this action has a resource.")
            else:
                check.add(
                    "resource.kind",
                    "value",
                    "A request for this action has no resource"
                    + (f" of kind {_shown(kind)}." if action.kinds - {None} else "."),
                )
        if action is not None:
            action.attributes.check(request.action_attributes, "action.attributes", check)
        self._context.check(request.context, "context", check)

    def _scope(self, actions: frozenset[str] | None = None) -> _Scope:
        """The requests there are for ``actions`` (``None``: for every action)."""

        return _Scope(self, actions)


# -- what the linter and the prover ask ----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Found:
    """What is at one path in the requests of a scope.

    ``declared`` has each different thing it can be, and is empty if no request
    has the path. ``missing``: there are requests that lack it, and not only
    because they have no resource.
    """

    declared: tuple[_Declared, ...]
    missing: bool


def _walk(roots: Iterable[_Attributes], segments: Sequence[str]) -> _Found:
    current = [_Declared(frozenset({_OBJECT}), attributes=root) for root in roots]
    missing = False
    for segment in segments:
        below: list[_Declared] = []
        for declared in current:
            child: _Declared | None = _ANYTHING
            if declared.types is not None:
                missing = missing or declared.types != {_OBJECT}
                if _OBJECT not in declared.types:
                    continue
                if declared.attributes is not None:
                    child = declared.attributes.declared.get(segment)
                    if child is None and declared.attributes.open:
                        child = _ANYTHING
            missing = missing or child is None or child is _ANYTHING or child.optional
            if child is not None and child not in below:
                below.append(child)
        current = below
    return _Found(tuple(current), missing)


def _paths(attributes: _Attributes, path: str) -> Iterator[str]:
    for name, declared in attributes.declared.items():
        yield f"{path}.{name}"
        if declared.attributes is not None:
            yield from _paths(declared.attributes, f"{path}.{name}")


def _root(**declared: _Declared) -> _Attributes:
    return _Attributes(MappingProxyType(declared))


def _holding(attributes: _Attributes | None) -> _Declared:
    return _Declared(frozenset({_OBJECT}), attributes=attributes)


class _Scope:
    """The requests a schema allows for some actions."""

    def __init__(self, schema: RequestSchema, actions: frozenset[str] | None) -> None:
        self.schema = schema
        #: What the schema says of each action, or ``None`` when it names none
        #: of them.
        self.actions: Mapping[str, _Action] | None = None
        described = schema._actions
        if described is not None:
            names = described if actions is None else sorted(actions & described.keys())
            self.actions = {name: described[name] for name in names} or None
        #: The resource kinds there are (with ``None`` for no resource), or
        #: ``None`` when that is not known.
        self.kinds: frozenset[str | None] | None = None
        if self.actions is not None:
            said = [action.kinds for action in self.actions.values()]
            if None not in said:
                self.kinds = frozenset(kind for kinds in said for kind in kinds or ())
        self._roots: dict[AttributeSource, list[_Attributes]] = {}
        self._found: dict[tuple[AttributeSource, str], _Found] = {}

    def at(self, kind: str | None) -> _Scope:
        """The same requests, of one resource kind only. ``None``: those without a resource."""

        scope = _Scope(self.schema, None if self.actions is None else frozenset(self.actions))
        scope.kinds = frozenset({kind})
        return scope

    @property
    def named_kinds(self) -> frozenset[str] | None:
        """The kinds a resource can have, or ``None`` when that is not known."""

        if self.kinds is None:
            return self.schema.resource_kinds
        return frozenset(kind for kind in self.kinds if kind is not None)

    def roots(self, source: AttributeSource) -> list[_Attributes]:
        found = self._roots.get(source)
        if found is None:
            found = self._roots[source] = self._describe(source)
        return found

    def _describe(self, source: AttributeSource) -> list[_Attributes]:
        schema = self.schema
        if source is AttributeSource.CONTEXT:
            return [schema._context]
        if source is AttributeSource.SUBJECT:
            return [
                _root(
                    id=_TEXT,
                    authenticated=_Declared(frozenset({_BOOLEAN})),
                    roles=_Declared(
                        frozenset({_ARRAY}), items=_named(schema.roles), unordered=True
                    ),
                    attributes=_holding(schema._subject),
                )
            ]
        if source is AttributeSource.ACTION:
            if self.actions is None:
                return [_root(name=_named(schema.actions), attributes=_holding(None))]
            return [
                _root(name=_named([name]), attributes=_holding(action.attributes))
                for name, action in self.actions.items()
            ]
        identifier = _Declared(frozenset({_STRING, _NULL}))
        names = self.named_kinds
        if names is None:
            return [_root(id=identifier, kind=_TEXT, attributes=_holding(None))]
        return [
            _root(
                id=identifier,
                kind=_named([name]),
                attributes=_holding(None if schema._kinds is None else schema._kinds[name]),
            )
            for name in sorted(names)
        ]

    def find(self, source: AttributeSource, path: str) -> _Found:
        found = self._found.get((source, path))
        if found is None:
            found = _walk(self.roots(source), path.split("."))
            if source is AttributeSource.SUBJECT and path.startswith("attributes."):
                # A subject that is not authenticated can lack any attribute.
                found = _Found(found.declared, True)
            self._found[source, path] = found
        return found

    def elsewhere(self, source: AttributeSource, path: str) -> list[str]:
        """The resource kinds, or the actions, whose requests can have ``path``."""

        first, *rest = path.split(".")
        described: Mapping[str, _Attributes] = {}
        if first == "attributes" and source is AttributeSource.RESOURCE:
            described = self.schema._kinds or {}
        elif first == "attributes" and source is AttributeSource.ACTION:
            described = {
                name: action.attributes for name, action in (self.schema._actions or {}).items()
            }
        return sorted(
            name
            for name, attributes in described.items()
            if any(item is not _ANYTHING for item in _walk([attributes], rest).declared)
        )

    def near(self, source: AttributeSource, path: str) -> str | None:
        """The declared path that an undeclared one most likely stands for."""

        segments, roots = path.split("."), self.roots(source)
        known = 0  # So many names of the path are declared.
        while known < len(segments) - 1 and _walk(roots, segments[: known + 1]).declared:
            known += 1
        siblings = {
            name
            for declared in _walk(roots, segments[:known]).declared
            if declared.attributes is not None
            for name in declared.attributes.declared
        }
        close = _suggestion(segments[known], siblings)
        if close is not None:
            return ".".join([source.value, *segments[:known], close])
        # The same name in another part of the request.
        return next(
            (label for label in self._labels(source) if label.endswith(f".{segments[-1]}")), None
        )

    def _labels(self, source: AttributeSource) -> Iterator[str]:
        schema = self.schema
        for label in ("subject.id", "subject.roles", "resource.id", "resource.kind", "action.name"):
            if label.startswith(f"{source.value}."):  # Not an attribute, but a part of its own.
                yield label
        yield from _paths(schema._subject, "subject.attributes")
        for attributes in (schema._kinds or {}).values():
            yield from _paths(attributes, "resource.attributes")
        for action in (schema._actions or {}).values():
            yield from _paths(action.attributes, "action.attributes")
        yield from _paths(schema._context, "context")


#: A schema that says nothing: only what every request has is known.
_NO_SCHEMA: Final = RequestSchema({"schema_version": REQUEST_SCHEMA_VERSION})


# -- requests that do not conform ----------------------------------------------------------------


class RequestSchemaPolicy:
    """Deny a request that does not conform to a schema, or only log it.

    Policies are checked against the schema before they are deployed. This
    policy sees to it that the requests they decide are the ones they were
    checked against: that ``owner_id`` is there and is text, and not the
    integer key of a row, which equals no text::

        engine = AuthorizationEngine([RequestSchemaPolicy(schema), *policies])

    It never allows anything. A request that conforms is left to the other
    policies. One that does not is denied, and each different violation is
    logged once, as a warning of the logger ``access_gate.request_schema``
    (names and types, no values). The decision's metadata has the violations
    of the request.

    With ``enforce=False`` it logs and denies nothing. Begin with that, and
    enforce when nothing more is logged.
    """

    __slots__ = ("_logged", "enforce", "name", "schema")

    def __init__(
        self, schema: RequestSchema, *, enforce: bool = True, name: str = "request_schema"
    ) -> None:
        if not isinstance(schema, RequestSchema):
            raise TypeError("schema must be a RequestSchema.")
        if not isinstance(enforce, bool):
            raise TypeError("enforce must be a boolean.")
        if not isinstance(name, str) or not name:
            raise TypeError("policy name must be a non-empty string.")
        self.schema = schema
        self.enforce = enforce
        self.name = name
        self._logged: set[tuple[str, str]] = set()

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        found = self.schema._violations(request)
        if not found:
            return None
        self._log(request.action, found, lambda: self.schema.violations(request))
        return self._denial(found) if self.enforce else None

    def _denial(self, found: Iterable[SchemaViolation]) -> Decision:
        return Decision.deny(
            "The request does not conform to the request schema.",
            policy=self.name,
            metadata={"violations": tuple(item.to_dict() for item in found)},
        )

    def _log(
        self,
        action: str,
        found: Sequence[SchemaViolation],
        with_suggestions: Callable[[], Sequence[SchemaViolation]],
    ) -> None:
        # A caller can make up names, so this is not without end.
        if len(self._logged) >= _MAX_LOGGED:
            return
        new = [(action, item.message) not in self._logged for item in found]
        if not any(new):
            return
        self._logged.update((action, item.message) for item in found)
        for is_new, item in zip(new, with_suggestions(), strict=True):
            if is_new:
                _logger.warning(
                    "A request for %s does not conform to the request schema: %s",
                    _shown(action),
                    item.message,
                )
        if len(self._logged) >= _MAX_LOGGED:
            _logger.warning(
                "%d violations of the request schema were logged, and no more will be.",
                len(self._logged),
            )

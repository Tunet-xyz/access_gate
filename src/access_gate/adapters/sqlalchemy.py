"""Apply a resource filter to a SQLAlchemy query.

``columns_schema()`` reads mapped columns into the schema that
``AuthorizationEngine.resource_filter()`` needs; ``where_clause()`` turns the
resulting filter into an expression for ``select(...).where(...)``::

    COLUMNS = {"owner_id": Document.owner_id, "status": Document.status}
    DOCUMENTS = columns_schema(COLUMNS, kind="document", text=("owner_id",))

    rows = engine.resource_filter(subject, "document:read", DOCUMENTS)
    statement = select(Document).where(where_clause(rows, COLUMNS))
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any, cast

import sqlalchemy
from sqlalchemy import ColumnElement, and_, false, or_, true

from ..filtering import (
    AllTests,
    Constant,
    FieldTest,
    FieldType,
    FilterNotSupported,
    Predicate,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
)

__all__ = ["IDENTIFIER", "columns_schema", "where_clause"]

IDENTIFIER = "<resource.id>"
"""The key under which ``where_clause()`` finds the identifier's column."""

_STRING_TYPES = (
    sqlalchemy.String,
    sqlalchemy.Text,
    sqlalchemy.Unicode,
    sqlalchemy.UnicodeText,
    sqlalchemy.VARCHAR,
    sqlalchemy.NVARCHAR,
    sqlalchemy.TEXT,
)
_INTEGER_TYPES = (
    sqlalchemy.Integer,
    sqlalchemy.BigInteger,
    sqlalchemy.SmallInteger,
    sqlalchemy.INTEGER,
    sqlalchemy.BIGINT,
    sqlalchemy.SMALLINT,
)
_BOOLEAN_TYPES = (sqlalchemy.Boolean, sqlalchemy.BOOLEAN)
_UUID_TYPES = (sqlalchemy.Uuid, sqlalchemy.UUID)


def _column(name: str, column: Any, *, text: bool) -> ResourceField:
    column_type = getattr(column, "type", None)
    key = getattr(column, "key", None)
    if column_type is None or not isinstance(key, str):
        raise TypeError(f"{name!r} is not a SQLAlchemy column.")
    nullable = getattr(column, "nullable", True) is not False
    kind = type(column_type)
    if kind in _INTEGER_TYPES:
        return ResourceField(key, FieldType.INTEGER_TEXT if text else FieldType.INTEGER, nullable)
    if kind in _UUID_TYPES:
        if not text or not getattr(column_type, "as_uuid", True):
            raise ValueError(
                f"{name!r} is a UUID column: name it in text=, keep as_uuid=True, and give "
                "resources str(value)."
            )
        return ResourceField(key, FieldType.UUID_TEXT, nullable)
    if text:
        raise ValueError(f"{name!r} is not an integer or UUID column.")
    if kind in _STRING_TYPES:
        return ResourceField(key, FieldType.STRING, nullable)
    if kind in _BOOLEAN_TYPES:
        return ResourceField(key, FieldType.BOOLEAN, nullable)
    raise ValueError(
        f"{name!r} is a {kind.__name__} column, which a resource filter cannot compare. "
        "Supported: integer, string, boolean and UUID columns of SQLAlchemy's own types."
    )


def columns_schema(
    columns: Mapping[str, Any],
    *,
    kind: str,
    identifier: Any = None,
    text: Collection[str] = (),
    absent: Collection[str] = (),
) -> ResourceSchema:
    """Describe rows as resources of ``kind``.

    ``columns`` maps each ``resource.attributes`` key to its column (a mapped
    attribute such as ``Document.owner_id``, or a ``Table`` column). ``text``
    names the attributes whose resources carry ``str(value)`` of an integer or
    UUID column. ``identifier`` is the column behind ``resource.id``, which is
    always ``str(value)``. ``absent`` names attributes these resources never
    carry.
    """

    if not isinstance(columns, Mapping):
        raise TypeError("columns must map attribute names to columns.")
    if isinstance(text, str):
        raise TypeError("text must be a collection of names, not a string.")
    as_text = frozenset(text)
    unknown = as_text - columns.keys()
    if unknown:
        raise ValueError(f"text names attributes that are not declared: {sorted(unknown)}")
    fields = {name: _column(name, column, text=name in as_text) for name, column in columns.items()}
    identity = None
    if identifier is not None:
        is_string = type(getattr(identifier, "type", None)) in _STRING_TYPES
        identity = _column("identifier", identifier, text=not is_string)
    return ResourceSchema(kind, fields, identity, frozenset(absent))


def _test(test: FieldTest, column: Any) -> ColumnElement[bool]:
    operator = test.operator
    base: ColumnElement[bool]
    if operator == "none":
        return cast("ColumnElement[bool]", column.is_(None))
    if operator == "any":
        return cast("ColumnElement[bool]", column.is_not(None))
    # A comparison with a null is neither true nor false in SQL. Each test is
    # written to be false for a null unless matches_null adds it, so the
    # clause stays right inside a larger expression, a NOT included.
    not_null = column.is_not(None) if test.field.nullable else true()
    if operator == "eq":
        base = and_(column == test.value, not_null)
    elif operator == "ne":
        base = and_(column != test.value, not_null)
    elif operator == "in":
        base = and_(column.in_(list(cast(tuple[object, ...], test.value))), not_null)
    elif operator == "not_in":
        base = and_(column.not_in(list(cast(tuple[object, ...], test.value))), not_null)
    elif operator == "gt":
        base = and_(column > test.value, not_null)
    elif operator == "gte":
        base = and_(column >= test.value, not_null)
    elif operator == "lt":
        base = and_(column < test.value, not_null)
    elif operator == "lte":
        base = and_(column <= test.value, not_null)
    else:
        raise FilterNotSupported(f"unknown filter operator {operator!r}.")
    return or_(base, column.is_(None)) if test.matches_null else base


def _clause(predicate: Predicate, columns: Mapping[str, Any]) -> ColumnElement[bool]:
    if isinstance(predicate, Constant):
        return true() if predicate.value else false()
    if isinstance(predicate, FieldTest):
        key = IDENTIFIER if predicate.attribute is None else predicate.attribute
        if key not in columns:
            raise ValueError(f"where_clause was given no column for {key!r}.")
        column = columns[key]
        if getattr(column, "key", None) != predicate.field.column:
            raise ValueError(f"The column given for {key!r} is not the one in the schema.")
        return _test(predicate, column)
    parts = [_clause(part, columns) for part in predicate.parts]
    return and_(*parts) if isinstance(predicate, AllTests) else or_(*parts)


def where_clause(rows: ResourceFilter, columns: Mapping[str, Any]) -> ColumnElement[bool]:
    """The filter as an expression for ``.where()``.

    ``columns`` is the mapping given to ``columns_schema()``; add the
    identifier's column under ``IDENTIFIER`` when the schema has one.
    """

    if not isinstance(rows, ResourceFilter):
        raise TypeError("where_clause requires a ResourceFilter.")
    return _clause(rows.predicate, columns)

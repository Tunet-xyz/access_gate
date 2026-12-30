"""Apply a resource filter to a SQLAlchemy query.

``columns_schema()`` reads mapped columns into the schema that
``AuthorizationEngine.resource_filter()`` needs; ``filter_select()`` keeps the
rows of a ``select()`` that the resulting filter matches::

    DOCUMENTS = columns_schema(
        {
            "owner_id": Document.owner_id,
            "status": Document.status,
            "readers": related(Document.shared_with),
        },
        kind="document",
        text=("owner_id", "readers"),   # resources carry str(owner_id)
    )

    rows = engine.resource_filter(subject, "document:read", DOCUMENTS)
    statement = filter_select(select(Document), rows)
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from types import MappingProxyType
from typing import Any, TypeVar, cast

import sqlalchemy
from sqlalchemy import ColumnElement, Select, and_, false, not_, or_, true
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import RelationshipProperty
from sqlalchemy.sql.expression import FunctionElement

from ..filtering import (
    _OF_LISTS,
    AllTests,
    Constant,
    FieldTest,
    FieldType,
    FilterNotSupported,
    Predicate,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    _fitting,
    _hexadecimal,
)

__all__ = [
    "IDENTIFIER",
    "ColumnsSchema",
    "RelatedValues",
    "columns_schema",
    "filter_select",
    "related",
    "where_clause",
]

if tuple(map(int, re.findall(r"\d+", sqlalchemy.__version__)[:3])) < (2, 0, 8):
    # Text that is longer than the column would find what it begins with.
    raise ImportError(
        "access_gate.adapters.sqlalchemy requires SQLAlchemy 2.0.8 or later: before that "
        "version PostgreSQL cut the text it compared to the length of the column."
    )

IDENTIFIER = "<resource.id>"
"""The key of the identifier's column in ``ColumnsSchema.columns``."""

_Statement = TypeVar("_Statement", bound="Select[Any]")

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
_ARRAY_TYPES = (sqlalchemy.ARRAY, postgresql.ARRAY)


@dataclass(frozen=True, slots=True)
class ColumnsSchema(ResourceSchema):
    """What :func:`columns_schema` returns: a ``ResourceSchema`` that knows its columns."""

    columns: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)
    _prepared: Mapping[str, _Prepared] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        ResourceSchema.__post_init__(self)
        object.__setattr__(self, "_prepared", _prepare(self.columns))


def _tables(selectable: Any) -> Iterator[Any]:
    """The tables, aliases and subqueries that a FROM clause joins."""

    if isinstance(selectable, sqlalchemy.Join):
        yield from _tables(selectable.left)
        yield from _tables(selectable.right)
    else:
        yield selectable


def _tables_of(*expressions: Any) -> set[Any]:
    """What a statement has to select from for these expressions to mean its rows."""

    froms = sqlalchemy.select(*expressions).get_final_froms()
    return {table for selectable in froms for table in _tables(selectable)}


@dataclass(frozen=True, slots=True, eq=False)
class RelatedValues:
    """What :func:`related` returns: a column of other rows, and how they are related."""

    key: str
    column: Any
    many: bool
    parent: frozenset[Any]
    guard: ColumnElement[bool]
    exists: Callable[[ColumnElement[bool]], ColumnElement[bool]]


def related(rows: Any, column: Any = None, *conditions: Any) -> RelatedValues:
    """Values that related rows hold, for ``columns_schema()``.

    ``rows`` is a relationship and ``column`` a column of the rows it leads to,
    by default their primary key. A relationship to many rows gives a list::

        related(Document.shared_with)          # the keys of the users
        related(Document.groups, Group.name)

    A relationship to one row gives one value, a null where there is no row::

        related(Document.project, Project.tenant_id)

    Each condition says which of the rows count. It may only be about them::

        related(Document.shares, Share.user_id, Share.revoked.is_(False))

    Without a relationship, ``rows`` is the class or table that the attribute
    belongs to, and a condition relates the other rows to it. That is a list::

        related(Document, members.c.user_id, members.c.project_id == Document.project_id)

    A related row with a null in that column adds nothing to a list.
    """

    prop = getattr(rows, "property", None)
    if isinstance(prop, RelationshipProperty):
        # any() and has() leave out what and_() has added to the relationship.
        if rows is not getattr(rows.parent.entity, rows.key):
            raise ValueError(
                f"related() requires the relationship {rows.key!r} itself: give conditions "
                "as further arguments."
            )
        parent, many = rows.parent.selectable, bool(prop.uselist)
        others = {*_tables(prop.mapper.selectable), prop.secondary}
        if column is None and len(prop.mapper.primary_key) == 1:
            column = prop.mapper.primary_key[0]
    else:
        prop, many, others = None, True, set()
        parent = getattr(sqlalchemy.inspect(rows, raiseerr=False), "selectable", None)
    if not isinstance(parent, sqlalchemy.FromClause):
        raise TypeError("related() requires a relationship, a mapped class or a table.")
    if getattr(column, "type", None) is None or not isinstance(getattr(column, "key", None), str):
        raise TypeError("related() requires a column of the related rows.")
    tables, own = frozenset(_tables(parent)), _tables_of(column)
    named = _tables_of(*conditions) if conditions else set()
    if prop is None:
        if not own or own & tables:
            raise ValueError(f"{column} is not a column of rows related to {parent}.")
        if not named & tables:
            raise ValueError(f"related() needs the condition that relates the rows to {parent}.")
    elif not own or not own <= others:
        raise ValueError(f"{column} is not a column of the rows that {rows} leads to.")
    elif not named <= others:
        # Were the statement around it to select from that table too, the
        # condition would be about the row it has there.
        raise ValueError(
            f"A condition is not only about the rows that {rows} leads to. "
            "Give the mapped class and all the conditions instead of the relationship."
        )
    keys = tuple(parent.primary_key)
    if not keys:
        raise ValueError(f"{parent} has no primary key.")

    def exists(criterion: ColumnElement[bool]) -> ColumnElement[bool]:
        meets = and_(*conditions, criterion)
        if prop is not None:
            return cast("ColumnElement[bool]", rows.any(meets) if many else rows.has(meets))
        # Only the table of the attribute is that of the statement around this,
        # not another one that both of them select from.
        return sqlalchemy.exists().where(meets).correlate(*tables)

    return RelatedValues(
        key=f"{rows}.{column.key}" if prop is not None else str(column),
        column=column,
        many=many,
        parent=tables,
        # A subquery does not make the statement around it select from the
        # table it refers to. If that one did not, the subquery would be about
        # any row there is, and true of all. What is true of every row there
        # has to name the table.
        guard=and_(*(key.is_not(None) for key in keys)),
        exists=exists,
    )


def _column(name: str, column: Any, *, text: bool) -> ResourceField:
    key, many = getattr(column, "key", None), False
    if isinstance(column, RelatedValues):
        # A row that is not there has nothing: a null, or no values in a list.
        many, nullable, column = column.many, not column.many, column.column
    else:
        nullable = getattr(column, "nullable", True) is not False
    column_type = getattr(column, "type", None)
    if column_type is None or not isinstance(key, str):
        raise TypeError(f"{name!r} is not a SQLAlchemy column or related(...).")
    if not _tables_of(column):
        raise ValueError(
            f"{name!r} is not a column of a table. Give a value of another table as related(...)."
        )
    kind = type(column_type)
    if kind in _ARRAY_TYPES:
        if many or (column_type.dimensions or 1) != 1:
            raise ValueError(
                f"{name!r} is a list of lists, which a resource filter cannot compare."
            )
        many, column_type = True, column_type.item_type
        kind = type(column_type)
    if kind in _INTEGER_TYPES:
        return ResourceField(
            key, FieldType.INTEGER_TEXT if text else FieldType.INTEGER, nullable, many
        )
    if kind in _UUID_TYPES:
        if not text or not getattr(column_type, "as_uuid", True):
            raise ValueError(
                f"{name!r} is a UUID column: name it in text=, keep as_uuid=True, and give "
                "resources str(value)."
            )
        return ResourceField(key, FieldType.UUID_TEXT, nullable, many)
    if text:
        raise ValueError(f"{name!r} is not an integer or UUID column.")
    if kind in _STRING_TYPES:
        return ResourceField(key, FieldType.STRING, nullable, many)
    if kind in _BOOLEAN_TYPES:
        return ResourceField(key, FieldType.BOOLEAN, nullable, many)
    raise ValueError(
        f"{name!r} is a {kind.__name__} column, which a resource filter cannot compare. "
        "Supported: integer, string, boolean and UUID columns of SQLAlchemy's own types, "
        "and arrays of them."
    )


def columns_schema(
    columns: Mapping[str, Any],
    *,
    kind: str,
    identifier: Any = None,
    text: Collection[str] = (),
    absent: Collection[str] = (),
) -> ColumnsSchema:
    """Describe rows as resources of ``kind``.

    ``columns`` maps each ``resource.attributes`` key to its column (a mapped
    attribute such as ``Document.owner_id``, or a ``Table`` column). For an
    attribute that is a list, give a PostgreSQL array column, or
    :func:`related` for the values of other rows. ``text`` names the
    attributes whose resources carry ``str(value)`` of an integer or UUID
    column. ``identifier`` is the column behind ``resource.id``, which is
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
    identity, given = None, dict(columns)
    if identifier is not None:
        is_string = type(getattr(identifier, "type", None)) in _STRING_TYPES
        identity = _column("identifier", identifier, text=not is_string)
        given[IDENTIFIER] = identifier
    return ColumnsSchema(kind, fields, identity, frozenset(absent), MappingProxyType(given))


def _bits(column_type: Any) -> int:
    """How large the integers of a column can be; 64 for a column of no integers."""

    if isinstance(column_type, sqlalchemy.SmallInteger):
        return 16
    is_integer = isinstance(column_type, sqlalchemy.Integer)
    return 32 if is_integer and not isinstance(column_type, sqlalchemy.BigInteger) else 64


class _Prepared:
    """One column of a schema, with what is the same in every filter."""

    def __init__(self, given: Any) -> None:
        self.given = given
        self.column = given.column if isinstance(given, RelatedValues) else given

    @cached_property
    def tables(self) -> frozenset[Any]:
        """What a statement has to select from for a test of the column to be about its rows."""

        if isinstance(self.given, RelatedValues):
            return self.given.parent
        return frozenset(_tables_of(self.given))

    @cached_property
    def characters(self) -> tuple[Any, ...]:
        """The characters of a text, in the order of ``_DIALECTS``.

        A collation takes other texts for the same: the default ones of MySQL
        and of MariaDB "ACME" for "acme", and most of theirs "acme " as well.
        Each of these expressions is the same for no other text. PostgreSQL and
        SQLite need theirs only for a column that declares a collation.
        """

        utf8 = sqlalchemy.func.convert(
            self.column.op("USING")(sqlalchemy.literal_column("utf8mb4"))
        )
        declared = () if self.column.type.collation is None else ("C", "BINARY")
        return (
            sqlalchemy.func.hex(utf8),
            *(sqlalchemy.collate(self.column, binary) for binary in declared),
        )


def _prepare(columns: Mapping[str, Any]) -> dict[str, _Prepared]:
    return {name: _Prepared(column) for name, column in columns.items()}


class _ByDialect(FunctionElement[bool]):
    """One condition in the form that each database needs.

    First comes the form for all databases that have none of their own, and then
    one for each of ``_DIALECTS``.
    """

    name = "access_gate_by_dialect"
    type = sqlalchemy.Boolean()
    inherit_cache = True

    def __invert__(self) -> Any:
        return _ByDialect(*(not_(form) for form in self.clauses))

    def self_group(self, against: Any = None) -> Any:
        # It has its parentheses. As for any function that returns a truth
        # value, "= 1" would follow them, which hides the comparison from an
        # index, and which not every database can read.
        return self


_DIALECTS = (("mysql", "mariadb"), ("postgresql",), ("sqlite",))


def _form(number: int) -> Callable[..., str]:
    def compiled(element: Any, compiler: Any, **options: Any) -> str:
        forms = element.clauses.clauses
        return f"({compiler.process(forms[number if number < len(forms) else 0], **options)})"

    return compiled


compiles(_ByDialect)(_form(0))
for _number, _names in enumerate(_DIALECTS, start=1):
    compiles(_ByDialect, *_names)(_form(_number))


def _is_one_of(prepared: _Prepared, values: tuple[Any, ...]) -> Any:
    """Whether a text is one of these values, by the characters that it has.

    An index finds the texts, and of those only the ones with these very
    characters count.
    """

    def among(text: Any, values: tuple[Any, ...]) -> Any:
        return text == values[0] if len(values) == 1 else text.in_(values)

    ordinary = among(prepared.column, values)
    in_mysql, *declared = prepared.characters
    return _ByDialect(
        ordinary,
        and_(ordinary, among(in_mysql, tuple(map(_hexadecimal, values)))),
        *(and_(ordinary, among(text, values)) for text in declared),
    )


def _compare(operator: str, prepared: _Prepared, value: Any) -> Any:
    """Whether a stored value that is no null passes the test."""

    column = prepared.column
    if isinstance(column.type, sqlalchemy.String) and operator in {"eq", "ne", "in", "not_in"}:
        found = _is_one_of(prepared, (value,) if operator in {"eq", "ne"} else tuple(value))
        return found if operator in {"eq", "in"} else not_(found)
    if _bits(column.type) < 64:
        # A value takes the type of its column, and PostgreSQL refuses one that
        # is too large for it. This changes the type of the value alone.
        column = sqlalchemy.type_coerce(column, sqlalchemy.BigInteger)
    if operator == "eq":
        return column == value
    if operator == "ne":
        return column != value
    if operator == "in":
        return column.in_(list(value))
    if operator == "not_in":
        return column.not_in(list(value))
    if operator == "gt":
        return column > value
    if operator == "gte":
        return column >= value
    if operator == "lt":
        return column < value
    if operator == "lte":
        return column <= value
    raise FilterNotSupported(f"unknown filter operator {operator!r}.")


def _array_test(test: FieldTest, column: Any) -> ColumnElement[bool]:
    item, operator = column.type.item_type, test.operator
    # PostgreSQL lets an array hold nulls, and arrays. Neither is in a list that
    # the schema describes, so no test is true of a row with one.
    is_list = sqlalchemy.case(
        (sqlalchemy.func.array_ndims(column) > sqlalchemy.literal_column("1"), false()),
        else_=sqlalchemy.func.array_position(column, sqlalchemy.null()).is_(None),
    )
    if operator == "any":
        return is_list
    if operator not in _OF_LISTS:
        raise FilterNotSupported(f"unknown filter operator {operator!r} for a list.")
    values, arrays = _fitting(test.value, _bits(item)), [column]
    if isinstance(item, sqlalchemy.String):
        if item.collation is not None:
            # As in _is_one_of(): by the characters too. PostgreSQL knows that
            # of an array of texts, and SQLAlchemy only of a text.
            arrays.append(sqlalchemy.collate(sqlalchemy.type_coerce(column, item), "C"))
        # The values get the type of the array, and with its length PostgreSQL
        # would cut what is longer, and then find it.
        item = type(item)()
    typed = [sqlalchemy.type_coerce(array, postgresql.ARRAY(item)) for array in arrays]
    if operator in {"overlaps", "disjoint"}:
        found = and_(*(array.overlap(values) for array in typed))
    else:
        found = and_(*(array.contained_by(values) for array in typed))
    return and_(is_list, not_(found) if operator in {"disjoint", "beyond"} else found)


def _related_test(test: FieldTest, prepared: _Prepared) -> ColumnElement[bool]:
    operator, rows = test.operator, cast(RelatedValues, prepared.given)
    not_null = rows.column.is_not(None)
    if rows.many and operator in {"any", "none"}:
        # Even of no rows there is a list, which is no null.
        return and_(rows.guard, true() if operator == "any" else false())
    if operator in {"any", "none"}:
        found = rows.exists(not_null)
    elif operator in {"overlaps", "disjoint"}:
        found = rows.exists(_compare("in", prepared, test.value))
    elif operator in {"within", "beyond"}:
        found = rows.exists(and_(not_null, _compare("not_in", prepared, test.value)))
    else:
        found = rows.exists(_compare(operator, prepared, test.value))
        if test.matches_null:
            found = or_(found, not_(rows.exists(not_null)))
    if operator in {"none", "disjoint", "within"}:
        found = not_(found)
    return and_(rows.guard, found)


def _test(test: FieldTest, prepared: _Prepared) -> ColumnElement[bool]:
    column = prepared.column
    if isinstance(prepared.given, RelatedValues):
        return _related_test(test, prepared)
    if test.operator == "none":
        return cast("ColumnElement[bool]", column.is_(None))
    if test.field.many:
        base = _array_test(test, column)
    elif test.operator == "any":
        return cast("ColumnElement[bool]", column.is_not(None))
    else:
        base = _compare(test.operator, prepared, test.value)
    # A comparison with a null is neither true nor false in SQL. Each test is
    # written to be false for a null unless matches_null adds it, so the
    # clause stays right inside a larger expression, a NOT included.
    if test.field.nullable:
        base = and_(base, column.is_not(None))
    return or_(base, column.is_(None)) if test.matches_null else base


def _clause(predicate: Predicate, columns: Mapping[str, _Prepared]) -> ColumnElement[bool]:
    if isinstance(predicate, Constant):
        return true() if predicate.value else false()
    if isinstance(predicate, FieldTest):
        key = IDENTIFIER if predicate.attribute is None else predicate.attribute
        if key not in columns:
            raise ValueError(f"There is no column for {key!r}.")
        prepared = columns[key]
        if getattr(prepared.given, "key", None) != predicate.field.column:
            raise ValueError(f"The column given for {key!r} is not the one in the schema.")
        return _test(predicate, prepared)
    parts = [_clause(part, columns) for part in predicate.parts]
    return and_(*parts) if isinstance(predicate, AllTests) else or_(*parts)


def _columns_of(rows: ResourceFilter, columns: Mapping[str, Any] | None) -> Mapping[str, _Prepared]:
    if not isinstance(rows, ResourceFilter):
        raise TypeError("A ResourceFilter is required.")
    if columns is not None:
        return _prepare(columns)
    if not isinstance(rows.schema, ColumnsSchema):
        raise TypeError("The columns are required for a schema not made by columns_schema().")
    return rows.schema._prepared


def where_clause(
    rows: ResourceFilter, columns: Mapping[str, Any] | None = None
) -> ColumnElement[bool]:
    """The filter as an expression for ``.where()``, an ``update()``'s for example.

    The statement has to select from the tables that the columns are of, or the
    clause is not about its rows. For a ``select()``, :func:`filter_select`
    sees to that.

    A schema that :func:`columns_schema` built knows its columns; give them for
    any other schema, that of the identifier under ``IDENTIFIER``.
    """

    prepared = _columns_of(rows, columns)
    return _clause(rows.predicate, prepared)


def filter_select(
    statement: _Statement, rows: ResourceFilter, columns: Mapping[str, Any] | None = None
) -> _Statement:
    """``statement`` with only the rows that the filter matches.

    Raises ``ValueError`` if the statement does not select from the table of a
    column: the columns of ``Document`` say nothing of the rows of
    ``aliased(Document)``, and those of another table need a join. ``columns``
    is as for :func:`where_clause`.
    """

    if not isinstance(statement, Select):
        raise TypeError("filter_select requires a select() statement.")
    prepared = _columns_of(rows, columns)
    clause = _clause(rows.predicate, prepared)
    needed = {table for column in prepared.values() for table in column.tables}
    selected = {table for found in statement.columns_clause_froms for table in _tables(found)}
    if not needed <= selected:
        # A join, or select_from(), can add more. Without the columns, because
        # eager loading may put the statement into a subquery of its own, and
        # then into another one that selects from that.
        plain: Select[Any] = statement.with_only_columns(
            sqlalchemy.literal_column("1"), maintain_column_froms=True
        )
        selected = {table for found in plain.get_final_froms() for table in _tables(found)}
    for name, column in prepared.items():
        absent = column.tables - selected
        if absent:
            missing = min(str(table.description) for table in absent)
            raise ValueError(
                f"{missing!r}, which has the column of {name!r}, is not a table of the statement."
            )
    return statement if rows.is_always else statement.where(clause)

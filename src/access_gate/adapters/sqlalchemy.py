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

``object_resource()`` makes the resource of one object with the same schema, and
a ``GuardedWrite`` decides what a session stores, on the rows as they are before
and after it::

    write = GuardedWrite(engine, subject, "document:update", DOCUMENTS)
    with write(session, Document, document_id) as document:
        document.title = title
    session.commit()

A ``WriteGuard`` refuses what the application would store without such a block::

    guard = WriteGuard(database, DOCUMENTS)
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from functools import cache, cached_property
from itertools import combinations
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, TypeVar, cast

import sqlalchemy
from sqlalchemy import (
    Alias,
    BooleanClauseList,
    ColumnElement,
    Lateral,
    Select,
    SelectBase,
    TableValuedAlias,
    TypeDecorator,
    UnaryExpression,
    and_,
    false,
    not_,
    or_,
    true,
)
from sqlalchemy.dialects import mysql, postgresql
from sqlalchemy.engine.default import DefaultDialect
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import RelationshipProperty
from sqlalchemy.sql import operators
from sqlalchemy.sql.elements import Grouping
from sqlalchemy.sql.expression import FunctionElement
from sqlalchemy.sql.selectable import AliasedReturnsRows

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
from ..types import Resource, _plain_text

if TYPE_CHECKING:
    from ._sqlalchemy_guard import WriteGuard
    from ._sqlalchemy_objects import object_resource
    from ._sqlalchemy_writes import GuardedWrite

__all__ = [
    "IDENTIFIER",
    "ColumnsSchema",
    "GuardedWrite",
    "RelatedValues",
    "WriteGuard",
    "columns_schema",
    "filter_select",
    "object_resource",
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

# Exact classes only: a subclass may store or return another form of the value.
_KINDS: Mapping[type, FieldType] = {
    **dict.fromkeys(
        (
            sqlalchemy.String,
            sqlalchemy.Text,
            sqlalchemy.Unicode,
            sqlalchemy.UnicodeText,
            sqlalchemy.VARCHAR,
            sqlalchemy.NVARCHAR,
            sqlalchemy.TEXT,
            postgresql.CITEXT,
            mysql.VARCHAR,
            mysql.NVARCHAR,
            mysql.TINYTEXT,
            mysql.TEXT,
            mysql.MEDIUMTEXT,
            mysql.LONGTEXT,
        ),
        FieldType.STRING,
    ),
    **dict.fromkeys(
        (
            sqlalchemy.Integer,
            sqlalchemy.BigInteger,
            sqlalchemy.SmallInteger,
            sqlalchemy.INTEGER,
            sqlalchemy.BIGINT,
            sqlalchemy.SMALLINT,
            mysql.TINYINT,
            mysql.SMALLINT,
            mysql.MEDIUMINT,
            mysql.INTEGER,
            mysql.BIGINT,
        ),
        FieldType.INTEGER,
    ),
    sqlalchemy.Boolean: FieldType.BOOLEAN,
    sqlalchemy.BOOLEAN: FieldType.BOOLEAN,
}
_TEXT = sqlalchemy.Text()
_ENUM_TYPES = (sqlalchemy.Enum, postgresql.ENUM, mysql.ENUM)
_ARRAY_TYPES = (sqlalchemy.ARRAY, postgresql.ARRAY)
# Where a decorator of a type can change a value, or what is compared with it.
_CONVERSIONS = (
    "process_bind_param",
    "process_literal_param",
    "process_result_value",
    "bind_processor",
    "literal_processor",
    "result_processor",
    "bind_expression",
    "column_expression",
    "coerce_compared_value",
    "comparator_factory",
)
# What a decorator can store a UUID in. Each bit is set in one of the samples and
# not in another.
_STORES_OF_UUIDS = (
    sqlalchemy.Uuid,
    sqlalchemy.String,
    sqlalchemy.LargeBinary,
    sqlalchemy.BINARY,
    sqlalchemy.VARBINARY,
)
_UUIDS = tuple(uuid.UUID(sign * 32) for sign in "0f") + (
    uuid.UUID("01234567-89ab-cdef-fedc-ba9876543210"),
)


@dataclass(frozen=True, slots=True)
class ColumnsSchema(ResourceSchema):
    """What :func:`columns_schema` returns: a ``ResourceSchema`` that knows its columns."""

    columns: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)
    _prepared: Mapping[str, _Prepared] = field(init=False, repr=False, compare=False)
    # What object_resource() and GuardedWrite have found out for it, by mapped class.
    _cache: dict[Any, Any] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        ResourceSchema.__post_init__(self)
        object.__setattr__(self, "_prepared", _prepare(self.columns))
        object.__setattr__(self, "_cache", {})

    def resource(self, stored: Mapping[str, object], identifier: object = None) -> Resource:
        """The resource that a row with these stored values is to the policies.

        As :meth:`ResourceSchema.resource`. For an enumeration, give the member
        that the object holds: its value is what policies compare. The name
        that the column stores raises ``ValueError``.
        """

        texts = {name for name, column in self._prepared.items() if column.uuids is str}
        if texts and isinstance(stored, Mapping):
            # The object has the text of a UUID, which the column stores as one.
            stored = {
                name: _of_text(value) if name in texts else value for name, value in stored.items()
            }
            identifier = _of_text(identifier) if IDENTIFIER in texts else identifier
        resource = ResourceSchema.resource(self, stored, identifier)
        for name in self.attributes:
            column, held = self._prepared[name], resource.attributes[name]
            if column.members is None or held is None:
                continue
            if not column.members.keys() >= set(cast(Any, held) if column.many else (held,)):
                raise ValueError(f"The value of {name!r} is not one of its enumeration's.")
        return resource


def _of_text(value: Any) -> Any:
    """The UUID that a text is, or those that a list of texts are. Anything else stays."""

    if isinstance(value, str):
        with suppress(ValueError):
            return uuid.UUID(value)
    elif isinstance(value, Iterable) and not isinstance(value, bytes | Mapping):
        return map(_of_text, value)
    return value


def _tables(selectable: Any) -> Iterator[Any]:
    """The tables, aliases and subqueries that a FROM clause joins."""

    if isinstance(selectable, sqlalchemy.Join):
        yield from _tables(selectable.left)
        yield from _tables(selectable.right)
    else:
        yield selectable


def _name_of(table: Any) -> str:
    """What to call a table, or another name for one, in a message."""

    if isinstance(table, Alias):
        return f"an alias of {table.element.description}"
    return str(table.description)


def _tables_of(*expressions: Any) -> set[Any]:
    """What a statement has to select from for these expressions to mean its rows."""

    froms = sqlalchemy.select(*expressions).get_final_froms()
    return {table for selectable in froms for table in _tables(selectable)}


def _inside(table: Any) -> Any:
    """What is behind the name of a query, or of a function that gives rows."""

    while isinstance(table, AliasedReturnsRows):
        table = table.element
    return table


def _elements(*expressions: Any) -> list[Any]:
    return [getattr(one, "__clause_element__", lambda one=one: one)() for one in expressions]


def _queries_in(*expressions: Any) -> Iterator[Any]:
    """The queries in some expressions that can be about the rows around them.

    That is no query in place of a table, unless it is a LATERAL one.
    """

    waiting = _elements(*expressions)
    while waiting:
        part = waiting.pop()
        if isinstance(part, Select):
            yield part
        elif isinstance(part, Lateral):
            waiting.append(_inside(part))
        elif isinstance(part, TableValuedAlias) or not isinstance(part, AliasedReturnsRows):
            waiting.extend(part.get_children())


def _around(query: Any, tables: Collection[Any], near: Collection[Any] = ()) -> set[Any]:
    """The tables of which a query means the rows around it, and does not select from them.

    That can be one of the object, or one from which the query just around it selects: ``near``.
    """

    named = {*query.get_final_froms()}
    if query._correlate:
        told = {table for one in query._correlate for table in _tables(one)}
        return named.intersection(told, {*tables, *near})
    if query._correlate_except is not None:
        return named.intersection([*tables, *near]).difference(
            *map(_tables, query._correlate_except)
        )
    # By itself SQLAlchemy looks no further than that, and leaves a query something to select from.
    return named.intersection(near) if named.difference(near) else set()


def _check_queries(name: str, tables: Collection[Any], *expressions: Any) -> None:
    """Refuse a query that selects from a table of the object, if it does not say so.

    What is meant is the object, most of the time. But SQLAlchemy does not take it for that: the
    query is within an EXISTS, which does not select from the table either.
    """

    for query in _queries_in(*expressions):
        froms = {*query.get_final_froms()} - _around(query, tables)
        others = {table for one in query._correlate_except or () for table in _tables(one)}
        if {table for one in froms for table in _tables(one)}.intersection(tables) - others:
            raise ValueError(
                f"A query in related() selects from all rows of {name}. If it is about the object "
                f"itself, call .correlate({name}) of the query, and name no class in it that "
                f"inherits from {name}. If it is about others, call .correlate_except({name})."
            )
        _check_queries(name, tables, *query.get_children())


def _classes_in(*expressions: Any) -> list[Any]:
    """The mapped classes, or aliases of them, whose attributes some expressions name."""

    waiting = _elements(*expressions)
    found: dict[Any, None] = {}
    while waiting:
        part = waiting.pop()
        # A query in a condition selects from what it needs by itself.
        if not isinstance(part, SelectBase):
            one = part._annotations.get("parententity")
            if one is not None:
                found[one] = None
            waiting.extend(part.get_children())
    return [*found]


def _others_in(parent: Any, *expressions: Any) -> tuple[Any, ...]:
    """The classes of the other rows that some expressions are about.

    An attribute of a class is one of its rows. To be about those, a query has to select from
    the class: its table can have rows of other classes as well, and it can have a part of each
    row in another table.
    """

    own, found = {*_tables(parent)}, dict[Any, set[Any]]()
    for one in _classes_in(*expressions):
        there, name = {*_tables(one.selectable)}, one.class_.__name__
        if there <= own:
            # The object itself.
            continue
        if not there.isdisjoint(own):
            raise ValueError(
                f"{name} is only in part in what the attribute belongs to, {parent}. Give "
                f"related() the {name} itself, or name other rows by an aliased({name})."
            )
        if not one.is_mapper and one._base_alias() is not one:
            raise ValueError(
                f"The {name} of a with_polymorphic() does not say which rows count. Name them by "
                f"{name}, or by an aliased({name})."
            )
        found[one] = there
    # Of a class and a class that inherits from it, the second one says more of the same row.
    general = set()
    for one, other in combinations(found, 2):
        if found[one].isdisjoint(found[other]):
            continue
        if not (one.is_mapper and other.is_mapper and (one.isa(other) or other.isa(one))):
            raise ValueError(
                f"related() cannot tell whether {one.class_.__name__} and {other.class_.__name__} "
                "are one row of a table or two. Name one of two by an aliased() class."
            )
        general.add(other if one.isa(other) else one)
    return tuple(one for one in found if one not in general)


def _compared(condition: Any) -> Iterator[Any]:
    """The comparisons in a condition, without the AND, OR and NOT that join them."""

    if isinstance(condition, BooleanClauseList):
        for part in condition.clauses:
            yield from _compared(part)
    elif isinstance(condition, Grouping) or (
        isinstance(condition, UnaryExpression) and condition.operator is operators.inv
    ):
        yield from _compared(condition.element)
    else:
        yield condition


def _unrelated(
    tables: frozenset[Any], own: set[Any], counts: Any, classes: Iterable[Any]
) -> set[Any]:
    """The tables whose rows no condition relates to the object. All of them would count."""

    compared = [*_compared(counts)]
    groups = [_tables_of(part) for part in compared]
    groups += [{*_tables(one.selectable)} for one in classes]
    named = own.union(*groups)
    near = named - tables
    for part, group in zip(compared, groups, strict=False):
        group.update(*(_around(query, tables, near) for query in _queries_in(part)))
    for table in named:
        if isinstance(table, Lateral | TableValuedAlias):
            # A function can be about a column of other rows by itself, and so can such a query.
            inside = _inside(table)
            there = set() if isinstance(inside, SelectBase) else _tables_of(inside)
            meant = (_around(query, tables, near) for query in _queries_in(table))
            groups.append(there.union({table}, *meant))
    linked = {*tables}
    while more := [group for group in groups if not group.isdisjoint(linked)]:
        groups = [group for group in groups if group.isdisjoint(linked)]
        linked.update(*more)
    return named - linked


@dataclass(frozen=True, slots=True, eq=False)
class RelatedValues:
    """What :func:`related` returns: a column of other rows, and how they are related."""

    key: str
    column: Any
    many: bool
    parent: frozenset[Any]
    guard: ColumnElement[bool]
    exists: Callable[[ColumnElement[bool]], ColumnElement[bool]]
    # What it was given: the relationship, or the class or table, and what counts.
    rows: Any
    conditions: tuple[Any, ...]
    # The mapped classes of the other rows, or aliases of them. Only rows of these count.
    classes: tuple[Any, ...]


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

    An attribute of a mapped class is about the rows of that class, also where others share its
    table. For other rows of the class that the attribute belongs to, give an ``aliased()`` one.
    A query in a condition is about the object if it is told so: ``.correlate(Document)``.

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
        others = {*_tables(prop.entity.selectable), prop.secondary}
        if column is None and len(prop.mapper.primary_key) == 1:
            column = prop.mapper.primary_key[0]
            if prop.entity is not prop.mapper:
                column = getattr(prop.entity.entity, prop.mapper.get_property_by_column(column).key)
    else:
        prop, many, others = None, True, set()
        parent = getattr(sqlalchemy.inspect(rows, raiseerr=False), "selectable", None)
    if not isinstance(parent, sqlalchemy.FromClause):
        raise TypeError("related() requires a relationship, a mapped class or a table.")
    if getattr(column, "type", None) is None or not isinstance(getattr(column, "key", None), str):
        raise TypeError("related() requires a column of the related rows.")
    tables, own = frozenset(_tables(parent)), _tables_of(column)
    named = _tables_of(*conditions) if conditions else set()
    counts = and_(true(), *conditions)
    whose = getattr(sqlalchemy.inspect(rows), "class_", None)
    name = str(parent) if whose is None else whose.__name__
    # What a relationship of a class to itself leads to has the name of the class there.
    _check_queries(name, tables - others, counts, *own, *named)
    if prop is None:
        if not own or own & tables:
            raise ValueError(f"{column} is not a column of rows related to {parent}.")
        meant = (_around(query, tables) for query in _queries_in(counts))
        if not named.union(*meant) & tables:
            raise ValueError(f"related() needs the condition that relates the rows to {parent}.")
        classes = _others_in(parent, column, counts)
        unrelated = _unrelated(tables, own, counts, classes)
        if unrelated:
            names = " and ".join(sorted(map(_name_of, unrelated)))
            raise ValueError(
                f"No condition of related() relates the rows of {names} to {parent}, so each "
                "of them would count for every object."
            )
    elif not own or not own <= others:
        raise ValueError(f"{column} is not a column of the rows that {rows} leads to.")
    elif not named <= others:
        # Were the statement around it to select from that table too, the
        # condition would be about the row it has there.
        raise ValueError(
            f"A condition is not only about the rows that {rows} leads to. "
            "Give the mapped class and all the conditions instead of the relationship."
        )
    else:
        classes = (prop.entity,)
        for one in _classes_in(column, counts):
            if not _leads_to(prop, one):
                there, name = prop.mapper.class_.__name__, one.class_.__name__
                raise ValueError(
                    f"{rows} leads to other rows than those of {name}. Name the column by {there}, "
                    f"or give a relationship that leads to {name}."
                )
    keys = tuple(parent.primary_key)
    if not keys:
        raise ValueError(f"{parent} has no primary key.")

    def exists(criterion: ColumnElement[bool]) -> ColumnElement[bool]:
        meets = and_(*conditions, criterion)
        if prop is not None:
            return cast("ColumnElement[bool]", rows.any(meets) if many else rows.has(meets))
        found = sqlalchemy.exists()
        if classes:
            found = found.select_from(*(one.entity for one in classes))
        # Only the table of the attribute is that of the statement around this,
        # not another one that both of them select from.
        return found.where(meets).correlate(*tables)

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
        rows=rows,
        conditions=conditions,
        classes=classes,
    )


def _leads_to(prop: RelationshipProperty[Any], one: Any) -> bool:
    """Whether all the rows that a relationship leads to are of a class."""

    if one is prop.entity:
        return True
    if not one.is_mapper:
        return False
    # Or it is the class of the rows between.
    is_between = one.selectable is prop.secondary and not one.single
    return is_between or (prop.entity is prop.mapper and prop.mapper.isa(one))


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
    given = dict(columns)
    if identifier is not None:
        given[IDENTIFIER] = identifier
    prepared, identity = _prepare(given), None
    if identifier is not None:
        column = prepared[IDENTIFIER]
        identity = column.field(text=column.kind is not FieldType.STRING)
    fields = {name: prepared[name].field(text=name in as_text) for name in columns}
    return ColumnsSchema(kind, fields, identity, frozenset(absent), MappingProxyType(given))


@cache
def _databases() -> tuple[Any, ...]:
    """The databases that a filter is written for, PostgreSQL first, and any other."""

    from sqlalchemy.dialects.mysql.base import MySQLDialect
    from sqlalchemy.dialects.mysql.mariadb import MariaDBDialect
    from sqlalchemy.dialects.postgresql.base import PGDialect
    from sqlalchemy.dialects.sqlite.base import SQLiteDialect

    dialects: tuple[Any, ...] = (
        PGDialect,
        MySQLDialect,
        MariaDBDialect,
        SQLiteDialect,
        DefaultDialect,
    )
    return tuple(dialect() for dialect in dialects)


def _type_in(column_type: Any, database: Any) -> Any:
    """What a column is there, without the decorators that only choose its type."""

    while True:
        variant, own = column_type._variant_mapping.get(database.name), type(column_type)
        if variant is not None:
            column_type = variant
        elif isinstance(column_type, TypeDecorator) and all(
            getattr(own, name) is getattr(TypeDecorator, name) for name in _CONVERSIONS
        ):
            column_type = column_type.load_dialect_impl(database)
        else:
            return column_type


def _types(column_type: Any) -> tuple[tuple[Any, Any], ...]:
    """What a column is in each of ``_databases()``, or the one type that it has everywhere."""

    if not column_type._variant_mapping and not isinstance(column_type, TypeDecorator):
        return ((column_type, _databases()[0]),)
    return tuple((_type_in(column_type, database), database) for database in _databases())


def _keeps_uuids(decorator: Any, database: Any, form: type) -> bool:
    """Whether a decorator is one for UUIDs, which objects have in this form.

    A filter finds a UUID by what the decorator writes for it. That has to be the
    same each time, which it is not for one that encrypts with a random start,
    and it has to be read as the UUID that it was. What else there is in such a
    column counts too, so that the type may not be one for any value or text.
    """

    there = decorator.dialect_impl(database)
    stores = there
    while isinstance(stores, TypeDecorator):
        stores = stores.impl_instance
    value: Any = sqlalchemy.literal_column("1")
    # What SQL makes of a value cannot be seen here.
    if not isinstance(stores, _STORES_OF_UUIDS) or any(
        make(value) is not None for make in (there.bind_expression, there.column_expression)
    ):
        return False
    is_native = isinstance(stores, sqlalchemy.Uuid)
    write = there.bind_processor(database) or (lambda given: given)
    read = there.result_processor(database, None) or (lambda stored: stored)

    def is_kept(one: uuid.UUID) -> bool:
        given = form(str(one))
        stored = write(given)
        if stored != write(given):
            return False
        # A collation can take small letters and capitals for the same. That is
        # right in the digits of a UUID. Any other text is an error here.
        held = stored if isinstance(stored, bytes) else uuid.UUID(str(stored))
        # A driver gives a UUID of the database back as one, or as its text.
        for found in (held, str(held)) if is_native else (stored,):
            with suppress(Exception):
                back = read(found)
                return isinstance(back, form) and str(back) == str(one)
        return False

    with suppress(Exception):
        if not all(map(is_kept, _UUIDS)):
            return False
        with suppress(Exception):
            return is_native or read(write("access_gate")) != "access_gate"
        return True
    return False


def _stored_as(column_type: Any, database: Any) -> tuple[FieldType, type | None] | None:
    """What a type stores in a database, and what objects have of a UUID: it, or its text."""

    own = type(column_type)
    if isinstance(column_type, sqlalchemy.Uuid) and own.__module__.startswith("sqlalchemy."):
        # Also of the classes that a dialect has for it.
        return FieldType.UUID_TEXT, uuid.UUID if column_type.as_uuid else str
    if own in _KINDS:
        return _KINDS[own], None
    if isinstance(column_type, TypeDecorator):
        for form in (uuid.UUID, str):
            if _keeps_uuids(column_type, database, form):
                return FieldType.UUID_TEXT, form
    return None


def _members(name: str, column_type: Any) -> dict[str, str]:
    """The value of each member of an enumeration, and the text that is stored for it."""

    plain, members = DefaultDialect(), {}
    read = column_type.result_processor(plain, None)
    write = column_type.bind_processor(plain)
    for stored in column_type.enums:
        member = read(stored)
        value = member if isinstance(member, str) else getattr(member, "value", None)
        if not isinstance(value, str):
            raise ValueError(
                f"{name!r} is an enumeration with a member that is no text, {member!r}, "
                "which a resource filter cannot compare."
            )
        # An alias has another name, and SQLAlchemy mixes up a name with the
        # value of another member.
        if {write(member), write(stored)} != {stored}:
            raise ValueError(
                f"{name!r} is an enumeration in which {stored!r} is not read as it is stored: "
                "a member has two names, or the name of another as its value."
            )
        members[_plain_text(value)] = stored
    return members


def _bits(column_type: Any) -> int:
    """How large the integers of a column can be; 64 for a column of no integers."""

    if isinstance(column_type, sqlalchemy.SmallInteger):
        return 16
    is_integer = isinstance(column_type, sqlalchemy.Integer)
    return 32 if is_integer and not isinstance(column_type, sqlalchemy.BigInteger) else 64


class _Prepared:
    """One column of a schema, with what is the same in every filter."""

    kind: FieldType
    members: Mapping[str, str] | None = None
    uuids: type | None = None

    def __init__(self, name: str, given: Any) -> None:
        self.name, self.given = name, given
        related = isinstance(given, RelatedValues)
        self.many = related and given.many
        self.column = given.column if related else given
        column_type = getattr(self.column, "type", None)
        if column_type is None or not isinstance(getattr(given, "key", None), str):
            raise TypeError(f"{name!r} is not a SQLAlchemy column or related(...).")
        types = _types(column_type)
        if type(types[0][0]) in _ARRAY_TYPES:
            # Only PostgreSQL has them. What the column is elsewhere does not
            # count: a test of it is an error there.
            array = types[0][0]
            if self.many or (array.dimensions or 1) != 1:
                raise ValueError(
                    f"{name!r} is a list of lists, which a resource filter cannot compare."
                )
            self.column = sqlalchemy.type_coerce(self.column, array)
            self.many, types = True, _types(array.item_type)[:1]
        # The type of the values: of one there is, or of all in an array.
        self.type = types[0][0]
        self.bits = min(_bits(one) for one, _ in types)
        self._look_at(types, column_type)

    def _look_at(self, types: tuple[tuple[Any, Any], ...], column_type: Any) -> None:
        """Refuse what a filter cannot compare in every database alike."""

        name, own = self.name, {type(one) for one, _ in types}
        is_array = isinstance(self.column.type, _ARRAY_TYPES)
        if own <= {*_ENUM_TYPES} and not is_array:
            self.kind, self.members = FieldType.STRING, _members(name, self.type)
            if any(_members(name, one) != self.members for one, _ in types[1:]):
                raise ValueError(f"{name!r} is another enumeration in another database.")
            return
        found = set()
        for one, database in types:
            stored = _stored_as(one, database)
            if stored is None:
                raise ValueError(
                    f"{name!r} is a {type(one).__name__} column, which a resource filter cannot "
                    "compare. Supported: integer, string, boolean and UUID columns of "
                    "SQLAlchemy's own types and arrays of them, enumerations of texts, and a "
                    "TypeDecorator that changes no value or that stores UUIDs."
                )
            found.add(stored)
        if len(found) > 1:
            several = " and ".join(sorted(one.__name__ for one in own))
            raise ValueError(
                f"{name!r} stores other values in another database: it is a {several} column."
            )
        ((self.kind, self.uuids),) = found
        if self.uuids is not None and not is_array:
            # Compared by the database alone, whatever a decorator would make of
            # that, with values that the type of the column writes.
            self.type = column_type
            self.column = sqlalchemy.type_coerce(self.column, sqlalchemy.types.NullType())

    def field(self, *, text: bool) -> ResourceField:
        """What a schema says of the column."""

        name, kind = self.name, self.kind
        if not _tables_of(self.column):
            raise ValueError(
                f"{name!r} is not a column of a table. Give a value of another table as "
                "related(...)."
            )
        if kind is FieldType.INTEGER and text:
            kind = FieldType.INTEGER_TEXT
        elif text and kind is not FieldType.UUID_TEXT:
            raise ValueError(f"{name!r} is not an integer or UUID column.")
        elif not text and kind is FieldType.UUID_TEXT:
            raise ValueError(
                f"{name!r} is a UUID column: name it in text=, and give resources str(value)."
            )
        if isinstance(self.given, RelatedValues):
            # A row that is not there has nothing: a null, or no values in a list.
            nullable = not self.given.many
        else:
            nullable = getattr(self.given, "nullable", True) is not False
        return ResourceField(self.given.key, kind, nullable, self.many)

    def written(self, values: Iterable[Any]) -> list[Any]:
        """The values as the type of the column takes them: a UUID, or its text."""

        return [str(one) for one in values] if self.uuids is str else [*values]

    def holds(self, described: ResourceField) -> bool:
        """Whether the column is one that a schema describes like this."""

        as_text = {FieldType.INTEGER: FieldType.INTEGER_TEXT}.get(self.kind)
        return (
            described.column == self.given.key
            and described.type in {self.kind, as_text}
            and described.many is self.many
        )

    @cached_property
    def tables(self) -> frozenset[Any]:
        """What a statement has to select from for a test of the column to be about its rows."""

        if isinstance(self.given, RelatedValues):
            return self.given.parent
        return frozenset(_tables_of(self.given))


def _prepare(columns: Mapping[str, Any]) -> dict[str, _Prepared]:
    return {
        name: _Prepared("identifier" if name == IDENTIFIER else name, column)
        for name, column in columns.items()
    }


class _ByCharacters(FunctionElement[bool]):
    """A comparison of texts that holds by their characters as well.

    A collation takes other texts for the same: the default ones of MySQL and
    of MariaDB "ACME" for "acme", and most of theirs "acme " as well. A column
    of PostgreSQL or SQLite can have one too, or be a citext, and its type need
    not say so. So an index finds the rows by the ordinary comparison, and of
    those only the ones with these very characters count.

    How to compare characters depends on the database. That is written with the
    statement, once for all the requests that differ only in their values, and
    takes what this has: the ordinary comparison, the column, the texts, and the
    texts in hexadecimal digits.
    """

    name = "access_gate_by_characters"
    type = sqlalchemy.Boolean()
    inherit_cache = True
    is_negated = False

    def __invert__(self) -> Any:
        return _NotByCharacters(*self.clauses)

    def self_group(self, against: Any = None) -> Any:
        # It has its parentheses. As for any function that returns a truth
        # value, "= 1" would follow them, which hides the comparison from an
        # index, and which not every database can read.
        return self


class _NotByCharacters(_ByCharacters):
    """One that does not. SQLAlchemy keeps the statements of each class apart."""

    inherit_cache = True
    is_negated = True

    def __invert__(self) -> Any:
        return _ByCharacters(*self.clauses)


def _in_mysql(ordinary: Any, column: Any, texts: Any, digits: Any) -> Any:
    utf8 = sqlalchemy.func.convert(column.op("USING")(sqlalchemy.literal_column("utf8mb4")))
    return and_(ordinary, sqlalchemy.func.hex(utf8).in_(digits))


def _in_postgresql(ordinary: Any, column: Any, texts: Any, digits: Any) -> Any:
    if isinstance(texts.type, postgresql.ARRAY):
        # PostgreSQL knows a collation of an array of texts, SQLAlchemy only of a text.
        held = sqlalchemy.type_coerce(sqlalchemy.cast(column, texts.type), _TEXT)
        typed = sqlalchemy.type_coerce(sqlalchemy.collate(held, "C"), texts.type)
        exact: Any = typed.operate(ordinary.operator, texts)
    else:
        exact = sqlalchemy.collate(sqlalchemy.cast(column, _TEXT), "C").in_(texts)
    # It holds for nearly all the rows that the ordinary comparison finds. The
    # planner takes a condition that is written like this to do so, and any
    # other to find a small part of them, which would spoil the plan. As for the
    # ordinary comparison, a null makes it neither true nor false.
    confirms = sqlalchemy.case(
        (not_(exact), sqlalchemy.null()), else_=sqlalchemy.literal_column("1")
    )
    return and_(ordinary, confirms.is_not(None))


def _in_sqlite(ordinary: Any, column: Any, texts: Any, digits: Any) -> Any:
    text = sqlalchemy.type_coerce(column, _TEXT)
    return and_(ordinary, sqlalchemy.collate(text, "BINARY").in_(texts))


def _written(form: Callable[..., Any]) -> Callable[..., str]:
    def compiled(element: Any, compiler: Any, **options: Any) -> str:
        condition = form(*element.clauses)
        if element.is_negated:
            condition = not_(condition)
        return f"({compiler.process(condition, **options)})"

    return compiled


compiles(_ByCharacters)(_written(lambda ordinary, *_: ordinary))
compiles(_ByCharacters, "mysql", "mariadb")(_written(_in_mysql))
compiles(_ByCharacters, "postgresql")(_written(_in_postgresql))
compiles(_ByCharacters, "sqlite")(_written(_in_sqlite))


def _bound(values: Collection[Any], kind: Any) -> Any:
    return sqlalchemy.bindparam(None, [*values], type_=kind, unique=True, expanding=True)


def _is_one_of(prepared: _Prepared, values: tuple[Any, ...]) -> Any:
    """Whether a UUID is one of these, or a text by the characters that it has."""

    column = prepared.column
    if prepared.kind is FieldType.UUID_TEXT:
        written = prepared.written(values)
        if len(written) == 1:
            return column == sqlalchemy.literal(written[0], prepared.type)
        return column.in_(_bound(written, prepared.type))
    if prepared.members is not None:
        # Before 2.0.10 SQLAlchemy sent them as text, which PostgreSQL does not
        # compare with an enumeration.
        ordinary = column.in_(_bound(values, column.type))
    else:
        ordinary = column == values[0] if len(values) == 1 else column.in_(values)
    digits = _bound([_hexadecimal(value) for value in values], _TEXT)
    return _ByCharacters(ordinary, column, _bound(values, _TEXT), digits)


def _compare(operator: str, prepared: _Prepared, value: Any) -> Any:
    """Whether a stored value that is no null passes the test."""

    column = prepared.column
    if operator in {"eq", "ne", "in", "not_in"} and prepared.kind in {
        FieldType.STRING,
        FieldType.UUID_TEXT,
    }:
        is_wanted = operator in {"eq", "in"}
        values = (value,) if operator in {"eq", "ne"} else tuple(value)
        if prepared.members is None:
            found = _is_one_of(prepared, values)
            return found if is_wanted else not_(found)
        # All that can be there is known. A text that is none of it, which no
        # object can be read from, passes no test.
        members = prepared.members.items()
        return _is_one_of(
            prepared, tuple(text for one, text in members if (one in values) is is_wanted)
        )
    if prepared.bits < 64:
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


def _array_test(test: FieldTest, prepared: _Prepared) -> ColumnElement[bool]:
    column, item, operator = prepared.column, prepared.type, test.operator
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
    values = prepared.written(_fitting(test.value, prepared.bits))
    is_text = prepared.kind is FieldType.STRING
    # The values get the type of the array, and with its length PostgreSQL would
    # cut what is longer, and then find it.
    typed = sqlalchemy.type_coerce(column, postgresql.ARRAY(type(item)() if is_text else item))
    found: Any = (
        typed.overlap(values)
        if operator in {"overlaps", "disjoint"}
        else typed.contained_by(values)
    )
    if is_text:
        texts = sqlalchemy.literal(values, postgresql.ARRAY(_TEXT))
        found = _ByCharacters(found, column, texts, sqlalchemy.null())
    return and_(is_list, not_(found) if operator in {"disjoint", "beyond"} else found)


def _related_test(test: FieldTest, prepared: _Prepared) -> ColumnElement[bool]:
    operator, rows = test.operator, cast(RelatedValues, prepared.given)
    not_null = prepared.column.is_not(None)
    if rows.many and operator in {"any", "none"}:
        # Even of no rows there is a list, which is no null.
        return and_(rows.guard, true() if operator == "any" else false())
    if test.field.many and not rows.many and operator != "none":
        # The list is one that the related row has in an array.
        found = rows.exists(and_(not_null, _array_test(test, prepared)))
        if test.matches_null:
            found = or_(found, not_(rows.exists(not_null)))
        return and_(rows.guard, found)
    if operator in {"any", "none"}:
        found = rows.exists(not_null)
    elif operator in {"overlaps", "disjoint"}:
        found = rows.exists(_compare("in", prepared, test.value))
    elif operator in {"within", "beyond"}:
        found = rows.exists(and_(not_null, not_(_compare("in", prepared, test.value))))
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
        base = _array_test(test, prepared)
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
        if not prepared.holds(predicate.field):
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


if not TYPE_CHECKING:
    # Type checkers see the names above, and that there are no others.

    def __getattr__(name: str) -> Any:
        """Import what decides writes when it is asked for: it listens to every session."""

        if name == "GuardedWrite":
            from ._sqlalchemy_writes import GuardedWrite as found
        elif name == "WriteGuard":
            from ._sqlalchemy_guard import WriteGuard as found
        elif name == "object_resource":
            from ._sqlalchemy_objects import object_resource as found
        else:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        globals()[name] = found
        return found

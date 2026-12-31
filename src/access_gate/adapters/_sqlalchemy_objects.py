"""What one row, or one object, of a mapped class is to the policies.

Private to the adapter for SQLAlchemy, which offers :func:`object_resource`.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from contextlib import suppress
from functools import cached_property, partial
from itertools import islice
from typing import Any, Final, TypeVar, cast

import sqlalchemy
from sqlalchemy import (
    Alias,
    Column,
    ColumnClause,
    Select,
    Table,
    TableClause,
    TextClause,
    UniqueConstraint,
    bindparam,
    case,
    literal_column,
    true,
)
from sqlalchemy.exc import DBAPIError, NoReferenceError, SQLAlchemyError
from sqlalchemy.orm import (
    MANYTOONE,
    ColumnProperty,
    InstanceState,
    Mapper,
    QueryableAttribute,
    RelationshipProperty,
    Session,
    aliased,
)
from sqlalchemy.sql import visitors

from ..abac import MAX_COLLECTION_ITEMS
from ..types import Resource
from ..writes import _alike
from ._statements import word_of
from .sqlalchemy import (
    IDENTIFIER,
    ColumnsSchema,
    RelatedValues,
    _Prepared,
    _queries_in,
    _tables_of,
)

_Name = TypeVar("_Name")


def object_resource(instance: object, schema: ColumnsSchema) -> Resource:
    """The resource that one object is to the policies: what ``schema`` says of it.

    It has the attributes as the filter takes them to be, so a view of one
    object and a list of them decide alike::

        engine.authorize(subject, "document:read", object_resource(document, DOCUMENTS))

    What counts is what the object has in memory. Decide before anything is
    assigned to it, or let a :class:`GuardedWrite` decide what is stored.

    An attribute that is :func:`related` takes a query of its own, in the
    session of the object. With an ``AsyncSession`` that is
    ``await session.run_sync(lambda _: object_resource(document, DOCUMENTS))``.

    Without an ``identifier`` in the schema the resource has the primary key of
    the object, which is ``None`` before the object is stored. A key of several
    columns is a text such as ``["acme", "1"]``.
    """

    if not isinstance(schema, ColumnsSchema):
        raise TypeError("object_resource requires a schema that columns_schema() returned.")
    state = sqlalchemy.inspect(instance, raiseerr=False)
    if not isinstance(state, InstanceState):
        raise TypeError("object_resource requires an object of a mapped class.")
    rows = _rows_of(schema, state.mapper)
    if rows is None:
        raise TypeError(_NOT_DESCRIBED.format(state.mapper.class_.__name__))
    return rows.resource_of(instance, state)


_NOT_DESCRIBED = "The schema does not describe {} objects."


def rows_of(schema: ColumnsSchema, mapper: Mapper[Any]) -> Rows | None:
    """How a write reads the objects of a class, or ``None`` if the schema is not about them."""

    rows = _rows_of(schema, mapper)
    if rows is not None and rows.unclear:
        raise ValueError(
            f"{mapper.class_.__name__}.{rows.unclear} is not what {rows.unclear!r} is of the "
            "resource, so it could not be told which of the two a write changes. Name the "
            "attribute differently in columns_schema()."
        )
    return rows


def _rows_of(schema: ColumnsSchema, mapper: Mapper[Any]) -> Rows | None:
    known = schema._cache
    if mapper not in known:
        known[mapper] = Rows(schema, mapper) if _is_described(schema, mapper) else None
    return cast("Rows | None", known[mapper])


def name_of(table: Any) -> str:
    return str(getattr(table, "fullname", table))


class Names:
    """Tables by their names: an application can have more than one mapping for a table."""

    def __init__(self, tables: Iterable[Any]) -> None:
        self.tables = {name_of(table): table for table in tables}
        # By the word that each is in a text, which does not have to tell the schema of the
        # database that it is in.
        self.words: dict[str, tuple[str, ...]] = {}
        for name, table in self.tables.items():
            word = word_of(str(table.name))
            self.words[word] = (*self.words.get(word, ()), name)

    def of(self, table: Any) -> list[str]:
        """The names of those that a table can be, as an application has described it."""

        name = name_of(table)
        if name in self.tables:
            return [name]
        # It can have done that twice, and once without the schema of the database.
        return [
            other
            for other in self.words.get(word_of(str(table.name)), ())
            if self.tables[other].name == table.name
            and (self.tables[other].schema is None) != (table.schema is None)
        ]


def _is_described(schema: ColumnsSchema, mapper: Mapper[Any]) -> bool:
    tables = set(mapper.tables)
    for prepared in schema._prepared.values():
        owner = _owner(prepared.given)
        if not held_in(prepared) <= tables or not (owner is None or mapper.isa(owner)):
            return False
    return bool(schema._prepared)


def held_in(prepared: _Prepared) -> frozenset[Any]:
    """The tables with the rows that a column of a schema is about.

    A class can be loaded together with its subclasses. A query for an attribute of it
    selects from their tables as well then, which do not have a row of every object.
    """

    owner = _owner(prepared.given)
    own = prepared.tables if owner is None else prepared.tables.intersection(owner.tables)
    return own or prepared.tables


def tables_with(schema: ColumnsSchema, mapper: Mapper[Any]) -> frozenset[Any]:
    """The tables with rows of the objects that a schema describes, by the class of one of them.

    An object of a subclass is one of them as well, and can have a row in another table.
    """

    classes = mapper.base_mapper.self_and_descendants
    return frozenset().union(*(one.tables for one in classes if _is_described(schema, one)))


def _owner(given: Any) -> Mapper[Any] | None:
    """The mapped class that an attribute of a schema was taken from, if it was one."""

    source: Any = given.rows if isinstance(given, RelatedValues) else given
    if isinstance(source, QueryableAttribute):
        found: Any = source.parent
    else:
        found = sqlalchemy.inspect(source, raiseerr=False) if isinstance(source, type) else None
    return found if isinstance(found, Mapper) else None


def _column(given: Any) -> Any:
    """The column of a table behind an attribute, or the expression that it is."""

    prop = getattr(given, "property", None)
    if not isinstance(prop, ColumnProperty):
        return given
    if isinstance(given.parent, Mapper):
        return prop.columns[0]
    # That of a class by another name, such as aliased(Folder), is of other rows of the table.
    return given.expression._deannotate()


def _relationship(given: RelatedValues) -> RelationshipProperty[Any] | None:
    # A class can have an attribute of that name.
    prop = getattr(given.rows, "property", None)
    return prop if isinstance(prop, RelationshipProperty) else None


def _kinds_of(given: RelatedValues) -> list[Any]:
    """What tells the related rows from those of other classes in the same tables."""

    kinds = (one.mapper.polymorphic_on for one in given.classes)
    return [kind for kind in kinds if kind is not None]


def _table_of(rows: Any) -> Any:
    """What an alias is another name for."""

    while isinstance(rows, Alias):
        rows = rows.element
    return rows


class Related:
    """The values that other rows hold for one object, as a query for them.

    It is the test that a filter makes, with the values instead of a test of
    them. What an application adds to its queries, by a hook for all of them,
    reaches some such tests and others not, by the version of SQLAlchemy. So it
    has to reach this query if and only if it reaches the filter.
    """

    def __init__(self, name: str, given: RelatedValues, mapper: Mapper[Any]) -> None:
        self.name, self.many, self.mapper = name, given.many, mapper
        rows: Any = given.rows
        if _relationship(given) is not None:
            # An object can be related to one of its own class.
            parent: Any = aliased(rows.parent.entity, flat=True)
            relationship, keys = getattr(parent, rows.key), _keys_of(rows.parent, parent)
            counts = sqlalchemy.and_(true(), *given.conditions)
            exists = relationship.any(counts) if given.many else relationship.has(counts)
            # The columns of the object that tell which one it is.
            self.columns = tuple(rows.parent.primary_key)
        else:
            parent = sqlalchemy.inspect(rows).selectable
            # A null adds nothing to a list.
            exists = given.exists(given.column.is_not(None))
            self.columns = tuple(parent.primary_key)
            keys = list(self.columns)
        test = next(part for part in visitors.iterate(exists) if isinstance(part, Select))
        if _relationship(given) is None and next(_queries_in(*given.conditions), None) is not None:
            test = test.where(*_together(test, parent))
        # Not the mapped attributes, for which SQLAlchemy 2.0 adds what the test has not.
        value, self._keys = _column(given.column), [_column(key) for key in keys]
        one: Select[Any] = test.with_only_columns(value).select_from(parent)
        one = one.where(*_is_keyed(keys, self.columns))
        self.statement = _about(mapper, one if given.many else one.limit(2))
        # For several objects at once, with the key of each.
        self._of_all = _about(
            mapper, test.with_only_columns(*self._keys, value).select_from(parent)
        )
        # All that it depends on. SQLAlchemy adds the last when it sends the statement.
        self.parts = [self.statement, *_kinds_of(given)]

    def ask(self, session: Session, keyed: dict[str, Any]) -> object:
        """The value for one object.

        It is asked for as the lists of the application are: through the session, so that a
        condition which the application adds to its queries, such as one for the shares that
        are not deleted, holds here too. That does not store what is pending.
        """

        # The option of a statement does not do that for tables without a class in
        # SQLAlchemy 2.1.
        with session.no_autoflush:
            found = session.execute(self.statement, keyed, bind_arguments={"mapper": self.mapper})
            values = found.scalars()
            value = self._value_of(values)
            values.close()
        return value

    def ask_all(
        self, session: Session, keys: Collection[tuple[Any, ...]]
    ) -> dict[tuple[Any, ...], object] | None:
        """The value for each of several objects, or ``None`` if there are too many rows.

        ``keys`` has what the database has in the columns of each, not what is the same to it.
        """

        execute = partial(session.execute, bind_arguments={"mapper": self.mapper})
        with session.no_autoflush:
            rows = fetch_among(execute, self._of_all, self._keys, keys, self.columns)
        if len(rows) > _MOST_ROWS:
            return None
        found: dict[tuple[Any, ...], list[Any]] = {key: [] for key in keys}
        for *key, value in rows:
            found[tuple(key)].append(value)
        return {key: self._value_of(values) for key, values in found.items()}

    def _value_of(self, values: Iterable[Any]) -> object:
        """The value of the attribute, from those that the related rows have."""

        if not self.many:
            found = [*values]
            if len(found) > 1:
                raise ValueError(
                    f"{self.name!r} is the value of one related row, and there are several."
                )
            return found[0] if found else None
        # Not by SELECT DISTINCT, which takes texts for the same as the collation does.
        held = set()
        for value in values:
            if value is not None:
                held.add(value)
                if len(held) > MAX_COLLECTION_ITEMS:
                    # More than any condition reads.
                    break
        try:
            return sorted(held)
        except TypeError:
            return sorted(held, key=repr)


def _together(test: Select[Any], parent: Any) -> Iterator[Any]:
    """What is always true, and says that the rows of a test are related to an object.

    SQLAlchemy does not see it if a query in a condition relates them, and would warn of a
    statement that combines all of the one with all of the others. A join would say so as well,
    but to that SQLAlchemy 2.0 does not add what an application adds to all of its queries.
    """

    here, *there = (
        case((next(iter(rows.c)).is_(None), literal_column("1")), else_=literal_column("1"))
        for rows in (parent, *test.get_final_froms())
    )
    return (here == one for one in there)


def _about(mapper: Mapper[Any], statement: Select[Any]) -> Select[Any]:
    """The same statement, for the database with the objects of a class.

    A session chooses that by the class of a statement, which has to be the one that a list
    is of. SQLAlchemy 2.1 has that of the other rows here.
    """

    told: Any = getattr(statement, "_propagate_attrs", None)
    if told:
        statement._propagate_attrs = told.union({"plugin_subject": mapper})
    return statement


# What a statement does to rows. It stands among the names of the columns that one sets.
ADDS: Final = "INSERT"
REMOVES: Final = "DELETE"
CHANGES: Final = "UPDATE"
# For one of which it is not known which columns it sets.
ANY: Final = "*"
# Of so many rows behind a relationship it is told whether they are the same.
_MOST_ROWS: Final = 10_000
# How many values a query for rows has at most. Some databases take about a thousand.
_AT_ONCE: Final = 500
# For rows that hold nothing but whose they are.
_ONE: Final = sqlalchemy.literal(1)


class Reads:
    """From which tables something is read, and what a statement has to do there to change it."""

    def __init__(
        self, parts: Iterable[Any], own: Collection[Any] = (), of: Collection[Any] = ()
    ) -> None:
        self.tables: dict[str, Any] = {}
        # The columns that refer to one object, and the tables that it is in. What is done to it
        # there is its own matter, and nothing to any other.
        self._own, self._of = {*own}, of
        self.counts: dict[str, set[str]] = {}
        found = [*_parts(parts)]
        # Nobody knows which columns a text is about.
        self.is_text = is_text = any(
            isinstance(part, TextClause) or getattr(part, "is_literal", False) for part in found
        )
        for part in found:
            if isinstance(part, TableClause):
                self._depend(part, ADDS, REMOVES, *([CHANGES] if is_text else []))
            elif isinstance(part, ColumnClause):
                for column in part.base_columns:
                    # That of the table for one of an alias.
                    if isinstance(getattr(column, "table", None), TableClause):
                        is_any = is_text or _follows(column)
                        self._depend(column.table, CHANGES if is_any else str(column.key))

    def _depend(self, table: Any, *what: str) -> None:
        """Note what counts in a table, and what does in others by the rules of its foreign keys."""

        known = self.counts.setdefault(name_of(table), set())
        if new := {*what} - known:
            known |= new
            self.tables[name_of(table)] = table
            self._depend_on_others(table, new)

    def _depend_on_others(self, table: Any, new: Collection[str]) -> None:
        for constraint in getattr(table, "foreign_key_constraints", ()):
            deletes = str(constraint.ondelete or "").upper()
            updates = str(constraint.onupdate or "").upper()
            for key in constraint.elements:
                # Not a table that the application does not describe.
                with suppress(NoReferenceError):
                    there, is_read = key.column, {key.parent.key, CHANGES} & {*new}
                    if key.parent in self._own and there.table in self._of:
                        continue
                    if REMOVES in new and deletes == "CASCADE" or is_read and deletes[:3] == "SET":
                        self._depend_by_rule(there.table, REMOVES)
                    if is_read and (updates == "CASCADE" or updates[:3] == "SET"):
                        self._depend_by_rule(there.table, there.key)

    def _depend_by_rule(self, table: Any, what: str) -> None:
        """Note what counts in a table to whose rows others refer that count."""

        self._depend(table, what)
        if own := {column for column in self._own if column.table is table}:
            # The database takes these others along, or changes them, with the rows of one
            # object, and they can be those of another. A reply to a comment is one.
            self._own -= own
            self._depend_on_others(table, self.counts[name_of(table)])

    def forget(self, name: str) -> None:
        """Leave out a table, but not what its foreign keys refer to."""

        del self.tables[name], self.counts[name]

    def changed_by(self, written: Iterable[tuple[str, frozenset[str] | None]]) -> str | None:
        """The table in which one of these writes can change it: its name, and what it does there.

        That is ``None`` for one of which nobody can tell.
        """

        for table, how in written:
            counts = self.counts.get(table)
            if counts is None:
                continue
            if how is None or ANY in how or not counts.isdisjoint(how):
                return table
        return None


class Link:
    """A relationship to many rows, as what it is for one object.

    That is which objects those are, or what the rows of a table between hold. It is read
    from the tables, so it does not matter how an application changes them: by the
    relationship, by objects of a class for the rows between, or by a statement.
    """

    def __init__(self, prop: RelationshipProperty[Any]) -> None:
        self.name, self._prop, mapper = prop.key, prop, prop.mapper
        # What refers to the object is the same in all of its rows.
        own = {column for _, column in prop.synchronize_pairs}
        self._between, others = _between(prop, own)
        # In what else a query for it looks, and what a statement has to do with a row there
        # for it to matter.
        beside: list[Any] = []
        if self._between is not None:
            tables, keys = [self._between], {*self._between.primary_key}
            # A row that is removed and added again can have another number, and is the same.
            numbers = keys if others.isdisjoint(keys) else set()
            held = [
                column
                for column in self._between.c
                if column not in numbers and not _follows(column)
            ]
            # Whether it says no more than which objects those are.
            self.is_plain = others.issuperset(held)
        else:
            tables, held, self.is_plain = [*mapper.tables], [*mapper.primary_key], True
            beside = [mapper.polymorphic_on, prop.secondary, prop.secondaryjoin]
            if prop.entity is not mapper:
                # A query in place of a table.
                beside.append(prop.entity.selectable)
        self._columns = [column for column in held if column not in own]
        # The names of the tables with these rows, and all that it depends on.
        self.rows = {*map(name_of, tables)}
        parts = [*tables, *self._columns, *beside, prop.primaryjoin]
        self.reads = Reads(parts, own, prop.parent.tables)
        # The table of the object has another name in that query, since it can be linked to
        # one of its own class. But a text has the tables' own, so that it needs a query in
        # which each of them is there once, and in which SQLAlchemy does not rename any.
        self._is_readable = not self.reads.is_text or self._between is not None
        if not self._is_readable and prop.secondary is None:
            there = {
                name_of(part)
                for part in _parts([*tables, *beside])
                if isinstance(part, TableClause)
            }
            self._is_readable = (
                there.isdisjoint(map(name_of, prop.parent.tables))
                and prop.parent.with_polymorphic is None
                and mapper.with_polymorphic is None
            )

    @cached_property
    def _statement(self) -> Select[Any]:
        prop, parent = self._prop, self._prop.parent
        if self._between is not None:
            keys: Iterable[Any] = parent.primary_key
            rows = parent.persist_selectable.join(self._between, prop.primaryjoin)
            statement = sqlalchemy.select(*self._columns or [_ONE]).select_from(rows)
        else:
            one, other = parent.entity, prop.entity.entity
            if not self.reads.is_text:
                one = aliased(one, flat=True)
            keys = _keys_of(parent, one)
            held = [
                getattr(other, prop.mapper.get_property_by_column(column).key)
                for column in self._columns
            ]
            statement = sqlalchemy.select(*held or [_ONE]).select_from(one)
            statement = statement.join(getattr(one, prop.key))
            if prop.secondary is not None or prop.entity is not prop.mapper:
                # An object can belong to it in more than one way.
                statement = statement.distinct()
        return statement.where(*_is_keyed(keys, parent.primary_key)).limit(_MOST_ROWS + 1)

    def read(self, connection: Any, identity: Iterable[Any]) -> list[Any] | None:
        """What it is for the object with a key, or ``None`` if that cannot be compared."""

        if not self._is_readable:
            return None
        try:
            rows = connection.execute(self._statement, _keyed(identity)).all()
        except DBAPIError:
            raise
        except SQLAlchemyError:
            # It can need more than a key, such as a value that a query of the application has.
            return None
        return None if len(rows) > _MOST_ROWS else sorted(rows, key=repr)

    def is_same(self, before: list[Any] | None, after: list[Any] | None, dialect: Any) -> bool:
        return (
            before is not None
            and after is not None
            and len(before) == len(after)
            and all(
                _is_same(column.type, one[at], other[at], dialect)
                for one, other in zip(before, after, strict=True)
                for at, column in enumerate(self._columns)
            )
        )


def _between(prop: RelationshipProperty[Any], own: set[Any]) -> tuple[Any, set[Any]]:
    """The table whose rows link an object to others, and the columns that say which those are.

    It is ``None`` if there is none between, but only the rows of the others.
    """

    table: Any = prop.secondary
    # If it is the object that refers to what is between, that is another object, and no link.
    if isinstance(table, TableClause) and all(map(table.c.contains_column, own)):
        pairs = prop.secondary_synchronize_pairs or ()
        return table, own.union(column for _, column in pairs)
    mapper, table = prop.mapper, prop.mapper.local_table
    if prop.secondary is None and prop.entity is mapper and mapper.inherits is None:
        if isinstance(table, Table):
            # Association objects: at most one for the object and each of the others.
            keys: list[Any] = [table.primary_key]
            keys += [part for part in table.constraints if isinstance(part, UniqueConstraint)]
            keys += [index for index in table.indexes if index.unique]
            for columns in (set(key.columns) for key in keys):
                if own < columns and all(column.foreign_keys for column in columns):
                    return table, columns
    return None, set()


def _keys_of(mapper: Mapper[Any], one: Any) -> list[Any]:
    """The columns of the key of a mapped class, or of that by another name."""

    return [
        getattr(one, mapper.get_property_by_column(column).key) for column in mapper.primary_key
    ]


def _parts(given: Iterable[Any]) -> Iterator[Any]:
    """All that some tables, columns and conditions consist of."""

    return (part for one in given for part in visitors.iterate(one))


def _follows(column: Any) -> bool:
    """Whether a column says nothing: the time of the last write, or what the database computes."""

    return (
        getattr(column, "onupdate", None) is not None
        or getattr(column, "server_onupdate", None) is not None
        or getattr(column, "computed", None) is not None
    )


def fetch_among(
    execute: Callable[[Select[Any]], Any],
    query: Select[Any],
    columns: Sequence[Any],
    values: Collection[tuple[Any, ...]],
    of: Sequence[Any] | None = None,
) -> list[Any]:
    """The rows of a query that have one of these combinations of values in some columns.

    ``of`` has the columns that the values are from, if it is not these. The result has all of
    the rows, or one more than anybody looks at.
    """

    rows: list[Any] = []
    waiting, types = iter(values), [column.type for column in of or columns]
    while some := [*islice(waiting, _AT_ONCE // len(columns))]:
        if len(columns) == 1:
            given = [value for (value,) in some]
            among = columns[0].in_(bindparam(None, given, types[0], expanding=True))
        else:
            # Not every database can compare several columns with a list.
            among = sqlalchemy.or_(
                *(
                    sqlalchemy.and_(
                        *(
                            column == bindparam(None, value, kind)
                            for column, value, kind in zip(columns, one, types, strict=True)
                        )
                    )
                    for one in some
                )
            )
        found = execute(query.where(among))
        rows += found.fetchmany(_MOST_ROWS + 1 - len(rows))
        found.close()
        if len(rows) > _MOST_ROWS:
            break
    return rows


def _is_keyed(columns: Iterable[Any], like: Iterable[Any]) -> list[Any]:
    return [
        column == bindparam(f"key_{index}", type_=own.type)
        for index, (column, own) in enumerate(zip(columns, like, strict=True))
    ]


def _keyed(values: Iterable[Any]) -> dict[str, Any]:
    return {f"key_{index}": value for index, value in enumerate(values)}


def _each(
    connection: Any,
    query: Select[Any],
    keys: Sequence[Any],
    key_of: Callable[[Any], tuple[Any, ...]],
    identities: Collection[tuple[Any, ...]],
) -> dict[tuple[Any, ...], Any]:
    """The rows with some keys, locked as for a delete, each by the key that it is asked for by."""

    asked, query = {*identities}, query.with_for_update()

    def fetch(some: Collection[tuple[Any, ...]]) -> Sequence[Any]:
        return fetch_among(connection.execute, query, keys, some)

    found = {key_of(row): row for row in fetch(asked)}
    others = asked - found.keys()
    if not found.keys() <= asked or (found and others and fetch(others)):
        # What is one key to the database can be two here.
        found.update((identity, row) for identity in others for row in fetch([identity]))
    return {identity: found[identity] for identity in identities if identity in found}


class Rows:
    """How the objects of one mapped class are read for one schema."""

    def __init__(self, schema: ColumnsSchema, mapper: Mapper[Any]) -> None:
        self.schema, self.mapper = schema, mapper
        self._selected: list[Any] = []
        # Where the row has the value of each attribute, or the query for it.
        self._attributes: dict[str, int | Related] = {
            name: Related(name, prepared.given, mapper)
            if isinstance(prepared.given, RelatedValues)
            else self._at(_column(prepared.given))
            for name, prepared in schema._prepared.items()
        }
        self.keys = [self._at(column) for column in mapper.primary_key]
        # What tells its objects from those of other classes in the same tables.
        self._kind = (
            self._at(mapper.polymorphic_on)
            if mapper.single and mapper.polymorphic_on is not None
            else None
        )
        self._related_keys = {
            name: [self._at(column) for column in how.columns]
            for name, how in self._attributes.items()
            if isinstance(how, Related)
        }
        # What the object has in memory of its row when it is loaded.
        self.loaded: dict[str, int] = {}
        # Of what is no attribute of the resource: the columns that are compared.
        self.fields: dict[str, int] = {}
        # And those of which only the session knows whether the code has changed
        # them: a column that is not loaded with the others, or that has another
        # value after every change.
        self.heard: set[str] = set()
        # What the mapped class calls that which an attribute is read from, the tables
        # of the other rows that it is read from, and what needs no other name.
        self._sources: dict[str, str] = {}
        self._others: dict[str, set[str]] = {}
        self._told: set[str] = set()
        self._sort_columns()
        self.table = name_of(mapper.primary_key[0].table)
        self.tables = {*map(name_of, tables_with(schema, mapper))}
        # The columns of a row that a write is about to change. Nobody else can,
        # until the transaction ends.
        self.statement = (
            sqlalchemy.select(*self._selected)
            .select_from(mapper.persist_selectable)
            .where(*_is_keyed(mapper.primary_key, mapper.primary_key))
            .with_for_update(key_share=True)
        )
        # The same lock for session.refresh(), which joins the tables of the
        # subclasses if the class says so. PostgreSQL locks no row that such a
        # join may not have.
        self.lock = {
            "key_share": True,
            "of": [next(iter(table.columns)) for table in mapper.tables],
        }

    def _at(self, column: Any) -> int:
        for index, other in enumerate(self._selected):
            if other is column:
                return index
        self._selected.append(column)
        return len(self._selected) - 1

    def _sort_columns(self) -> None:
        mapper, schema, tables = self.mapper, self.schema, set(self.mapper.tables)
        stored = {
            prop.key: prop
            for prop in mapper.column_attrs
            if isinstance(prop.columns[0], Column) and prop.columns[0].table in tables
        }
        sources, told = self._sources, self._told
        reads: set[str] = set()
        for name, prepared in schema._prepared.items():
            given = prepared.given
            if isinstance(given, RelatedValues):
                link = _relationship(given)
                others = map(_table_of, _tables_of(given.column))
                self._others[name] = {*map(name_of, others)}
                if link is not None:
                    self._others[name].add(name_of(link.secondary))
                    sources[name] = link.key
                    if not link.viewonly:
                        reads.add(link.key)
                    if not given.conditions and [given.column] == [*link.mapper.primary_key]:
                        told.add(link.key)
                continue
            column = _column(given)
            source = next((key for key, prop in stored.items() if column in prop.columns), None)
            if source is not None:
                sources[name] = source
                told.add(source)
        for key, prop in stored.items():
            column = prop.columns[0]
            if not prop.deferred:
                self.loaded[key] = self._at(column)
            if (
                key in told
                # Another key is another identifier, and the others change with
                # every write, or with what they are computed from.
                or any(part.primary_key for part in prop.columns)
                or column is mapper.version_id_col
                or column.computed is not None
            ):
                continue
            if prop.deferred or column.onupdate is not None or column.server_onupdate is not None:
                self.heard.add(key)
            else:
                self.fields[key] = self.loaded[key]
        # What is another value of the resource or of its row, by its name in the class.
        self.own = frozenset(stored) | reads

    @cached_property
    def links(self) -> list[Link]:
        """The relationships to many rows, which a write can change beside the row.

        Another one row is another value in a column.
        """

        many = [prop for prop in self.mapper.relationships if prop.direction is not MANYTOONE]
        links = map(Link, many)
        return [link for link in links if not (link.is_plain and link.name in self._told)]

    @cached_property
    def reads(self) -> dict[str | None, Reads]:
        """What depends on other rows: attributes by their names, and the row itself.

        The database changes that by the rules of its foreign keys.
        """

        tables = tables_with(self.schema, self.mapper)
        row = Reads([*tables, *(column for table in tables for column in table.c)])
        for table in self.tables:
            # Of what is done to it there, a block hears anyway.
            row.forget(table)
        reads: dict[str | None, Reads] = {None: row}
        for name, how in self._attributes.items():
            if isinstance(how, Related):
                reads[name] = Reads(how.parts)
            elif not isinstance(self._selected[how], Column):
                reads[name] = Reads([self._selected[how]])
        return reads

    @cached_property
    def watched(self) -> Names:
        """The tables in which a statement can change the row, or what is read beside it."""

        beside = (*self.reads.values(), *(link.reads for link in self.links))
        tables = (table for reads in beside for table in reads.tables.values())
        return Names([*tables_with(self.schema, self.mapper), *tables])

    @cached_property
    def unclear(self) -> str | None:
        """A name that would mean two things among those that a write changes."""

        attributes, sources = self.schema.attributes, self._sources
        for name in (*self.fields, *self.heard):
            if name == "id" or name in attributes and sources.get(name) != name:
                return name
        for link in self.links:
            # An attribute can have the name if it is about the same rows, by whatever relationship.
            if link.name in attributes and link.rows.isdisjoint(self._others.get(link.name, ())):
                return link.name
        return None

    # -- One row ----------------------------------------------------------------

    def read(self, connection: Any, identity: Iterable[Any]) -> Sequence[Any] | None:
        """The row with a key as it is now, which nobody else changes before the transaction ends.

        Not through the session: what an application adds to its queries, such
        as a condition for those not deleted, would leave out what is there.
        """

        return cast(
            "Sequence[Any] | None",
            connection.execute(self.statement, _keyed(identity)).first(),
        )

    def read_all(
        self, connection: Any, identities: Collection[tuple[Any, ...]]
    ) -> dict[tuple[Any, ...], Sequence[Any]]:
        """The rows with some keys as they are now, each by its key. Others are left out.

        They are locked as for a delete, so that nobody has a new row refer to one of them.
        """

        query = sqlalchemy.select(*self._selected).select_from(self.mapper.persist_selectable)
        return _each(connection, query, self.mapper.primary_key, self.key_of, identities)

    def key_of(self, row: Sequence[Any]) -> tuple[Any, ...]:
        """The key of a row, in the form that the database gives it."""

        return tuple(row[at] for at in self.keys)

    def related(self) -> Iterator[Related]:
        """The attributes that are values of other rows."""

        return (how for how in self._attributes.values() if isinstance(how, Related))

    def key_for(self, name: str, row: Sequence[Any]) -> tuple[Any, ...]:
        """By what the query for such an attribute knows an object. It is empty for any other."""

        return tuple(row[at] for at in self._related_keys.get(name, ()))

    def is_one(self, row: Sequence[Any]) -> bool:
        """Whether a row is that of an object of the class, and not of another that shares it."""

        return self._kind is None or any(
            row[self._kind] == one.polymorphic_identity for one in self.mapper.self_and_descendants
        )

    def stored(
        self, connection: Any, identities: Collection[tuple[Any, ...]]
    ) -> dict[tuple[Any, ...], Any]:
        """The keys of some objects as the database gives them, each by the one that is given.

        That is by the table which has a row for an object of any class. Others are left out.
        """

        query = sqlalchemy.select(*self._first.primary_key)
        query = query.select_from(self._first.persist_selectable)
        return _each(connection, query, self._first.primary_key, tuple, identities)

    @cached_property
    def _first(self) -> Mapper[Any]:
        """The class whose table has a row for each object that has one in the others."""

        one = self.mapper
        while one.inherits is not None and not one.concrete:
            one = one.inherits
        return one

    def left_of(
        self, connection: Any, identities: Collection[tuple[Any, ...]]
    ) -> Collection[tuple[Any, ...]]:
        """Those of some objects that have lost a row, but not the one that all classes share."""

        is_one_row = self._first.local_table is self.mapper.local_table
        return () if is_one_row else self.stored(connection, identities)

    def resource(
        self, row: Sequence[Any], related: Callable[[Related, dict[str, Any]], object]
    ) -> Resource:
        """What a row is to the policies. ``related`` runs the query for a value of other rows."""

        return self._resource(
            {
                name: related(how, _keyed(row[at] for at in self._related_keys[name]))
                if isinstance(how, Related)
                else row[how]
                for name, how in self._attributes.items()
            },
            [*self.key_of(row)],
        )

    def changed(self, before: Sequence[Any], after: Sequence[Any], dialect: Any) -> set[str]:
        """The names of the columns beside the attributes that two rows differ in."""

        keys = (("id", at) for at in self.keys)
        return self._differing((*self.fields.items(), *keys), before, after, dialect)

    def is_same(self, before: Sequence[Any], after: Sequence[Any], dialect: Any) -> bool:
        """Whether two rows are the same, but for what follows every write."""

        held = (at for at in self._attributes.values() if isinstance(at, int))
        places = [(at, at) for at in (*self.fields.values(), *held)]
        return not self._differing(places, before, after, dialect)

    def _differing(
        self,
        places: Iterable[tuple[_Name, int]],
        before: Sequence[Any],
        after: Sequence[Any],
        dialect: Any,
    ) -> set[_Name]:
        return {
            name
            for name, at in places
            if not _is_same(self._selected[at].type, before[at], after[at], dialect)
        }

    def stale(self, state: InstanceState[Any], row: Sequence[Any], dialect: Any) -> list[str]:
        """What an object does not have as the row has it."""

        held, version = state.dict, self.mapper.version_id_col
        names = [
            name
            for name, at in self.loaded.items()
            if name not in held
            or not _is_same(self._selected[at].type, held[name], row[at], dialect)
        ]
        if names and version is not None:
            # refresh() reads it in the same row if it locks that.
            key = self.mapper.get_property_by_column(version).key
            names += [key] if key not in names else []
        return names

    def _resource(self, stored: dict[str, Any], key: list[Any]) -> Resource:
        if IDENTIFIER in stored:
            identifier = stored.pop(IDENTIFIER)
        elif None in key:
            identifier = None
        elif len(key) > 1:
            identifier = json.dumps([str(part) for part in key])
        else:
            identifier = key[0] if isinstance(key[0], str | int | uuid.UUID) else str(key[0])
        return self.schema.resource(stored, identifier)

    # -- One object ---------------------------------------------------------------

    @cached_property
    def _names(self) -> dict[str, str]:
        """What the object has each attribute under that is no value of other rows."""

        names = {}
        for name, prepared in self.schema._prepared.items():
            given = prepared.given
            if isinstance(given, RelatedValues):
                continue
            if isinstance(given, QueryableAttribute):
                names[name] = given.key
            elif isinstance(given, Column):
                names[name] = self.mapper.get_property_by_column(given).key
            else:
                raise ValueError(
                    f"{name!r} is an expression, which only the database can evaluate."
                )
        return names

    def _held(self, instance: object, columns: Iterable[Any]) -> list[Any]:
        prop = self.mapper.get_property_by_column
        return [getattr(instance, prop(column).key) for column in columns]

    def resource_of(self, instance: object, state: InstanceState[Any]) -> Resource:
        """What an object is to the policies, by what it has in memory."""

        stored = {name: getattr(instance, held) for name, held in self._names.items()}
        for name, how in self._attributes.items():
            if isinstance(how, Related):
                if state.session is None or not state.persistent:
                    raise ValueError(
                        f"{name!r} is a value of other rows, and this "
                        f"{self.mapper.class_.__name__} is not a stored object of a session."
                    )
                stored[name] = how.ask(state.session, _keyed(self._held(instance, how.columns)))
        return self._resource(stored, self._held(instance, self.mapper.primary_key))


def _is_same(column_type: Any, one: Any, other: Any, dialect: Any) -> bool:
    """Whether two values of a column are the same, as Python has them or as they are stored.

    An array of numbers, such as an embedding, is one that Python cannot say it
    of. What cannot be compared in either form has changed.
    """

    with suppress(Exception):
        if _alike(one, other):
            return True
    with suppress(Exception):
        write = column_type.dialect_impl(dialect).bind_processor(dialect)
        return write is not None and _alike(write(one), write(other))
    return False

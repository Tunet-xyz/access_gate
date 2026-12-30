"""What one row, or one object, of a mapped class is to the policies.

Private to the adapter for SQLAlchemy, which offers :func:`object_resource`.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterable, Sequence
from contextlib import suppress
from functools import cached_property
from typing import Any, cast

import sqlalchemy
from sqlalchemy import Column, Select, bindparam, true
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
from .sqlalchemy import IDENTIFIER, ColumnsSchema, RelatedValues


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


def _is_described(schema: ColumnsSchema, mapper: Mapper[Any]) -> bool:
    tables = set(mapper.tables)
    for prepared in schema._prepared.values():
        owner = _owner(prepared.given)
        if not prepared.tables <= tables or not (owner is None or mapper.isa(owner)):
            return False
    return bool(schema._prepared)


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
    return prop.columns[0] if isinstance(prop, ColumnProperty) else given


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
        if isinstance(getattr(rows, "property", None), RelationshipProperty):
            # Other objects can be related to one of the same class.
            parent: Any = aliased(rows.parent.entity, flat=True)
            relationship = getattr(parent, rows.key)
            counts = sqlalchemy.and_(true(), *given.conditions)
            exists = relationship.any(counts) if given.many else relationship.has(counts)
            # The columns of the object that tell which one it is.
            self.columns = tuple(rows.parent.primary_key)
            keys = [
                getattr(parent, rows.parent.get_property_by_column(column).key)
                for column in self.columns
            ]
        else:
            parent = sqlalchemy.inspect(rows).selectable
            # A null adds nothing to a list.
            exists = given.exists(given.column.is_not(None))
            self.columns = tuple(parent.primary_key)
            keys = list(self.columns)
        test = next(part for part in visitors.iterate(exists) if isinstance(part, Select))
        # Not the mapped attribute, for which SQLAlchemy 2.0 adds what the test has not.
        statement: Select[Any] = test.with_only_columns(_column(given.column)).select_from(parent)
        statement = statement.where(*_is_keyed(keys, self.columns))
        self.statement = statement if given.many else statement.limit(2)
        # A session chooses its database by this class, which has to be the one
        # that a list is of. SQLAlchemy 2.1 has that of the other rows here.
        told: Any = getattr(self.statement, "_propagate_attrs", None)
        if told:
            self.statement._propagate_attrs = told.union({"plugin_subject": mapper})

    def read(self, results: Any) -> object:
        """The value of the attribute, from what the query has found."""

        values = results.scalars()
        if not self.many:
            found = values.all()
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
                    values.close()
                    break
        try:
            return sorted(held)
        except TypeError:
            return sorted(held, key=repr)


def _is_keyed(columns: Iterable[Any], like: Iterable[Any]) -> list[Any]:
    return [
        column == bindparam(f"key_{index}", type_=own.type)
        for index, (column, own) in enumerate(zip(columns, like, strict=True))
    ]


def _keyed(values: Iterable[Any]) -> dict[str, Any]:
    return {f"key_{index}": value for index, value in enumerate(values)}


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
        # value after every change, and the relationships to other rows.
        self.heard: set[str] = set()
        self._sort_columns()
        self.table = name_of(mapper.primary_key[0].table)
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
        # The names that the mapped class has for what the attributes are read from.
        sources: dict[str, str] = {}
        told: set[str] = set()
        reads: set[str] = set()
        for name, prepared in schema._prepared.items():
            given = prepared.given
            if isinstance(given, RelatedValues):
                prop = getattr(given.rows, "property", None)
                if isinstance(prop, RelationshipProperty):
                    sources[name] = prop.key
                    if not prop.viewonly:
                        reads.add(prop.key)
                    if not given.conditions and [given.column] == [*prop.mapper.primary_key]:
                        told.add(prop.key)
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
        self.heard.update(
            link.key
            for link in mapper.relationships
            # Another one row is another value in a column.
            if link.direction is not MANYTOONE and not link.viewonly and link.key not in told
        )
        # What is another value of the resource or of its row, by its name in the class.
        self.own = frozenset(stored) | reads
        # A name that would mean two things among those that a write changes.
        self.unclear = next(
            (
                name
                for name in (*self.fields, *self.heard)
                if name == "id" or name in schema.attributes and sources.get(name) != name
            ),
            None,
        )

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
            [row[at] for at in self.keys],
        )

    def changed(self, before: Sequence[Any], after: Sequence[Any], dialect: Any) -> set[str]:
        """The names of the columns beside the attributes that two rows differ in."""

        return {
            name
            for name, at in self.fields.items()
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
                stored[name] = how.read(
                    ask(state.session, how, _keyed(self._held(instance, how.columns)))
                )
        return self._resource(stored, self._held(instance, self.mapper.primary_key))


def ask(session: Session, how: Related, keyed: dict[str, Any]) -> Any:
    """Run the query for a value of other rows, as the lists of the application are.

    Through the session, so that a condition which the application adds to its
    queries, such as one for the shares that are not deleted, holds here too. It
    does not store what is pending.
    """

    # The option of a statement does not do that for tables without a class in SQLAlchemy 2.1.
    with session.no_autoflush:
        return session.execute(how.statement, keyed, bind_arguments={"mapper": how.mapper})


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

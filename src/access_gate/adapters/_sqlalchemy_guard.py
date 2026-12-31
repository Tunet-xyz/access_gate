"""A guard that lets nobody store what nobody decides, for some tables of a database.

Private to the adapter for SQLAlchemy, which has the public name.

Each statement of an engine is looked at before it is sent. One that writes to a
table of the guard has to come from the block of a write that decides the rows of
that table, over the same connection. What the block makes of it is the matter of
the block.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field, replace
from itertools import count
from typing import TYPE_CHECKING, Any, Final
from weakref import WeakKeyDictionary

import sqlalchemy
from sqlalchemy import (
    Connection,
    Engine,
    FromClause,
    Join,
    MetaData,
    SelectBase,
    Table,
    TableClause,
    and_,
    event,
    true,
)
from sqlalchemy.orm import MANYTOONE, Mapper, RelationshipProperty

from ._guards import Marks, Scope, place, reason_of
from ._sqlalchemy_objects import ANY, Names, Reads, _column, _parts, _relationship, name_of
from ._sqlalchemy_writes import HEARING, _Writing, _written_by, _written_in, tables_of
from ._statements import bare, may_change, read, shown
from .sqlalchemy import (
    ColumnsSchema,
    RelatedValues,
    _compared,
    _queries_in,
    _tables_of,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger("access_gate.adapters.sqlalchemy")

# A schema, a mapped class or one that such classes inherit from, a table, or all of a MetaData.
# To a type checker the __table__ of a class is any FromClause.
Guarded = ColumnsSchema | type[Any] | FromClause | MetaData

_LIBRARIES: Final = frozenset(
    {"access_gate", "asyncio", "contextlib", "greenlet", "sqlalchemy", "sqlmodel", "threading"}
)
_BY_ITSELF: Final = (
    "Nobody decides what this statement stores in {table!r} ({what}), so it is not sent: "
    "{statement!r}. {instead}"
)
_WITH_OTHERS: Final = (
    "Nobody decides what the database deletes or changes in {table!r} ({what}) with the rows that "
    "this statement deletes or changes, so it is not sent: {statement!r}. {instead}"
)
_INSTEAD: Final = (
    "Put the code that sends it into a block of a GuardedWrite with a schema{of} that has an "
    "attribute from this table. If nobody has to decide it, use a block of the guard's exempt() "
    "with the reason."
)
_OF_ITSELF: Final = " for {}, or with one for what the rows refer to"


@dataclass(slots=True, eq=False)
class _Guarded:
    """A table, and which objects its rows are, or belong to."""

    table: Any
    # What it is called in a message, and what a schema is for that decides its rows, whatever
    # its attributes are. There can be none.
    what: str
    of: str
    # The classes that have it between their objects and others.
    owners: list[Mapper[Any]] = field(default_factory=list)
    # Whether it is given as a table. Then these are all that do.
    is_bare: bool = False


@dataclass(slots=True, eq=False)
class _Tables:
    """What a guard is about, as long as there are no more classes and tables than now."""

    known: tuple[int, ...]
    # Those that a statement has to be read for.
    names: Names
    # For each of them what is guarded, and what a statement has to do there to change that.
    # That is whatever it does to a table that is guarded itself.
    counts: dict[str, list[tuple[_Guarded, frozenset[str] | None]]]
    # What each statement does that SQLAlchemy keeps, to send it again.
    written: WeakKeyDictionary[Any, list[_Writing]] = field(default_factory=WeakKeyDictionary)


class WriteGuard:
    """Refuses whatever would be stored in some tables of a database without a decision.

    Give it the engine, and the schemas that your writes have, mapped classes, tables, or
    your base class for all the tables of its ``MetaData``::

        guard = WriteGuard(engine, DOCUMENTS, Share)

    From then on a statement of that engine that writes to one of these tables raises
    ``RuntimeError`` before it is sent, whoever sends it, unless it comes from a block of a
    :class:`GuardedWrite` that decides these rows: one whose schema describes them, or has an
    attribute from them. A class that is not mapped itself means all that inherit from it.
    ``except_for`` names what is left out. With ``report_only=True`` the guard logs what it
    would refuse.

    What belongs to the objects of a class is guarded with it. That is what refers to them in
    the tables between them and others, by its relationships with a ``secondary``, which any
    block for the class decides, and in the tables that an attribute of the schema is from.
    """

    def __init__(
        self,
        engine: Engine | AsyncEngine,
        *guarded: Guarded,
        except_for: Iterable[Guarded] = (),
        report_only: bool = False,
    ) -> None:
        found: Any = getattr(engine, "sync_engine", engine)
        if not isinstance(found, Engine):
            raise TypeError("A guard requires an Engine or an AsyncEngine of SQLAlchemy.")
        if not guarded:
            raise TypeError(
                "Say what to guard: schemas of columns_schema(), mapped classes, tables, or a "
                "MetaData for all of its tables."
            )
        if isinstance(except_for, ColumnsSchema | type | Table | MetaData):
            raise TypeError("except_for takes a list of mapped classes, tables or schemas.")
        self._guarded, self._except_for = guarded, tuple(except_for)
        self._report_only = report_only
        for one in (*self._guarded, *self._except_for):
            _check(one)
        for one in self._except_for:
            _check_left_out(one)
        # Where an application can add tables without a class.
        self._listed = [one for one in map(_metadata_of, guarded) if one is not None]
        self._tables: _Tables | None = None
        while (behind := getattr(found, "_proxied", None)) is not None:
            # An engine with other options sends its statements by this one.
            found = behind
        event.listen(found, "before_cursor_execute", self._hear)

    def exempt(self, reason: str) -> _Exemption:
        """A block, or a decorator, in which nobody has to decide what is stored.

        The reason is for whoever reads the code::

            with guard.exempt("The nightly import checks each row by itself."):
                import_documents()
        """

        return _Exemption(self, reason_of(reason))

    # -- What it guards ----------------------------------------------------------------

    def _about(self) -> _Tables:
        known = (_MAPPED[0], *(len(metadata.tables) for metadata in self._listed))
        if self._tables is None or self._tables.known != known:
            self._tables = self._find(known)
        return self._tables

    def _find(self, known: tuple[int, ...]) -> _Tables:
        left_out = Names(table for given in self._except_for for table in _own_tables(given))
        found: dict[str, _Guarded] = {}
        for one in sorted(
            (one for given in self._guarded for one in _guarded_by(given)),
            # What a class says of a table counts, and not that it is one of many.
            key=lambda one: one.is_bare,
        ):
            first = found.setdefault(name_of(one.table), replace(one, owners=[]))
            first.owners += one.owners
        tables, counts = {}, dict[str, list[tuple[_Guarded, frozenset[str] | None]]]()
        for name, one in found.items():
            if left_out.of(one.table):
                continue
            tables[name] = one.table
            # The table of a statement is told of first.
            counts.setdefault(name, []).insert(0, (one, None))
            # And what the database does there by the rule of a foreign key.
            reads = Reads([one.table, *one.table.c])
            for other, does in reads.counts.items():
                if other != name:
                    tables.setdefault(other, reads.tables[other])
                    counts.setdefault(other, []).append((one, frozenset(does)))
        return _Tables(known, Names(tables.values()), counts)

    # -- What is sent ------------------------------------------------------------------

    def _hear(
        self, connection: Connection, cursor: object, text: str, values: object, *more: Any
    ) -> None:
        if not may_change(text) or self in _EXEMPT.get():
            return
        context, database = more[0], connection.dialect.name
        compiled = getattr(context, "compiled", None)
        if compiled is None or context.is_text or context.isddl:
            # As somebody has written it.
            found = read(text, database)
            if not found.writings:
                return
            about = self._about()
            written = [*_written_in(found, about.names)]
        else:
            about = self._about()
            kept = about.written.get(compiled)
            if kept is None:
                given = compiled.column_keys or ()
                kept = [*_written_by(compiled.statement, given, about.names, database)]
                about.written[compiled] = kept
            written = kept
        for name, does in written:
            for one, counts in about.counts[name]:
                if (
                    counts is None or does is None or ANY in does or not counts.isdisjoint(does)
                ) and not _is_decided(one, connection):
                    message = _BY_ITSELF if counts is None else _WITH_OTHERS
                    self._refuse(message, one, bare(text, database))

    def _refuse(self, message: str, one: _Guarded, text: str) -> None:
        told = message.format(
            table=name_of(one.table),
            what=one.what,
            statement=shown(text),
            instead=_INSTEAD.format(of=_OF_ITSELF.format(one.of) if one.of else ""),
        )
        if not self._report_only:
            raise RuntimeError(told)
        logger.warning("A guard would refuse this, sent by %s: %s", _place(), told)


class _Exemption(Scope):
    """A block in which a guard is open."""

    def __init__(self, guard: WriteGuard, reason: str) -> None:
        self._guard, self.reason = guard, reason

    def _begin(self) -> None:
        _EXEMPT.add(self._guard)

    def _end(self) -> None:
        _EXEMPT.remove(self._guard)


# The guards that are open in the code that is running.
_EXEMPT: Final = Marks[WriteGuard]("access_gate_exemptions")


def _is_decided(one: _Guarded, connection: Connection) -> bool:
    """Whether a block that is open decides the rows of a table, as far as it is about them."""

    return any(
        block.is_open()
        and (
            block.is_about(one.table)
            or bool(linked_to(block.schema).of(one.table))
            or any(_is_told(one, mapper) for mapper in block.mappers())
        )
        for block in HEARING.get(connection, ())
    )


def _is_told(one: _Guarded, mapper: Mapper[Any]) -> bool:
    """Whether a block about the objects of a class tells all that the rows of a table hold.

    It does so for a table between these and others, if they are links of the class, whatever
    its schema reads. Of other objects it would tell only which they are, by a relationship.
    """

    if one.owners or not one.is_bare:
        # Those of a subclass too, for a block that is about any of them.
        if not any(mapper.isa(owner) or owner.isa(mapper) for owner in one.owners):
            return False
    return any(
        name_of(link.table) == name_of(one.table) for link in _between(mapper).links if link.owners
    )


def _place() -> str:
    found = place(_LIBRARIES)
    greenlet: Any = sys.modules.get("greenlet")
    if not found and greenlet is not None:
        # The statements of an asynchronous session are sent beside the code that awaits them.
        parent = greenlet.getcurrent().parent
        found = "" if parent is None else place(_LIBRARIES, parent.gr_frame)
    return found


# -- Tables -----------------------------------------------------------------------------------

# Another number with each class that is mapped, as it can inherit from one that a guard has.
# None comes twice, even if two threads map classes at once.
_NUMBERS: Final = count(1)
_MAPPED: Final = [0]


@event.listens_for(Mapper, "after_mapper_constructed")
def _count(*_: object) -> None:
    _MAPPED[0] = next(_NUMBERS)


def _mapper_of(given: object) -> Mapper[Any] | None:
    found = sqlalchemy.inspect(given, raiseerr=False) if isinstance(given, type) else None
    return found if isinstance(found, Mapper) else None


def _metadata_of(given: object) -> MetaData | None:
    """What has all tables that are given: itself, or as the base class of all that are mapped."""

    if isinstance(given, type) and _mapper_of(given) is None:
        # Not one that it has from there itself.
        given = vars(given).get("metadata")
    return given if isinstance(given, MetaData) else None


def _heirs(given: Any) -> Iterator[Mapper[Any]]:
    """The mapped classes that inherit from one that is not mapped, without their subclasses."""

    for one in given.__subclasses__():
        mapper = _mapper_of(one)
        yield from _heirs(one) if mapper is None else (mapper,)


def _check(given: object) -> None:
    if isinstance(given, ColumnsSchema):
        tables_of(given)
    elif isinstance(given, Table) or _metadata_of(given) is not None:
        return
    elif not isinstance(given, type) or given is object:
        raise TypeError(
            "A guard takes schemas of columns_schema(), mapped classes, tables, and a MetaData or "
            f"the base class that has it, not {given!r}."
        )
    elif _mapper_of(given) is None and next(_heirs(given), None) is None:
        raise TypeError(
            f"{given.__name__} is not mapped to a table, and no mapped class inherits from it. "
            "Make the guard after the classes that it is about."
        )


def _check_left_out(given: Guarded) -> None:
    mapper = _mapper_of(given)
    if mapper is not None and mapper.single:
        raise ValueError(
            f"{mapper.class_.__name__} has no table of its own to leave out: it shares "
            f"{mapper.local_table.description!r}."
        )


def _own_tables(given: Guarded) -> Iterator[Any]:
    """The tables that something stands for in ``except_for``: not what is linked to a class."""

    metadata, mapper = _metadata_of(given), _mapper_of(given)
    if metadata is not None:
        yield from metadata.tables.values()
    elif isinstance(given, ColumnsSchema):
        yield from tables_of(given).tables.values()
    elif isinstance(given, Table):
        yield given
    elif mapper is None:
        for one in _heirs(given):
            yield from (heir.local_table for heir in one.self_and_descendants)
    else:
        yield mapper.local_table


def _guarded_by(given: Guarded) -> Iterator[_Guarded]:
    """The tables that are guarded with something."""

    metadata, mapper = _metadata_of(given), _mapper_of(given)
    if metadata is not None or isinstance(given, Table):
        # With the names of their classes, as far as these are known.
        names = _classes_of(given) if isinstance(given, type) else {}
        listed: Any = [given] if metadata is None else metadata.tables.values()
        for table in listed:
            name = names.get(table)
            yield _Guarded(table, name or "a table", name or repr(table.name), is_bare=True)
        return
    tables: list[Any] = []
    if isinstance(given, ColumnsSchema):
        mapper, tables = tables_of(given).mapper, [*tables_of(given).tables.values()]
    elif mapper is None:
        for one in _heirs(given):
            yield from _guarded_by(one.class_)
        return
    if mapper is not None:
        tables += (table for one in mapper.self_and_descendants for table in one.tables)
    whose = _whose(mapper, tables[0])
    for table in dict.fromkeys(tables):
        yield _Guarded(table, whose, whose)
    if mapper is not None:
        yield from _between(mapper).links
    if isinstance(given, ColumnsSchema):
        yield from linked_to(given).links


def _classes_of(given: type[Any]) -> dict[Any, str]:
    """The names of the mapped classes that inherit from one, by the table of each."""

    return {
        one.local_table: one.class_.__name__
        for heir in _heirs(given)
        for one in heir.self_and_descendants
        if not one.single
    }


def _whose(mapper: Mapper[Any] | None, table: Any) -> str:
    return repr(table.name) if mapper is None else mapper.class_.__name__


class _Links(Names):
    """Tables with rows that belong to an object, as long as no more classes are mapped."""

    def __init__(self, links: Iterable[_Guarded]) -> None:
        self.known = _MAPPED[0]
        by_table: dict[Any, _Guarded] = {}
        for one in links:
            by_table.setdefault(one.table, one)
        super().__init__(by_table)
        self.links = by_table.values()


_BETWEEN: Final[WeakKeyDictionary[Mapper[Any], _Links]] = WeakKeyDictionary()
_LINKED: Final = "linked"


def _between(mapper: Mapper[Any]) -> _Links:
    """The tables between the objects of a class and others, by the relationships that have them."""

    found = _BETWEEN.get(mapper)
    if found is None or found.known != _MAPPED[0]:
        found = _BETWEEN[mapper] = _Links(_links_of(mapper))
    return found


def _links_of(mapper: Mapper[Any]) -> Iterator[_Guarded]:
    for one in mapper.self_and_descendants:
        for prop in one.relationships:
            if prop.secondary is None:
                continue
            # That of a parent class belongs to its objects, too.
            name = prop.parent.class_.__name__
            # A join or a query can stand there as well. What it is made of are other objects.
            of, owners = (
                (name, [prop.parent]) if isinstance(prop.secondary, TableClause) else ("", [])
            )
            for table in _linked_by(prop):
                yield _Guarded(table, f"{name}.{prop.key}", of, owners)


def linked_to(schema: ColumnsSchema) -> _Links:
    """The tables with rows that belong to an object, by the attributes that are read from them."""

    found: _Links | None = schema._cache.get(_LINKED)
    if found is None or found.known != _MAPPED[0]:
        whose = _whose(tables_of(schema).mapper, tables_of(schema).one)
        found = schema._cache[_LINKED] = _Links(
            _Guarded(table, f"{name!r} of {whose}", "")
            for name, prepared in schema._prepared.items()
            if isinstance(prepared.given, RelatedValues)
            for table in _behind(prepared.given)
        )
    return found


def _behind(given: RelatedValues) -> Iterable[Any]:
    """The tables with the rows that refer to an object, by an attribute of a schema."""

    prop = _relationship(given)
    if prop is not None:
        return _linked_by(prop)
    # Those that a condition compares with the object, by its key if it does that with any. What
    # these refer to are other objects. If nothing is compared with it, nobody can tell.
    compared = [*_compared_with(given.parent, and_(true(), *given.conditions))]
    keys = {
        base for table in given.parent for key in table.primary_key for base in key.base_columns
    }
    by_key = [part for part in compared if not keys.isdisjoint(_named_in(part))]
    own = _tables_in(*given.parent)
    every = (_column(given.column), *given.conditions)
    found = _tables_in(*by_key) - own or _tables_in(*compared) - own or _tables_in(*every)
    for one in given.classes:
        if not found.isdisjoint(_tables_in(one.selectable)):
            # An object can have what it holds in another table than what refers to this one.
            found |= {table for heir in one.mapper.self_and_descendants for table in heir.tables}
    return found - own


def _compared_with(own: Collection[Any], condition: Any) -> Iterator[Any]:
    """The comparisons in a condition that name a column of the object, also those of a query."""

    for part in _compared(condition):
        if not _tables_of(part).isdisjoint(own):
            yield part
            continue
        for query in _queries_in(part):
            joins = (one for one in _parts(query.get_final_froms()) if isinstance(one, Join))
            for inner in (query.whereclause, *(join.onclause for join in joins)):
                if inner is not None:
                    yield from _compared_with(own, inner)


def _named_in(*expressions: Any) -> Iterator[Any]:
    """The columns and tables that some expressions name, and what the queries in them give."""

    waiting = [*expressions]
    while waiting:
        part = waiting.pop()
        yield from (part, *getattr(part, "base_columns", ()))
        waiting += part.selected_columns if isinstance(part, SelectBase) else part.get_children()


def _tables_in(*expressions: Any) -> set[Any]:
    """The tables that some expressions are about, also by another name."""

    named = (getattr(part, "table", part) for part in _named_in(*expressions))
    return {part for part in named if isinstance(part, TableClause)}


def _linked_by(prop: RelationshipProperty[Any]) -> Iterator[Any]:
    """The tables with the rows that refer to an object, of those that a relationship leads over.

    There is none if it is the object that refers to another. That can be what is between it
    and others, such as the owner of a document, who has a company.
    """

    keys = (key for _, column in prop.synchronize_pairs for key in column.base_columns)
    known = {getattr(key, "table", None) for key in keys}
    # Nobody can tell if a query computes the key, or if none has to be equal.
    is_known = bool(known) and all(isinstance(table, TableClause) for table in known)
    rows: Any = prop.secondary
    if rows is None:
        if prop.direction is MANYTOONE:
            return
        tables = [table for one in prop.mapper.self_and_descendants for table in one.tables]
        if not is_known or not known.isdisjoint(tables):
            # With all that such an object has in the tables of its classes.
            yield from tables
        # An aliased class can have a join in place of its table, and the key be in another.
        rows = prop.entity.selectable
    for part in _parts([rows]):
        if isinstance(part, TableClause) and (part in known or not is_known):
            yield part

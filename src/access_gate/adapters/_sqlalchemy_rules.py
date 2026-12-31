"""The objects that a statement for other rows is about as well.

Private to the adapter for SQLAlchemy. A database changes and deletes rows by
itself, by the rules of its foreign keys, such as ``ON DELETE CASCADE``. The
session is not told of what it does, so a block asks the database which rows
that will be, before it sends a statement. The classes say which rules there
are. A database can have others, or not follow them, so what it did is looked
at in the end.

And what an object is to the policies can be read from other rows. So a block
asks as well which objects have a value from those that a statement changes.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Hashable, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from functools import cached_property, partial
from itertools import product
from typing import Any, Final

import sqlalchemy
from sqlalchemy import (
    BindParameter,
    Column,
    ColumnClause,
    Delete,
    Insert,
    Join,
    PrimaryKeyConstraint,
    Select,
    SelectBase,
    Table,
    TextClause,
    UniqueConstraint,
    Update,
    true,
)
from sqlalchemy.exc import NoReferenceError
from sqlalchemy.orm import Mapper
from sqlalchemy.sql import operators, visitors
from sqlalchemy.sql.dml import UpdateBase
from sqlalchemy.sql.elements import BinaryExpression, BooleanClauseList, Null
from sqlalchemy.sql.selectable import FromGrouping

from ._sqlalchemy_objects import (
    _MOST_ROWS,
    ANY,
    REMOVES,
    Names,
    Reads,
    Related,
    _column,
    _kinds_of,
    _parts,
    _relationship,
    _table_of,
    fetch_among,
    name_of,
)
from .sqlalchemy import RelatedValues


@dataclass(frozen=True, eq=False)
class Rule:
    """A foreign key by which rows are changed or deleted with those that they refer to."""

    table: Any
    # Each of its columns, with the one to which it refers.
    columns: Sequence[tuple[Column[Any], Column[Any]]]
    on_delete: str
    on_update: str

    @cached_property
    def name(self) -> str:
        return name_of(self.table)

    @cached_property
    def to(self) -> str:
        """The name of the table to which it refers."""

        return name_of(self.columns[0][1].table)

    def does(self, how: Collection[str] | None) -> frozenset[str]:
        """What happens to its rows if that is done to those to which they refer.

        They are removed, or it sets some of their columns.
        """

        done, own = set[str](), {column.key for column, _ in self.columns}
        if self.on_delete and (how is None or REMOVES in how):
            done |= {REMOVES} if self.on_delete == "CASCADE" else own
        if self.on_update and (
            how is None or ANY in how or any(there.key in how for _, there in self.columns)
        ):
            done |= own
        return frozenset(done)


def _rules_of(table: Any) -> Iterator[Rule]:
    for constraint in getattr(table, "foreign_key_constraints", ()):
        # CASCADE, SET NULL and SET DEFAULT do something. RESTRICT and NO ACTION do not.
        asked = (str(given or "").upper() for given in (constraint.ondelete, constraint.onupdate))
        rules = [rule if rule == "CASCADE" else rule[:3] * (rule[:3] == "SET") for rule in asked]
        if any(rules):
            # Not one to a table that the application does not describe.
            with suppress(NoReferenceError):
                columns = [(key.parent, key.column) for key in constraint.elements]
                yield Rule(table, columns, *rules)


@dataclass(frozen=True, slots=True)
class Found:
    """Objects that refer to what a statement removes or changes, by one of the rules."""

    rule: Rule
    # The class whose rows are in that table, if it is known.
    mapper: Mapper[Any] | None
    does: frozenset[str]
    # The key of each, and the values by which it refers.
    objects: Mapping[tuple[Any, ...], tuple[Any, ...]]


class UnclearError(Exception):
    """It cannot be told which rows a statement changes, or what it makes of them."""


class TooManyError(UnclearError):
    """There are more rows than a block looks at."""


class Rules:
    """How the database changes the objects of a schema by itself, with rows they refer to.

    Or it is about rows that something of them is read from: ``reads`` says what counts there,
    and ``told`` which columns of these rows are asked for, in place of the key of an object.
    """

    def __init__(
        self,
        tables: Iterable[Any],
        mapper: Mapper[Any] | None,
        reads: Reads | None = None,
        told: Mapping[str, Sequence[str]] | None = None,
    ) -> None:
        own = {name_of(table): table for table in tables}
        # The tables with the objects.
        self.own, self._told = frozenset(own), told
        # The classes whose objects have a row there, each the one that all others inherit from.
        self._classes: dict[str, Mapper[Any]] = {}
        for one in () if mapper is None else mapper.base_mapper.self_and_descendants:
            for table in one.tables:
                self._classes.setdefault(name_of(table), one)
        if reads is None:
            columns = (column for table in own.values() for column in table.c)
            reads = Reads([*own.values(), *columns])
        # By the name of the table to which each refers.
        self._by: dict[str, list[Rule]] = {}
        self._counts = reads.counts
        for table in reads.tables.values():
            for rule in _rules_of(table):
                if rule.to in self._counts and self._matters(rule, rule.does(None)):
                    self._by.setdefault(rule.to, []).append(rule)
        if told is None:
            self._leave_out_parts()
        # The tables that a statement has to be heard for.
        self.tables = Names(reads.tables[name] for name in self._by)

    def _matters(self, rule: Rule, does: frozenset[str]) -> bool:
        """Whether that is done to an object, or to a row between that takes one along."""

        return not does.isdisjoint(self._counts[rule.name])

    def _leave_out_parts(self) -> None:
        """Leave out rows of a subclass that go with those of its parent, for the same object."""

        is_done = False
        while not is_done:
            is_done = True
            for name, rules in [*self._by.items()]:
                left = [rule for rule in rules if rule.name in self._by or not self._is_part(rule)]
                if left != rules:
                    is_done, self._by[name] = False, left
                if not left:
                    del self._by[name]

    def _is_part(self, rule: Rule) -> bool:
        keys = {column for column, _ in rule.columns}
        return {rule.name, rule.to} <= self.own and keys == {*rule.table.primary_key}

    def _next(
        self, name: str, how: Collection[str] | None
    ) -> Iterator[tuple[Rule, frozenset[str]]]:
        for rule in self._by.get(name, ()):
            does = rule.does(how)
            if self._matters(rule, does):
                yield rule, does

    def changed_by(self, name: str, how: Collection[str] | None) -> dict[str, set[str]]:
        """What may happen to the objects in each table if that is done to another.

        They are removed, or some of their columns are set.
        """

        found, waiting = dict[str, set[str]](), [(name, how)]
        while waiting:
            for rule, does in self._next(*waiting.pop()):
                if not does <= found.setdefault(rule.name, set()):
                    found[rule.name] |= does
                    waiting.append((rule.name, does))
        return {table: does for table, does in found.items() if table in self.own and does}

    def rows_with(
        self,
        connection: Any,
        name: str,
        columns: Sequence[str],
        keys: Collection[tuple[Any, ...]],
    ) -> list[Any]:
        """What others refer to in the rows that have one of the keys in some columns."""

        table = self.tables.tables[name]
        query = sqlalchemy.select(*(table.c[key] for key in self.referred(name)))
        named = [table.c[key] for key in columns]
        return fetch_among(connection.execute, query.with_for_update(), named, keys)

    def follow(
        self, connection: Any, name: str, how: frozenset[str], rows: Collection[Any]
    ) -> Iterator[Found]:
        """The objects that the database will change or delete, if that is done to some rows.

        ``rows`` has what others refer to in each. All are locked on the way, so
        that nobody adds one that refers to them before the statement is sent.
        Raises :class:`TooManyError` if there are too many.
        """

        waiting, asked = [(name, how, rows)], set[tuple[Rule, frozenset[str], Any]]()
        count = 0
        if len(rows) > _MOST_ROWS:
            raise TooManyError
        while waiting:
            there, done, rows = waiting.pop(0)
            at = {key: index for index, key in enumerate(self.referred(there))}
            for rule, does in self._next(there, done):
                own, to = zip(*rule.columns, strict=True)
                values = dict.fromkeys(tuple(row[at[column.key]] for column in to) for row in rows)
                new = [one for one in values if (rule, does, one) not in asked and None not in one]
                asked.update((rule, does, one) for one in new)
                if not new:
                    continue
                found = fetch_among(connection.execute, self._query(rule), own, new, of=to)
                count += len(found)
                if count > _MOST_ROWS:
                    raise TooManyError
                if rule.name in self.own and found:
                    begin = len(self.referred(rule.name))
                    end = begin + len(rule.columns)
                    objects = {tuple(row[end:]): tuple(row[begin:end]) for row in found}
                    yield Found(rule, self._classes.get(rule.name), does, objects)
                waiting.append((rule.name, does, found))

    def referred(self, name: str) -> list[str]:
        """The columns of a table to which the rules refer, by which rows are found."""

        rules = self._by.get(name, ())
        return [*dict.fromkeys(column.key for rule in rules for _, column in rule.columns)]

    def _query(self, rule: Rule) -> Select[Any]:
        """For the rows of a rule: to what others refer, to what they do, and which object it is."""

        columns = [rule.table.c[key] for key in self.referred(rule.name)]
        columns += [column for column, _ in rule.columns]
        rows, keys = self._rows(rule)
        return sqlalchemy.select(*columns, *keys).select_from(rows).with_for_update()

    def _rows(self, rule: Rule) -> tuple[Any, list[Any]]:
        """Where the rows of a rule are, and what is the key of an object there."""

        if rule.name not in self.own:
            return rule.table, []
        if self._told is not None:
            return rule.table, [rule.table.c[key] for key in self._told[rule.name]]
        one = self._classes.get(rule.name)
        if one is None:
            return rule.table, [*rule.table.primary_key]
        # A row of a subclass has the key of the object in what it is joined with.
        return one.persist_selectable, [*one.primary_key]

    def refers_to(
        self, connection: Any, rule: Rule, key: tuple[Any, ...]
    ) -> tuple[Any, ...] | None:
        """To what an object refers now, or ``None`` if it has lost its row."""

        rows, keys = self._rows(rule)
        query = sqlalchemy.select(*(column for column, _ in rule.columns)).select_from(rows)
        found = fetch_among(connection.execute, query.with_for_update(), keys, [key])
        return tuple(found[0]) if found else None


# -- What an object has from other rows -------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class _Way:
    """How rows of a table lead to the objects that have a value from them."""

    table: Any
    # The rows under another name, since an object can be linked to one of its own table.
    rows: Any
    # Columns of these rows, and what each is equal to: a column of the object, or of other rows
    # between them.
    columns: Sequence[str]
    to: Sequence[Any]
    # What is equal further on.
    where: Sequence[Any] = ()

    def over(self, table: Any, columns: Sequence[str], to: Iterable[str]) -> _Way:
        """How the rows of another table lead there, over these."""

        own = (self.rows.c[key] for key in self.columns)
        where = [one == other for one, other in zip(own, self.to, strict=True)]
        between = [self.rows.c[key] for key in to]
        return _Way(table, table.alias(), columns, between, [*where, *self.where])


class Holders:
    """The objects that have a value from other rows, found by what is done to those.

    ``given`` is what a schema says of an attribute: ``related()``, or an expression.
    """

    def __init__(self, name: str, given: Any, mapper: Mapper[Any] | None) -> None:
        self.name, self.related = name, None
        # By the names of the tables with the rows that it is read from, and what has to be
        # known of these rows.
        self._ways: dict[str, list[_Way]] = {}
        self._told: dict[str, list[str]] = {}
        if not isinstance(given, RelatedValues):
            # Nobody can tell whose value it is that changes.
            self.reads = Reads([given])
            return
        prop, conditions = _relationship(given), [*_conditions_of(given)]
        if mapper is not None:
            # Nor can they without the class that the objects are of.
            self.related = Related(name, given, mapper)
            source: Any = sqlalchemy.inspect(given.rows) if prop is None else prop.parent
            rows = getattr(source, "persist_selectable", source)
            self._query = sqlalchemy.select(*self.related.columns).select_from(rows)
        # The columns of other rows that refer to the object, and all that is read there. Of
        # what is done to the object itself, a block hears anyway.
        own = set[Any]()
        parts = [*_kinds_of(given), *(one.selectable for one in given.classes)]
        if prop is not None and prop.secondary is not None:
            parts.append(prop.secondary)
        for way in _ways_by(conditions):
            self._ways.setdefault(name_of(way.table), []).append(way)
            parts.append(way.table)
            if not way.where:
                own |= {way.table.c[key] for key in way.columns}
        for table, ways in self._ways.items():
            self._told[table] = [*dict.fromkeys(key for way in ways for key in way.columns)]
        for condition, is_own in conditions:
            columns = (part for part in _parts([condition]) if isinstance(part, ColumnClause))
            parts += [column for column in columns if not is_own(column)]
        if self._ways:
            self.reads = Reads(parts, own, given.parent)
            tables = (ways[0].table for ways in self._ways.values())
            self._rules = Rules(tables, None, self.reads, self._told)
        else:
            self.reads = Reads([given.exists(given.column.is_not(None)), given.column, *parts])

    def of(
        self,
        connection: Any,
        statement: Any,
        written: tuple[str, frozenset[str] | None],
        given: Sequence[Mapping[str, Any]],
        *,
        is_stored: bool,
    ) -> set[tuple[Any, ...]]:
        """The keys of the objects whose value a statement may change that writes to a table.

        Raises :class:`UnclearError` if that cannot be told, or if there are too many.
        """

        name, how = written
        table = _table_written(statement, name)
        if table is None or how is None or not self._ways:
            raise UnclearError
        asked = partial(_values_told, connection, statement, table, given, is_stored)
        rows, found = dict[str, set[tuple[Any, ...]]](), set[tuple[Any, ...]]()
        if name in self._told:
            rows[name] = asked(self._told[name])
        if self._rules.changed_by(name, how):
            referred = asked(self._rules.referred(name))
            for one in self._rules.follow(connection, name, how, referred):
                rows.setdefault(one.rule.name, set()).update(one.objects)
        elif name not in self._told:
            # The value is read from there, and nothing says of whom a row is.
            raise UnclearError
        for there, values in rows.items():
            told = self._told[there]
            for way in self._ways[there]:
                at = [told.index(key) for key in way.columns]
                linked = {tuple(one[index] for index in at) for one in values}
                found |= self._linked(connection, way, linked)
        return found

    def _linked(
        self, connection: Any, way: _Way, values: Iterable[tuple[Any, ...]]
    ) -> set[tuple[Any, ...]]:
        linked = [one for one in values if None not in one]
        of = [way.rows.c[key] for key in way.columns]
        query = self._query.where(*way.where)
        found = fetch_among(connection.execute, query, way.to, linked, of)
        if len(found) > _MOST_ROWS:
            raise TooManyError
        return {tuple(row) for row in found}


# What a value depends on, with a test whether a column in that is one of the object.
_Condition = tuple[Any, Callable[[Any], bool]]


def _ways_by(conditions: Sequence[_Condition]) -> list[_Way]:
    """The ways from all the rows that a value is read from. There are none if one is not clear.

    They are found by the columns that have to be equal. What else a condition asks can be so
    before a statement and not after it, or the other way round.
    """

    # Such columns, each with the rows that it is of: none for the object.
    equal: list[tuple[Any, Any, Any, Any]] = []
    for condition, is_own in conditions:
        for part in _all_of(condition):
            if isinstance(part, BinaryExpression) and part.operator is operators.eq:
                one, other = part.left, part.right
                if isinstance(one, Column) and isinstance(other, Column):
                    rows, others = (None if is_own(side) else side.table for side in (one, other))
                    equal += [(rows, one, others, other), (others, other, rows, one)]
    found, waiting = dict[Any, _Way](), [None]
    while waiting:
        there, linked = waiting.pop(0), dict[Any, list[tuple[str, Any]]]()
        for rows, column, others, to in equal:
            if others is there and rows not in found and isinstance(_table_of(rows), Table):
                linked.setdefault(rows, []).append((column.key, to))
        for rows, pairs in linked.items():
            table, columns = _table_of(rows), [key for key, _ in pairs]
            if there is None:
                to = [column.table.c[column.key] for _, column in pairs]
                found[rows] = _Way(table, table.alias(), columns, to)
            else:
                found[rows] = found[there].over(table, columns, [column.key for _, column in pairs])
            waiting.append(rows)
    for condition, is_own in conditions:
        for part in _parts([condition]):
            if (
                isinstance(part, SelectBase | TextClause)
                or getattr(part, "is_literal", False)
                or (isinstance(part, ColumnClause) and not is_own(part) and part.table not in found)
            ):
                return []
    return [*found.values()]


def _conditions_of(given: RelatedValues) -> Iterator[_Condition]:
    prop = _relationship(given)
    beside: list[Any] = [_column(given.column), sqlalchemy.and_(true(), *given.conditions)]
    if prop is None:
        for one in given.classes:
            beside += _joined_by(one.selectable)
        yield from (
            (condition, lambda column: column.table in given.parent) for condition in beside
        )
        return
    yield prop.primaryjoin, lambda column: "remote" not in column._annotations
    classes = {*prop.mapper.iterate_to_root(), *prop.mapper.self_and_descendants}
    beside += [prop.secondaryjoin, *(one.inherit_condition for one in classes)]
    # What is between can be a join of tables.
    beside += _joined_by(prop.secondary)
    yield from ((condition, lambda _: False) for condition in beside if condition is not None)


def _joined_by(selectable: Any) -> Iterator[Any]:
    """What joins the tables in which a class has its rows."""

    if isinstance(selectable, FromGrouping):
        # A join in a join has parentheses around it, if it is the second part of that.
        yield from _joined_by(selectable.element)
    if isinstance(selectable, Join):
        yield selectable.onclause
        yield from _joined_by(selectable.left)
        yield from _joined_by(selectable.right)


# -- What a statement says --------------------------------------------------------------------


def _table_written(statement: Any, name: str) -> Table | None:
    """The table that a statement writes to, if that has a name and is the only one."""

    table = getattr(statement, "table", None)
    if isinstance(table, Table) and name_of(table) == name:
        # WITH can have another one.
        if sum(isinstance(part, UpdateBase) for part in visitors.iterate(statement)) == 1:
            return table
    return None


# What a value is that only the database knows.
_UNKNOWN: Final[Any] = object()


def _values_told(
    connection: Any,
    statement: Any,
    table: Table,
    given: Sequence[Mapping[str, Any]],
    is_stored: bool,
    columns: Sequence[str],
) -> set[tuple[Any, ...]]:
    """What the rows have in some columns that a statement adds, changes or removes.

    That is what they have before it, and what they have after it.
    """

    own = [table.c[key] for key in columns]
    sets = [*_sets_told(statement, table, given)]
    if isinstance(statement, Insert):
        # ON CONFLICT DO UPDATE changes a row that is there, and so does INSERT OR REPLACE.
        is_changing = getattr(statement, "_post_values_clause", None) is not None
        if statement.select is not None or statement._prefixes or is_changing:
            raise UnclearError
        found = [tuple(_told_for(row, column) for column in own) for row in sets]
    else:
        found, asked = [], [(given, dict[str, Any]())]
        if any(not row.keys().isdisjoint(columns) for row in sets):
            asked = [([sent], row) for sent, row in zip(given, sets, strict=True)]
        for some, row in asked:
            before = _rows_named(connection, statement, table, some, own, is_stored)
            found += before
            found += [
                tuple(row.get(key, value) for key, value in zip(columns, one, strict=True))
                for one in (before if row else ())
            ]
    if any(value is _UNKNOWN or not isinstance(value, Hashable) for one in found for value in one):
        raise UnclearError
    return {*found}


def _rows_named(
    connection: Any,
    statement: Any,
    table: Table,
    given: Sequence[Mapping[str, Any]],
    columns: Sequence[Column[Any]],
    is_stored: bool,
) -> list[tuple[Any, ...]]:
    """What the rows have in some columns that an UPDATE or a DELETE is for."""

    query = sqlalchemy.select(*columns)
    named = keys_named(statement, name_of(table), given, is_stored=is_stored)
    if named is not None:
        keys = [table.c[key] for key in named[0]]
        rows = fetch_among(connection.execute, query, keys, named[1])
    elif len(given) == 1:
        result = connection.execute(query.where(*statement._where_criteria), given[0])
        rows = result.fetchmany(_MOST_ROWS + 1)
        result.close()
    else:
        raise UnclearError
    if len(rows) > _MOST_ROWS:
        raise TooManyError
    return [tuple(row) for row in rows]


def _told_for(row: Mapping[str, Any], column: Column[Any]) -> Any:
    """What a new row has in a column, by what an INSERT gives for it."""

    if column.key in row:
        return row[column.key]
    # A key that is made for a new row is one that no other refers to.
    is_made = column.default is not None or column.server_default is not None
    return _UNKNOWN if is_made and not column.primary_key else None


def _sets_told(
    statement: Any, table: Table, given: Iterable[Mapping[str, Any]]
) -> Iterator[dict[str, Any]]:
    """The values that an INSERT or an UPDATE gives for each row, by the keys of the columns."""

    if isinstance(statement, Delete):
        return
    several = [row for rows in getattr(statement, "_multi_values", None) or () for row in rows]
    # Until 2.1 SQLAlchemy keeps those that are set in a given order as pairs.
    ordered = getattr(statement, "_ordered_values", None) or ()
    for told in several or [{**(statement._values or {}), **dict(ordered)}]:
        pairs = [*(told.items() if isinstance(told, Mapping) else zip(table.c, told, strict=False))]
        for sent in given:
            row = {key: value for key, value in sent.items() if key in table.c}
            for column, value in pairs:
                # MySQL can set columns of several tables with one UPDATE.
                if name_of(getattr(column, "table", table)) == name_of(table):
                    row[getattr(column, "key", column)] = _value_of(value, sent)
            yield row


def _value_of(given: Any, sent: Mapping[str, Any]) -> Any:
    if isinstance(given, BindParameter):
        return sent[given.key] if given.key in sent else given.effective_value
    if isinstance(given, Null):
        return None
    is_expression = isinstance(given, visitors.ExternallyTraversible)
    return _UNKNOWN if is_expression or hasattr(given, "__clause_element__") else given


def keys_named(
    statement: Any, name: str, given: Iterable[Mapping[str, Any]], *, is_stored: bool
) -> tuple[list[str], dict[tuple[Any, ...], None]] | None:
    """The only rows that a statement may change in a table, or ``None`` if it does not say so.

    That is by the columns of a key, and the values that it names of it. What else
    it asks of the rows is not looked at, so it may leave some as they are. If the
    session sends it to store an object, it names the row by what its class takes
    for the key.
    """

    table = _table_written(statement, name)
    if table is None or not isinstance(statement, Update | Delete):
        return None
    named: dict[str, tuple[BindParameter[Any], bool]] = {}
    for part in _all_of(statement.whereclause):
        if isinstance(part, BinaryExpression) and part.operator in (operators.eq, operators.in_op):
            column: Any = part.left
            value: Any = part.right
            if isinstance(column, BindParameter):
                column, value = value, column
            if (
                isinstance(value, BindParameter)
                and isinstance(column, Column)
                and name_of(column.table) == name_of(table)
            ):
                named[column.key] = value, part.operator is operators.in_op
    columns = next((key for key in _keys_of(table) if named.keys() >= {*key}), None)
    if columns is None:
        if not is_stored or not named:
            return None
        columns = [*named]
    keys: dict[tuple[Any, ...], None] = {}
    for values in given:
        parts = []
        for bind, is_list in (named[key] for key in columns):
            value = values[bind.key] if bind.key in values else bind.effective_value
            parts.append([*value] if is_list else [value])
        keys.update(dict.fromkeys(product(*parts)))
    return columns, keys


def _keys_of(table: Table) -> Iterator[list[str]]:
    """The columns by each of which a table has one row at most: its primary key, and others."""

    for constraint in (table.primary_key, *table.constraints):
        if isinstance(constraint, PrimaryKeyConstraint | UniqueConstraint) and constraint.columns:
            yield [column.key for column in constraint.columns]
    for index in table.indexes:
        # PostgreSQL and SQLite can have one for some of the rows only.
        if index.unique and not any(option.endswith("_where") for option in index.dialect_kwargs):
            columns = [part for part in index.expressions if isinstance(part, Column)]
            if len(columns) == len(index.expressions):
                yield [column.key for column in columns]


def _all_of(condition: Any) -> Iterator[Any]:
    """The conditions that all have to hold."""

    if isinstance(condition, BooleanClauseList) and condition.operator is operators.and_:
        for part in condition.clauses:
            yield from _all_of(part)
    else:
        yield condition

"""A write of mapped objects, decided on their rows before it and after it.

Private to the adapters for SQLAlchemy, FastAPI and Flask. The first of them
offers :class:`GuardedWrite`, and imports this when it is asked for that: from
then on every session tells what it stores.

Both states are read from the database, inside the transaction of the write: an
object in memory is what a request has already made of it. What the write has
stored is known from the events of the session, and statements that say nothing
of the objects they change are refused.
"""

from __future__ import annotations

import logging
import re
import sys
import weakref
from collections.abc import Awaitable, Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import (
    AbstractAsyncContextManager,
    AbstractContextManager,
    contextmanager,
    suppress,
)
from dataclasses import dataclass, field, replace
from functools import partial
from typing import TYPE_CHECKING, Any, Final, NoReturn, TypeVar, overload

import sqlalchemy
from sqlalchemy import (
    Column,
    Connection,
    Delete,
    Insert,
    Table,
    TableClause,
    TextClause,
    Update,
    event,
)
from sqlalchemy.engine import Compiled
from sqlalchemy.exc import NoResultFound
from sqlalchemy.orm import (
    InstanceState,
    Mapper,
    Session,
    object_mapper,
    scoped_session,
)
from sqlalchemy.orm.attributes import get_history
from sqlalchemy.orm.base import PassiveFlag
from sqlalchemy.sql import visitors
from sqlalchemy.sql.expression import UpdateBase
from sqlalchemy.util import IdentitySet, await_only

from ..engine import AuthorizationEngine
from ..exceptions import AuthorizationDenied
from ..filtering import _refused_anyway
from ..types import _STORED, AuthorizationRequest, Decision, Resource, Subject
from ..writes import (
    _ENDLESS,
    _MOST_DECISIONS,
    _are_alike,
    _check_free,
    _decide_written,
    _not_decided,
    _NotAudited,
    _Refused,
    _stored,
    _written,
)
from ._sqlalchemy_objects import (
    _MOST_ROWS,
    _NOT_DESCRIBED,
    ADDS,
    ANY,
    CHANGES,
    REMOVES,
    Link,
    Names,
    Related,
    Rows,
    _column,
    _owner,
    held_in,
    name_of,
    rows_of,
    tables_with,
)
from ._sqlalchemy_rules import (
    Found,
    Holders,
    Rule,
    Rules,
    TooManyError,
    UnclearError,
    keys_named,
)
from ._statements import BULK, ENDS, Statement, Writing, columns_set, read, shown, word_of
from .sqlalchemy import ColumnsSchema

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_scoped_session

    from ..policy_source import ManagedPolicySet

logger = logging.getLogger("access_gate.adapters.sqlalchemy")

_Object = TypeVar("_Object")
_Result = TypeVar("_Result")
_NO_KEY: Final[Any] = object()
# The name of a table, and the key of a row in it.
_Row = tuple[str, tuple[Any, ...]]
# The name of a table, and what a statement does there: ADDS, REMOVES, or CHANGES and the
# columns that it sets, or ANY. That is None if it cannot be told.
_Writing = tuple[str, frozenset[str] | None]
# Where an object is that a flush has changed, and the names of what it has changed.
_Change = tuple[_Row, frozenset[str]]
# SQLAlchemy stores what is pending as often as that.
_MOST_FLUSHES: Final = 100


@dataclass(slots=True)
class Framework:
    """How an adapter answers for a write, and how it runs the engine."""

    denied: Callable[[Decision], Exception] = AuthorizationDenied
    missing: Callable[[str], Exception] = NoResultFound
    # The denial that a failure to make a resource is, unless it is to be raised.
    failed: Callable[[Exception], tuple[AuthorizationRequest, Decision]] | None = None
    # Runs the engine beside the event loop, for an asynchronous session.
    run: Callable[[Callable[[], Any]], Awaitable[Any]] | None = None


class GuardedWrite:
    """A write that is decided on what it stores.

    Whoever may change a document could also move it to another tenant, or give
    it to someone else, if the request may name one. So a write is allowed only
    if the policies allow its action on the object as it is stored, and also on
    what the write makes of it::

        write = GuardedWrite(engine, subject, "document:update", DOCUMENTS)
        with write(session, Document, document_id) as document:
            document.title = title
            document.tenant_id = tenant_id
        session.commit()

    ``schema`` is what :func:`columns_schema` returned. In FastAPI and Flask,
    ``require_write()`` of the authorizer makes the write of a request.

    A call opens a block:

    ``write(session, Document, key)``
        locks the row with that key where the database can do that, decides the
        action on it as it is stored, and gives you the object. Without such a
        row it raises ``sqlalchemy.exc.NoResultFound``.
    ``write(session, document)``
        does so for an object that the session has. Change it in the block, not
        before.
    ``write(session)``
        names no object: each one that the block creates is decided.

    With an ``AsyncSession`` it is ``async with``.

    At the end of the block its changes are flushed, the rows are read again,
    changes by a trigger or an event included, and decided. A denial undoes all
    that the block has stored, and raises
    :class:`~access_gate.AuthorizationDenied`. The block is a savepoint: what it
    keeps is stored with the transaction of the session, so commit after it. A
    ``commit()`` inside the block is decided before it happens.

    An object that the schema describes and that nobody decided is not stored:
    another one that the block changes or deletes, or a new one in a block that
    names an object. Neither is what a bulk statement does to its table, so an
    ``update()``, ``insert()`` or ``delete()`` raises ``RuntimeError``. If nobody
    has to decide what such statements do to other rows, say so with
    ``allow_bulk=True``: only the objects that the block names or creates, or
    deletes with the session, are decided then.

    ``deletes=True`` is for an action that may delete objects. The one that the
    block names, each other that it deletes, and all that go with them are
    decided as they were stored before the block, whether a cascade of the
    session deletes them or the database does, by an ``ondelete="CASCADE"`` of
    their class. One denial undoes all.

    Give ``hidden_without`` an action, usually the one for reading: an object for
    which the subject does not have it is answered like one that is not there.

    A subject whom the policies refuse whatever is stored is refused here, before
    there is a block. All blocks of one write are decided by one release of the
    policies. With an ``AsyncSession`` the engine runs on the event loop.
    """

    __slots__ = (
        "_allows_bulk",
        "_asked",
        "_deletes",
        "_engine",
        "_framework",
        "_hidden",
        "_schema",
        "_tables",
    )

    def __init__(
        self,
        engine: AuthorizationEngine | ManagedPolicySet,
        subject: Subject,
        action: str,
        schema: ColumnsSchema,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
        deletes: bool = False,
        allow_bulk: bool = False,
        hidden_without: str | None = None,
    ) -> None:
        asked = AuthorizationRequest(subject, action, None, context or {}, action_attributes or {})
        hidden = None
        if hidden_without is not None:
            hidden = AuthorizationRequest(subject, hidden_without, None, asked.context)
        self._start(
            engine,
            asked,
            schema,
            Framework(),
            deletes=deletes,
            allow_bulk=allow_bulk,
            hidden=hidden,
        )

    def _start(
        self,
        engine: Any,
        asked: AuthorizationRequest,
        schema: ColumnsSchema,
        framework: Framework,
        *,
        deletes: bool,
        allow_bulk: bool,
        hidden: AuthorizationRequest | None,
    ) -> None:
        self._schema, self._tables = schema, tables_of(schema)
        _check_free(asked)
        self._asked, self._framework = asked, framework
        self._deletes, self._allows_bulk, self._hidden = deletes, allow_bulk, hidden
        # One release of the policies decides all of the write.
        self._engine, denial = engine._deciding()
        if denial is not None:
            about = replace(asked, resource=Resource(schema.kind))
            raise framework.denied(self._engine.record_denial(about, denial))
        refused = _refused_anyway(self._engine, asked, schema)
        if refused is not None:
            raise framework.denied(self._engine._record(*refused))

    @overload
    def __call__(
        self,
        session: AsyncSession | async_scoped_session[Any],
        target: type[_Object],
        key: object,
    ) -> AbstractAsyncContextManager[_Object]: ...

    @overload
    def __call__(
        self, session: AsyncSession | async_scoped_session[Any], target: _Object
    ) -> AbstractAsyncContextManager[_Object]: ...

    @overload
    def __call__(
        self, session: AsyncSession | async_scoped_session[Any]
    ) -> AbstractAsyncContextManager[None]: ...

    @overload
    def __call__(
        self, session: Session | scoped_session[Any], target: type[_Object], key: object
    ) -> AbstractContextManager[_Object]: ...

    @overload
    def __call__(
        self, session: Session | scoped_session[Any], target: _Object
    ) -> AbstractContextManager[_Object]: ...

    @overload
    def __call__(self, session: Session | scoped_session[Any]) -> AbstractContextManager[None]: ...

    def __call__(self, session: Any, target: Any = None, key: Any = _NO_KEY) -> Any:
        """Open a block: for the object with a key, for one that is loaded, or for new ones."""

        extension = sys.modules.get("sqlalchemy.ext.asyncio")
        if extension is not None:
            if isinstance(session, extension.async_scoped_session):
                session = session()
            if isinstance(session, extension.AsyncSession):
                return _AsyncBlock(self, session, target, key)
        if isinstance(session, scoped_session):
            session = session()
        if not isinstance(session, Session):
            raise TypeError("A write requires a Session or an AsyncSession of SQLAlchemy.")
        return _SyncBlock(self, session, target, key)


class _Tables(Names):
    """The tables with the objects that a schema is about, not those of related rows."""

    def __init__(
        self,
        schema: ColumnsSchema,
        held: Collection[Table],
        tables: Iterable[Table],
        mapper: Mapper[Any] | None,
    ) -> None:
        super().__init__(tables)
        # What tells a session which database that is.
        self.one, self.mapper, self._schema = next(iter(held)), mapper, schema
        # Those with the columns of the schema, which all of these objects have a row in.
        self._held = Names(held)
        self._has: dict[Mapper[Any], bool] = {}
        self._rules: dict[Mapper[Any] | None, Rules] = {}
        self._holders: dict[Mapper[Any] | None, list[Holders]] = {}

    def has_any(self, mapper: Mapper[Any]) -> bool:
        """Whether the objects of a mapped class may be some of these, or look like them."""

        found = self._has.get(mapper)
        if found is None:
            found = self._has[mapper] = any(map(self._held.of, mapper.tables))
        return found

    def rules(self, mapper: Mapper[Any] | None = None) -> Rules:
        """By which rules of foreign keys the database changes these objects.

        A schema of columns does not say which classes they are of, but an object does.
        """

        mapper = self.mapper or mapper
        base = None if mapper is None else mapper.base_mapper
        if base not in self._rules:
            tables = {*self.tables.values()}
            if base is not None:
                tables |= tables_with(self._schema, base)
            self._rules[base] = Rules(tables, base)
        return self._rules[base]

    def holders(self, mapper: Mapper[Any] | None = None) -> list[Holders]:
        """Which of these objects have a value from other rows, for each attribute that is one."""

        mapper = self.mapper or mapper
        if mapper not in self._holders:
            given = {name: _column(one.given) for name, one in self._schema._prepared.items()}
            self._holders[mapper] = [
                Holders(name, one, mapper)
                for name, one in given.items()
                if not isinstance(one, Column)
            ]
        return self._holders[mapper]


def tables_of(schema: object) -> _Tables:
    if isinstance(schema, ColumnsSchema):
        found: _Tables | None = schema._cache.get(None)
        if found is not None:
            return found
        given = schema._prepared.values()
        held: frozenset[Any] = frozenset().union(*map(held_in, given))
        if held and all(isinstance(table, Table) for table in held):
            owners = (_owner(prepared.given) for prepared in given)
            mapper = next((owner for owner in owners if owner is not None), None)
            tables = held if mapper is None else held | tables_with(schema, mapper)
            schema._cache[None] = found = _Tables(schema, held, tables, mapper)
            return found
    raise TypeError(
        "A write requires a schema that columns_schema() returned, with a column of a table."
    )


def guarded_write(
    engine: Any,
    asked: AuthorizationRequest,
    schema: ColumnsSchema,
    framework: Framework,
    *,
    deletes: bool,
    allow_bulk: bool,
    hidden: AuthorizationRequest | None,
) -> GuardedWrite:
    """The write of a request, for the adapter of a framework."""

    write = GuardedWrite.__new__(GuardedWrite)
    write._start(
        engine, asked, schema, framework, deletes=deletes, allow_bulk=allow_bulk, hidden=hidden
    )
    return write


class _SyncBlock:
    """What a ``with`` statement takes."""

    __slots__ = ("_block", "_session")

    def __init__(self, write: GuardedWrite, session: Session, target: object, key: object) -> None:
        self._session, self._block = session, _Block(write, target, key, is_async=False)

    def __enter__(self) -> Any:
        return self._block.enter(self._session)

    def __exit__(self, kind: object, error: BaseException | None, trace: object) -> None:
        self._block.leave(error)


class _AsyncBlock:
    """What an ``async with`` statement takes. The block itself runs as the session does."""

    __slots__ = ("_block", "_session")

    def __init__(
        self, write: GuardedWrite, session: AsyncSession, target: object, key: object
    ) -> None:
        self._session, self._block = session, _Block(write, target, key, is_async=True)

    async def __aenter__(self) -> Any:
        return await self._session.run_sync(self._block.enter)

    async def __aexit__(self, kind: object, error: BaseException | None, trace: object) -> None:
        await self._session.run_sync(lambda _: self._block.leave(error))


@dataclass(frozen=True, slots=True, eq=False)
class _Was:
    """An object as it was stored, and the decision to let the write change it."""

    identity: tuple[Any, ...]
    row: Any
    resource: Resource
    request: AuthorizationRequest
    decision: Decision


@dataclass(slots=True, eq=False)
class _Known:
    """An object that a block may store."""

    rows: Rows
    # What has had its row, and the keys of that: a change of either can be undone
    # with a savepoint in the block. The last is what is so now.
    instances: list[Any]
    identities: list[tuple[Any, ...]]
    # As it was, unless the block has created it.
    was: _Was | None = None
    # The names of what only the session knows to have changed.
    heard: set[str] = field(default_factory=set)
    # What was linked to it, for each relationship that a statement may have changed.
    linked: dict[Link, list[Any] | None] = field(default_factory=dict)
    # Whether the database may have given it another key, by the rule of a foreign key.
    is_moved: bool = False

    @property
    def mapper(self) -> Mapper[Any]:
        return self.rows.mapper


@dataclass(slots=True, eq=False)
class _Beside:
    """An object that no block names, and that goes with others or may change with them."""

    mapper: Mapper[Any]
    identity: tuple[Any, ...]
    # As it was before that, if the schema describes it.
    was: _Before | None = None
    # The decision to delete it, if the block may do so.
    decision: Decision | None = None
    # The foreign keys by whose rules the database does that, and what each referred to first.
    rules: dict[Rule, tuple[Any, ...]] = field(default_factory=dict)
    is_moved: bool = False
    # Whether the session has stored it with something changed, and whether that is something
    # which only the session knows of.
    is_changed: bool = False
    is_heard: bool = False


@dataclass(frozen=True, slots=True, eq=False)
class _Before:
    """What an object was that no block names, before anything has changed it."""

    rows: Rows
    row: Any
    # In place of what is asked about it, an attribute of which nobody can tell any more
    # what it was.
    request: AuthorizationRequest | str


# Which blocks hear what is sent over a connection. A guard asks for them.
HEARING: Final[weakref.WeakKeyDictionary[Connection, list[_Block]]] = weakref.WeakKeyDictionary()


class _Block:
    """One block of a write: the objects that it may store, and those that it stored."""

    nested: Any
    _session: Session
    _watch: _Watch

    def __init__(self, write: GuardedWrite, target: Any, key: Any, *, is_async: bool) -> None:
        self.write, self._target, self._key, self._is_async = write, target, key, is_async
        self.schema, self._engine = write._schema, write._engine
        self.known: dict[_Row, _Known] = {}
        # The object that it names, if its class relates it to many rows.
        self._related_to: _Known | None = None
        # Those that go with what it deletes, or that the database may change by itself.
        self._beside: dict[_Row, _Beside] = {}
        self._rules: Rules = write._tables.rules()
        # Which objects have a value from other rows, if the block may delete them. The values as
        # they were before the block, by the attribute and the key. And the attributes of which
        # that cannot be told any more for all others, with the table that was written to.
        self._holders: list[Holders] = []
        self._first: dict[tuple[str, tuple[Any, ...]], object] = {}
        self._unsure: dict[str, str] = {}
        # How it reads the objects that it knows, and the tables in which a statement can
        # change what they are.
        self._kinds: list[Rows] = []
        self._watched: Names = write._tables
        self._watch_more(self._rules.tables.tables.values())
        self._watch_holders(None)
        # Objects that it stored without knowing them, each with what it did to it.
        self._strays: list[tuple[str, Mapper[Any], tuple[Any, ...]]] = []
        # How to take back what it has noted of that, each with the savepoint in which it was.
        self._noted: list[tuple[Any, Callable[[], object]]] = []
        # The one that stores its objects, and all that have been used in it.
        self._connection: Any = None
        self._heard_from: list[Connection] = []
        self._listeners: dict[str, Callable[..., None]] = {
            "before_execute": self._executing,
            "before_cursor_execute": self._sending,
            "commit": self._committing,
            # Those of a session with twophase=True.
            "prepare_twophase": self._committing,
            "commit_twophase": self._committing,
        }
        self.is_entered = self._is_asked = False
        # Whether what is stored has been decided, or just is, and whether something may have
        # changed that since. And how often it has been.
        self.is_decided = self.is_deciding = self.is_touched = False
        self._decisions = 0
        # What the policies have allowed last: the states of what is stored, and of what is not
        # any more.
        self._allowed: tuple[list[AuthorizationRequest], list[AuthorizationRequest]] | None = None
        # What the audit sink has added to the session, or changed there.
        self._audited = IdentitySet()
        # Denials. They are audited when the transaction is over, except that of an
        # audit that has failed. And what the block has raised for the last of them.
        self._refusals: list[_Refused | _NotAudited] = []
        self._raised: Exception | None = None
        self._answer: Callable[[Decision], Exception] = write._framework.denied

    # -- The transaction ----------------------------------------------------------

    def enter(self, session: Session) -> Any:
        """Begin the block, and decide the write on the object that it names."""

        if self.is_entered:
            raise RuntimeError("A block of a write is entered once. Call the write again.")
        instance, mapper = self._find(session)
        if getattr(session, "connection_callable", None) is not None:
            raise TypeError("A session that chooses a database for each object cannot be guarded.")
        self._session, self._watch = session, watch_of(session)
        self._watch.check_pending(session, self.write._tables)
        if not session.in_transaction():
            # As begin_nested() does, for a session that may not do that by itself too.
            session.begin()
        where = self._where(mapper)
        if _is_autocommit(session.connection(bind_arguments=where)):
            raise RuntimeError(
                "The connection is in autocommit mode, so nothing that is refused could be undone."
            )
        # This stores what is pending: for the blocks around this one, if it is theirs.
        self.nested = session.begin_nested()
        self.is_entered = True
        self._watch.blocks.append(self)
        try:
            self._connection = session.connection(bind_arguments=where)
            self.hear(self._connection)
            return None if mapper is None else self._name(instance, mapper)
        except BaseException as error:
            self.leave(error)
            raise

    def leave(self, error: BaseException | None) -> None:
        """Keep what the block has stored if the policies allow that, and undo it if not.

        ``error`` is what the block has raised, if it did. It goes on, unless it
        is the answer to a refusal, which is given again once that is audited.
        """

        is_open, is_refused = self.is_open(), bool(self._refusals)
        # A commit() in the block was refused, and its code has dealt with that.
        is_dealt_with = is_refused and (not is_open if error is None else error is not self._raised)
        try:
            if error is None and not (is_refused and is_open):
                # After a commit() or a rollback() in the block, that is too late for
                # its objects, and raises.
                self.store()
                if is_open:
                    self.decide()
                    self.nested.commit()
        except BaseException as failed:
            if failed is not self._raised:
                raise
        finally:
            decision = self._close()
        if decision is not None and not is_dealt_with:
            raise self._answer(decision) from None

    def _close(self) -> Decision | None:
        """End the transaction, if it still goes on, and audit what it was refused for then.

        Returns the last denial.
        """

        decision = None
        try:
            if self.is_open():
                self.nested.rollback()
        except BaseException:
            # What the block did may still be there, for the next commit() to store.
            for connection in self._heard_from:
                if not connection.closed:
                    connection.invalidate()
            raise
        finally:
            for connection in self._heard_from:
                HEARING[connection].remove(self)
                for name, listener in self._listeners.items():
                    event.remove(connection, name, listener)
            self._watch.blocks.remove(self)
            for refused in self._refusals:
                decision = refused.decision
                if isinstance(refused, _Refused):
                    decision = self._ask(partial(self._engine._record, refused.request, decision))
        return decision

    def is_open(self) -> bool:
        """Whether the transaction of the block is going on, and not ended by its code."""

        return _is_in(self._session.get_nested_transaction(), self.nested)

    def store(self) -> None:
        """Store what is pending, and what the events of the application add to that."""

        for _ in range(_MOST_FLUSHES):
            self._session.flush()
            if not _pending(self._session):
                break

    def decide(self) -> None:
        """Decide what the block has stored, in its transaction.

        That is at its end, before a ``commit()`` in it, and once more if
        something is stored after that which may change it: by an event of the
        application, or by a policy or an audit sink while it is decided.
        """

        self.is_decided, self.is_touched = False, True
        while self.is_touched:
            self._decisions += 1
            if self._decisions > _MOST_DECISIONS:
                raise RuntimeError(_ENDLESS)
            before, self.is_touched, self.is_deciding = _pending(self._session), False, True
            try:
                self._settle()
            except (_Refused, _NotAudited) as refused:
                self._refuse(refused)
            finally:
                self.is_deciding = False
            self._audited = self._audited | (_pending(self._session) - before)
        self.is_decided = True

    def _refuse(self, refused: _Refused | _NotAudited) -> NoReturn:
        self._refusals.append(refused)
        self._raised = self._answer(refused.decision)
        raise self._raised from None

    def _ask(self, call: Callable[[], _Result]) -> _Result:
        """Run the engine, whose policies and audit sink may block."""

        run = self.write._framework.run
        if run is None or not self._is_async:
            return call()
        answer: _Result = await_only(run(call))
        return answer

    # -- The object that it names ---------------------------------------------------

    def _find(self, session: Session) -> tuple[Any, Mapper[Any] | None]:
        target, key = self._target, self._key
        if target is None:
            if key is not _NO_KEY:
                raise TypeError("A key needs the mapped class that it is a key of.")
            return None, None
        instance, found = None, sqlalchemy.inspect(target, raiseerr=False)
        if isinstance(found, InstanceState):
            instance, mapper = target, found.mapper
            if key is not _NO_KEY:
                raise TypeError("Give an object, or a mapped class and a key.")
        elif isinstance(found, Mapper):
            mapper = found
            if key is _NO_KEY:
                raise TypeError(f"Give the key of the {mapper.class_.__name__} as well.")
        else:
            raise TypeError("A write names an object, or a mapped class and a key.")
        if rows_of(self.schema, mapper) is None:
            raise TypeError(_NOT_DESCRIBED.format(mapper.class_.__name__))
        if isinstance(found, InstanceState) and not (found.persistent and found.session is session):
            raise ValueError(
                f"This {mapper.class_.__name__} is not a stored object of the session. Name no "
                "object for a write that creates one."
            )
        return instance, mapper

    def _where(self, mapper: Mapper[Any] | None) -> dict[str, Any]:
        """What names the connection that the session writes with.

        A session that reads from another database than it writes to tells the
        two apart by the statement.
        """

        tables = self.write._tables
        mapper = mapper or tables.mapper
        table = tables.one if mapper is None else mapper.primary_key[0].table
        return {"mapper": mapper, "clause": sqlalchemy.update(table)}

    def _name(self, instance: Any, mapper: Mapper[Any]) -> Any:
        """Lock the object, and decide the write on it as it is stored."""

        session, missing = self._session, _MISSING.format(mapper.class_.__name__)
        if instance is None and self._key is not None:
            instance = session.get(mapper.class_, self._key)
        if instance is None:
            raise self.write._framework.missing(missing)
        state: InstanceState[Any] = sqlalchemy.inspect(instance)
        rows = rows_of(self.schema, state.mapper)
        if rows is None or state.identity is None:
            raise TypeError(_NOT_DESCRIBED.format(state.mapper.class_.__name__))
        identity = tuple(state.identity)
        row = rows.read(self._connection, identity)
        if row is None:
            raise self.write._framework.missing(missing)
        self._watch.check_unchanged(session, self._connection, rows, {identity: row})
        try:
            if self.write._deletes:
                self._read_linked(rows, [row])
            resource = self._resource(rows, row, self._first_of)
            request = _stored(self.write._asked, resource)
            decision = self._ask(partial(self._engine._decide_state, request, _STORED))
            if not decision.allowed:
                if self._ask(partial(self._is_hidden, resource)):
                    self._answer = lambda _: self.write._framework.missing(missing)
                raise _Refused(request, decision)
        except _Refused as refused:
            self._refuse(refused)
        self._refresh(state, rows, row)
        was = _Was(identity, row, resource, request, decision)
        self.known[rows.table, identity] = known = _Known(rows, [instance], [identity], was)
        self._watch_for(rows)
        if rows.links:
            self._related_to = known
        return instance

    def _watch_for(self, rows: Rows) -> None:
        """Watch the tables in which a statement can change what the objects of a class are."""

        if rows not in self._kinds:
            self._kinds.append(rows)
            self._rules = self.write._tables.rules(rows.mapper)
            self._watch_more(rows.watched.tables.values())
            self._watch_holders(rows.mapper)

    def _watch_holders(self, mapper: Mapper[Any] | None) -> None:
        if self.write._deletes:
            self._holders = self.write._tables.holders(mapper)
            tables = (table for one in self._holders for table in one.reads.tables.values())
            self._watch_more(tables)

    def _watch_more(self, others: Iterable[Any]) -> None:
        before, tables = self._watched.tables, {name_of(table): table for table in others}
        if not tables.keys() <= before.keys():
            self._watched = Names([*before.values(), *tables.values()])

    def _refresh(self, state: InstanceState[Any], rows: Rows, row: Sequence[Any]) -> None:
        """Give the object what is stored: the row that is locked, not what was read before."""

        session, dialect = self._session, self._connection.dialect
        stale = rows.stale(state, row, dialect)
        if not stale:
            return
        arguments = {"mapper": state.mapper, "clause": rows.statement}
        is_ours = session.connection(bind_arguments=arguments) is self._connection
        session.refresh(state.obj(), stale, with_for_update=rows.lock if is_ours else None)
        if not is_ours and rows.stale(state, row, dialect):
            raise RuntimeError(_BEHIND.format(state.mapper.class_.__name__))

    def _is_hidden(self, resource: Resource) -> bool:
        """Whether a denied object has to look like none. Nobody tried to see it: no audit."""

        asked = self.write._hidden
        return asked is not None and not self._engine.permitted_actions(
            asked.subject,
            (asked.action,),
            resource,
            context=asked.context,
            action_attributes=asked.action_attributes,
        )

    # -- What it stores ---------------------------------------------------------------

    def _note(self, undo: Callable[[], object]) -> None:
        """Remember how to take back what is noted now, if its savepoint is undone."""

        self._noted.append((self._session.get_nested_transaction(), undo))

    def go_back(self, savepoint: Any) -> None:
        """Forget what has happened in a savepoint: it is undone."""

        while self._noted and _is_in(self._noted[-1][0], savepoint):
            self._noted.pop()[1]()

    def check_connection(self, mapper: Mapper[Any]) -> None:
        connection = self._session.connection(bind_arguments={"mapper": mapper})
        if connection is not self._connection:
            raise RuntimeError(_ELSEWHERE.format(mapper.class_.__name__))

    def create(self, mapper: Mapper[Any], instance: object, place: _Row) -> None:
        """A new object is flushed, which this block has to decide."""

        rows = rows_of(self.schema, mapper)
        if rows is None or any(known.was is not None for known in self.known.values()):
            self.stray("created", mapper, place)
        else:
            self.known[place] = _Known(rows, [instance], [place[1]])
            self._note(lambda: self.known.pop(place))
            self._watch_for(rows)

    def change(self, changes: Mapping[_Row, _Change]) -> None:
        """Objects are flushed that the block knows. Each can have another key now."""

        before, moved = self.known, dict[_Row, _Row]()
        for place, (now, changed) in changes.items():
            known = before[place]
            if new := (changed & known.rows.heard) - known.heard:
                known.heard |= new
                self._note(partial(known.heard.difference_update, new))
            if now != place:
                moved[place] = now
                known.identities.append(now[1])
                self._note(known.identities.pop)
        if moved:
            # One can have the key now that another one had before. So all of them are taken
            # from where they were before any is put where it is.
            self.known = {place: known for place, known in before.items() if place not in moved}
            self.known.update((now, before[place]) for place, now in moved.items())
            self._note(partial(setattr, self, "known", before))

    def stray(self, what: str, mapper: Mapper[Any], place: _Row) -> None:
        """An object is flushed that no block knows, and that it may not store."""

        self._strays.append((what, mapper, place[1]))
        self._note(self._strays.pop)

    def may_delete(self, place: _Row, instance: object) -> bool:
        """Whether a deleted object is one that the block knows, whatever it decides then.

        A new object with the key of one that is deleted takes its row. So a
        block that has created it knows the row, but not the object that had it.
        """

        known, other = self.known.get(place), self._beside.get(place)
        return (other is not None and other.decision is not None) or (
            known is not None
            and (known.was is not None or any(one is instance for one in known.instances))
        )

    # -- What goes with that ------------------------------------------------------------

    def take(
        self, mapper: Mapper[Any], identities: Collection[tuple[Any, ...]], *, is_deleted: bool
    ) -> None:
        """Keep objects that a flush is about to change or delete, as they are until then.

        So the delete of one that is changed first is decided on what was stored.
        """

        rows = rows_of(self.schema, mapper)
        if rows is None:
            # It is something else to the schema, which the flush tells of.
            return
        self.check_connection(mapper)
        found = rows.read_all(self._connection, identities)
        try:
            self._keep(rows, found, is_deleted=is_deleted)
        except _Refused as refused:
            self._refuse(refused)

    def change_beside(
        self, mapper: Mapper[Any], place: _Row, now: _Row, changed: frozenset[str], is_moved: bool
    ) -> None:
        """An object is flushed that the block does not know. It may only do so to delete it.

        ``is_moved`` is whether the code has given it another key.
        """

        other = self._beside.get(place)
        if other is None or other.was is None or is_moved:
            self.stray("changed", mapper, now)
            return
        self._add_beside(now, other)
        is_heard = other.is_heard or not changed.isdisjoint(other.was.rows.heard)
        self._note(partial(setattr, other, "is_heard", other.is_heard))
        self._note(partial(setattr, other, "is_changed", other.is_changed))
        other.is_changed, other.is_heard = True, is_heard

    def _keep(
        self,
        rows: Rows,
        found: Mapping[tuple[Any, ...], Any],
        by: Found | None = None,
        *,
        is_deleted: bool,
    ) -> None:
        """Keep objects as they are before a statement, and decide each if that may delete it."""

        self._watch_for(rows)
        self._read_linked(rows, found.values())
        waiting = dict[_Beside, tuple[Any, ...]]()
        for identity, row in found.items():
            other = self._expect(rows.mapper, identity, by, rows.key_of(row))
            if other.was is None:
                other.was = _Before(rows, row, self._asked_first(rows, row))
            if is_deleted and self.write._deletes and other.decision is None:
                waiting[other] = identity
        if waiting:
            going = {identity: found[identity] for identity in waiting.values()}
            self._watch.check_unchanged(self._session, self._connection, rows, going)
        requests = []
        for other, identity in waiting.items():
            request = None if other.was is None else other.was.request
            if not isinstance(request, AuthorizationRequest):
                name = rows.mapper.class_.__name__
                raise RuntimeError(
                    _LINKED_BEFORE.format(self._unsure[str(request)], request, name, identity)
                )
            requests.append(request)
        decide = partial(self._engine._decide_state, state=_STORED)
        decisions = self._ask(lambda: [*map(decide, requests)]) if requests else []
        for other, decision in zip(waiting, decisions, strict=True):
            other.decision = decision

    def _asked_first(self, rows: Rows, row: Any) -> AuthorizationRequest | str:
        """What is asked about an object that goes with others: as it was before the block.

        By now the code can have changed what is linked to it, as it has to if a foreign key
        says so. It is an attribute of it that cannot be told any more, if there is one.
        """

        for name in () if self.write._allows_bulk else self._unsure:
            if (name, rows.key_for(name, row)) not in self._first:
                return name
        return _stored(self.write._asked, self._resource(rows, row, self._first_of))

    def _first_of(self, how: Related, keyed: dict[str, Any]) -> object:
        """What an object has from other rows, or had before a statement has changed that."""

        place = how.name, tuple(keyed.values())
        return self._first[place] if place in self._first else self._related(how, keyed)

    def _read_linked(self, rows: Rows, found: Collection[Any]) -> None:
        """Read what some objects have from other rows, for all of them at once."""

        with self._resolving():
            for how in rows.related():
                self._read_first(how, [rows.key_for(how.name, row) for row in found])

    def _read_first(self, how: Related, keys: Iterable[tuple[Any, ...]]) -> bool:
        """Read what objects have from other rows, unless something was changed there before.

        That is not done, and ``False``, for more than a block keeps.
        """

        if how.name in self._unsure:
            return True
        new = [key for key in dict.fromkeys(keys) if (how.name, key) not in self._first]
        values = self._asking(how, partial(how.ask_all, self._session, new)) if new else {}
        if values is None:
            return False
        self._first.update(((how.name, key), value) for key, value in values.items())
        return True

    def _keep_linked(
        self,
        connection: Connection,
        statement: Any,
        given: Sequence[Mapping[str, Any]],
        written: Iterable[_Writing],
    ) -> None:
        """Keep what objects have from other rows, before a statement changes that.

        One of them can be deleted after that.
        """

        for one in written:
            for holders in self._holders:
                if holders.name in self._unsure or holders.reads.changed_by([one]) is None:
                    continue
                is_known, related = False, holders.related
                if related is not None and connection is self._connection:
                    is_stored = self._is_storing()
                    with suppress(UnclearError, ValueError, RuntimeError):
                        keys = holders.of(connection, statement, one, given, is_stored=is_stored)
                        is_known = self._read_first(related, keys)
                if not is_known:
                    # That matters if an object is deleted of which it was not read before.
                    self._unsure[holders.name] = one[0]
                    self._note(partial(self._unsure.pop, holders.name))

    def _add_beside(self, place: _Row, other: _Beside) -> None:
        if place not in self._beside:
            self._beside[place] = other
            self._note(partial(self._beside.pop, place))

    def _expect(
        self,
        mapper: Mapper[Any],
        identity: tuple[Any, ...],
        found: Found | None,
        key: tuple[Any, ...] | None = None,
    ) -> _Beside:
        """Something is about to happen to an object, which is looked at in the end.

        ``key`` is the one that its row has. The session can know it by another form of that,
        such as a time with its zone, and so can a rule.
        """

        places = [_place(mapper, one) for one in (identity, key) if one is not None]
        other = next((self._beside[place] for place in places if place in self._beside), None)
        if other is None:
            if len(self._beside) >= _MOST_ROWS:
                raise RuntimeError(_TOO_MANY_BESIDE.format(_MOST_ROWS))
            other = _Beside(mapper, identity)
        self.is_touched = True
        for place in places:
            self._add_beside(place, other)
        if found is not None:
            if found.rule not in other.rules:
                other.rules[found.rule] = found.objects[identity]
                self._note(partial(other.rules.pop, found.rule))
            self._may_move(other, {found.rule.name: found.does})
        return other

    def _may_move(self, one: _Known | _Beside, done: Mapping[str, Collection[str]]) -> None:
        """Note whether an object may have another key if these columns are set in some tables."""

        if not one.is_moved and _is_keyed_by(one.mapper, done):
            one.is_moved = True
            self._note(partial(setattr, one, "is_moved", False))

    def _follow(
        self,
        connection: Connection,
        statement: Any,
        given: Sequence[Mapping[str, Any]],
        written: Iterable[_Writing],
    ) -> None:
        """Keep the objects that the database will change or delete by itself with a statement."""

        for name, how in written:
            done = self._rules.changed_by(name, how)
            what = f"writes to {name!r}"
            tables = {table for table in done if self._watch.judge(table, what) is self}
            for known in self.known.values() if done else ():
                # What becomes of it is looked at in the end, by the key that it has.
                self._may_move(known, done)
            if not tables or self.write._allows_bulk:
                continue
            other = min(tables)
            if self.is_decided and not self._is_storing():
                raise RuntimeError(_LATE.format(name, f", and may change rows of {other!r}"))
            if connection is not self._connection:
                raise RuntimeError(_RULE_ELSEWHERE.format(name, other))
            named = keys_named(statement, name, given, is_stored=self._is_storing())
            if named is None or how is None:
                raise RuntimeError(_BY_RULE.format(name, other))
            rows = self._rules.rows_with(connection, name, *named)
            try:
                for found in self._rules.follow(connection, name, how, rows):
                    if found.rule.name in tables:
                        self._find_beside(found)
            except TooManyError:
                raise RuntimeError(_TOO_MANY_BESIDE.format(_MOST_ROWS)) from None
            except _Refused as refused:
                self._refuse(refused)

    def _find_beside(self, found: Found) -> None:
        """Keep the objects that a rule is about, but for those that a block knows."""

        mapper = found.mapper
        if mapper is None:
            raise RuntimeError(_NO_CLASS.format(found.rule.name))
        blocks = [block for block in self._watch.blocks if block.is_open()]
        left = {
            identity: None
            for identity in found.objects
            if not any(_place(mapper, identity) in block.known for block in blocks)
        }
        for rows in self._kinds_of(mapper):
            there = rows.read_all(self._connection, left)
            own = {identity: row for identity, row in there.items() if rows.is_one(row)}
            self._keep(rows, own, found, is_deleted=REMOVES in found.does)
            for identity in own:
                del left[identity]
        if self.write._tables.has_any(mapper):
            for identity in left:
                self._expect(mapper, identity, found)

    def _kinds_of(self, mapper: Mapper[Any]) -> list[Rows]:
        """How the objects of a class are read, which may be described by a subclass only."""

        kinds: list[Rows] = []
        for one in mapper.self_and_descendants:
            if not any(one.isa(rows.mapper) for rows in kinds):
                rows = rows_of(self.schema, one)
                kinds += [] if rows is None else [rows]
        return kinds

    # -- What is sent besides that ------------------------------------------------------

    def hear(self, connection: Connection) -> None:
        if not any(other is connection for other in self._heard_from):
            self._heard_from.append(connection)
            HEARING.setdefault(connection, []).append(self)
            for name, listener in self._listeners.items():
                event.listen(connection, name, listener)

    def _is_storing(self) -> bool:
        """Whether the session is storing objects, which the block is told of.

        Not while the events of an application send something before that, or after it.
        """

        return bool(getattr(self._session, "_warn_on_events", False))

    def _executing(
        self, connection: Connection, statement: Any, many: Any, one: Any, _: object
    ) -> None:
        self._is_asked = self._is_asked or connection is self._connection
        if isinstance(statement, Compiled):
            # Until 2.1 a connection takes one that is.
            statement = statement.statement
        is_storing, database = self._is_storing(), connection.dialect.name
        if is_storing:
            if self._watch.flush is not None and _is_writing(statement, database):
                self._watch.take()
            if not (
                self._rules.tables.tables
                or self._related_to is not None
                or self._holders
                or self.is_deciding
                or self.is_decided
            ):
                return
        given = many or [one]
        written = [*_written_by(statement, given[0], self._watched, database)]
        if not is_storing:
            self._check_bulk(written)
        self._hear_of_others(connection, written)
        self._follow(connection, statement, given, written)
        self._keep_linked(connection, statement, given, written)

    def _sending(self, connection: Connection, cursor: object, sent: str, *more: Any) -> None:
        values, context, is_many = more
        if context is not None and not context.is_text and not context.isddl:
            return
        # As somebody has written it, which can be an event while objects are flushed.
        found = read(sent, connection.dialect.name)
        if found.writings and self._is_storing():
            self._watch.take()
        written = [*_written_in(found, self._watched)]
        self._check_bulk(written)
        self._hear_of_others(connection, written)
        self._follow(connection, None, (), written)
        self._keep_linked(connection, None, (), written)
        if found.is_ending:
            raise RuntimeError(f"{ENDS.format(shown(found.text))} {_STORE}")

    def _check_bulk(self, written: Iterable[_Writing]) -> None:
        """Refuse a statement that writes to the tables of the schema, unless it is allowed.

        That is for the innermost of the blocks about a table to say, of those
        whose transaction goes on. After a block has decided what it stores,
        nothing may change that.
        """

        for name, _ in written:
            if not self.has(name):
                continue
            if not self._watch.judge(name, f"writes to {name!r}").write._allows_bulk:
                raise RuntimeError(BULK.format(name))
            if self.is_decided and self.is_open():
                raise RuntimeError(_LATE.format(name, ""))
            self.is_touched = True

    def has(self, name: str) -> bool:
        """Whether a table is one with the objects that the schema is about."""

        # A schema of columns does not say which class they are of, but its objects do.
        return name in self._rules.own or any(name in kind.tables for kind in self._kinds)

    def is_about(self, table: Any) -> bool:
        """The same for a table that somebody may have described once more."""

        return any(map(self.has, self._watched.of(table)))

    def mappers(self) -> list[Mapper[Any]]:
        """The classes that the schema is known to be about."""

        mapper = self.write._tables.mapper
        return [kind.mapper for kind in self._kinds] if mapper is None else [mapper]

    def _hear_of_others(self, connection: Connection, written: Collection[_Writing]) -> None:
        """Hear of a statement for another table that may change what is read for an object.

        What is linked to the object that the block names is read before that.
        """

        if not written:
            return
        for rows in self._kinds:
            for name, reads in rows.reads.items():
                self._hear(reads.changed_by(written), name, rows)
        known = self._related_to
        if known is None or known.was is None or self._is_auditing():
            return
        for link in known.rows.links:
            by = link.reads.changed_by(written)
            self._hear(by, link.name, known.rows)
            if by is not None and link not in known.linked:
                # In another database it cannot be told, and counts as changed.
                is_here, was = connection is self._connection, known.was.identity
                known.linked[link] = link.read(connection, was) if is_here else None

    def _hear(self, by: str | None, name: str | None, rows: Rows) -> None:
        """Have what is written to a table decided again, or refuse it if that is too late."""

        if by is None:
            return
        if not self.is_open():
            for block in self._watch.blocks:
                # One that is about such objects, or about what this is linked to as well.
                if block.is_open() and (
                    by in block._watched.tables or block.write._tables.has_any(rows.mapper)
                ):
                    return
            what = f"changes what is linked to a {rows.mapper.class_.__name__}"
            raise RuntimeError(_OVER.format(what, self.write._asked.action))
        if self.is_decided and not self._is_storing():
            what = "the object" if name is None else f"{name!r} of the object"
            raise RuntimeError(_LATE.format(by, f", and may change {what}"))
        self.is_touched = True

    def _is_auditing(self) -> bool:
        """Whether nothing is being stored but what the audit sink has added to the session.

        An application can have its audit events linked to what they are about.
        That they are added is no change which the policies have to be told of.
        """

        return self.is_deciding or (
            self.is_decided
            and self._is_storing()
            and self._audited.issuperset(_pending(self._session))
        )

    def _committing(self, connection: Connection, *_: object) -> None:
        # A commit() of the session has decided the block before, and has ended it.
        if self.is_open():
            # Otherwise SQLAlchemy gives it back to its pool with this transaction.
            connection.invalidate()
            raise RuntimeError(_COMMITTED)

    # -- What becomes of that -----------------------------------------------------------

    def _settle(self) -> None:
        """Decide what is stored now. Raises for the first that may not be, which undoes it all."""

        if self._strays:
            raise self._undecided(*self._strays[0])
        asked, requests, deleted = self.write._asked, [], []
        for known in self.known.values():
            rows, was = known.rows, known.was
            identity, row = self._find_row(known)
            before = None if was is None else was.resource
            if row is None and (known.is_moved or rows.left_of(self._connection, [identity])):
                raise self._undecided("changed", rows.mapper, identity, True, before)
            if was is None:
                # What the block has created, unless it has removed it again.
                if row is not None:
                    requests.append(_written(asked, None, self._resource(rows, row)))
            elif row is not None:
                changed = rows.changed(was.row, row, self._connection.dialect) | known.heard
                changed.update(self._linked_anew(known, identity))
                resource = self._resource(rows, row)
                requests.append(_written(asked, was.resource, resource, changed))
            elif self.write._deletes:
                deleted.append((was.request, was.decision))
            else:
                raise self._undecided("removed", rows.mapper, identity, resource=before)
        deleted += self._gone()
        if not requests and not deleted:
            if self.write._deletes:
                # There was nothing to delete, of what a view has looked for.
                return
            raise RuntimeError(_NOTHING.format(asked.action))
        told = requests, [request for request, _ in deleted]
        if self._allowed is None or not _are_alike(self._allowed, told):
            self._ask(partial(self._decide_all, requests, deleted))
            self._allowed = told

    def _gone(self) -> Iterator[tuple[AuthorizationRequest, Decision]]:
        """The objects that went with others, each with the decision on it as it was."""

        known = {id(self._beside[place]) for place in self._beside.keys() & self.known.keys()}
        kinds: dict[Rows | None, list[_Beside]] = {}
        for other in dict.fromkeys(self._beside.values()):
            kinds.setdefault(None if other.was is None else other.was.rows, []).append(other)
        for rows, others in kinds.items():
            keys = [other.identity for other in others]
            there = {} if rows is None else rows.read_all(self._connection, keys)
            lost = [identity for identity in keys if identity not in there]
            left = set() if rows is None else rows.left_of(self._connection, lost)
            for other in others:
                was, decision, identity = other.was, other.decision, other.identity
                # The object that has its key now can be another one, which the block knows.
                is_there = id(other) not in known and (was is None or identity in there)
                if is_there and self._is_as_it_was(other, there.get(identity)):
                    # The database has no such rule, or the code has taken that back.
                    continue
                if was is None:
                    # Nobody can say what it was, but the database knows whether it is there.
                    held = [
                        self._rules.refers_to(self._connection, by, identity) for by in other.rules
                    ]
                    what = "removed" if None in held else "changed"
                elif is_there or other.is_moved or identity in left:
                    what = "changed"
                elif decision is not None and isinstance(was.request, AuthorizationRequest):
                    if not decision.allowed:
                        raise _Refused(was.request, decision)
                    yield was.request, decision
                    continue
                else:
                    what = "removed"
                asked = None if was is None else was.request
                resource = asked.resource if isinstance(asked, AuthorizationRequest) else None
                raise self._undecided(what, other.mapper, identity, bool(other.rules), resource)

    def _is_as_it_was(self, other: _Beside, row: Any) -> bool:
        connection, was = self._connection, other.was
        if other.is_heard:
            return False
        for rule, values in other.rules.items():
            if self._rules.refers_to(connection, rule, other.identity) != values:
                return False
        if was is None or not was.rows.is_same(was.row, row, connection.dialect):
            return was is None
        if not other.is_changed:
            return True
        # The session can have changed what the object has from other rows.
        request = _stored(self.write._asked, self._resource(was.rows, row))
        return isinstance(was.request, AuthorizationRequest) and _are_alike(
            [[was.request]], [[request]]
        )

    def _linked_anew(self, known: _Known, identity: tuple[Any, ...]) -> Iterator[str]:
        """The names of the relationships behind which there are other rows than before."""

        connection = self._connection
        for link, before in known.linked.items():
            now = None if before is None else link.read(connection, identity)
            if not link.is_same(before, now, connection.dialect):
                yield link.name

    def _find_row(self, known: _Known) -> tuple[tuple[Any, ...], Any]:
        """The row of an object as it is now, with the key that it has."""

        for identity in reversed(known.identities):
            row = known.rows.read(self._connection, identity)
            if row is not None:
                return identity, row
        return known.identities[-1], None

    def _decide_all(
        self,
        requests: list[AuthorizationRequest],
        deleted: list[tuple[AuthorizationRequest, Decision]],
    ) -> None:
        _decide_written(self._engine, requests)
        for request, decision in deleted:
            # Nothing is stored, so the decision on what was is that on the write.
            recorded = self._engine._record(request, decision)
            if not recorded.allowed:
                raise _NotAudited(recorded)

    def _undecided(
        self,
        what: str,
        mapper: Mapper[Any],
        identity: tuple[Any, ...],
        is_by_rule: bool = False,
        resource: Resource | None = None,
    ) -> _Refused:
        asked = self.write._asked
        rows, name = rows_of(self.schema, mapper), mapper.class_.__name__
        instead = _INSTEAD["other" if rows is None else what]
        if is_by_rule:
            is_changed = rows is not None and what == "changed"
            instead = f"{_BY_ITSELF} {_CHANGE_BEFORE if is_changed else instead}"
        logger.error(_UNDECIDED, asked.action, what, name, identity, instead)
        if resource is None:
            resource = Resource(self.schema.kind)
        if rows is not None:
            # For the audit. It is refused as well if that cannot be told.
            with suppress(Exception):
                row = rows.read(self._connection, identity)
                if row is not None:
                    resource = rows.resource(row, self._related)
        return _not_decided(self._engine, asked, resource)

    def _resource(
        self,
        rows: Rows,
        row: Any,
        related: Callable[[Related, dict[str, Any]], object] | None = None,
    ) -> Resource:
        with self._resolving():
            return rows.resource(row, related or self._related)

    @contextmanager
    def _resolving(self) -> Iterator[None]:
        """Take a failure to say what an object is for a denial, if the adapter does so."""

        try:
            yield
        except Exception as error:
            failed = self.write._framework.failed
            if failed is None:
                raise
            request, denial = failed(error)
            raise _Refused(request, self._engine._annotate(denial)) from None

    def _related(self, how: Related, keyed: dict[str, Any]) -> object:
        return self._asking(how, partial(how.ask, self._session, keyed))

    def _asking(self, how: Related, ask: Callable[[], _Result]) -> _Result:
        """Ask the session for what is in other rows, as this transaction has them."""

        self._is_asked = False
        value = ask()
        if not self._is_asked:
            # That does not have what the block has stored.
            raise RuntimeError(_READ_ELSEWHERE.format(how.name))
        return value


# -- What the sessions tell --------------------------------------------------------------

_INFO = "access_gate.writes"
# How many rows of a transaction are remembered that are stored outside of a block.
_MAX_REMEMBERED = 10_000


def _pending(session: Session) -> IdentitySet:
    """The objects that the next flush of a session is about, or the one that is going on."""

    return session.new | session.dirty | session.deleted


def _is_in(transaction: Any, savepoint: Any) -> bool:
    """Whether a transaction of a session is a savepoint, or one in that."""

    while transaction is not None and transaction is not savepoint:
        transaction = transaction.parent
    return transaction is not None


def _place(mapper: Mapper[Any], identity: Iterable[Any]) -> _Row:
    return name_of(mapper.primary_key[0].table), tuple(identity)


def _key_now(state: InstanceState[Any]) -> Iterator[Any]:
    """The key of an object that was stored, with what the code has assigned since.

    What is read of it can be the same key in another form, such as a time without its zone,
    or a text that is the same to the collation.
    """

    mapper = state.mapper
    for column, old in zip(mapper.primary_key, state.identity or (), strict=False):
        name = mapper.get_property_by_column(column).key
        yield state.dict.get(name, old) if name in state.committed_state else old


def _key_read(state: InstanceState[Any]) -> Iterator[Any]:
    """The key of an object that was stored, in the form that the database has given it."""

    mapper = state.mapper
    for column, old in zip(mapper.primary_key, state.identity or (), strict=False):
        name = mapper.get_property_by_column(column).key
        yield old if name in state.committed_state else state.dict.get(name, old)


def _changes(instance: object) -> frozenset[str]:
    """What a flush changes of an object that is stored: the one that is due, or going on."""

    state: InstanceState[Any] = sqlalchemy.inspect(instance)
    # What was added to a list from its other side, while the list is not loaded.
    waiting = vars(state).get("_pending_mutations", ())
    return frozenset(
        name
        # What has been assigned, which can be what it was. Every session asks this of
        # every object that it stores, so not of the other attributes.
        for name in {*state.committed_state, *waiting}
        if name in waiting
        or get_history(instance, name, PassiveFlag.PASSIVE_NO_INITIALIZE).has_changes()
    )


class _Watch:
    """What is kept of a session: its open blocks, and what it has stored outside of them.

    A session sends what is pending before a query. If a view assigns what a
    request has sent and opens its block after that, the row that the block
    reads can have it already: it would decide the change on itself.
    """

    def __init__(self) -> None:
        self.blocks: list[_Block] = []
        # Of which transaction the rest is.
        self._root: Any = None
        self._created: dict[_Row, None] = {}
        # The names of what has changed in each row: None for all of it, and for
        # all rows if there are too many.
        self._changed: dict[_Row, frozenset[str] | None] | None = {}
        # Those of which it is not known yet whether the database gives their keys in another
        # form than the session has, and which these are, by what the database gives.
        self._unread: dict[_Row, None] = {}
        self._forms: dict[_Row, _Row] = {}
        # What a flush is about to do, until its first statement is sent, and whether it is
        # telling which objects it has deleted.
        self.flush: Any = None
        self.is_flushing = False

    # -- Before a block -------------------------------------------------------------

    def check_pending(self, session: Session, tables: _Tables) -> None:
        """Refuse to begin a block with changes that would be stored before it."""

        pending = [*session.new, *session.deleted]
        pending += filter(_changes, session.dirty)
        for instance in pending:
            mapper = object_mapper(instance)
            # Those that a block around this one sees are for that one to decide.
            if tables.has_any(mapper) and not self._seeing(mapper):
                raise RuntimeError(_PENDING.format(mapper.class_.__name__))

    def check_unchanged(
        self, session: Session, connection: Any, rows: Rows, found: Mapping[tuple[Any, ...], Any]
    ) -> None:
        """Refuse objects that are not what was stored before the transaction."""

        self._begin(session)
        name = rows.mapper.class_.__name__
        if self._changed is None:
            raise RuntimeError(_TOO_MANY.format(_MAX_REMEMBERED, name))
        unread = [identity for table, identity in self._unread if table == rows.table]
        for identity, key in rows.stored(connection, unread).items() if unread else ():
            self._forms[rows.table, tuple(key)] = rows.table, identity
        for identity in unread:
            del self._unread[rows.table, identity]
        for identity, row in found.items():
            place = rows.table, identity
            for one in (place, self._forms.get((rows.table, rows.key_of(row)), place)):
                changed = self._changed.get(one, frozenset())
                if changed is None or not rows.own.isdisjoint(changed):
                    raise RuntimeError(_CHANGED_BEFORE.format(name))

    def _begin(self, session: Session) -> None:
        """Forget what was stored in another transaction."""

        root = session.get_transaction()
        if self._root is None or self._root() is not root:
            self._root = None if root is None else weakref.ref(root)
            self._created, self._changed, self._unread, self._forms = {}, {}, {}, {}

    def _check_size(self) -> None:
        if self._changed is not None and len(self._changed) > _MAX_REMEMBERED:
            self._changed = None

    # -- What is stored ---------------------------------------------------------------

    def _seeing(self, mapper: Mapper[Any]) -> list[_Block]:
        """The blocks whose schema is about a table of the object, the innermost last."""

        return [block for block in self.blocks if block.write._tables.has_any(mapper)]

    def _allows_bulk(self, mapper: Mapper[Any]) -> bool:
        """Whether statements may change the objects of a class that nobody decides."""

        return self._seeing(mapper)[-1].write._allows_bulk

    def judge(self, name: str, what: str) -> _Block:
        """The block that says what may happen to the objects in a table: the innermost still open.

        ``what`` is what the code does, if there is none any more.
        """

        seeing = [block for block in self.blocks if block.has(name)]
        still_open = [block for block in seeing if block.is_open()]
        if not still_open:
            raise RuntimeError(_OVER.format(what, seeing[-1].write._asked.action))
        return still_open[-1]

    def _judges(self, mapper: Mapper[Any]) -> list[_Block]:
        """The blocks that are open and see the objects of a class.

        The last is the innermost of those that know what these are to the policies.
        """

        still_open = [block for block in self._seeing(mapper) if block.is_open()]
        return sorted(still_open, key=lambda block: rows_of(block.schema, mapper) is not None)

    def take(self) -> None:
        """Have the objects decided that a flush will delete, while all that they are is there.

        That is before its first statement, which can be for what is linked to them.
        """

        flush, self.flush = self.flush, None
        if flush is None:
            return
        taken: dict[tuple[_Block, Mapper[Any], bool], list[tuple[Any, ...]]] = {}
        for state, (is_deleted, is_only_listed) in [*flush.states.items()]:
            if state.identity is None or is_only_listed and not is_deleted:
                continue
            mapper, place = state.mapper, _place(state.mapper, state.identity)
            blocks = self._judges(mapper)
            if (
                blocks
                and blocks[-1].write._deletes
                and not any(place in block.known for block in blocks)
            ):
                taken.setdefault((blocks[-1], mapper, is_deleted), []).append(place[1])
        for (block, mapper, is_deleted), identities in taken.items():
            block.take(mapper, identities, is_deleted=is_deleted)

    def _open(
        self, mapper: Mapper[Any], what: str, changed: frozenset[str] | None = None
    ) -> list[_Block]:
        """The blocks that can decide what happens to an object, the one that has to last.

        ``changed`` has the names of what is changed of it, if it is not all.
        """

        still_open = self._judges(mapper)
        if not still_open:
            seeing = self._seeing(mapper)
            if seeing:
                action = seeing[-1].write._asked.action
                raise RuntimeError(_OVER.format(f"{what} a {mapper.class_.__name__}", action))
            return []
        # Of what changes in other rows that are linked to it, a block hears by the statements.
        # If it is linked to one by a column of its own, that has changed as well.
        if changed is None or not changed.issubset(mapper.relationships.keys()):
            for block in still_open:
                block.is_touched = True
        still_open[-1].check_connection(mapper)
        return still_open

    def flushed(self, session: Session, flush: Any) -> None:
        self._begin(session)
        # Without the orphans that the flush deletes, which the session lists as changed.
        states = {sqlalchemy.inspect(instance): instance for instance in session.dirty}
        stored = [one for state, one in states.items() if not flush.states.get(state, (False,))[0]]
        # All of them are looked at before anything is noted of one. And it is clear then
        # whether a new one has the row of an object that was there.
        changes: dict[_Block | None, dict[_Row, _Change]] = {}
        for instance in stored:
            for keeper, place, change in self._change(instance):
                changes.setdefault(keeper, {})[place] = change
        for keeper, places in changes.items():
            if keeper is None:
                self._remember(places)
            else:
                keeper.change(places)
        for instance in session.new:
            self._store(instance)

    def _store(self, instance: object) -> None:
        """A new object is stored."""

        mapper = object_mapper(instance)
        place = _place(mapper, mapper.primary_key_from_instance(instance))
        blocks = self._open(mapper, "stores")
        if not blocks:
            if len(self._created) < _MAX_REMEMBERED:
                self._created[place] = None
            return
        knowing = [block for block in blocks if place in block.known]
        for block in knowing:
            block.known[place].instances.append(instance)
        if not knowing:
            blocks[-1].create(mapper, instance, place)

    def _remember(self, changes: Mapping[_Row, _Change]) -> None:
        """Note what is changed that no block is about, each by the key that it has now."""

        created = {
            now: self._created.pop(place)
            for place, (now, _) in changes.items()
            if place in self._created
        }
        if self._changed is not None:
            changed, earlier = dict[_Row, frozenset[str] | None](), self._changed
            for place, (now, names) in changes.items():
                if now not in created:
                    held = earlier.pop(place, frozenset())
                    changed[now] = None if held is None else held | names
            earlier.update(changed)
            self._unread.update(dict.fromkeys(changed))
        self._created.update(created)
        self._check_size()

    def _change(self, instance: object) -> Iterator[tuple[_Block | None, _Row, _Change]]:
        """An object is stored that the session had.

        This tells what of it is changed to each block that knows it, by the key that it had.
        Without a block about it that is for the session to remember.
        """

        changed = _changes(instance)
        if not changed:
            return
        state: InstanceState[Any] = sqlalchemy.inspect(instance)
        mapper, identity = state.mapper, tuple(state.identity or ())
        # The session knows it by the key that it has then. That can be the same one, in the
        # form that the database gives it.
        place = _place(mapper, identity)
        now = _place(mapper, mapper.primary_key_from_instance(instance))
        blocks = self._open(mapper, "stores", changed)
        if not blocks:
            yield None, place, (now, changed)
            return
        knowing = [block for block in blocks if place in block.known]
        for block in knowing:
            yield block, place, (now, changed)
        rows = rows_of(blocks[-1].schema, mapper)
        own = mapper.column_attrs.keys() if rows is None else rows.own
        if not knowing and not changed.isdisjoint(own):
            is_moved = tuple(_key_now(state)) != identity
            blocks[-1].change_beside(mapper, place, now, changed, is_moved)

    def deleted(self, session: Session, instance: object) -> None:
        """An object is deleted. Those that are new were told of before.

        By a flush, or by a statement that nobody has to decide: the session
        tells of the objects that it has, and that were deleted with that.
        """

        state: InstanceState[Any] = sqlalchemy.inspect(instance)
        mapper = state.mapper
        place = _place(mapper, state.identity or ())
        blocks = self._open(mapper, "deletes")
        if not blocks:
            self._begin(session)
            # A row that has its key after that is not the one that was stored.
            self._created.pop(place, None)
            if self._changed is not None:
                self._changed[place] = self._unread[place] = None
        elif not any(
            block.may_delete(one, instance)
            for block in blocks
            # A rule can have deleted it before, which a block has found by the second.
            for one in (place, _place(mapper, _key_read(state)))
        ):
            if self.is_flushing or not self._allows_bulk(mapper):
                blocks[-1].stray("removed", mapper, place)
        else:
            if place != (now := _place(mapper, _key_now(state))):
                # Its row had another key to the end, and what was linked to it with
                # the same flush is linked to the object that this one belongs to.
                blocks[-1].stray("changed", mapper, now)


def watch_of(session: Session) -> _Watch:
    watch: _Watch | None = session.info.get(_INFO)
    if watch is None:
        watch = session.info[_INFO] = _Watch()
    return watch


@event.listens_for(Session, "before_flush")
def _before_flush(session: Session, flush: object, _: object) -> None:
    watch = watch_of(session)
    watch.flush = flush if watch.blocks else None


@event.listens_for(Session, "after_flush")
def _after_flush(session: Session, flush: object) -> None:
    watch = watch_of(session)
    watch.flushed(session, flush)
    watch.is_flushing, watch.flush = True, None


@event.listens_for(Session, "persistent_to_deleted")
def _after_delete(session: Session, instance: object) -> None:
    # An orphan too, which the session does not list as deleted.
    watch_of(session).deleted(session, instance)


@event.listens_for(Session, "after_flush_postexec")
def _after_flush_postexec(session: Session, _: object) -> None:
    watch = watch_of(session)
    watch.is_flushing = False
    for block in reversed(watch.blocks):
        if block.is_decided and block.is_touched and block.is_open():
            # An event of the application has changed what was decided.
            block.decide()


@event.listens_for(Session, "after_soft_rollback")
def _after_soft_rollback(session: Session, savepoint: object) -> None:
    for block in watch_of(session).blocks:
        block.go_back(savepoint)


@event.listens_for(Session, "after_begin")
def _after_begin(session: Session, _: object, connection: Connection) -> None:
    for block in watch_of(session).blocks:
        block.hear(connection)


@event.listens_for(Session, "before_commit")
def _before_commit(session: Session) -> None:
    current = session.get_nested_transaction()
    for block in watch_of(session).blocks:
        if block.nested is current and not block.is_decided:
            if block.is_deciding:
                raise RuntimeError(_ENDED_BY_SINK)
            # commit() in a block keeps what it has stored, with the savepoint
            # and all around it.
            block.store()
            block.decide()


def _is_autocommit(connection: Connection) -> bool:
    """Whether each statement is stored by itself, as an option says, or only the driver.

    MySQL takes a savepoint outside of a transaction too, and forgets it.
    """

    told = getattr(connection, "_is_autocommit_isolation", None)
    if told is not None:
        is_so = told()
    else:
        is_so = connection.get_execution_options().get("isolation_level") == "AUTOCOMMIT"
    driver = connection.connection.dbapi_connection
    asked = getattr(driver, "get_autocommit", None)
    return bool(is_so) or (asked() if asked else getattr(driver, "autocommit", None)) is True


def _is_keyed_by(mapper: Mapper[Any], done: Mapping[str, Collection[str]]) -> bool:
    """Whether an object may have another key if these columns are set in some tables."""

    return any(column.key in done.get(name_of(column.table), ()) for column in mapper.primary_key)


# -- Statements ----------------------------------------------------------------------------

_UPSERT: Final = re.compile(r"\bon (?:conflict|duplicate)\b", re.IGNORECASE)


def _written_by(
    statement: Any, given: Iterable[str], tables: Names, database: str
) -> Iterator[_Writing]:
    """Those of the tables that a statement writes to, with these names of its parameters."""

    if isinstance(statement, visitors.ExternallyTraversible):
        for part in visitors.iterate(statement):
            if isinstance(part, UpdateBase):
                # In a query too: WITH can have one.
                columns = _columns_of(part)
                how = _done_by(part, columns, given)
                for table in _targets(part, columns):
                    yield from ((name, how) for name in tables.of(table))
            elif isinstance(part, TextClause):
                yield from _written_in(read(part.text, database), tables)


def _is_writing(statement: Any, database: str) -> bool:
    """Whether a statement writes to any table, which one of a hook can do as a text."""

    return isinstance(statement, visitors.ExternallyTraversible) and any(
        isinstance(part, UpdateBase)
        or (isinstance(part, TextClause) and bool(read(part.text, database).writings))
        for part in visitors.iterate(statement)
    )


def _columns_of(statement: UpdateBase) -> list[Any]:
    """The columns that a statement gives values for, or their keys."""

    # Until 2.1 SQLAlchemy keeps those that are set in a given order as pairs.
    ordered = getattr(statement, "_ordered_values", None) or ()
    return [*(getattr(statement, "_values", None) or ()), *(column for column, _ in ordered)]


def _targets(statement: UpdateBase, columns: Iterable[Any]) -> Iterator[TableClause]:
    """The tables that an INSERT, an UPDATE or a DELETE is for."""

    # MySQL and MariaDB can set columns of several tables with one UPDATE.
    for given in (statement.table, *(getattr(column, "table", None) for column in columns)):
        if given is not None:
            yield from (part for part in visitors.iterate(given) if isinstance(part, TableClause))


def _done_by(
    statement: UpdateBase, columns: Iterable[Any], given: Iterable[str]
) -> frozenset[str] | None:
    """What a statement does to the rows of its table, or ``None`` if that cannot be told."""

    if isinstance(statement, Update):
        # A name of a parameter can be one of a value, too. It does not matter if it is not.
        named = (getattr(column, "key", column) for column in columns)
        return frozenset([CHANGES, *named, *given])
    if isinstance(statement, Delete):
        return frozenset([REMOVES])
    # INSERT OR REPLACE does more than to add rows.
    if isinstance(statement, Insert) and not statement._prefixes:
        # And so does ON CONFLICT DO UPDATE, but it removes none.
        is_changing = getattr(statement, "_post_values_clause", None) is not None
        return frozenset([ADDS, CHANGES, ANY] if is_changing else [ADDS])
    return None


def _written_in(text: Statement, tables: Names) -> Iterator[_Writing]:
    """Those of the tables that a text writes to."""

    for writing in text.writings:
        for word in writing.names:
            for name in tables.words.get(word, ()):
                yield name, _done_in(writing, tables.tables[name])


def _done_in(writing: Writing, table: Any) -> frozenset[str] | None:
    """What a part of a text does to the rows of a table, or ``None`` if that cannot be told."""

    if writing.how == "delete":
        return frozenset([REMOVES])
    if writing.how == "update":
        named = columns_set(writing)
        keys = {word_of(str(column.name)): str(column.key) for column in table.c}
        if named is None or not named <= keys.keys():
            return frozenset([CHANGES, ANY])
        return frozenset([CHANGES, *(keys[word] for word in named)])
    if writing.how == "insert" and "_replace" not in writing.names:
        return frozenset([ADDS, CHANGES, ANY] if _UPSERT.search(writing.text) else [ADDS])
    return None


# -- What is wrong -----------------------------------------------------------------------------

_MISSING = "There is no such {}."
_PENDING = (
    "The session has a {} with changes that are not stored yet, which the block would not "
    "decide. Change, create and delete objects inside the block."
)
_CHANGED_BEFORE = (
    "This {} was changed earlier in the transaction, outside of a block, so it is not as it was "
    "stored. A session sends what is pending before it asks for anything. Change objects inside "
    "the block, or commit before it."
)
_TOO_MANY = (
    "The transaction has changed more than {} objects outside of a block, so it is not known "
    "whether this {} is one of them. Commit before the block."
)
_OVER = (
    "The code {} after it has ended the transaction of its block for {!r}. Open another block for "
    "that."
)
_LATE = (
    "A statement writes to {!r} after the block has decided what it stores{}. Run it in the block "
    "before the commit(), or after the block."
)
_ENDED_BY_SINK = (
    "The transaction is committed while the block decides what it stores, by a policy or an audit "
    "sink. A sink can add its events to the session of a request, but has to leave the commit() "
    "to the request."
)
_BY_RULE = (
    "A statement for {!r} has the database change or delete rows of {!r} as well, by the rule of a "
    "foreign key, and the block that is open cannot tell which. Name the rows by their keys in a "
    "statement that is no text, or change the objects with the session. If nobody has to decide "
    "what becomes of the others, say so with allow_bulk=True."
)
_RULE_ELSEWHERE = (
    "The session writes to {!r} in another connection than to the objects of the block, and a "
    "foreign key says that rows of {!r} are deleted or changed with that. The block could not see "
    "it. If the database does no such thing, say so with allow_bulk=True."
)
_NO_CLASS = (
    "The database is about to change or delete rows of {!r}, by the rule of a foreign key, and the "
    "schema of the block does not say which class they are of. Describe the objects by the "
    "attributes of the class in columns_schema(), and not by the columns of the table."
)
_TOO_MANY_BESIDE = (
    "More than {} other objects would be deleted or changed with what the block does, which is "
    "more than it decides. Delete some of them before that, in blocks of their own."
)
_LINKED_BEFORE = (
    "A statement has changed rows of {!r}, from which {!r} is read, before the block deletes the "
    "{} object {!r}. It is decided as it was before the block, which cannot be told any more. "
    "Delete it before that, or with the session together with what is linked to it. If nobody has "
    "to decide what such statements do, say so with allow_bulk=True."
)
_ELSEWHERE = "This {} is stored in another database than the block has read it from."
_READ_ELSEWHERE = (
    "The session has not asked the database that it writes to for {!r}, so the answer does not "
    "have what the block has stored. Give the write a session that reads from where it writes."
)
_BEHIND = (
    "The session has read this {} from another database than it writes to, which does not have "
    "what is stored now. Give the write a session that reads from where it writes."
)
_STORE = "To store what the block did so far, call commit() of the session."
_COMMITTED = (
    "The connection was to be committed in an open block, with what nobody has decided, and is "
    "given up. Call commit() of the session, which has the block decided first."
)
_NOTHING = (
    "The block of the write for {!r} has stored no new object, so there is nothing to decide, and "
    "all that it did is undone. Name an object that exists already."
)
_UNDECIDED = (
    "The write %r has %s the %s object %r, which is not what it was decided for, and is undone. %s"
)
_INSTEAD = {
    "changed": "Name an object that exists, or change it in a block of its own.",
    "created": "It was to change an object that exists: create another in a block of its own.",
    "removed": "Decide a delete as an action of its own, with deletes=True.",
    "other": "The schema does not describe it, but its table: give it a block with its own schema.",
}
_BY_ITSELF = (
    "The database did that by itself, by the rule of a foreign key, with what the write has "
    "deleted or changed."
)
_CHANGE_BEFORE = "Change the object before that, in a block of its own."

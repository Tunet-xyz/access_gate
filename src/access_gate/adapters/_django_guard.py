"""A guard that lets nobody store what nobody decides, for the tables of some Django models.

Private to the adapter for Django, which has the public name.

Each statement that Django sends is read before it is sent. One that writes to a
table of the guard has to come from a block of ``writing()`` that decides the
rows of that table, over the same connection. What the block makes of it is the
matter of the block.
"""

from __future__ import annotations

import logging
from asyncio import get_running_loop
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final, ParamSpec, TypeVar

from asgiref.sync import sync_to_async
from django.apps import apps
from django.db import connections, models
from django.db.backends.signals import connection_created

from ._django_deletes import rules_of
from ._django_rows import table_of, tables_about, tables_behind
from ._guards import Marks, Scope, reason_of
from ._statements import Statement, may_change, read, shown
from .django_orm import ModelSchema, _steps

logger = logging.getLogger("access_gate.adapters.django")

_Parameters = ParamSpec("_Parameters")
_Result = TypeVar("_Result")
# A model, a schema of one, the name of a model such as "library.Document", or the label of
# an app, which means all of its models.
Guarded = type[models.Model] | ModelSchema | str

_BY_ITSELF: Final = (
    "Nobody decides what this statement stores in {table!r} ({what}), so it is not sent: "
    "{statement!r}. {instead}"
)
_WITH_OTHERS: Final = (
    "Nobody decides what the database deletes or changes in {table!r} ({what}) with the rows that "
    "this statement deletes, so it is not sent: {statement!r}. {instead}"
)
_INSTEAD: Final = (
    "Put the code that sends it into a block of writing() with a schema for {model}, or, if nobody "
    "has to decide it, into a block of the guard's exempt() with the reason."
)


@dataclass(frozen=True, slots=True)
class _Guarded:
    """A table, by the class that a block has to be about to decide its rows."""

    model: type[models.Model]
    # What an object of the class has there, if that is not a row of its own.
    link: str
    of: type[models.Model] | None = None

    @property
    def name(self) -> str:
        return (self.of or self.model)._meta.db_table

    @property
    def what(self) -> str:
        return f"{self.model.__name__}.{self.link}" if self.link else self.model.__name__


class _Scope(Scope):
    """What is said about the writes of a ``with`` block, of a function or of a request."""

    # As middleware, it takes requests of either kind.
    sync_capable = async_capable = True

    def _mark(self) -> tuple[WriteGuard, bool]:
        """The guard, and whether it is closed here."""

        raise NotImplementedError

    def _begin(self) -> None:
        if self._mark()[1] and _is_on_event_loop():
            raise RuntimeError(
                "In asynchronous code, open a guard with async with: Django sends its statements "
                "from another thread, which the guard has to hear."
            )
        self._add()

    async def _begin_async(self) -> None:
        # Django sends its statements from another thread than that of the event loop.
        await sync_to_async(_listen_to_all)()
        self._add()

    def _add(self) -> None:
        _listen_to_all()
        _MARKS.add(self._mark())

    def _end(self) -> None:
        _MARKS.remove(self._mark())


class WriteGuard(_Scope):
    """Refuses whatever would be stored in the tables of some models without a decision.

    Give it the schemas that your blocks of ``writing()`` have, models, names
    such as ``"library.Document"``, or the label of an app for all of its
    models. As middleware it guards each request, and a function or a block of
    code if you use it as a decorator or in a ``with`` statement::

        guard = WriteGuard(DOCUMENTS, Share)

        MIDDLEWARE = ["library.security.guard", ...]

    While it is open, a statement that writes to one of the tables raises
    ``RuntimeError`` before it is sent, unless a block of ``writing()`` that is
    about these rows sends it. ``except_for`` names models whose own table is
    left out. With ``report_only=True`` it logs what it would refuse.
    """

    def __init__(
        self,
        *guarded: Guarded,
        except_for: Iterable[Guarded] = (),
        report_only: bool = False,
    ) -> None:
        if not guarded:
            raise TypeError(
                "Say what to guard: models, schemas of model_schema() or labels of apps. "
                "WriteGuard.for_all_models() guards them all."
            )
        self._set_up(guarded, except_for, report_only)

    @classmethod
    def for_all_models(
        cls, *, except_for: Iterable[Guarded] = (), report_only: bool = False
    ) -> WriteGuard:
        """A guard for every model that is installed, those that you add later included.

        Django and its packages store something for many a request: sessions, the
        time of the last login, the admin's log. ``report_only=True`` shows what that
        is, and ``except_for`` takes it out.
        """

        guard = cls.__new__(cls)
        guard._set_up(None, except_for, report_only)
        return guard

    def _set_up(
        self, guarded: Iterable[Guarded] | None, except_for: Iterable[Guarded], report_only: bool
    ) -> None:
        if isinstance(except_for, str | ModelSchema):
            raise TypeError("except_for takes a list of models, schemas or labels of apps.")
        self._guarded = None if guarded is None else tuple(guarded)
        self._except_for, self._report_only = tuple(except_for), report_only
        for one in (*(self._guarded or ()), *self._except_for):
            if not _is_guarded(one):
                raise TypeError(
                    "A guard takes models, schemas of model_schema(), names of models such as "
                    f'"library.Document" and labels of apps, not {one!r}.'
                )
        # By the kind of a database: the tables by the words for them.
        self._tables: dict[Any, tuple[object, dict[str, _Guarded]]] = {}
        if apps.models_ready:
            self._models()
        # Not before there is a guard: from here on Django reports each object that it saves.
        from . import _django_writes

        self._writes = _django_writes
        connection_created.connect(_connected, dispatch_uid="access_gate.guard")

    def __call__(self, function: Callable[_Parameters, _Result]) -> Callable[_Parameters, _Result]:
        if apps.models_ready:
            # A name that does not exist is told when the application starts.
            self._models()
        return super().__call__(function)

    def exempt(self, reason: str) -> _Exemption:
        """A block, or a decorator, in which nobody has to decide what is stored.

        The reason is for whoever reads the code::

            with guard.exempt("The nightly import checks each row by itself."):
                import_documents()
        """

        return _Exemption(self, reason_of(reason))

    def _mark(self) -> tuple[WriteGuard, bool]:
        return self, True

    # -- What it guards ----------------------------------------------------------------

    def _models(self) -> tuple[list[tuple[Any, ModelSchema | None]], set[Any]]:
        """The models that it guards, each with its schema if it has one, and the exceptions."""

        found: list[tuple[Any, ModelSchema | None]]
        if self._guarded is None:
            found = [(model, None) for model in apps.get_models(include_auto_created=True)]
        else:
            found = [one for given in self._guarded for one in _models_of(given)]
        left_out = {
            model._meta.concrete_model for one in self._except_for for model, _ in _models_of(one)
        }
        return found, left_out

    def _tables_of(self, connection: Any) -> Mapping[str, _Guarded]:
        known, kind = apps.get_models(include_auto_created=True), type(connection.ops)
        if kind not in self._tables or self._tables[kind][0] is not known:
            guarded, left_out = self._models()
            tables = dict[str, _Guarded]()
            for model, schema in guarded:
                # The rows of a proxy are those of its class, and can have more in a subclass.
                for table in tables_about(model._meta.concrete_model, connection).values():
                    tables[table.word] = _Guarded(table.model, "")
                for word, belonging in linked_to(model, schema, connection).items():
                    tables.setdefault(word, belonging)
            for model in left_out:
                tables.pop(table_of(model, connection).word, None)
            self._tables[kind] = known, tables
        return self._tables[kind][1]

    # -- What is sent ------------------------------------------------------------------

    def _check(self, statement: Statement, connection: Any) -> None:
        """Refuse a statement that writes to one of its tables, if nobody decides that."""

        tables = self._tables_of(connection)
        for writing in statement.writings:
            for word in dict.fromkeys(writing.names):
                if word in tables and not self._is_decided(word, connection):
                    self._refuse(_BY_ITSELF, tables[word], statement)
                rules = rules_of(connection).get(word) if writing.may_remove else None
                for other in rules.reached if rules is not None else ():
                    if other in tables and not self._is_decided(other, connection):
                        self._refuse(_WITH_OTHERS, tables[other], statement)

    def _is_decided(self, word: str, connection: Any) -> bool:
        """Whether a block that is open decides the rows of a table, as far as it is about them."""

        return any(
            write.connection is connection
            and (word in write.tables or word in linked_to(write.model, write._schema, connection))
            for write in self._writes._open()
        )

    def _refuse(self, message: str, table: _Guarded, statement: Statement) -> None:
        told = message.format(
            table=table.name,
            what=table.what,
            statement=shown(statement.text),
            instead=_INSTEAD.format(model=table.model.__name__),
        )
        if not self._report_only:
            raise RuntimeError(told)
        logger.warning("A guard would refuse this, sent by %s: %s", self._writes._place(), told)


class _Exemption(_Scope):
    """A block in which a guard is open."""

    def __init__(self, guard: WriteGuard, reason: str) -> None:
        self._guard, self.reason = guard, reason

    def _mark(self) -> tuple[WriteGuard, bool]:
        return self._guard, False


def _is_guarded(given: object) -> bool:
    if isinstance(given, ModelSchema):
        return given.model is not None
    if isinstance(given, str):
        return bool(given)
    return isinstance(given, type) and issubclass(given, models.Model)


def _models_of(given: Guarded) -> Iterator[tuple[Any, ModelSchema | None]]:
    if isinstance(given, ModelSchema):
        yield given.model, given
    elif not isinstance(given, str):
        yield given, None
    elif "." in given:
        yield apps.get_model(given), None
    else:
        for model in apps.get_app_config(given).get_models(include_auto_created=True):
            yield model, None


# -- Rows that belong to an object, in tables of others -----------------------------------


def linked_to(model: Any, schema: ModelSchema | None, connection: Any) -> dict[str, _Guarded]:
    """The tables with what belongs to the objects of a model, by the words for them.

    Those are the tables behind its many-to-many fields, and those with rows that
    refer to an object if the schema reads an attribute from them.
    """

    found = dict[str, _Guarded]()
    links = [
        (link, table.model)
        for table in tables_about(model._meta.concrete_model, connection).values()
        for link in table.model._meta.local_many_to_many
        # That of another package can have the links of objects of any class in one table.
        if isinstance(link, models.ManyToManyField)
    ]
    for column in () if schema is None else (*schema.attributes.values(), schema.identifier):
        step = None if column is None else _steps(model, column.column)[0]
        # What it refers to itself, such as a project, is an object of its own.
        if step is not None and not step.concrete:
            links.append((step, model))
    for link, own in links:
        if link.many_to_many:
            tables = tables_behind(link, connection)
        else:
            other = link.related_model
            tables = [table_of(one, connection) for one in (other, *other._meta.get_parent_list())]
        for table in tables:
            found.setdefault(table.word, _Guarded(own, link.name, table.model))
    return found


# -- Which guards are closed ----------------------------------------------------------------

# Each block of a guard, and of an exemption from one, the innermost last.
_MARKS: Final = Marks[tuple[WriteGuard, bool]]("access_gate_guards")


def _is_on_event_loop() -> bool:
    try:
        get_running_loop()
    except RuntimeError:
        return False
    return True


def _listen_to_all() -> None:
    """Hear what is sent over the connections that this thread has."""

    for connection in connections.all(initialized_only=True):
        _listen(connection)


def _listen(connection: Any) -> None:
    if _hear not in connection.execute_wrappers:
        # First, and for good: who adds one for a while takes the last one away after that.
        connection.execute_wrappers.insert(0, _hear)


def _connected(sender: object, connection: Any, **_: object) -> None:
    _listen(connection)


def _hear(execute: Callable[..., Any], sql: Any, params: Any, many: bool, context: Any) -> Any:
    """What a connection does with each statement, whether a guard is there or not."""

    marks = _MARKS.get()
    if marks:
        # Of several blocks of one guard the innermost says what counts.
        closed = [guard for guard, is_closed in dict(marks).items() if is_closed]
        if closed:
            connection = context["connection"]
            text = closed[0]._writes._text(sql, connection)
            if may_change(text):
                statement = read(text, connection.vendor)
                for guard in closed:
                    guard._check(statement, connection)
    return execute(sql, params, many, context)

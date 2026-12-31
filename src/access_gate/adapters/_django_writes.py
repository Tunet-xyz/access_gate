"""A write of Django objects, decided on their rows before it and after it.

Private to the adapters for Django and Django REST Framework.

Both states are read from the database, inside the transaction of the write: an
object in memory is what a request has already made of it. What the write has
stored is known from the signals that Django sends for each object it saves, and
from the statements that are sent while the block is open. One that may change
the rows of other objects is refused, unless nobody has to decide that.

What goes along with an object that is deleted is read before the first
statement that deletes anything. By the time that its own row is deleted, those
that say whose it was can be gone.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import cached_property, partial
from itertools import islice
from types import FrameType
from typing import TYPE_CHECKING, Any, Final

from django.core.exceptions import (
    FieldError,
    ObjectDoesNotExist,
    PermissionDenied,
    ValidationError,
)
from django.db import connections, models, router, transaction
from django.db.backends.signals import connection_created
from django.db.models import Q, QuerySet
from django.db.models.query import ModelIterable
from django.db.models.signals import post_save, pre_save
from django.http import Http404, HttpRequest

from ..engine import ErrorMode
from ..exceptions import AuthorizationDenied
from ..filtering import _refused_anyway
from ..types import _STORED, _WRITTEN, AuthorizationRequest, Decision, Resource
from ..writes import (
    _ENDLESS,
    _MOST_DECISIONS,
    _alike,
    _are_alike,
    _check_free,
    _not_decided,
    _NotAudited,
    _Refused,
    _stored,
    _written,
)
from ._django_deletes import Rules, Values, Way, Ways, follow, rules_of, ways_back
from ._django_rows import (
    Link,
    Row,
    Table,
    as_sent,
    beside,
    check_names,
    found_by,
    is_same,
    is_told,
    key_name,
    keys_of,
    links_beside,
    plain,
    received,
    rows_behind,
    rows_behind_each,
    rows_of,
    table_of,
    tables_about,
    tables_behind,
    tables_read,
)
from ._statements import (
    BULK,
    ENDS,
    Writing,
    key_inserted,
    keys_in,
    may_change,
    read,
    referring_in,
    savepoint_in,
    shown,
    words_read,
)
from .django_orm import ModelSchema, _parts, _resource, _resources

if TYPE_CHECKING:
    from .django import DjangoAuthorizer

logger = logging.getLogger("access_gate.adapters.django")


class Denied(AuthorizationDenied, PermissionDenied):
    """A write that was refused, and is undone. Django answers it with a 403."""


class _TooManyError(Exception):
    """More would go along with a delete than a write decides."""


@dataclass(eq=False, slots=True)
class _Known:
    """An object that the write was given, or that goes along if it deletes one, as it was."""

    row: Any
    # Where it is stored: its rows as one of the class by which it is named.
    rows: set[Row]
    # What was decided then, which is all there is to decide if it is deleted. One that goes
    # along is not decided before that.
    request: AuthorizationRequest
    decision: Decision | None
    resource: Resource
    # What can change besides the attributes of its resource. The links are found by the words
    # for the tables behind them.
    fields: dict[str, Any]
    # The rows behind a link as they were before the first statement that writes to such a
    # table, or ``None`` if they cannot be compared.
    linked: dict[Link, list[Any] | None] = field(default_factory=dict)
    # What subclasses add to it, as it was before the write has changed that, or ``None`` if it
    # was no object of the subclass.
    parts: dict[type[models.Model], Any] = field(default_factory=dict)
    # Of one that goes along: why it has no resource, and whether a statement was about it.
    refused: _Refused | None = None
    is_sent: bool = False


@dataclass(frozen=True, slots=True)
class _Created:
    """An object that the write has created."""

    # The class to read it as, and its keys by the classes that it has a row of.
    model: type[models.Model]
    keys: dict[Any, object]
    # Where the application has done it, if the write was to change another.
    place: str


@dataclass(frozen=True, slots=True)
class _Stray:
    """An object that the write has stored, and that nobody decided."""

    what: str
    model: type[models.Model]
    # How it is found, if it can be.
    key: dict[str, object] | None
    # Where the application has done it.
    place: str
    # What it was, if it is gone by now.
    resource: Resource | None = None


@dataclass(eq=False, slots=True)
class _Save:
    """An object that Django saves, and what it has sent for that."""

    # The one that decides the object.
    write: Write
    instance: models.Model
    # The tables to which it has added a row, with the key that was sent.
    added: dict[str, tuple[object, ...]] = field(default_factory=dict)
    # Those in which it has changed a row that is not one of the block.
    changed: set[str] = field(default_factory=set)

    def rows(self) -> dict[str, tuple[object, ...]]:
        try:
            return rows_of(self.instance, self.write.connection)
        except Exception:
            # With such a key Django cannot save it.
            return {}

    def has_added(self, word: str, key: tuple[object, ...]) -> bool:
        sent = self.added.get(word)
        # What the database has made of a key, Django has put into the object.
        return sent is not None and key == (self.rows().get(word) if None in sent else sent)


class Write:
    """A write while it happens: the objects that it may store, and those that it stored."""

    def __init__(
        self,
        authorizer: DjangoAuthorizer,
        request: HttpRequest,
        action: str,
        schema: ModelSchema,
        *,
        target: Any = None,
        resource_of: Callable[[Any], object] | None = None,
        deletes: bool,
        allow_bulk: bool,
        using: str | None,
    ) -> None:
        if not isinstance(schema, ModelSchema) or schema.model is None:
            raise TypeError("A write requires a schema that model_schema() returned.")
        self._authorizer, self._request, self._action = authorizer, request, action
        self._schema, self.model = schema, schema.model
        self._concrete: Any = schema.model._meta.concrete_model
        if isinstance(target, QuerySet):
            self._check_queryset(target)
            given: Any = target
            alias = given._db or router.db_for_write(given.model, **given._hints)
        else:
            objects = target if isinstance(target, list) else [target]
            for instance in objects if target is not None else ():
                self._check_model(instance)
            alias = using or router.db_for_write(schema.model, instance=next(iter(objects), None))
        self._is_described = resource_of is None
        self._resource_of = resource_of or partial(_resource, schema=schema, primary=True)
        self._routed = using is None
        self.alias = using or alias
        self.deletes, self.allows_bulk = deletes, allow_bulk
        # One release of the policies decides all of the write.
        self._engine, denial = authorizer.engine._deciding()
        asked = authorizer._inputs(request, action, None)
        if isinstance(asked, Decision):
            raise Denied(asked)
        _check_free(asked)
        self._asked = asked
        if denial is not None:
            about = replace(asked, resource=Resource(schema.kind))
            raise Denied(self._engine.record_denial(about, denial))
        self._named: dict[object, _Known] = {}
        # Whether it was given a list of them, which can be empty.
        self._is_given = False
        self._created: dict[object, _Created] = {}
        # What goes along if those are deleted that are named, and from which of these it has
        # been looked for. ``None`` if that is too much.
        self._along: dict[object, _Known] = {}
        self._followed: set[object] = set()
        self._is_too_much = self._is_following = False
        # The rows of all of these, those that parent classes have included, and whose they are.
        self.rows: set[Row] = set()
        self._owners: dict[Row, _Known] = {}
        self._strays: list[_Stray] = []
        self._told: list[_Refused] = []
        # What can change of an object of a class, and by the words for the tables behind them
        # its links, with the objects of which the rows behind them are not read yet.
        self._beside: dict[type[models.Model], tuple[dict[str, Any], dict[str, list[Link]]]] = {}
        self._unread: dict[str, dict[Link, list[_Known]]] = {}
        # The words of what a decision has read, and whether what it was about may be
        # another by now.
        self._read: set[str] | None = None
        self._is_touched = False
        self.is_open = False
        self.connection: Any = None
        # Of all connections, if no other write is around this one.
        self.listeners: list[_Listener] = []

    # -- Before anything is stored --------------------------------------------

    def refuse_early(self) -> None:
        """Refuse a subject that would be denied whatever it stores."""

        refused = _refused_anyway(
            self._engine, self._asked, self._schema, is_described=self._is_described
        )
        if refused is not None:
            raise Denied(self._engine._record(*refused))

    @contextmanager
    def happening(self) -> Iterator[None]:
        """The transaction of the write. A refusal undoes it, and is audited after that."""

        try:
            with transaction.atomic(using=self.alias), self._listening():
                yield
        except _Refused as refused:
            decision = self._engine._record(refused.request, refused.decision)
            raise Denied(decision) from None
        except _NotAudited as refused:
            raise Denied(refused.decision) from None
        finally:
            for told in self._told:
                self._engine._record(told.request, told.decision)

    @contextmanager
    def _listening(self) -> Iterator[None]:
        """Hear of all that is stored from here on. What waits for the commit comes after it."""

        self.connection = connections[self.alias]
        writes = (*_open(), self)
        if writes[0] is self:
            for connection in connections.all(initialized_only=True):
                self.hear(connection)
        self._listener = writes[0].hear(self.connection)
        outside = _WRITES.set(writes)
        self.is_open = True
        try:
            yield
        finally:
            self.is_open = False
            _WRITES.reset(outside)
            for listener in self.listeners:
                listener.stop()

    def hear(self, connection: Any, *, first: bool = False) -> _Listener:
        """What listens to a connection as long as this write is open."""

        for listener in self.listeners:
            if listener.connection is connection:
                return listener
        listener = _Listener(connection)
        self.listeners.append(listener)
        wrappers = connection.execute_wrappers
        wrappers.insert(0 if first else len(wrappers), listener)
        return listener

    def name(self, instance: models.Model) -> _Refused | None:
        """Lock an object that the write is about, and decide the write on it as it is stored.

        Returns the refusal, if it is one. Without it the write may store the object.
        """

        key, own = self._key(instance), self._class_of(instance)
        if key in self._named:
            table = table_of(own, self.connection)
            # As one of a subclass now, it may be.
            sent = rows_of(instance, self.connection)[table.word]
            self.extend(table, {sent: self._named[key]})
            return None
        if key in self._created:
            return None
        self._check_stored(instance)
        row = self._row(own, self._found_by(key))
        if row is None:
            raise self._missing()
        return self._name([row])

    def name_all(self, target: Any) -> Any:
        """The same for a queryset or a list of objects. Returns a queryset of just these.

        Raises the refusal of the first that is refused. What is gone by now is left
        out of a queryset, and a 404 for a list.
        """

        self._is_given = True
        is_queryset = isinstance(target, QuerySet)
        found: dict[object, type[models.Model]] = {}
        if is_queryset and target._result_cache is None:
            asked = target.using(self.alias)
            if target.query.select_for_update_of:
                # Django locks only rows that are read with the objects: of("self", "board").
                keys: Iterable[object] = map(self._key, asked[: _MOST_ROWS + 1])
            else:
                name = key_name(self.model)
                keys = asked.values_list(name, flat=True)[: _MOST_ROWS + 1]
            found = dict.fromkeys(keys, self._read_as(target.model))
        else:
            for instance in target:
                self._check_stored(instance)
                found[self._key(instance)] = self._class_of(instance)
        if len(found) > _MOST_ROWS:
            raise ValueError(_TOO_MANY_NAMED.format(_MOST_ROWS))
        rows: dict[object, Any] = {}
        for own in dict.fromkeys(found.values()):
            rows |= self._rows(own, [key for key, one in found.items() if one is own])
        if not is_queryset and len(rows) < len(found):
            raise self._missing()
        refused = self._name([rows[key] for key in found if key in rows])
        if refused is not None:
            raise refused
        classes = {*found.values()}
        model: Any = classes.pop() if len(classes) == 1 else self.model
        kind = QuerySet
        if is_queryset:
            model, kind = target.model, type(target)
        named = [keys_of(one.row)[model._meta.concrete_model] for one in self._named.values()]
        return kind(model=model, using=self.alias).filter(pk__in=named)

    def _missing(self) -> Http404:
        return Http404(f"No {self.model.__name__} matches the given query.")

    def _check_stored(self, instance: models.Model) -> None:
        own = self._class_of(instance)
        if self._key(instance) is None or instance._state.adding:
            raise ValueError(
                f"This {instance.__class__.__name__} is not stored yet. Name no object for a write "
                "that creates one."
            )
        to = router.db_for_write(own, instance=instance) if self._routed else self.alias
        if to != self.alias:
            raise ValueError(_OTHER_DATABASE.format(own.__name__, to, self.alias))

    def _name(self, rows: Sequence[Any]) -> _Refused | None:
        # By the key as the database has it: to a collation "acme" and "ACME" may be one.
        new = {self._key(row): row for row in rows}
        decided = []
        for resource in self._resources([*new.values()]):
            if isinstance(resource, _Refused):
                return resource
            request = _stored(self._asked, resource)
            decision = self._engine._decide_state(request, _STORED)
            if not decision.allowed:
                return _Refused(request, decision)
            decided.append((request, decision, resource))
        unread: dict[str, dict[Link, list[_Known]]] = {}
        for (key, row), (request, decision, resource) in zip(new.items(), decided, strict=True):
            along = self._along.get(key)
            if along is not None:
                # It went along with another. What was done to it until now is undecided.
                if along.is_sent and self._is_changed(along, row):
                    self.stray("changed", type(row), self._found_by(key))
                self._take_out(along)
            fields, links = self._about(type(row))
            sent = rows_of(row, self.connection)
            named = _Known(row, {*sent.items()}, request, decision, resource, fields)
            # With a savepoint that is undone, the lock is gone.
            self._note(self._named, key, named)
            self.know(sent, named)
            for word, beside_it in links.items():
                for link in beside_it:
                    unread.setdefault(word, {}).setdefault(link, []).append(named)
        for word, waiting in unread.items():
            before = self._unread.setdefault(word, {})
            for link, those in waiting.items():
                self._note(before, link, [*before.get(link, ()), *those])
        return None

    def _about(self, own: type[models.Model]) -> tuple[dict[str, Any], dict[str, list[Link]]]:
        """What can change of the objects of a class besides the attributes of the resource."""

        if own not in self._beside:
            fields = beside(self._schema, own._meta.concrete_fields)
            others = [one.model for one in self.tables.values() if not issubclass(own, one.model)]
            beside_it = links_beside(self._schema, own, others)
            names = (link.name for link, has in beside_it if has is own)
            check_names(self._schema, own, [*fields, *names])
            links: dict[str, list[Link]] = {}
            for link in beside_it:
                for table in tables_behind(link[0], self.connection):
                    links.setdefault(table.word, []).append(link)
            self._beside[own] = fields, links
        return self._beside[own]

    def extend(
        self, table: Table, parts: Mapping[tuple[object, ...], _Known], *, is_new: bool = False
    ) -> None:
        """The rows are what a subclass adds to objects, and are about to change or are new.

        By their keys, each with its object.
        """

        new = {key: one for key, one in parts.items() if (table.word, key) not in self.rows}
        if not new:
            return
        is_part = table.word in self.tables
        if is_part:
            self._compare([*new.values()], table.model, is_new=is_new)
        for key, one in new.items():
            self.know({table.word: key}, one if is_part else None)

    def compare_all(self, table: Table) -> None:
        """Any row of a table may change, those that are parts of the objects included."""

        self._compare(
            [named for named in self._named.values() if not isinstance(named.row, table.model)],
            table.model,
        )

    def _compare(
        self, objects: Sequence[_Known], model: type[models.Model], *, is_new: bool = False
    ) -> None:
        lacking = {self._key(one.row): one for one in objects if model not in one.parts}
        rows = {} if is_new else self._rows(model, [*lacking])
        for key, one in lacking.items():
            self._note(one.parts, model, rows.get(key))

    def owners(self, rows: Iterable[Row]) -> list[_Known]:
        """The objects that have one of these rows, without those that are created."""

        found = (self._owners.get(row) for row in rows)
        return [*dict.fromkeys(one for one in found if one is not None)]

    def tell(self, refused: _Refused) -> None:
        """Audit a refusal that the view itself was told of, once the write is over."""

        self._told.append(refused)

    def look(self, instance: models.Model) -> Decision:
        """The audited decision on an object as it is, for someone who only asks."""

        try:
            request = _stored(self._asked, self._resource(instance))
        except _Refused as refused:
            return self._engine._record(refused.request, refused.decision)
        return self._engine._record(request, self._engine._decide_state(request, _STORED))

    # -- What goes along with it ----------------------------------------------------

    def expect(self, writings: Iterable[Writing]) -> None:
        """A statement is about to be sent, which can delete something, or change what tells
        whose the objects are that go along."""

        if self.deletes and len(self._followed) < len(self._named):
            for writing in writings:
                read_from = self._sources
                if (
                    writing.may_remove
                    or read_from is None
                    or not read_from.isdisjoint(writing.names)
                ):
                    self.look_ahead()
                    return

    @cached_property
    def _sources(self) -> frozenset[str] | None:
        """The words for what the resource of an object is read from, besides its own row.

        ``None`` if only the application knows that.
        """

        return tables_read(self._schema, self.connection) if self._is_described else None

    def look_ahead(self) -> bool:
        """Keep what goes along if the objects that are named are deleted, as it is now.

        Returns whether there may be any that was not known before.
        """

        if not self.deletes or self._is_following or len(self._followed) == len(self._named):
            return False
        new = {key: named.row for key, named in self._named.items() if key not in self._followed}
        ways = ways_back(self._concrete)
        if ways:
            self._is_following = True
            try:
                self._follow(ways, [*new.values()])
            except _TooManyError:
                self._is_too_much = True
                self._listener.noted(partial(setattr, self, "_is_too_much", False))
                for one in [*self._along.values()]:
                    self._take_out(one)
            finally:
                self._is_following = False
        self._followed |= new.keys()
        self._listener.noted(partial(self._followed.difference_update, new.keys()))
        return bool(ways)

    def _follow(self, ways: Ways, rows: Sequence[Any]) -> None:
        counts: dict[Any, int] = {}

        def of_first(names: tuple[str, ...]) -> list[Values]:
            return [tuple(getattr(row, name) for name in names) for row in rows]

        def of_others(way: Way, values: list[Values], names: tuple[str, ...]) -> list[Values]:
            is_own = way.model is self._concrete
            if way.is_certain and names == way.asked and not is_own:
                return values
            there = way.rows(self.model if is_own else way.model, values, self.alias)
            if is_own:
                there = self._locked(there).order_by("pk")
            else:
                there = there.values_list(*names)
            found = _first(there, _MOST_ROWS, self.connection)
            counts[way.model] = counts.get(way.model, 0) + len(found)
            if counts[way.model] > _MOST_ROWS:
                raise _TooManyError
            if not is_own:
                return found
            self._keep(found, is_sent=way.is_unsaid and not self.allows_bulk)
            return [tuple(getattr(row, name) for name in names) for row in found]

        follow(ways, {self._concrete: of_first}, of_others)

    def _keep(self, rows: Sequence[Any], *, is_sent: bool) -> None:
        """Keep some objects as they are, that would go along with one that is deleted."""

        new = {}
        for row in rows:
            key = self._key(row)
            if key in self._along and is_sent:
                self._along[key].is_sent = True
            elif key not in self._along and key not in self._named and key not in self._created:
                new[key] = row
        for (key, row), told in zip(new.items(), self._resources([*new.values()]), strict=True):
            # It is refused for that only if it is deleted.
            refused = told if isinstance(told, _Refused) else None
            resource = Resource(self._schema.kind) if isinstance(told, _Refused) else told
            request = _stored(self._asked, resource) if refused is None else refused.request
            sent, (fields, _) = rows_of(row, self.connection), self._about(type(row))
            one = _Known(row, {*sent.items()}, request, None, resource, fields)
            one.refused, one.is_sent = refused, is_sent
            self._note(self._along, key, one)
            self.know(sent, one)

    def _take_out(self, one: _Known) -> None:
        """An object is no longer one that goes along with others."""

        key = self._key(one.row)
        rows = {row for row in one.rows if self._owners.get(row) is one}
        del self._along[key]
        for row in rows:
            del self._owners[row]
        self.rows -= rows

        def undo() -> None:
            self._along[key] = one
            self.rows.update(rows)
            self._owners.update(dict.fromkeys(rows, one))

        self._listener.noted(undo)

    # -- What it stores ---------------------------------------------------------

    def sees(self, instance: models.Model) -> bool:
        """Whether an object is one of those that the schema describes."""

        return isinstance(instance, self._concrete)

    @cached_property
    def tables(self) -> dict[str, Table]:
        """Where those have their rows."""

        return tables_about(self._concrete, self.connection)

    @property
    def _is_naming(self) -> bool:
        """Whether it is about objects that exist, and not about a new one."""

        return self._is_given or bool(self._named)

    def met(self, save: _Save, created: bool) -> None:
        """An object is stored, which the write may have named or not."""

        instance, listener = save.instance, self._listener
        rows = rows_of(instance, self.connection)
        tables = [table_of(model, self.connection) for model in keys_of(instance)]
        own = tables[0].word
        new = {own, *save.added} if created else set[str]()
        unknown = {
            table.word
            for table in tables
            if not listener.knows(table.word, rows[table.word])
            # A row that was there before can be a part of an object that a block has.
            and (table.word in new or listener.unknown(table, [rows[table.word]]))
        }
        # Where it has the row of another object. A new one has that if a parent class has
        # an object with its key already: Django changes it, whoever that is.
        others: Set[str] = save.changed - save.added.keys()
        if created:
            others = others or unknown - new
        elif own in save.added or unknown == rows.keys() and not self.allows_bulk:
            # So a row was added for something else, or this was stored in a way unheard of.
            others = {own}
        if not self.sees(instance):
            if others or created and unknown == rows.keys():
                self.stray("other", instance.__class__, {"pk": instance.pk})
            return
        kind, key = self._class_of(instance), self._key(instance)
        word = table_of(self._concrete, self.connection).word
        row, sent = (word, rows[word]), save.added.get(word)
        is_known = any(row in write.rows for write in listener.writes())
        problem = None
        if not is_told(key):
            problem = _NO_KEY
        elif sent is not None and (is_known if None in sent else sent != row[1]):
            problem = _OTHER_KEY
        if problem is not None:
            # Noted, too, should the application go on after the error.
            self.stray("created", kind, None)
            raise RuntimeError(problem.format(kind.__name__))
        if others:
            self.stray("overwritten" if created else "changed", kind, self._found_by(key))
        elif created:
            # It can be a row more of an object that a block has: that of a subclass.
            for write in listener.writes():
                for one in write.owners(rows.items()):
                    for table in tables:
                        if table.word in new:
                            write.extend(table, {rows[table.word]: one}, is_new=True)
                there = write._created.get(write._key(instance)) if write.sees(instance) else None
                if there is not None and tables[0].model not in there.keys:
                    write._create(instance)
            # To a block that names another object that is no new one, but a change of it.
            is_new = sent is not None or not is_known
            if (own, rows[own]) not in self.rows and (is_new or not self._is_naming):
                self._create(instance)

    def _create(self, instance: models.Model) -> None:
        """An object is new, or has become one of a subclass since it was."""

        place = _place() if self._is_naming else ""
        created = _Created(self._class_of(instance), keys_of(instance), place)
        self._note(self._created, self._key(instance), created)
        self.know(rows_of(instance, self.connection))

    def know(self, rows: Mapping[str, tuple[object, ...]], one: _Known | None = None) -> None:
        """These are the rows of an object that the write decides."""

        new = {*rows.items()} - self.rows
        self.rows |= new
        self._listener.noted(partial(self.rows.difference_update, new))
        if one is not None:
            for row in new:
                one.rows.add(row)
                self._note(self._owners, row, one)

    def _note(self, objects: dict[Any, Any], key: object, value: object) -> None:
        """Keep something about an object, but not if the block goes back to before it."""

        is_known = key in objects
        undo = (
            partial(objects.update, {key: objects[key]}) if is_known else partial(objects.pop, key)
        )
        objects[key] = value
        self._listener.noted(undo)

    def stray(
        self,
        what: str,
        model: type[models.Model],
        key: dict[str, object] | None,
        resource: Resource | None = None,
    ) -> None:
        if self._is_too_much and what in {"changed", "removed", "unlinked"}:
            # It may be one of those.
            raise RuntimeError(_TOO_MANY.format(_MOST_ROWS))
        stray = _Stray(what, model, key, _place(), resource)
        self._strays.append(stray)
        self._listener.noted(partial(self._strays.remove, stray))

    def reads(self, text: str) -> None:
        """A statement is sent that stores nothing."""

        if self._read is not None:
            self._read |= words_read(text, self.connection.vendor)

    def touch(self, word: str) -> None:
        """Rows of a table are about to change, which can be those behind links of an object."""

        self._is_touched |= word in self.tables or word in (self._read or ())
        waiting = self._unread.get(word, {})
        for link, those in waiting.items():
            self._is_touched = True
            lacking = {self._key(named.row): named for named in those if link not in named.linked}
            if lacking:
                rows = self._linked(link, [*lacking])
                for key, named in lacking.items():
                    self._note(named.linked, link, rows[key])
            if those:
                self._note(waiting, link, [])

    def _linked(self, link: Link, keys: Sequence[object]) -> Mapping[object, list[Any] | None]:
        """The rows behind a link of some objects, or ``None`` for one if there are too many."""

        what, model = link
        if len(keys) > 1:
            objects = QuerySet(model).using(self.alias)
            name, most = key_name(self.model), _MOST_LINKS
            found = rows_behind_each(what, objects, name, keys, most)
            if found is not None:
                return found
        return {key: self._linked_to(link, self._found_by(key)) for key in keys}

    def _linked_to(self, link: Link, key: dict[str, object]) -> list[Any] | None:
        what, model = link
        objects = QuerySet(model).using(self.alias).filter(**key)
        try:
            rows = list(rows_behind(what, objects)[: _MOST_LINKS + 1])
        except (FieldError, ValueError):
            # A relation of another package that cannot be asked for them.
            return None
        return None if len(rows) > _MOST_LINKS else rows

    # -- After that, in the same transaction --------------------------------------

    def settle(self) -> bool:
        """Decide what the write has made of the objects. Returns whether it stored any.

        Raises for the first that it may not store, which undoes them all. It decides
        again if something was stored meanwhile that it may be about: by an audit sink,
        by a policy, or by what makes the resource.
        """

        allowed = None
        try:
            for _ in range(_MOST_DECISIONS):
                self._read, self._is_touched = set(), False
                requests, gone = self._stores()
                told = requests, [one.request for one in gone]
                if allowed is None or not _are_alike(allowed, told):
                    self._decide(requests, gone)
                    allowed = told
                if not self._is_touched:
                    self._leave_out(gone)
                    return bool(requests or gone)
        finally:
            self._read = None
        raise RuntimeError(_ENDLESS)

    def _decide(self, requests: Sequence[AuthorizationRequest], gone: Sequence[_Known]) -> None:
        """Decide them all, and audit that none is refused. Raises for the first that is.

        Still in the transaction: what cannot be audited is not stored.
        """

        decided = [(request, self._engine._decide_state(request, _WRITTEN)) for request in requests]
        for one in gone:
            # Nothing is stored of it, so the decision on what was is that on the write.
            decision = one.decision
            if decision is None:
                decision = self._engine._decide_state(one.request, _STORED)
            decided.append((one.request, decision))
        for request, decision in decided:
            if not decision.allowed:
                raise _Refused(request, decision)
        for request, decision in decided:
            recorded = self._engine._record(request, decision)
            if not recorded.allowed:
                raise _NotAudited(recorded)

    def _leave_out(self, gone: Sequence[_Known]) -> None:
        """Have the blocks around this one not decide again what is deleted."""

        for write in self._listener.writes():
            if write is self:
                return
            for one in write.owners({row for done in gone for row in done.rows}):
                if one.decision is None:
                    write._take_out(one)

    def _stores(self) -> tuple[list[AuthorizationRequest], list[_Known]]:
        """What is stored now: the request for each object, and those that are deleted."""

        heard = self._listener.heard
        for save in [save for save in self._listener.saves if save.write is self]:
            # Django did not say that it is stored, which a receiver may have kept it from.
            self._listener.drop(save)
            if save.added or save.changed:
                word = table_of(save.instance, self.connection).word
                self.met(save, created=word in save.added)
        if self._strays:
            # What refers to a deleted object is changed before that, on MySQL also if it goes too.
            removed = (stray for stray in self._strays if stray.what == "removed")
            raise self._undecided(next(removed, self._strays[0]))
        created = self._created_now()
        if created and self._is_naming:
            key, new, _ = created[0]
            raise self._undecided(_Stray("created", new.model, self._found_by(key), new.place))
        left, gone = self._now(self._named)
        if gone and not self.deletes:
            named = gone[0]
            found_by_key = self._found_by(self._key(named.row))
            raise self._undecided(
                _Stray("removed", type(named.row), found_by_key, "", named.resource)
            )
        stayed, went = self._now(self._along)
        gone += went
        for one, row in stayed:
            if one.is_sent and self._is_changed(one, row):
                raise self._undecided(_Stray("changed", type(row), {"pk": row.pk}, ""))
        for rest in self._changed_rest(gone):
            raise self._undecided(_Stray("changed", type(rest), {"pk": rest.pk}, ""))
        for one in went:
            if one.refused is not None:
                raise one.refused
        requests = self._changed(left)
        rows = [row for _, _, stored in created for row in stored]
        for row in rows:
            if not self.sees(row):
                raise self._undecided(_Stray("other", type(row), {"pk": row.pk}, ""))
        requests += [_written(self._asked, None, resource) for resource in self._resources_of(rows)]
        if self._listener.heard == heard and (self._named or self._created):
            raise RuntimeError(_NOT_HEARD.format(self.alias))
        return requests, gone

    def _now(
        self, objects: Mapping[object, _Known]
    ) -> tuple[list[tuple[_Known, Any]], list[_Known]]:
        """Those of some objects that are still stored, each with its row, and the others."""

        rows: dict[object, Any] = {}
        for own in dict.fromkeys(type(one.row) for one in objects.values()):
            rows |= self._rows(own, [key for key, one in objects.items() if type(one.row) is own])
        stayed = [(one, rows[key]) for key, one in objects.items() if key in rows]
        return stayed, [one for key, one in objects.items() if key not in rows]

    def _created_now(self) -> list[tuple[object, _Created, list[Any]]]:
        """What is left of each object that is created, if anything is."""

        rows: dict[object, list[Any]] = {}
        for own in dict.fromkeys(one.model for one in self._created.values()):
            keys = [key for key, one in self._created.items() if one.model is own]
            rows.update((key, [row]) for key, row in self._rows(own, keys).items())
        lost = [key for key in self._created if key not in rows]
        rest = self._rest([self._created[key].keys for key in lost])
        rows.update(zip(lost, rest, strict=True))
        return [(key, one, rows[key]) for key, one in self._created.items() if rows[key]]

    def _changed(self, objects: Sequence[tuple[_Known, Any]]) -> list[AuthorizationRequest]:
        """The request for each of some objects, of which there is the row as it is now."""

        parts = self._parts_now([one for one, _ in objects])
        links: dict[Link, list[object]] = {}
        for one, _ in objects:
            for link, before in one.linked.items():
                if before is not None:
                    links.setdefault(link, []).append(self._key(one.row))
        linked = {link: self._linked(link, keys) for link, keys in links.items()}
        requests = []
        resources = self._resources_of([row for _, row in objects])
        for (one, row), resource in zip(objects, resources, strict=True):
            key = self._key(one.row)
            changed = {
                name for name, column in one.fields.items() if not is_same(column, one.row, row)
            }
            for model, before in one.parts.items():
                after = parts[model].get(key)
                # Those of its parent classes are in other tables, which are parts of their own.
                columns = model._meta.local_concrete_fields
                if before is not None and after is not None:
                    added = [
                        name
                        for name, column in beside(self._schema, columns).items()
                        if not is_same(column, before, after)
                    ]
                elif before is after:
                    continue
                else:
                    # It is one of this class now, or no longer, even if that adds only a pointer.
                    added = [column.name for column in columns if column.primary_key]
                    added += beside(self._schema, columns)
                check_names(self._schema, model, added)
                changed.update(added)
            for link, rows in one.linked.items():
                if rows is None or not _alike(rows, linked[link][key]):
                    check_names(self._schema, link[1], [link[0].name])
                    changed.add(link[0].name)
            requests.append(_written(self._asked, one.resource, resource, changed))
        return requests

    def _is_changed(self, one: _Known, row: Any) -> bool:
        """Whether an object that nobody has named is not as it was.

        A link is a row of another table, and not one of this object.
        """

        key, parts = self._key(one.row), self._parts_now([one])
        return not _is_same_row(one.row, row) or any(
            not _is_same_row(before, parts[model].get(key)) for model, before in one.parts.items()
        )

    def _changed_rest(self, objects: Sequence[_Known]) -> Iterator[Any]:
        """What a delete has left of some objects, if that is not as it was."""

        rest, parts = (
            self._rest([keys_of(one.row) for one in objects]),
            self._parts_now(objects),
        )
        for one, rows in zip(objects, rest, strict=True):
            left = [(row, one.row) for row in rows]
            # It can be an object of another subclass, too.
            for model, before in one.parts.items():
                left.append((parts[model].get(self._key(one.row)), before))
            for row, before in left:
                if row is None:
                    continue
                links = row._meta.get_fields()
                if not _is_same_row(before, row) or not all(
                    linked is not None
                    and _alike(linked, self._linked_to((link, type(row)), {"pk": row.pk}))
                    for (link, _), linked in one.linked.items()
                    if link in links
                ):
                    yield row

    def _parts_now(self, objects: Iterable[_Known]) -> dict[Any, dict[object, Any]]:
        """What subclasses add to some objects now, by those classes and the keys of the objects."""

        having: dict[Any, list[object]] = {}
        for one in objects:
            for model in one.parts:
                having.setdefault(model, []).append(self._key(one.row))
        return {model: self._rows(model, keys) for model, keys in having.items()}

    def about(self, model: type[models.Model], key: dict[str, object]) -> Resource | None:
        """What an object is now that no block knows, if the schema describes it and it exists."""

        if issubclass(model, self._concrete):
            # A statement can be sent with a key that no row can have.
            with suppress(ValueError, TypeError, ValidationError):
                row = self._row(self._read_as(model), key)
                return None if row is None else self._resource(row)
        return None

    def _undecided(self, stray: _Stray) -> _Refused:
        key = None if stray.key is None else next(iter(stray.key.values()))
        instead = _INSTEAD[stray.what] + (stray.place and f" It was at {stray.place}.")
        logger.error(
            _UNDECIDED, self._action, _DONE[stray.what], stray.model.__name__, key, instead
        )
        resource = stray.resource
        if resource is None and stray.key is not None:
            resource = self.about(stray.model, stray.key)
        return _not_decided(self._engine, self._asked, resource or Resource(self._schema.kind))

    # -- Rows -----------------------------------------------------------------

    def _check_model(self, instance: models.Model) -> None:
        if not self.sees(instance):
            raise TypeError(
                f"The schema describes {self.model.__name__} objects, not a "
                f"{instance.__class__.__name__}."
            )

    def _check_queryset(self, target: Any) -> None:
        if not issubclass(target.model, self._concrete):
            raise TypeError(
                f"The schema describes {self.model.__name__} objects, not those of a queryset of "
                f"{target.model.__name__}."
            )
        if not issubclass(target._iterable_class, ModelIterable):
            raise TypeError("writing() takes a queryset of objects, not one of values() of them.")

    def _read_as(self, own: type[models.Model]) -> type[models.Model]:
        """The class to read an object as: with the columns that a subclass adds.

        If the schema describes a proxy, whoever makes the resource gets that.
        """

        return own if issubclass(own, self.model) else self.model

    def _class_of(self, instance: models.Model) -> type[models.Model]:
        # Not type(), which of request.user is that of a wrapper.
        return self._read_as(instance.__class__)

    def _key(self, instance: models.Model) -> object:
        """What tells the objects of the schema's model apart, those of subclasses included."""

        return keys_of(instance)[self._concrete]

    def _found_by(self, key: object) -> dict[str, object]:
        return {key_name(self.model): key}

    def _rest(self, objects: Sequence[dict[Any, object]]) -> list[list[Any]]:
        """What a delete has left of each of some objects: its rows as one of a parent class.

        They are given by their keys, the first of which is that of their own class.
        """

        found: list[list[Any]] = [[] for _ in objects]
        keys: dict[Any, list[object]] = {}
        for one in objects:
            for parent, key in list(one.items())[1:]:
                keys.setdefault(parent, []).append(key)
        for parent, those in keys.items():
            is_seen = issubclass(parent, self._concrete)
            rows = self._rows(self._read_as(parent) if is_seen else parent, those, of=parent)
            for one, left in zip(objects, found, strict=True):
                if parent in list(one)[1:] and one[parent] in rows:
                    left.append(rows[one[parent]])
        return found

    def _locked(self, rows: Any) -> Any:
        """Rows that nobody else changes before the transaction ends."""

        # Others may still store what refers to them, if the database can tell that apart, but
        # not if they may be gone in a moment.
        no_key = self.connection.features.has_select_for_no_key_update and not self.deletes
        return rows.select_for_update(no_key=no_key)

    def _row(self, own: type[models.Model], key: dict[str, object]) -> Any:
        """The row of an object as it is now, or ``None``."""

        # Not a manager's queryset, which may leave it out.
        try:
            return self._locked(QuerySet(own).using(self.alias)).get(**key)
        except ObjectDoesNotExist:
            return None

    def _rows(
        self, own: type[models.Model], keys: Sequence[object], *, of: Any = None
    ) -> dict[object, Any]:
        """The rows of some objects as they are now, by those keys that have one.

        The keys are those that the objects have as one of the class ``of``, which is
        that of the schema unless it is given.
        """

        of = of or self.model
        name, rows = key_name(of), {}
        for part in _parts(keys) if len(keys) > 1 else ():
            these = self._locked(QuerySet(own).using(self.alias).filter(**{f"{name}__in": part}))
            found = {keys_of(row)[of._meta.concrete_model]: row for row in these.order_by(name)}
            if found.keys() <= set(part):
                rows.update(found)
            else:
                # To a collation "acme" and "ACME" may be one key: each is asked for.
                rows.update(self._each(own, name, part))
        return rows if len(keys) > 1 else self._each(own, name, keys)

    def _each(
        self, own: type[models.Model], name: str, keys: Iterable[object]
    ) -> dict[object, Any]:
        found = {key: self._row(own, {name: key}) for key in keys}
        return {key: row for key, row in found.items() if row is not None}

    def _resources(self, rows: Sequence[Any]) -> list[Resource | _Refused]:
        """What each of some rows is to the policies, or why that cannot be told."""

        if self._is_described and len(rows) > 1:
            # If that fails, asking for each tells for which of them it does.
            with suppress(Exception):
                return [*_resources(rows, self._schema, self.alias)]
        told: list[Resource | _Refused] = []
        for row in rows:
            try:
                told.append(self._resource(row))
            except _Refused as refused:
                told.append(refused)
        return told

    def _resources_of(self, rows: Sequence[Any]) -> list[Resource]:
        """The same, but it raises the first refusal."""

        found = []
        for told in self._resources(rows):
            if isinstance(told, _Refused):
                raise told
            found.append(told)
        return found

    def _resource(self, row: models.Model) -> Resource:
        try:
            resource = self._resource_of(row)
            if not isinstance(resource, Resource):
                raise TypeError("What a write is decided on must be a Resource.")
            return resource
        except (Http404, PermissionDenied):
            raise
        except Exception as error:
            if self._authorizer.resolver_error_mode is ErrorMode.RAISE:
                raise
            request, denial = self._authorizer._not_resolved(
                self._request, self._action, "resource_resolver", error, self._asked.subject, None
            )
            raise _Refused(request, self._engine._annotate(denial)) from None


def _is_same_row(before: Any, row: Any) -> bool:
    """Whether a row has all values that it had, or there was none and is none."""

    if before is None or row is None:
        return before is row
    return all(is_same(column, before, row) for column in row._meta.concrete_fields)


@contextmanager
def writing(
    authorizer: DjangoAuthorizer,
    request: HttpRequest,
    action: str,
    schema: ModelSchema,
    target: Any,
    *,
    deletes: bool,
    allow_bulk: bool,
    using: str | None,
) -> Iterator[Any]:
    if target is None and deletes:
        raise TypeError(
            "With deletes=True, name the object that the block may delete, or a queryset of those."
        )
    if target is not None and not isinstance(target, models.Model | QuerySet):
        target = _listed(target)
    write = Write(
        authorizer,
        request,
        action,
        schema,
        target=target,
        deletes=deletes,
        allow_bulk=allow_bulk,
        using=using,
    )
    if not isinstance(target, models.Model):
        write.refuse_early()
    with write.happening():
        named = None
        if isinstance(target, models.Model):
            refused = write.name(target)
            if refused is not None:
                raise refused
        elif target is not None:
            named = write.name_all(target)
        yield named
        if not write.settle() and target is None:
            raise RuntimeError(
                f"The block of writing() for {action!r} has saved no new {write.model.__name__}, "
                "so there is nothing to decide, and all that it did is undone. An object that "
                "get_or_create() found is none, nor is one that a bulk statement has stored. Name "
                "an object that exists already."
            )


def _listed(target: Any) -> list[Any]:
    """The objects of anything but a queryset that has several."""

    if isinstance(target, models.Manager):
        raise TypeError("writing() takes a queryset, not a manager: give it .all() of that.")
    if not isinstance(target, Iterable):
        raise TypeError(
            f"writing() takes an object, a queryset or a list of objects, not a "
            f"{type(target).__name__}."
        )
    return [*islice(target, _MOST_ROWS + 1)]


_OTHER_DATABASE = (
    "This {} is saved to the database {!r}, but the transaction of the write is on {!r}. "
    "Say which it is with using=."
)
_OTHER_THREAD = (
    "This {} is saved in another thread, over a connection of its own, so it is not in the "
    "transaction of the write."
)
_UNDECIDED = (
    "The write %r has %s the %s object %r, which is not what it was decided for, and is undone. %s"
)
_DONE = {
    "changed": "changed",
    "unlinked": "changed",
    "created": "created",
    "overwritten": "overwritten",
    "removed": "removed",
    "other": "stored",
}
_INSTEAD = {
    "changed": "Name it, as one of the class that it has, or change it in a write of its own.",
    "unlinked": (
        "It refers to an object that is deleted, and is left without that (SET_NULL, say). Change "
        "it before that, in a write of its own: writing() takes a queryset of such objects, too."
    ),
    "created": "It was to change an object that exists: create another in a write of its own.",
    "overwritten": (
        "An object of a parent class has the key that it was given: name that object, or let "
        "the new one have another key."
    ),
    "removed": (
        "Only the objects that a write names can be deleted, with those that go along (CASCADE), "
        "and only with deletes=True."
    ),
    "other": "The schema does not describe it, but its table: give it a write with its own schema.",
}
_BULK: Final = (
    f"{BULK} To change or to delete several at once, give writing() a queryset of them, and do "
    "that with the one that the block gives you."
)
_NO_KEY = (
    "The database has made the key of the new {}, and Django does not know it, so what is stored "
    "cannot be decided. Give the object a key before it is saved."
)
_OTHER_KEY = (
    "The new {} has another key now than the one it was stored with, so what is stored cannot be "
    "decided. Leave the key of an object alone while it is being saved."
)
_NOT_READ = (
    "It cannot be told what a statement of the type {} does, so it is not sent. Send it as a text."
)
_NOT_HEARD = (
    "The block of a write does not hear the statements that are sent over the connection {!r}, so "
    "what it has stored is not known. Something has removed it from the execute_wrappers of the "
    "connection, or the cursors of the connection do not call them."
)
_TOO_MANY = (
    "More than {} objects go along with those that the block deletes, or lead to such, which is "
    "more than it decides. Delete some of them before that, in blocks of their own."
)
_TOO_MANY_NAMED = "A block of writing() takes at most {} objects. Give it a part of them at a time."
# With more, a relation counts as changed by whatever is sent about it.
_MOST_LINKS: Final = 10_000
# So many objects can be named, and so many of a class can go along with them.
_MOST_ROWS: Final = 10_000
# Not the code that an error is about.
_LIBRARIES: Final = frozenset({"access_gate", "contextlib", "django", "rest_framework"})
_INSTALLED: Final = ("site-packages", "dist-packages")


def _place() -> str:
    """Where the application has sent what is noted, or nothing if only libraries did that."""

    frame: FrameType | None = sys._getframe(1)
    installed = ""
    while frame is not None:
        module = str(frame.f_globals.get("__name__"))
        if module.startswith("django.core.handlers."):
            # What comes before that is a server.
            break
        if module.partition(".")[0] not in _LIBRARIES:
            place = f"{frame.f_code.co_filename}:{frame.f_lineno}"
            if not any(folder in place for folder in _INSTALLED):
                return place
            # Another package: one that saves objects, or that only traces statements.
            installed = installed or place
        frame = frame.f_back
    return installed


def _first(rows: Any, most: int, connection: Any) -> list[Any]:
    """Some rows, or one more than so many if there are more of them."""

    if rows.query.select_for_update and not (
        connection.features.supports_select_for_update_with_limit
    ):
        return list(rows)
    return list(rows[: most + 1])


# -- What is sent ----------------------------------------------------------------------

# What to do once a statement is done.
_Note = Callable[[], object]


class _Listener:
    """Hears the statements that are sent over a connection while a block is open."""

    def __init__(self, connection: Any) -> None:
        self.connection = connection
        self.heard = 0
        # The objects that Django is saving, the innermost last.
        self.saves: list[_Save] = []
        # The savepoints that can be gone back to, each with the number of notes before it.
        self._savepoints: list[tuple[str, int]] = []
        # What takes back each note since the first of them.
        self._undoing: list[_Note] = []

    def stop(self) -> None:
        wrappers = self.connection.execute_wrappers
        wrappers[:] = [wrapper for wrapper in wrappers if wrapper is not self]

    def noted(self, undo: _Note) -> None:
        if self._savepoints:
            self._undoing.append(undo)

    def writes(self) -> list[Write]:
        """The open blocks with their transaction on this connection, the innermost last."""

        return [write for write in _open() if write.connection is self.connection]

    # -- Objects -------------------------------------------------------------------

    def saving(self, write: Write, instance: models.Model) -> None:
        save = _Save(write, instance)
        self.saves.append(save)
        self.noted(partial(self.saves.remove, save))

    def saved(self, instance: models.Model) -> _Save | None:
        for save in reversed(self.saves):
            if save.instance is instance:
                self.drop(save)
                return save
        return None

    def drop(self, save: _Save) -> None:
        self.saves.remove(save)
        self.noted(partial(self.saves.append, save))

    def knows(self, word: str, key: tuple[object, ...]) -> bool:
        """Whether a row is one of an object that a block decides, or is about to."""

        return any((word, key) in write.rows for write in self.writes()) or self.adds(word, key)

    def adds(self, word: str, key: tuple[object, ...]) -> bool:
        """Whether a row is new, and Django has not reported the object yet."""

        return any(save.has_added(word, key) for save in self.saves)

    def unknown(
        self, table: Table, keys: Iterable[tuple[object, ...]], *, is_sent: bool = False
    ) -> list[tuple[object, ...]]:
        """Those of some rows that are neither an object that a block has nor a part of one.

        What a subclass adds to such an object is a part of it from here on, for each block
        that has the object, and is compared if that is named. ``is_sent`` is for the rows of
        a statement that somebody decides.
        """

        writes, unknown = self.writes(), []
        parts: list[dict[tuple[object, ...], _Known]] = [{} for _ in writes]
        for key in keys:
            same = {(word, key) for word in table.same}
            for write in writes:
                for one in write.owners(same):
                    # By these a block around it can know an object that has a key for each class.
                    same |= one.rows
            for write, its in zip(writes, parts, strict=True):
                for one in write.owners(same):
                    its[key] = one
            having = [write for write in writes if not same.isdisjoint(write.rows)]
            if not having:
                unknown.append(key)
            elif is_sent:
                # If it goes along with another, that block has to see whether it is changed.
                for one in having[-1].owners(same):
                    if not one.is_sent:
                        one.is_sent = True
                        self.noted(partial(setattr, one, "is_sent", False))
        for write, its in zip(writes, parts, strict=True):
            write.extend(table, its)
        return unknown

    def _table(self, word: str) -> Table | None:
        for write in reversed(_open()):
            if word in write.tables:
                return write.tables[word]
        for save in self.saves:
            for model in keys_of(save.instance):
                table = table_of(model, self.connection)
                if table.word == word:
                    return table
        return None

    # -- Statements ------------------------------------------------------------------

    def __call__(
        self, execute: Callable[..., Any], sql: Any, params: Any, many: bool, context: Any
    ) -> Any:
        writes = _open()
        if not writes or not any(listener is self for listener in writes[0].listeners):
            # Of another thread, which has blocks of its own.
            return execute(sql, params, many, context)
        self.heard += 1
        text = _text(sql, self.connection)
        if not may_change(text):
            for write in self.writes():
                write.reads(text)
            return execute(sql, params, many, context)
        statement = read(text, self.connection.vendor)
        if statement.is_ending and self.writes():
            raise RuntimeError(ENDS.format(shown(statement.text)))
        if many:
            params = list(params)
        values = params if many else [() if params is None else params]
        if any(not isinstance(one, Sequence) or len(one) != statement.values for one in values):
            # By name, say, or not as many as it has places for.
            values = None
        for write in self.writes():
            write.expect(statement.writings)
        notes = [
            note
            for writing in statement.writings
            for word in dict.fromkeys(writing.names)
            for note in self._judge(writing, word, values)
        ]
        result = execute(sql, params, many, context)
        for note in notes:
            note()
        self._go_back(statement.text)
        return result

    def _judge(self, writing: Writing, word: str, values: list[Any] | None) -> Iterator[_Note]:
        """What to note of a statement for a table once it is done. Raises if it may not be sent."""

        for write in self.writes():
            write.touch(word)
        rules = rules_of(self.connection).get(word) if writing.may_remove else None
        if rules is not None:
            yield from self._follow(rules, writing, values)
        table = self._table(word)
        if table is None:
            return
        here, allows_all = self._judges(word)
        keys = _keys(writing, table, values)
        if writing.how == "insert":
            for save in reversed(self.saves):
                if word not in save.added and keys == [save.rows().get(word)]:
                    yield partial(self._add, save, word, keys[0])
                    return
        elif here or allows_all:
            what = "changed" if writing.how == "update" else "removed"
            if keys is None and not allows_all:
                # Or for what refers to some others, as Django tells it if these are deleted.
                most = sum(len(write.rows) for write in here) + len(self.saves)
                keys = self._referring(writing, table, values, most)
                what = "unlinked" if writing.how == "update" else what
            if keys is not None:
                yield from self._sent(table, keys, what, here, allows_all)
                return
        if not allows_all:
            raise RuntimeError(_BULK.format(table.model._meta.db_table))
        for write in here:
            write.look_ahead()
            write.compare_all(table)

    def _judges(self, word: str) -> tuple[list[Write], bool]:
        """The blocks that have rows in a table, and whether nobody decides what others become.

        The former are those on this connection. The innermost of them says the latter.
        """

        about = [write for write in _open() if word in write.tables]
        here = [write for write in about if write.connection is self.connection]
        return here, not about or (here or about)[-1].allows_bulk

    def _sent(
        self,
        table: Table,
        keys: Iterable[tuple[object, ...]],
        what: str,
        here: list[Write],
        allows_all: bool,
    ) -> Iterator[_Note]:
        """What to note of a statement that is for the rows with some keys."""

        waiting = [key for key in keys if not self.adds(table.word, key)]
        unknown = self.unknown(table, waiting, is_sent=not allows_all)
        looking = {write.look_ahead() for write in here} if unknown else set[bool]()
        if True in looking:
            # Now those are known that go along with one that is deleted.
            unknown = self.unknown(table, unknown, is_sent=not allows_all)
        saved = {}
        for save in self.saves if unknown and what == "changed" else ():
            saved[save.rows().get(table.word)] = save
        for key in unknown:
            if key in saved:
                yield partial(self._change, saved[key], table.word)
        unknown = [key for key in unknown if key not in saved]
        if unknown and allows_all:
            # An object that is named can have it, under a key that only a subclass has.
            for write in here:
                write.compare_all(table)
        elif unknown:
            for part in _parts(unknown):
                for found in self._stored(table, part):
                    was = None
                    if what == "removed":
                        # For the audit. It is refused as well if that cannot be told.
                        with suppress(Exception):
                            was = here[-1].about(table.model, found)
                    yield partial(here[-1].stray, what, table.model, found, was)
                    return

    def _stored(
        self, table: Table, keys: Sequence[tuple[object, ...]]
    ) -> Iterator[dict[str, object]]:
        """How to find those of some rows that there are, if no block has them after all."""

        asked = [found_by(table, key, self.connection)["pk"] for key in keys]
        rows: Any = QuerySet(table.model).using(self.connection.alias).filter(pk__in=asked)
        try:
            there = [key for (key,) in rows.select_for_update().order_by("pk").values_list("pk")]
        except (TypeError, ValueError, ValidationError):
            # What such a key finds is up to the database.
            there = asked
        known = {*keys}
        for key in there:
            sent = as_sent(table.model, key, self.connection)
            # To a collation "acme" and "ACME" may be one key.
            if sent in known or self.unknown(table, [sent], is_sent=True):
                yield {"pk": key}

    def _referring(
        self, writing: Writing, table: Table, values: list[Any] | None, most: int
    ) -> list[tuple[object, ...]] | None:
        """The keys of the rows that a statement is about, if it says to which others they refer.

        Not all of them if there are more than so many.
        """

        if values is None or writing.how not in {"update", "delete"}:
            return None
        places = referring_in(writing, table.columns, [*table.referring])
        if places is None:
            return None
        which = Q()
        for sent in values:
            for way in places:
                having = Q()
                for word, those in way:
                    column = table.referring[word]
                    given = [received(column, plain(sent[at]), self.connection) for at in those]
                    having &= Q(**{f"{column.attname}__in": given})
                which |= having
        try:
            rows = QuerySet(table.model).using(self.connection.alias).filter(which)
            found = _first(
                rows.select_for_update().order_by("pk").values_list("pk"), most, self.connection
            )
        except (TypeError, ValueError, ValidationError):
            return None
        return [as_sent(table.model, key, self.connection) for (key,) in found]

    def _follow(self, rules: Rules, writing: Writing, values: list[Any] | None) -> Iterator[_Note]:
        """What to note of what the database does by itself when rows of a table are deleted."""

        for write in self.writes():
            for word in rules.reached:
                write.touch(word)
        strict = {}
        for word in rules.reached:
            here, allows_all = self._judges(word)
            if not allows_all:
                strict[word] = here
            elif here:
                for write in here:
                    write.compare_all(write.tables[word])
        if not strict:
            return
        table = table_of(rules.models[0], self.connection)
        keys = _keys(writing, table, values)
        if keys is None:
            keys = self._referring(writing, table, values, _MOST_ROWS)
        if keys is None or not all(strict.values()):
            raise RuntimeError(_BULK.format(table.model._meta.db_table))
        if len(keys) > _MOST_ROWS:
            raise RuntimeError(_TOO_MANY.format(_MOST_ROWS))
        asked = [found_by(table, key, self.connection)["pk"] for key in keys]
        alias, counts = self.connection.alias, dict[Any, int]()
        found: list[tuple[Way, list[Values]]] = []

        def of_deleted(model: Any, names: tuple[str, ...]) -> Iterator[Values]:
            for part in _parts(asked):
                rows = QuerySet(model).using(alias).filter(pk__in=part).order_by("pk")
                # From here on no other transaction adds what refers to them.
                yield from rows.select_for_update().values_list(*names)

        def of_others(way: Way, given: list[Values], names: tuple[str, ...]) -> list[Values]:
            rows = way.rows(way.model, given, alias).select_for_update().order_by("pk")
            listed = _first(rows.values_list(*names), _MOST_ROWS, self.connection)
            counts[way.model] = counts.get(way.model, 0) + len(listed)
            if counts[way.model] > _MOST_ROWS:
                raise RuntimeError(_TOO_MANY.format(_MOST_ROWS))
            found.append((way, listed))
            return [] if way.is_staying else listed

        follow(rules.ways, {model: partial(of_deleted, model) for model in rules.models}, of_others)
        for way, rows in found:
            other = table_of(way.model, self.connection)
            if other.word in strict:
                parts = len(other.columns)
                sent = [
                    as_sent(way.model, row[:parts] if parts > 1 else row[0], self.connection)
                    for row in rows
                ]
                what = "unlinked" if way.is_staying else "removed"
                yield from self._sent(other, sent, what, strict[other.word], False)

    def _add(self, save: _Save, word: str, key: tuple[object, ...]) -> None:
        save.added[word] = key
        self.noted(partial(save.added.pop, word))

    def _change(self, save: _Save, word: str) -> None:
        if word not in save.changed:
            save.changed.add(word)
            self.noted(partial(save.changed.remove, word))

    def _go_back(self, text: str) -> None:
        """Follow the savepoints: what the database has undone was never stored."""

        done = savepoint_in(text)
        if done is None:
            return
        what, name = done
        if what == "set":
            self._savepoints.append((name, len(self._undoing)))
            return
        for at in reversed(range(len(self._savepoints))):
            if self._savepoints[at][0] == name:
                if what == "undone":
                    while len(self._undoing) > self._savepoints[at][1]:
                        self._undoing.pop()()
                    # It can be gone back to again.
                    at += 1
                del self._savepoints[at:]
                if not self._savepoints:
                    self._undoing.clear()
                return


def _text(sql: Any, connection: Any) -> str:
    if isinstance(sql, str):
        return sql
    if isinstance(sql, bytes | bytearray):
        return sql.decode(errors="replace")
    if hasattr(sql, "as_string"):
        # What psycopg puts together.
        return str(sql.as_string(connection.connection))
    raise RuntimeError(_NOT_READ.format(type(sql).__name__))


def _keys(
    writing: Writing, table: Table, values: list[Any] | None
) -> list[tuple[object, ...]] | None:
    """The keys of the rows that a statement is about, if it says so for each."""

    if values is None:
        return None
    places: Sequence[tuple[int | None, ...]] | None = None
    if writing.how == "insert":
        added = key_inserted(writing, table.columns)
        places = None if added is None else [added]
    elif writing.how in {"update", "delete"}:
        places = keys_in(writing, table.columns)
    if places is None:
        return None
    return [
        tuple(None if at is None else plain(sent[at]) for at in place)
        for sent in values
        for place in places
    ]


# -- What Django reports ----------------------------------------------------------

# The writes that are going on, the innermost last.
_WRITES: ContextVar[tuple[Write, ...]] = ContextVar("access_gate_writes", default=())
_RECEIVER = "access_gate.writes"


def _open() -> tuple[Write, ...]:
    """The writes that are going on here, the innermost last."""

    # What a block has started can outlive it, with a copy of its context.
    return tuple(write for write in _WRITES.get() if write.is_open)


def _connected(sender: object, connection: Any, **_: object) -> None:
    writes = _open()
    if writes and connections[writes[0].alias] is writes[0].connection:
        # Before others, of which one may be there only for the statement that is to be sent.
        writes[0].hear(connection, first=True)


def _saving(sender: type[models.Model], instance: models.Model, using: str, **_: object) -> None:
    writes = _open()
    write = _about(instance, using) if writes else None
    if write is None or not write.sees(instance):
        for other in reversed(writes):
            if other.sees(instance):
                # Before anything is stored: the other database would keep it.
                wrong = _OTHER_THREAD if other.alias == using else _OTHER_DATABASE
                raise RuntimeError(wrong.format(sender.__name__, using, other.alias))
    if write is not None:
        write._listener.saving(write, instance)


def _saved(
    sender: type[models.Model], instance: models.Model, created: bool, using: str, **_: object
) -> None:
    write = _about(instance, using) if _open() else None
    if write is not None:
        # Without a save it is a signal that the application sends, after a bulk statement.
        save = write._listener.saved(instance) or _Save(write, instance)
        save.write.met(save, created)


def _about(instance: models.Model, using: str) -> Write | None:
    """The write that decides an object: the innermost that describes it, or its table."""

    connection = connections[using]
    writes = [write for write in reversed(_open()) if write.connection is connection]
    for write in writes:
        if write.sees(instance):
            return write
    words = {table_of(model, connection).word for model in keys_of(instance)} if writes else set()
    return next((write for write in writes if not words.isdisjoint(write.tables)), None)


connection_created.connect(_connected, dispatch_uid=_RECEIVER)
pre_save.connect(_saving, dispatch_uid=_RECEIVER)
post_save.connect(_saved, dispatch_uid=_RECEIVER)

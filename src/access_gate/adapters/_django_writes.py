"""A write of Django objects, decided on their rows before it and after it.

Private to the adapters for Django and Django REST Framework.

Both states are read from the database, inside the transaction of the write: an
object in memory is what a request has already made of it. What the write has
stored is known from the signals that Django sends for each object it saves, and
from the statements that are sent while the block is open. One that may change
the rows of other objects is refused, unless nobody has to decide that.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence, Set
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import cached_property, partial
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
from django.db.models import QuerySet
from django.db.models.signals import post_save, pre_save
from django.http import Http404, HttpRequest

from ..engine import ErrorMode
from ..exceptions import AuthorizationDenied
from ..filtering import _refused_anyway
from ..types import _STORED, AuthorizationRequest, Decision, Resource
from ..writes import (
    _ENDLESS,
    _MOST_DECISIONS,
    _alike,
    _are_alike,
    _check_free,
    _decide_written,
    _not_decided,
    _NotAudited,
    _Refused,
    _stored,
    _written,
)
from ._django_rows import (
    Link,
    Row,
    Table,
    beside,
    check_names,
    found_by,
    is_same,
    is_told,
    key_name,
    keys_of,
    links_beside,
    plain,
    rows_behind,
    rows_of,
    table_of,
    tables_about,
    tables_behind,
)
from ._statements import (
    BULK,
    ENDS,
    Writing,
    key_inserted,
    keys_in,
    may_change,
    read,
    savepoint_in,
    shown,
    words_read,
)
from .django_orm import ModelSchema, _resource

if TYPE_CHECKING:
    from .django import DjangoAuthorizer

logger = logging.getLogger("access_gate.adapters.django")


class Denied(AuthorizationDenied, PermissionDenied):
    """A write that was refused, and is undone. Django answers it with a 403."""


@dataclass(slots=True)
class _Named:
    """An object that the write may change, as it was."""

    row: Any
    # Where it is stored: its rows as one of the class by which it is named.
    rows: set[Row]
    # What was decided then, which is all there is to decide if it is deleted.
    request: AuthorizationRequest
    decision: Decision
    resource: Resource
    # What can change besides the attributes of its resource. The links are found by the words
    # for the tables behind them.
    fields: dict[str, Any]
    links: dict[str, list[Link]]
    # The rows behind a link as they were before the first statement that writes to such a
    # table, or ``None`` if they cannot be compared.
    linked: dict[Link, list[Any] | None] = field(default_factory=dict)
    # What subclasses add to it, as it was before the write has changed that, or ``None`` if it
    # was no object of the subclass.
    parts: dict[type[models.Model], Any] = field(default_factory=dict)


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
        instance: models.Model | None = None,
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
        if instance is not None:
            self._check_model(instance)
        self._is_described = resource_of is None
        self._resource_of = resource_of or partial(_resource, schema=schema, primary=True)
        self._routed = using is None
        self.alias = using or router.db_for_write(schema.model, instance=instance)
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
        self._named: dict[object, _Named] = {}
        self._created: dict[object, _Created] = {}
        # The rows of both, those that parent classes have included.
        self.rows: set[Row] = set()
        self._strays: list[_Stray] = []
        self._told: list[_Refused] = []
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
            self.extend(self._named[key], table, rows_of(instance, self.connection)[table.word])
            return None
        if key in self._created:
            return None
        if key is None or instance._state.adding:
            raise ValueError(
                f"This {instance.__class__.__name__} is not stored yet. Name no object for a write "
                "that creates one."
            )
        to = router.db_for_write(own, instance=instance) if self._routed else self.alias
        if to != self.alias:
            raise ValueError(_OTHER_DATABASE.format(own.__name__, to, self.alias))
        row = self._row(own, self._found_by(key))
        if row is None:
            raise Http404(f"No {self.model.__name__} matches the given query.")
        try:
            resource = self._resource(row)
        except _Refused as refused:
            return refused
        request = _stored(self._asked, resource)
        decision = self._engine._decide_state(request, _STORED)
        if not decision.allowed:
            return _Refused(request, decision)
        own = type(row)
        fields = beside(self._schema, own._meta.concrete_fields)
        others = [one.model for one in self.tables.values() if not issubclass(own, one.model)]
        beside_it = links_beside(self._schema, own, others)
        names = (link.name for link, has in beside_it if has is own)
        check_names(self._schema, own, [*fields, *names])
        links: dict[str, list[Link]] = {}
        for link in beside_it:
            for table in tables_behind(link[0], self.connection):
                links.setdefault(table.word, []).append(link)
        rows = rows_of(row, self.connection)
        # With a savepoint that is undone, the lock is gone.
        named = _Named(row, {*rows.items()}, request, decision, resource, fields, links)
        self._note(self._named, key, named)
        self.know(rows)
        return None

    def extend(
        self, named: _Named, table: Table, key: tuple[object, ...], *, is_new: bool = False
    ) -> None:
        """The row is what a subclass adds to an object, and is about to change or is new."""

        part = (table.word, key)
        if part in self.rows:
            return
        if table.word in self.tables:
            self._compare(named, table.model, is_new=is_new)
            named.rows.add(part)
            self._listener.noted(partial(named.rows.discard, part))
        self.know({table.word: key})

    def compare_all(self, table: Table) -> None:
        """Any row of a table may change, those that are parts of the objects included."""

        for named in self._named.values():
            if not isinstance(named.row, table.model):
                self._compare(named, table.model)

    def _compare(self, named: _Named, model: type[models.Model], *, is_new: bool = False) -> None:
        if model not in named.parts:
            found = self._found_by(self._key(named.row))
            self._note(named.parts, model, None if is_new else self._row(model, found))

    def named(self, rows: Set[Row]) -> list[_Named]:
        """The object that is named and has one of these rows."""

        return [named for named in self._named.values() if not rows.isdisjoint(named.rows)]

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

    # -- What it stores ---------------------------------------------------------

    def sees(self, instance: models.Model) -> bool:
        """Whether an object is one of those that the schema describes."""

        return isinstance(instance, self._concrete)

    @cached_property
    def tables(self) -> dict[str, Table]:
        """Where those have their rows."""

        return tables_about(self._concrete, self.connection)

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
            and (table.word in new or not listener.extends(table, rows[table.word]))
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
                for named in write.named({*rows.items()}):
                    for table in tables:
                        if table.word in new:
                            write.extend(named, table, rows[table.word], is_new=True)
                there = write._created.get(write._key(instance)) if write.sees(instance) else None
                if there is not None and tables[0].model not in there.keys:
                    write._create(instance)
            # To a block that names another object that is no new one, but a change of it.
            is_new = sent is not None or not is_known
            if (own, rows[own]) not in self.rows and (is_new or not self._named):
                self._create(instance)

    def _create(self, instance: models.Model) -> None:
        """An object is new, or has become one of a subclass since it was."""

        place = _place() if self._named else ""
        created = _Created(self._class_of(instance), keys_of(instance), place)
        self._note(self._created, self._key(instance), created)
        self.know(rows_of(instance, self.connection))

    def know(self, rows: Mapping[str, tuple[object, ...]]) -> None:
        """These are the rows of an object that the write decides."""

        new = {*rows.items()} - self.rows
        self.rows |= new
        self._listener.noted(partial(self.rows.difference_update, new))

    def _note(self, objects: dict[Any, Any], key: object, value: object) -> None:
        """Keep something about an object, but not if the block goes back to before it."""

        is_known = key in objects
        undo = (
            partial(objects.update, {key: objects[key]}) if is_known else partial(objects.pop, key)
        )
        objects[key] = value
        self._listener.noted(undo)

    def stray(self, what: str, model: type[models.Model], key: dict[str, object] | None) -> None:
        stray = _Stray(what, model, key, _place())
        self._strays.append(stray)
        self._listener.noted(partial(self._strays.remove, stray))

    def reads(self, text: str) -> None:
        """A statement is sent that stores nothing."""

        if self._read is not None:
            self._read |= words_read(text, self.connection.vendor)

    def touch(self, word: str) -> None:
        """Rows of a table are about to change, which can be those behind links of an object."""

        self._is_touched |= word in self.tables or word in (self._read or ())
        for key, named in self._named.items():
            for link in named.links.get(word, ()):
                self._is_touched = True
                if link not in named.linked:
                    self._note(named.linked, link, self._linked(link, self._found_by(key)))

    def _linked(self, link: Link, key: dict[str, object]) -> list[Any] | None:
        """The rows behind a link of an object, if there are not too many of them."""

        what, model = link
        objects = QuerySet(model).using(self.alias).filter(**key)
        try:
            rows = list(rows_behind(what, objects)[: _MOST_LINKS + 1])
        except (FieldError, ValueError):
            # A relation of another package that cannot be asked for them.
            return None
        return None if len(rows) > _MOST_LINKS else rows

    def _is_linked(self, link: Link, rows: list[Any] | None, key: dict[str, object]) -> bool:
        """Whether there are the same rows behind a link of an object as there were."""

        return rows is not None and _alike(rows, self._linked(link, key))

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
                requests, deleted = self._stores()
                told = requests, [named.request for named in deleted]
                if allowed is None or not _are_alike(allowed, told):
                    _decide_written(self._engine, requests)
                    for named in deleted:
                        # Nothing is stored, so the decision on what was is that on the write.
                        recorded = self._engine._record(named.request, named.decision)
                        if not recorded.allowed:
                            raise _NotAudited(recorded)
                    allowed = told
                if not self._is_touched:
                    return bool(requests or deleted)
        finally:
            self._read = None
        raise RuntimeError(_ENDLESS)

    def _stores(self) -> tuple[list[AuthorizationRequest], list[_Named]]:
        """What is stored now: the request for each object, and those that are deleted."""

        heard = self._listener.heard
        for save in [save for save in self._listener.saves if save.write is self]:
            # Django did not say that it is stored, which a receiver may have kept it from.
            self._listener.drop(save)
            if save.added or save.changed:
                word = table_of(save.instance, self.connection).word
                self.met(save, created=word in save.added)
        strays = list(self._strays)
        if self._named:
            strays += [
                _Stray("created", created.model, self._found_by(key), created.place)
                for key, created in self._created.items()
            ]
        if strays:
            raise self._undecided(strays[0])
        requests, deleted = list[AuthorizationRequest](), list[_Named]()
        for key, named in self._named.items():
            found = self._found_by(key)
            row = self._row(type(named.row), found)
            if row is not None:
                requests.append(self._changed(named, row, found))
                continue
            if not self.deletes:
                raise self._undecided(_Stray("removed", type(named.row), found, ""))
            for rest in self._changed_rest(named, found):
                raise self._undecided(_Stray("changed", type(rest), {"pk": rest.pk}, ""))
            deleted.append(named)
        for key, created in self._created.items():
            row = self._row(created.model, self._found_by(key))
            for stored in self._rest(created.keys) if row is None else [row]:
                if not self.sees(stored):
                    raise self._undecided(_Stray("other", type(stored), {"pk": stored.pk}, ""))
                requests.append(_written(self._asked, None, self._resource(stored)))
        if self._listener.heard == heard and (self._named or self._created):
            raise RuntimeError(_NOT_HEARD.format(self.alias))
        return requests, deleted

    def _changed(self, named: _Named, row: Any, key: dict[str, object]) -> AuthorizationRequest:
        changed = {
            name for name, column in named.fields.items() if not is_same(column, named.row, row)
        }
        for model, before in named.parts.items():
            after = self._row(model, key)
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
        for link, rows in named.linked.items():
            if not self._is_linked(link, rows, key):
                check_names(self._schema, link[1], [link[0].name])
                changed.add(link[0].name)
        return _written(self._asked, named.resource, self._resource(row), changed)

    def _changed_rest(self, named: _Named, key: dict[str, object]) -> Iterator[Any]:
        """What a delete has left of an object, if that is not as it was."""

        left = [(row, named.row) for row in self._rest(keys_of(named.row))]
        # It can be an object of another subclass, too.
        left += [(self._row(model, key), before) for model, before in named.parts.items()]
        for row, before in left:
            if row is None:
                continue
            columns, links = row._meta.concrete_fields, row._meta.get_fields()
            if (
                before is None
                or not all(is_same(column, before, row) for column in columns)
                or not all(
                    self._is_linked((link, type(row)), rows, {"pk": row.pk})
                    for (link, _), rows in named.linked.items()
                    if link in links
                )
            ):
                yield row

    def _undecided(self, stray: _Stray) -> _Refused:
        key = None if stray.key is None else next(iter(stray.key.values()))
        instead = _INSTEAD[stray.what] + (stray.place and f" It was at {stray.place}.")
        logger.error(
            _UNDECIDED, self._action, _DONE[stray.what], stray.model.__name__, key, instead
        )
        resource = Resource(self._schema.kind)
        if stray.key is not None and issubclass(stray.model, self._concrete):
            # A statement can be sent with a key that no row can have.
            with suppress(ValueError, TypeError, ValidationError):
                row = self._row(self._read_as(stray.model), stray.key)
                resource = resource if row is None else self._resource(row)
        return _not_decided(self._engine, self._asked, resource)

    # -- Rows -----------------------------------------------------------------

    def _check_model(self, instance: models.Model) -> None:
        if not self.sees(instance):
            raise TypeError(
                f"The schema describes {self.model.__name__} objects, not a "
                f"{instance.__class__.__name__}."
            )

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

    def _rest(self, keys: dict[Any, object]) -> Iterator[Any]:
        """What a delete has left of an object: its rows as one of a parent class."""

        for parent, key in list(keys.items())[1:]:
            is_seen = issubclass(parent, self._concrete)
            row = self._row(self._read_as(parent) if is_seen else parent, {"pk": key})
            if row is not None:
                yield row

    def _row(self, own: type[models.Model], key: dict[str, object]) -> Any:
        """The row as it is now, which nobody else changes before the transaction ends."""

        # Others may still store what refers to it, if the database can tell that apart, but
        # not if it may be gone in a moment.
        no_key = self.connection.features.has_select_for_no_key_update and not self.deletes
        # Not a manager's queryset, which may leave it out.
        rows: Any = QuerySet(own).using(self.alias).select_for_update(no_key=no_key)
        try:
            return rows.get(**key)
        except ObjectDoesNotExist:
            return None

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


@contextmanager
def writing(
    authorizer: DjangoAuthorizer,
    request: HttpRequest,
    action: str,
    schema: ModelSchema,
    instance: models.Model | None,
    *,
    deletes: bool,
    allow_bulk: bool,
    using: str | None,
) -> Iterator[None]:
    if instance is None and deletes:
        raise TypeError("With deletes=True, name the object that the block may delete.")
    write = Write(
        authorizer,
        request,
        action,
        schema,
        instance=instance,
        deletes=deletes,
        allow_bulk=allow_bulk,
        using=using,
    )
    if instance is None:
        write.refuse_early()
    with write.happening():
        refused = None if instance is None else write.name(instance)
        if refused is not None:
            raise refused
        yield
        if not write.settle():
            raise RuntimeError(
                f"The block of writing() for {action!r} has saved no new {write.model.__name__}, "
                "so there is nothing to decide, and all that it did is undone. An object that "
                "get_or_create() found is none, nor is one that a bulk statement has stored. Name "
                "an object that exists already."
            )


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
    "created": "created",
    "overwritten": "overwritten",
    "removed": "removed",
    "other": "stored",
}
_INSTEAD = {
    "changed": "Name it, as one of the class that it has, or change it in a write of its own.",
    "created": "It was to change an object that exists: create another in a write of its own.",
    "overwritten": (
        "An object of a parent class has the key that it was given: name that object, or let "
        "the new one have another key."
    ),
    "removed": "Only an object that a write names can be deleted, and only with deletes=True.",
    "other": "The schema does not describe it, but its table: give it a write with its own schema.",
}
_NO_KEY = (
    "The database has made the key of the new {}, and Django does not know it, so what is stored "
    "cannot be decided. Give the object a key before it is saved."
)
_OTHER_KEY = (
    "The new {} has another key now than the one it was stored with, so what is stored cannot be "
    "decided. Leave the key of an object alone while it is being saved."
)
_NOT_READ = (
    "The block of a write cannot tell what a statement of the type {} does. Send it as a text."
)
_NOT_HEARD = (
    "The block of a write does not hear the statements that are sent over the connection {!r}, so "
    "what it has stored is not known. Something has removed it from the execute_wrappers of the "
    "connection, or the cursors of the connection do not call them."
)
# With more, a relation counts as changed by whatever is sent about it.
_MOST_LINKS: Final = 10_000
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


# -- What is sent ----------------------------------------------------------------------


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
        self._undoing: list[Callable[[], object]] = []

    def stop(self) -> None:
        wrappers = self.connection.execute_wrappers
        wrappers[:] = [wrapper for wrapper in wrappers if wrapper is not self]

    def noted(self, undo: Callable[[], object]) -> None:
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

    def _judge(
        self, writing: Writing, word: str, values: list[Any] | None
    ) -> Iterator[Callable[[], object]]:
        """What to note of a statement for a table once it is done. Raises if it may not be sent."""

        for write in self.writes():
            write.touch(word)
        table = self._table(word)
        if table is None:
            return
        about = [write for write in _open() if word in write.tables]
        here = [write for write in about if write.connection is self.connection]
        allows_all = not about or (here or about)[-1].allows_bulk
        keys = _keys(writing, table, values)
        if writing.how == "insert":
            for save in reversed(self.saves):
                if word not in save.added and keys == [save.rows().get(word)]:
                    yield partial(self._add, save, word, keys[0])
                    return
        elif keys is not None and (here or allows_all):
            what = "changed" if writing.how == "update" else "removed"
            for key in keys:
                if self.adds(word, key) or self.extends(table, key):
                    continue
                saves = [save for save in self.saves if save.rows().get(word) == key]
                if saves and what == "changed":
                    yield partial(self._change, saves[-1], word)
                elif not allows_all:
                    found = found_by(table, key, self.connection)
                    yield partial(here[-1].stray, what, table.model, found)
                else:
                    # An object that is named can have it, under a key that only a subclass has.
                    for write in here:
                        write.compare_all(table)
            return
        if not allows_all:
            raise RuntimeError(BULK.format(table.model._meta.db_table))
        for write in here:
            write.compare_all(table)

    def extends(self, table: Table, key: tuple[object, ...]) -> bool:
        """Whether a row is one of an object that a block has, or what a subclass adds to that.

        If so, it is a part of the object from here on, for each block that has the object,
        and compared if the object is named.
        """

        writes, same = self.writes(), {(word, key) for word in table.same}
        for write in writes:
            for named in write.named(same):
                # By these a block around it can know an object that has a key for each class.
                same |= named.rows
        for write in writes:
            for named in write.named(same):
                write.extend(named, table, key)
        return any(not same.isdisjoint(write.rows) for write in writes)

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

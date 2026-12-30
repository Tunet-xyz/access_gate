"""A write of Django objects, decided on their rows before it and after it.

Private to the adapters for Django and Django REST Framework.

Both states are read from the database, inside the transaction of the write: an
object in memory is what a request has already made of it. What the write has
stored is known from the signals that Django sends for each object it saves.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import partial
from typing import TYPE_CHECKING, Any

from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.db import models, router, transaction
from django.db.models import ManyToManyRel, QuerySet, expressions
from django.db.models.signals import m2m_changed, post_save, pre_save
from django.http import Http404, HttpRequest

from ..engine import ErrorMode
from ..exceptions import AuthorizationDenied
from ..filtering import _refused_anyway
from ..types import (
    _STORED,
    _WRITE_POLICY,
    _WRITTEN,
    AuthorizationRequest,
    Decision,
    Resource,
)
from ..writes import _check_free, _in_state, _stored, _written
from .django_orm import ModelSchema, _condition, _resource

if TYPE_CHECKING:
    from .django import DjangoAuthorizer

logger = logging.getLogger("access_gate.adapters.django")


class Denied(AuthorizationDenied, PermissionDenied):
    """A write that was refused, and is undone. Django answers it with a 403."""


class Refused(Exception):
    """Ends the transaction of a write. The denial is audited when that is over,
    so that a sink that writes to the same database keeps it."""

    def __init__(self, request: AuthorizationRequest, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.request, self.decision = request, decision


@dataclass(slots=True)
class _Named:
    """An object that the write may change, as it was."""

    row: Any
    resource: Resource
    # What can change besides the attributes of its resource, by name.
    fields: dict[str, Any]
    links: dict[str, Any]
    # Those of the links that have changed.
    linked: set[str] = field(default_factory=set)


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
        using: str | None = None,
    ) -> None:
        if not isinstance(schema, ModelSchema) or schema.model is None:
            raise TypeError("A write requires a schema that model_schema() returned.")
        self._authorizer, self._request, self._action = authorizer, request, action
        self._schema, self.model = schema, schema.model
        self._table: Any = schema.model._meta.concrete_model
        if instance is not None:
            self._check_model(instance)
        self._is_described = resource_of is None
        self._resource_of = resource_of or partial(_resource, schema=schema, primary=True)
        self._routed = using is None
        self.alias = using or router.db_for_write(schema.model, instance=instance)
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
        self._created: dict[object, type[models.Model]] = {}
        # The rows of both, those that parent classes have included.
        self.rows: set[_Row] = set()
        # Objects that it stored without either, each with what it did to it.
        self._strays: list[tuple[type[models.Model], object, str]] = []
        # Objects whose save changes the row of another one.
        self._overwriting: list[models.Model] = []
        self._told: list[Refused] = []
        self.is_open = False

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

        outside = _WRITES.set((*_WRITES.get(), self))
        self.is_open = True
        try:
            with transaction.atomic(using=self.alias):
                yield
        except Refused as refused:
            decision = self._engine._record(refused.request, refused.decision)
            raise Denied(decision) from None
        finally:
            self.is_open = False
            _WRITES.reset(outside)
            for told in self._told:
                self._engine._record(told.request, told.decision)

    def name(self, instance: models.Model) -> Refused | None:
        """Lock an object that the write is about, and decide the write on it as it is stored.

        Returns the refusal, if it is one. Without it the write may store the object.
        """

        key = self._key(instance)
        if key in self._named or key in self._created:
            return None
        if key is None or instance._state.adding:
            raise ValueError(
                f"This {instance.__class__.__name__} is not stored yet. Name no object for a write "
                "that creates one."
            )
        own = self._class_of(instance)
        to = router.db_for_write(own, instance=instance) if self._routed else self.alias
        if to != self.alias:
            raise ValueError(_OTHER_DATABASE.format(own.__name__, to, self.alias))
        row = self._row(own, key)
        if row is None:
            raise Http404(f"No {self.model.__name__} matches the given query.")
        try:
            resource = self._resource(row)
        except Refused as refused:
            return refused
        request = _stored(self._asked, resource)
        decision = self._engine._decide_state(request, _STORED)
        if not decision.allowed:
            return Refused(request, decision)
        fields, links = _beside(self._schema, type(row))
        _listen(links)
        self._named[key] = _Named(row, resource, fields, links)
        self.rows.update(_keys(row).items())
        return None

    def tell(self, refused: Refused) -> None:
        """Audit a refusal that the view itself was told of, once the write is over."""

        self._told.append(refused)

    def look(self, instance: models.Model) -> Decision:
        """The audited decision on an object as it is, for someone who only asks."""

        try:
            request = _stored(self._asked, self._resource(instance))
        except Refused as refused:
            return self._engine._record(refused.request, refused.decision)
        return self._engine._record(request, self._engine._decide_state(request, _STORED))

    # -- What it stores ---------------------------------------------------------

    def sees(self, instance: models.Model) -> bool:
        """Whether an object is one of those that the schema describes."""

        return isinstance(instance, self._table)

    def expect(self, instance: models.Model, known: list[set[_Row]]) -> None:
        """An object is about to be stored. Look whether that changes the row of another one.

        An object of a subclass has a row in the table of each parent class too.
        If there is one with its key already, Django changes that, whoever has
        it, and then says that it has created the object. What another transaction
        stores after this look is refused only by ``force_insert=(Parent,)``.
        """

        self._overwriting = [other for other in self._overwriting if other is not instance]
        keys = _keys(instance)
        if len(keys) == 1:
            # Of its only row Django says what it did.
            return
        for row in keys.items():
            table, key = row
            if _is_any({row}, known) or _is_to_come(key):
                continue
            stored = QuerySet(table).using(self.alias).filter(pk=key).first()
            if stored is not None:
                rows = set(_keys(stored).items())
                if not _is_any(rows, known):
                    self._overwriting.append(instance)
                    break
                known = [*known, rows]

    def met(self, instance: models.Model, created: bool, known: list[set[_Row]]) -> None:
        """An object is stored, which the write may have named or not."""

        own, keys = self._class_of(instance), _keys(instance)
        key = keys[self._table]
        if not _is_told(key):
            self._strays.append((own, None, "created"))
            raise RuntimeError(_NO_KEY.format(own.__name__))
        if any(other is instance for other in self._overwriting):
            self._strays.append((own, key, "overwritten"))
        elif _is_any({(self._table, key)}, known):
            return
        elif created:
            self._created[key] = own
            self.rows.update(keys.items())
        elif not _is_any(set(keys.items()), known):
            self._strays.append((own, key, "changed"))

    def linked(
        self, through: object, instance: models.Model, reverse: bool, keys: set[Any] | None
    ) -> None:
        """The write has changed what ``instance`` is linked to: these keys, or for None all."""

        for named in self._named.values():
            named.linked.update(
                name
                for name, link in named.links.items()
                if _linking(link).through is through
                and _is_linked(named.row, link, instance, reverse, keys)
            )

    # -- After that, in the same transaction --------------------------------------

    def settle(self) -> bool:
        """Decide what the write has made of the objects. Returns whether it stored any.

        Raises for the first that it may not store, which undoes them all.
        """

        # If a receiver has saved a new object again, that is told before Django
        # tells of the new object itself.
        strays = [
            (own, key, what)
            for own, key, what in self._strays
            if what != "changed" or key not in self._created
        ]
        if self._named:
            strays += [(own, key, "created") for key, own in self._created.items()]
        if strays:
            raise self._undecided(*strays[0])
        requests = [self._changed(key, named) for key, named in self._named.items()]
        for key, own in self._created.items():
            row = self._row(own, key)
            if row is not None:
                requests.append(_written(self._asked, None, self._resource(row)))
        decided = []
        for request in requests:
            decision = self._engine._decide_state(request, _WRITTEN)
            if not decision.allowed:
                raise Refused(request, decision)
            decided.append((request, decision))
        for request, decision in decided:
            # Still in the transaction: what cannot be audited is not stored.
            recorded = self._engine._record(request, decision)
            if not recorded.allowed:
                raise Denied(recorded)
        return bool(decided)

    def _changed(self, key: object, named: _Named) -> AuthorizationRequest:
        own = type(named.row)
        row = self._row(own, key)
        if row is None:
            raise self._undecided(own, key, "removed")
        changed = {
            name for name, column in named.fields.items() if not _is_same(column, named.row, row)
        }
        return _written(self._asked, named.resource, self._resource(row), changed | named.linked)

    def _undecided(self, own: type[models.Model], key: object, what: str) -> Refused:
        logger.error(_UNDECIDED, self._action, what, own.__name__, key, _INSTEAD[what])
        row = None if key is None else self._row(own, key)
        resource = Resource(self._schema.kind) if row is None else self._resource(row)
        denial = Decision.deny(
            "The write stored an object that nobody decided.", policy=_WRITE_POLICY
        )
        return Refused(
            replace(self._asked, resource=resource),
            self._engine._annotate(_in_state(denial, _WRITTEN)),
        )

    # -- Rows -----------------------------------------------------------------

    def _check_model(self, instance: models.Model) -> None:
        if not self.sees(instance):
            raise TypeError(
                f"The schema describes {self.model.__name__} objects, not a "
                f"{instance.__class__.__name__}."
            )

    def _class_of(self, instance: models.Model) -> type[models.Model]:
        """The class to read a row as: with the columns that a subclass adds."""

        # Not type(), which of request.user is that of a wrapper.
        own = instance.__class__
        return own if issubclass(own, self.model) else self.model

    def _key(self, instance: models.Model) -> object:
        """What tells the objects of the schema's model apart, those of subclasses included."""

        return _keys(instance)[self._table]

    def _row(self, own: type[models.Model], key: object) -> Any:
        """The row as it is now, which nobody else changes before the transaction ends."""

        # Not a manager's queryset, which may leave it out.
        rows: Any = QuerySet(own).using(self.alias).select_for_update()
        try:
            return rows.get(**{_key_name(self.model): key})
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
            raise Refused(request, self._engine._annotate(denial)) from None


@contextmanager
def writing(
    authorizer: DjangoAuthorizer,
    request: HttpRequest,
    action: str,
    schema: ModelSchema,
    instance: models.Model | None,
    using: str | None,
) -> Iterator[None]:
    write = Write(authorizer, request, action, schema, instance=instance, using=using)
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
                "so there is nothing to decide, and all that it did is undone. It does not see "
                "bulk_create(), nor an object that get_or_create() found. Name an object that "
                "exists already."
            )


_OTHER_DATABASE = (
    "This {} is saved to the database {!r}, but the transaction of the write is on {!r}. "
    "Say which it is with using=."
)
_UNDECIDED = (
    "The write %r has %s the %s object %r, which is not what it was decided for, and is undone. %s"
)
_INSTEAD = {
    "changed": "Name an object that exists, or change it in a write of its own.",
    "created": "It was to change an object that exists: create another in a write of its own.",
    "overwritten": (
        "An object of a parent class has the key that it was given: name that object, or let "
        "the new one have another key."
    ),
    "removed": "Decide a delete as an action of its own, on the stored object.",
}
_NO_KEY = (
    "The database has made the key of the new {}, and Django does not know it, so what is stored "
    "cannot be decided. Give the object a key before it is saved."
)


# -- What Django reports ----------------------------------------------------------

# A table, by its model, and the key of a row in it.
_Row = tuple[Any, object]
# The writes that are going on, the innermost last.
_WRITES: ContextVar[tuple[Write, ...]] = ContextVar("access_gate_writes", default=())
_RECEIVER = "access_gate.writes"
# The linking tables of which Django reports a change.
_HEARD: set[object] = set()


def _saving(sender: type[models.Model], instance: models.Model, using: str, **_: object) -> None:
    writes = [write for write in _WRITES.get() if write.sees(instance)]
    if writes and all(write.alias != using for write in writes):
        # Before anything is stored: the other database would keep it.
        raise RuntimeError(_OTHER_DATABASE.format(sender.__name__, using, writes[-1].alias))
    writes = [write for write in writes if write.alias == using]
    if writes:
        writes[-1].expect(instance, _known(using))


def _saved(
    sender: type[models.Model], instance: models.Model, created: bool, using: str, **_: object
) -> None:
    writes = [write for write in _WRITES.get() if write.alias == using and write.sees(instance)]
    if writes:
        writes[-1].met(instance, created, _known(using))


def _known(using: str) -> list[set[_Row]]:
    """The rows that each of the writes on a database may change."""

    return [write.rows for write in _WRITES.get() if write.alias == using]


def _is_any(rows: set[_Row], known: list[set[_Row]]) -> bool:
    """Whether one of an object's rows is known, and so all of them are."""

    return any(not some.isdisjoint(rows) for some in known)


def _linked(
    sender: object,
    instance: models.Model,
    action: str,
    reverse: bool,
    pk_set: set[Any] | None,
    **_: object,
) -> None:
    if action in {"post_add", "post_remove"} and pk_set or action == "post_clear":
        for write in _WRITES.get():
            write.linked(sender, instance, reverse, pk_set)


pre_save.connect(_saving, dispatch_uid=_RECEIVER)
post_save.connect(_saved, dispatch_uid=_RECEIVER)


def _listen(links: dict[str, Any]) -> None:
    """Have Django report changes of these links only: it does more for those that it reports."""

    for link in links.values():
        through = _linking(link).through
        if through not in _HEARD:
            m2m_changed.connect(_linked, sender=through, dispatch_uid=_RECEIVER)
            _HEARD.add(through)


# -- What can change of an object ----------------------------------------------------


def _key_name(model: type[models.Model]) -> str:
    key: Any = model._meta.pk
    return str(key.attname)


# What a key is before the database has made it, since Django 5.0.
_MADE_BY_THE_DATABASE: Any = getattr(expressions, "DatabaseDefault", ())


def _keys(instance: models.Model) -> dict[Any, object]:
    """The rows of an object: its key in the table of its class, and in that of each parent.

    A row of a subclass points to that of its parent, and either key may be the
    one that is set. They are found as Django finds them when it saves the object.
    """

    given: dict[str, Any] = {}
    keys: dict[Any, object] = {}

    def value(name: str) -> Any:
        return given[name] if name in given else getattr(instance, name)

    def find(model: Any) -> None:
        keys[model] = None
        for parent, pointer in model._meta.parents.items():
            name = _key_name(parent)
            if value(name) is None:
                given[name] = value(pointer.attname)
            find(parent)
            given[pointer.attname] = value(name)
        keys[model] = _as_read(model._meta.pk, value(_key_name(model)))

    find(instance._meta.concrete_model)
    return keys


def _parts(key: object) -> tuple[object, ...]:
    return key if isinstance(key, tuple) else (key,)


def _is_to_come(key: object) -> bool:
    """Whether the database has yet to make a key, or a part of it. No row has it, then."""

    return any(part is None or isinstance(part, _MADE_BY_THE_DATABASE) for part in _parts(key))


def _is_told(key: object) -> bool:
    """Whether Django knows a key: not one that is an expression, or has one in it."""

    return not any(part is None or hasattr(part, "resolve_expression") for part in _parts(key))


def _as_read(column: Any, key: Any) -> object:
    """A key as it is when it is read again: one that came with a request may be a text."""

    if isinstance(key, tuple):
        return tuple(map(_as_read, column.fields, key))
    if hasattr(key, "resolve_expression"):
        return key
    try:
        return column.to_python(key)
    except ValidationError:
        return key


def _beside(
    schema: ModelSchema, model: type[models.Model]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The columns that are no attribute of a resource, and the links to many rows that are none."""

    told = {column.column for column in schema.attributes.values() if _condition(column) is None}
    if schema.identifier is not None:
        told.add(schema.identifier.column)
    # A key does not change: it is by the key that the row is found again. What
    # the database computes changes with what it is computed from, and the time
    # of the last change with every write.
    fields: dict[str, Any] = {
        column.name: column
        for column in model._meta.concrete_fields
        if column.attname not in told
        and not column.primary_key
        and not getattr(column, "generated", False)
        and not getattr(column, "auto_now", False)
    }
    links: dict[str, Any] = {
        link.name: link
        for link in model._meta.get_fields()
        if link.many_to_many and f"{link.name}__pk" not in told
    }
    for name in (*fields, *links):
        attribute = schema.attributes.get(name)
        if name == "id" or (
            attribute is not None and attribute.column.split("__")[0] not in {name, f"{name}_id"}
        ):
            raise ValueError(
                f"{model.__name__}.{name} is not what {name!r} is of the resource, so it could "
                "not be told which of the two a write changes. Name the attribute differently in "
                "model_schema()."
            )
    return fields, links


def _is_same(column: Any, stored: models.Model, written: models.Model) -> bool:
    """Whether a column holds the same in both rows."""

    values = getattr(stored, column.attname), getattr(written, column.attname)
    forms: tuple[Callable[[Any], Any], ...] = (lambda value: value, column.get_prep_value)
    for form in forms:
        try:
            if _alike(*map(form, values)):
                return True
        except Exception:  # nosec B112 - what cannot be compared has changed
            continue
    return False


def _alike(one: Any, other: Any) -> bool:
    """Equal, and of one type: to JSON, true is not 1."""

    if type(one) is not type(other):
        return False
    if isinstance(one, dict):
        return one.keys() == other.keys() and all(_alike(one[key], other[key]) for key in one)
    if isinstance(one, list | tuple):
        return len(one) == len(other) and all(map(_alike, one, other))
    return bool(one == other) or bool(one != one and other != other)


def _linking(link: Any) -> Any:
    """What Django knows of the table behind a link, from whichever side."""

    return link if isinstance(link, ManyToManyRel) else link.remote_field


def _is_linked(
    row: models.Model, link: Any, instance: models.Model, reverse: bool, keys: set[Any] | None
) -> bool:
    """Whether what ``instance`` was linked to, or from, is about this row and this link."""

    name = _key_name(link.model)
    key, symmetrical = getattr(row, name), _linking(link).symmetrical
    with_instance = reverse is isinstance(link, ManyToManyRel)
    if (with_instance or symmetrical) and getattr(instance, name, None) == key:
        return True
    return (not with_instance or symmetrical) and (keys is None or key in keys)

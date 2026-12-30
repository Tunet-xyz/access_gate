"""The rows of Django objects: their tables, their keys, and what can change of them.

Private to the adapters for Django and Django REST Framework.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import ManyToManyRel

from ..writes import _alike
from ._statements import bare, words_in
from .django_orm import ModelSchema, _condition

# -- Tables -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Table:
    """The table of a model, by the words that name it in a statement."""

    model: Any
    word: str
    # Of the columns that the key consists of.
    columns: tuple[str, ...]
    # Those in which its objects have the same key: this one, that of the parent class to
    # which the key points, and so on.
    same: tuple[str, ...]


_TABLES: dict[object, Table] = {}


def table_of(model: Any, connection: Any) -> Table:
    model = model._meta.concrete_model
    place = (model, model._meta.db_table, type(connection.ops))
    if place not in _TABLES:

        def word(name: str) -> str:
            # As the database is told it, which may be another name than the model has.
            return words_in(bare(connection.ops.quote_name(name), connection.vendor))[-1]

        own, same = model, []
        while own is not None:
            same.append(word(own._meta.db_table))
            pointers = own._meta.parents.items()
            own = next((parent for parent, one in pointers if one == own._meta.pk), None)
        columns = tuple(word(column.column) for column in _columns(model._meta.pk))
        _TABLES[place] = Table(model, same[0], columns, tuple(same))
    return _TABLES[place]


def tables_about(model: Any, connection: Any) -> dict[str, Table]:
    """The tables in which the objects of a model have rows, those of its subclasses included."""

    tables = [table_of(own, connection) for own in (model, *model._meta.get_parent_list())]
    waiting = [model]
    while waiting:
        for child in waiting.pop().__subclasses__():
            waiting.append(child)
            if not child._meta.abstract:
                tables.append(table_of(child, connection))
    return {table.word: table for table in tables}


# -- Keys ---------------------------------------------------------------------------------

# The word for a table, and the key of a row in it as Django sends that.
Row = tuple[str, tuple[object, ...]]


def key_name(model: type[models.Model]) -> str:
    key: Any = model._meta.pk
    return str(key.attname)


def keys_of(instance: models.Model) -> dict[Any, object]:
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
            name = key_name(parent)
            if value(name) is None:
                given[name] = value(pointer.attname)
            find(parent)
            given[pointer.attname] = value(name)
        keys[model] = as_read(model._meta.pk, value(key_name(model)))

    find(instance._meta.concrete_model)
    return keys


def rows_of(instance: models.Model, connection: Any) -> dict[str, tuple[object, ...]]:
    """The rows of an object, by the words for their tables. ``None`` in a key is to come."""

    return {
        table_of(model, connection).word: _sent(model._meta.pk, key, connection)
        for model, key in keys_of(instance).items()
    }


def as_read(column: Any, key: Any) -> object:
    """A key as it is when it is read again: one that came with a request may be a text.

    ``None`` stands for what the database has yet to work out, or did without telling.
    """

    if isinstance(key, tuple):
        return tuple(map(as_read, column.fields, key))
    if hasattr(key, "resolve_expression"):
        return None
    try:
        return column.to_python(key)
    except (TypeError, ValueError, ValidationError):
        return key


def is_told(key: object) -> bool:
    """Whether Django knows a key, and that is all of it if it has several parts."""

    return all(part is not None for part in (key if isinstance(key, tuple) else (key,)))


def _columns(key: Any) -> tuple[Any, ...]:
    return tuple(getattr(key, "fields", None) or (key,))


def _sent(column: Any, key: Any, connection: Any) -> tuple[object, ...]:
    parts = key if isinstance(key, tuple) else (key,)
    return tuple(
        None if part is None else plain(own.get_db_prep_value(part, connection))
        for own, part in zip(_columns(column), parts, strict=True)
    )


def found_by(table: Table, key: tuple[object, ...], connection: Any) -> dict[str, object]:
    """How to find a row whose key is given as it was sent."""

    parts = []
    for column, sent in zip(_columns(table.model._meta.pk), key, strict=True):
        part = as_read(column, sent)
        if isinstance(part, datetime) and part.tzinfo is None:
            # Without the time zone, which is that of the database, if there are any.
            part = part.replace(tzinfo=connection.timezone)
        parts.append(part)
    return {"pk": parts[0] if len(parts) == 1 else tuple(parts)}


def plain(value: Any) -> object:
    """A value that is sent, without what a driver has around bytes: that is equal to no other."""

    if isinstance(value, bytearray | memoryview):
        return bytes(value)
    for name in ("obj", "adapted"):
        inside = getattr(value, name, None)
        if isinstance(inside, bytes | bytearray | memoryview):
            return bytes(inside)
    return value


# -- What can change of an object ----------------------------------------------------


def beside(schema: ModelSchema, columns: Iterable[Any]) -> dict[str, Any]:
    """Those columns that are no attribute of a resource, by the names of their fields."""

    told = _told(schema)
    # A key does not change: it is by the key that the row is found again.
    return {
        column.name: column
        for column in columns
        if column.attname not in told and not column.primary_key and not _follows(column)
    }


def _follows(column: Any) -> bool:
    """Whether a column says nothing: the time of the last write, or what the database computes."""

    return getattr(column, "generated", False) or getattr(column, "auto_now", False)


# A link to many rows, and a class whose objects have it.
Link = tuple[Any, type[models.Model]]


def links_beside(
    schema: ModelSchema, own: type[models.Model], others: Iterable[type[models.Model]]
) -> list[Link]:
    """The links to many rows that are no attribute either: those of ``own``, and what others add.

    An object that is named as one of a class can be one of a subclass, too, with its links.
    """

    told, links = _told(schema), list[Link]()
    for model in (own, *others):
        links += [
            (link, model)
            for link in model._meta.get_fields()
            if link.many_to_many
            # The rows behind it can hold more than the keys that are an attribute.
            and (f"{link.name}__pk" not in told or len(_columns_behind(link)) > 2)
            and not any(link == one and issubclass(model, _concrete(has)) for one, has in links)
        ]
    return links


def _concrete(model: Any) -> type[models.Model]:
    return cast("type[models.Model]", model._meta.concrete_model)


def _through(link: Any) -> Any:
    """The model of the rows behind a link, from whichever side."""

    return getattr(link, "through", None) or link.remote_field.through


def tables_behind(link: Any, connection: Any) -> list[Table]:
    """The tables of those: more than one if that model has a parent class."""

    model = _through(link)
    return [table_of(own, connection) for own in (model, *model._meta.get_parent_list())]


def _columns_behind(link: Any) -> list[Any]:
    """What those rows hold, besides the keys that are only their own."""

    return [
        column
        for column in _through(link)._meta.concrete_fields
        if not getattr(column.remote_field, "parent_link", column.primary_key)
        and not _follows(column)
    ]


def rows_behind(link: Any, objects: Any) -> Any:
    """The rows behind a link of some objects, in an order that does not depend on their keys."""

    field = link.field if isinstance(link, ManyToManyRel) else link
    if not isinstance(field, models.ManyToManyField):
        # One of another package, of which only the other side is known.
        return objects.order_by(f"{link.name}__pk").values_list(f"{link.name}__pk")
    own, other = field.m2m_field_name(), field.m2m_reverse_field_name()
    if link is not field:
        own, other = other, own
    through = _through(link)
    # Named, because it need not be the primary key of a class that has several parents.
    keys = objects.values(through._meta.get_field(own).target_field.name)
    rows = models.QuerySet(through).using(objects.db).filter(**{f"{own}__in": keys})
    names = [column.attname for column in _columns_behind(link)]
    return rows.order_by(through._meta.get_field(other).attname, "pk").values_list(*names)


def _told(schema: ModelSchema) -> set[str]:
    told = {column.column for column in schema.attributes.values() if _condition(column) is None}
    return told if schema.identifier is None else {*told, schema.identifier.column}


def check_names(schema: ModelSchema, model: type[models.Model], names: Iterable[str]) -> None:
    """Refuse a name of something that has changed if an attribute that is something else has it."""

    for name in names:
        attribute = schema.attributes.get(name)
        if name == "id" or (
            attribute is not None and attribute.column.split("__")[0] not in {name, f"{name}_id"}
        ):
            raise ValueError(
                f"{model.__name__}.{name} is not what {name!r} is of the resource, so it could "
                "not be told which of the two a write changes. Name the attribute differently in "
                "model_schema()."
            )


def is_same(column: Any, stored: models.Model, written: models.Model) -> bool:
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

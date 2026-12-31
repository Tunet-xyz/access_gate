"""What goes along when Django deletes a row, or the database does so by a rule.

Private to the adapters for Django and Django REST Framework.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import reduce
from operator import or_
from typing import Any, Final

from django.apps import apps
from django.db import models
from django.db.models import Q, QuerySet, deletion

from ._django_rows import columns_of, table_of
from .django_orm import _AT_ONCE, _parts

# What Django does by them is an update of the rows that refer to a deleted one, or an error.
# Whatever else it is given can delete them.
_STAYING: Final = (deletion.PROTECT, deletion.RESTRICT, deletion.SET_NULL, deletion.SET_DEFAULT)
# The rules that the database follows. Django has them since 6.1.
_OF_DATABASE: Final[Any] = getattr(deletion, "DatabaseOnDelete", ())


@dataclass(frozen=True, slots=True)
class Way:
    """How the rows are found that refer to a row, or that are the same object as it."""

    # Of those rows.
    model: Any
    # The columns in which they have what the row has in these of its own.
    asked: tuple[str, ...]
    given: tuple[str, ...]
    # Whether they stay if the row is deleted, though not as they were.
    is_staying: bool = False
    # Whether only the database knows what it does to them.
    is_unsaid: bool = False
    # Whether there is such a row for sure.
    is_certain: bool = False
    # What refers to objects of any class says which it means.
    relation: Any = field(default=None, compare=False)

    def rows(self, model: Any, values: Sequence[tuple[object, ...]], alias: str) -> Any:
        """The rows for some of those values, as objects of a class."""

        # Not a manager's queryset, which may leave some out.
        rows: Any = QuerySet(model).using(alias)
        if self.relation is not None:
            name = self.relation.content_type_field_name
            types = self.model._meta.get_field(name).related_model.objects.db_manager(alias)
            kind = types.get_for_model(
                self.relation.model, for_concrete_model=self.relation.for_concrete_model
            )
            rows = rows.filter(**{name: kind})
        if len(self.asked) == 1:
            return rows.filter(**{f"{self.asked[0]}__in": [value for (value,) in values]})
        each = (Q(**dict(zip(self.asked, value, strict=True))) for value in values)
        return rows.filter(reduce(or_, each))


Ways = Mapping[Any, Sequence[Way]]


def _foreign_keys() -> Iterator[tuple[Any, Any, Way]]:
    """Each foreign key, with the model that it points to, and the way to the rows that have it."""

    for model in apps.get_models(include_auto_created=True):
        if model._meta.proxy:
            continue
        for column in model._meta.local_fields:
            if not isinstance(column, models.ForeignObject) or isinstance(
                column.remote_field.model, str
            ):
                # With a text it points to a model of an app that is not installed.
                continue
            pairs = column.related_fields
            way = Way(
                model,
                tuple(own.attname for own, _ in pairs),
                tuple(other.attname for _, other in pairs),
            )
            yield column, column.remote_field.model._meta.concrete_model, way


def _generic() -> Iterator[tuple[Any, Way]]:
    """Each model whose objects others refer to by naming its class, and the way to those."""

    known = set()
    installed: Iterable[Any] = apps.get_models()
    for model in installed:
        for relation in model._meta.private_fields:
            # That of another package can have no such names, and does what it likes.
            if not hasattr(relation, "object_id_field_name") or not hasattr(
                relation, "for_concrete_model"
            ):
                continue
            own, other = model._meta.concrete_model, relation.remote_field.model
            way = Way(
                other._meta.concrete_model,
                (relation.object_id_field_name,),
                (own._meta.pk.attname,),
                relation=relation,
            )
            # A proxy has those of its class, too.
            one = own, way, own if relation.for_concrete_model else model
            if one not in known:
                known.add(one)
                yield own, way


def _is_of_same(column: Any) -> bool:
    """Whether a foreign key is how a row of a subclass points to that of its parent class."""

    return column in column.model._meta.parents.values()


def _stays(rule: Any) -> bool:
    """Whether what refers to a deleted row stays there, as far as Django does anything."""

    made_by = getattr(rule, "deconstruct", None)
    return (
        rule in _STAYING
        or (isinstance(rule, _OF_DATABASE) and rule.operation != "CASCADE")
        or (callable(made_by) and made_by()[0] == "django.db.models.SET")
    )


_BACK: dict[Any, tuple[object, dict[Any, list[Way]]]] = {}


def ways_back(model: Any) -> Ways:
    """The ways on which the delete of an object can take others of its class along.

    By the model of the rows that they start from. Empty if there are none: if
    nothing that would be deleted with the object can lead to its table again.
    """

    known, model = apps.get_models(include_auto_created=True), model._meta.concrete_model
    if model not in _BACK or _BACK[model][0] is not known:
        _BACK[model] = known, _ways_back(model)
    return _BACK[model][1]


def _ways_back(own: Any) -> dict[Any, list[Way]]:
    others: dict[Any, list[Way]] = {}
    same: dict[Any, list[Way]] = {}
    for column, target, way in _foreign_keys():
        rule = column.remote_field.on_delete
        if _is_of_same(column):
            same.setdefault(target, []).append(way)
            up = Way(target, way.given, way.asked, is_certain=True)
            same.setdefault(way.model, []).append(up)
        elif not _stays(rule):
            if rule is deletion.DO_NOTHING:
                way = Way(way.model, way.asked, way.given, is_unsaid=True)
            others.setdefault(target, []).append(way)
    for target, way in _generic():
        others.setdefault(target, []).append(way)

    def kin(model: Any, leaving_out: Any = None) -> set[Any]:
        """The models that an object has rows of, or may have, on this side of another one."""

        found, waiting = {model}, [model]
        while waiting:
            for way in same.get(waiting.pop(), ()):
                if way.model not in found and way.model is not leaving_out:
                    found.add(way.model)
                    waiting.append(way.model)
        return found

    # From which of them one gets back to where it began, and which of them one gets to.
    leading = kin(own)
    while more := {
        one
        for model, ways in others.items()
        if model not in leading and any(way.model in leading for way in ways)
        for one in kin(model)
    }:
        leading |= more
    ways = {
        model: [way for way in found if way.model in leading] for model, found in others.items()
    }
    reached, waiting = set[Any](), [own]
    while waiting:
        for model in kin(waiting.pop()) - reached:
            reached.add(model)
            waiting += [way.model for way in ways.get(model, ())]
    if not any(ways.get(model) for model in kin(own)):
        return {}
    return {
        model: [
            *ways.get(model, ()),
            *(
                way
                for way in same.get(model, ())
                # To the rows of the same object that lead anywhere.
                if any(one is own or ways.get(one) for one in kin(way.model, model))
            ),
        ]
        for model in reached
    }


@dataclass(frozen=True, slots=True)
class Rules:
    """What a database does when a row of a table is deleted, as the models say it."""

    # Those that have the table: more than one if another only reads it.
    models: tuple[Any, ...]
    # From this table, and from those to which that leads.
    ways: Ways
    # The words for the latter.
    reached: frozenset[str]


_RULES: dict[Any, tuple[object, dict[str, Rules]]] = {}


def rules_of(connection: Any) -> Mapping[str, Rules]:
    """The rules that the database follows by itself, by the words for the tables."""

    if not _OF_DATABASE:
        return {}
    known, kind = apps.get_models(include_auto_created=True), type(connection.ops)
    if kind not in _RULES or _RULES[kind][0] is not known:
        _RULES[kind] = known, _rules_of(connection)
    return _RULES[kind][1]


def _rules_of(connection: Any) -> dict[str, Rules]:
    ways: dict[Any, list[Way]] = {}
    for column, target, way in _foreign_keys():
        rule = column.remote_field.on_delete
        if isinstance(rule, _OF_DATABASE):
            is_staying = rule.operation != "CASCADE"
            way = Way(way.model, way.asked, way.given, is_staying=is_staying)
            ways.setdefault(target, []).append(way)
    rules = dict[str, Rules]()
    for model in ways:
        reached, gone, waiting = set[Any](), {model}, [model]
        while waiting:
            for way in ways.get(waiting.pop(), ()):
                reached.add(way.model)
                # Rows that only lose a reference lead no further, but others of theirs may go.
                if not way.is_staying and way.model not in gone:
                    gone.add(way.model)
                    waiting.append(way.model)
        word = table_of(model, connection).word
        words = frozenset(table_of(one, connection).word for one in reached)
        others = rules.get(word, Rules((), ways, frozenset()))
        rules[word] = Rules((*others.models, model), ways, others.reached | words)
    return rules


# -- Rows -------------------------------------------------------------------------------------

# What a row has in the columns of its key, and then in others that lead on.
Values = tuple[object, ...]


def _names(model: Any, ways: Ways) -> tuple[str, ...]:
    """The columns that are read of the rows of a model to go on from them."""

    names = [name for way in ways.get(model, ()) for name in way.given]
    return tuple(dict.fromkeys((*columns_of(model), *names)))


def follow(
    ways: Ways,
    start: Mapping[Any, Callable[[tuple[str, ...]], Iterable[Values]]],
    read: Callable[[Way, list[Values], tuple[str, ...]], Iterable[Values]],
) -> None:
    """Go all the ways from some rows, those of a model at a time.

    ``start`` gives what the first rows have in some columns, and ``read`` what
    the rows have on a way, for some values that others have.
    """

    def is_new(model: Any, row: Values) -> bool:
        key = row[: len(columns_of(model))]
        if key in seen.setdefault(model, set()):
            return False
        seen[model].add(key)
        return True

    seen: dict[Any, set[Values]] = {}
    waiting = {
        model: [row for row in rows(_names(model, ways)) if is_new(model, row)]
        for model, rows in start.items()
    }
    while waiting:
        found: dict[Any, list[Values]] = {}
        for model, rows in waiting.items():
            own = _names(model, ways)
            for way in ways.get(model, ()):
                names, places = _names(way.model, ways), [own.index(name) for name in way.given]
                values = dict.fromkeys(tuple(row[at] for at in places) for row in rows)
                asked = [value for value in values if None not in value]
                if way.asked == columns_of(way.model):
                    asked = [value for value in asked if value not in seen.get(way.model, ())]
                for part in _parts(asked, _AT_ONCE // len(way.asked)):
                    new = [row for row in read(way, part, names) if is_new(way.model, row)]
                    found.setdefault(way.model, []).extend(new)
        waiting = {model: rows for model, rows in found.items() if rows}

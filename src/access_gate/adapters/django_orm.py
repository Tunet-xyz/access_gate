"""Apply a resource filter to a Django queryset.

``model_schema()`` reads a model's columns into the schema that
``AuthorizationEngine.resource_filter()`` needs; ``filter_queryset()`` applies
the resulting filter::

    DOCUMENTS = model_schema(
        Document,
        kind="document",
        attributes={"owner_id": "owner", "status": "status", "readers": "shared_with"},
        text=("owner_id", "readers"),   # resources carry str(owner_id)
    )

    def visible_documents(engine, subject):
        rows = engine.resource_filter(subject, "document:read", DOCUMENTS)
        return filter_queryset(Document.objects.all(), rows)

The attribute values your code passes to ``decide()`` for one object must be
the column values this schema names, in the form its types describe:
``model_resource(document, DOCUMENTS)`` reads them.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from types import MappingProxyType
from typing import Any, Final, TypeVar, cast

from django.apps import apps
from django.core.exceptions import FullResultSet, ObjectDoesNotExist, ValidationError
from django.db import models, router
from django.db.models import (
    Case,
    Exists,
    ExpressionWrapper,
    F,
    Func,
    OuterRef,
    Q,
    QuerySet,
    Value,
    When,
    lookups,
)
from django.db.models.functions import Cast, Collate

from ..abac import MAX_COLLECTION_ITEMS
from ..filtering import (
    _OF_LISTS,
    AllTests,
    Constant,
    FieldTest,
    FieldType,
    FilterNotSupported,
    Predicate,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    _fitting,
    _hexadecimal,
)
from ..types import Resource

__all__ = [
    "ModelSchema",
    "RelatedValues",
    "filter_queryset",
    "model_resource",
    "model_schema",
    "related",
    "to_q",
]

_Queryset = TypeVar("_Queryset", bound="QuerySet[Any]")

# Exact classes only: a subclass may store or return another form of the value.
_INTEGER_FIELDS = (
    models.AutoField,
    models.BigAutoField,
    models.SmallAutoField,
    models.IntegerField,
    models.BigIntegerField,
    models.SmallIntegerField,
    models.PositiveIntegerField,
    models.PositiveBigIntegerField,
    models.PositiveSmallIntegerField,
)
_BITS = {
    models.SmallAutoField: 16,
    models.SmallIntegerField: 16,
    models.PositiveSmallIntegerField: 16,
    models.AutoField: 32,
    models.IntegerField: 32,
    models.PositiveIntegerField: 32,
}
_STRING_FIELDS = (
    models.CharField,
    models.TextField,
    models.SlugField,
    models.EmailField,
    models.URLField,
)
_RELATIONS = (models.ForeignKey, models.ManyToManyField, models.ManyToOneRel, models.ManyToManyRel)
_VALUE = "access_gate_value"
_CHARACTERS = "access_gate_characters"
_NOT_NULL = {f"{_VALUE}__isnull": False}
# Every row. An empty Q() is that as well, but only alone: Q() | other is other.
_ALL = ~Q(pk__in=[])


@dataclass(frozen=True, slots=True)
class ModelSchema(ResourceSchema):
    """What :func:`model_schema` returns: a ``ResourceSchema`` that knows its model."""

    model: type[models.Model] | None = None


@dataclass(frozen=True, slots=True)
class _OfSomeRows(ResourceField):
    """A list of what related rows hold, of those that meet the condition."""

    condition: Q = field(default_factory=Q)


def _condition(column: ResourceField) -> Q | None:
    return column.condition if isinstance(column, _OfSomeRows) else None


@dataclass(frozen=True, slots=True)
class RelatedValues:
    """What :func:`related` returns: a path to related rows, and which of them count."""

    path: str
    condition: Q


def related(path: str, condition: Q) -> RelatedValues:
    """The values of only some of the related rows, for :func:`model_schema`.

    ``condition`` is about the rows that the first relation to many on the
    path leads to, and says which of them count::

        related("shares__user", Q(revoked=False, expires_at__gt=Now()))
        related("shared_with", Q(is_active=True))

    A schema is made once, so a time in it has to be the database's ``Now()``:
    ``timezone.now()`` would stay the time at which the process began.
    """

    if not isinstance(path, str) or not isinstance(condition, Q):
        raise TypeError('related() requires a path and a Q object, as in related("shares", Q()).')
    return RelatedValues(path, condition)


def _steps(model: type[models.Model], path: str) -> list[Any]:
    """The fields and relations on a path such as ``"project__tenant_id"``."""

    found: list[Any] = []
    at: Any = model
    for name in path.split("__"):
        if at is None:
            raise ValueError(f"{model.__name__}.{path}: {found[-1].name!r} is not a relation.")
        if name == "pk" and at._meta.pk is not None:
            field: Any = at._meta.pk
        else:
            try:
                field = at._meta.get_field(name)
            except Exception:
                yet = (
                    ""
                    if apps.models_ready
                    else " Django is still loading the models, and does not know what refers to "
                    "them: make the schema in a module other than models.py."
                )
                raise ValueError(f"{at.__name__} has no field {name!r}.{yet}") from None
        related = isinstance(field, _RELATIONS)
        if not related and (field.is_relation or not getattr(field, "concrete", False)):
            raise ValueError(f"{at.__name__}.{name} is not a column of this model.")
        found.append(field)
        at = field.related_model if related else None
    return found


def _has_many(step: Any) -> bool:
    return bool(step.many_to_many or step.one_to_many)


def _stored_kind(field: Any) -> type:
    while isinstance(field, models.ForeignKey):
        field = field.target_field
    return type(field)


def _arrays() -> Any:
    """Django's module for array columns, or ``None`` if no model can have one."""

    return sys.modules.get("django.contrib.postgres.fields.array")


def _array(field: Any) -> Any:
    """What a PostgreSQL array column holds, or ``None`` for any other column."""

    arrays = _arrays()
    if arrays is None or type(field) is not arrays.ArrayField:
        return None
    return field.base_field


class _Characters(Func):
    """A text in a form that is the same for no other text.

    A collation takes other texts for the same: the default ones of MySQL and of
    MariaDB "ACME" for "acme", and most of theirs "acme " as well. A column of
    PostgreSQL or SQLite can have one too, or be a citext, and a model need not
    say so. In a database that is not one of these, a text stays as it is.
    """

    output_field: models.Field[Any, Any] = models.TextField()
    forms = MappingProxyType(
        {
            "mysql": "HEX(CONVERT({} USING utf8mb4))",  # MariaDB as well
            "postgresql": '{}::text COLLATE "C"',
            "sqlite": "{} COLLATE BINARY",
        }
    )

    def as_sql(self, compiler: Any, connection: Any, *_: Any, **__: Any) -> tuple[str, Any]:
        text, parameters = compiler.compile(self.get_source_expressions()[0])
        return self.forms.get(connection.vendor, "{}").format(text), parameters


class _SameText(_Characters):
    """Whether a text is one of these values, by the characters that it has.

    For use with the ordinary comparison, which can find them by an index.
    """

    output_field = models.BooleanField()
    conditional = True

    def as_sql(self, compiler: Any, connection: Any, *_: Any, **__: Any) -> tuple[str, Any]:
        vendor, values = connection.vendor, self.extra["values"]
        if vendor not in self.forms:
            raise FullResultSet
        if vendor == "mysql":
            values = map(_hexadecimal, values)
        text, parameters = super().as_sql(compiler, connection)
        same = f"{text} IN ({', '.join(['%s'] * len(self.extra['values']))})"
        if vendor == "postgresql":
            same = _Confirms.template % {"expressions": same}
        return f"({same})", (*parameters, *values)


class _Confirms(Func):
    """A second condition, about rows that the first one has found on PostgreSQL.

    It holds for nearly all of them. The planner takes one that is written like
    this to do so, and any other to find a small part, which would spoil the
    plan. As for the first one, a null makes it neither true nor false.
    """

    template = "CASE WHEN NOT (%(expressions)s) THEN NULL ELSE 1 END IS NOT NULL"
    output_field = models.BooleanField()
    conditional = True

    def as_sql(self, compiler: Any, connection: Any, *_: Any, **__: Any) -> tuple[str, Any]:
        if connection.vendor != "postgresql":
            raise FullResultSet
        return super().as_sql(compiler, connection)


def _is_one_of(name: str, values: tuple[Any, ...], *, text: bool) -> Q:
    """Whether what a column or an annotation holds is one of these values."""

    found = Q(**{name: values[0]}) if len(values) == 1 else Q(**{f"{name}__in": values})
    return found & Q(_SameText(F(name), values=values)) if text else found


def _column(model: type[models.Model], path: str, *, text: bool) -> ResourceField:
    steps = _steps(model, path)
    where = f"{model.__name__}.{path}"
    field = steps[-1]
    many = any(map(_has_many, steps))
    # A row that is not there has nothing: a null, or no values in a list.
    nullable = not many and any(step.null for step in steps)
    names = path.split("__")
    if isinstance(field, (models.ManyToManyField, models.ManyToOneRel, models.ManyToManyRel)):
        # A path that ends at related rows stands for their keys.
        field = field.related_model._meta.pk
        names.append("pk")
    else:
        names[-1] = field.attname
        item = _array(field)
        if item is not None:
            if many or _array(item) is not None:
                raise ValueError(
                    f"{where} is a list of lists, which a resource filter cannot compare."
                )
            field, many = item, True
    column = "__".join(names)
    kind = _stored_kind(field)
    if kind in _INTEGER_FIELDS:
        return ResourceField(
            column, FieldType.INTEGER_TEXT if text else FieldType.INTEGER, nullable, many
        )
    if kind is models.UUIDField:
        if not text:
            raise ValueError(
                f"{where} is a UUID: name its attribute in text=, and give resources str(value)."
            )
        return ResourceField(column, FieldType.UUID_TEXT, nullable, many)
    if text:
        raise ValueError(f"{where} is not an integer or UUID column.")
    if kind in _STRING_FIELDS:
        return ResourceField(column, FieldType.STRING, nullable, many)
    if kind is models.BooleanField:
        return ResourceField(column, FieldType.BOOLEAN, nullable, many)
    raise ValueError(
        f"{where} is a {kind.__name__}, which a resource filter cannot "
        "compare. Supported: integer, text, boolean and UUID columns of Django's own "
        "field classes, arrays of them, and foreign keys to them."
    )


def model_schema(
    model: type[models.Model],
    *,
    kind: str,
    attributes: Mapping[str, str | RelatedValues] | Collection[str],
    identifier: str | None = None,
    text: Collection[str] = (),
    absent: Collection[str] = (),
) -> ModelSchema:
    """Describe ``model`` rows as resources of ``kind``.

    ``attributes`` maps each ``resource.attributes`` key to a model field
    name; a plain collection of names uses the same name for both. A foreign
    key is compared by its stored key (``owner`` and ``owner_id`` both work).

    A path reaches a column of a related row: ``"project__tenant_id"``. If the
    path crosses a relation to many rows, the attribute is a list of all the
    values there are: ``"shared_with"`` of the keys of the users a document is
    shared with, ``"groups__name"`` of the names of its groups. All related
    rows count, one that their default manager hides included; to leave out
    some, give :func:`related` instead of the path. An ``ArrayField`` is a list
    as well.

    ``text`` names the attributes whose resources carry ``str(value)`` of an
    integer or UUID column, as in ``{"owner_id": str(document.owner_id)}``.
    ``identifier`` is the field behind ``resource.id``, which is always
    ``str(value)``. ``absent`` names attributes these resources never carry.
    """

    if not (isinstance(model, type) and issubclass(model, models.Model)):
        raise TypeError("model must be a Django model class.")
    if isinstance(attributes, str) or isinstance(text, str):
        raise TypeError("attributes and text must be collections of names, not a string.")
    given: Mapping[str, str | RelatedValues] = (
        attributes if isinstance(attributes, Mapping) else {name: name for name in attributes}
    )
    as_text = frozenset(text)
    unknown = as_text - given.keys()
    if unknown:
        raise ValueError(f"text names attributes that are not declared: {sorted(unknown)}")
    columns: dict[str, ResourceField] = {}
    for name, path in given.items():
        some = path if isinstance(path, RelatedValues) else None
        path = path.path if isinstance(path, RelatedValues) else path
        column = _column(model, path, text=name in as_text)
        if some is not None:
            if not any(map(_has_many, _steps(model, path))):
                raise ValueError(f"{model.__name__}.{path} does not lead to many rows.")
            # A condition on a field that these rows do not have is an error
            # here, and not in the first request.
            _related_values(model, path, lambda key: None, some.condition)
            column = _OfSomeRows(
                column.column, column.type, column.nullable, column.many, some.condition
            )
        columns[name] = column
    identity = None
    if identifier is not None:
        # resource.id is always text: str(value) for an integer or UUID key.
        is_string = _stored_kind(_steps(model, identifier)[-1]) in _STRING_FIELDS
        identity = _column(model, identifier, text=not is_string)
    return ModelSchema(kind, columns, identity, frozenset(absent), model)


def _rows_behind(
    model: type[models.Model], path: str, condition: Q | None
) -> tuple[Any, Any, str, str]:
    """The rows behind the first relation to many on ``path``, of which ``condition`` says
    which count.

    Then the field by which they refer to a row of ``model``, the path to what
    that row has for them, and the one from them to the end of ``path``.
    """

    steps, names = _steps(model, path), path.split("__")
    crossing = next(position for position, step in enumerate(steps) if _has_many(step))
    step, onward = steps[crossing], names[crossing + 1 :]
    # Not a manager's queryset: were it to leave out a row, the list would lack
    # its values, and "nothing but these" could be true of it.
    counted: Any = None if condition is None else QuerySet(step.related_model).filter(condition)
    others: Any
    if isinstance(step, models.ManyToOneRel):
        others, back = step.related_model, step.field
    else:
        relation = step.field if isinstance(step, models.ManyToManyRel) else step
        near, far = relation.m2m_field_name(), relation.m2m_reverse_field_name()
        if relation is not step:
            near, far = far, near
        others = relation.remote_field.through
        back, onward = others._meta.get_field(near), [far, *onward]
    rows: Any = QuerySet(others)
    if counted is not None:
        # The rows of a linking table count if the ones that they lead to do.
        rows = counted if others is step.related_model else rows.filter(**{f"{far}__in": counted})
    return rows, back, "__".join([*names[:crossing], back.target_field.attname]), "__".join(onward)


def _related_values(
    model: type[models.Model],
    path: str,
    key_of: Callable[[str], object],
    condition: Q | None = None,
) -> QuerySet[Any]:
    """What related rows hold at the end of ``path``, for one row of ``model``.

    ``key_of`` gives what that row has at the end of another path, to which
    the related rows refer. ``condition`` says which of them count.
    """

    rows, back, near, onward = _rows_behind(model, path, condition)
    key = key_of(near)
    # To filter(), None would be every row that refers to nothing.
    rows = rows.none() if key is None else rows.filter(**{back.attname: key}).order_by()
    return cast("QuerySet[Any]", rows.annotate(**{_VALUE: F(onward)}))


def _related_test(test: FieldTest, model: type[models.Model]) -> Q:
    operator = test.operator
    if operator in {"any", "none"}:
        # Even of no rows there is a list, which is no null.
        return _ALL if operator == "any" else ~_ALL
    if operator not in _OF_LISTS:
        raise FilterNotSupported(f"unknown filter operator {operator!r} for a list.")
    text, values = test.field.type is FieldType.STRING, cast(tuple[object, ...], test.value)
    among = _is_one_of(_VALUE, values, text=text)
    held = _related_values(model, test.field.column, OuterRef, _condition(test.field))
    if operator in {"overlaps", "disjoint"}:
        found = Q(Exists(held.filter(among)))
    else:
        found = Q(Exists(held.filter(**_NOT_NULL).exclude(among)))
    return ~found if operator in {"disjoint", "within"} else found


def _array_test(test: FieldTest, item: models.Field[Any, Any]) -> Q:
    arrays, column, operator = _arrays(), F(test.field.column), test.operator
    # PostgreSQL lets an array hold nulls, and arrays. Neither is in a list that
    # the schema describes, so no test is true of a row with one.
    number = models.IntegerField()
    depth = Func(column, function="array_ndims", output_field=number)
    null_at = Func(column, Value(None), function="array_position", output_field=number)
    is_list = Case(
        When(lookups.GreaterThan(depth, 1), then=Value(False)),
        default=lookups.IsNull(null_at, True),
        output_field=models.BooleanField(),
    )
    if operator == "any":
        return Q(is_list)
    if operator not in _OF_LISTS:
        raise FilterNotSupported(f"unknown filter operator {operator!r} for a list.")
    values = _fitting(test.value, _BITS.get(type(item), 64))
    if isinstance(item, models.CharField):
        # The values get the type of the array, and with its length PostgreSQL
        # would cut what is longer, and then find it.
        item = models.CharField()
    typed = ExpressionWrapper(column, output_field=arrays.ArrayField(item))
    compare = (
        arrays.ArrayOverlap if operator in {"overlaps", "disjoint"} else arrays.ArrayContainedBy
    )
    found = Q(compare(typed, values))
    if test.field.type is FieldType.STRING:
        # As in _is_one_of(): by the characters too.
        texts = Cast(column, arrays.ArrayField(models.TextField()))
        found &= Q(_Confirms(compare(Collate(texts, "C"), values)))
    return Q(is_list) & (~found if operator in {"disjoint", "beyond"} else found)


def _test(test: FieldTest, model: type[models.Model]) -> Q:
    column, operator = test.field.column, test.operator
    item = _array(_steps(model, column)[-1]) if test.field.many else None
    if test.field.many and item is None:
        return _related_test(test, model)
    null = Q(**{f"{column}__isnull": True})
    not_null = Q(**{f"{column}__isnull": False})
    # Each test is false for a null unless matches_null adds it. Django's ~Q
    # already treats a null as "not equal", so ne and not_in say so explicitly.
    # So do the comparisons of size: greater than what is below all that the
    # column can hold is, to Django, every row, one with a null included.
    if operator == "none":
        return null
    if item is not None:
        base = _array_test(test, item) & not_null
    elif operator == "any":
        base = not_null
    elif operator in {"eq", "ne", "in", "not_in"}:
        one = operator in {"eq", "ne"}
        values = (test.value,) if one else cast(tuple[object, ...], test.value)
        text = test.field.type is FieldType.STRING
        base = _is_one_of(column, values, text=text)
        if operator in {"ne", "not_in"}:
            base = ~base & not_null
    elif operator in {"gt", "gte", "lt", "lte"}:
        base = Q(**{f"{column}__{operator}": test.value}) & not_null
    else:
        raise FilterNotSupported(f"unknown filter operator {operator!r}.")
    return base | null if test.matches_null else base


def _to_q(predicate: Predicate, model: type[models.Model]) -> Q:
    if isinstance(predicate, Constant):
        return _ALL if predicate.value else ~_ALL
    if isinstance(predicate, FieldTest):
        return _test(predicate, model)
    parts = [_to_q(part, model) for part in predicate.parts]
    combined = parts[0]
    for part in parts[1:]:
        combined = combined & part if isinstance(predicate, AllTests) else combined | part
    return combined


def to_q(rows: ResourceFilter, model: type[models.Model] | None = None) -> Q:
    """The filter as a ``Q`` object, only for a queryset of the schema's model.

    On another model, what it says of related rows would be about the row that
    happens to have the same key, and an annotation of the queryset can take
    the place of a column. :func:`filter_queryset` checks both.

    A schema that :func:`model_schema` built knows its model; give ``model``
    for any other schema.
    """

    if not isinstance(rows, ResourceFilter):
        raise TypeError("to_q requires a ResourceFilter.")
    described = rows.schema.model if isinstance(rows.schema, ModelSchema) else None
    model = model or described
    if model is None:
        raise TypeError("to_q needs the model whose rows the schema describes.")
    if described is not None and not issubclass(
        model._meta.concrete_model or model, described._meta.concrete_model or described
    ):
        raise TypeError(f"The filter is for rows of {described.__name__}, not of {model.__name__}.")
    return _to_q(rows.predicate, model)


def _paths(schema: ResourceSchema, model: type[models.Model]) -> list[str]:
    """What a filter of this schema can read of a row, keys to related rows included."""

    columns = list(schema.attributes.values())
    if schema.identifier is not None:
        columns.append(schema.identifier)
    found = [column.column for column in columns]
    for path in tuple(found):
        if any(map(_has_many, _steps(model, path))):
            _related_values(model, path, found.append)
    return found


def filter_queryset(queryset: _Queryset, rows: ResourceFilter) -> _Queryset:
    """Return the part of ``queryset`` the filter matches.

    Raises ``ValueError`` if an annotation of the queryset has the name of a
    column that the schema reads, because Django would then compare what was
    annotated instead of what is stored. Filter first, and annotate the result.
    """

    if not isinstance(rows, ResourceFilter):
        raise TypeError("filter_queryset requires a ResourceFilter.")
    if not isinstance(queryset, QuerySet):
        raise TypeError("filter_queryset requires a queryset, as Document.objects.all() is.")
    matching = to_q(rows, queryset.model)
    if queryset.query.annotations:
        for path in _paths(rows.schema, queryset.model):
            names = path.split("__")
            for count in range(1, len(names) + 1):
                name = "__".join(names[:count])
                if name in queryset.query.annotations:
                    raise ValueError(
                        f"The queryset has an annotation {name!r}, which hides the column of "
                        "that name from the filter. Filter first, and annotate the result."
                    )
    if rows.is_always:
        return queryset
    kept = queryset.none() if rows.is_never else queryset.filter(matching)
    return cast("_Queryset", kept)


def _ends(step: Any) -> tuple[str, str]:
    """The columns that a relation to one row compares: here, and there."""

    if step.concrete:
        return step.attname, step.target_field.attname
    return step.field.target_field.attname, step.field.attname


def _next(value: Any, step: Any, primary: bool) -> Any:
    """The row that a relation to one row leads to, or ``None``."""

    model = step.related_model
    if not primary or step.is_cached(value):
        try:
            return getattr(value, step.name if step.concrete else step.get_accessor_name())
        except ObjectDoesNotExist:
            if type(model._base_manager) is models.Manager:
                return None
    # A manager may have left it out. The database has it, and so has the filter.
    near, far = _ends(step)
    key = getattr(value, near)
    if key is None:
        return None
    rows: Any = QuerySet(model)
    database = router.db_for_write(model, instance=value) if primary else value._state.db
    found = rows.using(database).filter(**{far: key}).first()
    if primary:
        step.set_cached_value(value, found)
    return found


def _distinct(held: Any, last: Any, *keys: str) -> Any:
    """What related rows hold, each once, after the columns by which they refer to others."""

    written: Any = F(_VALUE)
    if _stored_kind(last) in _STRING_FIELDS:
        # To a collation "Staff" and "staff" may be one value. The list has both.
        written = _Characters(written)
    held = held.filter(**_NOT_NULL).annotate(**{_CHARACTERS: written})
    return held.values_list(*keys, _VALUE, _CHARACTERS).distinct()


def _read(instance: Any, path: str, condition: Q | None = None, *, primary: bool = False) -> object:
    """What one object has at the end of ``path``, as its column stores it.

    Where the related rows come from is up to the routers, as for any object.
    ``primary`` is for one that is being written: a replica may not know them yet.
    """

    # The class of the user, not of the wrapper that request.user is.
    model, value = instance.__class__, instance
    steps = _steps(model, path)
    if any(map(_has_many, steps)):
        held = _related_values(model, path, partial(_read, instance, primary=primary), condition)
        values = _distinct(held.using(instance._state.db), steps[-1])
        # One more than a policy compares: ResourceSchema.resource() refuses those.
        # The database has no order for them, and the same ones are the same list.
        return sorted(value for value, _ in values[: MAX_COLLECTION_ITEMS + 1])
    for step in steps[:-1]:
        value = _next(value, step, primary)
        if value is None:
            return None
    field = steps[-1]
    try:
        # An object keeps what it was made with, the text "7" for a number.
        return cast(object, field.get_prep_value(getattr(value, field.attname)))
    except (TypeError, ValueError, ValidationError):
        raise ValueError(
            f"{type(value).__name__}.{field.name} has a value that its column cannot store."
        ) from None


def model_resource(instance: models.Model, schema: ModelSchema) -> Resource:
    """The resource that one object is to the policies: what ``schema`` says of it.

    It has the attributes as the filter takes them to be, so a view of one
    object and a list of them decide alike::

        engine.authorize(subject, "document:read", model_resource(document, DOCUMENTS))

    What counts is what the object has in memory. Decide before anything is
    assigned to it: a ``ModelForm`` writes what was submitted into its object
    when it is validated, a new owner included.

    An attribute that lists related rows takes a query of its own. Without an
    ``identifier`` in the schema the resource has the key of the object, as the
    model of the schema has it, which is ``None`` before the object is saved. A
    key of several columns is the text that Django gives it, such as
    ``["acme", "1"]``.
    """

    return _resource(instance, schema)


def _resource(
    instance: models.Model,
    schema: ModelSchema,
    *,
    primary: bool = False,
    lists: Mapping[str, object] = MappingProxyType({}),
) -> Resource:
    """``lists`` are the attributes that are read already."""

    if not isinstance(schema, ModelSchema) or schema.model is None:
        raise TypeError("model_resource requires a schema that model_schema() returned.")
    if not isinstance(instance, schema.model):
        raise TypeError(f"model_resource requires a {schema.model.__name__} object.")
    stored = {
        name: lists[name]
        if name in lists
        else _read(instance, column.column, _condition(column), primary=primary)
        for name, column in schema.attributes.items()
    }
    if schema.identifier is not None:
        identifier = _read(instance, schema.identifier.column, primary=primary)
    else:
        # An object of a subclass may have a key of its own besides this one.
        key: Any = schema.model._meta.pk
        identifier = getattr(instance, key.attname)
        if isinstance(identifier, tuple):
            identifier = None if None in identifier else key.value_to_string(instance)
    return schema.resource(stored, identifier)


# -- Several objects at once -----------------------------------------------------------------

# To a query for the rows of many keys, so many are given at a time.
_AT_ONCE: Final = 500


def _parts(values: Collection[Any], size: int = _AT_ONCE) -> Iterator[list[Any]]:
    listed = list(values)
    for begin in range(0, len(listed), size):
        yield listed[begin : begin + size]


def _resources(instances: Sequence[Any], schema: ModelSchema, alias: str) -> list[Resource]:
    """The resources of objects that are being written, with as many queries as one of them takes.

    They have been read over the connection with that alias, and nothing is assigned to them.
    """

    model: Any = schema.model
    lists: list[dict[str, object]] = [{} for _ in instances]
    for name, column in schema.attributes.items():
        steps = _steps(model, column.column)
        reached: list[Any] = [*instances]
        for step in steps[:-1]:
            if _has_many(step):
                break
            _fill(reached, step)
            reached = [
                found for value in reached if (found := _next(value, step, True)) is not None
            ]
        if any(map(_has_many, steps)):
            held = _lists(instances, model, column.column, _condition(column), alias)
            for one, values in zip(lists, held, strict=True):
                one[name] = values
    return [
        _resource(instance, schema, primary=True, lists=one)
        for instance, one in zip(instances, lists, strict=True)
    ]


def _fill(values: Iterable[Any], step: Any) -> None:
    """Read what a relation to one row leads to, for all of these at once, as :func:`_next` does."""

    near, far = _ends(step)
    asking = [
        value for value in values if not step.is_cached(value) and getattr(value, near) is not None
    ]
    if len(asking) < 2:
        return
    waiting: dict[object, list[Any]] = {}
    for value in asking:
        waiting.setdefault(getattr(value, near), []).append(value)
    database = router.db_for_write(step.related_model, instance=asking[0])
    rows: Any = QuerySet(step.related_model).using(database)
    for keys in _parts(waiting):
        found = {getattr(row, far): row for row in rows.filter(**{f"{far}__in": keys})}
        rest = [key for key in keys if key not in found]
        # To a collation "acme" and "ACME" may be one key. Then each of the rest is asked for.
        is_known = not (rest and found and rows.filter(**{f"{far}__in": rest}).exists())
        for key in keys:
            if key in found or is_known:
                for value in waiting[key]:
                    step.set_cached_value(value, found.get(key))


def _lists(
    instances: Sequence[Any], model: Any, path: str, condition: Q | None, alias: str
) -> list[object]:
    """What related rows hold at the end of ``path``, for each of some objects."""

    if len(instances) == 1:
        return [_read(instances[0], path, condition, primary=True)]
    rows, back, near, onward = _rows_behind(model, path, condition)
    keys = [_read(instance, near, primary=True) for instance in instances]
    found: dict[object, list[Any]] = {key: [] for key in keys if key is not None}
    for part in _parts(found):
        held = rows.using(alias).filter(**{f"{back.attname}__in": part}).order_by()
        values = _distinct(
            held.annotate(**{_VALUE: F(onward)}), _steps(model, path)[-1], back.attname
        )[: MAX_COLLECTION_ITEMS + 1]
        listed = [(back.get_prep_value(key), value) for key, value, _ in values]
        if len(listed) > MAX_COLLECTION_ITEMS or any(key not in found for key, _ in listed):
            # Those of fewer objects at a time, down to one: also if to a collation "acme" and
            # "ACME" are one key.
            half = len(instances) // 2
            return [
                *_lists(instances[:half], model, path, condition, alias),
                *_lists(instances[half:], model, path, condition, alias),
            ]
        for key, value in listed:
            found[key].append(value)
    return [[] if key is None else sorted(found[key]) for key in keys]

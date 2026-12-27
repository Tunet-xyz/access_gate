"""Apply a resource filter to a Django queryset.

``model_schema()`` reads a model's columns into the schema that
``AuthorizationEngine.resource_filter()`` needs; ``filter_queryset()`` applies
the resulting filter::

    DOCUMENTS = model_schema(
        Document,
        kind="document",
        attributes={"owner_id": "owner", "status": "status"},
        text=("owner_id",),   # resources carry str(owner_id)
    )

    def visible_documents(engine, subject):
        rows = engine.resource_filter(subject, "document:read", DOCUMENTS)
        return filter_queryset(Document.objects.all(), rows)

The attribute values your code passes to ``decide()`` for one object must be
the column values this schema names, in the form its types describe.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any, cast

from django.db import models
from django.db.models import Q, QuerySet

from ..filtering import (
    AllTests,
    Constant,
    FieldTest,
    FieldType,
    FilterNotSupported,
    Predicate,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
)

__all__ = ["filter_queryset", "model_schema", "to_q"]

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
_STRING_FIELDS = (
    models.CharField,
    models.TextField,
    models.SlugField,
    models.EmailField,
    models.URLField,
)


def _field(model: type[models.Model], name: str) -> Any:
    if name == "pk" and model._meta.pk is not None:
        return model._meta.pk
    try:
        field: Any = model._meta.get_field(name)
    except Exception:
        raise ValueError(f"{model.__name__} has no field {name!r}.") from None
    if not getattr(field, "concrete", False) or getattr(field, "many_to_many", False):
        raise ValueError(f"{model.__name__}.{name} is not a column of this model.")
    return field


def _stored_kind(field: Any) -> type:
    while isinstance(field, models.ForeignKey):
        field = field.target_field
    return type(field)


def _column(model: type[models.Model], name: str, *, text: bool) -> ResourceField:
    field = _field(model, name)
    column = cast(str, field.attname)
    nullable = bool(field.null)
    kind = _stored_kind(field)
    if kind in _INTEGER_FIELDS:
        return ResourceField(
            column, FieldType.INTEGER_TEXT if text else FieldType.INTEGER, nullable
        )
    if kind is models.UUIDField:
        if not text:
            raise ValueError(
                f"{model.__name__}.{name} is a UUID: name its attribute in text=, and give "
                "resources str(value)."
            )
        return ResourceField(column, FieldType.UUID_TEXT, nullable)
    if text:
        raise ValueError(f"{model.__name__}.{name} is not an integer or UUID column.")
    if kind in _STRING_FIELDS:
        return ResourceField(column, FieldType.STRING, nullable)
    if kind is models.BooleanField:
        return ResourceField(column, FieldType.BOOLEAN, nullable)
    raise ValueError(
        f"{model.__name__}.{name} is a {kind.__name__}, which a resource filter cannot "
        "compare. Supported: integer, text, boolean and UUID columns of Django's own "
        "field classes, and foreign keys to them."
    )


def model_schema(
    model: type[models.Model],
    *,
    kind: str,
    attributes: Mapping[str, str] | Collection[str],
    identifier: str | None = None,
    text: Collection[str] = (),
    absent: Collection[str] = (),
) -> ResourceSchema:
    """Describe ``model`` rows as resources of ``kind``.

    ``attributes`` maps each ``resource.attributes`` key to a model field
    name; a plain collection of names uses the same name for both. A foreign
    key is compared by its stored key (``owner`` and ``owner_id`` both work).
    ``text`` names the attributes whose resources carry ``str(value)`` of an
    integer or UUID column, as in ``{"owner_id": str(document.owner_id)}``.
    ``identifier`` is the field behind ``resource.id``, which is always
    ``str(value)``. ``absent`` names attributes these resources never carry.
    """

    if not (isinstance(model, type) and issubclass(model, models.Model)):
        raise TypeError("model must be a Django model class.")
    if isinstance(attributes, str) or isinstance(text, str):
        raise TypeError("attributes and text must be collections of names, not a string.")
    names = (
        dict(attributes) if isinstance(attributes, Mapping) else {name: name for name in attributes}
    )
    as_text = frozenset(text)
    unknown = as_text - names.keys()
    if unknown:
        raise ValueError(f"text names attributes that are not declared: {sorted(unknown)}")
    columns = {
        attribute: _column(model, field_name, text=attribute in as_text)
        for attribute, field_name in names.items()
    }
    identity = None
    if identifier is not None:
        # resource.id is always text: str(value) for an integer or UUID key.
        is_string = _stored_kind(_field(model, identifier)) in _STRING_FIELDS
        identity = _column(model, identifier, text=not is_string)
    return ResourceSchema(kind, columns, identity, frozenset(absent))


def _test(test: FieldTest) -> Q:
    column = test.field.column
    null = Q(**{f"{column}__isnull": True})
    not_null = Q(**{f"{column}__isnull": False})
    operator = test.operator
    if operator == "none":
        return null
    if operator == "any":
        return not_null
    # Each test is false for a null unless matches_null adds it. Django's ~Q
    # already treats a null as "not equal", so ne and not_in say so explicitly.
    if operator == "eq":
        base = Q(**{column: test.value})
    elif operator == "ne":
        base = ~Q(**{column: test.value}) & not_null
    elif operator == "in":
        base = Q(**{f"{column}__in": list(cast(tuple[object, ...], test.value))})
    elif operator == "not_in":
        base = ~Q(**{f"{column}__in": list(cast(tuple[object, ...], test.value))}) & not_null
    elif operator in {"gt", "gte", "lt", "lte"}:
        base = Q(**{f"{column}__{operator}": test.value})
    else:
        raise FilterNotSupported(f"unknown filter operator {operator!r}.")
    return base | null if test.matches_null else base


def to_q(predicate: Predicate) -> Q:
    """Turn a filter's predicate into a ``Q`` object."""

    if isinstance(predicate, Constant):
        # An empty Q matches every row; pk__in=[] matches none.
        return Q() if predicate.value else Q(pk__in=[])
    if isinstance(predicate, FieldTest):
        return _test(predicate)
    parts = [to_q(part) for part in predicate.parts]
    combined = parts[0]
    for part in parts[1:]:
        combined = combined & part if isinstance(predicate, AllTests) else combined | part
    return combined


def filter_queryset(queryset: QuerySet[Any], rows: ResourceFilter) -> QuerySet[Any]:
    """Return the part of ``queryset`` the filter matches."""

    if not isinstance(rows, ResourceFilter):
        raise TypeError("filter_queryset requires a ResourceFilter.")
    if rows.is_never:
        return cast("QuerySet[Any]", queryset.none())
    if rows.is_always:
        return queryset
    return cast("QuerySet[Any]", queryset.filter(to_q(rows.predicate)))

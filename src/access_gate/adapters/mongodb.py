"""Apply a resource filter to MongoDB, and to its vector search.

::

    DOCUMENTS = ResourceSchema(
        "document",
        {
            "tenant_id": ResourceField("tenant_id", FieldType.STRING, nullable=False),
            "readers": ResourceField("readers", FieldType.STRING, nullable=False, many=True),
        },
    )

    def documents_for(subject):
        rows = engine.enforce_filter(subject, "document:read", DOCUMENTS)
        return database.documents.find(mongodb_filter(rows))

A field's ``column`` is its path in the document, such as ``"owner_id"`` or
``"owner.id"``. Declare a key that is an ``ObjectId`` as
``FieldType.OBJECT_ID_TEXT``. A field that a document does not have counts as a
null, also where a list should be.
"""

from __future__ import annotations

from typing import Final

from ..filtering import _COMPLEMENT, FieldTest, FieldType, ResourceFilter
from ._documents import NEGATED, Json, Translator, refused

__all__ = ["mongodb_filter", "mongodb_vector_filter"]

# The vector index leaves out a longer text, counted as UTF-16: a test for it
# would find nothing, and one against it everything.
_MAX_INDEXED_TEXT: Final = 8_191


def _own(value: object) -> object:
    """A value as the driver takes it."""

    if isinstance(value, bytes):
        from bson import ObjectId

        return ObjectId(value)
    return value


class _MongoDB(Translator):
    store = "MongoDB"
    column_types = Translator.column_types | {FieldType.UUID_TEXT, FieldType.OBJECT_ID_TEXT}
    empty_is_missing = False

    def constant(self, value: bool) -> Json:
        return {} if value else {"$nor": [{}]}

    def every(self, parts: list[Json]) -> Json:
        return {"$and": parts}

    def some(self, parts: list[Json]) -> Json:
        return {"$or": parts}

    def _missing(self, test: FieldTest) -> list[Json]:
        """The conditions of which one holds for a document without the value."""

        missing: Json = {"$eq": None}
        if test.field.many:
            # A list that holds a null is not one.
            missing["$not"] = {"$type": "array"}
        return [{test.field.column: missing}]

    def _held(self, test: FieldTest, operator: str) -> Json:
        """That there is a value, and that it passes this one of the positive tests."""

        if isinstance(test.value, tuple):
            values = [_own(value) for value in test.value]
            if operator == "beyond":
                return {test.field.column: {"$elemMatch": {"$nin": values}}}
            return {test.field.column: {"$in": values}}
        return {test.field.column: {f"${operator}": _own(test.value)}}

    def _lacks(self, test: FieldTest) -> Json:
        """A test that is true of a value because something else is not."""

        held = self._held(test, _COMPLEMENT[test.operator])
        if not test.field.many:
            return {"$nor": [held] if test.matches_null else [held, *self._missing(test)]}
        # A single value where a list should be would pass, whatever it is.
        lacks = {"$nor": [held, {test.field.column: {"$not": {"$type": "array"}}}]}
        return {"$or": [lacks, *self._missing(test)]} if test.matches_null else lacks

    def test(self, test: FieldTest) -> Json:
        if test.operator == "none":
            return {"$or": self._missing(test)}
        if test.operator == "any":
            return {"$nor": self._missing(test)}
        if test.operator in NEGATED:
            return self._lacks(test)
        held = self._held(test, test.operator)
        return {"$or": [held, *self._missing(test)]} if test.matches_null else held


class _VectorSearch(_MongoDB):
    store = "MongoDB's vector search"

    def _missing(self, test: FieldTest) -> list[Json]:
        # Unlike elsewhere in MongoDB, a null is not a missing field here.
        return [{test.field.column: {"$eq": None}}, {test.field.column: {"$exists": False}}]

    def _held(self, test: FieldTest, operator: str) -> Json:
        if operator == "beyond":
            raise refused(test, f"{self.store} cannot ask what else a list holds.")
        values = test.value if isinstance(test.value, tuple) else (test.value,)
        for value in values:
            if isinstance(value, str) and len(value.encode("utf-16-le")) > 2 * _MAX_INDEXED_TEXT:
                raise refused(
                    test, f"{self.store} knows no text of more than {_MAX_INDEXED_TEXT} characters."
                )
        return super()._held(test, operator)

    def _lacks(self, test: FieldTest) -> Json:
        held = self._held(test, _COMPLEMENT[test.operator])
        return {"$nor": [held] if test.matches_null else [held, *self._missing(test)]}


_TRANSLATOR: Final = _MongoDB()
_VECTOR_TRANSLATOR: Final = _VectorSearch()


def mongodb_filter(rows: ResourceFilter) -> Json:
    """The filter as a query for ``find()``, ``count_documents()`` or a ``$match`` stage.

    A collection with a collation of its own can take different texts for the
    same, and so can a query with one. Pass ``collation={"locale": "simple"}``
    to a query of such a collection.
    """

    return _TRANSLATOR.of(rows)


def mongodb_vector_filter(rows: ResourceFilter) -> Json:
    """The filter as the ``filter`` of a ``$vectorSearch`` stage.

    The vector index must have each of the schema's fields as one of type
    ``filter``. MongoDB refuses a search that reads another field.
    """

    return _VECTOR_TRANSLATOR.of(rows)

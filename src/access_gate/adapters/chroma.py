"""Apply a resource filter to a Chroma collection.

::

    CHUNKS = ResourceSchema(
        "document",
        {
            "tenant_id": ResourceField("tenant_id", FieldType.STRING, nullable=False),
            "status": ResourceField("status", FieldType.STRING, nullable=False),
        },
    )

    def search(subject, question):
        rows = engine.enforce_filter(subject, "document:read", CHUNKS)
        return collection.query(query_texts=[question], where=chroma_where(rows))

A field's ``column`` is its key in the metadata. Chroma stores no null and has
no test for a key that is missing, so give every document each key that a
policy reads and declare the field ``nullable=False``. A list that a document
does not have counts as an empty one, which Chroma does not store either.
"""

from __future__ import annotations

from typing import Final

from ..filtering import _INT64_MIN, FieldTest, FieldType, ResourceFilter
from ._documents import NEGATED, Json, Translator, refused

__all__ = ["chroma_where"]

_OPERATORS: Final = {
    "eq": "$eq",
    "ne": "$ne",
    "in": "$in",
    "not_in": "$nin",
    "gt": "$gt",
    "gte": "$gte",
    "lt": "$lt",
    "lte": "$lte",
}
# Chroma asks SQLite, which takes no expression that is nested more than 1,000
# deep, and a chain of conditions is as deep as it is long. Chains of chains are not.
_LONGEST_CHAIN: Final = 50


def _chained(word: str, parts: list[Json]) -> Json:
    while len(parts) > _LONGEST_CHAIN:
        groups = range(0, len(parts), _LONGEST_CHAIN)
        parts = [_chained(word, parts[at : at + _LONGEST_CHAIN]) for at in groups]
    # A chain of a single condition is an error to Chroma.
    return parts[0] if len(parts) == 1 else {word: parts}


class _Chroma(Translator):
    store = "Chroma"

    def constant(self, value: bool) -> Json:
        # Chroma has no name for either. Both are true of any key.
        parts = [{"access_gate": {"$eq": 0}}, {"access_gate": {"$ne": 0}}]
        return self.some(parts) if value else self.every(parts)

    def every(self, parts: list[Json]) -> Json:
        return _chained("$and", parts)

    def some(self, parts: list[Json]) -> Json:
        return _chained("$or", parts)

    def _present(self, test: FieldTest) -> Json | None:
        """That the document has the key, where a test can say so."""

        if test.field.type is FieldType.BOOLEAN:
            return {test.field.column: {"$in": [False, True]}}
        if test.field.type is FieldType.STRING:
            return None
        return {test.field.column: {"$gte": _INT64_MIN}}

    def _list_test(self, test: FieldTest) -> Json:
        key = test.field.column
        values = list(test.value) if isinstance(test.value, tuple) else []
        if test.operator == "overlaps":
            return self.some([{key: {"$contains": value}} for value in values])
        if test.operator == "disjoint":
            # $nin is about a single value that stands where a list should.
            return self.every(
                [{key: {"$nin": values}}, *({key: {"$not_contains": value}} for value in values)]
            )
        raise refused(test, "Chroma cannot ask what else a list holds.")

    def test(self, test: FieldTest) -> Json:
        if test.field.many:
            return self._list_test(test)
        present = self._present(test)
        if test.operator == "any" and present is not None:
            return present
        found = {}
        if test.operator in _OPERATORS:
            value = list(test.value) if isinstance(test.value, tuple) else test.value
            found = {test.field.column: {_OPERATORS[test.operator]: value}}
        if test.operator in NEGATED:
            # A document without the key passes these.
            if test.matches_null:
                return found
            if present is not None:
                return self.every([present, found])
            if not test.field.nullable:
                return found
        elif found and not test.matches_null:
            return found
        raise refused(
            test,
            "Chroma has no test for a key that is missing. Give every document the key, "
            "and declare the field nullable=False.",
        )


_TRANSLATOR: Final = _Chroma()


def chroma_where(rows: ResourceFilter) -> Json | None:
    """The filter as the ``where`` of a query: ``None`` when it matches everything."""

    found = _TRANSLATOR.of(rows)
    return None if rows.is_always else found

"""Apply a resource filter to a Qdrant search.

::

    CHUNKS = ResourceSchema(
        "document",
        {
            "tenant_id": ResourceField("tenant_id", FieldType.STRING, nullable=False),
            "readers": ResourceField("readers", FieldType.STRING, nullable=False, many=True),
        },
    )

    def search(subject, vector):
        rows = engine.enforce_filter(subject, "document:read", CHUNKS)
        return client.query_points(
            "chunks",
            query=vector,
            query_filter=models.Filter.model_validate(qdrant_filter(rows)),
        )

A field's ``column`` is its key in the payload: ``"tenant_id"``, or
``"metadata.tenant_id"`` for a nested one. A key that a payload does not have
counts as a null, and a list that it does not have as an empty list.
"""

from __future__ import annotations

from typing import Final

from ..filtering import _COMPLEMENT, FieldTest, ResourceFilter
from ._documents import NEGATED, Json, Translator, refused

__all__ = ["qdrant_filter"]

# Qdrant compares ranges as 64-bit floats, which have no integer of their own
# for each one beyond this.
_EXACT: Final = 2**53 - 1


class _Qdrant(Translator):
    store = "Qdrant"

    def constant(self, value: bool) -> Json:
        return {} if value else {"must": [{"has_id": []}]}

    def every(self, parts: list[Json]) -> Json:
        return {"must": parts}

    def some(self, parts: list[Json]) -> Json:
        return {"should": parts}

    def _held(self, test: FieldTest, operator: str) -> Json:
        """That there is a value, and that it passes this one of the positive tests."""

        key = test.field.column
        if operator in {"gt", "gte", "lt", "lte"}:
            bound = test.value
            if not isinstance(bound, int) or abs(bound) > _EXACT:
                raise refused(test, f"Qdrant compares no number beyond {_EXACT} exactly.")
            return {"key": key, "range": {operator: bound}}
        values = list(test.value) if isinstance(test.value, tuple) else [test.value]
        if operator == "beyond":
            return {"key": key, "match": {"except": values}}
        if len(values) == 1:
            return {"key": key, "match": {"value": values[0]}}
        if isinstance(values[0], bool):
            return {"should": [{"key": key, "match": {"value": value}} for value in values]}
        return {"key": key, "match": {"any": values}}

    def test(self, test: FieldTest) -> Json:
        missing = {"is_empty": {"key": test.field.column}}
        if test.operator == "none":
            return {"must": [missing]}
        if test.operator == "any":
            return {"must_not": [missing]}
        if test.operator in NEGATED:
            held = self._held(test, _COMPLEMENT[test.operator])
            if test.matches_null or test.field.many:
                return {"must_not": [held]}
            return {"must_not": [held, missing]}
        held = self._held(test, test.operator)
        return {"should": [held, missing]} if test.matches_null else held


_TRANSLATOR: Final = _Qdrant()


def qdrant_filter(rows: ResourceFilter) -> Json:
    """The filter as Qdrant's API takes it, also when it matches everything or nothing.

    ``models.Filter.model_validate()`` of ``qdrant_client`` makes the client's
    own object of it. In a query with several ``prefetch`` parts, give it to
    the query itself: a filter in one part says nothing about the others.
    """

    found = _TRANSLATOR.of(rows)
    # A test of one key is a condition; a filter is a list of them.
    return {"must": [found]} if "key" in found else found

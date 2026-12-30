"""Apply a resource filter to a search in Elasticsearch or OpenSearch.

::

    DOCUMENTS = ResourceSchema(
        "document",
        {
            "tenant_id": ResourceField("tenant_id", FieldType.STRING, nullable=False),
            "readers": ResourceField("readers", FieldType.STRING, nullable=False, many=True),
        },
    )

    check_mappings(DOCUMENTS, client.indices.get_mapping(index="documents"))

    def search(subject, words):
        rows = engine.enforce_filter(subject, "document:read", DOCUMENTS)
        return client.search(
            index="documents",
            query={
                "bool": {
                    "must": [{"match": {"title": words}}],
                    "filter": [elasticsearch_filter(rows)],
                }
            },
        )

A field's ``column`` is its path in the mapping. Text must be mapped as
``keyword``: a ``text`` field matches single words in any case. A field that a
document does not have counts as a null, and a list that it does not have as an
empty list.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any, Final, Protocol

from ..filtering import (
    _COMPLEMENT,
    FieldTest,
    FieldType,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
)
from ._documents import NEGATED, Json, Translator, refused

__all__ = ["check_mappings", "elasticsearch_filter"]

# Not unsigned_long: OpenSearch finds every document of one below a negative number.
_INTEGERS: Final = frozenset({"byte", "short", "integer", "long"})
_MAPPED_AS: Final = {
    FieldType.STRING: frozenset({"keyword", "constant_keyword"}),
    FieldType.INTEGER: _INTEGERS,
    FieldType.INTEGER_TEXT: _INTEGERS,
    FieldType.BOOLEAN: frozenset({"boolean"}),
}


class _Elasticsearch(Translator):
    store = "Elasticsearch"

    def constant(self, value: bool) -> Json:
        return {"match_all": {}} if value else {"match_none": {}}

    def every(self, parts: list[Json]) -> Json:
        return {"bool": {"filter": parts}}

    def some(self, parts: list[Json]) -> Json:
        return {"bool": {"should": parts, "minimum_should_match": 1}}

    def _held(self, test: FieldTest, operator: str) -> Json:
        """That there is a value, and that it passes this one of the positive tests."""

        column = test.field.column
        if operator == "beyond":
            raise refused(test, "Elasticsearch cannot ask what else a list holds.")
        if operator in {"gt", "gte", "lt", "lte"}:
            return {"range": {column: {operator: test.value}}}
        if isinstance(test.value, tuple):
            return {"terms": {column: list(test.value)}}
        return {"term": {column: {"value": test.value}}}

    def test(self, test: FieldTest) -> Json:
        present = {"exists": {"field": test.field.column}}
        missing = {"bool": {"must_not": [present]}}
        if test.operator == "any":
            return present
        if test.operator == "none":
            return missing
        if test.operator in NEGATED:
            held = self._held(test, _COMPLEMENT[test.operator])
            if test.matches_null or test.field.many:
                return {"bool": {"must_not": [held]}}
            return {"bool": {"filter": [present], "must_not": [held]}}
        held = self._held(test, test.operator)
        return self.some([held, missing]) if test.matches_null else held


_TRANSLATOR: Final = _Elasticsearch()


def elasticsearch_filter(rows: ResourceFilter) -> Json:
    """The filter as a query, for ``bool.filter`` or the ``filter`` of a ``knn`` search.

    A search with a ``knn`` part and a ``query`` answers with the hits of both,
    so each of the two needs the filter. ``post_filter`` is no place for it:
    aggregations still count what it takes out.
    """

    return _TRANSLATOR.of(rows)


class _Answer(Protocol):
    """What Elasticsearch's own client returns; OpenSearch's returns the body itself."""

    @property
    def body(self) -> Any: ...


def _fields(
    properties: Mapping[str, Any], path: str = "", nested: bool = False
) -> Iterator[tuple[str, Mapping[str, Any], bool]]:
    """Each field of a mapping: its path, its definition, and whether it is in a nested one."""

    for name, definition in properties.items():
        within = nested or definition.get("type") == "nested"
        yield path + name, definition, within
        for below in ("properties", "fields"):
            yield from _fields(definition.get(below, {}), f"{path}{name}.", within)


def _fault(column: ResourceField, definition: Mapping[str, Any], nested: bool) -> str | None:
    """What keeps a filter from comparing the values of a field as they are."""

    mapped = definition.get("type", "object")
    wanted = _MAPPED_AS.get(column.type)
    if wanted is None:
        return f"is declared as {column.type.value}, and an index has text for it"
    if nested:
        return "is part of a nested field, which a filter does not look into"
    if mapped not in wanted:
        expected = {FieldType.STRING: "keyword", FieldType.BOOLEAN: "boolean"}
        return f"is mapped as {mapped}, not as {expected.get(column.type, 'long')}"
    for option, why in (
        ("normalizer", "makes different texts the same"),
        ("null_value", "gives a document without a value one"),
    ):
        if definition.get(option) is not None:
            return f"has a {option}, which {why}"
    if "ignore_above" in definition and (column.nullable or column.many):
        return (
            f"has ignore_above {definition['ignore_above']}, so a longer text counts as "
            "missing; map it without, or declare the field nullable=False if every document has it"
        )
    if definition.get("index") is False and definition.get("doc_values") is False:
        return "is not indexed"
    return None


def check_mappings(schema: ResourceSchema, indexes: Mapping[str, Any] | _Answer) -> None:
    """Raise ``ValueError`` unless a filter compares the fields of these indexes exactly.

    ``indexes`` is the answer of ``client.indices.get_mapping(index=...)``: each
    index with its ``mappings``. Call it when the application starts. A filter on
    a field that is mapped otherwise does not fail; it finds other documents.

    A number beyond 32 bits is an error in a search of an ``integer`` field and
    smaller ones. Map a field that is compared with larger numbers as ``long``.
    """

    described: Mapping[str, Any] = indexes if isinstance(indexes, Mapping) else indexes.body
    if not described:
        raise ValueError("There is no index to check.")
    columns = list(schema.attributes.values())
    if schema.identifier is not None:
        columns.append(schema.identifier)
    faults: list[str] = []
    for index, description in described.items():
        mappings = description["mappings"]
        fields = {
            path: (definition, nested)
            for path, definition, nested in _fields(mappings.get("properties", {}))
        }
        for column in columns:
            if column.column in mappings.get("runtime", {}):
                fault: str | None = "is a runtime field, which hides the one of that name"
            elif column.column not in fields:
                fault = "is not mapped"
            else:
                fault = _fault(column, *fields[column.column])
            if fault is not None:
                faults.append(f"{index}: {column.column} {fault}")
    if faults:
        raise ValueError("\n  ".join(["A filter does not fit these mappings:", *faults]))

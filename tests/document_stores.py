"""The filter languages of document stores, as far as the adapters use them.

``in_qdrant()`` and the others say whether a document passes a filter. What
they make of a missing key, a null, an empty list and a list in place of a
value was measured on the stores themselves, and a form that a store refuses,
or takes for something else than it says, is an ``AssertionError``.

The tests run on these models, and on the real stores that
``ACCESS_GATE_TEST_STORES`` gives the address of::

    {"qdrant": "http://127.0.0.1:6333",
     "elasticsearch": "http://127.0.0.1:9200",
     "opensearch": "http://127.0.0.1:9201",
     "mongodb": "mongodb://127.0.0.1:27017",
     "vector_search": "mongodb://127.0.0.1:27018/?directConnection=true",
     "chroma": ""}

They delete and make the collections and indexes named ``access_gate_tests``
there. MongoDB needs ``pymongo`` and Chroma, which runs in the process,
``chromadb``.
"""

from __future__ import annotations

import json
import operator
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from typing import Any

from access_gate import FieldType, ResourceSchema
from access_gate.adapters.chroma import chroma_where
from access_gate.adapters.elasticsearch import check_mappings, elasticsearch_filter
from access_gate.adapters.mongodb import mongodb_filter, mongodb_vector_filter
from access_gate.adapters.qdrant import qdrant_filter
from access_gate.filtering import ResourceFilter

Document = dict[str, Any]
Holds = Callable[[Any, Document], bool]

NAME = "access_gate_tests"
MISSING: Any = object()
ORDER = {
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
}


def at(document: Document, path: str) -> Any:
    value: Any = document
    for name in path.split("."):
        if not isinstance(value, dict) or name not in value:
            return MISSING
        value = value[name]
    return value


def items(value: Any) -> list[Any]:
    """What a store looks at: each value of a list, or the one value."""

    if value is MISSING:
        return []
    return value if isinstance(value, list) else [value]


def same(left: Any, right: Any) -> bool:
    """Equal and of one type: ``1`` is not ``True``."""

    return type(left) is type(right) and bool(left == right)


def among(value: Any, known: Iterable[Any]) -> bool:
    return any(same(value, one) for one in known)


def number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def only(mapping: dict[str, Any]) -> tuple[str, Any]:
    [(name, value)] = mapping.items()
    return name, value


def in_qdrant(condition: Any, payload: Document) -> bool:
    if "has_id" in condition:
        assert condition == {"has_id": []}
        return False
    if "is_empty" in condition:
        key, path = only(only(condition)[1])
        assert key == "key"
        return at(payload, path) in (MISSING, None, [])
    if "key" in condition:
        held = items(at(payload, condition["key"]))
        if "range" in condition:
            assert condition.keys() == {"key", "range"}
            name, bound = only(condition["range"])
            # Without an index of integers, both sides are 64-bit floats.
            return any(ORDER[name](float(item), float(bound)) for item in held if number(item))
        assert condition.keys() == {"key", "match"}
        name, known = only(condition["match"])
        if name == "value":
            assert isinstance(known, str | int)
            return among(known, held)
        assert isinstance(known, list) and len({type(value) for value in known}) <= 1
        assert not among(True, known) and not among(False, known)
        if name == "any":
            return any(among(item, known) for item in held)
        assert name == "except"
        return any(not among(item, known) for item in held if item is not None)
    # An empty list of conditions holds for every point, "should" as well.
    assert condition.keys() <= {"must", "should", "must_not"} and all(condition.values())
    return (
        all(in_qdrant(part, payload) for part in condition.get("must", []))
        and (
            "should" not in condition
            or any(in_qdrant(part, payload) for part in condition["should"])
        )
        and not any(in_qdrant(part, payload) for part in condition.get("must_not", []))
    )


def in_chroma(where: Any, metadata: Document, depth: int = 0) -> bool:
    if where is None:
        return True
    key, test = only(where)
    if key in {"$and", "$or"}:
        assert len(test) >= 2
        # SQLite nests the parts of a chain in each other, and stops at 1,000.
        depth += len(test)
        assert depth < 900
        parts = [in_chroma(part, metadata, depth) for part in test]
        return all(parts) if key == "$and" else any(parts)
    assert not key.startswith("$")
    name, known = only(test)
    value = metadata.get(key, MISSING)
    if name in {"$in", "$nin"}:
        assert known and len({type(one) for one in known}) == 1
        return among(value, known) is (name == "$in")
    assert isinstance(known, str | int)
    if name in {"$eq", "$ne"}:
        return same(value, known) is (name == "$eq")
    if name in {"$contains", "$not_contains"}:
        return (isinstance(value, list) and among(known, value)) is (name == "$contains")
    assert number(known)
    return number(value) and bool(ORDER[name[1:]](value, known))


def _in_mongodb(query: Any, document: Document, test: Holds) -> bool:
    found = []
    for key, value in query.items():
        if key in {"$and", "$or", "$nor"}:
            assert value
            parts = [_in_mongodb(part, document, test) for part in value]
            found.append(all(parts) if key == "$and" else any(parts) is (key == "$or"))
        else:
            assert not key.startswith("$") and value
            found.append(test(value, at(document, key)))
    return all(found)


def _mongodb_test(test: Any, value: Any) -> bool:
    def holds(name: str, known: Any) -> bool:
        if name == "$not":
            return not _mongodb_test(known, value)
        if name == "$type":
            assert known == "array"
            return isinstance(value, list)
        if name == "$elemMatch":
            name, listed = only(known)
            assert name == "$nin"
            return isinstance(value, list) and any(not among(item, listed) for item in value)
        if name == "$eq" and known is None:
            return value is MISSING or among(None, items(value))
        if name == "$eq":
            return among(known, items(value))
        if name == "$in":
            return any(among(item, known) for item in items(value))
        return any(ORDER[name[1:]](item, known) for item in items(value) if number(item))

    return all(holds(*part) for part in test.items())


def in_mongodb(query: Any, document: Document) -> bool:
    return _in_mongodb(query, document, _mongodb_test)


def _vector_search_test(test: Any, value: Any) -> bool:
    name, known = only(test)
    if name == "$exists":
        assert known is False
        return value is MISSING
    if name == "$in":
        assert known and None not in known
        return any(among(item, known) for item in items(value))
    if name == "$eq":
        assert not isinstance(known, str) or len(known.encode("utf-16-le")) <= 2 * 8_191
        return among(known, items(value))
    return any(ORDER[name[1:]](item, known) for item in items(value) if number(item))


def in_vector_search(query: Any, document: Document) -> bool:
    return _in_mongodb(query, document, _vector_search_test)


def in_elasticsearch(query: Any, document: Document) -> bool:
    kind, test = only(query)
    if kind in {"match_all", "match_none"}:
        assert test == {}
        return bool(kind == "match_all")
    if kind == "bool":
        assert test.keys() <= {"filter", "should", "must_not", "minimum_should_match"}
        # Without a condition in it, "should" holds for every document.
        assert all(test.values()) and test.get("minimum_should_match") == (
            1 if "should" in test else None
        )
        return (
            all(in_elasticsearch(part, document) for part in test.get("filter", []))
            and (
                "should" not in test
                or any(in_elasticsearch(part, document) for part in test["should"])
            )
            and not any(in_elasticsearch(part, document) for part in test.get("must_not", []))
        )
    if kind == "exists":
        assert test.keys() == {"field"}
        return any(item is not None for item in items(at(document, test["field"])))
    path, known = only(test)
    held = items(at(document, path))
    if kind == "terms":
        assert known
        return any(among(item, known) for item in held)
    name, value = only(known)
    if kind == "term":
        assert name == "value"
        return among(value, held)
    assert kind == "range"
    return any(ORDER[name](item, value) for item in held if number(item))


class Model:
    """A store that is only a list of documents and one of the functions above."""

    def __init__(self, translate: Callable[[ResourceFilter], Any], holds: Holds) -> None:
        self.translate = translate
        self.holds = holds
        self.documents: list[Document] = []

    def fill(self, schema: ResourceSchema, documents: list[Document]) -> None:
        self.documents = documents

    def find(self, rows: ResourceFilter) -> set[int]:
        found = self.translate(rows)
        # Plain data, the form that every client and the API itself take.
        if self.holds not in {in_mongodb, in_vector_search}:
            assert json.loads(json.dumps(found)) == found
        return {
            number for number, document in enumerate(self.documents) if self.holds(found, document)
        }


class _Server:
    """A store with an HTTP interface, reached without a client library."""

    def __init__(self, address: str) -> None:
        self.address = address
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def call(self, method: str, path: str, body: Any = None, *, missing: bool = False) -> Any:
        lines = isinstance(body, list)
        text = "".join(json.dumps(one) + "\n" for one in body) if lines else json.dumps(body)
        request = urllib.request.Request(
            self.address + path,
            method=method,
            data=None if body is None else text.encode(),
            headers={"Content-Type": "application/x-ndjson" if lines else "application/json"},
        )
        try:
            with self._open(request, timeout=60) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as error:
            if missing and error.code == 404:
                return None
            raise AssertionError(error.read().decode()[:500]) from None


class Qdrant(_Server):
    """``indexed`` gives each key a payload index of its type, as a large collection needs."""

    def __init__(self, address: str, *, indexed: bool) -> None:
        super().__init__(address)
        self.indexed = indexed

    def fill(self, schema: ResourceSchema, documents: list[Document]) -> None:
        path = f"/collections/{NAME}"
        self.call("DELETE", path, missing=True)
        self.call("PUT", path, {"vectors": {"size": 2, "distance": "Cosine"}})
        for field in schema.attributes.values() if self.indexed else ():
            of = {FieldType.STRING: "keyword", FieldType.BOOLEAN: "bool"}
            index = {"field_name": field.column, "field_schema": of.get(field.type, "integer")}
            self.call("PUT", f"{path}/index?wait=true", index)
        points = [
            {"id": number, "vector": [1.0, 0.5], "payload": document}
            for number, document in enumerate(documents)
        ]
        self.call("PUT", f"{path}/points?wait=true", {"points": points})

    def find(self, rows: ResourceFilter) -> set[int]:
        body = {"query": [1.0, 0.5], "filter": qdrant_filter(rows), "limit": 1000}
        found = self.call("POST", f"/collections/{NAME}/points/query", body)
        return {point["id"] for point in found["result"]["points"]}


class Elasticsearch(_Server):
    def fill(self, schema: ResourceSchema, documents: list[Document]) -> None:
        self.call("DELETE", f"/{NAME}", missing=True)
        of = {FieldType.STRING: "keyword", FieldType.BOOLEAN: "boolean"}
        properties: dict[str, Any] = {}
        for field in schema.attributes.values():
            *above, last = field.column.split(".")
            inner = properties
            for name in above:
                inner = inner.setdefault(name, {"properties": {}})["properties"]
            inner[last] = {"type": of.get(field.type, "long")}
        self.call("PUT", f"/{NAME}", {"mappings": {"properties": properties}})
        lines: list[Any] = []
        for number, document in enumerate(documents):
            lines += [{"index": {"_id": str(number)}}, document]
        assert self.call("POST", f"/{NAME}/_bulk?refresh=true", lines)["errors"] is False
        check_mappings(schema, self.call("GET", f"/{NAME}/_mapping"))

    def find(self, rows: ResourceFilter) -> set[int]:
        query = {"bool": {"filter": [elasticsearch_filter(rows)]}}
        found = self.call("POST", f"/{NAME}/_search", {"query": query, "size": 1000})
        return {int(hit["_id"]) for hit in found["hits"]["hits"]}


class MongoDB:
    def __init__(self, address: str) -> None:
        from pymongo import MongoClient

        self.client: Any = MongoClient(address, uuidRepresentation="standard")
        self.collection = self.client[NAME][NAME]

    def fill(self, schema: ResourceSchema, documents: list[Document]) -> None:
        self.collection.drop()
        self.collection.insert_many(
            [{"_id": number, **document} for number, document in enumerate(documents)]
        )

    def find(self, rows: ResourceFilter) -> set[int]:
        return {found["_id"] for found in self.collection.find(mongodb_filter(rows), {"_id": 1})}


class VectorSearch(MongoDB):
    def fill(self, schema: ResourceSchema, documents: list[Document]) -> None:
        from pymongo.operations import SearchIndexModel

        # An index that is not yet gone would answer for the new collection.
        self.collection = self.client[NAME][f"{NAME}_{time.time_ns()}"]
        vector = {"type": "vector", "path": "vector", "numDimensions": 2, "similarity": "cosine"}
        filters = [{"type": "filter", "path": field.column} for field in schema.attributes.values()]
        self.collection.insert_many(
            [
                {"_id": number, "vector": [1.0, 0.5], **document}
                for number, document in enumerate(documents)
            ]
        )
        self.collection.create_search_index(
            SearchIndexModel({"fields": [vector, *filters]}, name="v", type="vectorSearch")
        )
        for _ in range(120):
            [index] = self.collection.list_search_indexes("v")
            if index.get("queryable") and len(self._search({})) == len(documents):
                return
            time.sleep(0.5)
        raise AssertionError("The vector index is not ready after a minute.")

    def _search(self, query: Any) -> set[int]:
        search = {
            "index": "v",
            "path": "vector",
            "queryVector": [1.0, 0.5],
            "exact": True,
            "limit": 1000,
            "filter": query,
        }
        stages = [{"$vectorSearch": search}, {"$project": {"_id": 1}}]
        return {found["_id"] for found in self.collection.aggregate(stages)}

    def find(self, rows: ResourceFilter) -> set[int]:
        return self._search(mongodb_vector_filter(rows))


class Chroma:
    def __init__(self, address: str) -> None:
        import chromadb
        from chromadb.config import Settings

        assert address == "", "Chroma runs in the process and has no address."
        self.client: Any = chromadb.EphemeralClient(Settings(anonymized_telemetry=False))

    def fill(self, schema: ResourceSchema, documents: list[Document]) -> None:
        # A new one each time: the collections of a process share one database.
        self.collection: Any = self.client.create_collection(f"{NAME}_{time.time_ns()}")
        self.collection.add(
            ids=[str(number) for number in range(len(documents))],
            embeddings=[[1.0, 0.5]] * len(documents),
            metadatas=[{"any": 1, **document} for document in documents],
        )

    def find(self, rows: ResourceFilter) -> set[int]:
        where = chroma_where(rows)
        found = self.collection.query(
            query_embeddings=[[1.0, 0.5]], n_results=1000, where=where, include=[]
        )
        # get() looks the documents up another way.
        assert set(self.collection.get(where=where, include=[])["ids"]) == set(found["ids"][0])
        return {int(name) for name in found["ids"][0]}

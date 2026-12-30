"""Resource filters for document stores and vector databases: each store finds
exactly the documents the engine allows, one at a time."""

from __future__ import annotations

import json
import os
import random
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("hypothesis")

import document_stores as stores  # noqa: E402
from document_stores import MISSING, Document, Model, at  # noqa: E402
from hypothesis import HealthCheck, given, settings  # noqa: E402
from random_policies import (  # noqa: E402
    INTEGERS,
    LISTS,
    LONGER,
    STRINGS,
    UUIDS,
    cases,
)

from access_gate import (  # noqa: E402
    AllOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthenticatedPolicy,
    AuthorizationEngine,
    FieldType,
    FilterNotSupported,
    MissEffect,
    OwnerPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceSchema,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.adapters.chroma import chroma_where  # noqa: E402
from access_gate.adapters.elasticsearch import (  # noqa: E402
    check_mappings,
    elasticsearch_filter,
)
from access_gate.adapters.mongodb import mongodb_filter, mongodb_vector_filter  # noqa: E402
from access_gate.adapters.qdrant import qdrant_filter  # noqa: E402
from access_gate.filtering import (  # noqa: E402
    ALWAYS,
    MAX_IN_VALUES,
    NEVER,
    AllTests,
    AnyTest,
    FieldTest,
    Predicate,
    ResourceFilter,
)

ADDRESSES = json.loads(os.environ.get("ACCESS_GATE_TEST_STORES", "{}"))
TYPES = {
    "s1": FieldType.STRING,
    "s2": FieldType.STRING,
    "i1": FieldType.INTEGER,
    "i2": FieldType.INTEGER,
    "b1": FieldType.BOOLEAN,
    "owner": FieldType.INTEGER_TEXT,
    "uid": FieldType.STRING,
    "tenant": FieldType.STRING,
    "team": FieldType.STRING,
    "readers": FieldType.INTEGER_TEXT,
    "labels": FieldType.STRING,
    "numbers": FieldType.INTEGER,
    "flags": FieldType.BOOLEAN,
    "uids": FieldType.STRING,
}
# What most languages take for the same as something shorter, or for its end.
AWKWARD = [
    "a\x00b",
    "a\x00",
    "😀",
    "é",
    "e\u0301",
    "ß",
    "SS",
    "İ",
    "\n",
    "a\n",
    "$eq",
    "*",
    "x" * 300,
]
VALUES: dict[FieldType, list[Any]] = {
    FieldType.STRING: STRINGS * 3 + LONGER + AWKWARD,
    FieldType.INTEGER: [*INTEGERS * 3, 2**53 - 1, 2**53, 2**53 + 1, 2**63 - 1, -(2**63)],
    FieldType.INTEGER_TEXT: [*INTEGERS * 3, 2**63 - 1],
    FieldType.BOOLEAN: [True, False],
}


@dataclass(frozen=True)
class Kind:
    """One of the stores, and what its filters can say."""

    translate: Callable[[ResourceFilter], Any]
    holds: Callable[[Any, Document], bool]
    paths: bool = True
    uuids: bool = False
    # Whether an empty list is something else than none at all.
    empty_lists: bool = False
    # Whether a test can ask what else a list holds, or that a key is missing.
    what_else: bool = True
    missing: bool = True


KINDS = {
    "qdrant": Kind(qdrant_filter, stores.in_qdrant),
    "chroma": Kind(chroma_where, stores.in_chroma, paths=False, what_else=False, missing=False),
    "mongodb": Kind(mongodb_filter, stores.in_mongodb, uuids=True, empty_lists=True),
    "vector_search": Kind(
        mongodb_vector_filter,
        stores.in_vector_search,
        uuids=True,
        empty_lists=True,
        what_else=False,
    ),
    "elasticsearch": Kind(elasticsearch_filter, stores.in_elasticsearch, what_else=False),
}
KINDS["opensearch"] = KINDS["elasticsearch"]
KINDS["qdrant_indexed"] = KINDS["qdrant"]
SERVERS: dict[str, Callable[[str], Any]] = {
    "qdrant": lambda address: stores.Qdrant(address, indexed=False),
    "qdrant_indexed": lambda address: stores.Qdrant(address, indexed=True),
    "chroma": stores.Chroma,
    "mongodb": stores.MongoDB,
    "vector_search": stores.VectorSearch,
    "elasticsearch": stores.Elasticsearch,
    "opensearch": stores.Elasticsearch,
}
if "qdrant" in ADDRESSES:
    ADDRESSES["qdrant_indexed"] = ADDRESSES["qdrant"]
assert ADDRESSES.keys() <= SERVERS.keys()


def schema_of(kind: Kind, *, gaps: bool) -> ResourceSchema:
    """Every attribute of the random policies. With ``gaps`` a document may lack them."""

    def field(name: str, declared: FieldType) -> ResourceField:
        listed = name in LISTS
        if kind.uuids and name in {"uid", "uids"}:
            declared = FieldType.UUID_TEXT
        path = f"meta.{name}" if kind.paths and name in {"s1", "i1", "labels"} else name
        return ResourceField(
            path, declared, nullable=gaps and (not listed or kind.empty_lists), many=listed
        )

    return ResourceSchema(
        "document",
        {name: field(name, declared) for name, declared in TYPES.items()},
        absent=["gone"],
    )


def documents_of(kind: Kind, schema: ResourceSchema) -> list[Document]:
    chance = random.Random(11)

    def value(name: str, field: ResourceField) -> Any:
        if name in {"uid", "uids"}:
            return chance.choice(UUIDS if kind.uuids else [str(one) for one in UUIDS])
        return chance.choice(VALUES[field.type])

    documents: list[Document] = []
    for _ in range(120):
        document: Document = {}
        for name, field in schema.attributes.items():
            stored: Any = MISSING
            # Where a missing list is an empty one, a document can do without.
            if field.many and (chance.random() < 0.8 or (kind.empty_lists and not field.nullable)):
                stored = [value(name, field) for _ in range(chance.choice([0, 1, 1, 2, 3]))]
            elif not field.many and not (field.nullable and chance.random() < 0.3):
                stored = value(name, field)
            elif kind.missing and field.nullable and chance.random() < 0.5:
                stored = None
            # Chroma stores neither a null nor an empty list.
            if stored is MISSING or (stored == [] and not kind.missing):
                continue
            *above, last = field.column.split(".")
            inner = document
            for part in above:
                inner = inner.setdefault(part, {})
            inner[last] = stored
        documents.append(document)
    return documents


def resource_of(schema: ResourceSchema, document: Document) -> Resource:
    """A list that a document does not have is an empty one, unless it can be null."""

    stored = {}
    for name, field in schema.attributes.items():
        value = at(document, field.column)
        empty = [] if field.many and not field.nullable else None
        stored[name] = empty if value is MISSING or value is None else value
    return schema.resource(stored)


@dataclass
class Store:
    name: str
    kind: Kind
    schema: ResourceSchema
    resources: list[Resource]
    find: Callable[[ResourceFilter], set[int]]


@pytest.fixture(
    scope="module",
    params=[
        (name, real, gaps)
        for name in KINDS
        for real in (False, True)
        for gaps in (False, True)
        if (name in ADDRESSES if real else name not in {"opensearch", "qdrant_indexed"})
    ],
    ids=lambda case: f"{case[0]}-{'real' if case[1] else 'model'}-{'gaps' if case[2] else 'full'}",
)
def store(request: pytest.FixtureRequest) -> Iterator[Store]:
    name, real, gaps = request.param
    kind = KINDS[name]
    schema = schema_of(kind, gaps=gaps)
    documents = documents_of(kind, schema)
    engine = SERVERS[name](ADDRESSES[name]) if real else Model(kind.translate, kind.holds)
    engine.fill(schema, documents)
    resources = [resource_of(schema, document) for document in documents]
    yield Store(name, kind, schema, resources, engine.find)


def refuses(kind: Kind, test: FieldTest) -> bool:
    """Whether a store cannot make this test, as the documentation has it."""

    field, negated = test.field, test.operator in {"ne", "not_in", "disjoint", "within"}
    if field.many:
        return (
            field.type is FieldType.BOOLEAN
            or (test.operator in {"within", "beyond"} and not kind.what_else)
            or (
                field.nullable
                and not kind.empty_lists
                and (test.operator in {"any", "none"} or test.matches_null is not negated)
            )
        )
    if kind.missing:
        return False
    # A number and a boolean are at least something, which a test can ask for.
    text = field.type is FieldType.STRING
    if test.operator in {"any", "none"}:
        return test.operator == "none" or text
    if negated:
        return text and field.nullable and not test.matches_null
    return test.matches_null


# As many as a filter asks for at once, such as the groups that someone is in.
MANY = (*(f"group-{number}" for number in range(MAX_IN_VALUES - 1)), "a")
TESTS: list[tuple[str, str, Any]] = [
    *(
        ("s1", operator, value)
        for operator in ("eq", "ne")
        for value in ("a", "", "a\x00", "e\u0301")
    ),
    *(("s1", operator, ("a", "b", "x" * 300)) for operator in ("in", "not_in")),
    *(("s1", operator, MANY) for operator in ("in", "not_in")),
    *(
        ("i1", operator, value)
        for operator in ("eq", "ne")
        for value in (1, 0, 2**53 + 1, -(2**63))
    ),
    *(("i1", operator, (1, 2, 2**63 - 1)) for operator in ("in", "not_in")),
    *(
        ("i1", operator, value)
        for operator in ("gt", "gte", "lt", "lte")
        for value in (1, 0, -1, 2**53 - 1, 1 - 2**53)
    ),
    *(("b1", operator, value) for operator in ("eq", "ne") for value in (True, False)),
    *(("b1", operator, (False, True)) for operator in ("in", "not_in")),
    *(("owner", operator, 1) for operator in ("eq", "ne")),
    *((name, operator, None) for name in ("s1", "i1", "b1") for operator in ("any", "none")),
    *(
        ("labels", operator, value)
        for operator in ("overlaps", "disjoint", "within", "beyond")
        for value in (("a",), ("a", "b", ""), ("á", "nobody"))
    ),
    *(("labels", operator, MANY) for operator in ("overlaps", "disjoint", "within", "beyond")),
    *((name, operator, ()) for name in ("labels", "numbers") for operator in ("within", "beyond")),
    *(
        ("numbers", operator, value)
        for operator in ("overlaps", "disjoint", "within", "beyond")
        for value in ((1,), (-1, 0, 1, 2, 3))
    ),
    *(("readers", operator, (1, 2)) for operator in ("overlaps", "disjoint", "within", "beyond")),
    *(("flags", operator, (True,)) for operator in ("overlaps", "disjoint", "within", "beyond")),
    *(("labels", operator, None) for operator in ("any", "none")),
]


@pytest.mark.parametrize(
    ("name", "operator", "value"),
    TESTS,
    ids=lambda value: f"{value!r:.24}" if not isinstance(value, str) else ascii(value)[1:20],
)
def test_each_operator_finds_the_same_documents(
    store: Store, name: str, operator: str, value: Any
) -> None:
    field = store.schema.attributes[name]
    for matches_null in (False, True) if field.nullable else (False,):
        if operator in {"any", "none"} and matches_null is (operator == "any"):
            continue
        if operator in {"any", "none"} and not field.nullable:
            continue
        test = FieldTest(name, field, operator, value, matches_null)
        rows = ResourceFilter(store.schema, "read", test)
        expected = {n for n, resource in enumerate(store.resources) if rows.matches(resource)}
        try:
            found = store.find(rows)
        except FilterNotSupported as refusal:
            assert refuses(store.kind, test), refusal
            assert str(refusal).startswith(f"resource.attributes.{name}: ")
        else:
            assert not refuses(store.kind, test)
            assert found == expected


def test_combinations_and_constants(store: Store) -> None:
    fields = store.schema.attributes
    tenant = FieldTest("tenant", fields["tenant"], "in", ("a", "b"), False)
    owner = FieldTest("owner", fields["owner"], "eq", 1, False)
    reader = FieldTest("readers", fields["readers"], "overlaps", (1, 2), False)

    def found(predicate: Predicate) -> set[int]:
        rows = ResourceFilter(store.schema, "read", predicate)
        numbers = store.find(rows)
        assert numbers == {n for n, one in enumerate(store.resources) if rows.matches(one)}
        return numbers

    everything = set(range(len(store.resources)))
    assert found(ALWAYS) == everything
    assert found(NEVER) == set()
    if not (store.kind.empty_lists and fields["readers"].nullable):
        assert 0 < len(found(AllTests((tenant, AnyTest((owner, reader)))))) < len(everything)
    assert found(AnyTest((AllTests((tenant, owner)), reader))) >= found(reader)
    # What a filter from an engine never has: a constant inside, and a part without parts.
    assert found(AllTests((tenant, ALWAYS))) == found(tenant)
    assert found(AnyTest((tenant, NEVER))) == found(tenant)
    assert found(AllTests((tenant, NEVER))) == found(AnyTest(())) == set()
    assert found(AnyTest((tenant, ALWAYS))) == found(AllTests(())) == everything


@settings(max_examples=250, deadline=None, suppress_health_check=list(HealthCheck))
@given(case=cases())
def test_the_store_and_the_engine_agree_on_every_document(
    store: Store, case: tuple[Any, ...]
) -> None:
    policies, subject, context, action_attributes, action = case
    engine = AuthorizationEngine(policies)
    options = {"context": context, "action_attributes": action_attributes}
    try:
        rows = engine.resource_filter(subject, action, store.schema, **options)
        found = store.find(rows)
    except FilterNotSupported as error:
        assert "defect" not in str(error)
        return
    allowed = {
        number
        for number, resource in enumerate(store.resources)
        if engine.authorize(subject, action, resource, **options).allowed
    }
    assert found == allowed, rows.describe()


# -- documents that do not have what the schema says ------------------------

STATUS = ResourceField("status", FieldType.STRING, nullable=False)
LEVEL = ResourceField("level", FieldType.INTEGER, nullable=False)
LABELS = ResourceField("labels", FieldType.STRING, nullable=False, many=True)
EVERY_FIELD = ResourceSchema("document", {"status": STATUS, "level": LEVEL, "labels": LABELS})
# The first three have mistakes of the kind that an import makes.
WITH_MISTAKES: list[Document] = [
    {},
    {"status": None, "level": None, "labels": None},
    {"status": "published", "level": 2, "labels": "secret"},
    {"status": "published", "level": 2, "labels": ["a"]},
    {"status": "draft", "level": 1, "labels": ["a", "secret"]},
    {"status": "published", "level": 2, "labels": []},
]


@pytest.fixture(
    scope="module",
    params=[
        (name, real)
        for name in KINDS
        for real in (False, True)
        if (name in ADDRESSES if real else name not in {"opensearch", "qdrant_indexed"})
    ],
    ids=lambda case: f"{case[0]}-{'real' if case[1] else 'model'}",
)
def mistaken(request: pytest.FixtureRequest) -> tuple[str, Callable[..., set[int]]]:
    name, real = request.param
    kind = KINDS[name]
    documents = WITH_MISTAKES
    if not kind.missing:
        documents = [
            {key: value for key, value in document.items() if value not in (None, [])}
            for document in documents
        ]
    engine = SERVERS[name](ADDRESSES[name]) if real else Model(kind.translate, kind.holds)
    engine.fill(EVERY_FIELD, documents)

    def find(name: str, operator: str, value: object) -> set[int]:
        test = FieldTest(name, EVERY_FIELD.attributes[name], operator, value, False)
        return set(engine.find(ResourceFilter(EVERY_FIELD, "read", test)))

    return name, find


def test_a_document_without_a_value_is_not_found_for_lacking_another(
    mistaken: tuple[str, Callable[..., set[int]]],
) -> None:
    name, find = mistaken
    assert find("level", "ne", 1) == find("level", "not_in", (1, 3)) == {2, 3, 5}
    # Chroma cannot tell that there is no text at all.
    without = {0, 1} if name == "chroma" else set()
    assert find("status", "ne", "draft") == {2, 3, 5} | without
    assert find("status", "not_in", ("draft", "x")) == {2, 3, 5} | without


def test_a_single_value_in_place_of_a_list_hides_the_document(
    mistaken: tuple[str, Callable[..., set[int]]],
) -> None:
    name, find = mistaken
    # MongoDB alone tells a document without a list from one with an empty list.
    without = set() if name in {"mongodb", "vector_search"} else {0, 1}
    assert find("labels", "disjoint", ("secret",)) == {3, 5} | without
    assert find("labels", "disjoint", ("secret", "b")) == {3, 5} | without
    if KINDS[name].what_else:
        assert find("labels", "within", ("a",)) == {3, 5} | without
        assert find("labels", "within", ()) == {5} | without


@pytest.mark.parametrize(
    ("name", "real"),
    [
        (name, real)
        for name in KINDS
        for real in (False, True)
        if (name in ADDRESSES if real else name not in {"opensearch", "qdrant_indexed"})
    ],
)
def test_a_list_that_can_be_missing(name: str, real: bool) -> None:
    """Where an empty list and none are the same, only what is so of both is asked."""

    kind = KINDS[name]
    schema = ResourceSchema("document", {"labels": replace(LABELS, nullable=True)})
    documents: list[Document] = [{}, *({"labels": list(some)} for some in ("a", "bc", "ac", "c"))]
    if kind.missing:
        documents += [{"labels": []}, {"labels": None}]
    resources = [resource_of(schema, document) for document in documents]
    engine = SERVERS[name](ADDRESSES[name]) if real else Model(kind.translate, kind.holds)
    engine.fill(schema, documents)

    asked = set()
    for operator in ("overlaps", "disjoint", "within", "beyond", "any", "none"):
        for matches_null in (False, True):
            if operator in {"any", "none"} and matches_null is (operator == "any"):
                continue
            value = None if operator in {"any", "none"} else ("a", "b")
            test = FieldTest("labels", schema.attributes["labels"], operator, value, matches_null)
            rows = ResourceFilter(schema, "read", test)
            try:
                found = engine.find(rows)
            except FilterNotSupported:
                continue
            expected = {number for number, one in enumerate(resources) if rows.matches(one)}
            assert found == expected, (operator, matches_null)
            asked.add((operator, matches_null))
    of_both = {("overlaps", False), ("beyond", False), ("disjoint", True), ("within", True)}
    of_one = {("overlaps", True), ("beyond", True), ("disjoint", False), ("within", False)}
    assert asked == {
        (operator, matches_null)
        for operator, matches_null in of_both | of_one | {("any", False), ("none", True)}
        if kind.what_else or operator not in {"within", "beyond"}
        if kind.empty_lists or (operator, matches_null) in of_both
    }


# -- the filters themselves ---------------------------------------------------

CHUNKS = ResourceSchema(
    "document",
    {
        "tenant_id": ResourceField("tenant_id", FieldType.STRING, nullable=False),
        "owner_id": ResourceField("owner_id", FieldType.STRING, nullable=False),
        "status": STATUS,
        "readers": ResourceField("readers", FieldType.STRING, nullable=False, many=True),
        "expires": ResourceField("expires", FieldType.INTEGER),
    },
)
ME = AttributeRef(AttributeSource.SUBJECT, "id")
CHUNK_POLICIES = [
    TenantBoundaryPolicy(),
    OwnerPolicy(on_miss=MissEffect.ABSTAIN),
    AttributePolicy(
        AllOf(
            ResourceAttribute("readers").contains(ME),
            ResourceAttribute("status").not_equals("draft"),
        ),
        on_no_match=MissEffect.ABSTAIN,
        name="shared",
    ),
]
ALICE = Subject("alice", attributes={"tenant_id": "acme"})


def rows_for(subject: Subject, *more: Any, **options: Any) -> ResourceFilter:
    engine = AuthorizationEngine([*CHUNK_POLICIES, *more])
    return engine.resource_filter(subject, "document:read", CHUNKS, **options)


def test_what_each_store_is_asked() -> None:
    rows = rows_for(ALICE)
    assert qdrant_filter(rows) == {
        "must": [
            {"key": "tenant_id", "match": {"value": "acme"}},
            {
                "should": [
                    {"key": "owner_id", "match": {"value": "alice"}},
                    {
                        "must": [
                            {"key": "readers", "match": {"value": "alice"}},
                            {
                                "must_not": [
                                    {"key": "status", "match": {"value": "draft"}},
                                    {"is_empty": {"key": "status"}},
                                ]
                            },
                        ]
                    },
                ]
            },
        ]
    }
    assert chroma_where(rows) == {
        "$and": [
            {"tenant_id": {"$eq": "acme"}},
            {
                "$or": [
                    {"owner_id": {"$eq": "alice"}},
                    {
                        "$and": [
                            {"readers": {"$contains": "alice"}},
                            {"status": {"$ne": "draft"}},
                        ]
                    },
                ]
            },
        ]
    }
    assert mongodb_filter(rows) == {
        "$and": [
            {"tenant_id": {"$eq": "acme"}},
            {
                "$or": [
                    {"owner_id": {"$eq": "alice"}},
                    {
                        "$and": [
                            {"readers": {"$in": ["alice"]}},
                            {"$nor": [{"status": {"$eq": "draft"}}, {"status": {"$eq": None}}]},
                        ]
                    },
                ]
            },
        ]
    }
    assert elasticsearch_filter(rows) == {
        "bool": {
            "filter": [
                {"term": {"tenant_id": {"value": "acme"}}},
                {
                    "bool": {
                        "should": [
                            {"term": {"owner_id": {"value": "alice"}}},
                            {
                                "bool": {
                                    "filter": [
                                        {"terms": {"readers": ["alice"]}},
                                        {
                                            "bool": {
                                                "filter": [{"exists": {"field": "status"}}],
                                                "must_not": [
                                                    {"term": {"status": {"value": "draft"}}}
                                                ],
                                            }
                                        },
                                    ]
                                }
                            },
                        ],
                        "minimum_should_match": 1,
                    }
                },
            ]
        }
    }


@pytest.mark.parametrize(
    "translate",
    [qdrant_filter, chroma_where, mongodb_filter, mongodb_vector_filter, elasticsearch_filter],
)
def test_a_filter_is_never_empty_by_accident(translate: Callable[..., Any]) -> None:
    nothing = translate(rows_for(Subject("alice")))
    assert nothing  # an empty filter is one that finds everything
    everything = AuthorizationEngine([AuthenticatedPolicy()]).resource_filter(
        ALICE, "document:read", CHUNKS
    )
    assert everything.is_always and translate(everything) != nothing
    # A single test is a whole filter as well.
    owner = AuthorizationEngine([OwnerPolicy()]).resource_filter(ALICE, "read", CHUNKS)
    assert translate(owner) not in ({}, None)
    with pytest.raises(TypeError, match="rows must be a ResourceFilter"):
        translate(owner.predicate)


@pytest.mark.parametrize("operator", ["overlaps", "disjoint"])
@pytest.mark.parametrize("count", [1, 2, 50, 51, 100, 101, MAX_IN_VALUES])
def test_chroma_is_asked_about_every_value_of_a_long_list(operator: str, count: int) -> None:
    """A long chain becomes a chain of chains, and no condition may get lost in it."""

    groups = [f"group-{number}" for number in range(count)]
    test = FieldTest("labels", LABELS, operator, tuple(groups), False)
    asked = []

    def follow(where: Any) -> None:
        ((key, value),) = where.items()
        if key == {"overlaps": "$or", "disjoint": "$and"}[operator]:
            assert 2 <= len(value) <= 50
            for part in value:
                follow(part)
        else:
            assert key == "labels"
            asked.extend(value.items())

    follow(chroma_where(ResourceFilter(EVERY_FIELD, "read", test)))
    if operator == "overlaps":
        assert asked == [("$contains", group) for group in groups]
    else:
        assert asked == [("$nin", groups), *(("$not_contains", group) for group in groups)]


def test_nothing_is_nothing_for_every_document_in_chroma() -> None:
    """Chroma has no name for it, so the filter asks two opposite things of one key."""

    nothing = chroma_where(ResourceFilter(EVERY_FIELD, "read", NEVER))
    everything = chroma_where(ResourceFilter(EVERY_FIELD, "read", AllTests((ALWAYS, ALWAYS))))
    assert everything is not None
    documents: list[Document] = [{}, *({"access_gate": value} for value in (0, 1, -1, "0", True))]
    for document in documents:
        assert not stores.in_chroma(nothing, document), document
        assert stores.in_chroma(everything, document), document


def test_values_are_never_operators() -> None:
    """What a request holds is compared as text, whatever it looks like."""

    subject = Subject("$ne", attributes={"tenant_id": '{"$gt": ""}'})
    assert chroma_where(rows_for(subject))["$and"][0] == {"tenant_id": {"$eq": '{"$gt": ""}'}}
    assert mongodb_filter(rows_for(subject))["$and"][0] == {"tenant_id": {"$eq": '{"$gt": ""}'}}
    # A mapping is no tenant and no value of a text field.
    subject = Subject("alice", attributes={"tenant_id": {"$gt": ""}})
    assert mongodb_filter(rows_for(subject)) == {"$nor": [{}]}


@pytest.mark.parametrize(
    ("translate", "field", "operator", "value", "matches_null", "why"),
    [
        (qdrant_filter, LEVEL, "gt", 2**53, False, "Qdrant compares no number beyond"),
        (qdrant_filter, LEVEL, "lte", -(2**53), False, "Qdrant compares no number beyond"),
        (
            mongodb_vector_filter,
            STATUS,
            "ne",
            "x" * 8_192,
            False,
            "knows no text of more than 8191 characters",
        ),
        (
            mongodb_vector_filter,
            LABELS,
            "disjoint",
            ("a", "\U0001f600" * 4_096),
            False,
            "knows no text of more than 8191 characters",
        ),
        (elasticsearch_filter, LABELS, "within", ("a",), False, "cannot ask what else"),
        (mongodb_vector_filter, LABELS, "beyond", ("a",), False, "cannot ask what else"),
        (chroma_where, LABELS, "within", ("a",), False, "cannot ask what else"),
        (chroma_where, STATUS, "like", "a", False, "Chroma has no operator 'like'"),
        *(
            (
                translate,
                ResourceField("token", FieldType.UUID_TEXT),
                "eq",
                UUIDS[0],
                False,
                "stores no uuid_text. Declare the field as what the documents have",
            )
            for translate in (qdrant_filter, chroma_where, elasticsearch_filter)
        ),
        *(
            (
                translate,
                ResourceField("labels", FieldType.STRING, many=True),
                "overlaps",
                ("a",),
                True,
                "an empty list and none at all are the same",
            )
            for translate in (qdrant_filter, chroma_where, elasticsearch_filter)
        ),
    ],
)
def test_what_a_store_cannot_ask_is_refused(
    translate: Callable[..., Any],
    field: ResourceField,
    operator: str,
    value: Any,
    matches_null: bool,
    why: str,
) -> None:
    schema = ResourceSchema("document", {"it": field})
    test = FieldTest("it", field, operator, value, matches_null)
    with pytest.raises(FilterNotSupported) as refusal:
        translate(ResourceFilter(schema, "read", test))
    assert str(refusal.value).startswith("resource.attributes.it: ") and why in str(refusal.value)


def test_the_client_of_qdrant_makes_the_same_filter_of_it() -> None:
    models = pytest.importorskip("qdrant_client.models")

    def lists(part: Any) -> Any:
        """A condition that stands alone is also one in a list to the client."""

        if isinstance(part, dict):
            return {key: lists(value) for key, value in part.items()}
        return [lists(one) for one in part] if isinstance(part, list) else part

    schema = schema_of(KINDS["qdrant"], gaps=True)
    asked = 0
    for name, operator, value in TESTS:
        for matches_null in (False, True):
            test = FieldTest(name, schema.attributes[name], operator, value, matches_null)
            other = FieldTest("tenant", schema.attributes["tenant"], "eq", "a", False)
            for predicate in (test, AnyTest((other, AllTests((test, other))))):
                try:
                    found = qdrant_filter(ResourceFilter(schema, "read", predicate))
                except FilterNotSupported:
                    continue
                made = models.Filter.model_validate(found)
                assert made.model_dump(by_alias=True, exclude_none=True) == lists(found)
                asked += 1
    assert asked > 200
    for constant in (ALWAYS, NEVER):
        found = qdrant_filter(ResourceFilter(schema, "read", constant))
        made = models.Filter.model_validate(found)
        assert made.model_dump(by_alias=True, exclude_none=True) == found


def test_the_longest_text_of_the_vector_index_is_compared() -> None:
    for text in ("x" * 8_191, "\U0001f600" * 4_095):
        test = FieldTest("status", STATUS, "eq", text, False)
        found = mongodb_vector_filter(ResourceFilter(EVERY_FIELD, "read", test))
        assert found == {"status": {"$eq": text}}


def test_the_identifier_is_a_field_of_the_document() -> None:
    schema = replace(CHUNKS, identifier=ResourceField("document_id", FieldType.STRING))
    engine = AuthorizationEngine(
        [AttributePolicy(AttributeRef(AttributeSource.RESOURCE, "id").equals("7"))]
    )
    rows = engine.resource_filter(ALICE, "read", schema)
    assert chroma_where(rows) == {"document_id": {"$eq": "7"}}
    unordered = FieldTest(None, schema.identifier, "like", "7", False)
    with pytest.raises(FilterNotSupported, match=r"^resource\.id: "):
        chroma_where(ResourceFilter(schema, "read", unordered))


# -- ObjectIds ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "real"),
    [
        (name, real)
        for name in ("mongodb", "vector_search")
        for real in (False, True)
        if not real or name in ADDRESSES
    ],
)
def test_keys_that_are_object_ids(name: str, real: bool) -> None:
    ObjectId = pytest.importorskip("bson").ObjectId
    alice, bob, red, blue = (ObjectId(bytes([number]) * 12) for number in (1, 2, 0xAB, 0xCD))
    schema = ResourceSchema(
        "document",
        {
            "owner_id": ResourceField("owner_id", FieldType.OBJECT_ID_TEXT),
            "groups": ResourceField("groups", FieldType.OBJECT_ID_TEXT, nullable=False, many=True),
        },
    )
    documents: list[Document] = [
        {"owner_id": owner, "groups": groups}
        for owner in (alice, bob, None)
        for groups in ([], [red], [blue], [red, blue])
    ]
    # The text of a key is not the key.
    strays: list[Document] = [{"owner_id": str(alice), "groups": [str(red)]}]
    kind = KINDS[name]
    store = SERVERS[name](ADDRESSES[name]) if real else Model(kind.translate, kind.holds)
    store.fill(schema, documents + strays)
    resources = [schema.resource(document) for document in documents]
    assert resources[1].attributes == {"owner_id": "01" * 12, "groups": ("ab" * 12,)}

    groups, mine = ResourceAttribute("groups"), SubjectAttribute("groups")
    engine = AuthorizationEngine(
        [
            OwnerPolicy(actions=["edit"]),
            AttributePolicy(groups.intersects(mine), actions=["read"], name="group"),
            AttributePolicy(
                AllOf(
                    groups.does_not_contain(str(red)),
                    ResourceAttribute("owner_id").not_equals(ME),
                ),
                actions=["audit"],
                name="others",
            ),
        ]
    )
    for subject in (
        Subject(str(alice), attributes={"groups": [str(red), "x"]}),
        Subject(str(bob), attributes={"groups": [str(blue), str(red).upper()]}),
        Subject("alice", attributes={"groups": []}),
    ):
        for action in ("edit", "read", "audit"):
            expected = {
                number
                for number, resource in enumerate(resources)
                if engine.authorize(subject, action, resource).allowed
            }
            rows = engine.resource_filter(subject, action, schema)
            assert store.find(rows) - {len(documents)} == expected, (subject, action)
            if action != "audit":
                assert len(documents) not in store.find(rows)


# -- the mappings of Elasticsearch and OpenSearch -----------------------------

KEYWORD = {"type": "keyword"}
FITTING: dict[str, Any] = {
    "tenant_id": KEYWORD,
    "owner_id": KEYWORD,
    "status": KEYWORD,
    "readers": KEYWORD,
    "expires": {"type": "long"},
    "text": {"type": "text"},
}


def mapped(**changes: Any) -> dict[str, Any]:
    properties = {name: field for name, field in {**FITTING, **changes}.items() if field}
    return {"chunks-1": {"mappings": {"properties": properties}}}


def faults(schema: ResourceSchema, indexes: Any) -> list[str]:
    try:
        check_mappings(schema, indexes)
    except ValueError as error:
        heading, *found = str(error).split("\n  ")
        assert heading == "A filter does not fit these mappings:" and found
        return found
    return []


def test_mappings_that_a_filter_compares_exactly() -> None:
    assert faults(CHUNKS, mapped()) == []
    assert faults(CHUNKS, mapped(expires={"type": "integer"})) == []
    assert faults(CHUNKS, mapped(status={"type": "constant_keyword", "value": "a"})) == []
    # A text too long for the index is no text; that is not a null where none can be.
    assert faults(CHUNKS, mapped(status={"type": "keyword", "ignore_above": 256})) == []
    # Either of the two answers a search.
    for one in ("index", "doc_values"):
        assert faults(CHUNKS, mapped(owner_id={"type": "keyword", one: False})) == []
    # Only what a filter can read has to fit.
    assert faults(CHUNKS, mapped(title={"type": "text", "normalizer": "lower"})) == []


@pytest.mark.parametrize(
    ("changes", "fault"),
    [
        ({"tenant_id": {"type": "text"}}, "tenant_id is mapped as text, not as keyword"),
        (
            {"tenant_id": {"type": "text", "fields": {"keyword": KEYWORD}}},
            "tenant_id is mapped as text, not as keyword",
        ),
        ({"tenant_id": None}, "tenant_id is not mapped"),
        ({"tenant_id": {"properties": {"id": KEYWORD}}}, "tenant_id is mapped as object, not as"),
        ({"expires": KEYWORD}, "expires is mapped as keyword, not as long"),
        ({"expires": {"type": "unsigned_long"}}, "expires is mapped as unsigned_long, not as long"),
        ({"expires": {"type": "double"}}, "expires is mapped as double, not as long"),
        (
            {"owner_id": {"type": "keyword", "normalizer": "lower"}},
            "owner_id has a normalizer, which makes different texts the same",
        ),
        (
            {"owner_id": {"type": "keyword", "null_value": "nobody"}},
            "owner_id has a null_value, which gives a document without a value one",
        ),
        (
            {"readers": {"type": "keyword", "ignore_above": 256}},
            "readers has ignore_above 256, so a longer text counts as missing",
        ),
        (
            {"owner_id": {"type": "keyword", "index": False, "doc_values": False}},
            "owner_id is not indexed",
        ),
        ({"owner_id": {"type": "alias", "path": "status"}}, "owner_id is mapped as alias"),
    ],
)
def test_mappings_that_find_other_documents(changes: dict[str, Any], fault: str) -> None:
    [found] = faults(CHUNKS, mapped(**changes))
    assert found.startswith(f"chunks-1: {fault}")


def test_paths_in_a_mapping() -> None:
    schema = ResourceSchema(
        "document",
        {
            "tenant_id": ResourceField("metadata.tenant_id", FieldType.STRING, nullable=False),
            "public": ResourceField("metadata.public", FieldType.BOOLEAN),
        },
        identifier=ResourceField("title.raw", FieldType.STRING, nullable=False),
    )
    inner = {"tenant_id": KEYWORD, "public": {"type": "boolean"}}
    title = {"type": "text", "fields": {"raw": KEYWORD}}

    def index(**properties: Any) -> dict[str, Any]:
        return {"mappings": {"properties": properties}}

    assert faults(schema, {"a": index(metadata={"properties": inner}, title=title)}) == []
    # With "subobjects": false a path is a name.
    flat = {f"metadata.{name}": field for name, field in inner.items()}
    assert faults(schema, {"a": index(**flat, title=title)}) == []
    nested = {"type": "nested", "properties": inner}
    runtime = index(metadata={"properties": inner}, title=title)
    runtime["mappings"]["runtime"] = {"metadata.public": {"type": "boolean"}}
    assert faults(
        schema, {"a": index(metadata=nested, title=title), "b": runtime, "c": {"mappings": {}}}
    ) == [
        "a: metadata.tenant_id is part of a nested field, which a filter does not look into",
        "a: metadata.public is part of a nested field, which a filter does not look into",
        "b: metadata.public is a runtime field, which hides the one of that name",
        "c: metadata.tenant_id is not mapped",
        "c: metadata.public is not mapped",
        "c: title.raw is not mapped",
    ]


def test_what_an_index_cannot_have() -> None:
    token = ResourceSchema("document", {"token": ResourceField("token", FieldType.UUID_TEXT)})
    [fault] = faults(token, mapped(token=KEYWORD))
    assert fault == "chunks-1: token is declared as uuid_text, and an index has text for it"
    for nothing in ({}, SimpleNamespace(body={})):
        with pytest.raises(ValueError, match="There is no index to check"):
            check_mappings(CHUNKS, nothing)
    # The client of Elasticsearch has the answer in an object of its own.
    assert faults(CHUNKS, SimpleNamespace(body=mapped())) == []
    assert faults(CHUNKS, SimpleNamespace(body=mapped(owner_id=None)))
    nullable = replace(CHUNKS, attributes={"status": ResourceField("status", FieldType.STRING)})
    [fault] = faults(nullable, mapped(status={"type": "keyword", "ignore_above": 256}))
    assert "declare the field nullable=False if every document has it" in fault

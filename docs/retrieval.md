# Search and retrieval for AI assistants

In AccessGate 1.3 or later.

An assistant that answers from your documents hands them to whoever asks. The
model cannot decide who may read what: a passage that reaches its context can
reach its answer. So the search must not find what this person may not read,
which is what OWASP asks for with a
[permission-aware vector store](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/).

The policies that decide about one document also make the condition for a
search, as they do for a [list](filtering.md). The store applies it while it
searches, so every passage it returns is one that this person may read:

| Store | The filter |
| --- | --- |
| [Qdrant](#qdrant) | `qdrant_filter(rows)` |
| [Chroma](#chroma) | `chroma_where(rows)` |
| [MongoDB](#mongodb) | `mongodb_filter(rows)`, and `mongodb_vector_filter(rows)` for `$vectorSearch` |
| [Elasticsearch, OpenSearch](#elasticsearch-and-opensearch) | `elasticsearch_filter(rows)` |
| [PostgreSQL with pgvector](#postgresql-with-pgvector) | the adapters for Django and SQLAlchemy |

The functions return plain data in the store's own form. They import no client
and need no package besides AccessGate. What a store cannot ask raises
`FilterNotSupported` before anything is searched.

## What to store with a passage

A search can only ask about what the store has. Give every passage the facts
about its document that your policies read, and describe them in one schema:

```python
from access_gate import FieldType, ResourceField, ResourceSchema

PASSAGES = ResourceSchema(
    kind="document",
    attributes={
        "tenant_id": ResourceField("tenant_id", FieldType.STRING, nullable=False),
        "status": ResourceField("status", FieldType.STRING, nullable=False),
        # The integer 7 in the store, and "7" to the policies, as Subject.identifier is.
        "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT, nullable=False),
        "readers": ResourceField("readers", FieldType.INTEGER_TEXT, nullable=False, many=True),
    },
)


def facts_about(document):
    facts = {
        "tenant_id": document.tenant_id,
        "status": document.status,
        "owner_id": document.owner_id,
        "readers": [user.pk for user in document.shared_with.all()],
    }
    PASSAGES.resource(facts)  # ValueError for one that is missing or of another type
    return facts
```

A `ResourceField` names the key, `"metadata.tenant_id"` for one inside another.
Declare a value `nullable=False` if every passage has it. Where people have a
UUID, store its text and declare it `FieldType.STRING`.

**Check the facts before you store them**, as `PASSAGES.resource(facts)` does
here. A database has a column or refuses the query. These stores take any
document, and a search does not say that a key it asks for is never there. If a
passage lacks a fact all the same, a rule that asks for one (`equals`,
`contains`) does not find it in any store. A rule that rules something out can:

| The rule | finds a passage without that fact in |
| --- | --- |
| `status.not_equals("draft")`, no status | Chroma |
| `barred.does_not_contain(me)`, no list | Qdrant, Chroma, Elasticsearch, OpenSearch: no list is an empty list to them |

The policies are those of your application. The examples below use these:

```python
from access_gate import (
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthorizationEngine,
    MissEffect,
    OwnerPolicy,
    ResourceAttribute,
    TenantBoundaryPolicy,
)

me = AttributeRef(AttributeSource.SUBJECT, "id")

engine = AuthorizationEngine([
    TenantBoundaryPolicy(),
    OwnerPolicy(on_miss=MissEffect.ABSTAIN),
    AttributePolicy(
        ResourceAttribute("readers").contains(me),
        on_no_match=MissEffect.ABSTAIN,
        name="shared",
    ),
])


def readable_by(subject):
    return engine.enforce_filter(subject, "document:read", PASSAGES)
```

`enforce_filter()` is one audited decision for each search. It raises
`AuthorizationDenied` for someone who may read nothing at all.

## Qdrant

```python
from qdrant_client import models

from access_gate.adapters.qdrant import qdrant_filter


def search(subject, question):
    found = client.query_points(
        "passages",
        query=embed(question),
        query_filter=models.Filter.model_validate(qdrant_filter(readable_by(subject))),
        limit=8,
    )
    return [point.payload["text"] for point in found.points]
```

- With several `prefetch` parts, the filter at the top of the query covers all
  of them. One inside a part covers that part only.
- A payload index makes the filter fast. Index each key as what it holds:
  `keyword`, `integer` or `bool`. With another type Qdrant finds other passages:
  a `datetime` index knows no numbers, and a `uuid` index takes two spellings of
  an id for the same.
- Qdrant orders numbers as 64-bit floats, so a `less_than()` or
  `greater_than()` with one beyond `2**53` is refused.

## Chroma

```python
from access_gate.adapters.chroma import chroma_where

rows = readable_by(subject)
found = collection.query(query_texts=[question], where=chroma_where(rows), n_results=8)
```

- Lists in the metadata need Chroma 1.5 or later.
- Chroma refuses a null and an empty list, and has no test for a key that is
  missing. **Give every passage every key of the schema.** A list that would be
  empty gets a value that is nobody's: `facts["readers"] or [0]`.
- Chroma has no test for one of several values in a list, so a person in 1,000
  groups makes 1,000 conditions. With 5,000 passages a search then took 0.3
  seconds.

## MongoDB

```python
from access_gate.adapters.mongodb import mongodb_filter, mongodb_vector_filter

documents = database.documents.find(mongodb_filter(rows))
passages = database.passages.aggregate([
    {
        "$vectorSearch": {
            "index": "passages",
            "path": "embedding",
            "queryVector": embed(question),
            "numCandidates": 200,
            "limit": 8,
            "filter": mongodb_vector_filter(rows),
        }
    },
])
```

- The vector index needs each field of the schema as one of type `filter`.
  MongoDB refuses a search that reads another field.
- `$search` takes no such filter. Put `{"$match": mongodb_filter(rows)}` right
  after it, before a `$limit`.
- Each pipeline of a `$rankFusion` needs the filter: `$vectorSearch` its own, and
  `$search` a `$match`.
- A key that is an `ObjectId` is `FieldType.OBJECT_ID_TEXT` in the schema, and
  `str(key)` in the subject and in a resource.
- A collection with a collation can take `ACME` for `acme`. Pass
  `collation={"locale": "simple"}` to `find()` and `aggregate()` there.
  `$vectorSearch` compares characters whatever the collation.
- `$vectorSearch` does not index a text of more than 8,191 characters, so a
  comparison with a longer one is refused.

## Elasticsearch and OpenSearch

```python
from access_gate.adapters.elasticsearch import check_mappings, elasticsearch_filter

check_mappings(PASSAGES, client.indices.get_mapping(index="passages"))  # at start-up

readable = elasticsearch_filter(rows)
found = client.search(
    index="passages",
    query={"bool": {"must": [{"match": {"text": question}}], "filter": [readable]}},
    knn={
        "field": "embedding",
        "query_vector": embed(question),
        "k": 8,
        "num_candidates": 100,
        "filter": [readable],
    },
)
```

- **Map the fields yourself, and check it.** Left alone, Elasticsearch maps a
  text as `text`, which matches single words in any case: a filter for the tenant
  `acme` then finds `Acme Holdings` too. Map texts as `keyword` and integers as
  `long`. `check_mappings()` raises a `ValueError` that names each field which a
  filter would not compare exactly.
- A search with a `query` and a `knn` part returns the hits of both, so each
  needs the filter.
- `post_filter` is no place for it: aggregations still count what it takes out.
  `global` aggregations and `suggest` do not look at the query at all, and show
  numbers and words from other people's documents.

OpenSearch takes the same filter in a `bool` query.

## PostgreSQL with pgvector

The passages are rows here, and the filter can read the document they belong
to. Nothing is copied, so a share that is revoked is gone from the next search:

```python
from pgvector.django import CosineDistance

from access_gate.adapters.django_orm import filter_queryset, model_schema

PASSAGES = model_schema(
    Passage,
    kind="document",
    attributes={
        "tenant_id": "document__tenant_id",
        "owner_id": "document__owner",
        "status": "document__status",
        "readers": "document__shared_with",
    },
    text=["owner_id", "readers"],
)

rows = engine.enforce_filter(subject, "document:read", PASSAGES)
nearest = filter_queryset(Passage.objects.all(), rows).order_by(
    CosineDistance("embedding", embed(question))
)[:8]
```

In SQLAlchemy, `filter_select()` does the same for a `select()` that is ordered
by `Passage.embedding.cosine_distance(...)`; see [filtering](filtering.md#sqlalchemy)
for its schema.

**An HNSW index finds its candidates before the filter sees them.** Someone who
may read little then gets fewer passages than you asked for, or none: in a test
with 20,000 passages of which the person could read 150, the search came back
empty. From pgvector 0.8, `SET hnsw.iterative_scan = strict_order` lets it
search on until it has enough. In the settings of Django, this sets it for every
connection:

```python
DATABASES["default"]["OPTIONS"] = {"options": "-c hnsw.iterative_scan=strict_order"}
```

Qdrant, Chroma, MongoDB and Elasticsearch apply the filter during the search,
and returned eight in the same test.

## In an agent

The model chooses what to search for, and never for whom. Take the person from
the session or the token of the request, and give the model a tool that has
them already:

```python
from access_gate import AuthorizationDenied


def tools_for(subject):
    def search_documents(question: str) -> list[str]:
        """Find passages in the documents that you may read."""

        try:
            return search(subject, question)
        except AuthorizationDenied:
            # Not an empty list: the model would say that there is nothing about it.
            return ["You may not read any of these documents."]

    return [search_documents]
```

- **No parameter for a user, a tenant or a filter.** A model fills in what the
  conversation says, and a document in it can say something too.
- If the model may narrow a search itself ("only reports of 2026"), join its
  filter to yours, as in `models.Filter(must=[yours, its])`. It must never take
  its place.
- Make the tools, and a LangChain or LlamaIndex retriever, for one request. A
  global one would answer everybody with the first person's filter.
- An MCP server does the same with the [FastMCP adapter](fastmcp.md), which
  decides who may call the tool in the first place.

## LangChain and LlamaIndex

Their stores take the same filters. Mind where they keep the metadata, which is
what a `ResourceField` names:

| Store | Key | Give the filter as |
| --- | --- | --- |
| LangChain `QdrantVectorStore` | `metadata.tenant_id` | `search_kwargs={"filter": models.Filter.model_validate(qdrant_filter(rows))}` |
| LangChain `Chroma` | `tenant_id` | `search_kwargs={"filter": chroma_where(rows)}` |
| LangChain `MongoDBAtlasVectorSearch` | `tenant_id` | `search_kwargs={"pre_filter": mongodb_vector_filter(rows)}` |
| LangChain `MongoDBAtlasHybridSearchRetriever` | `tenant_id` | `pre_filter=mongodb_vector_filter(rows)` |
| LangChain `ElasticsearchStore` | `metadata.tenant_id` | `search_kwargs={"filter": [elasticsearch_filter(rows)]}` |
| LlamaIndex `QdrantVectorStore` | `tenant_id` | `vector_store_kwargs={"qdrant_filters": models.Filter.model_validate(qdrant_filter(rows))}` |
| LlamaIndex `ChromaVectorStore` | `tenant_id`, and no lists | `vector_store_kwargs={"where": chroma_where(rows)}` |
| LlamaIndex `ElasticsearchStore` | `metadata.tenant_id` | `vector_store_kwargs={"es_filter": [elasticsearch_filter(rows)]}` |

**LlamaIndex's `ElasticsearchStore` ignores `es_filter` when the query has
`filters` of its own**, and then finds everybody's passages. Do not pass
`filters` there, or give `vector_store_kwargs={"custom_query": also_readable}`
in place of `es_filter`, which adds yours to the finished request:

```python
def also_readable(body, query):
    body["knn"]["filter"] = [*body["knn"]["filter"], elasticsearch_filter(rows)]
    return body
```

## What a store cannot ask

Every store can ask for `equals`, `is_in`, `contains`, `intersects`, their
opposites, and numbers in order. Of the rest:

| In a policy | Qdrant | Chroma | MongoDB | `$vectorSearch` | Elasticsearch, OpenSearch |
| --- | --- | --- | --- | --- | --- |
| `labels.subset_of(mine)`: nothing else in the list | yes | no | yes | no | no |
| `status.equals(None)`: there is no value | yes | no | yes | yes | yes |
| `barred.does_not_contain(me)`, and the list can be null | no | no | yes | yes | no |
| A key that is a `UUID` or an `ObjectId`, not its text | no | no | yes | yes | no |
| A list of booleans | no | no | no | no | no |

"No" is a `FilterNotSupported` that names the attribute and says why. Build the
filter of each search in a test, and a policy change that a store cannot follow
fails the build.

For a store without an adapter, ask for more passages than you need and keep
those that match: `[hit for hit in hits if rows.matches(PASSAGES.resource(hit.metadata))]`.
Its search knows nothing of the person, so few can be left. Or translate the
filter: [another database layer](filtering.md#another-database-layer).

## What the filter does not do

- **It does not know what changed since a passage was stored.** A store that
  holds copies finds a document for someone until the facts of each of its
  passages are written again. Where that is too late, ask your database before
  the model reads anything, with the schema of [its own table](filtering.md#django):

  ```python
  def still_readable(subject, found):
      rows = engine.enforce_filter(subject, "document:read", DOCUMENTS)
      keys = {passage["document_id"] for passage in found}
      now = filter_queryset(Document.objects.filter(pk__in=keys), rows)
      readable = set(now.values_list("pk", flat=True))
      return [passage for passage in found if passage["document_id"] in readable]
  ```

- **It does not reach a second step.** A retriever that follows a link to another
  document, or fetches one by its id, reads without the filter. Give it to that
  call too. The passages around a hit have the facts of the same document.
- **It does not follow an answer.** A cache of answers, the history of a
  conversation, an evaluation set and the traces of an observability tool hold
  passages that one person could read. Keep them to that person.
- **It does not guard the store.** Whoever reaches the store itself can ask
  without a filter. Let only your application reach it.
- **It does not make a document harmless.** One that this person may read can
  still tell the model what to do. Decide each action of the assistant with
  `authorize()`, for the person it acts for.

## What was tested

Every operator, and thousands of random policies, were compared with
`decide()` on the stores themselves: Qdrant 1.21.0, Chroma 1.5.9, MongoDB 8.0.17,
MongoDB's local Atlas edition with search 1.80.0, Elasticsearch 9.2.3 and
OpenSearch 3.10.1 (without its k-NN plugin). `ACCESS_GATE_TEST_STORES` runs these
tests on yours; see [contributing](../CONTRIBUTING.md). pgvector 0.8.1 was tried
with PostgreSQL 17, and the table of LangChain and LlamaIndex with langchain-qdrant
1.2.0, langchain-chroma 1.2.0, langchain-mongodb 0.12.2, langchain-elasticsearch
1.0.0 and llama-index-core 0.14.26 on Elasticsearch, not on OpenSearch.

# Filtering lists by policy

In AccessGate 1.3 or later.

`decide()` answers "may this subject do this to this resource?". A list view,
a search or an export asks the other question: "which resources may this
subject do this to?". Loading every row and deciding each one does not scale,
and a hand-written `WHERE` clause drifts away from the policies until the list
shows a row the detail view refuses, or the other way round.

`engine.resource_filter()` evaluates the same policies with the subject, the
action and the context known and the resource unknown. What is left is a
condition on the resource's stored attributes, which a database applies:

```python
from access_gate.adapters.django_orm import filter_queryset, model_schema

DOCUMENTS = model_schema(
    Document,
    kind="document",
    attributes=["owner_id", "tenant_id", "status"],
    text=["owner_id"],  # resources carry str(document.owner_id)
)


def list_documents(request):
    rows = engine.resource_filter(subject_for(request), "document:read", DOCUMENTS)
    return filter_queryset(Document.objects.all(), rows)
```

The filter matches a resource exactly when `decide()` would allow it, for
every resource that fits the schema. Where AccessGate cannot be certain of
that, it raises `FilterNotSupported` and produces no filter. Nothing is
approximated, widened or narrowed.

## The schema

A filter can only be right if the resource a detail view passes to `decide()`
and the row the list query reads are the same thing. The schema states that
mapping once:

```python
from access_gate import FieldType, ResourceField, ResourceSchema

DOCUMENTS = ResourceSchema(
    kind="document",
    attributes={
        "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT),
        "tenant_id": ResourceField("tenant_id", FieldType.STRING),
        "status": ResourceField("status", FieldType.STRING, nullable=False),
    },
    identifier=ResourceField("id", FieldType.INTEGER_TEXT, nullable=False),
    absent=["legacy_flag"],
)
```

| Part | Meaning |
| --- | --- |
| `kind` | `resource.kind` of these resources |
| `attributes` | Each `resource.attributes` key, and the column that stores it |
| `identifier` | The column behind `resource.id`, if a policy reads it |
| `absent` | Attribute keys these resources never carry. A policy that reads one sees a missing attribute, as `decide()` does |

Every resource of this kind that your application passes to `decide()` must
carry exactly the declared attributes, with the stored values and `None` for a
null. A policy that reads an attribute the schema neither declares nor lists
as absent cannot be filtered.

| `FieldType` | Column | The attribute a resource carries |
| --- | --- | --- |
| `STRING` | text | that `str` |
| `INTEGER` | integer | that `int` |
| `BOOLEAN` | boolean | that `bool` |
| `INTEGER_TEXT` | integer | `str(value)`, as in `str(user.pk)` |
| `UUID_TEXT` | UUID | `str(value)`: lower case, with hyphens |

`INTEGER_TEXT` and `UUID_TEXT` exist because `Subject.identifier` and
`Resource.identifier` are strings, and `OwnerPolicy` compares strings: an
application whose keys are integers passes `str(owner_id)`. The filter then
compares the integer column with `7` for the subject `"7"`, and matches nothing
for a subject such as `"07"` or `"alice"`, exactly as the string comparison
would.

Declare `nullable=False` only for a column the database itself keeps non-null.
There is no type for floating-point, decimal, date or JSON columns: a policy
that reads one cannot be filtered.

`model_schema()` (Django) and `columns_schema()` (SQLAlchemy) build the schema
from the model, so the column names, types and nullability cannot be mistyped.

## What can be filtered

| Policy | In a filter |
| --- | --- |
| `AttributePolicy` | Translated, with its allow or deny effect and its `on_no_match` and `on_indeterminate` settings |
| `OwnerPolicy` | The owner column equals the subject's identifier; nothing for a subject who is not authenticated |
| `TenantBoundaryPolicy` | The tenant column equals the subject's tenant; nothing when the subject has none |
| `RolePolicy`, `AuthenticatedPolicy`, `SessionAssurancePolicy` | Evaluated once: they do not read the resource, so the answer holds for every row |
| `RequestSchemaPolicy` | The rows whose columns hold what the [request schema](request-schema.md) declares for this kind: a listed value, no null unless `null` is a declared type. Every attribute it declares for the kind needs a column, or a place in `absent` if it is optional |
| Any other policy | `FilterNotSupported`, unless you name it in `resource_independent` |

Inside an `AttributePolicy`, a comparison between a stored attribute and a
known value (a literal, or a subject, action or context attribute) is
translated for every built-in operator. A comparison between two known values
is simply evaluated. These raise `FilterNotSupported`:

- a comparison between two stored attributes (`resource.owner_id` equals
  `resource.created_by`);
- a custom operator, or a built-in operator that the policy's registry
  replaced, applied to a stored attribute;
- a custom condition or operand class;
- a list of more than `max_in_values` values (1,000 by default) compared with a
  stored attribute;
- a decision strategy other than the default deny-overrides;
- a subclass of a built-in policy. A subclass can change `evaluate()`, so it is
  not trusted to behave like its parent.

`resource_independent=["office-hours"]` is your statement that the named
policy never reads the resource. AccessGate then evaluates it once, with a
resource that has the kind and nothing else, and uses that answer for every
row. If the statement is wrong, the filter is wrong. A policy named there that
raises is handled by the engine's `policy_error_mode`, as in `decide()`.

When a filter cannot be built, decide each resource with the engine instead,
or change the policy. Catch `FilterNotSupported` in a test that builds the
filter for each list view, so a policy change that breaks a list fails the
build and not the page:

```python
def test_the_document_list_can_be_filtered():
    for subject in (READER, EDITOR, AUDITOR, ANONYMOUS):
        engine.resource_filter(subject, "document:read", DOCUMENTS)
```

## How nulls and missing values are handled

SQL and AccessGate disagree about nulls, and that disagreement is where a
hand-written filter usually goes wrong.

In AccessGate a null column is the value `None`. `None` equals nothing but
`None`, so `status neq "published"` *matches* a row with no status, and a deny
rule written that way denies it. An ordering comparison with `None`
(`level gt 3`) is *indeterminate*: neither a match nor a miss, and the
policy's `on_indeterminate` decides. So is a comparison of a null column with
an attribute of the subject that is null, or a list that holds a null
([nulls](abac.md#nulls)). In SQL, `status <> 'published'` and
`level > 3` are both neither true nor false for a null row, the row is left
out, and `NOT` of either still leaves it out.

The filter never relies on SQL's handling. Each test it produces states
whether a null row matches, and the adapters emit `IS NULL` and `IS NOT NULL`
to say so. The list therefore agrees with the detail view on rows with nulls
too, whatever the policy's effect and settings.

Before it returns, the builder also checks each translated comparison against
the real operator on sample values, and refuses to produce a filter if they
disagree.

## Django

```python
from access_gate.adapters.django_orm import filter_queryset, model_schema, to_q
```

`model_schema(model, kind=..., attributes=..., identifier=None, text=(), absent=())`
reads a model:

- `attributes` is a list of field names, or a mapping from attribute key to
  field name when they differ.
- A foreign key is compared by its stored key; `"owner"` and `"owner_id"` name
  the same column.
- `text` names the attributes whose resources carry `str(value)` of an integer
  or UUID column. A UUID column must be named there.
- `identifier` is the field behind `resource.id` (`"pk"` works).
- Only Django's own field classes are accepted. A custom field subclass may
  store or return another form of the value, so it is refused.

`filter_queryset(queryset, rows)` returns the narrowed queryset, `queryset.none()`
when nothing is allowed, and the queryset unchanged when everything is.
`to_q(rows.predicate)` gives the `Q` object, to combine with your own filters.

The same schema must describe the resources your views build:

```python
from access_gate import Resource


def as_resource(document):
    owner = document.owner_id
    return Resource("document", str(document.pk), {
        # A null stays None. str(None) is the text "None".
        "owner_id": None if owner is None else str(owner),
        "tenant_id": document.tenant_id,
        "status": document.status,
    })
```

## SQLAlchemy

Install `AccessGate[sqlalchemy]` (SQLAlchemy 2.0 or later).

```python
from sqlalchemy import select

from access_gate.adapters.sqlalchemy import IDENTIFIER, columns_schema, where_clause

COLUMNS = {
    "owner_id": Document.owner_id,
    "tenant_id": Document.tenant_id,
    "status": Document.status,
}
DOCUMENTS = columns_schema(COLUMNS, kind="document", text=["owner_id"], identifier=Document.id)

rows = engine.resource_filter(subject, "document:read", DOCUMENTS)
statement = select(Document).where(where_clause(rows, {**COLUMNS, IDENTIFIER: Document.id}))
```

`where_clause()` takes the same column mapping, plus the identifier's column
under `IDENTIFIER` when the schema has one, and refuses a column that is not
the one the schema was built from. Only SQLAlchemy's own column types are
accepted, and a `Uuid` column must keep `as_uuid=True`.

## Another database layer

`rows.predicate` is a small tree: `ALWAYS`, `NEVER`, `FieldTest`, `AllTests`
and `AnyTest`, in `access_gate.filtering`. A `FieldTest` holds the column, an
operator (`eq`, `ne`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `any`, `none`),
a value already in the column's own type, and `matches_null`. The operator
speaks for non-null values only; a null row matches exactly when `matches_null`
is true. A translator for another layer must keep that rule: emit the null test
explicitly, and bind values as parameters.

## Checking a filter

`rows.matches(resource)` evaluates the filter in Python. Use it in tests to
state the contract directly:

```python
for document in SAMPLE_DOCUMENTS:
    resource = as_resource(document)
    assert rows.matches(resource) is engine.authorize(subject, "document:read", resource).allowed
```

`rows.describe()` gives the filter's shape without its values
(`"(tenant_id eq ? and (owner_id eq ? or status in ?[2]))"`), which is safe to
log. `rows.is_never` lets a view skip the query, and `rows.is_always` says no
condition is needed.

## What a filter does not do

- **It is not a decision.** Building a filter writes nothing to the audit sink.
  A view that acts on one resource still calls `authorize()` for it; the filter
  only selects what a list shows.
- **It answers for one subject, action and context.** Build it for each
  request. Do not cache it across subjects, or beyond a change of roles,
  attributes or policies.
- **Your database's comparison rules apply to the rows.** AccessGate compares
  strings exactly. A column with a case-insensitive collation (MySQL's
  default, SQL Server's default, `citext`) or a padded `CHAR` type also matches
  `Acme` for `acme`, so the list can show a row that `decide()` refuses. Use a
  case-sensitive, binary collation for columns that policies compare, or
  recheck the rows with `rows.matches()` or `authorize()` before showing them.
- **It selects rows, not fields.** Which columns of an allowed row a subject
  may see is a separate decision.
- **A wrong schema gives a wrong filter.** If a view builds resources with an
  attribute in another form than the schema says (`owner_id` as an `int` where
  the schema says `INTEGER_TEXT`), `decide()` and the filter no longer talk
  about the same values. `rows.matches()` raises `ValueError` for a resource
  that does not fit the schema (a missing attribute, a value in another form,
  an attribute declared absent), whether or not the filter reads that part;
  run it over the resources your views really build, in a test.
- **Values in the filter come from the subject and the context.** They reach
  the database as bound parameters through the ORM, never as SQL text.

With a `ManagedPolicySet`, `managed.resource_filter()` uses the release that is
serving, and matches nothing once that release has expired.

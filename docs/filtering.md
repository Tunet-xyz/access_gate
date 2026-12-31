# Filtering lists by policy

In AccessGate 1.3 or later.

`decide()` answers "may this subject do this to this resource?". A list view,
a search or an export asks the other question: "which resources may this
subject do this to?". Loading every row and deciding each one does not scale,
and a hand-written `WHERE` clause drifts away from the policies until the list
shows a row the detail view refuses, or the other way round.

A resource filter comes from the same policies, evaluated with the subject, the
action and the context known and the resource unknown. What is left is a
condition on the resource's stored attributes, which a database applies:

```python
from access_gate.adapters.django_orm import filter_queryset, model_resource, model_schema

DOCUMENTS = model_schema(
    Document,
    kind="document",
    attributes={
        "owner_id": "owner",
        "tenant_id": "tenant_id",
        "status": "status",
        "readers": "shared_with",  # a ManyToManyField: a list of keys
    },
    text=["owner_id", "readers"],  # resources carry str(document.owner_id)
)


def list_documents(request):
    rows = engine.enforce_filter(subject_for(request), "document:read", DOCUMENTS)
    return filter_queryset(Document.objects.all(), rows)


def may_read(request, document):
    resource = model_resource(document, DOCUMENTS)
    return engine.authorize(subject_for(request), "document:read", resource).allowed
```

The filter matches a resource exactly when `decide()` would allow it, for
every resource that fits the schema. Where AccessGate cannot be certain of
that, it raises `FilterNotSupported` and produces no filter. Nothing is
approximated, widened or narrowed.

Building one asks the database nothing. It took 0.02 milliseconds for a tenant
and an owner rule, and 0.3 for four policies that read two lists and the 20
groups of the subject, on the machine it was measured on. So build it for each
request, and never keep one for the next: it says what the subject may see at
the moment it is built.

The adapters do this for a view: `require_filter()` for
[Django, FastAPI and Flask](frameworks.md#lists), and `filtered_action()` for
[Django REST Framework](frameworks.md#lists-and-objects). A search in a vector
store or a search engine takes the same filter, so that an AI assistant finds
only what the person who asks may read: [search and retrieval](retrieval.md).

## Who gets a list

An empty list says "there is nothing here". That is the wrong answer for
someone whose session has expired or who lacks a role, and an access that
nobody recorded is hard to investigate. So there are two calls for the same
filter:

| | `engine.enforce_filter()` | `engine.resource_filter()` |
| --- | --- | --- |
| For | a view that answers with the list | the choices of a form field, a count, a search inside a view |
| A subject who has no access | `AuthorizationDenied`, with the decision | a filter that matches nothing |
| The audit sink | one decision about the list | nothing |

`enforce_filter()` refuses a subject who may see nothing for a reason of their
own, and nobody else:

| The subject | What they get |
| --- | --- |
| is denied by a policy whatever the resource is: their session is not verified, a required role is missing, they belong to no tenant | the denial of that policy, with its reason and its metadata, so a [challenge](frameworks.md#with-sessionarmor) works as it does for one resource |
| asks for an action that no policy allows on any resource of this kind | `access_gate.default_deny` |
| is not signed in, and nothing is public | `access_gate.default_deny` |
| may see resources and has none yet, as in a group that shares nothing | the filter, and with it an empty list |

The audited request has the resource's `kind` and no identifier. When the
subject gets the list, the decision is an allow of the policy
`access_gate.filter`, and its metadata say under `rows` whether the filter lets
through `"all"`, `"some"` or `"none"` of the resources.

## The schema

A filter can only be right if the resource a detail view passes to `decide()`
and the row the list query reads are the same thing. The schema states that
mapping once. `model_schema()` above reads it from a Django model, and
[`columns_schema()`](#sqlalchemy) from SQLAlchemy's columns. Written by hand,
it is the same:

```python
from access_gate import FieldType, ResourceField, ResourceSchema

DOCUMENTS = ResourceSchema(
    kind="document",
    attributes={
        "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT),
        "tenant_id": ResourceField("tenant_id", FieldType.STRING),
        "status": ResourceField("status", FieldType.STRING, nullable=False),
        "readers": ResourceField(
            "shared_with__pk", FieldType.INTEGER_TEXT, nullable=False, many=True
        ),
    },
    identifier=ResourceField("id", FieldType.INTEGER_TEXT, nullable=False),
    absent=["legacy_flag"],
)
```

| Part | Meaning |
| --- | --- |
| `kind` | `resource.kind` of these resources |
| `attributes` | Each `resource.attributes` key, and the column that stores it. With `many=True` the attribute is a list of such values |
| `identifier` | The column behind `resource.id`, if a policy reads it |
| `absent` | Attribute keys these resources never carry. A policy that reads one sees a missing attribute, as `decide()` does |

Every resource of this kind that your application passes to `decide()` must
carry exactly the declared attributes, with the stored values and `None` for a
null. `model_resource(document, DOCUMENTS)` builds it from a Django object, and
`DOCUMENTS.resource(stored, identifier)` from the stored values of any row. A
policy that reads an attribute the schema neither declares nor lists as absent
cannot be filtered.

| `FieldType` | Column | The attribute a resource carries |
| --- | --- | --- |
| `STRING` | text | that `str` |
| `INTEGER` | integer | that `int` |
| `BOOLEAN` | boolean | that `bool` |
| `INTEGER_TEXT` | integer | `str(value)`, as in `str(user.pk)` |
| `UUID_TEXT` | UUID | `str(value)`: lower case, with hyphens |
| `OBJECT_ID_TEXT` | MongoDB's `ObjectId` | `str(value)`: 24 hexadecimal digits in lower case |

The last three exist because `Subject.identifier` and `Resource.identifier` are
strings, and `OwnerPolicy` compares strings: an application whose keys are
integers passes `str(owner_id)`. The filter then
compares the integer column with `7` for the subject `"7"`, and matches nothing
for a subject such as `"07"` or `"alice"`, exactly as the string comparison
would.

Declare `nullable=False` only for a column the database itself keeps non-null.
There is no type for floating-point, decimal, date or JSON columns: a policy
that reads one cannot be filtered.

## Shared documents, groups and labels

An owner is one value. The people a document is shared with, its groups and
its labels are lists, and the policies compare them as lists:

```python
from access_gate import (
    SUBJECT_ID,
    AttributePolicy,
    AuthorizationEngine,
    MissEffect,
    OwnerPolicy,
    ResourceAttribute,
    SubjectAttribute,
    TenantBoundaryPolicy,
)

engine = AuthorizationEngine([
    TenantBoundaryPolicy(),
    OwnerPolicy(on_miss=MissEffect.ABSTAIN),
    AttributePolicy(
        ResourceAttribute("readers").contains(SUBJECT_ID)
        | ResourceAttribute("groups").intersects(SubjectAttribute("groups")),
        on_no_match=MissEffect.ABSTAIN,
        name="shared",
    ),
])
```

| In a policy | The filter keeps a row whose list |
| --- | --- |
| `readers.contains(me)` | has me in it |
| `readers.does_not_contain(me)` | does not |
| `groups.intersects(mine)` | has at least one of mine |
| `labels.subset_of(mine)` | has nothing but mine. **An empty list has nothing else either**: a rule that allows by `subset_of` allows a document without labels |
| `labels.superset_of(["approved", "signed"])` | has all of these |

The list can be in an array column or in rows of another table. The database
looks into it with a subquery, so a document that matches twice is listed once.

## What can be filtered

| Policy | In a filter |
| --- | --- |
| `AttributePolicy` | Translated, with its allow or deny effect and its `on_no_match` and `on_indeterminate` settings |
| `OwnerPolicy` | The owner column equals the subject's identifier; nothing for a subject who is not authenticated |
| `TenantBoundaryPolicy` | The tenant column equals the subject's tenant; nothing when the subject has none |
| `RolePolicy`, `RoleActionsPolicy`, `AuthenticatedPolicy`, `SessionAssurancePolicy` | Evaluated once: they do not read the resource, so the answer holds for every row |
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
  stored attribute, or `superset_of` more than 100 values;
- a stored list compared as one value (`equals`, `is_in`), which would depend on
  the order of its rows;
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

A list of related rows is never null: without rows it is empty, and a related
row whose own column is null adds nothing to it. An array column can be null,
and then the attribute is `None`. PostgreSQL also lets an array hold a null, or
other arrays. Neither is a list that a schema describes: `model_resource()` and
`resource()` raise `ValueError` for such a row, and it passes no test of that
list in a filter.

## Django

```python
from django.db.models import Q
from django.db.models.functions import Now

from access_gate.adapters.django_orm import (
    filter_queryset,
    model_resource,
    model_schema,
    related,
    to_q,
)

DOCUMENTS = model_schema(
    Document,
    kind="document",
    attributes={
        "owner_id": "owner",
        "tenant_id": "project__tenant_id",
        "readers": related("shares__user", Q(revoked=False, expires_at__gt=Now())),
        "groups": "groups__name",
    },
    text=["owner_id", "readers"],
)
```

`model_schema(model, kind=..., attributes=..., identifier=None, text=(), absent=())`
reads a model:

- `attributes` is a list of field names, or a mapping from attribute key to
  field when they differ.
- A foreign key is compared by its stored key; `"owner"` and `"owner_id"` name
  the same column.
- A path reaches a related row: `"project__tenant_id"`. Where there may be no
  such row, the attribute is `None`.
- A path over a relation to many rows is a list: `"shared_with"` holds the keys
  of the related rows, `"groups__name"` the names of its groups. An
  `ArrayField` of supported values is a list too.
- **All related rows count**, those that a default manager hides included: a
  share that is only marked as deleted still grants what a policy says it does.
  `related(path, condition)` leaves out the others. The condition is a `Q` about
  the rows that the first relation to many leads to, here the shares. The schema
  is made once, so write `Now()` in it and never `timezone.now()`.
- `text` names the attributes whose resources carry `str(value)` of an integer
  or UUID column. A UUID column must be named there.
- `identifier` is the field behind `resource.id` (`"pk"` works).
- Only Django's own field classes are accepted. A custom field subclass may
  store or return another form of the value, so it is refused.

`filter_queryset(queryset, rows)` returns the narrowed queryset, `queryset.none()`
when nothing is allowed, and the queryset unchanged when everything is. Give it
the queryset before you annotate it. Django lets an annotation take the place of
a column (`.values("id").annotate(status=Value("published"))`) and would then
compare that for every row, so such a queryset raises `ValueError`.

`model_resource(document, DOCUMENTS)` is the resource that one object is, in
exactly the form the filter takes it to have. Each list of related rows takes a
query, so call it through `sync_to_async` in asynchronous code. Without an
`identifier` in the schema the resource has the object's primary key, the one of
the schema's model if the object is of a subclass with a key of its own. One of
several columns (Django 5.2 or later) is the text that Django gives it, such as
`["acme", "1"]`, and no policy can filter by it: declare the columns as attributes.

**Do not decide an object that a form has filled in.** What counts for
`model_resource()` is what the object holds in memory, and a `ModelForm` writes
what was submitted into it as soon as `is_valid()` runs. Someone who submits
themselves as the owner would then be asked about a document of their own.
`writing()` of the [Django adapter](writes.md) reads the stored row itself, and
decides what is stored after it as well:

```python
from django.shortcuts import get_object_or_404


def edit_document(request, pk):
    document = get_object_or_404(Document, pk=pk)
    form = DocumentForm(request.POST, instance=document)
    if form.is_valid():
        with authorizer.writing(request, "document:update", DOCUMENTS, document):
            form.save()
```

A view of one object can also start from the narrowed queryset, as in
`get_object_or_404(filter_queryset(Document.objects.all(), rows), pk=pk)`. An
object that the subject may not see is then "not found", so nobody learns that
it exists. Nothing is audited that way and there is no reason to report, so
decide with `engine.authorize()` before something is done with the object.

`to_q(rows)` gives the `Q` object, to combine with your own conditions on the
same model. It cannot see the queryset, so it cannot make these checks. For
another model use the narrowed queryset, which cannot be mixed up:
`Comment.objects.filter(document__in=filter_queryset(Document.objects.all(), rows))`.

Make the schema in a module other than `models.py`: while Django is still
loading the models it does not know what refers to them.

## SQLAlchemy

Install `AccessGate[sqlalchemy]` (SQLAlchemy 2.0.8 or later).

```python
from sqlalchemy import select

from access_gate.adapters.sqlalchemy import columns_schema, filter_select, related

DOCUMENTS = columns_schema(
    {
        "owner_id": Document.owner_id,
        "tenant_id": related(Document.project, Project.tenant_id),
        "readers": related(Document.shares, Share.user_id, Share.revoked.is_(False)),
        "groups": related(Document.groups, Group.name),
    },
    kind="document",
    text=["owner_id", "readers"],
    identifier=Document.id,
)

rows = engine.resource_filter(subject, "document:read", DOCUMENTS)
statement = filter_select(select(Document), rows)
```

`related(relationship, column, *conditions)` gives the values of other rows: a
list for a relationship to many, one value (or `None`) for a relationship to
one. `related(Document.shared_with)` alone stands for their primary keys. The
conditions say which rows count. Without a relationship, name the class that
the attribute belongs to and the condition that relates the rows to it:

```python
MEMBERS = related(Document, members.c.user_id, members.c.project_id == Document.project_id)
```

A column of a mapped class is about the rows of that class only. If `Grant` and
`GrantRequest` are in one table, `related(Document, Grant.user_id, Grant.document_id == Document.id)`
does not count the requests, and neither does a relationship to `Grant`. To name
other rows of the class that the attribute belongs to, such as the folder above a
folder, use `aliased(Folder)`. Each table that `related()` reads needs a condition
that relates its rows to the object, or to other rows that are. Without one, all of
them would count for every object, so `related()` raises `ValueError`. It does the same
for a query in a condition that names the class of the object, unless you call
`.correlate(Document)` of it: SQLAlchemy would take that for a query about all documents.

`filter_select()` raises `ValueError` if the statement does not select from the
table that a column is of. `select(aliased(Document))` is such a statement: the
columns of `Document` say nothing about the rows of the alias, and a subquery
about "a document" would be true of every one. Build a schema from the alias's
own columns for it. `where_clause(rows)` gives the condition alone, for an
`update()`, a `delete()` or a `Query`. It cannot make that check.

`object_resource()` makes the resource of one object with the same schema, in
exactly the form the filter takes it to have:

```python
from access_gate.adapters.sqlalchemy import object_resource


def may_read(subject, document):
    resource = object_resource(document, DOCUMENTS)
    return engine.authorize(subject, "document:read", resource).allowed
```

- Each `related()` attribute takes a query, in the session of the object. With an
  `AsyncSession` call it as
  `await session.run_sync(lambda _: object_resource(document, DOCUMENTS))`.
- Without an `identifier` in the schema the resource has the primary key of the
  object. A key of several columns is a text such as `["acme", "1"]`, and no
  policy can filter by it: declare the columns as attributes.
- What counts is what the object has in memory, so decide before you assign
  anything to it. For a change, a [`GuardedWrite`](writes.md#sqlalchemy) reads the
  stored row, and decides what is stored after it as well.
- For values that you have read yourself, such as a row of a Core query, it is
  `DOCUMENTS.resource({"owner_id": row.owner_id, ...}, row.id)`.

**Some applications add a condition to all of their queries**, for rows that are
marked as deleted, with `with_loader_criteria()`. Whether it reaches the related rows
of a filter depends on how you name them, and on the version of SQLAlchemy. So give it
to `related()` as well, as `Share.revoked.is_(False)` is above.

### Which columns

| The column | The attribute that policies compare |
| --- | --- |
| Text, integer, boolean | that `str`, `int` or `bool` |
| `Uuid`, also with `as_uuid=False`, and a `TypeDecorator` that stores UUIDs, such as the `GUID` of FastAPI Users | `str(value)`: name it in `text` |
| An enumeration of texts: `Mapped[Status]`, `Mapped[Literal["draft", "published"]]` | the member's value, `"draft"` |
| A PostgreSQL array of texts, integers or UUIDs | a list |
| A `TypeDecorator` that changes no value | as the type that it decorates |

SQLAlchemy stores the *name* of an enumeration's member, `DRAFT`, unless the
model gives it `values_callable`. Policies compare the value, `"draft"`, and the
filter asks the database for what is stored.

Any other column raises `ValueError` when the schema is made, because the filter
would compare what policies see with something else that is stored: a type that
encrypts, or changes capitals, a time, a number with decimal places, or a type
that holds another kind of value in another database (`with_variant()`). A
decorator for UUIDs is tried out at that moment: it has to store each one the
same way every time, as its digits or as bytes, to read it as it was, and to take
nothing else.

### SQLModel

The classes and the `select()` of SQLModel are SQLAlchemy's with more to them, so
they work as they are:

```python
from enum import Enum

from sqlmodel import Field, Relationship, Session, SQLModel, col, select


class Status(Enum):
    DRAFT = "draft"
    PUBLISHED = "published"


class ReportReader(SQLModel, table=True):
    report_id: int = Field(foreign_key="report.id", primary_key=True)
    user_id: int = Field(primary_key=True)
    revoked: bool = False


class Report(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    tenant_id: str
    owner_id: int
    status: Status = Status.DRAFT
    readers: list[ReportReader] = Relationship()


REPORTS = columns_schema(
    {
        "tenant_id": Report.tenant_id,
        "owner_id": Report.owner_id,
        "status": Report.status,
        "readers": related(
            Report.readers, ReportReader.user_id, col(ReportReader.revoked).is_(False)
        ),
    },
    kind="report",
    text=["owner_id", "readers"],
)


def visible_reports(session: Session, subject):
    rows = engine.enforce_filter(subject, "report:read", REPORTS)
    return session.exec(filter_select(select(Report), rows)).all()
```

A policy for it says `ResourceAttribute("status").equals("published")`. With
`Status.PUBLISHED`, a member of an [ordinary enum](abac.md#ordinary-enums), it
would match no row, and a warning says so.

## Text and collations

AccessGate compares text by its characters: `Acme` is not `acme`. A database may
think otherwise. The default collations of MySQL and MariaDB leave out case and
accents, and most of theirs the spaces at the end as well, so a plain
`tenant_id = 'acme'` lists the rows of the tenant `ACME`, which `decide()`
refuses. In PostgreSQL and SQLite a column can have such a collation, and in
PostgreSQL it can be a `citext`.

The adapters keep the two together. On these four databases the condition
compares the characters as well, whether or not the model knows how its column
compares. On MySQL it is:

```sql
tenant_id = 'acme' AND hex(convert(tenant_id USING utf8mb4)) IN ('61636D65')
```

The first half finds the rows by an index, and the second keeps those that have
this very text. On PostgreSQL the second half is written so that the planner
expects as many rows as without it.

Another database is up to you. SQL Server ignores case unless a collation says
otherwise, and spaces at the end always. Oracle stores empty text as a null. Give
columns that policies compare a binary collation, or check the rows again with
`rows.matches()` or `authorize()` before you show them.

The adapters are tested on SQLite, PostgreSQL 16, MariaDB 10.11, MySQL 8.0 and
MySQL 9.7.

## Another database layer

Besides Django and SQLAlchemy there are adapters for
[Qdrant, Chroma, MongoDB, Elasticsearch and OpenSearch](retrieval.md). To write
one of your own:

`rows.predicate` is a small tree: `ALWAYS`, `NEVER`, `FieldTest`, `AllTests`
and `AnyTest`, in `access_gate.filtering`. A `FieldTest` holds the column, an
operator (`eq`, `ne`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `any`, `none`),
a value already in the column's own type, and `matches_null`. The operator
speaks for non-null values only; a null row matches exactly when `matches_null`
is true. A translator for another layer must keep that rule: emit the null test
explicitly, compare text by its characters, and bind values as parameters.

A field with `many=True` has four operators of its own, each with a tuple of
values: `overlaps` (one of them is in the list), `disjoint` (none is), `within`
(nothing else is, as in an empty list) and `beyond` (something else is). A
translator must raise `FilterNotSupported` for an operator it does not know.

## Checking a filter

`rows.matches(resource)` evaluates the filter in Python. Use it in tests to
state the contract directly:

```python
for document in SAMPLE_DOCUMENTS:
    resource = object_resource(document, DOCUMENTS)  # in Django, model_resource()
    assert rows.matches(resource) is engine.authorize(subject, "document:read", resource).allowed
```

`rows.describe()` gives the filter's shape without its values
(`"(tenant_id eq ? and (owner_id eq ? or status in ?[2]))"`), which is safe to
log. `rows.is_never` lets a view skip the query, and `rows.is_always` says no
condition is needed.

## What a filter does not do

- **It does not apply itself.** `enforce_filter()` records that a subject got a
  list, not which rows a view read. A view that forgets the filter shows them
  all; only the Django REST Framework adapter can notice that and refuse the
  answer.
- **It is not a decision about a resource.** A view that acts on one still calls
  `authorize()` for it; the filter only selects what a list shows.
- **It answers for one subject, action and context.** Build it for each
  request. Do not cache it across subjects, or beyond a change of roles,
  attributes or policies.
- **It compares text by its characters only in the databases it knows.** See
  [text and collations](#text-and-collations).
- **It takes a UUID to be stored as Django or SQLAlchemy writes it.** SQLite and
  MySQL have no type for one. What another program stored there in capitals is
  the same UUID to your code, and can be another one to the filter.
- **It sets no limit to a stored list, and `decide()` does.** An object with
  more than 10,000 related rows can be listed, but `model_resource()`,
  `object_resource()` and `resource()` raise `ValueError` for it. Share such a
  document with a group instead of its thousands of members.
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

With a `ManagedPolicySet`, both calls use the release that is serving. Once that
release has expired, `managed.resource_filter()` matches nothing and
`managed.enforce_filter()` refuses the list. A `ShadowAuthorizationEngine`
makes the filter from its own policies and does not compare it with the
candidate's: two filters can differ and select the same rows.

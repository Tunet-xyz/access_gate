# Deciding what a write stores

In AccessGate 1.3 or later.

A rule says who may change a document: someone of its tenant, or its owner. A
view loads the document, asks the engine, and saves what the request sent. That
decision was about the document as it was. If the request had `tenant_id` or
`owner_id` in it, the document is now in another tenant or belongs to someone
else, and no rule was asked about that. With a new document it is the same:
`document:create` is decided before there is a document, which can then be put
into any tenant.

A form or a serializer that leaves such fields out closes the hole, until
someone adds one. OWASP describes it in
[API3:2023, Broken Object Property Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization),
and called it mass assignment before.

So AccessGate decides a write twice, with the policies that you have: on the
resource as it is stored, and on what the write makes of it. The write stays
only if both are allowed. PostgreSQL's row security asks the same two questions
with [`USING` and `WITH CHECK`](https://www.postgresql.org/docs/current/sql-createpolicy.html).

| Someone of the tenant `acme` | As it is stored | What the write makes of it | The write |
| --- | --- | --- | --- |
| changes the title of a document of `acme` | allowed | allowed | stays |
| moves a document of `acme` to `globex` | allowed | denied | is undone |
| moves a document of `globex` to `acme` | denied | not asked | is not made |
| creates a document in `acme` | there is none | allowed | stays |
| creates a document in `globex` | there is none | denied | is undone |

You say where a write is decided, with a block around the code that stores something.
Where somebody forgets that, nothing is decided. A [`WriteGuard`](write-guard.md) refuses
such a write.

## Django

Put what stores the object into a `with` block:

```python
from django.views.generic import CreateView, UpdateView

from access_gate.adapters.django import DjangoAuthorizer
from access_gate.adapters.django_orm import filter_queryset, model_schema

DOCUMENTS = model_schema(
    Document,
    kind="document",
    attributes={"owner_id": "owner", "tenant_id": "tenant_id", "status": "status"},
    text=["owner_id"],
)
authorizer = DjangoAuthorizer(engine)


class DocumentUpdate(UpdateView):
    model = Document
    form_class = DocumentForm
    success_url = "/documents/"

    def get_queryset(self):
        rows = authorizer.resource_filter(self.request, "document:read", DOCUMENTS)
        return filter_queryset(super().get_queryset(), rows)

    def form_valid(self, form):
        with authorizer.writing(self.request, "document:update", DOCUMENTS, self.object):
            return super().form_valid(form)


class DocumentCreate(CreateView):
    model = Document
    form_class = DocumentForm
    success_url = "/documents/"

    def form_valid(self, form):
        with authorizer.writing(self.request, "document:create", DOCUMENTS):
            return super().form_valid(form)
```

[The schema](filtering.md#the-schema) is the one that filters your lists. The
block does the rest:

1. It opens a transaction and locks the row of the object that you name, where
   the database can do that.
2. It reads the row, whatever the form has done to `self.object` in memory by
   then, and decides the action on it.
3. It runs your code.
4. It reads the row again, and decides the action on what is there now, a
   change by a signal, a trigger or the model's own `save()` included. Without
   an object that you name, it decides each one that your code has created.
5. It keeps the write, or undoes all of it.

A denial is audited and raises Django's `PermissionDenied`, which is answered
with a 403. The authorizer's denial handler is not called, because a block
cannot answer a request. Where the client can do something about the denial,
such as [proving a second factor](frameworks.md#with-sessionarmor), catch it:

```python
import json

from django.http import JsonResponse
from django.shortcuts import get_object_or_404

from access_gate import AuthorizationDenied
from access_gate.adapters.django import challenge_denial


def rename_document(request, pk):
    document = get_object_or_404(Document, pk=pk)
    try:
        with authorizer.writing(request, "document:update", DOCUMENTS, document):
            document.title = json.loads(request.body)["title"]
            document.save()
    except AuthorizationDenied as refused:
        return challenge_denial(request, refused.decision)
    return JsonResponse({"title": document.title})
```

### Several objects at once

Give the block a queryset or a list of them, and use the queryset that you get from it:

```python
from django.shortcuts import redirect
from django.views.decorators.http import require_POST


@require_POST
def archive_documents(request):
    rows = authorizer.resource_filter(request, "document:read", DOCUMENTS)
    chosen = Document.objects.filter(pk__in=request.POST.getlist("chosen"))
    with authorizer.writing(
        request, "document:update", DOCUMENTS, filter_queryset(chosen, rows)
    ) as documents:
        documents.update(status="archived")
    return redirect("/documents/")
```

Each document is decided as it is stored and as the block leaves it, and has a record of
its own in the audit trail. If the policies deny one, all of them stay as they were.

- **You get exactly the objects that were decided**, without the order and the annotations
  of your queryset, and can filter them further. Do not use your own in the block: it asks
  the database again, and what another request has added by then is refused.
- **The block finds them first, and locks them after that.** If your queryset asks for
  something that another request can change in between, such as a status, give it
  `select_for_update()`, or filter what you get by it once more.
- **A block takes 10,000 objects at most.**

### Deletes

With `deletes=True` a block may delete the objects that you name. A delete stores
nothing, so it is decided on the object as it was:

```python
from django.views.generic import DeleteView


class DocumentDelete(DeleteView):
    model = Document
    success_url = "/documents/"
    http_method_names = ["get", "post"]

    def get_queryset(self):
        rows = authorizer.resource_filter(self.request, "document:read", DOCUMENTS)
        return filter_queryset(super().get_queryset(), rows)

    def form_valid(self, form):
        with authorizer.writing(
            self.request, "document:delete", DOCUMENTS, self.object, deletes=True
        ):
            return super().form_valid(form)
```

Do not leave out `http_method_names`. A `DeleteView` deletes in two places: in
`form_valid()` when a form is posted, and in `delete()` when a request has the
method `DELETE`. The block is only in the first, so the view must not accept the
second.

**What goes with an object is decided, too.** If you delete a folder, the folders in it
go with it, and one of these can belong to someone else. So the policies decide each
object of the model that refers to a deleted one with `CASCADE`, with the action of the
block and as it was before that, and it has a record of its own. If they deny one, all of
them stay. It makes no difference whether Django deletes them or the database does so by
itself (`DB_CASCADE`, in Django 6.1), nor whether they refer to the object itself or to
something else that goes with it.

- **One that only loses its reference is refused** (`SET_NULL`, `SET_DEFAULT`, `SET()`).
  Change such objects before that, in a block of their own.
- **So is any other that your code or a signal deletes.** Name them all. To delete a
  project with the documents in it, for example, give the block
  `Document.objects.filter(project=project)`, and delete the project inside of it.
- **Not more than 10,000 objects** can go with those that you name.

### What a block refuses

- **Other objects of the model need a block of their own.** If your code creates,
  changes or deletes one without that, the write is refused, and the log names the
  line that did it. The same happens to a new document for which a client has sent
  the key of a stored one. A block can be inside another.
- **A statement has to say which objects it changes, by their keys.** Those of
  `save()`, `delete()` and `bulk_update()` do, and `filter(pk=...).update(...)`
  does. Any other that writes to the table of the model raises `RuntimeError`
  before it is sent: an `update()` of all drafts, a `bulk_create()`, SQL of your
  own unless the key is one of its parameters. Give the block a
  [queryset](#several-objects-at-once) of the drafts, and it decides each. If nobody has
  to decide what such statements do to other objects, say `allow_bulk=True`. What they do
  to the objects that you name is decided all the same, as their rows are read again.
- **Packages that keep a tree or an order** in the table move other rows with such
  statements. If the code of a block has django-mptt, django-treebeard or
  django-ordered-model do that, the block needs `allow_bulk=True`.
- **Only Django ends the transaction.** A `COMMIT` that you send as text would
  store what nobody has decided yet, so it raises `RuntimeError`. The same goes
  for creating or changing a table with MySQL, MariaDB or Oracle: they
  [store the transaction before that](https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html).

### What else to know

- **An object of a subclass is one of the model, too**, with everything that the
  subclass has in a table of its own. What the block changes there is in
  [`changed`](#what-the-policies-can-ask), even if you name the object as one of the
  parent class. If the block makes an employee a manager, or ends that, `changed` has
  all that `Manager` adds, and at least the pointer `employee_ptr`.
- **What the database does to other rows by itself is not seen**: by a trigger, a
  rule, a function, a statement that was prepared before, or a foreign key with an
  `ON DELETE` that the model does not name. Neither is what does not go through
  Django's cursors: `cursor.callproc()`, psycopg's `cursor.copy()`, and all that your
  code sends over the connection of the driver.
- **It is tested with SQLite, PostgreSQL, MySQL and MariaDB.** It can read the
  statements that Django makes for Oracle, SQL Server and CockroachDB, but no test
  has run on one of these.
- **Nobody decides on objects of other models.** Give each its own block and
  schema, and leave a form the rows that the user may refer to
  ([a filter for a field](frameworks.md#lists-and-objects)). That includes the shares and
  the members of an object that the block does not name: it does not notice what your code
  does to them.
- **Only the database is rolled back.** Send mail and start tasks in
  `transaction.on_commit()`, which runs only for a write that stays. A MySQL
  table without transactions (MyISAM) keeps what was refused.
- **The audit sink hears of a denial after the rollback**, so that one that
  writes to the same database keeps it. With `ATOMIC_REQUESTS` the request is one
  transaction, and what the sink wrote goes with it when the request fails. Write
  the audit trail somewhere else. Of an allow the sink hears before the commit, so if
  it changes the object then, such as a counter, the block decides that too, and the
  sink hears of it again.
- **The [route audit](route-audit.md) cannot see a block inside a view.** Put
  `@checks_inside("document:update")` on the view, and it is listed as declared.
- The block is synchronous, as Django's transactions are. In an asynchronous
  view run it in `sync_to_async()`.

## Django REST Framework

Say which actions of the view write. Its handler becomes the block, and neither
that nor the serializer changes:

```python
from rest_framework.viewsets import ModelViewSet

from access_gate.adapters.drf import (
    AccessGatePermission,
    AccessGateViewMixin,
    filtered_action,
    object_action,
    write_action,
)


class DocumentViewSet(AccessGateViewMixin, ModelViewSet):
    queryset = Document.objects.all()
    serializer_class = DocumentSerializer
    permission_classes = [AccessGatePermission]
    access_gate_authorizer = authorizer
    access_gate_schema = DOCUMENTS
    access_gate_hidden_without = "document:read"
    access_gate_actions = {
        "list": filtered_action("document:read"),
        "create": write_action("document:create"),
        "retrieve": object_action("document:read"),
        "update": write_action("document:update"),
        "partial_update": write_action("document:update"),
        "destroy": write_action("document:delete", deletes=True),
    }
```

`get_object()` locks the object and decides it as it is stored. A `create()` names
no object, and each document that it stores is decided. `write_action()` takes
`deletes=True` and `allow_bulk=True` as `writing()` does, and decides
[what goes with a deleted object](#deletes), too. A denial is answered as
any other of the view is, so a caller who may not know of the object gets a 404,
and someone who is not signed in a 401 if the view has a way to do that. A request
that fails validation stores nothing and is not audited.

If people create documents of their own, set the owner in `perform_create()`, as
you would anyway: `serializer.save(owner=self.request.user)`. The policies are
asked about what is stored then, so `OwnerPolicy` allows it.

An action of your own works the same. One that stores something although nobody
decided it, because it did not call `get_object()`, is undone, answered with a
403 and logged. For one that reads one document and creates another, use
`object_action("document:read")` and put the create into
`self.access_gate_authorizer.writing(...)`. For one that changes several, use
`filtered_action("document:read")`, and give `writing()` those that are chosen of
`self.filter_queryset(self.get_queryset())`.

## SQLAlchemy

In FastAPI, Starlette and Flask, or without any of them. The classes of SQLModel
are SQLAlchemy's, and work the same.

### FastAPI and Flask

`require_write()` guards a route as `require()` does, and gives the handler a
write. What the handler stores, it stores in a block of that. In FastAPI:

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from pydantic import BaseModel

from access_gate.adapters.fastapi import FastAPIAuthorizer
from access_gate.adapters.sqlalchemy import GuardedWrite, columns_schema

DOCUMENTS = columns_schema(
    {"owner_id": Document.owner_id, "tenant_id": Document.tenant_id, "status": Document.status},
    kind="document",
    text=["owner_id"],
)
authorizer = FastAPIAuthorizer(engine, current_subject)
app = FastAPI()

may_update = authorizer.require_write(
    "document:update", DOCUMENTS, hidden_without="document:read"
)
Update = Annotated[GuardedWrite, Depends(may_update)]
Create = Annotated[GuardedWrite, Depends(authorizer.require_write("document:create", DOCUMENTS))]


class Changes(BaseModel):
    title: str | None = None
    status: str | None = None
    tenant_id: str | None = None


@app.patch("/documents/{document_id}")
async def update_document(document_id: int, changes: Changes, write: Update, database: Database):
    async with write(database, Document, document_id) as document:
        for name, value in changes.model_dump(exclude_unset=True).items():
            setattr(document, name, value)
    await database.commit()
    return {"id": document.id, "title": document.title}


@app.post("/documents", status_code=201)
async def create_document(changes: Changes, write: Create, database: Database):
    document = Document(**changes.model_dump(exclude_unset=True))
    async with write(database):
        database.add(document)
    await database.commit()
    return {"id": document.id, "title": document.title}
```

`Database` is a dependency for an `AsyncSession`, with `expire_on_commit=False` as
SQLAlchemy advises. With a `Session` the handler is a plain function, and the
block a `with`. In plain Starlette, `async with
asynccontextmanager(may_update)(request) as write:` gives you the write.

In Flask the decorator goes below the route, and the view gets the keyword argument
`write`. The `database` is a `Session` or a `scoped_session`, such as `db.session`
of Flask-SQLAlchemy:

```python
from flask import Flask, jsonify, request

from access_gate.adapters.flask import FlaskAuthorizer

authorizer = FlaskAuthorizer(engine, current_subject)
app = Flask(__name__)


@app.patch("/documents/<int:document_id>")
@authorizer.require_write("document:update", DOCUMENTS, hidden_without="document:read")
def update_document(document_id, write):
    with write(database, Document, document_id) as document:
        for name in ("title", "status", "tenant_id"):
            if name in request.json:
                setattr(document, name, request.json[name])
    database.commit()
    return jsonify(id=document.id, title=document.title)


@app.delete("/documents/<int:document_id>")
@authorizer.require_write(
    "document:delete", DOCUMENTS, deletes=True, hidden_without="document:read"
)
def delete_document(document_id, write):
    with write(database, Document, document_id) as document:
        database.delete(document)
    database.commit()
    return "", 204
```

`write(session, Document, key)` names an object by its key, `write(session,
document)` one that the session has already, and `write(session)` none: that is
for what the block creates. [The schema](filtering.md#sqlalchemy) is the one that
filters your lists. The block does the rest:

1. It makes a savepoint, and locks the row of the object that you name, where the
   database can do that.
2. It decides the action on the row, and gives you the object as the row has it.
   If there is none, the answer is a 404. With `hidden_without="document:read"` it
   is a 404 as well for someone who may not read the document.
3. It runs your code.
4. It flushes the session and reads the row again, and decides the action on what
   is there now, a change by an event or a trigger included. Without an object
   that you name, it decides each one that your code has created.
5. It keeps the write, or undoes the block. What the transaction did before stays,
   and to commit it is up to you.

A denial is audited, and answered as `require()` answers one, by the authorizer's
denial handler if it has one.

### Deletes with SQLAlchemy

A block with `deletes=True` may delete objects: the one that you name, and others.
Each is decided with the action of the write, as it was stored before the block, and
has a record of its own in the audit trail. If the policies deny one, all of them
stay.

That includes what goes with an object. If you delete a folder, the folders in it go
too, and one of these can belong to someone else. It makes no difference whether the
session deletes them (`cascade="all, delete-orphan"`) or the database does so by itself
(`ForeignKey("folder.id", ondelete="CASCADE")`), nor whether they go with a folder or
with the project that they are in.

Name no object to delete several, here in Flask:

```python
from sqlalchemy import select


@app.delete("/trash")
@authorizer.require_write("document:delete", DOCUMENTS, deletes=True)
def empty_trash(write):
    with write(database):
        for document in database.scalars(select(Document).where(Document.status == "trash")):
            database.delete(document)
    database.commit()
    return "", 204
```

- **One that is only changed is refused**: by your code, by the database because of a
  delete (`SET NULL`, `SET DEFAULT`) or a new key (`ON UPDATE CASCADE`), or by the
  session, which empties the foreign key if a relationship has no cascade for deletes.
  Change such objects before that, in a block of their own.
- **The classes have to name the rule**, with `ondelete` and `onupdate`. What only the
  database knows of is not seen, and neither are rows that its row security hides from
  the session.
- **A statement for other rows has to name them by their keys**, if objects of the
  table go with these. `delete(Project).where(Project.id == project_id)` does. One that
  finds projects by their name does not, nor does an SQL text, and either raises
  `RuntimeError`. If nobody has to decide what the database does to the folders then,
  say `allow_bulk=True`.
- **What is linked to an object counts as it was before the block**, even if your code
  deletes that first. Where it cannot be told any more, since an SQL text has changed
  the linked rows for example, the delete raises `RuntimeError`. Delete the object
  before them.
- **The rows on the way are read and locked**, so that nobody adds another meanwhile.
  The application needs the right to do that, in PostgreSQL `SELECT` and `UPDATE`. A
  block decides 10,000 objects at most.

### What else to know with SQLAlchemy

- **Change the object in the block**, not before it and not after it. If the
  session holds changes of such an object, or has flushed some in the same
  transaction, the block could no longer tell what was stored, and raises
  `RuntimeError`. What you change after the block, nobody decides.
- **Other objects of the table need a block of their own.** One that your code
  creates or changes without a block for it is refused, and so is one that it deletes
  in a block without `deletes=True`. The mistake is logged. A block can be inside
  another, and one write can open as many as you need.
- **A bulk statement is not sent.** An `update()`, an `insert()`, a `delete()` or
  an SQL text that writes to the table, or to that of a subclass, raises
  `RuntimeError` in a block. So it does if an event of the session sends it, such as
  `before_flush`. If nobody has to decide what such statements do to other objects,
  say `allow_bulk=True`. What they do to the object that you name is decided all the
  same.
- **Only the session ends the transaction.** `session.commit()` in a block is
  decided before it happens, and what your code changes after that needs another
  block. A `COMMIT` that you send as text would store what nobody has decided yet, so
  it raises `RuntimeError`. The same goes for creating or changing a table with MySQL,
  MariaDB or Oracle: they
  [store the transaction before that](https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html).
- **What the session is not told of is not decided**: what a trigger, a procedure of
  the database or an event of a mapper does to other rows, what another connection
  stores, and a `commit()` of the driver's own connection.
- **What an event of the session stores with the `commit()` is decided, too**, after
  it: what it changes of an object, or adds for one. If it sends a statement by then
  that may change what was decided, that raises `RuntimeError`.
- **Rows of other tables are read, and not decided.** The block reads what
  [`related()`](filtering.md#sqlalchemy) takes from them, before and after. It does so
  with [what is linked to the object](#what-the-policies-can-ask) if your code writes
  to one of those tables, which the application needs the right to read then. Who may
  change such rows is a decision of its own, with a schema for them. What is linked to an
  object that the block does not name is not even noticed.
- **It has to be possible to undo the block.** A connection in autocommit mode is
  refused, and so is a session that chooses a database for each object. A MySQL
  table without transactions (MyISAM) keeps what was refused. Python's SQLite
  driver begins a transaction only with the first change, unless you
  [turn that off](https://docs.sqlalchemy.org/en/20/dialects/sqlite.html#enabling-non-legacy-sqlite-transactional-modes-with-the-sqlite3-or-aiosqlite-driver).
  Until then the end of a block that comes first in its transaction stores the
  change, and a `rollback()` after it does not undo that.
- **Only the database is undone.** Send mail and start tasks after the `commit()`.
- **The audit sink hears of a denial after the block is undone.** One that writes
  with the session of the request still loses it if the request then ends without a
  `commit()`. Give it a session of its own. If it has to share that of the request,
  let it `add()` its events and do no more: a `commit()` there is refused, and the
  write with it.
- **The [route audit](route-audit.md) lists such a route**, as one whose handler
  stores in a block of the write it is given. That it does so is for a test to
  show: one with a request that names another tenant.

### Without a framework

In a worker, a script or a GraphQL resolver, make the write yourself:

```python
from access_gate.adapters.sqlalchemy import GuardedWrite


def archive(session, subject, document_id):
    write = GuardedWrite(engine, subject, "document:update", DOCUMENTS)
    with write(session, Document, document_id) as document:
        document.status = "archived"
    session.commit()
```

A denial raises `AuthorizationDenied`, and an object that is not there
SQLAlchemy's `NoResultFound`. With an `AsyncSession` it is `async with`, and your
policies and the audit sink run on the event loop. A write is for one subject and
one action, and one release of the policies decides all of it, so make it when
you need it and do not keep it.

## Another store

`check_write()` decides both states of a resource that you give it, and it is up
to you to read them, to see that nobody changes the object meanwhile, and to undo
the write or not to make it. With MongoDB in Flask:

```python
from flask import abort

from access_gate import Resource


def resource_of(note):
    facts = {name: note[name] for name in ("owner_id", "tenant_id")}
    return Resource("note", note["_id"], facts)


@app.patch("/notes/<note_id>")
def update_note(note_id):
    before = notes.find_one({"_id": note_id})
    if before is None:
        abort(404)
    sent = {name: request.json[name] for name in ("title", "tenant_id") if name in request.json}
    after = {**before, **sent, "version": before["version"] + 1}
    decision = authorizer.check_write(
        "note:update", before=resource_of(before), after=resource_of(after), changed=list(sent)
    )
    if not decision.allowed:
        abort(403)
    # Only over what was decided: somebody else can have changed it by now.
    stored = notes.replace_one({"_id": note_id, "version": before["version"]}, after)
    if not stored.matched_count:
        abort(409)
    return jsonify(id=note_id, title=after["title"])
```

For a new note, `before` is `None` and `changed` is left out. In FastAPI it is
`await authorizer.check_write(request, "note:update", before=..., after=...)`,
in Django `authorizer.check_write(request, ...)` and in an asynchronous view
`await authorizer.acheck_write(request, ...)`. Without a framework it is the
engine's own `engine.authorize_write(subject, action, before, after)`, and
`engine.enforce_write()` raises `AuthorizationDenied` instead of returning a
denial.

## What the policies can ask

A policy reads the resource in the state that is being decided. So a rule about
the resource holds before the write and after it: with `OwnerPolicy`, a document
stays with its owner. Two attributes of the action say more:

| | In both decisions | |
| --- | --- | --- |
| `action.attributes.previous` | The attributes of the resource as it is stored | `ActionAttribute("previous.owner_id")` |
| `action.attributes.changed` | The names of what the write changes, and nothing yet when the stored state is decided | `ActionAttribute("changed")` |

`changed` has the attributes that differ, and `id` if the identifier does. A block
for Django or SQLAlchemy adds what the schema does not name: the other fields of the
model, such as a title, and its relations to many rows. With `check_write()` you name
those in `changed=`.

- **In Django** a many-to-many relation has changed if a row that links the two
  differs, however your code does that: with `team.members.add()`, by creating a
  `Membership`, by giving one another role, or by deleting a member. If there are
  more than 10,000 such rows, the relation counts as changed by any statement that
  writes to their table. If the schema has the keys of the relation as an attribute,
  `changed` has that name, and the relation's as well if its rows hold more than the
  two keys. Rows that point to the object with a foreign key, and are no part of such a
  relation, are objects of their own.
- **With SQLAlchemy** a relationship to many rows has changed if there are others behind
  it than before, however your code does that: with `team.members.append()`, by
  creating a `Membership`, by a statement, by deleting a member, or by a cascade that
  the foreign keys of your models name (`ondelete`, `onupdate`).
  - Rows that link two objects count with all that they hold, such as a role: those of
    a `secondary` table, and association objects. Those are the objects of a class whose
    primary key or unique constraint consists of foreign keys, such as `team_id` and
    `person_id`.
  - Of other objects it counts which ones they are. What changes in them needs a
    decision of its own, or an attribute such as `related(Team.members, Member.role)`.
  - A relationship with `viewonly=True` is told like any other, so a list of what may
    change names it, too. If there are more than 10,000 rows, a relationship counts as
    changed by any statement that may change them.
- **A field that changes with every write** is left out if the model says so: one with
  `auto_now` in Django, one with `onupdate` and the `version_id_col` in SQLAlchemy. If
  your own code sets it, as some do with a version number, it is in `changed`, and a
  list of what may change has to name it.

```python
from access_gate import (
    SUBJECT_ID,
    ActionAttribute,
    AttributePolicy,
    Effect,
    MissEffect,
    ResourceAttribute,
)

UPDATE = {"document:update"}
CHANGED = ActionAttribute("changed")
WAS, IS = ActionAttribute("previous.status"), ResourceAttribute("status")

# Owners change the title and the status of what is theirs, and may give it away.
owners = AttributePolicy(
    ActionAttribute("previous.owner_id").equals(SUBJECT_ID)
    & CHANGED.subset_of(["title", "status", "owner_id"]),
    actions=UPDATE,
    on_no_match=MissEffect.ABSTAIN,
    name="owners",
)

# A draft goes to review, and from there back or out. Nothing else happens to a status.
steps = AttributePolicy(
    CHANGED.contains("status")
    & ~(WAS.equals("draft") & IS.equals("review"))
    & ~(WAS.equals("review") & IS.is_in(["draft", "published"])),
    match_effect=Effect.DENY,
    actions=UPDATE,
    on_no_match=MissEffect.ABSTAIN,
    name="status-steps",
)
```

- **Who may give something away?** `OwnerPolicy` says nobody, since the document
  would no longer be theirs. A rule that reads `previous.owner_id` says the owner.
- **In an allow rule, `changed` is a list of what may change**: `subset_of`. In a
  deny rule it is what may not: `contains` or `intersects`. Both are right for the
  stored state too, of which nothing is changed yet.
- **Give such a rule its `actions`.** A create has neither attribute, and nor has a
  read or a delete. A rule that asks for one that is missing cannot be
  evaluated, and denies.
- **A filter has neither, too.** A [list](filtering.md) is about no write, so
  such a rule cannot be evaluated for it, and a filter of `document:update` finds
  nothing. Filter by the action that the list is for, such as `document:read`.

### One's own account

Django's user model has fields that give rights: `is_staff`, `is_superuser`,
`groups`. A form or a serializer with `fields = "__all__"` takes them from
whoever sends them. Say which fields people may change of their own account, and
nothing else can be changed that way, whatever the form lets through:

```python
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render

from access_gate import RESOURCE_ID, AuthorizationEngine
from access_gate.observability import LoggingAuditSink

ACCOUNTS = model_schema(get_user_model(), kind="account", attributes={})

own_account = AttributePolicy(
    RESOURCE_ID.equals(SUBJECT_ID)
    & CHANGED.subset_of(["first_name", "last_name", "email"]),
    actions={"account:update"},
    on_no_match=MissEffect.ABSTAIN,
    name="own-account",
)
engine = AuthorizationEngine([own_account], audit_sink=LoggingAuditSink())
authorizer = DjangoAuthorizer(engine)


@login_required
def update_account(request):
    form = AccountForm(request.POST, instance=request.user)
    if form.is_valid():
        with authorizer.writing(request, "account:update", ACCOUNTS, request.user):
            form.save()
        return redirect("/account/")
    return render(request, "account.html", {"form": form})
```

A request that adds `is_superuser=on` gets a 403, and the log line of the denial
names the field. In REST framework it is `write_action("account:update")`, with a
`get_object()` that passes `self.request.user` to `check_object_permissions()` and
returns it.

### Buttons for one document

To show the buttons that apply to one document, ask about it as it is:

```python
buttons = engine.permitted_actions(
    subject,
    ["document:update", "document:delete"],
    resource,
    action_attributes={"changed": (), "previous": resource.attributes},
)
```

## Tests and proofs

`write_requests()` returns the requests that a write is decided on, the stored
state first. Use them in a [table of cases](testing-policies.md) and with
`engine.explain()`:

```python
from access_gate import Resource, Subject, write_requests
from access_gate.testing import PolicyCase, assert_policy_cases

ada = Subject("7", attributes={"tenant_id": "acme"})
mine = {"owner_id": "7", "tenant_id": "acme", "status": "draft"}
before = Resource("document", "1", mine)


def test_a_document_stays_in_its_tenant():
    moved = Resource("document", "1", {**mine, "tenant_id": "globex"})
    stored, written = write_requests(ada, "document:update", before, moved)
    assert_policy_cases(engine, [
        PolicyCase(stored, allowed=True),
        PolicyCase(written, allowed=False, policy="tenant_boundary"),
    ])


def test_a_draft_is_not_published_without_a_review():
    published = Resource("document", "1", {**mine, "status": "published"})
    decision = engine.authorize_write(ada, "document:update", before, published)
    assert not decision.allowed and decision.policy == "status-steps"
```

[A proof](policy-proofs.md) covers every write at once. It is about one request at
a time, and each state of a write is one. So state the rule about the resource
and the subject, and it holds for both:

```python
from access_gate import ResourceAttribute, SubjectAttribute
from access_gate.proofs import Invariant, prove

report = prove(engine, [
    Invariant(
        "no write moves a document out of its tenant, or into another",
        expect="deny",
        actions={"document:create", "document:update"},
        when=ResourceAttribute("tenant_id").not_equals(SubjectAttribute("tenant_id")),
    ),
])
assert report.ok, [result.to_dict() for result in report.results if not result.proved]
```

An invariant that compares `resource.tenant_id` with `previous.tenant_id` gets a
counterexample instead. It is a request that no write leads to, because the
decision on the stored state denies it before.

If you [declare what a request holds](request-schema.md#actions-that-write), say
`"writes": true` of the action. The linter then finds a misspelled name in
`previous`, and in `changed` if you list the names there are.

## What is recorded

Each object that is written is one decision for the audit sink: the denial, or
the allow of what is stored now, or of what was if the object is deleted. An allow is
recorded before the transaction is committed, so it stays in the trail if the
database then refuses the commit. If something changes the object between the two, there
is a second one: an audit sink that writes in the same transaction, or an event of a
SQLAlchemy session. One that changes it with each decision raises `RuntimeError`. The
metadata of a decision have `resource_state`, which is `"stored"` or `"written"`, and
[the log line](observability.md#a-log-line-for-each-decision) has that and the
names in `changed`. No value that was stored is logged, before or after. A denial
with `"written"` is someone who may change the resource and tried to make
something of it that they may not:
[a rule for your SIEM](siem.md#rules-to-start-with).

Someone whom the policies allow to create nothing at all, whatever it is, is
refused before your code runs. That is audited too, about a resource without an
identifier. With SQLAlchemy the same holds for every action, before there is a
block.

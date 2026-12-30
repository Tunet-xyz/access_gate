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

What else to know:

- **Other objects of the model need a block of their own.** One that your code
  saves without having named it is refused, and the mistake is logged. That is
  what happens when a client sends the key of a stored document for a new one.
  A block can be inside another.
- **Do not let clients choose the key of an object of a subclass** that has a
  table of its own. If the parent class has a row with that key, Django changes
  the row and says that it has created an object. A block looks for such a row
  and refuses the write, but not for one that somebody else stores in the same
  moment. If the key has to come from a client, save with
  `force_insert=(Document,)` (Django 5.0 or later), and the database refuses it.
- **It sees what Django sends signals for when an object is saved.**
  `QuerySet.update()`, `bulk_create()`, `bulk_update()` and raw SQL send none.
  What they do to the object that you name is decided, as its row is read again.
  What they do to other rows is not, and neither is the delete of another object.
- **Objects of other models are not looked at.** Give each its own block and
  schema, and leave a form the rows that the user may refer to
  ([a filter for a field](frameworks.md#lists-and-objects)).
- **Only the database is rolled back.** Send mail and start tasks in
  `transaction.on_commit()`, which runs only for a write that stays. A MySQL
  table without transactions (MyISAM) keeps what was refused.
- **A delete stores nothing.** Decide it on the stored object, as an action of
  its own. A block in which the object disappears is refused.
- **The audit sink hears of a denial after the rollback**, so that one that
  writes to the same database keeps it. With `ATOMIC_REQUESTS` the request is one
  transaction, and what the sink wrote goes with it when the request fails. Write
  the audit trail somewhere else.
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
        "destroy": object_action("document:delete"),
    }
```

`get_object()` locks the object and decides it as it is stored. A `create()` names
no object, and each document that it stores is decided. A denial is answered as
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
`self.access_gate_authorizer.writing(...)`.

## Flask, FastAPI and anything else

`check_write()` decides both states of a resource that you give it, and it is up
to you to read them, to hold the row meanwhile, and to undo the write. With
SQLAlchemy in Flask:

```python
from flask import Flask, abort, jsonify, request
from sqlalchemy import inspect

from access_gate.adapters.flask import FlaskAuthorizer
from access_gate.adapters.sqlalchemy import columns_schema

DOCUMENTS = columns_schema(
    {"owner_id": Document.owner_id, "tenant_id": Document.tenant_id, "status": Document.status},
    kind="document",
    identifier=Document.id,
    text=["owner_id"],
)
authorizer = FlaskAuthorizer(engine, current_subject)
app = Flask(__name__)


def resource_of(document):
    stored = {name: getattr(document, name) for name in DOCUMENTS.attributes}
    return DOCUMENTS.resource(stored, document.id)


@app.patch("/documents/<int:document_id>")
def update_document(document_id):
    # Locked, and read again even if the session has it already.
    document = database.get(Document, document_id, with_for_update=True, populate_existing=True)
    if document is None:
        abort(404)
    before = resource_of(document)
    for name in ("title", "status", "owner_id", "tenant_id"):
        if name in request.json:
            setattr(document, name, request.json[name])
    changed = [part.key for part in inspect(document).attrs if part.history.has_changes()]
    database.flush()
    database.refresh(document)
    decision = authorizer.check_write(
        "document:update", before=before, after=resource_of(document), changed=changed
    )
    if not decision.allowed:
        database.rollback()
        abort(403)
    database.commit()
    return jsonify(id=document.id, title=document.title)
```

For a new document, `before` is `None` and `changed` is left out. In FastAPI it is
`await authorizer.check_write(request, "document:update", before=..., after=...)`,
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

`changed` has the attributes that differ, and `id` if the identifier does. In
Django it also has the fields of the model that the schema does not name, such as a
title, and the relations to many rows that got or lost one. Elsewhere you name
those in `changed=`.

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
the allow of what is stored now. Its metadata have `resource_state`, which is
`"stored"` or `"written"`, and
[the log line](observability.md#a-log-line-for-each-decision) has that and the
names in `changed`. No value that was stored is logged, before or after. A denial
with `"written"` is someone who may change the resource and tried to make
something of it that they may not:
[a rule for your SIEM](siem.md#rules-to-start-with).

Someone whom the policies allow to create nothing at all, whatever it is, is
refused before your code runs. That is audited too, about a resource without an
identifier.

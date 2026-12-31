# Django REST Framework, FastAPI, Starlette and Flask

The engine knows nothing about HTTP. An adapter turns a request into an
`AuthorizationRequest` (who, which action, which resource, in what context),
asks the engine, and refuses the request when the answer is not an allow. The
Django adapter is described in the [README](../README.md); this page covers
the others.

All adapters share these rules:

- **Default deny.** An endpoint whose action no policy allows is refused, and so
  is one that is missing its configuration.
- **The client learns nothing.** A denial is a plain 403. The reason and the
  deciding policy go to the audit sink only.
- **Every decision is audited**, through the engine.
- **A list is guarded too.** [`require_filter()`](#lists), or in Django REST
  Framework [`filtered_action()`](#lists-and-objects), refuses who has no
  access and gives the view the rows that the policies allow.
- **A write is decided on what it stores, too**, if you use what
  [the adapter has for it](#writes). Otherwise someone who may change a document
  can also move it to another tenant, when the request may name one.
- **Resolver failures follow `resolver_error_mode`.** `ErrorMode.RAISE` (the
  default) lets an exception from your subject or resource resolver propagate
  as a server error. `ErrorMode.DENY` turns it into a denial recorded under the
  policy `access_gate.resolver`, with the exception's type name and nothing
  else. A resolver may still answer deliberately with the framework's own 404.
- **Session evidence is picked up where SessionArmor puts it**:
  `request.session_assurance` (Django and DRF), `request.state.session_assurance`
  (FastAPI and Starlette), `flask.g.session_assurance` (Flask). Add a
  `SessionAssurancePolicy` and a request without a verified session is denied.

## Django REST Framework

```bash
pip install "AccessGate[drf]"
```

```python
from rest_framework.viewsets import GenericViewSet

from access_gate import Resource
from access_gate.adapters.django import DjangoAuthorizer
from access_gate.adapters.drf import AccessGatePermission, AccessGateViewMixin, object_action

authorizer = DjangoAuthorizer(engine)


class ReportViewSet(AccessGateViewMixin, GenericViewSet):
    permission_classes = [AccessGatePermission]
    access_gate_authorizer = authorizer
    access_gate_actions = {
        "list": "report.list",
        "create": "report.create",
        "retrieve": object_action("report.read"),
        "partial_update": object_action("report.update"),
    }

    def get_access_gate_resource(self, report) -> Resource:
        return Resource("report", str(report.pk), {"owner_id": str(report.owner_id)})
```

`access_gate_actions` maps each ViewSet action to an AccessGate action. On a
plain `APIView` the keys are lower-case HTTP methods (`"get"`, `"post"`,
`"head"`). An action or method with no entry is denied.

- A plain string is decided once, before the view runs, with no resource.
- `object_action("...")` is decided for the object, with the resource from
  `get_access_gate_resource(obj)`. DRF asks for that decision when the view
  calls `get_object()` (or `check_object_permissions()` directly).

**Use the mixin on every view.** It refuses what nobody decided, and logs the
mistake:

- **The permission class is missing.** `access_gate_actions` lists an action and
  `AccessGatePermission` did not decide it, or denied it and another permission
  let the request through. The mixin answers 403 before the view runs. An action
  that is not listed stays as public as its own permission makes it, as with
  `@action(permission_classes=[AllowAny])`.
- **The view never asked about the object.** DRF only checks object permissions
  when the view asks. A view that handles `retrieve` without calling
  `get_object()` would otherwise answer with no decision at all. The mixin
  replaces that answer with a 403.

The second is a safety net, not the control: by then the view has run, so
anything it did besides database writes under `ATOMIC_REQUESTS` has happened. Call
`get_object()` before acting on an object. The permission class denies an object
action on a view without the mixin, before the view runs.

List the mixin before the DRF class; the other order raises `TypeError` when the
class is created.

Things to know:

- If a report can be without an owner, pass `None` for it. `str(None)` is the
  text `None`, which is an owner like any other.
- The object is loaded before it is decided, so a caller who would be denied
  can tell a missing object (404) from a forbidden one (403), unless the view
  says that [some objects are hidden](#lists-and-objects).
- One allowed object decision settles the request. A view that loads a second
  object must call `check_object_permissions()` for it too.
- Do not combine `AccessGatePermission` with another permission using `|`. DRF
  would let the other one grant what AccessGate denied. The mixin refuses that,
  and nothing does on a view without it.
- DRF's `OPTIONS` metadata and the browsable API ask whether the caller could
  use the view's other methods. On a generic view those probes are decided and
  audited like real requests, so the audit trail can show decisions for actions
  the caller did not attempt.
- A misconfigured view (no authorizer, no mapping, no resource method) is
  denied and logged at ERROR on `access_gate.adapters.drf`.

### Lists and objects

In AccessGate 1.3 or later. One schema says what the resource of a row is
([the schema](filtering.md#the-schema)), and the view uses it for its lists and
for its objects:

```python
from rest_framework.viewsets import ModelViewSet

from access_gate.adapters.django_orm import model_schema
from access_gate.adapters.drf import (
    AccessGatePermission,
    AccessGateViewMixin,
    filtered_action,
    object_action,
    write_action,
)

DOCUMENTS = model_schema(
    Document,
    kind="document",
    attributes={"owner_id": "owner", "status": "status"},
    text=["owner_id"],
)


class DocumentViewSet(AccessGateViewMixin, ModelViewSet):
    queryset = Document.objects.all()
    serializer_class = DocumentSerializer
    permission_classes = [AccessGatePermission]
    access_gate_authorizer = authorizer
    access_gate_schema = DOCUMENTS
    access_gate_hidden_without = "document.read"
    access_gate_actions = {
        "list": filtered_action("document.read"),
        "create": write_action("document.create"),
        "retrieve": object_action("document.read"),
        "update": write_action("document.update"),
        "partial_update": write_action("document.update"),
        "destroy": write_action("document.delete", deletes=True),
    }
```

- **`filtered_action("...")`** is for a list. A caller who has no access is
  refused before the view runs ([who gets a list](filtering.md#who-gets-a-list)).
  For the others the mixin's `filter_queryset()`, which DRF's `list()` calls,
  leaves the rows for which the policies allow the action. Search, ordering, the
  pages and their count see only these. A `list()` of your own calls
  `self.filter_queryset(...)` as DRF's does, also in a plain `APIView`. One that
  forgets it answers with a 403, and the mistake is logged. So does one whose
  answer comes from a cache (`cache_page()` on `list()`), as nothing says for
  whom it was made.
- **`write_action("...")`** is for what creates, changes or deletes an object. It
  is decided on the object as it is stored, when the view calls `get_object()`, and
  once the handler is done on what that has stored. `deletes=True` lets the handler
  delete the object, and what goes with it is decided, too. Neither the handler nor the
  serializer changes, and a denial undoes everything they stored
  ([deciding what a write stores](writes.md)).
- **`access_gate_schema`** takes the place of `get_access_gate_resource(obj)`. A
  view that has that method too uses it for its objects.
- **`access_gate_hidden_without`** names the action without which nobody learns
  that an object exists. An object that the caller may not read is answered like
  one that does not exist, whatever the request wanted with it: a 404 with the
  same body. Someone who may read it and not change it gets the 403. The audit
  sink sees the denial in both cases.

**What a request refers to needs a filter as well.** A serializer looks up
`{"project": 12}` among all projects. A caller could put a document into another
tenant's project, or find out which ones there are. Leave the field the rows that
the caller may use:

```python
from rest_framework.serializers import ModelSerializer

from access_gate.adapters.django_orm import filter_queryset, model_schema

PROJECTS = model_schema(Project, kind="project", attributes=["tenant_id"])


class DocumentSerializer(ModelSerializer):
    class Meta:
        model = Document
        fields = ["id", "status", "project"]

    def get_fields(self):
        fields = super().get_fields()
        request = self.context["request"]
        rows = authorizer.resource_filter(request, "project.use", PROJECTS)
        fields["project"].queryset = filter_queryset(Project.objects.all(), rows)
        return fields
```

Another tenant's project is now the same validation error as one that does not
exist.

## FastAPI and Starlette

```bash
pip install "AccessGate[fastapi]"
```

```python
from fastapi import Depends, FastAPI, HTTPException, Request

from access_gate import Decision, Resource, Subject
from access_gate.adapters.fastapi import FastAPIAuthorizer


def subject(request: Request) -> Subject:
    user = getattr(request.state, "user", None)
    if user is None:
        return Subject("", authenticated=False)
    return Subject(str(user.id), roles=frozenset(user.roles))


async def report_resource(request: Request) -> Resource:
    report = await load_report(request.path_params["report_id"])
    if report is None:
        raise HTTPException(status_code=404)
    return Resource("report", report.id, {"owner_id": report.owner_id})


authorizer = FastAPIAuthorizer(engine, subject)
app = FastAPI()


@app.get("/reports", dependencies=[Depends(authorizer.require("report.list"))])
async def list_reports(): ...


@app.get("/reports/{report_id}")
async def read_report(
    report_id: str,
    decision: Decision = Depends(
        authorizer.require("report.read", resource_resolver=report_resource)
    ),
): ...
```

`authorizer.require(action, resource_resolver=None)` returns a dependency. It
returns the allowing `Decision`, or raises `HTTPException(403)` so the handler
does not run. `await authorizer.check(request, action, resource=...)` returns
the decision inside a handler without raising.

There is no default subject resolver, because FastAPI has no convention for
the current user. Resolvers may be plain functions or coroutine functions. A
plain function runs on the event loop, so it must not block. The engine (your
policies and audit sink) runs in the thread pool; pass `engine_in_thread=False`
when both are fast and never block.

The adapter uses only Starlette's request, exception and thread pool, so it
works in a plain Starlette application: `await authorizer.require("x")(request)`.
It guards HTTP routes, not WebSocket routes.

## Flask

```bash
pip install "AccessGate[flask]"
```

```python
from flask import Flask, abort, g

from access_gate import Resource, Subject
from access_gate.adapters.flask import FlaskAuthorizer


def subject() -> Subject:
    user = getattr(g, "user", None)
    if user is None:
        return Subject("", authenticated=False)
    return Subject(str(user.id), roles=frozenset(user.roles))


def report_resource(report_id: str) -> Resource:
    report = load_report(report_id)
    if report is None:
        abort(404)
    return Resource("report", report.id, {"owner_id": report.owner_id})


authorizer = FlaskAuthorizer(engine, subject)
app = Flask(__name__)


@app.get("/reports/<report_id>")
@authorizer.require("report.read", resource_resolver=report_resource)
def read_report(report_id: str): ...
```

Put `@authorizer.require(...)` below the route decorator, so the route
registers the guarded view. A denial calls `abort(403)`. The resource resolver
receives the view's URL arguments by keyword. `authorizer.check(action,
resource=...)` returns the decision inside a view. Resolvers are synchronous;
async views are supported.

## Lists

In AccessGate 1.3 or later. `require_filter(action, schema)` guards a view that
answers with a list. It makes one audited decision, refuses a caller who has no
access as `require()` does, and gives the view the
[filter](filtering.md) of the rows that the policies allow. The view has to apply
it: nothing else can.

In Django the view gets it as the keyword argument `rows`, and a class-based view
finds it in `self.kwargs`:

```python
from django.shortcuts import render
from django.urls import path
from django.views.generic import ListView

from access_gate.adapters.django import DjangoAuthorizer
from access_gate.adapters.django_orm import filter_queryset, model_schema

DOCUMENTS = model_schema(
    Document,
    kind="document",
    attributes={"owner_id": "owner", "status": "status"},
    text=["owner_id"],
)
authorizer = DjangoAuthorizer(engine)


@authorizer.require_filter("document.read", DOCUMENTS)
def document_list(request, rows):
    documents = filter_queryset(Document.objects.all(), rows)
    return render(request, "documents.html", {"documents": documents})


class DocumentList(ListView):
    model = Document
    ordering = ["pk"]
    paginate_by = 50

    def get_queryset(self):
        return filter_queryset(super().get_queryset(), self.kwargs["rows"])


may_list = authorizer.require_filter("document.read", DOCUMENTS)
urlpatterns = [
    path("documents/", document_list),
    path("documents/pages/", may_list(DocumentList.as_view())),
]
```

In FastAPI it is a dependency that returns the filter, here for SQLAlchemy:

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from sqlalchemy import select

from access_gate import ResourceFilter
from access_gate.adapters.fastapi import FastAPIAuthorizer
from access_gate.adapters.sqlalchemy import columns_schema, filter_select

DOCUMENTS = columns_schema(
    {"owner_id": Document.owner_id, "status": Document.status},
    kind="document",
    identifier=Document.id,
    text=["owner_id"],
)
authorizer = FastAPIAuthorizer(engine, current_subject)
app = FastAPI()
VisibleDocuments = Annotated[
    ResourceFilter, Depends(authorizer.require_filter("document.read", DOCUMENTS))
]


@app.get("/documents")
def list_documents(rows: VisibleDocuments, database: Database) -> list[int]:
    return list(database.scalars(filter_select(select(Document.id), rows)))
```

The classes of [SQLModel](filtering.md#sqlmodel) and its `session.exec()` work the
same.

Take it as a parameter, of the handler or of another dependency. In a route's
`dependencies=[...]` nothing receives the filter, and the handler answers with
every row; the [route audit](route-audit.md) reports such a route as unguarded.
In plain Starlette, await the dependency with the request.

In Flask it goes below the route decorator, as `require()` does:

```python
from flask import Flask, jsonify
from sqlalchemy import select

from access_gate.adapters.flask import FlaskAuthorizer
from access_gate.adapters.sqlalchemy import filter_select

authorizer = FlaskAuthorizer(engine, current_subject)
app = Flask(__name__)


@app.get("/documents")
@authorizer.require_filter("document.read", DOCUMENTS)
def list_documents(rows):
    return jsonify(list(database.scalars(filter_select(select(Document.id), rows))))
```

In Django and Flask, `argument="visible"` gives the keyword argument another
name. Everywhere, `resource_independent=` and `max_in_values=` are those of
[`enforce_filter()`](filtering.md#what-can-be-filtered).

**Keep a cache of pages away from such a view.** `cache_page()` in Django and
`cached()` of Flask-Caching keep one answer for an address. Above the decorator or
below it, the next caller gets the rows of the one before. Cache per user
(`vary_on_cookie` under `cache_page()`), or by the arguments of the view, with the
filter among them (`memoize()` of Flask-Caching, below the decorator). The
[route audit](route-audit.md) names such a cache.

For a list that is not the answer (the choices of a form field, a count beside
the page) `resource_filter()` gives the filter inside a view, refuses nobody and
is not audited:

| | Inside a view |
| --- | --- |
| Django, Django REST Framework | `authorizer.resource_filter(request, "project.use", PROJECTS)`, in asynchronous views `await authorizer.aresource_filter(...)` |
| FastAPI, Starlette | `await authorizer.resource_filter(request, "project.use", PROJECTS)` |
| Flask | `authorizer.resource_filter("project.use", PROJECTS)` |

## Writes

In AccessGate 1.3 or later. `require()` decides before the view runs, and so on
the resource as it is. These decide what the view makes of it as well:

| | A write, on both states of its resource |
| --- | --- |
| Django | `with authorizer.writing(request, "document.update", DOCUMENTS, document):` around what stores it, or with a queryset for several |
| Django REST Framework | `write_action("document.update")` in `access_gate_actions` |
| FastAPI with SQLAlchemy | `authorizer.require_write("document.update", DOCUMENTS)`, a dependency that gives the handler a `write`, and `async with write(session, Document, key) as document:` around what stores it |
| Flask with SQLAlchemy | `@authorizer.require_write("document.update", DOCUMENTS)`, and `with write(session, Document, key) as document:` in the view |
| FastAPI, Starlette, with another store | `await authorizer.check_write(request, "document.update", before=..., after=...)` |
| Flask, with another store | `authorizer.check_write("document.update", before=..., after=...)` |

[Deciding what a write stores](writes.md) shows each of them, and what a policy
can ask about a change. A [`WriteGuard`](write-guard.md) refuses what Django or
SQLAlchemy would store outside of such a block.

## With SessionArmor

SessionArmor has matching adapters for the same frameworks. Install both, add
`SessionAssurancePolicy()` to the engine, and every decision requires a session
that SessionArmor verified on that request.

When a policy requires an authentication method
(`SessionAssurancePolicy(required_authentication_methods={"otp"})`), answer the
denial with what the user can do, not a bare 403. For an API, give the
authorizer the adapter's `challenge_denial` handler and every `require()`
answers that way:

```python
from access_gate.adapters.fastapi import FastAPIAuthorizer, challenge_denial

authorizer = FastAPIAuthorizer(engine, current_subject, denial_handler=challenge_denial)
```

```python
from access_gate.adapters.flask import FlaskAuthorizer, challenge_denial

authorizer = FlaskAuthorizer(engine, current_subject, denial_handler=challenge_denial)
```

```python
from access_gate.adapters.django import DjangoAuthorizer, challenge_denial

authorizer = DjangoAuthorizer(engine, denial_handler=challenge_denial)  # JSON clients
```

| The denial | Status | Body |
| --- | --- | --- |
| The user must sign in | 401 | `{"error": "sign_in_required", "challenge": {"action": "sign_in", "reason": ...}}` |
| A signed-in user must prove a method | 403 | `{"error": "step_up_required", "challenge": {"action": "step_up", "reason": ..., "methods": ["otp"], "max_age": 300}}` |
| Anything else | 403 | The plain denial, as without a handler |

FastAPI puts the body under `detail`, as it does for every `HTTPException`;
plain Starlette sends the body as the JSON document.
The response has `Cache-Control: no-store`. The 401 carries no
`WWW-Authenticate` header, because a cookie session has no HTTP authentication
scheme to name; an API that authenticates with bearer tokens should answer
from a handler of its own, with the challenge its token scheme defines.

`challenge_response(decision)` returns the same status and body, or `None`,
for an exception handler of your own. A `denial_handler` is any callable:
`(request, decision)` in FastAPI and Django, `(decision)` in Flask. In
FastAPI it answers by raising; in Flask and Django it returns the response. It
can never admit the request: the handler or view does not run, and a FastAPI
or Flask handler that answers nothing leaves the plain 403.

Inside a handler, `check()` returns the decision in every adapter, and
`session_challenge()` reads the challenge. In FastAPI:

```python
from fastapi import FastAPI, HTTPException, Request

from access_gate import session_challenge
from access_gate.adapters.fastapi import FastAPIAuthorizer

authorizer = FastAPIAuthorizer(engine, current_subject)
app = FastAPI()


@app.post("/payouts/{payout_id}/approval")
async def approve_payout(request: Request, payout_id: str):
    decision = await authorizer.check(request, "payout.approve")
    if not decision.allowed:
        challenge = session_challenge(decision)
        if challenge is None:
            raise HTTPException(403, "Forbidden")
        status = 401 if challenge.action == "sign_in" else 403
        raise HTTPException(status, detail=challenge.to_dict())
    ...
```

For pages in Django, a `denial_handler` of your own redirects instead:

```python
from urllib.parse import quote

from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect

from access_gate import session_challenge
from access_gate.adapters.django import DjangoAuthorizer


def challenge_or_forbid(request, decision):
    challenge = session_challenge(decision)
    if challenge is not None and challenge.action == "step_up":
        return redirect("/verify/?next=" + quote(request.get_full_path()))
    if challenge is not None:
        return redirect_to_login(request.get_full_path())
    raise PermissionDenied


authorizer = DjangoAuthorizer(engine, denial_handler=challenge_or_forbid)
```

The challenge names authentication methods and ages, nothing about the
session or the resource. Send it only in the response to the request that was
denied. The
[notes example](https://github.com/Tunet-xyz/session_armor/tree/main/examples/notes)
is a small Django project that uses the two together.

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

**The mixin is required for object actions.** DRF only checks object
permissions when the view asks. A view that handles `retrieve` without calling
`get_object()` would otherwise answer with no decision at all.
`AccessGateViewMixin` catches that: if the response is ready and the object
decision was never made, it logs an error and answers 403. The permission
class denies an object action on a view without the mixin, before the view
runs. List the mixin before the DRF class; the other order raises `TypeError`
when the class is created.

The mixin is a safety net, not the control: by the time it acts the view has
run, so anything the view did besides database writes under `ATOMIC_REQUESTS`
has happened. Call `get_object()` before acting on an object.

Things to know:

- If a report can be without an owner, pass `None` for it. `str(None)` is the
  text `None`, which is an owner like any other.
- The object is loaded before it is decided, so a caller who would be denied
  can tell a missing object (404) from a forbidden one (403). Filter the
  queryset when that matters.
- One allowed object decision settles the request. A view that loads a second
  object must call `check_object_permissions()` for it too.
- Do not combine `AccessGatePermission` with another permission using `|`. DRF
  would let the other one grant what AccessGate denied.
- DRF's `OPTIONS` metadata and the browsable API ask whether the caller could
  use the view's other methods. On a generic view those probes are decided and
  audited like real requests, so the audit trail can show decisions for actions
  the caller did not attempt.
- A misconfigured view (no authorizer, no mapping, no resource method) is
  denied and logged at ERROR on `access_gate.adapters.drf`.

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

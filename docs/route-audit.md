# Finding routes that nothing guards

A policy protects only the routes that ask it. The route you forgot to
decorate is open, and no policy test will tell you, because no test reaches a
rule that was never asked. `access_gate.routes` (new after 1.2) lists every
route of a Django, Flask, FastAPI or Starlette application and says whether an
AccessGate decision is made before its handler runs.

```python
from access_gate.routes import assert_routes_guarded, flask_routes

from shop import app


def test_every_route_is_guarded():
    assert_routes_guarded(flask_routes(app))
```

```text
AssertionError: 1 route(s) without an AccessGate decision:
  unguarded  GET /export  (shop.export)
```

The same list in a terminal or in CI:

```console
$ python -m access_gate.routes flask shop:app
exempt     GET   /static/<path:filename>        static       static files, served by Flask
guarded    GET   /orders/<int:order_id>         shop.order   order:read
declared   POST  /orders/<int:order_id>/refund  shop.refund  order:refund
exempt     GET   /health                        shop.health  the load balancer's health check
unguarded  GET   /export                        shop.export
5 route(s): 1 guarded, 1 declared, 2 exempt, 1 unguarded
$ echo $?
1
```

## The four answers

| Status | Meaning | Fails the check |
| --- | --- | --- |
| `guarded` | The framework runs an AccessGate decision before the handler: the route has an authorizer's `require()`, `require_filter()` or `require_write()`, or a DRF view has `AccessGatePermission`. The actions are listed | no |
| `declared` | The handler says it asks inside (`@checks_inside`). The audit takes your word; it cannot see the call | only with `strict` |
| `exempt` | Public on purpose, with the reason: `@exempt("...")` on the view, or a pattern in `exempt=` | no |
| `unguarded` | None of the above. A route the audit cannot read is unguarded too | yes |

When a route has several, a guard counts before a declaration and a
declaration before an exemption.

The method `*` stands for every method the route has no other row for.

A route with [`require_filter()`](frameworks.md#lists) has the note `a list: the
handler applies the filter it is given`, and one with
[`require_write()`](writes.md#sqlalchemy) `a write: the handler stores in a block
of the write it is given`. Whether it does is for a test to show: one with a
caller who may see some of the rows and not all, or who names another tenant.

If a write may send bulk statements (`allow_bulk=True`), the note ends with `nobody
decides what its bulk statements change`. This is so for `require_write()` and for
the `write_action()` of Django REST Framework. Read the code of these routes first.

## Saying what the audit cannot see

```python
from flask import abort

from access_gate.routes import checks_inside, exempt


@app.post("/orders/<int:order_id>/refund")
@checks_inside("order:refund")
def refund(order_id):
    order = load(order_id)
    if not authz.check("order:refund", resource=as_resource(order)).allowed:
        abort(403)
    ...


@app.get("/health")
@exempt("the load balancer's health check")
def health():
    return "ok"
```

Neither decorator changes the view. `@exempt` needs a reason, and
`@checks_inside` the action or actions the handler decides: both are shown in
the report, so a reviewer reads why a route is open without opening the code.
On a class-based view, each covers the class it decorates and not its
subclasses. A Django view that stores something in a
[`writing()`](writes.md) block decides it inside as well, so mark it with
`@checks_inside`. The audit cannot tell whether it stores something outside of the block,
too. A [`WriteGuard`](write-guard.md) refuses that when it happens, and in code that no
route runs.

For routes you do not own, such as the Django admin or another package's
URLs, pass patterns. They are matched like shell globs against the whole path:

```python
from access_gate.routes import assert_routes_guarded, django_routes

audit = django_routes(exempt={
    "/admin/*": "the admin site has its own permissions",
    "/static/*": "public files",
})
assert_routes_guarded(audit, strict=True)
```

A pattern applies only to a route that would be unguarded: it never hides a
guard. A pattern that matches no route is listed in
`audit.unused_exemptions`, and fails the check with `strict`, so a stale
exemption does not sit waiting for a new route to match it.

## What counts as guarded

**Django.** A function view with `DjangoAuthorizer.require()`, under any
other decorators. A class-based view is read method by method: a method is
guarded when its handler has `require()` (`method_decorator`), when `dispatch`
has it, or when `require()` is around `as_view()` in the URLconf. A subclass
that replaces the handler or `dispatch` that carried the guard has no guard,
and is reported so. Function views are listed with the method `*`: the audit
does not know which methods they accept. `HEAD` goes to `get()` and Django
answers `OPTIONS` itself, so neither is a row, unless the class has a `head`
or `options` handler of its own: that one is a row like any other. The
methods are those of `http_method_names`, the class's or the ones given to
`as_view(http_method_names=[...])`. Django answers any other method with 405.
A class whose own code may answer those (its own `http_method_not_allowed()`,
or something in front of the handlers that the audit cannot verify) has a row
for them, with the method `*`.

**Django REST framework.** A view whose `permission_classes` hold
`AccessGatePermission`, alone or combined with `&`. The classes given to
`as_view(...)` in the URLconf are the ones read. Each method or ViewSet action
shows the action from `access_gate_actions`; one with no entry is guarded
too, because the permission denies it, and says so. An `object_action()` has the
note `decided for each object`, and a `filtered_action()` the note `only the rows
that the policies allow`. A ViewSet's own `post()`
is a row even when the routes map no action to `POST`, because DRF calls it.
These are not guarded:

- combined with `|` or `~`, another permission can allow the request:
  `unguarded`, with a note;
- a view that overrides `dispatch()`, `initial()`, `check_permissions()`,
  `get_permissions()` or `permission_denied()` may never ask the permission,
  or may go on after it said no: `declared`, with a note;
- a subclass of `AccessGatePermission` with a `has_permission()` or
  `has_object_permission()` of its own decides for itself: `declared`, with a
  note. List `AccessGatePermission` beside it, and that one decides;
- `require()` under `@api_view` is found; a view with neither is `unguarded`.

**Flask.** A view with `FlaskAuthorizer.require()`, in the application or a
blueprint. A `MethodView` is guarded for every method when `require()` is in
its `decorators`, and otherwise for the methods whose handler has it. Its own
`head` or `options` handler is a row. Flask's own static-file routes are
reported as `exempt`.

**FastAPI.** A route that depends on `FastAPIAuthorizer.require()`: in its
parameters, in `dependencies=[...]` of the route, of a router that includes
it, or of the application, or inside another dependency. A `require_filter()`
counts only where a parameter takes the filter: in `dependencies=[...]` nobody
gets it, so the handler shows every row, and the route is `unguarded` with a
note. The application's
`dependency_overrides` are read as FastAPI reads them: a guard that is
replaced there when the audit runs, or whose parent is, guards nothing, and
the route is `unguarded` with a note. A replacement that asks counts. Mounted
applications are followed. A WebSocket route is listed with the method
`WEBSOCKET`.

**Starlette.** A plain Starlette endpoint awaits the dependency itself, so
there is nothing for the audit to see: mark it with `@checks_inside`. An
`HTTPEndpoint` has a row for each handler Starlette will call: `get`, `post`
and the rest, its own `head` or `options`, and `query`. Before Starlette 1.1
an endpoint sends a request of any method to the attribute of that name:
`PURGE /reports` calls `purge()`, and a static method, a `functools.partial`
or a callable object is reached in the same way. Everything of that kind that
your class holds under a lower-case name is then a row as well. Upgrade
Starlette, guard it, or mark it `@exempt` with the reason. (What a property
gives is not known until a request comes, so a property is not a row.) A
class with a
`dispatch()`, `__await__()` or `method_not_allowed()` of its own can answer
the methods it has no handler for: those are a row with the method `*`, or
one row each where the `Route` lists its `methods`.

### A guard that is there but may not run

A mark says the guard is on the view, not that it runs first. `functools.wraps`
copies the mark to every wrapper around the guard, so the audit looks for the
guard itself. A route is `guarded` only when everything a request passes
before the guard is known to call it. Otherwise it is `declared`, with a note
that names what is in the way:

- **A class that replaces the dispatcher** (`dispatch()` in Django, Django
  REST framework and Starlette, `dispatch_request()` in Flask) with code that
  is not the framework's. It may never call the handler that carries the
  guard. This includes a base class from another library: the audit cannot
  tell that its dispatcher calls the handler.
- **A caching decorator outside the guard**: `cache_page(...)` around a
  guarded view, `functools.lru_cache`, Flask-Caching's `cached`. A cached
  response is served to the next caller without a decision.
- **A method given to `as_view()`**, such as `as_view(dispatch=...)`: it
  replaces the class's.
- **Middleware used as a decorator** (`decorator_from_middleware`). Yours may
  answer before the view, or answer the guard's refusal in
  `process_exception()`.
- **Any other decorator the audit does not know**, such as one of your own or
  Django's `condition()`, which can answer `304` before the view runs. The
  audit does not guess that an unknown decorator is harmless.

Where the decorator is does not matter: above the guard on the view or the
handler, earlier in a `method_decorator([...])` list (the first one listed
is the outermost), on `dispatch()` while the guard is on `get()`, around
`as_view()` in the URLconf, or in a Flask `MethodView`'s `decorators` after
the guard (the last one listed is the outermost). For a DRF view it is the
same for `AccessGatePermission`: a cache on `dispatch()` or around
`as_view()` answers before the permission is checked, while one on the
handler is behind it.

**The fix is to put the guard outermost.** A cache under the guard is behind
the decision.

Not so for a list. A cache of pages under `require_filter()` goes by the
address, and answers the next caller with the rows of the one before. Such a
route is `declared` too, with the note `a cache below the filter can answer with
the rows of another caller`. Leave the page out of the cache, or cache it for each
user ([lists](frameworks.md#lists)). A cache that goes by the arguments of the
view, as `memoize()` of Flask-Caching does, has the filter among them: vouch for
it with `@passes_through`, as shown below.

Known to call through, so a guard under them stays `guarded`: Django's
`csrf_exempt`, `csrf_protect`, `ensure_csrf_cookie`, `requires_csrf_token`,
`never_cache`, `cache_control`, `login_required` and the other
`django.contrib.auth` decorators, `require_http_methods` and its kin, the
`vary_on_*`, `csp_*`, clickjacking and `sensitive_*` decorators, `gzip_page`,
`conditional_page`, `transaction.atomic` and any other context manager used as
a decorator, and `method_decorator` of any of these; Django's
`LoginRequiredMixin`, `PermissionRequiredMixin` and `UserPassesTestMixin`;
Flask-Login's `login_required`; Starlette's `requires`; and `functools.partial`
of a guarded view. Some of them refuse a request; none answers it with what
the view returned.

For a decorator of your own that belongs above the guard and always calls
the view, vouch for the function it returns:

```python
from functools import wraps

from access_gate.routes import passes_through


def timed(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        with timer(view.__name__):
            return view(*args, **kwargs)
    return passes_through(wrapper)
```

That is your word, as `@checks_inside` is: the audit does not read the
wrapper. It covers that one function, not every function the decorator
returns and not a wrapper put around it.

For a decorator from another package, write it on the line above:

```python
@app.get("/report")
@passes_through
@limiter.limit("5/minute")
@authz.require("report:read")
def report(): ...
```

The same goes for a method of a class: a `handle_no_permission()` of your own,
on a view with one of Django's auth mixins, answers a caller the mixin refuses
before the guard is asked. `@passes_through` on it says that it never answers
with the page.

A decorator that copies a view's attributes without `functools.wraps` (so that
it does not say what it wraps) cannot be vouched for from outside; it is
reported as `declared`.

## What it does not do

- **It reads marks; it sends no request.** It shows that a decision is asked
  for, not that the policy behind it is right. Test the policy with
  [`access_gate.testing`](testing-policies.md), and its coverage.
- **It does not see a check made elsewhere.** A `before_request` function,
  middleware, a reverse proxy or a custom decorator of your own that calls
  `check()` leaves the route `unguarded` here. Exempt it with the reason, or
  put `@checks_inside` on the view.
- **It does not see an answer made elsewhere either.** Middleware, a
  `before_request` function or a proxy that keeps pages can answer a request
  before the view is reached, and an error handler decides what a refused
  caller is sent. Keep a page cache behind the decision, or key it by caller.
- **It reads the class, not one instance of it.** A view whose `__init__()` or
  `setup()` puts another handler on `self` is read as if it did not.
- **It applies the decorators in a `method_decorator` once more.** Django
  applies them for every request, so the audit cannot read what they do
  without doing the same, to a function that does nothing.
- **`declared` is your word.** Nothing verifies that the handler calls
  `check()`, or that it acts on the answer. Use `strict` where you want none.
- **A guard on the route is not a decision about the object.** A route
  guarded with `report:read` and no `resource_resolver` decides whether the
  caller may read reports, not this report.
- **A mounted application with no routes to read** (static files, another
  framework) is one `unguarded` row for everything under its path.
- **FastAPI's `/docs`, `/redoc` and `/openapi.json` are routes**, and are
  reported like any other. Exempt them, or turn them off in production.
- **FastAPI's included routers are read through a FastAPI internal** on the
  versions that keep them as one entry (tested with 0.168). If a later
  version changes it, those routes are reported as unreadable and
  `unguarded`: the check fails closed, not open.
- **It reads the application as it is when it runs.** A route, a decorator or
  a FastAPI `dependency_overrides` entry added later is not in the audit. Run
  it on the application you deploy: a test that turns the guard off with an
  override will see it reported as replaced.

## The command

```text
python -m access_gate.routes {django,flask,fastapi,starlette} [TARGET]
       [--urlconf MODULE] [--exempt PATTERN=REASON]... [--strict] [--json]
```

`TARGET` is `MODULE:ATTRIBUTE` for the application or for a factory that
returns it. For Django it is the settings module, with
`DJANGO_SETTINGS_MODULE` as the default. The current directory is added to
the import path.

| Exit status | Meaning |
| --- | --- |
| `0` | No route is unguarded (with `--strict`: and none is only declared, every exemption matched, and at least one route was found) |
| `1` | A route is unguarded |
| `2` | The application could not be loaded, or the arguments are wrong |

The command **imports your application**, which runs its code, as starting it
would. That is why it is not part of `accessgate`, which reads files and never
runs any. Run it where you would run the application's tests.

## In Python

```python
from access_gate.routes import django_routes, fastapi_routes, flask_routes

audit = fastapi_routes(app, exempt={"/docs*": "public documentation"})
audit.routes              # RouteReport: path, methods, view, status, actions, note, name
audit.unguarded           # the rows that fail the check
audit.declared
audit.unused_exemptions
audit.ok                  # no route is unguarded; audit.strictly_ok is the check with strict
print(audit.describe())   # the table above
audit.to_dict()           # for JSON
```

`starlette_routes` is the same function as `fastapi_routes`.
`django_routes(urlconf=None)` reads `ROOT_URLCONF`, and needs Django set up.

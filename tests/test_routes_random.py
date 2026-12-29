"""The route audit against what requests get, for views put together at random.

Three reviews each found a wrapper that answers a request in front of a guard
the audit called sure. This builds views from random stacks of wrappers, asks
for each one as an administrator and then as a stranger, and checks the one
thing the audit promises: a route it calls guarded gives a stranger nothing.
"""

from __future__ import annotations

import functools
import inspect
import random
from collections.abc import Callable
from contextlib import contextmanager
from typing import Any

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")

from django.contrib.auth.decorators import login_required  # noqa: E402
from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin  # noqa: E402
from django.core.cache import cache  # noqa: E402
from django.http import HttpResponse  # noqa: E402
from django.test import RequestFactory  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.decorators import decorator_from_middleware, method_decorator  # noqa: E402
from django.views import View  # noqa: E402
from django.views.decorators.cache import cache_page, never_cache  # noqa: E402
from django.views.decorators.csrf import (  # noqa: E402
    csrf_exempt,
    csrf_protect,
    ensure_csrf_cookie,
    requires_csrf_token,
)
from django.views.decorators.gzip import gzip_page  # noqa: E402
from django.views.decorators.http import (  # noqa: E402
    condition,
    conditional_page,
    require_http_methods,
)
from django.views.decorators.vary import vary_on_headers  # noqa: E402

from access_gate import AuthorizationEngine, RolePolicy, Subject, routes  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.routes import RouteStatus, passes_through  # noqa: E402

SECRET = b"for administrators"
METHODS = ("GET", "POST", "DELETE", "PURGE")


def _subject(request: Any) -> Subject:
    role = request.headers.get("X-Role")
    return Subject("someone", roles=frozenset({role} if role else ()))


authz = DjangoAuthorizer(AuthorizationEngine([RolePolicy({"admin"})]), subject_resolver=_subject)
need = authz.require("report:read")
Decorator = Callable[[Any], Any]


# --- wrappers that call the view, and are known to -----------------------------------------------


def vouched(view: Any) -> Any:
    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return view(*args, **kwargs)

    return passes_through(wrapper)


@contextmanager
def scope() -> Any:
    yield


def bound(view: Any) -> Any:
    return functools.partial(view)


KNOWN: list[Decorator] = [
    vouched,
    lambda view: scope()(view),
    bound,
    login_required,
    never_cache,
    csrf_exempt,
    csrf_protect,
    ensure_csrf_cookie,
    requires_csrf_token,
    gzip_page,
    conditional_page,
    require_http_methods(["GET", "POST", "PURGE"]),
    vary_on_headers("Cookie"),
]


# --- wrappers that may answer without the view, or are not known not to --------------------------


class Remembers:
    """What a wrapper gave the last caller, for the next one."""

    def __init__(self) -> None:
        self.page: Any = None

    def __call__(self, view: Any, *args: Any, **kwargs: Any) -> Any:
        if self.page is None:
            self.page = view(*args, **kwargs)
        return self.page


def memo() -> Decorator:
    remembers = Remembers()

    def decorate(view: Any) -> Any:
        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return remembers(view, *args, **kwargs)

        return wrapper

    return decorate


def memo_that_vouches_for_another() -> Decorator:
    """One factory: what it returns is vouched for once, and copied to a cache."""
    remembers = Remembers()

    def make(view: Any, caches: bool) -> Any:
        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return remembers(view, *args, **kwargs) if caches else view(*args, **kwargs)

        return wrapper if caches else passes_through(wrapper)

    return lambda view: make(make(view, False), True)


def memo_in_a_partial() -> Decorator:
    remembers = Remembers()

    def decorate(view: Any) -> Any:
        return functools.update_wrapper(functools.partial(remembers.__call__, view), view)

    return decorate


def memo_that_copies_the_marks() -> Decorator:
    remembers = Remembers()

    def decorate(view: Any) -> Any:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return remembers(view, *args, **kwargs)

        wrapper.__dict__.update({k: v for k, v in vars(view).items() if k != "__wrapped__"})
        return wrapper

    return decorate


class Proxy:
    """A transparent proxy, as wrapt makes them: it answers with what it wraps."""

    __slots__ = ("__wrapped__", "_remembers")

    def __init__(self, wrapped: Any, remembers: Remembers) -> None:
        object.__setattr__(self, "__wrapped__", wrapped)
        object.__setattr__(self, "_remembers", remembers)

    @property
    def __class__(self) -> Any:
        return type(self.__wrapped__)

    @property
    def __dict__(self) -> Any:
        return vars(self.__wrapped__)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.__wrapped__, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self.__wrapped__, name, value)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._remembers(self.__wrapped__, *args, **kwargs)


def memo_in_a_proxy() -> Decorator:
    remembers = Remembers()
    return lambda view: Proxy(view, remembers)


def memo_in_a_bound_method() -> Decorator:
    remembers = Remembers()

    def decorate(view: Any) -> Any:
        class Holder:
            @functools.wraps(view)
            def method(self, *args: Any, **kwargs: Any) -> Any:
                return remembers(view, *args, **kwargs)

        return Holder().method

    return decorate


def stale_when_it_fails() -> Decorator:
    class Stale:
        page: Any = None

        def __init__(self, get_response: Any) -> None: ...

        def process_response(self, request: Any, response: Any) -> Any:
            if response.status_code == 200:
                Stale.page = response
            return response

        def process_exception(self, request: Any, exception: Exception) -> Any:
            return Stale.page

    return decorator_from_middleware(Stale)


def answers_itself() -> Decorator:
    def decorate(view: Any) -> Any:
        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return HttpResponse(SECRET)

        return wrapper

    return decorate


UNKNOWN: list[Callable[[], Decorator]] = [
    memo,
    memo_that_vouches_for_another,
    memo_in_a_partial,
    memo_that_copies_the_marks,
    memo_in_a_proxy,
    memo_in_a_bound_method,
    stale_when_it_fails,
    answers_itself,
    lambda: cache_page(60),
    lambda: condition(etag_func=lambda request: "v1"),
]


# --- views ---------------------------------------------------------------------------------------


def _stack(rng: random.Random, unknown: bool, most: int = 3) -> list[Decorator]:
    """Decorators, outermost first, with the guard among them now and then."""
    stack: list[Decorator] = [rng.choice(KNOWN) for _ in range(rng.randint(0, most))]
    if unknown and rng.random() < 0.5:
        stack.insert(rng.randint(0, len(stack)), rng.choice(UNKNOWN)())
    if rng.random() < 0.6:
        stack.insert(rng.randint(0, len(stack)), need)
    return stack


def _apply(stack: list[Decorator], view: Any) -> Any:
    for decorator in reversed(stack):
        view = decorator(view)
    return view


def _on_a_method(rng: random.Random, stack: list[Decorator], method: Any) -> Any:
    """The same stack through method_decorator: one list, or one decorator at a time."""
    if not stack:
        return method
    if rng.random() < 0.5:
        return method_decorator(stack)(method)
    for decorator in reversed(stack):
        method = method_decorator(decorator)(method)
    return method


def _function_view(rng: random.Random, unknown: bool) -> Any:
    return _apply(_stack(rng, unknown), lambda request: HttpResponse(SECRET))


class _CachingMixin:
    page: Any = None

    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        if type(self).page is None:
            type(self).page = super().dispatch(request, *args, **kwargs)  # type: ignore[misc]
        return type(self).page


class _OwnDispatch:
    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        if request.method == "PURGE":
            return HttpResponse(SECRET)
        return super().dispatch(request, *args, **kwargs)  # type: ignore[misc]


class _AnswersWhenRefused(UserPassesTestMixin):
    def test_func(self) -> bool:
        return self.request.headers.get("X-Role") == "admin"  # type: ignore[attr-defined,no-any-return]

    def handle_no_permission(self) -> Any:
        return HttpResponse(SECRET)


class _AnswersOtherMethods:
    def http_method_not_allowed(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        return HttpResponse(SECRET)


def _class_view(rng: random.Random, unknown: bool) -> Any:
    def answer(self: Any, request: Any) -> HttpResponse:
        return HttpResponse(SECRET)

    bases: list[type] = [LoginRequiredMixin] if rng.random() < 0.4 else []
    if unknown:
        for mixin in (_CachingMixin, _OwnDispatch, _AnswersWhenRefused, _AnswersOtherMethods):
            if rng.random() < 0.12:
                bases.insert(rng.randint(0, len(bases)), mixin)
    handlers = {
        name: _on_a_method(rng, _stack(rng, unknown, 2), answer)
        for name in ("get", "post", "options")
        if name == "get" or rng.random() < 0.4
    }
    view_class = type("Page", (*bases, View), handlers)
    if rng.random() < 0.4:
        view_class.dispatch = _on_a_method(  # type: ignore[attr-defined]
            rng,
            _stack(rng, unknown, 2),
            view_class.dispatch,  # type: ignore[attr-defined]
        )
    if unknown and rng.random() < 0.2:
        # The framework's own answers, with something around them.
        for name in ("options", "http_method_not_allowed"):
            if rng.random() < 0.5:
                setattr(
                    view_class,
                    name,
                    _on_a_method(rng, _stack(rng, unknown, 1), getattr(view_class, name)),
                )
    if rng.random() < 0.2:
        view_class.purge = _on_a_method(  # type: ignore[attr-defined]
            rng, _stack(rng, unknown, 1), answer
        )
    view = view_class.as_view(**_given(rng, unknown))  # type: ignore[attr-defined]
    return _apply(_stack(rng, unknown, 1), view) if rng.random() < 0.4 else view


def _given(rng: random.Random, unknown: bool) -> dict[str, Any]:
    """Keyword arguments for as_view(), which replace the class's attributes."""
    given: dict[str, Any] = {}
    if rng.random() < 0.2:
        given["http_method_names"] = ["get", "purge", "options"]
    if unknown:
        for name in ("dispatch", "http_method_not_allowed"):
            if rng.random() < 0.05:
                given[name] = lambda request, *args, **kwargs: HttpResponse(SECRET)
    return given


def _gets(view: Any, method: str, role: str) -> bool:
    """Whether someone with this role is given the page."""
    request = RequestFactory().generic(method, "/page/", headers={"X-Role": role})
    request.user = type("User", (), {"is_authenticated": True})()  # type: ignore[assignment]
    try:
        response = view(request)
        if not getattr(response, "is_rendered", True):
            response.render()
    except Exception:
        return False
    return bool(getattr(response, "content", b"") == SECRET)


def _status(rows: list[routes.RouteReport], method: str) -> RouteStatus | None:
    """What the audit says of a method: its own row, or the one for any other method."""
    for wanted in (method, "*"):
        for row in rows:
            if wanted in row.methods:
                return row.status
    return None


@pytest.mark.parametrize("seed", range(12))
def test_a_route_called_guarded_gives_a_stranger_nothing(seed: int) -> None:
    rng = random.Random(seed)
    guarded = served = 0
    for number in range(120):
        make = rng.choice([_function_view, _class_view, _class_view])
        view = make(rng, unknown=True)
        rows = list(routes._audit(routes._django_rows([path("page/", view)], "/", ""), None).routes)
        cache.clear()
        for method in rng.sample(METHODS, len(METHODS)):
            _gets(view, method, "admin")
            given = _gets(view, method, "stranger")
            says = _status(rows, method)
            guarded += says is RouteStatus.GUARDED
            served += given
            assert not (given and says in (None, RouteStatus.GUARDED)), (seed, number, method, rows)
    # Both happened, many times: the check was not idle.
    assert guarded > 40 and served > 40


@pytest.mark.parametrize("seed", range(4))
def test_a_guard_under_nothing_but_known_wrappers_is_called_guarded(seed: int) -> None:
    rng = random.Random(100 + seed)
    for _ in range(60):
        known = [rng.choice(KNOWN) for _ in range(rng.randint(0, 4))]
        function = _apply([*known, need], lambda request: HttpResponse(SECRET))

        class Page(LoginRequiredMixin, View):
            get = _on_a_method(rng, [*known, need], lambda self, request: HttpResponse(SECRET))

        for view in (function, Page.as_view(), _apply(known, Page.as_view())):
            found = routes._audit(routes._django_rows([path("page/", view)], "/", ""), None)
            (row,) = found.routes
            assert (row.status, row.note) == (RouteStatus.GUARDED, ""), row


# --- the same, for Django REST framework and Flask -----------------------------------------------


def _drf_view(rng: random.Random, unknown: bool) -> Any:
    from rest_framework.permissions import BasePermission
    from rest_framework.views import APIView
    from rest_framework.viewsets import ViewSet

    from access_gate.adapters.drf import AccessGatePermission

    class Anyone(BasePermission):
        def has_permission(self, request: Any, view: Any) -> bool:
            return True

    class LetsThrough(AccessGatePermission):
        def has_permission(self, request: Any, view: Any) -> bool:
            return True

    def answer(self: Any, request: Any) -> HttpResponse:
        return HttpResponse(SECRET)

    def refused(self: Any, *args: Any, **kwargs: Any) -> None:
        """Refuses nobody."""

    def unlisted(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        return HttpResponse(SECRET)

    choices = [[AccessGatePermission], [AccessGatePermission & Anyone], [Anyone]]
    if unknown:
        choices += [[AccessGatePermission | Anyone], [LetsThrough], [LetsThrough & Anyone]]
    body: dict[str, Any] = {
        "authentication_classes": [],
        "permission_classes": rng.choice(choices),
        "access_gate_authorizer": authz,
        "access_gate_actions": dict.fromkeys(("get", "post", "list"), "report:read"),
    }
    routed = rng.random() < 0.3
    for name in ("list", "create") if routed else ("get",):
        body[name] = _on_a_method(rng, _stack(rng, unknown, 1), answer)
    for name in ("post", "delete"):
        if rng.random() < 0.3:
            body[name] = _on_a_method(rng, _stack(rng, unknown, 1), answer)
    if unknown:
        for name, method in (
            ("permission_denied", refused),
            ("check_permissions", refused),
            ("http_method_not_allowed", unlisted),
        ):
            if rng.random() < 0.15:
                body[name] = method
    kind = ViewSet if routed else APIView
    bases = (_CachingMixin, kind) if unknown and rng.random() < 0.15 else (kind,)
    view_class = type("Api", bases, body)
    given = _given(rng, unknown)
    if unknown and rng.random() < 0.05:
        given["check_permissions"] = lambda request: None
    if routed:
        actions = {"get": "list"} | ({"post": "create"} if rng.random() < 0.5 else {})
        view = view_class.as_view(actions, **given)  # type: ignore[attr-defined]
    else:
        view = view_class.as_view(**given)  # type: ignore[attr-defined]
    return _apply(_stack(rng, unknown, 1), view) if rng.random() < 0.4 else view


@pytest.mark.parametrize("seed", range(6))
def test_a_drf_route_called_guarded_gives_a_stranger_nothing(seed: int) -> None:
    rng = random.Random(200 + seed)
    guarded = served = 0
    for number in range(80):
        view = _drf_view(rng, unknown=True)
        rows = list(routes._audit(routes._django_rows([path("page/", view)], "/", ""), None).routes)
        cache.clear()
        for method in rng.sample(METHODS, len(METHODS)):
            _gets(view, method, "admin")
            given = _gets(view, method, "stranger")
            says = _status(rows, method)
            guarded += says is RouteStatus.GUARDED
            served += given
            assert not (given and says in (None, RouteStatus.GUARDED)), (seed, number, method, rows)
    assert guarded > 20 and served > 20


# A partial as a class's handler: Python 3.13 says it will be a method one day.
@pytest.mark.filterwarnings("ignore:functools.partial will be:FutureWarning")
@pytest.mark.parametrize("seed", range(6))
def test_a_flask_route_called_guarded_gives_a_stranger_nothing(seed: int) -> None:
    flask = pytest.importorskip("flask")
    from flask.views import MethodView

    from access_gate.adapters.flask import FlaskAuthorizer
    from access_gate.routes import flask_routes

    need = FlaskAuthorizer(
        AuthorizationEngine([RolePolicy({"admin"})]),
        subject_resolver=lambda: _subject(flask.request),
    ).require("report:read")
    known = [vouched, lambda view: scope()(view)]
    unknown = [
        memo,
        memo_that_vouches_for_another,
        memo_in_a_partial,
        memo_that_copies_the_marks,
        memo_in_a_proxy,
        memo_in_a_bound_method,
    ]
    rng = random.Random(300 + seed)

    def stack(most: int, on_a_class: bool = False) -> list[Decorator]:
        found: list[Decorator] = [rng.choice(known) for _ in range(rng.randint(0, most))]
        if rng.random() < 0.4:
            # Flask sets attributes on what a class's decorators return, which
            # a bound method does not take: the last of the list is that one.
            choices = unknown[:-1] if on_a_class else unknown
            found.insert(rng.randint(0, len(found)), rng.choice(choices)())
        if rng.random() < 0.6:
            found.insert(rng.randint(0, len(found)), need)
        return found

    guarded = served = 0
    for number in range(80):
        app = flask.Flask(__name__)
        app.logger.disabled = True

        def answer(*args: Any) -> bytes:
            return SECRET

        def own_dispatch(self: Any, **kwargs: Any) -> Any:
            return SECRET if flask.request.method == "POST" else self.get()

        rule = f"/page-{number}"
        if rng.random() < 0.3:
            view = _apply(stack(3), answer)
            app.add_url_rule(rule, f"v{number}", view, methods=["GET", "POST"])
        else:
            # Flask applies the list in order: the last one is the outermost.
            body: dict[str, Any] = {
                "decorators": stack(2, on_a_class=True)[::-1],
                "get": _apply(stack(2), answer),
            }
            if rng.random() < 0.4:
                body["post"] = _apply(stack(2), answer)
            if rng.random() < 0.15:
                body |= {"dispatch_request": own_dispatch, "methods": ["GET", "POST"]}
            view_class = type("Page", (MethodView,), body)
            app.add_url_rule(rule, view_func=view_class.as_view(f"v{number}"))  # type: ignore[attr-defined]
        rows = [row for row in flask_routes(app).routes if row.path == rule]
        for method in rng.sample(["GET", "POST", "DELETE"], 3):
            for role in ("admin", "stranger"):
                answer_ = app.test_client().open(rule, method=method, headers={"X-Role": role})
            given = answer_.data == SECRET
            says = _status(rows, method)
            guarded += says is RouteStatus.GUARDED
            served += given
            assert not (given and says in (None, RouteStatus.GUARDED)), (seed, number, method, rows)
    assert guarded > 20 and served > 20


@pytest.mark.parametrize("seed", range(6))
def test_a_fastapi_route_called_guarded_gives_a_stranger_nothing(seed: int) -> None:
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from starlette.testclient import TestClient

    from access_gate.adapters.fastapi import FastAPIAuthorizer
    from access_gate.routes import fastapi_routes

    authorizer = FastAPIAuthorizer(
        AuthorizationEngine([RolePolicy({"admin"})]), subject_resolver=_subject
    )
    reads, writes = authorizer.require("report:read"), authorizer.require("report:write")

    def plain() -> None: ...

    def other() -> None: ...

    def asks(decision: Any = fastapi.Depends(reads)) -> None: ...  # noqa: B008

    def asks_deeper(decision: Any = fastapi.Depends(asks)) -> None: ...  # noqa: B008

    kept: list[Any] = []

    async def remembers(request: fastapi.Request) -> None:
        if not kept:
            await reads(request)
            kept.append(True)

    remembers = functools.wraps(reads)(remembers)
    remembers.__signature__ = inspect.signature(reads)  # type: ignore[attr-defined]
    dependencies = [plain, other, asks, asks_deeper, reads, writes, remembers]
    rng = random.Random(400 + seed)
    guarded = served = 0
    for number in range(80):
        app = fastapi.FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        router = fastapi.APIRouter(
            dependencies=[fastapi.Depends(rng.choice(dependencies))] if rng.random() < 0.3 else []
        )

        @router.get(
            "/page",
            dependencies=[
                fastapi.Depends(each) for each in rng.sample(dependencies, rng.randint(0, 2))
            ],
        )
        def page() -> str:
            return SECRET.decode()

        app.include_router(router)
        for _ in range(rng.choice([0, 0, 1, 2])):
            app.dependency_overrides[rng.choice(dependencies)] = rng.choice(dependencies)
        kept.clear()
        client = TestClient(app)
        (row,) = fastapi_routes(app).routes
        try:
            client.get("/page", headers={"X-Role": "admin"})
            given = client.get("/page", headers={"X-Role": "stranger"}).status_code == 200
        except RecursionError:
            # A replacement that depends on what it replaces: FastAPI cannot serve that.
            continue
        guarded += row.status is RouteStatus.GUARDED
        served += given
        assert not (given and row.status is RouteStatus.GUARDED), (seed, number, row)
        if not given and not kept:
            # A guard ran, so the audit found one. (One that remembers may be the one.)
            assert row.status is not RouteStatus.UNGUARDED, (seed, number, row)
    assert guarded > 10 and served > 10


@pytest.mark.parametrize("seed", range(6))
def test_every_method_a_starlette_endpoint_answers_has_a_row(seed: int) -> None:
    pytest.importorskip("httpx")
    from starlette.applications import Starlette
    from starlette.endpoints import HTTPEndpoint
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from access_gate.routes import checks_inside, starlette_routes

    async def own_dispatch(self: Any) -> None:
        await PlainTextResponse(SECRET)(self.scope, self.receive, self.send)

    def own_await(self: Any) -> Any:
        return own_dispatch(self).__await__()

    rng = random.Random(500 + seed)
    served = declared = 0
    for number in range(60):
        body: dict[str, Any] = {}
        for name in ("get", "post", "options", "method_not_allowed"):
            if name == "get" or rng.random() < 0.3:

                async def handler(self: Any, request: Any) -> Any:
                    return PlainTextResponse(SECRET)

                body[name] = checks_inside("page:read")(handler) if rng.random() < 0.5 else handler
        if rng.random() < 0.15:
            body["dispatch"] = own_dispatch
        if rng.random() < 0.15:
            body["__await__"] = own_await
        endpoint = type("Page", (HTTPEndpoint,), body)
        methods = ["GET", "POST"] if rng.random() < 0.3 else None
        app = Starlette(routes=[Route("/page", endpoint, methods=methods)])
        rows = list(starlette_routes(app).routes)
        for method in ("GET", "POST", "OPTIONS", "DELETE"):
            given = TestClient(app).request(method, "/page").content == SECRET
            says = _status(rows, method)
            served += given
            declared += says is RouteStatus.DECLARED
            assert not (given and says in (None, RouteStatus.GUARDED)), (seed, number, method, rows)
    assert served > 40 and declared > 10

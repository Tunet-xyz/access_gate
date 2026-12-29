"""The route audit: ways past a guard that is there.

Found in a third review. Each of these gave a stranger the page while the
audit called the route guarded, or had no row for the method at all. Every
case asks for the page as well, so that what the audit says is held against
what a request gets.
"""

from __future__ import annotations

import functools
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")

from django.contrib.auth.mixins import (  # noqa: E402
    LoginRequiredMixin,
    PermissionRequiredMixin,
    UserPassesTestMixin,
)
from django.db import transaction  # noqa: E402
from django.http import HttpResponse  # noqa: E402
from django.test import RequestFactory  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.decorators import decorator_from_middleware, method_decorator  # noqa: E402
from django.views import View  # noqa: E402
from django.views.decorators.csrf import ensure_csrf_cookie, requires_csrf_token  # noqa: E402
from rest_framework.permissions import BasePermission  # noqa: E402
from rest_framework.views import APIView  # noqa: E402
from rest_framework.viewsets import ViewSet  # noqa: E402

from access_gate import AuthorizationEngine, RolePolicy, Subject, routes  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.drf import AccessGatePermission  # noqa: E402
from access_gate.routes import passes_through  # noqa: E402

PAGE = b"for administrators"


def _subject(request: Any) -> Subject:
    role = request.headers.get("X-Role")
    return Subject("someone", roles=frozenset({role} if role else ()))


authz = DjangoAuthorizer(AuthorizationEngine([RolePolicy({"admin"})]), subject_resolver=_subject)
need = authz.require("report:read")


def audit(view: Any) -> dict[str, tuple[str, str]]:
    """What the audit says of each method of a view."""
    report = routes._audit(routes._django_rows([path("page/", view)], "/", ""), None)
    return {
        method: (route.status.value, route.note)
        for route in report.routes
        for method in route.methods
    }


def served(view: Any, method: str = "GET", role: str = "stranger") -> bool:
    """Whether someone with this role is given the page, after an administrator was."""
    given = False
    for asking in ("admin", role):
        request = RequestFactory().generic(method, "/page/", headers={"X-Role": asking})
        request.user = type(  # type: ignore[assignment]
            "User", (), {"is_authenticated": True, "has_perms": lambda self, wanted: True}
        )()
        try:
            given = view(request).content == PAGE
        except Exception:
            given = False
    return given


def page(*args: Any, **kwargs: Any) -> HttpResponse:
    return HttpResponse(PAGE)


def remembers(view: Any) -> Any:
    """A wrapper that answers everyone with what the first caller was given."""
    kept: list[Any] = []

    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not kept:
            kept.append(view(*args, **kwargs))
        return kept[0]

    return wrapper


def unknown(link: Any) -> str:
    """The note that names a wrapper, by its class or by where it was written."""
    name = link.__qualname__
    if not isinstance(link, type) and sys.version_info < (3, 11):
        # A function's code does not say yet what the function was written in.
        name = name.rpartition(".")[2]
    return f"{__name__}.{name} runs before the guard and is not known to call it"


# --- the guard, or the word, is on another object ------------------------------------------------


def test_a_word_for_one_wrapper_does_not_cover_another_from_the_same_factory() -> None:
    def cached(seconds: int) -> Any:
        def decorate(view: Any) -> Any:
            kept: list[Any] = []

            @functools.wraps(view)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if seconds and kept:
                    return kept[0]
                response = view(*args, **kwargs)
                kept.append(response)
                return response

            return wrapper

        return decorate

    # True of this one: with no time to keep a page it always calls the view.
    vouched = passes_through(cached(0)(need(page)))
    keeps = cached(60)(need(page))

    assert audit(vouched) == {"*": ("guarded", "")} and not served(vouched)
    assert served(keeps) and audit(keeps)["*"][0] == "declared"


def test_a_word_is_for_a_function_and_not_for_a_proxy_of_it() -> None:
    class Proxy:
        """What wrapt makes: it says it is what it wraps."""

        def __init__(self, wrapped: Any) -> None:
            object.__setattr__(self, "wrapped", wrapped)

        @property
        def __class__(self) -> Any:
            return type(object.__getattribute__(self, "wrapped"))

        def __getattribute__(self, name: str) -> Any:
            if name in ("__class__", "__call__"):
                return object.__getattribute__(self, name)
            wrapped = object.__getattribute__(self, "wrapped")
            return wrapped if name == "__wrapped__" else getattr(wrapped, name)

        def __call__(self, *args: Any, **kwargs: Any) -> Any:
            return HttpResponse(PAGE)

    proxy = Proxy(need(page))
    assert isinstance(proxy, type(page)) and proxy.__code__ is need(page).__code__

    assert served(proxy)
    assert audit(proxy) == {"*": ("declared", unknown(Proxy))}
    with pytest.raises(TypeError, match="function a decorator returns"):
        passes_through(proxy)


def test_a_partial_runs_its_function_and_not_what_it_says_it_wraps() -> None:
    kept = [HttpResponse(PAGE)]

    def serve(view: Any, request: Any) -> Any:
        return kept[0]

    guarded = need(page)
    view = functools.update_wrapper(functools.partial(serve, guarded), guarded)

    assert served(view)
    assert audit(view) == {"*": ("declared", unknown(serve))}
    # One that runs the guard itself is only a binding.
    assert audit(functools.partial(guarded)) == {"*": ("guarded", "")}


def test_a_bound_method_runs_its_function_and_not_what_it_says_it_wraps() -> None:
    guarded = need(page)
    kept: list[Any] = []

    class Site:
        @functools.wraps(guarded)
        def report(self, request: Any) -> Any:
            if not kept:
                kept.append(guarded(request))
            return kept[0]

    view = Site().report
    assert view.__wrapped__ is guarded  # type: ignore[attr-defined]

    assert served(view)
    # It is named as it was written, and not as wraps() renamed it.
    status, note = audit(view)["*"]
    assert status == "declared" and "report runs before the guard" in note


# --- what runs before the guard ------------------------------------------------------------------


def test_a_middleware_that_answers_the_guards_refusal_is_not_passed_through() -> None:
    class Stale:
        kept: Any = None

        def __init__(self, get_response: Any) -> None: ...

        def process_response(self, request: Any, response: Any) -> Any:
            Stale.kept = response
            return response

        def process_exception(self, request: Any, exception: Exception) -> Any:
            return Stale.kept

    view = decorator_from_middleware(Stale)(need(page))

    assert served(view)
    assert audit(view) == {"*": ("declared", unknown(Stale))}


def test_every_decorator_of_a_method_decorator_list_is_read() -> None:
    vouched = functools.partial(lambda view: passes_through(functools.wraps(view)(_calls(view))))

    class Hidden(View):
        get = method_decorator([remembers, vouched, need])(page)

    class Behind(View):
        get = method_decorator([vouched, need, remembers])(page)

    assert audit(Hidden.as_view())["GET"][0] == "declared"
    assert audit(Behind.as_view()) == {"GET": ("guarded", "")}
    assert not served(Behind.as_view())


def _calls(view: Any) -> Any:
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return view(*args, **kwargs)

    return wrapper


def test_a_drf_view_that_does_not_refuse_is_only_declared() -> None:
    class Quiet(APIView):
        authentication_classes: list[Any] = []
        permission_classes = [AccessGatePermission]
        access_gate_authorizer = authz
        access_gate_actions = {"get": "report:read"}

        def permission_denied(self, request: Any, message: Any = None, code: Any = None) -> None:
            """Logs it and goes on."""

        def get(self, request: Any) -> HttpResponse:
            return HttpResponse(PAGE)

    assert served(Quiet.as_view())
    note = "permission_denied() is overridden, so the permission is not verified"
    assert audit(Quiet.as_view())["GET"] == ("declared", note)


def test_a_permission_that_decides_in_its_own_code_is_only_declared() -> None:
    class ReadsAreOpen(AccessGatePermission):
        def has_permission(self, request: Any, view: Any) -> bool:
            return request.method == "GET" or super().has_permission(request, view)

    class Anyone(BasePermission):
        """Allows, as BasePermission does."""

    class Page(APIView):
        authentication_classes: list[Any] = []
        access_gate_authorizer = authz
        access_gate_actions = {"get": "report:read"}

        def get(self, request: Any) -> HttpResponse:
            return HttpResponse(PAGE)

    note = f"{__name__}.{ReadsAreOpen.__qualname__} decides in its own code, "
    for permissions in ([ReadsAreOpen], [ReadsAreOpen & Anyone], [Anyone, ReadsAreOpen]):
        view = Page.as_view(permission_classes=permissions)
        assert served(view)
        assert audit(view)["GET"] == ("declared", note + "so its decision is not verified")
    # With the permission itself beside it, that one decides.
    view = Page.as_view(permission_classes=[ReadsAreOpen, AccessGatePermission])
    assert not served(view) and audit(view)["GET"] == ("guarded", "")


@pytest.mark.parametrize(
    "name", ["dispatch", "http_method_not_allowed", "check_permissions", "permission_denied"]
)
def test_a_method_given_to_as_view_replaces_the_classes(name: str) -> None:
    class Page(APIView):
        authentication_classes: list[Any] = []
        permission_classes = [AccessGatePermission]
        access_gate_authorizer = authz
        access_gate_actions = {"get": "report:read"}

        def get(self, request: Any) -> HttpResponse:
            return HttpResponse(PAGE)

    view = Page.as_view(**{name: page})
    note = f"{name}() is given to as_view(), so the guard is not verified"

    assert audit(view)["GET"] == ("declared", note)
    # check_permissions() and permission_denied() let the request through.
    assert served(view) or name == "http_method_not_allowed"


# --- a method that has no row --------------------------------------------------------------------


class Guarded(View):
    get = method_decorator(need)(page)


def test_a_replaced_answer_to_other_methods_is_a_row() -> None:
    class Answers(Guarded):
        def http_method_not_allowed(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            return HttpResponse(PAGE)

    class Decorated(Guarded):
        http_method_not_allowed = method_decorator(remembers)(  # type: ignore[assignment]
            Answers.http_method_not_allowed
        )

    class GuardedAnswer(Guarded):
        http_method_not_allowed = method_decorator(need)(page)

    note = "http_method_not_allowed() is replaced, and answers every method without a handler"
    for view_class in (Answers, Decorated):
        view = view_class.as_view()
        assert served(view, "POST") and not served(view, "GET")
        assert audit(view) == {"GET": ("guarded", ""), "*": ("unguarded", note)}
    view = GuardedAnswer.as_view()
    assert not served(view, "POST")
    assert audit(view) == {"GET": ("guarded", ""), "*": ("guarded", note)}
    # The framework's own answers 405.
    assert audit(Guarded.as_view()) == {"GET": ("guarded", "")}


def test_a_replaced_dispatch_can_answer_any_method() -> None:
    class Page(Guarded):
        def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            if request.method == "POST":
                return HttpResponse(PAGE)
            return super().dispatch(request, *args, **kwargs)

    note = "dispatch() is replaced, so the handler's guard is not verified"
    assert served(Page.as_view(), "POST")
    assert audit(Page.as_view()) == {"GET": ("declared", note), "*": ("declared", note)}
    # A guard in front of it is in front of every method.
    assert audit(need(Page.as_view())) == {"GET": ("guarded", "")}


def test_the_methods_given_to_as_view_are_the_ones_read() -> None:
    class Page(Guarded):
        purge = staticmethod(page)

    assert audit(Page.as_view()) == {"GET": ("guarded", "")}
    assert not served(Page.as_view(), "PURGE")
    view = Page.as_view(http_method_names=["get", "purge"])
    assert served(view, "PURGE")
    assert audit(view) == {"GET": ("guarded", ""), "PURGE": ("unguarded", "")}


def test_a_viewsets_handler_that_no_route_maps_is_a_row() -> None:
    class Reports(ViewSet):
        authentication_classes: list[Any] = []
        permission_classes: list[Any] = []

        list = method_decorator(need)(page)

        def post(self, request: Any) -> HttpResponse:
            return HttpResponse(PAGE)

    view = Reports.as_view({"get": "list"})
    assert served(view, "POST") and not served(view)
    assert audit(view) == {"GET": ("guarded", ""), "POST": ("unguarded", "")}

    # With the permission it has no action, so no entry can allow it.
    Reports.permission_classes = [AccessGatePermission]
    Reports.access_gate_authorizer = authz  # type: ignore[attr-defined]
    Reports.access_gate_actions = {"list": "report:read", "post": "report:read"}  # type: ignore[attr-defined]
    assert not served(view, "POST", role="admin")
    note = "no action is mapped, so it is always denied"
    assert audit(view)["POST"] == ("guarded", note)


# --- and what is not in the way ------------------------------------------------------------------


@contextmanager
def scope() -> Iterator[None]:
    yield


@pytest.mark.parametrize(
    "decorator", [ensure_csrf_cookie, requires_csrf_token, scope(), functools.partial]
)
def test_more_of_the_frameworks_own_call_through(decorator: Any) -> None:
    view = decorator(need(page))

    assert audit(view) == {"*": ("guarded", "")}
    assert not served(view) and served(view, role="admin")
    # It would open a transaction, so it is read and not called.
    assert audit(transaction.atomic(view)) == {"*": ("guarded", "")}
    # The view is named after what it is, not after what holds it.
    assert "partial" not in routes._name(functools.partial(view))


def test_the_auth_mixins_go_on_to_the_handlers_guard() -> None:
    class Login(LoginRequiredMixin, Guarded): ...

    class Permission(PermissionRequiredMixin, Guarded):
        permission_required = "reports.view"

    class Tested(UserPassesTestMixin, Guarded):
        def test_func(self) -> bool:
            return True

    for view_class in (Login, Permission, Tested):
        assert audit(view_class.as_view()) == {"GET": ("guarded", "")}
        assert not served(view_class.as_view())
        assert served(view_class.as_view(), role="admin")


def test_an_auth_mixin_that_answers_when_it_refuses_is_in_the_way() -> None:
    class Page(UserPassesTestMixin, Guarded):
        def test_func(self) -> bool:
            return False

        def handle_no_permission(self) -> Any:
            return HttpResponse(PAGE)

    class Vouched(Page):
        @passes_through
        def handle_no_permission(self) -> Any:
            return HttpResponse("no", status=403)

    note = unknown(Page.handle_no_permission)
    assert served(Page.as_view())
    assert audit(Page.as_view())["GET"] == ("declared", note)
    assert audit(Vouched.as_view()) == {"GET": ("guarded", "")} and not served(Vouched.as_view())


def test_a_mixin_after_an_auth_mixin_is_read_too() -> None:
    class Remembers:
        kept: Any = None

        def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            Page.kept = Page.kept or super().dispatch(request, *args, **kwargs)  # type: ignore[misc]
            return Page.kept

    class Page(LoginRequiredMixin, Remembers, Guarded): ...

    assert served(Page.as_view())
    note = "dispatch() is replaced, so the handler's guard is not verified"
    assert audit(Page.as_view())["GET"] == ("declared", note)

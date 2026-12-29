"""The route audit: a guard counts only when what runs before it is known to call it.

Found in a second review. Each of these was reported as guarded while
something outside the guard could answer the request without it.
"""

from __future__ import annotations

import functools
import sys
from typing import Any

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")

from django.contrib.auth.decorators import login_required  # noqa: E402
from django.core.cache import cache  # noqa: E402
from django.core.exceptions import PermissionDenied  # noqa: E402
from django.http import HttpResponse  # noqa: E402
from django.test import RequestFactory  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.decorators import method_decorator  # noqa: E402
from django.views import View  # noqa: E402
from django.views.decorators.cache import cache_control, cache_page, never_cache  # noqa: E402
from django.views.decorators.clickjacking import xframe_options_exempt  # noqa: E402
from django.views.decorators.csrf import csrf_exempt, csrf_protect  # noqa: E402
from django.views.decorators.gzip import gzip_page  # noqa: E402
from django.views.decorators.http import (  # noqa: E402
    condition,
    conditional_page,
    require_GET,
    require_http_methods,
)
from django.views.decorators.vary import vary_on_headers  # noqa: E402
from rest_framework.views import APIView  # noqa: E402

from access_gate import AuthorizationEngine, RolePolicy, Subject, routes  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.drf import AccessGatePermission, AccessGateViewMixin  # noqa: E402
from access_gate.routes import (  # noqa: E402
    assert_routes_guarded,
    django_routes,
    passes_through,
)


def _subject(request: Any) -> Subject:
    role = request.headers.get("X-Role")
    return Subject("someone", roles=frozenset({role} if role else ()))


authz = DjangoAuthorizer(AuthorizationEngine([RolePolicy({"admin"})]), subject_resolver=_subject)
need = authz.require("report:read")
CACHED = "a caching decorator outside the guard can answer without it"


def _unknown(name: str) -> str:
    if sys.version_info < (3, 11):
        # A function's code does not say yet what the function was written in.
        name = f"{__name__}.{name.rpartition('.')[2]}"
    return f"{name} runs before the guard and is not known to call it"


# --- a cache outside the guard of a class-based view ---------------------------------------------


class CacheAboveOnHandler(View):
    @method_decorator(cache_page(60))
    @method_decorator(need)
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


class CacheListedFirst(View):
    @method_decorator([cache_page(60), need])
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


class GuardListedFirst(View):
    @method_decorator([need, cache_page(60)])
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


@method_decorator(cache_page(60), name="dispatch")
class CacheOnDispatch(View):
    @method_decorator(need)
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


@method_decorator(cache_page(60), name="dispatch")
@method_decorator(need, name="dispatch")
class CacheAboveGuardOnDispatch(View):
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


@method_decorator(need, name="dispatch")
@method_decorator(cache_page(60), name="dispatch")
class GuardAboveCacheOnDispatch(View):
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


class GuardOnHandler(View):
    @method_decorator(need)
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


class CacheUnderHandlerGuard(View):
    @method_decorator(need)
    @method_decorator(cache_page(60))
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


# --- Django REST framework ----------------------------------------------------------------------


class ApiHandlerUnderOwnDispatch(APIView):
    @method_decorator(need)
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")

    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> HttpResponse:
        return HttpResponse("no decision was made")


class Gated(AccessGateViewMixin, APIView):
    permission_classes = [AccessGatePermission]
    access_gate_authorizer = authz
    access_gate_actions = {"get": "report:read"}

    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


@method_decorator(cache_page(60), name="dispatch")
class GatedCacheOnDispatch(Gated):
    pass


class GatedCacheOnHandler(Gated):
    # The permission is checked in dispatch(), before the handler and its cache.
    @method_decorator(cache_page(60))
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


# --- wrappers that are not caches ---------------------------------------------------------------


@condition(etag_func=lambda request: "v1")
@need
def conditional(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


def memo(view: Any) -> Any:
    answers: dict[str, HttpResponse] = {}

    @functools.wraps(view)
    def wrapper(request: Any) -> HttpResponse:
        if request.path not in answers:
            answers[request.path] = view(request)
        return answers[request.path]

    return wrapper


@memo
@need
def memoised(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


def never_calls(view: Any) -> Any:
    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> HttpResponse:
        return HttpResponse("no decision was made")

    return wrapper


@method_decorator(never_calls, name="dispatch")
class UnknownOnDispatch(View):
    @method_decorator(need)
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


def hides_what_it_wraps(view: Any) -> Any:
    def wrapper(*args: Any, **kwargs: Any) -> HttpResponse:
        return HttpResponse("no decision was made")

    wrapper.__dict__.update(vars(view))
    return wrapper


@hides_what_it_wraps
@need
def copied_marks(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


def timed(view: Any) -> Any:
    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return view(*args, **kwargs)

    return passes_through(wrapper)


@timed
@need
def vouched(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


@memo
@timed
@need
def vouched_under_unknown(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


@csrf_exempt
@csrf_protect
@never_cache
@cache_control(private=True)
@login_required
@require_GET
@require_http_methods(["GET"])
@vary_on_headers("Cookie")
@xframe_options_exempt
@gzip_page
@conditional_page
@need
def under_the_frameworks_own(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


@method_decorator([never_cache, csrf_exempt], name="dispatch")
class FrameworksOwnOnDispatch(View):
    @method_decorator([csrf_protect, need])
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("for admins")


# --- a guard that holds something called a cache ------------------------------------------------


@functools.lru_cache
def _resource(request: Any) -> None:
    return None


class TenantCache:
    def __call__(self, request: Any) -> None:
        return None


def _holding(tenants: TenantCache) -> Any:
    def resolve(request: Any) -> None:
        return tenants(request)

    return resolve


class CachedDecisionAuthorizer(DjangoAuthorizer):
    pass


@authz.require("report:read", resource_resolver=_resource)
def cached_resolver(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


@authz.require("report:read", resource_resolver=_holding(TenantCache()))
def resolver_holds_a_cache(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


@CachedDecisionAuthorizer(
    AuthorizationEngine([RolePolicy({"admin"})]), subject_resolver=_subject
).require("report:read")
def authorizer_named_cached(request: Any) -> HttpResponse:
    return HttpResponse("for admins")


urlpatterns = [
    path("cache-above-on-handler/", CacheAboveOnHandler.as_view()),
    path("cache-listed-first/", CacheListedFirst.as_view()),
    path("guard-listed-first/", GuardListedFirst.as_view()),
    path("cache-on-dispatch/", CacheOnDispatch.as_view()),
    path("cache-above-guard-on-dispatch/", CacheAboveGuardOnDispatch.as_view()),
    path("guard-above-cache-on-dispatch/", GuardAboveCacheOnDispatch.as_view()),
    path("cache-in-urls/", cache_page(60)(GuardOnHandler.as_view())),
    path("guard-in-urls/", need(cache_page(60)(GuardOnHandler.as_view()))),
    path("cache-under-handler-guard/", CacheUnderHandlerGuard.as_view()),
    path("api-own-dispatch/", ApiHandlerUnderOwnDispatch.as_view()),
    path("gated/", Gated.as_view()),
    path("gated-cache-in-urls/", cache_page(60)(Gated.as_view())),
    path("gated-cache-on-dispatch/", GatedCacheOnDispatch.as_view()),
    path("gated-cache-on-handler/", GatedCacheOnHandler.as_view()),
    path("conditional/", conditional),
    path("memoised/", memoised),
    path("unknown-on-dispatch/", UnknownOnDispatch.as_view()),
    path("copied-marks/", copied_marks),
    path("vouched/", vouched),
    path("vouched-under-unknown/", vouched_under_unknown),
    path("frameworks-own/", under_the_frameworks_own),
    path("frameworks-own-on-dispatch/", FrameworksOwnOnDispatch.as_view()),
    path("cached-resolver/", cached_resolver),
    path("resolver-holds-a-cache/", resolver_holds_a_cache),
    path("authorizer-named-cached/", authorizer_named_cached),
]


def found() -> dict[str, tuple[str, str]]:
    by_path: dict[str, tuple[str, str]] = {}
    for route in django_routes(__name__).routes:
        assert route.path not in by_path, "one row for each of these routes"
        by_path[route.path] = (route.status.value, route.note)
    return by_path


def test_a_cache_outside_the_guard_of_a_class_based_view_is_only_declared() -> None:
    routes_ = found()

    for route in (
        "/cache-above-on-handler/",
        "/cache-listed-first/",
        "/cache-on-dispatch/",
        "/cache-above-guard-on-dispatch/",
        "/cache-in-urls/",
    ):
        assert routes_[route] == ("declared", CACHED), route
    # The same decorators with the guard outermost: the decision comes first.
    for route in (
        "/guard-listed-first/",
        "/guard-above-cache-on-dispatch/",
        "/guard-in-urls/",
        "/cache-under-handler-guard/",
    ):
        assert routes_[route] == ("guarded", ""), route


@pytest.mark.parametrize(
    ("view", "served"),
    [
        (CacheAboveOnHandler, True),
        (CacheListedFirst, True),
        (CacheOnDispatch, True),
        (CacheAboveGuardOnDispatch, True),
        (GuardListedFirst, False),
        (GuardAboveCacheOnDispatch, False),
        (CacheUnderHandlerGuard, False),
    ],
)
def test_what_the_audit_says_of_a_cache_is_what_a_request_gets(view: Any, served: bool) -> None:
    cache.clear()
    handler = view.as_view()
    factory = RequestFactory()

    assert handler(factory.get("/page/", headers={"X-Role": "admin"})).content == b"for admins"
    # The same page, asked for by someone the policy denies.
    if served:
        assert handler(factory.get("/page/")).content == b"for admins"
    else:
        with pytest.raises(PermissionDenied):
            handler(factory.get("/page/"))


def test_a_drf_handlers_guard_under_a_replaced_dispatch_is_only_declared() -> None:
    note = "dispatch() is replaced, so the handler's guard is not verified"

    assert found()["/api-own-dispatch/"] == ("declared", note)
    answer = ApiHandlerUnderOwnDispatch.as_view()(RequestFactory().get("/x/"))
    assert answer.content == b"no decision was made"


def test_a_cache_around_a_drf_view_is_outside_its_permission() -> None:
    routes_ = found()

    assert routes_["/gated/"] == ("guarded", "")
    assert routes_["/gated-cache-in-urls/"] == ("declared", CACHED)
    assert routes_["/gated-cache-on-dispatch/"] == ("declared", CACHED)
    # A cache on the handler is under dispatch(), where the permission is checked.
    assert routes_["/gated-cache-on-handler/"] == ("guarded", "")


def test_a_wrapper_the_audit_does_not_know_is_not_taken_for_harmless() -> None:
    routes_ = found()
    here = f"{__name__}."

    assert routes_["/conditional/"][0] == "declared"
    assert "django.views.decorators.http" in routes_["/conditional/"][1]
    assert routes_["/memoised/"] == ("declared", _unknown(f"{here}memo.<locals>.wrapper"))
    assert routes_["/unknown-on-dispatch/"] == (
        "declared",
        _unknown(f"{here}never_calls.<locals>.wrapper"),
    )
    # A wrapper that carries the marks and does not say what it wraps.
    assert routes_["/copied-marks/"] == (
        "declared",
        _unknown(f"{here}hides_what_it_wraps.<locals>.wrapper"),
    )
    answer = UnknownOnDispatch.as_view()(RequestFactory().get("/x/"))
    assert answer.content == b"no decision was made"
    with pytest.raises(AssertionError, match="memoised"):
        assert_routes_guarded(django_routes(__name__), strict=True)


def test_a_wrapper_the_application_vouches_for_is_passed_through() -> None:
    routes_ = found()

    assert routes_["/vouched/"] == ("guarded", "")
    # The word covers that wrapper, not one put around it.
    assert routes_["/vouched-under-unknown/"][0] == "declared"
    with pytest.raises(TypeError, match="function a decorator returns"):
        passes_through(object())


def test_the_frameworks_own_decorators_are_known_to_call_through() -> None:
    routes_ = found()

    assert routes_["/frameworks-own/"] == ("guarded", "")
    assert routes_["/frameworks-own-on-dispatch/"] == ("guarded", "")


def test_a_guard_that_holds_a_cache_of_its_own_is_still_a_guard() -> None:
    routes_ = found()

    for route in ("/cached-resolver/", "/resolver-holds-a-cache/", "/authorizer-named-cached/"):
        assert routes_[route] == ("guarded", ""), route


def test_a_decorator_that_cannot_be_read_is_not_taken_for_harmless() -> None:
    def refuses_to_decorate(view: Any) -> Any:
        raise RuntimeError("not this one")

    def loses_what_it_wraps(view: Any) -> Any:
        return lambda *args, **kwargs: None

    for decorator in (refuses_to_decorate, loses_what_it_wraps):
        try:

            class Odd(View):
                @method_decorator(decorator)
                @method_decorator(need)
                def get(self, request: Any) -> HttpResponse:
                    return HttpResponse("x")
        except RuntimeError:
            # Django applies it when the class is made, as the audit does.
            continue
        (row,) = routes._class_rows("/odd/", "", Odd.as_view(), Odd, ["get"])
        assert routes._answer(row.marks)[0] is routes.RouteStatus.DECLARED

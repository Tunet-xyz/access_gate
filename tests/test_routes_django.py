"""The route audit over a Django URLconf, with Django REST framework views."""

from __future__ import annotations

import io
from typing import Any

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")

from django.core.exceptions import PermissionDenied  # noqa: E402
from django.http import HttpResponse  # noqa: E402
from django.urls import include, path, re_path  # noqa: E402
from django.utils.decorators import method_decorator  # noqa: E402
from django.views import View  # noqa: E402
from django.views.decorators.cache import cache_page, never_cache  # noqa: E402
from django.views.decorators.csrf import csrf_exempt  # noqa: E402
from django.views.decorators.http import require_http_methods  # noqa: E402
from rest_framework.decorators import action, api_view  # noqa: E402
from rest_framework.permissions import IsAuthenticated  # noqa: E402
from rest_framework.routers import SimpleRouter  # noqa: E402
from rest_framework.views import APIView  # noqa: E402
from rest_framework.viewsets import ViewSet  # noqa: E402

from access_gate import AuthorizationEngine, RolePolicy, routes  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.drf import (  # noqa: E402
    AccessGatePermission,
    AccessGateViewMixin,
    object_action,
)
from access_gate.routes import (  # noqa: E402
    RouteStatus,
    assert_routes_guarded,
    checks_inside,
    django_routes,
    exempt,
)

authz = DjangoAuthorizer(AuthorizationEngine([RolePolicy({"admin"})]))


@csrf_exempt
@require_http_methods(["GET"])
@authz.require("report:read")
def report(request: Any) -> HttpResponse:
    return HttpResponse("report")


@authz.require("report:read")
async def report_async(request: Any) -> HttpResponse:
    return HttpResponse("report")


def bare(request: Any) -> HttpResponse:
    return HttpResponse("bare")


@exempt("a health check for the load balancer")
def health(request: Any) -> HttpResponse:
    return HttpResponse("ok")


@checks_inside("report:update")
def inside(request: Any) -> HttpResponse:
    return HttpResponse("ok")


@method_decorator(authz.require("page:any"), name="dispatch")
class Guarded(View):
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("x")

    def post(self, request: Any) -> HttpResponse:
        return HttpResponse("x")


class Inherits(Guarded):
    def delete(self, request: Any) -> HttpResponse:
        return HttpResponse("x")


class ReplacesDispatch(Guarded):
    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        return HttpResponse("no decision was made")


class PerMethod(View):
    @method_decorator(authz.require("page:read"))
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("x")

    def post(self, request: Any) -> HttpResponse:
        return HttpResponse("x")


class ReplacesGet(PerMethod):
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("no decision was made")


class OwnHeadAndOptions(View):
    @method_decorator(authz.require("page:read"))
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("x")

    def head(self, request: Any) -> HttpResponse:
        return HttpResponse("no decision was made")

    def options(self, request: Any, *args: Any, **kwargs: Any) -> HttpResponse:
        return HttpResponse("no decision was made")


class HandlerUnderOwnDispatch(PerMethod):
    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        return HttpResponse("no decision was made")


@cache_page(60)
@authz.require("report:read")
def cached_outside(request: Any) -> HttpResponse:
    return HttpResponse("report")


@authz.require("report:read")
@cache_page(60)
def cached_inside(request: Any) -> HttpResponse:
    return HttpResponse("report")


@never_cache
@authz.require("report:read")
def never_cached(request: Any) -> HttpResponse:
    return HttpResponse("report")


@authz.require("report:read")
@authz.require("report:export")
def guarded_twice(request: Any) -> HttpResponse:
    return HttpResponse("report")


@exempt("a public page")
class Public(View):
    def get(self, request: Any) -> HttpResponse:
        return HttpResponse("x")


class PublicChild(Public):
    pass


class Api(APIView):
    permission_classes = [AccessGatePermission]
    access_gate_authorizer = authz
    access_gate_actions = {"get": "api:read"}

    def get(self, request: Any) -> None: ...

    def post(self, request: Any) -> None: ...


class Both(Api):
    permission_classes = [IsAuthenticated & AccessGatePermission]


class Either(Api):
    permission_classes = [IsAuthenticated | AccessGatePermission]


class Negated(Api):
    permission_classes = [~AccessGatePermission]


class Dynamic(Api):
    def get_permissions(self) -> list[Any]:
        return []


class SkipsChecks(Api):
    def initial(self, request: Any, *args: Any, **kwargs: Any) -> None:
        return None


class Plain(APIView):
    access_gate_authorizer: Any = None
    access_gate_actions: Any = None

    def get(self, request: Any) -> None: ...


class Reports(AccessGateViewMixin, ViewSet):
    permission_classes = [AccessGatePermission]
    access_gate_authorizer = authz
    access_gate_actions = {"list": "report:list", "retrieve": object_action("report:read")}

    def list(self, request: Any) -> None: ...

    def retrieve(self, request: Any, pk: str | None = None) -> None: ...

    @action(detail=True, methods=["post"])
    def publish(self, request: Any, pk: str | None = None) -> None: ...


class OwnChecks(Reports):
    def check_permissions(self, request: Any) -> None:
        return None


class ChecksOfABase:
    def check_permissions(self, request: Any) -> None:
        return None


class BaseChecks(AccessGateViewMixin, ChecksOfABase, APIView):
    permission_classes = [AccessGatePermission]
    access_gate_authorizer = authz
    access_gate_actions = {"get": "api:read"}

    def get(self, request: Any) -> None: ...


@api_view(["GET", "POST"])
@authz.require("function:use")
def api_function(request: Any) -> None: ...


@api_view(["GET"])
def api_function_open(request: Any) -> None: ...


class NotDrf:
    """Something else with a ``cls`` attribute is not taken for a DRF view."""

    cls = dict

    def __call__(self, request: Any) -> HttpResponse:
        return HttpResponse("x")


router = SimpleRouter()
router.register("reports", Reports, basename="report")

urlpatterns = [
    path("report/", report, name="report"),
    path("report-async/", report_async),
    path("bare/", bare),
    path("health/", health),
    path("inside/", inside),
    path("guarded/", Guarded.as_view()),
    path("inherits/", Inherits.as_view()),
    path("replaces-dispatch/", ReplacesDispatch.as_view()),
    path("per-method/", PerMethod.as_view()),
    path("replaces-get/", ReplacesGet.as_view()),
    path("wrapped/", authz.require("wrapped:any")(PerMethod.as_view())),
    path("public/", Public.as_view()),
    path("own-head-and-options/", OwnHeadAndOptions.as_view()),
    path("handler-under-own-dispatch/", HandlerUnderOwnDispatch.as_view()),
    path("cached-outside/", cached_outside),
    path("cached-inside/", cached_inside),
    path("never-cached/", never_cached),
    path("guarded-twice/", guarded_twice),
    path("cached-class/", cache_page(60)(Guarded.as_view())),
    path("public-child/", PublicChild.as_view()),
    path("api/", Api.as_view()),
    path("both/", Both.as_view()),
    path("either/", Either.as_view()),
    path("negated/", Negated.as_view()),
    path("dynamic/", Dynamic.as_view()),
    path("skips/", SkipsChecks.as_view()),
    path("own-checks/", OwnChecks.as_view({"get": "list"})),
    path("base-checks/", BaseChecks.as_view()),
    path("plain/", Plain.as_view()),
    path(
        "configured-in-urls/",
        Plain.as_view(
            permission_classes=[AccessGatePermission],
            access_gate_authorizer=authz,
            access_gate_actions={"get": "plain:read"},
        ),
    ),
    path("switched-off-in-urls/", Api.as_view(permission_classes=[])),
    path("api-function/", api_function),
    path("api-function-open/", api_function_open),
    path("not-drf/", NotDrf()),
    path("v1/", include(router.urls)),
    path(
        "nested/",
        include(([re_path(r"^item/(?P<pk>\d+)/$", report, name="item")], "app"), namespace="ns"),
    ),
]


def found() -> dict[str, list[tuple[tuple[str, ...], str, tuple[str, ...], str]]]:
    by_path: dict[str, list[tuple[tuple[str, ...], str, tuple[str, ...], str]]] = {}
    for route in django_routes(__name__).routes:
        by_path.setdefault(route.path, []).append(
            (route.methods, route.status.value, route.actions, route.note)
        )
    return by_path


def test_function_views() -> None:
    routes_ = found()

    # Through other decorators, and for an async view.
    assert routes_["/report/"] == [(("*",), "guarded", ("report:read",), "")]
    assert routes_["/report-async/"] == [(("*",), "guarded", ("report:read",), "")]
    assert routes_["/bare/"] == [(("*",), "unguarded", (), "")]
    assert routes_["/health/"] == [(("*",), "exempt", (), "a health check for the load balancer")]
    assert routes_["/inside/"] == [(("*",), "declared", ("report:update",), "")]
    assert routes_["/not-drf/"] == [(("*",), "unguarded", (), "")]


def test_class_based_views_are_read_method_by_method() -> None:
    routes_ = found()

    assert routes_["/guarded/"] == [(("GET", "POST"), "guarded", ("page:any",), "")]
    assert routes_["/inherits/"] == [(("GET", "POST", "DELETE"), "guarded", ("page:any",), "")]
    # A subclass that replaces what carried the guard has none.
    assert routes_["/replaces-dispatch/"] == [(("GET", "POST", "*"), "unguarded", (), "")]
    assert routes_["/per-method/"] == [
        (("GET",), "guarded", ("page:read",), ""),
        (("POST",), "unguarded", (), ""),
    ]
    assert routes_["/replaces-get/"] == [(("GET", "POST"), "unguarded", (), "")]
    # A guard around as_view() covers every method.
    assert routes_["/wrapped/"] == [
        (("GET",), "guarded", ("wrapped:any", "page:read"), ""),
        (("POST",), "guarded", ("wrapped:any",), ""),
    ]
    assert routes_["/public/"] == [(("GET",), "exempt", (), "a public page")]
    # An exemption is not inherited.
    assert routes_["/public-child/"] == [(("GET",), "unguarded", (), "")]


def test_drf_views_are_guarded_by_the_permission_class() -> None:
    routes_ = found()
    unmapped = "no action is mapped, so it is always denied"
    combined = "AccessGatePermission is combined with | or ~, so another permission can allow"

    assert routes_["/api/"] == [
        (("GET",), "guarded", ("api:read",), ""),
        (("POST",), "guarded", (), unmapped),
    ]
    assert routes_["/both/"] == routes_["/api/"]
    assert routes_["/either/"] == [(("GET", "POST"), "unguarded", (), combined)]
    assert routes_["/negated/"] == [(("GET", "POST"), "unguarded", (), combined)]
    assert routes_["/plain/"] == [(("GET",), "unguarded", (), "")]
    # as_view(...) in the URLconf decides, in both directions.
    assert routes_["/configured-in-urls/"] == [(("GET",), "guarded", ("plain:read",), "")]
    assert routes_["/switched-off-in-urls/"] == [(("GET", "POST"), "unguarded", (), "")]


def test_a_drf_view_that_replaces_the_permission_checks_is_only_declared() -> None:
    routes_ = found()

    assert routes_["/dynamic/"] == [
        (
            ("GET",),
            "declared",
            ("api:read",),
            "get_permissions() is overridden, so the permission is not verified",
        ),
        (("POST",), "declared", (), routes_["/dynamic/"][0][3]),
    ]
    assert routes_["/skips/"][0][1] == "declared"
    assert routes_["/skips/"][0][3].startswith("initial() is overridden")
    # The mixin has a check_permissions() that calls the next one: that one counts.
    assert routes_["/v1/reports/"][0][1] == "guarded"
    for path_ in ("/own-checks/", "/base-checks/"):
        assert routes_[path_][0][1] == "declared"
        assert routes_[path_][0][3].startswith("check_permissions() is overridden")


def test_viewsets_and_function_api_views() -> None:
    routes_ = found()

    assert routes_["/v1/reports/"] == [(("GET",), "guarded", ("report:list",), "")]
    assert routes_["/v1/reports/(?P<pk>[^/.]+)/"] == [
        (("GET",), "guarded", ("report:read",), "decided for each object")
    ]
    assert routes_["/v1/reports/(?P<pk>[^/.]+)/publish/"] == [
        (("POST",), "guarded", (), "no action is mapped, so it is always denied")
    ]
    # require() under @api_view is behind DRF's own handler, and still found.
    assert routes_["/api-function/"] == [(("GET", "POST"), "guarded", ("function:use",), "")]
    assert routes_["/api-function-open/"] == [(("GET",), "unguarded", (), "")]


def test_included_patterns_carry_their_prefix_and_namespace() -> None:
    audit = django_routes(__name__)

    (nested,) = [route for route in audit.routes if route.path.startswith("/nested/")]
    assert (nested.path, nested.name, nested.status.value) == (
        r"/nested/item/(?P<pk>\d+)/",
        "ns:item",
        "guarded",
    )
    assert [r.name for r in audit.routes if r.path == "/report/"] == ["report"]
    assert {r.view for r in audit.routes if r.path == "/api/"} == {f"{__name__}.Api"}


def test_what_the_audit_says_is_what_a_request_gets() -> None:
    """The statuses are claims about requests: check two of them with real ones."""

    from django.test import RequestFactory

    anonymous = RequestFactory().get("/")
    anonymous.user = type("Anonymous", (), {"is_authenticated": False, "pk": None})()

    with pytest.raises(PermissionDenied):
        Guarded.as_view()(anonymous)
    assert ReplacesDispatch.as_view()(anonymous).content == b"no decision was made"
    assert ReplacesGet.as_view()(anonymous).content == b"no decision was made"


def test_the_assertion_and_the_exemptions() -> None:
    with pytest.raises(AssertionError) as caught:
        assert_routes_guarded(django_routes(__name__))
    message = str(caught.value)
    assert "unguarded  * /bare/" in message
    assert "/report/" not in message and "/health/" not in message

    exempted = django_routes(
        __name__,
        exempt={"/*": "everything else is behind the reverse proxy's own sign-in"},
    )
    assert_routes_guarded(exempted)
    assert not exempted.ok(strict=True)  # /inside/ and the views that only declare
    assert {r.status.value for r in exempted.routes} == {"guarded", "declared", "exempt"}
    # A pattern never turns a guarded route into an exempt one.
    assert [r.status.value for r in exempted.routes if r.path == "/report/"] == ["guarded"]


def test_the_command_audits_a_urlconf(monkeypatch: pytest.MonkeyPatch) -> None:
    out = io.StringIO()

    status = routes.main(["django", "--urlconf", __name__], stdout=out)

    assert status == 1
    lines = out.getvalue().splitlines()
    assert any(line.startswith("guarded    *") and "/report/" in line for line in lines)
    assert lines[-1].endswith("unguarded") and "guarded," in lines[-1]


# --- found in review ---------------------------------------------------------------------------


def _get(path: str, method: str = "GET") -> Any:
    from django.test import RequestFactory

    request = RequestFactory().generic(method, path)
    request.user = type("Anonymous", (), {"is_authenticated": False, "pk": None})()
    return request


def test_a_classes_own_head_and_options_handlers_are_rows() -> None:
    routes_ = found()

    # Django answers OPTIONS itself and sends HEAD to get(), unless the class
    # has handlers of its own: those are reached without get()'s guard.
    assert routes_["/per-method/"][0][0] == ("GET",)
    assert routes_["/own-head-and-options/"] == [
        (("GET",), "guarded", ("page:read",), ""),
        (("HEAD", "OPTIONS"), "unguarded", (), ""),
    ]
    anonymous = _get("/own-head-and-options/", "OPTIONS")
    assert OwnHeadAndOptions.as_view()(anonymous).content == b"no decision was made"


def test_a_handlers_guard_under_a_replaced_dispatch_is_only_declared() -> None:
    routes_ = found()
    note = "dispatch() is replaced, so the handler's guard is not verified"

    assert routes_["/handler-under-own-dispatch/"] == [
        (("GET", "*"), "declared", ("page:read",), note),
        (("POST",), "unguarded", (), ""),
    ]
    anonymous = _get("/handler-under-own-dispatch/")
    assert HandlerUnderOwnDispatch.as_view()(anonymous).content == b"no decision was made"
    # Declared is not verified: strictness refuses it.
    with pytest.raises(AssertionError, match="handler-under-own-dispatch"):
        assert_routes_guarded(django_routes(__name__, exempt={"/*": "x"}), strict=True)


def test_a_guard_under_a_cache_is_only_declared() -> None:
    routes_ = found()
    note = "a caching decorator outside the guard can answer without it"

    assert routes_["/cached-outside/"] == [(("*",), "declared", ("report:read",), note)]
    assert routes_["/cached-class/"] == [(("GET", "POST", "*"), "declared", ("page:any",), note)]
    # A cache under the guard is behind the decision, and never_cache is no cache.
    assert routes_["/cached-inside/"] == [(("*",), "guarded", ("report:read",), "")]
    assert routes_["/never-cached/"] == [(("*",), "guarded", ("report:read",), "")]
    assert routes_["/guarded-twice/"] == [(("*",), "guarded", ("report:export", "report:read"), "")]


def test_functools_caches_count_as_caches() -> None:
    import functools

    @authz.require("report:read")
    def view(request: Any) -> HttpResponse:
        return HttpResponse("x")

    for cached in (functools.lru_cache(view), functools.cache(view)):
        assert [mark.status for mark in routes._marks(cached)] == [RouteStatus.DECLARED]
    assert [mark.status for mark in routes._marks(view)] == [RouteStatus.GUARDED]


def test_a_viewsets_own_head_action_is_a_row() -> None:
    class Heads(AccessGateViewMixin, ViewSet):
        permission_classes = [AccessGatePermission]
        access_gate_authorizer = authz
        access_gate_actions = {"list": "report:list"}

        def list(self, request: Any) -> None: ...

        def peek(self, request: Any) -> None: ...

    usual = list(routes._drf_rows("/h/", "", Heads.as_view({"get": "list"})))
    own = list(routes._drf_rows("/h/", "", Heads.as_view({"get": "list", "head": "peek"})))

    assert [row.method for row in usual] == ["GET"]
    assert [row.method for row in own] == ["GET", "HEAD"]
    assert routes._answer(own[1].marks)[2] == "no action is mapped, so it is always denied"

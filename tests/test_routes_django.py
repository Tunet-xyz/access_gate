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
    path("public-child/", PublicChild.as_view()),
    path("api/", Api.as_view()),
    path("both/", Both.as_view()),
    path("either/", Either.as_view()),
    path("negated/", Negated.as_view()),
    path("dynamic/", Dynamic.as_view()),
    path("skips/", SkipsChecks.as_view()),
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
    assert routes_["/replaces-dispatch/"] == [(("GET", "POST"), "unguarded", (), "")]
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

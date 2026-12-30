from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any

import pytest

django = pytest.importorskip("django")
pytest.importorskip("rest_framework")
from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure()
django.setup()

from django.http import Http404, JsonResponse, StreamingHttpResponse  # noqa: E402
from rest_framework.authentication import BaseAuthentication  # noqa: E402
from rest_framework.decorators import action  # noqa: E402
from rest_framework.permissions import AllowAny  # noqa: E402
from rest_framework.renderers import BrowsableAPIRenderer, JSONRenderer  # noqa: E402
from rest_framework.request import override_method  # noqa: E402
from rest_framework.response import Response  # noqa: E402
from rest_framework.serializers import CharField, Serializer  # noqa: E402
from rest_framework.test import APIRequestFactory  # noqa: E402
from rest_framework.views import APIView  # noqa: E402
from rest_framework.viewsets import GenericViewSet, ViewSet  # noqa: E402

from access_gate import (  # noqa: E402
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    OwnerPolicy,
    Resource,
    RolePolicy,
    Subject,
)
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.drf import (  # noqa: E402
    AccessGatePermission,
    AccessGateViewMixin,
    ObjectAction,
    object_action,
)

DENIED_BODY = {"detail": "You do not have permission to perform this action."}
ADAPTER_LOGGER = "access_gate.adapters.drf"


class _Sink:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


class _HeaderAuthentication(BaseAuthentication):  # type: ignore[misc]
    """Authenticate every request from test headers, as a token class would."""

    def authenticate(self, request: Any) -> tuple[Any, None]:
        identifier = request.META.get("HTTP_X_USER")
        role = request.META.get("HTTP_X_ROLE")
        user = SimpleNamespace(
            pk=identifier,
            is_authenticated=identifier is not None,
            access_gate_roles=() if role is None else (role,),
        )
        return user, None


class _Assurance:
    def to_authorization_context(self) -> dict[str, str]:
        return {"schema": "session-armor.assurance/v1", "status": "trusted"}


def _engine(sink: _Sink) -> AuthorizationEngine:
    return AuthorizationEngine(
        [
            RolePolicy({"manager"}, actions={"report.list", "report.create"}),
            OwnerPolicy(actions={"report.read"}),
        ],
        audit_sink=sink,
    )


def _authorizer(sink: _Sink, **options: Any) -> DjangoAuthorizer:
    return DjangoAuthorizer(_engine(sink), **options)


def _boom(*args: object, **kwargs: object) -> Any:
    raise ConnectionError("scope service unavailable at 10.0.0.7")


def _get(path: str = "/reports", *, user: str | None = "7", role: str | None = None) -> Any:
    return _request("get", path, user=user, role=role)


def _request(
    method: str, path: str = "/reports", *, user: str | None = "7", role: str | None = None
) -> Any:
    headers: dict[str, str] = {}
    if user is not None:
        headers["HTTP_X_USER"] = user
    if role is not None:
        headers["HTTP_X_ROLE"] = role
    return getattr(APIRequestFactory(), method)(path, **headers)


def _plain_view(
    authorizer: object, actions: object, calls: list[str], *, omit: tuple[str, ...] = ()
) -> Any:
    class ReportList(APIView):  # type: ignore[misc]
        authentication_classes = [_HeaderAuthentication]
        permission_classes = [AccessGatePermission]
        renderer_classes = [JSONRenderer]

        def get(self, request: Any) -> Response:
            calls.append("get")
            return Response({"reports": []})

        def post(self, request: Any) -> Response:
            calls.append("post")
            return Response({"created": True}, status=201)

    if "authorizer" not in omit:
        ReportList.access_gate_authorizer = authorizer
    if "actions" not in omit:
        ReportList.access_gate_actions = actions
    return ReportList.as_view()


def _report_viewset(
    authorizer: DjangoAuthorizer,
    calls: list[str],
    *,
    resource: Any = None,
    loads_object: bool = True,
    with_resource_method: bool = True,
    retrieve_status: int = 200,
) -> Any:
    def default_resource(obj: Any) -> Resource:
        return Resource("report", obj["id"], {"owner_id": obj["owner_id"]})

    resolve = default_resource if resource is None else resource

    class ReportViewSet(AccessGateViewMixin, ViewSet):  # type: ignore[misc]
        authentication_classes = [_HeaderAuthentication]
        permission_classes = [AccessGatePermission]
        renderer_classes = [JSONRenderer]
        access_gate_authorizer = authorizer
        access_gate_actions = {
            "list": "report.list",
            "retrieve": object_action("report.read"),
        }

        def get_object(self) -> dict[str, str]:
            obj = {"id": self.kwargs["pk"], "owner_id": "7"}
            self.check_object_permissions(self.request, obj)
            return obj

        def list(self, request: Any) -> Response:
            calls.append("list")
            return Response({"reports": []})

        def retrieve(self, request: Any, pk: str) -> Response:
            calls.append("retrieve started")
            report = self.get_object() if loads_object else {"id": pk}
            calls.append("retrieve finished")
            return Response(report, status=retrieve_status)

    if with_resource_method:
        ReportViewSet.get_access_gate_resource = lambda self, obj: resolve(obj)
    return ReportViewSet


def _retrieve(viewset: Any, *, user: str | None = "7") -> Any:
    view = viewset.as_view({"get": "retrieve"})
    return view(_get("/reports/R-1", user=user), pk="R-1").render()


def test_a_plain_action_runs_the_view_when_the_policy_allows() -> None:
    sink = _Sink()
    calls: list[str] = []
    view = _plain_view(_authorizer(sink), {"get": "report.list"}, calls)

    response = view(_get(role="manager"))

    assert response.status_code == 200
    assert calls == ["get"]
    [(audited_request, decision)] = sink.records
    assert decision.allowed
    assert audited_request.action == "report.list"
    assert audited_request.subject == Subject("7", roles=frozenset({"manager"}))
    assert audited_request.resource is None
    assert dict(audited_request.context) == {"method": "GET", "path": "/reports"}


def test_a_denied_plain_action_never_runs_the_view_and_hides_the_reason() -> None:
    sink = _Sink()
    calls: list[str] = []
    view = _plain_view(_authorizer(sink), {"get": "report.list"}, calls)

    response = view(_get(role="viewer")).render()

    assert response.status_code == 403
    assert response.data == DENIED_BODY
    assert calls == []
    [(_, decision)] = sink.records
    assert not decision.allowed
    assert decision.policy == "role"
    assert decision.reason.encode() not in response.content
    assert b"role" not in response.content


def test_an_action_that_no_policy_covers_is_denied_by_default() -> None:
    sink = _Sink()
    calls: list[str] = []
    view = _plain_view(_authorizer(sink), {"get": "report.export"}, calls)

    response = view(_get(role="manager"))

    assert response.status_code == 403
    assert calls == []
    [(_, decision)] = sink.records
    assert decision.policy == "access_gate.default_deny"


def test_a_method_without_an_entry_is_denied_without_a_decision() -> None:
    sink = _Sink()
    calls: list[str] = []
    view = _plain_view(_authorizer(sink), {"get": "report.list"}, calls)

    response = view(_request("post", role="manager"))

    assert response.status_code == 403
    assert calls == []
    assert sink.records == []


@pytest.mark.parametrize(
    ("authorizer", "actions", "omit", "problem"),
    [
        (None, {"get": "report.list"}, ("authorizer",), "access_gate_authorizer"),
        (object(), {"get": "report.list"}, (), "access_gate_authorizer"),
        ("valid", None, ("actions",), "access_gate_actions is not a mapping"),
        ("valid", ["get"], (), "access_gate_actions is not a mapping"),
        ("valid", {"get": ["report.list"]}, (), "access_gate_actions['get']"),
        ("valid", {"get": ""}, (), "access_gate_actions['get']"),
    ],
)
def test_a_misconfigured_view_is_denied_and_the_mistake_is_logged(
    authorizer: object,
    actions: object,
    omit: tuple[str, ...],
    problem: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Sink()
    calls: list[str] = []
    configured = _authorizer(sink) if authorizer == "valid" else authorizer
    view = _plain_view(configured, actions, calls, omit=omit)

    with caplog.at_level(logging.ERROR, logger=ADAPTER_LOGGER):
        response = view(_get(role="manager"))

    assert response.status_code == 403
    assert calls == []
    assert sink.records == []
    [record] = caplog.records
    assert record.levelno == logging.ERROR
    assert "ReportList" in record.getMessage()
    assert problem in record.getMessage()


def test_a_request_without_a_method_is_denied() -> None:
    sink = _Sink()
    view = SimpleNamespace(
        access_gate_authorizer=_authorizer(sink),
        access_gate_actions={"get": "report.list"},
    )
    request = SimpleNamespace(method=None)

    assert AccessGatePermission().has_permission(request, view) is False
    assert AccessGatePermission().has_object_permission(request, view, object()) is False
    assert sink.records == []


def test_a_viewset_is_mapped_by_its_action_name() -> None:
    sink = _Sink()
    calls: list[str] = []
    view = _report_viewset(_authorizer(sink), calls).as_view({"get": "list"})

    allowed = view(_get(role="manager"))
    denied = view(_get(role="viewer"))

    assert (allowed.status_code, denied.status_code) == (200, 403)
    assert calls == ["list"]
    assert [request.action for request, _ in sink.records] == ["report.list", "report.list"]


def test_a_viewset_method_that_maps_to_no_action_is_denied() -> None:
    sink = _Sink()
    calls: list[str] = []
    view = _report_viewset(_authorizer(sink), calls).as_view({"get": "list"})

    posted = view(_request("post", role="manager"))
    options = view(_request("options", role="manager"))

    assert (posted.status_code, options.status_code) == (403, 403)
    assert calls == []
    assert sink.records == []


def test_an_object_action_is_decided_with_the_resource_of_the_loaded_object() -> None:
    sink = _Sink()
    calls: list[str] = []

    response = _retrieve(_report_viewset(_authorizer(sink), calls))

    assert response.status_code == 200
    assert response.data == {"id": "R-1", "owner_id": "7"}
    assert calls == ["retrieve started", "retrieve finished"]
    [(audited_request, decision)] = sink.records
    assert decision.allowed
    assert audited_request.action == "report.read"
    assert audited_request.resource == Resource("report", "R-1", {"owner_id": "7"})
    assert audited_request.subject.identifier == "7"


def test_a_denied_object_action_stops_the_view_at_get_object() -> None:
    sink = _Sink()
    calls: list[str] = []

    response = _retrieve(_report_viewset(_authorizer(sink), calls), user="8")

    assert response.status_code == 403
    assert response.data == DENIED_BODY
    assert calls == ["retrieve started"]
    [(_, decision)] = sink.records
    assert not decision.allowed
    assert decision.policy == "owner"
    assert decision.reason.encode() not in response.content


def test_an_object_action_without_a_resource_method_is_denied_and_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Sink()
    calls: list[str] = []
    viewset = _report_viewset(_authorizer(sink), calls, with_resource_method=False)

    with caplog.at_level(logging.ERROR, logger=ADAPTER_LOGGER):
        response = _retrieve(viewset)

    assert response.status_code == 403
    assert calls == []
    assert sink.records == []
    [record] = caplog.records
    assert "ReportViewSet" in record.getMessage()
    assert "get_access_gate_resource" in record.getMessage()
    view = SimpleNamespace(
        access_gate_authorizer=_authorizer(sink),
        access_gate_actions={"get": object_action("report.read")},
    )
    assert AccessGatePermission().has_object_permission(_get(), view, object()) is False
    assert sink.records == []


@pytest.mark.parametrize(
    ("resource", "error_type"),
    [(_boom, ConnectionError), (lambda obj: None, TypeError)],
)
def test_a_failing_resource_method_raises_unaudited_by_default(
    resource: Any, error_type: type[Exception]
) -> None:
    sink = _Sink()
    calls: list[str] = []
    viewset = _report_viewset(_authorizer(sink), calls, resource=resource)

    with pytest.raises(error_type):
        _retrieve(viewset)

    assert calls == ["retrieve started"]
    assert sink.records == []


@pytest.mark.parametrize(
    ("resource", "error_type"),
    [(_boom, "ConnectionError"), (lambda obj: None, "TypeError")],
)
def test_a_failing_resource_method_is_an_audited_denial_in_deny_mode(
    resource: Any, error_type: str
) -> None:
    sink = _Sink()
    calls: list[str] = []
    authorizer = _authorizer(sink, resolver_error_mode=ErrorMode.DENY)

    response = _retrieve(_report_viewset(authorizer, calls, resource=resource))

    assert response.status_code == 403
    assert response.data == DENIED_BODY
    assert b"10.0.0.7" not in response.content
    assert calls == ["retrieve started"]
    [(audited_request, decision)] = sink.records
    assert decision.policy == "access_gate.resolver"
    assert dict(decision.metadata) == {"resolver": "resource_resolver", "error_type": error_type}
    assert audited_request.action == "report.read"
    assert audited_request.resource is None


def test_a_resource_method_may_answer_with_a_404() -> None:
    sink = _Sink()
    calls: list[str] = []

    def missing(obj: Any) -> Resource:
        raise Http404("no such report")

    authorizer = _authorizer(sink, resolver_error_mode=ErrorMode.DENY)

    response = _retrieve(_report_viewset(authorizer, calls, resource=missing))

    assert response.status_code == 404
    assert sink.records == []


def test_a_failing_subject_resolver_follows_the_resolver_error_mode() -> None:
    sink = _Sink()
    calls: list[str] = []
    raising = _plain_view(_authorizer(sink, subject_resolver=_boom), {"get": "report.list"}, calls)
    denying = _plain_view(
        _authorizer(sink, subject_resolver=_boom, resolver_error_mode=ErrorMode.DENY),
        {"get": "report.list"},
        calls,
    )

    with pytest.raises(ConnectionError):
        raising(_get(role="manager"))
    assert sink.records == []

    response = denying(_get(role="manager")).render()

    assert response.status_code == 403
    assert response.data == DENIED_BODY
    assert b"10.0.0.7" not in response.content
    assert calls == []
    [(audited_request, decision)] = sink.records
    assert decision.policy == "access_gate.resolver"
    assert dict(decision.metadata) == {
        "resolver": "subject_resolver",
        "error_type": "ConnectionError",
    }
    assert not audited_request.subject.authenticated


def test_the_authorizer_sees_the_user_and_the_evidence_of_the_drf_request() -> None:
    sink = _Sink()
    calls: list[str] = []
    view = _plain_view(_authorizer(sink), {"get": "report.list"}, calls)
    request = _get(role="manager")
    request.session_assurance = _Assurance()
    # No middleware set a user: only DRF's authentication class knows the caller.
    assert not hasattr(request, "user")

    response = view(request)

    assert response.status_code == 200
    [(audited_request, _)] = sink.records
    assert audited_request.subject.identifier == "7"
    assert dict(audited_request.context["session_assurance"]) == {  # type: ignore[call-overload]
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
    }


def test_a_view_that_skips_the_object_decision_gets_a_403_from_the_mixin(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    sink = _Sink()
    calls: list[str] = []
    rollbacks: list[str] = []
    monkeypatch.setattr("rest_framework.views.set_rollback", lambda: rollbacks.append("rollback"))
    viewset = _report_viewset(_authorizer(sink), calls, loads_object=False)

    with caplog.at_level(logging.ERROR, logger=ADAPTER_LOGGER):
        response = _retrieve(viewset, user="8")

    assert response.status_code == 403
    assert response.data == DENIED_BODY
    assert b"R-1" not in response.content
    # The view ran: the mixin hides its response, it cannot undo what it did.
    assert calls == ["retrieve started", "retrieve finished"]
    assert rollbacks == ["rollback"]
    assert sink.records == []
    [record] = caplog.records
    assert record.levelno == logging.ERROR
    message = record.getMessage()
    assert "ReportViewSet" in message
    assert "'retrieve'" in message
    assert "'report.read'" in message
    assert "8" not in message


@pytest.mark.parametrize("answer", [JsonResponse, StreamingHttpResponse])
def test_the_mixin_looks_at_djangos_own_responses_too(
    answer: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """As a view has them for a file, or for a body that is JSON already."""

    calls: list[str] = []
    view = _guarded_by([AccessGatePermission], calls, _Sink())
    view.retrieve = lambda self, request, pk: answer({"secret": pk})

    response = view.as_view({"get": "retrieve"})(_get(), pk="R-1").render()

    assert (response.status_code, response.data) == (403, DENIED_BODY)
    assert "without the object decision for 'report.read'" in caplog.text


def test_the_mixin_leaves_an_error_response_alone(caplog: pytest.LogCaptureFixture) -> None:
    sink = _Sink()
    calls: list[str] = []
    viewset = _report_viewset(_authorizer(sink), calls, loads_object=False, retrieve_status=404)

    with caplog.at_level(logging.ERROR, logger=ADAPTER_LOGGER):
        response = _retrieve(viewset)

    assert response.status_code == 404
    assert caplog.records == []


def test_the_mixin_must_be_listed_before_the_drf_view_class() -> None:
    with pytest.raises(TypeError, match="before its DRF view class"):

        class Misplaced(APIView, AccessGateViewMixin):  # type: ignore[misc]
            pass

    class SharedBase(AccessGateViewMixin):
        pass

    class Placed(SharedBase, APIView):  # type: ignore[misc]
        pass

    assert Placed.finalize_response is AccessGateViewMixin.finalize_response


# --- the mixin and the permissions of the view --------------------------------------------


class _Bypassed(AccessGatePermission):
    """A subclass that decides on its own."""

    def has_permission(self, request: Any, view: Any) -> bool:
        return True


class _Extended(AccessGatePermission):
    def has_permission(self, request: Any, view: Any) -> bool:
        return bool(super().has_permission(request, view))


def _guarded_by(permissions: list[Any], calls: list[str], sink: _Sink, **changes: Any) -> Any:
    class Reports(AccessGateViewMixin, ViewSet):  # type: ignore[misc]
        authentication_classes = [_HeaderAuthentication]
        permission_classes = permissions
        renderer_classes = [JSONRenderer]
        access_gate_authorizer = _authorizer(sink)
        access_gate_actions = {
            "list": "report.list",
            "retrieve": object_action("report.read"),
        }

        def get_access_gate_resource(self, obj: str) -> Resource:
            return Resource("report", obj, {"owner_id": "7"})

        def list(self, request: Any) -> Response:
            calls.append("list")
            return Response({"reports": []})

        def retrieve(self, request: Any, pk: str) -> Response:
            calls.append("retrieve")
            self.check_object_permissions(request, pk)
            return Response({"id": pk})

        @action(detail=False)
        def about(self, request: Any) -> Response:
            calls.append("about")
            return Response({"about": "reports"})

    for name, value in changes.items():
        setattr(Reports, name, value)
    return Reports


def _answer(view: Any, handler: str, *, user: str = "7", role: str | None = None) -> int:
    given = {"pk": "R-1"} if handler == "retrieve" else {}
    response = view.as_view({"get": handler})(_get(user=user, role=role), **given).render()
    assert response.status_code == 200 or response.data == DENIED_BODY
    return int(response.status_code)


@pytest.mark.parametrize("handler", ["list", "retrieve"])
@pytest.mark.parametrize(
    "permissions",
    [[AllowAny], [], [AllowAny | AccessGatePermission], [_Bypassed]],
    ids=["another", "none", "another or it", "a subclass"],
)
def test_the_mixin_refuses_a_listed_action_that_the_permission_did_not_decide(
    permissions: list[Any], handler: str, caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []
    sink = _Sink()
    view = _guarded_by(permissions, calls, sink)

    # Also a caller whom the policies would allow: nobody asked them.
    assert _answer(view, handler, role="manager") == 403
    assert calls == [] and sink.records == []
    assert caplog.messages == [
        f"Reports has '{handler}' in access_gate_actions, but AccessGatePermission did not decide "
        "it; the request is denied. It belongs in permission_classes, and a subclass has to call "
        "its has_permission()."
    ]


@pytest.mark.parametrize(
    "permissions",
    [[AccessGatePermission | AllowAny], [~AccessGatePermission]],
    ids=["it or another", "not it"],
)
def test_the_mixin_refuses_what_the_permission_denied(
    permissions: list[Any], caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []
    sink = _Sink()
    view = _guarded_by(permissions, calls, sink)

    assert _answer(view, "list") == 403
    # An action with no entry is denied as well.
    assert _answer(view, "about") == 403
    assert calls == []
    assert [decision.allowed for _, decision in sink.records] == [False]
    assert caplog.messages == [
        "Reports let a request through that AccessGatePermission denied; the request is denied. "
        "Do not combine it with another permission using |."
    ] * len(caplog.messages)
    assert len(caplog.messages) == 2


@pytest.mark.parametrize(
    "permissions",
    [
        [AccessGatePermission],
        [_Extended],
        [AllowAny, AccessGatePermission],
        [AccessGatePermission & AllowAny],
        [AccessGatePermission | AllowAny],
    ],
    ids=["alone", "a subclass", "beside another", "and another", "or another"],
)
def test_the_mixin_lets_through_what_the_permission_allowed(
    permissions: list[Any], caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []
    view = _guarded_by(permissions, calls, _Sink())

    assert _answer(view, "list", role="manager") == 200
    assert _answer(view, "retrieve") == 200
    assert calls == ["list", "retrieve"]
    assert caplog.messages == []


def test_an_action_that_is_not_listed_can_be_public(caplog: pytest.LogCaptureFixture) -> None:
    """As ``@action(permission_classes=[AllowAny])`` makes it."""

    calls: list[str] = []
    view = _guarded_by([AllowAny], calls, _Sink())

    assert _answer(view, "about") == 200
    assert calls == ["about"] and caplog.messages == []


@pytest.mark.parametrize("handler", ["list", "retrieve"])
def test_a_view_that_never_checks_its_permissions_is_refused_afterwards(
    handler: str, caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []
    view = _guarded_by(
        [AccessGatePermission],
        calls,
        _Sink(),
        check_permissions=lambda self, request: None,
        check_object_permissions=lambda self, request, obj: None,
    )

    assert _answer(view, handler, role="manager") == 403
    assert calls == [handler]
    assert "AccessGatePermission did not decide it" in caplog.text


@pytest.mark.parametrize("handler", ["list", "retrieve", "about"])
def test_a_project_that_answers_errors_with_200_keeps_its_answers(
    handler: str, caplog: pytest.LogCaptureFixture
) -> None:
    """It puts an error code into the body. That answer is a refusal like any other."""

    calls: list[str] = []
    sink = _Sink()
    view = _guarded_by(
        [AccessGatePermission],
        calls,
        sink,
        get_exception_handler=lambda self: lambda exc, context: Response(
            {"error": exc.status_code}, status=200
        ),
    )
    given = {"pk": "R-1"} if handler == "retrieve" else {}

    response = view.as_view({"get": handler})(_get(user="8"), **given).render()

    assert (response.status_code, response.data) == (200, {"error": 403})
    assert calls == (["retrieve"] if handler == "retrieve" else [])
    assert caplog.messages == []
    # What the view itself answers with is looked at as ever.
    view.check_object_permissions = lambda self, request, obj: None
    if handler == "retrieve":
        response = view.as_view({"get": handler})(_get(user="8"), **given).render()
        assert (response.status_code, response.data) == (403, DENIED_BODY)
        assert "without the object decision for 'report.read'" in caplog.text


def test_the_browsable_api_and_options_see_what_a_request_would_get(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Both ask with a request of their own whether the caller may use another method."""

    class Form(Serializer):  # type: ignore[misc]
        title = CharField()

    def view(permissions: list[Any], **more: str) -> Any:
        class Reports(AccessGateViewMixin, GenericViewSet):  # type: ignore[misc]
            authentication_classes = [_HeaderAuthentication]
            permission_classes = permissions
            renderer_classes = [JSONRenderer]
            serializer_class = Form
            access_gate_authorizer = _authorizer(_Sink())
            access_gate_actions = {"create": "report.create", "metadata": "report.list"} | more

            def list(self, request: Any) -> Response:
                return Response([])

            def create(self, request: Any) -> Response:
                return pytest.fail("the view ran")

        return Reports.as_view({"get": "list", "post": "create"})

    def offered(asked: Any) -> bool:
        """Whether a page of the browsable API would have a form for a new report."""

        shown = asked.renderer_context["view"]
        with override_method(shown, shown.request, "POST") as request:
            form = BrowsableAPIRenderer().show_form_for_method(shown, "POST", request, None)
            return bool(form)

    listed = {"list": "report.list"}
    for permissions in ([AccessGatePermission], [AccessGatePermission | AllowAny]):
        assert offered(view(permissions, **listed)(_get(role="manager"))) is True
    assert caplog.messages == []
    # This list is public, and nobody decided who may create.
    public = view([AllowAny])(_get(role="manager"))
    assert public.status_code == 200 and caplog.messages == []
    assert offered(public) is False
    [message] = caplog.messages
    assert message.startswith("Reports has 'create' in access_gate_actions, but")

    options = view([AccessGatePermission])(_request("options", role="manager"))
    assert options.status_code == 200 and "POST" in options.data["actions"]
    assert view([AccessGatePermission])(_request("options")).status_code == 403
    assert view([AllowAny])(_request("options", role="manager")).status_code == 403


def test_a_plain_action_is_not_decided_again_for_an_object() -> None:
    sink = _Sink()
    view = SimpleNamespace(
        access_gate_authorizer=_authorizer(sink),
        access_gate_actions={"get": "report.list"},
    )
    request = _get(role="manager")

    assert AccessGatePermission().has_object_permission(request, view, object()) is True
    assert sink.records == []


def test_an_unconfigured_view_is_denied_for_objects_too() -> None:
    assert (
        AccessGatePermission().has_object_permission(_get(), SimpleNamespace(), object()) is False
    )


def test_an_object_action_stays_pending_until_a_decision_allows_it() -> None:
    sink = _Sink()

    class View(AccessGateViewMixin):
        access_gate_authorizer = _authorizer(sink)
        access_gate_actions = {"get": object_action("report.read")}

        def get_access_gate_resource(self, obj: str) -> Resource:
            return Resource("report", "R-1", {"owner_id": obj})

    view = View()
    permission = AccessGatePermission()
    request = SimpleNamespace(
        method="GET",
        path="/reports/R-1",
        user=SimpleNamespace(pk=7, is_authenticated=True),
    )
    pending = "_access_gate_state"

    assert permission.has_permission(request, view) is True
    assert sink.records == []
    assert getattr(request, pending) == ("get", "report.read")

    assert permission.has_object_permission(request, view, "8") is False
    assert getattr(request, pending) == ("get", "report.read")

    assert permission.has_object_permission(request, view, "7") is True
    assert getattr(request, pending) is None
    assert [decision.allowed for _, decision in sink.records] == [False, True]


def test_an_object_action_on_a_view_without_the_mixin_is_denied_before_the_view_runs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Sink()
    ran: list[str] = []

    class Unguarded(APIView):  # type: ignore[misc]
        authentication_classes = [_HeaderAuthentication]
        permission_classes = [AccessGatePermission]
        access_gate_authorizer = _authorizer(sink)
        access_gate_actions = {"get": object_action("report.read")}

        def get_access_gate_resource(self, obj: str) -> Resource:
            return Resource("report", "R-1", {"owner_id": obj})

        def get(self, request: Any) -> Response:
            # Never calls get_object(): without the mixin nothing would decide.
            ran.append("view")
            return Response({"secret": True})

    request = APIRequestFactory().get("/reports/R-1", HTTP_X_USER="7")
    with caplog.at_level(logging.ERROR, logger=ADAPTER_LOGGER):
        response = Unguarded.as_view()(request)

    assert response.status_code == 403
    assert ran == [] and sink.records == []
    assert "does not use AccessGateViewMixin" in caplog.text


def test_check_resolves_a_resource_resolver_under_the_resolver_error_mode() -> None:
    sink = _Sink()
    request = SimpleNamespace(
        method="GET", path="/r", user=SimpleNamespace(pk=7, is_authenticated=True)
    )

    def broken() -> Resource:
        raise LookupError("database detail")

    raising = _authorizer(sink)
    with pytest.raises(LookupError):
        raising.check(request, "report.read", resource_resolver=broken)

    denying = DjangoAuthorizer(_engine(sink), resolver_error_mode=ErrorMode.DENY)
    decision = denying.check(request, "report.read", resource_resolver=broken)
    assert not decision.allowed and decision.policy == "access_gate.resolver"
    assert decision.metadata == {"resolver": "resource_resolver", "error_type": "LookupError"}

    allowed = denying.check(
        request, "report.read", resource_resolver=lambda: Resource("report", "R", {"owner_id": "7"})
    )
    assert allowed.allowed
    with pytest.raises(TypeError, match="not both"):
        denying.check(
            request, "report.read", resource=Resource("report"), resource_resolver=broken
        )
    with pytest.raises(TypeError, match="callable"):
        denying.check(request, "report.read", resource_resolver="report")  # type: ignore[arg-type]


def test_object_action_requires_a_non_empty_action_string() -> None:
    assert object_action("report.read") == ObjectAction("report.read")
    for invalid in ("", None, 7):
        with pytest.raises(TypeError, match="non-empty action string"):
            object_action(invalid)  # type: ignore[arg-type]


def test_the_permission_message_is_generic() -> None:
    assert str(AccessGatePermission.message) == DENIED_BODY["detail"]

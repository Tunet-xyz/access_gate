from __future__ import annotations

import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi import Depends, FastAPI, HTTPException, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

from access_gate import (  # noqa: E402
    ActionAttribute,
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    FunctionPolicy,
    OwnerPolicy,
    Resource,
    RolePolicy,
    Subject,
)
from access_gate.adapters.fastapi import (  # noqa: E402
    FastAPIAuthorizer,
    default_context_resolver,
)


class _Sink:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


class _Assurance:
    def to_authorization_context(self) -> dict[str, str]:
        return {"schema": "session-armor.assurance/v1", "status": "trusted"}


def _subject(request: Request) -> Subject:
    identifier = request.headers.get("x-user", "")
    role = request.headers.get("x-role")
    return Subject(
        identifier,
        authenticated=bool(identifier),
        roles=frozenset() if role is None else frozenset({role}),
    )


def _engine(sink: _Sink) -> AuthorizationEngine:
    return AuthorizationEngine(
        [
            RolePolicy({"manager"}, actions={"report.list"}),
            OwnerPolicy(actions={"report.read"}),
        ],
        audit_sink=sink,
        policy_set_id="set-1",
    )


def _authorizer(sink: _Sink, **options: Any) -> FastAPIAuthorizer:
    options.setdefault("subject_resolver", _subject)
    return FastAPIAuthorizer(_engine(sink), **options)


def _boom(*args: object, **kwargs: object) -> Any:
    raise ConnectionError("scope service unavailable at 10.0.0.7")


def _report(request: Request) -> Resource:
    return Resource("report", request.path_params["report_id"], {"owner_id": "7"})


def _app(authorizer: FastAPIAuthorizer, calls: list[str], **require_options: Any) -> FastAPI:
    app = FastAPI()

    @app.get("/reports")
    async def list_reports(
        decision: Decision = Depends(authorizer.require("report.list")),  # noqa: B008
    ) -> dict[str, object]:
        calls.append("list")
        return {"allowed": decision.allowed}

    @app.get(
        "/reports/{report_id}",
        dependencies=[Depends(authorizer.require("report.read", **require_options))],
    )
    def read_report(report_id: str) -> dict[str, str]:
        calls.append("read")
        return {"id": report_id}

    @app.delete(
        "/reports/{report_id}",
        dependencies=[Depends(authorizer.require("report.delete"))],
    )
    def delete_report(report_id: str) -> dict[str, str]:
        calls.append("delete")
        return {"deleted": report_id}

    return app


MANAGER = {"x-user": "7", "x-role": "manager"}
VIEWER = {"x-user": "8", "x-role": "viewer"}


def test_an_allowed_request_runs_the_handler_and_receives_the_decision() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = TestClient(_app(_authorizer(sink), calls))

    response = client.get("/reports", headers=MANAGER)

    assert response.status_code == 200
    assert response.json() == {"allowed": True}
    assert calls == ["list"]
    [(audited_request, decision)] = sink.records
    assert decision.allowed
    assert audited_request.action == "report.list"
    assert audited_request.subject == Subject("7", roles=frozenset({"manager"}))
    assert audited_request.resource is None
    assert dict(audited_request.context) == {"method": "GET", "path": "/reports"}


def test_a_denied_request_never_runs_the_handler_and_hides_the_reason() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = TestClient(_app(_authorizer(sink), calls))

    response = client.get("/reports", headers=VIEWER)

    assert response.status_code == 403
    assert response.json() == {"detail": "Forbidden"}
    assert calls == []
    [(_, decision)] = sink.records
    assert not decision.allowed
    assert decision.policy == "role"
    assert decision.reason not in response.text
    assert "role" not in response.text
    assert "set-1" not in response.text


def test_an_action_that_no_policy_covers_is_denied_by_default() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = TestClient(_app(_authorizer(sink), calls))

    response = client.delete("/reports/R-1", headers=MANAGER)

    assert response.status_code == 403
    assert calls == []
    [(_, decision)] = sink.records
    assert decision.policy == "access_gate.default_deny"


def test_a_resource_resolver_reads_the_path_parameters() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = TestClient(_app(_authorizer(sink), calls, resource_resolver=_report))

    owner = client.get("/reports/R-1", headers=MANAGER)
    stranger = client.get("/reports/R-1", headers=VIEWER)

    assert (owner.status_code, stranger.status_code) == (200, 403)
    assert owner.json() == {"id": "R-1"}
    assert calls == ["read"]
    assert [request.resource for request, _ in sink.records] == [
        Resource("report", "R-1", {"owner_id": "7"}),
        Resource("report", "R-1", {"owner_id": "7"}),
    ]


def test_a_route_without_a_resource_resolver_gives_resource_policies_nothing_to_allow() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = TestClient(_app(_authorizer(sink), calls))

    response = client.get("/reports/R-1", headers=MANAGER)

    assert response.status_code == 403
    assert calls == []
    [(audited_request, _)] = sink.records
    assert audited_request.resource is None


def test_resolvers_may_be_coroutine_functions() -> None:
    sink = _Sink()
    calls: list[str] = []

    async def subject(request: Request) -> Subject:
        return _subject(request)

    async def context(request: Request) -> dict[str, object]:
        return {"client": "internal"}

    async def action_attributes(request: Request, action: str) -> dict[str, object]:
        return {"risk": 2, "action": action}

    async def resource(request: Request) -> Resource:
        return _report(request)

    authorizer = FastAPIAuthorizer(
        AuthorizationEngine(
            [
                OwnerPolicy(actions={"report.read"}),
                AttributePolicy(ActionAttribute("risk").less_than(3), actions={"report.read"}),
            ],
            audit_sink=sink,
        ),
        subject,
        context_resolver=context,
        action_attributes_resolver=action_attributes,
    )
    client = TestClient(_app(authorizer, calls, resource_resolver=resource))

    response = client.get("/reports/R-1", headers=MANAGER)

    assert response.status_code == 200
    [(audited_request, _)] = sink.records
    assert audited_request.subject.identifier == "7"
    assert dict(audited_request.context) == {"client": "internal"}
    assert dict(audited_request.action_attributes) == {"risk": 2, "action": "report.read"}
    assert audited_request.resource == Resource("report", "R-1", {"owner_id": "7"})


def test_a_synchronous_action_attributes_resolver_is_used() -> None:
    sink = _Sink()
    calls: list[str] = []
    authorizer = _authorizer(sink, action_attributes_resolver=lambda request, action: {"risk": 1})
    client = TestClient(_app(authorizer, calls))

    assert client.get("/reports", headers=MANAGER).status_code == 200
    [(audited_request, _)] = sink.records
    assert dict(audited_request.action_attributes) == {"risk": 1}


def test_resolver_errors_propagate_unaudited_by_default() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = TestClient(_app(_authorizer(sink), calls, resource_resolver=_boom))

    with pytest.raises(ConnectionError):
        client.get("/reports/R-1", headers=MANAGER)

    assert calls == []
    assert sink.records == []
    quiet = TestClient(
        _app(_authorizer(sink), calls, resource_resolver=_boom), raise_server_exceptions=False
    )
    response = quiet.get("/reports/R-1", headers=MANAGER)
    assert response.status_code == 500
    assert "10.0.0.7" not in response.text


@pytest.mark.parametrize(
    ("options", "require_options", "stage", "error_type", "subject_identifier"),
    [
        ({}, {"resource_resolver": _boom}, "resource_resolver", "ConnectionError", ""),
        ({"subject_resolver": _boom}, {}, "subject_resolver", "ConnectionError", ""),
        (
            {"subject_resolver": lambda request: None},
            {},
            "authorization_request",
            "TypeError",
            "",
        ),
        ({"context_resolver": _boom}, {}, "context_resolver", "ConnectionError", "7"),
        (
            {"action_attributes_resolver": _boom},
            {},
            "action_attributes_resolver",
            "ConnectionError",
            "7",
        ),
        (
            {"context_resolver": lambda request: {1: "x"}},
            {},
            "authorization_request",
            "TypeError",
            "7",
        ),
    ],
)
def test_deny_mode_turns_a_failure_at_each_stage_into_an_audited_denial(
    options: dict[str, Any],
    require_options: dict[str, Any],
    stage: str,
    error_type: str,
    subject_identifier: str,
) -> None:
    sink = _Sink()
    calls: list[str] = []
    authorizer = _authorizer(sink, resolver_error_mode=ErrorMode.DENY, **options)
    client = TestClient(_app(authorizer, calls, **require_options))

    response = client.get("/reports/R-1", headers=MANAGER)

    assert response.status_code == 403
    assert response.json() == {"detail": "Forbidden"}
    assert "10.0.0.7" not in response.text
    assert error_type not in response.text
    assert calls == []
    [(audited_request, decision)] = sink.records
    assert not decision.allowed
    assert decision.policy == "access_gate.resolver"
    assert dict(decision.metadata) == {
        "resolver": stage,
        "error_type": error_type,
        "policy_set_id": "set-1",
    }
    assert audited_request.action == "report.read"
    assert audited_request.subject.identifier == subject_identifier
    assert dict(audited_request.context) == {"method": "GET", "path": "/reports/R-1"}


def test_deny_mode_keeps_the_inputs_resolved_before_the_failure() -> None:
    sink = _Sink()
    calls: list[str] = []
    authorizer = _authorizer(sink, resolver_error_mode=ErrorMode.DENY, context_resolver=_boom)
    client = TestClient(_app(authorizer, calls, resource_resolver=_report))

    assert client.get("/reports/R-1", headers=MANAGER).status_code == 403
    [(audited_request, _)] = sink.records
    assert audited_request.resource == Resource("report", "R-1", {"owner_id": "7"})
    assert audited_request.subject == Subject("7", roles=frozenset({"manager"}))


def test_a_resolver_may_answer_with_an_http_exception_in_either_mode() -> None:
    sink = _Sink()
    calls: list[str] = []

    def missing(request: Request) -> Resource:
        raise HTTPException(status_code=404, detail="No such report.")

    for mode in (ErrorMode.RAISE, ErrorMode.DENY):
        authorizer = _authorizer(sink, resolver_error_mode=mode)
        client = TestClient(_app(authorizer, calls, resource_resolver=missing))
        assert client.get("/reports/R-1", headers=MANAGER).status_code == 404

    assert calls == []
    assert sink.records == []


def test_check_returns_the_audited_decision_without_raising() -> None:
    sink = _Sink()
    authorizer = _authorizer(sink)
    app = FastAPI()

    @app.get("/reports/{report_id}")
    async def read_report(report_id: str, request: Request) -> dict[str, bool]:
        resource = Resource("report", report_id, {"owner_id": "7"})
        read = await authorizer.check(request, "report.read", resource=resource)
        listed = await authorizer.check(request, "report.list")
        return {"read": read.allowed, "list": listed.allowed}

    client = TestClient(app)

    assert client.get("/reports/R-1", headers=MANAGER).json() == {"read": True, "list": True}
    assert client.get("/reports/R-1", headers=VIEWER).json() == {"read": False, "list": False}
    assert [(request.action, request.resource is None) for request, _ in sink.records] == [
        ("report.read", False),
        ("report.list", True),
        ("report.read", False),
        ("report.list", True),
    ]


def test_check_honours_the_resolver_error_mode() -> None:
    sink = _Sink()
    raising = _authorizer(sink, subject_resolver=_boom)
    denying = _authorizer(sink, subject_resolver=_boom, resolver_error_mode=ErrorMode.DENY)
    app = FastAPI()

    @app.get("/raising")
    async def raising_route(request: Request) -> dict[str, bool]:
        return {"allowed": (await raising.check(request, "report.list")).allowed}

    @app.get("/denying")
    async def denying_route(request: Request) -> dict[str, object]:
        decision = await denying.check(request, "report.list", resource=Resource("report", "1"))
        return {"allowed": decision.allowed, "policy": decision.policy}

    client = TestClient(app)

    with pytest.raises(ConnectionError):
        client.get("/raising", headers=MANAGER)
    assert sink.records == []
    assert client.get("/denying", headers=MANAGER).json() == {
        "allowed": False,
        "policy": "access_gate.resolver",
    }
    [(audited_request, _)] = sink.records
    assert audited_request.resource == Resource("report", "1")


@pytest.mark.parametrize("in_thread", [True, False])
def test_check_write_decides_both_states_of_a_resource(in_thread: bool) -> None:
    sink, threads = _Sink(), []

    def noted(request: AuthorizationRequest) -> Decision | None:
        threads.append(threading.get_ident())
        return None

    engine = AuthorizationEngine([OwnerPolicy(), FunctionPolicy("noted", noted)], audit_sink=sink)
    authorizer = FastAPIAuthorizer(engine, _subject, engine_in_thread=in_thread)
    denying = _authorizer(sink, subject_resolver=_boom, resolver_error_mode=ErrorMode.DENY)
    app = FastAPI()

    @app.patch("/reports/{owner}/{new_owner}")
    async def change(owner: str, new_owner: str, request: Request) -> dict[str, object]:
        before = Resource("report", "1", {"owner_id": owner})
        after = Resource("report", "1", {"owner_id": new_owner})
        names = await request.json()
        decision = await authorizer.check_write(
            request, "report.update", before=before, after=after, changed=names
        )
        unknown = await denying.check_write(request, "report.update", before=before, after=after)
        assert (unknown.allowed, unknown.policy) == (False, "access_gate.resolver")
        assert sink.records.pop()[0].resource is before
        return {"allowed": decision.allowed, "loop": threading.get_ident()}

    @app.post("/reports/{owner}")
    async def create(owner: str, request: Request) -> bool:
        after = Resource("report", "2", {"owner_id": owner})
        unknown = await denying.check_write(request, "report.create", before=None, after=after)
        assert not unknown.allowed and sink.records.pop()[0].resource is after
        return (
            await authorizer.check_write(request, "report.create", before=None, after=after)
        ).allowed

    # One event loop for all of them: the number of a thread that has ended is used again.
    with TestClient(app) as client:
        answers = [
            client.patch(f"/reports/{path}", headers=MANAGER, json=["title"]).json()
            for path in ("7/7", "7/8", "8/7")
        ]
        created = [client.post(f"/reports/{owner}", headers=MANAGER).json() for owner in "78"]

    assert [answer["allowed"] for answer in answers] == [True, False, False]
    assert created == [True, False]
    assert [
        (decision.allowed, decision.metadata["resource_state"], request.action_attributes)
        for request, decision in sink.records
    ] == [
        (True, "written", {"changed": ("title",), "previous": {"owner_id": "7"}}),
        (False, "written", {"changed": ("owner_id", "title"), "previous": {"owner_id": "7"}}),
        (False, "stored", {"changed": (), "previous": {"owner_id": "8"}}),
        (True, "written", {}),
        (False, "written", {}),
    ]
    assert dict(sink.records[0][0].context) == {"method": "PATCH", "path": "/reports/7/7"}
    loops = {answer["loop"] for answer in answers}
    assert loops.isdisjoint(threads) is in_thread and threads


@pytest.mark.parametrize("in_thread", [True, False])
def test_the_engine_runs_in_the_threadpool_unless_that_is_turned_off(in_thread: bool) -> None:
    policy_threads: list[int] = []
    sink_threads: list[int] = []

    def record_thread(request: AuthorizationRequest) -> Decision | None:
        policy_threads.append(threading.get_ident())
        return None

    class ThreadSink:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            sink_threads.append(threading.get_ident())

    authorizer = FastAPIAuthorizer(
        AuthorizationEngine(
            [AuthenticatedPolicy(), FunctionPolicy("thread", record_thread)],
            audit_sink=ThreadSink(),
        ),
        _subject,
        engine_in_thread=in_thread,
    )
    app = FastAPI()

    @app.get("/thread", dependencies=[Depends(authorizer.require("report.list"))])
    async def thread() -> dict[str, int]:
        return {"loop": threading.get_ident()}

    loop_thread = TestClient(app).get("/thread", headers=MANAGER).json()["loop"]

    assert len(policy_threads) == 1
    assert policy_threads == sink_threads
    assert (policy_threads[0] != loop_thread) is in_thread


def test_deny_mode_records_the_resolver_denial_through_the_same_engine_thread() -> None:
    sink_threads: list[int] = []

    class ThreadSink:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            sink_threads.append(threading.get_ident())

    authorizer = FastAPIAuthorizer(
        AuthorizationEngine([AuthenticatedPolicy()], audit_sink=ThreadSink()),
        _boom,
        resolver_error_mode=ErrorMode.DENY,
    )
    app = FastAPI()

    @app.get("/thread")
    async def thread(request: Request) -> dict[str, object]:
        decision = await authorizer.check(request, "report.list")
        return {"loop": threading.get_ident(), "allowed": decision.allowed}

    body = TestClient(app).get("/thread").json()

    assert body["allowed"] is False
    assert len(sink_threads) == 1
    assert sink_threads[0] != body["loop"]


def test_the_dependency_works_in_a_plain_starlette_application() -> None:
    sink = _Sink()
    calls: list[str] = []
    requirement = _authorizer(sink).require("report.read", resource_resolver=_report)

    async def read_report(request: Request) -> JSONResponse:
        decision = await requirement(request)
        calls.append("read")
        return JSONResponse({"id": request.path_params["report_id"], "allowed": decision.allowed})

    client = TestClient(Starlette(routes=[Route("/reports/{report_id}", read_report)]))

    owner = client.get("/reports/R-1", headers=MANAGER)
    stranger = client.get("/reports/R-1", headers=VIEWER)

    assert owner.json() == {"id": "R-1", "allowed": True}
    assert stranger.status_code == 403
    assert stranger.text == "Forbidden"
    assert calls == ["read"]
    assert len(sink.records) == 2


def test_the_default_context_carries_session_assurance_evidence() -> None:
    sink = _Sink()
    calls: list[str] = []
    app = _app(_authorizer(sink), calls)

    @app.middleware("http")
    async def attach_assurance(request: Request, call_next: Any) -> Any:
        request.state.session_assurance = _Assurance()
        return await call_next(request)

    assert TestClient(app).get("/reports", headers=MANAGER).status_code == 200
    [(audited_request, _)] = sink.records
    assert dict(audited_request.context["session_assurance"]) == {  # type: ignore[call-overload]
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
    }


def test_default_context_resolver_marks_malformed_evidence_invalid() -> None:
    class Broken:
        def to_authorization_context(self) -> dict[str, str]:
            raise RuntimeError("bad")

    class NotAMapping:
        def to_authorization_context(self) -> list[str]:
            return ["trusted"]

    def request(**state: object) -> Any:
        return SimpleNamespace(state=SimpleNamespace(**state))

    assert default_context_resolver(request()) == {}
    assert default_context_resolver(SimpleNamespace()) == {}  # type: ignore[arg-type]
    assert default_context_resolver(request(session_assurance="trusted")) == {}
    assert default_context_resolver(request(session_assurance=_Assurance())) == {
        "session_assurance": {"schema": "session-armor.assurance/v1", "status": "trusted"}
    }
    for malformed in (Broken(), NotAMapping()):
        assert default_context_resolver(request(session_assurance=malformed)) == {
            "session_assurance": {"schema": "invalid"}
        }


def test_the_authorizer_configuration_is_validated() -> None:
    engine = AuthorizationEngine([RolePolicy({"manager"})])

    with pytest.raises(ValueError, match="cannot ignore"):
        FastAPIAuthorizer(engine, _subject, resolver_error_mode=ErrorMode.IGNORE)
    with pytest.raises(TypeError, match="ErrorMode"):
        FastAPIAuthorizer(engine, _subject, resolver_error_mode="deny")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="bool"):
        FastAPIAuthorizer(engine, _subject, engine_in_thread=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="subject_resolver"):
        FastAPIAuthorizer(engine, None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="subject_resolver"):
        FastAPIAuthorizer(engine)  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="context_resolver"):
        FastAPIAuthorizer(engine, _subject, context_resolver=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="action_attributes_resolver"):
        FastAPIAuthorizer(
            engine,
            _subject,
            action_attributes_resolver={},  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match="positional"):
        FastAPIAuthorizer(engine, _subject, default_context_resolver)  # type: ignore[misc]


def test_require_rejects_a_missing_action_or_an_invalid_resource_resolver() -> None:
    authorizer = FastAPIAuthorizer(AuthorizationEngine([]), _subject)

    for invalid in ("", None, 7):
        with pytest.raises(TypeError, match="non-empty action string"):
            authorizer.require(invalid)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="resource_resolver"):
        authorizer.require("report.read", resource_resolver="report")  # type: ignore[arg-type]


def test_importing_the_core_does_not_import_fastapi_or_starlette() -> None:
    source = Path(__file__).resolve().parents[1] / "src"
    script = f"""
import sys
sys.path.insert(0, {str(source)!r})
import access_gate
import access_gate.adapters
loaded = sorted(name for name in sys.modules if name.split('.')[0] in ('fastapi', 'starlette'))
assert not loaded, loaded
"""
    subprocess.run([sys.executable, "-c", script], check=True)

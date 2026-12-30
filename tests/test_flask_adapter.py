from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

flask = pytest.importorskip("flask")
from flask import Flask, abort, g, request  # noqa: E402

from access_gate import (  # noqa: E402
    ActionAttribute,
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    OwnerPolicy,
    Resource,
    RolePolicy,
    Subject,
)
from access_gate.adapters.flask import (  # noqa: E402
    FlaskAuthorizer,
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


def _subject() -> Subject:
    identifier = request.headers.get("X-User", "")
    role = request.headers.get("X-Role")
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


def _authorizer(sink: _Sink, **options: Any) -> FlaskAuthorizer:
    options.setdefault("subject_resolver", _subject)
    return FlaskAuthorizer(_engine(sink), **options)


def _boom(*args: object, **kwargs: object) -> Any:
    raise ConnectionError("scope service unavailable at 10.0.0.7")


def _report(report_id: str) -> Resource:
    return Resource("report", report_id, {"owner_id": "7"})


def _app(authorizer: FlaskAuthorizer, calls: list[str], **require_options: Any) -> Flask:
    app = Flask(__name__)

    @app.get("/reports")
    @authorizer.require("report.list")
    def list_reports() -> dict[str, object]:
        calls.append("list")
        return {"reports": []}

    @app.get("/reports/<report_id>")
    @authorizer.require("report.read", **require_options)
    def read_report(report_id: str) -> dict[str, str]:
        calls.append("read")
        return {"id": report_id}

    @app.delete("/reports/<report_id>")
    @authorizer.require("report.delete")
    def delete_report(report_id: str) -> dict[str, str]:
        calls.append("delete")
        return {"deleted": report_id}

    return app


MANAGER = {"X-User": "7", "X-Role": "manager"}
VIEWER = {"X-User": "8", "X-Role": "viewer"}


def test_an_allowed_request_runs_the_view() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = _app(_authorizer(sink), calls).test_client()

    response = client.get("/reports", headers=MANAGER)

    assert response.status_code == 200
    assert response.get_json() == {"reports": []}
    assert calls == ["list"]
    [(audited_request, decision)] = sink.records
    assert decision.allowed
    assert audited_request.action == "report.list"
    assert audited_request.subject == Subject("7", roles=frozenset({"manager"}))
    assert audited_request.resource is None
    assert dict(audited_request.context) == {"method": "GET", "path": "/reports"}


def test_a_denied_request_never_runs_the_view_and_hides_the_reason() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = _app(_authorizer(sink), calls).test_client()

    response = client.get("/reports", headers=VIEWER)

    assert response.status_code == 403
    assert calls == []
    [(_, decision)] = sink.records
    assert not decision.allowed
    assert decision.policy == "role"
    body = response.get_data(as_text=True)
    assert "Forbidden" in body
    assert decision.reason not in body
    assert "role" not in body
    assert "set-1" not in body


def test_an_action_that_no_policy_covers_is_denied_by_default() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = _app(_authorizer(sink), calls).test_client()

    response = client.delete("/reports/R-1", headers=MANAGER)

    assert response.status_code == 403
    assert calls == []
    [(_, decision)] = sink.records
    assert decision.policy == "access_gate.default_deny"


def test_a_resource_resolver_receives_the_url_arguments() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = _app(_authorizer(sink), calls, resource_resolver=_report).test_client()

    owner = client.get("/reports/R-1", headers=MANAGER)
    stranger = client.get("/reports/R-1", headers=VIEWER)

    assert (owner.status_code, stranger.status_code) == (200, 403)
    assert owner.get_json() == {"id": "R-1"}
    assert calls == ["read"]
    assert [audited.resource for audited, _ in sink.records] == [
        Resource("report", "R-1", {"owner_id": "7"}),
        Resource("report", "R-1", {"owner_id": "7"}),
    ]


def test_a_view_without_a_resource_resolver_gives_resource_policies_nothing_to_allow() -> None:
    sink = _Sink()
    calls: list[str] = []
    client = _app(_authorizer(sink), calls).test_client()

    response = client.get("/reports/R-1", headers=MANAGER)

    assert response.status_code == 403
    assert calls == []
    [(audited_request, _)] = sink.records
    assert audited_request.resource is None


def test_the_action_attributes_resolver_receives_the_action() -> None:
    sink = _Sink()
    calls: list[str] = []
    authorizer = FlaskAuthorizer(
        AuthorizationEngine(
            [AttributePolicy(ActionAttribute("risk").less_than(3))], audit_sink=sink
        ),
        _subject,
        context_resolver=lambda: {"client": "internal"},
        action_attributes_resolver=lambda action: {"risk": 2, "action": action},
    )
    client = _app(authorizer, calls).test_client()

    assert client.get("/reports", headers=MANAGER).status_code == 200
    [(audited_request, _)] = sink.records
    assert dict(audited_request.context) == {"client": "internal"}
    assert dict(audited_request.action_attributes) == {"risk": 2, "action": "report.list"}


def test_the_decorated_view_keeps_its_name_and_documentation() -> None:
    authorizer = _authorizer(_Sink())

    @authorizer.require("report.list")
    def list_reports() -> str:
        """List the reports."""
        return "ok"

    @authorizer.require("report.list")
    async def list_reports_async() -> str:
        """List the reports without blocking."""
        return "ok"

    assert list_reports.__name__ == "list_reports"
    assert list_reports.__doc__ == "List the reports."
    assert list_reports_async.__name__ == "list_reports_async"
    assert list_reports_async.__wrapped__ is not None  # type: ignore[attr-defined]


def test_an_async_view_is_guarded_and_run_to_its_response() -> None:
    pytest.importorskip("asgiref")
    sink = _Sink()
    calls: list[str] = []
    authorizer = _authorizer(sink)
    app = Flask(__name__)

    @app.get("/reports/<report_id>")
    @authorizer.require("report.read", resource_resolver=_report)
    async def read_report(report_id: str) -> dict[str, str]:
        await asyncio.sleep(0)
        calls.append("read")
        return {"id": report_id, "path": request.path}

    client = app.test_client()

    owner = client.get("/reports/R-1", headers=MANAGER)
    stranger = client.get("/reports/R-1", headers=VIEWER)

    assert owner.get_json() == {"id": "R-1", "path": "/reports/R-1"}
    assert stranger.status_code == 403
    assert calls == ["read"]
    assert [decision.allowed for _, decision in sink.records] == [True, False]


def test_resolver_errors_propagate_unaudited_by_default() -> None:
    sink = _Sink()
    calls: list[str] = []
    app = _app(_authorizer(sink), calls, resource_resolver=_boom)
    app.testing = True

    with pytest.raises(ConnectionError):
        app.test_client().get("/reports/R-1", headers=MANAGER)

    assert calls == []
    assert sink.records == []
    app.testing = False
    response = app.test_client().get("/reports/R-1", headers=MANAGER)
    assert response.status_code == 500
    assert "10.0.0.7" not in response.get_data(as_text=True)


async def _async_subject() -> Subject:
    return Subject("7")


class _Deferred:
    """An awaitable that is not a coroutine, such as a future."""

    def __await__(self) -> Any:
        yield


@pytest.mark.parametrize(
    ("options", "require_options", "stage", "error_type", "subject_identifier"),
    [
        ({}, {"resource_resolver": _boom}, "resource_resolver", "ConnectionError", ""),
        ({"subject_resolver": _boom}, {}, "subject_resolver", "ConnectionError", ""),
        ({"subject_resolver": _async_subject}, {}, "subject_resolver", "TypeError", ""),
        ({"subject_resolver": lambda: None}, {}, "authorization_request", "TypeError", ""),
        ({"context_resolver": _boom}, {}, "context_resolver", "ConnectionError", "7"),
        ({"context_resolver": _Deferred}, {}, "context_resolver", "TypeError", "7"),
        (
            {"action_attributes_resolver": _boom},
            {},
            "action_attributes_resolver",
            "ConnectionError",
            "7",
        ),
        ({"context_resolver": lambda: {1: "x"}}, {}, "authorization_request", "TypeError", "7"),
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
    client = _app(authorizer, calls, **require_options).test_client()

    response = client.get("/reports/R-1", headers=MANAGER)

    assert response.status_code == 403
    body = response.get_data(as_text=True)
    assert "10.0.0.7" not in body
    assert error_type not in body
    assert "resolver" not in body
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


def test_a_resolver_that_returns_an_awaitable_is_an_error() -> None:
    sink = _Sink()
    calls: list[str] = []
    app = _app(_authorizer(sink, subject_resolver=_async_subject), calls)
    app.testing = True

    with pytest.raises(TypeError, match="Flask resolvers are synchronous"):
        app.test_client().get("/reports", headers=MANAGER)

    assert calls == []
    assert sink.records == []


def test_deny_mode_keeps_the_inputs_resolved_before_the_failure() -> None:
    sink = _Sink()
    calls: list[str] = []
    authorizer = _authorizer(sink, resolver_error_mode=ErrorMode.DENY, context_resolver=_boom)
    client = _app(authorizer, calls, resource_resolver=_report).test_client()

    assert client.get("/reports/R-1", headers=MANAGER).status_code == 403
    [(audited_request, _)] = sink.records
    assert audited_request.resource == Resource("report", "R-1", {"owner_id": "7"})
    assert audited_request.subject == Subject("7", roles=frozenset({"manager"}))


def test_a_resolver_may_abort_with_an_http_error_in_either_mode() -> None:
    sink = _Sink()
    calls: list[str] = []

    def missing(report_id: str) -> Resource:
        abort(404)

    for mode in (ErrorMode.RAISE, ErrorMode.DENY):
        authorizer = _authorizer(sink, resolver_error_mode=mode)
        client = _app(authorizer, calls, resource_resolver=missing).test_client()
        assert client.get("/reports/R-1", headers=MANAGER).status_code == 404

    assert calls == []
    assert sink.records == []


def test_check_returns_the_audited_decision_without_aborting() -> None:
    sink = _Sink()
    authorizer = _authorizer(sink)
    app = Flask(__name__)

    @app.get("/reports/<report_id>")
    def read_report(report_id: str) -> dict[str, bool]:
        read = authorizer.check("report.read", resource=_report(report_id))
        listed = authorizer.check("report.list")
        return {"read": read.allowed, "list": listed.allowed}

    client = app.test_client()

    assert client.get("/reports/R-1", headers=MANAGER).get_json() == {"read": True, "list": True}
    assert client.get("/reports/R-1", headers=VIEWER).get_json() == {"read": False, "list": False}
    assert [(audited.action, audited.resource is None) for audited, _ in sink.records] == [
        ("report.read", False),
        ("report.list", True),
        ("report.read", False),
        ("report.list", True),
    ]


def test_check_write_decides_both_states_of_a_resource() -> None:
    sink = _Sink()
    engine = AuthorizationEngine([OwnerPolicy()], audit_sink=sink)
    authorizer = FlaskAuthorizer(engine, _subject)
    denying = _authorizer(sink, subject_resolver=_boom, resolver_error_mode=ErrorMode.DENY)

    def report(owner: str) -> Resource:
        return Resource("report", "1", {"owner_id": owner})

    mine, theirs = report("7"), report("8")
    with Flask(__name__).test_request_context("/reports", method="PATCH", headers=MANAGER):
        decisions = [
            authorizer.check_write("report.update", before=before, after=after, changed=["title"])
            for before, after in ((mine, mine), (mine, theirs), (theirs, mine))
        ]
        decisions += [
            authorizer.check_write("report.create", before=None, after=after)
            for after in (mine, theirs)
        ]
        for before in (mine, None):
            unknown = denying.check_write("report.update", before=before, after=theirs)
            assert (unknown.allowed, unknown.policy) == (False, "access_gate.resolver")
            assert sink.records.pop()[0].resource is (before or theirs)

    assert [decision for _, decision in sink.records] == decisions
    assert [
        (decision.allowed, decision.metadata["resource_state"], audited.action_attributes)
        for audited, decision in sink.records
    ] == [
        (True, "written", {"changed": ("title",), "previous": {"owner_id": "7"}}),
        (False, "written", {"changed": ("owner_id", "title"), "previous": {"owner_id": "7"}}),
        (False, "stored", {"changed": (), "previous": {"owner_id": "8"}}),
        (True, "written", {}),
        (False, "written", {}),
    ]
    assert dict(sink.records[0][0].context) == {"method": "PATCH", "path": "/reports"}


def test_check_honours_the_resolver_error_mode() -> None:
    sink = _Sink()
    raising = _authorizer(sink, subject_resolver=_boom)
    denying = _authorizer(sink, subject_resolver=_boom, resolver_error_mode=ErrorMode.DENY)

    with Flask(__name__).test_request_context("/reports", method="POST"):
        with pytest.raises(ConnectionError):
            raising.check("report.list")
        assert sink.records == []
        decision = denying.check("report.list", resource=Resource("report", "1"))

    assert not decision.allowed
    assert decision.policy == "access_gate.resolver"
    [(audited_request, _)] = sink.records
    assert audited_request.resource == Resource("report", "1")
    assert dict(audited_request.context) == {"method": "POST", "path": "/reports"}


def test_a_check_outside_a_request_never_allows() -> None:
    sink = _Sink()

    with pytest.raises(RuntimeError, match="outside of"):
        _authorizer(sink).check("report.list")
    assert sink.records == []

    decision = _authorizer(sink, resolver_error_mode=ErrorMode.DENY).check("report.list")

    assert not decision.allowed
    assert decision.policy == "access_gate.resolver"
    assert decision.metadata["error_type"] == "RuntimeError"
    [(audited_request, _)] = sink.records
    assert dict(audited_request.context) == {}


def test_the_default_context_carries_session_assurance_evidence() -> None:
    sink = _Sink()
    calls: list[str] = []
    app = _app(_authorizer(sink), calls)

    @app.before_request
    def attach_assurance() -> None:
        g.session_assurance = _Assurance()

    assert app.test_client().get("/reports", headers=MANAGER).status_code == 200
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

    with Flask(__name__).app_context():
        assert default_context_resolver() == {}
        g.session_assurance = "trusted"
        assert default_context_resolver() == {}
        g.session_assurance = _Assurance()
        assert default_context_resolver() == {
            "session_assurance": {"schema": "session-armor.assurance/v1", "status": "trusted"}
        }
        for malformed in (Broken(), NotAMapping()):
            g.session_assurance = malformed
            assert default_context_resolver() == {"session_assurance": {"schema": "invalid"}}


def test_the_authorizer_configuration_is_validated() -> None:
    engine = AuthorizationEngine([RolePolicy({"manager"})])

    with pytest.raises(ValueError, match="cannot ignore"):
        FlaskAuthorizer(engine, _subject, resolver_error_mode=ErrorMode.IGNORE)
    with pytest.raises(TypeError, match="ErrorMode"):
        FlaskAuthorizer(engine, _subject, resolver_error_mode="deny")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="subject_resolver"):
        FlaskAuthorizer(engine, None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="subject_resolver"):
        FlaskAuthorizer(engine)  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="context_resolver"):
        FlaskAuthorizer(engine, _subject, context_resolver=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="action_attributes_resolver"):
        FlaskAuthorizer(engine, _subject, action_attributes_resolver={})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="positional"):
        FlaskAuthorizer(engine, _subject, default_context_resolver)  # type: ignore[misc]


def test_require_rejects_a_missing_action_or_an_invalid_resource_resolver() -> None:
    authorizer = FlaskAuthorizer(AuthorizationEngine([]), _subject)

    for invalid in ("", None, 7):
        with pytest.raises(TypeError, match="non-empty action string"):
            authorizer.require(invalid)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="resource_resolver"):
        authorizer.require("report.read", resource_resolver="report")  # type: ignore[arg-type]


def test_importing_the_core_does_not_import_flask() -> None:
    source = Path(__file__).resolve().parents[1] / "src"
    script = f"""
import sys
sys.path.insert(0, {str(source)!r})
import access_gate
import access_gate.adapters
loaded = sorted(name for name in sys.modules if name.split('.')[0] in ('flask', 'werkzeug'))
assert not loaded, loaded
"""
    subprocess.run([sys.executable, "-c", script], check=True)

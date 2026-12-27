"""Answering a session denial with what the client can do about it."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    challenge_response,
)

NOW = 10_000.0
SECRET = "the policy's own words about why"


def evidence(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
        "reason": "validated",
        "subject_identifier": "1",
        "session_identifier": "session-token",
        "established_at": NOW - 3_600,
        "verified_at": NOW,
        "last_activity_at": NOW,
        "binding_factors": ["ip", "user_agent"],
        "claims_bound": True,
        "authentication": {"pwd": NOW - 3_600},
    }
    record.update(overrides)
    return {"session_assurance": record}


def engine() -> AuthorizationEngine:
    return AuthorizationEngine(
        [
            SessionAssurancePolicy(
                actions={"pay"},
                required_authentication_methods={"otp"},
                max_authentication_age=300,
                clock=lambda: NOW,
            ),
            SessionAssurancePolicy(actions={"read"}, clock=lambda: NOW, name="session"),
            RolePolicy({"member"}, actions={"pay", "read"}),
        ]
    )


def decide(action: str, subject: Subject, context: dict[str, object]) -> Decision:
    return engine().decide(AuthorizationRequest(subject, action, context=context))


MEMBER = Subject("1", roles=frozenset({"member"}))
GUEST = Subject("1", roles=frozenset({"guest"}))
ANONYMOUS = Subject("", authenticated=False)
STEP_UP_BODY = {
    "error": "step_up_required",
    "challenge": {
        "action": "step_up",
        "reason": "authentication_method_required",
        "methods": ["otp"],
        "max_age": 300,
    },
}
SIGN_IN_BODY = {
    "error": "sign_in_required",
    "challenge": {"action": "sign_in", "reason": "unauthenticated_subject"},
}


# --- the helper ------------------------------------------------------------------------------


def test_a_step_up_is_a_403_and_a_sign_in_is_a_401() -> None:
    assert challenge_response(decide("pay", MEMBER, evidence())) == (403, STEP_UP_BODY)
    assert challenge_response(decide("read", ANONYMOUS, evidence())) == (401, SIGN_IN_BODY)


def test_a_denial_without_a_challenge_and_an_allowed_decision_have_no_answer() -> None:
    stale = decide("read", MEMBER, evidence(verified_at=NOW - 600))
    assert not stale.allowed and stale.metadata["assurance_failure"]
    assert challenge_response(stale) is None
    assert challenge_response(decide("read", GUEST, evidence())) is None
    assert challenge_response(decide("read", MEMBER, evidence())) is None
    with pytest.raises(TypeError):
        challenge_response("denied")  # type: ignore[arg-type]


def test_the_body_holds_the_challenge_and_nothing_else_from_the_decision() -> None:
    denial = Decision.deny(
        SECRET,
        policy="internal-policy-name",
        metadata={
            "assurance_failure": "authentication_method_required",
            "challenge": {"action": "step_up", "methods": ("otp",)},
            "account": "acct-secret",
        },
    )

    status, body = challenge_response(denial)  # type: ignore[misc]

    text = json.dumps(body)
    assert status == 403 and json.loads(text) == {
        "error": "step_up_required",
        "challenge": {
            "action": "step_up",
            "reason": "authentication_method_required",
            "methods": ["otp"],
        },
    }
    assert SECRET not in text and "internal-policy-name" not in text and "acct" not in text


# --- FastAPI ---------------------------------------------------------------------------------


def fastapi_client(**options: Any):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient
    from starlette.requests import Request

    from access_gate.adapters.fastapi import FastAPIAuthorizer

    def subject(request: Request) -> Subject:
        user = request.headers.get("x-user", "")
        role = request.headers.get("x-role")
        return Subject(
            user, authenticated=bool(user), roles=frozenset({role} if role else ())
        )

    def context(request: Request) -> dict[str, object]:
        proven = {"pwd": NOW - 3_600}
        if request.headers.get("x-otp"):
            proven["otp"] = NOW - 10
        return evidence(authentication=proven)

    authorizer = FastAPIAuthorizer(engine(), subject, context_resolver=context, **options)
    app = FastAPI()
    calls: list[str] = []

    @app.post("/pay", dependencies=[Depends(authorizer.require("pay"))])
    def pay() -> dict[str, bool]:
        calls.append("pay")
        return {"paid": True}

    @app.get("/read", dependencies=[Depends(authorizer.require("read"))])
    def read() -> dict[str, bool]:
        calls.append("read")
        return {"read": True}

    return TestClient(app), calls


USER = {"x-user": "1", "x-role": "member"}


def test_fastapi_challenge_denial_tells_the_client_what_to_do() -> None:
    from access_gate.adapters.fastapi import challenge_denial

    client, calls = fastapi_client(denial_handler=challenge_denial)

    step_up = client.post("/pay", headers=USER)
    sign_in = client.get("/read")
    forbidden = client.get("/read", headers={"x-user": "1", "x-role": "guest"})
    paid = client.post("/pay", headers={**USER, "x-otp": "1"})

    assert (step_up.status_code, step_up.json()) == (403, {"detail": STEP_UP_BODY})
    assert step_up.headers["cache-control"] == "no-store"
    assert (sign_in.status_code, sign_in.json()) == (401, {"detail": SIGN_IN_BODY})
    assert (forbidden.status_code, forbidden.json()) == (403, {"detail": "Forbidden"})
    assert paid.status_code == 200 and calls == ["pay"]


def test_plain_starlette_gets_the_challenge_as_the_json_document() -> None:
    pytest.importorskip("starlette")
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from access_gate.adapters.fastapi import FastAPIAuthorizer, challenge_denial

    authorizer = FastAPIAuthorizer(
        engine(),
        lambda request: MEMBER,
        context_resolver=lambda request: evidence(),
        denial_handler=challenge_denial,
    )
    require_pay = authorizer.require("pay")

    async def pay(request: Request) -> JSONResponse:
        await require_pay(request)
        return JSONResponse({"paid": True})

    response = TestClient(Starlette(routes=[Route("/pay", pay, methods=["POST"])])).post("/pay")

    assert (response.status_code, response.json()) == (403, STEP_UP_BODY)
    assert response.headers["content-type"] == "application/json"
    assert response.headers["cache-control"] == "no-store"


def test_fastapi_without_a_handler_the_denial_stays_a_bare_403() -> None:
    client, calls = fastapi_client()

    response = client.post("/pay", headers=USER)

    assert (response.status_code, response.json()) == (403, {"detail": "Forbidden"})
    assert calls == []


def test_fastapi_a_handler_cannot_admit_the_request() -> None:
    seen: list[str] = []

    def returns(request: Any, decision: Decision) -> str:
        seen.append(decision.metadata["assurance_failure"])
        return "allowed, honestly"

    async def also_returns(request: Any, decision: Decision) -> None:
        seen.append("async")

    def fails(request: Any, decision: Decision) -> None:
        raise RuntimeError("handler bug")

    for handler in (returns, also_returns):
        client, calls = fastapi_client(denial_handler=handler)
        response = client.post("/pay", headers=USER)
        assert (response.status_code, response.json()) == (403, {"detail": "Forbidden"})
        assert calls == []
    assert seen == ["authentication_method_required", "async"]

    client, calls = fastapi_client(denial_handler=fails)
    with pytest.raises(RuntimeError, match="handler bug"):
        client.post("/pay", headers=USER)
    assert calls == []


def test_fastapi_refuses_a_handler_that_is_not_callable() -> None:
    pytest.importorskip("fastapi")
    from access_gate.adapters.fastapi import FastAPIAuthorizer

    with pytest.raises(TypeError, match="denial_handler"):
        FastAPIAuthorizer(engine(), lambda request: MEMBER, denial_handler="403")  # type: ignore[arg-type]


# --- Flask -----------------------------------------------------------------------------------


def flask_client(**options: Any):
    flask = pytest.importorskip("flask")

    from access_gate.adapters.flask import FlaskAuthorizer

    def subject() -> Subject:
        user = flask.request.headers.get("x-user", "")
        role = flask.request.headers.get("x-role")
        return Subject(user, authenticated=bool(user), roles=frozenset({role} if role else ()))

    def context() -> dict[str, object]:
        proven = {"pwd": NOW - 3_600}
        if flask.request.headers.get("x-otp"):
            proven["otp"] = NOW - 10
        return evidence(authentication=proven)

    authorizer = FlaskAuthorizer(engine(), subject, context_resolver=context, **options)
    app = flask.Flask(__name__)
    calls: list[str] = []

    @app.post("/pay")
    @authorizer.require("pay")
    def pay() -> dict[str, bool]:
        calls.append("pay")
        return {"paid": True}

    @app.get("/read")
    @authorizer.require("read")
    def read() -> dict[str, bool]:
        calls.append("read")
        return {"read": True}

    return app.test_client(), calls


def test_flask_challenge_denial_tells_the_client_what_to_do() -> None:
    pytest.importorskip("flask")
    from access_gate.adapters.flask import challenge_denial

    client, calls = flask_client(denial_handler=challenge_denial)

    step_up = client.post("/pay", headers=USER)
    sign_in = client.get("/read")
    forbidden = client.get("/read", headers={"x-user": "1", "x-role": "guest"})
    paid = client.post("/pay", headers={**USER, "x-otp": "1"})

    assert (step_up.status_code, step_up.get_json()) == (403, STEP_UP_BODY)
    assert step_up.headers["Cache-Control"] == "no-store"
    assert (sign_in.status_code, sign_in.get_json()) == (401, SIGN_IN_BODY)
    assert forbidden.status_code == 403 and forbidden.get_json() is None
    assert paid.status_code == 200 and calls == ["pay"]


def test_flask_a_handler_cannot_admit_the_request() -> None:
    pytest.importorskip("flask")
    seen: list[str] = []

    def returns_nothing(decision: Decision) -> None:
        seen.append(decision.metadata["assurance_failure"])

    async def is_async(decision: Decision) -> None:
        seen.append("never awaited")

    client, calls = flask_client(denial_handler=returns_nothing)
    assert client.post("/pay", headers=USER).status_code == 403
    client, more = flask_client()
    assert client.post("/pay", headers=USER).status_code == 403
    client, async_calls = flask_client(denial_handler=is_async)
    assert client.post("/pay", headers=USER).status_code == 500

    assert calls == more == async_calls == []
    assert seen == ["authentication_method_required"]


def test_flask_a_handler_response_replaces_the_view() -> None:
    pytest.importorskip("flask")
    client, calls = flask_client(denial_handler=lambda decision: ("enter your code", 403))

    response = client.post("/pay", headers=USER)

    assert (response.status_code, response.get_data(as_text=True)) == (403, "enter your code")
    assert calls == []


def test_flask_refuses_a_handler_that_is_not_callable() -> None:
    pytest.importorskip("flask")
    from access_gate.adapters.flask import FlaskAuthorizer

    with pytest.raises(TypeError, match="denial_handler"):
        FlaskAuthorizer(engine(), lambda: MEMBER, denial_handler=403)  # type: ignore[arg-type]


# --- Django ----------------------------------------------------------------------------------


def test_django_challenge_denial_answers_json_clients() -> None:
    pytest.importorskip("django")
    from types import SimpleNamespace

    from django.core.exceptions import PermissionDenied

    from access_gate.adapters.django import DjangoAuthorizer, challenge_denial

    def request(*, user: str = "1", role: str = "member", otp: bool = False) -> Any:
        proven = {"pwd": NOW - 3_600}
        if otp:
            proven["otp"] = NOW - 10
        return SimpleNamespace(
            subject=Subject(user, authenticated=bool(user), roles=frozenset({role})),
            context=evidence(authentication=proven),
        )

    authorizer = DjangoAuthorizer(
        engine(),
        subject_resolver=lambda request: request.subject,
        context_resolver=lambda request: request.context,
        action_attributes_resolver=lambda request, action: {},
        denial_handler=challenge_denial,
    )
    calls: list[str] = []

    @authorizer.require("pay")
    def pay(request: Any) -> str:
        calls.append("pay")
        return "paid"

    @authorizer.require("read")
    async def read(request: Any) -> str:
        calls.append("read")
        return "read"

    step_up = pay(request())
    sign_in = asyncio.run(read(request(user="")))

    assert (step_up.status_code, json.loads(step_up.content)) == (403, STEP_UP_BODY)
    assert step_up.headers["Cache-Control"] == "no-store"
    assert (sign_in.status_code, json.loads(sign_in.content)) == (401, SIGN_IN_BODY)
    with pytest.raises(PermissionDenied):
        # Not about the session: there is nothing the user can do.
        pay(request(role="guest", otp=True))
    assert calls == []
    assert pay(request(otp=True)) == "paid"

"""The AuthZEN decision point: Authorization API 1.0 over an engine."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from collections.abc import Mapping
from typing import Any

import pytest

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    FunctionPolicy,
    OwnerPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    ShadowAuthorizationEngine,
    Subject,
    authzen,
)
from access_gate.authzen import (
    EVALUATION_PATH,
    EVALUATIONS_PATH,
    METADATA_PATH,
    AuthZENDecisionPoint,
    AuthZENRequestError,
    asgi_app,
    bearer_authenticator,
    denial_context,
    subject_asserted_by_caller,
)

GATEWAY = "gateway"
TOKEN = "t" * 40
DIRECTORY = {
    "alice@example.com": frozenset({"editor"}),
    "bob@example.com": frozenset({"viewer"}),
}


def directory(subject: Mapping[str, object], caller: str) -> Subject | None:
    """Roles come from the application's own records, never from the request."""

    identifier = subject["id"]
    if subject["type"] != "user" or identifier not in DIRECTORY:
        return None
    return Subject(str(identifier), roles=DIRECTORY[str(identifier)])


class Recorder:
    def __init__(self, records: list[Any]) -> None:
        self.records = records

    def record(self, request: Any, decision: Decision) -> None:
        self.records.append((request, decision))


def engine(*extra: Any, audit: list[Any] | None = None) -> AuthorizationEngine:
    return AuthorizationEngine(
        [
            RolePolicy({"editor", "viewer"}, actions={"document:read"}, name="readers"),
            RolePolicy({"editor"}, actions={"document:write"}, name="writers"),
            *extra,
        ],
        audit_sink=None if audit is None else Recorder(audit),
    )


def point(*extra: Any, **options: Any) -> AuthZENDecisionPoint:
    audit = options.pop("audit", None)
    options.setdefault("subject_resolver", directory)
    return AuthZENDecisionPoint(engine(*extra, audit=audit), **options)


def ask(user: str = "alice@example.com", action: Any = "document:write", **more: Any) -> dict:
    return {
        "subject": {"type": "user", "id": user},
        "action": {"name": action} if isinstance(action, str) else action,
        "resource": {"type": "document", "id": "123"},
        **more,
    }


# --- access evaluation ----------------------------------------------------------------------


def test_a_decision_is_the_engines_and_says_nothing_else() -> None:
    pdp = point()

    assert pdp.evaluate(ask(), caller=GATEWAY) == {"decision": True}
    assert pdp.evaluate(ask("bob@example.com"), caller=GATEWAY) == {"decision": False}
    assert pdp.evaluate(ask("bob@example.com", "document:read"), caller=GATEWAY) == {
        "decision": True
    }


def test_the_request_reaches_the_engine_as_an_authorization_request() -> None:
    audit: list[Any] = []
    pdp = point(audit=audit, context_resolver=lambda context, caller: {**context, "pep": caller})

    pdp.evaluate(
        ask(
            action={"name": "document:read", "properties": {"method": "GET"}},
            resource={"type": "document", "id": "123", "properties": {"owner_id": "x"}},
            context={"time": "1985-10-26T01:22-07:00"},
            unknown_field={"ignored": True},
        ),
        caller=GATEWAY,
    )

    request, decision = audit[0]
    assert decision.allowed
    assert request.subject.identifier == "alice@example.com"
    assert request.action == "document:read"
    assert dict(request.action_attributes) == {"method": "GET"}
    assert (request.resource.kind, request.resource.identifier) == ("document", "123")
    assert dict(request.resource.attributes) == {"owner_id": "x"}
    assert dict(request.context) == {"time": "1985-10-26T01:22-07:00", "pep": GATEWAY}


def test_a_role_in_the_request_is_not_believed_unless_the_application_says_so() -> None:
    claim = ask(
        "mallory@example.com",
        subject={"type": "user", "id": "mallory@example.com", "properties": {"roles": ["editor"]}},
    )

    assert point().evaluate(claim, caller=GATEWAY) == {"decision": False}
    trusting = point(subject_resolver=subject_asserted_by_caller(roles_property="roles"))
    assert trusting.evaluate(claim, caller=GATEWAY) == {"decision": True}
    # Without the option the property is an attribute like any other, not a role.
    assert point(subject_resolver=subject_asserted_by_caller()).evaluate(claim, caller=GATEWAY) == {
        "decision": False
    }


def test_the_asserted_subject_carries_its_type_and_properties_and_only_accepted_types() -> None:
    seen: list[Subject] = []

    def record(request: Any) -> Decision:
        seen.append(request.subject)
        return Decision.allow("recorded")

    pdp = AuthZENDecisionPoint(
        AuthorizationEngine([FunctionPolicy("record", record)]),
        subject_resolver=subject_asserted_by_caller(types={"user"}, roles_property="groups"),
    )
    body = ask(
        subject={
            "type": "user",
            "id": "alice",
            "properties": {"groups": ["staff"], "department": "Sales", "type": "spoofed"},
        }
    )

    assert pdp.evaluate(body, caller=GATEWAY) == {"decision": True}
    assert seen[0].roles == frozenset({"staff"})
    assert dict(seen[0].attributes) == {"department": "Sales", "type": "user"}
    for subject in (
        {"type": "service", "id": "alice"},
        {"type": "user", "id": "alice", "properties": {"groups": "staff"}},
        {"type": "user", "id": "alice", "properties": {"groups": ["staff", 5]}},
        {"type": "user", "id": "alice", "properties": {"groups": [""]}},
    ):
        assert pdp.evaluate(ask(subject=subject), caller=GATEWAY) == {"decision": False}
    with pytest.raises(TypeError):
        subject_asserted_by_caller(types="user")
    with pytest.raises(TypeError):
        subject_asserted_by_caller(types=[])
    with pytest.raises(TypeError):
        subject_asserted_by_caller(roles_property="")


@pytest.mark.parametrize(
    "body",
    [
        [],
        "text",
        {},
        {"subject": {"type": "user", "id": "a"}, "action": {"name": "x"}},
        ask(subject=None),
        ask(subject="alice"),
        ask(subject={"id": "alice"}),
        ask(subject={"type": "user"}),
        ask(subject={"type": "user", "id": ""}),
        ask(subject={"type": "user", "id": 5}),
        ask(subject={"type": "", "id": "alice"}),
        ask(subject={"type": "user", "id": "alice", "properties": []}),
        ask(action={}),
        ask(action={"name": ""}),
        ask(action=5),
        ask(action=["document:read"]),
        ask(action={"name": "x", "properties": "p"}),
        ask(resource={"type": "document"}),
        ask(resource={"id": "123"}),
        ask(resource={"type": "document", "id": None}),
        ask(resource={"type": "document", "id": "1", "properties": 5}),
        ask(context=[]),
        ask(context="now"),
    ],
)
def test_a_request_that_is_not_valid_is_refused_and_decides_nothing(body: Any) -> None:
    audit: list[Any] = []

    with pytest.raises(AuthZENRequestError):
        point(audit=audit).evaluate(body, caller=GATEWAY)
    with pytest.raises(AuthZENRequestError):
        point(audit=audit).evaluations(body, caller=GATEWAY)
    assert audit == []


def test_what_cannot_be_evaluated_is_denied_and_logged(caplog: pytest.LogCaptureFixture) -> None:
    def broken(subject: Mapping[str, object], caller: str) -> Subject | None:
        raise RuntimeError("directory is down")

    class BrokenEngine:
        def decide(self, request: Any) -> Decision:
            raise RuntimeError("engine bug")

    class Liar:
        def decide(self, request: Any) -> Any:
            return True

    deep: Any = "x"
    for _ in range(80):
        deep = [deep]
    cases = [
        (point(subject_resolver=broken), ask()),
        (point(subject_resolver=lambda subject, caller: "alice"), ask()),
        (point(context_resolver=lambda context, caller: None), ask()),
        (point(context_resolver=lambda context, caller: 1 / 0), ask()),
        (AuthZENDecisionPoint(BrokenEngine(), subject_resolver=directory), ask()),
        (AuthZENDecisionPoint(Liar(), subject_resolver=directory), ask()),
        # Deeper than the engine accepts.
        (point(), ask(context={"deep": deep})),
    ]

    with caplog.at_level(logging.ERROR, logger="access_gate.authzen"):
        for pdp, body in cases:
            assert pdp.evaluate(body, caller=GATEWAY) == {"decision": False}
    assert len(caplog.records) == len(cases)


def test_the_caller_must_be_named() -> None:
    for caller in ("", "\n", "x" * 257):
        with pytest.raises(ValueError):
            point().evaluate(ask(), caller=caller)
    with pytest.raises(TypeError):
        point().evaluate(ask(), caller=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        point().evaluations(ask(), caller=5)  # type: ignore[arg-type]


# --- the decision's context -----------------------------------------------------------------


def test_denial_context_explains_a_denial_and_nothing_about_an_allow() -> None:
    pdp = point(decision_context=denial_context)

    assert pdp.evaluate(ask(), caller=GATEWAY) == {"decision": True}
    denied = pdp.evaluate(ask("bob@example.com"), caller=GATEWAY)
    assert denied["decision"] is False
    reason = denied["context"]["reason_admin"]["403"]  # type: ignore[index]
    assert isinstance(reason["reason"], str) and reason["reason"]
    assert "reason_user" not in denied["context"]  # type: ignore[operator]


def test_denial_context_carries_a_session_challenge() -> None:
    challenge = {"action": "step_up", "methods": ["otp"], "max_age": 300}
    decision = Decision.deny(
        "The session has not proven otp.",
        policy="payments",
        metadata={"challenge": challenge, "assurance_failure": "authentication_method_required"},
    )

    context = denial_context(decision)

    assert context is not None
    assert context["reason_admin"] == {
        "403": {"reason": "The session has not proven otp.", "policy": "payments"}
    }
    assert context["reason_user"] == {"403": "step_up_required"}
    assert context["challenge"]["action"] == "step_up"  # type: ignore[index]


def test_a_context_that_cannot_be_sent_is_left_out(caplog: pytest.LogCaptureFixture) -> None:
    for bad in (
        lambda decision: {"when": object()},
        lambda decision: {"n": float("nan")},
        lambda decision: ["list"],
        lambda decision: 1 / 0,
    ):
        with caplog.at_level(logging.ERROR, logger="access_gate.authzen"):
            assert point(decision_context=bad).evaluate(ask(), caller=GATEWAY) == {"decision": True}
    assert len(caplog.records) == 4
    assert point(decision_context=lambda decision: None).evaluate(ask(), caller=GATEWAY) == {
        "decision": True
    }
    assert point(decision_context=lambda decision: {"a": (1, 2)}).evaluate(
        ask(), caller=GATEWAY
    ) == {"decision": True, "context": {"a": [1, 2]}}


# --- access evaluations ---------------------------------------------------------------------


def batch(*items: dict, **top: Any) -> dict:
    return {"evaluations": list(items), **top}


READ = {"action": {"name": "document:read"}}
WRITE = {"action": {"name": "document:write"}}
DELETE = {"action": {"name": "document:delete"}}
BOB = {"subject": {"type": "user", "id": "bob@example.com"}}
DOCUMENT = {"resource": {"type": "document", "id": "123"}}


def decisions(answer: dict) -> list[bool]:
    return [item["decision"] for item in answer["evaluations"]]


def test_each_evaluation_is_answered_in_order_with_top_level_defaults() -> None:
    audit: list[Any] = []
    pdp = point(audit=audit)

    answer = pdp.evaluations(
        batch(
            READ,
            WRITE,
            {**WRITE, "subject": {"type": "user", "id": "alice@example.com"}},
            DELETE,
            **BOB,
            **DOCUMENT,
            context={"tenant": "t1"},
        ),
        caller=GATEWAY,
    )

    assert decisions(answer) == [True, False, True, False]
    assert "decision" not in answer
    assert [request.subject.identifier for request, _ in audit] == [
        "bob@example.com",
        "bob@example.com",
        "alice@example.com",
        "bob@example.com",
    ]
    assert all(dict(request.context) == {"tenant": "t1"} for request, _ in audit)


def test_an_item_overrides_the_default_and_context_is_not_merged() -> None:
    audit: list[Any] = []

    point(audit=audit).evaluations(
        batch({**READ, "context": {"b": 2}}, READ, **BOB, **DOCUMENT, context={"a": 1}),
        caller=GATEWAY,
    )

    assert [dict(request.context) for request, _ in audit] == [{"b": 2}, {"a": 1}]


def test_without_evaluations_the_request_is_a_single_evaluation() -> None:
    pdp = point()

    assert pdp.evaluations(ask(), caller=GATEWAY) == {"decision": True}
    assert pdp.evaluations(ask(evaluations=[]), caller=GATEWAY) == {"decision": True}
    assert pdp.evaluations(ask("bob@example.com", evaluations=[]), caller=GATEWAY) == {
        "decision": False
    }


@pytest.mark.parametrize(
    ("semantic", "expected", "decided"),
    [
        (None, [True, False, True, False], 4),
        ("execute_all", [True, False, True, False], 4),
        ("deny_on_first_deny", [True, False], 2),
        ("permit_on_first_permit", [True], 1),
    ],
)
def test_the_semantic_decides_where_evaluation_stops(
    semantic: str | None, expected: list[bool], decided: int
) -> None:
    audit: list[Any] = []
    options = {} if semantic is None else {"options": {"evaluations_semantic": semantic}}

    answer = point(audit=audit).evaluations(
        batch(READ, WRITE, READ, DELETE, **BOB, **DOCUMENT, **options), caller=GATEWAY
    )

    assert decisions(answer) == expected
    assert len(audit) == decided


def test_a_failure_counts_as_a_denial_for_the_semantic() -> None:
    unknown = {"subject": {"type": "user", "id": "nobody"}}

    answer = point().evaluations(
        batch(
            {**READ, **unknown},
            READ,
            **BOB,
            **DOCUMENT,
            options={"evaluations_semantic": "deny_on_first_deny"},
        ),
        caller=GATEWAY,
    )

    assert decisions(answer) == [False]


@pytest.mark.parametrize(
    "body",
    [
        batch(READ, **BOB),  # no resource anywhere
        batch(READ, {"action": {"name": ""}}, **BOB, **DOCUMENT),
        batch(READ, "second", **BOB, **DOCUMENT),
        batch(READ, **BOB, **DOCUMENT, options={"evaluations_semantic": "any"}),
        batch(READ, **BOB, **DOCUMENT, options={"evaluations_semantic": None}),
        batch(READ, **BOB, **DOCUMENT, options="execute_all"),
        {"evaluations": {"0": READ}, **BOB, **DOCUMENT},
        {"evaluations": "all", **BOB, **DOCUMENT},
        batch(*[READ] * 5, **BOB, **DOCUMENT),
    ],
)
def test_a_batch_that_is_not_valid_is_refused_whole(body: dict) -> None:
    audit: list[Any] = []

    with pytest.raises(AuthZENRequestError):
        point(audit=audit, max_evaluations=4).evaluations(body, caller=GATEWAY)
    assert audit == []


# --- HTTP -----------------------------------------------------------------------------------

JSON = {"content-type": "application/json"}


def post(pdp: AuthZENDecisionPoint, body: Any, path: str = EVALUATION_PATH, **options: Any):
    options.setdefault("caller", GATEWAY)
    headers = options.pop("headers", JSON)
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return pdp.handle(options.pop("method", "POST"), path, headers, raw, **options)


def test_a_decision_over_http_is_200_whether_it_permits_or_denies() -> None:
    pdp = point()

    permitted = post(pdp, ask())
    denied = post(pdp, ask("bob@example.com"))
    many = post(pdp, batch(READ, WRITE, **BOB, **DOCUMENT), EVALUATIONS_PATH)

    assert (permitted.status, json.loads(permitted.body)) == (200, {"decision": True})
    assert (denied.status, json.loads(denied.body)) == (200, {"decision": False})
    assert json.loads(many.body) == {"evaluations": [{"decision": True}, {"decision": False}]}
    assert dict(permitted.headers) == {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
    }


def test_an_unauthenticated_caller_gets_401_before_anything_is_read() -> None:
    audit: list[Any] = []
    pdp = point(audit=audit)

    for body in (ask(), b"not json", b"x" * 2_000_000):
        response = post(pdp, body, caller=None)
        assert response.status == 401
        assert dict(response.headers)["WWW-Authenticate"] == 'Bearer realm="authzen"'
    assert post(pdp, ask(), caller="bad\nname").status == 500
    assert audit == []


@pytest.mark.parametrize(
    ("options", "status"),
    [
        ({"method": "GET"}, 405),
        ({"method": "PUT"}, 405),
        ({"headers": {}}, 415),
        ({"headers": {"content-type": "text/plain"}}, 415),
        ({"headers": {"content-type": "application/jsonx"}}, 415),
        ({"headers": {"Content-Type": "Application/JSON; charset=utf-8"}}, 200),
        ({"path": "/access/v1/search/subject"}, 404),
        ({"path": "/access/v1/evaluation/"}, 404),
        ({"path": "/"}, 404),
    ],
)
def test_the_http_binding(options: dict, status: int) -> None:
    assert post(point(), ask(), **options).status == status


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b"[]",
        b"null",
        b'"text"',
        b"\xff\xfe",
        b'{"subject": NaN}',
        b'{"subject": Infinity}',
        b'{"subject":{"type":"user","id":"bob@example.com"},'
        b'"subject":{"type":"user","id":"alice@example.com"},'
        b'"action":{"name":"document:write"},"resource":{"type":"document","id":"1"}}',
        b"[" * 100_000,
        b'{"a":' + b"9" * 5000 + b"}",
    ],
)
def test_a_body_that_is_not_one_json_object_is_400(raw: bytes) -> None:
    audit: list[Any] = []

    response = post(point(audit=audit), raw)

    assert response.status == 400
    assert dict(response.headers)["Content-Type"].startswith("text/plain")
    assert audit == []


def test_a_body_over_the_limit_is_413() -> None:
    pdp = point(max_body_bytes=200)

    assert post(pdp, ask()).status == 200
    assert post(pdp, ask(context={"pad": "x" * 200})).status == 413
    assert pdp.handle("POST", EVALUATION_PATH, JSON, "text", caller=GATEWAY).status == 413  # type: ignore[arg-type]


def test_an_unexpected_failure_is_500_without_detail(caplog: pytest.LogCaptureFixture) -> None:
    pdp = point()
    pdp.evaluate = lambda *args, **kwargs: 1 / 0  # type: ignore[method-assign]

    with caplog.at_level(logging.ERROR, logger="access_gate.authzen"):
        response = post(pdp, ask())

    assert (response.status, response.body) == (500, b"Internal error.")


def test_the_request_identifier_is_echoed_on_every_answer() -> None:
    pdp = point(issuer="https://pdp.example.com")
    identified = {**JSON, "X-Request-ID": "bfe9eb29-ab87-4ca3-be83-a1d5d8305716"}

    for response in (
        post(pdp, ask(), headers=identified),
        post(pdp, b"{", headers=identified),
        post(pdp, ask(), headers=identified, caller=None),
        post(pdp, ask(), headers=identified, path="/nowhere"),
        post(pdp, ask(), headers=identified, method="GET"),
        pdp.handle("GET", METADATA_PATH, identified, b"", caller=None),
    ):
        assert dict(response.headers)["X-Request-ID"] == "bfe9eb29-ab87-4ca3-be83-a1d5d8305716"
    assert "X-Request-ID" not in dict(post(pdp, ask()).headers)
    for bad in ("", "a\r\nSet-Cookie: x=1", "x" * 257, "caf\u00e9"):
        refused = post(pdp, ask(), headers={**JSON, "x-request-id": bad})
        assert refused.status == 400
        assert "X-Request-ID" not in dict(refused.headers)


# --- metadata -------------------------------------------------------------------------------


def test_metadata_names_the_endpoints_that_exist() -> None:
    pdp = point(issuer="https://pdp.example.com/authz/")

    document = pdp.metadata()
    response = pdp.handle("GET", METADATA_PATH, {}, b"", caller=None)

    assert document == {
        "policy_decision_point": "https://pdp.example.com/authz",
        "access_evaluation_endpoint": "https://pdp.example.com/authz/access/v1/evaluation",
        "access_evaluations_endpoint": "https://pdp.example.com/authz/access/v1/evaluations",
    }
    assert (response.status, json.loads(response.body)) == (200, document)
    assert dict(response.headers)["Cache-Control"] == "max-age=3600"
    assert pdp.handle("POST", METADATA_PATH, {}, b"", caller=None).status == 405
    assert point().handle("GET", METADATA_PATH, {}, b"", caller=None).status == 404
    with pytest.raises(LookupError):
        point().metadata()
    assert point(issuer="http://localhost:8000").metadata()["policy_decision_point"] == (
        "http://localhost:8000"
    )


@pytest.mark.parametrize(
    "issuer",
    [
        "http://pdp.example.com",
        "ftp://pdp.example.com",
        "pdp.example.com",
        "https://",
        "https://pdp.example.com?tenant=1",
        "https://pdp.example.com/#x",
        "https://pdp.example.com/?",
        "https://user:pw@pdp.example.com",
        "https://pdp.example.com:port",
        "https://pdp.example.com/a b",
        "https://pdp.ex\u00e4mple.com",
        5,
    ],
)
def test_an_issuer_that_is_not_a_plain_https_url_is_refused(issuer: Any) -> None:
    with pytest.raises((TypeError, ValueError)):
        point(issuer=issuer)


@pytest.mark.parametrize(
    "options",
    [
        {"subject_resolver": None},
        {"context_resolver": "x"},
        {"decision_context": 5},
        {"max_evaluations": 0},
        {"max_evaluations": True},
        {"max_evaluations": 10_001},
        {"max_body_bytes": 0},
        {"max_body_bytes": "1"},
    ],
)
def test_the_decision_point_refuses_bad_options(options: dict) -> None:
    with pytest.raises((TypeError, ValueError)):
        point(**options)
    with pytest.raises(TypeError):
        AuthZENDecisionPoint(object(), subject_resolver=directory)  # type: ignore[arg-type]


# --- authentication helper ------------------------------------------------------------------


def test_a_bearer_token_names_its_caller() -> None:
    authenticate = bearer_authenticator({"gateway": TOKEN, "idp": "i" * 32})

    assert authenticate({"authorization": f"Bearer {TOKEN}"}) == "gateway"
    assert authenticate({"authorization": f"bearer {'i' * 32}"}) == "idp"
    for header in (
        {},
        {"authorization": ""},
        {"authorization": TOKEN},
        {"authorization": f"Basic {TOKEN}"},
        {"authorization": f"Bearer {TOKEN}x"},
        {"authorization": f"Bearer {TOKEN[:-1]}"},
        {"authorization": "Bearer "},
        {"authorization": "Bearer caf\udce9"},
    ):
        assert authenticate(header) is None


@pytest.mark.parametrize(
    "tokens",
    [
        {},
        [("gateway", TOKEN)],
        {"gateway": "short"},
        {"gateway": 5},
        {"gateway": "\u00e9" * 40},
        {"": TOKEN},
        {"a": TOKEN, "b": TOKEN},
    ],
)
def test_weak_or_shared_tokens_are_refused(tokens: Any) -> None:
    with pytest.raises((TypeError, ValueError)):
        bearer_authenticator(tokens)


# --- ASGI -----------------------------------------------------------------------------------


def call(
    app: Any, method: str, path: str, body: bytes = b"", headers: dict | None = None, **scope: Any
):
    sent: list[dict] = []
    chunks = [body[:7], body[7:]]

    async def receive() -> dict:
        chunk = chunks.pop(0)
        return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

    async def send(message: dict) -> None:
        sent.append(message)

    raw = [(name.encode(), value.encode()) for name, value in (headers or {}).items()]
    asyncio.run(
        app(
            {"type": "http", "method": method, "path": path, "headers": raw, **scope}, receive, send
        )
    )
    start, content = sent
    return start["status"], {k.decode(): v.decode() for k, v in start["headers"]}, content["body"]


AUTHORIZED = {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"}


def served(**options: Any) -> Any:
    options.setdefault("issuer", "https://pdp.example.com")
    return asgi_app(point(**options), authenticate=bearer_authenticator({GATEWAY: TOKEN}))


def test_the_asgi_application_serves_decisions_to_an_authenticated_caller() -> None:
    app = served()
    body = json.dumps(ask()).encode()

    status, headers, content = call(app, "POST", EVALUATION_PATH, body, AUTHORIZED)
    assert (status, json.loads(content)) == (200, {"decision": True})
    assert headers["content-length"] == str(len(content))
    # Mounted under a prefix.
    assert (
        call(app, "POST", "/authz" + EVALUATION_PATH, body, AUTHORIZED, root_path="/authz")[0]
        == 200
    )
    assert call(app, "POST", "/authz" + EVALUATION_PATH, body, AUTHORIZED)[0] == 404
    assert call(app, "POST", EVALUATION_PATH, body, {"Content-Type": "application/json"})[0] == 401
    wrong = {**AUTHORIZED, "Authorization": "Bearer " + "w" * 40}
    assert call(app, "POST", EVALUATION_PATH, body, wrong)[0] == 401
    assert call(app, "POST", EVALUATION_PATH, b"x" * 2_000_000, AUTHORIZED)[0] == 413
    assert call(app, "POST", EVALUATION_PATH, b"x" * 2_000_000, {})[0] == 401


def test_the_asgi_application_serves_public_metadata_and_answers_head_without_a_body() -> None:
    app = served()

    status, headers, content = call(app, "GET", METADATA_PATH)
    assert (
        status == 200 and json.loads(content)["policy_decision_point"] == "https://pdp.example.com"
    )
    status, headers, content = call(app, "HEAD", METADATA_PATH)
    assert (status, content) == (200, b"") and int(headers["content-length"]) > 0


def test_an_authenticator_may_be_async_and_one_that_fails_refuses() -> None:
    body = json.dumps(ask()).encode()

    async def named(headers: Mapping[str, str]) -> str | None:
        return "gateway" if headers.get("x-client") == "gw" else None

    def broken(headers: Mapping[str, str]) -> str | None:
        raise RuntimeError("token service is down")

    app = asgi_app(point(), authenticate=named)
    assert call(app, "POST", EVALUATION_PATH, body, {**JSON, "X-Client": "gw"})[0] == 200
    assert call(app, "POST", EVALUATION_PATH, body, JSON)[0] == 401
    for authenticate in (broken, lambda headers: True, lambda headers: ""):
        refusing = asgi_app(point(), authenticate=authenticate)  # type: ignore[arg-type]
        assert call(refusing, "POST", EVALUATION_PATH, body, JSON)[0] == 401
    with pytest.raises(TypeError):
        asgi_app(point(), authenticate=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        asgi_app(object(), authenticate=named)  # type: ignore[arg-type]


def test_a_header_sent_twice_is_not_read_as_one_value() -> None:
    app = served()
    sent: list[dict] = []

    async def receive() -> dict:
        return {"type": "http.request", "body": json.dumps(ask()).encode(), "more_body": False}

    async def send(message: dict) -> None:
        sent.append(message)

    headers = [
        (b"content-type", b"application/json"),
        (b"authorization", b"Bearer " + b"w" * 40),
        (b"authorization", f"Bearer {TOKEN}".encode()),
    ]
    scope = {"type": "http", "method": "POST", "path": EVALUATION_PATH, "headers": headers}
    asyncio.run(app(scope, receive, send))

    assert sent[0]["status"] == 401


def test_other_asgi_scopes_are_answered_without_serving_anything() -> None:
    app = served()
    sent: list[dict] = []
    events = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]

    async def receive() -> dict:
        return events.pop(0) if events else {"type": "websocket.connect"}

    async def send(message: dict) -> None:
        sent.append(message)

    asyncio.run(app({"type": "lifespan"}, receive, send))
    asyncio.run(app({"type": "websocket", "path": EVALUATION_PATH}, receive, send))
    asyncio.run(app({"type": "other"}, receive, send))

    assert [message["type"] for message in sent] == [
        "lifespan.startup.complete",
        "lifespan.shutdown.complete",
        "websocket.close",
    ]


def test_a_client_that_disconnects_gets_no_decision() -> None:
    audit: list[Any] = []
    app = asgi_app(point(audit=audit), authenticate=lambda headers: GATEWAY)
    sent: list[dict] = []

    async def receive() -> dict:
        return {"type": "http.disconnect"}

    async def send(message: dict) -> None:
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": EVALUATION_PATH, "headers": []}
    asyncio.run(app(scope, receive, send))

    assert sent == [] and audit == []


def test_an_owner_rule_works_over_the_wire() -> None:
    pdp = AuthZENDecisionPoint(
        AuthorizationEngine([OwnerPolicy(actions={"document:delete"})]),
        subject_resolver=subject_asserted_by_caller(),
    )
    owned = {"type": "document", "id": "1", "properties": {"owner_id": "alice@example.com"}}

    assert pdp.evaluate(ask(action="document:delete", resource=owned), caller=GATEWAY) == {
        "decision": True
    }
    assert pdp.evaluate(
        ask("bob@example.com", "document:delete", resource=owned), caller=GATEWAY
    ) == {"decision": False}


# --- found in review ------------------------------------------------------------------------


def test_a_default_shared_by_many_evaluations_is_resolved_once() -> None:
    calls = {"subject": 0, "context": 0}

    def subject(claimed: Mapping[str, object], caller: str) -> Subject | None:
        calls["subject"] += 1
        return directory(claimed, caller)

    def context(value: Mapping[str, object], caller: str) -> Mapping[str, object]:
        calls["context"] += 1
        return value

    pdp = point(subject_resolver=subject, context_resolver=context)
    other = {"subject": {"type": "user", "id": "alice@example.com"}, "context": {"b": 1}}

    answer = pdp.evaluations(
        batch(*[READ] * 100, {**WRITE, **other}, WRITE, **BOB, **DOCUMENT, context={"a": 1}),
        caller=GATEWAY,
    )

    assert decisions(answer) == [True] * 100 + [True, False]
    assert calls == {"subject": 2, "context": 2}
    # A request without any context shares one empty context too.
    calls["context"] = 0
    pdp.evaluations(batch(*[READ] * 50, **BOB, **DOCUMENT), caller=GATEWAY)
    assert calls["context"] == 1


def test_large_shared_defaults_cost_one_snapshot_not_one_for_each_evaluation() -> None:
    big = {"values": list(range(20_000))}
    pdp = point(subject_resolver=subject_asserted_by_caller(), max_evaluations=1000)
    body = {
        "subject": {"type": "user", "id": "alice", "properties": dict(big)},
        "action": {"name": "document:read", "properties": dict(big)},
        "resource": {"type": "document", "id": "1", "properties": dict(big)},
        "context": dict(big),
        "evaluations": [{}] * 1000,
    }
    import time

    started = time.perf_counter()
    answer = pdp.evaluations(body, caller=GATEWAY)

    assert len(answer["evaluations"]) == 1000
    # 1,000 evaluations of 80,000 values: seconds if each were snapshotted again.
    assert time.perf_counter() - started < 2.0


def test_a_refused_evaluation_is_audited_as_a_denial_of_the_claimed_subject(
    caplog: pytest.LogCaptureFixture,
) -> None:
    audit: list[Any] = []

    def broken(context: Mapping[str, object], caller: str) -> Mapping[str, object]:
        raise RuntimeError("down")

    unknown = ask(
        "nobody@example.com", resource={"type": "document", "id": "9", "properties": {"x": 1}}
    )
    assert point(audit=audit).evaluate(unknown, caller=GATEWAY) == {"decision": False}
    with caplog.at_level(logging.ERROR, logger="access_gate.authzen"):
        assert point(audit=audit, context_resolver=broken).evaluate(ask(), caller=GATEWAY) == {
            "decision": False
        }

    (request, decision), (failed, failure) = audit
    assert not decision.allowed and decision.policy == "access_gate.authzen"
    assert request.subject.identifier == "nobody@example.com"
    assert request.subject.authenticated is False
    assert dict(request.subject.attributes) == {"type": "user", "asserted_by": GATEWAY}
    assert (request.action, request.resource.identifier) == ("document:write", "9")
    assert dict(request.resource.attributes) == {} and dict(request.context) == {}
    assert failure.reason == "The request could not be evaluated."
    assert failed.subject.identifier == "alice@example.com"


def test_a_refusal_is_answered_even_where_it_cannot_be_audited(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Bare:
        def decide(self, request: Any) -> Decision:
            return Decision.allow("ok")

    class Failing(Bare):
        def record_denial(self, request: Any, decision: Decision) -> Decision:
            raise RuntimeError("audit store is down")

    for decider in (Bare(), Failing()):
        pdp = AuthZENDecisionPoint(decider, subject_resolver=directory)
        with caplog.at_level(logging.ERROR, logger="access_gate.authzen"):
            assert pdp.evaluate(ask("nobody@example.com"), caller=GATEWAY) == {"decision": False}


def test_a_null_key_in_an_evaluation_takes_the_default_not_an_empty_value() -> None:
    audit: list[Any] = []
    pdp = point(audit=audit)

    answer = pdp.evaluations(
        batch(
            {**READ, "context": None, "subject": None, "resource": None},
            **BOB,
            **DOCUMENT,
            context={"tenant": "t1"},
        ),
        caller=GATEWAY,
    )

    assert decisions(answer) == [True]
    assert dict(audit[0][0].context) == {"tenant": "t1"}
    assert audit[0][0].subject.identifier == "bob@example.com"
    assert pdp.evaluate(ask(context=None), caller=GATEWAY) == {"decision": True}


def test_permit_on_first_permit_passes_over_a_failure() -> None:
    unknown = {"subject": {"type": "user", "id": "nobody"}}

    answer = point().evaluations(
        batch(
            {**READ, **unknown},
            WRITE,
            READ,
            WRITE,
            **BOB,
            **DOCUMENT,
            options={"evaluations_semantic": "permit_on_first_permit"},
        ),
        caller=GATEWAY,
    )

    assert decisions(answer) == [False, False, True]


@pytest.mark.parametrize(
    "raw",
    [
        b'{"subject":{"type":"user","id":"alice@example.com","properties":{"n":1e999}},'
        b'"action":{"name":"document:write"},"resource":{"type":"document","id":"1"}}',
        b'{"subject":{"type":"user","id":"alice@example.com"},"context":{"n":-1e999},'
        b'"action":{"name":"document:write"},"resource":{"type":"document","id":"1"}}',
    ],
)
def test_a_number_too_large_to_hold_is_400_and_never_infinity(raw: bytes) -> None:
    audit: list[Any] = []

    assert post(point(audit=audit), raw).status == 400
    assert audit == []


def nested(depth: int) -> bytes:
    body = json.dumps(ask()).encode()
    deep = b"[" * depth + b"]" * depth
    return body[:-1] + b',"context":{"k":' + deep + b"}}"


def test_nesting_is_refused_before_the_parser_and_survives_a_small_thread_stack() -> None:
    import threading

    pdp = point()
    # In strings, brackets are text; within the limit, the engine decides.
    text = ask(context={"k": "[" * 5000 + "{" * 5000})
    assert post(pdp, text).status == 200
    assert post(pdp, nested(60)).status == 200
    assert json.loads(post(pdp, nested(80)).body) == {"decision": False}  # the engine's limit
    assert post(pdp, nested(200)).status == 400
    assert post(pdp, b"[" * 500 + b'"' + b"[" * 5000 + b'"').status == 400

    statuses: list[int] = []
    previous = threading.stack_size(256 * 1024)
    try:
        worker = threading.Thread(target=lambda: statuses.append(post(pdp, nested(9000)).status))
        worker.start()
        worker.join()
    finally:
        threading.stack_size(previous)
    assert statuses == [400]


def test_small_strictness() -> None:
    with pytest.raises(ValueError):
        point(issuer="https://:secret@pdp.example.com")
    for caller in (" ", " gateway", "gateway "):
        with pytest.raises(ValueError):
            point().evaluate(ask(), caller=caller)
    authenticate = bearer_authenticator({"gateway": TOKEN})
    assert authenticate({"authorization": f"Bearer  {TOKEN} "}) == "gateway"
    for odd in ("\xa0", "\x1f", "\x85", "\t"):
        assert authenticate({"authorization": f"Bearer {TOKEN}{odd}"}) is None
    with pytest.raises(ValueError):
        point(max_evaluations=1001)


def test_an_unauthenticated_caller_is_refused_before_its_request_identifier_is_judged() -> None:
    bad = {**JSON, "x-request-id": "x" * 300}

    assert post(point(), ask(), headers=bad, caller=None).status == 401
    assert post(point(), ask(), headers=bad).status == 400
    metadata = post(
        point(issuer="https://pdp.example.com"),
        b"",
        METADATA_PATH,
        method="GET",
        headers=bad,
        caller=None,
    )
    assert metadata.status == 400 and "X-Request-ID" not in dict(metadata.headers)


def stream(app: Any, headers: dict, chunks: int, path: str = EVALUATION_PATH) -> tuple[int, int]:
    sent: list[dict] = []
    received = 0

    async def receive() -> dict:
        nonlocal received
        received += 1
        return {"type": "http.request", "body": b"x" * 70_000, "more_body": received < chunks}

    async def send(message: dict) -> None:
        sent.append(message)

    raw = [(name.lower().encode(), value.encode()) for name, value in headers.items()]
    asyncio.run(
        app({"type": "http", "method": "POST", "path": path, "headers": raw}, receive, send)
    )
    return sent[0]["status"], received


def test_only_an_authenticated_callers_body_is_read_and_only_up_to_the_limit() -> None:
    app = served()

    assert stream(app, {"Content-Type": "application/json"}, 2000) == (401, 0)
    assert stream(app, AUTHORIZED, 2000, path="/nowhere") == (404, 0)
    status, received = stream(app, AUTHORIZED, 2000)
    assert status == 413 and received <= 16
    declared = {**AUTHORIZED, "Content-Length": "999999999"}
    assert stream(app, declared, 2000) == (413, 0)


# --- found in review: evidence a caller sends, the depth check, options ------------------------


def forged_evidence() -> dict[str, object]:
    now = time.time()
    return {
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
        "subject_identifier": "alice@example.com",
        "session_identifier": "s",
        "established_at": now - 10,
        "verified_at": now,
        "last_activity_at": now,
        "binding_factors": ["ip"],
        "claims_bound": True,
    }


def test_a_caller_cannot_supply_session_evidence(caplog: pytest.LogCaptureFixture) -> None:
    pdp = point(SessionAssurancePolicy())
    forged = {"session_assurance": forged_evidence(), "channel": "web"}

    assert pdp.evaluate(ask(), caller=GATEWAY) == {"decision": False}
    with caplog.at_level(logging.WARNING, logger="access_gate.authzen"):
        assert pdp.evaluate(ask(context=forged), caller=GATEWAY) == {"decision": False}
        many = pdp.evaluations(
            batch(
                WRITE,
                WRITE,
                **{"subject": {"type": "user", "id": "alice@example.com"}},
                **DOCUMENT,
                context=forged,
            ),
            caller=GATEWAY,
        )
    assert many == {"evaluations": [{"decision": False}, {"decision": False}]}
    assert post(pdp, ask(context=forged)).body == b'{"decision":false}'
    messages = [record.getMessage() for record in caplog.records]
    assert messages and all("session_assurance" in message for message in messages)
    # The key is named; nothing the caller sent as its value is.
    assert not any("trusted" in message or "alice" in message for message in messages)


def test_only_the_resolver_supplies_session_evidence() -> None:
    seen: list[Mapping[str, object]] = []

    def verified(context: Mapping[str, object], caller: str) -> Mapping[str, object]:
        seen.append(context)
        return {**context, "session_assurance": forged_evidence()}

    def passed_through(context: Mapping[str, object], caller: str) -> Mapping[str, object]:
        return context

    theirs = {"session_assurance": {"schema": "theirs"}, "channel": "web"}

    assert point(SessionAssurancePolicy(), context_resolver=verified).evaluate(
        ask(context=theirs), caller=GATEWAY
    ) == {"decision": True}
    # The resolver never sees the caller's value, so it cannot pass it on by mistake.
    assert seen == [{"channel": "web"}]
    assert point(SessionAssurancePolicy(), context_resolver=passed_through).evaluate(
        ask(context={"session_assurance": forged_evidence()}), caller=GATEWAY
    ) == {"decision": False}


def test_the_reserved_context_keys_can_be_named() -> None:
    policy = SessionAssurancePolicy(context_key="armor")
    forged = {"armor": forged_evidence()}

    # Not reserved: the caller's value reaches the policy, as any context does.
    assert point(policy, reserved_context_keys=()).evaluate(
        ask(context=forged), caller=GATEWAY
    ) == {"decision": True}
    assert point(policy, reserved_context_keys={"armor"}).evaluate(
        ask(context=forged), caller=GATEWAY
    ) == {"decision": False}
    for invalid in ("armor", [""], [1], 5, [str(n) for n in range(65)]):
        with pytest.raises(TypeError, match="reserved_context_keys"):
            point(reserved_context_keys=invalid)


def test_the_key_a_session_policy_reads_is_reserved_unless_the_keys_are_named(
    caplog: pytest.LogCaptureFixture,
) -> None:
    forged = {"armor": forged_evidence(), "session_assurance": forged_evidence()}
    for policy in (SessionAssurancePolicy(context_key="armor"), SessionAssurancePolicy()):
        assert point(policy).evaluate(ask(context=forged), caller=GATEWAY) == {"decision": False}
        # The resolver can still supply it, from a session it verified.
        verified = point(
            policy,
            context_resolver=lambda context, caller: {
                "armor": forged_evidence(),
                "session_assurance": forged_evidence(),
            },
        )
        assert verified.evaluate(ask(), caller=GATEWAY) == {"decision": True}


def test_the_depth_check_reads_each_byte_once() -> None:
    # Quotes that never close, behind enough brackets to reach the check.
    hostile = b"[" * 97 + b'\\"' * 500_000
    trailing = b"[" * 97 + b'"' + b'\\"' * 200_000 + b"\\"
    started = time.perf_counter()

    for body in (hostile, trailing):
        with pytest.raises(AuthZENRequestError, match="nested too deeply|not valid JSON"):
            authzen._parse(body)
    assert time.perf_counter() - started < 5  # it was minutes


@pytest.mark.parametrize(
    ("body", "too_deep"),
    [
        (b"[" * 96 + b"]" * 96, False),
        (b"[" * 97 + b"]" * 97, True),
        (b"[]" * 500, False),
        (b'["' + b"[" * 200 + b'"]', False),  # brackets in a string do not nest
        (b'["\\"' + b"[" * 200 + b'"]', False),  # nor after an escaped quote
        (b'["\\\\",' + b"[" * 97 + b"]" * 97 + b"]", True),  # the string ended at \\"
        (b'"' + b"[" * 200, False),  # an unclosed string holds the rest
        (b"{" * 50 + b"[" * 47, True),
        (b"]" * 200 + b"[" * 96, False),
    ],
)
def test_the_depth_check_counts_only_brackets_outside_strings(body: bytes, too_deep: bool) -> None:
    assert authzen._too_deep(body) is too_deep


@pytest.mark.parametrize("options", [5, "x", [], {"evaluations_semantic": "bogus"}])
def test_options_are_checked_when_there_is_one_evaluation(options: object) -> None:
    pdp = point()

    for body in (ask(options=options), ask(options=options, evaluations=[])):
        with pytest.raises(AuthZENRequestError, match="options"):
            pdp.evaluations(body, caller=GATEWAY)
        assert post(pdp, body, EVALUATIONS_PATH).status == 400
    assert pdp.evaluations(
        ask(options={"evaluations_semantic": "deny_on_first_deny"}), caller=GATEWAY
    ) == {"decision": True}


def test_a_failure_is_logged_by_kind_and_place_never_by_its_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "Bearer " + "s" * 40

    def leaking(headers: Mapping[str, str]) -> str:
        raise ValueError(f"cannot verify {secret}")

    def failing(subject: Mapping[str, object], caller: str) -> Subject:
        raise LookupError(f"no user for {secret}")

    with caplog.at_level(logging.ERROR, logger="access_gate.authzen"):
        status, _headers, _content = call(
            asgi_app(point(), authenticate=leaking),
            "POST",
            EVALUATION_PATH,
            json.dumps(ask()).encode(),
            AUTHORIZED,
        )
        assert point(subject_resolver=failing).evaluate(ask(), caller=GATEWAY) == {
            "decision": False
        }
    assert status == 401
    logged = "\n".join(
        record.getMessage() + (record.exc_text or "") + str(record.exc_info or "")
        for record in caplog.records
    )
    assert "ValueError at " in logged and "LookupError at " in logged
    assert "test_authzen.py" in logged
    assert secret not in logged and "s" * 40 not in logged


def test_a_session_policy_whose_key_is_not_reserved_is_warned_of(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger="access_gate.authzen"):
        point(SessionAssurancePolicy())
        point(SessionAssurancePolicy(context_key="armor"))
        point(SessionAssurancePolicy(context_key="armor"), reserved_context_keys={"armor"})
    assert caplog.records == []

    with caplog.at_level(logging.WARNING, logger="access_gate.authzen"):
        point(SessionAssurancePolicy(context_key="armor"), reserved_context_keys={"other"})
        point(SessionAssurancePolicy(), reserved_context_keys=())
    assert [record.getMessage().count("a caller can supply it") for record in caplog.records] == [
        1,
        1,
    ]
    assert "'armor'" in caplog.records[0].getMessage()


class Decides:
    """A decider of the application's own, around whatever it is given."""

    def __init__(self, decide: Any, **held: Any) -> None:
        self.decide = decide
        self.__dict__.update(held)


def _deep(engine: AuthorizationEngine) -> Decides:
    decider: Any = engine
    for _ in range(9):
        decider = Decides(lambda request: None, inner=decider)
    return decider  # type: ignore[no-any-return]


class CallableEngine(AuthorizationEngine):
    def __call__(self, request: AuthorizationRequest) -> Decision:
        return self.decide(request)


class BesideAFailure(Decides):
    @property
    def policies(self) -> list[object]:
        raise RuntimeError("not now")

    @property
    def engine(self) -> object:
        raise RuntimeError("not now")


@pytest.mark.parametrize(
    "wrap",
    [
        lambda engine: Decides(engine.decide),
        lambda engine: Decides(lambda request: None, engine=engine),
        lambda engine: Decides(lambda request: None, _any_name=engine),
        lambda engine: Decides(lambda request: None, by_tenant={"acme": engine}),
        lambda engine: Decides(lambda request: None, both=[AuthorizationEngine([]), engine]),
        lambda engine: Decides(lambda request: None, policies=set(engine.policies)),
        lambda engine: Decides(lambda request: None, policies=frozenset(engine.policies)),
        lambda engine: Decides(lambda request: None, policies=deque(engine.policies)),
        lambda engine: Decides(lambda request: None, policies={"session": engine.policies[0]}),
        lambda engine: Decides(
            lambda request: None, policies={"session": engine.policies[0]}.values()
        ),
        lambda engine: Decides(lambda request: None, engine=CallableEngine(engine.policies)),
        lambda engine: BesideAFailure(lambda request: None, inner=engine),
        lambda engine: ShadowAuthorizationEngine(
            engine.policies, candidate=AuthorizationEngine([])
        ),
        lambda engine: ShadowAuthorizationEngine([], candidate=engine),
        _deep,
    ],
)
def test_a_session_policy_is_found_through_what_wraps_its_engine(
    wrap: Any, caplog: pytest.LogCaptureFixture
) -> None:
    decider = wrap(AuthorizationEngine([SessionAssurancePolicy(context_key="armor")]))

    with caplog.at_level(logging.WARNING, logger="access_gate.authzen"):
        AuthZENDecisionPoint(decider, subject_resolver=directory)
        assert caplog.records == []
        AuthZENDecisionPoint(
            decider, subject_resolver=directory, reserved_context_keys={"session_assurance"}
        )
    assert ["'armor'" in record.getMessage() for record in caplog.records] == [True]


def test_looking_for_session_policies_ends() -> None:
    class Endless:
        def decide(self, request: AuthorizationRequest) -> Decision:
            return Decision.deny("no")

        @property
        def engine(self) -> object:
            return Endless()

    AuthZENDecisionPoint(Endless(), subject_resolver=directory)


@pytest.mark.parametrize("shape", ["method", "raises", "strings", "itself"])
def test_looking_for_session_policies_never_refuses_a_decider(shape: str) -> None:
    engine = AuthorizationEngine([])

    class Odd:
        decide = staticmethod(engine.decide)

        if shape == "method":

            def policies(self) -> list[object]:
                return []

        elif shape == "raises":

            @property
            def policies(self) -> list[object]:
                raise RuntimeError("not now")

        elif shape == "strings":
            policies = ["not a policy", 5]

    odd = Odd()
    if shape == "itself":
        odd.engine = odd  # type: ignore[attr-defined]

    AuthZENDecisionPoint(odd, subject_resolver=directory)

"""The AuthZEN working group's certification scenario, Basic and Batch levels.

The fixture and the test cases follow "AuthZEN Authorization API 1.0 -
Certification Scenario" (openid/authzen, certification/
authorization-api-1_0-scenario.md) as read on 2026-12-28. The identifiers in
the test names are that document's. This is not the working group's harness:
it is the same requests and expectations, run against ``handle()``.

The Search and Discovery levels are not covered: the Search APIs are not
implemented, and discovery needs a deployed URL.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from access_gate import AuthorizationEngine, AuthorizationRequest, Decision, FunctionPolicy
from access_gate.authzen import (
    EVALUATION_PATH,
    EVALUATIONS_PATH,
    AuthZENDecisionPoint,
    subject_asserted_by_caller,
)


def scenario(request: AuthorizationRequest) -> Decision:
    """The scenario's nine rules (section C.1.4)."""

    assert request.resource is not None
    alice = request.subject.identifier == "alice"
    admin = request.subject.attributes.get("role") == "admin"
    archived = request.resource.attributes.get("status") == "archived"
    if request.action == "read":
        allowed = True
    elif request.action == "write":
        allowed = admin if archived else alice
    elif request.action == "delete":
        allowed = alice and request.action_attributes.get("soft") is True
    else:
        allowed = False
    return Decision.allow("scenario") if allowed else Decision.deny("scenario")


@pytest.fixture
def pdp() -> AuthZENDecisionPoint:
    # The scenario's subjects carry their role in the request, so the fixture
    # takes the caller's word for it.
    return AuthZENDecisionPoint(
        AuthorizationEngine([FunctionPolicy("scenario", scenario)]),
        subject_resolver=subject_asserted_by_caller(),
    )


ALICE = {"type": "user", "id": "alice"}
BOB = {"type": "user", "id": "bob"}
ADMIN_BOB = {"type": "user", "id": "bob", "properties": {"role": "admin"}}
RECORD_1 = {"type": "record", "id": "record-1"}
RECORD_2 = {"type": "record", "id": "record-2"}
ACTIVE_1 = {**RECORD_1, "properties": {"status": "active"}}
ARCHIVED_2 = {**RECORD_2, "properties": {"status": "archived"}}
READ = {"name": "read"}
WRITE = {"name": "write"}
JSON = {"content-type": "application/json"}


def post(pdp: AuthZENDecisionPoint, path: str, body: Any, headers: dict | None = None) -> Any:
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return pdp.handle("POST", path, JSON if headers is None else headers, raw, caller="harness")


def decision(pdp: AuthZENDecisionPoint, body: Any) -> Any:
    response = post(pdp, EVALUATION_PATH, body)
    assert response.status == 200
    assert dict(response.headers)["Content-Type"] == "application/json"
    answer = json.loads(response.body)
    assert isinstance(answer["decision"], bool)
    assert isinstance(answer.get("context", {}), dict)
    return answer["decision"]


def decisions(pdp: AuthZENDecisionPoint, body: Any) -> list[bool]:
    response = post(pdp, EVALUATIONS_PATH, body)
    assert response.status == 200
    answer = json.loads(response.body)
    assert "decision" not in answer
    assert all(isinstance(item["decision"], bool) for item in answer["evaluations"])
    return [item["decision"] for item in answer["evaluations"]]


# --- Basic: single evaluation (C.2.2) -------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "body", "expected"),
    [
        ("c-2-2-1", {"subject": ALICE, "action": READ, "resource": RECORD_1}, True),
        ("c-2-2-2", {"subject": BOB, "action": WRITE, "resource": RECORD_1}, False),
        (
            "c-2-2-3",
            {
                "subject": ALICE,
                "action": READ,
                "resource": RECORD_1,
                "context": {"time": "2026-01-01T00:00:00Z", "ip": "192.0.2.1"},
            },
            True,
        ),
        ("c-2-2-4", {"subject": ALICE, "action": WRITE, "resource": ARCHIVED_2}, False),
        ("c-2-2-5", {"subject": ADMIN_BOB, "action": WRITE, "resource": ARCHIVED_2}, True),
        (
            "c-2-2-6",
            {
                "subject": ALICE,
                "action": {"name": "delete", "properties": {"soft": True}},
                "resource": RECORD_1,
            },
            True,
        ),
        (
            "c-2-2-7",
            {
                "subject": ALICE,
                "action": {"name": "delete", "properties": {"soft": False}},
                "resource": RECORD_1,
            },
            False,
        ),
        (
            "c-2-2-8",
            {
                "subject": {**ALICE, "properties": {"department": "Sales", "role": "manager"}},
                "action": {"name": "read", "properties": {"method": "GET"}},
                "resource": {**RECORD_1, "properties": {"owner": "bob"}},
            },
            True,
        ),
        (
            "c-2-2-9",
            {
                "subject": ALICE,
                "action": READ,
                "resource": RECORD_1,
                "foo": "bar",
                "futureField": {"nested": True},
            },
            True,
        ),
        # Rules 2, 3 and 9 of C.1.4, which no numbered case above asks alone.
        ("rule-2", {"subject": ALICE, "action": WRITE, "resource": RECORD_1}, True),
        ("rule-3", {"subject": BOB, "action": READ, "resource": RECORD_1}, True),
        ("rule-9", {"subject": ALICE, "action": READ, "resource": RECORD_2}, True),
    ],
)
def test_basic_evaluation(pdp: AuthZENDecisionPoint, case: str, body: dict, expected: bool) -> None:
    assert decision(pdp, body) is expected, case
    # C.2.6: an identical request gets the identical decision.
    assert decision(pdp, body) is expected, case


# --- Basic: errors (C.2.4) ------------------------------------------------------------------

COMPLETE = {"subject": ALICE, "action": READ, "resource": RECORD_1}


@pytest.mark.parametrize(
    ("case", "body"),
    [
        ("c-2-4-1 subject", {"action": READ, "resource": RECORD_1}),
        ("c-2-4-1 action", {"subject": ALICE, "resource": RECORD_1}),
        ("c-2-4-1 resource", {"subject": ALICE, "action": READ}),
        ("c-2-4-2 subject.type", {**COMPLETE, "subject": {"id": "alice"}}),
        ("c-2-4-2 subject.id", {**COMPLETE, "subject": {"type": "user"}}),
        ("c-2-4-2 action.name", {**COMPLETE, "action": {}}),
        ("c-2-4-2 resource.type", {**COMPLETE, "resource": {"id": "record-1"}}),
        ("c-2-4-2 resource.id", {**COMPLETE, "resource": {"type": "record"}}),
        ("c-2-4-4 malformed", b'{"subject": '),
        ("c-2-4-5 empty", b""),
        ("c-2-4-6 subject as a string", {**COMPLETE, "subject": "alice"}),
        ("c-2-4-6 action.name as a number", {**COMPLETE, "action": {"name": 5}}),
    ],
)
def test_basic_errors_are_400(pdp: AuthZENDecisionPoint, case: str, body: Any) -> None:
    assert post(pdp, EVALUATION_PATH, body).status == 400, case


def test_c_2_4_3_a_wrong_content_type_is_400_or_415(pdp: AuthZENDecisionPoint) -> None:
    response = post(pdp, EVALUATION_PATH, COMPLETE, headers={"content-type": "text/plain"})

    assert response.status in (400, 415)


# --- Headers (C.2.5) ------------------------------------------------------------------------


def test_c_2_5_the_request_identifier_is_echoed_on_success_and_on_errors(
    pdp: AuthZENDecisionPoint,
) -> None:
    identified = {**JSON, "X-Request-ID": "cert-0001"}

    success = post(pdp, EVALUATION_PATH, COMPLETE, headers=identified)
    error = post(pdp, EVALUATION_PATH, {"subject": ALICE}, headers=identified)
    unauthenticated = pdp.handle(
        "POST", EVALUATION_PATH, identified, json.dumps(COMPLETE).encode(), caller=None
    )
    absent = post(pdp, EVALUATION_PATH, COMPLETE)

    assert (success.status, error.status, unauthenticated.status) == (200, 400, 401)
    for response in (success, error, unauthenticated):
        assert dict(response.headers)["X-Request-ID"] == "cert-0001"
    assert absent.status == 200


# --- Batch (C.3) ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "body", "expected"),
    [
        (
            "c-3-2-1",
            {
                "subject": ALICE,
                "action": READ,
                "evaluations": [{"resource": RECORD_1}, {"resource": RECORD_2}],
            },
            [True, True],
        ),
        (
            "c-3-2-2",
            {
                "subject": BOB,
                "resource": RECORD_1,
                "evaluations": [{"action": READ}, {"action": WRITE}],
            },
            [True, False],
        ),
        (
            "c-3-2-3",
            {
                "subject": ALICE,
                "action": WRITE,
                "evaluations": [{"resource": ACTIVE_1}, {"resource": ARCHIVED_2}],
            },
            [True, False],
        ),
        (
            "c-3-2-4",
            {
                "action": WRITE,
                "resource": ARCHIVED_2,
                "evaluations": [{"subject": ALICE}, {"subject": ADMIN_BOB}],
            },
            [False, True],
        ),
        (
            "c-3-2-5",
            {
                "evaluations": [
                    {"subject": ALICE, "action": READ, "resource": RECORD_1},
                    {"subject": BOB, "action": WRITE, "resource": RECORD_1},
                ]
            },
            [True, False],
        ),
        (
            "c-3-2-6",
            {
                "subject": ALICE,
                "action": READ,
                "context": {"time": "2026-01-01T00:00:00Z"},
                "evaluations": [
                    {"resource": RECORD_1},
                    {
                        "resource": RECORD_2,
                        "context": {"time": "2026-01-02T00:00:00Z", "source": "batch"},
                    },
                ],
            },
            [True, True],
        ),
        (
            # An empty item takes every default; an item's own resource replaces
            # the default whole.
            "c-3-2-7",
            {
                "subject": ALICE,
                "action": WRITE,
                "resource": ACTIVE_1,
                "evaluations": [{}, {"resource": ARCHIVED_2}],
            },
            [True, False],
        ),
    ],
)
def test_batch_evaluations(
    pdp: AuthZENDecisionPoint, case: str, body: dict, expected: list[bool]
) -> None:
    assert decisions(pdp, body) == expected, case
    assert decisions(pdp, {**body, "options": {"evaluations_semantic": "execute_all"}}) == (
        expected
    ), case


@pytest.mark.parametrize(
    ("case", "body"),
    [
        (
            "c-3-4-1",
            {
                **COMPLETE,
                "options": {"evaluations_semantic": "execute_all"},
                "evaluations": [{}, {"resource": {"type": "record"}}],
            },
        ),
        (
            "c-3-4-4",
            {
                "subject": ALICE,
                "action": READ,
                "options": {"evaluations_semantic": "execute_all"},
                "evaluations": [{"resource": RECORD_1}, {}],
            },
        ),
        (
            "c-3-5-2",
            {
                "subject": ALICE,
                "action": READ,
                "options": {"evaluations_semantic": "first_applicable"},
                "evaluations": [{"resource": RECORD_1}, {"resource": RECORD_2}],
            },
        ),
    ],
)
def test_an_invalid_batch_is_400_for_the_whole_request(
    pdp: AuthZENDecisionPoint, case: str, body: dict
) -> None:
    assert post(pdp, EVALUATIONS_PATH, body).status == 400, case


def test_c_3_4_2_and_c_3_4_3_a_batch_without_evaluations_is_a_single_evaluation(
    pdp: AuthZENDecisionPoint,
) -> None:
    for body in (COMPLETE, {**COMPLETE, "evaluations": []}):
        response = post(pdp, EVALUATIONS_PATH, body)
        assert (response.status, json.loads(response.body)) == (200, {"decision": True})

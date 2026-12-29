"""access_gate.testing: table-driven policy tests and unexercised-policy reports."""

from __future__ import annotations

import pytest

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    RequestSchema,
    RequestSchemaPolicy,
    Resource,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.testing import (
    PolicyCase,
    PolicyTestReport,
    assert_policy_cases,
    run_policy_cases,
)

READ, WRITE = "report.read", "report.write"
ADMIN = Subject("admin-1", roles=frozenset({"admin"}), attributes={"tenant_id": "t1"})
GUEST = Subject("guest-1", attributes={"tenant_id": "t1"})
OWN = Resource("report", "r1", attributes={"tenant_id": "t1"})
FOREIGN = Resource("report", "r2", attributes={"tenant_id": "t2"})


class Sink:
    def __init__(self) -> None:
        self.records: list[Decision] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append(decision)


def engine(**options: object) -> AuthorizationEngine:
    return AuthorizationEngine(
        [
            TenantBoundaryPolicy(),
            RolePolicy({"admin"}, actions={READ}),
            RolePolicy({"editor"}, actions={WRITE}, name="editors_write"),
        ],
        **options,  # type: ignore[arg-type]
    )


def test_passing_cases_report_which_policies_were_exercised() -> None:
    report = assert_policy_cases(
        engine(),
        [
            PolicyCase.allow(ADMIN, READ, OWN, policy="role"),
            PolicyCase.deny(ADMIN, READ, FOREIGN, policy="tenant_boundary"),
            PolicyCase.deny(GUEST, READ, OWN, policy="role"),
            PolicyCase.deny(GUEST, "report.export", OWN, policy="access_gate.default_deny"),
        ],
    )

    assert isinstance(report, PolicyTestReport)
    assert (report.cases, report.failures, report.ok) == (4, (), True)
    assert report.unexercised == ("editors_write",)
    assert report.outcomes == {
        "tenant_boundary": frozenset({"abstain", "deny"}),
        "role": frozenset({"allow", "deny", "not_applicable"}),
        "editors_write": frozenset({"not_applicable"}),
    }


def test_a_wrong_effect_fails_with_the_trace() -> None:
    cases = [
        PolicyCase.allow(ADMIN, READ, OWN),
        PolicyCase.allow(GUEST, READ, OWN, name="guests read"),
    ]

    report = run_policy_cases(engine(), cases)

    (failure,) = report.failures
    assert (failure.index, failure.case) == (2, cases[1])
    assert failure.message == (
        "expected allow, but the request was denied: The subject lacks a required role."
    )
    assert failure.trace.decision.allowed is False
    with pytest.raises(AssertionError) as raised:
        assert_policy_cases(engine(), cases)
    text = str(raised.value)
    assert "2 case(s), 1 failure(s)." in text
    assert "Case 2 (guests read): expected allow" in text
    assert "    deny           role: The subject lacks a required role." in text
    assert "    abstain        tenant_boundary" in text


def test_an_unexpected_allow_fails() -> None:
    report = run_policy_cases(engine(), [PolicyCase.deny(ADMIN, READ, OWN)])

    assert report.failures[0].message.startswith("expected deny, but the request was allowed: ")
    assert report.failures[0].case.label == "deny report.read for admin-1"


def test_the_right_effect_from_the_wrong_policy_fails() -> None:
    report = run_policy_cases(
        engine(), [PolicyCase.deny(GUEST, READ, FOREIGN, policy="access_gate.default_deny")]
    )

    assert report.failures[0].message.startswith(
        "expected access_gate.default_deny to decide, but tenant_boundary did: "
    )


def test_require_exercised_fails_when_a_policy_never_decided() -> None:
    cases = [PolicyCase.allow(ADMIN, READ, OWN), PolicyCase.deny(ADMIN, READ, FOREIGN)]

    with pytest.raises(AssertionError, match="policies allow or deny: editors_write"):
        assert_policy_cases(engine(), cases, require_exercised=True)

    editor = Subject("editor-1", roles=frozenset({"editor"}), attributes={"tenant_id": "t1"})
    report = assert_policy_cases(
        engine(), [*cases, PolicyCase.allow(editor, WRITE, OWN)], require_exercised=True
    )
    assert report.unexercised == ()


def test_cases_are_never_audited() -> None:
    sink = Sink()

    assert_policy_cases(engine(audit_sink=sink), [PolicyCase.allow(ADMIN, READ, OWN)])

    assert sink.records == []


def test_cases_carry_context_and_action_attributes() -> None:
    case = PolicyCase.deny(
        ADMIN, READ, OWN, context={"mfa": False}, action_attributes={"risk": "high"}, name="n"
    )

    assert case.request.context["mfa"] is False
    assert case.request.action_attributes["risk"] == "high"
    assert (case.allowed, case.label) == (False, "n")
    assert PolicyCase.allow(ADMIN, READ).label == "allow report.read for admin-1"


def test_no_cases_exercise_nothing() -> None:
    report = run_policy_cases(engine(), iter([]))

    assert (report.cases, report.ok) == (0, True)
    assert report.unexercised == ("tenant_boundary", "role", "editors_write")
    assert report.describe() == (
        "0 case(s), 0 failure(s).\n"
        "No case made these policies allow or deny: tenant_boundary, role, editors_write."
    )


def test_inputs_are_validated() -> None:
    request = AuthorizationRequest(ADMIN, READ)
    with pytest.raises(TypeError, match="requires an AuthorizationEngine"):
        run_policy_cases(object(), [])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="Every case must be a PolicyCase"):
        run_policy_cases(engine(), [request])  # type: ignore[list-item]
    with pytest.raises(TypeError, match="must be an AuthorizationRequest"):
        PolicyCase("request", True)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="allowed must be a boolean"):
        PolicyCase(request, 1)  # type: ignore[arg-type]
    for policy in ("", 5):
        with pytest.raises(TypeError, match="policy must be a non-empty string"):
            PolicyCase(request, True, policy)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="name must be a string"):
        PolicyCase(request, True, None, 5)  # type: ignore[arg-type]


# --- with a request schema ------------------------------------------------------------------

SCHEMA = RequestSchema(
    {
        "schema_version": "access_gate.request_schema.v1",
        "resources": {"report": {"attributes": {"tenant_id": "string"}}},
    }
)
# Denied, but not because its tenant is another one.
TYPO = PolicyCase.deny(ADMIN, READ, Resource("report", "r3", {"tennant_id": "t2"}), name="typo")


def test_a_case_whose_request_does_not_conform_fails() -> None:
    cases = [PolicyCase.allow(ADMIN, READ, OWN), TYPO]

    assert run_policy_cases(engine(), cases).ok
    report = run_policy_cases(engine(), cases, schema=SCHEMA)

    (failure,) = report.failures
    assert failure.index == 2 and failure.message == (
        "the request does not conform to the request schema: "
        "resource.attributes.tenant_id is missing. The schema declares no "
        "resource.attributes.tennant_id. Did you mean resource.attributes.tenant_id?"
    )
    with pytest.raises(AssertionError, match=r"Case 2 \(typo\): the request does not conform"):
        assert_policy_cases(engine(), cases, schema=SCHEMA)
    with pytest.raises(TypeError, match="schema must be a RequestSchema"):
        run_policy_cases(engine(), cases, schema=SCHEMA.to_dict())  # type: ignore[arg-type]


@pytest.mark.parametrize("enforce", [True, False])
def test_the_schema_of_the_engine_is_used(enforce: bool) -> None:
    checked = AuthorizationEngine(
        [RequestSchemaPolicy(SCHEMA, enforce=enforce), *engine().policies]
    )

    report = run_policy_cases(checked, [PolicyCase.allow(ADMIN, READ, OWN), TYPO])

    assert [item.index for item in report.failures] == [2]
    assert "does not conform to the request schema" in report.failures[0].message
    # A policy that only logs cannot decide a case, so none has to reach it.
    exercised = "request_schema" not in run_policy_cases(checked, []).unexercised
    assert exercised is not enforce


def test_a_case_can_expect_that_its_request_does_not_conform() -> None:
    checked = AuthorizationEngine([RequestSchemaPolicy(SCHEMA), *engine().policies])
    refused = PolicyCase.deny(ADMIN, READ, TYPO.request.resource, policy="request_schema")
    conforms = PolicyCase.deny(ADMIN, READ, FOREIGN, policy="request_schema")

    report = run_policy_cases(checked, [refused, conforms])

    assert [item.index for item in report.failures] == [2]
    assert "expected request_schema to decide, but tenant_boundary did" in (
        report.failures[0].message
    )
    assert "request_schema" not in report.unexercised
    # Named or not, a policy that only logs denies nothing.
    logging_only = AuthorizationEngine(
        [RequestSchemaPolicy(SCHEMA, enforce=False), *engine().policies]
    )
    assert not run_policy_cases(logging_only, [refused]).ok

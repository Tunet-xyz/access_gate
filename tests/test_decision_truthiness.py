"""What an answer does when it is used as a boolean.

An object is true in Python unless it says otherwise, also one that says no.
A decision, a trace and a test report were released like that, so they warn;
the reports that came later raise.
"""

import warnings

import pytest

from access_gate import (
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    FieldType,
    RefreshResult,
    RefreshStatus,
    ResourceAttribute,
    ResourceField,
    ResourceSchema,
    RolePolicy,
    Subject,
)
from access_gate.filtering import resource_filter
from access_gate.proofs import Invariant, compare_exactly, prove
from access_gate.routes import RouteAudit
from access_gate.testing import (
    PolicyCase,
    compare_policy_sets,
    policy_coverage,
    run_policy_cases,
)


def test_boolean_use_warns_at_the_callers_line_and_keeps_the_1x_result():
    denial = Decision.deny("not allowed")

    with pytest.warns(FutureWarning, match=r"test decision\.allowed") as record:
        result = bool(denial)

    assert result is True
    assert len(record) == 1
    assert record[0].filename == __file__


def test_if_statement_on_a_denial_warns():
    granted = False
    with pytest.warns(FutureWarning, match="AccessGate 2.0 will raise TypeError"):
        if Decision.deny("not allowed"):
            granted = True
    assert granted is True


def test_allowed_and_identity_checks_do_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        denial = Decision.deny("not allowed")
        assert denial.allowed is False
        assert denial is not None
        assert Decision.allow("permitted").allowed is True
        assert denial.to_dict()["effect"] == "deny"


ENGINE = AuthorizationEngine([RolePolicy({"admin"}, actions={"read"})])
CASE = PolicyCase(AuthorizationRequest(Subject("alice"), "read"), allowed=True)


@pytest.mark.parametrize(
    ("answer", "ask"),
    [
        (run_policy_cases(ENGINE, [CASE]), r"test report\.ok"),
        (ENGINE.explain(CASE.request), r"test trace\.decision\.allowed"),
    ],
)
def test_a_failed_report_and_a_trace_of_a_denial_warn(answer, ask):
    with pytest.warns(FutureWarning, match=ask) as record:
        assert bool(answer) is True

    assert [warning.filename for warning in record] == [__file__]


def test_the_reports_that_came_later_are_no_yes_or_no():
    everyone = Invariant("everyone reads", expect="allow", actions={"read"})
    broken = prove(ENGINE, [everyone])
    schema = ResourceSchema("document", {"status": ResourceField("status", FieldType.STRING)})
    public = AttributePolicy(ResourceAttribute("status").equals("public"))
    rows = resource_filter(AuthorizationEngine([public]), Subject("alice"), "read", schema)

    for answer, ask in (
        (broken, r"test report\.ok"),
        (broken.results[0], r"test result\.proved"),
        (compare_exactly(ENGINE, ENGINE), r"test comparison\.relation"),
        (compare_policy_sets(ENGINE, ENGINE, [CASE]), r"test comparison\.same_outcomes"),
        (policy_coverage(ENGINE, [CASE]), r"test report\.meets\(minimum\)"),
        (RefreshResult(RefreshStatus.REJECTED, 1, "", "refused"), r"test result\.status"),
        (rows, r"rows\.is_never"),
        (RouteAudit(()), r"test audit\.ok"),
    ):
        with pytest.raises(TypeError, match="is no yes or no; .*" + ask):
            bool(answer)
        with pytest.raises(TypeError, match=ask):
            assert not answer
        assert answer is not None and answer == answer and repr(answer)

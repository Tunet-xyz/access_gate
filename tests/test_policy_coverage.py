"""access_gate.testing.policy_coverage: which conditions a table of cases reached."""

from __future__ import annotations

import itertools
import json
import random
from pathlib import Path
from typing import Any

import pytest
from test_cli import cases_file, run, set_file

from access_gate import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    ContextAttribute,
    Decision,
    Effect,
    ErrorMode,
    FunctionPolicy,
    MissEffect,
    Not,
    Resource,
    ResourceAttribute,
    RolePolicy,
    Subject,
    SubjectAttribute,
)
from access_gate.abac import Condition, ConditionResult, ConditionState, OperatorRegistry
from access_gate.testing import (
    PolicyCase,
    PolicyCoverageReport,
    assert_policy_cases,
    policy_coverage,
)

READ, WRITE, EXPORT = "report.read", "report.write", "report.export"

OWNER_OR_FINANCE = AttributePolicy(
    AllOf(
        SubjectAttribute("active").equals(True),
        AnyOf(
            SubjectAttribute("department").equals("finance"),
            ResourceAttribute("owner").equals(SubjectAttribute("id")),
        ),
    ),
    actions={READ},
    name="owner_or_finance",
)
NOT_BLOCKED = AttributePolicy(
    Not(ContextAttribute("device.blocked").exists()),
    actions={WRITE},
    name="device",
)
EXPORTERS = RolePolicy({"exporter"}, actions={EXPORT}, name="exporters")
ANY = "/condition/conditions/1"
OWNER = "resource.attributes.owner eq subject.attributes.id"


def subject(**attributes: object) -> Subject:
    return Subject("u1", attributes={"id": "u1", **attributes})


def report(owner: str = "u1") -> Resource:
    return Resource("report", "r1", attributes={"owner": owner})


def engine(*policies: Any, **options: Any) -> AuthorizationEngine:
    return AuthorizationEngine(policies or [OWNER_OR_FINANCE, NOT_BLOCKED, EXPORTERS], **options)


def by_pointer(coverage: PolicyCoverageReport, policy: str) -> dict[str, Any]:
    found = next(item for item in coverage.policies if item.policy == policy)
    return {condition.pointer: condition for condition in found.conditions}


def test_one_case_covers_only_what_it_reaches() -> None:
    coverage = policy_coverage(
        engine(),
        [PolicyCase.allow(subject(active=True, department="finance"), READ, report())],
    )

    nodes = by_pointer(coverage, "owner_or_finance")
    assert list(nodes) == [
        "/condition",
        "/condition/conditions/0",
        "/condition/conditions/1",
        "/condition/conditions/1/conditions/0",
        "/condition/conditions/1/conditions/1",
    ]
    assert nodes["/condition"].states == {"match"}
    assert nodes["/condition/conditions/1/conditions/0"].states == {"match"}
    # The first alternative matched, so the engine never looked at the second.
    owner = nodes["/condition/conditions/1/conditions/1"]
    assert (owner.evaluated, owner.states, owner.missing) == (0, frozenset(), ("match", "no_match"))
    assert owner.description == "resource.attributes.owner eq subject.attributes.id"
    assert nodes["/condition/conditions/0"].description == "subject.attributes.active eq literal"
    assert (nodes["/condition"].kind, nodes["/condition"].description) == ("all_of", "all of 2")

    first, device, exporters = coverage.policies
    assert (first.covered, first.total, first.evaluated) == (4, 10, 1)
    assert (device.covered, device.total, device.evaluated) == (0, 2, 0)
    assert (exporters.covered, exporters.total, exporters.declarative) == (0, 1, False)
    assert (coverage.covered, coverage.total, coverage.cases) == (4, 13, 1)
    assert coverage.percent == pytest.approx(400 / 13)


def test_every_outcome_of_every_condition_is_a_point() -> None:
    cases = [
        PolicyCase.allow(subject(active=True, department="finance"), READ, report()),
        PolicyCase.allow(subject(active=True, department="sales"), READ, report()),
        PolicyCase.deny(subject(active=True, department="sales"), READ, report("u2")),
        PolicyCase.deny(subject(active=False, department="finance"), READ, report()),
        PolicyCase.allow(subject(), WRITE),
        PolicyCase.deny(subject(), WRITE, context={"device": {"blocked": True}}),
        PolicyCase.allow(Subject("u2", roles={"exporter"}), EXPORT),
    ]
    coverage = assert_policy_cases(engine(), cases, min_coverage=100) and policy_coverage(
        engine(), cases
    )

    assert (coverage.covered, coverage.total, coverage.percent) == (13, 13, 100.0)
    assert coverage.meets(100)
    # A negation is listed but not counted: it is its child, reversed.
    negation = by_pointer(coverage, "device")["/condition"]
    assert (negation.kind, negation.counted, negation.missing) == ("not", False, ())
    assert negation.states == {"match", "no_match"}
    text = coverage.describe()
    assert text.splitlines()[0] == "Coverage: 13 of 13 point(s) (100.0%) from 7 case(s)."
    # Nothing left out an attribute, and the report says which policy that leaves untested.
    assert text.splitlines()[1:] == [
        "No case left out an attribute these policies compare, so what they do when one "
        "is missing is untested: owner_or_finance."
    ]


def test_a_missing_attribute_is_reported_as_a_third_state() -> None:
    coverage = policy_coverage(
        engine(OWNER_OR_FINANCE),
        [PolicyCase.deny(Subject("u1"), READ, report())],
    )

    (policy,) = coverage.policies
    assert by_pointer(coverage, "owner_or_finance")["/condition"].states == {"indeterminate"}
    assert not policy.indeterminate_untested
    # Indeterminate is neither of the two outcomes that are counted.
    assert policy.covered == 0
    assert "is missing is untested" not in coverage.describe()


def test_existence_checks_cannot_be_indeterminate() -> None:
    coverage = policy_coverage(engine(NOT_BLOCKED), [PolicyCase.allow(subject(), WRITE)])

    assert not coverage.policies[0].indeterminate_untested


def test_the_report_names_each_gap() -> None:
    abstainer = FunctionPolicy("abstainer", lambda request: None)
    coverage = policy_coverage(
        engine(OWNER_OR_FINANCE, NOT_BLOCKED, EXPORTERS, abstainer),
        [
            PolicyCase.allow(subject(active=True, department="sales"), READ, report()),
            PolicyCase.deny(subject(), "report.archive"),
        ],
    )

    assert coverage.describe().splitlines() == [
        "Coverage: 5 of 14 point(s) (35.7%) from 2 case(s).",
        "owner_or_finance: 5 of 10",
        "  /condition (all of 2): always matched",
        "  /condition/conditions/0 (subject.attributes.active eq literal): always matched",
        "  /condition/conditions/1 (any of 2): always matched",
        f"  {ANY}/conditions/0 (subject.attributes.department eq literal): never matched",
        f"  {ANY}/conditions/1 ({OWNER}): always matched",
        "device: no case uses an action it applies to.",
        "exporters: no case uses an action it applies to.",
        "abstainer: no case made it allow or deny.",
        "No case left out an attribute these policies compare, so what they do when one "
        "is missing is untested: owner_or_finance.",
    ]
    document = coverage.to_dict()
    assert json.loads(json.dumps(document)) == document
    assert (document["covered"], document["total"]) == (5, 14)
    first = document["policies"][0]  # type: ignore[index]
    assert first["conditions"][3] == {
        "pointer": "/condition/conditions/1/conditions/0",
        "kind": "comparison",
        "description": "subject.attributes.department eq literal",
        "evaluated": 1,
        "states": ["no_match"],
        "missing": ["match"],
    }


def test_a_literal_never_appears_in_the_report() -> None:
    secret = "tenant-7f3a-internal-name"  # noqa: S105
    policy = AttributePolicy(SubjectAttribute("tenant").equals(secret), name="tenant")
    coverage = policy_coverage(engine(policy), [PolicyCase.allow(subject(tenant=secret), READ)])

    assert secret not in coverage.describe()
    assert secret not in json.dumps(coverage.to_dict())


def test_coverage_is_never_audited() -> None:
    records: list[Decision] = []

    class Sink:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            records.append(decision)

    policy_coverage(
        engine(OWNER_OR_FINANCE, audit_sink=Sink()),
        [PolicyCase.allow(subject(active=True, department="finance"), READ, report())],
    )

    assert records == []


def test_rounding_never_claims_what_was_not_reached() -> None:
    # 1,999 of 2,000 points is 99.95%: shown as 99.9%, and not enough for 99.96.
    conditions = [SubjectAttribute(f"a{index}").equals(1) for index in range(999)]
    policy = AttributePolicy(AllOf(*conditions), name="wide")
    all_true = subject(**{f"a{index}": 1 for index in range(999)})
    cases = [PolicyCase.allow(all_true, READ)]
    cases += [
        PolicyCase.deny(subject(**{**dict(all_true.attributes), f"a{index}": 0}), READ)
        for index in range(998)
    ]
    coverage = policy_coverage(engine(policy), cases)

    assert (coverage.covered, coverage.total) == (1999, 2000)
    assert "(99.9%)" in coverage.describe()
    assert coverage.meets(99.95) and not coverage.meets(99.96) and not coverage.meets(100)


def test_min_coverage_fails_an_assertion_with_the_gaps() -> None:
    cases = [PolicyCase.allow(subject(active=True, department="finance"), READ, report())]

    assert_policy_cases(engine(), cases, min_coverage=30)
    with pytest.raises(AssertionError) as caught:
        # A generator is read once and still serves both passes.
        assert_policy_cases(engine(), iter(cases), min_coverage=31)
    message = str(caught.value)
    assert message.startswith("Policy coverage is below 31%.\nCoverage: 4 of 13 point(s) (30.7%)")
    assert f"{ANY}/conditions/1 ({OWNER}): never evaluated" in message


@pytest.mark.parametrize("minimum", [-1, 100.5, float("nan"), float("inf")])
def test_a_minimum_outside_the_range_is_refused(minimum: float) -> None:
    with pytest.raises(ValueError, match="between 0 and 100"):
        assert_policy_cases(engine(), [], min_coverage=minimum)
    with pytest.raises(ValueError, match="between 0 and 100"):
        policy_coverage(engine(), []).meets(minimum)


@pytest.mark.parametrize("minimum", [True, "80", None])
def test_a_minimum_that_is_not_a_number_is_refused(minimum: Any) -> None:
    with pytest.raises(TypeError, match="must be a number"):
        policy_coverage(engine(), []).meets(minimum)


def test_inputs_are_validated() -> None:
    with pytest.raises(TypeError, match="requires an AuthorizationEngine"):
        policy_coverage(object(), [])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="must be a PolicyCase"):
        policy_coverage(engine(), [object()])  # type: ignore[list-item]


def test_no_policies_and_no_cases() -> None:
    assert policy_coverage(AuthorizationEngine([]), []).percent == 100.0
    empty = policy_coverage(engine(), [])
    assert (empty.covered, empty.total, empty.percent, empty.meets(0)) == (0, 13, 0.0, True)
    assert not empty.meets(0.1)


class Custom:
    """A condition the library does not know: one point pair, named by its type."""

    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    def evaluate(
        self, request: AuthorizationRequest, operators: OperatorRegistry
    ) -> ConditionResult:
        if self.fail:
            raise RuntimeError("store is down")
        state = ConditionState.MATCH if request.subject.roles else ConditionState.NO_MATCH
        return ConditionResult(state, "custom")

    def to_dict(self) -> dict[str, object]:
        return {
            "type": "comparison",
            "operator": "exists",
            "left": {"source": "subject", "path": "x"},
        }


def test_a_custom_condition_is_a_leaf() -> None:
    policy = AttributePolicy(AllOf(Custom(), SubjectAttribute("id").exists()), name="custom")
    coverage = policy_coverage(
        engine(policy),
        [PolicyCase.allow(Subject("u1", roles={"a"}, attributes={"id": 1}), READ)],
    )

    leaf = by_pointer(coverage, "custom")["/condition/conditions/0"]
    assert (leaf.kind, leaf.description, leaf.states) == ("custom", "Custom", {"match"})


def test_a_policy_that_raised_is_not_measured_for_that_case() -> None:
    policy = AttributePolicy(Custom(fail=True), name="broken")
    coverage = policy_coverage(
        engine(policy, policy_error_mode=ErrorMode.DENY), [PolicyCase.deny(subject(), READ)]
    )

    (broken,) = coverage.policies
    assert (broken.evaluated, broken.outcomes, broken.covered) == (1, {"error"}, 0)
    assert broken.conditions[0].evaluated == 0


def test_a_python_policy_is_one_point() -> None:
    def rule(request: AuthorizationRequest) -> Decision | None:
        return Decision.allow("ok") if request.action == READ else None

    policies = [FunctionPolicy("rule", rule)]
    assert policy_coverage(engine(*policies), [PolicyCase.deny(subject(), WRITE)]).covered == 0
    assert policy_coverage(engine(*policies), [PolicyCase.allow(subject(), READ)]).covered == 1


# --- the recorder agrees with the engine -----------------------------------------------------


def _random_condition(rng: random.Random, depth: int) -> Condition:
    roll = rng.random()
    if depth == 0 or roll < 0.4:
        name = rng.choice("abcd")
        if rng.random() < 0.2:
            return SubjectAttribute(name).exists()
        return SubjectAttribute(name).equals(rng.choice([0, 1]))
    if roll < 0.55:
        return Not(_random_condition(rng, depth - 1))
    children = [_random_condition(rng, depth - 1) for _ in range(rng.randint(1, 3))]
    return AllOf(*children) if roll < 0.8 else AnyOf(*children)


def test_the_recorded_root_state_is_the_one_the_policy_reported() -> None:
    rng = random.Random(20261228)
    for _ in range(150):
        policy = AttributePolicy(
            _random_condition(rng, 4),
            name="p",
            match_effect=Effect.DENY,
            on_no_match=MissEffect.DENY,
        )
        seen: set[str] = set()
        cases = []
        for values in itertools.product([0, 1, None], repeat=4):
            attributes = {k: v for k, v in zip("abcd", values, strict=True) if v is not None}
            who = Subject("u", attributes=attributes)
            decision = policy.evaluate(AuthorizationRequest(who, READ))
            assert decision is not None
            seen.add(str(decision.metadata["condition_state"]))
            cases.append(PolicyCase.deny(who, READ))
        coverage = policy_coverage(AuthorizationEngine([policy]), cases)
        root = coverage.policies[0].conditions[0]
        assert root.states == seen
        assert root.evaluated == len(cases)
        # A child is never reached more often than its parent.
        counts = {c.pointer: c.evaluated for c in coverage.policies[0].conditions}
        for pointer, count in counts.items():
            parent = pointer.rsplit("/conditions/", 1)[0].removesuffix("/condition") or pointer
            if parent in counts:
                assert count <= counts[parent]


# --- the command -----------------------------------------------------------------------------

FINANCE_CASE: dict[str, Any] = {
    "subject": {
        "identifier": "u1",
        "attributes": {"id": "u1", "active": True, "department": "finance"},
    },
    "action": READ,
    "resource": {"kind": "report", "identifier": "r1", "attributes": {"owner": "u1"}},
    "expect": "allow",
}


def test_the_command_reports_coverage(tmp_path: Path) -> None:
    policies = set_file(tmp_path, OWNER_OR_FINANCE, NOT_BLOCKED)
    cases = cases_file(tmp_path, FINANCE_CASE)

    plain = run("test", "--policies", policies, "--cases", cases)
    shown = run("test", "--policies", policies, "--cases", cases, "--coverage")
    assert plain.status == shown.status == 0
    assert "Coverage" not in plain.out
    assert "Coverage: 4 of 12 point(s) (33.3%) from 1 case(s)." in shown.out.splitlines()
    assert "device: no case uses an action it applies to." in shown.out.splitlines()


def test_the_command_fails_below_the_minimum(tmp_path: Path) -> None:
    policies = set_file(tmp_path, OWNER_OR_FINANCE, NOT_BLOCKED)
    cases = cases_file(tmp_path, FINANCE_CASE)

    enough = run("test", "--policies", policies, "--cases", cases, "--min-coverage", "33.3")
    short = run("test", "--policies", policies, "--cases", cases, "--min-coverage", "33.4")
    assert (enough.status, short.status) == (0, 1)
    assert short.out.splitlines()[-1] == "Coverage is below the required 33.4%."
    assert "below the required" not in enough.out

    as_json = run(
        "test", "--policies", policies, "--cases", cases, "--min-coverage", "50", "--json"
    )
    document = json.loads(as_json.out)
    assert (as_json.status, document["ok"]) == (1, False)
    assert (document["coverage"]["covered"], document["coverage"]["total"]) == (4, 12)
    assert "coverage" not in json.loads(
        run("test", "--policies", policies, "--cases", cases, "--json").out
    )


@pytest.mark.parametrize("value", ["-1", "101", "nan", "inf", "many", ""])
def test_the_command_refuses_a_minimum_outside_the_range(tmp_path: Path, value: str) -> None:
    policies = set_file(tmp_path, OWNER_OR_FINANCE)
    cases = cases_file(tmp_path, FINANCE_CASE)

    result = run("test", "--policies", policies, "--cases", cases, f"--min-coverage={value}")
    assert result.status == 2
    assert "must be a number from 0 to 100" in result.err

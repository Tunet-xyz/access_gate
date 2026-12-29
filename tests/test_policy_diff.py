"""What a change to a policy set does to known requests: the library and ``accessgate diff``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from access_gate import (
    AttributePolicy,
    AuthorizationEngine,
    ContextAttribute,
    Effect,
    MissEffect,
    Resource,
    ResourceAttribute,
    RolePolicy,
    Subject,
    SubjectAttribute,
)
from access_gate.testing import (
    DECIDED_DIFFERENTLY,
    NEWLY_ALLOWED,
    NEWLY_DENIED,
    PolicyCase,
    compare_policy_sets,
)
from tests.test_cli import run, set_file, write

READ, EXPORT = "report.read", "report.export"
FINANCE = Subject("user-1", attributes={"department": "finance"})
SALES = Subject("user-2", attributes={"department": "sales"})
REPORT = Resource("report", "r-1")


def staff(*departments: str, actions: tuple[str, ...] = (READ,), name: str = "staff") -> Any:
    return AttributePolicy(
        SubjectAttribute("department").is_in(list(departments)), actions=set(actions), name=name
    )


BLOCKED = AttributePolicy(
    ContextAttribute("device.blocked").equals(True),
    match_effect=Effect.DENY,
    on_indeterminate=MissEffect.ABSTAIN,
    name="blocked_device",
)
CASES = [
    PolicyCase.allow(FINANCE, READ, REPORT, name="finance reads"),
    PolicyCase.deny(SALES, READ, REPORT, name="sales reads"),
    PolicyCase.deny(FINANCE, EXPORT, REPORT, name="finance exports"),
    PolicyCase.deny(
        FINANCE, READ, REPORT, context={"device": {"blocked": True}}, name="blocked device"
    ),
]


def compare(before: list[Any], after: list[Any], cases: list[PolicyCase] | None = None) -> Any:
    return compare_policy_sets(
        AuthorizationEngine(before), AuthorizationEngine(after), CASES if cases is None else cases
    )


def test_the_same_policies_decide_every_case_alike() -> None:
    policies = [staff("finance"), BLOCKED]
    same = compare(policies, list(policies))

    assert same.cases == 4 and same.changes == ()
    assert same.same_policies and same.same_outcomes
    assert same.describe().splitlines() == [
        "The two policy sets hold the same policies in the same order.",
        "4 case(s): 0 newly allowed, 0 newly denied, 0 decided by another policy.",
    ]


def test_a_wider_condition_shows_as_the_requests_it_newly_allows() -> None:
    widened = compare([staff("finance"), BLOCKED], [staff("finance", "sales"), BLOCKED])

    assert widened.changed == ("staff",) and not widened.added and not widened.removed
    (change,) = widened.changes
    assert (change.index, change.case.name, change.kind) == (2, "sales reads", NEWLY_ALLOWED)
    assert widened.newly_allowed == (change,) and not widened.same_outcomes
    assert not change.before.decision.allowed and change.after.decision.allowed
    # A declarative policy denies what it does not match, so it decides both times.
    assert change.message.startswith("was denied (staff: ")
    assert ", now allowed (staff: " in change.message
    assert "Case 2 (sales reads): was denied" in widened.describe()


def test_a_removed_policy_and_a_new_one_are_named_with_what_they_change() -> None:
    result = compare(
        [staff("finance"), BLOCKED],
        [staff("finance"), staff("finance", actions=(EXPORT,), name="export")],
    )

    assert result.added == ("export",) and result.removed == ("blocked_device",)
    assert result.changed == () and not result.reordered
    kinds = {change.case.name: change.kind for change in result.changes}
    # The export grant is new, and without the device rule a blocked device reads again.
    assert kinds == {"finance exports": NEWLY_ALLOWED, "blocked device": NEWLY_ALLOWED}


def test_a_narrower_condition_shows_who_loses_access() -> None:
    narrowed = compare([staff("finance", "sales")], [staff("sales")])

    kinds = {change.case.name: change.kind for change in narrowed.changes}
    # Both of the finance user's reads; what a case expects is not compared.
    assert kinds == {"finance reads": NEWLY_DENIED, "blocked device": NEWLY_DENIED}
    assert narrowed.newly_allowed == ()


def test_the_same_outcome_from_another_policy_is_reported_but_is_not_a_changed_outcome() -> None:
    renamed = compare([staff("finance")], [staff("finance", name="finance_staff")])

    assert renamed.added == ("finance_staff",) and renamed.removed == ("staff",)
    change, denied, _ = renamed.changes
    assert {item.kind for item in renamed.changes} == {DECIDED_DIFFERENTLY}
    assert change.case.name == "finance reads"
    assert change.message == "still allowed, but decided by finance_staff instead of staff"
    assert denied.message == "still denied, but decided by finance_staff instead of staff"
    # No policy covers the export either way, so that case is decided as before.
    assert "finance exports" not in {item.case.name for item in renamed.changes}
    assert renamed.same_outcomes and renamed.decided_differently == renamed.changes


def test_order_and_policies_written_in_code_are_reported_for_what_they_are() -> None:
    role = RolePolicy({"admin"}, actions={READ}, name="admins")
    other_role = RolePolicy({"owner"}, actions={READ}, name="admins")
    first, second = staff("finance"), BLOCKED

    reordered = compare([first, second, role], [second, first, role], [])
    assert reordered.reordered and reordered.uncompared == () and not reordered.same_policies

    # The same object is the same policy; another object of that name cannot be compared.
    replaced = compare([first, role], [first, other_role], [])
    assert replaced.uncompared == ("admins",) and replaced.changed == ()
    assert "Not compared (not declarative): admins." in replaced.describe()
    # An equal declarative policy built twice has the same fingerprint.
    assert compare([staff("finance")], [staff("finance")], []).same_policies


def test_nothing_is_audited_and_only_engines_and_cases_are_accepted() -> None:
    recorded: list[object] = []

    class Sink:
        def record(self, request: object, decision: object) -> None:
            recorded.append(decision)

    before = AuthorizationEngine([staff("finance")], audit_sink=Sink())
    after = AuthorizationEngine([staff("sales")], audit_sink=Sink())
    assert len(compare_policy_sets(before, after, CASES).changes) == 3
    assert recorded == []

    with pytest.raises(TypeError, match="two AuthorizationEngine"):
        compare_policy_sets(before, [staff("sales")], CASES)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="PolicyCase"):
        compare_policy_sets(before, after, [CASES[0].request])  # type: ignore[list-item]


def test_the_comparison_as_json_holds_both_traces_and_no_attributes() -> None:
    data = compare([staff("finance")], [staff("finance", "sales")]).to_dict()

    assert data["policies"] == {
        "added": [],
        "removed": [],
        "changed": ["staff"],
        "uncompared": [],
        "reordered": False,
    }
    assert (data["cases"], data["newly_allowed"], data["newly_denied"]) == (4, 1, 0)
    (change,) = data["changes"]
    assert change["kind"] == "newly_allowed" and change["case"] == "sales reads"
    assert change["before"]["decision"]["effect"] == "deny"
    assert change["after"]["decision"]["policy"] == "staff"
    assert "sales" not in json.dumps(data).replace("sales reads", "")


# --- the command ---------------------------------------------------------------------------


def case(name: str, department: str, expect: str, action: str = READ) -> dict[str, Any]:
    return {
        "name": name,
        "subject": {"identifier": name, "attributes": {"department": department}},
        "action": action,
        "expect": expect,
    }


@pytest.fixture
def files(tmp_path: Path) -> tuple[Path, Path, Path]:
    old = set_file(tmp_path, staff("finance"), BLOCKED, name="old.json")
    new = set_file(tmp_path, staff("finance", "sales"), BLOCKED, name="new.json")
    cases = write(
        tmp_path / "cases.json",
        {"cases": [case("finance", "finance", "allow"), case("sales", "sales", "deny")]},
    )
    return old, new, cases


def test_diff_prints_the_policies_and_cases_that_differ(files: tuple[Path, Path, Path]) -> None:
    old, new, cases = files

    result = run("diff", "--old", old, "--new", new, "--cases", cases)

    assert result.status == 0 and result.err == ""
    lines = result.out.splitlines()
    assert lines[0] == "Changed: staff."
    assert lines[1] == "2 case(s): 1 newly allowed, 0 newly denied, 0 decided by another policy."
    assert lines[2].startswith("Case 2 (sales): was denied (staff: ")
    assert len(lines) == 3


def test_diff_fails_only_for_what_fail_on_names(files: tuple[Path, Path, Path]) -> None:
    old, new, cases = files

    assert run("diff", "--old", old, "--new", new, "--cases", cases).status == 0
    for mode in ("widened", "changed"):
        assert (
            run("diff", "--old", old, "--new", new, "--cases", cases, "--fail-on", mode).status == 1
        )
    # Turned round, the change takes access away: not a widening.
    narrowed = ("diff", "--old", new, "--new", old, "--cases", cases)
    assert run(*narrowed, "--fail-on", "widened").status == 0
    assert run(*narrowed, "--fail-on", "changed").status == 1
    assert (
        run("diff", "--old", old, "--new", old, "--cases", cases, "--fail-on", "changed").status
        == 0
    )


def test_diff_as_json(files: tuple[Path, Path, Path]) -> None:
    old, new, cases = files

    result = run(
        "diff", "--old", old, "--new", new, "--cases", cases, "--json", "--fail-on", "widened"
    )

    data = json.loads(result.out)
    assert result.status == 1 and data["ok"] is False
    assert data["newly_allowed"] == 1 and data["policies"]["changed"] == ["staff"]
    assert data["changes"][0]["case"] == "sales"


def test_diff_without_cases_compares_every_request(files: tuple[Path, Path, Path]) -> None:
    old, new, _ = files

    result = run("diff", "--old", old, "--new", new)

    assert result.status == 0
    lines = result.out.splitlines()
    assert lines[:4] == [
        "Changed: staff.",
        "0 case(s): 0 newly allowed, 0 newly denied, 0 decided by another policy.",
        "Action 'report.read': wider.",
        "  newly allowed:",
    ]
    request = json.loads(lines[4])
    assert request["subject"]["attributes"] == {"department": "sales"}
    assert request["context"] == {} and request["action"] == READ
    assert lines[5] == (
        "For every request, the new policies allow requests the old ones deny, and deny none "
        "the old ones allow (1 of 2 action(s) are decided alike for certain, counting every "
        "action no policy names as one)."
    )
    # What --fail-on names is found without a single case.
    assert run("diff", "--old", old, "--new", new, "--fail-on", "widened").status == 1
    assert run("diff", "--old", old, "--new", new, "--fail-on", "changed").status == 1
    assert run("diff", "--old", new, "--new", old, "--fail-on", "widened").status == 0
    assert run("diff", "--old", new, "--new", old, "--fail-on", "changed").status == 1
    same = run("diff", "--old", old, "--new", old, "--fail-on", "changed")
    assert same.status == 0
    assert same.out.splitlines()[-1].startswith(
        "For every request, the new policies decide as the old ones do (2 of 2 action(s)"
    )


def test_diff_with_cases_compares_every_request_only_when_asked(
    files: tuple[Path, Path, Path], tmp_path: Path
) -> None:
    old, new, _ = files
    # The one case is decided alike; the change shows only for every request.
    cases = write(tmp_path / "few.json", {"cases": [case("finance", "finance", "allow")]})
    arguments = ("diff", "--old", old, "--new", new, "--cases", cases, "--fail-on", "widened")

    by_cases = run(*arguments)
    exact = run(*arguments, "--exact")
    as_json = json.loads(run(*arguments, "--exact", "--json").out)

    assert by_cases.status == 0 and "For every request" not in by_cases.out
    assert exact.status == 1 and "Action 'report.read': wider." in exact.out
    assert as_json["ok"] is False and as_json["newly_allowed"] == 0
    every = as_json["every_request"]
    assert (every["relation"], every["exact"]) == ("wider", True)
    first, other = every["actions"]
    assert (first["action"], first["relation"], other["action"], other["relation"]) == (
        READ,
        "wider",
        None,
        "equivalent",
    )
    assert first["newly_allowed"]["subject"]["attributes"] == {"department": "sales"}
    assert "every_request" not in json.loads(run(*arguments, "--json").out)


def test_diff_says_what_its_answer_assumes(tmp_path: Path) -> None:
    same_tenant = AttributePolicy(
        SubjectAttribute("tenant").equals(ResourceAttribute("tenant")),
        actions={READ, EXPORT},
        name="same tenant",
    )
    policies = set_file(tmp_path, same_tenant, name="tenants.json")

    result = run("diff", "--old", policies, "--new", policies, "--fail-on", "changed")
    plain = run("diff", "--old", set_file(tmp_path), "--new", set_file(tmp_path))

    assert result.status == 0
    # Once, not once for each action.
    assert result.out.count("  assuming: Attributes that are compared with each other") == 1
    assert "assuming" not in plain.out


def test_diff_does_not_pass_what_it_could_not_compare(tmp_path: Path) -> None:
    groups = AttributePolicy(
        SubjectAttribute("groups").equals(["staff"]), actions={READ}, name="groups"
    )
    old = set_file(tmp_path, groups, name="old.json")
    new = set_file(tmp_path, groups, staff("finance", actions=(EXPORT,)), name="new.json")
    same = ("diff", "--old", old, "--new", old)

    unsure = run(*same, "--fail-on", "changed")
    assert unsure.status == 1
    assert "Action 'report.read': equivalent, as far as it was checked." in unsure.out
    assert "  not compared for every request: Policy 'groups'" in unsure.out
    assert unsure.out.splitlines()[-1].endswith("A difference that was not found may still exist.")
    assert run(*same, "--fail-on", "changed", "--allow-unknown").status == 0
    assert run(*same).status == 0
    # A difference that is found is real whatever else could not be compared.
    found = run("diff", "--old", old, "--new", new, "--fail-on", "widened", "--allow-unknown")
    assert found.status == 1 and "Action 'report.export': wider." in found.out

    small = run("diff", "--old", new, "--new", new, "--max-requests", "2", "--fail-on", "changed")
    assert small.status == 1 and "than max_requests allows, which is 2" in small.out


def test_diff_reports_unreadable_input_on_both_sides(
    files: tuple[Path, Path, Path], tmp_path: Path
) -> None:
    old, new, cases = files
    broken = write(tmp_path / "broken.json", '{"version": "nope"}')
    other = write(tmp_path / "other.json", "[]")

    result = run("diff", "--old", broken, "--new", other, "--cases", cases)
    assert result.status == 1 and result.out == ""
    assert "broken.json" in result.err and "other.json" in result.err

    missing = run("diff", "--old", old, "--new", new, "--cases", tmp_path / "none.json")
    assert missing.status == 2 and missing.out == ""
    assert run("diff", "--old", old).status == 2
    assert run("diff", "--old", old, "--new", new, "--fail-on", "anything").status == 2


def test_a_policy_name_cannot_put_control_characters_on_the_terminal(tmp_path: Path) -> None:
    hostile = staff("finance", name="staff\x1b[31m")
    old = set_file(tmp_path, staff("finance"), name="old.json")
    new = set_file(tmp_path, hostile, name="new.json")

    result = run("diff", "--old", old, "--new", new)

    assert "\x1b" not in result.out and "Added: staff?[31m." in result.out

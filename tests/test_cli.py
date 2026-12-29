"""The ``accessgate`` command: exit statuses, output and the Ed25519 signing commands."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from access_gate import (
    AllOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    ContextAttribute,
    Effect,
    MissEffect,
    SubjectAttribute,
    cli,
    dumps_policy,
    dumps_signed_policy_set,
    load_policy_schema,
    loads_signed_policy,
    loads_signed_policy_set,
    policy_fingerprint,
    policy_set_fingerprint,
)
from access_gate.analysis import LINT_CODES
from access_gate.cli import main

READ = "report.read"
STAFF = AttributePolicy(
    SubjectAttribute("department").equals("finance"), actions={READ}, name="staff_read"
)
BLOCKED = AttributePolicy(
    ContextAttribute("device.blocked").equals(True),
    match_effect=Effect.DENY,
    on_indeterminate=MissEffect.ABSTAIN,
    name="blocked_device",
)
FINANCE: dict[str, Any] = {"identifier": "user-1", "attributes": {"department": "finance"}}
SALES: dict[str, Any] = {"identifier": "user-2", "attributes": {"department": "sales"}}


@dataclass
class Result:
    status: int
    out: str
    err: str


def run(*argv: str | Path, stdin: str = "") -> Result:
    out, err = io.StringIO(), io.StringIO()
    status = main([str(item) for item in argv], stdin=io.StringIO(stdin), stdout=out, stderr=err)
    return Result(status, out.getvalue(), err.getvalue())


def write(path: Path, value: object) -> Path:
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    return path


def policy_file(tmp_path: Path, policy: AttributePolicy = STAFF, name: str = "") -> Path:
    return write(tmp_path / (name or f"{policy.name}.json"), dumps_policy(policy))


def set_file(tmp_path: Path, *policies: AttributePolicy, name: str = "set.json") -> Path:
    return write(tmp_path / name, [policy.to_dict() for policy in policies or (STAFF, BLOCKED)])


# --- lint ----------------------------------------------------------------------------------

TYPO = AttributePolicy(
    AttributeRef(AttributeSource.SUBJECT, "department").equals("finance"),
    actions={"report.export"},
    name="export",
)


def test_lint_of_a_sound_set_exits_with_zero_and_notes_do_not_fail_it(tmp_path: Path) -> None:
    clean = run("lint", policy_file(tmp_path))
    with_note = run("lint", set_file(tmp_path))

    assert (clean.status, clean.out, clean.err) == (
        0,
        "1 policy(ies) checked: 0 warning(s), 0 note(s)\n",
        "",
    )
    assert with_note.status == 0
    assert with_note.out.splitlines() == [
        f"{tmp_path / 'set.json'}: 'blocked_device': note: deny-rule-skips-unknown: This deny "
        "rule abstains when its condition cannot be evaluated, so a request with a missing "
        "or malformed attribute passes it. Use on_indeterminate deny unless that is intended.",
        "2 policy(ies) checked: 0 warning(s), 1 note(s)",
    ]
    assert run("lint", "--strict", set_file(tmp_path)).status == 1
    ignored = run("lint", "--ignore", "deny-rule-skips-unknown", "--strict", set_file(tmp_path))
    assert (ignored.status, ignored.out) == (0, "2 policy(ies) checked: 0 warning(s), 0 note(s)\n")


def test_lint_reports_a_warning_with_its_file_and_place_and_exits_with_one(
    tmp_path: Path,
) -> None:
    staff, typo = policy_file(tmp_path), policy_file(tmp_path, TYPO)

    result = run("lint", staff, typo)

    assert result.status == 1 and result.err == ""
    assert result.out.splitlines() == [
        f"{typo}: 'export' at condition.left: warning: unresolvable-path: subject.department "
        "can never resolve. A request carries subject.id, subject.authenticated, "
        "subject.roles, subject.attributes. Did you mean subject.attributes.department?",
        f"{typo}: 'export': warning: condition-never-matches: The condition can never match, "
        "so the policy denies every request for 'report.export'.",
        "2 policy(ies) checked: 2 warning(s), 0 note(s)",
    ]
    ignored = run(
        "lint", "--ignore", "unresolvable-path", "--ignore", "condition-never-matches", staff, typo
    )
    assert ignored.status == 0


def test_lint_compares_the_policies_of_every_file_given(tmp_path: Path) -> None:
    block = AttributePolicy(
        SubjectAttribute("department").equals("finance"),
        actions={READ},
        match_effect=Effect.DENY,
        name="no_finance",
    )

    result = run("lint", "--json", policy_file(tmp_path), policy_file(tmp_path, block))
    report = json.loads(result.out)

    assert result.status == 1 and report["ok"] is False and report["policies"] == 2
    assert [
        (item["code"], item["severity"], item["policy"], item["related"], item["file"])
        for item in report["findings"]
    ] == [
        (
            "grant-shadowed-by-deny",
            "warning",
            "staff_read",
            "no_finance",
            str(tmp_path / "staff_read.json"),
        ),
    ]
    assert json.loads(run("lint", "--json", policy_file(tmp_path)).out) == {
        "ok": True,
        "policies": 1,
        "findings": [],
    }


def test_lint_judges_nothing_when_a_file_cannot_be_used(tmp_path: Path) -> None:
    broken = write(tmp_path / "broken.json", {"name": "x"})

    result = run("lint", policy_file(tmp_path, TYPO), broken)

    assert result.status == 1 and result.out == ""
    assert result.err.startswith(f"{broken}: ")
    assert run("lint", tmp_path / "missing.json").status == 2


def test_lint_refuses_an_unknown_code_and_lists_the_codes_in_its_help() -> None:
    unknown = run("lint", "--ignore", "nonsense", "x.json")
    listing = run("lint", "--help")

    assert unknown.status == 2 and "is not a lint code" in unknown.err
    assert listing.status == 0
    for code in LINT_CODES:
        assert code in listing.out
    assert "deny-rule-skips-unknown (note)" in listing.out


# --- validate ------------------------------------------------------------------------------


def test_validate_prints_one_line_for_each_valid_file(tmp_path: Path) -> None:
    single = policy_file(tmp_path)
    several = set_file(tmp_path, BLOCKED, AttributePolicy(STAFF.condition, name="other"))

    result = run("validate", single, several)

    assert result.status == 0
    assert result.out.splitlines() == [
        f"{single}: 1 policy(ies) valid",
        f"{several}: 2 policy(ies) valid",
    ]
    assert result.err == ""


def test_validate_reports_every_invalid_policy_and_exits_with_one(tmp_path: Path) -> None:
    good = policy_file(tmp_path)
    wrong_version = write(tmp_path / "version.json", {**STAFF.to_dict(), "schema_version": "v0"})
    in_array = write(
        tmp_path / "array.json",
        [BLOCKED.to_dict(), {**STAFF.to_dict(), "surprise": 1}, "not a policy"],
    )
    scalar = write(tmp_path / "scalar.json", '"just text"')
    empty = write(tmp_path / "empty.json", [])

    result = run("validate", good, wrong_version, in_array, scalar, empty)

    assert result.status == 1
    assert result.out.splitlines() == [f"{good}: 1 policy(ies) valid"]
    assert result.err.splitlines() == [
        f"{wrong_version}: schema_version must be 'access_gate.policy.v1'.",
        f"{in_array}: policy at index 1: policy contains unknown fields: surprise",
        f"{in_array}: policy at index 2: a policy must be an object.",
        f"{scalar}: must hold a policy object or an array of them.",
        f"{empty}: holds no policies.",
    ]


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('{"name": "secret-value",,}', "is not valid JSON (line 1, column 25)."),
        ('{"name": "a", "name": "secret-value"}', "is not valid JSON: an object repeats a key."),
        (
            '{"name": NaN}',
            "is not valid JSON: it uses NaN or Infinity, which JSON does not define.",
        ),
        ("[" * 100_000, "is not valid JSON: it is nested too deeply."),
        (b"\xff\xfe{}", "is not UTF-8 text."),
        (" " * (cli.MAX_INPUT_FILE_BYTES + 1), "is larger than the limit of 1048576 bytes."),
    ],
)
def test_input_that_cannot_be_read_exits_with_two_and_is_never_echoed(
    tmp_path: Path, content: str | bytes, message: str
) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(content if isinstance(content, bytes) else content.encode())

    result = run("validate", path)

    assert result.status == 2
    assert result.err == f"{path}: {message}\n"
    assert "secret-value" not in result.err
    assert result.out == ""


def test_a_missing_file_or_a_directory_exits_with_two(tmp_path: Path) -> None:
    missing = run("validate", tmp_path / "missing.json")
    directory = run("validate", tmp_path)

    assert missing.status == 2
    assert missing.err == f"{tmp_path / 'missing.json'}: could not be read: " + (
        "No such file or directory.\n"
    )
    assert directory.status == 2
    assert f"{tmp_path}: could not be read: " in directory.err


def test_a_file_of_exactly_one_mebibyte_is_read_and_the_loader_applies_its_own_limit(
    tmp_path: Path,
) -> None:
    document = dumps_policy(STAFF)
    # Padded with spaces to 1 MiB, one policy is longer than the loader's limit
    # of 1,000,000 characters, so the library's own message is reported.
    path = write(tmp_path / "padded.json", document.ljust(cli.MAX_INPUT_FILE_BYTES))

    result = run("validate", path)

    assert result.status == 1
    assert result.err == f"{path}: The policy document exceeds the size limit.\n"


def test_unreadable_input_outranks_an_invalid_policy_in_the_exit_status(tmp_path: Path) -> None:
    invalid = write(tmp_path / "invalid.json", {"name": "x"})

    result = run("validate", invalid, tmp_path / "missing.json")

    assert result.status == 2
    assert len(result.err.splitlines()) == 2


def test_duplicate_policy_names_are_refused_across_files_and_inside_one(tmp_path: Path) -> None:
    first = policy_file(tmp_path)
    second = policy_file(tmp_path, name="again.json")
    array = set_file(tmp_path, BLOCKED, BLOCKED)

    result = run("validate", first, second, array)

    assert result.status == 1
    assert result.out.splitlines() == [f"{first}: 1 policy(ies) valid"]
    assert result.err.splitlines() == [
        f"{second}: the policy name 'staff_read' is already used in {first}; "
        "names must be unique.",
        f"{array}: the policy name 'blocked_device' is already used in {array}; "
        "names must be unique.",
    ]


def test_a_file_named_dash_is_read_from_standard_input_only_once(tmp_path: Path) -> None:
    document = dumps_policy(STAFF)

    once = run("validate", "-", stdin=document)
    twice = run("validate", "-", "-", stdin=document)

    assert (once.status, once.out) == (0, "<stdin>: 1 policy(ies) valid\n")
    assert twice.status == 2
    assert twice.err == "accessgate: standard input (-) can be read only once.\n"


def test_standard_input_that_is_too_large_or_not_text_exits_with_two() -> None:
    large = run("validate", "-", stdin=" " * (cli.MAX_INPUT_FILE_BYTES + 1))
    undecodable = run("validate", "-", stdin='{"name": "\udcff"}')

    assert (large.status, large.err) == (
        2,
        "<stdin>: is larger than the limit of 1048576 bytes.\n",
    )
    assert (undecodable.status, undecodable.err) == (2, "<stdin>: is not UTF-8 text.\n")


def test_control_characters_never_reach_the_terminal(tmp_path: Path) -> None:
    hostile = AttributePolicy(STAFF.condition, name="evil\x1b[31m\nsha256:forged  other")
    path = policy_file(tmp_path, hostile, name="hostile.json")

    text = run("fingerprint", path)
    as_json = run("fingerprint", "--json", path)
    error = run("validate", "missing\x1b[2J\nforged: 1 policy(ies) valid")

    assert text.status == 0
    assert "\x1b" not in text.out
    assert len(text.out.splitlines()) == 2
    assert "\x1b" not in as_json.out
    assert json.loads(as_json.out)["policies"][0]["name"] == hostile.name
    assert error.status == 2
    assert "\x1b" not in error.err
    assert len(error.err.splitlines()) == 1


# --- fingerprint ---------------------------------------------------------------------------


def test_fingerprint_prints_the_set_fingerprint_and_each_policy_in_the_order_given(
    tmp_path: Path,
) -> None:
    staff, blocked = policy_file(tmp_path), policy_file(tmp_path, BLOCKED)

    forward = run("fingerprint", staff, blocked)
    backward = run("fingerprint", blocked, staff)

    assert forward.status == 0
    assert forward.out.splitlines() == [
        f"{policy_set_fingerprint([STAFF, BLOCKED])}  policy set of 2, in this order",
        f"{policy_fingerprint(STAFF)}  staff_read",
        f"{policy_fingerprint(BLOCKED)}  blocked_device",
    ]
    assert backward.out.splitlines()[0].startswith(policy_set_fingerprint([BLOCKED, STAFF]))


def test_fingerprint_json_prints_an_object(tmp_path: Path) -> None:
    result = run("fingerprint", "--json", set_file(tmp_path))

    assert result.status == 0
    assert json.loads(result.out) == {
        "policy_set_fingerprint": policy_set_fingerprint([STAFF, BLOCKED]),
        "policies": [
            {"name": "staff_read", "fingerprint": policy_fingerprint(STAFF)},
            {"name": "blocked_device", "fingerprint": policy_fingerprint(BLOCKED)},
        ],
    }


def test_fingerprint_of_an_invalid_policy_exits_with_one_and_prints_no_fingerprint(
    tmp_path: Path,
) -> None:
    result = run("fingerprint", write(tmp_path / "bad.json", {"name": "x"}))

    assert result.status == 1
    assert result.out == ""
    assert "schema_version" in result.err


# --- test ----------------------------------------------------------------------------------


def cases_file(tmp_path: Path, *cases: dict[str, Any], bare: bool = False) -> Path:
    return write(tmp_path / "cases.json", list(cases) if bare else {"cases": list(cases)})


def test_passing_cases_exit_with_zero(tmp_path: Path) -> None:
    cases = cases_file(
        tmp_path,
        {
            "name": "finance reads",
            "subject": {**FINANCE, "authenticated": True, "roles": ["staff"]},
            "action": READ,
            "resource": {"kind": "report", "identifier": "r1", "attributes": {"tenant": "t1"}},
            "context": {"device": {"blocked": False}},
            "action_attributes": {"bulk": False},
            "expect": "allow",
            "policy": "staff_read",
        },
        {"subject": SALES, "action": READ, "resource": None, "expect": "deny"},
        {
            "subject": FINANCE,
            "action": READ,
            "resource": {"kind": "report"},
            "context": {"device": {"blocked": True}},
            "expect": "deny",
            "policy": "blocked_device",
        },
    )

    result = run("test", "--policies", set_file(tmp_path), "--cases", cases, "--require-exercised")

    assert (result.status, result.out, result.err) == (0, "3 case(s), 0 failure(s).\n", "")


def test_a_failing_case_exits_with_one_and_prints_its_trace(tmp_path: Path) -> None:
    cases = cases_file(
        tmp_path,
        {"name": "sales must not read", "subject": SALES, "action": READ, "expect": "allow"},
        {"subject": FINANCE, "action": READ, "expect": "allow", "policy": "blocked_device"},
        bare=True,
    )

    result = run("test", "--policies", policy_file(tmp_path), "--cases", cases)

    assert result.status == 1
    lines = result.out.splitlines()
    assert lines[0] == "2 case(s), 2 failure(s)."
    assert lines[1] == (
        "Case 1 (sales must not read): expected allow, but the request was denied: "
        "The attribute condition did not match."
    )
    assert "    deny           staff_read: The attribute condition did not match." in lines
    assert any(line.startswith("Case 2 (allow report.read for user-1): expected") for line in lines)


def test_require_exercised_fails_when_no_case_reaches_a_policy(tmp_path: Path) -> None:
    cases = cases_file(tmp_path, {"subject": FINANCE, "action": READ, "expect": "allow"})
    policies = set_file(tmp_path)

    lenient = run("test", "--policies", policies, "--cases", cases)
    strict = run("test", "--policies", policies, "--cases", cases, "--require-exercised")

    assert lenient.status == 0
    assert strict.status == 1
    assert strict.out.splitlines() == [
        "1 case(s), 0 failure(s).",
        "No case made these policies allow or deny: blocked_device.",
    ]


def test_the_test_report_is_available_as_json(tmp_path: Path) -> None:
    cases = cases_file(
        tmp_path,
        {"subject": FINANCE, "action": READ, "expect": "allow"},
        {"name": "wrong", "subject": SALES, "action": READ, "expect": "allow"},
    )

    result = run("test", "--policies", set_file(tmp_path), "--cases", cases, "--json")

    report = json.loads(result.out)
    assert result.status == 1
    assert report["ok"] is False
    assert report["cases"] == 2
    assert report["unexercised"] == ["blocked_device"]
    assert report["outcomes"] == {"staff_read": ["allow", "deny"], "blocked_device": ["abstain"]}
    assert [(failure["index"], failure["case"]) for failure in report["failures"]] == [(2, "wrong")]
    assert report["failures"][0]["trace"]["decision"]["policy"] == "staff_read"


def test_the_json_report_is_ok_only_when_the_exit_status_is_zero(tmp_path: Path) -> None:
    cases = cases_file(tmp_path, {"subject": FINANCE, "action": READ, "expect": "allow"})
    arguments = ("test", "--policies", set_file(tmp_path), "--cases", cases, "--json")

    lenient = run(*arguments)
    strict = run(*arguments, "--require-exercised")

    assert (lenient.status, json.loads(lenient.out)["ok"]) == (0, True)
    assert (strict.status, json.loads(strict.out)["ok"]) == (1, False)


GOOD_CASE: dict[str, Any] = {"subject": FINANCE, "action": READ, "expect": "allow"}


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (
            {"cases": [{**GOOD_CASE, "expects": "deny"}]},
            "cases[0] has unknown fields: expects.",
        ),
        (
            {"cases": [GOOD_CASE, {"subject": FINANCE, "action": READ}]},
            'cases[1].expect is required and must be "allow" or "deny".',
        ),
        (
            {"cases": [{**GOOD_CASE, "expect": True}]},
            'cases[0].expect is required and must be "allow" or "deny".',
        ),
        ({"cases": ["allow"]}, "cases[0] must be an object."),
        ({"cases": [{**GOOD_CASE, "name": 7}]}, "cases[0].name must be a string."),
        ({"cases": [{**GOOD_CASE, "policy": ""}]}, "cases[0].policy must be a non-empty string."),
        ({"cases": [{"action": READ, "expect": "deny"}]}, "cases[0].subject is required."),
        ({"cases": [{**GOOD_CASE, "subject": "user-1"}]}, "cases[0].subject must be an object."),
        (
            {"cases": [{**GOOD_CASE, "subject": {**FINANCE, "role": "admin"}}]},
            "cases[0].subject has unknown fields: role.",
        ),
        (
            {"cases": [{**GOOD_CASE, "subject": {"roles": ["admin"]}}]},
            "cases[0].subject.identifier is required and must be a string.",
        ),
        (
            {"cases": [{**GOOD_CASE, "subject": {**FINANCE, "authenticated": "yes"}}]},
            "cases[0].subject.authenticated must be true or false.",
        ),
        (
            {"cases": [{**GOOD_CASE, "subject": {**FINANCE, "roles": "admin"}}]},
            "cases[0].subject.roles must be an array of non-empty strings.",
        ),
        (
            {"cases": [{**GOOD_CASE, "subject": {**FINANCE, "roles": ["admin", ""]}}]},
            "cases[0].subject.roles must be an array of non-empty strings.",
        ),
        (
            {"cases": [{**GOOD_CASE, "subject": {**FINANCE, "attributes": []}}]},
            "cases[0].subject.attributes must be an object.",
        ),
        (
            {"cases": [{**GOOD_CASE, "subject": {"identifier": ""}}]},
            "cases[0]: an authenticated subject must have a non-empty identifier.",
        ),
        (
            {"cases": [{"subject": FINANCE, "expect": "allow"}]},
            "cases[0].action is required and must be a non-empty string.",
        ),
        (
            {"cases": [{**GOOD_CASE, "action": ""}]},
            "cases[0].action is required and must be a non-empty string.",
        ),
        ({"cases": [{**GOOD_CASE, "resource": "r1"}]}, "cases[0].resource must be an object."),
        (
            {"cases": [{**GOOD_CASE, "resource": {"kind": "report", "id": "r1"}}]},
            "cases[0].resource has unknown fields: id.",
        ),
        (
            {"cases": [{**GOOD_CASE, "resource": {"identifier": "r1"}}]},
            "cases[0].resource.kind is required and must be a non-empty string.",
        ),
        (
            {"cases": [{**GOOD_CASE, "resource": {"kind": "report", "identifier": 7}}]},
            "cases[0].resource.identifier must be a string or null.",
        ),
        (
            {"cases": [{**GOOD_CASE, "resource": {"kind": "report", "attributes": 1}}]},
            "cases[0].resource.attributes must be an object.",
        ),
        ({"cases": [{**GOOD_CASE, "context": None}]}, "cases[0].context must be an object."),
        (
            {"cases": [{**GOOD_CASE, "action_attributes": "x"}]},
            "cases[0].action_attributes must be an object.",
        ),
        ({"cases": [], "case": [GOOD_CASE]}, "the cases file has unknown fields: case."),
        ({"cases": []}, "holds no cases."),
        ({}, 'must hold {"cases": [...]} or an array of cases.'),
        ("cases", 'must hold {"cases": [...]} or an array of cases.'),
    ],
)
def test_a_cases_file_in_the_wrong_shape_exits_with_two(
    tmp_path: Path, document: object, message: str
) -> None:
    cases = write(tmp_path / "cases.json", json.dumps(document))

    result = run("test", "--policies", policy_file(tmp_path), "--cases", cases)

    assert result.status == 2
    assert result.err == f"{cases}: {message}\n"
    assert result.out == ""


def test_test_stops_before_running_cases_when_a_policy_is_invalid(tmp_path: Path) -> None:
    cases = cases_file(tmp_path, GOOD_CASE)

    result = run("test", "--policies", write(tmp_path / "bad.json", {}), "--cases", cases)

    assert result.status == 1
    assert result.out == ""


# --- explain -------------------------------------------------------------------------------


def test_explain_prints_every_policy_step_and_exits_with_zero_for_allow_and_deny(
    tmp_path: Path,
) -> None:
    policies = set_file(tmp_path)
    allowed = write(tmp_path / "allowed.json", {"subject": FINANCE, "action": READ})
    denied = write(
        tmp_path / "denied.json",
        {
            "subject": {"identifier": "", "authenticated": False},
            "action": READ,
            "resource": {"kind": "report", "identifier": None},
            "context": {},
            "action_attributes": {},
        },
    )

    allow = run("explain", "--policies", policies, "--request", allowed)
    deny = run("explain", "--policies", policies, "--request", denied)

    assert allow.status == 0
    assert allow.out.splitlines() == [
        "ALLOW report.read: The attribute condition matched. [staff_read]",
        "  allow          staff_read: The attribute condition matched.",
        "  abstain        blocked_device",
    ]
    assert deny.status == 0
    assert deny.out.startswith("DENY report.read: ")


def test_explain_json_prints_the_trace(tmp_path: Path) -> None:
    request = write(tmp_path / "request.json", {"subject": SALES, "action": "report.delete"})

    result = run("explain", "--json", "--policies", set_file(tmp_path), "--request", request)

    trace = json.loads(result.out)
    assert result.status == 0
    assert trace["decision"]["effect"] == "deny"
    assert trace["decision"]["policy"] == "access_gate.default_deny"
    assert [(step["policy"], step["outcome"]) for step in trace["steps"]] == [
        ("staff_read", "not_applicable"),
        ("blocked_device", "abstain"),
    ]


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "the request must be an object."),
        ({"subject": FINANCE, "action": READ, "expect": "allow"}, "request has unknown fields: "
         "expect."),
        ({"subject": FINANCE}, "request.action is required and must be a non-empty string."),
    ],
)
def test_a_request_file_in_the_wrong_shape_exits_with_two(
    tmp_path: Path, document: object, message: str
) -> None:
    request = write(tmp_path / "request.json", json.dumps(document))

    result = run("explain", "--policies", policy_file(tmp_path), "--request", request)

    assert result.status == 2
    assert result.err == f"{request}: {message}\n"


# --- sign and verify ------------------------------------------------------------------------


@dataclass
class Keys:
    private: Path
    public: Path
    private_pem: bytes
    other_public: Path
    rsa_private: Path
    rsa_public: Path
    encrypted_private: Path
    signer: Any


@pytest.fixture
def keys(tmp_path: Path) -> Keys:
    """Throwaway keys in ``tmp_path``. Tests that use them skip without cryptography."""

    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")

    def private_pem(key: Any, password: bytes | None = None) -> bytes:
        encryption = (
            serialization.NoEncryption()
            if password is None
            else serialization.BestAvailableEncryption(password)
        )
        pem: bytes = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
        )
        return pem

    def public_pem(key: Any) -> bytes:
        pem: bytes = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem

    def save(name: str, data: bytes) -> Path:
        path = tmp_path / name
        path.write_bytes(data)
        return path

    key = ed25519.Ed25519PrivateKey.generate()
    other = ed25519.Ed25519PrivateKey.generate()
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return Keys(
        private=save("key.pem", private_pem(key)),
        public=save("pub.pem", public_pem(key)),
        private_pem=private_pem(key),
        other_public=save("other-pub.pem", public_pem(other)),
        rsa_private=save("rsa.pem", private_pem(rsa_key)),
        rsa_public=save("rsa-pub.pem", public_pem(rsa_key)),
        encrypted_private=save("encrypted.pem", private_pem(key, b"passphrase")),
        signer=cli._Ed25519Signer(key, "release-key"),
    )


def sign(keys: Keys, output: Path, *arguments: str | Path) -> Result:
    return run(
        "sign", "--private-key", keys.private, "--key-id", "release-key", "--output", output,
        *arguments,
    )


def verify(
    keys: Keys, *arguments: str | Path, key_id: str = "release-key", stdin: str = ""
) -> Result:
    return run("verify", "--public-key", keys.public, "--key-id", key_id, *arguments, stdin=stdin)


def signed_policy(tmp_path: Path, keys: Keys) -> Path:
    output = tmp_path / "signed.json"
    assert sign(keys, output, policy_file(tmp_path)).status == 0
    return output


def signed_set(tmp_path: Path, keys: Keys, *options: str, sequence: int = 7) -> Path:
    output = tmp_path / f"release-{sequence}.json"
    result = sign(keys, output, "--set", "--sequence", str(sequence), *options, set_file(tmp_path))
    assert result.status == 0, result.err
    return output


def test_one_policy_is_signed_and_verified_with_ed25519(tmp_path: Path, keys: Keys) -> None:
    output = tmp_path / "signed.json"

    signed = sign(keys, output, policy_file(tmp_path))
    verified = verify(keys, output)

    expected = [
        "  key id       release-key",
        "  algorithm    ed25519",
        f"  fingerprint  {policy_fingerprint(STAFF)}",
        "  policy       staff_read",
    ]
    assert (signed.status, signed.err) == (0, "")
    assert signed.out.splitlines() == [f"{output}: signed policy written", *expected]
    assert (verified.status, verified.err) == (0, "")
    assert verified.out.splitlines() == [f"{output}: signed policy verified", *expected]
    envelope = json.loads(output.read_text(encoding="utf-8"))
    assert (envelope["algorithm"], envelope["key_id"]) == ("ed25519", "release-key")


def test_the_signed_file_loads_with_the_library_and_an_ed25519_verifier(
    tmp_path: Path, keys: Keys
) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    document = signed_policy(tmp_path, keys).read_text(encoding="utf-8")
    verifier = cli._Ed25519Verifier(
        load_pem_public_key(keys.public.read_bytes()),  # type: ignore[arg-type]
        "release-key",
    )

    restored = loads_signed_policy(document, verifier, algorithms={"ed25519"})

    assert policy_fingerprint(restored) == policy_fingerprint(STAFF)
    payload, signature = b"payload", keys.signer.sign(b"payload")
    assert verifier.verify(payload, signature, key_id="release-key", algorithm="ed25519") is True
    assert verifier.verify(payload, signature, key_id="other-key", algorithm="ed25519") is False
    assert verifier.verify(payload, signature, key_id="release-key", algorithm="rsa") is False
    assert verifier.verify(b"other", signature, key_id="release-key", algorithm="ed25519") is False


def test_a_policy_set_is_signed_as_a_release_and_verified(tmp_path: Path, keys: Keys) -> None:
    output = signed_set(tmp_path, keys, "--expires-in", "3600", "--audience", "production")

    result = verify(keys, "--minimum-sequence", "7", "--audience", "production", output)

    release = loads_signed_policy_set(
        output.read_text(encoding="utf-8"),
        cli._Ed25519Verifier(keys.signer._private_key.public_key(), "release-key"),
        minimum_sequence=0,
        audience="production",
    )
    assert release.expires_at == release.issued_at + 3600
    assert (result.status, result.err) == (0, "")
    lines = result.out.splitlines()
    assert lines[0] == f"{output}: signed policy set verified"
    assert lines[1:4] == [
        "  key id       release-key",
        "  algorithm    ed25519",
        f"  fingerprint  {policy_set_fingerprint([STAFF, BLOCKED])}",
    ]
    assert lines[4] == "  sequence     7"
    assert lines[5].startswith("  issued       20") and lines[5].endswith(f"({release.issued_at})")
    assert lines[6].startswith("  expires      20") and lines[6].endswith(f"({release.expires_at})")
    assert lines[7:] == [
        "  audience     production",
        "  policy       staff_read",
        "  policy       blocked_device",
    ]


def test_a_release_without_expiry_or_audience_says_so(tmp_path: Path, keys: Keys) -> None:
    output = tmp_path / "release.json"

    signed = sign(keys, output, "--set", "--sequence", "0", set_file(tmp_path))
    verified = verify(keys, "--minimum-sequence", "0", output)

    assert signed.out.splitlines()[0] == f"{output}: signed policy set written"
    for result in (signed, verified):
        assert result.status == 0
        assert "  expires      never" in result.out.splitlines()
        assert "  audience     none" in result.out.splitlines()


def test_an_expiry_too_far_ahead_to_print_as_a_date_is_printed_as_a_number(
    tmp_path: Path, keys: Keys
) -> None:
    far = 2**53 - 1
    release = write(
        tmp_path / "far.json",
        dumps_signed_policy_set([STAFF], keys.signer, sequence=1, expires_at=far),
    )

    result = verify(keys, "--minimum-sequence", "1", release)

    assert result.status == 0
    assert f"  expires      {far}" in result.out.splitlines()


def test_sign_never_prints_or_stores_the_private_key(tmp_path: Path, keys: Keys) -> None:
    output = tmp_path / "signed.json"

    results = [
        sign(keys, output, policy_file(tmp_path)),
        sign(keys, output, policy_file(tmp_path)),
        verify(keys, output),
        run("sign", "--private-key", keys.rsa_private, "--key-id", "k", "--output", output,
            "--force", policy_file(tmp_path)),
        run("verify", "--public-key", keys.private, "--key-id", "release-key", output),
    ]

    secrets = [
        line for line in keys.private_pem.decode().splitlines() if not line.startswith("-----")
    ] + [line for line in keys.rsa_private.read_text().splitlines() if "-----" not in line]
    assert secrets
    printed = "".join(result.out + result.err for result in results) + output.read_text()
    assert all(secret not in printed for secret in secrets)
    assert "PRIVATE KEY" not in printed


def test_sign_refuses_to_overwrite_the_output_unless_forced(tmp_path: Path, keys: Keys) -> None:
    output = write(tmp_path / "signed.json", "keep me")
    policy = policy_file(tmp_path)

    refused = sign(keys, output, policy)
    kept = output.read_text(encoding="utf-8")
    forced = sign(keys, output, "--force", policy)

    assert (refused.status, refused.out) == (2, "")
    assert refused.err == f"{output}: already exists. Pass --force to overwrite it.\n"
    assert kept == "keep me"
    assert forced.status == 0
    assert verify(keys, output).status == 0


def test_sign_does_not_replace_a_file_that_appears_while_it_runs(
    tmp_path: Path, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = write(tmp_path / "signed.json", "keep me")
    monkeypatch.setattr(os.path, "lexists", lambda path: False)

    result = sign(keys, output, policy_file(tmp_path))

    assert result.status == 2
    assert result.err == f"{output}: already exists. Pass --force to overwrite it.\n"
    assert output.read_text(encoding="utf-8") == "keep me"


def test_sign_reports_an_output_that_cannot_be_written(tmp_path: Path, keys: Keys) -> None:
    output = tmp_path / "no-such-directory" / "signed.json"

    result = sign(keys, output, policy_file(tmp_path))

    assert result.status == 2
    assert result.err == f"{output}: could not be written: No such file or directory.\n"


def test_sign_usage_errors_exit_with_two(tmp_path: Path, keys: Keys) -> None:
    output = tmp_path / "out.json"
    one, two = policy_file(tmp_path), set_file(tmp_path)

    several = sign(keys, output, two)
    no_sequence = sign(keys, output, "--set", two)
    stray = [
        sign(keys, output, option, value, one)
        for option, value in (("--sequence", "1"), ("--expires-in", "60"), ("--audience", "prod"))
    ]
    bad_audience = sign(keys, output, "--set", "--sequence", "1", "--audience", "not valid", two)
    bad_key_id = run(
        "sign", "--private-key", keys.private, "--key-id", "bad id", "--output", output, one
    )
    long_key_id = run(
        "sign", "--private-key", keys.private, "--key-id", "k" * 513, "--output", output, one
    )
    bad_numbers = [
        sign(keys, output, "--set", "--sequence", "-1", two),
        sign(keys, output, "--set", "--sequence", "one", two),
        sign(keys, output, "--set", "--sequence", "1", "--expires-in", "0", two),
        sign(keys, output, "--set", "--sequence", str(2**53), two),
    ]

    assert several.err == (
        "accessgate sign: 2 policies were given. Pass --set --sequence N to sign them as one "
        "policy set.\n"
    )
    assert no_sequence.err == "accessgate sign: --set needs --sequence N.\n"
    assert [result.err for result in stray] == [
        "accessgate sign: --sequence is only for --set.\n",
        "accessgate sign: --expires-in is only for --set.\n",
        "accessgate sign: --audience is only for --set.\n",
    ]
    assert bad_audience.err == (
        "accessgate sign: audience must be a bounded identifier containing only safe "
        "characters.\n"
    )
    assert "argument --key-id: a key id starts with a letter or digit" in bad_key_id.err
    assert "argument --key-id" in long_key_id.err
    assert "argument --sequence: must be a whole number, 0 or more" in bad_numbers[0].err
    assert "argument --expires-in: must be a whole number, 1 or more" in bad_numbers[2].err
    everything = [several, no_sequence, *stray, bad_audience, bad_key_id, long_key_id, *bad_numbers]
    assert [result.status for result in everything] == [2] * len(everything)
    assert not output.exists()


def test_sign_exits_with_one_for_an_invalid_policy(tmp_path: Path, keys: Keys) -> None:
    output = tmp_path / "out.json"

    result = sign(keys, output, write(tmp_path / "bad.json", {"name": "x"}))

    assert result.status == 1
    assert not output.exists()


def test_sign_accepts_only_an_unencrypted_ed25519_private_key(tmp_path: Path, keys: Keys) -> None:
    policy = policy_file(tmp_path)
    output = tmp_path / "out.json"
    garbage = write(tmp_path / "garbage.pem", "-----BEGIN PRIVATE KEY-----\nnot a key\n")
    refusals = {
        keys.rsa_private: "is not an Ed25519 private key.",
        keys.encrypted_private: (
            "the private key is encrypted. This command reads only an unencrypted key."
        ),
        keys.public: "is not an unencrypted PEM private key.",
        garbage: "is not an unencrypted PEM private key.",
        tmp_path / "missing.pem": "could not be read: No such file or directory.",
    }

    for key, message in refusals.items():
        result = run("sign", "--private-key", key, "--key-id", "k", "--output", output, policy)
        assert (result.status, result.err) == (2, f"{key}: {message}\n")
    assert not output.exists()


def test_a_key_is_never_read_from_standard_input(tmp_path: Path, keys: Keys) -> None:
    result = run(
        "sign", "--private-key", "-", "--key-id", "k", "--output", tmp_path / "out.json",
        policy_file(tmp_path), stdin=keys.private_pem.decode(),
    )

    public = run("verify", "--public-key", "-", "--key-id", "k", signed_policy(tmp_path, keys))

    message = "accessgate: a key is read from a file, never from standard input (-).\n"
    assert (result.status, result.err) == (2, message)
    assert (public.status, public.err) == (2, message)


def test_a_tampered_envelope_fails_verification(tmp_path: Path, keys: Keys) -> None:
    signed = signed_policy(tmp_path, keys)
    envelope = json.loads(signed.read_text(encoding="utf-8"))
    envelope["policy"]["match_effect"] = "deny"
    tampered_policy = write(tmp_path / "tampered.json", envelope)
    release = json.loads(signed_set(tmp_path, keys).read_text(encoding="utf-8"))
    release["sequence"] = 99
    tampered_set = write(tmp_path / "tampered-set.json", release)

    single = verify(keys, tampered_policy)
    as_set = verify(keys, "--minimum-sequence", "0", tampered_set)

    assert (single.status, single.out) == (1, "")
    assert single.err == f"{tampered_policy}: The policy signature is invalid.\n"
    assert (as_set.status, as_set.out) == (1, "")
    assert as_set.err == f"{tampered_set}: The policy signature is invalid.\n"


def test_a_wrong_key_id_or_a_wrong_public_key_fails_verification(
    tmp_path: Path, keys: Keys
) -> None:
    signed = signed_policy(tmp_path, keys)

    wrong_id = verify(keys, signed, key_id="another-key")
    wrong_key = run("verify", "--public-key", keys.other_public, "--key-id", "release-key", signed)

    assert (wrong_id.status, wrong_id.out) == (1, "")
    assert wrong_id.err == f"{signed}: The signed policy key is not accepted.\n"
    assert (wrong_key.status, wrong_key.out) == (1, "")
    assert wrong_key.err == f"{signed}: The policy signature is invalid.\n"


def test_an_envelope_naming_another_algorithm_fails_verification(
    tmp_path: Path, keys: Keys
) -> None:
    envelope = json.loads(signed_policy(tmp_path, keys).read_text(encoding="utf-8"))
    envelope["algorithm"] = "none"
    other = write(tmp_path / "other.json", envelope)

    result = verify(keys, other)

    assert (result.status, result.out) == (1, "")
    assert result.err == f"{other}: The signed policy algorithm is not accepted.\n"


def test_a_rolled_back_release_fails_verification(tmp_path: Path, keys: Keys) -> None:
    old = signed_set(tmp_path, keys, sequence=3)

    current = verify(keys, "--minimum-sequence", "3", old)
    rolled_back = verify(keys, "--minimum-sequence", "4", old)

    assert current.status == 0
    assert (rolled_back.status, rolled_back.out) == (1, "")
    assert rolled_back.err == (
        f"{old}: The signed policy set is older than the minimum accepted sequence.\n"
    )


def test_a_release_needs_a_minimum_sequence(tmp_path: Path, keys: Keys) -> None:
    result = verify(keys, signed_set(tmp_path, keys))

    assert (result.status, result.out) == (2, "")
    assert result.err.startswith("accessgate verify: a signed policy set needs --minimum-sequence")


def test_a_single_signed_policy_does_not_pass_where_a_release_is_asked_for(
    tmp_path: Path, keys: Keys
) -> None:
    signed = signed_policy(tmp_path, keys)

    with_sequence = verify(keys, "--minimum-sequence", "5", signed)
    with_audience = verify(keys, "--audience", "production", signed)

    for result in (with_sequence, with_audience):
        assert (result.status, result.out) == (1, "")
        assert result.err.startswith(f"{signed}: is a single signed policy")


def test_a_release_for_another_audience_or_past_its_expiry_fails_verification(
    tmp_path: Path, keys: Keys
) -> None:
    for_staging = signed_set(tmp_path, keys, "--audience", "staging", sequence=1)
    expired = write(
        tmp_path / "expired.json",
        dumps_signed_policy_set(
            [STAFF], keys.signer, sequence=2, issued_at=1_000_000, expires_at=1_000_600
        ),
    )

    unnamed = verify(keys, "--minimum-sequence", "0", for_staging)
    misdirected = verify(keys, "--minimum-sequence", "0", "--audience", "production", for_staging)
    stale = verify(keys, "--minimum-sequence", "0", expired)
    invalid = verify(keys, "--minimum-sequence", "0", "--audience", "not valid", for_staging)

    assert unnamed.err == f"{for_staging}: The signed policy set is for a different audience.\n"
    assert misdirected.err == unnamed.err
    assert stale.err == f"{expired}: The signed policy set has expired.\n"
    assert [unnamed.status, misdirected.status, stale.status] == [1, 1, 1]
    assert invalid.status == 2
    assert invalid.err == (
        "accessgate verify: audience must be a bounded identifier containing only safe "
        "characters.\n"
    )


def test_verify_refuses_a_file_that_is_not_a_signed_envelope(tmp_path: Path, keys: Keys) -> None:
    plain = policy_file(tmp_path)
    array = write(tmp_path / "array.json", [1, 2])
    broken = write(tmp_path / "broken.json", '{"envelope_version": ')

    not_signed = verify(keys, plain)
    not_object = verify(keys, array)
    not_json = verify(keys, broken)
    missing = verify(keys, tmp_path / "missing.json")

    assert (not_signed.status, not_signed.err) == (
        1,
        f"{plain}: is not a signed policy or a signed policy set.\n",
    )
    assert (not_object.status, not_object.err) == (
        1,
        f"{array}: is not a signed policy or a signed policy set.\n",
    )
    assert not_json.status == 2
    assert missing.status == 2


def test_verify_accepts_only_an_ed25519_public_key(tmp_path: Path, keys: Keys) -> None:
    signed = signed_policy(tmp_path, keys)
    garbage = write(tmp_path / "garbage.pem", "-----BEGIN PUBLIC KEY-----\nnot a key\n")
    refusals = {
        keys.rsa_public: "is not an Ed25519 public key.",
        keys.private: "is not a PEM public key.",
        garbage: "is not a PEM public key.",
        tmp_path / "missing.pem": "could not be read: No such file or directory.",
    }

    for key, message in refusals.items():
        result = run("verify", "--public-key", key, "--key-id", "release-key", signed)
        assert (result.status, result.out, result.err) == (2, "", f"{key}: {message}\n")


def test_a_signed_file_is_read_from_standard_input(tmp_path: Path, keys: Keys) -> None:
    document = signed_policy(tmp_path, keys).read_text(encoding="utf-8")

    result = verify(keys, "-", stdin=document)

    assert result.status == 0
    assert result.out.splitlines()[0] == "<stdin>: signed policy verified"


def test_signing_and_verifying_name_the_extra_when_cryptography_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # None makes the import fail, also for submodules that are already loaded.
    loaded = [name for name in sys.modules if name.split(".")[0] == "cryptography"]
    for name in ["cryptography", *loaded]:
        monkeypatch.setitem(sys.modules, name, None)
    policy = policy_file(tmp_path)
    key = write(tmp_path / "key.pem", "unused")
    envelope = write(tmp_path / "signed.json", {"envelope_version": "access_gate.signed_policy.v1"})

    signed = run(
        "sign", "--private-key", key, "--key-id", "k", "--output", tmp_path / "out.json", policy
    )
    verified = run("verify", "--public-key", key, "--key-id", "k", envelope)

    message = (
        "accessgate: Signing and verifying need the cryptography package. "
        "Install it with: pip install 'AccessGate[signing]'\n"
    )
    assert (signed.status, signed.err) == (2, message)
    assert (verified.status, verified.err) == (2, message)
    assert not (tmp_path / "out.json").exists()


# --- schema, help and the entry points ---------------------------------------------------


def test_schema_prints_the_packaged_json_schema() -> None:
    result = run("schema")

    assert result.status == 0
    assert json.loads(result.out) == load_policy_schema()
    assert result.out.endswith("}\n")


def test_help_exits_with_zero_and_goes_to_the_given_stream() -> None:
    top = run("--help")
    sub = run("verify", "--help")
    version = run("--version")

    assert top.status == sub.status == version.status == 0
    assert top.out.startswith("usage: accessgate ")
    assert "exit status:" in top.out
    assert "--minimum-sequence N" in sub.out
    assert version.out.startswith("accessgate ")
    assert top.err == sub.err == version.err == ""


@pytest.mark.parametrize(
    "arguments",
    [
        (),
        ("unknown",),
        ("validate",),
        ("validate", "--no-such-option", "file.json"),
        ("test", "--policies", "p.json"),
        ("verify", "--key-id", "k", "file.json"),
    ],
)
def test_a_usage_error_exits_with_two_without_leaving_the_process(arguments: tuple[str]) -> None:
    result = run(*arguments)

    assert result.status == 2
    assert result.out == ""
    assert result.err.startswith("usage: accessgate")
    assert "error:" in result.err


def test_main_uses_the_process_streams_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["accessgate", "validate", str(policy_file(tmp_path))])
    monkeypatch.setattr(sys, "stdin", io.StringIO(dumps_policy(BLOCKED)))

    assert main() == 0
    assert main(["validate", "-"]) == 0
    assert main(["validate", str(tmp_path / "missing.json")]) == 2

    captured = capsys.readouterr()
    assert captured.out.splitlines()[1] == "<stdin>: 1 policy(ies) valid"
    assert "could not be read" in captured.err


def test_the_module_runs_as_a_script_and_imports_no_optional_dependency(tmp_path: Path) -> None:
    source = str(Path(cli.__file__).parents[1])
    environment = {**os.environ, "PYTHONPATH": source}
    policy = policy_file(tmp_path)

    script = subprocess.run(
        [sys.executable, "-m", "access_gate.cli", "validate", str(policy), "missing.json"],
        capture_output=True, text=True, cwd=tmp_path, env=environment, check=False,
    )
    imports = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, access_gate.cli as cli\n"
            "code = cli.main(['fingerprint', sys.argv[1]])\n"
            "optional = ('cryptography', 'prometheus_client', 'opentelemetry')\n"
            "loaded = sorted(name for name in sys.modules if name.split('.')[0] in optional)\n"
            "raise SystemExit(f'loaded {loaded}' if loaded else code)\n",
            str(policy),
        ],
        capture_output=True, text=True, cwd=tmp_path, env=environment, check=False,
    )

    assert script.returncode == 2
    assert script.stdout == f"{policy}: 1 policy(ies) valid\n"
    assert script.stderr == "missing.json: could not be read: No such file or directory.\n"
    assert (imports.returncode, imports.stderr) == (0, "")


# --- reports for CI: JUnit XML and SARIF ---------------------------------------------------


def _cases_file(tmp_path: Path, *cases: dict[str, Any]) -> Path:
    return write(tmp_path / "cases.json", {"cases": list(cases)})


def test_junit_reports_one_test_for_each_case_and_keeps_the_exit_status(tmp_path: Path) -> None:
    from xml.etree import ElementTree  # noqa: S405 - parsing our own output in a test

    policies = set_file(tmp_path)
    cases = _cases_file(
        tmp_path,
        {"name": "finance reads", "subject": FINANCE, "action": READ, "expect": "allow"},
        {"name": 'sales <reads> & "more"', "subject": SALES, "action": READ, "expect": "allow"},
    )

    result = run("test", "--policies", policies, "--cases", cases, "--junit")

    assert result.status == 1 and result.err == ""
    assert result.out.startswith('<?xml version="1.0" encoding="UTF-8"?>\n<testsuites ')
    root = ElementTree.fromstring(result.out)  # noqa: S314
    assert root.attrib == {"name": "accessgate", "tests": "2", "failures": "1", "errors": "0"}
    (suite,) = root
    assert suite.attrib["name"] == "accessgate test" and suite.attrib["failures"] == "1"
    passed, failed = suite
    assert passed.attrib["name"] == "1: finance reads" and len(passed) == 0
    assert failed.attrib["name"] == '2: sales <reads> & "more"'
    (failure,) = failed
    assert failure.attrib["message"].startswith("expected allow, but the request was denied")
    assert failure.text is not None and failure.text.startswith("DENY report.read")

    ok = run(
        "test",
        "--policies",
        policies,
        "--cases",
        _cases_file(tmp_path, {"subject": FINANCE, "action": READ, "expect": "allow"}),
        "--junit",
    )
    assert ok.status == 0 and 'failures="0"' in ok.out


def test_junit_also_reports_unexercised_policies_and_coverage(tmp_path: Path) -> None:
    from xml.etree import ElementTree  # noqa: S405

    policies = set_file(tmp_path)
    cases = _cases_file(tmp_path, {"subject": FINANCE, "action": READ, "expect": "allow"})

    result = run(
        "test", "--policies", policies, "--cases", cases, "--junit",
        "--require-exercised", "--min-coverage", "100",
    )  # fmt: skip

    assert result.status == 1
    suite = ElementTree.fromstring(result.out)[0]  # noqa: S314
    names = [test.attrib["name"] for test in suite]
    assert names[0].startswith("1: ") and "exercised: blocked_device" in names
    assert names[-1] == "coverage of at least 100%"
    assert suite.attrib["failures"] == str(sum(len(test) for test in suite)) == "2"
    # Without the flags those are not tests, as they do not fail the run.
    plain = run("test", "--policies", policies, "--cases", cases, "--junit")
    assert plain.status == 0 and "exercised:" not in plain.out and "coverage" not in plain.out


def test_junit_output_is_ascii_and_holds_no_control_characters(tmp_path: Path) -> None:
    policies = set_file(tmp_path)
    cases = _cases_file(
        tmp_path,
        {
            "name": "caf\u00e9 \x1b[31m\x00\x7f\u2028",
            "subject": SALES,
            "action": READ,
            "expect": "allow",
        },
    )

    result = run("test", "--policies", policies, "--cases", cases, "--junit")

    assert result.out.isascii() and "\x1b" not in result.out and "\x00" not in result.out
    assert 'name="1: caf&#233; ?[31m??&#8232;"' in result.out


def test_sarif_lists_each_finding_with_its_rule_file_and_policy(tmp_path: Path) -> None:
    never = AttributePolicy(
        AllOf(
            SubjectAttribute("department").equals("finance"),
            SubjectAttribute("department").equals("sales"),
        ),
        actions={READ},
        name="never",
    )
    path = set_file(tmp_path, STAFF, never, name="policies.json")

    result = run("lint", path, "--sarif")
    as_json = json.loads(run("lint", path, "--json").out)

    log = json.loads(result.out)
    assert result.status == 1 and log["version"] == "2.1.0"
    assert log["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    (sarif_run,) = log["runs"]
    driver = sarif_run["tool"]["driver"]
    assert driver["name"] == "accessgate lint" and driver["version"] == cli.__version__
    rules = [rule["id"] for rule in driver["rules"]]
    assert rules == sorted(set(rules)) and set(rules) <= set(LINT_CODES)
    assert len(sarif_run["results"]) == len(as_json["findings"]) >= 1
    for found, finding in zip(sarif_run["results"], as_json["findings"], strict=True):
        assert found["ruleId"] == finding["code"] == rules[found["ruleIndex"]]
        assert found["level"] == finding["severity"]
        assert finding["message"] in found["message"]["text"]
        (location,) = found["locations"]
        assert location["physicalLocation"]["artifactLocation"]["uri"] == path.as_uri()
        assert location["logicalLocations"][0]["name"] == finding["policy"]
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"] == LINT_CODES[rule["id"]]


def test_sarif_for_a_clean_set_a_relative_path_and_standard_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = json.loads(run("lint", policy_file(tmp_path), "--sarif").out)
    assert clean["runs"][0]["results"] == [] and clean["runs"][0]["tool"]["driver"]["rules"] == []

    everything = AttributePolicy(SubjectAttribute("department").equals("finance"), name="all")
    set_file(tmp_path, everything, name="wide.json")
    monkeypatch.chdir(tmp_path)
    relative = json.loads(run("lint", "wide.json", "--sarif", "--strict").out)
    (found,) = relative["runs"][0]["results"]
    assert found["level"] == "note" and found["ruleId"] == "grants-every-action"
    assert found["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "wide.json"

    piped = run("lint", "-", "--sarif", stdin=json.dumps([everything.to_dict()]))
    (found,) = json.loads(piped.out)["runs"][0]["results"]
    assert "physicalLocation" not in found["locations"][0]


def test_only_one_report_format_can_be_asked_for(tmp_path: Path) -> None:
    policies = policy_file(tmp_path)
    cases = _cases_file(tmp_path, {"subject": FINANCE, "action": READ, "expect": "allow"})

    assert run("lint", policies, "--json", "--sarif").status == 2
    assert run("test", "--policies", policies, "--cases", cases, "--json", "--junit").status == 2


# --- prove ---------------------------------------------------------------------------------

_ROLES = AttributeRef(AttributeSource.SUBJECT, "roles")
ADMINS = AttributePolicy(_ROLES.contains("admin"), actions={"document.delete"}, name="admins")
WALL = AttributePolicy(
    AttributeRef(AttributeSource.SUBJECT, "attributes.tenant").not_equals(
        AttributeRef(AttributeSource.RESOURCE, "attributes.tenant")
    ),
    match_effect=Effect.DENY,
    name="tenant wall",
)


def _not_admin() -> dict[str, object]:
    return {"type": "not", "condition": _ROLES.contains("admin").to_dict()}


def invariants_file(tmp_path: Path, *invariants: dict[str, object], name: str = "inv.json") -> Path:
    return write(
        tmp_path / name,
        {
            "$schema": "for editors",
            "schema_version": "access_gate.invariants.v1",
            "invariants": list(invariants),
        },
    )


ONLY_ADMINS: dict[str, object] = {
    "name": "only admins delete",
    "actions": ["document.delete"],
    "when": _not_admin(),
    "expect": "deny",
}


def test_prove_reports_each_invariant_and_exits_with_zero_when_all_are_proved(
    tmp_path: Path,
) -> None:
    policies = set_file(tmp_path, ADMINS, WALL)
    result = run("prove", "--invariants", invariants_file(tmp_path, ONLY_ADMINS), policies)

    assert (result.status, result.err) == (0, "")
    first, assumed, summary = result.out.splitlines()
    assert first.startswith("'only admins delete': proved for every request (")
    assert assumed.startswith("  assuming: Attributes that are compared with each other")
    assert summary == "1 invariant(s) over 2 policy(ies): 1 proved, 0 violated, 0 unknown"


def test_prove_prints_the_request_that_breaks_an_invariant_and_exits_with_one(
    tmp_path: Path,
) -> None:
    always = {
        "name": "admins always delete",
        "actions": ["document.delete"],
        "when": _ROLES.contains("admin").to_dict(),
        "expect": "allow",
    }
    invariants = invariants_file(tmp_path, ONLY_ADMINS, always)
    result = run("prove", "--invariants", invariants, set_file(tmp_path, ADMINS, WALL))

    assert result.status == 1
    assert "'admins always delete': VIOLATED by this request:" in result.out
    assert "  decided deny by 'tenant wall'; the invariant expects allow." in result.out
    assert result.out.splitlines()[-1].endswith("1 proved, 1 violated, 0 unknown")

    as_json = run(
        "prove", "--json", "--invariants", invariants, set_file(tmp_path, ADMINS, WALL)
    )
    document = json.loads(as_json.out)
    assert as_json.status == 1 and document["ok"] is False and document["policies"] == 2
    proved, violated = document["results"]
    assert (proved["status"], violated["status"]) == ("proved", "violated")
    assert violated["counterexample"]["subject"]["roles"] == ["admin"]
    assert violated["decision"]["policy"] == "tenant wall"


def test_prove_fails_for_what_it_cannot_prove_unless_told_otherwise(tmp_path: Path) -> None:
    groups = AttributePolicy(
        AttributeRef(AttributeSource.SUBJECT, "attributes.groups").equals(["staff"]),
        actions={"document.read"},
        name="staff read",
    )
    invariant = {"name": "reading needs a group", "actions": ["document.read"], "expect": "deny",
                 "when": {"type": "not", "condition": groups.condition.to_dict()}}  # fmt: skip
    arguments = ("--invariants", invariants_file(tmp_path, invariant), set_file(tmp_path, groups))

    unknown = run("prove", *arguments)
    assert unknown.status == 1
    assert "'reading needs a group': unknown: no request that breaks it was found" in unknown.out
    assert "compares subject.attributes.groups with a value that is not a single" in unknown.out
    assert run("prove", "--allow-unknown", *arguments).status == 0

    only_admins = invariants_file(tmp_path, ONLY_ADMINS)
    policies = set_file(tmp_path, ADMINS, WALL)
    small = run("prove", "--max-requests", "3", "--invariants", only_admins, policies)
    assert small.status == 1 and "than max_requests allows, which is 3" in small.out


def test_prove_says_when_an_invariant_applies_to_nothing(tmp_path: Path) -> None:
    typo = {**ONLY_ADMINS, "name": "typo", "when": {
        "type": "comparison", "operator": "eq",
        "left": {"source": "subject", "path": "role"}, "right": {"value": "x"}}}  # fmt: skip
    arguments = ("--invariants", invariants_file(tmp_path, typo), set_file(tmp_path, ADMINS))

    result = run("prove", *arguments)
    assert result.status == 0
    assert "'typo': proved, but it applies to no request at all" in result.out
    assert run("prove", "--strict", *arguments).status == 1


def test_prove_refuses_a_bad_invariants_file_and_proves_nothing_of_part_of_a_set(
    tmp_path: Path,
) -> None:
    policies = set_file(tmp_path, ADMINS)
    wrong = write(tmp_path / "wrong.json", {"schema_version": "x", "invariants": []})
    unnamed = invariants_file(tmp_path, {"expect": "deny"}, name="unnamed.json")

    for path, message in ((wrong, "schema_version must be"), (unnamed, "index 0: an invariant")):
        result = run("prove", "--invariants", path, policies)
        assert (result.status, result.out) == (2, "") and message in result.err
    missing = run(
        "prove", "--invariants", invariants_file(tmp_path, ONLY_ADMINS), policies, tmp_path / "no"
    )
    assert missing.status != 0 and missing.out == ""
    assert run("prove", policies).status == 2
    assert "accessgate prove" in run("prove", "--help").out


def test_lint_knows_the_built_in_operators_of_a_policy_loaded_from_a_file(tmp_path: Path) -> None:
    # A loaded policy has an operator registry of its own; neq, in, gt and the
    # others were taken for custom operators there and nothing was concluded.
    status = AttributeRef(AttributeSource.SUBJECT, "attributes.status")
    never = AttributePolicy(
        AllOf(status.not_equals("active"), status.equals("active")), name="never"
    )
    result = run("lint", "--ignore", "grants-every-action", policy_file(tmp_path, never))

    assert result.status == 1
    assert "contradiction" in result.out and "condition-never-matches" in result.out

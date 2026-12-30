"""The commands in the documentation print what is shown below them."""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from test_editor_schemas import run

from access_gate import (
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Effect,
    MissEffect,
    ResourceAttribute,
    SubjectAttribute,
)

ROOT = Path(__file__).resolve().parents[1]
ROLES = AttributeRef(AttributeSource.SUBJECT, "roles")


class Shown(NamedTuple):
    """An ``accessgate`` command in a document, and the lines below it."""

    document: str
    line: int
    words: list[str]
    output: str


def shown(document: str) -> Iterator[Shown]:
    text = (ROOT / document).read_text(encoding="utf-8")
    for block in re.finditer(r"(?ms)^```console\n(.*?)^```", text):
        for found in re.finditer(
            r"(?ms)^\$ (accessgate (?:[^\n]*\\\n)*[^\n]*)\n(.*?)(?=^\$ |\Z)", block[1]
        ):
            line = text.count("\n", 0, block.start(1) + found.start()) + 1
            yield Shown(document, line, shlex.split(found[1].replace("\\\n", "")), found[2])


def matches(output: str, printed: str) -> bool:
    """``...`` stands for some lines where a line has nothing else, or for a part of one."""

    pattern = ""
    for line in output.splitlines():
        parts = [re.escape(part) for part in line.split("...")]
        pattern += r"(?:.*\n)*?" if line.strip() == "..." else ".*".join(parts) + r"\n"
    return re.fullmatch(pattern, printed) is not None


# -- the files that the commands are given -----------------------------------


def policy(name: str, condition: Any, action: str | None, **settings: Any) -> dict[str, object]:
    actions = None if action is None else {action}
    return AttributePolicy(condition, name=name, actions=actions, **settings).to_dict()


def case(name: str, department: str, expect: str, **more: str) -> dict[str, object]:
    subject = {"identifier": "user-1", "attributes": {"department": department}}
    return {"name": name, "subject": subject, "action": "report.read", "expect": expect, **more}


DEPARTMENT = SubjectAttribute("department")
FINANCE = policy("finance_reads_reports", DEPARTMENT.equals("finance"), "report.read")
AUDIT = policy("finance_reads_reports", DEPARTMENT.is_in(["finance", "audit"]), "report.read")
MISSPELLED = AttributeRef(AttributeSource.SUBJECT, "department").equals("finance")
ARCHIVED = policy(
    "no_archived_edits",
    ResourceAttribute("archived").equals(True),
    "report.edit",
    match_effect=Effect.DENY,
    on_indeterminate=MissEffect.ABSTAIN,
)
ADMINS = policy("admins_delete", ROLES.contains("admin"), "document.delete")
LEADS = policy("admins_delete", ROLES.intersects(["admin", "lead"]), "document.delete")
WALL = policy(
    "tenant wall",
    SubjectAttribute("tenant_id").not_equals(ResourceAttribute("tenant_id")),
    None,
    match_effect=Effect.DENY,
)
EDITORS = policy(
    "editors_edit", ROLES.contains("editor"), "document.edit", on_no_match=MissEffect.ABSTAIN
)
IS_ADMIN = ROLES.contains("admin").to_dict()


def hold(attribute: str) -> dict[str, object]:
    held = ResourceAttribute(attribute).equals(True)
    return policy(
        "legal_hold",
        held,
        "document.edit",
        match_effect=Effect.DENY,
        on_indeterminate=MissEffect.ABSTAIN,
    )


def invariants(**rules: tuple[str, str, object]) -> dict[str, object]:
    found = [
        {"name": name.replace("_", " "), "expect": expect, "actions": [action], "when": when}
        for name, (expect, action, when) in rules.items()
    ]
    return {"schema_version": "access_gate.invariants.v1", "invariants": found}


ONLY_ADMINS = ("deny", "document.delete", {"type": "not", "condition": IS_ADMIN})
ALWAYS = ("allow", "document.delete", IS_ADMIN)
HELD = ("deny", "document.edit", ResourceAttribute("legal_hold").equals(True).to_dict())
SCHEMA = {
    "schema_version": "access_gate.request_schema.v1",
    "resources": {"document": {"attributes": {"legal_hold": "boolean"}}},
    "actions": {"document.edit": {"resource": "document"}},
}
CASES = [case("finance reads", "finance", "allow", policy="finance_reads_reports")]
REFUSED = [*CASES, case("sales does not", "sales", "allow")]
READS = [*CASES, case("audit reads", "audit", "allow"), case("sales does not", "sales", "deny")]
REQUEST = {key: case("", "sales", "")[key] for key in ("subject", "action")}
TWO = {"policies/admins.json": ADMINS, "policies/wall.json": WALL}
SCHEMA_FILE = "requests.schema.json"

# For each command of a document its exit status and the files that are new for it.
COMMANDS: dict[str, list[tuple[int, dict[str, Any]]]] = {
    "README.md": [(0, {"policies.json": AUDIT, "cases.json": {"cases": READS}})],
    "docs/command-line.md": [
        (0, {"policies.json": FINANCE}),
        (1, {"policies.json": [{**FINANCE, "condition": MISSPELLED.to_dict()}, ARCHIVED]}),
        (1, {"policies.json": [EDITORS, hold("legl_hold")], SCHEMA_FILE: SCHEMA}),
        (0, {**TWO, "invariants.json": invariants(only_admins_delete=ONLY_ADMINS)}),
        (1, {"policies.json": FINANCE, "cases.json": {"cases": REFUSED}}),
        (1, {"cases.json": {"cases": CASES}}),
        (0, {"old.json": ADMINS, "policies.json": LEADS}),
        (0, {"old.json": FINANCE, "policies.json": AUDIT, "cases.json": {"cases": READS}}),
        (0, {"policies.json": FINANCE, "request.json": REQUEST}),
        (0, {}),
        (0, {}),
        (0, {}),
        (1, {}),
    ],
    "docs/policy-proofs.md": [
        (
            1,
            {
                **TWO,
                "invariants.json": invariants(
                    only_admins_delete=ONLY_ADMINS, admins_always_delete=ALWAYS
                ),
            },
        ),
        (
            0,
            {
                "policies.json": [EDITORS, hold("legal_hold")],
                "invariants.json": invariants(held_documents_stay_as_they_are=HELD),
                SCHEMA_FILE: SCHEMA,
            },
        ),
    ],
}


@pytest.mark.parametrize("document", COMMANDS)
def test_each_command_prints_what_is_shown(
    document: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for command, (status, files) in zip(shown(document), COMMANDS[document], strict=True):
        for name, content in files.items():
            (tmp_path / name).parent.mkdir(exist_ok=True)
            (tmp_path / name).write_text(json.dumps(content), encoding="utf-8")
        if "sign" in command.words:
            make_keys(tmp_path)
        words = [
            name
            for word in command.words[1:]
            for name in (
                sorted(path.as_posix() for path in Path().glob(word)) if "*" in word else [word]
            )
        ]
        ended, out, err = run(*words)
        where = f"{document}:{command.line}"
        if not matches(command.output, out + err):
            assert out + err == command.output, where
        assert ended == status, where


def make_keys(folder: Path) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization as form
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    pem = form.Encoding.PEM
    private = key.private_bytes(pem, form.PrivateFormat.PKCS8, form.NoEncryption())
    public = key.public_key().public_bytes(pem, form.PublicFormat.SubjectPublicKeyInfo)
    (folder / "release.key").write_bytes(private)
    (folder / "release.pub").write_bytes(public)


def test_no_command_is_left_out() -> None:
    documents = [ROOT / "README.md", *(ROOT / "docs").glob("*.md"), ROOT / "mcp" / "README.md"]
    names = {path.relative_to(ROOT).as_posix() for path in documents}
    found = {name for name in names if any(shown(name))}

    # That guide has a test of its own.
    assert found - {"docs/request-schema.md"} == set(COMMANDS)


def test_dots_stand_for_what_is_left_out() -> None:
    assert matches("a\n  ...\nd\n", "a\nb\nc\nd\n") and matches("a\n...\nd\n", "a\nd\n")
    assert matches("a ... d\n", "a b c d\n") and not matches("a ... d\n", "a b\nc d\n")
    assert not matches("a\nd\n", "a\nb\nd\n") and not matches("a.d\n", "abd\n")

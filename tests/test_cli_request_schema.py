"""``--request-schema``, and the editor schema of the file it reads."""

from __future__ import annotations

import functools
import io
import json
import random
from pathlib import Path
from typing import Any

import pytest
import request_schemas as drawn
from test_editor_schemas import packaged, run
from test_proofs_schema import DOCUMENT

from access_gate import (
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Effect,
    MissEffect,
    Not,
    RequestSchema,
    RequestSchemaError,
    ResourceAttribute,
    cli,
)

ROLES = AttributeRef(AttributeSource.SUBJECT, "roles")
STATUS = ResourceAttribute("status")
EDITORS = AttributePolicy(
    ROLES.contains("editor"),
    actions=["document.edit"],
    on_no_match=MissEffect.ABSTAIN,
    name="editors",
)
FROZEN = AttributePolicy(
    STATUS.equals("archived"),
    actions=["document.edit"],
    match_effect=Effect.DENY,
    on_indeterminate=MissEffect.ABSTAIN,
    name="frozen",
)
MISSPELLED = AttributePolicy(
    ResourceAttribute("staus").equals("archived"),
    actions=["document.edit"],
    match_effect=Effect.DENY,
    on_indeterminate=MissEffect.ABSTAIN,
    name="frozen",
)
ATTRIBUTES = {
    "tenant": "t",
    "owner_id": "u",
    "status": "draft",
    "folder": {"path": "/", "locked": False},
}


@pytest.fixture
def files(tmp_path: Path) -> dict[str, str]:
    """A file for each input, by a short name."""

    def text(name: str, value: object) -> str:
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(value))
        return str(path)

    invariant = {
        "name": "an archived document is not edited",
        "actions": ["document.edit"],
        "when": Not(STATUS.is_in(["draft", "published"])).to_dict(),
        "expect": "deny",
    }
    return {
        "schema": text("schema", {"$schema": "for the editor", **DOCUMENT}),
        "good": text("good", [EDITORS.to_dict(), FROZEN.to_dict()]),
        "bad": text("bad", [EDITORS.to_dict(), MISSPELLED.to_dict()]),
        "invariants": text(
            "invariants",
            {"schema_version": "access_gate.invariants.v1", "invariants": [invariant]},
        ),
        "cases": text("cases", [case(), case("a typo", {"staus": "archived"}, expect="deny")]),
        "request": text("request", request({"staus": "archived"})),
    }


def request(changes: dict[str, object] | None = None) -> dict[str, Any]:
    attributes = {**ATTRIBUTES, **(changes or {})}
    if changes:
        del attributes["status"]
    return {
        "subject": {"identifier": "u", "roles": ["editor"], "attributes": {"tenant": "t"}},
        "action": "document.edit",
        "resource": {"kind": "document", "identifier": "1", "attributes": attributes},
        "context": {"mfa": True},
    }


def case(
    name: str = "a draft", changes: dict[str, object] | None = None, expect: str = "allow"
) -> dict[str, Any]:
    return {"name": name, "expect": expect, **request(changes)}


def test_lint_finds_a_misspelled_name_only_with_the_schema(files: dict[str, str]) -> None:
    without = run("lint", files["bad"])
    status, out, err = run("lint", files["bad"], "--request-schema", files["schema"])

    assert without[0] == 0 and "staus" not in without[1]
    assert (status, err) == (1, "")
    assert (
        "'frozen' at condition.left: warning: undeclared-attribute: The request schema declares "
        "no resource.attributes.staus. Did you mean resource.attributes.status?"
    ) in out
    assert run("lint", files["good"], "--request-schema", files["schema"])[0] == 0


def test_prove_leaves_out_what_does_not_conform_and_says_so(files: dict[str, str]) -> None:
    arguments = ("prove", files["good"], "--invariants", files["invariants"])
    schema = ("--request-schema", files["schema"])

    assert run(*arguments)[0] == 1
    status, out, err = run(*arguments, *schema)
    assert (status, err) == (0, "")
    assert "proved for every request" in out
    assert "assuming: Requests that do not conform to the request schema are left out" in out
    document = json.loads(run(*arguments, *schema, "--json")[1])
    assert document["results"][0]["assumptions"][0].startswith("Requests that do not conform")

    misspelled = run("prove", files["bad"], "--invariants", files["invariants"], *schema)
    assert misspelled[0] == 1 and '"status": "archived"' in misspelled[1]


def test_prove_says_when_no_conforming_request_is_left(
    files: dict[str, str], tmp_path: Path
) -> None:
    invariants = json.loads(Path(files["invariants"]).read_text())
    invariants["invariants"][0]["when"] = STATUS.equals("gone").to_dict()
    path = tmp_path / "none.json"
    path.write_text(json.dumps(invariants))

    arguments = ("prove", files["good"], "--invariants", str(path), "--strict")
    _, out, _ = run(*arguments, "--request-schema", files["schema"])

    assert "applies to no request at all that conforms to the request schema: check" in out
    assert "conforms" not in run(*arguments)[1]


def test_test_fails_a_case_that_does_not_test_what_it_says(files: dict[str, str]) -> None:
    arguments = ("test", "--policies", files["good"], "--cases", files["cases"])

    # The typo makes the second case one of a document without a status.
    without = run(*arguments)
    assert without[0] == 1 and "conform" not in without[1]
    status, out, err = run(*arguments, "--request-schema", files["schema"])

    assert (status, err) == (1, "")
    assert (
        "Case 2 (a typo): the request does not conform to the request schema: "
        "resource.attributes.status is missing. The schema declares no "
        "resource.attributes.staus. Did you mean resource.attributes.status?"
    ) in out
    junit = run(*arguments, "--request-schema", files["schema"], "--junit")[1]
    assert junit.count("<failure") == 1 and "does not conform to the request schema" in junit


def test_diff_compares_conforming_requests(files: dict[str, str], tmp_path: Path) -> None:
    listed = AttributePolicy(
        STATUS.is_not_in(["draft", "published"]),
        actions=["document.edit"],
        match_effect=Effect.DENY,
        on_indeterminate=MissEffect.ABSTAIN,
        name="frozen",
    )
    path = tmp_path / "listed.json"
    path.write_text(json.dumps([EDITORS.to_dict(), listed.to_dict()]))
    arguments = ("diff", "--old", files["good"], "--new", str(path), "--fail-on", "changed")

    assert run(*arguments)[0] == 1
    status, out, err = run(*arguments, "--request-schema", files["schema"])
    assert (status, err) == (0, "") and "decide as the old ones do" in out
    # Beside cases it would not be used.
    with_cases = (*arguments, "--cases", files["cases"], "--request-schema", files["schema"])
    refused = run(*with_cases)
    assert refused[0] == 2 and "With --cases, add --exact." in refused[2]
    assert run(*with_cases, "--exact")[0] == 0


def test_explain_lists_how_the_request_differs(files: dict[str, str]) -> None:
    arguments = ("explain", "--policies", files["good"], "--request", files["request"])
    schema = ("--request-schema", files["schema"])

    status, out, err = run(*arguments, *schema)
    assert (status, err) == (0, "")
    assert out.endswith(
        "The request does not conform to the request schema:\n"
        "  resource.attributes.status is missing.\n"
        "  The schema declares no resource.attributes.staus. "
        "Did you mean resource.attributes.status?\n"
    )
    assert "conform" not in run(*arguments)[1]
    violations = json.loads(run(*arguments, *schema, "--json")[1])["request_schema_violations"]
    assert [item["problem"] for item in violations] == ["missing", "unknown"]
    assert "request_schema_violations" not in json.loads(run(*arguments, "--json")[1])

    Path(files["request"]).write_text(json.dumps(request()))
    assert "conform" not in run(*arguments, *schema)[1]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[]", "the request schema must be an object."),
        ("{", "is not valid JSON (line 1, column 2)."),
        ('{"schema_version": "x"}', "schema_version must be 'access_gate.request_schema.v1'."),
        (
            '{"schema_version": "access_gate.request_schema.v1", "roles": []}',
            "the request schema has an unknown field 'roles'.",
        ),
    ],
)
def test_a_schema_that_cannot_be_used_exits_with_two(
    files: dict[str, str], text: str, message: str
) -> None:
    Path(files["schema"]).write_text(text)
    schema = ("--request-schema", files["schema"])

    for arguments in (
        ("lint", files["good"]),
        ("prove", files["good"], "--invariants", files["invariants"]),
        ("test", "--policies", files["good"], "--cases", files["cases"]),
        ("diff", "--old", files["good"], "--new", files["good"]),
        ("explain", "--policies", files["good"], "--request", files["request"]),
    ):
        status, out, err = run(*arguments, *schema)
        assert (status, out) == (2, ""), arguments
        assert err == f"{files['schema']}: {message}\n"


def test_the_schema_can_come_from_standard_input(files: dict[str, str]) -> None:
    out, err = io.StringIO(), io.StringIO()
    stdin = io.StringIO(Path(files["schema"]).read_text())

    status = cli.main(
        ["lint", files["bad"], "--request-schema", "-"], stdin=stdin, stdout=out, stderr=err
    )

    assert (status, err.getvalue()) == (1, "") and "undeclared-attribute" in out.getvalue()


# --- the schema for editors -----------------------------------------------------------------


@functools.cache
def _validator() -> Any:
    jsonschema = pytest.importorskip("jsonschema")
    schema = packaged("request-schema-v1.json")
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def valid(document: object) -> bool:
    return bool(_validator().is_valid(document))


def loads(document: Any) -> bool:
    try:
        RequestSchema(document)
    except RequestSchemaError:
        return False
    return True


def test_the_editor_accepts_every_schema_that_loads() -> None:
    rng = random.Random(3)
    checked = 0
    for _ in range(300):
        document = drawn.document(rng)
        assert loads(document) and valid({"$schema": "x", **document}), document
        # Break it somewhere: the editor may be less strict, and never stricter.
        broken = _changed(rng, document)
        if loads(broken):
            assert valid(broken), broken
        checked += not loads(broken) and not valid(broken)
    assert checked > 100


def _changed(rng: random.Random, value: Any) -> Any:
    """The document with one change somewhere in it."""

    if isinstance(value, dict) and value and rng.random() < 0.85:
        name = rng.choice(list(value))
        return {**value, name: _changed(rng, value[name])}
    if isinstance(value, list) and value and rng.random() < 0.6:
        index = rng.randrange(len(value))
        return [*value[:index], _changed(rng, value[index]), *value[index + 1 :]]
    return rng.choice(
        [None, True, False, "string", "any", "a.b", "", 0, [], ["any"], ["string", "string"], {}]
        + [{"type": "string", "optional": True}, {"open": False}, {"open": True}, {"enum": [1]}]
        + [{"enum": []}, {"enum": [[1]]}, {"x": 1}, {"type": "array", "items": "string"}]
        + [{"type": "string", "items": "string"}, {"enum": [1], "type": "any"}, ["array", "null"]]
    )


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"schema_version": "access_gate.request_schema.v2"},
        {"subject": {"role": []}},
        {"subject": {"roles": ["a", "a"]}},
        {"subject": {"open": False}},
        {"subject": {"attributes": {"a.b": "string"}}},
        {"resources": {"": {}}},
        {"resources": {"document": None}},
        {"actions": {"read": {"resource": []}}},
        {"actions": {"read": {"resource": 5}}},
        {"context": {"attributes": []}},
        {"context": {"x": 1}},
        *(
            {"context": {"attributes": {"a": declared}}}
            for declared in (
                "text",
                {},
                {"optional": True},
                {"type": ["any", "null"]},
                {"type": []},
                {"type": "array", "items": {"type": "string", "optional": True}},
                {"type": "string", "items": "string"},
                {"type": ["string", "null"], "open": True},
                {"enum": ["x"], "items": "string"},
                {"enum": ["x"], "type": "any"},
                {"enum": [{"b": 1}]},
                {"enum": ["x", "x"]},
                {"enum": []},
            )
        ),
    ],
)
def test_the_editor_refuses_what_does_not_load(document: dict[str, Any]) -> None:
    whole = document
    if document:
        whole = {"schema_version": "access_gate.request_schema.v1", **document}

    assert not loads(whole) and not valid(whole)

"""The schemas that editors use stay in step with the loader and the command line."""

from __future__ import annotations

import io
import json
from importlib.resources import files
from pathlib import Path

import pytest

from access_gate import cli
from access_gate.abac import load_policy_schema

SCHEMAS = files("access_gate").joinpath("schema")
ID_PREFIX = "https://github.com/Tunet-xyz/access_gate/schema/"


def packaged(name: str) -> dict[str, object]:
    return json.loads(SCHEMAS.joinpath(name).read_text(encoding="utf-8"))


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    status = cli.main(list(argv), stdin=io.StringIO(""), stdout=out, stderr=err)
    return status, out.getvalue(), err.getvalue()


def test_the_policy_file_schema_is_the_policy_schema_alone_or_in_an_array() -> None:
    policy = load_policy_schema()
    bundle = packaged("abac-policy-file-v1.json")

    definitions = dict(bundle["$defs"])  # type: ignore[call-overload]
    single = definitions.pop("policy")
    assert definitions == policy["$defs"]
    assert single == {
        key: value
        for key, value in policy.items()
        if key not in ("$schema", "$id", "$defs", "title")
    }
    assert bundle["oneOf"] == [
        {"$ref": "#/$defs/policy"},
        {"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/policy"}},
    ]
    assert bundle["$schema"] == policy["$schema"]


@pytest.mark.parametrize(
    "name",
    [
        "abac-policy-v1.json",
        "abac-policy-file-v1.json",
        "policy-cases-v1.json",
        "request-schema-v1.json",
    ],
)
def test_every_schema_names_itself_and_refers_only_to_its_own_definitions(name: str) -> None:
    schema = packaged(name)

    assert schema["$id"] == ID_PREFIX + name
    definitions = schema["$defs"]
    assert isinstance(definitions, dict)

    def references(node: object) -> list[str]:
        if isinstance(node, dict):
            found = [node["$ref"]] if isinstance(node.get("$ref"), str) else []
            return found + [ref for value in node.values() for ref in references(value)]
        if isinstance(node, list):
            return [ref for value in node for ref in references(value)]
        return []

    # No reference leaves the file, so an editor needs nothing else.
    for reference in references(schema):
        assert reference.startswith("#/$defs/"), reference
        assert reference.removeprefix("#/$defs/") in definitions, reference


def test_the_cases_schema_has_exactly_the_fields_the_command_reads() -> None:
    definitions = packaged("policy-cases-v1.json")["$defs"]
    assert isinstance(definitions, dict)

    assert set(definitions["case"]["properties"]) == cli._CASE_FIELDS
    assert set(definitions["request"]["properties"]) == cli._REQUEST_FIELDS
    assert set(definitions["subject"]["properties"]) == cli._SUBJECT_FIELDS
    assert set(definitions["resource"]["properties"]) == cli._RESOURCE_FIELDS
    for name in ("case", "request", "subject", "resource"):
        assert definitions[name]["additionalProperties"] is False, name
    assert definitions["case"]["properties"]["expect"]["enum"] == ["allow", "deny"]
    assert definitions["case"]["required"] == ["subject", "action", "expect"]


@pytest.mark.parametrize(
    ("kind", "name"),
    [
        ("policy", "abac-policy-v1.json"),
        ("policy-file", "abac-policy-file-v1.json"),
        ("cases", "policy-cases-v1.json"),
        ("request-schema", "request-schema-v1.json"),
    ],
)
def test_the_schema_command_prints_each_packaged_schema(kind: str, name: str) -> None:
    status, out, err = run("schema", kind)

    assert (status, err) == (0, "")
    assert json.loads(out) == packaged(name)


def test_the_schema_command_refuses_an_unknown_kind() -> None:
    status, out, _err = run("schema", "everything")

    assert status == 2 and out == ""


def test_a_cases_file_may_name_its_schema_for_an_editor(tmp_path: Path) -> None:
    policy = {
        "schema_version": "access_gate.policy.v1",
        "type": "attribute_policy",
        "name": "staff_read",
        "actions": ["report.read"],
        "match_effect": "allow",
        "on_no_match": "deny",
        "on_indeterminate": "deny",
        "condition": {
            "type": "comparison",
            "operator": "eq",
            "left": {"source": "subject", "path": "attributes.department"},
            "right": {"value": "finance"},
        },
    }
    cases = {
        "$schema": ID_PREFIX + "policy-cases-v1.json",
        "cases": [
            {
                "subject": {"identifier": "u1", "attributes": {"department": "finance"}},
                "action": "report.read",
                "expect": "allow",
            }
        ],
    }
    policy_file = tmp_path / "policy.json"
    cases_file = tmp_path / "cases.json"
    policy_file.write_text(json.dumps(policy))
    cases_file.write_text(json.dumps(cases))

    status, out, err = run("test", "--policies", str(policy_file), "--cases", str(cases_file))

    assert status == 0, out + err

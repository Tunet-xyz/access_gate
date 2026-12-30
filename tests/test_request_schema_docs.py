"""docs/request-schema.md: its files are read, its command is run, its tables are compared."""

from __future__ import annotations

import json
import re
from enum import Enum
from pathlib import Path
from typing import Any

import pytest
from test_editor_schemas import run

from access_gate import (
    ActionAttribute,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthorizationEngine,
    AuthorizationRequest,
    Effect,
    MissEffect,
    OwnerPolicy,
    RequestSchema,
    RequestSchemaPolicy,
    Resource,
    ResourceAttribute,
    Subject,
    analysis,
    lint_policies,
    request_schema,
    time_facts,
    write_requests,
)
from access_gate.abac import MAX_POLICY_DOCUMENT_CHARS

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "docs" / "request-schema.md").read_text(encoding="utf-8")
SCHEMA, WRITING, VIOLATION, TIME, MCP = [
    json.loads(block) for block in re.findall(r"```json\n(.*?)```", GUIDE, re.DOTALL)
]
ENFORCE, ROLL_OUT, IN_A_TEST, ENUMS = re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL)
VERSION = {"schema_version": "access_gate.request_schema.v1"}

EDITORS = AttributePolicy(
    AttributeRef(AttributeSource.SUBJECT, "roles").contains("editor"),
    actions=["document.edit"],
    on_no_match=MissEffect.ABSTAIN,
    name="editors_edit",
)


def hold(attribute: str) -> AttributePolicy:
    return AttributePolicy(
        ResourceAttribute(attribute).equals(True),
        actions=["document.edit"],
        match_effect=Effect.DENY,
        on_indeterminate=MissEffect.ABSTAIN,
        name="legal_hold",
    )


def edit(**attributes: object) -> AuthorizationRequest:
    subject = Subject("u-1", roles=frozenset({"editor"}), attributes={"tenant_id": "t-1"})
    values = {"tenant_id": "t-1", "status": "draft", "legal_hold": False, **attributes}
    return AuthorizationRequest(subject, "document.edit", Resource("document", "d-1", values))


def first_cells(heading: str) -> list[str]:
    """The names in the first column of the tables under a heading."""

    section = GUIDE.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| (`[^|]+) \|", section, re.MULTILINE)
    return [name for row in rows for name in re.findall(r"`([^`]+)`", row)]


def test_the_command_prints_what_the_guide_shows(tmp_path: Path) -> None:
    (console,) = re.findall(r"```console\n(.*?)```", GUIDE, re.DOTALL)
    command, *expected = console.splitlines()
    schema, policies = tmp_path / "requests.schema.json", tmp_path / "policies.json"
    schema.write_text(json.dumps(SCHEMA))
    policies.write_text(json.dumps([EDITORS.to_dict(), hold("legl_hold").to_dict()]))
    names = {schema.name: str(schema), policies.name: str(policies)}
    arguments = [names.get(word, word) for word in command.split()[2:]]

    status, out, _ = run(*arguments)

    assert status == 1
    assert out.replace(str(policies), policies.name).splitlines() == expected
    # "Without the schema, the same command finds nothing wrong with the name."
    without = run("lint", str(policies))
    assert without[0] == 0 and "legl_hold" not in without[1]


def test_the_engine_of_the_guide_denies_and_logs(caplog: pytest.LogCaptureFixture) -> None:
    names: dict[str, Any] = {
        "schema_text": json.dumps(SCHEMA),
        "policies": [EDITORS, hold("legal_hold")],
        "request_for": lambda document: document,
        "document": edit(),
    }
    exec(compile(ENFORCE, "docs/request-schema.md", "exec"), names)  # noqa: S102
    engine = names["engine"]

    assert engine.decide(edit()).allowed
    decision = engine.decide(edit(legal_hold=None))
    assert (decision.allowed, decision.policy) == (False, "request_schema")
    assert [dict(item) for item in decision.metadata["violations"]] == [VIOLATION]
    assert [record.name for record in caplog.records] == ["access_gate.request_schema"]
    assert VIOLATION["message"] in caplog.text

    exec(compile(ROLL_OUT, "docs/request-schema.md", "exec"), names)  # noqa: S102
    # A null is not true, so without the policy the rule about it lets it pass.
    assert names["engine"].decide(edit(legal_hold=None)).allowed
    assert len(caplog.records) == 2
    exec(compile(IN_A_TEST, "docs/request-schema.md", "exec"), names)  # noqa: S102
    names["test_the_resolver_fills_in_what_the_policies_read"]()


def test_the_tables_name_every_part_type_and_code() -> None:
    fields = first_cells("The schema")
    assert {*request_schema._TYPES, "any"} <= set(fields)
    assert {"type", "enum", "optional", "items", "attributes", "open", "description"} <= set(fields)
    codes = {code for code in analysis.LINT_CODES if code.startswith("undeclared-")}
    assert set(first_cells("Checking the policies")) == codes | {"type-mismatch"}
    # What an adapter adds, as the row about the context lists it.
    row = next(line for line in GUIDE.splitlines() if line.startswith("| `context.attributes`"))
    assert set(request_schema._ADAPTER_CONTEXT) <= set(re.findall(r"`([^`]+)`", row))


def test_what_is_said_of_an_action_that_writes() -> None:
    actions = SCHEMA["actions"]
    as_shown = RequestSchema(SCHEMA)
    listed = RequestSchema({**SCHEMA, "actions": {**actions, "document.edit": WRITING}})
    changed, previous = ActionAttribute("changed"), ActionAttribute("previous.status")

    def found(condition: Any, schema: RequestSchema) -> set[tuple[str, str]]:
        policy = AttributePolicy(condition, actions=["document.edit"])
        findings = lint_policies([policy], schema=schema)
        return {(each.code, each.message.rpartition("Did you mean ")[2]) for each in findings}

    # What the resource was has the values of its kind, and the names are only known if listed.
    typo = {("undeclared-value", "'draft'?")}
    assert found(previous.equals("draft"), as_shown) == set()
    assert found(previous.equals("darft"), as_shown) >= typo
    assert found(changed.subset_of(["titel", "status"]), as_shown) == set()
    assert found(changed.subset_of(["title", "status"]), listed) == set()
    titles = {("undeclared-value", "'title'?")}
    assert found(changed.subset_of(["titel", "status"]), listed) == titles

    before, after = edit(), edit(status="published")
    assert before.resource is not None and after.resource is not None

    def problems(schema: RequestSchema, *names: str) -> list[str]:
        requests = write_requests(
            before.subject, "document.edit", before.resource, after.resource, changed=names
        )
        return [each.path for request in requests for each in schema.violations(request)]

    assert problems(as_shown, "title", "text") == [] == problems(listed, "title")
    assert problems(listed, "text") == ["action.attributes.changed[]"]
    (created,) = write_requests(before.subject, "document.edit", None, after.resource)
    assert as_shown.violations(created) == listed.violations(created) == ()


def test_the_advice_about_keys_and_enums_is_true() -> None:
    schema = RequestSchema(
        {**VERSION, "resources": {"document": {"attributes": {"owner_id": "uuid"}}}}
    )

    (finding,) = lint_policies([OwnerPolicy()], schema=schema)

    assert finding.code == "type-mismatch"
    assert finding.message == (
        "The policy compares resource.attributes.owner_id as text, and it is a UUID object."
    )

    names: dict[str, Any] = {
        "RequestSchema": RequestSchema,
        "Role": Enum("Role", {"EDITOR": "editor"}, type=str),
        "Status": Enum("Status", {"DRAFT": "draft", "ARCHIVED": "archived"}, type=str),
    }
    exec(compile(ENUMS, "docs/request-schema.md", "exec"), names)  # noqa: S102
    schema, member = names["schema"], names["Status"].DRAFT

    assert json.loads(json.dumps(schema.to_dict())) == {
        **VERSION,
        "subject": {"roles": ["editor"]},
        "resources": {"document": {"attributes": {"status": {"enum": ["draft", "archived"]}}}},
    }
    assert schema.violations(edit(status=member)) == schema.violations(edit(status="draft"))
    assert [item.path for item in schema.violations(edit(status=member))] == [
        "resource.attributes.tenant_id",
        "resource.attributes.legal_hold",
    ]


def test_the_time_facts_conform() -> None:
    schema = RequestSchema({**VERSION, "context": {"attributes": TIME}})
    request = AuthorizationRequest(
        Subject("u-1"), "read", context={"time": time_facts(1_800_000_000, timezone="UTC")}
    )

    assert schema.violations(request) == ()
    facts = {name: value for name, value in time_facts(0).items() if name != "hour"}
    request = AuthorizationRequest(Subject("u-1"), "read", context={"time": facts})
    assert [item.path for item in schema.violations(request)] == ["context.time.hour"]


def test_what_the_mcp_middleware_passes_conforms() -> None:
    pytest.importorskip("fastmcp")
    from fastmcp import Client, FastMCP

    from access_gate import Decision, FunctionPolicy
    from access_gate.adapters.fastmcp import AccessGateMiddleware

    schema = RequestSchema({**VERSION, "resources": MCP, "context": {"attributes": {}}})
    seen: list[AuthorizationRequest] = []

    def allow(request: AuthorizationRequest) -> Decision:
        seen.append(request)
        return Decision.allow("a test")

    engine = AuthorizationEngine([RequestSchemaPolicy(schema), FunctionPolicy("all", allow)])
    server = FastMCP(
        "guide",
        middleware=[AccessGateMiddleware(engine, subject_resolver=lambda token: Subject("caller"))],
    )

    @server.tool(tags={"admin"}, annotations={"readOnlyHint": True, "title": "Look up"})
    def look_up(name: str) -> str:
        return name

    @server.resource("note://{name}", tags={"notes"})
    def note(name: str) -> str:
        return name

    @server.resource("info://about")
    def about() -> str:
        return "about"

    @server.prompt()
    def ask(name: str) -> str:
        return name

    async def use() -> None:
        async with Client(server) as client:
            assert await client.list_tools() and await client.list_prompts()
            assert await client.list_resources() and await client.list_resource_templates()
            await client.call_tool("look_up", {"name": "a"})
            await client.read_resource("note://a")
            await client.read_resource("info://about")
            await client.get_prompt("ask", {"name": "a"})

    import asyncio

    asyncio.run(use())
    kinds = {request.resource.kind for request in seen if request.resource is not None}
    assert kinds == set(MCP)
    assert all(schema.violations(request) == () for request in seen)


def test_the_limits_in_the_guide_are_the_limits() -> None:
    text = " ".join(GUIDE.split())

    assert (
        f"a schema with more than {MAX_POLICY_DOCUMENT_CHARS:,} characters, "
        f"{request_schema.MAX_SCHEMA_ENTRIES:,} names and values or "
        f"{request_schema.MAX_SCHEMA_DEPTH} levels of objects and lists inside each other"
    ) in text
    assert f"the differences in its metadata, {request_schema.MAX_VIOLATIONS} at most" in text

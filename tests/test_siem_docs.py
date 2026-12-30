"""docs/siem.md: its code is run, and its tables are compared with what the code does."""

from __future__ import annotations

import json
import logging
import logging.config
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from test_siem import ALLOWED, DENIED, EVENTS, NOW, line, record

from access_gate import (
    AuthenticatedPolicy,
    AuthorizationEngine,
    OwnerPolicy,
    Resource,
    ResourceSchema,
    RolePolicy,
    Subject,
    __version__,
    siem,
)
from access_gate.observability import LoggingAuditSink
from access_gate.siem import ECSFormatter, OCSFFormatter, to_ecs, to_ocsf

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "docs" / "siem.md").read_text(encoding="utf-8")
ENGINE, LOGGING, TRANSLATE, SUBCLASS = re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL)
SAMPLES = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", GUIDE, re.DOTALL)]
CELL = re.compile(r"`([^`]+)`")


def tables(heading: str) -> list[list[list[str]]]:
    """The rows of each table under a heading."""

    section = GUIDE.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0]
    found = re.findall(r"(?:^\|.*\n)+", section, re.MULTILINE)
    return [
        [[cell.strip() for cell in row.strip("|").split(" | ")] for row in text.splitlines()[2:]]
        for text in found
    ]


def at(document: object, path: str) -> list[object]:
    """The values at a path. A list on the way stands for each of its items."""

    values = [document]
    for name in path.split("."):
        items = [
            item for value in values for item in (value if isinstance(value, list) else [value])
        ]
        values = [item[name] for item in items if isinstance(item, dict) and name in item]
    return [item for value in values for item in (value if isinstance(value, list) else [value])]


def both(event: dict[str, Any], level: int = logging.INFO) -> tuple[dict, dict]:
    return (
        to_ocsf(event, service="shop", time=NOW, level=level),
        to_ecs(event, service="shop", time=NOW, level=level),
    )


def run(code: str, **names: Any) -> dict[str, Any]:
    exec(compile(code, "docs/siem.md", "exec"), names)  # noqa: S102
    return names


def test_the_code_of_the_guide_writes_the_samples(caplog: pytest.LogCaptureFixture) -> None:
    settings = run(LOGGING)["LOGGING"]
    sink = LoggingAuditSink()
    assert settings["loggers"].keys() == {sink._logger.name}
    settings["loggers"] = {"siem.guide": settings["loggers"]["access_gate.audit"]}
    logging.config.dictConfig(settings)
    (handler,) = logging.getLogger("siem.guide").handlers
    assert isinstance(handler.formatter, OCSFFormatter)
    engine = run(ENGINE, policies=[RolePolicy({"admin"}, actions={"report.read"})])["engine"]
    assert isinstance(engine, AuthorizationEngine)
    engine.authorize(Subject("guest-1"), "report.read", Resource("report", "r-1"))

    # The guide shows an engine that also names its policy set.
    (plain,) = caplog.records
    event = {**json.loads(plain.getMessage().removeprefix("AUTHZ ")), "policy_set_id": "release-7"}
    written = record(line(event), logging.WARNING, created=NOW)
    documents = [
        json.loads(handler.format(written)),
        json.loads(ECSFormatter(service="shop").format(written)),
    ]

    # The package's version is that of the release the guide was written with.
    SAMPLES[0]["metadata"]["product"]["version"] = __version__
    assert documents == SAMPLES


def test_the_versions_named_are_those_of_the_code() -> None:
    assert f"version {siem.OCSF_VERSION}, which" in GUIDE
    assert f"version {siem.ECS_VERSION}, which" in GUIDE
    assert f"compared with ECS {siem.ECS_VERSION} only" in " ".join(GUIDE.split())


def test_the_table_of_fields_is_complete_and_right() -> None:
    fields, _verbs = tables("Where the fields go")
    # The text has the impersonator, and "event" is the name of every decision.
    listed, write = EVENTS["a list"], EVENTS["a write"]
    everything = listed.keys() | write.keys()
    assert {CELL.findall(row[0])[0] for row in fields} == everything - {"event"}
    only_of = {
        name: (event,) for event in (listed, write) for name in event.keys() - ALLOWED.keys()
    }

    words = {"allow": {"allowed", "Success", "Allowed", "success"}}
    words["deny"] = {"denied", "Failure", "Denied", "Unauthorized", "failure"}
    for name, *columns in fields:
        field = CELL.findall(name)[0]
        for event in only_of.get(field, (ALLOWED, DENIED)):
            for document, column in zip(both(event), columns, strict=True):
                for path in CELL.findall(column):
                    values = at(document, path)
                    if field == "effect":
                        assert words[str(event[field])] & set(values), (path, values)
                    else:
                        given = event[field]
                        assert values == (given if isinstance(given, list) else [given])

    event, document = both(EVENTS["impersonated"])
    assert at(event, "actor.user.uid") == at(document, "user.id") == ["support-7"]
    assert at(event, "unmapped.subject") == at(document, "user.effective.id") == ["admin-1"]


def test_the_table_of_verbs_is_complete_and_right() -> None:
    _fields, verbs = tables("Where the fields go")
    named = [verb for row in verbs for verb in CELL.findall(row[0])]

    assert sorted(named) == sorted(siem._ACTIVITIES)
    for row in verbs:
        for verb in CELL.findall(row[0]):
            event, document = both({**ALLOWED, "action": f"report.{verb}"})
            assert [event["activity_name"]] == CELL.findall(row[1])
            assert document["event"]["type"] == [*CELL.findall(row[2]), "allowed"]


# --- the rules -----------------------------------------------------------------------------

CONDITION = re.compile(r'([a-z_.]+) (?:=|:) (?:"([^"]+)"|(\d+)|(\*))')


def matches(document: dict, rule: str) -> bool:
    """Whether a rule of the table finds this event."""

    for condition in rule.split(" and "):
        found = CONDITION.fullmatch(condition)
        assert found, condition
        path, text, number, anything = found.groups()
        values = at(document, path)
        if not values or not (anything or (text or int(number)) in values):
            return False
    return True


def recorded() -> Iterator[tuple[str, dict, dict]]:
    """An example of all that can reach the logger, in both forms."""

    yield "allowed", *both(ALLOWED)
    yield "denied", *both(DENIED, logging.WARNING)
    yield "impersonated", *both(EVENTS["impersonated"])
    yield "every row", *both(EVENTS["a list"])
    yield "some rows", *both({**EVENTS["a list"], "rows": "some"})
    yield "a write undone", *both(EVENTS["a write"], logging.WARNING)
    yield "a write", *both({**EVENTS["a write"], "effect": "allow"})
    yield "a write refused", *both({**EVENTS["a write"], "resource_state": "stored"}, 30)
    yield "own", *both(EVENTS["the application's own"])
    for policy in ("access_gate.default_deny", "access_gate.resolver"):
        yield policy, *both({**DENIED, "policy": policy}, logging.WARNING)
    for name, text in {"unreadable": 'AUTHZ {"event":', "plain": "The policies were read"}.items():
        yield (
            name,
            json.loads(OCSFFormatter(service="shop").format(record(text))),
            json.loads(ECSFormatter(service="shop").format(record(text))),
        )


def test_each_rule_finds_what_it_says_and_nothing_else() -> None:
    expected = [
        {
            "denied",
            "access_gate.default_deny",
            "access_gate.resolver",
            "a write undone",
            "a write refused",
        },
        {"access_gate.default_deny"},
        {"access_gate.resolver"},
        {"every row"},
        {"a write undone"},
        {"impersonated"},
        {"unreadable"},
    ]
    (rows,) = tables("Rules to start with")
    assert len(rows) == len(expected)

    for (said, ocsf, ecs), names in zip(rows, expected, strict=True):
        ocsf_rule, ecs_rule = CELL.findall(ocsf)[0], CELL.findall(ecs)[0]
        found = [(name, matches(a, ocsf_rule), matches(b, ecs_rule)) for name, a, b in recorded()]
        assert {name for name, in_ocsf, _ in found if in_ocsf} == names, said
        assert {name for name, _, in_ecs in found if in_ecs} == names, said


def test_the_rules_name_policies_that_the_engine_uses(caplog: pytest.LogCaptureFixture) -> None:
    engine = AuthorizationEngine([], audit_sink=LoggingAuditSink())
    engine.authorize(Subject("user-1"), "report.read")
    assert '"policy":"access_gate.default_deny"' in caplog.text
    caplog.set_level(logging.INFO, logger="access_gate.audit")
    engine = AuthorizationEngine([AuthenticatedPolicy()], audit_sink=LoggingAuditSink())
    engine.enforce_filter(Subject("user-1"), "report.list", ResourceSchema("report", {}))
    assert '"policy":"access_gate.filter"' in caplog.text and '"rows":"all"' in caplog.text
    engine = AuthorizationEngine([OwnerPolicy()], audit_sink=LoggingAuditSink())
    mine, given = (Resource("report", "r-1", {"owner_id": owner}) for owner in ("7", "8"))
    assert not engine.authorize_write(Subject("7"), "report.update", mine, given).allowed
    assert '"resource_state":"written"' in caplog.text and '"changed":["owner_id"]' in caplog.text

    flask = pytest.importorskip("access_gate.adapters.flask")
    assert flask._RESOLVER_POLICY == "access_gate.resolver"


# --- the rest of the code ------------------------------------------------------------------


def test_a_stored_line_is_translated() -> None:
    names = run(TRANSLATE, line=line(DENIED), written_at=NOW)

    assert names["translated"] == both(DENIED, logging.WARNING)[0]
    assert "translated" not in run(TRANSLATE, line="GET /reports 200", written_at=NOW)


def test_a_formatter_is_extended() -> None:
    written = run(SUBCLASS)["ShopFormatter"](service="shop").format(record(line(ALLOWED)))

    assert json.loads(written)["organization"] == {"id": "acme"}

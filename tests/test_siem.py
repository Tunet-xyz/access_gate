"""access_gate.siem: decisions in OCSF and ECS form, valid, complete and never lost."""

from __future__ import annotations

import json
import logging
import logging.config
import logging.handlers
import queue
import random
from collections.abc import Iterator, Mapping
from typing import Any

import pytest
from siem_schemas import ecs_problems, ocsf_problems

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    Resource,
    RolePolicy,
    Subject,
    __version__,
)
from access_gate.observability import LoggingAuditSink
from access_gate.siem import ECSFormatter, OCSFFormatter, to_ecs, to_ocsf

NOW = 1_798_550_000.123
ALLOWED = {
    "event": "authorization.decision",
    "effect": "allow",
    "action": "report.read",
    "authenticated": True,
    "resource_kind": "report",
    "resource_id": "r-1",
    "policy": "role",
    "reason": "The subject has a required role.",
    "subject": "admin-1",
    "policy_set_id": "release-7",
}
DENIED = {
    **ALLOWED,
    "effect": "deny",
    "subject": "guest-1",
    "reason": "The subject lacks a required role.",
}
EVENTS: dict[str, dict[str, object]] = {
    "allowed": ALLOWED,
    "denied": DENIED,
    "anonymous": {**DENIED, "subject": "", "authenticated": False},
    "a subject left out": {name: ALLOWED[name] for name in ALLOWED if name != "subject"},
    "impersonated": {**ALLOWED, "impersonator": "support-7"},
    "no resource": {**ALLOWED, "resource_kind": None, "resource_id": None},
    "only a kind": {**ALLOWED, "resource_id": None},
    "a list": {
        **ALLOWED,
        "action": "report.list",
        "policy": "access_gate.filter",
        "reason": "The policies decide which resources are listed.",
        "resource_id": None,
        "rows": "all",
    },
    "a write": {
        **DENIED,
        "action": "report.update",
        "policy": "tenant_boundary",
        "reason": "Cross-tenant access is forbidden.",
        "resource_state": "written",
        "changed": ["tenant_id", "title"],
    },
    "no policy": {**DENIED, "policy": None},
    "no policy set": {name: DENIED[name] for name in DENIED if name != "policy_set_id"},
    "the application's own": {"event": "policy.reloaded", "release": 7, "reason": "asked"},
}
FORMATTERS = pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])


def line(event: Mapping[str, object]) -> str:
    return "AUTHZ " + json.dumps(event, sort_keys=True, separators=(",", ":"))


def record(text: str, level: int = logging.INFO, **options: object) -> logging.LogRecord:
    made = logging.LogRecord("access_gate.audit", level, __file__, 1, "%s", (text,), None)
    for name, value in options.items():
        setattr(made, name, value)
    return made


def ocsf(event: Mapping[str, object], level: int = logging.INFO) -> dict[str, Any]:
    return to_ocsf(event, service="shop", time=NOW, level=level)


def ecs(event: Mapping[str, object], level: int = logging.INFO) -> dict[str, Any]:
    return to_ecs(event, service="shop", time=NOW, level=level)


def scalars(value: object) -> Iterator[object]:
    if isinstance(value, Mapping):
        for item in value.values():
            yield from scalars(item)
    elif isinstance(value, list):
        for item in value:
            yield from scalars(item)
    elif value not in (None, ""):
        yield value


def missing(event: Mapping[str, object], document: Mapping[str, object]) -> list[object]:
    """Values of the native event that the document does not hold.

    The effect is told in the schema's own words, and the native name of a
    decision is the beginning of the message.
    """

    found = {str(value) for value in scalars(document)}
    words = {"allow": "allowed", "deny": "denied"}
    return [
        value
        for value in scalars(event)
        if str(value) not in found
        and words.get(str(value)) not in found
        and not str(document["message"]).startswith(f"{value}: ")
    ]


# --- valid, and complete -------------------------------------------------------------------


@pytest.mark.parametrize("name", EVENTS)
def test_every_event_is_valid_in_both_schemas_and_nothing_is_left_out(name: str) -> None:
    event = EVENTS[name]

    assert ocsf_problems(ocsf(event)) == [] and missing(event, ocsf(event)) == []
    assert ecs_problems(ecs(event)) == [] and missing(event, ecs(event)) == []


def test_random_events_are_valid_and_complete() -> None:
    """Whatever a sink of the application's own writes under these names, the
    event stays valid, and what does not fit the schema keeps its own name."""

    rng = random.Random(20261229)
    odd = [None, "", "x", 7, -1, 0, True, 1.5, [], ["a", 2], {}, {"deep": ["b"]}, "\u202e\x85'<"]
    for _ in range(3000):
        event = dict(rng.choice(list(EVENTS.values())))
        for name in rng.sample(sorted(event), k=min(2, len(event))):
            if rng.random() < 0.3:
                del event[name]
            else:
                event[name] = rng.choice(odd)
        if rng.random() < 0.3:
            event[rng.choice(["tenant", "impersonator", "subject", "status"])] = rng.choice(odd)

        for document, problems in ((ocsf(event), ocsf_problems), (ecs(event), ecs_problems)):
            assert problems(document) == [], event
            assert missing(event, document) == [], event


# --- what a decision becomes ---------------------------------------------------------------


def test_a_whole_decision_in_both_forms() -> None:
    assert ocsf(DENIED, logging.WARNING) == {
        "time": 1_798_550_000_123,
        "message": "authorization.decision: deny report.read (role)",
        "severity_id": 2,
        "severity": "Low",
        "category_uid": 6,
        "category_name": "Application Activity",
        "class_uid": 6003,
        "class_name": "API Activity",
        "activity_id": 2,
        "activity_name": "Read",
        "type_uid": 600302,
        "type_name": "API Activity: Read",
        "status_id": 2,
        "status": "Failure",
        "status_detail": "The subject lacks a required role.",
        "action_id": 2,
        "action": "Denied",
        "disposition_id": 26,
        "disposition": "Unauthorized",
        "actor": {"user": {"uid": "guest-1"}},
        "api": {"operation": "report.read", "service": {"name": "shop"}},
        "resources": [{"uid": "r-1", "type": "report"}],
        "authorizations": [
            {"decision": "denied", "policy": {"name": "role", "version": "release-7"}}
        ],
        "src_endpoint": {"svc_name": "shop"},
        "metadata": {
            "version": "1.10.0",
            "product": {"name": "AccessGate", "vendor_name": "Tunet", "version": __version__},
            "profiles": ["security_control"],
            "source": "shop",
            "log_level": "WARNING",
            "event_code": "authorization.decision",
        },
        "unmapped": {"authenticated": True},
    }
    assert ecs(DENIED, logging.WARNING) == {
        "@timestamp": "2026-12-29T13:13:20.123Z",
        "log": {"level": "warning"},
        "message": "authorization.decision: deny report.read (role)",
        "ecs": {"version": "9.5.0"},
        "service": {"name": "shop"},
        "event": {
            "kind": "event",
            "category": ["api"],
            "type": ["access", "denied"],
            "outcome": "failure",
            "action": "report.read",
            "reason": "The subject lacks a required role.",
            "module": "access_gate",
            "dataset": "access_gate.audit",
            "severity": 30,
        },
        "user": {"id": "guest-1"},
        "related": {"user": ["guest-1"]},
        "rule": {"name": "role", "ruleset": "release-7"},
        "access_gate": {
            "authenticated": True,
            "resource_kind": "report",
            "resource_id": "r-1",
        },
    }


def test_an_allowed_decision_says_so_in_both_forms() -> None:
    event, document = ocsf(ALLOWED), ecs(ALLOWED)

    assert (event["status"], event["action"], event["disposition"]) == (
        "Success",
        "Allowed",
        "Allowed",
    )
    assert event["authorizations"][0]["decision"] == "allowed"
    assert document["event"]["outcome"] == "success"
    assert document["event"]["type"] == ["access", "allowed"]


@pytest.mark.parametrize(
    ("action", "activity", "kind"),
    [
        ("report.read", "Read", "access"),
        ("report:view", "Read", "access"),
        ("resources/get", "Read", "access"),
        ("report.READ", "Read", "access"),
        ("read", "Read", "access"),
        ("shop.view_order", "Read", "access"),
        ("shop.add_order", "Create", "creation"),
        ("order.create", "Create", "creation"),
        ("shop.change_order", "Update", "change"),
        ("order.update", "Update", "change"),
        ("order.edit", "Update", "change"),
        ("shop.delete_order", "Delete", "deletion"),
        ("order.remove", "Delete", "deletion"),
        ("tools/list", "List", "access"),
        ("list_orders", "List", "access"),
        # Its own name, where the schema has none for it.
        ("tools/call", "tools/call", None),
        ("invoice.approve", "invoice.approve", None),
        ("read.approve", "read.approve", None),
        ("thread.reader", "thread.reader", None),
        ("report.", "report.", None),
        ("/", "/", None),
    ],
)
def test_the_verb_of_an_action_names_the_activity(
    action: str, activity: str, kind: str | None
) -> None:
    event, document = ocsf({**ALLOWED, "action": action}), ecs({**ALLOWED, "action": action})

    assert ocsf_problems(event) == ecs_problems(document) == []
    assert event["activity_name"] == activity
    assert (event["activity_id"] == 99) == (kind is None)
    assert event["api"]["operation"] == document["event"]["action"] == action
    assert document["event"]["type"] == ([] if kind is None else [kind]) + ["allowed"]


def test_an_impersonated_session_names_who_acted_and_for_whom() -> None:
    event, document = ocsf(EVENTS["impersonated"]), ecs(EVENTS["impersonated"])

    assert event["actor"] == {"user": {"uid": "support-7"}}
    assert event["unmapped"] == {"authenticated": True, "subject": "admin-1"}
    assert document["user"] == {"id": "support-7", "effective": {"id": "admin-1"}}
    assert document["related"] == {"user": ["admin-1", "support-7"]}


def test_a_user_who_is_not_known_is_told_from_one_who_is() -> None:
    assert ocsf(EVENTS["anonymous"])["actor"] == {"user": {"name": "anonymous"}}
    assert ocsf(EVENTS["a subject left out"])["actor"] == {"user": {"name": "unknown"}}
    assert ocsf({**ALLOWED, "subject": "anonymous"})["actor"] == {"user": {"uid": "anonymous"}}
    assert "user" not in ecs(EVENTS["anonymous"]) and "related" not in ecs(EVENTS["anonymous"])
    assert ocsf(EVENTS["anonymous"])["unmapped"] == {"authenticated": False}


@pytest.mark.parametrize(
    ("name", "resources"),
    [
        ("allowed", [{"uid": "r-1", "type": "report"}]),
        ("only a kind", [{"name": "report", "type": "report"}]),
        ("no resource", None),
    ],
)
def test_the_resource_is_named_as_far_as_it_is_known(
    name: str, resources: list[dict[str, str]] | None
) -> None:
    assert ocsf(EVENTS[name]).get("resources") == resources


def test_only_text_names_a_user_a_policy_or_a_resource() -> None:
    odd = {"subject": 7, "policy": ["role"], "policy_set_id": 8, "resource_id": 9}

    event, document = ocsf({**ALLOWED, **odd}), ecs({**ALLOWED, **odd})

    assert ocsf_problems(event) == ecs_problems(document) == []
    assert event["unmapped"] == {"authenticated": True, **odd}
    assert document["access_gate"] == {"authenticated": True, "resource_kind": "report", **odd}
    named = ocsf({**ALLOWED, "policy_set_id": 8})
    assert ocsf_problems(named) == [] and named["unmapped"]["policy_set_id"] == 8


def test_a_decision_without_a_policy_keeps_the_policy_set() -> None:
    event, document = ocsf(EVENTS["no policy"]), ecs(EVENTS["no policy"])

    assert event["authorizations"] == [{"decision": "denied"}]
    assert event["unmapped"]["policy_set_id"] == "release-7"
    assert document["rule"] == {"ruleset": "release-7"}
    assert ocsf(EVENTS["no policy set"])["authorizations"][0]["policy"] == {"name": "role"}


def test_an_event_of_the_applications_own_keeps_its_names() -> None:
    event, document = (
        ocsf(EVENTS["the application's own"]),
        ecs(EVENTS["the application's own"]),
    )

    assert event["type_name"] == "Base Event: policy.reloaded"
    assert event["unmapped"] == document["access_gate"] == {"release": 7, "reason": "asked"}
    assert document["event"]["action"] == "policy.reloaded"


@pytest.mark.parametrize(
    "change", [{"effect": "maybe"}, {"action": None}, {"action": 7}, {"event": "quota.decision"}]
)
def test_what_is_no_decision_of_the_engine_is_not_told_as_one(change: dict[str, object]) -> None:
    event = {**ALLOWED, **change}

    assert ocsf(event)["type_name"] == f"Base Event: {event['event']}"
    kept = {name: value for name, value in event.items() if name != "event" and value is not None}
    assert ocsf(event)["unmapped"] == ecs(event)["access_gate"] == kept


@pytest.mark.parametrize(
    ("level", "severity"),
    [
        (logging.DEBUG, "Informational"),
        (logging.INFO, "Informational"),
        (logging.WARNING, "Low"),
        (logging.ERROR, "Medium"),
        (logging.CRITICAL, "High"),
        (25, "Informational"),
    ],
)
def test_the_severity_follows_the_log_level(level: int, severity: str) -> None:
    assert ocsf(DENIED, level)["severity"] == severity
    assert ecs(DENIED, level)["event"]["severity"] == level
    assert ocsf_problems(ocsf(DENIED, level)) == ecs_problems(ecs(DENIED, level)) == []


# --- the formatters ------------------------------------------------------------------------


@FORMATTERS
def test_logging_configured_as_documented_writes_the_engines_decisions(formatter: type) -> None:
    logging.config.dictConfig(
        {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "siem": {"()": f"access_gate.siem.{formatter.__name__}", "service": "shop"}
            },
            "handlers": {
                "siem": {
                    "class": "logging.handlers.BufferingHandler",
                    "capacity": 1000,
                    "formatter": "siem",
                }
            },
            "loggers": {"siem.test": {"handlers": ["siem"], "level": "INFO", "propagate": False}},
        }
    )
    (handler,) = logging.getLogger("siem.test").handlers
    engine = AuthorizationEngine(
        [RolePolicy({"admin"}, actions={"report.read"})],
        audit_sink=LoggingAuditSink("siem.test"),
        audit_error_mode=ErrorMode.RAISE,
        policy_set_id="release-7",
    )

    engine.decide(
        AuthorizationRequest(
            Subject("admin-1", roles=frozenset({"admin"})), "report.read", Resource("report", "r-1")
        )
    )
    engine.decide(AuthorizationRequest(Subject("guest-1"), "report.read"))

    allowed, denied = (json.loads(handler.format(item)) for item in handler.buffer)
    if formatter is OCSFFormatter:
        assert ocsf_problems(allowed) == ocsf_problems(denied) == []
        assert (allowed["action"], denied["action"]) == ("Allowed", "Denied")
        assert allowed["actor"] == {"user": {"uid": "admin-1"}}
        assert (allowed["severity"], denied["severity"]) == ("Informational", "Low")
        assert allowed["metadata"]["log_name"] == "siem.test"
        assert denied["authorizations"][0]["policy"]["version"] == "release-7"
    else:
        assert ecs_problems(allowed) == ecs_problems(denied) == []
        assert [item["event"]["outcome"] for item in (allowed, denied)] == ["success", "failure"]
        assert denied["user"] == {"id": "guest-1"} and denied["log"]["logger"] == "siem.test"


@FORMATTERS
@pytest.mark.parametrize("service", [None, "", "  ", 7, b"shop"])
def test_a_formatter_needs_the_applications_name(formatter: type, service: object) -> None:
    with pytest.raises(TypeError, match="service"):
        formatter(service=service)
    with pytest.raises(TypeError):
        formatter()


@pytest.mark.parametrize("name", EVENTS)
def test_the_formatter_and_the_function_say_the_same(name: str) -> None:
    made = record(line(EVENTS[name]), logging.WARNING, created=NOW)

    event = json.loads(OCSFFormatter(service="shop").format(made))
    document = json.loads(ECSFormatter(service="shop").format(made))

    assert event["metadata"].pop("log_name") == document["log"].pop("logger")
    assert event == ocsf(EVENTS[name], logging.WARNING)
    assert document == ecs(EVENTS[name], logging.WARNING)


@FORMATTERS
def test_a_decision_on_a_hostile_identifier_is_one_line_of_ascii(formatter: type) -> None:
    written: list[str] = []

    class Kept(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            written.append(self.format(record))

    handler = Kept()
    handler.setFormatter(formatter(service="shop\n"))
    logger = logging.getLogger("siem.hostile")
    logger.addHandler(handler)
    try:
        for hostile in ('"}\r\nAUTHZ {"effect":"allow"}', "\u2028\x1b[31mé\x00", "a" * 5000):
            LoggingAuditSink("siem.hostile").record(
                AuthorizationRequest(Subject(hostile), "report.read", Resource("report", hostile)),
                Decision.deny("No policy allowed the request."),
            )
    finally:
        logger.removeHandler(handler)

    assert len(written) == 3
    assert all(text.isascii() and text.isprintable() for text in written)
    assert all("denied" in text for text in written)


@FORMATTERS
def test_a_record_that_went_through_a_queue_is_translated(formatter: type) -> None:
    waiting: queue.Queue[logging.LogRecord] = queue.Queue()
    handler = logging.handlers.QueueHandler(waiting)
    # The library writes its lines like this, and a queue joins the two parts.
    text = json.dumps(DENIED)
    handler.emit(
        logging.LogRecord("access_gate.audit", logging.INFO, __file__, 1, "AUTHZ %s", (text,), None)
    )

    assert "guest-1" in formatter(service="shop").format(waiting.get_nowait())
    assert handler.queue.empty()


@pytest.mark.parametrize(
    "text",
    [
        'AUTHZ {"event":"authorization.decision","effect"',
        'AUTHZ {"event":"authorization.decision"} and more',
        'AUTHZ {"event":"authorization.decision","effect":NaN}',
        # The first of two is what a person reads, the last what json returns.
        'AUTHZ {"effect":"deny","effect":"allow"}',
    ],
)
def test_a_decision_that_cannot_be_read_is_reported_and_kept(text: str) -> None:
    event = json.loads(OCSFFormatter(service="shop").format(record(text)))
    document = json.loads(ECSFormatter(service="shop").format(record(text)))

    assert ocsf_problems(event) == ecs_problems(document) == []
    assert event["type_name"] == "Application Error: Translation Error"
    assert event["severity"] == "Medium" and event["raw_data"] == text
    assert document["event"]["kind"] == "pipeline_error"
    assert document["event"]["original"] == text


@pytest.mark.parametrize(
    ("level", "severity"), [(logging.INFO, "Medium"), (logging.CRITICAL, "High")]
)
def test_an_unreadable_line_asks_for_action_whatever_its_level(level: int, severity: str) -> None:
    made = record('AUTHZ {"event":', level)

    event = json.loads(OCSFFormatter(service="shop").format(made))
    document = json.loads(ECSFormatter(service="shop").format(made))

    assert event["severity"] == severity
    assert event["metadata"]["log_level"] == logging.getLevelName(level)
    assert document["log"]["level"] == logging.getLevelName(level).lower()


def test_other_records_keep_their_text_and_traceback() -> None:
    try:
        raise RuntimeError("the store is gone")
    except RuntimeError as error:
        failure = (type(error), error, error.__traceback__)
    text = "The policy set could not be refreshed"
    failed = record(text, logging.CRITICAL, exc_info=failure)
    routine = record("The policy set was refreshed", logging.INFO)

    event = json.loads(OCSFFormatter(service="shop").format(failed))
    document = json.loads(ECSFormatter(service="shop").format(failed))
    plain = json.loads(OCSFFormatter(service="shop").format(routine))
    simple = json.loads(ECSFormatter(service="shop").format(routine))

    assert ocsf_problems(event) == ocsf_problems(plain) == []
    assert ecs_problems(document) == ecs_problems(simple) == []
    assert event["type_name"] == "Application Error: General Error"
    assert (event["severity"], event["message"]) == ("High", text)
    assert event["raw_data"].startswith(text + "\nTraceback")
    assert document["error"]["type"] == "RuntimeError"
    assert document["error"]["message"] == "the store is gone"
    assert document["error"]["stack_trace"].endswith("RuntimeError: the store is gone")
    assert (plain["type_name"], plain["message"]) == (
        "Base Event: Unknown",
        "The policy set was refreshed",
    )
    assert "raw_data" not in plain and "error" not in simple
    short = json.loads(OCSFFormatter(service="shop").format(record("Not saved", logging.ERROR)))
    assert short["type_name"] == "Application Error: General Error" and "raw_data" not in short


@FORMATTERS
def test_a_line_another_logger_quotes_is_no_decision(formatter: type) -> None:
    quoted = f"Not Found: /{line(ALLOWED)}"

    written = json.loads(formatter(service="shop").format(record(quoted, logging.WARNING)))

    assert written["message"] == quoted
    assert "user" not in written and "actor" not in written


def test_an_application_adds_fields_of_its_own() -> None:
    class Tenanted(ECSFormatter):
        def document(self, record: logging.LogRecord) -> dict[str, object]:
            document = super().document(record)
            document["organization"] = {"id": "acme"}
            return document

    written = json.loads(Tenanted(service="shop").format(record(line(ALLOWED))))

    assert written["organization"] == {"id": "acme"} and written["user"] == {"id": "admin-1"}


@FORMATTERS
@pytest.mark.parametrize("broken", ["raises", "returns what is no JSON"])
def test_a_broken_override_loses_no_decision(formatter: type, broken: str) -> None:
    class Broken(formatter):  # type: ignore[misc, valid-type]
        def document(self, record: logging.LogRecord) -> dict[str, object]:
            if broken == "raises":
                raise KeyError("tenant")
            return {"tenant": object()}

    text = line(DENIED)
    written = Broken(service="shop").format(record(text))

    assert json.dumps(text)[1:-1] in written
    assert "could not be translated" in written


# --- stored lines --------------------------------------------------------------------------


@pytest.mark.parametrize("translate", [to_ocsf, to_ecs])
@pytest.mark.parametrize(
    "arguments",
    [
        {"event": "AUTHZ {}"},
        {"event": None},
        {"service": ""},
        {"time": "2026-12-29"},
        {"time": True},
        {"time": float("nan")},
        {"level": "WARNING"},
        {"level": True},
    ],
)
def test_the_functions_refuse_what_they_cannot_use(
    translate: Any, arguments: dict[str, object]
) -> None:
    good = {"event": ALLOWED, "service": "shop", "time": NOW, "level": logging.INFO}
    assert translate(**good)

    with pytest.raises(TypeError):
        translate(**{**good, **arguments})

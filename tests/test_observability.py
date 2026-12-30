"""access_gate.observability: the logging, composite and metrics audit sinks."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from access_gate import (
    AuditSink,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    Resource,
    RolePolicy,
    Subject,
    observability,
)
from access_gate.observability import (
    CallbackMetricsSink,
    CompositeAuditSink,
    LoggingAuditSink,
    OpenTelemetryAuditSink,
    PrometheusAuditSink,
)

READ = "report.read"
ADMIN = Subject(
    "admin-1",
    roles=frozenset({"admin", "role-secret"}),
    attributes={"email": "subject-secret@example.com"},
)
GUEST = Subject("guest-1")
REPORT = Resource("report", "r-1", attributes={"owner": "resource-secret"})
ALLOW = Decision.allow("The subject has a required role.", policy="role")
DENY = Decision.deny("No policy allowed the request.")


def request(
    subject: Subject = ADMIN, action: str = READ, resource: Resource | None = REPORT
) -> AuthorizationRequest:
    return AuthorizationRequest(
        subject,
        action,
        resource,
        context={"ip": "context-secret"},
        action_attributes={"fields": "action-secret"},
    )


def engine(sink: AuditSink, **options: Any) -> AuthorizationEngine:
    return AuthorizationEngine([RolePolicy({"admin"}, actions={READ})], audit_sink=sink, **options)


def logged(caplog: pytest.LogCaptureFixture) -> list[tuple[int, dict[str, Any]]]:
    events = []
    for record in caplog.records:
        message = record.getMessage()
        assert message.startswith("AUTHZ {") and "\n" not in message
        events.append((record.levelno, json.loads(message.removeprefix("AUTHZ "))))
    return events


class Recorder:
    def __init__(self, name: str, calls: list[str], error: Exception | None = None) -> None:
        self.name, self.calls, self.error = name, calls, error

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.calls.append(self.name)
        if self.error is not None:
            raise self.error


def hide(monkeypatch: pytest.MonkeyPatch, package: str) -> None:
    """Make ``package`` fail to import, also where it is already loaded."""

    loaded = [name for name in sys.modules if name.split(".")[0] == package]
    for name in [package, *loaded]:
        monkeypatch.setitem(sys.modules, name, None)


# --- LoggingAuditSink ----------------------------------------------------------------------


def test_each_decision_is_one_line_of_compact_key_sorted_json(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="access_gate.audit")
    authorizer = engine(LoggingAuditSink(), policy_set_id="release-7")

    authorizer.decide(request())
    authorizer.decide(request(GUEST, resource=None))

    allowed, denied = caplog.records
    assert (allowed.name, allowed.levelno) == ("access_gate.audit", logging.INFO)
    assert allowed.getMessage() == (
        'AUTHZ {"action":"report.read","authenticated":true,"effect":"allow",'
        '"event":"authorization.decision","policy":"role","policy_set_id":"release-7",'
        '"reason":"The subject has a required role.","resource_id":"r-1",'
        '"resource_kind":"report","subject":"admin-1"}'
    )
    assert denied.levelno == logging.WARNING
    assert logged(caplog)[1][1] == {
        "action": "report.read",
        "authenticated": True,
        "effect": "deny",
        "event": "authorization.decision",
        "policy": "role",
        "policy_set_id": "release-7",
        "reason": "The subject lacks a required role.",
        "resource_id": None,
        "resource_kind": None,
        "subject": "guest-1",
    }


def test_a_decision_without_a_policy_or_a_resource_identifier_logs_null(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")
    anonymous = Subject("", authenticated=False)

    LoggingAuditSink().record(request(anonymous, resource=Resource("report")), DENY)

    (level, event), = logged(caplog)
    assert level == logging.WARNING
    assert event["policy"] is None
    assert (event["resource_kind"], event["resource_id"]) == ("report", None)
    assert (event["subject"], event["authenticated"]) == ("", False)
    assert "policy_set_id" not in event


def test_the_subject_identifier_can_be_left_out(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")

    LoggingAuditSink(include_subject=False).record(request(), ALLOW)

    (_, event), = logged(caplog)
    assert "subject" not in event
    assert "admin-1" not in caplog.records[0].getMessage()
    assert event["authenticated"] is True


def test_a_decision_in_an_impersonated_session_names_the_impersonator(
    caplog: pytest.LogCaptureFixture,
) -> None:
    evidence = {
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
        "subject_identifier": ADMIN.identifier,
        "impersonator": "staff-7\n\x1b[31m",
        "impersonation_expires_at": 900.0,
    }
    impersonated = AuthorizationRequest(
        ADMIN, READ, REPORT, context={"session_assurance": evidence}
    )
    own = AuthorizationRequest(
        ADMIN, READ, REPORT, context={"session_assurance": {**evidence, "impersonator": None}}
    )

    with caplog.at_level(logging.INFO, logger="access_gate.audit"):
        LoggingAuditSink().record(impersonated, ALLOW)
        LoggingAuditSink().record(own, ALLOW)
        LoggingAuditSink(include_subject=False).record(impersonated, ALLOW)

    (_, first), (_, second), (_, third) = logged(caplog)
    assert first["impersonator"] == "staff-7" and first["subject"] == ADMIN.identifier
    assert "impersonator" not in second
    assert "impersonator" not in third and "subject" not in third


def test_the_sink_reads_the_evidence_where_the_policy_does(
    caplog: pytest.LogCaptureFixture,
) -> None:
    evidence = {
        "schema": "session-armor.assurance/v1",
        "status": "trusted",
        "subject_identifier": ADMIN.identifier,
        "impersonator": "staff-7",
        "impersonation_expires_at": 900.0,
    }
    moved = AuthorizationRequest(ADMIN, READ, REPORT, context={"armor": evidence})

    with caplog.at_level(logging.INFO, logger="access_gate.audit"):
        LoggingAuditSink().record(moved, ALLOW)
        LoggingAuditSink(session_context_key="armor").record(moved, ALLOW)

    (_, default), (_, named) = logged(caplog)
    assert "impersonator" not in default and named["impersonator"] == "staff-7"
    for wrong in ("", 5, None):
        with pytest.raises(TypeError, match="session_context_key"):
            LoggingAuditSink(session_context_key=wrong)  # type: ignore[arg-type]


def test_attributes_roles_context_and_other_metadata_are_never_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")
    decision = Decision.allow(
        "Allowed.",
        policy="role",
        metadata={"policy_set_id": "release-7", "evaluation": {"left": "metadata-secret"}},
    )

    LoggingAuditSink().record(request(), decision)

    message = caplog.records[0].getMessage()
    assert "secret" not in message
    assert sorted(logged(caplog)[0][1]) == [
        "action",
        "authenticated",
        "effect",
        "event",
        "policy",
        "policy_set_id",
        "reason",
        "resource_id",
        "resource_kind",
        "subject",
    ]


@pytest.mark.parametrize("rows", ["all", "some", "none"])
def test_a_list_says_how_much_of_it_there_is(rows: str, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")
    decision = Decision.allow("Listed.", policy="access_gate.filter", metadata={"rows": rows})

    LoggingAuditSink().record(request(resource=Resource("report")), decision)

    ((_, event),) = logged(caplog)
    assert (event["rows"], event["resource_kind"], event["resource_id"]) == (rows, "report", None)


@pytest.mark.parametrize(
    ("policy", "rows"),
    [
        # What another policy calls "rows" is its own affair.
        ("role", "all"),
        (None, "all"),
        ("access_gate.filter", "metadata-secret"),
        ("access_gate.filter", ("all",)),
        ("access_gate.filter", {"all": "metadata-secret"}),
        ("access_gate.filter", None),
    ],
)
def test_other_metadata_named_rows_are_not_logged(
    policy: str | None, rows: object, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")

    LoggingAuditSink().record(
        request(), Decision.allow("Listed.", policy=policy, metadata={"rows": rows})
    )

    assert "rows" not in logged(caplog)[0][1]
    assert "secret" not in caplog.records[0].getMessage()


def test_a_policy_set_id_that_is_not_a_string_is_not_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")
    decision = Decision.allow("Allowed.", metadata={"policy_set_id": {"nested": "metadata-secret"}})

    LoggingAuditSink().record(request(), decision)

    assert "policy_set_id" not in logged(caplog)[0][1]
    assert "secret" not in caplog.records[0].getMessage()


def test_a_hostile_identifier_cannot_forge_or_break_a_log_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")
    forged = 'AUTHZ {"effect":"allow","subject":"admin-1"}'
    subject = Subject(
        f"guest\r\n{forged}\x00\x1b[31mred\x1b[0m\x1b]0;title\x07\x9b2Jend\u2028x\x7f"
    )
    resource = Resource("re\tport\x1b", "r\x85-1\x1b]8;;http://evil\x1b\\link\x1b]0;kept")
    decision = Decision.deny("Denied.\nAUTHZ {}", policy="tenant\x1b[1mboundary")

    LoggingAuditSink().record(request(subject, "report.\nread", resource), decision)

    message = caplog.records[0].getMessage()
    assert message.count("AUTHZ ") == 3
    assert message.startswith("AUTHZ {") and message.isascii() and message.isprintable()
    (_, event), = logged(caplog)
    assert event["subject"] == f"guest{forged}redendx"
    assert event["action"] == "report.read"
    assert (event["resource_kind"], event["resource_id"]) == ("report", "r-1link]0;kept")
    assert (event["policy"], event["reason"]) == ("tenantboundary", "Denied.AUTHZ {}")
    assert event["effect"] == "deny"


def _cleaned(value: str) -> str:
    """What a logged string is by definition, the equivalence oracle."""

    examined = value[: observability._MAX_EXAMINED_CHARS]
    examined = observability._ANSI_ESCAPE_SEQUENCE.sub("", examined)
    examined = observability._CONTROL_CHARACTER.sub("", examined)
    return examined[: observability.MAX_LOGGED_STRING_CHARS]


def test_every_character_that_must_not_be_logged_is_removed() -> None:
    # Text that is all printable is taken as it is, so no such character may be.
    for character in map(chr, range(sys.maxunicode + 1)):
        assert observability._loggable(character) == _cleaned(character), ascii(character)


@settings(max_examples=500, deadline=None)
@given(
    st.lists(
        st.text(max_size=5)
        | st.sampled_from(["\x1b[31m", "\x9b", "\x1b]0;x\x07", "m", "\n", "a" * 450]),
        max_size=12,
    ).map("".join)
)
def test_logged_text_matches_its_definition(value: str) -> None:
    assert observability._loggable(value) == _cleaned(value)


def test_every_logged_string_is_cut_to_500_characters(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="access_gate.audit")
    subject = Subject("s" * 100_000)
    resource = Resource("k" * 501, "\x1b[0m" * 2_000 + "i" * 600)
    decision = Decision.allow("r" * 9_000, policy="p" * 501, metadata={"policy_set_id": "x" * 999})

    LoggingAuditSink().record(request(subject, "a" * 501, resource), decision)

    (_, event), = logged(caplog)
    lengths = {key: len(value) for key, value in event.items() if isinstance(value, str)}
    assert lengths == {
        "action": 500,
        "effect": 5,
        "event": 22,
        "policy": 500,
        "policy_set_id": 500,
        "reason": 500,
        # Only the start of a value is examined, and it was all escape sequences.
        "resource_id": 0,
        "resource_kind": 500,
        "subject": 500,
    }
    assert len(caplog.records[0].getMessage()) < 4_000


def test_nothing_is_rendered_when_the_logger_is_not_enabled_for_the_level(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object, **kwargs: object) -> str:
        raise AssertionError("the decision was rendered")

    caplog.set_level(logging.WARNING, logger="access_gate.audit")
    monkeypatch.setattr(observability._ENCODER, "encode", fail)
    sink = LoggingAuditSink()

    sink.record(request(), ALLOW)

    assert caplog.records == []
    with pytest.raises(AssertionError, match="rendered"):
        sink.record(request(), DENY)


def test_the_logger_name_and_levels_can_be_chosen(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="app.security")
    sink = LoggingAuditSink("app.security", allow_level=logging.DEBUG, deny_level=logging.ERROR)

    sink.record(request(), ALLOW)
    sink.record(request(), DENY)

    assert [(record.name, record.levelno) for record in caplog.records] == [
        ("app.security", logging.DEBUG),
        ("app.security", logging.ERROR),
    ]


@pytest.mark.parametrize(
    "options",
    [
        {"logger_name": ""},
        {"logger_name": logging.getLogger("x")},
        {"allow_level": "INFO"},
        {"deny_level": True},
        {"include_subject": "no"},
    ],
)
def test_the_logging_sink_refuses_invalid_options(options: dict[str, Any]) -> None:
    with pytest.raises(TypeError):
        LoggingAuditSink(**options)


# --- CompositeAuditSink --------------------------------------------------------------------


def test_the_composite_calls_every_sink_in_order() -> None:
    calls: list[str] = []
    sink = CompositeAuditSink(Recorder("first", calls), Recorder("second", calls))

    decision = engine(sink).decide(request())

    assert decision.allowed
    assert calls == ["first", "second"]
    assert len(sink.sinks) == 2


def test_the_composite_calls_every_sink_and_then_raises_the_first_error() -> None:
    calls: list[str] = []
    first_error, second_error = RuntimeError("first failed"), ValueError("second failed")
    sink = CompositeAuditSink(
        Recorder("a", calls),
        Recorder("b", calls, first_error),
        Recorder("c", calls, second_error),
        Recorder("d", calls),
    )

    with pytest.raises(RuntimeError) as raised:
        sink.record(request(), ALLOW)

    assert raised.value is first_error
    assert calls == ["a", "b", "c", "d"]


def test_the_engine_applies_its_audit_error_mode_to_a_failing_composite() -> None:
    calls: list[str] = []
    sink = CompositeAuditSink(Recorder("a", calls, OSError("disk full")), Recorder("b", calls))

    denied = engine(sink).decide(request())
    ignored = engine(sink, audit_error_mode=ErrorMode.IGNORE).decide(request())

    assert (denied.allowed, denied.policy) == (False, "access_gate.audit")
    assert denied.metadata["error_type"] == "OSError"
    assert ignored.allowed
    assert calls == ["a", "b", "a", "b"]


def test_a_sink_that_returns_a_value_counts_as_failed_in_a_composite() -> None:
    calls: list[str] = []
    started: list[Any] = []

    class AsyncSink:
        async def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            raise AssertionError("never awaited")  # pragma: no cover

    class StartedSink(AsyncSink):
        def record(self, request: AuthorizationRequest, decision: Decision) -> Any:
            started.append(AsyncSink().record(request, decision))
            return started[-1]

    class TruthySink:
        def record(self, request: AuthorizationRequest, decision: Decision) -> Any:
            return True

    with pytest.raises(TypeError, match="An audit sink returned an invalid value."):
        CompositeAuditSink(StartedSink(), Recorder("after", calls)).record(request(), ALLOW)
    with pytest.raises(TypeError, match="An audit sink returned an invalid value."):
        CompositeAuditSink(TruthySink()).record(request(), ALLOW)

    assert calls == ["after"]
    # The coroutine was closed, so it is not reported as never awaited.
    assert started[0].cr_frame is None


def test_the_composite_refuses_no_sinks_and_objects_that_are_not_sinks() -> None:
    class NotCallable:
        record = "not a method"

    with pytest.raises(ValueError, match="at least one sink"):
        CompositeAuditSink()
    with pytest.raises(TypeError, match="callable record"):
        CompositeAuditSink(Recorder("a", []), object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="callable record"):
        CompositeAuditSink(NotCallable())  # type: ignore[arg-type]


# --- CallbackMetricsSink -------------------------------------------------------------------


def test_the_callback_receives_effect_action_and_policy() -> None:
    seen: list[tuple[str, str, str]] = []
    authorizer = engine(CallbackMetricsSink(lambda *labels: seen.append(labels)))

    authorizer.decide(request())
    authorizer.decide(request(GUEST))
    authorizer.decide(request(GUEST, "report.delete"))
    CallbackMetricsSink(lambda *labels: seen.append(labels)).record(request(), DENY)

    assert seen == [
        ("allow", "report.read", "role"),
        ("deny", "report.read", "role"),
        ("deny", "report.delete", "access_gate.default_deny"),
        ("deny", "report.read", "none"),
    ]


def test_a_failing_callback_raises_so_the_engine_can_apply_its_error_mode() -> None:
    def fail(effect: str, action: str, policy: str) -> None:
        raise ConnectionError("metrics are down")

    sink = CallbackMetricsSink(fail)

    with pytest.raises(ConnectionError):
        sink.record(request(), ALLOW)
    assert engine(sink).decide(request()).policy == "access_gate.audit"


def test_the_callback_must_be_callable_and_synchronous() -> None:
    async def callback(effect: str, action: str, policy: str) -> None:
        raise AssertionError("never awaited")  # pragma: no cover

    with pytest.raises(TypeError, match="callable"):
        CallbackMetricsSink("counter")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="synchronous"):
        CallbackMetricsSink(callback).record(request(), ALLOW)


# --- PrometheusAuditSink -------------------------------------------------------------------


def test_the_prometheus_sink_counts_decisions_by_effect_action_and_policy() -> None:
    prometheus_client = pytest.importorskip("prometheus_client")
    registry = prometheus_client.CollectorRegistry()
    authorizer = engine(PrometheusAuditSink(registry=registry))

    authorizer.decide(request())
    authorizer.decide(request())
    authorizer.decide(request(GUEST))
    PrometheusAuditSink(registry=registry, name="other_decisions").record(request(), DENY)

    def value(name: str, effect: str, policy: str) -> float | None:
        labels = {"effect": effect, "action": READ, "policy": policy}
        sample: float | None = registry.get_sample_value(name, labels)
        return sample

    assert value("access_gate_decisions_total", "allow", "role") == 2.0
    assert value("access_gate_decisions_total", "deny", "role") == 1.0
    assert value("other_decisions_total", "deny", "none") == 1.0
    label_names = {
        label
        for metric in registry.collect()
        for sample in metric.samples
        for label in sample.labels
    }
    assert label_names == {"effect", "action", "policy"}
    assert "admin-1" not in prometheus_client.generate_latest(registry).decode()


def test_the_prometheus_sink_uses_the_default_registry_when_none_is_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prometheus_client = pytest.importorskip("prometheus_client")
    default = prometheus_client.CollectorRegistry()
    monkeypatch.setattr(prometheus_client, "REGISTRY", default)

    PrometheusAuditSink().record(request(), ALLOW)

    labels = {"effect": "allow", "action": READ, "policy": "role"}
    assert default.get_sample_value("access_gate_decisions_total", labels) == 1.0


def test_the_prometheus_sink_names_the_extra_when_the_client_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hide(monkeypatch, "prometheus_client")

    with pytest.raises(ImportError, match=r"pip install 'AccessGate\[prometheus\]'"):
        PrometheusAuditSink()


# --- OpenTelemetryAuditSink ----------------------------------------------------------------


@pytest.fixture
def reader() -> Iterator[Any]:
    metrics = pytest.importorskip("opentelemetry.sdk.metrics")
    export = pytest.importorskip("opentelemetry.sdk.metrics.export")
    memory = export.InMemoryMetricReader()
    provider = metrics.MeterProvider(metric_readers=[memory])
    memory.meter = provider.get_meter("tests")
    yield memory
    provider.shutdown()


def points(reader: Any) -> dict[str, dict[tuple[tuple[str, str], ...], int]]:
    data = reader.get_metrics_data()
    found: dict[str, dict[tuple[tuple[str, str], ...], int]] = {}
    for resource_metrics in data.resource_metrics if data is not None else []:
        for scope_metrics in resource_metrics.scope_metrics:
            for metric in scope_metrics.metrics:
                for point in metric.data.data_points:
                    key = tuple(sorted(point.attributes.items()))
                    found.setdefault(metric.name, {})[key] = point.value
    return found


def test_the_opentelemetry_sink_counts_decisions_by_effect_action_and_policy(
    reader: Any,
) -> None:
    authorizer = engine(OpenTelemetryAuditSink(meter=reader.meter))

    authorizer.decide(request())
    authorizer.decide(request())
    authorizer.decide(request(GUEST))
    OpenTelemetryAuditSink(meter=reader.meter, name="other.decisions").record(request(), DENY)

    assert points(reader) == {
        "access_gate.decisions": {
            (("action", READ), ("effect", "allow"), ("policy", "role")): 2,
            (("action", READ), ("effect", "deny"), ("policy", "role")): 1,
        },
        "other.decisions": {(("action", READ), ("effect", "deny"), ("policy", "none")): 1},
    }


def test_the_opentelemetry_sink_uses_the_global_access_gate_meter_when_none_is_given(
    reader: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from opentelemetry import metrics

    asked: list[str] = []

    def get_meter(name: str) -> Any:
        asked.append(name)
        return reader.meter

    monkeypatch.setattr(metrics, "get_meter", get_meter)

    OpenTelemetryAuditSink().record(request(), ALLOW)

    assert asked == ["access_gate"]
    assert sum(points(reader)["access_gate.decisions"].values()) == 1


def test_the_opentelemetry_sink_records_nothing_and_does_not_fail_without_an_sdk() -> None:
    pytest.importorskip("opentelemetry.metrics")

    decision = engine(OpenTelemetryAuditSink(name="access_gate.unconfigured")).decide(request())

    assert decision.allowed


def test_the_opentelemetry_sink_names_the_extra_when_the_api_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hide(monkeypatch, "opentelemetry")

    with pytest.raises(ImportError, match=r"pip install 'AccessGate\[opentelemetry\]'"):
        OpenTelemetryAuditSink()


# --- the module ----------------------------------------------------------------------------


def test_every_sink_is_an_audit_sink_the_engine_accepts() -> None:
    sinks: list[AuditSink] = [
        LoggingAuditSink("access_gate.audit.unused"),
        CompositeAuditSink(Recorder("a", [])),
        CallbackMetricsSink(lambda effect, action, policy: None),
    ]

    for sink in sinks:
        assert engine(sink).decide(request()).allowed
    assert sorted(observability.__all__) == [
        "CallbackMetricsSink",
        "CompositeAuditSink",
        "LoggingAuditSink",
        "OpenTelemetryAuditSink",
        "PrometheusAuditSink",
    ]


def test_importing_the_module_imports_no_optional_dependency() -> None:
    source = str(Path(observability.__file__).parents[1])
    script = (
        "import sys\n"
        f"sys.path.insert(0, {source!r})\n"
        "import access_gate, access_gate.observability as observability\n"
        "observability.LoggingAuditSink()\n"
        "observability.CallbackMetricsSink(print)\n"
        "optional = ('cryptography', 'prometheus_client', 'opentelemetry')\n"
        "loaded = sorted(name for name in sys.modules if name.split('.')[0] in optional)\n"
        "raise SystemExit(f'loaded {loaded}' if loaded else 0)\n"
    )

    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=False
    )

    assert (result.returncode, result.stderr) == (0, "")

"""Ready-made audit sinks: a log line, a metric, or several sinks at once.

Pass one to the engine::

    from access_gate import AuthorizationEngine
    from access_gate.observability import (
        CompositeAuditSink,
        LoggingAuditSink,
        PrometheusAuditSink,
    )

    engine = AuthorizationEngine(
        policies,
        audit_sink=CompositeAuditSink(LoggingAuditSink(), PrometheusAuditSink()),
    )

The engine calls ``record()`` for every final decision. A sink here lets a real
failure propagate, and the engine's ``audit_error_mode`` decides what that means
for the request: by default a decision that could not be audited is a denial.

**Metric labels are limited to effect, action and policy.** A metrics system
keeps one time series for every combination of label values, for as long as the
process lives. The effect is ``allow`` or ``deny``, and the actions and policy
names are a small set fixed by the application's code and policies, so these
three stay bounded. Subjects and resources are unbounded and personal: as
labels they would grow without limit and copy personal data into a system that
is not built to protect or delete it. They must never become metric labels. Use
:class:`LoggingAuditSink` when a record has to name who did what. For the same
reason, keep action names fixed in code and never build one from request data.

``prometheus_client`` and ``opentelemetry`` are optional. They are imported
only when their sink is created (``pip install 'AccessGate[prometheus]'`` or
``'AccessGate[opentelemetry]'``).
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from inspect import isawaitable
from typing import TYPE_CHECKING

from .policies import SESSION_ASSURANCE_CONTEXT_KEY, impersonator
from .protocols import AuditSink
from .types import (
    _EXTENTS,
    _FILTER_POLICY,
    _STATES,
    AuthorizationRequest,
    Decision,
    _plain_text,
)

if TYPE_CHECKING:
    from opentelemetry.metrics import Meter
    from prometheus_client import CollectorRegistry

__all__ = [
    "CallbackMetricsSink",
    "CompositeAuditSink",
    "LoggingAuditSink",
    "OpenTelemetryAuditSink",
    "PrometheusAuditSink",
]

DECISION_EVENT = "authorization.decision"
LOG_PREFIX = "AUTHZ "
#: The most characters of any one string that reach a log line.
MAX_LOGGED_STRING_CHARS = 500
#: The most names of changed attributes that reach a log line.
MAX_LOGGED_NAMES = 100
#: The policy label of a decision that names no policy.
NO_POLICY_LABEL = "none"

# Only this much of a value is examined, so a huge identifier costs little.
_MAX_EXAMINED_CHARS = 8 * MAX_LOGGED_STRING_CHARS
# CSI sequences such as colours ("ESC [ 31 m") and OSC sequences such as a
# window title: the whole sequence goes, not only its escape character. A
# sequence that never ends loses only its control characters below, so it
# cannot be used to hide the rest of a value.
_ANSI_ESCAPE_SEQUENCE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
)
# C0 and C1 controls, DEL, and the two Unicode line separators.
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# ASCII-only JSON: whatever is left in a value is escaped, never raw.
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"))


def _loggable(value: str) -> str:
    """Return ``value`` without control characters, bounded in length."""

    examined = value[:_MAX_EXAMINED_CHARS]
    if examined.isprintable():
        # Neither a control character nor the escape that starts a sequence is.
        return examined[:MAX_LOGGED_STRING_CHARS]
    without_sequences = _ANSI_ESCAPE_SEQUENCE.sub("", examined)
    return _CONTROL_CHARACTER.sub("", without_sequences)[:MAX_LOGGED_STRING_CHARS]


def _labels(request: AuthorizationRequest, decision: Decision) -> tuple[str, str, str]:
    """The only three facts of a decision that may label a metric.

    Plain text: a metrics library calls ``str()``, which gives a member of a
    text enum another name than its text.
    """

    policy = decision.policy or NO_POLICY_LABEL
    return (decision.effect.value, _plain_text(request.action), _plain_text(policy))


def _level(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        # A level name would fail on every decision instead of once here.
        raise TypeError(f"{name} must be an integer logging level such as logging.INFO.")
    return value


def _changed_names(request: AuthorizationRequest) -> list[str]:
    changed = request.action_attributes.get("changed")
    if not isinstance(changed, tuple):
        return []
    names = [_loggable(name) for name in changed[:MAX_LOGGED_NAMES] if isinstance(name, str)]
    # Whoever reads the line has to see that there is more.
    return names if len(changed) <= MAX_LOGGED_NAMES else [*names, "..."]


class LoggingAuditSink:
    """Write one log line for each decision: ``AUTHZ`` and a compact JSON object.

    The object holds ``event``, ``effect``, ``action``, ``subject`` (the subject
    identifier), ``authenticated``, ``resource_kind``, ``resource_id``,
    ``policy``, ``reason`` and, when the engine has one, ``policy_set_id``. Its
    keys are sorted. Roles, attributes, context and all other metadata are never
    logged. With ``include_subject=False`` the subject identifier is left out.

    For a list that a subject gets (``engine.enforce_filter()``) the object also
    holds ``rows``: whether the filter lets through ``all``, ``some`` or
    ``none`` of the resources.

    For a write (``engine.authorize_write()``) it also holds
    ``resource_state``: whether the decision is about the resource as it was
    ``stored`` or as it is ``written``. For what is written, ``changed`` has the
    names of what the write changes, never the values. After 100 names it ends
    with ``"..."``.

    When SessionArmor's evidence in the request context says the session is
    impersonated, the object also holds ``impersonator``: the subject of the
    person who made the request in the user's place. It follows
    ``include_subject`` too. If your ``SessionAssurancePolicy`` reads the
    evidence from another ``context_key``, give the same key here as
    ``session_context_key``.

    Control characters, newlines and terminal escape sequences are removed from
    every string and each is cut to 500 characters, so an identifier chosen by an
    attacker cannot forge or break a log line. Nothing is rendered when the
    logger is not enabled for the level.
    """

    def __init__(
        self,
        logger_name: str = "access_gate.audit",
        *,
        allow_level: int = logging.INFO,
        deny_level: int = logging.WARNING,
        include_subject: bool = True,
        session_context_key: str = SESSION_ASSURANCE_CONTEXT_KEY,
    ) -> None:
        if not isinstance(logger_name, str) or not logger_name:
            raise TypeError("logger_name must be a non-empty string.")
        if not isinstance(include_subject, bool):
            raise TypeError("include_subject must be a boolean.")
        if not isinstance(session_context_key, str) or not session_context_key:
            raise TypeError("session_context_key must be a non-empty string.")
        self._session_context_key = session_context_key
        self._logger = logging.getLogger(logger_name)
        self._allow_level = _level(allow_level, "allow_level")
        self._deny_level = _level(deny_level, "deny_level")
        self._include_subject = include_subject

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        level = self._allow_level if decision.allowed else self._deny_level
        if not self._logger.isEnabledFor(level):
            return
        resource = request.resource
        event: dict[str, object] = {
            "event": DECISION_EVENT,
            "effect": decision.effect.value,
            "action": _loggable(request.action),
            "authenticated": request.subject.authenticated,
            "resource_kind": None if resource is None else _loggable(resource.kind),
            "resource_id": (
                None
                if resource is None or resource.identifier is None
                else _loggable(resource.identifier)
            ),
            "policy": None if decision.policy is None else _loggable(decision.policy),
            "reason": _loggable(decision.reason),
        }
        if self._include_subject:
            event["subject"] = _loggable(request.subject.identifier)
            acting = impersonator(request, context_key=self._session_context_key)
            if acting is not None:
                event["impersonator"] = _loggable(acting)
        policy_set_id = decision.metadata.get("policy_set_id")
        if isinstance(policy_set_id, str):
            event["policy_set_id"] = _loggable(policy_set_id)
        rows = decision.metadata.get("rows") if decision.policy == _FILTER_POLICY else None
        if isinstance(rows, str) and rows in _EXTENTS:
            event["rows"] = rows
        state = decision.metadata.get("resource_state")
        if isinstance(state, str) and state in _STATES:
            event["resource_state"] = state
            names = _changed_names(request)
            if names:
                event["changed"] = names
        self._logger.log(level, "%s%s", LOG_PREFIX, _ENCODER.encode(event))


class CompositeAuditSink:
    """Send every decision to several sinks.

    Each sink is called in the order given, even when an earlier one raises.
    The first exception is then raised again, so the engine's
    ``audit_error_mode`` still applies. A sink that returns anything but
    ``None``, such as an ``async`` ``record`` that was never awaited, counts as
    failed, as it does when the engine calls it directly.
    """

    def __init__(self, *sinks: AuditSink) -> None:
        if not sinks:
            raise ValueError("CompositeAuditSink needs at least one sink.")
        for sink in sinks:
            if not callable(getattr(sink, "record", None)):
                raise TypeError("Every sink must have a callable record(request, decision).")
        self._sinks = sinks

    @property
    def sinks(self) -> tuple[AuditSink, ...]:
        return self._sinks

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        first_error: Exception | None = None
        for sink in self._sinks:
            try:
                # A sink is declared to return None; one that does not is caught here.
                result: object = sink.record(request, decision)  # type: ignore[func-returns-value]
                if result is not None:
                    _close_awaitable(result)
                    raise TypeError("An audit sink returned an invalid value.")
            except Exception as error:
                if first_error is None:
                    first_error = error
        if first_error is not None:
            raise first_error


class CallbackMetricsSink:
    """Call ``callback(effect, action, policy)`` for each decision.

    ``effect`` is ``"allow"`` or ``"deny"``, and ``policy`` is the name of the
    deciding policy or ``"none"``. This is the hook for any metrics system that
    has no sink of its own here. The callback must be synchronous.
    """

    def __init__(self, callback: Callable[[str, str, str], object]) -> None:
        if not callable(callback):
            raise TypeError("callback must be callable as callback(effect, action, policy).")
        self._callback = callback

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        result = self._callback(*_labels(request, decision))
        if isawaitable(result):
            _close_awaitable(result)
            raise TypeError("A metrics callback must be synchronous.")


class PrometheusAuditSink:
    """Count decisions in a ``prometheus_client`` counter.

    The counter has the labels ``effect``, ``action`` and ``policy``. Prometheus
    adds ``_total`` to a counter's name, so the default is exported as
    ``access_gate_decisions_total``. With no ``registry`` the default registry
    is used. A registry holds one counter of a name: create the sink once.
    """

    def __init__(
        self,
        *,
        registry: CollectorRegistry | None = None,
        name: str = "access_gate_decisions",
    ) -> None:
        try:
            from prometheus_client import REGISTRY, Counter
        except ImportError as error:
            raise ImportError(
                "PrometheusAuditSink needs the prometheus_client package. "
                "Install it with: pip install 'AccessGate[prometheus]'"
            ) from error
        self._counter = Counter(
            name,
            "Authorization decisions by effect, action and deciding policy.",
            ("effect", "action", "policy"),
            registry=REGISTRY if registry is None else registry,
        )

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        effect, action, policy = _labels(request, decision)
        self._counter.labels(effect=effect, action=action, policy=policy).inc()


class OpenTelemetryAuditSink:
    """Count decisions in an OpenTelemetry counter.

    Each decision adds 1 with the attributes ``effect``, ``action`` and
    ``policy``. With no ``meter``, the meter ``access_gate`` of the global meter
    provider is used, which records nothing until the application configures
    the OpenTelemetry SDK.
    """

    def __init__(self, *, meter: Meter | None = None, name: str = "access_gate.decisions") -> None:
        try:
            from opentelemetry import metrics
        except ImportError as error:
            raise ImportError(
                "OpenTelemetryAuditSink needs the opentelemetry-api package. "
                "Install it with: pip install 'AccessGate[opentelemetry]'"
            ) from error
        selected = metrics.get_meter("access_gate") if meter is None else meter
        self._counter = selected.create_counter(
            name,
            unit="{decision}",
            description="Authorization decisions by effect, action and deciding policy.",
        )

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        effect, action, policy = _labels(request, decision)
        self._counter.add(1, {"effect": effect, "action": action, "policy": policy})


def _close_awaitable(value: object) -> None:
    close = getattr(value, "close", None)
    if isawaitable(value) and callable(close):
        close()

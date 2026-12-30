"""Write decisions in the two forms security tools read: OCSF and ECS.

``LoggingAuditSink`` writes a decision as ``AUTHZ`` and a JSON object with
names of its own. A SIEM can store such a line, but its rules, dashboards and
joins are written for a common schema. Each formatter here writes the
decisions in one:

* :class:`OCSFFormatter`: the Open Cybersecurity Schema Framework.
* :class:`ECSFormatter`: the Elastic Common Schema.

They are formatters of the standard ``logging`` module, for the handler of the
logger the sink writes to, and need no other package::

    LOGGING = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "siem": {"()": "access_gate.siem.OCSFFormatter", "service": "shop"},
        },
        "handlers": {
            "siem": {"class": "logging.StreamHandler", "formatter": "siem"},
        },
        "loggers": {
            "access_gate.audit": {"handlers": ["siem"], "level": "INFO", "propagate": False},
        },
    }

No field with a value is left out: one the schema has no place for is under
``unmapped`` (OCSF) or ``access_gate`` (ECS), with its own name.
"""

from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .observability import DECISION_EVENT, LOG_PREFIX

__all__ = [
    "ECS_VERSION",
    "OCSF_VERSION",
    "ECSFormatter",
    "OCSFFormatter",
    "to_ecs",
    "to_ocsf",
]

#: The version of the Open Cybersecurity Schema Framework the events follow.
OCSF_VERSION = "1.10.0"
#: The version of the Elastic Common Schema the events follow.
ECS_VERSION = "9.5.0"

PRODUCT = "AccessGate"
VENDOR = "Tunet"
NAMESPACE = "access_gate"

_UNREADABLE = "An audit event could not be translated."

# What an action does, by the verb its last part begins with: "report.read",
# "resources/read" and Django's "shop.view_order" read. OCSF has a number for
# these five, and ECS a type.
_ACTIVITIES: dict[str, tuple[int, str, str]] = {
    "create": (1, "Create", "creation"),
    "add": (1, "Create", "creation"),
    "read": (2, "Read", "access"),
    "view": (2, "Read", "access"),
    "get": (2, "Read", "access"),
    "update": (3, "Update", "change"),
    "change": (3, "Update", "change"),
    "edit": (3, "Update", "change"),
    "delete": (4, "Delete", "deletion"),
    "remove": (4, "Delete", "deletion"),
    "list": (5, "List", "access"),
}
_SEPARATOR = re.compile(r"[.:/]")

_ALLOWED: dict[str, object] = {
    "status_id": 1,
    "status": "Success",
    "action_id": 1,
    "action": "Allowed",
    "disposition_id": 1,
    "disposition": "Allowed",
}
_DENIED: dict[str, object] = {
    "status_id": 2,
    "status": "Failure",
    "action_id": 2,
    "action": "Denied",
    "disposition_id": 26,
    "disposition": "Unauthorized",
}


def _once(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """No sink writes a name twice, and ``json`` would keep the last value."""

    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("The event has a duplicate name.")
    return found


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _without_nothing(fields: Mapping[str, object]) -> dict[str, object]:
    return {name: value for name, value in fields.items() if value not in (None, {}, [])}


class _Event:
    """A native event while it is translated.

    A field that is taken has found its place in the schema. What is left when
    the translation is done goes to ``unmapped`` or ``access_gate``.
    """

    def __init__(self, event: Mapping[str, object]) -> None:
        self.left = {name: value for name, value in event.items() if value not in (None, "")}
        self.name = self.take("event")
        effect, action = _text(event.get("effect")), _text(event.get("action"))
        self.is_decision = (
            self.name == DECISION_EVENT and effect in ("allow", "deny") and action is not None
        )
        self.allowed = effect == "allow"
        self.message = self.name or "audit event"
        if self.is_decision:
            by = _text(event.get("policy"))
            self.message += f": {effect} {action}" + (f" ({by})" if by else "")

    def take(self, name: str) -> str | None:
        found = _text(self.left.get(name))
        if found is not None:
            del self.left[name]
        return found


def _activity(action: str) -> tuple[int, str, str | None]:
    verb = _SEPARATOR.split(action)[-1].partition("_")[0].lower()
    return _ACTIVITIES.get(verb, (99, action, None))


# ---------------------------------------------------------------- OCSF ----


def _of_class(
    uid: int, name: str, category: tuple[int, str], activity_id: int, activity: str
) -> dict[str, object]:
    return {
        "category_uid": category[0],
        "category_name": category[1],
        "class_uid": uid,
        "class_name": name,
        "activity_id": activity_id,
        "activity_name": activity,
        "type_uid": uid * 100 + activity_id,
        "type_name": f"{name}: {activity}",
    }


def _api_activity(activity_id: int, activity: str) -> dict[str, object]:
    return _of_class(6003, "API Activity", (6, "Application Activity"), activity_id, activity)


def _application_error(activity_id: int, activity: str) -> dict[str, object]:
    kind = _of_class(6008, "Application Error", (6, "Application Activity"), activity_id, activity)
    return {**kind, "status_id": 2, "status": "Failure"}


def _base_event(activity_id: int, activity: str) -> dict[str, object]:
    return _of_class(0, "Base Event", (0, "Uncategorized"), activity_id, activity)


def _decision(event: _Event, service: str) -> dict[str, object]:
    action = str(event.take("action"))
    activity_id, activity, _ = _activity(action)
    # In an impersonated session the actor is who made the request. The user
    # in whose place it was made stays in "unmapped", as "subject".
    who = event.take("impersonator") or event.take("subject")
    if who is not None:
        user = {"uid": who}
    else:
        # The class needs an actor. One that is known has a "uid", never a name.
        user = {"name": "anonymous" if event.left.get("authenticated") is False else "unknown"}
    # OCSF has no policy without a name, so without one the set stays unmapped.
    name = event.take("policy")
    policy = _without_nothing(
        {"name": name, "version": None if name is None else event.take("policy_set_id")}
    )
    kind, identifier = event.take("resource_kind"), event.take("resource_id")
    del event.left["effect"]
    return {
        **_api_activity(activity_id, activity),
        **(_ALLOWED if event.allowed else _DENIED),
        "status_detail": event.take("reason"),
        "actor": {"user": user},
        "api": {"operation": action, "service": {"name": service}},
        "resources": None
        if kind is None and identifier is None
        else [
            _without_nothing(
                {"uid": identifier, "type": kind, "name": kind if identifier is None else None}
            )
        ],
        "authorizations": [
            _without_nothing(
                {"decision": "allowed" if event.allowed else "denied", "policy": policy}
            )
        ],
        # The decision is made inside the application, which knows the address
        # of its client. AccessGate does not, and the class needs a source.
        "src_endpoint": {"svc_name": service},
    }


def _severity(level: int) -> dict[str, object]:
    """OCSF's own words: "Low" is "the user decides if action is needed",
    "Medium" is "action is required but the situation is not serious at this
    time", and "High" is "action is required immediately"."""

    if level >= logging.CRITICAL:
        return {"severity_id": 4, "severity": "High"}
    if level >= logging.ERROR:
        return {"severity_id": 3, "severity": "Medium"}
    if level >= logging.WARNING:
        return {"severity_id": 2, "severity": "Low"}
    return {"severity_id": 1, "severity": "Informational"}


def _ocsf(
    body: Mapping[str, object],
    *,
    message: str,
    service: str,
    time: float,
    level: int,
    logger: str | None = None,
    code: str | None = None,
    original: str | None = None,
    unmapped: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """A whole OCSF event around the fields of its class."""

    return _without_nothing(
        {
            "time": int(time * 1000),
            "message": message,
            **_severity(level),
            **body,
            "metadata": _without_nothing(
                {
                    "version": OCSF_VERSION,
                    "product": {"name": PRODUCT, "vendor_name": VENDOR, "version": __version__},
                    "profiles": ["security_control"] if "action_id" in body else None,
                    "source": service,
                    "log_name": logger,
                    "log_level": logging.getLevelName(level),
                    "event_code": code,
                }
            ),
            "raw_data": original,
            "unmapped": dict(unmapped or {}),
        }
    )


def _ocsf_event(
    event: Mapping[str, object], *, service: str, time: float, level: int, logger: str | None = None
) -> dict[str, object]:
    native = _Event(event)
    # Anything else on this logger is the application's own, or of a later
    # version. What its fields mean is not known here, so they keep their names.
    if native.is_decision:
        body = _decision(native, service)
    else:
        body = _base_event(99, native.name or "Other")
    return _ocsf(
        body,
        message=native.message,
        service=service,
        time=time,
        level=level,
        logger=logger,
        code=native.name,
        unmapped=native.left,
    )


# ----------------------------------------------------------------- ECS ----


def _ecs(
    fields: Mapping[str, object],
    *,
    message: str,
    service: str,
    time: float,
    level: int,
    logger: str | None = None,
) -> dict[str, object]:
    """A whole ECS event. The first three fields are the ones a person reads."""

    moment = datetime.fromtimestamp(time, tz=timezone.utc)
    return _without_nothing(
        {
            "@timestamp": moment.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "log": _without_nothing(
                {"level": logging.getLevelName(level).lower(), "logger": logger}
            ),
            "message": message,
            "ecs": {"version": ECS_VERSION},
            "service": {"name": service},
            **fields,
        }
    )


def _ecs_event(
    event: Mapping[str, object], *, service: str, time: float, level: int, logger: str | None = None
) -> dict[str, object]:
    native = _Event(event)
    about: dict[str, object] = {"action": native.name}
    fields: dict[str, object] = {}
    if native.is_decision:
        action = str(native.take("action"))
        *_, kind = _activity(action)
        effect = "allowed" if native.allowed else "denied"
        about = {
            "category": ["api"],
            "type": [effect] if kind is None else [kind, effect],
            "outcome": "success" if native.allowed else "failure",
            "action": action,
            "reason": native.take("reason"),
        }
        del native.left["effect"]
        subject, impersonator = native.take("subject"), native.take("impersonator")
        fields = {
            # Who made the request, and whose account it was made with.
            "user": _without_nothing(
                {"id": subject}
                if impersonator is None
                else {"id": impersonator, "effective": {"id": subject} if subject else None}
            ),
            "related": _without_nothing(
                {"user": sorted({name for name in (subject, impersonator) if name is not None})}
            ),
            "rule": _without_nothing(
                {"name": native.take("policy"), "ruleset": native.take("policy_set_id")}
            ),
        }
    return _ecs(
        {
            "event": _without_nothing(
                {
                    "kind": "event",
                    **about,
                    "module": NAMESPACE,
                    "dataset": f"{NAMESPACE}.audit",
                    "severity": level,
                }
            ),
            **fields,
            NAMESPACE: native.left,
        },
        message=native.message,
        service=service,
        time=time,
        level=level,
        logger=logger,
    )


# ---------------------------------------------------------------- both ----


def _compact(document: Mapping[str, object]) -> str:
    return json.dumps(document, allow_nan=False, ensure_ascii=True, separators=(",", ":"))


def _service_name(service: object) -> str:
    if not isinstance(service, str) or not service.strip():
        raise TypeError("service must be the application's name, a non-empty string.")
    return service


def _checked(event: object, service: object, time: object, level: object) -> float:
    if not isinstance(event, Mapping):
        raise TypeError("event must be the mapping an AUTHZ line holds.")
    _service_name(service)
    if isinstance(level, bool) or not isinstance(level, int):
        raise TypeError("level must be an integer logging level such as logging.WARNING.")
    if isinstance(time, bool) or not isinstance(time, int | float) or not math.isfinite(time):
        raise TypeError("time must be a number of seconds since the epoch.")
    return float(time)


def to_ocsf(
    event: Mapping[str, object], *, service: str, time: float, level: int = logging.INFO
) -> dict[str, Any]:
    """One decision as an OCSF event.

    For a pipeline that reads stored lines; an application uses
    :class:`OCSFFormatter`. ``event`` is the JSON object after ``AUTHZ`` in a
    line, ``service`` the application's name, ``time`` when the line was
    written, in seconds since the epoch, and ``level`` the logging level it
    was written at, which becomes the severity.
    """

    moment = _checked(event, service, time, level)
    return _ocsf_event(event, service=service, time=moment, level=level)


def to_ecs(
    event: Mapping[str, object], *, service: str, time: float, level: int = logging.INFO
) -> dict[str, Any]:
    """One decision as an ECS event. The arguments are those of :func:`to_ocsf`."""

    moment = _checked(event, service, time, level)
    return _ecs_event(event, service=service, time=moment, level=level)


class _EventFormatter(logging.Formatter):
    """What the two formatters share: a record in, one line of JSON out."""

    def __init__(self, *, service: str) -> None:
        super().__init__()
        self.service = _service_name(service)

    def format(self, record: logging.LogRecord) -> str:
        """The record as one line of JSON.

        A record is never lost to its translation. Whatever goes wrong, the
        result is an event that says so and holds the original text.
        """

        line = record.getMessage()
        try:
            return _compact(self.document(record))
        except Exception:
            return _compact(self._unreadable(record, line))

    def document(self, record: logging.LogRecord) -> dict[str, object]:
        """The event as a dictionary. Override it to add fields of your own."""

        line = record.getMessage()
        # The sink's own lines begin with the prefix. One further on in a line
        # is text that some other logger quotes, such as a requested path.
        if not line.startswith(LOG_PREFIX + "{"):
            return self._plain(record, line)
        return self._event(record, json.loads(line[len(LOG_PREFIX) :], object_pairs_hook=_once))

    def _event(self, record: logging.LogRecord, event: Mapping[str, object]) -> dict[str, object]:
        raise NotImplementedError

    def _plain(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        raise NotImplementedError

    def _unreadable(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        raise NotImplementedError


class OCSFFormatter(_EventFormatter):
    """Write each record of the audit logger as an OCSF event.

    ``service`` is the name of the application, for a SIEM that receives the
    events of several. In ``dictConfig`` use the ``()`` key::

        "siem": {"()": "access_gate.siem.OCSFFormatter", "service": "shop"}

    A record that is not a decision keeps its text and traceback, as an
    Application Error or a Base Event. To add fields to every event, override
    :meth:`document`.
    """

    def _event(self, record: logging.LogRecord, event: Mapping[str, object]) -> dict[str, object]:
        return _ocsf_event(
            event,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
        )

    def _plain(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        text = super(_EventFormatter, self).format(record)
        failed = record.levelno >= logging.ERROR
        return _ocsf(
            _application_error(1, "General Error") if failed else _base_event(0, "Unknown"),
            message=line,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
            # With the traceback, if there is one.
            original=None if text == line else text,
        )

    def _unreadable(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        event = _ocsf(
            _application_error(2, "Translation Error"),
            message=_UNREADABLE,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
            original=line,
        )
        # Whatever the line was logged at, someone has to look at this.
        return {**event, **_severity(max(record.levelno, logging.ERROR))}


class ECSFormatter(_EventFormatter):
    """Write each record of the audit logger as an ECS event.

    ``service`` is the name of the application, for a SIEM that receives the
    events of several. In ``dictConfig`` use the ``()`` key::

        "siem": {"()": "access_gate.siem.ECSFormatter", "service": "shop"}

    A record that is not a decision keeps its text and traceback. To add
    fields to every event, override :meth:`document`.
    """

    def _event(self, record: logging.LogRecord, event: Mapping[str, object]) -> dict[str, object]:
        return _ecs_event(
            event,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
        )

    def _plain(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        text = super(_EventFormatter, self).format(record)
        error: dict[str, object] = {}
        if record.exc_info and record.exc_info[0] is not None:
            error = {"type": record.exc_info[0].__name__, "message": str(record.exc_info[1])}
        if text != line:
            error["stack_trace"] = text
        return self._around(record, line, {"kind": "event"}, error)

    def _unreadable(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        # ECS: "an error occurred during the ingestion of this event, and
        # event data may be missing, inconsistent, or incorrect".
        event = {"kind": "pipeline_error", "original": line}
        return self._around(record, _UNREADABLE, event, {"message": _UNREADABLE})

    def _around(
        self,
        record: logging.LogRecord,
        message: str,
        event: Mapping[str, object],
        error: Mapping[str, object],
    ) -> dict[str, object]:
        return _ecs(
            {
                "event": {
                    **event,
                    "module": NAMESPACE,
                    "dataset": f"{NAMESPACE}.audit",
                    "severity": record.levelno,
                },
                "error": dict(error),
            },
            message=message,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
        )

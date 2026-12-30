# Decisions for a SIEM: OCSF and ECS

*In AccessGate 1.3 or later.*

`LoggingAuditSink` writes each decision as `AUTHZ` and a JSON object with names
of its own ([logs and metrics](observability.md)). A SIEM can store that line,
but its rules, dashboards and searches are written for a common schema.
`access_gate.siem` writes the same decisions in one of the two most used ones:

| Formatter | Schema |
| --- | --- |
| `OCSFFormatter` | The [Open Cybersecurity Schema Framework](https://schema.ocsf.io/1.10.0/), version 1.10.0, which Amazon Security Lake stores |
| `ECSFormatter` | The [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs), version 9.5.0, which Elastic's own rules read |

They are formatters for Python's `logging` module. They need no other package
and send nothing: your log agent ships the lines as it does today.

## Set it up

Give the engine a `LoggingAuditSink`:

```python
from access_gate import AuthorizationEngine
from access_gate.observability import LoggingAuditSink

engine = AuthorizationEngine(policies, audit_sink=LoggingAuditSink())
```

And its logger a handler of its own with one of the two formatters. This is
Django's `LOGGING` setting; elsewhere, pass the same dictionary to
`logging.config.dictConfig()` when the application starts:

```python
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
```

`service` is the name of your application as the SIEM should show it. `INFO`
records every decision, `WARNING` only the denials.

SessionArmor has the same two formatters for its session and request events, as
`session_armor.siem.OCSFFormatter` and `session_armor.siem.ECSFormatter` on the
logger `security.audit`.

## What a decision looks like

A user asked for a report that they may not read. As OCSF:

```json
{
  "time": 1798550000123,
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
    "product": {"name": "AccessGate", "vendor_name": "Tunet", "version": "1.2.0"},
    "profiles": ["security_control"],
    "source": "shop",
    "log_name": "access_gate.audit",
    "log_level": "WARNING",
    "event_code": "authorization.decision"
  },
  "unmapped": {"authenticated": true}
}
```

And as ECS:

```json
{
  "@timestamp": "2026-12-29T13:13:20.123Z",
  "log": {"level": "warning", "logger": "access_gate.audit"},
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
    "severity": 30
  },
  "user": {"id": "guest-1"},
  "related": {"user": ["guest-1"]},
  "rule": {"name": "role", "ruleset": "release-7"},
  "access_gate": {
    "authenticated": true,
    "resource_kind": "report",
    "resource_id": "r-1"
  }
}
```

Each is written on one line. No field with a value is left out: one that the
schema has no place for keeps its own name under `unmapped` or `access_gate`.
Nothing is added about the subject or the resource that the plain line does not
hold: no attributes, no roles, no request context.

A record is never lost to its translation. An `AUTHZ` line that cannot be read
becomes an event that says so and holds the line, and any other record on the
logger keeps its text and its traceback.

## Where the fields go

| Field | OCSF | ECS |
| --- | --- | --- |
| `action` | `api.operation` | `event.action` |
| `effect` | `authorizations.decision`, `status`, `action` and `disposition` | `event.type` and `event.outcome` |
| `subject` | `actor.user.uid` | `user.id` |
| `authenticated` | `unmapped.authenticated` | `access_gate.authenticated` |
| `resource_id` | `resources.uid` | `access_gate.resource_id` |
| `resource_kind` | `resources.type` | `access_gate.resource_kind` |
| `policy` | `authorizations.policy.name` | `rule.name` |
| `policy_set_id` | `authorizations.policy.version` | `rule.ruleset` |
| `reason` | `status_detail` | `event.reason` |
| `rows`, of [a list](filtering.md#who-gets-a-list) | `unmapped.rows` | `access_gate.rows` |
| `resource_state`, of [a write](writes.md) | `unmapped.resource_state` | `access_gate.resource_state` |
| `changed`, of a write | `unmapped.changed` | `access_gate.changed` |

In an impersonated session the person who acted is `actor.user.uid` (OCSF) and
`user.id` (ECS), and the user in whose place they acted is `unmapped.subject`
(OCSF) and `user.effective.id` (ECS). So a search for what a person did also
finds what they did as someone else.

Every decision is an `API Activity` in OCSF and of the category `api` in ECS.
What it was about comes from the verb of the action: the first word of its last
part, so `report.read`, `resources/read` and Django's `shop.view_order` are all
a read.

| Verb | OCSF activity | ECS type |
| --- | --- | --- |
| `create`, `add` | `Create` | `creation` |
| `read`, `view`, `get` | `Read` | `access` |
| `update`, `change`, `edit` | `Update` | `change` |
| `delete`, `remove` | `Delete` | `deletion` |
| `list` | `List` | `access` |

Any other action, such as `invoice.approve`, is an activity of its own name.

## Rules to start with

Search for these, in the SIEM's own query language. The ECS column is written
as Kibana takes it.

| What it tells you | OCSF | ECS |
| --- | --- | --- |
| Someone was refused. Count it by user: many within minutes are someone trying doors, or a broken client | `class_uid = 6003 and disposition_id = 26` | `event.category : "api" and event.type : "denied"` |
| No policy speaks for the action: a request nobody planned for, or a policy set that lacks a rule | `authorizations.policy.name = "access_gate.default_deny"` | `rule.name : "access_gate.default_deny"` |
| The application could not tell who asked, or for what | `authorizations.policy.name = "access_gate.resolver"` | `rule.name : "access_gate.resolver"` |
| Someone was given every resource of a kind. Compare it with those who should be | `authorizations.policy.name = "access_gate.filter" and unmapped.rows = "all"` | `rule.name : "access_gate.filter" and access_gate.rows : "all"` |
| Someone who may change a resource, or create one, tried to put it where they may not: into another tenant, to another owner. Or a form offers what its user may not choose | `status_id = 2 and unmapped.resource_state = "written"` | `event.type : "denied" and access_gate.resource_state : "written"` |
| Someone acted in a user's place | `class_uid = 6003 and unmapped.subject = *` | `event.category : "api" and user.effective.id : *` |
| A line could not be read | `class_uid = 6008 and activity_id = 2` | `event.module : "access_gate" and event.kind : "pipeline_error"` |

## Lines you already have

`to_ocsf()` and `to_ecs()` translate one decision, for a pipeline that reads
stored lines. `time` is when the line was written, in seconds since the epoch,
and `level` the logging level it was written at:

```python
import json
import logging

from access_gate.siem import to_ocsf

prefix, text = line.split(" ", 1)
if prefix == "AUTHZ":
    event = json.loads(text)
    translated = to_ocsf(event, service="shop", time=written_at, level=logging.WARNING)
```

## Fields of your own

To add something to every event, subclass a formatter and name your class in
the logging configuration:

```python
from access_gate.siem import ECSFormatter


class ShopFormatter(ECSFormatter):
    def document(self, record):
        document = super().document(record)
        document["organization"] = {"id": "acme"}
        return document
```

If `document()` raises, the event is written as one that could not be
translated, with the original line.

## What to know before you rely on it

- **There is no client address.** AccessGate decides inside your application
  and is not told one. OCSF requires a source, so `src_endpoint` names your
  application.
- **The lines are not sealed.** Whoever can write to the log can change it, so
  ship it off the host promptly. Alert on what the SIEM received, not on the
  file.
- **`include_subject=False`** leaves the subject out here as well. The user is
  then called `unknown` in OCSF, and `anonymous` when nobody was signed in. A
  user whose identifier is known has a `uid`, never a `name`.
- **Versions.** The OCSF events are also valid in OCSF 1.7, 1.8 and 1.9, except
  that the activity `List` has had a number only since 1.10. The ECS events were
  compared with ECS 9.5.0 only.

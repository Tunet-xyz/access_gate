# Logs and metrics for decisions

The engine calls its audit sink once for every final decision.
`access_gate.observability` has sinks you can use as they are.

```python
from access_gate import AuthorizationEngine
from access_gate.observability import CompositeAuditSink, LoggingAuditSink, PrometheusAuditSink

engine = AuthorizationEngine(
    policies,
    audit_sink=CompositeAuditSink(LoggingAuditSink(), PrometheusAuditSink()),
)
```

A sink that raises is handled by the engine's `audit_error_mode`. By default a
decision that could not be recorded is a denial.

## A log line for each decision

`LoggingAuditSink()` writes to the logger `access_gate.audit`: an allow at
`INFO`, a deny at `WARNING`.

```text
AUTHZ {"action":"report.read","authenticated":true,"effect":"deny","event":"authorization.decision","policy":"role","reason":"The subject lacks a required role.","resource_id":"r-1","resource_kind":"report","subject":"user-8"}
```

| Field | Value |
| --- | --- |
| `effect` | `allow` or `deny` |
| `action` | The action that was requested |
| `subject`, `authenticated` | The subject's identifier, and whether it was authenticated |
| `resource_kind`, `resource_id` | The resource, or `null` |
| `policy`, `reason` | The policy that decided, and its reason |
| `policy_set_id` | The fingerprint of the policy set, when the engine has one |
| `impersonator` | Who is acting, when the session is used in the subject's place |
| `rows` | When the subject gets [a list](filtering.md#who-gets-a-list), whose `policy` is `access_gate.filter`: whether the filter lets through `all`, `some` or `none` of the resources |
| `resource_state` | Of [a write](writes.md): `stored` when it was denied for the resource as it was, or allowed to delete it, `written` when what it makes of it was denied, or allowed |
| `changed` | Of a write: the names of what it changes, 100 at most, and no values |

Nothing else is logged: no subject or resource attributes, no roles, no request
context. Control characters and terminal escape sequences are removed from
every value and each is cut to 500 characters, so a hostile identifier cannot
forge or break a log line.

Options: `LoggingAuditSink(logger_name, allow_level=..., deny_level=...,
include_subject=False)`. Leave the subject out when the log goes somewhere that
must not hold user identifiers.

### For a SIEM

`access_gate.siem` (in AccessGate 1.3 or later) has formatters that write the
same decisions as events of the Open Cybersecurity Schema Framework (OCSF) or
as documents of the Elastic Common Schema (ECS), which are the names a SIEM's
rules are written for. See [decisions for a SIEM](siem.md).

## Metrics

Every metrics sink counts decisions with three labels: `effect`, `action` and
`policy`.

| Sink | Metric | Install |
| --- | --- | --- |
| `PrometheusAuditSink(registry=None, name="access_gate_decisions")` | Counter `access_gate_decisions_total` | `pip install "AccessGate[prometheus]"` |
| `OpenTelemetryAuditSink(meter=None, name="access_gate.decisions")` | Counter `access_gate.decisions` | `pip install "AccessGate[opentelemetry]"` |
| `CallbackMetricsSink(callback)` | Calls `callback(effect, action, policy)` | Nothing: bring any client |

The labels are limited to those three on purpose. A metrics system keeps one
time series for every combination of label values. Actions and policy names are
a small set fixed by your code and policies. Subjects and resources are
unbounded and personal: as labels they would grow without limit and copy
personal data into a system that is not built to protect or delete it. For the
same reason, keep action names fixed in code and never build one from request
data.

Useful alerts: a rise in `effect="deny"` for one action (a broken client, or
someone probing), and any decision by `policy="access_gate.resolver"` (the
application could not resolve a subject or resource).

## Several sinks

`CompositeAuditSink(first, second, ...)` calls every sink in order, even when
one raises, and then raises the first failure. Put the sink you most need to
succeed first.

## Your own sink

A sink is any object with `record(request, decision)`. See
[customization](customization.md).

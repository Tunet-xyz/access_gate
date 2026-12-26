# Testing and explaining policies

A policy set is code that decides who can do what, so it needs tests like any
other code. AccessGate gives you two tools for that: a trace of how one
decision was reached, and a table-driven test helper that also tells you which
policies no test reached.

## Explaining one decision

`engine.explain(request)` returns a `DecisionTrace`: the decision `decide()`
reaches for that request, plus one `PolicyStep` for every policy in the engine,
in evaluation order.

```python
trace = engine.explain(AuthorizationRequest(subject, "report.read", report))

trace.decision            # the Decision decide() would return
trace.decisive            # the PolicyStep that decided, or None for default deny
print(trace.describe())
```

```text
DENY report.read: The resource belongs to a different tenant. [tenant_boundary]
  deny           tenant_boundary: The resource belongs to a different tenant.
  allow          role: The subject has a required role.
  not_applicable editors_write
```

| Outcome | Meaning |
| --- | --- |
| `allow`, `deny` | The policy returned that decision, with its reason |
| `abstain` | The policy ran and returned no decision: its conditions did not match |
| `error` | The policy raised. `error_type` names the exception; `ErrorMode` decided whether that denied or was ignored |
| `not_applicable` | The policy is limited to other actions and was not evaluated |

A default deny has no decisive step. Its trace shows which policies abstained
and which were not applicable, which is usually the answer to "why was this
denied?".

`explain()` is a dry run. It is not sent to the audit sink, a
`ShadowAuthorizationEngine` does not compare it, and nothing is enforced, so
never use its decision to grant access: call `decide()` or `enforce()` for
that. With `policy_error_mode=ErrorMode.RAISE` a failing policy raises from
`explain()` as it does from `decide()`.

The trace and `describe()` hold policy names, reasons, and exception type
names. They never hold subject, resource, or context attributes, and never an
exception message. `trace.request` is the request you passed in; treat it like
audit data if you store it.

## Table-driven tests

`access_gate.testing` runs a table of cases against an engine. Each case is a
request and the decision it must get:

```python
from access_gate.testing import PolicyCase, assert_policy_cases


def test_report_access():
    assert_policy_cases(
        engine,
        [
            PolicyCase.allow(admin, "report.read", own_report),
            PolicyCase.deny(admin, "report.read", other_tenants_report, policy="tenant_boundary"),
            PolicyCase.deny(guest, "report.read", own_report, name="guests cannot read"),
        ],
        require_exercised=True,
    )
```

- `PolicyCase.allow(...)` and `PolicyCase.deny(...)` take the same arguments as
  `engine.authorize()`.
- `policy="..."` also requires that policy to be the one that decided. Without
  it, a denial passes whichever rule produced it, including default deny, so a
  test of a boundary can pass for the wrong reason.
- A failing case raises `AssertionError` with the case, what was expected, and
  the full trace.
- Cases run through `explain()`, so a test run writes nothing to your audit
  sink.

### Policies no test reached

The report lists `unexercised` policies: those that neither allowed nor denied
in any case. A rule nobody tested is a rule nobody has seen work.
`require_exercised=True` turns that into a failure:

```text
AssertionError: 2 case(s), 0 failure(s).
No case made these policies allow or deny: editors_write.
```

`run_policy_cases()` returns the same `PolicyTestReport` without raising, with
`failures`, `unexercised`, and `outcomes` (the set of outcomes each policy
produced), for use in your own tooling.

This is evidence about the policies for the inputs you wrote. It does not show
that your resolvers supply those inputs in production: test the subject,
resource, and context resolvers separately, and use
[shadow evaluation](abac.md#shadow-evaluation) to see a change on real traffic.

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
from access_gate import AuthorizationRequest

trace = engine.explain(AuthorizationRequest(subject, "report.read", report))

trace.decision            # the Decision decide() would return
trace.decisive            # the PolicyStep that decided, or None for default deny
print(trace.describe())
```

```text
DENY report.read: Cross-tenant access is forbidden. [tenant_boundary]
  deny           tenant_boundary: Cross-tenant access is forbidden.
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
- With a [request schema](request-schema.md) (new after 1.2), as `schema=` or
  from a `RequestSchemaPolicy` in the engine, a case whose request does not
  conform fails. A case that expects a denial and misspells an attribute would
  pass otherwise, for the wrong reason. To test that such a request is denied,
  name the policy: `policy="request_schema"`.

### Policies no test reached

The report lists `unexercised` policies: those that neither allowed nor denied
in any case. A rule nobody tested is a rule nobody has seen work.
`require_exercised=True` turns that into a failure:

```text
AssertionError: 3 case(s), 0 failure(s).
No case made these policies allow or deny: editors_write.
```

`run_policy_cases()` returns the same `PolicyTestReport` without raising, with
`ok`, `failures`, `unexercised`, and `outcomes` (the set of outcomes each
policy produced), for use in your own tooling. Test `ok`: the report itself is
no yes or no, and `assert run_policy_cases(engine, cases)` would pass whatever
the cases do. It causes a `FutureWarning` (new after 1.2).

### Conditions no test reached

New after 1.2. A policy can be exercised and still be mostly untested: one case
that makes `all_of` match says nothing about what happens when its third
condition is false. `policy_coverage()` reports, for every declarative policy
(`AttributePolicy`, which is what a policy file holds), each comparison and
each `all_of` or `any_of` group that no case made match, or no case made not
match:

```python
from access_gate.testing import policy_coverage

coverage = policy_coverage(engine, cases)
print(coverage.describe())
```

```text
Coverage: 5 of 12 point(s) (41.6%) from 2 case(s).
owner_or_finance: 5 of 10
  /condition (all of 2): always matched
  /condition/conditions/0 (subject.attributes.active eq literal): always matched
  /condition/conditions/1 (any of 2): always matched
  /condition/conditions/1/conditions/0 (subject.attributes.department eq literal): never matched
  /condition/conditions/1/conditions/1 (resource.attributes.owner eq subject.attributes.id): always matched
device: no case uses an action it applies to.
No case left out an attribute these policies compare, so what they do when one is missing is untested: owner_or_finance.
```

- A **point** is one outcome of one condition: each comparison and each group
  should be seen to match and seen not to match. `not` is listed but not
  counted, because it is its child reversed.
- Each condition is named by its JSON Pointer in the policy's document and by
  the attributes and operator it compares. A literal's value is never printed.
- What is recorded is what the engine evaluates. `any_of` stops at the first
  alternative that matches and `all_of` at the first condition that does not,
  so a later condition can be "never evaluated" although its policy ran in
  every case. The recorder wraps the library's own conditions; it is not a
  second implementation of them.
- A policy written in Python (`RolePolicy`, `FunctionPolicy`, your own class)
  is one point, covered when a case made it allow or deny. Its branches are
  code: measure them with a Python coverage tool.
- The last line is not part of the percentage. A comparison of an attribute
  the request does not carry is *indeterminate*, and `on_indeterminate`
  decides what the policy does then. The report names the policies for which
  no case tried it, because that is the path a missing claim or a renamed
  field takes in production.

`assert_policy_cases(engine, cases, min_coverage=90)` fails below that
percentage, with the gaps in the message. `coverage.meets(90)` is the same
comparison, made exactly, and `coverage.to_dict()` is the report as JSON-ready
data.

Coverage tells you which conditions the cases reached, not that the expected
decisions were the right ones, and 100% does not mean every combination was
tried. It is evaluated a second time after `explain()`, so it relies on
conditions being pure, as the engine does.

## What a change does to known requests

*New after 1.2.* `compare_policy_sets()` decides the same cases with two
engines, the policies in use and the ones proposed, and returns the cases they
decide differently:

```python
from access_gate.testing import compare_policy_sets

comparison = compare_policy_sets(current_engine, proposed_engine, cases)

assert not comparison.newly_allowed, comparison.describe()   # nothing is widened
for change in comparison.newly_denied:                       # who loses access
    print(change.case.label, change.message)
```

`newly_allowed`, `newly_denied` and `decided_differently` (the same outcome
from another policy) hold a `PolicyCaseChange` each, with the `before` and
`after` trace. `added`, `removed`, `changed` and `reordered` describe the
policies themselves; a policy written in code cannot be compared by content
and is listed in `uncompared` unless both engines hold the same object.
Nothing is audited, and what a case expects is not looked at. The command-line
form is [`accessgate diff`](command-line.md#diff).

Cases that are decided alike do not make two policy sets equivalent. They show
that the requests you thought of are decided as before. To compare two sets
for every request, with no cases, use `access_gate.proofs.compare_exactly()`
or `accessgate diff` without `--cases`
([Comparing two policy sets](policy-proofs.md#comparing-two-policy-sets)).

To state what must hold for every request, and have it proved or broken
with a real request, see [Proving a rule for every request](policy-proofs.md).

## Checking policies without a request

Some mistakes do not need a test case to find, because they hold for every
request. `lint_policies()` reads the policies and reports them:

```python
from access_gate import lint_policies

def test_policies_have_no_lint_warnings():
    findings = lint_policies(POLICIES)  # the engine's whole list, in order
    assert [f for f in findings if f.severity == "warning"] == []
```

`accessgate lint` does the same for policy files
([the command](command-line.md#lint)). Each `PolicyFinding` has a `code`, the
`policy` it is about, a `message`, the `path` inside the policy document when
it is about one part (`condition.conditions[1].left`), and the `related`
policy when two are involved. A message quotes names and paths, never a
literal value from a policy.

| Code | Severity | What it means |
| --- | --- | --- |
| `unresolvable-path` | warning | An attribute path no request can resolve, such as `subject.department` for `subject.attributes.department`. Its comparison is always indeterminate. |
| `constant-comparison` | warning | A comparison with the same result for every request: two literals, an operator that cannot be applied to its literal (`gt` with text), or `exists` on something always present. |
| `self-comparison` | warning | An attribute compared with itself. |
| `contradiction` | warning | Conditions required together that can never all match, such as `status eq "draft"` and `status eq "published"`. |
| `condition-never-matches` | warning | The policy's condition can never match. The message says what the policy then does: deny everything for its actions, nothing, or only deny or abstain. |
| `condition-always-matches` | warning | The condition matches every request, so the policy allows or denies everything for its actions. |
| `always-denies` | warning | A match, a miss and an indeterminate condition all deny. |
| `duplicate-name` | warning | Two policies share a name, so a decision cannot say which one decided. |
| `duplicate-rule` | warning | Two policies are the same rule under different names. |
| `grant-shadowed-by-deny` | warning | A grant that never takes effect: whenever its condition matches, the related policy denies, and a denial overrides. |
| `action-never-allowed` | warning | Only deny rules apply to an action, so nothing can allow it. |
| `deny-rule-skips-unknown` | note | A deny rule with `on_indeterminate` set to abstain: a request with a missing or malformed attribute passes it. |
| `grants-every-action` | note | A policy that can allow and names no actions, so it also allows actions added later. |
| `type-mismatch` | warning | *New after 1.2.* A comparison between types that are never equal, or an operator that cannot be applied to the type, such as `subject.roles eq "admin"`. What a request always has (`subject.id`, `subject.roles`, `resource.kind` and so on) is checked without a schema, and the attributes with one. |
| `undeclared-attribute` | warning | *New after 1.2, with a [request schema](request-schema.md).* A path that no request of the policy's actions has: a misspelled attribute. |
| `undeclared-value` | warning | *New after 1.2, with a request schema.* A role, a resource kind, an action or a value that does not exist. |
| `undeclared-action` | warning | *New after 1.2, with a request schema.* A policy for an action that does not exist. |
| `grant-by-exclusion` | note | *New after 1.2.* A grant whose condition asks only that values differ or are absent (`neq`, `not_in`, `not_contains`, `not_exists`, or a negation of their opposites), such as `status neq "archived"`. Every other value is allowed, and so is a null: `null` is not `"archived"`. Require what the request must be and exclude with a deny rule. A grant that also requires something (`all_of` with a role) is not reported. |
| `enum-literal` | note | *New after 1.2.* A comparison with a member of an [ordinary enum](abac.md#ordinary-enums). It equals that member alone and never its value, and no policy document can contain it. |

A warning is something that cannot do what it was written to do. A note is a
choice that is sometimes right: filter the codes you have reviewed, and never
weaken a policy to quiet one.

What the analysis is, so that its silence is not over-read:

- Every finding is a claim about all requests, and the analysis reports only
  what it can show. It follows the evaluator's three states, so "never
  matches" already accounts for missing attributes and failing operators.
- It reads `AttributePolicy` objects with built-in operators. A custom
  operator, a custom condition and any other kind of policy (`RolePolicy`,
  `FunctionPolicy`, your own) are never called and are taken to be able to do
  anything. They cause no finding, and they can hide one. With a request
  schema, the names that `RolePolicy`, `RoleActionsPolicy`, `OwnerPolicy`,
  `TenantBoundaryPolicy` and `SessionAssurancePolicy` read are checked too.
- Findings that compare policies (`grant-shadowed-by-deny`,
  `action-never-allowed`) assume the default deny-overrides strategy and that
  you passed the engine's whole list.
- It takes any attribute name as it is, because only your application knows
  which there are. Declare them in a [request schema](request-schema.md) and
  pass it as `lint_policies(POLICIES, schema=schema)` or `--request-schema`:
  a misspelled name is then found, and the other findings take into account
  what a request always has.
- It does not reason about values: `level gt 5` together with `level lt 3` is
  not reported. It finds contradictions between a comparison and its exact
  opposite, and between equalities with different literals.
- No finding does not mean the policies are right. Lint cannot know who you
  meant to allow; the test cases above are what shows that.

This is evidence about the policies for the inputs you wrote. It does not show
that your resolvers supply those inputs in production: test the subject,
resource, and context resolvers separately, and use
[shadow evaluation](abac.md#shadow-evaluation) to see a change on real traffic.

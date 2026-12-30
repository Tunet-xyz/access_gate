# Proving a rule for every request

Table-driven tests ([Testing and explaining policies](testing-policies.md))
show what the policies decide for the requests you thought of. An invariant
is a rule that must hold for the requests you did not think of as well:

- nobody without the role `admin` is ever allowed `document.delete`;
- a request for another tenant's resource is always denied;
- a suspended account is denied everything;
- an action no policy was written for is denied.

`accessgate prove` and `access_gate.proofs.prove()` check such rules against
the policy set itself, with no list of cases. Each invariant gets one of three
answers:

| Answer | Meaning |
| --- | --- |
| `proved` | No request can break it. |
| `violated` | Here is a request that breaks it. It is a real request, and the decision shown is the one the engine gives it. |
| `unknown` | No request that was tried breaks it, but the policies contain something whose behaviour is not worked out for every request. Nothing is claimed. |

`unknown` is never rounded up to `proved`.

## Writing invariants

```python
from access_gate import SUBJECT_ROLES, ResourceAttribute, SubjectAttribute
from access_gate.proofs import Invariant, prove

INVARIANTS = [
    Invariant(
        "only admins delete",
        expect="deny",
        actions={"document.delete"},
        when=~SUBJECT_ROLES.contains("admin"),
    ),
    Invariant(
        "the tenant wall holds",
        expect="deny",
        when=SubjectAttribute("tenant_id").not_equals(ResourceAttribute("tenant_id")),
    ),
    Invariant("exports are not open yet", expect="deny", actions={"document.export"}),
]

report = prove(engine, INVARIANTS)
assert report.ok, [result.to_dict() for result in report.results if not result.proved]
```

An invariant says: every request whose action is in `actions` (every action
when it is `None`) and for which `when` matches (every such request when it is
`None`) gets the decision `expect`. `when` is a condition like a policy's, so
everything a policy can ask, an invariant can.

Two things to know when you write `when`:

- **A condition that cannot be evaluated does not match.** The tenant
  invariant above applies to requests where both tenants are present and
  differ. A request with no tenant at all is not covered by it: a comparison
  with an absent attribute is indeterminate, for an invariant as for a
  policy. Cover absence by naming it:
  `AnyOf(subject_tenant.does_not_exist(), resource_tenant.does_not_exist())`.
- **An invariant that applies to no request is proved, and useless.** The
  result's `vacuous` is then true, and the command says so. It usually means
  a typo in a path or an action name, or a `when` that contradicts itself.

**With a session policy.** A
[`SessionAssurancePolicy`](../README.md#sessionarmor-integration) denies whoever
has no trusted session. So "admins can always export" is false for an engine
that has one, whatever the other policies say. `trusted_session=True` makes an
invariant apply only to requests whose session every session policy for the
action accepts:

```python
Invariant(
    "admins can always export",
    expect="allow",
    actions={"report.export"},
    when=SUBJECT_ROLES.contains("admin"),
    trusted_session=True,
)
```

State what is *denied* without it, so that it holds for every session.

As a file, for the command and for a pipeline:

```json
{
  "schema_version": "access_gate.invariants.v1",
  "invariants": [
    {
      "name": "only admins delete",
      "description": "Deleting is for administrators (control AC-7).",
      "actions": ["document.delete"],
      "when": {
        "type": "not",
        "condition": {
          "type": "comparison",
          "operator": "contains",
          "left": {"source": "subject", "path": "roles"},
          "right": {"value": "admin"}
        }
      },
      "expect": "deny"
    }
  ]
}
```

`description` is for readers and is not read, and an entry can have
`"trusted_session": true`. `invariants_from_dict()` loads the document in
Python; `Invariant.to_dict()` writes one entry.

## The command

```console
$ accessgate prove --invariants invariants.json policies/*.json
'only admins delete': proved for every request (2 of 4 case(s) apply).
  assuming: Attributes that are compared with each other, and the items of lists among them, are text, numbers, booleans or null.
'admins always delete': VIOLATED by this request:
{
  "action": "document.delete",
  ...
  "subject": {
    "attributes": {},
    "authenticated": true,
    "identifier": "other-5",
    "roles": [
      "admin"
    ]
  }
}
  decided deny by 'tenant wall'; the invariant expects allow.
2 invariant(s) over 2 policy(ies): 1 proved, 1 violated, 0 unknown
```

Give every policy file of the set: a proof of part of a policy set says
nothing of the set. The exit status is `1` when an invariant is violated or
unknown, so the command is a CI check as it stands.

| Option | Meaning |
| --- | --- |
| `--invariants FILE` | The invariants document. Required |
| `--max-requests N` | The most cases to look at for one invariant (default 50,000). An invariant that needs more is `unknown` |
| `--allow-unknown` | Do not fail for an invariant that is `unknown` |
| `--strict` | Also fail for an invariant that is proved only because it applies to no request |
| `--request-schema FILE` | Look only at requests that conform to this [schema](#with-a-request-schema) |
| `--json` | Print the report as JSON, with every counterexample |

Values named `other-1`, `other-2` and so on in a counterexample stand for
"some value the policies do not mention". It holds nothing that it could do
without: the admin above is refused because the request names no tenant.

## How it works, and what "proved" rests on

The policies carry no expression language, so a decision can depend on a
request only through what the policies ask of it: is this attribute equal to
that one, is this role among the subject's, is the session trusted. Requests
with the same answers are decided alike, so one of them stands for all.

Which answers there can be together is worked out one attribute after the
other. Each is given the values that a policy can tell apart:

- each constant the attribute is compared with;
- in a comparison of numbers, one below, between each neighbouring pair of and
  above the constants, where such a number exists;
- some other value, and as many different other values as there are attributes
  that can share them;
- `null`, a value no comparison can evaluate (a NaN), and nothing at all;
- for a list and for the subject's roles, every selection of the items that a
  policy can tell apart;
- for the evidence of a session, one that every session policy accepts, one
  that none accepts and, to compare two policy sets, those that one of them
  only just accepts.

What can no longer make a difference is dropped on the way: once a policy
denies, nobody looks at what the others would say. What is left is one request
for each outcome there can be, and the engine decides each of these. Nothing is
modelled: a counterexample is a request the real engine really decides that
way. Should the engine decide one of them differently than was worked out, the
answer is `unknown`.

`proved` additionally needs every request there could be to have one of these
outcomes. That is true when everything in the policy set, and in the
invariant's `when`, is one of these:

| Worked out for every request | |
| --- | --- |
| `AttributePolicy` with `all_of`, `any_of`, `not` | Any nesting, any `match_effect`, `on_no_match` and `on_indeterminate` |
| `exists`, `not_exists` | On any attribute |
| `eq`, `neq` | An attribute with a text, number, boolean or null constant, or two attributes with each other |
| `gt`, `gte`, `lt`, `lte` | An attribute with a number, or two attributes with each other |
| `in`, `not_in`, `contains`, `not_contains` | An attribute in a list of such constants, a constant in a list the request holds, or one attribute in another |
| `intersects`, `subset_of`, `superset_of` | A list the request holds with a list of such constants, or two lists it holds with each other |
| Any built-in operator on `subject.roles` | With a constant. The list operators also with another list |
| `RolePolicy`, `RoleActionsPolicy` | With and without a hierarchy |
| `AuthenticatedPolicy`, `OwnerPolicy`, `TenantBoundaryPolicy` | |
| `SessionAssurancePolicy` | With any options, for any evidence |
| `RequestSchemaPolicy` | |
| The engine | An `AuthorizationEngine` with the default deny-overrides strategy |

Anything else makes the answer `unknown`, with the reason in `limits`:

- `FunctionPolicy` and any policy class of your own;
- a custom condition or a custom operator;
- another decision strategy, or an engine subclass;
- lists or objects that are compared as one value: `eq` with a list, a list
  that is looked for in another list, or an attribute that one policy reads as
  a list and another one compares with an attribute;
- a member of an [ordinary enum](abac.md#ordinary-enums) in a policy;
- more than four lists that are compared with each other;
- an attribute that lies inside another one that is also read
  (`context.device` and `context.device.id`);
- a condition that compares the evidence of a session with an attribute or
  reads it as a list;
- an owner or tenant attribute, or a name for the evidence, with a dot in it;
- session policies that no session can satisfy together, or whose clocks show
  different times;
- more cases than `max_requests`.

A policy that only applies to actions the invariant does not cover is left
out, so one such policy elsewhere in the set does not make every answer
unknown. Counterexamples are still looked for among policies that are not
analysed, and one that is found is as real as any other.

What a proof takes for granted about the requests is in `assumptions`:

- Attributes that are compared with each other, and the items of lists among
  them, are text, numbers, booleans or null. Equality between two large nested
  values can fail to evaluate in ways no small request shows.
- Where several policies ask about the same lists, these are not so large, or
  made so as to be slow to compare, that comparing them is given up.

A [request schema](#with-a-request-schema) that declares the attributes makes
most of these unnecessary.

### The number of cases

It depends on how much of the policy set hangs together, not on its size. Of
300 policies for one action, each with a condition of its own, a proof takes
about a tenth of a second. In an application with 300 actions, 50 resource
kinds and 250 policies, a rule about every action takes one to two.

What multiplies are attributes that are all compared with each other. A policy
that asks of six attributes whether each is equal to another one of them has
about 700 cases, with eight attributes about 10,000, and with nine more than
the default limit. The reason in `limits` then names the attributes. A larger
`max_requests` helps with one or two more of them. The limit is for one
invariant, all its actions together, so naming the `actions` it is about helps
too.

An answer that cannot be `proved` takes longer than one that is: as many more
requests as `max_requests` allows are then decided to look for one that breaks
the rule. That takes about two seconds with the default limit, and up to ten
with many attributes.

## With a request schema

New after 1.2. By default "every request" is every request the engine accepts:
one without a `tenant_id`, or with a status your application does not have, is
one of them. That is the safe reading, and it breaks invariants that hold in
practice. With a [request schema](request-schema.md) only requests that conform
to it are looked at:

```console
$ accessgate prove --invariants invariants.json --request-schema requests.schema.json policies.json
'held documents stay as they are': proved for every request (1 of 2 case(s) apply).
  assuming: Requests that do not conform to the request schema are left out: a RequestSchemaPolicy in the engine denies them.
1 invariant(s) over 2 policy(ies): 1 proved, 0 violated, 0 unknown
```

The assumption is yours to keep. Put
[`RequestSchemaPolicy(schema)`](request-schema.md#denying-a-request-that-is-not-as-declared)
in the engine that decides, and it is true: `prove(engine, ...)` then takes the
schema from it, and an invariant that expects a denial needs no assumption,
because every other request is denied. With `enforce=False` it is not true,
and that policy's schema is not used.

A counterexample is a complete request: it has every attribute the schema
requires. An attribute is given each value of its `enum`, or the cases below
that its type allows.

## Comparing two policy sets

The same analysis answers what a change to the policies does, with no test
cases:

```python
from access_gate.proofs import compare_exactly

comparison = compare_exactly(current_engine, proposed_engine)
comparison.relation     # "equivalent", "wider", "narrower" or "incomparable"
comparison.exact        # whether no other difference can exist
for item in comparison.widened:
    print(item.action, item.newly_allowed)   # a real request, newly allowed
```

Each `ActionComparison` in `comparison.actions` is for one action either
set names, or for every other action together (`action` is `None`):

| `relation` | The new set |
| --- | --- |
| `equivalent` | decides every request as the old one does |
| `wider` | allows a request the old one denies (`newly_allowed`), and denies none it allows |
| `narrower` | denies a request the old one allows (`newly_denied`), and allows none it denies |
| `incomparable` | does both |

A request that is found is real: both engines decided it. `exact` says
whether what was not found cannot exist. It is false when the policies asked
about that action hold something from the list above that is not worked out
for every request, with the reason in `limits`; "equivalent" is then
"no difference was found", and `comparison.unsettled` lists those actions.
Only allow and deny are compared: a request that is decided alike by another
policy, or for another reason, is not a difference here.

`accessgate diff --old OLD --new NEW` is the command
([the `accessgate` command](command-line.md#diff)). In CI,
`--fail-on widened` stops a change that allows any request the current
policies deny, and one where that could not be ruled out.

## Refusing a release that breaks a rule

`ManagedPolicySet(..., invariants=INVARIANTS)` checks the same rules in the
running application, each time a new signed release arrives and before it is
used. A release that breaks one is refused, whoever signed it, and the release
in use keeps serving. See
[rules every release must keep](policy-source.md#rules-every-release-must-keep).

## What a proof does not cover

- **The request.** A proof is about every request the engine could be given.
  Whether your resolver gives it the right roles and attributes is outside
  it: a tenant wall holds for the tenant your code put in the request.
- **Policies outside the set.** The command proves the files it is given.
  Python policies an application adds to the engine are covered by
  `prove(engine, ...)` on that engine, where each one that is not analysed
  makes the answers `unknown`.
- **Policies that are called.** `prove()` calls the engine's policies, and so
  any function a `FunctionPolicy` wraps, many times with made-up requests.
  It audits nothing and uses no audit sink, but a policy with side effects
  of its own has them.
- **Time that passes.** The clocks of the session policies stand still while a
  proof runs, so it is about one moment, with the same time for all of them. A
  session that runs out between two policies of one decision is not among the
  requests.
- **A write as a whole.** [A write](writes.md) is decided on two requests, one
  for each state of the resource, and a proof is about one request. An invariant
  about the resource and the subject holds for both. One that compares the
  resource with what it was before (`action.attributes.previous`) can get a
  counterexample that no write leads to.
- **Routes.** That every view asks the engine at all is what
  [route audit](route-audit.md) checks.

## In a test

```python
def test_the_policy_invariants_hold():
    report = prove(engine, INVARIANTS)
    assert report.ok, [result.to_dict() for result in report.results if not result.proved]
```

`ProofReport.ok` is true when every invariant is proved; `violated` and
`unknown` list the others. Without `.ok`, `assert prove(engine, INVARIANTS)`
raises `TypeError`: a report is no yes or no. Each `ProofResult` carries `status`,
`counterexample` and `decision` (when violated), `limits` (when unknown),
`assumptions`, `vacuous`, and the number of requests that were decided
(`requests_checked`) and that the invariant applies to (`requests_applied`).

`compare_exactly()` returns an `ExactComparison`: `relation`, `exact`,
`actions`, `widened`, `narrowed`, `unsettled` and `to_dict()`.

An AI agent reaches the invariant check through the MCP tool
`prove_invariants`, with up to 16 policies and 16 invariants a call.

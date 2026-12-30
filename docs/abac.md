# Attribute-based access control

AccessGate ABAC evaluates a condition tree over four namespaces:

| Namespace | Canonical contents | Convenience factory |
| --- | --- | --- |
| Subject | `id`, `authenticated`, `roles`, `attributes` | `SubjectAttribute(path)` |
| Resource | `id`, `kind`, `attributes` | `ResourceAttribute(path)` |
| Action | `name`, `attributes` | `ActionAttribute(path)` |
| Context | Application-provided environment mapping | `ContextAttribute(path)` |

Convenience factories select the application-defined `attributes` mapping. The
parts that every request has are `SUBJECT_ID`, `SUBJECT_ROLES`,
`SUBJECT_AUTHENTICATED`, `RESOURCE_ID`, `RESOURCE_KIND` and `ACTION_NAME` (*New
after 1.2*). Each is an `AttributeRef`, and up to 1.2 you write it out:
`AttributeRef(AttributeSource.SUBJECT, "id")`.

Attribute paths traverse mappings only. AccessGate never calls `getattr`,
properties, descriptors, or arbitrary expressions while resolving a path.

## Condition outcomes

Every condition returns one of three states:

- `match`: the condition is positively satisfied.
- `no_match`: the condition was evaluated and is false.
- `indeterminate`: required data is missing or evaluation could not be completed
  safely.

An `AttributePolicy` denies indeterminate results by default. `Not` leaves an
indeterminate result indeterminate; it never turns missing data or an operator
failure into a match.

`AllOf` returns `no_match` if any child is a definite no-match, otherwise
indeterminate if any child is indeterminate. `AnyOf` returns `match` if any child
matches, otherwise indeterminate if any child is indeterminate.

## Joining conditions

*New after 1.2.* `&`, `|` and `~` join conditions, and make an `AllOf`, an
`AnyOf` and a `Not`:

```python
from access_gate import SUBJECT_ID, AttributePolicy, ResourceAttribute, SubjectAttribute

same_tenant = ResourceAttribute("tenant_id").equals(SubjectAttribute("tenant_id"))
mine = ResourceAttribute("owner_id").equals(SUBJECT_ID)
shared = ResourceAttribute("readers").contains(SUBJECT_ID)
archived = ResourceAttribute("status").equals("archived")

readable = AttributePolicy(
    same_tenant & (mine | shared) & ~archived,
    actions={"document.read"},
    name="readable",
)
```

The classes do the same in every version, and take as many conditions as there
are: `AllOf(*conditions)`. The policy has the same document, signature and
fingerprint either way. A condition class of your own joins with one of these,
on either side.

**Never join conditions with `and`, `or` and `not`, or compare an attribute with
`==`.** Python has its own meaning for them, and a part of the rule is gone
without an error:

| You write | You get |
| --- | --- |
| `same_tenant and mine` | `mine`: nothing separates the tenants |
| `mine or shared` | `mine`: nothing that is shared can be read |
| `not archived` | `False` |
| `ResourceAttribute("status") != "archived" and mine` | `mine`, because `!=` gives `True` |

A library cannot change that, but it can say so:

- A condition or an attribute that is used as a boolean causes a
  `FutureWarning`, and so does an attribute that is compared with a value by
  `==` or `!=`. AccessGate 2.0 will raise `TypeError` for the first. Let your
  tests fail for it today: `filterwarnings = ["error::FutureWarning"]` in the
  settings of pytest.
- Two attributes that are compared with `==` or `!=` cause no warning, since a
  program can have a good reason to compare them. A type checker finds it
  where it becomes a rule: the answer is a `bool`, and a policy takes a
  condition.
- `True`, `False`, a list, an attribute alone or a policy where a condition
  belongs raises `TypeError` when the policy is written, and the message says
  what to write. Up to 1.2, an attribute alone and an `AttributePolicy` were
  accepted there, and the policy then failed for every request, which denies.

Ask whether there is a condition at all with `if extra is not None`, not with
`if extra`.

## Built-in operators

| Operator | Meaning |
| --- | --- |
| `eq`, `neq` | Type-aware equality or inequality, also inside lists, mappings and sets; numeric int/float values interoperate, booleans remain distinct, and a member of a [text enum](#text-enums) is its text. |
| `in`, `not_in` | Exact membership of the left scalar in the right collection. |
| `contains`, `not_contains` | Exact membership of the right scalar in the left collection. |
| `intersects` | At least one exact value appears in both collections. |
| `subset_of`, `superset_of` | Exact collection inclusion. |
| `gt`, `gte`, `lt`, `lte` | Numeric comparison of int and float values; any other operand type is indeterminate. |
| `exists`, `not_exists` | Explicit presence or absence checks. |

Strings are not treated as collections. Passing a string or scalar where a
collection is required produces an indeterminate result rather than a substring
match or a negated grant. Likewise a boolean, string, `None`, `Decimal` or
date operand to an ordered comparison is indeterminate, and so is any built-in
comparison involving a NaN (`float`, `Decimal` or `complex`), including a NaN
anywhere inside a compared collection, whatever the member order. Membership
(`in`, `not_in`, `contains`, `not_contains`) in a mapping compares only its
keys, so a NaN among a mapping's values does not affect it. Register an
explicitly named custom operator if a domain requires different semantics.

Collection operands are limited to 10,000 items. Hashable values (strings,
bytes, numbers, booleans, `None`, UUIDs, dates, enum members, and tuples and
frozensets of them) are compared through exact, type-aware keys, including as
set members and mapping keys. Comparisons involving unhashable values
(mappings, lists, sets) retain exact semantics but are capped at
100,000 candidate pairs per operator, nested comparisons included; exceeding the
limit is indeterminate and therefore denies by default. Hashable values that
share one hash have to be compared in pairs too, and count against the same
limit (*New after 1.2*). A caller who chooses the numbers of a list can choose
such ones; honest lists of up to 10,000 items stay far below it.

### Text enums

A member of a text enum (Django's `TextChoices`, `StrEnum`,
`class Status(str, Enum)`) is its text (*New after 1.2*). An object that the
application has just made holds `Status.ARCHIVED`, the same object read from
the database holds `"archived"`, and this rule denies both:

```python
from access_gate import AttributePolicy, Effect, ResourceAttribute

AttributePolicy(
    ResourceAttribute("status").equals(Status.ARCHIVED),
    match_effect=Effect.DENY,
    name="archived",
)
```

It is also the rule that one has with `equals("archived")`: a policy holds the
text, whichever of the two it is written with, and has the same document,
signature and fingerprint. Roles, actions, resource kinds, attributes
(`ResourceAttribute(Field.STATUS)`) and the names of policies can be such
members too; compare `decision.policy` with `==`, as with any text. The request
keeps what you pass, so a policy in Python can still ask for the member itself.

Every other subclass of `str` is its text as well, such as Django's
`SafeString`: only the characters of a value count, whatever the class says of
equality. A member of an `IntEnum` or of `IntegerChoices` is its number.

**Up to 1.2** a condition finds a member different from its text, and a rule
like the one above does not deny the object that holds one. Pass
`document.status.value` there, or `str(document.status)` for `TextChoices`,
which also takes the text. On Python 3.11 and later, `ResourceAttribute` finds
no attribute that a member of `class Field(str, Enum)` names, so pass its
`value` as well.

### Ordinary enums

A member of `class Status(Enum)` is neither text nor a number, and equals
nothing but itself. SQLAlchemy's documentation writes enumerations that way, so
a model can hold `Status.ARCHIVED` where the policy says `"archived"`: the rule
above finds no match, and the archived document passes. Derive the class from
`str` as well, or pass the `value` of its members.

A comparison of such a member with anything but a null or a member of the same
enum causes a `FutureWarning` that points to the line which asked for the
decision (*New after 1.2*). The decision stays what it was. AccessGate 2.0 will
find the comparison indeterminate, which denies by default, and this has the
same effect today:

```python
import warnings

warnings.filterwarnings("error", "A condition compares a member", FutureWarning)
```

A [filter](filtering.md) for such a rule then raises `FilterNotSupported`, and
does not list what a decision would refuse. A list that holds both the member
and its text causes no warning.

Write policies with the value, too. A rule that says `equals(Status.ARCHIVED)`
holds only for requests with the member, and no policy document can contain it;
the [linter](testing-policies.md#checking-policies-without-a-request) reports it as
`enum-literal`. A member of an ordinary enum as the name of an attribute raises
`TypeError`. Up to 1.2, `ResourceAttribute` took one and read an attribute that
no request has.

### Nulls

A null is a fact that is not known, so a null in one attribute is never the
same as a null in another. Two attributes that are both null make every
comparison between them indeterminate: an absent claim and an empty resource
field never establish a relationship.

The same holds for the items of lists (*New after 1.2*). `contains`, `in` and
their negations are indeterminate for a null and a list that holds one, and
`intersects`, `subset_of` and `superset_of` when their answer rests on a null
that both lists hold. Such lists are easily made. This Django query gives
`[None]`, not `[]`, for a user without a team:

```python
list(User.objects.filter(pk=user.pk).values_list("teams__id", flat=True))
```

A document without a team, read the same way, has `[None]` too, and the two do
not have a team in common. Ask the relation itself, as in
`user.teams.values_list("id", flat=True)`, and the list is empty.

A null on one side only is a value like any other: it is not equal to `"a"`,
so `neq` and `not_in` match. Lists and objects that are compared as a whole
with `eq` are equal when they hold the same, nulls included. Where a null is
what you mean, name it in the policy: `equals(None)`, `is_in([None, "a"])`,
`contains(None)`.

## Grant and boundary policies

An allow policy grants on a match and denies a no-match by default:

```python
from access_gate import AttributePolicy, ResourceAttribute, SubjectAttribute

policy = AttributePolicy(
    SubjectAttribute("clearance").greater_than_or_equal(
        ResourceAttribute("classification")
    ),
    actions={"document.read"},
)
```

Set `on_no_match=MissEffect.ABSTAIN` when another independent grant is valid.
That alone still denies an indeterminate result, so a request that lacks the
policy's facts (for example, no device context) is denied even when another
grant applies. Also set `on_indeterminate=MissEffect.ABSTAIN` when missing facts
should only mean that this grant path does not apply. An allow policy that
abstains cannot grant, so this never creates access; keep the default when an
evaluation failure must block every other grant.

A deny boundary denies on a match and abstains on a no-match by default:

```python
from access_gate import AttributePolicy, ContextAttribute, Effect

blocked_country = AttributePolicy(
    ContextAttribute("country").equals("blocked"),
    match_effect=Effect.DENY,
    name="blocked_country",
)
```

The engine's default deny-overrides strategy means a matching boundary wins over
RBAC, ABAC, ownership, or other grants.

## Rules about time

A policy never reads a clock: the same request always gets the same decision,
and a signed policy set means the same thing on every server. A rule about
time compares facts that the application puts in the context, and
`time_facts()` (new after 1.2) builds them from the server's clock:

```python
from access_gate import AllOf, AttributePolicy, ContextAttribute, ResourceAttribute, time_facts

office_hours = AttributePolicy(
    AllOf(
        ContextAttribute("time.weekday").less_than_or_equal(5),            # Monday to Friday
        ContextAttribute("time.minute_of_day").greater_than_or_equal(9 * 60),
        ContextAttribute("time.minute_of_day").less_than(17 * 60 + 30),
    ),
    actions={"payout.approve"},
    name="office_hours",
)
unexpired = AttributePolicy(
    ContextAttribute("time.epoch").less_than(ResourceAttribute("expires_at")),
    actions={"link.open"},
    name="unexpired_link",
)

engine.authorize(
    subject, "payout.approve", context={"time": time_facts(timezone="Europe/London")}
)
```

In an adapter, add it in the context resolver:

```python
def context(request):
    return {**default_context_resolver(request), "time": time_facts(timezone="Europe/London")}
```

| Fact | Value |
| --- | --- |
| `epoch` | Seconds since 1970-01-01 UTC, an integer. Compare it with a stored time. |
| `date` | The local date as the integer `YYYYMMDD`, such as `20270314`. It orders as dates do. |
| `weekday` | The local ISO weekday, 1 (Monday) to 7 (Sunday). |
| `hour` | The local hour, 0 to 23. |
| `minute_of_day` | Minutes since local midnight, 0 to 1439. |
| `timezone` | The name of the zone the local facts are in. |

The ordered facts are numbers because `gt`, `gte`, `lt` and `lte` compare
numbers only. Local facts follow the zone's rules, daylight time included: on
the night clocks go back, an hour's worth of `minute_of_day` values occurs
twice.

- Take the time from the server. A time read from a request header or body is
  the caller's claim.
- `time_facts(now)` accepts epoch seconds or a datetime that has a time zone,
  for tests and for deciding about a moment other than now. A datetime without
  a zone is refused.
- A policy that reads `time.*` from a context without it cannot grant: the
  condition is indeterminate, like any missing attribute. A deny boundary
  written on a time fact needs `on_indeterminate` left at its default so that a
  missing fact does not let the request past it.
- Names other than `UTC` need the system's time zone database, or the `tzdata`
  package where there is none (Windows).

## Custom operators

Operators are local to a registry and are copied into the policy:

```python
from access_gate import AttributePolicy, OperatorRegistry, ResourceAttribute, SubjectAttribute

registry = OperatorRegistry()
registry.register("same_prefix", same_prefix)

policy = AttributePolicy(
    SubjectAttribute("cost_center").compare(
        "same_prefix", ResourceAttribute("cost_center")
    ),
    operators=registry,
)
```

Names must use lowercase letters, digits, and underscores. `exists` and
`not_exists` are reserved. Do not use custom operators for I/O, authentication,
token verification, database queries, or mutable application state. Resolve and
validate those facts before authorization.

The copied registry is frozen when attached to a policy. Build and test the
registry before policy construction; attempts to replace operators afterward
raise `TypeError`.

## Serialized policy format

`AttributePolicy.to_dict()` emits a complete `access_gate.policy.v1` document.
`dumps_policy()` and `loads_policy()` provide JSON round-tripping. The strict
parser rejects unknown fields, duplicate actions, invalid condition shapes, and
operators absent from the supplied registry.

The JSON Schema is packaged at `schema/abac-policy-v1.json` and available from
`load_policy_schema()` and the AccessGate MCP server.

Policy JSON is limited to 1,000,000 characters, 64 nested condition or literal
levels, 4,096 condition nodes/actions, and 100,000 nodes in each literal value. Deployments
should apply a smaller transport limit when their policy domain permits it.

Custom operators remain code and are not embedded in a policy document. A host
must explicitly supply the required registry when loading such a policy.

Policy decisions omit the configured condition document from metadata by
default, because literal operands may contain sensitive configuration. Set
`include_policy_document_in_metadata=True` only for a controlled diagnostic
environment whose audit sink, retention, and access controls are appropriate.
Structural evaluation metadata remains available without supplied values.

`equals(None)` and other comparisons with `None` use an explicit JSON null
literal. Omitting the operand is distinct and is valid only for operators whose
shape permits it.

## Attribute provenance

Treat each attribute as a security input:

1. Verify identity and tokens before constructing a `Subject`.
2. Obtain resource attributes from an authoritative, tenant-scoped source.
3. Define action attributes in trusted application configuration.
4. Derive context attributes through a reviewed adapter; do not trust forwarded
   headers without a validated proxy boundary.
5. Normalize identifiers and types once at the resolver boundary.
6. Avoid placing raw secrets or personal data in decision reasons or metadata.

## Rollout

Before enforcement, run representative decisions in shadow mode and compare
AccessGate outcomes with the existing authorization path. Exercise missing and
malformed attributes, cross-tenant resources, exact action names, custom
operator failures, and audit-sink failures. Monitor denial reasons by policy
identifier, retain a rollback path, then enable enforcement incrementally.

### Shadow evaluation

`ShadowAuthorizationEngine` enforces one policy set and evaluates a candidate on
the same requests, so you can see what a change would decide on real traffic
before it decides anything:

```python
from access_gate import AuthorizationEngine, ShadowAuthorizationEngine, ShadowOutcome


def report(comparison):
    # comparison.request, .enforced, .candidate, .outcome, .error_type
    if comparison.outcome is ShadowOutcome.WOULD_ALLOW:
        metrics.increment("authz.shadow.would_allow", action=comparison.request.action)


engine = ShadowAuthorizationEngine(
    current_policies,
    candidate=AuthorizationEngine(new_policies),
    observer=report,
    audit_sink=audit_sink,
)
```

It is an `AuthorizationEngine`, so it drops into `DjangoAuthorizer` and every
other caller unchanged. The decision returned, audited, and raised always comes
from the enforced policies. Nothing the candidate returns or raises, and nothing
the observer raises, can change it; such a failure is logged to
`access_gate.shadow`.

| Outcome | Meaning |
| --- | --- |
| `match` | Both decide the same effect. Reported only with `report_matches=True` |
| `would_allow` | The candidate allows what is denied today: a wider grant. Review every one |
| `would_deny` | The candidate denies what is allowed today: someone loses access |
| `candidate_error` | The candidate raised (`error_type` names the exception) |

`engine.summary()` returns the counts, and `sample_every=N` evaluates the
candidate on every Nth decision when its cost matters. The candidate must not
have an audit sink, because its decisions are not the ones in force. The
observer receives the request, so treat what it stores like audit data. Enforce
the candidate when `would_allow` and `would_deny` are both explained, by making
it the engine's policy set.

# AccessGate

[![PyPI](https://img.shields.io/pypi/v/AccessGate)](https://pypi.org/project/AccessGate/)
[![Python 3.10–3.14](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](https://pypi.org/project/AccessGate/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/Tunet-xyz/access_gate/blob/main/LICENSE)

**Composable, default-deny RBAC, ABAC, and relationship-aware authorization for
Python applications.**

Part of the [Tunet](https://www.tunet.xyz/engineering/) open-source libraries, alongside [GeoCanon](https://github.com/Tunet-xyz/geo_canon), [SessionArmor](https://github.com/Tunet-xyz/session_armor), and [SwapLayer](https://github.com/Tunet-xyz/swap_layer).

AccessGate answers one question: **may this subject perform this action on
this resource in this context?** It provides a small framework-neutral kernel,
secure decision defaults, and extension interfaces for application-specific
identity, policy, audit, and framework integration.

It is complementary to authentication and session-security packages such as
SessionArmor. Those establish who the caller is and whether the session can be
trusted; AccessGate decides what that caller is allowed to do.

## Features

- **Default deny:** abstention never grants access.
- **Deny overrides:** any explicit denial wins over grants by default.
- **Fail closed:** policy and audit failures deny access by default.
- **Exact matching:** built-in role, action, owner, and tenant comparisons never
  use substring matching.
- **Safe ABAC:** missing attributes, two attributes or lists that have only a
  null in common, NaN operands (also inside collections), non-numeric operands
  to ordered comparisons, non-collection operands to collection operators, and
  operator failures are indeterminate, cannot be negated into access, and deny
  by default. Equality and membership are type-aware, so a value of another
  type is a definite non-match that `neq`, `not_in` and `Not` turn into a match.
- **Immutable inputs:** request attributes, literal values, and decision metadata
  are recursively snapshotted before evaluation or audit.
- **Bounded evaluation:** serialized policies, condition trees, MCP messages, and
  collection workloads have explicit denial-of-service limits.
- **Verifiable policy identity:** canonical fingerprints, ordered policy-set
  fingerprints, externally verified signed envelopes, and engine-owned policy
  deployment identifiers support change control without embedding key custody.
- **No expression evaluation:** declarative policies use registered operators
  and mapping-only attribute traversal—never Python `eval` or object traversal.
- **Framework-neutral core:** no runtime dependencies and no ORM, token, or user
  model assumptions.
- **Custom from day one:** policies, decision strategies, identity/resource
  resolvers, audit sinks, and framework adapters are public extension points.

New after 1.2:

- **Roles in one map:** what each role may do, and which roles include others.
- **Proofs:** state a rule such as "a tenant mismatch is always denied", and
  AccessGate shows that the policies keep it for every request, or prints a
  request that breaks it.
- **Mistakes found early:** `accessgate lint` and a declared request schema
  find misspelled attributes, roles and actions, and comparisons that are never
  true.
- **No forgotten route:** a test fails for a Django, Flask, FastAPI or
  Starlette route that no decision guards.
- **Lists that match the policies:** the same policies become a condition for a
  Django, SQLAlchemy or SQLModel query, over shared documents, groups and labels
  too.
- **Writes decided on what they store:** whoever may change a document cannot
  move it to another tenant or give it to someone else by naming that in the
  request. With Django and with SQLAlchemy the write is undone unless the
  policies allow what it makes of the document, too.
- **Signed policies, reloaded while running:** `ManagedPolicySet` takes a new
  release only when its signature, sequence, dates and your own rules hold.
- **Wherever a decision is needed:** Django, Django REST Framework, FastAPI,
  Starlette, Flask and FastMCP servers, an AuthZEN endpoint for gateways and
  other services, and an MCP server for AI agents that write policies.
- **AI assistants that find only what the person may read:** the same policies
  filter a search in Qdrant, Chroma, MongoDB, Elasticsearch, OpenSearch and
  pgvector.

`Subject`, `Resource`, `AuthorizationRequest`, and `Decision` expose `to_dict()`
for JSON-friendly snapshots of their otherwise immutable data.

## Version 1.2

The documented authorization engine, request/decision types, built-in policies,
ABAC policy format, extension protocols, explicit Django adapter, and
`accessgate-mcp` entry point form the stable 1.x API. The core supports Python
3.10–3.14, the free-threaded build of 3.14 included, with no runtime
dependencies. Install `[django]` for Django 4.2–6.x (`Django<7`), using a
framework version still receiving upstream security updates.

Version 1.2 adds signed policy sets with rollback, expiry and audience
protection, hybrid classical and post-quantum policy signatures, shadow
evaluation of a candidate policy set, `engine.explain()` with table-driven
policy tests, step-up session requirements (`max_session_age`,
`required_binding_factors`), and MCP tools that evaluate, fingerprint and
inspect policies. It is a compatible addition: code written for 1.1 runs
unchanged. Two things to know when upgrading:

- A policy signature may now be up to 65,536 bytes. A reader still on 1.1 or
  earlier rejects an envelope whose signature is over 16,384 bytes, so upgrade
  every reader before you sign with a post-quantum or hybrid signer.
- With `ErrorMode.IGNORE`, the final decision's metadata now lists the policies
  that failed under `ignored_policy_errors`. The decision's effect is unchanged.

Since 1.1, test `decision.allowed` explicitly: using a `Decision` as a boolean
raises a warning because both allowed and denied decisions are truthy.
The `access_gate.policy.v1` format and SessionArmor assurance v1 bridge are
unchanged. Two alphas reached PyPI before 1.0.0, 0.2.0a1 and 0.3.0a1 (0.3.0a2
was prepared but never published). If you used either alpha, read the 0.3.0a2
and 1.0.0 changelog entries first: ABAC comparisons and the Django adapter now
deny some input the alphas accepted.
Future compatibility changes follow [VERSIONING.md](https://github.com/Tunet-xyz/access_gate/blob/main/VERSIONING.md).

## Installation

```bash
pip install AccessGate
```

For a framework adapter, install its extra:

```bash
pip install "AccessGate[django]"     # or [drf], [fastapi], [flask], [fastmcp]
```

The package root remains framework-neutral. A framework integration is
imported explicitly from the adapter namespace:

```python
from access_gate.adapters.django import DjangoAuthorizer
from access_gate.adapters.drf import AccessGatePermission
from access_gate.adapters.fastapi import FastAPIAuthorizer   # also plain Starlette
from access_gate.adapters.flask import FlaskAuthorizer
```

Other extras: `[signing]` for `accessgate sign` and `verify`, `[prometheus]` and
`[opentelemetry]` for the metrics sinks, `[sqlalchemy]` for resource filters in
SQLAlchemy queries. The adapters other than Django, the `accessgate` command,
the audit sinks and resource filters are new after 1.2 and are not on PyPI
until the next minor release.

New here? The [notes example](https://github.com/Tunet-xyz/session_armor/tree/main/examples/notes)
is a small Django project that uses AccessGate and SessionArmor together, with a
ten-minute walkthrough.

## Quick start

```python
from access_gate import (
    AuthorizationEngine,
    Resource,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
)

engine = AuthorizationEngine(
    [
        TenantBoundaryPolicy(actions={"incident.read"}),
        RolePolicy({"incident_manager"}, actions={"incident.read"}),
    ]
)

decision = engine.authorize(
    Subject("user-42", roles={"incident_manager"}, attributes={"tenant_id": "acme"}),
    "incident.read",
    Resource("incident", "INC-123", {"tenant_id": "acme"}),
)

assert decision.allowed
```

Tenant boundaries deliberately do not grant access. They abstain when the
tenant matches and deny when it is missing or different; another policy must
positively allow the action.

New after 1.2: one map can say what every role may do.

```python
from access_gate import RoleActionsPolicy

roles = RoleActionsPolicy(
    {
        "viewer": {"incident.read"},
        "incident_manager": {"incident.read", "incident.close"},
    }
)
```

[Roles](https://github.com/Tunet-xyz/access_gate/blob/main/docs/roles.md) shows it
with roles that include others, with owners, and with a role that may do everything.

## Attribute-based access control

ABAC policies can compare subject, resource, action, and context attributes:

```python
from access_gate import (
    ActionAttribute,
    AllOf,
    AttributePolicy,
    ContextAttribute,
    ResourceAttribute,
    SubjectAttribute,
)

document_access = AttributePolicy(
    AllOf(
        SubjectAttribute("department").equals(ResourceAttribute("department")),
        SubjectAttribute("clearance").greater_than_or_equal(
            ResourceAttribute("classification")
        ),
        ActionAttribute("risk").less_than_or_equal(3),
        ContextAttribute("device.trusted").equals(True),
    ),
    actions={"document.read"},
    name="document_access",
)
```

Conditions support `AllOf`, `AnyOf`, and `Not`, multi-valued attributes, exact
membership and set relations, numeric comparisons, and explicit existence
checks. `Not` preserves indeterminate outcomes, so a missing attribute never
becomes a grant merely because a condition was negated.

Never join conditions with Python's `and`, `or` and `not`: a part of the rule is
lost, and nothing fails. New after 1.2: `same_tenant & (mine | shared) & ~archived`
makes the same groups, and a condition that is used as a boolean causes a
warning. See
[Joining conditions](https://github.com/Tunet-xyz/access_gate/blob/main/docs/abac.md#joining-conditions).

Policies serialize to the versioned `access_gate.policy.v1` format:

```python
from access_gate import dumps_policy, loads_policy

document = dumps_policy(document_access)
restored = loads_policy(document)
```

For controlled deployments, identify the exact ordered policy set and pass that
identifier into the engine so every final and audited decision is attributable:

```python
from access_gate import AuthorizationEngine, policy_set_fingerprint

policy_set_id = policy_set_fingerprint([document_access])
engine = AuthorizationEngine([document_access], policy_set_id=policy_set_id)
```

`dumps_signed_policy()` and `loads_signed_policy()` accept application-supplied
signer/verifier protocols. AccessGate deliberately does not choose algorithms,
store keys, or implement a trust store. Pin what the deployment signs with,
`loads_signed_policy(document, verifier, algorithms={"ed25519"}, key_ids={...})`,
so an envelope naming another algorithm or key is refused before the verifier
runs. For post-quantum readiness, `HybridPolicySigner` and
`HybridPolicySignatureVerifier` sign and verify with a classical and a
post-quantum algorithm together (for example Ed25519 and ML-DSA), and every
component must verify.

To ship policies as a release that cannot be rolled back, sign the whole
ordered set and tell the reader the last sequence it accepted:

```python
from access_gate import (
    AuthorizationEngine,
    dumps_signed_policy_set,
    loads_signed_policy_set,
)

document = dumps_signed_policy_set(
    [document_access], signer, sequence=42, expires_at=expires_at, audience="prod"
)

release = loads_signed_policy_set(
    document,
    verifier,
    minimum_sequence=last_accepted_sequence,  # stored where the file's writer cannot reach
    audience="prod",
    algorithms={"ed25519"},
)
engine = AuthorizationEngine(release.policies, policy_set_id=release.fingerprint)
```

An older release, an expired one, one dated in the future, and one signed for
another audience are all refused, even though their signatures are genuine. See
[policy format guide](https://github.com/Tunet-xyz/access_gate/blob/main/docs/policy-format.md).

To see what a policy change would decide on real traffic before enforcing it,
wrap the current policies in a `ShadowAuthorizationEngine`:

```python
from access_gate import AuthorizationEngine, ShadowAuthorizationEngine

engine = ShadowAuthorizationEngine(
    current_policies,
    candidate=AuthorizationEngine(new_policies),
    observer=report_difference,  # called with each ShadowComparison that differs
)
```

Every decision still comes from `current_policies`. The candidate's result is
only compared: `would_allow` marks a grant the change would add, `would_deny`
access it would remove, and `engine.summary()` counts both.

See the [ABAC guide](https://github.com/Tunet-xyz/access_gate/blob/main/docs/abac.md) for the full data model, operator semantics,
customization rules, JSON format, and rollout guidance.

## Testing and explaining policies

`engine.explain(request)` returns the decision with every policy's part in it,
without auditing or enforcing anything:

```python
from access_gate import AuthorizationRequest

print(engine.explain(AuthorizationRequest(subject, "report.read", report)).describe())
```

```text
DENY report.read: Cross-tenant access is forbidden. [tenant_boundary]
  deny           tenant_boundary: Cross-tenant access is forbidden.
  allow          role: The subject has a required role.
```

`access_gate.testing` turns that into table-driven tests, and fails when a
policy was never reached by any case:

```python
from access_gate.testing import PolicyCase, assert_policy_cases

assert_policy_cases(
    engine,
    [
        PolicyCase.allow(admin, "report.read", own_report),
        PolicyCase.deny(admin, "report.read", foreign_report, policy="tenant_boundary"),
    ],
    require_exercised=True,
)
```

See [testing and explaining policies](https://github.com/Tunet-xyz/access_gate/blob/main/docs/testing-policies.md).

## Filtering lists by policy

A list view asks which resources a subject may read, not whether they may read
one. `engine.enforce_filter()` turns the same policies into a condition on
stored columns, so the list and the detail view cannot drift apart:

```python
from access_gate.adapters.django_orm import filter_queryset, model_resource, model_schema

DOCUMENTS = model_schema(
    Document,
    kind="document",
    attributes={"owner_id": "owner", "tenant_id": "tenant_id", "readers": "shared_with"},
    text=["owner_id", "readers"],
)


def list_documents(subject):
    rows = engine.enforce_filter(subject, "document:read", DOCUMENTS)
    return filter_queryset(Document.objects.all(), rows)


def may_read(subject, document):
    resource = model_resource(document, DOCUMENTS)
    return engine.authorize(subject, "document:read", resource).allowed
```

The filter matches a row exactly when `decide()` would allow the resource. An
attribute can be a column, a value of a related row, or a list such as the
people a document is shared with. A policy that cannot be translated with that
certainty (a custom policy, a custom operator, a comparison between two stored
columns) raises `FilterNotSupported`; nothing is approximated. That includes
text: to MySQL's default collation the tenants `acme` and `ACME` are one, and to
the filter they are two. `access_gate.adapters.sqlalchemy` does the same for
SQLAlchemy 2 and SQLModel.

A subject who has no access at all, such as one whose session has expired, is
refused with the denial of the policy that says so, and not shown an empty
list. Each list is one audited decision. `engine.resource_filter()` gives the
same filter without either, for the choices of a form field or a count. In a
view, [`require_filter()`](https://github.com/Tunet-xyz/access_gate/blob/main/docs/frameworks.md#lists)
of the Django, FastAPI and Flask adapters does it all, and in Django REST
Framework `filtered_action()`, which also answers with a 403 when a view forgets
the filter. New after 1.2. See
[filtering lists by policy](https://github.com/Tunet-xyz/access_gate/blob/main/docs/filtering.md).

### Search and retrieval for AI assistants

What an assistant finds, it can tell whoever asks. The same filter goes into
the search, so it finds only passages that this person may read:

```python
from access_gate.adapters.chroma import chroma_where


def passages_for(subject, question):
    rows = engine.enforce_filter(subject, "document:read", PASSAGES)
    return collection.query(query_texts=[question], where=chroma_where(rows), n_results=8)
```

Qdrant, MongoDB, its vector search, Elasticsearch and OpenSearch have a function
like it, and pgvector works through the Django and SQLAlchemy adapters. None of
them needs another package. New after 1.2. See
[search and retrieval for AI assistants](https://github.com/Tunet-xyz/access_gate/blob/main/docs/retrieval.md) for what to store
with a passage, LangChain and LlamaIndex, and what each store cannot ask.

## Application-defined policies

Implement the `Policy` protocol directly or wrap a function:

```python
from access_gate import Decision, FunctionPolicy

def published_incidents(request):
    resource = request.resource
    if resource and resource.attributes.get("published") is True:
        return Decision.allow("The incident is public.", policy="published")
    return None

policy = FunctionPolicy("published", published_incidents)
```

A policy returns an allow/deny `Decision`, or `None` to abstain. Custom decision
strategies can replace deny-overrides where a domain needs different semantics.
Policies exposing a validated `frozenset` in an `actions` attribute are indexed
by the engine and skipped for unrelated actions. `FunctionPolicy` supports this
directly through its `actions` argument. Use `decide_many()` for ordered batch
evaluation; every request still receives its own decision and audit event.

To decide which buttons a page shows, ask for several actions at once (new
after 1.2):

```python
can = engine.permitted_actions(
    subject, ["report.read", "report.edit", "report.delete"], report
)
show_delete_button = "report.delete" in can
```

Each action is decided as `authorize()` decides it, and nothing goes to the
audit sink, because nobody attempted anything. It is a hint for the interface,
never an authorization: call `authorize()` or `enforce()` when the action is
attempted. `ManagedPolicySet` has the same method and returns nothing while
its policy set is expired. A call takes at most 256 actions.

For mixed RBAC/ABAC grants, configure alternative grant policies to abstain on
a miss (`on_miss` for `RolePolicy`, `RoleActionsPolicy` and `OwnerPolicy`,
`on_no_match` for `AttributePolicy`) and, unless missing facts should veto every
other grant, on
an indeterminate `AttributePolicy` result (`on_indeterminate`). Explicit boundary denials still
override every grant.

## Django adapter

```python
from access_gate import AuthorizationEngine, RolePolicy
from access_gate.adapters.django import DjangoAuthorizer

authorizer = DjangoAuthorizer(
    AuthorizationEngine([RolePolicy({"admin"}, actions={"users.list"})])
)

@authorizer.require("users.list")
def user_list(request):
    ...
```

The default Django subject resolver only reads `pk` (falling back to `id`), `is_authenticated`,
`access_gate_roles`, and `access_gate_attributes`. Real applications should
normally provide a resolver that validates and maps their exact identity claims.
With SessionArmor, the subject identifier must equal the evidence's subject
identifier, which SessionArmor takes from `user.sub` before `pk`; for a user
model with `sub`, resolve the subject from `sub` (or align SessionArmor's
`get_subject_identifier()`), otherwise every request is denied with
`subject_mismatch`.
The adapter also accepts custom context and action-attribute resolvers for ABAC.
Synchronous and asynchronous Django views are supported. Async views may use
awaitable subject, resource, context, and action-attribute resolvers and an
awaitable denial handler.
In an async view the default subject resolver and the engine (every policy and
the audit sink) run in a worker thread through `sync_to_async`, so ORM-backed
policies and sinks work; pass `async_engine_in_thread=False` to keep a
non-blocking engine on the event loop.
`default_context_resolver()` provides `method`, `path`, and, when the request
carries SessionArmor evidence, `session_assurance`.

`authorizer.check(request, action, resource=...)`, or `acheck()` in an async
view, returns the audited decision for an object- or action-level check made
inside a view with the same resolvers. Test `decision.allowed`; a `Decision`
object is truthy even when it denies, so using one as a boolean emits a
`FutureWarning`, and AccessGate 2.0 will raise `TypeError` instead:

```python
from django.core.exceptions import PermissionDenied

from access_gate import Resource


def update_incident(request, incident_id):
    resource = Resource("incident", str(incident_id))
    decision = authorizer.check(request, "incident.update", resource=resource)
    if not decision.allowed:
        raise PermissionDenied
    ...
```

That decides the incident as it is. New after 1.2, `with authorizer.writing(request,
"incident.update", INCIDENTS, incident):` around what stores it decides what the
request makes of it as well, and undoes a write that the policies do not allow:
[deciding what a write stores](https://github.com/Tunet-xyz/access_gate/blob/main/docs/writes.md).
A `WriteGuard(INCIDENTS)` in your `MIDDLEWARE` finds where somebody forgot such a block:
what would store an incident without one raises an error, and stores nothing
([refusing writes that nobody decides](https://github.com/Tunet-xyz/access_gate/blob/main/docs/write-guard.md)).

Resolver exceptions propagate by default. With
`resolver_error_mode=ErrorMode.DENY`, a failure to resolve the inputs or build
the request becomes an audited denial from the `access_gate.resolver` policy.
`require()` passes that denial to the denial handler; `check()` and `acheck()`
return it and never call the denial handler. `Http404` and `PermissionDenied`
still propagate. Outside the adapter,
`AuthorizationEngine.record_denial(request, decision)` sends a denial reached
without policy evaluation through the same audit path.

## Other frameworks, the command line, and logs

- [Django REST Framework, FastAPI, Starlette and Flask](https://github.com/Tunet-xyz/access_gate/blob/main/docs/frameworks.md):
  a permission class, a dependency and a decorator that refuse a request unless
  a policy allows it, give a list view the rows that the policies allow, and
  undo a write that they do not allow.
- [The `accessgate` command](https://github.com/Tunet-xyz/access_gate/blob/main/docs/command-line.md): validate, lint, test,
  explain, fingerprint, sign and verify policy files in a terminal or in CI,
  and JSON Schemas that give editors completion and checking for policy files.
  `accessgate lint` (new after 1.2) reports mistakes that hold for every
  request: a path that can never resolve, a condition that can never match, a
  grant a deny rule always overrides.
- [Declaring what a request holds](https://github.com/Tunet-xyz/access_gate/blob/main/docs/request-schema.md) (new after 1.2):
  a policy that reads `legl_hold` or compares a number with `"5"` is valid and
  does nothing. Declare your roles, attributes, resource kinds and actions
  once, and `accessgate lint --request-schema` finds such mistakes, while
  `RequestSchemaPolicy` denies a request that lacks what the policies read.
- [Proving a rule for every request](https://github.com/Tunet-xyz/access_gate/blob/main/docs/policy-proofs.md) (new after 1.2):
  state what must always hold, such as "nobody without the role admin is
  allowed document.delete" or "a tenant mismatch is always denied", and
  `accessgate prove` answers proved, violated with a real request that
  breaks it, or unknown. Roles and their hierarchy, owners, tenants, sessions
  and lists are worked out for every request; unknown, which a Python policy
  of your own leads to, is never counted as proved.
  `ManagedPolicySet(invariants=...)` holds every signed release to the same
  rules while the application runs, and refuses one that breaks them.
- [Logs and metrics](https://github.com/Tunet-xyz/access_gate/blob/main/docs/observability.md): a structured log line for every
  decision, and counters for Prometheus, OpenTelemetry or any metrics client.
- [Decisions for a SIEM](https://github.com/Tunet-xyz/access_gate/blob/main/docs/siem.md) (new after 1.2): logging
  formatters that write each decision as OCSF or as the Elastic Common Schema,
  and rules to start with.
- [Finding routes that nothing guards](https://github.com/Tunet-xyz/access_gate/blob/main/docs/route-audit.md) (new after 1.2):
  `access_gate.routes` lists every route of a Django, Flask, FastAPI or
  Starlette application and whether a decision is made before its handler
  runs. `assert_routes_guarded()` fails a test for a route you forgot, and
  `python -m access_gate.routes` does the same in CI.
- [MCP servers (FastMCP)](https://github.com/Tunet-xyz/access_gate/blob/main/docs/fastmcp.md) (new after 1.2):
  `access_gate.adapters.fastmcp` decides every tool call, resource read,
  prompt and list of a FastMCP server, maps a tool to the object a call
  touches, and leaves what a caller may not use out of the lists. A request
  without a subject is denied, over stdio too.
- [AuthZEN decision point](https://github.com/Tunet-xyz/access_gate/blob/main/docs/authzen.md) (new after 1.2):
  `access_gate.authzen` answers OpenID AuthZEN Authorization API 1.0 requests,
  so an API gateway or another service can ask the engine over HTTP. Callers
  are authenticated first, a role in a request is not believed unless you say
  so, and what cannot be evaluated is denied. The Search APIs are not
  implemented.

```console
$ accessgate test --policies policies.json --cases cases.json --require-exercised
3 case(s), 0 failure(s).
```

## SessionArmor integration

With SessionArmor, the integration is explicit and deny-only:
`SessionAssurancePolicy` denies a request that lacks fresh, subject-bound session
evidence and otherwise abstains, so another policy still makes the grant:

```python
from access_gate import AuthorizationEngine, RolePolicy, SessionAssurancePolicy

engine = AuthorizationEngine([
    SessionAssurancePolicy(actions={"records.read"}),
    RolePolicy({"records_reader"}, actions={"records.read"}),
])
```

The default Django adapter carries SessionArmor's versioned
`request.session_assurance` evidence into authorization context without a hard
package dependency. Missing, stale, malformed, future-dated, unbound, or
subject-mismatched evidence denies; valid evidence never grants by itself.

By default the policy also requires continuity and claim binding in the
evidence (`require_binding=True`, `require_claim_binding=True`). For sensitive
actions, `max_session_age` (seconds since the session was established) requires
a recent sign-in, and `required_binding_factors` names factors the session must
be bound to:

```python
SessionAssurancePolicy(
    actions={"records.export"},
    max_session_age=900,
    required_binding_factors={"ip"},
    name="session_assurance.export",
)
```

### Requiring an authentication method, and telling the user

New after 1.2 (unreleased). SessionArmor (the release after 1.2) lists the
authentication methods a session has proven, as the application recorded
them. `required_authentication_methods` requires all the named methods, and
`max_authentication_age` (seconds) that each was proven that recently:

```python
SessionAssurancePolicy(
    actions={"payout.approve"},
    required_authentication_methods={"otp"},  # the application's own method names
    max_authentication_age=300,
    name="session_assurance.payout",
)
```

A bare 403 does not tell the user that entering a code would let them through.
When the user can clear a session denial, the decision carries a challenge, and
`session_challenge()` reads it:

```python
from urllib.parse import quote

from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect

from access_gate import session_challenge


def approve_payout(request):
    decision = authorizer.check(request, "payout.approve")
    if not decision.allowed:
        challenge = session_challenge(decision)
        if challenge is None:
            raise PermissionDenied          # not the session, or not the user's to fix
        if challenge.action == "step_up":   # signed in; prove challenge.methods
            return redirect("/verify/?next=" + quote(request.get_full_path()))
        return redirect_to_login(request.get_full_path())  # "sign_in"
    ...
```

| `challenge.action` | When | Also set |
| --- | --- | --- |
| `sign_in` | No authenticated subject, no session or one SessionArmor just terminated, or the sign-in is older than `max_session_age` | `max_age` for an old sign-in |
| `step_up` | A required method is missing (`authentication_method_required`) or too old (`recent_authentication_required`) | `methods`: every method to prove, missing or too old (empty: any method), and `max_age` |

`challenge.to_dict()` is a JSON body for an API, and each adapter has a
ready-made handler that sends it for every `require()` (new after 1.2):
`FastAPIAuthorizer(..., denial_handler=challenge_denial)`, and the same for
Flask and Django, answers 401 `sign_in_required` or 403 `step_up_required`
with the challenge ([frameworks](https://github.com/Tunet-xyz/access_gate/blob/main/docs/frameworks.md)). Every other
`assurance_failure` (stale or missing evidence, a subject mismatch, a missing
binding, evidence from a path that is exempt from SessionArmor or that its
middleware did not evaluate) is a fault in the integration that no user action
clears, and has no challenge. A challenge says what the session lacks, not that the request will
be allowed once it has it: the other policies are evaluated again. Evidence
that lists no methods, including evidence from SessionArmor 1.2 or earlier,
never meets a method requirement.

### Impersonated sessions

When support staff use a session in a user's place (SessionArmor's
`impersonate()`, new after 1.2), the evidence names them, and the policy
treats the session accordingly:

```python
engine = AuthorizationEngine([
    SessionAssurancePolicy(),                  # an impersonated session is a session
    SessionAssurancePolicy(                    # the user's alone
        actions={"account.delete", "password.change"},
        allow_impersonation=False,
        name="users_alone",
    ),
    SessionAssurancePolicy(
        actions={"payout.approve"},
        max_session_age=900,
        name="recent_sign_in",
    ),
    RolePolicy({"member"}),
])
```

The third needs no flag: by default an impersonated session meets no
requirement about how or when the user authenticated (`max_session_age`,
`required_authentication_methods`, `max_authentication_age`), because the user
did not. A session someone started a minute ago in the user's place is not a
recent sign-in. `allow_impersonation=True` judges it like any other session,
for the few actions support must reach. The denial's `assurance_failure` is
`impersonation_not_allowed`, and it has no challenge: nothing the impersonator
can do clears it.

`impersonator(request)` returns the subject of the person acting, or `None`,
and `LoggingAuditSink` adds it to the decision line as `impersonator`, so the
log says who did what in whose name. (If your policy reads the evidence from
another `context_key`, give the sink the same one as `session_context_key`;
`include_subject=False` leaves both names out.) Evidence about impersonation
that SessionArmor would not write (an impersonator without a deadline, a
deadline that has passed, methods on an impersonated session) is denied with
`invalid_impersonation_evidence` or `impersonation_expired`. Who may impersonate whom is an
ordinary decision of your own (an action such as `user.impersonate`);
SessionArmor starts, limits and ends the session.

`SESSION_ASSURANCE_SCHEMA` and `SESSION_ASSURANCE_CONTEXT_KEY` name the
evidence contract the two libraries share. See
SessionArmor's [AccessGate integration guide](https://github.com/Tunet-xyz/session_armor/blob/main/docs/access-gate-integration.md).

## MCP server

AccessGate includes a local stdio MCP server:

```bash
accessgate-mcp
```

`python -m access_gate.mcp` starts the same server. From a source checkout, run
`python mcp/server.py`. The server exposes package
capabilities, authorization-model guidance, the ABAC JSON Schema, exact built-in
operator discovery, and read-only policy validation. `evaluate_policy` decides
synthetic requests against drafted policies with the real engine,
`fingerprint_policies` returns the `policy_set_id` for a policy set,
`inspect_signed_policy` describes a signed envelope without verifying it, and
`get_reference` returns denial reasons with their fixes and complete recipes
that the test suite runs. It does not authenticate
users, evaluate production identity data, or change application policy. It runs locally
under the caller's control, makes no network connections, and needs no
credentials or account. See [mcp/README.md](https://github.com/Tunet-xyz/access_gate/blob/main/mcp/README.md) for its
methods, tools, and limits.

## Scope and limitations

AccessGate does not authenticate users, validate JWTs, secure sessions, query
application permissions, or decide how tenants and resources are represented.
A resource filter is a condition for your own query; AccessGate does not run
queries or enforce row-level security in the database.
Those are application and adapter responsibilities. See
the [architecture](https://github.com/Tunet-xyz/access_gate/blob/main/docs/architecture.md) and
[customization](https://github.com/Tunet-xyz/access_gate/blob/main/docs/customization.md) guides. AccessGate provides its own
policy format but does not claim wire compatibility with XACML, Cedar, Rego, or
other policy languages.

Version 1.0 defines API stability. The package has not received an independent
security audit or government/NATO accreditation. The [security assurance case](https://github.com/Tunet-xyz/access_gate/blob/main/docs/SECURITY_ASSURANCE.md)
records the limits of mutation, fuzz, and deployment evidence.

## Documentation

- [Documentation index](https://github.com/Tunet-xyz/access_gate/blob/main/docs/README.md): guides, security
  documents, and the [release procedure](https://github.com/Tunet-xyz/access_gate/blob/main/docs/RELEASE.md).
- Guides: [architecture](https://github.com/Tunet-xyz/access_gate/blob/main/docs/architecture.md), [attribute-based access control](https://github.com/Tunet-xyz/access_gate/blob/main/docs/abac.md), [customization](https://github.com/Tunet-xyz/access_gate/blob/main/docs/customization.md), [testing and explaining policies](https://github.com/Tunet-xyz/access_gate/blob/main/docs/testing-policies.md), [roles](https://github.com/Tunet-xyz/access_gate/blob/main/docs/roles.md), [filtering lists by policy](https://github.com/Tunet-xyz/access_gate/blob/main/docs/filtering.md), [deciding what a write stores](https://github.com/Tunet-xyz/access_gate/blob/main/docs/writes.md), [refusing writes that nobody decides](https://github.com/Tunet-xyz/access_gate/blob/main/docs/write-guard.md), [search and retrieval for AI assistants](https://github.com/Tunet-xyz/access_gate/blob/main/docs/retrieval.md), [policy format](https://github.com/Tunet-xyz/access_gate/blob/main/docs/policy-format.md), [reloading a signed policy set](https://github.com/Tunet-xyz/access_gate/blob/main/docs/policy-source.md), [declaring what a request holds](https://github.com/Tunet-xyz/access_gate/blob/main/docs/request-schema.md), [proving a rule for every request](https://github.com/Tunet-xyz/access_gate/blob/main/docs/policy-proofs.md), [framework adapters](https://github.com/Tunet-xyz/access_gate/blob/main/docs/frameworks.md), [finding routes that nothing guards](https://github.com/Tunet-xyz/access_gate/blob/main/docs/route-audit.md), [MCP servers (FastMCP)](https://github.com/Tunet-xyz/access_gate/blob/main/docs/fastmcp.md), [AuthZEN decision point](https://github.com/Tunet-xyz/access_gate/blob/main/docs/authzen.md), [the `accessgate` command and editor support](https://github.com/Tunet-xyz/access_gate/blob/main/docs/command-line.md), [logs and metrics](https://github.com/Tunet-xyz/access_gate/blob/main/docs/observability.md), [decisions for a SIEM](https://github.com/Tunet-xyz/access_gate/blob/main/docs/siem.md), [MCP server](https://github.com/Tunet-xyz/access_gate/blob/main/mcp/README.md).
- Security: [security policy](https://github.com/Tunet-xyz/access_gate/blob/main/SECURITY.md),
  [threat model](https://github.com/Tunet-xyz/access_gate/blob/main/docs/THREAT_MODEL.md),
  [security assurance](https://github.com/Tunet-xyz/access_gate/blob/main/docs/SECURITY_ASSURANCE.md),
  [audit scope](https://github.com/Tunet-xyz/access_gate/blob/main/docs/AUDIT_SCOPE.md), and
  [secure development](https://github.com/Tunet-xyz/access_gate/blob/main/docs/SECURE_DEVELOPMENT.md).
- [Changelog](https://github.com/Tunet-xyz/access_gate/blob/main/CHANGELOG.md), including which versions reached PyPI.

## Development

```bash
git clone https://github.com/Tunet-xyz/access_gate.git
cd access_gate
python -m pip install -e ".[dev]"
python -m ruff check src tests fuzz tools
python -m mypy src/access_gate
python -m bandit -r src/access_gate
python -m pytest --cov=access_gate --cov-report=term-missing
python -m tools.authorization_benchmark --enforce
```

These are the checks the manual CI workflows run. The
[security assurance case](https://github.com/Tunet-xyz/access_gate/blob/main/docs/SECURITY_ASSURANCE.md) lists the full
evidence commands, including the dependency audit. Security reviewers should begin with the
[threat model](https://github.com/Tunet-xyz/access_gate/blob/main/docs/THREAT_MODEL.md) and the
[audit scope](https://github.com/Tunet-xyz/access_gate/blob/main/docs/AUDIT_SCOPE.md).

## Contributing and releases

See [CONTRIBUTING.md](https://github.com/Tunet-xyz/access_gate/blob/main/CONTRIBUTING.md) for the owner-reviewed contribution
process and [VERSIONING.md](https://github.com/Tunet-xyz/access_gate/blob/main/VERSIONING.md) for the shared SemVer and
release policy. Report vulnerabilities privately as described in
[SECURITY.md](https://github.com/Tunet-xyz/access_gate/blob/main/SECURITY.md). CI workflows run only when the owner
starts them, so include your local test results in pull requests. Everyone
taking part follows the [code of conduct](https://github.com/Tunet-xyz/access_gate/blob/main/CODE_OF_CONDUCT.md).

## License

MIT. Copyright (c) 2026 Tunet Ltd. See [LICENSE](https://github.com/Tunet-xyz/access_gate/blob/main/LICENSE).

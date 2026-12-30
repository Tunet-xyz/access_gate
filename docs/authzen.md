# AuthZEN: answering other systems' authorization questions

New after 1.2.

[OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html)
is a standard wire format between whatever enforces a decision (an API
gateway, an identity provider, another service: the *enforcement point*) and
whatever makes it (the *decision point*). `access_gate.authzen` makes an
AccessGate engine a decision point, so anything that speaks AuthZEN can ask
it, with the same policies and the same audit trail as your own code.

It implements the Access Evaluation API, the Access Evaluations API (several
questions in one request) and the metadata document. It does not implement the
Search APIs, and the metadata does not advertise them. It needs no web
framework and adds no dependency.

Inside one application you do not need this: call `engine.authorize()`, or
use a [framework adapter](frameworks.md). AuthZEN is for a question that
arrives over the network from a system you did not write.

## Serving decisions

```python
import os

from access_gate import AuthorizationEngine, RolePolicy, Subject
from access_gate.authzen import AuthZENDecisionPoint, asgi_app, bearer_authenticator

engine = AuthorizationEngine([RolePolicy({"editor"}, actions={"document:write"})])


def subject(claimed, caller):
    """Who the claimed subject is. Roles come from your records, not the request."""
    user = directory.get(claimed["id"]) if claimed["type"] == "user" else None
    return None if user is None else Subject(user.id, roles=user.roles)


point = AuthZENDecisionPoint(
    engine,
    subject_resolver=subject,
    issuer="https://authz.example.com",
)
app = asgi_app(
    point,
    authenticate=bearer_authenticator({"api-gateway": os.environ["GATEWAY_AUTHZEN_TOKEN"]}),
)
```

`app` is an ASGI application: run it with any ASGI server, or mount it in a
Starlette or FastAPI application (`app.mount("/", authzen_app)`). It serves:

| Request | Answer |
| --- | --- |
| `POST /access/v1/evaluation` | One decision |
| `POST /access/v1/evaluations` | A decision for each evaluation in the request |
| `GET /.well-known/authzen-configuration` | The metadata document, when `issuer` is set. Public |

```console
$ curl -s https://authz.example.com/access/v1/evaluation \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"subject": {"type": "user", "id": "alice@example.com"},
         "action": {"name": "document:write"},
         "resource": {"type": "document", "id": "123"}}'
{"decision":true}
```

In another framework, call `point.handle()` from a view. It takes the method,
the path below the mount point, the headers and the body, and returns the
status, headers and body to send:

```python
# Django
from django.http import HttpResponse


def authzen(request, path):
    caller = authenticate_enforcement_point(request)   # its name, or None
    answer = point.handle(
        request.method, "/" + path, request.headers, request.body, caller=caller
    )
    return HttpResponse(answer.body, status=answer.status, headers=dict(answer.headers))
```

That view must be exempt from CSRF checks and from the session middleware's
redirects: its callers are services that authenticate with a credential in the
request, not browsers with a cookie.

## How a request becomes a decision

| In the request | In the engine |
| --- | --- |
| `subject` | Passed to `subject_resolver(subject, caller)`, which returns the `Subject`, or `None` for one it does not know or accept |
| `action.name`, `action.properties` | The action and its `action_attributes` |
| `resource.type`, `.id`, `.properties` | `Resource(kind, identifier, attributes)` |
| `context` | The context, after `context_resolver(context, caller)` when you pass one |

Every evaluation that reaches the engine goes through its `decide()`, so it is
audited like any other decision. One that is answered `false` before that (a
subject the resolver does not accept, a resolver that raises) is recorded with
the engine's `record_denial()`: the claimed subject as an unauthenticated one,
with the caller's name in its `asserted_by` attribute, the action and the
resource, without properties or context. A `ManagedPolicySet` can be used in
place of the engine.

The answer is `{"decision": true}` or `{"decision": false}` and nothing else,
whatever the reason. Pass `decision_context=denial_context` to add the reason
and the deciding policy's name to a denial, and the
[session challenge](frameworks.md) when the user can clear it. Those describe
your policies to every caller, so use it only where every caller may know
them.

## What is trusted

**Everything in a request is the caller's claim**: who the subject is, its
properties, the resource's properties and the context. The standard assumes
that the decision point trusts the enforcement point. So:

- **The caller is authenticated before anything is read.** `handle()` answers
  `401` without a caller's name, and `asgi_app()` has no default
  authenticator: it authenticates from the headers and reads the body of an
  authenticated `POST` to one of the two endpoints only, up to the limit. With
  `handle()` in another framework, do the same in your view. `bearer_authenticator()` checks a token per caller in
  constant time. Use a client certificate or an OAuth access token instead
  where your gateway verifies one, and return the caller's name from your own
  `authenticate(headers)`. Serve it over TLS only.
- **There is no default that believes a role in a request.**
  `subject_resolver` is required. Look the subject up in your own records, as
  above. `subject_asserted_by_caller(roles_property="roles")` takes the
  caller's word for the subject and its roles: use it only where every caller
  is trusted to say what a user may do, because then a role in a request is as
  good as a role in your directory.
- **Resource properties and context decide too.** An `OwnerPolicy` compares
  the subject with `resource.properties.owner_id` as the caller sent it. Where
  a caller should not be believed about a fact, replace or drop it in
  `context_resolver`, or have the policy read a fact your resolver supplies.
- **Each caller has a name.** Both resolvers get it, so one caller can be
  trusted for less than another.

`SessionAssurancePolicy` reads SessionArmor's evidence from the context key
`session_assurance`, and believes it. A caller must therefore never be the
one to supply it. The decision point removes that key from every request's
context before `context_resolver` runs, and logs a warning that names the
caller and the key, so over AuthZEN the policy denies unless your
`context_resolver` adds evidence from a session your own application
verified.

By default the keys removed in that way are `session_assurance` and the
`context_key` you gave any `SessionAssurancePolicy`. They are found when the
decision point is created, in the decider's `policies` and in those of every
engine it holds: a `ManagedPolicySet`, a `ShadowAuthorizationEngine`, or a
decider of your own that keeps an engine, or several, in its attributes. A decider that shows
neither (one that closes over its engine in a function) gives nothing to
find: name the keys yourself.

`reserved_context_keys` replaces that default. Name every context key a policy
of yours treats as verified, such as a `device_trusted` that only your
resolver should set, and the session keys with them. A
`SessionAssurancePolicy` whose key you left out is logged as a warning when
the decision point is created, because a caller can then supply its evidence.

```python
AuthZENDecisionPoint(
    engine,
    subject_resolver=directory,
    context_resolver=add_verified_facts,
    reserved_context_keys={"session_assurance", "device_trusted"},
)
```

## Closed by default

| What happens | The answer |
| --- | --- |
| The engine allows | `200` `{"decision": true}` |
| The engine denies, or the resolver returns `None` | `200` `{"decision": false}` |
| A resolver or the engine raises, or the request holds a value the engine refuses (nested too deeply, for example) | `200` `{"decision": false}`, and the cause in the `access_gate.authzen` log |
| A required field is missing or has the wrong type, the body is not one JSON object, a member name is repeated, a number is `NaN`, `Infinity` or too large to hold (`1e999`), arrays and objects nest more than 96 deep | `400`, and nothing is decided or audited |
| No authenticated caller | `401` with `WWW-Authenticate` |
| Not `POST`, not `application/json`, a body over `max_body_bytes` (1 MiB) | `405`, `415`, `413` |

Unknown fields are ignored, as the standard requires. A key that is `null` is
an absent key: in an evaluation the request's default applies. A request's
`X-Request-ID` is returned with the answer, errors and `401` included; one
that is longer than 256 characters or not printable ASCII is refused with
`400` and not returned, because it cannot be sent back as a header.

Nesting is counted before the body is parsed. Python's JSON parser recurses,
and a body nested thousands deep can end the process in a thread with a small
stack, so such a body never reaches it.

## Several questions at once

`/access/v1/evaluations` takes an `evaluations` array. The request's own
`subject`, `action`, `resource` and `context` are the defaults for each
evaluation, and an evaluation's own key replaces the default whole (a context
is not merged). `options.evaluations_semantic` chooses where to stop:

| Value | Meaning |
| --- | --- |
| `execute_all` (default) | Decide every evaluation |
| `deny_on_first_deny` | Stop at the first `false`. The answer holds the decisions up to it |
| `permit_on_first_permit` | Stop at the first `true` |

An unknown value is refused with `400`: the standard does not define one, and
a guess could turn "all of these" into "any of these". Every evaluation is
checked before any is decided, so a request with one invalid evaluation is
refused whole and leaves nothing in the audit log. At most `max_evaluations`
(256; you can raise it to 1,000) are accepted in one request. Without the
array, or with an empty one, the request is a single evaluation and gets a
single decision.

A default that several evaluations share is resolved once for the request:
`subject_resolver` and `context_resolver` are called once for the shared
subject and the shared context, not once for each evaluation, and each
evaluation is still decided and audited separately. Write resolvers that give
the same answer for the same input within a request.

## Metadata

With `issuer`, `GET /.well-known/authzen-configuration` returns:

```json
{
  "policy_decision_point": "https://authz.example.com",
  "access_evaluation_endpoint": "https://authz.example.com/access/v1/evaluation",
  "access_evaluations_endpoint": "https://authz.example.com/access/v1/evaluations"
}
```

`issuer` must be an `https` URL without a query, a fragment or credentials
(`http` is accepted for `localhost`). The standard puts the well-known path
between the host and any path of the issuer. If yours has a path, serve
`point.metadata()` at that URL yourself.

## Limits

- The Search APIs (which subjects, resources or actions are permitted) are not
  implemented.
- The metadata is not signed, and decisions are not signed.
- Rate limiting is your server's or gateway's job. An authenticated caller can
  ask any question, and so learn what your policies allow: give each caller
  its own credential, and log what it asks (the audit sink records every
  decision).
- `asgi_app()` decides on the event loop. Policies are pure and fast; a
  resolver that queries a database blocks the loop while it does.
- The working group's conformance harness has not been run against it, and
  it holds no certification. `tests/test_authzen_scenario.py` reproduces the
  requests and expected answers of the Basic and Batch levels of the working
  group's certification scenario
  (`certification/authorization-api-1_0-scenario.md` in `openid/authzen`, as
  read on 2026-12-28) against `handle()`, and they pass. Its Search and
  Discovery levels are not covered. The other tests follow the published
  standard's text.

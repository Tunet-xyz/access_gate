# AccessGate threat model

This threat model covers the framework-neutral AccessGate package at a specific
source revision. It is not a system accreditation and must be combined with the
host application's identity, data, deployment, and operational threat models.

## Security objective

Given immutable subject, action, resource, action-attribute, and context inputs,
AccessGate must grant only when a configured policy produces a valid allow and
the configured decision strategy accepts it. Missing facts, malformed policies,
extension failures, abstention, and ambiguous results must not create access.

## Assets and trust boundaries

- Protected assets are authorization decisions, policy documents, policy-set
  identity, and audit records.
- Identity providers, JWT/session verification, databases, proxy headers,
  signing keys, and deployment configuration are outside the package boundary.
- Resolver output crosses from the host application into AccessGate and is
  trusted only after application validation.
- Custom policies, operators, strategies, resolvers, signers, verifiers, and
  audit sinks are executable trusted extensions.
- Serialized and MCP policy input is untrusted. Signed-policy trust is supplied
  by the caller's verifier and external key store.

## Threats and controls

| Threat | Package control | Residual responsibility |
| --- | --- | --- |
| Missing, null, malformed, or type-confused attributes produce a grant | Tri-state ABAC, indeterminate-preserving negation, default deny, property tests | Resolver schemas and authoritative attribute provenance |
| A misspelled or mistyped name makes a deny rule that never denies, or a resolver stops supplying what a rule reads | A `RequestSchema` declares what a request holds: `lint_policies(schema=...)` reports every name, value and type in the policies that no request has, and `RequestSchemaPolicy` denies a request that lacks an attribute, holds another type or a value that is not listed. The logged messages hold names and types, never the value of an attribute, and stop after 1,000 | Write the schema from the code that builds the requests, not from the policies, and enforce it. It says nothing about whether a value is true |
| A list, a count, a page number or a search shows what the policies refuse one by one | `enforce_filter()` makes the condition of a list from the same policies, refuses who has no access, and raises where it cannot be certain; the adapters give it to the view | Apply it before anything counts, orders or searches. Filter what a request refers to as well: the choices of a related field |
| A change takes a resource out of the rules that allowed it: the request names another tenant or another owner (mass assignment), or puts a new resource where its creator may put none | `authorize_write()` decides the resource as it is stored and as the write makes it. `writing()` in Django, `write_action()` in Django REST Framework, and `require_write()` in FastAPI and Flask or a `GuardedWrite` with SQLAlchemy read both from the database, hold the row meanwhile where the database can, and undo what is denied | Use them for every write, and keep effects outside of the database until it is allowed ([deciding what a write stores](writes.md)) |
| A delete takes along what someone else has: a folder of the caller holds folders of others (`CASCADE`) | A block with `deletes=True` decides each object of the model that goes with a deleted one as it was stored, whether the framework deletes it or the database, and undoes everything if one is denied. One that would only lose its reference is refused | Name the rule in the model (`on_delete` in Django, `ondelete` in SQLAlchemy), as one that only the database has is not seen. What goes with it in other models needs a decision with a schema of its own ([deletes](writes.md#deletes)) |
| A new view, a signal handler or a job stores something, and nobody has thought of a policy | A `WriteGuard` sends no statement that writes to a guarded table, unless a block that decides its rows sends it. In Django it guards each request, as middleware, and what it decorates. With SQLAlchemy it guards an engine | Give it every schema, and every engine. Put it around the jobs, too. Review the `exempt()` blocks, and do not leave it at `report_only`. It does not see what goes past the framework, or what the database does in a trigger ([what a guard does not see](write-guard.md#what-a-guard-does-not-see)) |
| An AI assistant answers from a document that the person who asks may not read | The same filter for a vector store or a search engine, applied while it searches; `FilterNotSupported` for what the store cannot ask; `check_mappings()` for fields that Elasticsearch compares loosely | Take the person from the session or the token, never from the model. Check the facts of a passage before you store it, and write them again when access changes ([search and retrieval](retrieval.md)) |
| An answer tells a caller that an object exists, which they may not know | With `access_gate_hidden_without`, a Django REST Framework view answers for a hidden object as for a missing one: a 404 with the same body, whatever the request wanted with it | Elsewhere, answer both alike yourself. Response times, and errors of unique fields when something is created, can still tell |
| Cross-tenant or relationship bypass | Exact matching, explicit deny boundaries, deny-overrides | Every protected path must configure and invoke its boundary policy |
| Role inheritance grants more than intended, or changes policies that were not written for it | `RoleHierarchy` is immutable, bounded and refuses cycles; inherited roles exist only inside a policy that was given the hierarchy, never in the subject, the engine, a deny policy or an ABAC condition | Review a hierarchy like a policy and keep it in trusted configuration; check every policy before expanding roles in a resolver |
| Policy tampering or stale policy deployment | Canonical fingerprints, signed envelopes, engine-owned `policy_set_id` | Trusted key management, approval and distribution |
| A policy change silently widens or removes access when it is enforced | `accessgate diff --fail-on widened` and `compare_exactly()` compare the policies before and after for every request and show one that is newly allowed. `ShadowAuthorizationEngine` evaluates the candidate on live requests and reports `would_allow` and `would_deny` without changing any decision | Compare in CI, and review what is newly allowed; run the candidate in shadow on representative traffic before enforcing where a policy of your own cannot be compared for every request |
| A genuine but withdrawn, expired or other environment's policy set is put back | `loads_signed_policy_set()` verifies the signature, then refuses a `sequence` below `minimum_sequence`, a future `issued_at`, a passed `expires_at` and a different `audience` | Keep the last accepted sequence where the policy file's writer cannot change it; renew releases before they expire |
| A running application takes up a withdrawn, unverified or half-written policy set, or keeps serving an expired one | `ManagedPolicySet` replaces its engine only with a verified release that has a higher sequence, pins algorithms and keys, stores the sequence before the swap, denies every decision once the release in use has expired, and reports refusals as fixed text | Keep the sequence store writable by the application only; renew before expiry and alert on rejected refreshes; secure the callable that fetches a remote source; decide through the managed set, not through an engine kept from it |
| A genuine signed release holds a mistake, or its signer grants what they should not | `ManagedPolicySet(invariants=...)`: rules stated in the application's code are proved for every request against the engine a release would produce, and a release that breaks one, or is not proved to keep it, is refused before it is used | State the rules that matter and keep them where the policies' authors cannot change them alone. What no rule covers is not checked |
| A quantum computer, or a flaw in one algorithm, forges a policy signature | Hybrid envelopes (`HybridPolicySigner`, `HybridPolicySignatureVerifier`) need every component signature; signatures up to 65,536 bytes fit ML-DSA and SLH-DSA | Choose and operate the algorithms and keys; re-sign policies in use and retire classical-only keys |
| Signature algorithm or key confusion | `loads_signed_policy(algorithms=..., key_ids=...)` refuses an unpinned algorithm or key before the verifier runs | Pin both, and keep the verifier's own trust store strict |
| Policy or audit extension raises or returns an invalid value | Fail-closed error modes and result validation; a failure ignored under `ErrorMode.IGNORE` is named in the audited decision | Do not select permissive modes for security-critical extensions |
| Live but weak or old session reaches a sensitive action | `SessionAssurancePolicy` freshness, subject match, `max_session_age` and `required_binding_factors` | Configure them per action; SessionArmor must bind sessions at login |
| A session that proved only a weak authentication method reaches an action that needs a stronger one | `SessionAssurancePolicy(required_authentication_methods=..., max_authentication_age=...)` denies unless the evidence lists every method, each proven within the session and recently enough; a malformed list, more than 16 methods or a time outside the session denies; evidence without a list never satisfies | The application verifies each method and records it with SessionArmor, which binds the record to the session; AccessGate trusts the evidence in the request context as it trusts the rest of it |
| Someone using a session in the user's place (support impersonation) reaches what is the user's alone, or passes a recent-sign-in requirement with a session they just started | `SessionAssurancePolicy` reads the impersonator from SessionArmor's evidence: a requirement about how or when the user authenticated is not met, `allow_impersonation=False` closes an action outright, and impersonation evidence that is malformed, incomplete or past its deadline is denied. `LoggingAuditSink` names the impersonator on each decision line (with `include_subject`, reading the evidence from `session_context_key`) | The application decides who may impersonate whom, and marks the actions that are the user's alone. Evidence from a SessionArmor without impersonation names nobody |
| A challenge reveals something to the caller | `session_challenge()` returns only an action, the `assurance_failure` code, method names and an age, validates the metadata it reads, and returns nothing for an allowed decision or a denial that is not a session challenge | Send it only to the caller whose request was denied; a custom policy that writes `challenge` metadata is trusted like any policy |
| A denial handler turns a denial into access, or leaks the denial | In every adapter the view or route handler never runs after a denial: a FastAPI handler that returns leaves the plain 403, a Flask handler that returns nothing leaves `abort(403)`, and an exception from a handler propagates. `challenge_denial` sends only `challenge_response()`: the challenge, never the reason text, policy name or other metadata, with `Cache-Control: no-store` | A handler of your own decides what its response reveals; a Flask or Django handler's response is sent as it is |
| An unaudited capability check is used as the authorization, or is used to probe the policy at volume | `permitted_actions()` returns only the names of the permitted actions, never a `Decision` to pass on; it evaluates the same policies with the same error handling as `authorize()`, takes at most 256 actions a call, and a `ManagedPolicySet` returns nothing while expired | It audits nothing by design, so the attempted action must still go through `authorize()` or `enforce()`; rate-limit the pages that call it like any other page |
| Policy literals or supplied values leak through diagnostics | Safe reasons, immutable metadata, policy-document redaction by default | Audit access control, retention, and application-provided reason hygiene |
| Resource exhaustion through policy JSON or collections | Document, depth, node, action, message, collection and comparison bounds | Transport limits, process limits, rate limiting and capacity planning |
| Arbitrary code execution through policy expressions | Declarative operators, mapping-only traversal, no `eval` | Custom operators remain trusted code and require review |
| A web endpoint answers without an authorization decision | The DRF, FastAPI and Flask adapters deny an endpoint with no mapped action or missing configuration, deny on anything but an allow, and the DRF mixin refuses a response produced without its object decision | Every endpoint must use the adapter; the DRF mixin acts after the view has run, so views must load the object before acting on it |
| Audit records or metrics are forged, broken or leak personal data | `LoggingAuditSink` strips control and escape characters and bounds every value; metric labels are effect, action and policy only; the OCSF and ECS formatters of `access_gate.siem` read only a line that begins with the marker, refuse one that names a field twice, and add nothing about the subject or the resource that the line does not hold | Access control, retention and integrity of the log, which is not sealed in any form; action names fixed in code, never built from request data |
| The `accessgate` command exposes or misuses a signing key, or accepts a replaced release | Keys are read only from files and never printed; `verify` pins Ed25519 and one key id, and requires `--minimum-sequence` for a policy set | Custody of the private key file and of the last accepted sequence; a KMS, HSM or hybrid signature needs a `PolicySigner` in Python |
| An MCP client or the agent driving it calls a tool, reads a resource or lists what it should not (`access_gate.adapters.fastmcp`) | Every request but the handshake is decided before FastMCP acts, on what the server resolved after decoding the URI and for the version the request pins; it refuses to run behind FastMCP's response cache, which would answer without a decision; the server is never named from the caller's token; no subject without a verified token unless the resolver names one, so stdio is denied by default; no role is read from a token unless the integrator says where; a tool can be mapped to the object a call touches and every object must be allowed; a mapping that fails, a resolver or engine that fails and a name the server does not have all refuse; a denial carries no reason; lists leave out what would be denied | List the middleware first, on the outermost server (a caching middleware of your own listed before it is not recognised); return canonical identifiers from an object mapping, which sees arguments before FastMCP converts them; write rules for a template on its parameters, not on the URI's text; write a rule for each tool and each mapped object; the decision covers whether a tool is called and with which named object, not what the tool then does; the agent (`client_id`) is context a policy must read to tell agents apart; allow `tools/list` to callers who may call tools; tested with FastMCP 4.2.11 and 4.2.12 in memory only |
| A network caller of the AuthZEN decision point (`access_gate.authzen`) obtains a grant it should not, probes policies, or exhausts the service | No answer without an authenticated caller's name; `subject_resolver` is required and no role in a request is believed by default; a resolver or engine failure and a value the engine refuses are answered `false`; an invalid request is refused whole before anything is decided or audited; repeated member names, `NaN`, numbers too large to hold, nesting over 96 levels (counted before the recursive parser runs), bodies over 1 MiB and more than 256 evaluations are refused; the ASGI application reads a body only from an authenticated caller and only up to the limit; a default shared by a batch is snapshotted once, not once for each evaluation; an evaluation refused before the engine is audited as a denial; unknown `evaluations_semantic` values are refused; decisions carry no reason unless `decision_context` is set | Authenticate each enforcement point with its own credential over TLS; decide in the resolvers what each caller may assert about subjects, resources and context; rate-limit at the server or gateway; an authenticated caller can still learn what the policies allow by asking |
| Supply-chain substitution | Pinned CI actions, locked hashed build tools, reproducible artifacts, checksums, SBOM and PyPI (PEP 740) attestations | Protected branches/environments, trusted maintainers, tag policy and consumer verification |

## Required invariants

1. No applicable allow is a deny.
2. Any explicit deny overrides an allow under the default strategy.
3. Missing or indeterminate facts cannot become an allow through negation.
4. Input and decision snapshots cannot change after construction.
5. A signed policy is parsed into an executable policy only after every
   protected field and signature has been verified.
6. A release is not published unless tests, reproducibility, metadata checks,
   provenance generation, and the protected PyPI environment succeed.

## Out of scope

Authentication, cryptographic algorithm selection, private-key custody, token
validation, revocation services, distributed policy synchronization, database
row-level security, network security, and deployment accreditation are not
provided. A resource filter is a condition for the application's own query;
AccessGate does not run the query or enforce anything inside the database.
AccessGate deliberately accepts signer/verifier protocols instead of embedding
a key-management or cryptography policy.

## Residual risks

- AccessGate has not had an independent security audit, and mutation testing
  still reports surviving mutants ([security assurance](SECURITY_ASSURANCE.md)).
- Custom policies, operators, strategies, resolvers, signers, verifiers, and
  audit sinks run as trusted code. AccessGate validates what they return, but a
  faulty extension, or a permissive error mode chosen for one, can still grant
  access.
- A single signed policy envelope shows which policy was signed, not that it is
  the current one. A signed policy set adds rollback, expiry and audience
  checks, but only against the last accepted sequence the deployment supplies:
  if that number can be rewritten by whoever replaces the policy file, an old
  release loads. Key custody and distribution belong to the deployment.
- A role hierarchy is trusted configuration that widens access: every role that
  inherits another is granted what the other is. AccessGate checks its shape,
  not its intent, and does not check that the roles a policy requires appear in
  it. A resolver that calls `hierarchy.expand()` itself puts inherited roles in
  front of deny policies and ABAC conditions ([roles](roles.md)).
- `lint_policies()` and `accessgate lint` report only what holds for every
  request and can be shown from `AttributePolicy` documents. They never call
  custom operators, custom conditions or other kinds of policy, and so cannot
  see mistakes in or behind them. Without a request schema they take every
  attribute, role and action name as it is. A clean lint is not evidence that a
  policy set allows the right people.
- A request schema is trusted configuration. One that declares a typo, or
  leaves a part out, hides the mistake it could have shown. A proof with a
  schema given beside the engine holds only for requests that conform, and
  says so ([declaring what a request holds](request-schema.md)).
- A resource filter agrees with `decide()` only for resources that fit the
  schema it was built with. A schema that misstates a column's type or
  nullability, a view that builds resources in another form, or a policy wrongly
  named in `resource_independent` makes a list show rows that `decide()` refuses,
  or hide rows it allows. So does a collation that takes other text for the same
  on a database whose text the adapters do not compare by its characters, such as
  SQL Server or Oracle. A list of related rows has all of them: a share that is
  only marked as deleted, or that has expired, counts until the schema says
  that it does not. A filter does not replace the decision for a resource that
  is acted on ([filtering lists by policy](filtering.md)).
- Nothing applies a filter for a view. `enforce_filter()` and `require_filter()`
  refuse and audit, and hand the filter over; a view that does not use it shows
  every row to a caller who may see one. In Django REST Framework the answer of
  such a view becomes a 403. In FastAPI the [route audit](route-audit.md) finds
  a filter that no parameter takes. Otherwise nobody notices, so test each list
  with a caller who may see some of its rows. `resource_filter()` is not audited.
- A write is decided on what it stores only where the application asks for that.
  `require()`, `check()` and `object_action()` decide the resource as it is, and
  a view that then saves what the request sent stores something undecided. Only a
  [`WriteGuard`](write-guard.md) refuses that, for the tables that it is given. A
  block of `writing()` or of a `GuardedWrite` refuses to store another object of
  the model, and to send a statement that does not say which ones it changes.
  With `allow_bulk=True` it sends that, and nobody decides what it does to others.
  In any case it does not see what the database does to other rows by itself (a
  trigger, a function, a rule of a foreign key that the model does not name), nor
  what does not go through the framework, such as a statement over the connection
  of the driver.
  `check_write()` believes the two states that it is given.
- A vector store or a search engine holds copies of what a filter reads, and
  takes a document that lacks some of it. A share that is revoked counts until
  the passages of the document are written again. No list is an empty list to
  Qdrant, Chroma, Elasticsearch and OpenSearch, and Chroma cannot tell that a
  text is missing, so a rule that rules something out can find such a document.
  Each half of a hybrid search needs the filter, and aggregations and suggestions
  that do not look at the query show what it hides
  ([search and retrieval](retrieval.md)).
- A cache of pages goes by the address, so it gives the list of one caller to the
  next. The route audit names Django's `cache_page()` and Flask-Caching's
  `cached()` around a view with `require_filter()`; it does not see a cache in
  middleware, in a proxy or in a content delivery network.
- `ManagedPolicySet` resists rollback only as far as its sequence store does. A
  sequence file that the policy file's writer can write, replace or delete
  defeats it after a restart; with no store the protection lasts one process
  lifetime; `FileSequenceStore` does not lock between processes. An engine kept
  from `managed.engine` is not refreshed and does not stop at expiry. A lazy
  refresh reads the source in a thread that is serving a request, and each
  process refreshes by itself, so for up to one interval processes can serve
  different releases ([reloading a signed policy set](policy-source.md)).
- Django REST Framework loads an object before its object-level decision, so a
  denied caller can tell a missing object (404) from a forbidden one (403), and
  its `OPTIONS` metadata and browsable API make audited decisions for actions
  the caller did not attempt. In FastAPI a synchronous resolver runs on the
  event loop, and the adapter guards HTTP routes, not WebSocket routes
  ([framework adapters](frameworks.md)).
- `accessgate sign` reads an unencrypted Ed25519 private key from a file. That
  suits a CI secret or a short-lived key; it is not key management.
- Resource bounds limit, but do not remove, the cost of hostile input.
  Transport limits, process limits, and rate limiting remain the host's job.

## Review triggers

Review this model for every new policy/operator, serialization version, trust
boundary, framework adapter, error mode, authorization input, cryptographic
integration, or release path. Record newly accepted residual risks before merge.

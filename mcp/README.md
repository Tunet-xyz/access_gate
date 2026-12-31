# AccessGate MCP server

This directory holds AccessGate's public agent contract and a launcher for the
packaged stdio MCP server. Agents can use it to read the JSON Schemas and the
built-in operators, validate policy documents, decide synthetic requests
against drafted policies, lint a policy set, prove a rule about it for every
request, fingerprint it, inspect a signed envelope, look up denial reasons and
runnable recipes, and get guidance for designing integrations and policies. The server
runs locally under the caller's control, makes no network connections, and
needs no credentials or account. There is no hosted AccessGate MCP service, and
nothing here gives access to the owner's agents, accounts, or
infrastructure.

## Run

After installing AccessGate:

```bash
accessgate-mcp
python -m access_gate.mcp     # the same server
```

From a source checkout:

```bash
python mcp/server.py
```

## Files

| File | Purpose |
| --- | --- |
| `README.md` | This guide. |
| `agent-contract.json` | The public agent contract, byte-identical to the packaged `src/access_gate/mcp/agent-contract.json`. |
| `server.py` | Runs the packaged server, `access_gate.mcp.server`, from a source checkout. |

## Methods and tools

The server implements `initialize`, `ping`, `resources/list`,
`resources/read`, `tools/list`, `tools/call`, `prompts/list`, and
`prompts/get`.

Nine tools compute their results with the installed package:
`get_policy_schema`, `list_builtin_operators`, `validate_policy_document`,
`evaluate_policy`, `fingerprint_policies`, `lint_policies`,
`prove_invariants`, `inspect_signed_policy`, and `get_reference`. The other
tools return the contract's guidance for the task, with the arguments you
passed and the contract's access and safety rules; the calling agent writes any
design, for a person to review.

| Tool | Result |
| --- | --- |
| `describe_offering` | Guidance on the authorization models, trust boundary, extension points, and secure defaults. |
| `list_authorization_models` | Guidance on the RBAC, ABAC, relationship, composition, and customization APIs. |
| `get_policy_schema` | Returns a packaged JSON Schema: `access_gate.policy.v1`, or with `kind` a policy file, a cases file or a request schema. |
| `list_builtin_operators` | Returns the exact built-in operator names. |
| `validate_policy_document` | Parses and normalizes a policy document, or says why it is invalid. Nothing is evaluated against real identities or resources. |
| `evaluate_policy` | Decides up to 32 synthetic requests against up to 16 policy documents with the real engine, default deny, and reports each effect, reason, and deciding policy. An `expect` of `allow` or `deny` on a request turns it into a test. |
| `fingerprint_policies` | Returns each policy's fingerprint and the ordered set's fingerprint, the value for the engine's `policy_set_id`. |
| `lint_policies` | Reports mistakes in up to 16 policy documents that hold for every request, each as a warning or a note: unresolvable paths, constant conditions, contradictions, grants another policy always overrides. With a `request_schema` also misspelled names and comparisons that are never true. No request is evaluated, and no finding does not mean the policies are right. |
| `prove_invariants` | Answers up to 16 rules about every request ("nobody without the role admin deletes") for up to 16 policy documents: proved, violated with a request that breaks the rule, or unknown. With a `request_schema`, for the requests that conform to it. |
| `inspect_signed_policy` | Describes a signed policy or signed policy set as declared: kind, algorithm, key identifier, hybrid components, sequence, dates, audience, and policy names. It verifies nothing and says so. |
| `get_reference` | Returns a reference topic or one entry: `recipes`, `denial-reasons`, `error-modes`, `signed-policies`, `quantum-readiness`. |
| `map_integration` | Guidance for mapping a framework, identity source, resources, actions, context, audit sink, and rollout. |
| `draft_policy` | Guidance for a reviewed RBAC or ABAC policy design with synthetic attributes and explicit failure behavior. |

Resources: `overview`, `authorization-models`, `abac-semantics`, `workflows`,
`security-and-audit`, and `reference`. Prompts: `agent_onboarding` and
`policy_review`.

### Testing a policy

```json
{
  "name": "evaluate_policy",
  "arguments": {
    "policies": [{"schema_version": "access_gate.policy.v1", "...": "..."}],
    "requests": [
      {
        "subject": {"identifier": "user-1", "roles": ["analyst"], "attributes": {"department": "finance"}},
        "action": "document.read",
        "resource": {"kind": "document", "identifier": "DOC-1", "attributes": {"department": "finance"}},
        "context": {"device": {"trusted": true}},
        "expect": "allow"
      },
      {"subject": {"identifier": "user-1"}, "action": "document.read", "expect": "deny"}
    ]
  }
}
```

The result lists `effect`, `reason`, `policy`, `matchesExpectation`, and `steps`
(the outcome and reason of every policy: `allow`, `deny`, `abstain`, `error`,
or `not_applicable`) for each request, and `allMatchExpectations` for the run. It shows what the policies
decide for those inputs. It does not show that the application's resolvers
supply such inputs, and it covers declarative `access_gate.policy.v1` policies
only, not application-defined policy classes.

### Telling it what your requests hold

`lint_policies`, `evaluate_policy` and `prove_invariants` take a
`request_schema`: an `access_gate.request_schema.v1` object that declares the
roles, attributes, resource kinds and actions of the application
([declaring what a request holds](../docs/request-schema.md)). Without one, a
policy that reads `legl_hold` is linted, tested and proved as it stands, and an
agent has no way to know that the attribute does not exist.

### Recipes and reference

`get_reference` with `{"topic": "recipes"}` lists the recipes; add
`"name": "signed_policy_set_release"` for one. Each recipe is a complete
program that the test suite runs against the package, so an agent can start
from working code:

| Recipe | Shows |
| --- | --- |
| `rbac_with_tenant_boundary` | A role grant behind a tenant boundary, and default deny |
| `abac_policy_document` | A declarative policy serialized, loaded, and fingerprinted |
| `session_step_up` | Recent, bound SessionArmor evidence for a sensitive action |
| `step_up_challenge` | A required authentication method and its age, `session_challenge()` turning the denial into a prompt, and `challenge_response()` as the status and body for an API |
| `impersonated_sessions` | What support staff may do in a user's session: `allow_impersonation`, the default refusal of recent-sign-in and method requirements, and `impersonator()` |
| `signed_policy_set_release` | A numbered, expiring, audience-bound release, and a refused rollback |
| `hybrid_post_quantum_signing` | Ed25519 and ML-DSA-65 signing one envelope together |
| `test_policies` | Table-driven policy tests with `access_gate.testing`, and a decision trace |
| `shadow_rollout` | A candidate policy set evaluated in shadow, with its differences counted |
| `django_view_authorization` | `DjangoAuthorizer.require()`, `require_filter()` for a list, and `check()` |
| `drf_permission` | `AccessGatePermission` on a ViewSet, with object-level actions |
| `drf_filtered_list` | `filtered_action()` on a ViewSet: the rows that the policies allow, a 404 for an object that a caller may not know of, and `write_action()` for changes |
| `guard_writes` | `DjangoAuthorizer.writing()` around a save or a delete, of one object or of several: each is decided as it is stored and as the request makes it, and `engine.authorize_write()` tests the policies |
| `guard_writes_sqlalchemy` | `require_write()` in FastAPI and Flask, and `GuardedWrite` without a request: SQLAlchemy objects decided as they are stored and as the block makes them |
| `refuse_undecided_writes` | `WriteGuard` in Django, as middleware and around a job: what would store something without a block of `writing()` is an error, and `exempt()` says why nobody has to decide |
| `refuse_undecided_writes_sqlalchemy` | `WriteGuard` for an engine of SQLAlchemy: the same for whoever uses that engine |
| `fastapi_authorizer` | `FastAPIAuthorizer.require()` as a dependency, with a resource resolver |
| `fastapi_filtered_list` | `FastAPIAuthorizer.require_filter()` with SQLAlchemy: a list as one audited decision, and a test that no route leaves its filter unused |
| `flask_authorizer` | `FlaskAuthorizer.require()` as a view decorator |
| `audit_log_and_metrics` | A log line and a counter for every decision |
| `decisions_for_a_siem` | Decisions written as OCSF or ECS with a logging formatter, and a stored line translated |
| `policy_files_in_ci` | `accessgate validate`, `test` and `fingerprint` on policy files |
| `role_actions` | `RoleActionsPolicy`: one map of what each role may do, with owners and an administrator beside it |
| `role_inheritance` | `RoleHierarchy` with `RolePolicy(hierarchy=...)`, and a policy without one that ignores inheritance |
| `time_based_rules` | `time_facts()` in the context: office hours and a grant that expires, with policies that read no clock |
| `audit_routes` | `access_gate.routes`: fail a test when a route has no AccessGate decision in front of it, with exemptions that carry their reason |
| `fastmcp_tool_authorization` | `AccessGateMiddleware` for FastMCP: decide every tool call, read, prompt and list, and the object a call touches |
| `authzen_decision_point` | `AuthZENDecisionPoint`: answer OpenID AuthZEN evaluation requests with the engine, from an authenticated caller only |
| `show_permitted_actions` | `engine.permitted_actions()`: which controls to show, unaudited, with the audited check at the attempt |
| `lint_policy_set` | `lint_policies()`: mistakes that hold for every request, and keeping a set clean in a test |
| `declare_request_schema` | `RequestSchema` and `RequestSchemaPolicy`: finding a misspelled attribute and a value that does not exist, and denying a request that lacks what the policies read |
| `prove_policy_invariants` | `access_gate.proofs.prove()`: rules that hold for every request, and the request that breaks one that does not |
| `filter_list_by_policy` | `engine.enforce_filter()`: the rows a subject may see, shared ones included, as a filter that agrees with `decide()`, who is refused the list, and what cannot be filtered |
| `filter_sqlalchemy_query` | The filter applied to a SQLAlchemy or SQLModel query over documents and their shares, checked against `authorize()` row by row |
| `filter_vector_search` | The filter inside a search of Qdrant, Chroma, MongoDB, Elasticsearch or OpenSearch, and a tool for an AI assistant that finds only what the person who asks may read |
| `managed_policy_set` | `ManagedPolicySet` loading a signed policy set from a file, accepting a newer release and rejecting a rollback |

`denial-reasons` maps every built-in denial reason and every
`assurance_failure` code to its meaning and fix.

## Limits

The server reads one JSON-RPC message per line. It answers with a JSON-RPC
error, and keeps serving, when a line is longer than 1,100,000 characters
(newline included), is not valid UTF-8 JSON, repeats an object key, uses `NaN`
or `Infinity`, has a number longer than 256 characters, or has an invalid
request shape. `prompts/get` fills a template in one pass and rejects
undeclared, missing, or non-string arguments; `tools/call` checks each tool's
required arguments, types, and allowed values; JSON-RPC error details are cut
to 200 characters. Policy validation applies the core nesting and
condition-count limits, and the 1,000,000-character document limit to policies
passed as JSON strings. `evaluate_policy`, `fingerprint_policies` and
`lint_policies` take at most 16 policies, and `evaluate_policy` at most 32 requests.

## Boundaries

- The server never authenticates callers, queries production permissions, or
  changes application policy. Policy validation and evaluation are local and
  read-only.
- The server holds no keys. `inspect_signed_policy` never verifies a signature
  and never reports a document as trusted; do not give it, or any agent, a
  signing key.
- Treat real identity, tenant, resource, and context attributes as sensitive,
  and prefer synthetic examples.
- Agents work from published package APIs, public documentation, and this
  contract. They must not assume access to private source code, unredacted
  settings, production data, or provider dashboards unless the user grants
  it.

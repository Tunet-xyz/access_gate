# AccessGate documentation

Start with the [README](../README.md) for installation, a quick start, and the
Django adapter. These documents go further.

## Guides

| Guide | Contents |
| --- | --- |
| [Architecture](architecture.md) | Evaluation sequence, domain vocabulary, and supported authorization models |
| [Attribute-based access control](abac.md) | Condition outcomes, operators, grant and boundary policies, custom operators, and rollout |
| [Customization](customization.md) | Identity and resource mapping, policies, decision strategies, audit sinks, and adapters |
| [Testing and explaining policies](testing-policies.md) | `engine.explain()`, decision traces, table-driven policy tests, policies no test reached, and `lint_policies()`: mistakes that hold for every request |
| [Proving a rule for every request](policy-proofs.md) | `accessgate prove` and `access_gate.proofs.prove()`: invariants such as "only admins delete" answered proved, violated with a real request, or unknown; what a proof rests on and what it does not cover |
| [Declaring what a request holds](request-schema.md) | `RequestSchema`: the roles, attributes, resource kinds and actions of your application, so that misspelled names and comparisons that are never true are found in the policies, and `RequestSchemaPolicy`, which denies or logs a request that is not as declared |
| [Roles](roles.md) | `RoleActionsPolicy`: what each role may do, in one map, with owners and administrators beside it; `RoleHierarchy`: which roles include which others; the limits, and what roles do not do |
| [Filtering lists by policy](filtering.md) | `engine.enforce_filter()` and `engine.resource_filter()`: the rows a subject may see as a condition for a Django, SQLAlchemy or SQLModel query, documents shared with people and groups included, who is refused a list, the schema, what cannot be filtered, nulls, and exact text whatever the collation |
| [Deciding what a write stores](writes.md) | Why a rule about the stored document is not enough: `writing()` in Django, `write_action()` in Django REST Framework, `require_write()` in FastAPI and Flask and `GuardedWrite` with SQLAlchemy, `check_write()` elsewhere; what a policy can ask about a change, such as which fields and which steps of a status; several objects at once, deletes and what goes with them, bulk statements, and what is not seen |
| [Refusing writes that nobody decides](write-guard.md) | `WriteGuard` for Django, as middleware or around a job, and for an engine of SQLAlchemy: a statement that writes to a guarded table is sent only from a block that decides its rows; how to begin with a report, exemptions with reasons, and what a guard does not see |
| [Search and retrieval for AI assistants](retrieval.md) | The same filters in Qdrant, Chroma, MongoDB, Elasticsearch, OpenSearch and pgvector, so that an assistant finds only what the person who asks may read; what to store with a passage, tools for an agent, LangChain and LlamaIndex, and what each store cannot ask |
| [Policy format](policy-format.md) | The `access_gate.policy.v1` format, signed envelopes, and migration |
| [Reloading a signed policy set](policy-source.md) | `ManagedPolicySet`: load a signed policy set from a file or a callable, refresh it safely while running, refuse a release that breaks a rule of yours, the sequence store, and expiry |
| [Django REST Framework, FastAPI, Starlette and Flask](frameworks.md) | The framework adapters: a permission class, a dependency and a decorator, lists of the rows that the policies allow (also for plain Django), objects that a caller may not know of, and what each one does not cover |
| [Finding routes that nothing guards](route-audit.md) | `access_gate.routes`: list every route of a Django, Flask, FastAPI or Starlette application with the decision in front of it, fail a test or a build for one that has none, exemptions with reasons, and what the audit cannot see |
| [MCP servers (FastMCP)](fastmcp.md) | Decide every tool call, resource read, prompt and list of a FastMCP server, map a tool to the object a call touches, and hide what a caller may not use |
| [AuthZEN decision point](authzen.md) | Answer OpenID AuthZEN Authorization API 1.0 requests from gateways and other services with an engine's decisions: what is served, what is trusted, and what fails closed |
| [The `accessgate` command and editor support](command-line.md) | Validate, lint, test, compare (`diff`), explain, fingerprint, sign and verify policy files; JSON Schemas for editors |
| [Logs and metrics for decisions](observability.md) | The logging, Prometheus, OpenTelemetry and callback audit sinks, and why metric labels are limited |
| [Decisions for a SIEM](siem.md) | Writing decisions as OCSF or ECS, what each field and verb becomes, and rules to start with |
| [MCP server](../mcp/README.md) | The local stdio server: policy validation and evaluation, fingerprints, envelope inspection, reference tables, recipes, limits, and boundaries |

## Security

| Document | Contents |
| --- | --- |
| [Security policy](../SECURITY.md) | Supported versions, private vulnerability reporting, and response targets |
| [Threat model](THREAT_MODEL.md) | Assets, trust boundaries, threats, controls, and residual risks |
| [Security assurance](SECURITY_ASSURANCE.md) | The evidence behind each security claim, and what it does not establish |
| [Audit scope](AUDIT_SCOPE.md) | What a package security review covers and where to start |
| [Secure development](SECURE_DEVELOPMENT.md) | How changes are designed, tested, reviewed, and released |

## Releases and contributing

| Document | Contents |
| --- | --- |
| [Changelog](../CHANGELOG.md) | Changes in each version, and which versions reached PyPI |
| [Versioning policy](../VERSIONING.md) | SemVer and release rules shared by the Tunet libraries |
| [Release procedure](RELEASE.md) | Verification, build, and owner-approved publication |
| [Contributing](../CONTRIBUTING.md) | How to report issues and propose changes |
| [Code of conduct](../CODE_OF_CONDUCT.md) | Expected behavior in project spaces |

## Links

- [PyPI](https://pypi.org/project/AccessGate/)
- [GitHub](https://github.com/Tunet-xyz/access_gate)
- [Tunet open-source libraries](https://www.tunet.xyz/engineering/)

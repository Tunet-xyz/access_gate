# AccessGate security assurance case

This document links AccessGate's security claims to repository evidence.
Passing evidence increases confidence; it is not an independent audit or a
NATO, government, or regulatory certification.

## Claims and evidence

| Claim | Implementation | Automated evidence |
| --- | --- | --- |
| Default deny and deny-overrides | `engine.py`, `strategies.py` | engine, strategy, differential property tests |
| Invalid or failing extensions cannot grant by default, and an ignored policy failure is named in the audited decision | engine result/error validation | adversarial engine and edge tests |
| Missing data, nulls and negation fail closed, for the items of lists too | tri-state conditions in `abac.py` | ABAC edge and Hypothesis tests; list operators against a three-valued reference model |
| Matching is exact and type-aware, and text is compared by its characters, whichever subclass of `str` holds it | built-in ABAC operators and core policies | model-based equality/membership properties; `tests/test_text_enums.py` swaps every text of drawn policies and requests for an enum member and expects the same decision, trace and filter |
| Inputs and metadata are immutable snapshots | `types.py`, ABAC literal freezing | immutability and round-trip properties |
| Untrusted policy input is bounded and strict | ABAC parser/schema, signed envelope parser | parser boundary, tampering, property and fuzz suites |
| Policy deployments can be identified and verified, with pinned algorithms and keys refused before verification | `integrity.py`, engine `policy_set_id` | fingerprint, envelope tamper, pinning, duplicate-name tests |
| `explain()` returns the decision `decide()` reaches, is never audited or shadowed, and exposes no attributes or exception messages | `engine.py`, `trace.py` | `tests/test_explain.py` |
| Policy test helpers decide through `explain()` and report policies no case exercised | `testing.py` | `tests/test_testing.py` |
| Shadow evaluation of a candidate policy set cannot change, fail or audit a decision | `shadow.py` | `tests/test_shadow.py` |
| A signed policy set cannot be rolled back, outlive its expiry, or be moved between audiences | `integrity.py` (`loads_signed_policy_set`) | `tests/test_policy_set_release.py` |
| A running policy set is replaced only by a verified release with a higher sequence, denies every decision once expired, never records a sequence for a release that is not serving, and reports no document, file or exception text | `policy_source.py` | `tests/test_policy_source.py` (100% branch coverage of `policy_source.py`, with real threads for the swap and the single refresher) |
| A release that breaks an invariant, or is not proved to keep one, is not taken into use, and no sequence is recorded for it | `policy_source.py`, `proofs.py` | `tests/test_policy_source.py`; the next row for the proofs themselves |
| `proved` is said only of a rule that no request can break, and `exact` only of a comparison in which every difference was found; a request that is shown was decided that way by the engine | `proofs.py`, `_proof_questions.py`, `_proof_requests.py` | `tests/test_proofs_relations.py` draws small random worlds, lists every request there is in each and compares every combination of policy effects with those worked out; `tests/test_proofs_policies.py` has a test for each mistake found on the way; `tests/test_proofs.py`. The engine also decides a request for each outcome, and one it decides differently makes the answer `unknown`. What a proof takes for granted is in its `assumptions`, and what it does not cover in [its guide](policy-proofs.md#what-a-proof-does-not-cover) |
| A resource filter matches a resource exactly when the engine allows it, refuses what it cannot translate with that certainty, states null handling explicitly, and matches nothing for an expired policy set | `filtering.py`, `adapters/django_orm.py`, `adapters/sqlalchemy.py` | `tests/test_filtering.py`, `tests/test_filtering_lists.py`; `tests/test_filtering_databases.py` compares the filter, a Django query, a SQLAlchemy query and `authorize()` row by row for random policies, subjects and contexts (Hypothesis), over columns, related rows and arrays, and every operator with and without nulls, negated too; `tests/test_filtering_related.py` has what a relation, a join, an alias or an array of the wrong form could change; `tests/test_filtering_collations.py` has columns whose collation takes `a`, `A`, `á` and `a` with a space for the same, declared by the model and not; `tests/test_filtering_types.py` has each type of column that SQLAlchemy can have for a text, a number, a truth value or a UUID, enumerations, types that differ per database and types of an application's own for UUIDs included, and `tests/test_filtering_sqlmodel.py` the classes of SQLModel. The workflow runs them on SQLite. `ACCESS_GATE_TEST_DATABASE` (`tests/conftest.py`) runs them elsewhere, as was done by hand on PostgreSQL 16, and with binary and with default collations on MariaDB 10.11, MySQL 8.0 and MySQL 9.7. Not tested: SQL Server and Oracle |
| A filter for Qdrant, Chroma, MongoDB, its vector search, Elasticsearch or OpenSearch finds exactly the documents that the engine allows, and what the store cannot ask is refused | `adapters/qdrant.py`, `adapters/chroma.py`, `adapters/mongodb.py`, `adapters/elasticsearch.py` | `tests/test_filtering_documents.py` compares each filter with the engine, document by document, for every operator and for random policies (Hypothesis), and has documents that lack a value or hold one of another form. The workflow runs it on models of the stores (`tests/document_stores.py`), which state what the stores were seen to do. `ACCESS_GATE_TEST_STORES` runs it on the stores themselves, as was done by hand on Qdrant 1.21.0, Chroma 1.5.9, MongoDB 8.0.17, MongoDB's local Atlas edition, Elasticsearch 9.2.3 and OpenSearch 3.10.1. Not tested: other versions, and the hosted services |
| A lint finding is true of every request, custom code is never called, and no literal value appears in a message | `analysis.py` | `tests/test_analysis.py` (100% branch coverage): each code with cases that must and must not be reported, and two Hypothesis tests that check every finding against the real evaluator, one over random policies and requests and one over every request of a value grid. The analysis is not complete: it misses mistakes by design, and a clean result is not evidence that a policy set is right |
| `RequestSchemaPolicy` never allows, denies exactly the requests that differ from the declared schema, and puts no attribute value into a message | `request_schema.py` | `tests/test_request_schema.py` compares it with a second implementation of the documented rules (`tests/request_schemas.py`) over random schemas and requests; `tests/test_request_schema_docs.py` runs the guide |
| Only a subject who may see no resource is refused a list, with the denial of the policy that refuses them, and each list is one audited decision | `filtering.py` (`enforce_filter`), `engine.py`, `policy_source.py` | `tests/test_enforced_filter.py` compares every combination of up to three of eight policies, for six subjects, with `authorize()` for resources of every form; `tests/test_policy_source.py` has the expired release |
| A list view in Django, Django REST Framework, FastAPI or Flask gets the rows that the policies allow; a REST framework view that leaves the filter out answers 403, and one that hides objects answers for a hidden one as for a missing one | `adapters/django.py`, `adapters/drf.py`, `adapters/fastapi.py`, `adapters/flask.py`, `routes.py` | `tests/test_django_lists.py`, `tests/test_drf_lists.py` (status, body and browsable page), `tests/test_fastapi_lists.py`, `tests/test_flask_lists.py` |
| A write is allowed only if the policies allow the resource as it is stored and as the write makes it. In Django, Django REST Framework and with SQLAlchemy (FastAPI, Flask) both are read from the database, a denial undoes all of the write and is audited, and an object of the model or table that nobody decided is not kept. A statement to the table that does not say which rows it changes is not sent, unless the application allows it, and neither is one that ends the transaction | `writes.py`, `engine.py` (`authorize_write`), `policy_source.py`, `adapters/_statements.py`, `adapters/_django_writes.py`, `adapters/_django_rows.py`, `adapters/django.py`, `adapters/drf.py`, `adapters/_sqlalchemy_writes.py`, `adapters/_sqlalchemy_objects.py`, `adapters/fastapi.py`, `adapters/flask.py` | `tests/test_writes.py`, `tests/test_statements.py` (which compares what is read from random statements with the rows that SQLite changes), `tests/test_django_writes.py`, `tests/test_django_statements.py`, `tests/test_django_keys.py`, `tests/test_drf_writes.py`, `tests/test_sqlalchemy_writes.py`, `tests/test_sqlalchemy_writes_async.py`, `tests/test_fastapi_writes.py`, `tests/test_flask_writes.py`; `tests/test_refused_early.py` compares a refusal before the write with the decisions on what could have been stored, for random policies (Hypothesis). The workflow runs them on SQLite, which locks no row. They were run by hand on PostgreSQL 16, MariaDB 10.11 and MySQL 9.7 and 8.0, with two writers at once |
| With a request schema, a finding is true of every request that conforms, a proof holds for each of them, and a filter lists exactly the rows `decide()` allows | `analysis.py`, `proofs.py`, `filtering.py` | `tests/test_analysis_schema.py`, `tests/test_proofs_schema.py` (random schemas, and every request of small ones) and `tests/test_filtering_schema.py` (row by row against the engine) |
| A map of roles to actions decides like one role policy for each action, and grants nothing that it does not name | `RoleActionsPolicy` in `policies.py` | `tests/test_role_actions.py` (every combination of up to three roles, and random maps proven equal to the policies that they replace) |
| Role inheritance applies only inside a policy that was given a hierarchy, and a hierarchy is immutable, bounded and acyclic | `roles.py`, `RolePolicy` and `RoleActionsPolicy` in `policies.py` | `tests/test_roles.py` (100% branch coverage of `roles.py`, with a Hypothesis comparison against a naive fixed point) |
| Session evidence is fresh, subject-bound, recent and bound as each action requires, and never grants | `SessionAssurancePolicy` in `policies.py` | policy tests; SessionArmor's bridge tests with real evidence |
| A method requirement is met only by well-formed evidence that lists every method within its age; a challenge is issued only for denials the user can clear, and only well-formed challenge metadata is returned | `SessionAssurancePolicy` in `policies.py`, `challenge.py` | `tests/test_challenge.py`; SessionArmor's bridge tests with real evidence |
| An impersonated session meets no requirement about the user's own authentication unless a policy says so, and each decision made in one names the impersonator | `SessionAssurancePolicy`, `impersonator()` in `policies.py`; `LoggingAuditSink` in `observability.py` | `tests/test_policies.py`, `tests/test_observability.py`; recipe `impersonated_sessions`; SessionArmor's tests produce the evidence |
| The DRF, FastAPI and Flask adapters deny unless the engine allows, hide the reason from the client, and apply `resolver_error_mode` to resolver failures | `adapters/drf.py`, `adapters/fastapi.py`, `adapters/flask.py` | `tests/test_drf_adapter.py`, `tests/test_fastapi_adapter.py`, `tests/test_flask_adapter.py` (100% branch coverage of each adapter) |
| The `accessgate` command accepts what the library accepts, never prints key material or file contents, and refuses a rolled-back or unpinned release | `cli.py` | `tests/test_cli.py` |
| The editor schemas match the policy schema and the fields the command reads | `schema/*.json` | `tests/test_editor_schemas.py`, `tests/test_cli_request_schema.py` |
| Audit log lines cannot be forged or broken by hostile values, and metric labels are bounded | `observability.py` | `tests/test_observability.py` |
| A decision written as OCSF or ECS is valid in that schema, leaves out no value, and is never lost to its translation | `siem.py` | `tests/test_siem.py`, `tests/test_siem_docs.py`, and a check of every decision that any test logs (`tests/conftest.py`). The tests hold a table of the schemas' rules; during development the events were also validated against the JSON Schemas of OCSF 1.7 to 1.10 and Elastic's list of ECS 9.5.0 fields. Not tried with a live SIEM |
| Runtime cost has explicit regression limits, for the worst list a caller can send too | indexed policies, filters and bounded collections | `authorization_benchmark --enforce`; `tests/test_abac_edges.py` counts the comparisons |
| Release bytes are traceable | locked build tools, reproducibility, SPDX, checksums, PyPI (PEP 740) attestations | publish workflow and release-tool tests |
| The FastMCP middleware decides every tool call, read, prompt and list before the server acts, denies without a subject, refuses when a mapping, a resolver or the engine fails and audits the refusal, decides the version a request pins, refuses to run behind FastMCP's response cache, and answers an unknown name like a denied one | `adapters/fastmcp.py` | `tests/test_fastmcp_adapter.py` (a real FastMCP server and in-memory client) |
| The AuthZEN decision point answers only an authenticated caller, believes no role in a request by default, refuses an invalid request whole, and answers `false` for anything it cannot evaluate; it gives the answers of the Basic and Batch levels of the AuthZEN certification scenario | `authzen.py` | `tests/test_authzen.py`, `tests/test_authzen_scenario.py` |

## Evidence commands

Run from a clean checkout of the revision being assessed:

```bash
python -m pip install -e ".[dev,assurance]"
ruff check src tests fuzz tools
mypy src/access_gate
bandit -r src/access_gate
python -m pip freeze --exclude-editable > /tmp/accessgate-deps.txt
pip-audit --strict --disable-pip --no-deps -r /tmp/accessgate-deps.txt
pytest --cov=access_gate --cov-branch --cov-report=term-missing
python -m tools.authorization_benchmark --enforce
python -m tools.verify_reproducible_build
```

## Workflow evidence

The GitHub workflows are manual: only the owner starts them, and none runs on
a schedule (Dependabot checks dependencies weekly). Record which of them ran
for the assessed commit.

| Workflow | What it runs |
| --- | --- |
| `tests.yaml` | Ruff, mypy, and pytest with coverage on Python 3.10–3.14 and the free-threaded 3.14, the benchmark, and in the `minimum-dependencies` job the whole suite on Python 3.10 with the oldest framework versions the extras allow |
| `security.yaml` | Bandit and a strict dependency audit |
| `assurance.yaml` | Property, integrity, release, and benchmark suites, the reproducible-build check, and mutation testing |
| `fuzz.yaml` | Native fuzzing of the policy-JSON and MCP-JSON parsers |
| `codeql.yaml` | CodeQL with the security-extended queries |
| `scorecard.yaml` | OpenSSF Scorecard |
| `publish.yaml` | Verification, a reproducible build with SBOM and checksums, and PyPI publication with PEP 740 attestations |

Keep the workflow URLs and logs, commit SHA, runner image, dependency
resolution, release checksums, SBOM, and PyPI provenance as the evidence
bundle. The benchmark and mutation results appear only in the job logs, so
save them from there.

Mutation results are review input, not passing evidence yet. `mutmut` 3 does
not mutate decorated classes, so every `@dataclass` policy, ABAC condition node,
request/decision type and `DjangoAuthorizer` is outside its scope; their
behavior is pinned by targeted negative tests instead. For the remaining
functions the run still reports surviving mutants. `tools.check_mutation_results`
fails on any mutant that is not killed unless `tools/reviewed-survivors.toml`
records it with a matching status and diff digest and the reason it is
acceptable. The list starts empty, so the job fails until every survivor is
killed or reviewed, and a changed function or mutation needs a fresh review.

## Manual evidence still required

- Independent architecture, code, abuse-case, and cryptographic integration review.
- Repository branch protection, two-person review, environment protection and
  maintainer-access evidence from GitHub settings.
- Key generation, custody, rotation, compromise and rollback procedures.
- Host application authorization coverage and end-to-end negative tests.
- Incident exercises, vulnerability response records, penetration testing, and
  any authority-specific accreditation artifacts.

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Python 3.14 is supported, the free-threaded build included: the test suite
  passes there with the GIL off.
- `&`, `|` and `~` join conditions: `same_tenant & (mine | shared) & ~archived`
  makes the `AllOf`, `AnyOf` and `Not` that you would write out, with the same
  policy document and fingerprint. `SUBJECT_ID`, `SUBJECT_ROLES`,
  `SUBJECT_AUTHENTICATED`, `RESOURCE_ID`, `RESOURCE_KIND` and `ACTION_NAME`
  are the parts that every request has, so that "shared with me" is
  `ResourceAttribute("readers").contains(SUBJECT_ID)`. See `docs/abac.md`.
- Writes that are decided on what they store. Whoever may change a document
  could also move it to another tenant, or give it to someone else, if the
  request may name one: the rules were asked about the document as it was.
  `engine.authorize_write(subject, action, before, after)` allows a write only if
  the policies allow the action on the resource as it is stored and on what the
  write makes of it. `enforce_write()` raises for a denial.
  - `DjangoAuthorizer.writing(request, action, schema, target)` is a block
    around what stores an object. It reads both states from the database, in a
    transaction and with the row locked, and undoes everything that the block
    stored unless both are allowed. The target can be a queryset or a list of
    objects as well: each is decided, and the block gives you a queryset of exactly
    these. Without one it decides each object that the block creates. An object of
    the model that nobody decided is not kept, nor is a new one of a subclass that
    takes over the row of a stored one.
  - `write_action("document:update")` in the `access_gate_actions` of a Django
    REST Framework view does that with its handler, and
    `write_action("document:delete", deletes=True)` for one that deletes. Neither
    the handler nor the serializer changes.
  - `require_write(action, schema)` of the FastAPI and Flask authorizers gives a
    handler the write of its request, and
    `with write(session, Document, key) as document:` is such a block for a
    `Session` or an `AsyncSession` of SQLAlchemy, SQLModel's classes included.
    Without a framework, `GuardedWrite` of `access_gate.adapters.sqlalchemy`
    makes the write. `hidden_without="document:read"` answers for an object that
    the caller may not read as for one that is not there.
  - In any of these blocks, a statement that writes to the table and does not say
    which objects it changes raises `RuntimeError` before it is sent: a bulk
    update or insert, an SQL text. `allow_bulk=True` sends it, if nobody has to
    decide what it does to other objects, and the route audit reports that. What
    would end the transaction before the decision always raises, such as a
    `COMMIT` that is sent as text or, on MySQL, a `CREATE TABLE`.
  - With `deletes=True` a block may delete the objects that it names. It decides
    each object that a delete takes along, too, as it was stored: whoever may delete
    a folder does not delete what someone else has in it. It does not matter whether
    Django or a SQLAlchemy session deletes that because of a cascade, or the database
    does by itself (`ON DELETE CASCADE`, `DB_CASCADE` in Django 6.1), also from a row
    of another table. What would only be changed by a delete, such as with `SET NULL`,
    is refused.
  - Nothing changes what a block has decided until it is stored. What an audit
    sink or an event of a SQLAlchemy session still does to the object is decided as
    well, and refused if the policies deny it.
  - `check_write()` of the Django, FastAPI and Flask authorizers, and
    `acheck_write()` for asynchronous Django views, decide the two states that
    they are given.
  - Policies can read what a write does. `action.attributes.changed` has the
    names of what it changes, and `action.attributes.previous` the attributes as
    they are stored: who may give a document away, which fields someone may
    change, which steps a status takes. A block compares what is behind the
    relations of the object as well, so whoever may only change the title of a
    team cannot add a member to it, or give one another role, whether the code
    does that by the relation, by an object for the row between, or by a statement.
  - `write_requests()` returns the two requests, for `engine.explain()` and a
    `PolicyCase`. `"writes": true` declares such an action in a request schema.
    The log line, and OCSF and ECS events, have `resource_state` and the names in
    `changed`.

  See `docs/writes.md`.
- Guards against writes that nobody decides. A block decides only what the code in
  it stores. A `WriteGuard` finds where somebody forgot one: a statement that writes
  to a guarded table is not sent, and raises `RuntimeError`, unless it comes from a
  block that decides the rows of this table.
  - `WriteGuard(DOCUMENTS, Share)` of `access_gate.adapters.django` takes schemas,
    models, and the labels of apps. In the list of the middleware it guards every
    request, and as a decorator or in a `with` block what no request runs.
  - `WriteGuard(database, DOCUMENTS, Share)` of `access_gate.adapters.sqlalchemy`
    guards what an engine sends from then on, for whomever. It takes schemas, mapped
    classes, tables, and your base class for all of its tables.
  - What belongs to an object is guarded with it: the rows between it and others, and
    those that the schema has an attribute from. So are rows that the database would
    delete or change by a foreign key.
  - `report_only=True` sends everything and logs what a guard would refuse, with the
    line of the application that sent it. `with guard.exempt("why"):` is for what
    nobody has to decide.

  See `docs/write-guard.md`.
- Request schemas. A policy that reads `legl_hold`, asks for the role
  `editors` where there is only `editor`, or compares a number with `"5"` is
  valid, and does nothing. `RequestSchema` declares what an application puts
  into its requests: the roles, resource kinds and actions there are, and the
  name, the type and, where they are known, the values of each attribute.
  What it leaves out is not checked.
  - `RequestSchemaPolicy(schema)` denies a request that is not as declared,
    with the differences in the decision's metadata, and logs each different
    one once to `access_gate.request_schema`. It never allows, and no message
    has the value of an attribute in it. `enforce=False` only logs, to begin
    with. `RequestSchema.violations(request)` is the same check for a test.
  - `lint_policies(policies, schema=...)` and `accessgate lint
    --request-schema FILE` report `undeclared-attribute`, `undeclared-value`,
    `undeclared-action` and `type-mismatch`, with the name that was probably
    meant, and conditions that can never match because of them.
  - `prove()`, `compare_exactly()`, `accessgate prove` and `accessgate diff`
    look only at requests that conform, and say so where that is an
    assumption. Counterexamples are then complete requests.
  - `run_policy_cases()`, `assert_policy_cases()` and `accessgate test` fail a
    case whose request does not conform. `accessgate explain` lists how a
    request differs.
  - `engine.resource_filter()` makes the policy part of the filter.
  - An editor schema (`accessgate schema request-schema`), and an argument
    `request_schema` for the MCP tools `lint_policies`, `evaluate_policy` and
    `prove_invariants`. `get_policy_schema` returns the schema of each
    document the command reads, by `kind`.

  See `docs/request-schema.md`.
- Policy proofs. `accessgate prove --invariants INVARIANTS.json FILE...` and
  `access_gate.proofs.prove(engine, invariants)` check rules that must hold
  for every request, not for a list of cases: "nobody without the role admin
  is ever allowed document.delete", "a tenant mismatch is always denied". An
  `Invariant` names the decision every request must get whose action is in
  `actions` and for which `when` matches. Each is answered `proved`,
  `violated` with a real request that breaks it and the engine's decision
  for it, or `unknown`, which is never counted as proved. The policy classes
  that come with AccessGate are worked out for every request, role
  hierarchies and session policies included, and so are the built-in
  operators, on single values and on lists. `unknown` is the answer when the
  policies hold something else (a `FunctionPolicy` or a policy class of your
  own, a custom condition or operator, a list compared as one value, another
  strategy), or when there are more cases than `max_requests`. With
  `trusted_session=True` an invariant applies only to requests whose session
  the engine's session policies accept. An invariant that applies to no
  request is marked vacuous. The exit status is 1 for a violated or unknown
  invariant; `--allow-unknown`, `--strict`, `--max-requests` and `--json`
  adjust that. The MCP tool `prove_invariants` does the same for an agent.
  See `docs/policy-proofs.md`.
- `ManagedPolicySet(invariants=...)`: rules stated in the application's code
  that every signed release must keep for every request. They are proved
  against the engine a release would produce, code policies included, before
  the release is used. One that breaks a rule is refused, at start with
  `PolicyInvariantError` and on a refresh with `REJECTED`, and
  `RefreshResult.proof` holds a request that breaks it. So is one for which a
  rule is `unknown`, unless `allow_unknown_invariants=True`.
  `ManagedPolicySet.proof` is the state of the release in use. See
  `docs/policy-source.md`.
- `accessgate diff --old FILE... --new FILE...` without `--cases` compares
  the two policy sets for every request: for each action, whether the new
  policies are equivalent, wider, narrower or incomparable, with a real
  request for each difference, so a rewrite can be shown to decide the same
  and a change that widens access is found without a case for it. `--exact`
  adds this to a comparison by cases, `--max-requests` bounds it, and `--json`
  reports it under `every_request`. With `--fail-on`, a difference that could
  not be ruled out fails the check as well unless `--allow-unknown` is given.
  `access_gate.proofs.compare_exactly(before, after)` is the Python form and
  returns an `ExactComparison`.
- `accessgate diff --old FILE... --new FILE... --cases CASES.json` shows what
  a change to the policies does to the requests you test with: the cases that
  are newly allowed (the change widens access), newly denied, or decided by
  another policy, and the policies added, removed, changed or reordered.
  `--fail-on widened` or `--fail-on changed` makes it a CI check, and `--json`
  prints both decision traces of every changed case.
  `access_gate.testing.compare_policy_sets(before, after, cases)` is the
  Python form and returns a `PolicySetComparison`. Cases that are decided
  alike do not show that two policy sets are equivalent.
- Lint note `grant-by-exclusion`: a grant whose condition asks only that
  values differ or are absent, such as `status neq "archived"`, which allows
  every other value and a null. It is a note, so it changes the exit status
  of `accessgate lint` only with `--strict`.
- Lint note `enum-literal`: a policy in Python that compares with a member of
  an ordinary `Enum`, which equals only itself and never its value.
- Reports for CI: `accessgate test --junit` prints a JUnit XML report with one
  test for each case (and, with `--require-exercised` or `--min-coverage`,
  one for each unexercised policy and for the percentage), and
  `accessgate lint --sarif` prints the findings as a SARIF 2.1.0 log for
  code scanning. Both go to standard output, are ASCII, and leave the exit
  status as it is.
- Decisions in the schemas a SIEM reads. `access_gate.siem.OCSFFormatter`
  writes the lines of `LoggingAuditSink` as API Activity events of the Open
  Cybersecurity Schema Framework 1.10.0 and `ECSFormatter` as documents of the
  Elastic Common Schema 9.5.0. Both are `logging` formatters without
  dependencies; `to_ocsf()` and `to_ecs()` translate stored lines. The verb of
  an action (`report.read`, `resources/read`, `shop.view_order`) becomes the
  schema's activity, and in an impersonated session the actor is the person
  who acted. A field that the schema has no place for keeps its name under
  `unmapped` or `access_gate`, and a line that cannot be read becomes an event
  that says so. See `docs/siem.md`, which also has rules to start with.
- Impersonated sessions. SessionArmor's evidence can now say that someone
  else is using a session in the user's place (its `impersonate()`), and
  `SessionAssurancePolicy` reads it. By default such a session meets no
  requirement about how or when the user authenticated (`max_session_age`,
  `required_authentication_methods`, `max_authentication_age`): a session a
  support agent started a minute ago is not a recent sign-in of the user.
  `allow_impersonation=False` denies it for the policy's actions whatever
  else is asked, and `True` judges it like any session. The denial is
  `impersonation_not_allowed`, with no challenge. Evidence about
  impersonation that SessionArmor would not write is denied with
  `invalid_impersonation_evidence`, and evidence past its deadline with
  `impersonation_expired`. `impersonator(request)` returns who is acting,
  and `LoggingAuditSink` adds it to the decision line as `impersonator`
  (`session_context_key` names the context key when it is not the default). Evidence that names nobody, including evidence
  from an earlier SessionArmor, is a user's own session as before.
- Route audit: `access_gate.routes` lists every route of a Django (with
  Django REST framework), Flask, FastAPI or Starlette application and says
  whether an AccessGate decision is made before its handler runs.
  `django_routes()`, `flask_routes()` and `fastapi_routes()` return a
  `RouteAudit`; `assert_routes_guarded()` fails a test for a route with no
  decision, and `python -m access_gate.routes` fails a build. `audit.ok` is
  the same answer as a value, and `audit.strictly_ok` the one with `strict`.
  `@exempt(reason)` and `exempt={pattern: reason}` record the routes that are
  public on purpose, `@checks_inside(action)` the handlers that ask for the
  decision themselves.
  A route the audit cannot read is reported as unguarded. A route is
  `guarded` only when everything a request passes before the guard is known
  to call it; otherwise it is `declared`, with a note that names what is in
  the way: a class that replaces the framework's dispatcher, a caching
  decorator such as `cache_page`, or any decorator the audit does not know.
  That holds on the view, in a `method_decorator` list, on `dispatch()`,
  around `as_view()` and in a Flask `MethodView`'s `decorators`, and for a
  DRF view's permission. A guard counts only on the function `require()`
  returned, not on a wrapper that copied its mark. `passes_through()` vouches
  for one function that a decorator of yours returned. A class's own `head`
  or `options` handler is a row of its own, as is a Starlette endpoint's
  `query` handler and a ViewSet's own `post()`; the methods that no handler
  takes and that the application's own code can answer are a row with the
  method `*`. Before Starlette 1.1 an endpoint answers a request of any method
  with the attribute of that name, so each such attribute is a row there. A
  guard replaced in FastAPI's `dependency_overrides` guards nothing. `strict` refuses an audit that found no route at all. The
  adapters' `require()` now marks what it returns so that the audit can see
  it; nothing else about them changes.
- Policy coverage: `access_gate.testing.policy_coverage(engine, cases)`
  reports every comparison and every `all_of` or `any_of` group of a
  declarative policy that no case made match, or no case made not match, and
  the policies for which no case left out a compared attribute.
  `assert_policy_cases(..., min_coverage=90)` and
  `accessgate test --coverage` / `--min-coverage PERCENT` fail a build below a
  percentage. The recorder wraps the library's own conditions, so it counts
  what the engine evaluates; a literal's value is never printed. A policy
  written in Python counts as one point.
- `access_gate.adapters.fastmcp` (`AccessGate[fastmcp]`, Python 3.11 or
  later): `AccessGateMiddleware` decides every request of a FastMCP server.
  A tool call, a resource read, a prompt and each list are audited decisions
  made before the server acts; `objects` maps a tool to the object a call
  touches, which is decided as well; lists leave out what the caller may not
  use. A pinned version is decided as that version, the middleware refuses to
  run behind FastMCP's response cache, and every refusal is audited. `subject_resolver` is required and `subject_from_token()` reads no
  role unless told where the token keeps them. A request without a subject is
  denied, over stdio too; a name the server does not have is denied like one
  that is not allowed, by the same policies, with one evaluation, one audit
  record and the same error when deciding fails, and is never audited as
  allowed; a failure to decide refuses. The names and error codes
  follow the default mapping of the AuthZEN working group's binding for MCP;
  it is not an implementation of that binding. Tested with FastMCP 4.2.11
  and 4.2.12 and their in-memory client only. See `docs/fastmcp.md`.
- `access_gate.authzen`: an OpenID AuthZEN Authorization API 1.0 decision
  point over an engine or a `ManagedPolicySet`. `AuthZENDecisionPoint` answers
  Access Evaluation and Access Evaluations requests (with
  `evaluations_semantic`) and serves the metadata document; `asgi_app()` wraps
  it for any ASGI server without a dependency, and `handle()` serves it from
  any other framework. The caller must be authenticated
  (`bearer_authenticator()` or your own), `subject_resolver` is required so
  that no role in a request is believed by default, every evaluation is
  audited (through `decide()`, or `record_denial()` for one refused before
  it), and a request that cannot be evaluated is answered `false`. Bodies
  nested more than 96 deep are refused before they are parsed. The Search
  APIs are not implemented, and the working group's conformance harness has
  not been run; the tests reproduce the Basic and Batch levels of its
  certification scenario. A caller cannot supply what a policy reads as
  verified evidence: `reserved_context_keys` (by default `session_assurance`
  and the `context_key` of every `SessionAssurancePolicy` the decider shows)
  are removed from a request's context before `context_resolver` runs.
  Failures are logged by the kind of error and where it was raised, never by
  its text. See `docs/authzen.md`.
- `SessionAssurancePolicy(required_authentication_methods=...,
  max_authentication_age=...)` requires authentication methods that
  SessionArmor's evidence lists (the release after SessionArmor 1.2), and how
  recently they were proven. New `assurance_failure` codes:
  `authentication_method_required`, `recent_authentication_required` and
  `invalid_authentication_evidence`. Evidence that lists no methods never
  meets a requirement.
- `session_challenge(decision)` and `SessionChallenge`: what the user can do
  about a session denial. `sign_in` for no authenticated subject, no trusted
  session or a sign-in older than `max_session_age`; `step_up` with the
  methods to prove and their maximum age. Other session denials are faults in
  the integration and carry no challenge. The policy stores the challenge in
  the denial's metadata under `challenge`.
- `time_facts(now=None, timezone="UTC")` returns the server's time as numbers
  a policy can compare (`epoch`, `date`, `weekday`, `hour`, `minute_of_day`),
  for rules such as office hours or a grant that ends. Policies still read no
  clock: the application puts the facts in the context under `time`.
- `AuthorizationEngine.permitted_actions(subject, actions, resource)` returns
  which of up to 256 actions a subject may take, for showing or hiding
  controls. It decides each as `authorize()` does and audits nothing; it is a
  hint for the interface and not an authorization. `ManagedPolicySet` has it
  too and returns nothing while its set is expired.
- `denial_handler` on `FastAPIAuthorizer` and `FlaskAuthorizer`, as
  `DjangoAuthorizer` has, and a `challenge_denial` handler in each of the three
  adapters: a session denial the user can clear is answered with 401
  `sign_in_required` or 403 `step_up_required` and the challenge as JSON,
  every other denial as before. `challenge_response(decision)` returns that
  status and body for a handler of your own. A handler cannot admit a request.
- MCP reference recipe `step_up_challenge`, workflow `step_up_by_method`, and
  the three new denial codes in the `denial-reasons` reference.
- `access_gate.adapters.drf` for Django REST Framework (`AccessGate[drf]`):
  `AccessGatePermission` maps each ViewSet action or HTTP method to an
  AccessGate action and denies anything unmapped. `object_action()` marks an
  action that is decided for the object the view loads. `AccessGateViewMixin`
  answers 403 when a view produced a response without that object decision;
  an object action on a view without the mixin is denied before the view runs.
- `access_gate.adapters.fastapi` for FastAPI and Starlette
  (`AccessGate[fastapi]`): `FastAPIAuthorizer.require()` is a dependency that
  returns the allowing decision or answers 403, and `check()` returns the
  decision inside a handler. The engine runs in the thread pool by default.
- `access_gate.adapters.flask` for Flask (`AccessGate[flask]`):
  `FlaskAuthorizer.require()` is a view decorator that aborts with 403, and
  `check()` returns the decision inside a view.
- The `accessgate` command: `validate`, `test` (a JSON table of cases, with
  `--require-exercised`), `explain`, `fingerprint`, `sign` and `verify` (one
  Ed25519 key, `AccessGate[signing]`), and `schema`. Exit status 0 is success,
  1 a failed check, 2 a usage error or unreadable input.
- JSON Schemas for editors: `abac-policy-file-v1.json` (one policy or an array)
  and `policy-cases-v1.json` (the cases file), printed by `accessgate schema
  policy-file` and `accessgate schema cases`. Tests keep them in step with the
  policy schema and with what the command reads.
- `access_gate.observability`: `LoggingAuditSink` (one sanitised `AUTHZ` JSON
  line for each decision), `CompositeAuditSink`, and counters by effect, action
  and policy through `PrometheusAuditSink` (`AccessGate[prometheus]`),
  `OpenTelemetryAuditSink` (`AccessGate[opentelemetry]`) and
  `CallbackMetricsSink`. Subjects and resources are never metric labels.
- `DjangoAuthorizer.check(..., resource_resolver=...)` resolves the resource
  under the authorizer's `resolver_error_mode`, as `require()` already did.
- `RoleActionsPolicy` takes one map of what each role may do:
  `RoleActionsPolicy({"viewer": {"report.read"}, "editor": {"report.read",
  "report.update"}})`. It decides like one `RolePolicy` for each action, takes a
  `RoleHierarchy` too, and refuses a wildcard. Proofs, the linter and resource
  filters read it, and `compare_exactly()` shows that a map changes nothing when it
  replaces such policies. See `docs/roles.md`.
- `RoleHierarchy` (`access_gate.roles`) and `RolePolicy(..., hierarchy=...)`:
  role inheritance. A hierarchy maps each role to the roles it inherits, is
  immutable, refuses cycles, and holds at most 1,024 roles and 16,384 edges.
  A policy given one matches the subject's roles together with every role they
  inherit. The default, `hierarchy=None`, is unchanged, and the engine never
  expands roles for other policies.
- `DjangoAuthorizer`, `FastAPIAuthorizer` and `FlaskAuthorizer` take a
  `ManagedPolicySet` in place of an engine, and say so to a type checker.
- `ManagedPolicySet` (`access_gate.policy_source`) loads a signed policy set
  from a `FilePolicySource` or a `CallablePolicySource`, and refreshes it on
  demand or lazily after `refresh_interval`. Only a verified release with a
  higher sequence replaces the engine; anything else is `REJECTED` and the
  release in use keeps serving. Once the release in use has expired every
  decision is an audited denial by `access_gate.policy_source`.
  `FileSequenceStore` keeps the last accepted sequence in an atomically
  replaced file, and `MemorySequenceStore` in memory. No network client and
  no background thread.
- `AuthorizationEngine.resource_filter()` (`access_gate.filtering`): the
  resources a subject may perform an action on, as a condition on stored
  columns for a list query. It evaluates the engine's policies with the
  resource unknown and matches a resource exactly when `decide()` would allow
  it. `ResourceSchema`, `ResourceField` and `FieldType` state how resource
  attributes are stored. `AttributePolicy` with built-in operators,
  `OwnerPolicy`, `TenantBoundaryPolicy`, `RolePolicy`, `AuthenticatedPolicy`
  and `SessionAssurancePolicy` are supported under the default deny-overrides
  strategy; anything else raises `FilterNotSupported`, and nothing is
  approximated. `ResourceFilter.matches()` evaluates a filter in Python and
  `describe()` gives its shape without values. Building a filter is not
  audited. `ManagedPolicySet.resource_filter()` matches nothing once the
  release has expired.
- Resource filters over lists: the people a document is shared with, its
  groups, its labels. `ResourceField(..., many=True)` declares an attribute
  that is a list, and `contains`, `intersects`, `subset_of`, `superset_of` and
  their negations work on it as they do in `decide()`.
  `ResourceSchema.resource()` builds the resource that a stored row is, in the
  form the filter takes it to have.
- `access_gate.adapters.django_orm` (`model_schema`, `filter_queryset`,
  `model_resource`, `related`, `to_q`) and `access_gate.adapters.sqlalchemy`
  (`columns_schema`, `filter_select`, `related`, `where_clause`;
  `AccessGate[sqlalchemy]`, SQLAlchemy 2.0.8 or later) turn a filter into a
  query condition with explicit null handling and bound values. An attribute
  can be a column, a value of a related row (`"project__tenant_id"`), or a list:
  the values of many related rows (`"shared_with"`, `"groups__name"`), of those
  alone that a condition selects, or a PostgreSQL array. Rows of another class
  in the same table do not count, and rows that nothing relates to the object
  raise `ValueError`. `model_resource()`
  reads the resource of one Django object, and `object_resource()` that of one
  SQLAlchemy object. `filter_select()` refuses a statement
  that the filter's columns say nothing about, such as one of an alias.
  `columns_schema()` takes the classes of SQLModel as well, enumerations of
  texts, which policies compare by the value of the member whatever the column
  stores, and the types for UUIDs of FastAPI Users, Advanced Alchemy and
  SQLAlchemy-Utils; any other type that converts values, or that holds another
  kind of value in another database, raises `ValueError`. Text is compared by its
  characters, as the engine does, also where a collation takes `ACME` for `acme`:
  by default in MySQL and MariaDB, and in a column of PostgreSQL or SQLite that
  has one, or is a `citext`, whether or not the model says so. An index still
  finds the rows.
- Search and retrieval for AI assistants. An assistant that answers from
  documents must not find what the person who asks may not read. The same filter
  goes into the search: `access_gate.adapters.qdrant` (`qdrant_filter`),
  `access_gate.adapters.chroma` (`chroma_where`), `access_gate.adapters.mongodb`
  (`mongodb_filter`, and `mongodb_vector_filter` for `$vectorSearch`) and
  `access_gate.adapters.elasticsearch` (`elasticsearch_filter`, for OpenSearch
  too) give it as plain data that the store's client takes, and need no other
  package. What a store cannot ask raises `FilterNotSupported`.
  `check_mappings()` raises `ValueError` for the fields of an Elasticsearch
  index that a filter would not compare exactly, as a text that is mapped by
  default is not. `FieldType.OBJECT_ID_TEXT` is for keys that MongoDB stores as
  an `ObjectId`. See `docs/retrieval.md`, also for pgvector, LangChain and
  LlamaIndex.
- Lists as decisions. `AuthorizationEngine.enforce_filter()` gives the same
  filter as `resource_filter()`, as one audited decision. A subject who may see
  no resource at all (their session is not verified, they lack the role, they
  belong to no tenant, no policy allows the action, they are not signed in) is
  refused with `AuthorizationDenied` and the denial of the policy that says so,
  and not shown an empty list. `ManagedPolicySet.enforce_filter()` also refuses
  once the release has expired. An allowed list is recorded with the policy
  `access_gate.filter`, and `LoggingAuditSink` adds `rows`: whether the filter
  lets through `all`, `some` or `none` of the resources.
- Lists in the framework adapters:
  - `require_filter(action, schema)` of `DjangoAuthorizer`, `FastAPIAuthorizer`
    and `FlaskAuthorizer` guards a list view and gives it the filter, as the
    argument `rows` in Django and Flask and as a dependency's value in FastAPI.
    `resource_filter()` (`aresource_filter()` in asynchronous Django views)
    gives it inside a view, unaudited, for the choices of a field or a count.
  - `access_gate.adapters.drf.filtered_action()`: a list action of a Django REST
    framework view answers with the rows that the policies allow, and its pages,
    counts and searches see no others. A view that leaves the filter out answers
    with a 403, and the mistake is logged.
  - `access_gate_schema` on a REST framework view says what the resource of a
    row is, for its lists and its objects. `access_gate_hidden_without` names
    the action without which an object is answered like one that does not exist.
  - The route audit knows both. A FastAPI route whose filter no parameter takes
    is `unguarded`, and a Django or Flask view with a cache of pages below its
    filter is `declared`: the cache gives one caller's rows to the next.
- `AccessGateViewMixin` refuses an action of `access_gate_actions` that
  `AccessGatePermission` did not decide, because `permission_classes` does not
  have it, or denied while another permission combined with it by `|` let the
  request through. That is before the view runs, and it is logged. Such a view
  answered everyone before.
- `lint_policies()` (`access_gate.analysis`) and `accessgate lint`: mistakes in
  a policy set that hold for every request, found without one. Warnings:
  `unresolvable-path`, `constant-comparison`, `self-comparison`,
  `contradiction`, `condition-never-matches`, `condition-always-matches`,
  `always-denies`, `duplicate-name`, `duplicate-rule`,
  `grant-shadowed-by-deny` and `action-never-allowed`. Notes, which fail the
  command only with `--strict`: `deny-rule-skips-unknown` and
  `grants-every-action`. Custom operators, custom conditions and other kinds
  of policy are never called and never judged. The MCP server gains the
  `lint_policies` tool.
- The MCP reference `denial-reasons` has every reason the package gives, those
  of the engine, of `AttributePolicy`, `ManagedPolicySet`, the adapters and the
  decision point included.
- MCP recipes `role_inheritance`, `managed_policy_set`,
  `filter_list_by_policy`, `filter_sqlalchemy_query`, `drf_filtered_list`,
  `fastapi_filtered_list`, `lint_policy_set` and
  `declare_request_schema`, and the workflows `inherit_roles`,
  `reload_policy_set`, `filter_lists`, `lint_policy_set` and
  `declare_request_schema`.
- Guides: role inheritance, reloading a signed policy set, and filtering lists
  by policy.
- MCP recipes `drf_permission`, `fastapi_authorizer`, `flask_authorizer`,
  `audit_log_and_metrics` and `policy_files_in_ci`, and the workflows
  `guard_web_framework`, `check_policy_files` and `observe_decisions`.
- Guides: framework adapters, the `accessgate` command and editor support, and
  logs and metrics.

### Changed

- What Python would misread in a rule now says so. `and`, `or` and `not` ask a
  condition for a truth value, and an object is always true: `tenant_rule and
  owner_rule` is `owner_rule` alone, without an error. A condition, an
  attribute or a `ConditionResult` that is used as a boolean causes a
  `FutureWarning`, as a `Decision` does since 1.1, and so does an attribute
  that is compared with a value by `==` or `!=`. `assert
  run_policy_cases(engine, cases)` passed whatever the cases did, and warns
  too, as does a `DecisionTrace`. AccessGate 2.0 will raise `TypeError` for
  each of them except the comparison. Reports and filters that are new in this
  release raise it from the start.
- `AllOf`, `AnyOf`, `Not` and `AttributePolicy` raise `TypeError` for what is
  no condition, and say what to write instead: `True` or `False`, a list, an
  attribute without a comparison, a policy. Most of these failed before, with
  an `AttributeError`. An attribute alone and an `AttributePolicy` inside a
  condition were accepted, and the policy then failed for every request, which
  the engine denies by default. An application that has such a policy now
  fails at start.
- A comparison of a member of an ordinary `Enum` with anything but a null or a
  member of the same enum causes a `FutureWarning`. A member of
  `class Status(Enum)`, as SQLAlchemy's documentation writes it, equals only
  itself. So a rule that denies what is `"archived"` lets a document pass that
  holds `Status.ARCHIVED`, and `status neq "archived"` allows it. Decisions
  stay as they are, and AccessGate 2.0 will find such a comparison
  indeterminate, which denies by default. `warnings.filterwarnings("error",
  "A condition compares a member", FutureWarning)` has that effect today. This
  is so in every version; pass `.value`, or derive the class from `str` too.
  See "Ordinary enums" in `docs/abac.md`.
- A map that is given to `RolePolicy` causes a `FutureWarning`. The policy has
  always read its keys alone, so `RolePolicy({"viewer": {"report.read"}})` looks as
  if viewers may read, and lets them do everything that the policy is about. Use
  `RoleActionsPolicy` for such a map. A map in which a value is `False` or `0` causes
  one as well where it stands for names, that is as the roles of a `Subject` or the
  `actions` of a policy: `Subject("ada", roles={"admin": False})` has the role.
  Decisions stay as they are, and AccessGate 2.0 will raise `TypeError` for both.
- An attribute named by anything but text raises `TypeError`.
  `ResourceAttribute(Field.STATUS)` with a member of `class Field(Enum)` read
  `resource.attributes.Field.STATUS`, which no request has, so an allow rule
  allowed nothing and a deny rule that abstains when an attribute is missing
  never denied. An application that has such a policy now fails at start.
- Decisions of attribute policies are about twice as fast, with the same
  results: four policies with six comparisons took 27 instead of 63
  microseconds on the machine it was measured on. How many roles a subject has
  no longer matters much: with 51 of them, asking whether one is among them
  took 10 instead of 28 microseconds. The engine selects the policies for an
  action once, requests with plain values are copied faster, and so is a line
  of the audit log written. `python -m tools.authorization_benchmark`
  measures these and the filters for lists too, and enforces a limit for them.

### Fixed

- The linter, which is new after 1.2: `accessgate lint`, the `lint_policies`
  MCP tool and `lint_policies()` on a policy loaded from a file or a
  document took `neq`, `in`, `not_in`,
  `not_contains`, `superset_of`, `gt`, `gte`, `lt` and `lte` for custom
  operators, and concluded nothing from a comparison that uses one: a
  contradiction such as `status neq "active"` together with
  `status eq "active"` went unreported. A loaded policy has an operator
  registry of its own, and each registry had its own copy of those
  functions. Every registry now holds the same ones.
- Django's `default_subject_resolver` gives a role in `access_gate_roles` that
  is a member of `class Role(str, Enum)` its text. `str()` of such a member is
  `Role.ADMIN` and not `admin`, so no policy knew the role: neither one that
  grants to it nor one that denies it. `TextChoices` and `StrEnum` were not
  affected. This is in 1.0, 1.1 and 1.2.
- `explain()` and the test helpers know a policy that is named by a member of
  `class Name(str, Enum)`. A trace called it `Name.HOURS` and had it as
  `not_applicable` when it had decided, and `run_policy_cases()` said that no
  case reached it. The decisions were right. This is in 1.2.
- A type checker accepts what a constructor accepts: a set, a list or a tuple
  for the roles of a `Subject` and for what a `ResourceSchema` names as absent.
  Only a `frozenset` was declared, so `Subject("ada", roles={"admin"})` worked
  and was reported as an error.

### Documentation

- The examples of the README and the guides are run and type-checked by the
  tests, and the commands they show are run and compared with the output below
  them. That corrected:
  - the README's policies for a session in a user's place, two of which had one
    name, which an engine refuses;
  - the guide to resource filters, which gave a document without an owner the
    owner `None`, as text. `str(None)` is an owner like any other: a subject
    made with `str(user.pk)` for a visitor whose key is null would have owned
    all of them. Pass `None` for an owner that is not set;
  - an explanation with a reason that no policy gives, and a table of cases
    with the result of another;
  - many examples that used names without importing them.

### Security

- A null that two attributes have in common is no relationship in lists either.
  `contains`, `in`, `intersects`, `subset_of` and `superset_of` between two
  attributes matched when all the two sides shared was a null: with
  `resource.attributes.team_ids intersects subject.attributes.team_ids`, a user
  without a team was allowed every document without a team, if both lists were
  `[None]`. That is what Django's `values_list("teams__id", flat=True)` gives
  for an object without teams. The comparison is now indeterminate
  (`issue: null_operands`), as `eq` of two nulls has been since 1.0. By default
  a grant then denies, a deny rule with `not_in` or `not_contains` no longer
  lets such a request past, and `engine.resource_filter()` leaves such rows
  out. This is in 1.0, 1.1 and 1.2; there, build these lists without nulls.

  Where a null was meant, compare with an explicit `null` in the policy. A
  grant that leaves the request to other grants when nothing is known sets
  `on_indeterminate` to abstain, as with `eq`. See "Nulls" in `docs/abac.md`.
- A member of a text enum is its text in conditions. Django's `TextChoices`,
  `StrEnum` and `class Status(str, Enum)` have members that equal their text
  in Python, but a condition compared exact types and found the two
  different. `status eq "archived"` did not match `Status.ARCHIVED`: a deny
  rule held for an object read from the database, and not for the same object
  while it had the member that the application had just given it. The
  documentation said so, which was not enough. Conditions now compare text by
  its characters, whichever subclass of `str` holds it, in every operator and
  inside lists and objects.

  **This changes decisions** about requests that hold such members. A rule
  that did not match one now does, a grant as well as a denial, and `neq` and
  `not_in` no longer do. `RolePolicy`, `OwnerPolicy` and
  `TenantBoundaryPolicy` have always decided this way. A policy keeps plain
  text of what it is written with, so one with members can be dumped, signed
  and identified, which was refused, and is the same policy as the one with
  text. That goes for its name as well: compare `decision.policy` with `==`
  and not with `is`. Resource filters take members too. The request keeps
  what the application passes. This is in 1.0, 1.1 and 1.2; pass `.value`
  there. See "Text enums" in `docs/abac.md`.
- An attribute named by a member of `class Field(str, Enum)` is found. On
  Python 3.11 and later such a member is `Field.STATUS` in an f-string, so
  `ResourceAttribute(Field.STATUS)` read the attribute
  `resource.attributes.Field.STATUS`, which no request has. An allow rule
  then allowed nothing, and a deny rule that abstains when an attribute is
  missing never denied. On Python 3.10 both worked, so a newer Python changed
  what a policy means. `SubjectAttribute` and `ActionAttribute` had the same
  fault; `TextChoices` and `StrEnum` were not affected. This is in 1.0, 1.1
  and 1.2; pass `.value` there.
- Numbers chosen to share one hash count against the limit of 100,000
  comparisons. In Python all multiples of `2**61 - 1` have the same hash, and
  a set compares each of them with all the others. A caller who could choose
  10,000 integers of a list attribute, about 250 kB of JSON, made each
  `intersects`, `subset_of` or `superset_of` that reads it take a second, and
  nearly three with one more pair of brackets around each; now it takes some
  milliseconds and is indeterminate, which denies by default. Lists of
  strings were never affected, as their hashes are secret. This is in 1.0,
  1.1 and 1.2; limit the size of request bodies there.
- `Subject` checks that roles are strings before it makes a set of them, for
  the same reason.

## [1.2.0] - 2026-12-26

### Added

- `SessionAssurancePolicy(max_session_age=...)` denies with `session_too_old`
  when the session was established longer ago than the given number of
  seconds, however recently it was verified, for actions that need a recent
  sign-in. `SessionAssurancePolicy(required_binding_factors=...)` denies with
  `binding_factor_required` unless the evidence names every listed continuity
  factor, and applies even with `require_binding=False`. Both are off by
  default.
- `loads_signed_policy(..., algorithms=..., key_ids=...)` pins the algorithms
  and key identifiers a deployment signs with. An envelope that names anything
  else is refused before the verifier is called, so a verifier that dispatches
  on the envelope's own `algorithm` or `key_id` cannot be steered to a weaker
  algorithm or an unexpected key. Left out, both behave as before.
- `HybridPolicySigner` and `HybridPolicySignatureVerifier` sign and verify a
  policy envelope with two to four algorithms at once, for example Ed25519 and
  ML-DSA, so the envelope stays unforgeable while any one of them does. The
  envelope's `algorithm` and `key_id` join the components' values with `+`;
  every component must verify, and an envelope signed with one component alone
  or with the components reordered is rejected. AccessGate still implements no
  algorithm. See "Post-quantum and hybrid signatures" in the policy format
  guide.
- `dumps_signed_policy_set()` and `loads_signed_policy_set()` sign and verify
  an ordered policy set as one numbered release
  (`access_gate.signed_policy_set.v1`). The signature covers the policies,
  their order, a `sequence`, `issued_at`, an optional `expires_at` and an
  optional `audience`. The reader states the `minimum_sequence` it last
  accepted, so a genuine but withdrawn release cannot be put back; a release
  that is not valid yet, has expired, or was signed for another audience is
  refused as well. The signature is verified before any of those facts is
  trusted. The result is a frozen `PolicySetRelease` whose `fingerprint` is
  the engine's `policy_set_id`, and whose `is_expired()` lets a running
  process notice a release that lapsed after it was loaded. Pins and hybrid
  signatures work as they do for a single policy.
- `AuthorizationEngine.explain(request)` returns a `DecisionTrace`: the
  decision `decide()` reaches, plus a `PolicyStep` for every policy (`allow`,
  `deny`, `abstain`, `error`, or `not_applicable`), and `describe()` renders
  it as text. It is a dry run: nothing is audited, shadowed or enforced, and
  the trace holds reasons and exception type names, never attributes or
  exception messages.
- `access_gate.testing`: `PolicyCase.allow()/deny()` and
  `assert_policy_cases(engine, cases, require_exercised=False)` run a table of
  expected decisions through `explain()` and fail with each failing case's
  trace. A case can name the policy that must decide it, and the report lists
  `unexercised` policies that no case made allow or deny;
  `require_exercised=True` makes those a failure.
- MCP server: `evaluate_policy` now returns `steps` for each request, the
  outcome and reason of every policy.
- `ShadowAuthorizationEngine` enforces one policy set while evaluating a
  candidate `AuthorizationEngine` on the same requests, and reports each
  `ShadowComparison` whose outcome differs (`would_allow`, `would_deny`,
  `candidate_error`) to an observer; `summary()` counts them and
  `sample_every` limits the cost. The returned, audited and raised decision
  always comes from the enforced policies: nothing the candidate or the
  observer returns or raises can change it. It is an `AuthorizationEngine`, so
  the Django adapter accepts it unchanged. `AuthorizationEngine.audit_sink` is
  now a read-only property.
- MCP server: four tools that compute with the installed package.
  `evaluate_policy` decides up to 32 synthetic requests against up to 16
  `access_gate.policy.v1` documents with the real engine and reports each
  effect, reason and deciding policy, with an optional expected effect per
  request. `fingerprint_policies` returns each policy's fingerprint and the
  ordered set's. `inspect_signed_policy` describes a signed policy or policy
  set as declared, and never reports it as verified. `get_reference` returns
  denial reasons and `assurance_failure` codes with their fixes, error modes,
  the signed formats, quantum-readiness guidance, and eight complete recipes.
  A `reference` resource holds the same tables. The test suite runs every
  recipe and checks the reason table against the source.
- `SESSION_ASSURANCE_SCHEMA` and `SESSION_ASSURANCE_CONTEXT_KEY` name the
  SessionArmor evidence contract (`session-armor.assurance/v1`,
  `session_assurance`) that `SessionAssurancePolicy` and the Django adapter
  previously spelled out as separate literals.

### Changed

- A policy signature may be up to 65,536 bytes instead of 16,384, and a signed
  envelope up to 131,072 characters longer than its policy instead of 32,768,
  so post-quantum signatures fit (ML-DSA-87 is 4,627 bytes, SLH-DSA up to
  49,856). A reader on an earlier release rejects an envelope whose signature
  is over 16,384 bytes.

### Security

- With `policy_error_mode=ErrorMode.IGNORE`, a policy that raised or returned
  an invalid value was dropped from the decision without a trace, so a failed
  deny boundary was invisible to the audit sink. The final decision's metadata
  now lists those policies' names under `ignored_policy_errors`; the effect of
  the decision is unchanged, and nothing is added when every policy ran.

## [1.1.0] - 2026-12-22

### Added

- A Contributor Covenant 2.1 code of conduct, and issue templates for bug
  reports and feature requests that send vulnerability reports to private
  reporting.
- `python -m access_gate.mcp` starts the MCP server, like the `accessgate-mcp`
  command.

### Changed

- README: the upgrade note names the two alphas published to PyPI, the Django
  subject resolver's `id` fallback and the CI lint scope are documented, and the
  MCP and contribution notes are written for outside readers.
- The security policy uses the layout shared by the Tunet libraries: private
  reporting through the Security tab or by email, one set of response targets,
  package scope, and secure-use guidance.
- `VERSIONING.md` is worded for outside readers; its rules are unchanged.
- Documentation has the layout shared by the Tunet libraries: a docs index, and
  the same sections in the release procedure, threat model, assurance case,
  audit scope, secure-development notes, and MCP README. The assurance case and
  release procedure now say how reviewed mutation survivors are recorded, that
  a tag run creates a missing GitHub Release as a draft, and which outputs exist
  only in job logs. The ABAC guide states the NaN and literal-size limits
  precisely, and the Documentation URL points at the docs index.
- README sections follow the order the Tunet libraries share: features, version
  status, installation, quick start, usage, MCP server, scope and limitations,
  documentation, development, contributing, and license, with PyPI, Python, and
  license badges. SessionArmor integration has its own section; the README
  names `on_miss` (`RolePolicy`, `OwnerPolicy`) and `on_no_match`
  (`AttributePolicy`) correctly, and the Django adapter's awaitable denial
  handler.
- The README names the other Tunet libraries and links their snake_case
  repositories, calls the owner the owner, and uses descriptive link labels.
- The policy format guide moved to `docs/policy-format.md`, matching the other
  kebab-case guide names, and the pull-request template was removed so the four
  Tunet libraries share the same files.
- The mutation job passes reviewed survivors: `tools/reviewed-survivors.toml`
  records each with its status, the SHA-256 of its diff, and the reason it is
  acceptable; any other mutant that is not killed still fails the job.
- A tag run of the publish workflow creates the GitHub Release as a draft when
  none exists, instead of failing before the PyPI upload; a rerun keeps
  matching evidence and stops on different evidence.
- The agent contract names the installed `accessgate-mcp` stdio server (and
  `python mcp/server.py` from a source checkout), adds the `cli` operation mode,
  a `djangoAdapter` entry, and a `browserAutomation` block, and points
  `docsUrl` at `docs/README.md`.
- In the MCP server, `prompts/get` fills a template in one pass and rejects
  undeclared, missing, or non-string arguments; `tools/call` checks each tool's
  required arguments, types, and allowed values, so `validate_policy_document`
  answers a missing `policy`, or one that is neither an object nor a string,
  with a JSON-RPC error instead of a `valid: false` result; the guidance tools'
  descriptions say they return contract guidance, and their replies say they
  do not run AccessGate, draft a policy, or generate code; JSON-RPC error
  details are cut to 200 characters.
- Package metadata declares the Django 4.2, 5.2, and 6.1 series and
  `Typing :: Typed`, and its keywords add `django` and `mcp`; the sdist ships
  `CODE_OF_CONDUCT.md`.
- Workflow files end in `.yaml` (`codeql.yaml`, `scorecard.yaml`), checkouts
  keep no credentials, and the Django 4.2 adapter tests run in a
  `minimum-dependencies` job.

### Deprecated

- Using a `Decision` as a boolean emits a `FutureWarning` at the caller's line.
  A decision object is truthy even when it denies, so `if authorizer.check(...):`
  or `if engine.decide(...):` grants on a denial; test `decision.allowed`
  instead. The result is unchanged in 1.x, and AccessGate 2.0 will raise
  `TypeError`.

### Security

- Built-in comparisons are indeterminate when either operand contains a
  `float`, `Decimal` or `complex` NaN anywhere they compare, whatever the member
  order. Collection comparisons used to stop at the first decisive member, so
  `in` with `1` matched `[1, nan]` but was indeterminate for `[nan, 1]`. With
  the default `on_indeterminate` (deny) this only adds denials; a policy that
  abstains on indeterminate results now abstains for such operands in every
  order. Membership in a mapping still compares only its keys.

## [1.0.0] - 2026-11-05

### Changed

- Stabilized the documented engine, policy, ABAC v1, immutable decision, extension
  protocol, Django adapter, and local MCP APIs from 0.3.0a2.
- Adopted the shared SemVer, owner-review, manual-workflow, and immutable-release
  policy, with matching Claude and Codex instructions.
- Aligned package, runtime, and MCP versions while preserving serialized schema
  versions; bounded the Django extra below the next unsupported major release.
- Declared packaged MIT license files and a PEP 639-capable build backend.
- Made reproducible-build tooling work on Windows as well as POSIX hosts and
  generated a cross-platform build dependency lock for Python 3.10+.

### Security

- Updated the pinned setuptools build tool to 84.2.1 to address
  GHSA-xmj3-9gf7-h52w in the previous Windows build toolchain.

### Documentation

- Documented the stable public contract, alpha migration boundary, supported
  integration ranges, local MCP access boundary, and assurance limitations.

## [0.3.0a2] - 2026-10-29 (not published to PyPI; included in 1.0.0)

### Security

- A comparison whose two attribute operands both resolve to `None` is now
  indeterminate (`issue: null_operands`) instead of matching, so an absent claim
  and an empty resource field never satisfy a relationship grant or slip past a
  `neq` deny boundary. Compare against an explicit `None` literal when null is
  intended.
- `gt`/`gte`/`lt`/`lte` with a non-int/float operand (string, `None`, boolean,
  `Decimal`, date), and any built-in comparison involving a float, `Decimal` or
  complex NaN, are now indeterminate instead of no-match, so deny boundaries and
  negated grants fail closed.
- `loads_policy` and `AttributePolicy.from_dict` reject documents that omit
  `actions` (use `null` to target every action) and comparisons with an explicit
  `"right": null`, matching the packaged policy JSON Schema.
- Policy fingerprints, signed envelopes and `dumps_policy` refuse literals that
  JSON would retype (str subclasses such as enum members, as values or mapping
  keys, and non-string mapping keys). Such a policy used to share its
  fingerprint with a reloaded policy that decides differently.
- `default_subject_resolver` authenticates only when `user.is_authenticated is
  True`; a legacy `is_authenticated()` method or another truthy value no longer
  authenticates. `access_gate_roles=None` means no roles, and `None` or empty
  role entries are dropped.
- The engine treats an allow returned by a decision strategy when no policy
  allowed the request as a strategy failure (deny, or raise under
  `strategy_error_mode=RAISE`).
- `ConditionResult` rejects a state that is not a `ConditionState`, so a custom
  condition returning a foreign state denies instead of falling through to a
  grant.

### Added

- `DjangoAuthorizer(resolver_error_mode=ErrorMode.DENY)` turns resolver and
  request-construction failures into an audited `access_gate.resolver` denial
  passed to the denial handler. The default `RAISE` is unchanged, and `Http404`
  and `PermissionDenied` still propagate.
- `DjangoAuthorizer.check()` and `acheck()` return an audited decision for checks
  inside a view (test `decision.allowed`; they never call the denial handler);
  `AuthorizationEngine.record_denial()` audits a denial reached without policy
  evaluation.

### Changed

- `eq`/`neq` and the collection operators (`in`, `contains`, `intersects`,
  `subset_of`, `superset_of` and their negations) apply type-aware equality
  inside lists, mappings and sets (`[True]` no longer equals `[1]` or is `in`
  `[[1]]`), and `intersects`/`subset_of`/`superset_of` no longer treat a `str`
  subclass such as a `StrEnum` member as a plain string.
- Exact, type-aware comparison keys also cover UUIDs, dates, enum members and
  tuples and frozensets of hashable values. Sets and mapping keys of them compare
  in linear time, and `intersects`/`subset_of`/`superset_of` over them are no
  longer indeterminate when the two sizes multiply to more than 100,000. The
  100,000-pair fallback limit for unhashable values now covers nested
  comparisons in total.
- Deques, `UserList`, `array`, dictionary views, other mutable sequences and
  sets, `bytearray` and `memoryview` in request attributes, policy literals and
  decision metadata are copied into tuples, frozensets and bytes, so later
  caller mutation cannot change a decision or its audit record.
- Subject, request and policy construction is faster: exact built-in scalars
  skip the container checks, and policies without custom operators share a
  pre-validated built-in operator table. Decisions are unchanged.
- Release workflows stay manually dispatched but refuse refs other than `main`
  or `v<version>`, run lint, type checks and tests first, normalize sdist file
  modes, and publish the verified build; tag dispatches attach release evidence.
- The authorization benchmark times an in-bounds matching collection comparison
  and checks that every benchmarked decision allows; mutation testing copies
  `tools/`, `fuzz/` and `mcp/` so runs complete.
- The hybrid example sets `on_indeterminate=MissEffect.ABSTAIN` on alternative
  grant policies so missing facts no longer veto an independent grant.
- The README states that `Subject.identifier` must equal SessionArmor's evidence
  subject, which SessionArmor takes from `sub` before `pk`.
- Release and assurance docs reference PyPI PEP 740 attestations instead of the
  removed GitHub artifact attestations, and the SECURITY.md support table lists
  0.3.x.

### Fixed

- Async Django views work under ASGI: the default subject resolver and the
  engine (policies and audit sinks) run through `sync_to_async`.
  `DjangoAuthorizer(async_engine_in_thread=False)` keeps the engine on the event
  loop for non-blocking policies.
- Policies nested to the documented 64 condition levels, with literals up to 64
  levels deep inside them, are accepted; `all_of`/`any_of` nesting used to be
  rejected from 33 levels with a generic error.
- A non-string `condition.type` raises `PolicySchemaError` instead of leaking
  `TypeError`, and unencodable policy text (lone surrogates) raises
  `PolicyIntegrityError` instead of a raw `UnicodeEncodeError` or a misleading
  signer/verifier failure.
- `Policy.name` is a read-only protocol property, so the built-in policies
  satisfy `Policy` under mypy.
- The MCP server writes ASCII-only JSON, reads stdin as UTF-8 under any locale,
  answers unserializable responses with -32603 and invalid UTF-8 with -32700
  instead of exiting, omits `outputSchema` when a tool defines none, answers
  `ping`, rejects a `null` request id, and never echoes an invalid id.
- Fuzz harnesses exercise the MCP write path and report any parser exception
  other than `PolicySchemaError`.

## [0.3.0a1] - 2026-08-17

### Added

- Exported `SessionAssurancePolicy` as a supported public boundary policy for
  fresh, subject-bound SessionArmor evidence, with compatibility tests for the
  duck-typed Django context bridge.
- Deterministic policy and ordered policy-set fingerprints, externally supplied
  signed-policy verification, and engine-owned policy-set decision identifiers.
- Property/differential tests, parser fuzz targets, scheduled mutation testing,
  authorization performance budgets, and golden policy-format fixtures.

### Changed

- Package version advanced to `0.3.0a1` for the coordinated session-assurance
  integration contract.
- Threat model, assurance case, immutable audit scope, secure-development,
  strict policy migration, and evidence-preserving release procedures.
- Reproducible release verification, hash-locked build tools, SPDX artifact SBOM,
  checksums, GitHub artifact attestations, and OpenSSF Scorecard analysis.
- Native async Django view support, including awaitable adapter resolvers and
  denial handlers.
- Bounded policy documents, condition depth, condition count, MCP messages, and
  collection evaluation workloads.
- Fail-closed decision-strategy error handling with an explicit
  `strategy_error_mode`.
- Authorization inputs, literal values, and decision metadata are recursively
  snapshotted into immutable containers.
- Operator registries attached to policies are frozen against later mutation.
- Collection operators now classify invalid operand shapes as indeterminate.
- Primitive collection intersection and subset checks use linear-time set
  comparisons, and decisive condition branches short-circuit safely.
- Policies declaring immutable action targets are indexed by action while
  preserving configured evaluation order; `decide_many()` provides ordered
  batch evaluation with per-request auditing.
- GitHub Actions are commit-pinned, vulnerability auditing is blocking, and
  package building is isolated from the PyPI publishing identity.

### Security

- Policy literals are excluded from decision metadata by default; diagnostic
  inclusion is an explicit opt-in.
- Signed envelopes reject tampering, unknown fields, unsupported versions,
  non-canonical signatures, invalid verifier returns, and verifier failures.
- Empty role requirements and malformed policy names/actions are rejected at
  construction time.
- Invalid policy results, invalid error-mode configuration, and strategy
  exceptions can no longer create ambiguous authorization behavior.
- Invalid or oversized JSON-RPC messages no longer terminate the MCP server.

## [0.2.0a1] - 2026-08-11

### Added

- First-class ABAC across subject, resource, action, and context namespaces.
- Tri-state conditions with fail-closed missing-data and operator-error handling.
- Exact equality, membership, set-relation, numeric, and existence operators.
- Nested `AllOf`, `AnyOf`, and indeterminate-preserving `Not` conditions.
- Policy-local custom operator registries and custom operand protocol support.
- Versioned `access_gate.policy.v1` serialization and packaged JSON Schema.
- Strict serialized-policy parsing with unknown-field and duplicate-action rejection.
- Django action-attribute resolver support.
- Dependency-free MCP server with resources, prompts, operator discovery, schema
  discovery, and real read-only policy validation.

### Changed

- Package version advanced to `0.2.0a1`.

## [0.1.0a1] - 2026-08-11 (not published to PyPI)

### Added

- Framework-neutral subject, resource, request, and decision value objects.
- Default-deny, deny-overrides authorization engine.
- Configurable fail-closed policy and audit error handling.
- Policy, decision strategy, resolver, and audit sink extension protocols.
- Built-in authentication, role, ownership, and tenant-boundary policies.
- Optional Django view decorator adapter with replaceable resolvers and denial handler.
- Test, security, and trusted-publishing workflows.

[Unreleased]: https://github.com/Tunet-xyz/access_gate/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/Tunet-xyz/access_gate/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Tunet-xyz/access_gate/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Tunet-xyz/access_gate/releases/tag/v1.0.0
[0.3.0a1]: https://pypi.org/project/AccessGate/0.3.0a1/
[0.2.0a1]: https://pypi.org/project/AccessGate/0.2.0a1/

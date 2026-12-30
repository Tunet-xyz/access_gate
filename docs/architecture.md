# Architecture

AccessGate separates authorization into five replaceable parts:

1. **Resolvers** map verified application identities and objects into `Subject`,
   `Resource`, action-attribute, and context value mappings.
2. **Policies** independently evaluate a subject/action/resource/context tuple.
3. **A decision strategy** combines explicit policy results.
4. **The engine** applies failure behaviour and produces the final decision.
5. **An audit sink** records that final decision.

The core imports no web framework, ORM, token library, or application code.
Framework adapters depend inward on the core; the core never depends outward on
an adapter.

## Evaluation sequence

```text
application input
      |
      v
subject/resource/action/context resolvers
      |
      v
AuthorizationRequest
      |
      +-- policy A -- allow / deny / abstain
      +-- policy B -- allow / deny / abstain
      +-- policy N -- allow / deny / abstain
      |
      v
decision strategy (default: deny overrides)
      |
      v
audit sink
      |
      v
Decision
```

With the default configuration, a policy exception becomes an explicit denial,
no matching policy becomes a denial, and an audit failure replaces the result
with a denial. `ErrorMode.RAISE` is available when the host application owns
exception-to-denial handling. `ErrorMode.IGNORE` is explicit and should be used
only when the associated extension is genuinely non-security-critical. A policy
failure ignored this way is still recorded: the final decision's metadata lists
the policy names under `ignored_policy_errors`, so the audit sink sees which
policies did not take part.

Decision-strategy exceptions also deny by default. They may be raised to the
host with `strategy_error_mode=ErrorMode.RAISE`; ignoring a missing final
decision is intentionally unsupported.

Authorization mappings are recursively snapshotted into immutable containers.
This prevents caller mutation, policy mutation, or an audit sink from changing
the facts associated with an in-flight or retained decision.
Use each value object's `to_dict()` method when an audit or transport integration
needs ordinary JSON-serializable lists and dictionaries.

## Stable domain vocabulary

- **Subject:** the actor, including exact roles and application-defined claims.
- **Action:** a namespaced string such as `incident.read` or `user.invite`.
- **Resource:** the protected object or collection and its policy attributes.
- **Context:** request-time facts such as method, path, source, or assurance level.
- **Decision:** allow or deny, with a safe reason, policy identifier, and metadata.

Applications should keep sensitive values out of decision reasons and metadata
because audit sinks may persist them.

Configure `policy_set_id` with a reviewed policy-set fingerprint or a bounded
deployment identifier. The engine owns this metadata key and overwrites any
policy-supplied value before audit, including fail-closed audit decisions. Policy
names must be non-empty and unique within an engine so evidence is unambiguous.

## Authorization models

RBAC is represented by a `RoleActionsPolicy`, a map of roles to their actions, or
by exact `RolePolicy` rules. One that is given a `RoleHierarchy` also accepts a
role that inherits a required one; inheritance applies inside that policy only
([roles](roles.md)). For a list
view, `engine.enforce_filter()` evaluates the same policies with the resource
unknown and returns a condition on stored columns, or refuses the list
([filtering lists by policy](filtering.md)). `engine.authorize_write()` evaluates
them twice, for a resource as it is stored and as a write makes it
([deciding what a write stores](writes.md)). ABAC uses an
`AttributePolicy` condition tree over subject, resource, action, and context
namespaces. `OwnerPolicy` and `TenantBoundaryPolicy` cover common relationship
and scope boundaries. All of them implement the same `Policy` protocol and are
combined by the same decision strategy.

At engine construction, policies with immutable action targets are indexed.
Evaluation merges matching targeted policies with global policies in original
configuration order, so deny-overrides and deterministic first-decision details
remain stable without scanning unrelated action-specific rules.

ABAC conditions evaluate to `match`, `no_match`, or `indeterminate`. Missing
attributes, unknown operators, and operator exceptions are indeterminate. A
negation preserves indeterminate rather than converting it to a match.

`ShadowAuthorizationEngine` is an engine that also evaluates a candidate engine
after each enforced decision and reports where the two differ. The candidate's
result is observed and never returned, audited, or raised.

Policy fingerprints and signed envelopes apply to serializable
`AttributePolicy` objects. Application-defined executable policies require a
separate code/configuration integrity process. A signed policy set
(`loads_signed_policy_set()`) refuses a release older than the sequence the host
last accepted, one that has expired, and one signed for another audience. Key
custody, activation, revocation, and safe storage of the last accepted sequence
belong to the host. `ManagedPolicySet` loads such a set from a file or a callable
and replaces a running engine only with a newer release that verifies
([reloading a signed policy set](policy-source.md)).

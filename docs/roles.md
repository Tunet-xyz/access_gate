# Role inheritance

`RoleHierarchy` says which roles include which others. Give it to a
`RolePolicy` and the policy accepts a subject whose role includes a required
one. Role inheritance needs AccessGate 1.3 or later.

```python
from access_gate import AuthorizationEngine, RoleHierarchy, RolePolicy, Subject

hierarchy = RoleHierarchy({"admin": {"editor"}, "editor": {"viewer"}})

engine = AuthorizationEngine(
    [
        RolePolicy({"viewer"}, actions={"report.read"}, hierarchy=hierarchy, name="readers"),
        RolePolicy({"editor"}, actions={"report.update"}, hierarchy=hierarchy, name="editors"),
        RolePolicy({"admin"}, actions={"report.delete"}, hierarchy=hierarchy, name="admins"),
    ]
)

admin = Subject("user-1", roles=frozenset({"admin"}))
editor = Subject("user-2", roles=frozenset({"editor"}))

assert engine.authorize(admin, "report.read").allowed
assert engine.authorize(editor, "report.update").allowed
assert not engine.authorize(editor, "report.delete").allowed
```

## How a hierarchy reads

The mapping goes from a role to the roles it inherits. `{"admin": {"editor"}}`
means an admin is also an editor. Inheritance is transitive and runs one way:
an admin is a viewer, a viewer is not an admin.

| Call | Result |
| --- | --- |
| `hierarchy.expand({"admin"})` | `{"admin", "editor", "viewer"}` |
| `hierarchy.expand({"editor"})` | `{"editor", "viewer"}` |
| `hierarchy.expand({"viewer"})` | `{"viewer"}` |
| `hierarchy.expand({"auditor"})` | `{"auditor"}`: a role the hierarchy does not name is returned as it is |
| `hierarchy.roles` | `{"admin", "editor", "viewer"}` |

A role named only as an inherited one (`viewer` above) is known and inherits
nothing. Everything a role inherits is worked out once, when the hierarchy is
built, so `expand()` is a set union.

## Where inheritance applies

Only in a policy that was given the hierarchy.

- `RolePolicy(..., hierarchy=None)`, the default, behaves exactly as before.
- With `require_all=True` every required role must be held or inherited.
- `on_miss`, `actions` and the decision reasons do not change.
- The `Subject` is not changed. Other policies, the audit sink and
  `engine.explain()` see the roles the resolver supplied.
- Each policy has its own `hierarchy` argument. Two policies may use different
  hierarchies, or one may use none.

## Rules and limits

| Rule | What happens otherwise |
| --- | --- |
| The argument is a mapping from a role to a collection of roles | `TypeError`; a string in place of a collection is refused, not read as characters |
| Role names are non-empty strings of at most 512 characters | `TypeError` for an empty or non-string name, `ValueError` for a long one |
| At most 1,024 roles | `ValueError` |
| At most 16,384 inheritance edges in total | `ValueError` |
| No cycle, and no role that inherits itself | `ValueError` that names the roles on the cycle |

A hierarchy cannot be changed after it is built. Changing the mapping it was
built from does not change it either. Build a new one and new policies to
change inheritance.

## Storing a hierarchy

`to_dict()` returns every role with the roles it inherits directly, sorted, and
`RoleHierarchy.from_dict()` reads that back.

```python
import json

from access_gate import RoleHierarchy

hierarchy = RoleHierarchy({"admin": {"editor"}, "editor": {"viewer"}})
text = json.dumps(hierarchy.to_dict())
# {"admin": ["editor"], "editor": ["viewer"], "viewer": []}

assert RoleHierarchy.from_dict(json.loads(text)) == hierarchy
```

`from_dict()` is stricter than the constructor: every role maps to a list, and
a list names a role once. Two hierarchies are equal when they name the same
roles with the same direct inheritance.

A hierarchy widens access: every role that inherits another is granted what
the other is granted. Treat it like a policy. Keep it in reviewed
configuration, and never build one from request data or from anything a user
can edit.

## Expanded roles everywhere, and why that is not the default

The engine never expands roles by itself. A subject resolver that wants the
inherited roles in `Subject.roles`, for every policy, can do it:

```python
from access_gate import RoleHierarchy, Subject

HIERARCHY = RoleHierarchy({"admin": {"editor"}, "editor": {"viewer"}})


def resolve_subject(user) -> Subject:
    return Subject(str(user.pk), roles=HIERARCHY.expand(user.role_names))
```

Check every policy before doing this, because inherited roles then reach
policies that were not written with them in mind:

- A policy that denies when a role is present, such as "contractors may not
  export", starts to deny everyone whose role inherits `contractor`.
- An ABAC condition on `SubjectAttribute("roles")` that tests for exactly one
  role, or for the absence of a role, changes its answer.
- The audit record shows roles the identity provider never issued.

With `RolePolicy(..., hierarchy=...)` none of this happens: the wider role set
exists only inside the policy that asked for it.

## What role inheritance does not do

- It does not expand roles for the whole engine, for deny policies or for ABAC
  conditions.
- It has no negative inheritance, role exclusion or separation-of-duties rule.
  Write those as deny policies.
- It does not read roles or groups from a directory or an identity provider.
  The subject resolver supplies the roles; the hierarchy only says what each
  one includes.
- It does not map roles to actions. Policies do that.
- It does not check that the roles a policy requires appear in the hierarchy.
  A misspelled role is an unknown role: it inherits nothing and nothing
  inherits it.
- It is not part of the `access_gate.policy.v1` format or of a signed policy
  set. A hierarchy is application configuration.

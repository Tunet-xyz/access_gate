# Roles

`RoleActionsPolicy` takes a map of what each role may do. `RoleHierarchy` says
which roles include which others. Both need AccessGate 1.3 or later.

## What each role may do

```python
from access_gate import AuthorizationEngine, RoleActionsPolicy, Subject

roles = RoleActionsPolicy(
    {
        "viewer": {"report.read"},
        "editor": {"report.read", "report.update"},
        "admin": {"report.read", "report.update", "report.delete"},
    }
)
engine = AuthorizationEngine([roles])

editor = Subject("user-2", roles=["editor"])

assert engine.authorize(editor, "report.update").allowed
assert not engine.authorize(editor, "report.delete").allowed
```

- **A subject with several roles** may do what any one of them may do.
- **An action is its exact name.** There are no wildcards, and `"report.*"` raises
  `ValueError`. Name each action, or let a role include others with
  [a hierarchy](#role-inheritance).
- **An action that is not in the map** is left to the other policies. If none of
  them allows it, it is denied.
- **An action that is in the map** needs a role. Whoever has none for it is denied,
  even if another policy allows the action. `on_miss=MissEffect.ABSTAIN` changes
  that, as in the next example.

`roles.actions` has every action of the map, so that
`engine.permitted_actions(editor, roles.actions)` is all that an editor may do.

### Owners, and a role that may do everything

What a role alone does not say is a policy of its own beside the map:

```python
from access_gate import (
    AuthorizationEngine,
    MissEffect,
    OwnerPolicy,
    RoleActionsPolicy,
    RolePolicy,
    TenantBoundaryPolicy,
)

engine = AuthorizationEngine(
    [
        TenantBoundaryPolicy(),
        RoleActionsPolicy(
            {
                "viewer": {"report.read"},
                "editor": {"report.read", "report.update"},
            },
            on_miss=MissEffect.ABSTAIN,
        ),
        OwnerPolicy(actions={"report.read", "report.update"}, on_miss=MissEffect.ABSTAIN),
        RolePolicy({"admin"}, on_miss=MissEffect.ABSTAIN, name="admins"),
    ]
)
```

An editor may update every report, and everyone their own. One policy that allows is
enough, because the others abstain where they do not match. An admin may do
everything: a `RolePolicy` without `actions` is about every action, also about
those that you add next year. No role gets past a policy that denies, so
`TenantBoundaryPolicy` keeps admins in their tenant too.

### From several policies to one map

`RolePolicy` says the same from the other side: these actions need one of these
roles. If you have such a policy for each action, one map can replace them.
[`compare_exactly()`](policy-proofs.md#comparing-two-policy-sets) proves that no
decision changes:

```python
from access_gate import AuthorizationEngine, RoleActionsPolicy, RolePolicy
from access_gate.proofs import EQUIVALENT, compare_exactly

before = AuthorizationEngine(
    [
        RolePolicy({"viewer", "editor"}, actions={"report.read"}, name="readers"),
        RolePolicy({"editor"}, actions={"report.update"}, name="editors"),
    ]
)
after = AuthorizationEngine(
    [
        RoleActionsPolicy(
            {
                "viewer": {"report.read"},
                "editor": {"report.read", "report.update"},
            }
        )
    ]
)

assert compare_exactly(before, after).relation == EQUIVALENT
```

Keep a `RolePolicy` where a subject needs several roles at once
(`require_all=True`).

**Never give the map to `RolePolicy`.** It reads only the names of the roles, and
allows each of them everything that the policy is about:
`RolePolicy({"viewer": {"report.read"}})` lets a viewer delete. This causes a
`FutureWarning`, and AccessGate 2.0 will raise `TypeError`. The same goes for names
with switches, such as `Subject("user-3", roles={"admin": False})`: this subject has
the role `admin`.

## Role inheritance

With a hierarchy, a role has the actions of the roles that it includes, and the map
names only what each one adds:

```python
from access_gate import AuthorizationEngine, RoleActionsPolicy, RoleHierarchy, Subject

hierarchy = RoleHierarchy({"admin": {"editor"}, "editor": {"viewer"}})

engine = AuthorizationEngine(
    [
        RoleActionsPolicy(
            {
                "viewer": {"report.read"},
                "editor": {"report.update"},
                "admin": {"report.delete"},
            },
            hierarchy=hierarchy,
        )
    ]
)

admin = Subject("user-1", roles=["admin"])
editor = Subject("user-2", roles=["editor"])

assert engine.authorize(admin, "report.read").allowed
assert engine.authorize(editor, "report.update").allowed
assert not engine.authorize(editor, "report.delete").allowed
```

`RolePolicy` takes a hierarchy as well, and accepts a subject whose role includes
a required one.

### How a hierarchy reads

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

### Where inheritance applies

Only in a policy that was given the hierarchy.

- Without one, which is the default, a role is only itself.
- With `require_all=True`, a `RolePolicy` needs every required role to be held or
  inherited.
- `on_miss`, `actions` and the decision reasons do not change.
- The `Subject` is not changed. Other policies, the audit sink and
  `engine.explain()` see the roles the resolver supplied.
- Each policy has its own `hierarchy` argument. Two policies may use different
  hierarchies, or one may use none.

## Rules and limits

| Rule | What happens otherwise |
| --- | --- |
| A map goes from a role to a collection of actions, a hierarchy from a role to a collection of roles | `TypeError`; also for a string, which is not read as characters, or a mapping in place of a collection |
| Role names are non-empty strings of at most 512 characters | `TypeError` for an empty or non-string name, `ValueError` for a long one |
| At most 1,024 roles in a map or a hierarchy | `ValueError` |
| At most 4,096 actions in a map, and 65,536 pairs of a role and an action | `ValueError` |
| An action has no `*` in it | `ValueError` |
| A map gives at least one action | `ValueError` |
| At most 16,384 inheritance edges in a hierarchy | `ValueError` |
| No cycle in a hierarchy, and no role that inherits itself | `ValueError` that names the roles on the cycle |

Neither can be changed after it is built. Changing the mapping it was built from
does not change it either. Build a new engine to change what a role may do.

## Keeping roles in a file

A map from a JSON file goes to `RoleActionsPolicy` as it is, and
`RoleHierarchy.from_dict()` reads a hierarchy:

```python
import json

from access_gate import RoleActionsPolicy, RoleHierarchy

document = json.loads("""
{
  "actions": {
    "viewer": ["report.read"],
    "editor": ["report.update"],
    "admin": ["report.delete"]
  },
  "inherits": {"admin": ["editor"], "editor": ["viewer"]}
}
""")

hierarchy = RoleHierarchy.from_dict(document["inherits"])
policy = RoleActionsPolicy(document["actions"], hierarchy=hierarchy)

assert hierarchy.to_dict() == {"admin": ["editor"], "editor": ["viewer"], "viewer": []}
```

`from_dict()` is stricter than the constructor: every role maps to a list, and
a list names a role once. `to_dict()` returns every role with the roles it
inherits directly, sorted. Two hierarchies are equal when they name the same
roles with the same direct inheritance.

Treat both like any other policy: whoever can change them can give themselves
every action. Keep them in reviewed configuration, and never build one from
request data or from anything a user can edit.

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

With `hierarchy=...` none of this happens: the wider role set exists only inside
the policy that asked for it.

## What roles do not do

- A hierarchy does not expand roles for the whole engine, for deny policies or for
  ABAC conditions.
- There is no negative inheritance, role exclusion or separation-of-duties rule.
  Write those as deny policies.
- Roles and groups are not read from a directory or an identity provider. The
  subject resolver supplies them.
- Nothing checks that a role exists, so a misspelled one gives nobody anything. The
  linter finds it if [a request schema](request-schema.md) lists the roles and
  actions of your application.
- Neither a map nor a hierarchy is part of the `access_gate.policy.v1` format or of
  a signed policy set. They are application configuration.

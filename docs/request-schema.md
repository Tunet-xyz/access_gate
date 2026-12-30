# Declaring what a request holds

In AccessGate 1.3 or later.

A policy names attributes, roles, actions and values as text, and a mistake in
one is not an error. Each of these is a valid policy:

- a deny rule that reads `resource.attributes.legl_hold`. No request has it, so
  the rule never denies anything;
- a deny rule for `status eq "Archived"` where the application stores
  `archived`;
- a grant for the role `editors` where the role is called `editor`;
- `owner_id eq subject.id` where `owner_id` is the integer `7` and the subject
  is `"7"`. The two are never equal.

Nothing in the policies says which is a mistake. A **request schema** says what
your application puts into its requests: the roles, resource kinds and actions
there are, and the name, the type and, where they are known, the values of each
attribute. AccessGate then finds such mistakes before the policies are
deployed, and can deny a request that is not what they were checked against.

## The schema

```json
{
  "schema_version": "access_gate.request_schema.v1",
  "subject": {
    "roles": ["reader", "editor", "admin"],
    "attributes": {
      "tenant_id": "string",
      "clearance": {"type": "integer", "optional": true}
    }
  },
  "resources": {
    "document": {
      "attributes": {
        "tenant_id": "string",
        "status": {"enum": ["draft", "published", "archived"]},
        "legal_hold": "boolean"
      }
    }
  },
  "actions": {
    "document.search": {"resource": null},
    "document.edit": {"resource": "document", "writes": true}
  },
  "context": {"attributes": {}}
}
```

It has the shape of a request. **Every part can be left out, and what is left
out is not checked**: without `roles` any role is taken as it is, without
`resources` any kind, without an action's `resource` any resource or none.
Begin with what you know and add to it.

| Part | What it declares |
| --- | --- |
| `subject.roles` | Every role there is |
| `subject.attributes` | The attributes of an authenticated subject. A subject that is not authenticated can lack any of them |
| `resources` | Every resource kind, each with its `attributes` |
| `actions` | Every action, each with the `resource` it is for: a kind, `null` for no resource, or a list of these such as `["document", null]`. `attributes` are the action's own, and `writes` says that it [stores something](#actions-that-write) |
| `context.attributes` | The context. What AccessGate's adapters add is declared already: `method`, `path`, `session_assurance`, and `agent` and `scopes` for an MCP server. `{}`, as above, says there is nothing else |

An attribute is declared with a type, or with an object:

| Field | Meaning |
| --- | --- |
| `type` | One of the types below, or a list of them |
| `enum` | Every value there is, instead of a type or beside one |
| `optional` | `true`: a request can lack the attribute. Otherwise every request has it |
| `items` | What the items of an `array` are |
| `attributes`, `open` | What an `object` holds, and whether it can hold more |
| `description` | A note for the reader. Also allowed on every part |

Beside the declared attributes there are no others. `"open": true` next to
`attributes` says that there can be: such a name is then neither reported nor
denied.

| Type | The value in the request |
| --- | --- |
| `string`, `boolean`, `null` | `str`, `bool`, `None` |
| `integer`, `number` | A whole number (`5` or `5.0`), any number that is not NaN. Never `True` |
| `array` | A list, tuple, set or frozenset |
| `object` | A mapping. A policy reads inside it: `context.device.trusted` |
| `uuid`, `decimal`, `date`, `datetime` | That Python object |
| `any` | Anything |

A schema is read with `RequestSchema(document)` or `RequestSchema.loads(text)`.
A mistake in the schema itself, such as an unknown field or an action for a
kind that is not declared, raises `RequestSchemaError` with the place. So does
a schema with more than 1,000,000 characters, 20,000 names and values or 16
levels of objects and lists inside each other.
`accessgate schema request-schema` prints a JSON Schema, so an editor can
complete and check the file
([editor support](command-line.md#editor-support)).

Write the schema from the code that builds the subject and the resource, not
from the policies: a schema copied from a misspelled policy declares the typo.

### Actions that write

[A write](writes.md) is decided with two attributes of the action that say what it
does: `previous`, the attributes of the resource as it is stored, and `changed`,
the names of what it changes. `"writes": true` declares both, and that a request
can lack them, as a create does. `previous` then has the attributes of the
resource's kind, with their types and values. If the action is for several kinds,
only the names are known.

`changed` is a list of names. Which there are is for you to say, as it can name
more than the attributes of the resource, such as a title. Declare it yourself, and
the linter finds a misspelled one:

```json
{
  "resource": "document",
  "writes": true,
  "attributes": {
    "changed": {
      "type": "array",
      "items": {"enum": ["tenant_id", "status", "legal_hold", "title"]},
      "optional": true
    }
  }
}
```

A `RequestSchemaPolicy` denies a write that changes anything else.

## Checking the policies

```console
$ accessgate lint --request-schema requests.schema.json policies.json
policies.json: 'legal_hold' at condition.left: warning: undeclared-attribute: The request schema declares no resource.attributes.legl_hold. Did you mean resource.attributes.legal_hold?
policies.json: 'legal_hold': warning: condition-never-matches: The condition can never match, so the policy has no effect.
2 policy(ies) checked: 2 warning(s), 0 note(s)
```

Without the schema, the same command finds nothing wrong with the name. In
Python it is `lint_policies(policies, schema=schema)`, and a schema makes
these findings possible:

| Code | What it means |
| --- | --- |
| `undeclared-attribute` | A path that no request of the policy's actions has |
| `undeclared-value` | A role, a resource kind, an action or a value of an `enum` that does not exist |
| `undeclared-action` | A policy for an action that does not exist |
| `type-mismatch` | A comparison between types that are never equal, or an operator that cannot be applied to the type: `level eq "5"`, `status gt 3` |

The findings about a whole policy follow from these, as in the example: a
condition that asks for something no request has can never match, and the
policy does nothing. The policies written in Python that come with AccessGate
are read too, such as the roles in a `RoleActionsPolicy` and the attributes in an
`OwnerPolicy` or a `TenantBoundaryPolicy`.

That an attribute is required changes nothing for the linter, because a policy
may guard against a request that lacks it. `exists` on such an attribute is not
reported as always true, and a deny rule that abstains when its condition
cannot be evaluated is reported with a schema as without one. Only the policy
below makes sure that no such request gets through.

## Denying a request that is not as declared

The linter shows that the policies fit the schema. That the application's
requests fit it as well is what `RequestSchemaPolicy` checks. Put it first:

```python
from access_gate import AuthorizationEngine, RequestSchema, RequestSchemaPolicy

schema = RequestSchema.loads(schema_text)
engine = AuthorizationEngine([RequestSchemaPolicy(schema), *policies])
```

It never allows anything. A request that conforms is left to the other
policies. One that does not is denied, whatever they say: a resolver that
stopped filling in `legal_hold`, or fills in `null`, no longer slips past a
rule about it. The decision names the differences in its metadata, 20 at most:

```json
{
  "path": "resource.attributes.legal_hold",
  "problem": "type",
  "message": "resource.attributes.legal_hold is null, not a boolean."
}
```

`problem` is `missing`, `unknown` (a name that is not declared), `type` or
`value` (not in the `enum`). Each different violation is also logged once for
its action, as a warning of the logger `access_gate.request_schema`. Messages
hold names and types, and never the value of an attribute. A role, a kind or
an action that is not declared is named.

**In an application that runs already**, begin with a policy that only logs:

```python
engine = AuthorizationEngine([RequestSchemaPolicy(schema, enforce=False), *policies])
```

Correct the schema, or the resolver, for each line it logs, and enforce when no
more come. `schema.violations(request)` gives the same list for one request,
for a test of your resolvers:

```python
def test_the_resolver_fills_in_what_the_policies_read():
    assert schema.violations(request_for(document)) == ()
```

With a [signed policy set](policy-source.md), the policy belongs in your
`engine_factory`, before the policies of the release: what a request holds is
for the application to say, not for the release.

Either way the policy checks every request it is asked about. For a request
with seven attributes that took about 5 microseconds on a server CPU.

## Tests, proofs and filters

The other tools take the schema of the `RequestSchemaPolicy` in the engine, or
the one you give them as `schema=` or `--request-schema`:

| Tool | With a schema |
| --- | --- |
| [Test cases](testing-policies.md#table-driven-tests) | A case whose request does not conform fails. A case with a misspelled attribute is denied by default, and would pass without having tested anything |
| [`prove`](policy-proofs.md) | Only requests that conform are looked at, so an invariant can hold because `status` is one of three values. That is true of your application if a `RequestSchemaPolicy` denies the others, and the answer says so in `assumptions` |
| [`diff` and `compare_exactly()`](policy-proofs.md#comparing-two-policy-sets) | Two policy sets are compared only for requests that conform. Without `schema=`, only when both engines enforce the same schema |
| `accessgate explain` | Lists how the request differs from the schema, after the trace |
| [`resource_filter()`](filtering.md) | A `RequestSchemaPolicy` in the engine becomes part of the filter: a row with a status that is not declared is not listed, as `decide()` denies it |

## What to declare for

**Integer and UUID keys.** `Subject.identifier` and `Resource.identifier` are
text. Pass `owner_id` as text too (`str(document.owner_id)`) and declare
`string`. Declared as what it is, `integer` or `uuid`, the linter reports that
it never equals `subject.id`.

**Dates.** A policy can order numbers only. Pass a time as epoch seconds and
declare `integer`.

**Text enums.** A member of one is [its text](abac.md#text-enums), so it
conforms to `string` and to an `enum` with that text. A member of an
[ordinary enum](abac.md#ordinary-enums) conforms to neither: pass its `value`.
A schema that is made in Python can take the names and values from the
application, and `schema.to_dict()` is the document for a file:

```python
schema = RequestSchema(
    {
        "schema_version": "access_gate.request_schema.v1",
        "subject": {"roles": [*Role]},
        "resources": {"document": {"attributes": {"status": {"enum": [*Status]}}}},
    }
)
```

**The time.** For [`time_facts()`](abac.md) in the context:

```json
{
  "time": {
    "type": "object",
    "attributes": {
      "epoch": "integer",
      "date": "integer",
      "weekday": {"enum": [1, 2, 3, 4, 5, 6, 7]},
      "hour": "integer",
      "minute_of_day": "integer",
      "timezone": "string"
    }
  }
}
```

**An MCP server.** The kinds that the
[FastMCP middleware](fastmcp.md) passes, beside those of your `objects`
mapping:

```json
{
  "tool": {
    "attributes": {
      "name": "string",
      "tags": {"type": "array", "items": "string"},
      "version": {"type": "string", "optional": true},
      "annotations": {"type": "object", "open": true, "optional": true}
    }
  },
  "resource": {
    "attributes": {
      "name": "string",
      "tags": {"type": "array", "items": "string"},
      "version": {"type": "string", "optional": true},
      "uri_template": {"type": "string", "optional": true},
      "parameters": {"type": "object", "open": true, "optional": true}
    }
  },
  "prompt": {
    "attributes": {
      "name": "string",
      "tags": {"type": "array", "items": "string"},
      "version": {"type": "string", "optional": true}
    }
  },
  "mcp_server": {"attributes": {}}
}
```

**An AuthZEN decision point.** A caller chooses the names it sends, so an
undeclared one can be a caller's mistake rather than yours. Declare the
context `"open": true` if callers may add to it.

## What it does not do

- It does not make an attribute true. A request with another tenant's
  `tenant_id` conforms. Where the values come from is up to your resolvers.
- It is not input validation for your application's data. It checks what a
  policy could read, in the request the engine is given.
- It does not look at the identifiers of the subject and the resource, except
  that they are text.
- What a custom policy, condition or operator reads is not known, so nothing
  is reported of it. The request it reads is still checked.
- The log stops after 1,000 different violations, because a caller can make up
  names. Denying does not stop.
- With another decision strategy than deny-overrides, a denial does not have to
  win. Decide what a violation means there before you rely on it.

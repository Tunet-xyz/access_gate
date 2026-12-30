# MCP servers (FastMCP)

New after 1.2. `access_gate.adapters.fastmcp` is a
[FastMCP](https://gofastmcp.com) middleware. Every tool call, resource read,
prompt and list an MCP client asks for is a decision of your policies before
the server acts, and each decision is audited like any other. A tool can be
mapped to the object a call touches, so the question is "may this user read
customer 42", not only "may this user call `get_customer`".

```bash
pip install "AccessGate[fastmcp]"   # Python 3.11 or later, as FastMCP requires
```

```python
from fastmcp import FastMCP

from access_gate import AuthorizationEngine, Decision, FunctionPolicy, Resource
from access_gate.adapters.fastmcp import AccessGateMiddleware, subject_from_token

LISTS = {"tools/list", "resources/list", "resources/templates/list", "prompts/list"}


def support_desk(request):
    resource = request.resource
    if request.action in LISTS:
        return Decision.allow("anyone signed in may list")
    if resource.kind == "tool" and "admin" in resource.attributes["tags"]:
        if "admin" not in request.subject.roles:
            return Decision.deny("admin tools need the admin role")
        return Decision.allow("admin")
    if resource.kind == "tool":
        return Decision.allow("support tools")
    if resource.kind == "customer" and resource.identifier in request.context["assigned"]:
        return Decision.allow("assigned customer")
    return Decision.deny("not listed")


engine = AuthorizationEngine([FunctionPolicy("support-desk", support_desk)])

mcp = FastMCP(
    "support",
    auth=...,  # your FastMCP token verifier
    middleware=[
        AccessGateMiddleware(
            engine,
            subject_resolver=subject_from_token(roles=lambda claims: claims["roles"]),
            objects={
                "get_customer": lambda arguments: (
                    "customer:read",
                    Resource("customer", arguments["id"]),
                ),
            },
            context_resolver=lambda context, token: {
                **context,
                "assigned": tuple(token.claims.get("customers", ())),
            },
        )
    ],
)
```

**List it first, on the outermost server.** FastMCP runs middleware in the
order given, and one listed before this sees every request before any
decision is made. A middleware that answers by itself, such as a response
cache, would then serve a stored result with no decision and no audit record.
The middleware refuses every request (`-32603`, with an error in the log) when
FastMCP's `ResponseCachingMiddleware` is listed before it; it cannot recognise
a caching middleware of your own. The one reason to list something earlier is
a middleware that rewrites a request's arguments, so that the decision is made
on what the tool will get.

On a server that is mounted into another, put the middleware on the outer
server. On the inner one it still refuses what it should, but the outer
server reports a denied tool and a missing tool differently, and its own
middleware runs first.

## What is decided

| MCP request | Action | Resource |
| --- | --- | --- |
| `tools/call` | `tools/call` | `tool`, the tool's name |
| `resources/read` | `resources/read` | `resource`, the URI |
| `prompts/get` | `prompts/get` | `prompt`, the prompt's name |
| `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` | the method | `mcp_server`, the server's id |
| `completion/complete` | `completion/complete` | the `prompt` or `resource` it completes |
| Any other request | the method | `mcp_server`, the server's id |

`initialize`, `ping`, `server/discover`, notifications and the server's own
requests to the client are not decided. Everything else is, so a method this
table does not name is denied until a policy allows that action on the server.

The resource a policy sees carries attributes:

- `name` and `tags` (a sorted tuple) of the tool, resource or prompt, and its
  `version` when it has one;
- for a tool, `annotations`: the hints its author declared, such as
  `readOnlyHint` and `destructiveHint`, so a policy can say "this agent may
  only call read-only tools";
- for a resource read from a template, `uri_template` and `parameters`
  (`{"user_id": "alice"}` for `users://alice/profile`).

The decision is made with what the server resolved. FastMCP decodes the path
of a URI first: `users://b%6Fb/profile` reaches the policy as
`users://bob/profile` with `user_id` `bob`. A query string is not normalised
that way, so **write rules for a template on `parameters`, not on the text of
the URI**: `parameters` holds what the handler receives.

When a request pins a version of a tool, resource or prompt, that version is
the one that is decided, with its own tags and annotations. A tool, resource,
prompt or version that the server does not have is denied like one the caller
may not use, with the same answer, so a caller cannot tell which names exist.
That holds however the decision goes. An unknown name is decided as a name
the server has would be: once, by the same policies, with one record in the
same audit sink and the same handling of a failure. So the data of the denial
(a step-up challenge, with `denial_data`) is the same, and so is the error
when a policy raises or the audit sink is down. The unknown name is given the
attributes every component has, its `name` and empty `tags`, so a policy that
reads `attributes["tags"]` decides it as it decides an untagged tool. A
completion for an unknown prompt or resource is decided as a prompt or a
resource, not as the server.

The record of an unknown name says that the server has nothing by that name.
The denial the caller was answered with is in the decision's metadata, under
`answered_with`. A name the policies would allow is refused all the same, as
one that no policy allows, and `denial_data` is asked for its data like any
denial's: nothing is audited as allowed that did not run.

Two limits remain. A policy that decides by something only a real component
has (an annotation, a version, a tag) can deny a hidden tool for one reason
and an unknown name for another, and the data follows the reason. And how
long FastMCP takes to look a name up is not hidden. A decider of your own
without `explain()` and `record_denial()` is asked twice for an unknown name:
an `AuthorizationEngine` and a `ManagedPolicySet` have both.

The server's id is `server_id` if you pass one, else the FastMCP server's
name. It is never taken from the caller's token.

### The context

Every decision's context holds `method` and, when the request has a token,
`agent` (the token's `client_id`: the application acting for the user) and
`scopes`. The user is the subject and
the agent is context, so a policy can allow a user something through one agent
and not another. `context_resolver(context, token)` returns the context to
use: add facts your policies need there. It is asked once the subject is
known, and not for a request without one. `token` is `None` in it only if your
`subject_resolver` accepts a request without a token.

## The object a call touches

`objects` maps a tool's name to a function of the call's arguments. It returns
the action and the `Resource` the call touches, or a list of them:

```python
objects = {
    "get_customer": lambda a: ("customer:read", Resource("customer", a["id"])),
    "copy_report": lambda a: [
        ("report:read", Resource("report", a["source"])),
        ("report:write", Resource("report", a["target"])),
    ],
}
```

The call is decided as `tools/call` on the tool first, then once for each
object, and all must be allowed: write a rule for the tool and a rule for the
object. If the function raises (a missing argument, an identifier that is not
a string) or returns anything else, the call is refused with the JSON-RPC
error `-32602`, the refusal is audited, and the tool does not run. At most 16
objects per call.

Three things to know about the arguments:

- **They are as the client sent them.** FastMCP validates and converts
  arguments for the tool after the middleware has run: a tool that takes
  `id: int` receives `7` for `"7"`, `"07"` and `" 7"` alike. Return the
  canonical form, `Resource("customer", str(int(arguments["id"])))`, so that
  a rule that names customer `7` is decided for every spelling of it. A rule
  that only allows listed identifiers is safe either way; a rule that denies
  listed ones is not.
- **They are a frozen copy**, all the way down: lists arrive as tuples and
  objects as read-only mappings. The mapping cannot change what the tool gets.
- **A default the tool fills in is not there.** Decide for the value the tool
  will use when an argument is left out, or refuse.

The key is the tool's name as the server has it, with the namespace for a
tool of a mounted server (`crm_get_customer`). A key that names no tool is
reported once in the log; it cannot be told from a tool this caller may not
see, so nothing is refused for it.

The arguments are in no audit record unless your mapping puts one in a
`Resource`. A failure is logged by its exception type; the exception's text,
which can hold an argument, goes to the `DEBUG` level only.

### A tool that searches

A tool that searches or lists touches no one object, and what it finds is not
decided. Let it look only for what this caller may read, whom it knows from the
same token:

```python
from fastmcp.server.dependencies import get_access_token

caller = subject_from_token(roles=lambda claims: claims["roles"])


@mcp.tool
def search_documents(question: str) -> list[str]:
    """Find passages in the documents that you may read."""

    return search(caller(get_access_token()), question)
```

[Search and retrieval for AI assistants](retrieval.md) has such a `search()`.
Its policies read the tenant, so there `caller` is a function of your own that
returns a `Subject` with it, and the middleware's `subject_resolver` as well.

## Lists

A list is one audited decision (`tools/list` on the server). When it is
allowed, the entries are filtered: a tool stays when `tools/call` on it would
be allowed, a resource or template when `resources/read` would be, a prompt
when `prompts/get` would be. These checks use `permitted_actions()`, so they
are not audited, and they are made without arguments: a tool that is allowed
only for some objects is listed when its `tools/call` rule allows it. Each
entry is checked with the context its call would have (`context["method"]`
is `tools/call`, and `context_resolver` is asked for that method), not the
list's. A
template is listed when a read of the template itself (no identifier, the
`uri_template` attribute) is allowed. An entry that cannot be checked is left
out.

Allow `tools/list` to callers who may call tools. The MCP Python client lists
the tools after a call that succeeded, to check the result against the tool's
output schema. When that list is refused, FastMCP 4.2.11's client reports the
call as failed, although the tool ran, and 4.2.12's returns the result
unchecked.

## Who is asking

`subject_resolver(token)` is required. `token` is the access token FastMCP
verified, or `None` when the request has none.

`subject_from_token()` takes the token's `sub` as the subject and reads **no
role** unless you say where they are: `roles=` receives the claims and returns
the role names, because every identity provider keeps them somewhere else. It
must return a list, tuple or set of names, or one name; a mapping is refused,
because its keys would all become roles. A token without a subject, with a
subject that is not a plain printable name, without that claim, or with
something else in it has no subject, and the request is denied.

Without a token there is no subject. **That includes every request over
stdio**, which has no token: with `subject_from_token()` a stdio server
answers nothing. FastMCP's own `AuthMiddleware` skips its checks on stdio;
this one does not. If a stdio server is the local user's own process, say who
that is:

```python
from access_gate import Subject


def local_or_token(token):
    if token is None:
        return Subject("local-user", roles={"owner"})
    return subject_from_token()(token)
```

Do that only for a server that is never served over HTTP without
authentication: there, a request without a token is anyone.

## What a refusal looks like

| What happened | JSON-RPC error |
| --- | --- |
| A policy denied, the name does not exist, or there is no subject | `-32001` "Access denied." |
| An `objects` mapping could not be evaluated | `-32602`, naming the tool |
| The resolver, the context resolver or the engine failed | `-32603` "Authorization is unavailable." |

In all three the request is refused, the refusal is audited, and the tool
does not run. The denial carries no reason and no policy name. `denial_data=challenge_data` adds, to a
denial by `SessionAssurancePolicy` that the user can clear, the same
[challenge](frameworks.md) the HTTP adapters send (which methods to prove, and
how recently) in the error's `data`; any other denial still carries nothing.
Failures are logged on `access_gate.fastmcp`.

## How it relates to the AuthZEN binding for MCP

The names follow the default mapping of the OpenID AuthZEN working group's
"COAZ Binding for the Model Context Protocol" (published 13 February 2026, as
read on 2026-12-28): the subject is the token's `sub`, the agent is in the
context, actions are the MCP methods, resources are `tool`, `resource`,
`prompt` and `mcp_server`, and the error codes are the binding's. Policies
written for this adapter and for the [AuthZEN decision point](authzen.md) can
therefore use the same names. This is not an implementation of the binding:

- A tool cannot declare its own mapping in `_meta`. The binding's mappings are
  CEL expressions; here a mapping is a Python function in `objects`, and the
  call is decided for the tool as well as for the object.
- Lists are filtered by entry as well as decided once.
- `initialize` and `ping` are passed through, and a method the binding does
  not name is decided as an action on the server and not refused outright.
- The server is named by `server_id` or the FastMCP server's name, not by the
  token's audience. Pass `server_id=` with your audience to use the binding's
  name.
- Decisions are made by the engine in the process, not requested from a
  decision point over HTTP.

## Limits

- Tested with FastMCP 4.2.11 and 4.2.12 and their in-memory client only: not
  with an HTTP transport, a real token verifier, or another FastMCP release.
  The official MCP SDK's own middleware is not covered.
- Anything the server's `get_tool()`, `get_resource()`,
  `get_resource_template()` or `get_prompt()` does not return is denied.
  FastMCP features that address a tool by another name or synthesize a
  resource on demand were not tested and may be refused.
- A completion (`completion/complete`) is decided for the prompt or resource
  it is for, with the same attributes; one for anything the server does not
  have is refused.
- FastMCP's Skills extension asks the middleware whether a file could be read
  when it lists skills. Those questions are decided and not audited, because
  nothing is read; reading a file is a `resources/read` like any other.
- FastMCP's own `auth=` checks on a component still apply, before or after
  this middleware.
- What a tool does once it runs is its own: this decides whether it is
  called, with which object, by whom. A tool that reads a second customer the
  arguments did not name is not seen.
- Server-initiated requests (sampling, elicitation) are not decided. Requests
  about background tasks (`tasks/*`) are decided as actions on the server and
  so denied unless a policy allows them; they were not tested with a task
  backend.
- It was reviewed adversarially once, and the findings were fixed and are
  covered by tests. That is not an audit.
- Policies are evaluated on the event loop. They are pure and fast; a resolver
  that blocks, blocks the server.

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

List it last when you have other middleware: FastMCP runs them in the order
given, and the decision should be made on the request the tool will get.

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

- `name` and `tags` (a sorted tuple) of the tool, resource or prompt;
- for a tool, `annotations`: the hints its author declared, such as
  `readOnlyHint` and `destructiveHint`, so a policy can say "this agent may
  only call read-only tools";
- for a resource read from a template, `uri_template` and `parameters`
  (`{"user_id": "alice"}` for `users://alice/profile`).

The decision is made with what the server resolved, after FastMCP decoded the
URI: `users://b%6Fb/profile` reaches the policy as `users://bob/profile` with
`user_id` `bob`. A tool, resource or prompt that the server does not have is
denied like one the caller may not use, with the same answer, so a caller
cannot tell which names exist.

The server's id is `server_id` if you pass one, else the token's audience
(`aud`) when it is a single value, else the FastMCP server's name.

### The context

Every decision's context holds `method`, `agent` (the token's `client_id`:
the application acting for the user) and `scopes`. The user is the subject and
the agent is context, so a policy can allow a user something through one agent
and not another. `context_resolver(context, token)` returns the context to
use: add facts your policies need there.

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
object. The function gets a read-only copy of the arguments. If it raises (a
missing argument, an identifier that is not a string) or returns anything
else, the call is refused with the JSON-RPC error `-32602` and the tool does
not run. At most 16 objects per call.

The arguments stay in the process. They are in no audit record unless your
mapping puts one in a `Resource`.

## Lists

A list is one audited decision (`tools/list` on the server). When it is
allowed, the entries are filtered: a tool stays when `tools/call` on it would
be allowed, a resource or template when `resources/read` would be, a prompt
when `prompts/get` would be. These checks use `permitted_actions()`, so they
are not audited, and they are made without arguments: a tool that is allowed
only for some objects is listed when its `tools/call` rule allows it. A
template is listed when a read of the template itself (no identifier, the
`uri_template` attribute) is allowed. An entry that cannot be checked is left
out.

Allow `tools/list` to callers who may call tools. The MCP Python client lists
the tools after a call that succeeded, to check the result against the tool's
output schema, and reports a refusal of that list as the call's failure.

## Who is asking

`subject_resolver(token)` is required. `token` is the access token FastMCP
verified, or `None` when the request has none.

`subject_from_token()` takes the token's `sub` as the subject and reads **no
role** unless you say where they are: `roles=` receives the claims and returns
the role names, because every identity provider keeps them somewhere else. A
token without a subject, without that claim, or with something else in it has
no subject, and the request is denied.

Without a token there is no subject. **That includes every request over
stdio**, which has no token: with `subject_from_token()` a stdio server
answers nothing. FastMCP's own `AuthMiddleware` skips its checks on stdio;
this one does not. If a stdio server is the local user's own process, say who
that is:

```python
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

In all three the request is refused and the tool does not run. The denial
carries no reason and no policy name. `denial_data=challenge_data` adds, to a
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
- Decisions are made by the engine in the process, not requested from a
  decision point over HTTP.

## Limits

- Tested with FastMCP 4.2.11 and its in-memory client only: not with an HTTP
  transport, a real token verifier, or another FastMCP release. The official
  MCP SDK's own middleware is not covered.
- Anything the server's `get_tool()`, `get_resource()`,
  `get_resource_template()` or `get_prompt()` does not return is denied.
  FastMCP features that address a tool by another name or synthesize a
  resource on demand were not tested and may be refused.
- A decision is by name: every version of a tool, resource or prompt gets the
  same one.
- FastMCP's own `auth=` checks on a component still apply, before or after
  this middleware.
- What a tool does once it runs is its own: this decides whether it is
  called, with which object, by whom. A tool that reads a second customer the
  arguments did not name is not seen.
- Server-initiated requests (sampling, elicitation) and background tasks'
  later results are not decided.
- Policies are evaluated on the event loop. They are pure and fast; a resolver
  that blocks, blocks the server.

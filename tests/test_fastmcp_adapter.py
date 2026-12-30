"""The FastMCP middleware, driven through a real FastMCP server and client."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from contextlib import suppress
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client, FastMCP  # noqa: E402
from fastmcp.exceptions import AuthorizationError, MCPError  # noqa: E402
from fastmcp.server.middleware import Middleware, MiddlewareContext  # noqa: E402

from access_gate import (  # noqa: E402
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    FunctionPolicy,
    Resource,
    Subject,
)
from access_gate.adapters.fastmcp import (  # noqa: E402
    DENIED,
    MAPPING_FAILED,
    UNAVAILABLE,
    AccessGateMiddleware,
    challenge_data,
    subject_from_token,
)

LISTS = ("tools/list", "resources/list", "resources/templates/list", "prompts/list")
SERVER = "demo"
AUDIENCE = "https://mcp.example.com"


def token(subject: str = "alice", **claims: Any) -> SimpleNamespace:
    return SimpleNamespace(
        subject=subject,
        client_id="agent-1",
        scopes=["mcp"],
        claims={"sub": subject, "iss": "https://idp.example.com", "aud": AUDIENCE, **claims},
    )


def house_rules(request: AuthorizationRequest) -> Decision:
    resource = request.resource
    assert resource is not None
    if request.action in LISTS:
        allowed = True
    elif resource.kind == "tool":
        allowed = "admin" not in resource.attributes["tags"] or "admin" in request.subject.roles
    elif resource.kind == "customer":
        allowed = resource.identifier == "42" or request.action == "customer:read-any"
    elif resource.kind == "resource":
        owner = resource.attributes.get("parameters", {}).get("user_id")
        allowed = owner in (None, request.subject.identifier)
    else:
        allowed = resource.kind == "prompt" and resource.identifier != "internal"
    return Decision.allow("house rules") if allowed else Decision.deny("house rules")


class World:
    """A FastMCP server behind the middleware, with everything a test looks at."""

    def __init__(
        self, policy: Callable[[AuthorizationRequest], Decision] = house_rules, **options: Any
    ):
        self.audit: list[tuple[AuthorizationRequest, Decision]] = []
        self.ran: list[str] = []
        self.token: Any = token(roles=["user"])
        world = self

        class Sink:
            def record(self, request: AuthorizationRequest, decision: Decision) -> None:
                world.audit.append((request, decision))

        self.engine = AuthorizationEngine([FunctionPolicy("house", policy)], audit_sink=Sink())
        options.setdefault("subject_resolver", subject_from_token(roles=lambda c: c["roles"]))
        options.setdefault(
            "objects",
            {"get_customer": lambda a: ("customer:read", Resource("customer", a["id"]))},
        )
        self.middleware = AccessGateMiddleware(
            options.pop("decider", self.engine), get_token=lambda: self.token, **options
        )
        self.mcp = mcp = FastMCP("demo", middleware=[self.middleware])

        @mcp.tool(tags={"admin"})
        def wipe() -> str:
            world.ran.append("wipe")
            return "wiped"

        @mcp.tool(annotations={"readOnlyHint": True})
        def get_customer(id: str) -> str:
            world.ran.append(f"get_customer {id}")
            return f"customer {id}"

        @mcp.tool
        def copy_customer(source: str, target: str) -> str:
            world.ran.append("copy_customer")
            return "copied"

        @mcp.resource("docs://readme")
        def readme() -> str:
            return "hi"

        @mcp.resource("users://{user_id}/profile")
        def profile(user_id: str) -> str:
            world.ran.append(f"profile {user_id}")
            return user_id

        @mcp.prompt
        def greet(name: str) -> str:
            return f"hi {name}"

        @mcp.prompt
        def internal() -> str:
            return "secret"

    def do(self, call: Callable[[Client], Any]) -> Any:
        async def main() -> Any:
            async with Client(self.mcp) as client:
                return await call(client)

        return asyncio.run(main())

    def refused(self, call: Callable[[Client], Any]) -> MCPError:
        with pytest.raises(MCPError) as caught:
            self.do(call)
        return caught.value

    def trail(self, *, lists: bool = True) -> list[tuple[str, str, str, str | None, bool]]:
        # The MCP client lists the tools after a call that succeeded, to check
        # the result against the tool's output schema.
        return [
            (
                request.subject.identifier,
                request.action,
                request.resource.kind,
                request.resource.identifier,
                decision.allowed,
            )
            for request, decision in self.audit
            if request.resource is not None and (lists or request.action not in LISTS)
        ]


# --- tool calls ------------------------------------------------------------------------------


def test_a_call_is_decided_for_the_tool_and_for_the_object_it_touches() -> None:
    world = World()

    result = world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))

    assert result.content[0].text == "customer 42"
    assert world.ran == ["get_customer 42"]
    assert world.trail(lists=False) == [
        ("alice", "tools/call", "tool", "get_customer", True),
        ("alice", "customer:read", "customer", "42", True),
    ]


def test_a_denied_object_refuses_the_call_before_the_tool_runs() -> None:
    world = World()

    error = world.refused(lambda c: c.call_tool_mcp("get_customer", {"id": "7"}))

    assert (error.error.code, error.error.message, error.error.data) == (
        DENIED,
        "Access denied.",
        None,
    )
    assert world.ran == []
    assert world.trail()[-1] == ("alice", "customer:read", "customer", "7", False)


def test_a_denied_tool_and_a_tool_that_does_not_exist_look_the_same() -> None:
    world = World()

    denied = world.refused(lambda c: c.call_tool_mcp("wipe", {}))
    missing = world.refused(lambda c: c.call_tool_mcp("no_such_tool", {}))

    assert (denied.error.code, denied.error.message) == (missing.error.code, missing.error.message)
    assert denied.error.code == DENIED
    assert world.ran == []
    assert world.trail() == [
        ("alice", "tools/call", "tool", "wipe", False),
        ("alice", "tools/call", "tool", "no_such_tool", False),
    ]
    assert world.audit[-1][1].policy == "access_gate.fastmcp"


def test_roles_from_the_token_and_the_tools_tags_reach_the_policy() -> None:
    world = World()
    world.token = token(roles=["admin"])

    assert world.do(lambda c: c.call_tool_mcp("wipe", {})).content[0].text == "wiped"
    request = world.audit[0][0]
    assert request.subject.roles == frozenset({"admin"})
    assert dict(request.subject.attributes) == {
        "type": "identity",
        "issuer": "https://idp.example.com",
    }
    assert request.resource.attributes["tags"] == ("admin",)
    assert dict(request.context) == {
        "method": "tools/call",
        "agent": "agent-1",
        "scopes": ("mcp",),
    }


def test_a_tools_annotations_reach_the_policy() -> None:
    world = World()

    world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))

    tool = world.audit[0][0].resource
    assert tool.attributes["annotations"]["readOnlyHint"] is True
    assert tool.attributes["name"] == "get_customer"


@pytest.mark.parametrize(
    "arguments",
    [{}, {"id": {"nested": 1}}, {"id": 42}],
)
def test_a_mapping_that_cannot_be_evaluated_refuses_the_call(
    arguments: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    world = World()

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        error = world.refused(lambda c: c.call_tool_mcp("get_customer", arguments))

    assert error.error.code == MAPPING_FAILED
    assert "get_customer" in error.error.message
    assert world.ran == []


@pytest.mark.parametrize(
    "mapping",
    [
        lambda a: None,
        lambda a: [],
        lambda a: "customer",
        lambda a: ("customer:read", "42"),
        lambda a: ("", Resource("customer", "42")),
        lambda a: [("customer:read", Resource("customer", "42"))] * 17,
        lambda a: a.update(id="42"),  # the arguments are read-only
    ],
)
def test_a_mapping_must_return_actions_and_resources(mapping: Any) -> None:
    world = World(objects={"get_customer": mapping})

    with pytest.raises(MCPError) as caught, _quiet():
        world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))

    assert caught.value.error.code == MAPPING_FAILED
    assert world.ran == []


def test_every_object_a_call_touches_must_be_allowed() -> None:
    world = World(
        objects={
            "copy_customer": lambda a: [
                ("customer:read", Resource("customer", a["source"])),
                ("customer:write", Resource("customer", a["target"])),
            ]
        }
    )

    world.refused(lambda c: c.call_tool_mcp("copy_customer", {"source": "42", "target": "7"}))
    assert world.ran == []
    assert world.trail()[-2:] == [
        ("alice", "customer:read", "customer", "42", True),
        ("alice", "customer:write", "customer", "7", False),
    ]
    world.do(lambda c: c.call_tool_mcp("copy_customer", {"source": "42", "target": "42"}))
    assert world.ran == ["copy_customer"]


def test_a_tool_without_a_mapping_is_decided_as_the_tool_alone() -> None:
    world = World(objects=None)

    world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "7"}))

    assert world.trail(lists=False) == [("alice", "tools/call", "tool", "get_customer", True)]


# --- lists -----------------------------------------------------------------------------------


def test_lists_are_decided_and_then_show_only_what_the_caller_may_use() -> None:
    world = World()

    tools = world.do(lambda c: c.list_tools())
    resources = world.do(lambda c: c.list_resources())
    templates = world.do(lambda c: c.list_resource_templates())
    prompts = world.do(lambda c: c.list_prompts())

    assert sorted(tool.name for tool in tools) == ["copy_customer", "get_customer"]
    assert [str(resource.uri) for resource in resources] == ["docs://readme"]
    assert [template.uri_template for template in templates] == ["users://{user_id}/profile"]
    assert [prompt.name for prompt in prompts] == ["greet"]
    # One audited decision for each list; the entries are checked without an audit record.
    assert world.trail() == [("alice", method, "mcp_server", SERVER, True) for method in LISTS]

    world.token = token(roles=["admin"])
    assert "wipe" in [tool.name for tool in world.do(lambda c: c.list_tools())]


def test_a_denied_list_is_refused_whole() -> None:
    def no_lists(request: AuthorizationRequest) -> Decision:
        if request.action in LISTS:
            return Decision.deny("no lists")
        return house_rules(request)

    world = World(no_lists)

    for call in (
        lambda c: c.list_tools(),
        lambda c: c.list_resources(),
        lambda c: c.list_resource_templates(),
        lambda c: c.list_prompts(),
    ):
        assert world.refused(call).error.code == DENIED
    # A call is still decided on its own, and the tool runs. FastMCP's client
    # then lists the tools to check the result, and is refused: 4.2.11 reports
    # that as the call's failure, 4.2.12 returns the result unchecked.
    with suppress(MCPError):
        world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))
    assert world.ran == ["get_customer 42"]
    assert ("alice", "tools/call", "tool", "get_customer", True) in world.trail()


def test_an_entry_that_cannot_be_checked_is_left_out(caplog: pytest.LogCaptureFixture) -> None:
    world = World()
    real = world.engine.permitted_actions

    def flaky(subject: Subject, actions: Any, resource: Any = None, **options: Any) -> Any:
        if resource.identifier == "get_customer":
            raise RuntimeError("down")
        return real(subject, actions, resource, **options)

    world.middleware._decider = SimpleNamespace(  # type: ignore[assignment]
        decide=world.engine.decide, permitted_actions=flaky
    )

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        tools = world.do(lambda c: c.list_tools())

    assert [tool.name for tool in tools] == ["copy_customer"]


# --- resources and prompts -------------------------------------------------------------------


def test_a_resource_read_is_decided_with_what_the_uri_resolves_to() -> None:
    world = World()

    world.do(lambda c: c.read_resource("docs://readme"))
    world.do(lambda c: c.read_resource("users://alice/profile"))

    readme, profile = (request.resource for request, _ in world.audit)
    assert (readme.kind, readme.identifier, readme.attributes["name"]) == (
        "resource",
        "docs://readme",
        "readme",
    )
    assert "uri_template" not in readme.attributes
    assert profile.identifier == "users://alice/profile"
    assert profile.attributes["uri_template"] == "users://{user_id}/profile"
    assert dict(profile.attributes["parameters"]) == {"user_id": "alice"}


def test_another_users_resource_is_refused_however_the_uri_is_written() -> None:
    world = World()

    for uri in ("users://bob/profile", "users://b%6Fb/profile"):
        assert world.refused(lambda c, uri=uri: c.read_resource(uri)).error.code == DENIED
    assert world.ran == []
    # The policy saw the decoded parameter both times.
    assert [dict(r.resource.attributes["parameters"]) for r, _ in world.audit] == [
        {"user_id": "bob"},
        {"user_id": "bob"},
    ]
    # And an encoded spelling of the caller's own is the caller's own.
    world.do(lambda c: c.read_resource("users://al%69ce/profile"))
    assert world.ran == ["profile alice"]


def test_a_resource_that_does_not_exist_is_denied_like_one_that_is_not_allowed() -> None:
    world = World()

    missing = world.refused(lambda c: c.read_resource("docs://no-such"))

    assert missing.error.code == DENIED
    assert world.trail() == [("alice", "resources/read", "resource", "docs://no-such", False)]


def test_prompts_are_decided_by_name() -> None:
    world = World()

    assert world.do(lambda c: c.get_prompt("greet", {"name": "a"})).messages
    assert world.refused(lambda c: c.get_prompt("internal")).error.code == DENIED
    assert world.refused(lambda c: c.get_prompt("no_such_prompt")).error.code == DENIED
    assert world.trail() == [
        ("alice", "prompts/get", "prompt", "greet", True),
        ("alice", "prompts/get", "prompt", "internal", False),
        ("alice", "prompts/get", "prompt", "no_such_prompt", False),
    ]


# --- who is asking ---------------------------------------------------------------------------


def test_without_a_token_nothing_is_allowed_and_the_refusal_is_audited() -> None:
    world = World()
    world.token = None

    for call in (
        lambda c: c.list_tools(),
        lambda c: c.call_tool_mcp("get_customer", {"id": "42"}),
        lambda c: c.read_resource("docs://readme"),
        lambda c: c.get_prompt("greet", {"name": "a"}),
    ):
        assert world.refused(call).error.code == DENIED
    assert world.ran == []
    assert len(world.audit) == 4
    request, decision = world.audit[1]
    assert (request.subject.identifier, request.subject.authenticated) == ("", False)
    assert (request.action, request.resource.kind, request.resource.identifier) == (
        "tools/call",
        "mcp_server",
        "demo",
    )
    assert not decision.allowed and decision.policy == "access_gate.fastmcp"


def test_a_resolver_can_name_the_local_user_of_a_server_without_tokens() -> None:
    async def local(access_token: Any) -> Subject | None:
        return Subject("local-user") if access_token is None else None

    world = World(subject_resolver=local)
    world.token = None

    assert (
        world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"})).content[0].text
        == "customer 42"
    )
    assert dict(world.audit[0][0].context) == {"method": "tools/call"}
    world.token = token()
    assert (
        world.refused(lambda c: c.call_tool_mcp("get_customer", {"id": "42"})).error.code == DENIED
    )


@pytest.mark.parametrize(
    "resolver",
    [
        lambda access_token: 1 / 0,
        lambda access_token: "alice",
        lambda access_token: {"sub": "alice"},
    ],
)
def test_a_resolver_that_fails_refuses_as_unavailable(
    resolver: Any, caplog: pytest.LogCaptureFixture
) -> None:
    world = World(subject_resolver=resolver)

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        error = world.refused(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))

    assert (error.error.code, error.error.message) == (UNAVAILABLE, "Authorization is unavailable.")
    assert world.ran == []


@pytest.mark.parametrize("answer", [RuntimeError("policy store is down"), True, None])
def test_an_engine_that_fails_refuses_as_unavailable(
    answer: Any, caplog: pytest.LogCaptureFixture
) -> None:
    def decide(request: AuthorizationRequest) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    world = World(
        decider=SimpleNamespace(decide=decide, permitted_actions=lambda *a, **k: frozenset())
    )

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        for call in (
            lambda c: c.call_tool_mcp("get_customer", {"id": "42"}),
            lambda c: c.list_tools(),
            lambda c: c.read_resource("docs://readme"),
        ):
            assert world.refused(call).error.code == UNAVAILABLE
    assert world.ran == []


def test_the_context_resolver_adds_facts_and_a_broken_one_refuses(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def tenant(context: Mapping[str, object], access_token: Any) -> Mapping[str, object]:
        return {**context, "tenant": access_token.claims["tenant"]}

    world = World(context_resolver=tenant)
    world.token = token(roles=["user"], tenant="t1")
    world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))
    assert world.audit[0][0].context["tenant"] == "t1"
    assert world.audit[1][0].context["tenant"] == "t1"

    broken = World(context_resolver=lambda context, access_token: "nope")
    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        assert broken.refused(lambda c: c.list_tools()).error.code == UNAVAILABLE


def test_the_context_is_asked_for_only_when_somebody_asks(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def assigned(context: Mapping[str, object], access_token: Any) -> Mapping[str, object]:
        return {**context, "assigned": access_token.claims.get("customers", ())}

    world = World(context_resolver=assigned)
    world.token = None

    error = world.refused(lambda client: client.call_tool("get_customer", {"id": "42"}))

    assert (error.error.code, error.error.message) == (DENIED, "Access denied.")
    assert [decision.reason for _, decision in world.audit] == ["The caller was not accepted."]
    assert not caplog.records

    # A resolver that takes such a request answers for it, and so does the context.
    world = World(context_resolver=assigned, subject_resolver=lambda _: Subject("local-user"))
    world.token = None
    error = world.refused(lambda client: client.call_tool("get_customer", {"id": "42"}))
    assert error.error.code == UNAVAILABLE


@pytest.mark.parametrize(
    ("options", "claims", "expected"),
    [
        ({"server_id": "urn:configured"}, {"aud": AUDIENCE}, "urn:configured"),
        # Never by the caller's token: a rule about the server must not match
        # on a name the caller chose.
        ({}, {"aud": AUDIENCE}, "demo"),
        ({}, {"aud": ["anything"]}, "demo"),
        ({}, {}, "demo"),
    ],
)
def test_the_server_is_named_by_configuration_or_by_its_own_name(
    options: dict[str, Any], claims: dict[str, Any], expected: str
) -> None:
    world = World(**options)
    world.token = token(roles=["user"], **claims)

    world.do(lambda c: c.list_tools())

    assert world.audit[0][0].resource.identifier == expected


# --- what a denial says ----------------------------------------------------------------------


def step_up(request: AuthorizationRequest) -> Decision:
    return Decision.deny(
        "Sign in again.",
        metadata={
            "assurance_failure": "authentication_too_old",
            "challenge": {"action": "step_up", "max_age": 300, "methods": ["otp"]},
        },
    )


def test_a_denial_says_nothing_unless_denial_data_is_set() -> None:
    silent = World(step_up)
    assert silent.refused(lambda c: c.list_tools()).error.data is None

    world = World(step_up, denial_data=challenge_data)
    data = world.refused(lambda c: c.list_tools()).error.data
    assert data is not None and "challenge" in data
    assert "house" not in str(data)

    assert data == {
        "error": "step_up_required",
        "challenge": {
            "action": "step_up",
            "reason": "authentication_too_old",
            "methods": ["otp"],
            "max_age": 300,
        },
    }

    plain = World(denial_data=challenge_data)
    assert plain.refused(lambda c: c.call_tool_mcp("wipe", {})).error.data is None


@pytest.mark.parametrize("denial_data", [lambda decision: 1 / 0, lambda decision: "text"])
def test_a_failing_denial_data_still_denies(
    denial_data: Any, caplog: pytest.LogCaptureFixture
) -> None:
    world = World(denial_data=denial_data)

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        error = world.refused(lambda c: c.call_tool_mcp("wipe", {}))

    assert (error.error.code, error.error.data) == (DENIED, None)


# --- every other request ---------------------------------------------------------------------


def passed(world: World, **context: Any) -> bool:
    reached: list[bool] = []

    async def call_next(request: Any) -> str:
        reached.append(True)
        return "ok"

    context.setdefault("message", {})
    context.setdefault("fastmcp_context", SimpleNamespace(fastmcp=world.mcp))
    asyncio.run(world.middleware.on_request(MiddlewareContext(**context), call_next))
    return bool(reached)


def test_the_handshake_and_the_servers_own_requests_are_not_decided() -> None:
    world = World()
    world.token = None

    for method in ("initialize", "ping", "server/discover"):
        assert passed(world, method=method)
    assert passed(world, method="sampling/createMessage", source="server")
    # The methods with a hook of their own are decided there, not twice.
    assert passed(world, method="tools/call")
    assert world.audit == []


def test_any_other_request_is_an_action_on_the_server_and_denied_by_default() -> None:
    def may_set_log_level(request: AuthorizationRequest) -> Decision:
        if request.action == "logging/setLevel":
            return Decision.allow("ok")
        return Decision.deny("not listed")

    world = World(may_set_log_level)

    assert passed(world, method="logging/setLevel")
    for method in ("tasks/cancel", "resources/subscribe", "something/new"):
        with pytest.raises(MCPError) as caught:
            passed(world, method=method)
        assert caught.value.error.code == DENIED
    with pytest.raises(MCPError):
        passed(world, method=None)
    assert world.trail() == [
        ("alice", "logging/setLevel", "mcp_server", SERVER, True),
        ("alice", "tasks/cancel", "mcp_server", SERVER, False),
        ("alice", "resources/subscribe", "mcp_server", SERVER, False),
        ("alice", "something/new", "mcp_server", SERVER, False),
        # A request that names no method is refused, and that is on record too.
        ("", "mcp/unknown", "mcp_server", SERVER, False),
    ]


def test_a_completion_is_decided_for_the_prompt_or_resource_it_completes() -> None:
    seen: list[Resource] = []

    def rules(request: AuthorizationRequest) -> Decision:
        assert request.resource is not None
        seen.append(request.resource)
        return house_rules(request)

    world = World(rules)

    assert passed(
        world,
        method="completion/complete",
        message={"ref": {"type": "ref/prompt", "name": "greet"}},
    )
    reference = SimpleNamespace(ref=SimpleNamespace(type="ref/resource", uri="docs://readme"))
    assert passed(world, method="completion/complete", message=reference)
    template = {"ref": {"type": "ref/resource", "uri": "users://alice/profile"}}
    assert passed(world, method="completion/complete", message=template)
    with pytest.raises(MCPError):
        passed(
            world,
            method="completion/complete",
            message={"ref": {"type": "ref/prompt", "name": "internal"}},
        )
    assert world.trail() == [
        ("alice", "completion/complete", "prompt", "greet", True),
        ("alice", "completion/complete", "resource", "docs://readme", True),
        ("alice", "completion/complete", "resource", "users://alice/profile", True),
        ("alice", "completion/complete", "prompt", "internal", False),
    ]
    # The same attributes a get or a read is decided with, so a rule on tags
    # or on a template's parameters covers completion too.
    assert seen[0].attributes["name"] == "greet" and "tags" in seen[0].attributes
    assert seen[2].attributes["uri_template"] == "users://{user_id}/profile"
    assert seen[2].attributes["parameters"] == {"user_id": "alice"}


@pytest.mark.parametrize(
    "reference",
    [
        {"type": "ref/prompt", "name": "no_such_prompt"},
        {"type": "ref/resource", "uri": "nothing://here"},
        {"type": "REF/PROMPT", "name": "greet"},
        {"type": "ref/other", "name": "greet"},
        {"name": "greet"},
        None,
        "greet",
    ],
)
def test_a_completion_for_nothing_the_server_has_is_refused_without_asking_the_policy(
    reference: object,
) -> None:
    world = World(lambda request: Decision.allow("everything"))

    with pytest.raises(MCPError) as caught:
        passed(world, method="completion/complete", message={"ref": reference})

    assert caught.value.error.code == DENIED
    # Refused as the kind of thing the reference names, where it names one.
    kind, name = {
        "ref/prompt": ("prompt", "no_such_prompt"),
        "ref/resource": ("resource", "nothing://here"),
    }.get(reference.get("type") if isinstance(reference, dict) else "", ("mcp_server", SERVER))
    assert world.trail() == [("alice", "completion/complete", kind, name, False)]


# --- when something underneath fails ---------------------------------------------------------


def test_a_refusal_is_answered_even_where_it_cannot_be_audited(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def failing(request: AuthorizationRequest, decision: Decision) -> Decision:
        raise RuntimeError("audit store is down")

    for extra in ({}, {"record_denial": failing}):
        world = World()
        world.middleware._decider = SimpleNamespace(  # type: ignore[assignment]
            decide=world.engine.decide,
            permitted_actions=world.engine.permitted_actions,
            **extra,
        )
        with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
            assert world.refused(lambda c: c.call_tool_mcp("no_such_tool", {})).error.code == DENIED
            world.token = None
            assert world.refused(lambda c: c.list_tools()).error.code == DENIED


def test_a_request_the_server_cannot_resolve_is_denied(caplog: pytest.LogCaptureFixture) -> None:
    world = World()

    async def call_next(context: Any) -> str:
        raise AssertionError("the tool must not run")

    # No server behind the request: nothing can be looked up, so nothing is allowed.
    orphan = MiddlewareContext(
        message=SimpleNamespace(name="get_customer", arguments={"id": "42"}), method="tools/call"
    )
    with pytest.raises(MCPError) as caught:
        asyncio.run(world.middleware.on_call_tool(orphan, call_next))
    assert caught.value.error.code == DENIED

    class Broken:
        name = "broken"

        async def get_tool(self, name: str) -> Any:
            raise RuntimeError("provider is down")

    failing = MiddlewareContext(
        message=SimpleNamespace(name="get_customer", arguments={}),
        method="tools/call",
        fastmcp_context=SimpleNamespace(fastmcp=Broken()),  # type: ignore[arg-type]
    )
    with pytest.raises(MCPError) as caught:
        asyncio.run(world.middleware.on_call_tool(failing, call_next))
    assert caught.value.error.code == DENIED
    assert [row[1:] for row in world.trail()] == [("tools/call", "tool", "get_customer", False)] * 2


# --- the token reader and the constructor ----------------------------------------------------


def test_subject_from_token_reads_the_subject_and_no_role_by_default() -> None:
    resolve = subject_from_token()

    subject = resolve(token(roles=["admin"]))
    assert isinstance(subject, Subject)
    assert (subject.identifier, subject.roles, subject.authenticated) == (
        "alice",
        frozenset(),
        True,
    )
    assert resolve(None) is None
    assert resolve(SimpleNamespace(subject=None, claims={})) is None
    assert resolve(SimpleNamespace(subject=None, claims={"sub": 7})) is None
    assert resolve(SimpleNamespace(subject=None, claims=None)) is None
    by_claim = resolve(SimpleNamespace(subject=None, claims={"sub": "carol"}))
    assert isinstance(by_claim, Subject) and by_claim.identifier == "carol"
    assert dict(by_claim.attributes) == {"type": "identity"}


def test_subject_from_token_takes_roles_only_from_where_you_say() -> None:
    resolve = subject_from_token(roles=lambda claims: claims["realm_access"]["roles"])

    nested = resolve(token(realm_access={"roles": ["admin", "user"]}))
    assert isinstance(nested, Subject) and nested.roles == frozenset({"admin", "user"})
    single = subject_from_token(roles=lambda claims: claims["role"])(token(role="admin"))
    assert isinstance(single, Subject) and single.roles == frozenset({"admin"})
    # No claim, or something that is not a list of names: no subject, so no access.
    assert resolve(token()) is None
    assert resolve(token(realm_access={"roles": [1]})) is None
    assert resolve(token(realm_access={"roles": [""]})) is None
    assert resolve(token(realm_access={"roles": 5})) is None
    with pytest.raises(TypeError):
        subject_from_token(roles="roles")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "options",
    [
        {"decider": object()},
        {"decider": SimpleNamespace(decide=lambda request: None)},
        {"subject_resolver": "alice"},
        {"objects": {"get_customer": "customer"}},
        {"objects": [("get_customer", len)]},
        {"server_id": ""},
        {"server_id": 5},
        {"context_resolver": {}},
        {"denial_data": "challenge"},
        {"get_token": None},
    ],
)
def test_the_middleware_refuses_an_unusable_configuration(options: dict[str, Any]) -> None:
    engine = AuthorizationEngine([FunctionPolicy("house", house_rules)])
    settings: dict[str, Any] = {"decider": engine, "subject_resolver": subject_from_token()}
    settings.update(options)

    with pytest.raises(TypeError):
        AccessGateMiddleware(settings.pop("decider"), **settings)


def test_a_subject_resolver_is_required() -> None:
    engine = AuthorizationEngine([FunctionPolicy("house", house_rules)])

    with pytest.raises(TypeError):
        AccessGateMiddleware(engine)  # type: ignore[call-arg]


class _quiet:
    """Keep an expected error out of the test log."""

    def __enter__(self) -> None:
        logging.getLogger("access_gate.fastmcp").disabled = True

    def __exit__(self, *exc: object) -> None:
        logging.getLogger("access_gate.fastmcp").disabled = False


# --- found by review: each of these was a way past the decision, or past the record of it ----

PIN = {"fastmcp": {"version": "1.0"}}


def by_tags(request: AuthorizationRequest) -> Decision:
    assert request.resource is not None
    tags = request.resource.attributes.get("tags", ())
    if "admin" in tags and "admin" not in request.subject.roles:
        return Decision.deny("administrators only")
    return Decision.allow("not restricted")


def versioned() -> World:
    """A server whose first versions are for administrators and whose second are not."""

    world = World(by_tags, objects={})
    mcp = world.mcp

    @mcp.tool(name="export", version="1.0", tags={"admin"})
    def export_all() -> str:
        world.ran.append("export 1.0")
        return "everything"

    @mcp.tool(name="export", version="2.0")
    def export_redacted() -> str:
        world.ran.append("export 2.0")
        return "redacted"

    @mcp.prompt(name="brief", version="1.0", tags={"admin"})
    def full_brief() -> str:
        return "full"

    @mcp.prompt(name="brief", version="2.0")
    def short_brief() -> str:
        return "short"

    @mcp.resource("docs://report", version="1.0", tags={"admin"})
    def full_report() -> str:
        world.ran.append("report 1.0")
        return "full report"

    @mcp.resource("docs://report", version="2.0")
    def short_report() -> str:
        world.ran.append("report 2.0")
        return "short report"

    return world


def test_a_pinned_version_is_the_version_that_is_decided() -> None:
    world = versioned()

    # The newest version is not tagged, so an unpinned call is allowed and runs it.
    assert world.do(lambda c: c.call_tool_mcp("export", {})).content[0].text == "redacted"
    # Pinning the administrators' version is decided with that version's tags.
    error = world.refused(lambda c: c.call_tool_mcp("export", {}, meta=PIN))
    assert error.error.code == DENIED
    assert world.ran == ["export 2.0"]
    decided = [
        request.resource.attributes
        for request, _ in world.audit
        if request.resource is not None and request.resource.kind == "tool"
    ]
    assert [(a["version"], a["tags"]) for a in decided] == [("2.0", ()), ("1.0", ("admin",))]

    # A resource and a prompt are decided the same way.
    assert world.do(lambda c: c.read_resource("docs://report"))[0].text == "short report"
    assert world.refused(lambda c: c.read_resource("docs://report", version="1.0")).error.code == (
        DENIED
    )
    world.do(lambda c: c.get_prompt("brief"))
    assert world.refused(lambda c: c.get_prompt("brief", version="1.0")).error.code == DENIED
    assert world.ran == ["export 2.0", "report 2.0"]

    world.token = token(roles=["admin"])
    assert world.do(lambda c: c.call_tool_mcp("export", {}, meta=PIN)).content[0].text == (
        "everything"
    )
    assert world.do(lambda c: c.read_resource("docs://report", version="1.0"))[0].text == (
        "full report"
    )


def test_a_version_the_server_does_not_have_is_denied_like_any_unknown_name() -> None:
    world = versioned()
    missing = {"fastmcp": {"version": "9.9"}}

    assert world.refused(lambda c: c.call_tool_mcp("export", {}, meta=missing)).error.code == DENIED
    assert world.refused(lambda c: c.get_prompt("brief", version="9.9")).error.code == DENIED
    assert world.refused(lambda c: c.read_resource("docs://report", version="9.9")).error.code == (
        DENIED
    )
    assert world.ran == []


class Cache(Middleware):
    """Stands in for any middleware that answers a repeated request itself."""

    def __init__(self) -> None:
        self.stored: dict[str, Any] = {}

    async def on_call_tool(self, context: Any, call_next: Any) -> Any:
        name = context.message.name
        if name not in self.stored:
            self.stored[name] = await call_next(context)
        return self.stored[name]


class ResponseCachingMiddleware(Cache):
    """Named as FastMCP's own caching middleware is."""


def test_listed_first_every_repeated_request_is_still_decided() -> None:
    world = World()
    world.mcp.add_middleware(Cache())
    call = lambda c: c.call_tool_mcp("wipe", {})  # noqa: E731

    world.token = token(roles=["admin"])
    assert world.do(call).content[0].text == "wiped"
    # The cache now holds the answer; a caller who may not have it is refused.
    world.token = token("bob", roles=["user"])
    assert world.refused(call).error.code == DENIED
    assert world.trail(lists=False) == [
        ("alice", "tools/call", "tool", "wipe", True),
        ("bob", "tools/call", "tool", "wipe", False),
    ]


def test_behind_a_caching_middleware_every_request_is_refused(
    caplog: pytest.LogCaptureFixture,
) -> None:
    world = World()
    world.mcp.middleware.insert(0, ResponseCachingMiddleware())
    world.token = token(roles=["admin"])

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        for call in (
            lambda c: c.call_tool_mcp("wipe", {}),
            lambda c: c.list_tools(),
            lambda c: c.read_resource("docs://readme"),
            lambda c: c.get_prompt("greet", {"name": "x"}),
        ):
            assert world.refused(call).error.code == UNAVAILABLE
    assert world.ran == [] and world.audit == []
    assert "is listed after ResponseCachingMiddleware" in caplog.text
    assert "listed first" in caplog.text


def test_fastmcps_own_caching_middleware_is_recognised() -> None:
    caching = pytest.importorskip("fastmcp.server.middleware.caching")
    world = World()
    world.mcp.middleware.insert(0, caching.ResponseCachingMiddleware())

    assert world.refused(lambda c: c.list_tools()).error.code == UNAVAILABLE
    # After it, nothing is wrong: the cache only ever holds what was allowed,
    # and it is asked after the decision.
    after = World()
    after.mcp.add_middleware(caching.ResponseCachingMiddleware())
    assert after.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"})).content[0].text == (
        "customer 42"
    )


def test_a_mapping_cannot_change_the_arguments_the_tool_gets() -> None:
    def meddle(arguments: Mapping[str, Any]) -> tuple[str, Resource]:
        arguments["ids"].append("7")  # a list would let this through
        return "customer:read-any", Resource("customer", "42")

    world = World(objects={"sum_ids": meddle})

    @world.mcp.tool
    def sum_ids(ids: list[str]) -> str:
        world.ran.append(f"sum_ids {ids}")
        return ",".join(ids)

    error = world.refused(lambda c: c.call_tool_mcp("sum_ids", {"ids": ["1"]}))

    assert error.error.code == MAPPING_FAILED
    assert world.ran == []


def test_a_mapping_reads_nested_arguments_as_frozen_values() -> None:
    seen: list[Any] = []

    def read(arguments: Mapping[str, Any]) -> tuple[str, Resource]:
        seen.append(arguments)
        return "customer:read-any", Resource("customer", arguments["filter"]["ids"][0])

    world = World(objects={"find": read})

    @world.mcp.tool
    def find(filter: dict[str, Any]) -> str:
        return "found"

    result = world.do(lambda c: c.call_tool_mcp("find", {"filter": {"ids": ["42", "43"]}}))

    assert result.content[0].text == "found"
    assert seen[0]["filter"]["ids"] == ("42", "43")
    with pytest.raises(TypeError):
        seen[0]["filter"]["ids"] = ()


def test_a_mapping_that_never_stops_is_cut_off() -> None:
    def endless(arguments: Mapping[str, Any]) -> Any:
        while True:
            yield "customer:read", Resource("customer", "42")

    world = World(objects={"get_customer": endless})

    error = world.refused(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))

    assert error.error.code == MAPPING_FAILED
    assert world.ran == []


def test_a_refusal_for_a_failed_mapping_is_on_record() -> None:
    world = World()

    world.refused(lambda c: c.call_tool_mcp("get_customer", {}))

    request, decision = world.audit[-1]
    assert (request.action, request.resource.identifier, decision.allowed) == (  # type: ignore[union-attr]
        "tools/call",
        "get_customer",
        False,
    )
    assert decision.reason == "The object the call touches could not be worked out."
    assert decision.policy == "access_gate.fastmcp"


def test_a_refusal_for_a_caller_who_could_not_be_identified_is_on_record() -> None:
    def down(token: Any) -> Subject:
        raise RuntimeError("introspection failed for tok-SECRET")

    world = World(subject_resolver=down)

    assert world.refused(lambda c: c.list_tools()).error.code == UNAVAILABLE

    ((request, decision),) = world.audit
    assert (request.subject.authenticated, request.action, decision.allowed) == (
        False,
        "tools/list",
        False,
    )
    assert decision.reason == "The caller could not be identified."


def test_a_refusal_for_a_decision_that_could_not_be_made_is_on_record() -> None:
    world = World()
    recorded: list[Decision] = []

    def broken(request: AuthorizationRequest) -> Decision:
        raise RuntimeError("policy store is down")

    world.middleware._decider = SimpleNamespace(  # type: ignore[assignment]
        decide=broken,
        permitted_actions=world.engine.permitted_actions,
        record_denial=lambda request, decision: recorded.append(decision),
    )

    assert world.refused(lambda c: c.list_tools()).error.code == UNAVAILABLE
    assert [decision.reason for decision in recorded] == ["The decision could not be made."]


def test_the_text_of_an_exception_is_not_logged_as_an_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def down(token: Any) -> Subject:
        raise RuntimeError("introspection failed for tok-SECRET")

    def parse(arguments: Mapping[str, Any]) -> tuple[str, Resource]:
        return "customer:read", Resource("customer", str(int(arguments["id"])))

    with caplog.at_level(logging.INFO, logger="access_gate.fastmcp"):
        World(subject_resolver=down).refused(lambda c: c.list_tools())
        World(objects={"get_customer": parse}).refused(
            lambda c: c.call_tool_mcp("get_customer", {"id": "ARG-SECRET"})
        )

    assert "(RuntimeError)" in caplog.text and "(ValueError)" in caplog.text
    assert "tok-SECRET" not in caplog.text and "ARG-SECRET" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
    # The traceback is there for whoever turns DEBUG on.
    with caplog.at_level(logging.DEBUG, logger="access_gate.fastmcp"):
        World(subject_resolver=down).refused(lambda c: c.list_tools())
    assert "tok-SECRET" in caplog.text


def test_a_mapping_for_a_tool_the_server_does_not_have_is_reported_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    world = World(
        objects={
            "get_customer": lambda a: ("customer:read", Resource("customer", a["id"])),
            "renamed_tool": lambda a: ("customer:read", Resource("customer", a["id"])),
        }
    )

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))
        world.do(lambda c: c.call_tool_mcp("get_customer", {"id": "42"}))

    reports = [record for record in caplog.records if "renamed_tool" in record.getMessage()]
    assert len(reports) == 1
    assert "runs without its object check" in reports[0].getMessage()
    assert "'get_customer'" not in caplog.text


def probe(world: World, uri: str) -> None:
    context = MiddlewareContext(
        message=SimpleNamespace(uri=uri, meta=None),
        method="resources/read",
        fastmcp_context=SimpleNamespace(fastmcp=world.mcp),  # type: ignore[arg-type]
    )
    asyncio.run(world.middleware.check_resource_access(context))


def test_fastmcps_own_question_is_answered_its_way_and_is_not_a_read() -> None:
    world = World()

    probe(world, "docs://readme")
    probe(world, "users://alice/profile")
    for uri in ("users://bob/profile", "nothing://here"):
        with pytest.raises(AuthorizationError):
            probe(world, uri)
    # Nothing was read, so nothing is on record.
    assert world.audit == []

    world.token = None
    with pytest.raises(AuthorizationError):
        probe(world, "docs://readme")
    assert world.audit == []


def test_a_probe_that_cannot_be_answered_is_refused(caplog: pytest.LogCaptureFixture) -> None:
    def broken(*args: Any, **kwargs: Any) -> frozenset[str]:
        raise RuntimeError("policy store is down")

    world = World()
    world.middleware._decider = SimpleNamespace(  # type: ignore[assignment]
        decide=world.engine.decide, permitted_actions=broken
    )

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        with pytest.raises(AuthorizationError):
            probe(world, "docs://readme")
        failing = World(subject_resolver=lambda token: 1 / 0)
        with pytest.raises(AuthorizationError):
            probe(failing, "docs://readme")
    assert failing.audit == []


def test_roles_are_a_list_of_names_and_never_the_keys_of_a_mapping() -> None:
    def resolve(claim: object) -> Subject | None:
        return subject_from_token(roles=lambda claims: claims["roles"])(token(roles=claim))  # type: ignore[return-value]

    assert resolve(["a", "b"]).roles == {"a", "b"}  # type: ignore[union-attr]
    assert resolve(("a",)).roles == {"a"}  # type: ignore[union-attr]
    assert resolve({"a"}).roles == {"a"}  # type: ignore[union-attr]
    # Keycloak's resource_access is a mapping of clients; {"admin": False} names no role.
    assert resolve({"admin": False, "user": True}) is None
    assert resolve({"account": {"roles": ["x"]}}) is None
    assert resolve(iter(["admin"])) is None


@pytest.mark.parametrize("identifier", [" ", " alice", "alice ", "alice\nadmin", "al\x00ice", "\t"])
def test_a_subject_that_is_not_a_plain_name_is_not_accepted(identifier: str) -> None:
    assert subject_from_token()(token(identifier)) is None


def test_scopes_given_as_one_string_are_split_into_scopes() -> None:
    seen: list[Mapping[str, object]] = []

    def rules(request: AuthorizationRequest) -> Decision:
        seen.append(request.context)
        return Decision.allow("ok")

    world = World(rules)
    world.token = token(roles=["user"])
    world.token.scopes = "mcp read"

    world.do(lambda c: c.list_prompts())

    assert seen[0]["scopes"] == ("mcp", "read")


# --- found in review ---------------------------------------------------------------------------


def test_a_denials_data_does_not_tell_a_hidden_tool_from_an_unknown_one() -> None:
    def calls_need_step_up(request: AuthorizationRequest) -> Decision:
        return Decision.allow("lists") if request.action in LISTS else step_up(request)

    world = World(calls_need_step_up, denial_data=challenge_data)

    hidden = world.refused(lambda c: c.call_tool_mcp("wipe", {}))
    unknown = world.refused(lambda c: c.call_tool_mcp("no_such_tool", {}))
    prompt = world.refused(lambda c: c.get_prompt_mcp("internal"))
    no_prompt = world.refused(lambda c: c.get_prompt_mcp("no_such_prompt"))

    assert hidden.error.data is not None
    for one, other in ((hidden, unknown), (prompt, no_prompt)):
        assert (one.error.code, one.error.message, one.error.data) == (
            other.error.code,
            other.error.message,
            other.error.data,
        )
    # Each is audited once: a hidden name with its decision, an unknown one as
    # unknown, with the denial it was answered with beside it.
    assert [(name, allowed) for _who, _action, _kind, name, allowed in world.trail()] == [
        ("wipe", False),
        ("no_such_tool", False),
        ("internal", False),
        ("no_such_prompt", False),
    ]
    decided, unnamed = (decision for _request, decision in world.audit[:2])
    assert unnamed.reason == "The server has nothing by that name."
    assert unnamed.metadata["answered_with"] == {
        "policy": decided.policy,
        "reason": decided.reason,
    }
    assert world.ran == []


def test_an_unknown_name_carries_no_data_where_a_denial_would_carry_none() -> None:
    world = World(denial_data=challenge_data)

    unknown = world.refused(lambda c: c.call_tool_mcp("no_such_tool", {}))

    assert (unknown.error.code, unknown.error.data) == (DENIED, None)


def test_a_listed_entry_is_checked_with_the_context_its_call_would_have() -> None:
    seen: list[tuple[str, object]] = []

    def by_method(request: AuthorizationRequest) -> Decision:
        seen.append((request.action, request.context.get("method")))
        # A policy that reads the method: calls are for agents with the scope.
        if request.context.get("method") == "tools/call":
            allowed = "call" in request.context.get("scopes", ())
        else:
            allowed = True
        return Decision.allow("by method") if allowed else Decision.deny("by method")

    world = World(by_method, objects={})

    # Without the scope no tool can be called, so none is listed.
    assert world.do(lambda c: c.list_tools()) == []
    assert world.refused(lambda c: c.call_tool_mcp("copy_customer", {})).error.code == DENIED
    world.token = SimpleNamespace(**{**vars(token(roles=["user"])), "scopes": ["mcp", "call"]})
    assert len(world.do(lambda c: c.list_tools())) == 3
    assert ("tools/call", "tools/list") not in seen
    assert ("tools/list", "tools/list") in seen and ("tools/call", "tools/call") in seen


def test_a_context_that_cannot_be_built_for_the_entries_lists_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def resolver(context: Mapping[str, object], token: Any) -> Mapping[str, object]:
        if context["method"] == "tools/call":
            raise RuntimeError("down")
        return context

    world = World(context_resolver=resolver)

    with caplog.at_level(logging.ERROR, logger="access_gate.fastmcp"):
        assert world.do(lambda c: c.list_tools()) == []
    assert "could not build the context" in caplog.text


# --- found in a second review: hidden and unknown names, however the decision goes ---------------


def _challenge(request: AuthorizationRequest) -> Decision:
    return Decision.allow("lists") if request.action in LISTS else step_up(request)


def _same(world: World, hidden: Callable[[Client], Any], unknown: Callable[[Client], Any]) -> Any:
    one, other = world.refused(hidden), world.refused(unknown)
    assert (one.error.code, one.error.message, one.error.data) == (
        other.error.code,
        other.error.message,
        other.error.data,
    )
    return one.error


def test_a_policy_that_reads_tags_answers_an_unknown_name_like_an_untagged_one() -> None:
    def by_tags(request: AuthorizationRequest) -> Decision:
        resource = request.resource
        assert resource is not None
        if request.action not in LISTS and "public" not in resource.attributes["tags"]:
            return step_up(request)
        return Decision.allow("public")

    world = World(by_tags, denial_data=challenge_data)

    error = _same(
        world,
        lambda c: c.call_tool_mcp("copy_customer", {"source": "1", "target": "2"}),
        lambda c: c.call_tool_mcp("no_such_tool", {}),
    )
    assert error.data is not None


def test_a_decider_that_cannot_explain_answers_both_alike() -> None:
    class Plain:
        def __init__(self, engine: AuthorizationEngine) -> None:
            self.decide = engine.decide
            self.permitted_actions = engine.permitted_actions
            self.record_denial = engine.record_denial

    world = World(_challenge, denial_data=challenge_data)
    world.middleware._decider = Plain(world.engine)

    error = _same(
        world, lambda c: c.call_tool_mcp("wipe", {}), lambda c: c.call_tool_mcp("no_such_tool", {})
    )
    assert error.data is not None


def test_a_failing_audit_sink_answers_both_alike() -> None:
    world = World(_challenge, denial_data=challenge_data)

    class Broken:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            raise RuntimeError("the audit store is down")

    world.middleware._decider = AuthorizationEngine(
        [FunctionPolicy("house", _challenge)], audit_sink=Broken()
    )

    _same(
        world, lambda c: c.call_tool_mcp("wipe", {}), lambda c: c.call_tool_mcp("no_such_tool", {})
    )


def test_a_policy_that_raises_answers_both_alike() -> None:
    def raising(request: AuthorizationRequest) -> Decision:
        if request.action in LISTS:
            return Decision.allow("lists")
        raise RuntimeError("the directory is down")

    world = World(raising)
    world.middleware._decider = AuthorizationEngine(
        [FunctionPolicy("house", raising)], policy_error_mode=ErrorMode.RAISE
    )

    error = _same(
        world, lambda c: c.call_tool_mcp("wipe", {}), lambda c: c.call_tool_mcp("no_such_tool", {})
    )
    assert error.code == UNAVAILABLE


def test_a_completion_for_an_unknown_prompt_is_answered_like_one_for_a_hidden_prompt() -> None:
    from mcp.types import PromptReference

    def prompts_need_step_up(request: AuthorizationRequest) -> Decision:
        resource = request.resource
        assert resource is not None
        return step_up(request) if resource.kind == "prompt" else Decision.allow("other")

    world = World(prompts_need_step_up, denial_data=challenge_data)

    def complete(name: str) -> Callable[[Client], Any]:
        return lambda c: c.complete_mcp(
            PromptReference(type="ref/prompt", name=name), {"name": "name", "value": "a"}
        )

    assert _same(world, complete("internal"), complete("no_such_prompt")).data is not None


def test_an_unknown_name_the_policies_would_allow_is_still_refused_and_not_audited_as_allowed() -> (
    None
):
    world = World(lambda request: Decision.allow("anything"))

    error = world.refused(lambda c: c.call_tool_mcp("no_such_tool", {}))

    assert (error.error.code, error.error.data) == (DENIED, None)
    assert world.trail() == [("alice", "tools/call", "tool", "no_such_tool", False)]


# --- found in a third review: how often an unknown name is decided, and what is recorded ---------


@pytest.mark.parametrize("answer", ["deny", "challenge", "raise"])
def test_an_unknown_name_is_decided_and_recorded_as_often_as_a_hidden_one(answer: str) -> None:
    asked: list[str | None] = []

    def counting(request: AuthorizationRequest) -> Decision:
        asked.append(request.resource.identifier if request.resource else None)
        if request.action in LISTS:
            return Decision.allow("lists")
        if answer == "raise":
            raise RuntimeError("the directory is down")
        return step_up(request) if answer == "challenge" else Decision.deny("not for you")

    world = World(counting, denial_data=challenge_data)

    _same(
        world, lambda c: c.call_tool_mcp("wipe", {}), lambda c: c.call_tool_mcp("no_such_tool", {})
    )

    assert asked == ["wipe", "no_such_tool"]
    assert [entry[3] for entry in world.trail()] == ["wipe", "no_such_tool"]


@pytest.mark.parametrize("explains", [True, False])
def test_an_allow_is_never_recorded_for_a_name_the_server_does_not_have(explains: bool) -> None:
    class Plain:
        """A decider of the application's own, with what the middleware requires."""

        def __init__(self, engine: AuthorizationEngine) -> None:
            self.decide = engine.decide
            self.permitted_actions = engine.permitted_actions

    world = World(lambda request: Decision.allow("anything"), denial_data=lambda d: {"help": "ask"})
    if not explains:
        world.middleware._decider = Plain(world.engine)

    error = world.refused(lambda c: c.call_tool_mcp("no_such_tool", {})).error

    # Answered like any denial, with the data any denial has.
    assert (error.code, error.message, error.data) == (DENIED, "Access denied.", {"help": "ask"})
    # A decider that cannot record a denial records nothing, and never an allow.
    assert [entry[4] for entry in world.trail()] == ([False] if explains else [])
    assert world.ran == []


def test_what_denial_data_is_told_does_not_say_that_the_name_is_unknown() -> None:
    told: list[tuple[str | None, str]] = []

    def data(decision: Decision) -> dict[str, str]:
        told.append((decision.policy, decision.reason))
        return {"reason": decision.reason}

    # Only what is tagged for administrators is denied, so the policies would
    # allow a name that has no tag.
    def by_tag(request: AuthorizationRequest) -> Decision | None:
        tags = request.resource.attributes.get("tags", ()) if request.resource else ()
        return None if "admin" in tags else Decision.allow("untagged")

    world = World(by_tag, denial_data=data)  # type: ignore[arg-type]
    _same(
        world, lambda c: c.call_tool_mcp("wipe", {}), lambda c: c.call_tool_mcp("no_such_tool", {})
    )
    assert told == [("access_gate.default_deny", "No policy allowed the request.")] * 2


@pytest.mark.parametrize("mode", list(ErrorMode))
def test_a_failure_to_audit_an_unknown_name_shows_as_it_does_for_a_hidden_one(
    mode: ErrorMode,
) -> None:
    class Broken:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            raise RuntimeError("the audit store is down")

    world = World(_challenge, denial_data=challenge_data)
    world.middleware._decider = AuthorizationEngine(
        [FunctionPolicy("house", _challenge)],
        audit_sink=Broken(),
        audit_error_mode=mode,
        policy_set_id="release-7",
    )

    error = _same(
        world, lambda c: c.call_tool_mcp("wipe", {}), lambda c: c.call_tool_mcp("no_such_tool", {})
    )
    assert error.code == (UNAVAILABLE if mode is ErrorMode.RAISE else DENIED)
    # Only a decision that could be given carries its challenge.
    assert (error.data is not None) == (mode is ErrorMode.IGNORE)


def test_a_decider_that_explains_with_something_else_refuses() -> None:
    world = World(_challenge)
    world.middleware._decider = SimpleNamespace(
        decide=world.engine.decide,
        permitted_actions=world.engine.permitted_actions,
        record_denial=world.engine.record_denial,
        explain=lambda request: SimpleNamespace(decision="allow"),
    )

    error = world.refused(lambda c: c.call_tool_mcp("no_such_tool", {})).error
    assert error.code == UNAVAILABLE

"""FastMCP integration: every MCP request is an AccessGate decision.

:class:`AccessGateMiddleware` is a FastMCP middleware. A tool call, a resource
read, a prompt and each list are decided by your policies before the server
acts, and what a caller may not use is left out of the lists it sees. A tool
can also be mapped to the object a call touches, so the decision is "may this
user read customer 42", not only "may this user call ``get_customer``".

The names follow the OpenID AuthZEN working group's binding for the Model
Context Protocol (COAZ-MCP, published February 2026): the action is the MCP
method, the resource is the ``tool``, ``resource``, ``prompt`` or
``mcp_server``, the user is the subject and the agent is in the context. The
arguments of a call never leave the process.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from inspect import isawaitable
from types import MappingProxyType
from typing import Any, Protocol, TypeVar, cast

# FastMCP re-exports the SDK's error; importing it from the SDK would collide
# with this repository's own mcp/ directory where the SDK is not installed.
from fastmcp.exceptions import MCPError  # type: ignore[attr-defined]
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext

from ..challenge import challenge_response
from ..types import AuthorizationRequest, Decision, Resource, Subject

__all__ = [
    "DENIED",
    "MAPPING_FAILED",
    "UNAVAILABLE",
    "AccessGateMiddleware",
    "challenge_data",
    "subject_from_token",
]

logger = logging.getLogger("access_gate.fastmcp")

#: JSON-RPC error code of a denial, as the COAZ-MCP binding gives it.
DENIED = -32001
#: A tool's mapping to the object it touches could not be evaluated (Invalid params).
MAPPING_FAILED = -32602
#: The decision could not be made (Internal error). The request is refused.
UNAVAILABLE = -32603

_POLICY = "access_gate.fastmcp"
_MAX_OBJECTS = 16
# Decided by a hook of their own, with the tool, resource or prompt they name.
_COMPONENT_METHODS = frozenset(
    {
        "tools/call",
        "tools/list",
        "resources/read",
        "resources/list",
        "resources/templates/list",
        "prompts/get",
        "prompts/list",
    }
)
# Not decided: they carry no request for anything the policies protect.
_PASS_THROUGH = frozenset({"initialize", "ping", "server/discover"})

Item = TypeVar("Item")
ObjectCheck = tuple[str, Resource]
ObjectMapping = Callable[[Mapping[str, Any]], "ObjectCheck | Iterable[ObjectCheck]"]
SubjectResolver = Callable[[Any], "Subject | None | Awaitable[Subject | None]"]
ContextResolver = Callable[[Mapping[str, object], Any], Mapping[str, object]]
DenialData = Callable[[Decision], "Mapping[str, object] | None"]


class _Decider(Protocol):
    def decide(self, request: AuthorizationRequest) -> Decision: ...

    def permitted_actions(
        self,
        subject: Subject,
        actions: Iterable[str],
        resource: Resource | None = None,
        *,
        context: Mapping[str, object] | None = None,
    ) -> frozenset[str]: ...


def subject_from_token(
    *,
    roles: Callable[[Mapping[str, Any]], Iterable[str]] | None = None,
) -> SubjectResolver:
    """Return a subject resolver that reads the verified access token.

    The subject is the token's ``sub``. Without a token, or without a subject
    in it, there is no subject and the request is denied: that includes every
    request over stdio, which has no token.

    No role is read unless you say where they are. ``roles`` receives the
    token's claims and returns the user's roles, because every identity
    provider keeps them somewhere else (``lambda claims:
    claims["realm_access"]["roles"]`` for Keycloak). A token without that
    claim, or with something other than role names in it, has no subject.
    """

    if roles is not None and not callable(roles):
        raise TypeError("roles must be a callable that takes the token's claims.")

    def resolve(token: Any) -> Subject | None:
        if token is None:
            return None
        claims = getattr(token, "claims", None)
        claims = claims if isinstance(claims, Mapping) else {}
        identifier = getattr(token, "subject", None) or claims.get("sub")
        if not isinstance(identifier, str) or not identifier:
            return None
        granted: frozenset[str] = frozenset()
        if roles is not None:
            try:
                extracted = roles(claims)
            except (KeyError, IndexError, TypeError):
                return None
            if isinstance(extracted, str):
                extracted = (extracted,)
            if not isinstance(extracted, Iterable):
                return None
            names = tuple(extracted)
            if not all(isinstance(name, str) and name for name in names):
                return None
            granted = frozenset(names)
        attributes: dict[str, object] = {"type": "identity"}
        issuer = claims.get("iss")
        if isinstance(issuer, str):
            attributes["issuer"] = issuer
        return Subject(identifier, roles=granted, attributes=attributes)

    return resolve


def challenge_data(decision: Decision) -> Mapping[str, object] | None:
    """A ``denial_data`` that tells the client how the user can clear a denial.

    When a session assurance policy denied because the user must sign in or
    sign in again with a stronger method, the error's ``data`` carries the
    same challenge the HTTP adapters send. Any other denial carries nothing.
    """

    challenge = challenge_response(decision)
    return None if challenge is None else challenge[1]


class AccessGateMiddleware(Middleware):
    """Decide every MCP request with AccessGate before FastMCP acts on it.

    ``decider`` is an :class:`~access_gate.AuthorizationEngine` or a
    :class:`~access_gate.ManagedPolicySet`.

    ``subject_resolver(token)`` returns the :class:`~access_gate.Subject` for
    the verified access token, or ``None`` for a caller it does not accept.
    ``token`` is ``None`` when the request has none, as over stdio. It is
    required: see :func:`subject_from_token`.

    What is decided, and audited like any other decision:

    ============================  =====================  ==================================
    MCP request                   Action                 Resource
    ============================  =====================  ==================================
    ``tools/call``                ``tools/call``         ``tool``, the tool's name
    ``resources/read``            ``resources/read``     ``resource``, the URI
    ``prompts/get``               ``prompts/get``        ``prompt``, the prompt's name
    the four lists                the method             ``mcp_server``, ``server_id``
    any other request             the method             ``mcp_server``, ``server_id``
    ============================  =====================  ==================================

    ``initialize``, ``ping``, ``server/discover`` and notifications are not
    decided. A tool, resource or prompt that the server does not have is
    denied like one the caller may not use, so the answer does not say which
    exist. A resource carries the tags of what it names in its attributes, a
    tool its annotations too, and a resource read from a template its
    ``uri_template`` and ``parameters``.

    A list is also filtered: an entry stays when the caller would be allowed
    to call, read or get it. Those checks use ``permitted_actions()``, are
    made without arguments and are not audited.

    ``objects`` maps a tool's name to a function of the call's arguments that
    returns the action and :class:`~access_gate.Resource` the call touches, or
    several of them. Each is decided after ``tools/call`` and all must be
    allowed. A mapping that raises refuses the call with ``MAPPING_FAILED``.

    The context of every decision holds ``agent`` (the token's client),
    ``scopes`` and ``method``; ``context_resolver(context, token)`` can add to
    it or replace it. A denial is the JSON-RPC error ``DENIED`` with the
    message "Access denied." and nothing else, unless ``denial_data`` returns
    a mapping for the error's ``data`` (see :func:`challenge_data`). A failure
    to decide is ``UNAVAILABLE``, and the request is refused.
    """

    def __init__(
        self,
        decider: _Decider,
        *,
        subject_resolver: SubjectResolver,
        objects: Mapping[str, ObjectMapping] | None = None,
        server_id: str | None = None,
        context_resolver: ContextResolver | None = None,
        denial_data: DenialData | None = None,
        get_token: Callable[[], Any] = get_access_token,
    ) -> None:
        if not callable(getattr(decider, "decide", None)) or not callable(
            getattr(decider, "permitted_actions", None)
        ):
            raise TypeError(
                "decider must have decide() and permitted_actions(): an AuthorizationEngine "
                "or a ManagedPolicySet."
            )
        if not callable(subject_resolver):
            raise TypeError("subject_resolver must be a callable that takes the access token.")
        if objects is not None and (
            not isinstance(objects, Mapping)
            or not all(
                isinstance(name, str) and callable(mapping) for name, mapping in objects.items()
            )
        ):
            raise TypeError("objects must map tool names to callables.")
        if server_id is not None and (not isinstance(server_id, str) or not server_id):
            raise TypeError("server_id must be a non-empty string.")
        for name, value in (
            ("context_resolver", context_resolver),
            ("denial_data", denial_data),
        ):
            if value is not None and not callable(value):
                raise TypeError(f"{name} must be a callable or None.")
        if not callable(get_token):
            raise TypeError("get_token must be a callable.")
        self._decider = decider
        self._subject_resolver = subject_resolver
        self._objects = dict(objects or {})
        self._server_id = server_id
        self._context_resolver = context_resolver
        self._denial_data = denial_data
        self._get_token = get_token

    # --- the hooks ---------------------------------------------------------------------------

    async def on_request(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        method = context.method
        if context.source != "client" or method in _COMPONENT_METHODS or method in _PASS_THROUGH:
            # The server's own requests, the methods that have a hook below,
            # and the handshake.
            return await call_next(context)
        if not isinstance(method, str) or not method:
            raise MCPError(code=DENIED, message="Access denied.")
        caller = await self._caller(context, method)
        if method == "completion/complete":
            resource = self._completion_target(context.message)
        else:
            resource = self._server(context, caller[0])
        self._decide(caller, method, resource)
        return await call_next(context)

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        caller = await self._caller(context, "tools/call")
        requested = context.message.name
        tool = await self._lookup(context, "get_tool", requested)
        if tool is None:
            self._refuse(caller, "tools/call", Resource("tool", _text(requested)))
        resource = _component("tool", tool.name, tool)
        self._decide(caller, "tools/call", resource)
        mapping = self._objects.get(tool.name)
        if mapping is not None:
            for action, touched in self._touched(tool.name, mapping, context.message.arguments):
                self._decide(caller, action, touched)
        return await call_next(context)

    async def check_resource_access(self, context: MiddlewareContext[Any]) -> None:
        # FastMCP calls this for a read and wherever else it needs to know
        # whether a read would be allowed.
        caller = await self._caller(context, "resources/read")
        uri = _text(context.message.uri)
        found = await self._lookup(context, "get_resource", uri)
        extra: dict[str, object] = {}
        if found is None:
            found = await self._lookup(context, "get_resource_template", uri)
            if found is not None:
                extra["uri_template"] = _text(found.uri_template)
                parameters = found.matches(uri)
                if isinstance(parameters, Mapping):
                    extra["parameters"] = {
                        str(name): _text(value) for name, value in parameters.items()
                    }
        if found is None:
            self._refuse(caller, "resources/read", Resource("resource", uri))
        self._decide(caller, "resources/read", _component("resource", uri, found, extra))

    async def on_get_prompt(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        caller = await self._caller(context, "prompts/get")
        requested = context.message.name
        prompt = await self._lookup(context, "get_prompt", requested)
        if prompt is None:
            self._refuse(caller, "prompts/get", Resource("prompt", _text(requested)))
        self._decide(caller, "prompts/get", _component("prompt", prompt.name, prompt))
        return await call_next(context)

    async def on_list_tools(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        return await self._list(
            context,
            call_next,
            "tools/list",
            "tools/call",
            lambda tool: _component("tool", tool.name, tool),
        )

    async def on_list_resources(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        return await self._list(
            context,
            call_next,
            "resources/list",
            "resources/read",
            lambda resource: _component("resource", _text(resource.uri), resource),
        )

    async def on_list_resource_templates(
        self, context: MiddlewareContext[Any], call_next: Any
    ) -> Any:
        return await self._list(
            context,
            call_next,
            "resources/templates/list",
            "resources/read",
            # A template names no one resource: it is listed when a read of the
            # template itself, without an identifier, would be allowed.
            lambda template: _component(
                "resource", None, template, {"uri_template": _text(template.uri_template)}
            ),
        )

    async def on_list_prompts(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        return await self._list(
            context,
            call_next,
            "prompts/list",
            "prompts/get",
            lambda prompt: _component("prompt", prompt.name, prompt),
        )

    # --- deciding ----------------------------------------------------------------------------

    async def _caller(
        self, context: MiddlewareContext[Any], method: str
    ) -> tuple[Any, Subject, Mapping[str, object]]:
        """The token, the subject and the decision context, or a refusal."""

        try:
            token = self._get_token()
            subject = self._subject_resolver(token)
            if isawaitable(subject):
                subject = await subject
            if subject is not None and not isinstance(subject, Subject):
                raise TypeError("subject_resolver must return a Subject or None.")
            decision_context: Mapping[str, object] = {"method": method}
            if token is not None:
                scopes = getattr(token, "scopes", None)
                decision_context = {
                    "method": method,
                    "agent": _text(getattr(token, "client_id", "")),
                    "scopes": tuple(_text(scope) for scope in scopes or ()),
                }
            if self._context_resolver is not None:
                decision_context = self._context_resolver(decision_context, token)
                if not isinstance(decision_context, Mapping):
                    raise TypeError("context_resolver must return a mapping.")
        except Exception:
            logger.exception("AccessGate could not identify the caller of an MCP request")
            raise MCPError(code=UNAVAILABLE, message="Authorization is unavailable.") from None
        if subject is None:
            self._record(
                Subject("", authenticated=False),
                method,
                self._server(context, token),
                "The caller was not accepted.",
            )
            raise MCPError(code=DENIED, message="Access denied.")
        return token, subject, decision_context

    def _decide(
        self,
        caller: tuple[Any, Subject, Mapping[str, object]],
        action: str,
        resource: Resource,
    ) -> None:
        """Raise unless the policies allow it. A failure to decide refuses too."""

        try:
            decision = self._decider.decide(
                AuthorizationRequest(
                    subject=caller[1], action=action, resource=resource, context=caller[2]
                )
            )
            if not isinstance(decision, Decision):
                raise TypeError("decide() must return a Decision.")
        except Exception:
            logger.exception("AccessGate could not decide an MCP request; it is refused")
            raise MCPError(code=UNAVAILABLE, message="Authorization is unavailable.") from None
        if decision.allowed is not True:
            raise self._denial(decision)

    def _denial(self, decision: Decision) -> MCPError:
        data: Mapping[str, object] | None = None
        if self._denial_data is not None:
            try:
                data = self._denial_data(decision)
                if data is not None and not isinstance(data, Mapping):
                    raise TypeError("denial_data must return a mapping or None.")
            except Exception:
                logger.exception("AccessGate denial_data failed; the denial carries no data")
                data = None
        return MCPError(
            code=DENIED, message="Access denied.", data=None if data is None else dict(data)
        )

    def _refuse(
        self,
        caller: tuple[Any, Subject, Mapping[str, object]],
        action: str,
        resource: Resource,
    ) -> None:
        """Deny what the server does not have, as it would deny what is not allowed."""

        self._record(caller[1], action, resource, "The server has nothing by that name.", caller[2])
        raise MCPError(code=DENIED, message="Access denied.")

    def _record(
        self,
        subject: Subject,
        action: str,
        resource: Resource,
        reason: str,
        decision_context: Mapping[str, object] | None = None,
    ) -> None:
        record = getattr(self._decider, "record_denial", None)
        if not callable(record):
            return
        try:
            record(
                AuthorizationRequest(
                    subject=subject,
                    action=action,
                    resource=resource,
                    context=decision_context or {"method": action},
                ),
                Decision.deny(reason, policy=_POLICY),
            )
        except Exception:
            logger.exception("AccessGate could not audit a refused MCP request")

    def _touched(
        self, tool: str, mapping: ObjectMapping, arguments: object
    ) -> Sequence[ObjectCheck]:
        try:
            given = arguments if isinstance(arguments, Mapping) else {}
            # Read-only: the mapping reads the arguments the tool will get.
            result = mapping(MappingProxyType(dict(given)))
            checks: list[ObjectCheck] = (
                [cast(ObjectCheck, result)]
                if _is_check(result)
                else list(cast(Iterable[ObjectCheck], result))
            )
            if not checks or len(checks) > _MAX_OBJECTS or not all(map(_is_check, checks)):
                raise TypeError(
                    "an object mapping must return (action, Resource) or up to "
                    f"{_MAX_OBJECTS} of them."
                )
        except Exception:
            logger.exception(
                "AccessGate object mapping for an MCP tool failed; the call is refused"
            )
            raise MCPError(
                code=MAPPING_FAILED,
                message=f"The authorization mapping for tool {tool!r} could not be evaluated.",
            ) from None
        return checks

    async def _list(
        self,
        context: MiddlewareContext[Any],
        call_next: Any,
        method: str,
        action: str,
        resource_of: Callable[[Any], Resource],
    ) -> Sequence[Any]:
        caller = await self._caller(context, method)
        self._decide(caller, method, self._server(context, caller[0]))
        entries = await call_next(context)
        shown = []
        for entry in entries:
            try:
                permitted = self._decider.permitted_actions(
                    caller[1], (action,), resource_of(entry), context=caller[2]
                )
            except Exception:
                # What cannot be checked is not shown.
                logger.exception("AccessGate could not check a listed MCP entry; it is left out")
                continue
            if action in permitted:
                shown.append(entry)
        return shown

    # --- naming things -----------------------------------------------------------------------

    def _server(self, context: MiddlewareContext[Any], token: Any) -> Resource:
        """The server as a resource: the configured id, the token's audience, or its name."""

        identifier = self._server_id
        if identifier is None and token is not None:
            claims = getattr(token, "claims", None)
            audience = claims.get("aud") if isinstance(claims, Mapping) else None
            if isinstance(audience, list | tuple) and len(audience) == 1:
                audience = audience[0]
            if isinstance(audience, str) and audience:
                identifier = audience
        if identifier is None:
            server = getattr(context.fastmcp_context, "fastmcp", None)
            name = getattr(server, "name", None)
            identifier = name if isinstance(name, str) and name else None
        return Resource("mcp_server", identifier)

    @staticmethod
    def _completion_target(message: object) -> Resource:
        reference = _member(message, "ref")
        if _member(reference, "type") == "ref/prompt":
            return Resource("prompt", _text(_member(reference, "name")))
        return Resource("resource", _text(_member(reference, "uri")))

    @staticmethod
    async def _lookup(context: MiddlewareContext[Any], getter: str, key: object) -> Any:
        """The server's own tool, resource or prompt for a name, or ``None``."""

        server = getattr(context.fastmcp_context, "fastmcp", None)
        if server is None or not isinstance(key, str):
            return None
        try:
            return await getattr(server, getter)(key)
        except Exception:
            # FastMCP answers an unknown name with None or with an error.
            logger.debug("FastMCP could not resolve %s(%r)", getter, key, exc_info=True)
            return None


def _member(value: object, name: str) -> object:
    return value.get(name) if isinstance(value, Mapping) else getattr(value, name, None)


def _text(value: object) -> str:
    return value if isinstance(value, str) else ("" if value is None else str(value))


def _is_check(value: object) -> bool:
    return (
        isinstance(value, tuple)
        and len(value) == 2
        and isinstance(value[0], str)
        and bool(value[0])
        and isinstance(value[1], Resource)
    )


def _component(
    kind: str,
    identifier: str | None,
    component: Any,
    extra: Mapping[str, object] | None = None,
) -> Resource:
    """A tool, resource or prompt as the policies see it."""

    attributes: dict[str, object] = {"name": _text(getattr(component, "name", ""))}
    tags = getattr(component, "tags", None)
    attributes["tags"] = tuple(sorted(_text(tag) for tag in tags or ()))
    annotations = getattr(component, "annotations", None)
    if kind == "tool" and annotations is not None:
        try:
            dumped = annotations.model_dump(by_alias=True, exclude_none=True)
        except Exception:
            dumped = None
        if isinstance(dumped, Mapping):
            attributes["annotations"] = {
                str(name): value
                for name, value in dumped.items()
                if isinstance(value, bool | str | int | float)
            }
    attributes.update(extra or {})
    return Resource(kind, identifier, attributes)

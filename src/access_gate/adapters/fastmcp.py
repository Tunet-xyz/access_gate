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
from itertools import islice
from typing import Any, Protocol, TypeVar, cast

# FastMCP re-exports the SDK's error; importing it from the SDK would collide
# with this repository's own mcp/ directory where the SDK is not installed.
from fastmcp.exceptions import (  # type: ignore[attr-defined]
    AuthorizationError,
    MCPError,
)
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext

from ..challenge import challenge_response
from ..types import AuthorizationRequest, Decision, Resource, Subject, _freeze_value

try:
    from fastmcp.server.middleware import authorization as _authorization
except ImportError:  # pragma: no cover - a FastMCP without it
    _authorization = None  # type: ignore[assignment]

# The reader FastMCP itself uses to choose the version it runs. Using the same
# one is what keeps the version decided and the version run the same. With a
# FastMCP that has none, pinned versions are refused.
_requested_version: Callable[[Any], Any] | None = getattr(
    _authorization, "_requested_version", None
)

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
# What a name the policies would allow is answered with when the server has
# nothing by it: the denial of a request that no policy allows.
_NOT_ALLOWED = Decision.deny("No policy allowed the request.", policy="access_gate.default_deny")
_MAX_OBJECTS = 16
# Middleware that answers from a store without calling on. Listed before this
# one, it would serve a result with no decision and no audit record.
_ANSWERS_WITHOUT_CALLING_ON = frozenset({"ResponseCachingMiddleware"})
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
    claims["realm_access"]["roles"]`` for Keycloak). It must return a list,
    tuple or set of names, or one name. A token without that claim, or with
    anything else in it (a mapping included), has no subject.
    """

    if roles is not None and not callable(roles):
        raise TypeError("roles must be a callable that takes the token's claims.")

    def resolve(token: Any) -> Subject | None:
        if token is None:
            return None
        claims = getattr(token, "claims", None)
        claims = claims if isinstance(claims, Mapping) else {}
        identifier = getattr(token, "subject", None) or claims.get("sub")
        if (
            not isinstance(identifier, str)
            or not identifier
            or not identifier.isprintable()
            or identifier != identifier.strip()
        ):
            return None
        granted: frozenset[str] = frozenset()
        if roles is not None:
            try:
                extracted = roles(claims)
            except (KeyError, IndexError, TypeError):
                return None
            if isinstance(extracted, str):
                extracted = (extracted,)
            # A mapping is not a list of names: its keys would all become roles,
            # whatever their values say.
            if not isinstance(extracted, list | tuple | set | frozenset):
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
    ``completion/complete``       ``completion/complete``  the prompt or resource it is for
    the four lists                the method             ``mcp_server``, ``server_id``
    any other request             the method             ``mcp_server``, ``server_id``
    ============================  =====================  ==================================

    ``initialize``, ``ping``, ``server/discover`` and notifications are not
    decided. A tool, resource or prompt that the server does not have is
    denied like one the caller may not use, so the answer does not say which
    exist. A resource carries the tags of what it names in its attributes, its
    ``version`` when it has one, a tool its annotations too, and a resource
    read from a template its ``uri_template`` and ``parameters``. When a
    request pins a version, that version is the one decided.

    List this middleware first on the outermost server. One listed before it
    sees every request before any decision, and it refuses to run behind
    FastMCP's ``ResponseCachingMiddleware``, which would answer from its
    store. ``server_id`` names the server in decisions; it defaults to the
    FastMCP server's name.

    A list is also filtered: an entry stays when the caller would be allowed
    to call, read or get it. Those checks use ``permitted_actions()``, are
    made without arguments and are not audited.

    ``objects`` maps a tool's name to a function of the call's arguments that
    returns the action and :class:`~access_gate.Resource` the call touches, or
    several of them. Each is decided after ``tools/call`` and all must be
    allowed. A mapping that raises refuses the call with ``MAPPING_FAILED``.
    The arguments are the ones the client sent, before FastMCP validates and
    converts them for the tool: have the mapping return the canonical form of
    an identifier (``str(int(arguments["id"]))``), not its spelling.

    The context of every decision holds ``method`` and, when the request has
    a token, ``agent`` (the token's client) and ``scopes``;
    ``context_resolver(context, token)`` can add to it or replace it; it is not
    asked for a request without a subject. A denial is the JSON-RPC error
    ``DENIED`` with the message "Access denied." and nothing else, unless
    ``denial_data`` returns a mapping for the error's ``data`` (see
    :func:`challenge_data`). A failure to decide is ``UNAVAILABLE``, and the
    request is refused.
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
        # Keys not yet seen to name a tool of the server.
        self._unverified_objects = set(self._objects)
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
            self._record(
                Subject("", authenticated=False),
                "mcp/unknown",
                self._server(context),
                "The request names no method.",
            )
            raise MCPError(code=DENIED, message="Access denied.")
        caller = await self._caller(context, method)
        if method == "completion/complete":
            resource = await self._completion_target(context, caller, method)
        else:
            resource = self._server(context)
        self._decide(caller, method, resource)
        return await call_next(context)

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        caller = await self._caller(context, "tools/call")
        requested = context.message.name
        tool = await self._lookup(context, "get_tool", requested, self._version(context, caller))
        if tool is None:
            self._refuse(caller, "tools/call", _unknown("tool", requested))
        resource = _component("tool", tool.name, tool)
        self._decide(caller, "tools/call", resource)
        await self._report_unknown_objects(context, tool.name)
        mapping = self._objects.get(tool.name)
        if mapping is not None:
            touched = self._touched(caller, resource, mapping, context.message.arguments)
            for action, target in touched:
                self._decide(caller, action, target)
        return await call_next(context)

    async def on_read_resource(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        caller = await self._caller(context, "resources/read")
        resource = await self._read_target(context, caller)
        if resource is None:
            self._refuse(caller, "resources/read", _unknown("resource", context.message.uri, ""))
        self._decide(caller, "resources/read", cast(Resource, resource))
        return await call_next(context)

    async def check_resource_access(self, context: MiddlewareContext[Any]) -> None:
        """Answer FastMCP's own question of whether a read would be allowed.

        FastMCP asks this where it needs to know without reading (its Skills
        listing does). Nothing is read, so nothing is audited; a read itself
        goes through :meth:`on_read_resource`. FastMCP expects its
        ``AuthorizationError`` here, whatever the cause.
        """

        try:
            caller = await self._caller(context, "resources/read", audit=False)
            resource = await self._read_target(context, caller)
            permitted = (
                frozenset()
                if resource is None
                else self._decider.permitted_actions(
                    caller[1], ("resources/read",), resource, context=caller[2]
                )
            )
        except MCPError:
            raise AuthorizationError("Access denied.") from None
        except Exception as error:
            _log("AccessGate could not check a resource; it is refused", error)
            raise AuthorizationError("Access denied.") from None
        if "resources/read" not in permitted:
            raise AuthorizationError("Access denied.")

    async def on_get_prompt(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        caller = await self._caller(context, "prompts/get")
        requested = context.message.name
        prompt = await self._lookup(
            context, "get_prompt", requested, self._version(context, caller)
        )
        if prompt is None:
            self._refuse(caller, "prompts/get", _unknown("prompt", requested))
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
        self, context: MiddlewareContext[Any], method: str, *, audit: bool = True
    ) -> tuple[Any, Subject, Mapping[str, object]]:
        """The token, the subject and the decision context, or a refusal."""

        self._refuse_behind_a_cache(context)
        try:
            token = self._get_token()
            subject = self._subject_resolver(token)
            if isawaitable(subject):
                subject = await subject
            if subject is not None and not isinstance(subject, Subject):
                raise TypeError("subject_resolver must return a Subject or None.")
            # A context resolver reads the token, which can be missing where
            # nobody is asking. That is a denial, not a failure.
            decision_context = {} if subject is None else self._decision_context(token, method)
        except Exception as error:
            _log("AccessGate could not identify the caller of an MCP request", error)
            if audit:
                self._record(
                    Subject("", authenticated=False),
                    method,
                    self._server(context),
                    "The caller could not be identified.",
                )
            raise MCPError(code=UNAVAILABLE, message="Authorization is unavailable.") from None
        if subject is None:
            if audit:
                self._record(
                    Subject("", authenticated=False),
                    method,
                    self._server(context),
                    "The caller was not accepted.",
                )
            raise MCPError(code=DENIED, message="Access denied.")
        return token, subject, decision_context

    def _decision_context(self, token: Any, method: str) -> Mapping[str, object]:
        """The context a request of ``method`` from this token is decided with."""

        decision_context: Mapping[str, object] = {"method": method}
        if token is not None:
            scopes = getattr(token, "scopes", None)
            if isinstance(scopes, str):
                scopes = scopes.split()
            decision_context = {
                "method": method,
                "agent": _text(getattr(token, "client_id", "")),
                "scopes": tuple(_text(scope) for scope in scopes or ()),
            }
        if self._context_resolver is not None:
            decision_context = self._context_resolver(decision_context, token)
            if not isinstance(decision_context, Mapping):
                raise TypeError("context_resolver must return a mapping.")
        return decision_context

    def _refuse_behind_a_cache(self, context: MiddlewareContext[Any]) -> None:
        """Refuse to run after a middleware that can answer without a decision."""

        chain = getattr(getattr(context.fastmcp_context, "fastmcp", None), "middleware", None)
        if not isinstance(chain, list):
            return
        for middleware in chain:
            if middleware is self:
                return
            names = {parent.__name__ for parent in type(middleware).__mro__}
            if names & _ANSWERS_WITHOUT_CALLING_ON:
                logger.error(
                    "AccessGateMiddleware is listed after %s, which answers repeated "
                    "requests from its store with no decision and no audit record. "
                    "Every request is refused until AccessGateMiddleware is listed first.",
                    type(middleware).__name__,
                )
                raise MCPError(code=UNAVAILABLE, message="Authorization is unavailable.")

    def _version(
        self, context: MiddlewareContext[Any], caller: tuple[Any, Subject, Mapping[str, object]]
    ) -> Any:
        """The version of a component the request asks for, as FastMCP reads it."""

        meta = getattr(context.message, "meta", None)
        if _requested_version is not None:
            return _requested_version(meta)
        pinned = _member(_member(meta, "fastmcp"), "version")  # pragma: no cover
        if pinned is not None:  # pragma: no cover
            # Without FastMCP's own reader the version that would run is unknown.
            self._refuse(caller, context.method or "mcp/unknown", self._server(context))
        return None  # pragma: no cover

    def _decide(
        self,
        caller: tuple[Any, Subject, Mapping[str, object]],
        action: str,
        resource: Resource,
        *,
        exists: bool = True,
    ) -> None:
        """Raise unless the policies allow it. A failure to decide refuses too."""

        try:
            request = AuthorizationRequest(
                subject=caller[1], action=action, resource=resource, context=caller[2]
            )
            decision = self._decider.decide(request) if exists else self._decide_unknown(request)
            if not isinstance(decision, Decision):
                raise TypeError("decide() must return a Decision.")
        except Exception as error:
            _log("AccessGate could not decide an MCP request; it is refused", error)
            self._record(caller[1], action, resource, "The decision could not be made.", caller[2])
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
            except Exception as error:
                _log("AccessGate denial_data failed; the denial carries no data", error)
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

        self._decide(caller, action, resource, exists=False)
        raise MCPError(code=DENIED, message="Access denied.")  # pragma: no cover

    def _decide_unknown(self, request: AuthorizationRequest) -> Decision:
        """The denial of a name the server does not have, audited. Never an allow.

        The policies decide it once, as they would a name the server has, and
        the audit sink gets one record. The answer is theirs, so that it does
        not tell an unknown name from a hidden one: not by its data (a step-up
        challenge, with ``denial_data``), not by how a failure shows and not by
        how often the policies are asked. A name they would allow is answered
        as one that no policy allows, and is never audited as allowed.
        """

        unknown = "The server has nothing by that name."
        explain = getattr(self._decider, "explain", None)
        record = getattr(self._decider, "record_denial", None)
        if not callable(explain) or not callable(record):
            # Asked first without an audit record, because decide() would audit an allow.
            if request.action in self._decider.permitted_actions(
                request.subject, (request.action,), request.resource, context=request.context
            ):
                self._record(
                    request.subject,
                    request.action,
                    cast(Resource, request.resource),
                    unknown,
                    request.context,
                )
                return _NOT_ALLOWED
            return self._decider.decide(request)
        answer = explain(request).decision
        if not isinstance(answer, Decision):
            raise TypeError("explain() must hold a Decision.")
        if answer.allowed is not False:
            answer = _NOT_ALLOWED
        audited = record(
            request,
            Decision.deny(
                unknown,
                policy=_POLICY,
                metadata={"answered_with": {"policy": answer.policy, "reason": answer.reason}},
            ),
        )
        # With ErrorMode.DENY a failure to audit is an answer of its own.
        return answer if getattr(audited, "policy", None) == _POLICY else audited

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
        except Exception as error:
            _log("AccessGate could not audit a refused MCP request", error)

    def _touched(
        self,
        caller: tuple[Any, Subject, Mapping[str, object]],
        tool: Resource,
        mapping: ObjectMapping,
        arguments: object,
    ) -> Sequence[ObjectCheck]:
        try:
            # A frozen copy, all the way down: the mapping can read the
            # arguments and cannot change what the tool will get.
            given = _freeze_value(
                arguments if isinstance(arguments, Mapping) else {}, field_name="arguments"
            )
            result = mapping(cast(Mapping[str, Any], given))
            checks: list[ObjectCheck] = (
                [cast(ObjectCheck, result)]
                if _is_check(result)
                else list(islice(cast(Iterable[ObjectCheck], result), _MAX_OBJECTS + 1))
            )
            if not checks or len(checks) > _MAX_OBJECTS or not all(map(_is_check, checks)):
                raise TypeError(
                    "an object mapping must return (action, Resource) or up to "
                    f"{_MAX_OBJECTS} of them."
                )
        except Exception as error:
            _log("AccessGate object mapping for an MCP tool failed; the call is refused", error)
            self._record(
                caller[1],
                "tools/call",
                tool,
                "The object the call touches could not be worked out.",
                caller[2],
            )
            raise MCPError(
                code=MAPPING_FAILED,
                message=(
                    f"The authorization mapping for tool {tool.identifier!r} could not be "
                    "evaluated."
                ),
            ) from None
        return checks

    async def _report_unknown_objects(self, context: MiddlewareContext[Any], called: str) -> None:
        """Say so, once, when an ``objects`` key names no tool of the server.

        A tool that was renamed, or mounted under a namespace, no longer
        matches its key, and would run without its object check.
        """

        self._unverified_objects.discard(called)
        for name in tuple(self._unverified_objects):
            self._unverified_objects.discard(name)
            if await self._lookup(context, "get_tool", name, None) is None:
                logger.error(
                    "AccessGateMiddleware objects has a mapping for %r, but the server has "
                    "no tool of that name for this caller. If the tool was renamed or is "
                    "mounted under a namespace, it runs without its object check.",
                    name,
                )

    async def _list(
        self,
        context: MiddlewareContext[Any],
        call_next: Any,
        method: str,
        action: str,
        resource_of: Callable[[Any], Resource],
    ) -> Sequence[Any]:
        caller = await self._caller(context, method)
        self._decide(caller, method, self._server(context))
        entries = await call_next(context)
        try:
            # An entry is shown when calling it would be allowed, so it is
            # checked with the context that call would have, not the list's.
            call_context = self._decision_context(caller[0], action)
        except Exception as error:
            _log("AccessGate could not build the context of a listed MCP entry", error)
            return []
        shown = []
        for entry in entries:
            try:
                permitted = self._decider.permitted_actions(
                    caller[1], (action,), resource_of(entry), context=call_context
                )
            except Exception as error:
                # What cannot be checked is not shown.
                _log("AccessGate could not check a listed MCP entry; it is left out", error)
                continue
            if action in permitted:
                shown.append(entry)
        return shown

    # --- naming things -----------------------------------------------------------------------

    def _server(self, context: MiddlewareContext[Any]) -> Resource:
        """The server as a resource: the configured id, or the FastMCP server's name.

        Never a value from the caller's token: a rule about the server must
        not match on a name the caller chose.
        """

        identifier = self._server_id
        if identifier is None:
            name = getattr(getattr(context.fastmcp_context, "fastmcp", None), "name", None)
            identifier = name if isinstance(name, str) and name else None
        return Resource("mcp_server", identifier)

    async def _read_target(
        self,
        context: MiddlewareContext[Any],
        caller: tuple[Any, Subject, Mapping[str, object]],
        uri: object = None,
    ) -> Resource | None:
        """The resource a read of the URI resolves to, or None when there is none."""

        uri = _text(context.message.uri if uri is None else uri)
        version = self._version(context, caller)
        found = await self._lookup(context, "get_resource", uri, version)
        extra: dict[str, object] = {}
        if found is None:
            found = await self._lookup(context, "get_resource_template", uri, version)
            if found is not None:
                extra["uri_template"] = _text(found.uri_template)
                parameters = found.matches(uri)
                if isinstance(parameters, Mapping):
                    extra["parameters"] = {
                        str(name): _text(value) for name, value in parameters.items()
                    }
        return None if found is None else _component("resource", uri, found, extra)

    async def _completion_target(
        self,
        context: MiddlewareContext[Any],
        caller: tuple[Any, Subject, Mapping[str, object]],
        method: str,
    ) -> Resource:
        """The prompt or resource a completion is for, with its attributes."""

        reference = _member(context.message, "ref")
        kind = _member(reference, "type")
        target: Resource | None = None
        # What is refused when the server has nothing by that name: of the
        # kind the reference names, so that it is decided as that kind is.
        unknown = self._server(context)
        if kind == "ref/prompt":
            name = _member(reference, "name")
            unknown = _unknown("prompt", name)
            prompt = await self._lookup(context, "get_prompt", name, None)
            if prompt is not None:
                target = _component("prompt", prompt.name, prompt)
        elif kind == "ref/resource":
            uri = _member(reference, "uri")
            unknown = _unknown("resource", uri, "")
            target = await self._read_target(context, caller, uri)
        if target is None:
            # Nothing the server has, or a kind of reference this does not know.
            self._refuse(caller, method, unknown)
        return cast(Resource, target)

    @staticmethod
    async def _lookup(
        context: MiddlewareContext[Any], getter: str, key: object, version: Any
    ) -> Any:
        """The server's own tool, resource or prompt for a name, or ``None``.

        ``version`` is the one the request asks for, so that what is decided is
        what FastMCP will run: a caller cannot have one version's tags decided
        and another version run.
        """

        server = getattr(context.fastmcp_context, "fastmcp", None)
        if server is None or not isinstance(key, str):
            return None
        try:
            return await getattr(server, getter)(key, version)
        except Exception:
            # FastMCP answers an unknown name with None or with an error.
            logger.debug("FastMCP could not resolve %s(%r)", getter, key, exc_info=True)
            return None


def _log(message: str, error: BaseException) -> None:
    """Log a failure by its type. The text of an exception can hold an argument
    or a token, so it goes to DEBUG only."""

    logger.error("%s (%s)", message, type(error).__name__)
    logger.debug("%s", message, exc_info=error)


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


def _unknown(kind: str, identifier: object, name: str | None = None) -> Resource:
    """A name the server does not have, with the attributes every component has.

    A policy that reads ``attributes["tags"]`` then decides it as it decides
    an untagged component, and does not fail for unknown names alone.
    """

    text = _text(identifier)
    return Resource(kind, text, {"name": text if name is None else name, "tags": ()})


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
    version = getattr(component, "version", None)
    if isinstance(version, str) and version:
        attributes["version"] = version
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

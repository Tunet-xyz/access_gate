"""FastAPI and Starlette integration for AccessGate.

The adapter uses Starlette's request, exception and threadpool only, so it
works in a plain Starlette application as well as in FastAPI.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import KW_ONLY, dataclass
from functools import partial
from inspect import isawaitable
from typing import TypeVar

from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import Request

from ..challenge import challenge_response
from ..engine import AuthorizationEngine, ErrorMode
from ..policies import SESSION_ASSURANCE_CONTEXT_KEY
from ..routes import _guard
from ..types import AuthorizationRequest, Decision, Resource, Subject

_RESOLVER_POLICY = "access_gate.resolver"

Resolved = TypeVar("Resolved")
SubjectResolverFunction = Callable[[Request], Subject | Awaitable[Subject]]
ResourceResolverFunction = Callable[[Request], Resource | None | Awaitable[Resource | None]]
ContextResolverFunction = Callable[
    [Request],
    Mapping[str, object] | Awaitable[Mapping[str, object]],
]
ActionAttributesResolverFunction = Callable[
    [Request, str],
    Mapping[str, object] | Awaitable[Mapping[str, object]],
]
Dependency = Callable[[Request], Awaitable[Decision]]
DenialHandler = Callable[[Request, Decision], object | Awaitable[object]]
_BoundResourceResolver = Callable[[], Resource | None | Awaitable[Resource | None]]


def default_context_resolver(request: Request) -> Mapping[str, object]:
    """Return the request's method and path, and its session assurance evidence if any.

    When ``request.state.session_assurance`` has a callable
    ``to_authorization_context()``, its mapping is returned under
    ``"session_assurance"``. A serializer that raises or returns something
    other than a mapping yields ``{"schema": "invalid"}`` there instead, which
    a session assurance policy denies. SessionArmor's Starlette middleware
    publishes its evidence in that place.
    """

    scope = getattr(request, "scope", None)
    context: dict[str, object] = {}
    if isinstance(scope, Mapping):
        context["method"] = str(scope.get("method") or "")
        context["path"] = str(scope.get("path") or "")
    assurance = getattr(getattr(request, "state", None), "session_assurance", None)
    serializer = getattr(assurance, "to_authorization_context", None)
    if callable(serializer):
        try:
            serialized = serializer()
            if isinstance(serialized, Mapping):
                context[SESSION_ASSURANCE_CONTEXT_KEY] = dict(serialized)
            else:
                context[SESSION_ASSURANCE_CONTEXT_KEY] = {"schema": "invalid"}
        except Exception:
            context[SESSION_ASSURANCE_CONTEXT_KEY] = {"schema": "invalid"}
    return context


def challenge_denial(request: Request, decision: Decision) -> None:
    """A ``denial_handler`` that tells the client how to clear a session denial.

    When the denial carries a challenge (see
    :func:`access_gate.session_challenge`), it raises ``HTTPException`` with
    401 and ``{"error": "sign_in_required", "challenge": {...}}`` or 403 and
    ``{"error": "step_up_required", "challenge": {...}}``, and
    ``Cache-Control: no-store``. Any other denial is the plain 403.

    In FastAPI the body is the exception's ``detail``, so the response is
    ``{"detail": {"error": ..., "challenge": ...}}``. Plain Starlette renders a
    detail as text, so there the body is sent as the JSON document itself.
    """

    answer = challenge_response(decision)
    if answer is None:
        raise HTTPException(status_code=403, detail="Forbidden")
    status, body = answer
    headers = {"Cache-Control": "no-store"}
    fastapi = sys.modules.get("fastapi")
    scope = getattr(request, "scope", None)
    app = scope.get("app") if isinstance(scope, Mapping) else None
    if fastapi is not None and isinstance(app, getattr(fastapi, "FastAPI", ())):
        # FastAPI's handler serializes any JSON-ready detail.
        raise HTTPException(status_code=status, detail=body, headers=headers)  # type: ignore[arg-type]
    headers["Content-Type"] = "application/json"
    raise HTTPException(
        status_code=status, detail=json.dumps(body, separators=(",", ":")), headers=headers
    )


async def _resolved(value: Resolved | Awaitable[Resolved]) -> Resolved:
    if isawaitable(value):
        return await value
    return value


@dataclass(slots=True)
class FastAPIAuthorizer:
    """Create authorization dependencies from a configured engine and resolvers.

    ``subject_resolver(request)`` returns the :class:`~access_gate.Subject`
    making the request; return ``Subject("", authenticated=False)`` for an
    anonymous caller. There is no default, because FastAPI has no convention
    for the current user. Every resolver may be a plain function or a
    coroutine function. A plain function runs on the event loop, so it must
    not block.

    ``resolver_error_mode`` controls exceptions raised while resolving the
    resource, subject, context, or action attributes, or while building the
    authorization request. ``RAISE`` (the default) propagates them. ``DENY``
    turns them into a denial from the ``access_gate.resolver`` policy that is
    audited by the engine; ``require()`` answers 403 and ``check()`` returns
    it. A Starlette or FastAPI ``HTTPException`` raised by a resolver, such as
    a 404 for a missing object, always propagates.

    ``denial_handler(request, decision)`` is called for a denial in
    ``require()``, and may be a coroutine function. It answers by raising,
    usually an ``HTTPException``; :func:`challenge_denial` is one that tells
    the client to sign in or step up. A handler cannot admit the request: when
    it returns instead of raising, ``require()`` raises the plain 403.

    The engine, and so every policy and audit sink, runs in Starlette's
    threadpool because they are synchronous and may block.
    ``engine_in_thread=False`` runs it on the event loop instead, for
    non-blocking pure-Python policies.
    """

    engine: AuthorizationEngine
    subject_resolver: SubjectResolverFunction
    _: KW_ONLY
    context_resolver: ContextResolverFunction = default_context_resolver
    action_attributes_resolver: ActionAttributesResolverFunction | None = None
    resolver_error_mode: ErrorMode = ErrorMode.RAISE
    engine_in_thread: bool = True
    denial_handler: DenialHandler | None = None

    def __post_init__(self) -> None:
        if not callable(self.subject_resolver):
            raise TypeError("subject_resolver must be callable.")
        if self.denial_handler is not None and not callable(self.denial_handler):
            raise TypeError("denial_handler must be callable or None.")
        if not callable(self.context_resolver):
            raise TypeError("context_resolver must be callable.")
        if self.action_attributes_resolver is not None and not callable(
            self.action_attributes_resolver
        ):
            raise TypeError("action_attributes_resolver must be callable or None.")
        if not isinstance(self.resolver_error_mode, ErrorMode):
            raise TypeError("resolver_error_mode must be an ErrorMode value.")
        if self.resolver_error_mode is ErrorMode.IGNORE:
            raise ValueError("resolver_error_mode cannot ignore unresolved authorization inputs.")
        if not isinstance(self.engine_in_thread, bool):
            raise TypeError("engine_in_thread must be a bool.")

    async def check(
        self,
        request: Request,
        action: str,
        *,
        resource: Resource | None = None,
    ) -> Decision:
        """Return the audited decision for an action inside a handler.

        A denial is returned, not raised. Test ``Decision.allowed``: a decision
        object is truthy even when it denies (using it as a boolean emits a
        ``FutureWarning``).
        """

        return await self._decide(request, action, None if resource is None else lambda: resource)

    def require(
        self,
        action: str,
        *,
        resource_resolver: ResourceResolverFunction | None = None,
    ) -> Dependency:
        """Return a dependency that allows the request or answers 403.

        Use it with ``Depends(...)``, in a route's ``dependencies=[...]``, or
        in plain Starlette by awaiting it with the request. It returns the
        allowed :class:`~access_gate.Decision` and raises
        ``HTTPException(403, "Forbidden")`` on a denial, or whatever the
        authorizer's ``denial_handler`` raises, so the handler does not run.
        ``resource_resolver(request)`` returns the resource for the request,
        usually from ``request.path_params``.
        """

        if not isinstance(action, str) or not action:
            raise TypeError("require() needs a non-empty action string.")
        if resource_resolver is not None and not callable(resource_resolver):
            raise TypeError("resource_resolver must be callable or None.")

        async def dependency(request: Request) -> Decision:
            decision = await self._decide(
                request,
                action,
                None if resource_resolver is None else partial(resource_resolver, request),
            )
            if not decision.allowed:
                if self.denial_handler is not None:
                    await _resolved(self.denial_handler(request, decision))
                # The reason and policy stay in the audit record. A handler
                # that returned has not answered, and cannot admit the request.
                raise HTTPException(status_code=403, detail="Forbidden")
            return decision

        return _guard(dependency, action)

    async def _decide(
        self,
        request: Request,
        action: str,
        resource_resolver: _BoundResourceResolver | None,
    ) -> Decision:
        stage = "resource_resolver"
        resource: Resource | None = None
        subject: Subject | None = None
        try:
            if resource_resolver is not None:
                resource = await _resolved(resource_resolver())
            stage = "subject_resolver"
            subject = await _resolved(self.subject_resolver(request))
            stage = "context_resolver"
            context = await _resolved(self.context_resolver(request))
            stage = "action_attributes_resolver"
            action_attributes: Mapping[str, object] = {}
            if self.action_attributes_resolver is not None:
                action_attributes = await _resolved(
                    self.action_attributes_resolver(request, action)
                )
            stage = "authorization_request"
            authorization_request = AuthorizationRequest(
                subject=subject,
                action=action,
                resource=resource,
                context=context,
                action_attributes=action_attributes,
            )
        except HTTPException:
            # A deliberate HTTP response from a resolver is not a resolver failure.
            raise
        except Exception as error:
            if self.resolver_error_mode is ErrorMode.RAISE:
                raise
            return await self._run_engine(
                partial(self._unresolved, request, action, stage, error, subject, resource)
            )
        return await self._run_engine(partial(self.engine.decide, authorization_request))

    async def _run_engine(self, call: Callable[[], Decision]) -> Decision:
        # Policies and audit sinks are synchronous and may block.
        if self.engine_in_thread:
            return await run_in_threadpool(call)
        return call()

    def _unresolved(
        self,
        request: Request,
        action: str,
        stage: str,
        error: Exception,
        subject: object,
        resource: object,
    ) -> Decision:
        # Audit what is known: inputs resolved before the failure are kept, an
        # unresolved subject is anonymous, and the context is method and path.
        fallback = AuthorizationRequest(
            subject=(subject if isinstance(subject, Subject) else Subject("", authenticated=False)),
            action=action,
            resource=resource if isinstance(resource, Resource) else None,
            context={
                "method": str(request.scope.get("method") or ""),
                "path": str(request.scope.get("path") or ""),
            },
        )
        return self.engine.record_denial(
            fallback,
            Decision.deny(
                "The authorization inputs could not be resolved.",
                policy=_RESOLVER_POLICY,
                metadata={"resolver": stage, "error_type": type(error).__name__},
            ),
        )

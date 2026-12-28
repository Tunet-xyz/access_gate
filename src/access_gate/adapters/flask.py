"""Flask integration for AccessGate."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import KW_ONLY, dataclass
from functools import partial, wraps
from inspect import isawaitable
from typing import TypeVar, cast

from flask import abort, current_app, g, has_request_context, jsonify, request
from werkzeug.exceptions import HTTPException

from ..challenge import challenge_response
from ..engine import AuthorizationEngine, ErrorMode
from ..policies import SESSION_ASSURANCE_CONTEXT_KEY
from ..routes import _guard
from ..types import AuthorizationRequest, Decision, Resource, Subject

_RESOLVER_POLICY = "access_gate.resolver"

View = TypeVar("View", bound=Callable[..., object])
Resolved = TypeVar("Resolved")
SubjectResolverFunction = Callable[[], Subject]
ResourceResolverFunction = Callable[..., Resource | None]
ContextResolverFunction = Callable[[], Mapping[str, object]]
ActionAttributesResolverFunction = Callable[[str], Mapping[str, object]]
DenialHandler = Callable[[Decision], object]
_BoundResourceResolver = Callable[[], Resource | None]


def default_context_resolver() -> Mapping[str, object]:
    """Return the request's method and path, and its session assurance evidence if any.

    When ``g.session_assurance`` has a callable ``to_authorization_context()``,
    its mapping is returned under ``"session_assurance"``. A serializer that
    raises or returns something other than a mapping yields
    ``{"schema": "invalid"}`` there instead, which a session assurance policy
    denies. SessionArmor's Flask extension publishes its evidence in that place.
    """

    context: dict[str, object] = {}
    if has_request_context():
        context["method"] = request.method
        context["path"] = request.path
    assurance = getattr(g, "session_assurance", None)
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


def _sync_value(value: Resolved, *, resolver: str) -> Resolved:
    if isawaitable(value):
        close = getattr(value, "close", None)
        if callable(close):
            close()
        raise TypeError(f"{resolver} returned an awaitable; Flask resolvers are synchronous.")
    return value


def challenge_denial(decision: Decision) -> object:
    """A ``denial_handler`` that tells the client how to clear a session denial.

    When the denial carries a challenge (see
    :func:`access_gate.session_challenge`), it returns a JSON response with 401
    and ``{"error": "sign_in_required", "challenge": {...}}`` or 403 and
    ``{"error": "step_up_required", "challenge": {...}}``, and
    ``Cache-Control: no-store``. Any other denial is ``abort(403)``.
    """

    answer = challenge_response(decision)
    if answer is None:
        abort(403)
    status, body = answer
    response = jsonify(body)
    response.status_code = status
    response.headers["Cache-Control"] = "no-store"
    return response


@dataclass(slots=True)
class FlaskAuthorizer:
    """Create authorization decorators from a configured engine and resolvers.

    Resolvers take no request argument and read ``flask.request`` and
    ``flask.g`` themselves. ``subject_resolver()`` returns the
    :class:`~access_gate.Subject` making the request; return
    ``Subject("", authenticated=False)`` for an anonymous caller. There is no
    default, because Flask has no convention for the current user.
    ``action_attributes_resolver(action)`` receives the action being decided.
    Resolvers are synchronous, also for async views.

    ``resolver_error_mode`` controls exceptions raised while resolving the
    resource, subject, context, or action attributes, or while building the
    authorization request. ``RAISE`` (the default) propagates them. ``DENY``
    turns them into a denial from the ``access_gate.resolver`` policy that is
    audited by the engine; ``require()`` answers 403 and ``check()`` returns
    it. A Werkzeug ``HTTPException`` raised by a resolver, such as
    ``abort(404)`` for a missing object, always propagates.

    ``denial_handler(decision)`` is called for a denial in ``require()``. It
    returns the response to send, or raises; :func:`challenge_denial` is one
    that tells the client to sign in or step up. A handler cannot admit the
    request: the view never runs, and when the handler returns ``None``,
    ``require()`` calls ``abort(403)``.
    """

    engine: AuthorizationEngine
    subject_resolver: SubjectResolverFunction
    _: KW_ONLY
    context_resolver: ContextResolverFunction = default_context_resolver
    action_attributes_resolver: ActionAttributesResolverFunction | None = None
    resolver_error_mode: ErrorMode = ErrorMode.RAISE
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

    def check(self, action: str, *, resource: Resource | None = None) -> Decision:
        """Return the audited decision for an action inside a view.

        A denial is returned, not raised. Test ``Decision.allowed``: a decision
        object is truthy even when it denies (using it as a boolean emits a
        ``FutureWarning``).
        """

        return self._decide(action, None if resource is None else lambda: resource)

    def require(
        self,
        action: str,
        *,
        resource_resolver: ResourceResolverFunction | None = None,
    ) -> Callable[[View], View]:
        """Decorate a Flask view with an authorization requirement.

        Put it below the route decorator, so the route registers the guarded
        view. A denial calls ``flask.abort(403)``, or sends what the
        authorizer's ``denial_handler`` returns, and the view does not run.
        ``resource_resolver(**view_args)`` receives the view's URL arguments
        by keyword.

        The decision is made in the request's own thread before the view
        starts. An async view is then run through ``current_app.ensure_sync``,
        so the decorated function is called like a synchronous view and
        returns the response, not a coroutine.
        """

        if not isinstance(action, str) or not action:
            raise TypeError("require() needs a non-empty action string.")
        if resource_resolver is not None and not callable(resource_resolver):
            raise TypeError("resource_resolver must be callable or None.")

        def decorator(view: View) -> View:
            @wraps(view)
            def wrapped(*args: object, **kwargs: object) -> object:
                decision = self._decide(
                    action,
                    None if resource_resolver is None else partial(resource_resolver, **kwargs),
                )
                if not decision.allowed:
                    if self.denial_handler is not None:
                        answer = _sync_value(
                            self.denial_handler(decision), resolver="denial_handler"
                        )
                        if answer is not None:
                            return answer
                    # The reason and policy stay in the audit record.
                    abort(403)
                return current_app.ensure_sync(view)(*args, **kwargs)

            return cast(View, _guard(wrapped, action))

        return decorator

    def _decide(
        self,
        action: str,
        resource_resolver: _BoundResourceResolver | None,
    ) -> Decision:
        stage = "resource_resolver"
        resource: Resource | None = None
        subject: Subject | None = None
        try:
            if resource_resolver is not None:
                resource = _sync_value(resource_resolver(), resolver=stage)
            stage = "subject_resolver"
            subject = _sync_value(self.subject_resolver(), resolver=stage)
            stage = "context_resolver"
            context = _sync_value(self.context_resolver(), resolver=stage)
            stage = "action_attributes_resolver"
            action_attributes: Mapping[str, object] = {}
            if self.action_attributes_resolver is not None:
                action_attributes = _sync_value(
                    self.action_attributes_resolver(action),
                    resolver=stage,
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
            return self._unresolved(action, stage, error, subject, resource)
        return self.engine.decide(authorization_request)

    def _unresolved(
        self,
        action: str,
        stage: str,
        error: Exception,
        subject: object,
        resource: object,
    ) -> Decision:
        # Audit what is known: inputs resolved before the failure are kept, an
        # unresolved subject is anonymous, and the context is method and path.
        context: dict[str, object] = {}
        if has_request_context():
            context = {"method": str(request.method or ""), "path": str(request.path or "")}
        fallback = AuthorizationRequest(
            subject=(subject if isinstance(subject, Subject) else Subject("", authenticated=False)),
            action=action,
            resource=resource if isinstance(resource, Resource) else None,
            context=context,
        )
        return self.engine.record_denial(
            fallback,
            Decision.deny(
                "The authorization inputs could not be resolved.",
                policy=_RESOLVER_POLICY,
                metadata={"resolver": stage, "error_type": type(error).__name__},
            ),
        )

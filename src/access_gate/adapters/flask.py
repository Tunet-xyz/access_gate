"""Flask integration for AccessGate."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from dataclasses import KW_ONLY, dataclass, replace
from functools import partial, wraps
from inspect import isawaitable
from typing import TYPE_CHECKING, TypeVar, cast

from flask import abort, current_app, g, has_request_context, jsonify, request
from werkzeug.exceptions import Forbidden, HTTPException, NotFound

from ..challenge import challenge_response
from ..engine import AuthorizationEngine, ErrorMode
from ..exceptions import AuthorizationDenied
from ..filtering import ResourceFilter, ResourceSchema, _Listing
from ..policies import SESSION_ASSURANCE_CONTEXT_KEY
from ..routes import _guard
from ..types import AuthorizationRequest, Decision, Resource, Subject

if TYPE_CHECKING:
    from ..policy_source import ManagedPolicySet
    from .sqlalchemy import ColumnsSchema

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


class _Denied(AuthorizationDenied, Forbidden):
    """A write that was refused, and is undone. Flask answers it with a plain 403."""

    def __init__(self, decision: Decision) -> None:
        Forbidden.__init__(self)
        AuthorizationDenied.__init__(self, decision)


def _missing(_: str) -> HTTPException:
    return NotFound()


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

    ``require()`` guards a view, ``require_filter()`` one that answers with a
    list, which gets the filter of the rows to show, and ``require_write()``
    one that stores objects of SQLAlchemy, which gets a write to store them in.
    ``check()`` and ``resource_filter()`` are for the inside of a view.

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

    if TYPE_CHECKING:
        # A managed policy set has the methods of the engine that it serves.
        def __init__(
            self,
            engine: AuthorizationEngine | ManagedPolicySet,
            subject_resolver: SubjectResolverFunction,
            *,
            context_resolver: ContextResolverFunction = default_context_resolver,
            action_attributes_resolver: ActionAttributesResolverFunction | None = None,
            resolver_error_mode: ErrorMode = ErrorMode.RAISE,
            denial_handler: DenialHandler | None = None,
        ) -> None: ...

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

    def check_write(
        self,
        action: str,
        *,
        before: Resource | None,
        after: Resource,
        changed: Collection[str] = (),
    ) -> Decision:
        """Return the audited decision on a write, on both states of its resource.

        ``before`` is the resource as it is stored, ``None`` if the write
        creates it, and ``after`` is what the write makes of it. See
        ``AuthorizationEngine.authorize_write()``, also for ``changed``.

        Like :meth:`check` it returns a denial and does not raise one: undo the
        write, or do not make it, unless ``Decision.allowed``.
        """

        asked = self._inputs(action, lambda: after if before is None else before)
        if isinstance(asked, Decision):
            return asked
        return self.engine._decide_write(asked, before, after, changed)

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

        _check_action("require()", action)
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
                    return self._refuse(decision)
                return current_app.ensure_sync(view)(*args, **kwargs)

            return cast(View, _guard(wrapped, action))

        return decorator

    def resource_filter(
        self,
        action: str,
        schema: ResourceSchema,
        *,
        resource_independent: Collection[str] = (),
        max_in_values: int = 1000,
    ) -> ResourceFilter:
        """Return the filter of what this request's subject may ``action``.

        ``AuthorizationEngine.resource_filter()`` with the subject, context and
        action attributes of the request, inside a view: for the choices of a
        form field, a count, a search. It refuses nobody, and whoever may see
        nothing gets a filter that matches nothing. It is not audited either,
        so a view that answers with the list itself uses
        :meth:`require_filter`.

        When a resolver fails under ``ErrorMode.DENY``, the denial is audited
        and the filter matches nothing.
        """

        listing = _Listing(action, schema, resource_independent, max_in_values)
        resolved = self._inputs(action, listing.resource)
        if isinstance(resolved, Decision):
            return listing.nothing()
        return listing.rows(self.engine, resolved)

    def require_filter(
        self,
        action: str,
        schema: ResourceSchema,
        *,
        argument: str = "rows",
        resource_independent: Collection[str] = (),
        max_in_values: int = 1000,
    ) -> Callable[[View], View]:
        """Decorate a view that answers with a list, and give it the filter of its rows.

        Put it below the route decorator. The view gets the
        :class:`~access_gate.filtering.ResourceFilter` as the keyword argument
        ``rows``, or under the name given as ``argument``, and has to apply
        it::

            @app.get("/documents")
            @authorizer.require_filter("document:read", DOCUMENTS)
            def list_documents(rows):
                documents = db.session.scalars(filter_select(select(Document), rows))
                return render_template("documents.html", documents=documents)

        It is one audited decision about the list. A subject who may see
        nothing for a reason of their own (an unverified session, a missing
        role) is refused as in :meth:`require`; see
        ``AuthorizationEngine.enforce_filter()``. Policies that cannot be
        turned into a filter raise
        :class:`~access_gate.filtering.FilterNotSupported`.
        """

        listing = _Listing(action, schema, resource_independent, max_in_values)

        def decorator(view: View) -> View:
            @wraps(view)
            def wrapped(*args: object, **kwargs: object) -> object:
                resolved = self._inputs(action, listing.resource)
                rows = (
                    resolved
                    if isinstance(resolved, Decision)
                    else listing.enforced(self.engine, resolved)
                )
                if isinstance(rows, Decision):
                    return self._refuse(rows)
                return current_app.ensure_sync(view)(*args, **kwargs, **{argument: rows})

            return cast(View, _guard(wrapped, action, gives="filter"))

        return decorator

    def require_write(
        self,
        action: str,
        schema: ColumnsSchema,
        *,
        argument: str = "write",
        deletes: bool = False,
        allow_bulk: bool = False,
        hidden_without: str | None = None,
    ) -> Callable[[View], View]:
        """Decorate a view that stores objects of SQLAlchemy, and give it a write for them.

        ``schema`` is what ``columns_schema()`` returned. Put it below the
        route decorator. The view gets the
        :class:`~access_gate.adapters.sqlalchemy.GuardedWrite` as the keyword
        argument ``write``, or under the name given as ``argument``, and has to
        store in a block of it::

            @app.post("/documents/<int:document_id>")
            @authorizer.require_write("document:update", DOCUMENTS)
            def update_document(document_id, write):
                with write(db.session, Document, document_id) as document:
                    document.title = request.form["title"]
                db.session.commit()
                return redirect(url_for("documents"))

        The action is decided on the object as it is stored, and on what the
        block makes of it. A denial undoes the block, and is answered as in
        :meth:`require`. An object that does not exist is a 404, and so is one
        for which the subject does not have the action ``hidden_without``.
        ``deletes=True`` is for a view that deletes the object, with others that go
        with it, and ``allow_bulk=True`` for one that sends bulk statements to its
        table, too, which nobody decides.

        Someone whom the policies refuse whatever is stored is refused before
        the view runs.
        """

        from ._sqlalchemy_writes import Framework, guarded_write, tables_of

        _check_action("require_write()", action)
        if hidden_without is not None:
            _check_action("hidden_without of require_write()", hidden_without)
        tables_of(schema)

        def decorator(view: View) -> View:
            @wraps(view)
            def wrapped(*args: object, **kwargs: object) -> object:
                asked = self._inputs(action, None)
                if isinstance(asked, Decision):
                    return self._refuse(asked)
                seeing = self._seeing(hidden_without, asked)
                if isinstance(seeing, Decision):
                    return self._refuse(seeing)
                framework = Framework(_Denied, _missing)
                if self.resolver_error_mode is ErrorMode.DENY:
                    failed = partial(self._not_resolved, action, "resource_resolver")
                    framework.failed = partial(failed, subject=asked.subject, resource=None)
                try:
                    write = guarded_write(
                        self.engine,
                        asked,
                        schema,
                        framework,
                        deletes=deletes,
                        allow_bulk=allow_bulk,
                        hidden=seeing,
                    )
                    return current_app.ensure_sync(view)(*args, **kwargs, **{argument: write})
                except _Denied as refused:
                    return self._refuse(refused.decision)

            return cast(View, _guard(wrapped, action, gives="write", allow_bulk=allow_bulk))

        return decorator

    def _refuse(self, decision: Decision) -> object:
        if self.denial_handler is not None:
            answer = _sync_value(self.denial_handler(decision), resolver="denial_handler")
            if answer is not None:
                return answer
        # The reason and policy stay in the audit record.
        abort(403)

    def _decide(
        self,
        action: str,
        resource_resolver: _BoundResourceResolver | None,
    ) -> Decision:
        resolved = self._inputs(action, resource_resolver)
        return resolved if isinstance(resolved, Decision) else self.engine.decide(resolved)

    def _inputs(
        self,
        action: str,
        resource_resolver: _BoundResourceResolver | None,
    ) -> AuthorizationRequest | Decision:
        """What to decide, or the audited denial if that cannot be resolved."""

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
            return AuthorizationRequest(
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

    def _seeing(
        self, action: str | None, asked: AuthorizationRequest
    ) -> AuthorizationRequest | Decision | None:
        """What to ask to know whether a denied object has to look like none."""

        if action is None:
            return None
        stage = "action_attributes_resolver"
        try:
            action_attributes: Mapping[str, object] = {}
            if self.action_attributes_resolver is not None:
                action_attributes = _sync_value(
                    self.action_attributes_resolver(action), resolver=stage
                )
            return replace(asked, action=action, action_attributes=action_attributes)
        except HTTPException:
            raise
        except Exception as error:
            if self.resolver_error_mode is ErrorMode.RAISE:
                raise
            return self._unresolved(action, stage, error, asked.subject, None)

    def _unresolved(
        self,
        action: str,
        stage: str,
        error: Exception,
        subject: object,
        resource: object,
    ) -> Decision:
        return self.engine.record_denial(
            *self._not_resolved(action, stage, error, subject, resource)
        )

    @staticmethod
    def _not_resolved(
        action: str,
        stage: str,
        error: Exception,
        subject: object,
        resource: object,
    ) -> tuple[AuthorizationRequest, Decision]:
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
        return fallback, Decision.deny(
            "The authorization inputs could not be resolved.",
            policy=_RESOLVER_POLICY,
            metadata={"resolver": stage, "error_type": type(error).__name__},
        )


def _check_action(where: str, action: object) -> None:
    if not isinstance(action, str) or not action:
        raise TypeError(f"{where} needs a non-empty action string.")

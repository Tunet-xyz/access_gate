"""Django integration for AccessGate."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from functools import partial, wraps
from inspect import isawaitable
from typing import TYPE_CHECKING, Any, TypeVar, cast, overload

from asgiref.sync import iscoroutinefunction, sync_to_async
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpRequest, JsonResponse

from ..challenge import challenge_response
from ..engine import AuthorizationEngine, ErrorMode
from ..filtering import ResourceFilter, ResourceSchema, _Listing
from ..policies import SESSION_ASSURANCE_CONTEXT_KEY
from ..routes import _guard
from ..types import AuthorizationRequest, Decision, Resource, Subject, _as_text
from ._django_guard import WriteGuard as WriteGuard

if TYPE_CHECKING:
    from contextlib import AbstractContextManager

    from django.db.models import Model, QuerySet

    from ..policy_source import ManagedPolicySet
    from .django_orm import ModelSchema

_RESOLVER_POLICY = "access_gate.resolver"
# Deliberate Django responses raised by a resolver are not resolver failures.
_DJANGO_RESPONSES = (Http404, PermissionDenied)

View = TypeVar("View", bound=Callable[..., object])
_Object = TypeVar("_Object", bound="Model")
_Queryset = TypeVar("_Queryset", bound="QuerySet[Any]")
Resolved = TypeVar("Resolved")
SubjectResolverFunction = Callable[[HttpRequest], Subject | Awaitable[Subject]]
ResourceResolverFunction = Callable[..., Resource | None | Awaitable[Resource | None]]
ContextResolverFunction = Callable[
    [HttpRequest],
    Mapping[str, object] | Awaitable[Mapping[str, object]],
]
ActionAttributesResolverFunction = Callable[
    [HttpRequest, str],
    Mapping[str, object] | Awaitable[Mapping[str, object]],
]
_BoundResourceResolver = Callable[[], Resource | None | Awaitable[Resource | None]]
DenialHandler = Callable[[HttpRequest, Decision], object | Awaitable[object]]


def default_subject_resolver(request: HttpRequest) -> Subject:
    """Resolve Django's user without assuming a project-specific user model.

    Applications can expose ``access_gate_roles`` and
    ``access_gate_attributes`` on their user object, or replace this resolver.
    """

    user = getattr(request, "user", None)
    # Only a real ``True`` authenticates: a legacy ``is_authenticated()`` method
    # or another truthy stand-in must not.
    authenticated = user is not None and getattr(user, "is_authenticated", False) is True
    identifier_value = getattr(user, "pk", None)
    if identifier_value is None:
        identifier_value = getattr(user, "id", None)
    roles_value = getattr(user, "access_gate_roles", ())
    attributes_value = getattr(user, "access_gate_attributes", {})
    if roles_value is None:
        roles_value = ()
    if isinstance(roles_value, str):
        roles_value = (roles_value,)
    if not isinstance(attributes_value, Mapping):
        attributes_value = {}
    return Subject(
        identifier="" if identifier_value is None else _as_text(identifier_value),
        authenticated=authenticated,
        roles=frozenset(
            text for text in (_as_text(role) for role in roles_value if role is not None) if text
        ),
        attributes=dict(attributes_value),
    )


def default_context_resolver(request: HttpRequest) -> Mapping[str, object]:
    context: dict[str, object] = {
        "method": getattr(request, "method", ""),
        "path": getattr(request, "path", ""),
    }
    assurance = getattr(request, "session_assurance", None)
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


def default_action_attributes_resolver(
    request: HttpRequest,
    action: str,
) -> Mapping[str, object]:
    del request, action
    return {}


def raise_permission_denied(request: HttpRequest, decision: Decision) -> object:
    del request
    raise PermissionDenied(decision.reason)


def challenge_denial(request: HttpRequest, decision: Decision) -> object:
    """A ``denial_handler`` for JSON clients: how to clear a session denial.

    When the denial carries a challenge (see
    :func:`access_gate.session_challenge`), it returns a ``JsonResponse`` with
    401 and ``{"error": "sign_in_required", "challenge": {...}}`` or 403 and
    ``{"error": "step_up_required", "challenge": {...}}``, and
    ``Cache-Control: no-store``. Any other denial raises ``PermissionDenied``
    like the default handler. For pages, redirect from a handler of your own.
    """

    answer = challenge_response(decision)
    if answer is None:
        return raise_permission_denied(request, decision)
    status, body = answer
    return JsonResponse(body, status=status, headers={"Cache-Control": "no-store"})


def _sync_value(value: Resolved | Awaitable[Resolved], *, resolver: str) -> Resolved:
    if isawaitable(value):
        close = getattr(value, "close", None)
        if callable(close):
            close()
        raise TypeError(f"{resolver} returned an awaitable for a synchronous Django view.")
    return value


async def _async_value(value: Resolved | Awaitable[Resolved]) -> Resolved:
    if isawaitable(value):
        return await value
    return value


@dataclass(slots=True)
class DjangoAuthorizer:
    """Create authorization decorators from a configured engine and resolvers.

    ``require()`` guards a view, and ``require_filter()`` one that answers with
    a list, which gets the filter of the rows to show. ``check()`` and
    ``resource_filter()`` are for the inside of a view.

    ``resolver_error_mode`` controls exceptions raised while resolving the
    resource, subject, context, or action attributes, or while building the
    authorization request. ``RAISE`` (the default) propagates them. ``DENY``
    turns them into a denial from the ``access_gate.resolver`` policy that is
    audited by the engine; ``require()`` passes it to ``denial_handler`` and
    ``check()``/``acheck()`` return it. Django's ``Http404``
    and ``PermissionDenied`` always propagate.

    In async views the engine, and so every policy and audit sink, runs through
    ``sync_to_async`` because they may use the ORM. ``async_engine_in_thread=False``
    runs it on the event loop instead, for non-blocking pure-Python policies.
    """

    engine: AuthorizationEngine
    subject_resolver: SubjectResolverFunction = default_subject_resolver
    context_resolver: ContextResolverFunction = default_context_resolver
    action_attributes_resolver: ActionAttributesResolverFunction = (
        default_action_attributes_resolver
    )
    denial_handler: DenialHandler = raise_permission_denied
    resolver_error_mode: ErrorMode = ErrorMode.RAISE
    async_engine_in_thread: bool = True

    if TYPE_CHECKING:
        # A managed policy set has the methods of the engine that it serves.
        def __init__(
            self,
            engine: AuthorizationEngine | ManagedPolicySet,
            subject_resolver: SubjectResolverFunction = default_subject_resolver,
            context_resolver: ContextResolverFunction = default_context_resolver,
            action_attributes_resolver: ActionAttributesResolverFunction = (
                default_action_attributes_resolver
            ),
            denial_handler: DenialHandler = raise_permission_denied,
            resolver_error_mode: ErrorMode = ErrorMode.RAISE,
            async_engine_in_thread: bool = True,
        ) -> None: ...

    def __post_init__(self) -> None:
        if not isinstance(self.resolver_error_mode, ErrorMode):
            raise TypeError("resolver_error_mode must be an ErrorMode value.")
        if self.resolver_error_mode is ErrorMode.IGNORE:
            raise ValueError("resolver_error_mode cannot ignore unresolved authorization inputs.")
        if not isinstance(self.async_engine_in_thread, bool):
            raise TypeError("async_engine_in_thread must be a bool.")

    def check(
        self,
        request: HttpRequest,
        action: str,
        *,
        resource: Resource | None = None,
        resource_resolver: Callable[[], Resource | None] | None = None,
    ) -> Decision:
        """Return the audited decision for an action inside a synchronous view.

        Test ``Decision.allowed``: a decision object is truthy even when it
        denies (using it as a boolean emits a ``FutureWarning``), and the
        denial handler is not called.

        Pass ``resource`` when you already hold it. Pass ``resource_resolver``,
        a callable without arguments, to have it resolved under
        ``resolver_error_mode`` like the other inputs: a failure then raises
        or becomes an audited denial, as configured.
        """

        if resource_resolver is not None:
            if resource is not None:
                raise TypeError("Pass resource or resource_resolver, not both.")
            if not callable(resource_resolver):
                raise TypeError("resource_resolver must be callable.")
            return self._decide(request, action, resource_resolver)
        return self._decide(request, action, None if resource is None else lambda: resource)

    async def acheck(
        self,
        request: HttpRequest,
        action: str,
        *,
        resource: Resource | None = None,
    ) -> Decision:
        """Return the audited decision for an action inside an asynchronous view.

        Test ``Decision.allowed``: a decision object is truthy even when it
        denies (using it as a boolean emits a ``FutureWarning``), and the
        denial handler is not called.
        """

        return await self._adecide(request, action, None if resource is None else lambda: resource)

    def check_write(
        self,
        request: HttpRequest,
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
        write, or do not make it, unless ``Decision.allowed``. :meth:`writing`
        does all of this for a model.
        """

        asked = self._inputs(request, action, lambda: after if before is None else before)
        if isinstance(asked, Decision):
            return asked
        return self.engine._decide_write(asked, before, after, changed)

    async def acheck_write(
        self,
        request: HttpRequest,
        action: str,
        *,
        before: Resource | None,
        after: Resource,
        changed: Collection[str] = (),
    ) -> Decision:
        """:meth:`check_write` for an asynchronous view."""

        asked = await self._ainputs(request, action, lambda: after if before is None else before)
        if isinstance(asked, Decision):
            return asked
        return await self._run_engine(
            partial(self.engine._decide_write, asked, before, after, changed)
        )

    @overload
    def writing(
        self,
        request: HttpRequest,
        action: str,
        schema: ModelSchema,
        target: Model | None = None,
        *,
        deletes: bool = False,
        allow_bulk: bool = False,
        using: str | None = None,
    ) -> AbstractContextManager[None]: ...

    @overload
    def writing(
        self,
        request: HttpRequest,
        action: str,
        schema: ModelSchema,
        target: _Queryset,
        *,
        deletes: bool = False,
        allow_bulk: bool = False,
        using: str | None = None,
    ) -> AbstractContextManager[_Queryset]: ...

    @overload
    def writing(
        self,
        request: HttpRequest,
        action: str,
        schema: ModelSchema,
        target: Iterable[_Object],
        *,
        deletes: bool = False,
        allow_bulk: bool = False,
        using: str | None = None,
    ) -> AbstractContextManager[QuerySet[_Object]]: ...

    def writing(
        self,
        request: HttpRequest,
        action: str,
        schema: ModelSchema,
        target: Model | Iterable[Model] | None = None,
        *,
        deletes: bool = False,
        allow_bulk: bool = False,
        using: str | None = None,
    ) -> AbstractContextManager[Any]:
        """Store objects in a ``with`` block, and keep that only if it is allowed.

        Give the object that the write changes, or none for a write that
        creates one::

            with authorizer.writing(request, "document:update", DOCUMENTS, document):
                form.save()

            with authorizer.writing(request, "document:create", DOCUMENTS):
                form.save()

        For several objects, give a queryset or a list of them, and use what
        the block gives you: a queryset of exactly the objects that it has
        decided, also if others match by then::

            chosen = Document.objects.filter(pk__in=request.POST.getlist("chosen"))
            with authorizer.writing(request, "document:archive", DOCUMENTS, chosen) as documents:
                documents.update(archived=True)

        The block runs in a transaction. Before it, the row of each object is
        locked and the action decided on the object as it is stored, whatever
        ``document`` has been given in memory by then. After it, the action is
        decided on what each row has become, or on each object of the model that
        the block has created. Policies can read ``action.attributes.changed``
        and ``.previous``, as in ``AuthorizationEngine.authorize_write()``;
        ``changed`` also names the fields of the model that the schema does not.

        One denial undoes the block, is audited, and raises Django's
        ``PermissionDenied``, which is an :class:`~access_gate.AuthorizationDenied`
        too and so has the ``decision``. The denial handler is not called: a
        block cannot answer a request. Someone whom the policies allow to
        create nothing at all is refused before the block.

        Another object of the model that the block stores is refused as well:
        one that exists and is not named, as when a client sends the key of it
        for a new one, or a new one in the block of an object that is named.
        Give it a block of its own, which can be inside this one.

        With ``deletes=True`` the block may delete the objects that are named,
        and is then decided on what they were. Those of the model that Django or
        the database deletes with them (``CASCADE``, ``DB_CASCADE``) are decided
        in the same way, each on what it was before the block. One that would
        lose its reference to a deleted object instead (``SET_NULL``) is refused,
        unless it is named as well. No block deletes any others.

        A statement that writes to the table of the model and does not say to
        which rows by their keys raises ``RuntimeError`` before it is sent: an
        ``update()`` of whatever a filter finds, ``bulk_create()``, SQL of your
        own. Give the block a queryset of what it is for. With
        ``allow_bulk=True`` it is sent, and nobody decides what it does to other
        objects than those that are named. A statement that would end the
        transaction raises in any case.

        Keep other effects out of the block, or in ``transaction.on_commit()``.
        ``using`` names the database if the routers do not. For synchronous
        code, as Django's transactions are.
        """

        from ._django_writes import writing

        return writing(
            self,
            request,
            action,
            schema,
            target,
            deletes=deletes,
            allow_bulk=allow_bulk,
            using=using,
        )

    def resource_filter(
        self,
        request: HttpRequest,
        action: str,
        schema: ResourceSchema,
        *,
        resource_independent: Collection[str] = (),
        max_in_values: int = 1000,
    ) -> ResourceFilter:
        """Return the filter of what this request's subject may ``action``.

        ``AuthorizationEngine.resource_filter()`` with the subject, context and
        action attributes of the request, inside a synchronous view: for the
        choices of a form field, a count, a search. It refuses nobody, and
        whoever may see nothing gets a filter that matches nothing. It is not
        audited either, so a view that answers with the list itself uses
        :meth:`require_filter`.

        When a resolver fails under ``ErrorMode.DENY``, the denial is audited
        and the filter matches nothing.
        """

        listing = _Listing(action, schema, resource_independent, max_in_values)
        resolved = self._inputs(request, action, listing.resource)
        if isinstance(resolved, Decision):
            return listing.nothing()
        return listing.rows(self.engine, resolved)

    async def aresource_filter(
        self,
        request: HttpRequest,
        action: str,
        schema: ResourceSchema,
        *,
        resource_independent: Collection[str] = (),
        max_in_values: int = 1000,
    ) -> ResourceFilter:
        """:meth:`resource_filter` for an asynchronous view."""

        listing = _Listing(action, schema, resource_independent, max_in_values)
        resolved = await self._ainputs(request, action, listing.resource)
        if isinstance(resolved, Decision):
            return listing.nothing()
        return await self._run_engine(partial(listing.rows, self.engine, resolved))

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

        The view gets the :class:`~access_gate.filtering.ResourceFilter` as the
        keyword argument ``rows``, or under the name given as ``argument``, and
        has to apply it::

            @authorizer.require_filter("document:read", DOCUMENTS)
            def document_list(request, rows):
                documents = filter_queryset(Document.objects.all(), rows)
                return render(request, "documents.html", {"documents": documents})

        It is one audited decision about the list. A subject who may see
        nothing for a reason of their own (an unverified session, a missing
        role) is refused through ``denial_handler``, as in :meth:`require`; see
        ``AuthorizationEngine.enforce_filter()``. Policies that cannot be
        turned into a filter raise
        :class:`~access_gate.filtering.FilterNotSupported`.
        """

        listing = _Listing(action, schema, resource_independent, max_in_values)

        def decorator(view: View) -> View:
            if iscoroutinefunction(view):

                @wraps(view)
                async def async_wrapped(
                    request: HttpRequest,
                    *args: object,
                    **kwargs: object,
                ) -> object:
                    resolved = await self._ainputs(request, action, listing.resource)
                    rows = (
                        resolved
                        if isinstance(resolved, Decision)
                        else await self._run_engine(
                            partial(listing.enforced, self.engine, resolved)
                        )
                    )
                    if isinstance(rows, Decision):
                        return await _async_value(self.denial_handler(request, rows))
                    async_view = cast(Callable[..., Awaitable[object]], view)
                    return await async_view(request, *args, **kwargs, **{argument: rows})

                return cast(View, _guard(async_wrapped, action, gives="filter"))

            @wraps(view)
            def wrapped(request: HttpRequest, *args: object, **kwargs: object) -> object:
                rows = self._enforced(request, listing)
                if isinstance(rows, Decision):
                    return _sync_value(
                        self.denial_handler(request, rows),
                        resolver="denial_handler",
                    )
                return view(request, *args, **kwargs, **{argument: rows})

            return cast(View, _guard(wrapped, action, gives="filter"))

        return decorator

    def _enforced(self, request: HttpRequest, listing: _Listing) -> ResourceFilter | Decision:
        """The filter of a list, or the audited denial."""

        resolved = self._inputs(request, listing.action, listing.resource)
        if isinstance(resolved, Decision):
            return resolved
        return listing.enforced(self.engine, resolved)

    def require(
        self,
        action: str,
        *,
        resource_resolver: ResourceResolverFunction | None = None,
    ) -> Callable[[View], View]:
        """Decorate a Django view with an authorization requirement."""

        def decorator(view: View) -> View:
            if iscoroutinefunction(view):

                @wraps(view)
                async def async_wrapped(
                    request: HttpRequest,
                    *args: object,
                    **kwargs: object,
                ) -> object:
                    decision = await self._adecide(
                        request,
                        action,
                        None
                        if resource_resolver is None
                        else partial(resource_resolver, request, *args, **kwargs),
                    )
                    if not decision.allowed:
                        return await _async_value(self.denial_handler(request, decision))
                    async_view = cast(Callable[..., Awaitable[object]], view)
                    return await async_view(request, *args, **kwargs)

                return cast(View, _guard(async_wrapped, action))

            @wraps(view)
            def wrapped(request: HttpRequest, *args: object, **kwargs: object) -> object:
                decision = self._decide(
                    request,
                    action,
                    None
                    if resource_resolver is None
                    else partial(resource_resolver, request, *args, **kwargs),
                )
                if not decision.allowed:
                    return _sync_value(
                        self.denial_handler(request, decision),
                        resolver="denial_handler",
                    )
                return view(request, *args, **kwargs)

            return cast(View, _guard(wrapped, action))

        return decorator

    def _decide(
        self,
        request: HttpRequest,
        action: str,
        resource_resolver: _BoundResourceResolver | None,
    ) -> Decision:
        resolved = self._inputs(request, action, resource_resolver)
        return resolved if isinstance(resolved, Decision) else self.engine.decide(resolved)

    async def _adecide(
        self,
        request: HttpRequest,
        action: str,
        resource_resolver: _BoundResourceResolver | None,
    ) -> Decision:
        resolved = await self._ainputs(request, action, resource_resolver)
        if isinstance(resolved, Decision):
            return resolved
        return await self._run_engine(partial(self.engine.decide, resolved))

    def _inputs(
        self,
        request: HttpRequest,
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
            subject = _sync_value(self.subject_resolver(request), resolver=stage)
            stage = "context_resolver"
            context = _sync_value(self.context_resolver(request), resolver=stage)
            stage = "action_attributes_resolver"
            action_attributes = _sync_value(
                self.action_attributes_resolver(request, action),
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
        except _DJANGO_RESPONSES:
            raise
        except Exception as error:
            if self.resolver_error_mode is ErrorMode.RAISE:
                raise
            return self._unresolved(request, action, stage, error, subject, resource)

    async def _ainputs(
        self,
        request: HttpRequest,
        action: str,
        resource_resolver: _BoundResourceResolver | None,
    ) -> AuthorizationRequest | Decision:
        stage = "resource_resolver"
        resource: Resource | None = None
        subject: Subject | None = None
        try:
            if resource_resolver is not None:
                resource = await _async_value(resource_resolver())
            stage = "subject_resolver"
            subject_resolver = self.subject_resolver
            if subject_resolver is default_subject_resolver:
                # request.user is loaded lazily from the session and database.
                subject_resolver = sync_to_async(default_subject_resolver)
            subject = await _async_value(subject_resolver(request))
            stage = "context_resolver"
            context = await _async_value(self.context_resolver(request))
            stage = "action_attributes_resolver"
            action_attributes = await _async_value(self.action_attributes_resolver(request, action))
            stage = "authorization_request"
            return AuthorizationRequest(
                subject=subject,
                action=action,
                resource=resource,
                context=context,
                action_attributes=action_attributes,
            )
        except _DJANGO_RESPONSES:
            raise
        except Exception as error:
            if self.resolver_error_mode is ErrorMode.RAISE:
                raise
            return await self._run_engine(
                partial(self._unresolved, request, action, stage, error, subject, resource)
            )

    async def _run_engine(self, call: Callable[[], Resolved]) -> Resolved:
        # Policies and audit sinks are synchronous and may use the ORM.
        if self.async_engine_in_thread:
            return await sync_to_async(call)()
        return call()

    def _unresolved(
        self,
        request: HttpRequest,
        action: str,
        stage: str,
        error: Exception,
        subject: object,
        resource: object,
    ) -> Decision:
        return self.engine.record_denial(
            *self._not_resolved(request, action, stage, error, subject, resource)
        )

    @staticmethod
    def _not_resolved(
        request: HttpRequest,
        action: str,
        stage: str,
        error: Exception,
        subject: object,
        resource: object,
    ) -> tuple[AuthorizationRequest, Decision]:
        # Audit what is known: inputs resolved before the failure are kept, an
        # unresolved subject is anonymous, and the context is method and path.
        fallback = AuthorizationRequest(
            subject=(subject if isinstance(subject, Subject) else Subject("", authenticated=False)),
            action=action,
            resource=resource if isinstance(resource, Resource) else None,
            context={
                "method": str(getattr(request, "method", "") or ""),
                "path": str(getattr(request, "path", "") or ""),
            },
        )
        return fallback, Decision.deny(
            "The authorization inputs could not be resolved.",
            policy=_RESOLVER_POLICY,
            metadata={"resolver": stage, "error_type": type(error).__name__},
        )

"""Django REST Framework integration for AccessGate."""

from __future__ import annotations

import logging
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from functools import partial
from typing import Any, ClassVar, Final

from django.http import Http404
from rest_framework.exceptions import (  # type: ignore[import-untyped]
    NotFound,
    PermissionDenied,
)
from rest_framework.permissions import BasePermission  # type: ignore[import-untyped]
from rest_framework.response import Response  # type: ignore[import-untyped]

from ..filtering import ResourceFilter, ResourceSchema, _check_options, _Listing
from ..types import Decision, Resource
from .django import DjangoAuthorizer
from .django_orm import ModelSchema, model_resource
from .django_orm import filter_queryset as _narrowed

logger = logging.getLogger("access_gate.adapters.drf")

# What AccessGatePermission has said of the DRF request, on the request: _DENIED;
# the key and the action while an object action waits for its object decision, or a
# filtered action for its queryset; None once all of it is allowed. Without the
# attribute the permission was not asked.
_STATE_ATTRIBUTE = "_access_gate_state"
_DENIED: Final = object()
_NOT_ASKED: Final = object()
# The filter of a filtered action, on the same request.
_ROWS_ATTRIBUTE = "_access_gate_rows"
_NO_FILTER = (
    "%s has a filtered action for which AccessGatePermission did not run, so there is no "
    "filter; the request is denied."
)


@dataclass(frozen=True, slots=True)
class ObjectAction:
    """An action that is decided for each object, with that object's resource."""

    note: ClassVar[str] = "decided for each object"

    action: str

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or not self.action:
            raise TypeError("object_action requires a non-empty action string.")


def object_action(action: str) -> ObjectAction:
    """Mark an action in ``access_gate_actions`` as decided per object.

    The decision is made in ``has_object_permission`` with the resource from
    ``view.get_access_gate_resource(obj)`` or ``view.access_gate_schema``,
    which DRF reaches only when the view calls ``get_object()`` or
    ``check_object_permissions()``.
    """

    return ObjectAction(action)


@dataclass(frozen=True, slots=True)
class FilteredAction:
    """An action that has only the rows for which the policies allow it."""

    note: ClassVar[str] = "only the rows that the policies allow"

    action: str
    resource_independent: Collection[str] = ()
    max_in_values: int = 1000

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or not self.action:
            raise TypeError("filtered_action requires a non-empty action string.")
        _check_options(self.resource_independent, self.max_in_values)


def filtered_action(
    action: str, *, resource_independent: Collection[str] = (), max_in_values: int = 1000
) -> FilteredAction:
    """Mark an action in ``access_gate_actions`` as one on the rows the policies allow.

    For a list: ``filter_queryset()``, which DRF's own ``list()`` calls, leaves
    the rows of the queryset for which ``decide()`` would allow ``action``, as
    ``AuthorizationEngine.enforce_filter()`` finds them. ``access_gate_schema``
    of the view says what the resource of a row is. ``resource_independent``
    and ``max_in_values`` are those of ``enforce_filter()``.
    """

    return FilteredAction(action, resource_independent, max_in_values)


def _view_name(view: object) -> str:
    return type(view).__name__


def _action_key(request: Any, view: Any) -> str | None:
    if hasattr(view, "action"):
        # A ViewSet: DRF sets ``action`` to None when no action handles the method.
        key = view.action
    else:
        method = getattr(request, "method", None)
        key = method.lower() if isinstance(method, str) else None
    return key if isinstance(key, str) and key else None


def _entry(request: Any, view: Any) -> object:
    """What ``access_gate_actions`` has for the request, if anything."""

    actions = getattr(view, "access_gate_actions", None)
    return actions.get(_action_key(request, view)) if isinstance(actions, Mapping) else None


@dataclass(frozen=True, slots=True)
class _Requirement:
    """What the view asks of the request that it handles."""

    authorizer: DjangoAuthorizer
    key: str
    entry: str | ObjectAction | FilteredAction
    # Makes the resource of an object, if the view says how.
    resolver: Callable[[Any], object] | None
    # The action without which an object is hidden from the caller.
    hidden_without: str | None

    def decide(self, request: Any, action: str, obj: object) -> Decision:
        # The authorizer resolves the resource itself, so its
        # resolver_error_mode covers a failing get_access_gate_resource.
        return self.authorizer.check(
            request, action, resource_resolver=partial(_object_resource, self.resolver, obj)
        )

    def hides(self, request: Any, obj: object) -> bool:
        """Whether a denied object has to look like none. Nobody tried to see it: no audit."""

        if self.hidden_without is None:
            return False
        resolved = self.authorizer._inputs(
            request, self.hidden_without, partial(_object_resource, self.resolver, obj)
        )
        return isinstance(resolved, Decision) or not self.authorizer.engine.permitted_actions(
            resolved.subject,
            (self.hidden_without,),
            resolved.resource,
            context=resolved.context,
            action_attributes=resolved.action_attributes,
        )


def _resource_resolver(view: Any) -> Callable[[Any], object] | None:
    own = getattr(view, "get_access_gate_resource", None)
    if callable(own):
        return own  # type: ignore[no-any-return]
    schema = getattr(view, "access_gate_schema", None)
    if isinstance(schema, ModelSchema):
        return partial(model_resource, schema=schema)
    return None


def _requirement(request: Any, view: Any) -> _Requirement | None:
    """Return what the view asks for, or None to deny."""

    authorizer = getattr(view, "access_gate_authorizer", None)
    if not isinstance(authorizer, DjangoAuthorizer):
        logger.error(
            "%s.access_gate_authorizer is not a DjangoAuthorizer; the request is denied.",
            _view_name(view),
        )
        return None
    actions = getattr(view, "access_gate_actions", None)
    if not isinstance(actions, Mapping):
        logger.error(
            "%s.access_gate_actions is not a mapping; the request is denied.",
            _view_name(view),
        )
        return None
    hidden_without = getattr(view, "access_gate_hidden_without", None)
    if hidden_without is not None and not (isinstance(hidden_without, str) and hidden_without):
        logger.error(
            "%s.access_gate_hidden_without is not an action string; the request is denied.",
            _view_name(view),
        )
        return None
    key = _action_key(request, view)
    if key is None or key not in actions:
        # Default deny: an action or method without an entry is not allowed.
        return None
    entry: Any = actions[key]
    if not (isinstance(entry, str) and entry or isinstance(entry, ObjectAction | FilteredAction)):
        logger.error(
            "%s.access_gate_actions[%r] is not an action string, object_action() or "
            "filtered_action(); the request is denied.",
            _view_name(view),
            key,
        )
        return None
    resolver = _resource_resolver(view)
    if isinstance(entry, str) and hidden_without is None:
        return _Requirement(authorizer, key, entry, resolver, hidden_without)
    what = (
        "an object action"
        if isinstance(entry, ObjectAction)
        else "a filtered action"
        if isinstance(entry, FilteredAction)
        else "access_gate_hidden_without"
    )
    if not isinstance(view, AccessGateViewMixin):
        # Without the mixin, a view that never asks for the object decision
        # would answer with no decision at all, and a list with every row.
        logger.error(
            "%s has %s but does not use AccessGateViewMixin; the request is denied.",
            _view_name(view),
            what,
        )
        return None
    if isinstance(entry, FilteredAction):
        if not isinstance(getattr(view, "access_gate_schema", None), ResourceSchema):
            logger.error(
                "%s has a filtered action but no access_gate_schema, as model_schema() "
                "returns one; the request is denied.",
                _view_name(view),
            )
            return None
    elif resolver is None:
        logger.error(
            "%s has %s but no get_access_gate_resource(obj) method and no "
            "access_gate_schema of a model; the request is denied.",
            _view_name(view),
            what,
        )
        return None
    return _Requirement(authorizer, key, entry, resolver, hidden_without)


def _let_past(request: Any, view: Any) -> bool:
    """Whether a request got through that AccessGatePermission did not allow. That is logged."""

    state = getattr(request, _STATE_ATTRIBUTE, _NOT_ASKED)
    if state is _DENIED:
        logger.error(
            "%s let a request through that AccessGatePermission denied; the request is "
            "denied. Do not combine it with another permission using |.",
            _view_name(view),
        )
        return True
    if state is _NOT_ASKED and _entry(request, view) is not None:
        logger.error(
            "%s has %r in access_gate_actions, but AccessGatePermission did not decide it; "
            "the request is denied. It belongs in permission_classes, and a subclass "
            "has to call its has_permission().",
            _view_name(view),
            _action_key(request, view),
        )
        return True
    return False


def _undecided(request: Any, view: Any) -> bool:
    """Whether the view answers with something that nobody decided. That is logged."""

    if _let_past(request, view):
        return True
    pending = getattr(request, _STATE_ATTRIBUTE, None)
    if pending is None:
        return False
    if isinstance(_entry(request, view), FilteredAction):
        problem = (
            "%s handled %r without the filter for %r, so the response was replaced "
            "with 403. Answer with what filter_queryset() returns."
        )
    else:
        problem = (
            "%s handled %r without the object decision for %r, so the response was "
            "replaced with 403. Call get_object() or check_object_permissions() "
            "before acting on the object."
        )
    logger.error(problem, _view_name(view), *pending)
    return True


def _object_resource(resolver: Callable[[Any], object] | None, obj: object) -> Resource:
    if resolver is None:
        raise TypeError("The view does not say what the resource of an object is.")
    resource = resolver(obj)
    if not isinstance(resource, Resource):
        # An object action is never decided without its resource.
        raise TypeError("get_access_gate_resource must return a Resource.")
    return resource


class AccessGatePermission(BasePermission):  # type: ignore[misc]
    """Decide DRF requests with an AccessGate engine. Anything unmapped is denied.

    The permission reads its configuration from the view:

    ``access_gate_authorizer``
        A :class:`~access_gate.adapters.django.DjangoAuthorizer`. It receives
        the DRF request, so ``request.user`` is the user DRF authenticated.

    ``access_gate_actions``
        A mapping from the ViewSet action (``"list"``, ``"retrieve"``; DRF
        names an ``OPTIONS`` request ``"metadata"``) or, on a plain
        ``APIView``, the lower-case HTTP method (``"get"``, ``"post"``,
        ``"head"``) to one of these:

        - an action string, which is decided once, with no resource, before
          the view runs;
        - ``object_action("...")``, which is decided for each object that the
          view passes to ``check_object_permissions()``, as ``get_object()``
          does;
        - ``filtered_action("...")`` for a list, which is decided once and
          leaves the view the rows for which the policies allow the action, in
          ``filter_queryset()``. DRF's ``list()`` calls that.

    ``access_gate_schema``
        What the resource of a row is, as
        :func:`~access_gate.adapters.django_orm.model_schema` describes it.
        Filtered actions need it, and object actions take the resource of an
        object from it.

    ``get_access_gate_resource(obj)``
        Returns the :class:`~access_gate.Resource` for an object, in place of
        that schema. An object action without either is denied before the view
        runs.

    ``access_gate_hidden_without``
        An action, usually the one for reading: an object for which the caller
        does not have it is answered like one that does not exist, with a 404.
        Without this, a caller who is denied can tell a missing object (404)
        from a forbidden one (403), because the object is loaded first. The
        attempt is audited as the denial that it is.

    A missing or invalid authorizer, mapping, entry, schema or resource method
    denies the request and is logged at ERROR on ``access_gate.adapters.drf``.
    An action or method with no entry denies without a log line. These denials
    are made without a decision, so the audit sink does not see them.

    An object action lets the request reach the view before anything is
    decided, and DRF decides it only if the view asks; a filtered action
    leaves it to the view to call ``filter_queryset()``. A view with either
    must therefore use :class:`AccessGateViewMixin`, which turns a response
    produced without them into a 403; without the mixin the request is denied
    before the view runs. One allowed object decision settles the request, so
    a view that loads a second object must call ``check_object_permissions()``
    for that one too.

    Use the mixin on every view: it also refuses an action that the view lists
    and this class did not decide, as when ``permission_classes`` is forgotten.

    Do not combine this class with another permission using ``|``. DRF then
    lets the other one grant what AccessGate denied, which the mixin refuses
    and a view without it does not.

    The client receives DRF's standard permission-denied body. The decision's
    reason and policy go to the audit sink only.
    """

    message = PermissionDenied.default_detail

    def has_permission(self, request: Any, view: Any) -> bool:
        setattr(request, _STATE_ATTRIBUTE, _DENIED)
        asked = _requirement(request, view)
        if asked is None:
            return False
        entry = asked.entry
        if isinstance(entry, str):
            if not asked.authorizer.check(request, entry).allowed:
                return False
            setattr(request, _STATE_ATTRIBUTE, None)
            return True
        if isinstance(entry, FilteredAction):
            rows = asked.authorizer._enforced(
                request,
                _Listing(
                    entry.action,
                    view.access_gate_schema,
                    entry.resource_independent,
                    entry.max_in_values,
                ),
            )
            if isinstance(rows, Decision):
                return False
            setattr(request, _ROWS_ATTRIBUTE, rows)
        setattr(request, _STATE_ATTRIBUTE, (asked.key, entry.action))
        return True

    def has_object_permission(self, request: Any, view: Any, obj: Any) -> bool:
        asked = _requirement(request, view)
        if asked is None:
            return False
        entry = asked.entry
        if isinstance(entry, str):
            # A plain action was decided in has_permission. Nothing has said
            # yet whether the caller may see this object.
            if asked.hidden_without is None:
                return True
            if asked.decide(request, asked.hidden_without, obj).allowed:
                return True
            raise NotFound()
        if asked.decide(request, entry.action, obj).allowed:
            if isinstance(entry, ObjectAction):
                setattr(request, _STATE_ATTRIBUTE, None)
            return True
        if asked.hides(request, obj):
            raise NotFound()
        return False


class AccessGateViewMixin:
    """Filter the lists of a view, and refuse what AccessGate has not allowed.

    ``filter_queryset()`` leaves a filtered action the rows that the policies
    allow, before the view's own filter backends see them.

    ``check_permissions()`` refuses a request that the view's permissions let
    through and :class:`AccessGatePermission` did not: because it is missing in
    ``permission_classes`` although ``access_gate_actions`` lists the action, or
    because another permission is combined with it by ``|``. That is before
    the view runs, and it is logged at ERROR on ``access_gate.adapters.drf``.

    DRF calls ``has_object_permission`` only when a view calls
    ``get_object()`` or ``check_object_permissions()``. A view that handles an
    object action without calling either has run with no decision at all, and
    one that handles a filtered action without calling ``filter_queryset()``
    has read every row. This mixin checks for that when the response is
    finalized: if the object decision or the filter is still pending and the
    response is no error (it has a status below 400, and does not come from the
    exception handler), it logs that too and replaces the response with a 403.

    The view has already run by then, so its side effects have happened: an
    email is sent, a file is written. Database changes are rolled back only
    when the connection uses ``ATOMIC_REQUESTS``. This is a safety net that
    hides the response and makes the bug loud. It does not make such a view
    safe; the fix is to call ``get_object()`` or
    ``check_object_permissions()`` before acting, and to answer with what
    ``filter_queryset()`` returns.

    Every view whose ``access_gate_actions`` has an object action or a filtered
    action must use it (:class:`AccessGatePermission` denies the request
    otherwise), and so must one with ``access_gate_hidden_without``. List it
    before the DRF view class::

        class ReportViewSet(AccessGateViewMixin, GenericViewSet): ...

    Listing it after the DRF class would leave it unused, so that raises
    ``TypeError`` when the class is created.
    """

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        from rest_framework.views import APIView  # type: ignore[import-untyped]

        order = cls.__mro__
        if APIView in order and order.index(APIView) < order.index(AccessGateViewMixin):
            raise TypeError(
                f"{cls.__name__} must list AccessGateViewMixin before its DRF view class."
            )

    def check_permissions(self, request: Any) -> None:
        super().check_permissions(request)  # type: ignore[misc]
        if _let_past(request, self):
            raise PermissionDenied(AccessGatePermission.message)

    def filter_queryset(self, queryset: Any) -> Any:
        """Leave a filtered action the rows that the policies allow.

        The view's own filter backends get what is left. A view that is no
        ``GenericAPIView`` calls it itself.
        """

        request: Any = self.request  # type: ignore[attr-defined]
        entry = _entry(request, self)
        if isinstance(entry, FilteredAction):
            rows = getattr(request, _ROWS_ATTRIBUTE, None)
            if not isinstance(rows, ResourceFilter) or rows.action != entry.action:
                logger.error(_NO_FILTER, _view_name(self))
                raise PermissionDenied(AccessGatePermission.message)
            queryset = _narrowed(queryset, rows)
            setattr(request, _STATE_ATTRIBUTE, None)
        inherited = getattr(super(), "filter_queryset", None)
        return queryset if inherited is None else inherited(queryset)

    def handle_exception(self, exc: Any) -> Any:
        if (
            isinstance(exc, Http404 | NotFound)
            and getattr(self, "access_gate_hidden_without", None) is not None
            and not isinstance(_entry(self.request, self), FilteredAction)  # type: ignore[attr-defined]
        ):
            # What Django says of a missing object is not what a hidden one is
            # answered with, so neither says more than that there is none.
            exc = NotFound()
        return super().handle_exception(exc)  # type: ignore[misc]

    def finalize_response(self, request: Any, response: Any, *args: Any, **kwargs: Any) -> Any:
        # DRF marks what the exception handler answers with, which has the status 200
        # in projects that put an error code into the body.
        status_code = getattr(response, "status_code", None)
        refused = getattr(response, "exception", False) is True or (
            isinstance(status_code, int) and status_code >= 400
        )
        if not refused and _undecided(request, self):
            from rest_framework.views import set_rollback

            set_rollback()
            denied = PermissionDenied(AccessGatePermission.message)
            response = Response(
                {"detail": denied.detail},
                status=denied.status_code,
                exception=True,
            )
        return super().finalize_response(  # type: ignore[misc]
            request, response, *args, **kwargs
        )

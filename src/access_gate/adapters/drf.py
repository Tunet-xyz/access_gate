"""Django REST Framework integration for AccessGate."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from typing import Any

from rest_framework.exceptions import PermissionDenied  # type: ignore[import-untyped]
from rest_framework.permissions import BasePermission  # type: ignore[import-untyped]
from rest_framework.response import Response  # type: ignore[import-untyped]

from ..types import Resource
from .django import DjangoAuthorizer

logger = logging.getLogger("access_gate.adapters.drf")

# Set on the DRF request while an object action waits for its object decision.
_PENDING_ATTRIBUTE = "_access_gate_pending_object_decision"


@dataclass(frozen=True, slots=True)
class ObjectAction:
    """An action that is decided for each object, with that object's resource."""

    action: str

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or not self.action:
            raise TypeError("object_action requires a non-empty action string.")


def object_action(action: str) -> ObjectAction:
    """Mark an action in ``access_gate_actions`` as decided per object.

    The decision is made in ``has_object_permission`` with the resource from
    ``view.get_access_gate_resource(obj)``, which DRF reaches only when the
    view calls ``get_object()`` or ``check_object_permissions()``.
    """

    return ObjectAction(action)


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


def _requirement(
    request: Any, view: Any
) -> tuple[DjangoAuthorizer, str, str | ObjectAction] | None:
    """Return the view's authorizer, action key and entry, or None to deny."""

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
    key = _action_key(request, view)
    if key is None or key not in actions:
        # Default deny: an action or method without an entry is not allowed.
        return None
    entry = actions[key]
    if isinstance(entry, ObjectAction):
        if not isinstance(view, AccessGateViewMixin):
            # Without the mixin, a view that never asks for the object decision
            # would answer with no decision at all.
            logger.error(
                "%s has an object action but does not use AccessGateViewMixin; "
                "the request is denied.",
                _view_name(view),
            )
            return None
        if not callable(getattr(view, "get_access_gate_resource", None)):
            logger.error(
                "%s has an object action but no get_access_gate_resource(obj) method; "
                "the request is denied.",
                _view_name(view),
            )
            return None
        return authorizer, key, entry
    if isinstance(entry, str) and entry:
        return authorizer, key, entry
    logger.error(
        "%s.access_gate_actions[%r] is not an action string or object_action(); "
        "the request is denied.",
        _view_name(view),
        key,
    )
    return None


def _object_resource(resolver: Any, obj: object) -> Resource:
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
        ``"head"``) to an action string or to ``object_action("...")``. An
        action string is decided once, with no resource, before the view
        runs. An object action is decided for each object that the view
        passes to ``check_object_permissions()``, which ``get_object()`` does.

    ``get_access_gate_resource(obj)``
        Returns the :class:`~access_gate.Resource` for an object. Required
        for object actions: without it the request is denied before the view
        runs.

    A missing or invalid authorizer, mapping, entry or resource method denies
    the request and is logged at ERROR on ``access_gate.adapters.drf``. An
    action or method with no entry denies without a log line. These denials
    are made without a decision, so the audit sink does not see them.

    An object action lets the request reach the view before anything is
    decided, and DRF decides it only if the view asks. A view with object
    actions must therefore use :class:`AccessGateViewMixin`, which turns a
    response produced without an object decision into a 403; without the
    mixin the request is denied before the view runs. One allowed
    object decision settles the request, so a view that loads a second object
    must call ``check_object_permissions()`` for that one too. Because the
    object is loaded first, a caller who would be denied can tell a missing
    object (404) from a forbidden one (403); filter the queryset when that
    matters.

    Do not combine this class with another permission using ``|``. DRF then
    lets the other permission grant an object that AccessGate denied, and the
    mixin still answers 403 because no object decision allowed the request.

    The client receives DRF's standard permission-denied body. The decision's
    reason and policy go to the audit sink only.
    """

    message = PermissionDenied.default_detail

    def has_permission(self, request: Any, view: Any) -> bool:
        requirement = _requirement(request, view)
        if requirement is None:
            return False
        authorizer, key, entry = requirement
        if isinstance(entry, ObjectAction):
            setattr(request, _PENDING_ATTRIBUTE, (key, entry.action))
            return True
        return authorizer.check(request, entry).allowed

    def has_object_permission(self, request: Any, view: Any, obj: Any) -> bool:
        requirement = _requirement(request, view)
        if requirement is None:
            return False
        authorizer, _, entry = requirement
        if not isinstance(entry, ObjectAction):
            # A plain action was decided in has_permission.
            return True
        # The authorizer resolves the resource itself, so its
        # resolver_error_mode covers a failing get_access_gate_resource.
        decision = authorizer.check(
            request,
            entry.action,
            resource_resolver=partial(_object_resource, view.get_access_gate_resource, obj),
        )
        if decision.allowed:
            setattr(request, _PENDING_ATTRIBUTE, None)
        return decision.allowed


class AccessGateViewMixin:
    """Refuse a response that was produced without its pending object decision.

    DRF calls ``has_object_permission`` only when a view calls
    ``get_object()`` or ``check_object_permissions()``. A view that handles an
    object action without calling either has run with no decision at all.
    This mixin checks for that when the response is finalized: if an object
    decision is still pending and the response is not already an error
    (status below 400), it logs at ERROR on ``access_gate.adapters.drf`` and
    replaces the response with a 403.

    The view has already run by then, so its side effects have happened: an
    email is sent, a file is written. Database changes are rolled back only
    when the connection uses ``ATOMIC_REQUESTS``. This is a safety net that
    hides the response and makes the bug loud. It does not make such a view
    safe; the fix is to call ``get_object()`` or
    ``check_object_permissions()`` before acting.

    Every view whose ``access_gate_actions`` has an object action must use
    it (:class:`AccessGatePermission` denies the request otherwise). List it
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

    def finalize_response(self, request: Any, response: Any, *args: Any, **kwargs: Any) -> Any:
        pending = getattr(request, _PENDING_ATTRIBUTE, None)
        status_code = getattr(response, "status_code", None)
        if pending is not None and not (isinstance(status_code, int) and status_code >= 400):
            from rest_framework.views import set_rollback

            key, action = pending
            logger.error(
                "%s handled %r without the object decision for %r, so the response was "
                "replaced with 403. Call get_object() or check_object_permissions() "
                "before acting on the object.",
                _view_name(self),
                key,
                action,
            )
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

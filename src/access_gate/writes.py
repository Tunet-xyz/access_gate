"""Decide a write on both states of a resource: as it is stored, and as it will be.

A rule says who may change a document, by its tenant or its owner. Decided on
the stored document, it says nothing about a change that moves the document to
another tenant or gives it to another owner. So a write is allowed only if its
action is allowed on the resource as it is stored and also on what the write
makes of it. :meth:`access_gate.AuthorizationEngine.authorize_write` decides both.

In each decision the policies read the resource in that state. Two action
attributes tell them about the write:

``action.attributes.previous``
    The attributes of the resource as it is stored, in both decisions.
``action.attributes.changed``
    The names of what the write changes: of each attribute that differs, and
    ``id`` for another identifier. In the decision on the stored state that is
    nothing yet.

A write that creates the resource has only the second state, and neither of
these attributes.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Final

from .abac import MISSING, _equal
from .types import (
    _STORED,
    _WRITE_POLICY,
    _WRITTEN,
    AuthorizationRequest,
    Decision,
    Resource,
    Subject,
    _plain_text,
)

if TYPE_CHECKING:
    from .engine import AuthorizationEngine

__all__ = ["write_requests"]

_CHANGED: Final = "changed"
_PREVIOUS: Final = "previous"


def write_requests(
    subject: Subject,
    action: str,
    before: Resource | None,
    after: Resource,
    *,
    changed: Collection[str] = (),
    context: Mapping[str, object] | None = None,
    action_attributes: Mapping[str, object] | None = None,
) -> tuple[AuthorizationRequest, ...]:
    """Return the requests that ``authorize_write()`` decides, that of the stored state first.

    The write is allowed if each of them is. Use them to look at a write
    without an audit event: in ``engine.explain()``, or as the ``request`` of a
    :class:`~access_gate.testing.PolicyCase`. The arguments are those of
    :meth:`access_gate.AuthorizationEngine.authorize_write`.
    """

    asked = AuthorizationRequest(subject, action, None, context or {}, action_attributes or {})
    return tuple(request for _, request in _states(asked, before, after, changed))


def _states(
    asked: AuthorizationRequest,
    before: Resource | None,
    after: Resource,
    changed: Collection[str],
) -> list[tuple[str, AuthorizationRequest]]:
    """Each state of the resource, and the request about it.

    ``asked`` is the request without either: its own resource is not looked at.
    """

    if before is not None and not isinstance(before, Resource):
        raise TypeError("before must be the stored Resource, or None if the write creates it.")
    if not isinstance(after, Resource):
        raise TypeError(
            "after must be the Resource that the write makes. A delete makes none: decide it "
            "on the stored resource, with authorize()."
        )
    _check_free(asked)
    if before is None:
        if _named(changed):
            raise ValueError("A write that creates the resource changes nothing: omit changed.")
        return [(_WRITTEN, _written(asked, None, after))]
    return [(_STORED, _stored(asked, before)), (_WRITTEN, _written(asked, before, after, changed))]


def _stored(asked: AuthorizationRequest, before: Resource) -> AuthorizationRequest:
    """The question about a resource as it is stored, of which nothing is changed yet."""

    return _about(asked, before, before, ())


def _written(
    asked: AuthorizationRequest,
    before: Resource | None,
    after: Resource,
    changed: Collection[str] = (),
) -> AuthorizationRequest:
    """The question about what a write makes of a resource, or of nothing."""

    if before is None:
        return replace(asked, resource=after)
    if before.kind != after.kind:
        raise ValueError("before and after must be resources of one kind.")
    names = _named(changed) | _differences(before, after)
    if before.identifier != after.identifier:
        names |= {"id"}
    return _about(asked, before, after, names)


def _in_state(decision: Decision, state: str) -> Decision:
    """``decision``, whose metadata say which state of the resource it is about."""

    metadata = {**decision.metadata, "resource_state": state}
    return Decision(decision.effect, decision.reason, decision.policy, metadata)


def _about(
    asked: AuthorizationRequest, before: Resource, resource: Resource, changed: Collection[str]
) -> AuthorizationRequest:
    of_the_write = {_CHANGED: tuple(sorted(changed)), _PREVIOUS: before.attributes}
    return replace(
        asked, resource=resource, action_attributes={**asked.action_attributes, **of_the_write}
    )


def _check_free(asked: AuthorizationRequest) -> None:
    """Refuse action attributes that would pass for what a write says of itself."""

    for name in (_CHANGED, _PREVIOUS):
        if name in asked.action_attributes:
            raise ValueError(
                f"action_attributes has {name!r}, which the decision on a write sets itself."
            )


def _named(changed: object) -> frozenset[str]:
    if isinstance(changed, str) or not isinstance(changed, Collection):
        raise TypeError("changed must be a collection of names, not a string.")
    if not all(isinstance(name, str) and name for name in changed):
        raise TypeError("changed must contain only non-empty strings.")
    return frozenset(map(_plain_text, changed))


def _differences(before: Resource, after: Resource) -> frozenset[str]:
    """The attributes that are not the same in both, or only in one."""

    return frozenset(
        _plain_text(name)
        for name in {*before.attributes, *after.attributes}
        if not _is_same(before.attributes.get(name, MISSING), after.attributes.get(name, MISSING))
    )


def _is_same(stored: object, written: object) -> bool:
    if stored is written:
        return True
    try:
        return _equal(stored, written)
    except Exception:
        # What cannot be compared, such as NaN, may have changed.
        return False


# -- For the adapters that store what is decided -------------------------------

# How often a block decides what it stores, if that goes on to change.
_MOST_DECISIONS: Final = 20
_ENDLESS: Final = (
    "What the block stores changes with each decision on it, so that none of them is on what is "
    "stored. An audit sink, a policy or an event of the application changes it."
)


class _Refused(Exception):
    """Ends the transaction of a write. The denial is audited when that is over,
    so that a sink that writes to the same database keeps it."""

    def __init__(self, request: AuthorizationRequest, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.request, self.decision = request, decision


class _NotAudited(Exception):
    """Ends it because the decision to allow it could not be audited."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


def _decide_written(engine: AuthorizationEngine, requests: Iterable[AuthorizationRequest]) -> None:
    """Decide what a write has made of each of its resources, and audit that it may.

    Raises for the first that it may not store. Still in the transaction: what
    cannot be audited is not stored.
    """

    decided = []
    for request in requests:
        decision = engine._decide_state(request, _WRITTEN)
        if not decision.allowed:
            raise _Refused(request, decision)
        decided.append((request, decision))
    for request, decision in decided:
        recorded = engine._record(request, decision)
        if not recorded.allowed:
            raise _NotAudited(recorded)


def _are_alike(*told: Iterable[Iterable[AuthorizationRequest]]) -> bool:
    """Whether the policies are asked the same twice."""

    one, other = ([[request.to_dict() for request in part] for part in parts] for parts in told)
    return _alike(one, other)


def _not_decided(
    engine: AuthorizationEngine, asked: AuthorizationRequest, resource: Resource
) -> _Refused:
    """The refusal of a write that has stored an object which it was not decided for."""

    denial = Decision.deny("The write stored an object that nobody decided.", policy=_WRITE_POLICY)
    return _Refused(
        replace(asked, resource=resource), engine._annotate(_in_state(denial, _WRITTEN))
    )


def _alike(one: Any, other: Any) -> bool:
    """Equal, and of one type: to JSON, true is not 1."""

    if isinstance(one, dict) and isinstance(other, dict):
        return one.keys() == other.keys() and all(_alike(one[key], other[key]) for key in one)
    if isinstance(one, list | tuple) and isinstance(other, list | tuple):
        return len(one) == len(other) and all(map(_alike, one, other))
    if type(one) is not type(other):
        return False
    return bool(one == other) or bool(one != one and other != other)

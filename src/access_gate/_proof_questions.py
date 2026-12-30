"""What policies ask of a request, and what they make of the answers.

Internal to :mod:`access_gate.proofs`.

A decision depends on a request only through what the policies ask of it: is
this attribute equal to that one, does the subject have this role, is its
session trusted. Each of these is a *question* here, and each policy is a
*rule* that says which effect follows from which answers. Requests that have
the same answers are decided alike, so it is enough to look at one of them.
:mod:`access_gate._proof_requests` works out which requests there are to look at.

Nothing here answers a question. The comparison or the policy itself does, for
a real request.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import replace
from itertools import combinations, count
from typing import Any, Final, NamedTuple, cast

from .abac import (
    _BUILTIN_OPERATORS,
    _UNHASHABLE,
    MAX_COLLECTION_ITEMS,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    ConditionState,
    Literal,
    Not,
    OperatorRegistry,
    _exact_key,
    _frozen_builtin_registry,
    _is_ordinary_enum,
)
from .engine import AuthorizationEngine
from .policies import (
    SESSION_ASSURANCE_SCHEMA,
    AuthenticatedPolicy,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    RoleActionsPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)
from .request_schema import (
    _ANYTHING,
    RequestSchema,
    RequestSchemaPolicy,
    _Scope,
    _walk,
)
from .strategies import DenyOverrides
from .types import AuthorizationRequest, Decision, Effect, Subject, _as_text

_Ref = tuple[AttributeSource, str]

_ROLES: Final[_Ref] = (AttributeSource.SUBJECT, "roles")
_SUBJECT_ID: Final[_Ref] = (AttributeSource.SUBJECT, "id")
_AUTHENTICATED: Final[_Ref] = (AttributeSource.SUBJECT, "authenticated")
_ACTION_NAME: Final[_Ref] = (AttributeSource.ACTION, "name")
_RESOURCE_KIND: Final[_Ref] = (AttributeSource.RESOURCE, "kind")

_EQUALITY: Final = frozenset({"eq", "neq"})
_CONTAINS: Final = frozenset({"contains", "not_contains"})
_IN: Final = frozenset({"in", "not_in"})
_ORDERING: Final = frozenset({"gt", "gte", "lt", "lte"})
_EXISTENCE: Final = frozenset({"exists", "not_exists"})
# What a request carries under each source besides free-form attributes.
_FIXED: Final[Mapping[AttributeSource, frozenset[str]]] = {
    AttributeSource.SUBJECT: frozenset({"id", "authenticated", "roles"}),
    AttributeSource.RESOURCE: frozenset({"id", "kind"}),
    AttributeSource.ACTION: frozenset({"name"}),
}
# Policies that are known to abstain on an action outside their ``actions``.
_TARGETED: Final = (
    AttributePolicy,
    RolePolicy,
    RoleActionsPolicy,
    AuthenticatedPolicy,
    OwnerPolicy,
    TenantBoundaryPolicy,
    SessionAssurancePolicy,
    FunctionPolicy,
)

_BUILTINS: Final = _frozen_builtin_registry()

_MATCH: Final = ConditionState.MATCH
_NO_MATCH: Final = ConditionState.NO_MATCH
_INDETERMINATE: Final = ConditionState.INDETERMINATE


def _label(ref: _Ref) -> str:
    return f"{ref[0].value}.{ref[1]}"


def _advice(*constants: object) -> str:
    """What to do if one of them is a member of an ordinary enum, which is no value here."""

    members = any(_is_ordinary_enum(type(constant)) for constant in constants)
    return " Pass the value of an Enum member." if members else ""


def _key(value: object) -> object:
    """The same for two values if, and only if, a comparison finds them equal."""

    key = _exact_key(value)
    return ("object", id(value)) if key is _UNHASHABLE else key


_NULL: Final = _key(None)


# -- what follows from the answers ---------------------------------------------------------------

#: A condition as far as its outcome is known. A state when it is, the number of
#: the question that gives it, or ``("not", tree)``, ``("all", trees)`` and
#: ``("any", trees)``.
_Tree = object

_NEGATED: Final[Mapping[object, ConditionState]] = {
    _MATCH: _NO_MATCH,
    _NO_MATCH: _MATCH,
    _INDETERMINATE: _INDETERMINATE,
}


def _settle(tree: _Tree, answers: Mapping[int, object]) -> _Tree:
    """What is left of ``tree`` with these questions answered.

    As ``AllOf``, ``AnyOf`` and ``Not`` evaluate, whatever the order of their
    conditions: one that does not match settles ``AllOf``, one that does
    settles ``AnyOf``, and else one that is indeterminate makes them so.
    """

    kind = type(tree)
    if kind is int:
        return answers.get(cast(int, tree), tree)
    if kind is not tuple:
        return tree
    operation, parts = cast("tuple[str, Any]", tree)
    if operation == "not":
        inner = _settle(parts, answers)
        return _NEGATED[inner] if type(inner) is ConditionState else ("not", inner)
    decisive = _NO_MATCH if operation == "all" else _MATCH
    waiting: list[_Tree] = []
    unsure = False
    for part in parts:
        part = _settle(part, answers)
        if part is decisive:
            return decisive
        if part is _INDETERMINATE:
            unsure = True
        elif type(part) is not ConditionState:
            waiting.append(part)
    if not waiting:
        return _INDETERMINATE if unsure else _NEGATED[decisive]
    if unsure:
        waiting.append(_INDETERMINATE)
    return waiting[0] if len(waiting) == 1 else (operation, tuple(waiting))


def _possible(tree: _Tree, outcomes: Collection[object]) -> Collection[object]:
    """The outcomes ``tree`` can still have, and maybe others."""

    kind = type(tree)
    if kind is int:
        return outcomes
    if kind is not tuple:
        return (tree,)
    operation, parts = cast("tuple[str, Any]", tree)
    if operation == "not":
        return {_NEGATED[state] for state in _possible(parts, outcomes)}
    decisive = _NO_MATCH if operation == "all" else _MATCH
    each = [_possible(part, outcomes) for part in parts]
    found = {state for state in (decisive, _INDETERMINATE) if any(state in one for one in each)}
    if all(_NEGATED[decisive] in one for one in each):
        found.add(_NEGATED[decisive])
    return found


def _asked(tree: _Tree) -> Iterator[int]:
    """The questions in ``tree``."""

    if type(tree) is int:
        yield tree
    elif type(tree) is tuple:
        operation, parts = cast("tuple[str, Any]", tree)
        for part in (parts,) if operation == "not" else parts:
            yield from _asked(part)


class _Rule:
    """A policy: a condition on the answers, and the effect of each outcome."""

    __slots__ = ("effects", "tree")

    def __init__(self, tree: _Tree, effects: Mapping[object, Effect | None]) -> None:
        self.tree = tree
        self.effects = effects


def _miss(effect: MissEffect) -> Effect | None:
    return Effect.DENY if effect is MissEffect.DENY else None


#: Of something that has to be so, and denies when it is not.
_DEMANDED: Final[Mapping[object, Effect | None]] = {
    _MATCH: None,
    _NO_MATCH: Effect.DENY,
    _INDETERMINATE: Effect.DENY,
}


class _Waiting:
    """A policy that depends on questions which are still open."""

    __slots__ = ("can_deny", "effects", "questions", "tree")

    def __init__(
        self, tree: _Tree, effects: Mapping[object, Effect | None], can_deny: bool
    ) -> None:
        self.tree = tree
        self.effects = effects
        self.can_deny = can_deny
        self.questions = frozenset(_asked(tree))


#: What is known of an engine: its effect so far, and the policies that wait.
_Known = tuple[Effect | None, tuple[int, ...]]


class _Decisions:
    """What the policies make of the answers, as one question after the other is answered.

    What is known at a time is a *state*: of each engine the effect so far, and
    the policies that can still change it, with what is left of their
    conditions. Two states are the same one, with the same number, when no
    further answer can tell them apart. Whether the invariant applies is
    followed like an engine of its own, in which what is not fulfilled denies.
    """

    def __init__(self, applies: Sequence[_Rule], engines: Iterable[Sequence[_Rule]]) -> None:
        self._waiting: list[_Waiting] = []
        self._numbers: dict[object, int] = {}
        self._made: dict[tuple[int, int, object], Effect | int | None] = {}
        self._states: list[tuple[_Known, ...]] = []
        self._known: dict[tuple[_Known, ...], int] = {}
        self._after: dict[tuple[int, int, object], int] = {}
        #: Of each state the questions that matter in it.
        self.open: list[frozenset[int]] = []
        #: The questions that each policy depends on: first of what makes the
        #: invariant apply, then of the engines.
        self.reads: list[tuple[frozenset[int], ...]] = []
        begin = []
        for rules in (applies, *engines):
            found = [self._effect(_settle(rule.tree, {}), rule.effects) for rule in rules]
            begin.append(self._together(None, found))
            waiting = dict.fromkeys(number for number in found if type(number) is int)
            self.reads.append(tuple(self._waiting[number].questions for number in waiting))
        self.start = self._state(begin)

    def _effect(self, tree: _Tree, effects: Mapping[object, Effect | None]) -> Effect | int | None:
        """The effect of a policy with ``tree`` left to settle, or its number while it waits."""

        possible = {effects[outcome] for outcome in _possible(tree, effects)}
        if len(possible) == 1:
            return possible.pop()
        key = (tree, frozenset(effects.items()))
        number = self._numbers.get(key)
        if number is None:
            number = self._numbers[key] = len(self._waiting)
            self._waiting.append(_Waiting(tree, effects, Effect.DENY in possible))
        return number

    def _together(self, effect: Effect | None, policies: Iterable[Effect | int | None]) -> _Known:
        """What an engine makes of its policies: one that denies settles it."""

        waiting: set[int] = set()
        for found in policies:
            if type(found) is int:
                waiting.add(found)
            elif found is Effect.DENY:
                return Effect.DENY, ()
            elif found is Effect.ALLOW:
                effect = Effect.ALLOW
        if effect is Effect.ALLOW:
            waiting = {number for number in waiting if self._waiting[number].can_deny}
        return effect, tuple(sorted(waiting))

    def _state(self, engines: Iterable[_Known]) -> int:
        known = tuple(engines)
        if known[0][0] is Effect.DENY:
            known = ()  # The invariant does not apply, and nothing else matters.
        number = self._known.get(known)
        if number is None:
            number = self._known[known] = len(self._states)
            self._states.append(known)
            waiting = [self._waiting[each].questions for _, numbers in known for each in numbers]
            self.open.append(frozenset[int]().union(*waiting))
        return number

    def after(self, state: int, question: int, answer: object) -> int:
        """The state when ``question`` has this ``answer`` as well."""

        key = (state, question, answer)
        found = self._after.get(key)
        if found is None:
            found = state
            if question in self.open[state]:
                found = self._state(
                    self._together(
                        effect, [self._answered(number, question, answer) for number in waiting]
                    )
                    for effect, waiting in self._states[state]
                )
            self._after[key] = found
        return found

    def _answered(self, number: int, question: int, answer: object) -> Effect | int | None:
        waiting = self._waiting[number]
        if question not in waiting.questions:
            return number
        key = (number, question, answer)
        if key not in self._made:
            self._made[key] = self._effect(
                _settle(waiting.tree, {question: answer}), waiting.effects
            )
        return self._made[key]

    def effects(self, state: int) -> tuple[Effect, ...] | None:
        """What each engine decides, or ``None`` when the invariant does not apply."""

        known = self._states[state]
        return tuple(effect or Effect.DENY for effect, _ in known[1:]) if known else None


# -- questions -------------------------------------------------------------------------------------


class _Follower(NamedTuple):
    """How the answer to a question about lists comes about, item by item.

    The order of the items makes no difference to it, nor how many alike there
    are.
    """

    #: What is known before any item.
    start: object
    #: What one more item makes of that. It is given by its key, together with
    #: the lists that have it.
    step: Callable[[Any, object, Collection[_Ref]], object]
    #: Whether an item can make a difference.
    matters: Callable[[object], bool]
    #: What no further item can change, once it is known.
    final: object


def _any_item(item: object) -> bool:
    return True


def _has_any(container: _Ref, wanted: Collection[object]) -> _Follower:
    return _Follower(
        False,
        lambda found, item, held: found or (item in wanted and container in held),
        lambda item: item in wanted,
        True,
    )


def _has_all(container: _Ref, wanted: Collection[object]) -> _Follower:
    return _Follower(
        True,
        lambda so_far, item, held: so_far and (item not in wanted or container in held),
        lambda item: item in wanted,
        False,
    )


def _has_only(container: _Ref, allowed: Collection[object]) -> _Follower:
    return _Follower(
        True,
        lambda so_far, item, held: so_far and (item in allowed or container not in held),
        lambda item: item not in allowed,
        False,
    )


def _has_exactly(container: _Ref, named: Collection[object]) -> _Follower:
    """Which of the named items it has, and (as ``None``) whether it has another."""

    def step(found: frozenset[object], item: object, held: Collection[_Ref]) -> object:
        return found | {item if item in named else None} if container in held else found

    return _Follower(frozenset(), step, _any_item, frozenset({*named, None}))


def _share(left: _Ref, right: _Ref) -> _Follower:
    """0: nothing, 1: only a null, 2: something else."""

    def step(found: int, item: object, held: Collection[_Ref]) -> object:
        if left in held and right in held:
            return max(found, 1 if item == _NULL else 2)
        return found

    return _Follower(0, step, _any_item, 2)


def _within(inner: _Ref, outer: _Ref) -> _Follower:
    """0: all of it, 1: all of it, with a null, 2: not all of it."""

    def step(found: int, item: object, held: Collection[_Ref]) -> object:
        if inner not in held:
            return found
        return max(found, 2 if outer not in held else 1 if item == _NULL else 0)

    return _Follower(0, step, _any_item, 2)


def _covers(reached: Mapping[object, frozenset[str]]) -> _Follower:
    """The required roles that a role the subject has includes."""

    def step(found: frozenset[str], item: object, held: Collection[_Ref]) -> object:
        return found | reached.get(item, frozenset()) if _ROLES in held else found

    return _Follower(
        frozenset(),
        step,
        lambda item: item in reached,
        frozenset[str]().union(*reached.values()),
    )


class _Question:
    """Something that is asked of a request, and what the answer depends on."""

    __slots__ = (
        "ask",
        "bulk",
        "compared",
        "constants",
        "distinct",
        "follow",
        "index",
        "lists",
        "ordered",
        "refs",
        "textual",
    )

    def __init__(
        self,
        refs: Iterable[_Ref],
        ask: Callable[[AuthorizationRequest], object],
        *,
        constants: Iterable[object] = (),
        distinct: bool = False,
        ordered: bool = False,
        lists: Iterable[_Ref] = (),
        follow: Callable[[Mapping[_Ref, object]], _Follower] | None = None,
        bulk: bool = False,
        compared: tuple[_Ref, _Ref] | None = None,
        textual: bool = False,
    ) -> None:
        self.index = -1
        self.refs = tuple(dict.fromkeys(refs))
        self.ask = ask
        #: The values it knows the attributes by.
        self.constants = {_key(value): value for value in constants}
        #: Whether one of these can make another difference than the next one.
        self.distinct = distinct
        #: Whether it asks which of two numbers is greater.
        self.ordered = ordered
        #: The attributes that it reads as a list, and how these are followed.
        self.lists = frozenset(lists)
        self.follow = follow
        #: Whether it compares the items of two lists with each other, which is
        #: refused when that takes too long.
        self.bulk = bulk
        #: Two attributes that it compares with each other.
        self.compared = compared
        #: Whether it takes nothing but text, even of values that are equal.
        self.textual = textual


def _is_scalar(value: object) -> bool:
    kind = type(value)
    if kind is float:
        return not math.isnan(cast(float, value))
    return kind in (str, int, bool, type(None))


def _is_number(value: object) -> bool:
    if type(value) is float:
        return not math.isnan(value)
    return type(value) is int


def _is_nan(value: object) -> bool:
    return isinstance(value, float) and math.isnan(value)


def _members(value: object) -> list[object] | None:
    """The items of a constant that is used as a list, or ``None`` if it cannot be."""

    if isinstance(value, Mapping | tuple | frozenset) and len(value) <= MAX_COLLECTION_ITEMS:
        return list(value)
    return None


def _names(value: object) -> set[str]:
    """Every name inside a literal, at any depth, that a role could be."""

    found: set[str] = set()
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is str:
            if item:
                found.add(item)
        elif isinstance(item, Mapping):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, tuple | list | frozenset | set):
            pending.extend(item)
    return found


# -- the session's evidence ------------------------------------------------------------------------


class _Evidence:
    """What SessionArmor would say of a session, whoever's it is."""

    __slots__ = ("fields",)

    def __init__(self, fields: Mapping[str, object]) -> None:
        self.fields = fields

    def of(self, identifier: str) -> dict[str, object]:
        """The evidence of such a session of ``identifier``."""

        found = dict(self.fields)
        if found["status"] == "trusted":
            found["subject_identifier"] = identifier
            if found["impersonator"] == identifier:  # Nobody impersonates themselves.
                found["impersonator"] = f"not-{identifier}"
        return found


_NO_SESSION: Final = _Evidence(
    {
        "schema": SESSION_ASSURANCE_SCHEMA,
        "status": "unverified",
        "reason": "unauthenticated",
        "subject_identifier": None,
        "session_identifier": None,
        "established_at": None,
        "verified_at": None,
        "last_activity_at": None,
        "binding_factors": (),
        "claims_bound": False,
        "authentication": {},
        "impersonator": None,
        "impersonation_expires_at": None,
    }
)


def _evidence(
    established: float,
    verified: float,
    last_activity: float,
    factors: Sequence[str],
    claims_bound: bool,
    methods: Mapping[str, float],
    impersonated_until: float | None = None,
) -> _Evidence:
    return _Evidence(
        {
            "schema": SESSION_ASSURANCE_SCHEMA,
            "status": "trusted",
            "reason": "validated",
            "subject_identifier": None,
            "session_identifier": "a-session",
            "established_at": established,
            "verified_at": verified,
            "last_activity_at": last_activity,
            "binding_factors": tuple(factors),
            "claims_bound": claims_bound,
            "authentication": {name: methods[name] for name in sorted(methods)},
            "impersonator": None if impersonated_until is None else "an-impersonator",
            "impersonation_expires_at": impersonated_until,
        }
    )


def _best_session(policies: Sequence[SessionAssurancePolicy], now: float) -> _Evidence:
    """A session that began just now and has all that any of ``policies`` requires."""

    factors = sorted({name for policy in policies for name in policy.required_binding_factors})
    methods = {name for policy in policies for name in policy.required_authentication_methods}
    if any(policy.max_authentication_age is not None for policy in policies):
        methods = methods or {"pwd"}
    return _evidence(now, now, now, factors or ["user_agent"], True, dict.fromkeys(methods, now))


def _oldest(limits: Iterable[int | None], now: float, since: float) -> float:
    """The earliest time after ``since`` that is within all of ``limits``."""

    known = [limit for limit in limits if limit is not None]
    return max(since, now - min(known)) if known else since


def _least_sessions(
    policies: Sequence[SessionAssurancePolicy], now: float, named: Collection[str] = ()
) -> list[_Evidence]:
    """Sessions that ``policies`` only just accept, if they accept any.

    Whatever a policy can ask about, another session that they accept is no
    worse in it than one of these is: it is as new and as recently verified, it
    has the same factors and methods, and its times are no further apart than
    the clocks may be. So who accepts all of these accepts that one too, and
    where two engines differ one of these shows it.

    ``named`` are the factors and methods that a policy knows by name. Where
    any will do, these sessions have one that is not among them.
    """

    unnamed = next(name for name in map("another-{}".format, count(1)) if name not in named)
    factors = sorted({name for policy in policies for name in policy.required_binding_factors})
    if not factors and any(policy.require_binding for policy in policies):
        factors = [unnamed]
    skew = min(policy.clock_skew for policy in policies)
    established = _oldest((policy.max_session_age for policy in policies), now, 0.0)
    # The last activity is not before the one nor after the other, but for the skew.
    verified = _oldest(
        (policy.max_verification_age for policy in policies),
        now,
        max(0.0, established - 2 * skew),
    )

    def session(methods: Mapping[str, float], impersonated_until: float | None = None) -> _Evidence:
        claims_bound = any(policy.require_claim_binding for policy in policies)
        return _evidence(
            established,
            verified,
            verified + skew,
            factors,
            claims_bound,
            methods,
            impersonated_until,
        )

    asking = [
        policy
        for policy in policies
        if policy.required_authentication_methods or policy.max_authentication_age is not None
    ]
    if not asking:
        return [session({}), session({}, now)]
    # An impersonated session proves nothing of the user's: none is accepted.
    skew_of_methods = min(policy.clock_skew for policy in asking)
    since = max(0.0, established - skew_of_methods)
    proven = {
        name: _oldest(
            (
                other.max_authentication_age
                for other in asking
                if name in other.required_authentication_methods
            ),
            now,
            since,
        )
        for policy in asking
        for name in policy.required_authentication_methods
    }
    # A policy that names no method takes any.
    recent = [
        policy.max_authentication_age
        for policy in asking
        if policy.max_authentication_age is not None and not policy.required_authentication_methods
    ]
    if recent and not any(now - when <= min(recent) for when in proven.values()):
        proven[unnamed] = _oldest(recent, now, since)
    # No method is proven after the session was verified, but for the skew.
    verified = max(verified, max(proven.values()) - skew_of_methods)
    latest = dict.fromkeys(proven, verified + skew_of_methods)
    return [session(proven), session(latest)]


class _Clocks:
    """Stops each clock once, so that a session policy always says the same of a session."""

    __slots__ = ("_stopped", "_times")

    def __init__(self) -> None:
        self._stopped: list[tuple[object, Callable[[], float]]] = []
        self._times: list[float] = []

    def at_rest(self, policy: object) -> object:
        """``policy``, with a clock that stands still if it has one."""

        if type(policy) is not SessionAssurancePolicy:
            return policy
        clock = policy.clock
        for known, stopped in self._stopped:
            if known is clock or known == clock:
                return replace(policy, clock=stopped)
        at_rest = self._stop(clock)
        self._stopped.append((clock, at_rest))
        return replace(policy, clock=at_rest)

    def _stop(self, clock: Callable[[], float]) -> Callable[[], float]:
        try:
            now = clock()
        except Exception:
            return lambda: clock()  # Asked again it fails the policy as well.
        if _is_number(now):
            # Two clocks that are read one after the other show the same time.
            same = [time for time in self._times if abs(time - now) < 1]
            if same:
                now = same[0]
            else:
                self._times.append(now)
        return lambda: now


# -- reading the policies --------------------------------------------------------------------------


class _Group:
    """Attributes that questions read together, with these questions."""

    __slots__ = ("constants", "lists", "ordered", "questions", "refs", "textual")

    def __init__(self, refs: list[_Ref], questions: list[_Question]) -> None:
        self.refs = refs
        self.questions = questions
        self.lists = frozenset(ref for question in questions for ref in question.lists)
        self.ordered = any(question.ordered for question in questions)
        self.textual = any(question.textual for question in questions)
        self.constants: dict[object, object] = {}
        if _SUBJECT_ID in refs:
            # No question needs it. It is what a subject that is not signed in
            # has in an application, and so what a counterexample should show.
            self.constants[_key("")] = ""
        for question in questions:
            self.constants.update(question.constants)


class _World:
    """All that some policies and an invariant ask of the requests for one action."""

    def __init__(self, schema: RequestSchema, action: str | None) -> None:
        self.schema = schema
        #: ``None`` for every action: to learn which names there are.
        self.action = action
        self.questions: list[_Question] = []
        self._known: dict[object, int] = {}
        #: The attributes that are read, whether or not a question is asked of them.
        self.refs: dict[_Ref, None] = {}
        #: The policies of each engine.
        self.engines: list[list[_Rule]] = []
        #: What has to match for the invariant to apply to a request, as
        #: policies that deny when it does not.
        self.applies: list[_Rule] = []
        self.actions: set[str] = set()
        self._sessions: dict[tuple[SessionAssurancePolicy, ...], int] = {}
        self.limits: dict[str, None] = {}
        self.assumptions: dict[str, None] = {}
        self._grouped: list[_Group] | None = None
        self._evidence: dict[_Ref, list[_Evidence]] | None = None

    def limit(self, text: str) -> None:
        self.limits.setdefault(text)

    def _ask(self, key: object, question: _Question) -> int:
        """The number of the question. Asked twice it is one."""

        known = self._known.get(key)
        if known is None:
            known = self._known[key] = question.index = len(self.questions)
            self.questions.append(question)
            for ref in question.refs:
                self.refs.setdefault(ref)
        return known

    def _constant(self, ask: Callable[[AuthorizationRequest], object]) -> object:
        """The answer to a question that has the same one for every request."""

        return ask(AuthorizationRequest(Subject("anyone"), self.action or "anything"))

    def names_in_use(self) -> set[str]:
        """Text that a policy, the invariant or the schema tells from other text."""

        found = {
            value
            for question in self.questions
            for value in question.constants.values()
            if isinstance(value, str)
        }
        return found | self.actions | _names(self.schema._document)

    def read_engine(
        self,
        engine: AuthorizationEngine,
        policies: Iterable[object],
        actions: Collection[str] | None,
    ) -> None:
        """Read the ``policies`` of ``engine`` that are asked about one of ``actions``."""

        if type(engine) is not AuthorizationEngine:
            self.limit(f"The engine is a {type(engine).__name__}, which may decide differently.")
        if type(engine._strategy) is not DenyOverrides:
            self.limit(
                f"The decision strategy is a {type(engine._strategy).__name__}: only "
                "deny-overrides is analysed."
            )
        rules: list[_Rule] = []
        sessions: list[SessionAssurancePolicy] = []
        for policy in policies:
            targets = getattr(policy, "actions", None)
            if (
                actions is not None
                and type(policy) in _TARGETED
                and isinstance(targets, frozenset)
                and targets.isdisjoint(actions)
            ):
                continue  # Never asked about an action the invariant covers.
            if isinstance(targets, frozenset):
                self.actions.update(action for action in targets if isinstance(action, str))
            if type(policy) is SessionAssurancePolicy:
                sessions.append(policy)
            else:
                rule = self._policy(policy)
                if rule is not None:
                    rules.append(rule)
        accepted = self._all_accept(tuple(sessions))
        if accepted is not None:
            rules.append(_Rule(accepted, _DEMANDED))
        self.engines.append(rules)

    def read_invariant(self, condition: object | None, where: str, trusted_session: bool) -> None:
        """Read when the invariant applies. After the engine: its sessions count."""

        if condition is not None:
            self.applies.append(_Rule(self.condition(condition, _BUILTINS, where), _DEMANDED))
        if trusted_session:
            self.applies += [_Rule(accepted, _DEMANDED) for accepted in self._sessions.values()]

    def trusts(self, request: AuthorizationRequest) -> bool:
        """Whether every session policy accepts the session of ``request``."""

        return all(
            self.questions[known].ask(request) is _MATCH for known in self._sessions.values()
        )

    def _policy(self, policy: object) -> _Rule | None:
        kind = type(policy)
        name = _as_text(getattr(policy, "name", kind.__name__))
        where = f"Policy {name!r}"
        if kind is RequestSchemaPolicy:
            checking = cast(RequestSchemaPolicy, policy)
            if checking.enforce and checking.schema != self.schema:
                self.limit(f"{where} denies by a request schema that is not this one.")
            return None  # It has nothing to say about a request that conforms.
        if kind is AttributePolicy:
            attribute = cast(AttributePolicy, policy)
            return _Rule(
                self.condition(attribute.condition, attribute.operators, where),
                {
                    _MATCH: attribute.match_effect,
                    _NO_MATCH: _miss(attribute.on_no_match),
                    _INDETERMINATE: _miss(attribute.on_indeterminate),
                },
            )
        if kind is RolePolicy:
            role = cast(RolePolicy, policy)
            return self._role_policy(role, role.required_roles, all_of_them=role.require_all)
        if kind is RoleActionsPolicy:
            grants = cast(RoleActionsPolicy, policy)
            # A world of every action only has to know which roles there are.
            named = frozenset(grants.grants)
            having = named if self.action is None else grants._roles.get(self.action)
            return None if having is None else self._role_policy(grants, having)
        if kind is AuthenticatedPolicy:
            signed_in = cast(AuthenticatedPolicy, policy)
            return self._decides(policy, _Question([_AUTHENTICATED], _effect_of(signed_in)))
        if kind is OwnerPolicy:
            owner = cast(OwnerPolicy, policy)
            return self._text_policy(
                owner,
                where,
                (AttributeSource.RESOURCE, f"attributes.{owner.owner_attribute}"),
                _SUBJECT_ID,
            )
        if kind is TenantBoundaryPolicy:
            tenant = cast(TenantBoundaryPolicy, policy)
            return self._text_policy(
                tenant,
                where,
                (AttributeSource.RESOURCE, f"attributes.{tenant.resource_attribute}"),
                (AttributeSource.SUBJECT, f"attributes.{tenant.subject_attribute}"),
            )
        self.limit(
            f"{where} is a {kind.__name__}, whose decision is not worked out for every request."
        )
        return None

    def _decides(self, policy: object, question: _Question) -> _Rule:
        """A policy that answers a question of its own with its effect."""

        miss = getattr(policy, "on_miss", MissEffect.DENY)
        effects: dict[object, Effect | None] = {
            Effect.ALLOW: Effect.ALLOW,
            Effect.DENY: Effect.DENY,
        }
        if type(policy) is TenantBoundaryPolicy:
            effects = {None: None, Effect.DENY: Effect.DENY}
        elif miss is MissEffect.ABSTAIN:
            effects = {Effect.ALLOW: Effect.ALLOW, None: None}
        return _Rule(self._ask(("policy", policy), question), effects)

    def _text_policy(
        self, policy: OwnerPolicy | TenantBoundaryPolicy, where: str, held: _Ref, own: _Ref
    ) -> _Rule | None:
        """A policy that compares an attribute of the resource with one of the subject."""

        if held[1].count(".") > 1 or own[1].count(".") > 1:
            self.limit(f"{where} reads an attribute with a dot in its name.")
            return None
        refs = [own, held]
        if own == _SUBJECT_ID:
            refs.append(_AUTHENTICATED)
        return self._decides(
            policy,
            _Question(refs, _effect_of(policy), constants=("",), textual=True),
        )

    def _role_policy(
        self,
        policy: RolePolicy | RoleActionsPolicy,
        required: frozenset[str],
        *,
        all_of_them: bool = False,
    ) -> _Rule:
        hierarchy = policy.hierarchy
        # The roles that have a part in it, and which of the required ones each includes.
        reached = {name: frozenset({name}) for name in sorted(required)}
        if hierarchy is not None:
            for name in sorted(required | hierarchy.roles):
                found = hierarchy.expand({name}) & required
                if found:
                    reached[name] = found
        if not all_of_them:
            follow = _has_any(_ROLES, frozenset(map(_key, reached)))
        elif all(found == {name} for name, found in reached.items()):
            follow = _has_all(_ROLES, frozenset(map(_key, reached)))
        else:
            follow = _covers({_key(name): found for name, found in reached.items()})
        return self._decides(
            policy,
            _Question(
                [_ROLES],
                _effect_of(policy),
                constants=reached,
                distinct=True,
                lists=[_ROLES],
                follow=lambda chosen: follow,
            ),
        )

    def _all_accept(self, policies: tuple[SessionAssurancePolicy, ...]) -> int | None:
        """Whether all session policies of an engine accept the session: one question.

        They never allow, and one of them that denies settles the decision,
        whichever it is.
        """

        if not policies:
            return None
        keys = sorted({policy.context_key for policy in policies})
        if any("." in key for key in keys):
            self.limit("A session policy reads its evidence from a name with a dot in it.")

        def ask(request: AuthorizationRequest) -> object:
            try:
                accepted = all(policy.evaluate(request) is None for policy in policies)
            except Exception:  # Of a clock: noted as a limit when sessions are made for it.
                accepted = False
            return _MATCH if accepted else _NO_MATCH

        refs = [_AUTHENTICATED, _SUBJECT_ID, *((AttributeSource.CONTEXT, key) for key in keys)]
        known = self._ask(("sessions", policies), _Question(refs, ask))
        self._sessions[policies] = known
        return known

    # -- conditions ----------------------------------------------------------------------------

    def condition(self, condition: object, operators: OperatorRegistry, where: str) -> _Tree:
        # Exact types only: a subclass may evaluate differently.
        kind = type(condition)
        if kind is Comparison:
            return self._comparison(cast(Comparison, condition), operators, where)
        if kind is Not:
            return ("not", self.condition(cast(Not, condition).condition, operators, where))
        if kind is AllOf or kind is AnyOf:
            children = cast("AllOf | AnyOf", condition).conditions
            return (
                "all" if kind is AllOf else "any",
                tuple(self.condition(child, operators, where) for child in children),
            )
        self.limit(
            f"{where} holds a condition of type {kind.__name__}, whose result is "
            "not worked out for every request."
        )
        return _INDETERMINATE

    def _operand(self, operand: object, where: str) -> _Ref | Literal | None:
        if type(operand) is Literal:
            return operand
        if type(operand) is AttributeRef:
            ref = (operand.source, operand.path)
            if ref == _ACTION_NAME and self.action is not None:
                return Literal(self.action)  # The same in all these requests.
            return ref
        self.limit(
            f"{where} compares an operand of type {type(operand).__name__}, which is "
            "not worked out for every request."
        )
        return None

    def _comparison(self, comparison: Comparison, operators: OperatorRegistry, where: str) -> _Tree:
        operator = comparison.operator
        left = self._operand(comparison.left, where)
        right = None if comparison.right is None else self._operand(comparison.right, where)
        if left is None or (right is None and operator not in _EXISTENCE):
            return _INDETERMINATE  # With a limit, so nothing rests on it.
        if operator not in _EXISTENCE:
            if not operators.contains(operator):
                return _INDETERMINATE  # For every request.
            if operators._operators.get(operator) is not _BUILTIN_OPERATORS.get(operator):
                self.limit(f"{where} uses the custom operator {operator!r}.")
                return _INDETERMINATE

        def ask(request: AuthorizationRequest) -> object:
            return comparison.evaluate(request, _BUILTINS).state

        key = (
            operator,
            *(
                ("constant", _key(side.value)) if isinstance(side, Literal) else side
                for side in (left, right)
            ),
        )
        known = self._known.get(key)
        if known is not None:
            return known
        question = self._question(operator, left, right, ask, where)
        return question if isinstance(question, ConditionState) else self._ask(key, question)

    def _question(
        self,
        operator: str,
        left: _Ref | Literal,
        right: _Ref | Literal | None,
        ask: Callable[[AuthorizationRequest], object],
        where: str,
    ) -> _Question | ConditionState:
        """What a comparison asks, or its state when that is the same for every request."""

        sides = [side for side in (left, right) if side is not None]
        refs = [side for side in sides if not isinstance(side, Literal)]
        constants = [side.value for side in sides if isinstance(side, Literal)]
        if not refs:
            return cast(ConditionState, self._constant(ask))
        if operator in _EXISTENCE:
            return _Question(refs, ask)
        both = cast("tuple[_Ref | Literal, _Ref | Literal]", tuple(sides))
        if operator in _ORDERING:
            # Roles are no number, and nothing else is ordered.
            if _ROLES in refs or not all(map(_is_number, constants)):
                return _INDETERMINATE
            return _Question(refs, ask, constants=constants, ordered=True)
        if operator in _EQUALITY:
            return self._equality(refs, constants, ask, where)
        if operator in _CONTAINS:
            return self._membership(both[0], both[1], ask, where)
        if operator in _IN:
            return self._membership(both[1], both[0], ask, where)
        return self._two_lists(operator, both, ask, where)

    def _whole_roles(
        self, constant: object, ask: Callable[[AuthorizationRequest], object]
    ) -> _Question:
        """A question about the roles that takes them together, as one value.

        A subject's roles are a set of names, so the answer depends on nothing
        but which of the names in the constant they are.
        """

        names = sorted(_names(constant))
        follow = _has_exactly(_ROLES, frozenset(map(_key, names)))
        return _Question(
            [_ROLES],
            ask,
            constants=names,
            distinct=True,
            lists=[_ROLES],
            follow=lambda chosen: follow,
        )

    def _equality(
        self,
        refs: list[_Ref],
        constants: list[object],
        ask: Callable[[AuthorizationRequest], object],
        where: str,
    ) -> _Question | ConditionState:
        if constants:
            ((ref,), (value,)) = refs, constants
            if ref == _ROLES:
                return self._whole_roles(value, ask)
            if _is_nan(value):
                return _INDETERMINATE
            if not _is_scalar(value):
                self.limit(
                    f"{where} compares {_label(ref)} with a value that is not a single value."
                    + _advice(value)
                )
                return _INDETERMINATE
            return _Question(refs, ask, constants=[value])
        left, right = refs
        if _ROLES in refs:
            self.limit(
                f"{where} compares {_label(left)} with {_label(right)}: the roles are taken as "
                "one value."
            )
            return _INDETERMINATE
        return _Question(refs, ask, compared=(left, right))

    def _membership(
        self,
        container: _Ref | Literal,
        member: _Ref | Literal,
        ask: Callable[[AuthorizationRequest], object],
        where: str,
    ) -> _Question | ConditionState:
        if isinstance(container, Literal):
            looked_for = cast(_Ref, member)
            members = _members(container.value)
            if members is None or any(map(_is_nan, members)):
                return _INDETERMINATE
            if looked_for == _ROLES:
                return self._whole_roles(container.value, ask)
            if not all(map(_is_scalar, members)):
                self.limit(
                    f"{where} looks for {_label(looked_for)} in something other than a list of "
                    "values." + _advice(*members)
                )
                return _INDETERMINATE
            return _Question([looked_for], ask, constants=members)
        if isinstance(member, Literal):
            value = member.value
            if _is_nan(value):
                return _INDETERMINATE
            if container == _ROLES and type(value) is not str:
                return self._whole_roles(value, ask)
            if not _is_scalar(value):
                self.limit(
                    f"{where} looks for something other than a single value in {_label(container)}."
                    + _advice(value)
                )
                return _INDETERMINATE
            follow = _has_any(container, frozenset({_key(value)}))
            return _Question(
                [container],
                ask,
                constants=[value],
                lists=[container],
                follow=lambda chosen: follow,
            )
        if member == _ROLES or container == member:
            self.limit(
                f"{where} looks for {_label(member)} in {_label(container)}: a list inside a "
                "list is not analysed."
            )
            return _INDETERMINATE
        return _Question(
            [container, member],
            ask,
            lists=[container],
            follow=lambda chosen: _has_any(container, frozenset({_key(chosen.get(member))})),
            compared=(container, member),
        )

    def _two_lists(
        self,
        operator: str,
        sides: tuple[_Ref | Literal, _Ref | Literal],
        ask: Callable[[AuthorizationRequest], object],
        where: str,
    ) -> _Question | ConditionState:
        left, right = reversed(sides) if operator == "superset_of" else sides
        # From here on it is whether they intersect, or whether the left one is
        # a subset of the right one.
        if not isinstance(left, Literal) and not isinstance(right, Literal):
            both = _share(left, right) if operator == "intersects" else _within(left, right)
            return _Question(
                [left, right],
                ask,
                lists=[left, right],
                follow=lambda chosen: both,
                bulk=True,
                compared=(left, right),
            )
        ref = cast(_Ref, right if isinstance(left, Literal) else left)
        members = _members(cast(Literal, left if isinstance(left, Literal) else right).value)
        if members is None or any(map(_is_nan, members)):
            return _INDETERMINATE
        if ref != _ROLES and not all(map(_is_scalar, members)):
            self.limit(
                f"{where} compares {_label(ref)} with something other than a list of values."
                + _advice(*members)
            )
            return _INDETERMINATE
        known = frozenset(map(_key, members))
        if operator == "intersects":
            follow = _has_any(ref, known)
        elif isinstance(left, Literal):
            follow = _has_all(ref, known)
        else:
            follow = _has_only(ref, known)
        return _Question(
            [ref],
            ask,
            constants=members,
            lists=[ref],
            follow=lambda chosen: follow,
            bulk=True,
        )

    # -- all of them together ------------------------------------------------------------------

    def settle(self) -> None:
        """Note what the requests that are built cannot stand for."""

        by_source: dict[AttributeSource, list[str]] = {}
        for source, path in self.refs:
            by_source.setdefault(source, []).append(path)
            if path == "attributes" and source is not AttributeSource.CONTEXT:
                self.limit(f"{source.value}.attributes is read as one value.")
        for source, paths in by_source.items():
            for shorter, longer in combinations(sorted(paths, key=len), 2):
                if longer.startswith(shorter + ".") and not (
                    source is not AttributeSource.CONTEXT and shorter in _FIXED[source]
                ):
                    self.limit(
                        f"{source.value}.{shorter} and {source.value}.{longer} are both "
                        "read: one lies inside the other."
                    )

    def evidence(self) -> dict[_Ref, list[_Evidence]]:
        """Sessions for each set of answers the session policies can give, by where they look.

        These are the policies of one engine or of two, not of more.
        """

        if self._evidence is not None:
            return self._evidence
        self._evidence = {}
        named = {
            name
            for each in self._sessions
            for policy in each
            for name in policy.required_binding_factors | policy.required_authentication_methods
        }
        for key in sorted({policy.context_key for each in self._sessions for policy in each}):
            # Of each engine, those that look here.
            reading = [
                chosen
                for policies in self._sessions
                if (chosen := [policy for policy in policies if policy.context_key == key])
            ]
            everyone = [policy for policies in reading for policy in policies]
            found: list[_Evidence] = []
            try:
                now = float(everyone[0].clock())
                if any(policy.clock() != now for policy in everyone):
                    self.limit("The clocks of the session policies show different times.")
                found.append(_best_session(everyone, now))
                self._accepts(everyone, found)
                for policies in reading if len(reading) > 1 else ():
                    # What one engine accepts, and the other one may not.
                    least = _least_sessions(policies, now, named)
                    self._accepts(policies, least)
                    found += least
            except Exception as error:
                self.limit(f"The clock of a session policy raised {type(error).__name__}.")
            self._evidence[AttributeSource.CONTEXT, key] = [*found, _NO_SESSION]
        return self._evidence

    def _accepts(
        self, policies: Sequence[SessionAssurancePolicy], sessions: Sequence[_Evidence]
    ) -> None:
        """Note when ``policies`` accept none of ``sessions``, which were made for them."""

        for session in sessions:
            subject = Subject("someone")
            request = AuthorizationRequest(
                subject,
                self.action or "anything",
                context={policies[0].context_key: session.of(subject.identifier)},
            )
            if all(policy.evaluate(request) is None for policy in policies):
                return
        names = ", ".join(repr(policy.name) for policy in policies)
        self.limit(f"No session was found that satisfies {names}.")

    def groups(self) -> list[_Group]:
        """The attributes that questions read together, and the rest one by one."""

        if self._grouped is not None:
            return self._grouped
        refs = dict(self.refs)
        if _SUBJECT_ID in refs:
            # Only that of a subject that is not authenticated can be empty.
            refs.setdefault(_AUTHENTICATED)
        parent: dict[_Ref, _Ref] = {ref: ref for ref in refs}

        def find(ref: _Ref) -> _Ref:
            while parent[ref] != ref:
                parent[ref] = parent[parent[ref]]
                ref = parent[ref]
            return ref

        for question in self.questions:
            for ref in question.refs[1:]:
                parent[find(ref)] = find(question.refs[0])
        members: dict[_Ref, list[_Ref]] = {}
        for ref in refs:
            members.setdefault(find(ref), []).append(ref)
        asked: dict[_Ref, list[_Question]] = {}
        for question in self.questions:
            asked.setdefault(find(question.refs[0]), []).append(question)
        self._grouped = [_Group(held, asked.get(root, [])) for root, held in members.items()]
        return self._grouped

    def _values_beside(self, ref: _Ref, scope: _Scope) -> Iterator[object]:
        """What the policies know ``ref`` by, and what the attributes beside it can be."""

        for group in self.groups():
            if ref in group.refs:
                yield from group.constants.values()
                for other in group.refs:
                    if other != ref:
                        for declared in scope.find(*other).declared:
                            yield from declared.values or ()
                            yield from (declared.items or _ANYTHING).values or ()

    def every_action(self, fresh: Callable[[], str]) -> tuple[list[str], list[str]]:
        """Every action that is named somewhere, and those that stand for the others."""

        beside = self._values_beside(_ACTION_NAME, self.schema._scope())
        named = {value for value in beside if type(value) is str and value} | self.actions
        described = self.schema._actions
        if described is None:
            return sorted(named), [fresh()]
        others: list[str] = []
        for action in sorted(described.keys() - named):
            # Of the actions with the same requests, one stands for all.
            if not any(described[action] == described[other] for other in others):
                others.append(action)
        return sorted(named & described.keys()), others

    def scopes(self) -> list[_Scope]:
        """The requests there are for the action, by what their resource can be.

        Of the resource kinds that look the same to the policies there is one.
        """

        schema, action = self.schema, cast(str, self.action)
        if schema.actions is not None and action not in schema.actions:
            return []
        scope = schema._scope(frozenset({action}))
        kinds: Collection[str | None] | None = scope.kinds
        if kinds is None:
            if schema.resource_kinds is None:
                return [scope]
            kinds = [None, *schema.resource_kinds]
        told_apart = {_key(value) for value in self._values_beside(_RESOURCE_KIND, scope)}
        found: list[_Scope] = []
        looks: list[object] = []
        for kind in sorted(kinds, key=lambda kind: (kind is not None, kind or "")):
            at = scope.at(kind)
            look: list[object] = [self._look(at)]
            if _RESOURCE_KIND in self.refs:
                look.append(kind if kind is None or _key(kind) in told_apart else ...)
            if look not in looks:
                looks.append(look)
                found.append(at)
        return found

    def _look(self, scope: _Scope) -> list[object]:
        """What the policies can see of the resources in ``scope``, but for their kind."""

        roots = scope.roots(AttributeSource.RESOURCE)
        found: list[object] = []
        for source, path in self.refs:
            if source is AttributeSource.RESOURCE and path != "kind":
                # All the attributes together, of which most are not read, are
                # one kind's own.
                first, *rest = path.split(".")
                found += [
                    _walk(roots, [first, *rest[:length]]).declared
                    for length in range(min(len(rest), 1), len(rest) + 1)
                ]
        return found


def _effect_of(
    policy: AuthenticatedPolicy
    | OwnerPolicy
    | RoleActionsPolicy
    | RolePolicy
    | TenantBoundaryPolicy,
) -> Callable[[AuthorizationRequest], object]:
    def ask(request: AuthorizationRequest) -> object:
        decision: Decision | None = policy.evaluate(request)
        return None if decision is None else decision.effect

    return ask

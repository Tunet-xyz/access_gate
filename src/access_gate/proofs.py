"""Prove a rule about a policy set for every request, or show the request that breaks it.

An :class:`Invariant` states something that must always hold: "nobody without
the role ``admin`` is ever allowed ``document:delete``", "a suspended account
is denied everything". :func:`prove` answers for each one:

``proved``
    No request can break it.
``violated``
    Here is a request that breaks it: a real one, decided by the engine.
``unknown``
    No request that was tried breaks it, but the policies contain something
    whose behaviour cannot be worked out for every request, so nothing is
    claimed.

How it works. The policies carry no expression language, so a decision can
only depend on a request through what the policies ask of it: is this
attribute equal to that one, does the subject have this role, is its session
trusted. Requests with the same answers are decided alike. So the attributes
are given every value that a question can tell from the others, each policy
says what it makes of the answers, and one request is kept for every outcome
there can be. The engine decides these requests, so a counterexample is always
real.

"Proved" needs more: that every request there could be is decided like one of
the requests that were kept. That holds for the policies and comparisons listed
in ``docs/policy-proofs.md``, and for nothing else. A custom condition, a
custom operator, a Python policy with logic of its own, a decision strategy
other than deny-overrides: each makes the answer ``unknown``, never ``proved``.

Without more to go by, "every request" includes those the application never
makes: a document without an owner, a level that is text. With a
:class:`~access_gate.RequestSchema` only requests that conform to it are
built, and each of them is complete: it has everything the schema requires.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import islice
from types import EllipsisType
from typing import Final, NamedTuple, NoReturn, cast

from ._proof_questions import _BUILTINS, _Clocks, _World
from ._proof_requests import _fresh, _Requests
from .abac import (
    Condition,
    ConditionState,
    PolicySchemaError,
    _condition,
    condition_from_dict,
)
from .engine import AuthorizationEngine
from .protocols import Policy
from .request_schema import (
    _NO_SCHEMA,
    RequestSchema,
    RequestSchemaPolicy,
    SchemaViolation,
)
from .types import AuthorizationRequest, Decision, Effect, _plain_text

INVARIANT_SCHEMA_VERSION: Final = "access_gate.invariants.v1"
DEFAULT_MAX_REQUESTS: Final = 50_000
MAX_INVARIANTS: Final = 1_000

PROVED: Final = "proved"
VIOLATED: Final = "violated"
UNKNOWN: Final = "unknown"

_CONFORMING_ASSUMED: Final = (
    "Requests that do not conform to the request schema are left out: a RequestSchemaPolicy "
    "in the engine denies them."
)
_CONFORMING_DENIED: Final = (
    "Requests that do not conform to the request schema are left out: the engine denies them."
)
_DISAGREEMENT: Final = (
    "The engine decided a request differently than its policies were worked out to. That is a "
    "fault of this analysis, which proves nothing here."
)
# How many items of a list are shown. A list can be too long to be compared.
_SHOWN_ITEMS: Final = 100


class InvariantError(ValueError):
    """An invariant document is not valid."""


@dataclass(frozen=True, slots=True, init=False)
class Invariant:
    """Something that must hold for every request.

    ``expect`` is the decision every request it applies to must get. It
    applies to a request whose action is in ``actions`` (every action when
    ``None``) and for which ``when`` matches (every such request when
    ``None``). A ``when`` that cannot be evaluated for a request, because an
    attribute it reads is absent, does not match it: say so with ``exists``
    or ``not_exists`` when absence should be covered too.

    With ``trusted_session`` it applies only to requests whose session every
    :class:`~access_gate.SessionAssurancePolicy` for the action accepts. Use
    it to say what a trusted session is allowed; what is denied is worth
    stating for every session.
    """

    name: str
    expect: Effect
    actions: frozenset[str] | None
    when: Condition | None
    trusted_session: bool

    def __init__(
        self,
        name: str,
        *,
        expect: Effect | str,
        actions: Collection[str] | None = None,
        when: Condition | None = None,
        trusted_session: bool = False,
    ) -> None:
        if not isinstance(name, str) or not name or len(name) > 256:
            raise InvariantError("an invariant needs a name of 1 to 256 characters.")
        try:
            effect = expect if isinstance(expect, Effect) else Effect(expect)
        except ValueError:
            raise InvariantError("expect must be 'allow' or 'deny'.") from None
        if isinstance(actions, str):
            raise InvariantError("actions must be a collection of names, not a string.")
        chosen = None if actions is None else frozenset(actions)
        if chosen is not None and (
            not chosen or not all(isinstance(action, str) and action for action in chosen)
        ):
            raise InvariantError("actions must hold at least one non-empty name when given.")
        if chosen is not None:
            chosen = frozenset(map(_plain_text, chosen))
        if when is not None:
            try:
                _condition(when, "when takes a condition")
            except TypeError as error:
                raise InvariantError(str(error)) from None
        if not isinstance(trusted_session, bool):
            raise InvariantError("trusted_session must be true or false.")
        object.__setattr__(self, "name", _plain_text(name))
        object.__setattr__(self, "expect", effect)
        object.__setattr__(self, "actions", chosen)
        object.__setattr__(self, "when", when)
        object.__setattr__(self, "trusted_session", trusted_session)

    def to_dict(self) -> dict[str, object]:
        document: dict[str, object] = {
            "name": self.name,
            "expect": self.expect.value,
            "actions": None if self.actions is None else sorted(self.actions),
            "when": None if self.when is None else self.when.to_dict(),
        }
        if self.trusted_session:
            document["trusted_session"] = True
        return document

    @classmethod
    def from_dict(cls, document: Mapping[str, object]) -> Invariant:
        if not isinstance(document, Mapping):
            raise InvariantError("an invariant must be an object.")
        unknown = set(document) - {
            "name",
            "expect",
            "actions",
            "when",
            "trusted_session",
            "description",
        }
        if unknown:
            raise InvariantError(f"unknown invariant fields: {sorted(map(str, unknown))}.")
        when = document.get("when")
        actions = document.get("actions")
        if actions is not None and not isinstance(actions, list | tuple):
            raise InvariantError("actions must be an array of names or null.")
        if when is not None and not isinstance(when, Mapping):
            raise InvariantError("when must be a condition object or null.")
        try:
            condition = None if when is None else condition_from_dict(when)
        except PolicySchemaError as error:
            raise InvariantError(f"when: {error}") from None
        return cls(
            cast(str, document.get("name")),
            expect=cast(str, document.get("expect")),
            actions=cast("Sequence[str] | None", actions),
            when=condition,
            trusted_session=cast(bool, document.get("trusted_session", False)),
        )


def invariants_from_dict(document: object) -> tuple[Invariant, ...]:
    """Read ``{"schema_version": "access_gate.invariants.v1", "invariants": [...]}``.

    Names must be unique.
    """

    if not isinstance(document, Mapping):
        raise InvariantError("an invariants document must be an object.")
    if document.get("schema_version") != INVARIANT_SCHEMA_VERSION:
        raise InvariantError(f"schema_version must be {INVARIANT_SCHEMA_VERSION!r}.")
    unknown = set(document) - {"schema_version", "invariants"}
    if unknown:
        raise InvariantError(f"unknown fields: {sorted(map(str, unknown))}.")
    items = document.get("invariants")
    if not isinstance(items, list | tuple) or not items:
        raise InvariantError("invariants must be a non-empty array.")
    if len(items) > MAX_INVARIANTS:
        raise InvariantError(f"at most {MAX_INVARIANTS} invariants are read.")
    found: list[Invariant] = []
    for index, item in enumerate(items):
        try:
            found.append(Invariant.from_dict(cast("Mapping[str, object]", item)))
        except InvariantError as error:
            raise InvariantError(f"invariant at index {index}: {error}") from None
    names = [invariant.name for invariant in found]
    if len(set(names)) != len(names):
        raise InvariantError("invariant names must be unique.")
    return tuple(found)


@dataclass(frozen=True, slots=True)
class ProofResult:
    """What is known of one invariant."""

    invariant: Invariant
    status: str
    #: Requests that were looked at, and how many of them the invariant applies
    #: to. When it is proved, they stand for every request there can be.
    requests_checked: int
    requests_applied: int
    #: With ``violated``: a request that breaks the invariant, and its decision.
    counterexample: AuthorizationRequest | None = None
    decision: Decision | None = None
    #: With ``unknown``: what kept the answer from being ``proved``.
    limits: tuple[str, ...] = ()
    #: With ``proved``: what the proof takes for granted about requests.
    assumptions: tuple[str, ...] = ()

    def __bool__(self) -> NoReturn:
        raise TypeError("A ProofResult is no yes or no; test result.proved or result.status.")

    @property
    def proved(self) -> bool:
        return self.status == PROVED

    @property
    def vacuous(self) -> bool:
        """Proved because the invariant applies to no request at all."""

        return self.status == PROVED and self.requests_applied == 0

    def to_dict(self) -> dict[str, object]:
        document: dict[str, object] = {
            "invariant": self.invariant.name,
            "expect": self.invariant.expect.value,
            "status": self.status,
            "vacuous": self.vacuous,
            "requests_checked": self.requests_checked,
            "requests_applied": self.requests_applied,
            "limits": list(self.limits),
            "assumptions": list(self.assumptions),
        }
        if self.counterexample is not None:
            document["counterexample"] = _request_document(self.counterexample)
        if self.decision is not None:
            document["decision"] = {
                "effect": self.decision.effect.value,
                "reason": self.decision.reason,
                "policy": self.decision.policy,
            }
        return document


@dataclass(frozen=True, slots=True)
class ProofReport:
    """The results for every invariant, in the order they were given."""

    results: tuple[ProofResult, ...]

    def __bool__(self) -> NoReturn:
        raise TypeError("A ProofReport is no yes or no; test report.ok.")

    @property
    def ok(self) -> bool:
        """Whether every invariant was proved."""

        return all(result.proved for result in self.results)

    @property
    def violated(self) -> tuple[ProofResult, ...]:
        return tuple(result for result in self.results if result.status == VIOLATED)

    @property
    def unknown(self) -> tuple[ProofResult, ...]:
        return tuple(result for result in self.results if result.status == UNKNOWN)

    def to_dict(self) -> dict[str, object]:
        return {"ok": self.ok, "results": [result.to_dict() for result in self.results]}


def _request_document(request: AuthorizationRequest) -> dict[str, object]:
    return {
        "subject": _plain(request.subject.to_dict()),
        "action": request.action,
        "resource": None if request.resource is None else _plain(request.resource.to_dict()),
        "context": _plain(request.context),
        "action_attributes": _plain(request.action_attributes),
    }


def _plain(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        shown = [_plain(item) for item in value[:_SHOWN_ITEMS]]
        more = len(value) - len(shown)
        return [*shown, f"... and {more:,} more"] if more else shown
    if isinstance(value, frozenset | set):
        return sorted((_plain(item) for item in value), key=repr)
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return repr(value)
    if value is None or isinstance(value, str | int | float):
        return value
    return str(value)  # A UUID, a date: what JSON has no form for.


class _SilentRequestSchemaPolicy(RequestSchemaPolicy):
    """Decides the same, and logs nothing: these requests are not the application's."""

    __slots__ = ()

    def _log(
        self,
        action: str,
        found: Sequence[SchemaViolation],
        with_suggestions: Callable[[], Sequence[SchemaViolation]],
    ) -> None:
        pass


def _quiet(
    engine: AuthorizationEngine, clocks: _Clocks
) -> tuple[AuthorizationEngine, list[object]]:
    """The same policies and settings, without the audit sink, the log and the passing of time.

    With the engine come its policies, as they are to be read.
    """

    policies = [clocks.at_rest(policy) for policy in engine.policies]
    quiet = AuthorizationEngine(
        [
            _SilentRequestSchemaPolicy(policy.schema, enforce=policy.enforce, name=policy.name)
            if type(policy) is RequestSchemaPolicy
            else policy
            for policy in cast("Iterable[Policy]", policies)
        ],
        strategy=engine._strategy,
        policy_error_mode=engine._policy_error_mode,
        strategy_error_mode=engine._strategy_error_mode,
    )
    return quiet, policies


def _decide(engine: AuthorizationEngine, request: AuthorizationRequest) -> Decision | None:
    try:
        return engine.decide(request)
    except Exception:
        # A policy raised and the engine is set to raise: nothing is allowed.
        return None


def _enforced(engine: AuthorizationEngine) -> RequestSchema | None:
    """The request schema by which the engine denies, if it has one."""

    for policy in engine.policies:
        if type(policy) is RequestSchemaPolicy and policy.enforce:
            return policy.schema
    return None


class _Looked(NamedTuple):
    """A request, what is asked of it, and what it should come to."""

    world: _World
    request: AuthorizationRequest
    #: The effect in each engine, ``None`` when the invariant should not apply,
    #: and ``...`` when nothing was worked out.
    expected: tuple[Effect, ...] | EllipsisType | None


def _every_request(
    worlds: Sequence[_World], taken: set[str], max_requests: int
) -> Iterator[_Looked]:
    """The requests that settle an answer, and more of them for what is not analysed.

    For all of ``worlds`` together no more than ``max_requests`` cases are
    looked at, and no more requests are made. Each world first gets an equal
    part of the cases, so that one that needs too many does not keep a
    counterexample in another from being found. Those that need more share
    what is left.
    """

    cases = left = max_requests
    waiting: list[_Requests] = []
    more: list[_Requests] = []

    def look(some: Iterable[_Requests], many: int) -> Iterator[_Looked]:
        nonlocal cases, left
        for number, requests in enumerate(some):
            before = requests.spent
            settled = requests.go_on(-(-cases // (many - number)))
            cases -= requests.spent - before
            if not settled:
                waiting.append(requests)
                continue
            for request, expected in requests.outcomes():
                left -= 1
                yield _Looked(requests.world, request, expected)
            if requests.world.limits:
                more.append(requests)

    every = [(world, scope) for world in worlds for scope in world.scopes()]
    yield from look((_Requests(world, scope, taken) for world, scope in every), len(every))
    while waiting and cases:
        some, waiting = waiting, []
        yield from look(some, len(some))
    for requests in waiting:
        requests.give_up(max_requests)
    more += waiting
    for index, requests in enumerate(more):
        for found in islice(requests.others(), left // (len(more) - index)):
            left -= 1
            if found is not None:
                yield _Looked(requests.world, found, ...)


def _prove_one(
    engine: AuthorizationEngine,
    quiet: AuthorizationEngine,
    policies: Sequence[object],
    invariant: Invariant,
    max_requests: int,
    schema: RequestSchema,
    enforced: bool,
) -> ProofResult:
    where = f"Invariant {invariant.name!r}"

    def world(action: str | None) -> _World:
        found = _World(schema, action)
        actions = invariant.actions if action is None else frozenset({action})
        found.read_engine(engine, policies, actions)
        found.read_invariant(invariant.when, where, invariant.trusted_session)
        found.settle()
        return found

    # First everything that is read for any action the invariant covers, for
    # the names in use; then one action at a time, with only the policies
    # that are asked about it.
    whole = world(None)
    taken = whole.names_in_use() | set(invariant.actions or ())
    if invariant.actions is None:
        named, others = whole.every_action(lambda: _fresh(taken))
        actions = [*named, *others]
    else:
        actions = sorted(invariant.actions)

    limits: dict[str, None] = {}
    checked = applied = 0
    as_expected = True
    worlds = [world(action) for action in actions]
    for asked, request, expected in _every_request(worlds, taken, max_requests):
        checked += 1
        try:
            applies = (
                invariant.when is None
                or invariant.when.evaluate(request, _BUILTINS).state is ConditionState.MATCH
            )
        except Exception:
            limits.setdefault(f"{where} has a condition that raised.")
            continue
        if invariant.trusted_session and not asked.trusts(request):
            applies = False
        if not applies:
            as_expected = as_expected and expected in (None, ...)
            continue
        applied += 1
        decision = _decide(quiet, request)
        effect = Effect.DENY if decision is None else decision.effect
        if effect is not invariant.expect:
            return ProofResult(invariant, VIOLATED, checked, applied, request, decision)
        as_expected = as_expected and expected in ((effect,), ...)
    for each in worlds:
        limits.update(each.limits)
    if not limits and not as_expected:
        limits[_DISAGREEMENT] = None
    if limits:
        return ProofResult(invariant, UNKNOWN, checked, applied, limits=tuple(limits))
    assumptions: dict[str, None] = {}
    if schema is not _NO_SCHEMA and not (enforced and invariant.expect is Effect.DENY):
        assumptions[_CONFORMING_DENIED if enforced else _CONFORMING_ASSUMED] = None
    for each in worlds:
        assumptions.update(each.assumptions)
    return ProofResult(invariant, PROVED, checked, applied, assumptions=tuple(assumptions))


def prove(
    engine: AuthorizationEngine,
    invariants: Iterable[Invariant],
    *,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    schema: RequestSchema | None = None,
) -> ProofReport:
    """Check each invariant against ``engine``'s policies for every request.

    With ``schema`` "every request" is every one that conforms to it. Without
    it, the schema of a ``RequestSchemaPolicy`` that denies is used, if the
    engine has one. An answer that leaves requests out says so in its
    ``assumptions``.

    Nothing is audited and nothing is enforced: the requests are decided by a
    copy of the engine without its audit sink, in which the clocks of the
    session policies stand still. For one invariant no more than
    ``max_requests`` cases are looked at, and no more requests are decided. One
    that needs more is answered ``unknown``, never ``proved``.
    """

    if not isinstance(engine, AuthorizationEngine):
        raise TypeError("prove requires an AuthorizationEngine.")
    if type(max_requests) is not int or max_requests < 1:
        raise ValueError("max_requests must be a positive integer.")
    if schema is not None and not isinstance(schema, RequestSchema):
        raise TypeError("schema must be a RequestSchema.")
    chosen = tuple(invariants)
    if not all(isinstance(invariant, Invariant) for invariant in chosen):
        raise TypeError("invariants must be Invariant objects.")
    (quiet, policies), denies = _quiet(engine, _Clocks()), _enforced(engine)
    schema = schema or denies or _NO_SCHEMA
    return ProofReport(
        tuple(
            _prove_one(engine, quiet, policies, invariant, max_requests, schema, schema == denies)
            for invariant in chosen
        )
    )


# -- comparing two policy sets ---------------------------------------------------------------

EQUIVALENT: Final = "equivalent"
WIDER: Final = "wider"
NARROWER: Final = "narrower"
INCOMPARABLE: Final = "incomparable"


def _relation(allowed: bool, denied: bool) -> str:
    if allowed and denied:
        return INCOMPARABLE
    if allowed:
        return WIDER
    return NARROWER if denied else EQUIVALENT


@dataclass(frozen=True, slots=True)
class ActionComparison:
    """How two policy sets differ for one action.

    ``action`` is ``None`` for every action neither set names. ``relation``
    says what was found: ``wider`` when the new set allows a request the old
    one denies, ``narrower`` when it denies one the old one allows,
    ``incomparable`` when both, ``equivalent`` when neither.

    ``exact`` says whether that is the whole truth. A request that was found
    is always real, so ``incomparable`` is always exact; for the others,
    ``exact`` is false when the policies hold something that is not worked out
    for every request (``limits`` says what), and then a difference that was
    not found may still exist.
    """

    action: str | None
    relation: str
    exact: bool
    requests_checked: int
    newly_allowed: AuthorizationRequest | None = None
    newly_denied: AuthorizationRequest | None = None
    limits: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        document: dict[str, object] = {
            "action": self.action,
            "relation": self.relation,
            "exact": self.exact,
            "requests_checked": self.requests_checked,
            "limits": list(self.limits),
            "assumptions": list(self.assumptions),
        }
        if self.newly_allowed is not None:
            document["newly_allowed"] = _request_document(self.newly_allowed)
        if self.newly_denied is not None:
            document["newly_denied"] = _request_document(self.newly_denied)
        return document


@dataclass(frozen=True, slots=True)
class ExactComparison:
    """What :func:`compare_exactly` found, action by action."""

    actions: tuple[ActionComparison, ...]

    def __bool__(self) -> NoReturn:
        raise TypeError("An ExactComparison is no yes or no; test comparison.relation.")

    @property
    def relation(self) -> str:
        """The relation over every action together."""

        return _relation(
            any(item.newly_allowed is not None for item in self.actions),
            any(item.newly_denied is not None for item in self.actions),
        )

    @property
    def exact(self) -> bool:
        """Whether no difference can exist beyond the ones found."""

        return self.relation == INCOMPARABLE or all(item.exact for item in self.actions)

    @property
    def widened(self) -> tuple[ActionComparison, ...]:
        return tuple(item for item in self.actions if item.newly_allowed is not None)

    @property
    def narrowed(self) -> tuple[ActionComparison, ...]:
        return tuple(item for item in self.actions if item.newly_denied is not None)

    @property
    def unsettled(self) -> tuple[ActionComparison, ...]:
        """The actions for which a difference could exist that was not found."""

        return tuple(item for item in self.actions if not item.exact)

    def to_dict(self) -> dict[str, object]:
        return {
            "relation": self.relation,
            "exact": self.exact,
            "actions": [item.to_dict() for item in self.actions],
        }


def compare_exactly(
    before: AuthorizationEngine,
    after: AuthorizationEngine,
    *,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    schema: RequestSchema | None = None,
) -> ExactComparison:
    """Compare what two policy sets decide for every request, with no test cases.

    For each action either set names, and once for every other action, the
    answer is whether ``after`` is ``equivalent`` to ``before``, ``wider``
    (it allows a request ``before`` denies), ``narrower`` or
    ``incomparable``, with a real request for each difference found. Only
    allow and deny are compared, not which policy decided or the reason.

    With ``schema`` only requests that conform to it are compared. Without
    it, the schema by which both engines deny is used, if it is the same.

    For one action no more than ``max_requests`` cases are looked at, and no
    more requests are decided. Nothing is audited.
    """

    engines = (before, after)
    if not all(isinstance(engine, AuthorizationEngine) for engine in engines):
        raise TypeError("compare_exactly requires two AuthorizationEngine objects.")
    if type(max_requests) is not int or max_requests < 1:
        raise ValueError("max_requests must be a positive integer.")

    if schema is not None and not isinstance(schema, RequestSchema):
        raise TypeError("schema must be a RequestSchema.")
    denies = [_enforced(engine) for engine in engines]
    if schema is None and denies[0] == denies[1]:
        schema = denies[0]
    compared = schema or _NO_SCHEMA
    assumed = compared is not _NO_SCHEMA and denies != [compared, compared]
    # Requests for a schema that only one engine has can still show a difference.
    schemas = [compared, *(other for other in denies if other not in (None, compared))]

    clocks = _Clocks()
    (old, old_policies), (new, new_policies) = (_quiet(engine, clocks) for engine in engines)

    def world(action: str | None, requests: RequestSchema) -> _World:
        found = _World(requests, action)
        for engine, policies in ((before, old_policies), (after, new_policies)):
            found.read_engine(engine, policies, None if action is None else frozenset({action}))
        found.settle()
        return found

    taken = {name for each in schemas for name in world(None, each).names_in_use()}
    named, others = world(None, compared).every_action(lambda: _fresh(taken))
    asked: list[tuple[str | None, list[str]]] = [(name, [name]) for name in named]
    if others:
        asked.append((None, others))
    results = []
    for label, actions in asked:
        worlds = [world(action, each) for action in actions for each in schemas]
        checked = 0
        as_expected = True
        allowed: AuthorizationRequest | None = None
        denied: AuthorizationRequest | None = None
        for _, request, expected in _every_request(worlds, taken, max_requests):
            checked += 1
            decisions = (_decide(old, request), _decide(new, request))
            was, now = (
                Effect.DENY if decision is None else decision.effect for decision in decisions
            )
            as_expected = as_expected and expected in ((was, now), ...)
            if was is now:
                continue
            if now is Effect.ALLOW:
                allowed = allowed or request
            else:
                denied = denied or request
            if allowed is not None and denied is not None:
                break
        # What holds for the requests of the other schemas is not claimed.
        claimed = [each for each in worlds if each.schema is compared]
        limits = dict.fromkeys(limit for each in claimed for limit in each.limits)
        if not limits and not as_expected:
            limits[_DISAGREEMENT] = None
        assumptions = dict.fromkeys([_CONFORMING_ASSUMED] if assumed else [])
        assumptions.update((text, None) for each in claimed for text in each.assumptions)
        both = allowed is not None and denied is not None
        results.append(
            ActionComparison(
                label,
                _relation(allowed is not None, denied is not None),
                both or not limits,
                checked,
                allowed,
                denied,
                () if both else tuple(limits),
                tuple(assumptions),
            )
        )
    return ExactComparison(tuple(results))


__all__ = [
    "DEFAULT_MAX_REQUESTS",
    "EQUIVALENT",
    "INCOMPARABLE",
    "INVARIANT_SCHEMA_VERSION",
    "NARROWER",
    "PROVED",
    "UNKNOWN",
    "VIOLATED",
    "WIDER",
    "ActionComparison",
    "ExactComparison",
    "Invariant",
    "InvariantError",
    "ProofReport",
    "ProofResult",
    "compare_exactly",
    "invariants_from_dict",
    "prove",
]

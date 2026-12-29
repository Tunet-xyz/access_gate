"""Proofs about roles, lists, owners, tenants and sessions, checked against every request.

The worlds that are drawn here are small enough to list all requests there are
(:mod:`small_worlds`). So an answer is right if, and only if, the listed
requests agree with it.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence
from dataclasses import fields, replace
from itertools import product
from typing import Any

import pytest
import small_worlds as small
from small_worlds import World, applies

from access_gate import AuthorizationEngine
from access_gate._proof_questions import _least_sessions, _possible, _settle, _World
from access_gate._proof_requests import _Requests
from access_gate.abac import (
    AllOf,
    AnyOf,
    AttributePolicy,
    Comparison,
    Condition,
    ConditionState,
    ContextAttribute,
    Literal,
    Not,
)
from access_gate.policies import SESSION_ASSURANCE_CONTEXT_KEY, SessionAssurancePolicy
from access_gate.proofs import (
    PROVED,
    UNKNOWN,
    VIOLATED,
    Invariant,
    ProofResult,
    compare_exactly,
    prove,
)
from access_gate.request_schema import _NO_SCHEMA, RequestSchema
from access_gate.types import AuthorizationRequest, Effect, Subject


def breaks(
    engine: AuthorizationEngine,
    rule: Invariant,
    request: AuthorizationRequest,
    schema: RequestSchema,
) -> bool:
    return (
        not schema.violations(request)
        and applies(rule, engine.policies, request)
        and engine.decide(request).effect is not rule.expect
    )


def confirmed(engine: AuthorizationEngine, result: ProofResult, schema: RequestSchema) -> bool:
    """Whether the request that is shown breaks the rule, and holds no more than that takes."""

    rule, request = result.invariant, result.counterexample
    assert request is not None
    spare = [less for less in small.fewer(request) if breaks(engine, rule, less, schema)]
    assert not spare, (request, spare)
    return breaks(engine, rule, request, schema)


#: Allows every request.
ANYTHING = AttributePolicy(Comparison(Literal(1), "eq", Literal(1)), name="anything")
ANY_REQUEST = Invariant("any request", expect="allow")


def outcomes(
    policies: Sequence[Any], rule: Invariant, schema: RequestSchema, action: str
) -> tuple[set[tuple[Effect | None, ...] | None], dict[str, None]]:
    """Every combination of what the policies can say, as the proofs work it out, and the limits.

    Each policy is two engines here: alone it shows whether it allows, and
    beside one that always allows, whether it denies.
    """

    world = _World(schema, action)
    for policy in policies:
        for held in ([policy], [policy, ANYTHING]):
            world.read_engine(AuthorizationEngine(held), held, {action})
    world.read_invariant(rule.when, "It", rule.trusted_session)
    world.settle()
    found: set[tuple[Effect | None, ...] | None] = set()
    said = {
        (Effect.ALLOW, Effect.ALLOW): Effect.ALLOW,
        (Effect.DENY, Effect.ALLOW): None,
        (Effect.DENY, Effect.DENY): Effect.DENY,
    }
    for scope in world.scopes():
        requests = _Requests(world, scope, world.names_in_use())
        assert requests.go_on(50_000)
        for request, expected in requests.outcomes():
            assert not schema.violations(request)
            effects = None
            if expected is not None:
                effects = tuple(
                    said[pair] for pair in zip(expected[::2], expected[1::2], strict=True)
                )
                assert effects == tuple(small.effect_of(policy, request) for policy in policies)
            assert applies(rule, policies, request) == (effects is not None)
            found.add(effects)
    return found, world.limits


# -- the answers ---------------------------------------------------------------------------------


#: Of each kind of world how many are drawn, and of policies in them.
DRAWN = {
    small.mixed: (30, 4),
    small.texts: (40, 4),
    small.objects: (150, 2),
    small.numbers: (30, 4),
}


@pytest.mark.parametrize("make", DRAWN, ids=lambda make: make.__name__)
@pytest.mark.parametrize("seed", range(3))
def test_every_combination_of_effects_is_found(make: Callable[..., World], seed: int) -> None:
    count, most = DRAWN[make]
    settled = left = 0
    for rng, world in small.drawn(make, seed, count, 1_500):
        policies, when = world.policies(rng, most), world.invariant(rng).when
        rule = Invariant("it", expect="allow", when=when)
        for action in world.actions:
            found, limits = outcomes(policies, rule, world.schema, action)
            if limits:
                left += 1
                continue
            settled += 1
            assert found == small.effects(policies, rule, world, action), (
                world.document,
                action,
                policies,
                rule.to_dict(),
            )
    assert settled > 10 * left


def test_a_condition_comes_to_the_same_whatever_is_answered_first(seed: int = 0) -> None:
    rng = random.Random(seed)

    def nested(depth: int) -> Condition:
        if depth == 0 or rng.random() < 0.2:
            return ContextAttribute(f"q{rng.randrange(4)}").equals(True)
        if rng.random() < 0.3:
            return Not(nested(depth - 1))
        return rng.choice([AllOf, AnyOf])(*(nested(depth - 1) for _ in range(rng.randint(1, 3))))

    held = {ConditionState.MATCH: True, ConditionState.NO_MATCH: False}
    for _ in range(300):
        condition, world = nested(3), _World(_NO_SCHEMA, "read")
        tree = world.condition(condition, small.OPERATORS, "It")
        for answers in product(ConditionState, repeat=len(world.questions)):
            context = {
                question.refs[0][1]: held[answer]
                for question, answer in zip(world.questions, answers, strict=True)
                if answer in held  # What is absent makes the question indeterminate.
            }
            request = AuthorizationRequest(Subject("me"), "read", context=context)
            state = condition.evaluate(request, small.OPERATORS).state
            left: object = tree
            for index in rng.sample(range(len(answers)), len(answers)):
                assert state in _possible(left, tuple(ConditionState)), (condition, answers)
                left = _settle(left, {index: answers[index]})
            assert left is state, (condition, answers)


@pytest.mark.parametrize("make", DRAWN, ids=lambda make: make.__name__)
def test_every_combination_of_answers_is_found(
    make: Callable[..., World], seed: int = 0, count: int = 5, each: int = 200
) -> None:
    """Of a few questions at a time, out of all that there can be about a world.

    What is overlooked needs few questions to show, and more of them hide it.
    """

    settled = 0
    for rng, world in small.drawn(make, seed, count, 3_000):
        asked = small.questions(rng, world, 40)
        for action in world.actions:
            # Of the requests that all the questions have the same answers for, one.
            answered = {
                tuple(small.effect_of(policy, request) for policy in asked): request
                for request in world.requests(action) or ()
            }
            for _ in range(each // len(world.actions)):
                some = rng.sample(range(len(asked)), min(len(asked), rng.randint(1, 4)))
                policies, rule = [asked[number] for number in some], ANY_REQUEST
                if rng.random() < 0.6:
                    policies, rule = small.combined(rng, policies)
                requests = {
                    tuple(answers[number] for number in some): request
                    for answers, request in answered.items()
                }
                found, limits = outcomes(policies, rule, world.schema, action)
                if limits:
                    continue
                settled += 1
                assert found == {
                    tuple(small.effect_of(policy, request) for policy in policies)
                    if applies(rule, policies, request)
                    else None
                    for request in requests.values()
                }, (world.document, action, policies, rule.to_dict())
    assert settled > 0.7 * count * each


@pytest.mark.parametrize("now", [small.NOW, 1_000.0, 62.0, 3.0, 0.0])
def test_the_least_sessions_stand_for_all_that_are_accepted(now: float, seed: int = 0) -> None:
    """Which is why engines can be compared with so few of the sessions there are."""

    rng = random.Random(seed)
    refused = {False: 0, True: 0}

    def drawn(name: str, like: SessionAssurancePolicy | None = None) -> SessionAssurancePolicy:
        found = replace(small.session_policy(rng, name), clock=lambda: now)
        if like is None:
            return found
        options = [field.name for field in fields(found) if field.name not in ("name", "clock")]
        some = rng.sample(options, rng.randint(1, 3))
        return replace(like, **{option: getattr(found, option) for option in some})

    def accept(policies: Sequence[SessionAssurancePolicy], session: dict[str, Any]) -> bool:
        request = AuthorizationRequest(
            Subject("me"), "read", context={SESSION_ASSURANCE_CONTEXT_KEY: session}
        )
        return all(policy.evaluate(request) is None for policy in policies)

    for _ in range(1_000):
        one = [drawn(name) for name in "ab"[: rng.randint(1, 2)]]
        other = [drawn(like.name, like if rng.random() < 0.8 else None) for like in one]
        if rng.random() < 0.3:
            del other[0]
        named = {
            name
            for policy in (*one, *other)
            for name in policy.required_binding_factors | policy.required_authentication_methods
        }
        least = [session.of("me") for session in _least_sessions(one, now, named)]
        found = [session for session in least if accept(one, session)]
        differ = not all(accept(other, session) for session in found)
        for _ in range(20):
            session = small.altered(rng, rng.choice(least))
            if accept(one, session):
                assert found, (one, session)
                refused[differ] += 1
                assert differ or accept(other, session), (one, other, session)
    assert min(refused.values()) > 300, refused


def test_every_combination_of_effects_is_found_for_the_sessions_listed(seed: int = 0) -> None:
    settled = 0
    for rng, world in small.drawn(small.mixed, seed, 60, 3_000, sessions=True):
        policies = [*world.policies(rng, 3), small.session_policy(rng, "s")]
        # Two of them are told apart, as a comparison of two engines needs it.
        sessions = [one for one in policies if isinstance(one, SessionAssurancePolicy)]
        policies = [one for one in policies if one not in sessions[2:]]
        drawn = world.invariant(rng)
        rule = Invariant(
            "it", expect="allow", when=drawn.when, trusted_session=drawn.trusted_session
        )
        for action in world.actions:
            found, limits = outcomes(policies, rule, world.schema, action)
            if limits:
                continue
            settled += 1
            # Of the sessions there can be only some are listed.
            assert small.effects(policies, rule, world, action) <= found, (
                world.document,
                action,
                policies,
                rule.to_dict(),
            )
    assert settled > 50


@pytest.mark.parametrize(
    ("make", "seed"),
    [*((small.mixed, seed) for seed in range(3)), *((small.texts, seed) for seed in range(2))],
    ids=lambda value: getattr(value, "__name__", str(value)),
)
def test_the_answer_is_that_of_all_the_requests_there_are(
    make: Callable[..., World], seed: int
) -> None:
    statuses = {PROVED: 0, VIOLATED: 0, UNKNOWN: 0}
    for rng, world in small.drawn(make, 100 + seed, 25, 3_000):
        for _ in range(3):
            engine, rule = AuthorizationEngine(world.policies(rng, 4)), world.invariant(rng)
            (result,) = prove(engine, [rule], schema=world.schema).results

            statuses[result.status] += 1
            about = (world.document, engine.policies, rule.to_dict(), result.limits)
            assert not any("differently than" in limit for limit in result.limits), about
            covered = [
                request
                for action in world.actions
                for request in world.requests(action) or ()
                if applies(rule, engine.policies, request)
            ]
            broken = any(engine.decide(item).effect is not rule.expect for item in covered)
            if result.status == VIOLATED:
                assert confirmed(engine, result, world.schema) and broken, about
            elif result.status == PROVED:
                assert not broken, about
                assert result.vacuous == (not covered), about
            else:
                assert result.limits
    assert statuses[PROVED] > 10 and statuses[VIOLATED] > 10 and statuses[UNKNOWN] < 15, statuses


@pytest.mark.parametrize("seed", range(2))
def test_the_answer_about_sessions_holds_for_those_drawn_at_random(seed: int) -> None:
    statuses = {PROVED: 0, VIOLATED: 0, UNKNOWN: 0}
    for rng, world in small.drawn(small.mixed, 200 + seed, 25, 3_000, sessions=True):
        for _ in range(3):
            engine = AuthorizationEngine([*world.policies(rng, 3), small.session_policy(rng, "s")])
            rule = world.invariant(rng)
            (result,) = prove(engine, [rule], schema=world.schema).results

            statuses[result.status] += 1
            about = (world.document, engine.policies, rule.to_dict(), result.limits)
            assert not any("differently than" in limit for limit in result.limits), about
            if result.status == VIOLATED:
                assert confirmed(engine, result, world.schema), about
            elif result.status == PROVED:
                for action in world.actions:
                    for request in world.requests(action) or ():
                        if applies(rule, engine.policies, request):
                            assert engine.decide(request).effect is rule.expect, about
                            assert not result.vacuous, about
    assert statuses[PROVED] > 10 and statuses[VIOLATED] > 10 and statuses[UNKNOWN] < 15, statuses


@pytest.mark.parametrize("sessions", [False, True])
@pytest.mark.parametrize("seed", range(3))
def test_a_comparison_is_that_of_all_the_requests_there_are(seed: int, sessions: bool) -> None:
    exact = 0
    for rng, world in small.drawn(small.mixed, 300 + seed, 20, 3_000, sessions=sessions):
        for _ in range(2):
            shared = world.policies(rng, 3)
            before = AuthorizationEngine([*shared, *world.policies(rng, 1, "own")])
            after = AuthorizationEngine([*shared, *world.policies(rng, 1, "own")])
            result = compare_exactly(before, after, schema=world.schema)

            named = {item.action: item for item in result.actions}
            for action in world.actions:
                item = named.get(action) or named[None]
                about = (world.document, before.policies, after.policies, item.limits)
                assert not any("differently than" in limit for limit in item.limits), about
                found = set()
                for request in world.requests(action) or ():
                    was, now = before.decide(request).allowed, after.decide(request).allowed
                    if was is not now:
                        found.add("wider" if now else "narrower")
                if not item.exact:
                    continue
                exact += 1
                shown = {
                    relation
                    for relation, request in (
                        ("wider", item.newly_allowed),
                        ("narrower", item.newly_denied),
                    )
                    if request is not None
                }
                # Of the sessions there can be only some are listed.
                assert found <= shown if sessions or item.action is None else found == shown, about
    assert exact > 40

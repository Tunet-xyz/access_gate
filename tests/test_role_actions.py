"""One map of roles to their actions, and maps that are read as their keys."""

from __future__ import annotations

import copy
import json
import linecache
import pickle
import random
import warnings
from collections import Counter, UserDict
from collections.abc import Callable, Mapping
from dataclasses import FrozenInstanceError, replace
from enum import Enum
from itertools import chain, combinations
from types import MappingProxyType
from typing import Any

import pytest

from access_gate import (
    SUBJECT_ROLES,
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    FieldType,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    RequestSchema,
    Resource,
    ResourceField,
    ResourceSchema,
    RoleActionsPolicy,
    RoleHierarchy,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    TenantBoundaryPolicy,
    lint_policies,
)
from access_gate.filtering import resource_filter
from access_gate.proofs import (
    EQUIVALENT,
    NARROWER,
    PROVED,
    VIOLATED,
    WIDER,
    Invariant,
    compare_exactly,
    prove,
)

GRANTS = {
    "reader": {"paper:read"},
    "editor": {"paper:read", "paper:update"},
    "chief": {"paper:delete"},
    "guest": set[str](),
}
RANKS = RoleHierarchy({"chief": {"editor"}, "editor": {"reader"}, "auditor": {"reader"}})
ACTIONS = ("paper:read", "paper:update", "paper:delete", "paper:print")


def subject(*roles: str) -> Subject:
    return Subject("ann", roles=frozenset(roles))


def allowed(policy: Any, *roles: str) -> set[str]:
    """What the roles may do if there is no other policy."""

    engine = AuthorizationEngine([policy])
    return {action for action in ACTIONS if engine.authorize(subject(*roles), action).allowed}


def apart(
    grants: Mapping[str, set[str]], *, name: str = "", **options: Any
) -> dict[str, RolePolicy]:
    """The same as one policy for each action, which requires a role that has it."""

    return {
        action: RolePolicy(
            {role for role, actions in grants.items() if action in actions},
            actions={action},
            name=name or action,
            **options,
        )
        for action in sorted(set[str]().union(*grants.values()))
    }


def test_each_role_may_do_what_the_map_says() -> None:
    policy = RoleActionsPolicy(GRANTS)

    assert allowed(policy, "reader") == {"paper:read"}
    assert allowed(policy, "editor") == {"paper:read", "paper:update"}
    # The map alone says what a role may do. No role includes another by its name.
    assert allowed(policy, "chief") == {"paper:delete"}
    assert allowed(policy, "chief", "reader") == {"paper:delete", "paper:read"}
    assert allowed(policy, "guest") == allowed(policy, "nobody") == allowed(policy) == set()


def test_a_hierarchy_gives_a_role_the_actions_of_those_that_it_inherits() -> None:
    policy = RoleActionsPolicy(GRANTS, hierarchy=RANKS)

    assert allowed(policy, "chief") == {"paper:read", "paper:update", "paper:delete"}
    assert allowed(policy, "editor") == {"paper:read", "paper:update"}
    # A role that only the hierarchy names.
    assert allowed(policy, "auditor") == {"paper:read"}
    assert allowed(policy, "reader") == {"paper:read"}


@pytest.mark.parametrize("hierarchy", [None, RANKS])
@pytest.mark.parametrize("on_miss", MissEffect)
def test_it_decides_like_one_role_policy_for_each_action(
    hierarchy: RoleHierarchy | None, on_miss: MissEffect
) -> None:
    options: dict[str, Any] = {"hierarchy": hierarchy, "on_miss": on_miss, "name": "roles"}
    together, alone = RoleActionsPolicy(GRANTS, **options), apart(GRANTS, **options)
    roles = [*GRANTS, "auditor", "nobody"]
    assert together.actions == set(alone) == set(ACTIONS[:3])

    for held in chain.from_iterable(combinations(roles, count) for count in range(4)):
        for action in ACTIONS:
            request = AuthorizationRequest(subject(*held), action)
            expected = alone[action].evaluate(request) if action in alone else None
            assert together.evaluate(request) == expected


def test_it_abstains_on_an_action_that_no_role_has() -> None:
    request = AuthorizationRequest(subject("chief"), "paper:print")
    printing = RolePolicy({"chief"}, actions={"paper:print"})

    assert RoleActionsPolicy(GRANTS).evaluate(request) is None
    assert not AuthorizationEngine([RoleActionsPolicy(GRANTS)]).decide(request).allowed
    assert AuthorizationEngine([RoleActionsPolicy(GRANTS), printing]).decide(request).allowed


def test_a_miss_denies_unless_it_is_told_to_abstain() -> None:
    owners = OwnerPolicy(actions={"paper:update"}, on_miss=MissEffect.ABSTAIN)
    own = Resource("paper", "1", {"owner_id": "ann"})

    for on_miss in MissEffect:
        engine = AuthorizationEngine([RoleActionsPolicy(GRANTS, on_miss=on_miss), owners])
        decision = engine.authorize(subject("reader"), "paper:update", own)
        assert decision.allowed is (on_miss is MissEffect.ABSTAIN)


def test_what_it_holds_can_be_read_and_not_changed() -> None:
    given = {"editor": ["paper:update", "paper:read"], "reader": ["paper:read"]}
    policy = RoleActionsPolicy(given)
    given["reader"].append("paper:delete")

    assert dict(policy.grants) == {
        "editor": {"paper:read", "paper:update"},
        "reader": {"paper:read"},
    }
    assert policy.actions == {"paper:read", "paper:update"}
    assert policy.name == "role_actions"
    with pytest.raises(FrozenInstanceError):
        policy.name = "another"  # type: ignore[misc]
    with pytest.raises(TypeError):
        policy.grants["reader"] = frozenset({"paper:delete"})  # type: ignore[index]
    # Nor can it be given something that it does not have.
    assert not hasattr(policy, "__dict__")


def test_what_it_shows_is_what_it_was_given() -> None:
    policy = RoleActionsPolicy({"reader": ["paper:read"]}, name="papers")

    assert repr(policy) == (
        f"RoleActionsPolicy(grants={policy.grants!r}, hierarchy=None, "
        f"on_miss={MissEffect.DENY!r}, name='papers')"
    )
    assert "'reader': frozenset({'paper:read'})" in repr(policy)


def test_policies_of_the_same_map_are_equal() -> None:
    policy = RoleActionsPolicy(GRANTS, hierarchy=RANKS)
    same = RoleActionsPolicy(
        MappingProxyType(dict(reversed(GRANTS.items()))), hierarchy=RoleHierarchy(RANKS.to_dict())
    )

    assert policy == same and hash(policy) == hash(same)
    assert policy != RoleActionsPolicy(GRANTS)
    assert policy != RoleActionsPolicy({**GRANTS, "guest": {"paper:read"}}, hierarchy=RANKS)
    for copied in (pickle.loads(pickle.dumps(policy)), copy.deepcopy(policy), replace(policy)):
        assert copied == policy
        assert allowed(copied, "chief") == allowed(policy, "chief")
    assert allowed(replace(policy, hierarchy=None), "chief") == {"paper:delete"}


def test_a_map_from_a_file_is_a_map_of_lists() -> None:
    text = json.dumps({role: sorted(actions) for role, actions in GRANTS.items()})

    assert RoleActionsPolicy(json.loads(text)) == RoleActionsPolicy(GRANTS)


def test_a_member_of_a_text_enum_is_its_text() -> None:
    class Role(str, Enum):
        READER = "reader"

    class Action(str, Enum):
        READ = "paper:read"

    policy = RoleActionsPolicy({Role.READER: {Action.READ}})

    assert policy == RoleActionsPolicy({"reader": {"paper:read"}})
    assert {type(name) for name in (*policy.grants, *policy.actions)} == {str}
    assert allowed(policy, "reader") == {"paper:read"}


class Loud(str):
    """Equal to nothing but itself, though it has the same characters."""

    __eq__ = object.__eq__
    __hash__ = object.__hash__


@pytest.mark.parametrize(
    ("grants", "error", "said"),
    [
        ([("reader", {"paper:read"})], TypeError, "must map each role"),
        ({"reader": "paper:read"}, TypeError, "a collection of action names"),
        ({"reader": b"paper:read"}, TypeError, "a collection of action names"),
        ({"reader": {"paper:read": True, "paper:delete": False}}, TypeError, "a collection"),
        ({"reader": 1}, TypeError, "a collection of action names"),
        ({"reader": None}, TypeError, "a collection of action names"),
        ({"reader": {1}}, TypeError, "non-empty strings"),
        ({"reader": {""}}, TypeError, "non-empty strings"),
        ({1: {"paper:read"}}, TypeError, "role names"),
        ({"": {"paper:read"}}, TypeError, "role names"),
        ({"r" * 513: {"paper:read"}}, ValueError, "maximum length"),
        ({}, ValueError, "at least one action"),
        ({"reader": set()}, ValueError, "at least one action"),
        ({"admin": {"*"}}, ValueError, "no wildcards"),
        ({"admin": {"paper:*"}}, ValueError, "no wildcards"),
        ({Loud("reader"): {"a"}, Loud("reader"): {"b"}}, ValueError, "'reader' twice"),
    ],
)
def test_a_map_that_cannot_mean_what_it_says_is_refused(
    grants: Any, error: type[Exception], said: str
) -> None:
    with pytest.raises(error, match=said):
        RoleActionsPolicy(grants)


def test_the_other_arguments_are_checked() -> None:
    wrong: list[dict[str, Any]] = [{"hierarchy": {}}, {"on_miss": "deny"}, {"name": ""}]
    for arguments in wrong:
        with pytest.raises(TypeError):
            RoleActionsPolicy(GRANTS, **arguments)


def test_the_size_of_a_map_is_bounded() -> None:
    names = [f"action:{number}" for number in range(4_096)]

    assert len(RoleActionsPolicy({f"r{number}": {"read"} for number in range(1_024)}).grants)
    assert len(RoleActionsPolicy({f"r{number}": names for number in range(16)}).actions) == 4_096
    for too_large, said in (
        ({f"r{number}": {"read"} for number in range(1_025)}, "number of roles"),
        (
            {**{f"r{number}": names for number in range(16)}, "one more": names[:1]},
            "number of actions of its roles",
        ),
        ({"one": names, "two": ["another"]}, "number of actions"),
        ({"one": [*names, "another"]}, "maximum item count"),
    ):
        with pytest.raises(ValueError, match=said):
            RoleActionsPolicy(too_large)


# -- Where the package looks at the class of a policy ------------------------------------------


def test_the_linter_knows_its_roles_and_actions() -> None:
    schema = RequestSchema.from_dict(
        {
            "schema_version": "access_gate.request_schema.v1",
            "subject": {"roles": ["reader", "editor", "chief", "guest"]},
            "actions": {"paper:read": {}, "paper:update": {}, "paper:delete": {}},
        }
    )
    misspelled = {**GRANTS, "raeder": {"paper:raed"}}

    assert lint_policies([RoleActionsPolicy(GRANTS)], schema=schema) == ()
    findings = lint_policies([RoleActionsPolicy(misspelled, name="map")], schema=schema)
    assert {(found.code, found.policy) for found in findings} == {
        ("undeclared-action", "map"),
        ("undeclared-value", "map"),
    }
    said = " ".join(found.message for found in findings)
    assert "'paper:raed'" in said and "'paper:read'" in said
    assert "'raeder'" in said and "'reader'" in said
    # A role that is only ever inherited need not be declared.
    ranks = RoleHierarchy({"chief": {"raeder"}})
    policy = RoleActionsPolicy(misspelled, hierarchy=ranks)
    assert [found.code for found in lint_policies([policy], schema=schema)] == ["undeclared-action"]


def test_a_proof_says_who_may_do_something() -> None:
    engine = AuthorizationEngine([RoleActionsPolicy(GRANTS, hierarchy=RANKS)])

    def nobody_but(role: str, action: str) -> Invariant:
        return Invariant(
            f"only {role}", expect="deny", actions=[action], when=~SUBJECT_ROLES.contains(role)
        )

    report = prove(
        engine,
        [
            nobody_but("chief", "paper:delete"),
            nobody_but("editor", "paper:update"),
            nobody_but("chief", "paper:print"),
            Invariant("nobody prints", expect="deny", actions=["paper:print"]),
            Invariant(
                "a chief does it all",
                expect="allow",
                actions=ACTIONS[:3],
                when=SUBJECT_ROLES.contains("chief"),
            ),
        ],
    )
    assert [result.status for result in report.results] == [
        PROVED,
        VIOLATED,
        PROVED,
        PROVED,
        PROVED,
    ]
    counterexample = report.results[1].counterexample
    assert counterexample is not None and counterexample.subject.roles == {"chief"}


@pytest.mark.parametrize("hierarchy", [None, RANKS])
@pytest.mark.parametrize("on_miss", MissEffect)
def test_a_map_is_proven_equal_to_the_policies_that_it_replaces(
    hierarchy: RoleHierarchy | None, on_miss: MissEffect
) -> None:
    options: dict[str, Any] = {"hierarchy": hierarchy, "on_miss": on_miss}
    before = AuthorizationEngine([*apart(GRANTS, **options).values()])

    def compared(grants: dict[str, set[str]]) -> Any:
        found = compare_exactly(before, AuthorizationEngine([RoleActionsPolicy(grants, **options)]))
        assert found.exact
        return found

    assert compared(GRANTS).relation == EQUIVALENT
    more = compared({**GRANTS, "guest": {"paper:update"}})
    assert more.relation == WIDER
    assert [(found.action, found.newly_allowed.subject.roles) for found in more.widened] == [
        ("paper:update", {"guest"})
    ]
    assert compared({**GRANTS, "editor": {"paper:read"}}).relation == NARROWER


def test_random_maps_are_proven_equal_to_the_policies_that_they_replace() -> None:
    rng = random.Random(31)
    names = ["a", "b", "c", "d"]

    for _ in range(150):
        grants = {
            role: set(rng.sample(ACTIONS, rng.randint(0, 3)))
            for role in rng.sample(names, rng.randint(1, 4))
        }
        if not any(grants.values()):
            continue
        above = {
            name: set(rng.sample(names[at + 1 :], rng.randint(0, 3 - at)))
            for at, name in enumerate(names)
        }
        options: dict[str, Any] = {
            "hierarchy": rng.choice([None, RoleHierarchy(above)]),
            "on_miss": rng.choice([*MissEffect]),
        }
        others = [AuthenticatedPolicy()] if rng.random() < 0.3 else []
        found = compare_exactly(
            AuthorizationEngine([*others, *apart(grants, **options).values()]),
            AuthorizationEngine([RoleActionsPolicy(grants, **options), *others]),
        )
        assert (found.relation, found.exact) == (EQUIVALENT, True), (grants, options)


def test_a_filter_asks_it_once_for_all_rows() -> None:
    schema = ResourceSchema(
        "paper", {"owner_id": ResourceField("owner_id", FieldType.STRING, nullable=False)}
    )
    owners = OwnerPolicy(actions={"paper:update"}, on_miss=MissEffect.ABSTAIN)
    engine = AuthorizationEngine([RoleActionsPolicy(GRANTS, on_miss=MissEffect.ABSTAIN), owners])

    assert resource_filter(engine, subject("editor"), "paper:update", schema).is_always
    assert resource_filter(engine, subject("reader"), "paper:delete", schema).is_never
    own = resource_filter(engine, subject("reader"), "paper:update", schema)
    assert not own.is_always and not own.is_never
    assert own.matches(Resource("paper", "1", {"owner_id": "ann"}))
    assert not own.matches(Resource("paper", "1", {"owner_id": "bob"}))


# -- Maps that are read as their keys ----------------------------------------------------------


def test_a_map_of_roles_to_actions_is_no_collection_of_roles() -> None:
    with pytest.warns(FutureWarning, match="RoleActionsPolicy") as caught:
        policy = RolePolicy(GRANTS)

    assert [warning.filename for warning in caught] == [__file__]
    # For now it is as it was: all of them may do everything.
    assert policy.required_roles == set(GRANTS) and policy.actions is None
    assert allowed(policy, "guest") == set(ACTIONS)


def is_yes(_: AuthorizationRequest) -> Decision:
    return Decision.allow("yes")


NAMING: dict[str, Callable[[Any], object]] = {
    "subject": lambda names: Subject("ann", roles=names).roles,
    "role": lambda names: RolePolicy({"reader"}, actions=names).actions,
    "attribute": lambda names: (
        AttributePolicy(SUBJECT_ROLES.contains("reader"), actions=names).actions
    ),
    "authenticated": lambda names: AuthenticatedPolicy(actions=names).actions,
    "owner": lambda names: OwnerPolicy(actions=names).actions,
    "tenant": lambda names: TenantBoundaryPolicy(actions=names).actions,
    "session": lambda names: SessionAssurancePolicy(actions=names).actions,
    "function": lambda names: FunctionPolicy("own", is_yes, actions=names).actions,
}


@pytest.mark.parametrize("name", NAMING)
def test_a_name_that_is_switched_off_counts_with_a_warning(name: str) -> None:
    off: list[Mapping[str, object]] = [
        {"on": True, "off": False},
        {"on": 1, "off": 0},
        MappingProxyType({"on": True, "off": False}),
        UserDict({"on": True, "off": False}),
    ]
    for flags in off:
        with pytest.warns(FutureWarning, match="although its value is false") as caught:
            assert NAMING[name](flags) == {"on", "off"}
        # It points at the line that gives the names.
        [warning] = caught
        assert "=names" in linecache.getline(warning.filename, warning.lineno)


@pytest.mark.parametrize("name", NAMING)
def test_names_that_no_value_switches_off(name: str) -> None:
    given: list[Any] = [
        ["on", "off"],
        ("on", "off"),
        {"on", "off"},
        frozenset({"on", "off"}),
        {"on": False, "off": False}.keys(),
        {"on": True, "off": True},
        dict.fromkeys(["on", "off"]),
        Counter(["on", "off", "off"]),
        {"on": "of the staff", "off": ""},
    ]
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for names in given:
            assert NAMING[name](names) == {"on", "off"}

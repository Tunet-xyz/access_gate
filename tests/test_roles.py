"""Role inheritance widens a role policy only where a hierarchy was given."""

from __future__ import annotations

import copy
import json
import pickle
from collections.abc import Mapping
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    MissEffect,
    RoleHierarchy,
    RolePolicy,
    StepOutcome,
    Subject,
)
from access_gate import roles as roles_module

READ = "report.read"
HIERARCHY = RoleHierarchy({"admin": {"editor"}, "editor": {"viewer"}})


def request(*roles: str, action: str = READ) -> AuthorizationRequest:
    return AuthorizationRequest(Subject("user-1", roles=frozenset(roles)), action)


def allows(policy: RolePolicy, *roles: str, action: str = READ) -> bool | None:
    decision = policy.evaluate(request(*roles, action=action))
    return None if decision is None else decision.allowed


def test_expand_adds_everything_a_role_inherits_transitively() -> None:
    assert HIERARCHY.expand({"admin"}) == {"admin", "editor", "viewer"}
    assert HIERARCHY.expand({"editor"}) == {"editor", "viewer"}
    assert HIERARCHY.expand({"viewer"}) == {"viewer"}
    assert HIERARCHY.expand(["viewer", "editor"]) == {"editor", "viewer"}
    assert HIERARCHY.expand(()) == frozenset()
    assert isinstance(HIERARCHY.expand({"admin"}), frozenset)


def test_inheritance_runs_one_way_only() -> None:
    assert "admin" not in HIERARCHY.expand({"viewer"})
    assert "editor" not in HIERARCHY.expand({"viewer"})


def test_a_diamond_reaches_the_shared_role_once_from_both_sides() -> None:
    hierarchy = RoleHierarchy(
        {"lead": {"author", "reviewer"}, "author": {"member"}, "reviewer": {"member"}}
    )

    assert hierarchy.expand({"lead"}) == {"lead", "author", "reviewer", "member"}
    assert hierarchy.expand({"author"}) == {"author", "member"}
    assert hierarchy.expand({"reviewer", "author"}) == {"author", "reviewer", "member"}
    assert hierarchy.roles == {"lead", "author", "reviewer", "member"}


def test_unknown_roles_are_returned_unchanged() -> None:
    given_roles = frozenset({"auditor", "guest"})

    assert HIERARCHY.expand(given_roles) is given_roles
    assert HIERARCHY.expand({"auditor", "editor"}) == {"auditor", "editor", "viewer"}
    assert RoleHierarchy({}).expand({"admin"}) == {"admin"}
    assert RoleHierarchy({}).roles == frozenset()


def test_a_role_named_only_as_inherited_is_known_and_inherits_nothing() -> None:
    assert HIERARCHY.roles == {"admin", "editor", "viewer"}
    assert HIERARCHY.to_dict()["viewer"] == []


@pytest.mark.parametrize("roles", ["admin", b"admin"])
def test_expand_refuses_a_string_instead_of_reading_its_characters(roles: Any) -> None:
    with pytest.raises(TypeError, match="not a string"):
        HIERARCHY.expand(roles)


def test_a_role_inheriting_itself_is_a_cycle() -> None:
    with pytest.raises(ValueError, match="cycle: 'admin' -> 'admin'"):
        RoleHierarchy({"admin": {"admin"}})


def test_two_roles_inheriting_each_other_are_a_cycle() -> None:
    with pytest.raises(ValueError, match="cycle: 'a' -> 'b' -> 'a'"):
        RoleHierarchy({"a": {"b"}, "b": {"a"}})


def test_a_cycle_below_an_acyclic_entry_is_found_and_names_only_its_own_roles() -> None:
    with pytest.raises(ValueError) as caught:
        RoleHierarchy({"entry": {"x"}, "x": {"y"}, "y": {"z"}, "z": {"x"}, "other": {"leaf"}})

    message = str(caught.value)
    assert message == "Role inheritance must not contain a cycle: 'x' -> 'y' -> 'z' -> 'x'."
    assert "entry" not in message and "other" not in message and "leaf" not in message


def test_a_long_cycle_is_found_and_its_message_is_bounded() -> None:
    names = [f"role-{index:04}" for index in range(1_000)]
    inherits = {name: {names[(index + 1) % len(names)]} for index, name in enumerate(names)}

    with pytest.raises(ValueError) as caught:
        RoleHierarchy(inherits)

    message = str(caught.value)
    assert message.startswith("Role inheritance must not contain a cycle: 'role-0000' -> ")
    assert message.endswith("... -> 'role-0000'.")
    assert message.count("role-") == roles_module._MAX_CYCLE_NAMES
    assert len(message) < 200


def test_a_chain_longer_than_the_recursion_limit_is_expanded() -> None:
    count = roles_module.MAX_HIERARCHY_ROLES
    hierarchy = RoleHierarchy({f"r{index}": {f"r{index + 1}"} for index in range(count - 1)})

    assert len(hierarchy.roles) == count
    assert len(hierarchy.expand({"r0"})) == count
    assert hierarchy.expand({f"r{count - 2}"}) == {f"r{count - 2}", f"r{count - 1}"}


@pytest.mark.parametrize("inherits", [None, [("admin", ["editor"])], "admin", 7])
def test_the_hierarchy_must_be_a_mapping(inherits: Any) -> None:
    with pytest.raises(TypeError, match="must map each role"):
        RoleHierarchy(inherits)


@pytest.mark.parametrize(
    "parents", ["editor", b"editor", 7, None, iter(["editor"]), {"editor": False}]
)
def test_inherited_roles_must_be_a_collection_and_not_a_string(parents: Any) -> None:
    with pytest.raises(TypeError, match="collection of role names, not a string"):
        RoleHierarchy({"admin": parents})


@pytest.mark.parametrize(
    "inherits",
    [{"": {"editor"}}, {7: {"editor"}}, {"admin": {""}}, {"admin": {7}}, {"admin": [None]}],
)
def test_role_names_follow_the_role_policy_rule(inherits: Any) -> None:
    with pytest.raises(TypeError, match="non-empty strings"):
        RoleHierarchy(inherits)
    with pytest.raises(TypeError):
        RolePolicy({""})


def test_role_names_are_bounded_and_the_error_does_not_repeat_them() -> None:
    longest = "r" * roles_module.MAX_ROLE_NAME_LENGTH
    assert RoleHierarchy({longest: {"viewer"}}).expand({longest}) == {longest, "viewer"}

    for inherits in ({longest + "r": {"viewer"}}, {"admin": {longest + "r"}}):
        with pytest.raises(ValueError, match="maximum length") as caught:
            RoleHierarchy(inherits)
        assert "rrrr" not in str(caught.value)


def test_the_number_of_roles_is_bounded() -> None:
    limit = roles_module.MAX_HIERARCHY_ROLES
    at_limit = {f"r{index}": () for index in range(limit)}
    assert len(RoleHierarchy(at_limit).roles) == limit

    with pytest.raises(ValueError, match="maximum number of roles"):
        RoleHierarchy({**at_limit, "one-more": ()})
    with pytest.raises(ValueError, match="maximum number of roles"):
        # 1,024 keys, and a 1,025th role that is only inherited.
        RoleHierarchy({**at_limit, "r0": {"only-inherited"}})


def test_the_number_of_edges_is_bounded() -> None:
    parents = [f"p{index}" for index in range(1_000)]
    at_limit = roles_module.MAX_HIERARCHY_EDGES // len(parents)
    inherits: dict[str, list[str]] = {f"r{index}": parents for index in range(at_limit)}
    inherits["last"] = parents[: roles_module.MAX_HIERARCHY_EDGES - at_limit * len(parents)]
    assert sum(len(item) for item in inherits.values()) == roles_module.MAX_HIERARCHY_EDGES
    # 1,000 parents and 17 children are within the role limit, so only the edges decide.
    assert len(RoleHierarchy(inherits).roles) == len(parents) + at_limit + 1

    inherits["last"] = [*inherits["last"], "p-extra"]
    with pytest.raises(ValueError, match="maximum number of edges"):
        RoleHierarchy(inherits)


def test_the_hierarchy_cannot_be_changed_after_it_is_built() -> None:
    source: dict[str, set[str]] = {"admin": {"editor"}}
    hierarchy = RoleHierarchy(source)

    source["admin"].add("owner")
    source["editor"] = {"owner"}
    assert hierarchy.expand({"admin"}) == {"admin", "editor"}

    with pytest.raises(AttributeError, match="cannot be changed"):
        hierarchy._closure = {}  # type: ignore[misc]
    with pytest.raises(AttributeError, match="cannot be changed"):
        hierarchy.extra = 1  # type: ignore[attr-defined]
    with pytest.raises(AttributeError, match="cannot be changed"):
        del hierarchy._roles
    with pytest.raises(TypeError):
        hierarchy._closure["admin"] = frozenset({"owner"})  # type: ignore[index]
    assert not hasattr(hierarchy, "__dict__")
    assert hierarchy.expand({"admin"}) == {"admin", "editor"}

    exported = hierarchy.to_dict()
    exported["admin"].append("owner")
    exported["owner"] = []
    assert hierarchy.to_dict() == {"admin": ["editor"], "editor": []}
    assert isinstance(hierarchy.roles, frozenset)


def test_to_dict_is_sorted_and_round_trips_through_json() -> None:
    hierarchy = RoleHierarchy({"zeta": ["b", "a", "c"], "alpha": {"zeta"}})

    document = hierarchy.to_dict()

    assert list(document) == ["a", "alpha", "b", "c", "zeta"]
    assert document["zeta"] == ["a", "b", "c"]
    assert RoleHierarchy.from_dict(json.loads(json.dumps(document))) == hierarchy
    assert RoleHierarchy.from_dict(document).to_dict() == document


def test_equality_and_hash_follow_the_content() -> None:
    same = RoleHierarchy({"editor": ["viewer"], "admin": ["editor"], "viewer": []})
    wider = RoleHierarchy({"admin": {"editor", "viewer"}, "editor": {"viewer"}})

    assert same == HIERARCHY and hash(same) == hash(HIERARCHY)
    assert len({same, HIERARCHY}) == 1
    # The same closure reached through different edges is a different hierarchy.
    assert wider != HIERARCHY and wider.expand({"admin"}) == HIERARCHY.expand({"admin"})
    assert HIERARCHY != RoleHierarchy({})
    assert HIERARCHY != HIERARCHY.to_dict()
    assert (HIERARCHY == "admin") is False


def test_repr_is_short_and_copies_are_equal() -> None:
    assert repr(HIERARCHY) == "RoleHierarchy(roles=3, edges=2)"
    assert copy.deepcopy(HIERARCHY) == HIERARCHY
    restored = pickle.loads(pickle.dumps(HIERARCHY))  # noqa: S301
    assert restored == HIERARCHY and restored.expand({"admin"}) == HIERARCHY.expand({"admin"})


@pytest.mark.parametrize("document", [None, "admin", [["admin", ["editor"]]]])
def test_from_dict_needs_an_object(document: Any) -> None:
    with pytest.raises(TypeError, match="must be an object"):
        RoleHierarchy.from_dict(document)


@pytest.mark.parametrize("parents", ["editor", {"editor"}, None, 7, {"editor": True}])
def test_from_dict_needs_a_list_for_every_role(parents: Any) -> None:
    with pytest.raises(TypeError, match="list of role names"):
        RoleHierarchy.from_dict({"admin": parents})


def test_from_dict_refuses_a_repeated_role_a_cycle_and_too_much() -> None:
    with pytest.raises(ValueError, match="twice"):
        RoleHierarchy.from_dict({"admin": ["editor", "editor"]})
    with pytest.raises(ValueError, match="cycle"):
        RoleHierarchy.from_dict({"admin": ["editor"], "editor": ["admin"]})
    with pytest.raises(TypeError, match="non-empty strings"):
        RoleHierarchy.from_dict({"admin": [7]})
    with pytest.raises(ValueError, match="maximum number of roles"):
        RoleHierarchy.from_dict(
            {f"r{index}": [] for index in range(roles_module.MAX_HIERARCHY_ROLES + 1)}
        )
    with pytest.raises(ValueError, match="maximum number of edges"):
        RoleHierarchy.from_dict(
            {"admin": [f"p{index}" for index in range(roles_module.MAX_HIERARCHY_EDGES + 1)]}
        )


def test_a_role_policy_with_a_hierarchy_matches_inherited_roles() -> None:
    policy = RolePolicy({"viewer"}, hierarchy=HIERARCHY)

    for role in ("admin", "editor", "viewer"):
        decision = policy.evaluate(request(role))
        assert decision is not None and decision.allowed
        assert decision.reason == "The subject has a required role."
    denied = policy.evaluate(request("guest"))
    assert denied is not None and not denied.allowed
    assert denied.reason == "The subject lacks a required role."


def test_inheritance_does_not_run_upwards_in_a_policy() -> None:
    policy = RolePolicy({"admin"}, hierarchy=HIERARCHY)

    assert allows(policy, "admin") is True
    assert allows(policy, "editor") is False
    assert allows(policy, "viewer") is False


def test_a_policy_without_a_hierarchy_ignores_inheritance() -> None:
    plain = RolePolicy({"viewer"})
    explicit_none = RolePolicy({"viewer"}, hierarchy=None)

    assert plain.hierarchy is None and plain == explicit_none
    assert allows(plain, "admin") is False
    assert allows(plain, "viewer") is True
    # Another policy's hierarchy does not reach this one.
    engine = AuthorizationEngine(
        [
            RolePolicy({"viewer"}, actions={READ}, hierarchy=HIERARCHY, name="inherited"),
            RolePolicy({"viewer"}, actions={"report.export"}, name="plain"),
        ]
    )
    admin = Subject("admin-1", roles=frozenset({"admin"}))
    assert engine.authorize(admin, READ).allowed
    assert not engine.authorize(admin, "report.export").allowed


def test_require_all_counts_inherited_roles() -> None:
    hierarchy = RoleHierarchy({"lead": {"author", "reviewer"}, "senior": {"reviewer"}})
    policy = RolePolicy({"author", "reviewer"}, require_all=True, hierarchy=hierarchy)

    assert allows(policy, "lead") is True
    assert allows(policy, "senior", "author") is True
    assert allows(policy, "senior") is False
    assert allows(policy, "author") is False
    without = RolePolicy({"author", "reviewer"}, require_all=True)
    assert allows(without, "lead") is False


def test_on_miss_and_action_targeting_are_unchanged_by_a_hierarchy() -> None:
    abstaining = RolePolicy(
        {"viewer"}, actions={READ}, on_miss=MissEffect.ABSTAIN, hierarchy=HIERARCHY
    )

    assert abstaining.evaluate(request("guest")) is None
    assert allows(abstaining, "admin") is True
    assert abstaining.evaluate(request("admin", action="report.delete")) is None
    denying = RolePolicy({"viewer"}, actions={READ}, hierarchy=HIERARCHY)
    assert allows(denying, "guest") is False
    assert denying.evaluate(request("guest", action="report.delete")) is None


def test_the_subject_keeps_the_roles_it_was_given() -> None:
    seen: list[frozenset[str]] = []

    class Sink:
        def record(self, authorization_request: AuthorizationRequest, decision: object) -> None:
            seen.append(authorization_request.subject.roles)

    engine = AuthorizationEngine([RolePolicy({"viewer"}, hierarchy=HIERARCHY)], audit_sink=Sink())
    authorization_request = request("admin")

    assert engine.decide(authorization_request).allowed
    assert authorization_request.subject.roles == {"admin"}
    assert seen == [frozenset({"admin"})]


@pytest.mark.parametrize("hierarchy", [{"admin": {"editor"}}, "admin", 1, object()])
def test_the_hierarchy_argument_is_type_checked(hierarchy: Any) -> None:
    with pytest.raises(TypeError, match="hierarchy must be a RoleHierarchy or None"):
        RolePolicy({"viewer"}, hierarchy=hierarchy)


def test_a_role_policy_stays_immutable_comparable_and_hashable() -> None:
    policy = RolePolicy({"viewer"}, hierarchy=HIERARCHY)
    same = RolePolicy({"viewer"}, hierarchy=RoleHierarchy(HIERARCHY.to_dict()))

    assert policy == same and hash(policy) == hash(same)
    assert policy != RolePolicy({"viewer"})
    assert policy != RolePolicy({"viewer"}, hierarchy=RoleHierarchy({"admin": {"viewer"}}))
    assert "hierarchy=RoleHierarchy(roles=3, edges=2)" in repr(policy)
    with pytest.raises(AttributeError):
        policy.hierarchy = None  # type: ignore[misc]
    assert pickle.loads(pickle.dumps(policy)) == policy  # noqa: S301
    # The first five fields keep their order; the hierarchy is keyword-only.
    assert RolePolicy.__match_args__[:5] == (
        "required_roles",
        "actions",
        "require_all",
        "on_miss",
        "name",
    )


def test_explain_shows_a_policy_with_a_hierarchy_like_any_other() -> None:
    engine = AuthorizationEngine(
        [
            RolePolicy({"viewer"}, actions={READ}, hierarchy=HIERARCHY, name="readers"),
            RolePolicy({"admin"}, actions={"report.delete"}, hierarchy=HIERARCHY, name="admins"),
        ]
    )

    allowed = engine.explain(request("admin"))
    denied = engine.explain(request("guest"))

    assert allowed.decision == engine.decide(request("admin"))
    assert allowed.decision.allowed and allowed.decision.policy == "readers"
    assert [(step.policy, step.outcome) for step in allowed.steps] == [
        ("readers", StepOutcome.ALLOW),
        ("admins", StepOutcome.NOT_APPLICABLE),
    ]
    assert allowed.decisive is not None
    assert allowed.decisive.reason == "The subject has a required role."
    assert not denied.decision.allowed and denied.steps[0].outcome is StepOutcome.DENY
    assert "editor" not in allowed.describe() and "viewer" not in allowed.describe()


def naive_expand(inherits: Mapping[str, frozenset[str]], roles: frozenset[str]) -> frozenset[str]:
    """Add inherited roles until nothing changes."""

    expanded = set(roles)
    while True:
        added = {parent for role in expanded for parent in inherits.get(role, ())} - expanded
        if not added:
            return frozenset(expanded)
        expanded |= added


ROLE_NAMES = [f"r{index}" for index in range(12)]


@st.composite
def acyclic_hierarchies(draw: st.DrawFn) -> dict[str, frozenset[str]]:
    # A role may inherit only roles later in a drawn order, so there is no cycle.
    order = draw(st.permutations(ROLE_NAMES))
    inherits: dict[str, frozenset[str]] = {}
    for position, role in enumerate(order):
        if draw(st.booleans()):
            inherits[role] = draw(st.frozensets(st.sampled_from(order[position + 1 :] or [role])))
            inherits[role] -= {role}
    return inherits


@settings(max_examples=300, deadline=None)
@given(
    inherits=acyclic_hierarchies(),
    roles=st.frozensets(st.sampled_from([*ROLE_NAMES, "unknown-1", "unknown-2"])),
)
def test_expand_matches_a_naive_fixed_point(
    inherits: dict[str, frozenset[str]], roles: frozenset[str]
) -> None:
    hierarchy = RoleHierarchy(inherits)

    expanded = hierarchy.expand(roles)

    assert expanded == naive_expand(inherits, roles)
    assert roles <= expanded
    assert hierarchy.expand(expanded) == expanded
    assert RoleHierarchy.from_dict(hierarchy.to_dict()) == hierarchy


@settings(max_examples=200, deadline=None)
@given(
    inherits=st.dictionaries(
        st.sampled_from(ROLE_NAMES), st.frozensets(st.sampled_from(ROLE_NAMES)), max_size=8
    )
)
def test_any_mapping_is_either_built_or_refused_for_a_real_cycle(
    inherits: dict[str, frozenset[str]],
) -> None:
    has_cycle = any(
        role in naive_expand(inherits, frozenset(parents)) for role, parents in inherits.items()
    )

    if has_cycle:
        with pytest.raises(ValueError, match="cycle"):
            RoleHierarchy(inherits)
    else:
        hierarchy = RoleHierarchy(inherits)
        for role in ROLE_NAMES:
            assert hierarchy.expand({role}) == naive_expand(inherits, frozenset({role}))

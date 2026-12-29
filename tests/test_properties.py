from __future__ import annotations

import json
import math

from hypothesis import given, settings
from hypothesis import strategies as st
from reference_authorization_model import deny_overrides, exact_equal, list_operator

from access_gate import (
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Comparison,
    ContextAttribute,
    Decision,
    Effect,
    FunctionPolicy,
    Not,
    Resource,
    Subject,
    dumps_policy,
    loads_policy,
    policy_fingerprint,
)
from access_gate.strategies import DenyOverrides

JSON_SCALAR = (
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text()
)
JSON_VALUE = st.recursive(
    JSON_SCALAR,
    lambda children: st.lists(children, max_size=8)
    | st.dictionaries(st.text(max_size=20), children, max_size=8),
    max_leaves=25,
)


@settings(max_examples=200, deadline=None)
@given(JSON_VALUE)
def test_authorization_values_are_immutable_json_round_trips(value: object) -> None:
    attributes = {"value": value}
    request = AuthorizationRequest(
        Subject("subject-1", attributes=attributes),
        "resource.read",
        Resource("record", "record-1", attributes),
        context=attributes,
        action_attributes=attributes,
    )
    snapshot = request.to_dict()

    attributes["value"] = "mutated"

    assert request.to_dict() == snapshot
    json.dumps(snapshot, allow_nan=False)


@settings(max_examples=200, deadline=None)
@given(JSON_SCALAR, JSON_SCALAR)
def test_exact_equality_matches_independent_reference(left: object, right: object) -> None:
    condition = ContextAttribute("left").equals(ContextAttribute("right"))
    request = AuthorizationRequest(
        Subject("subject-1"),
        "compare",
        context={"left": left, "right": right},
    )

    result = condition.evaluate(request, AttributePolicy(condition).operators)

    if left is None and right is None:
        assert result.state.value == "indeterminate"
    else:
        assert (result.state.value == "match") is exact_equal(left, right)


def _retyped(value: object, mode: str) -> object:
    if isinstance(value, bool):
        return int(value) if mode == "bool_as_int" else value
    if isinstance(value, int) and mode == "int_as_float" and abs(value) <= 2**53:
        return float(value)
    if isinstance(value, list):
        return [_retyped(item, mode) for item in value]
    if isinstance(value, dict):
        return {key: _retyped(item, mode) for key, item in value.items()}
    return value


@settings(max_examples=200, deadline=None)
@given(JSON_VALUE, st.sampled_from(["same", "bool_as_int", "int_as_float"]))
def test_nested_equality_matches_independent_reference(value: object, mode: str) -> None:
    other = _retyped(value, mode)
    condition = ContextAttribute("left").equals(ContextAttribute("right"))
    request = AuthorizationRequest(
        Subject("subject-1"),
        "compare",
        context={"left": value, "right": other},
    )

    result = condition.evaluate(request, AttributePolicy(condition).operators)

    if value is None:
        assert result.state.value == "indeterminate"
    else:
        assert (result.state.value == "match") is exact_equal(value, other)


COLLECTION_OPERATORS = (
    "in",
    "not_in",
    "contains",
    "not_contains",
    "intersects",
    "subset_of",
    "superset_of",
)
# A few values that meet often, null among them, and any others.
MEMBER = st.none() | st.sampled_from(["a", "b", "", 1, 1.0, True, 0, False]) | JSON_SCALAR
MEMBERS = st.lists(MEMBER, max_size=8) | st.lists(st.none() | st.sampled_from("ab"), max_size=4)


@settings(max_examples=1500, deadline=None)
@given(st.sampled_from(COLLECTION_OPERATORS), MEMBERS, MEMBERS, MEMBER)
def test_list_operators_between_attributes_match_independent_reference(
    operator: str, first: list[object], second: list[object], member: object
) -> None:
    left: object = member if operator in {"in", "not_in"} else first
    right: object = member if operator in {"contains", "not_contains"} else second
    condition = Comparison(ContextAttribute("left"), operator, ContextAttribute("right"))
    request = AuthorizationRequest(
        Subject("subject-1"), "compare", context={"left": left, "right": right}
    )

    result = condition.evaluate(request, AttributePolicy(condition).operators)

    expected = list_operator(operator, left, right)
    assert result.state.value == {True: "match", False: "no_match", None: "indeterminate"}[expected]
    assert result.metadata.get("issue") == ("null_operands" if expected is None else None)


NAN = math.nan


@settings(max_examples=300, deadline=None)
@given(
    st.lists(st.integers(min_value=0, max_value=3), max_size=6).map(lambda xs: [*xs, NAN]),
    st.integers(min_value=0, max_value=3),
    st.sampled_from(COLLECTION_OPERATORS),
    st.data(),
)
def test_a_nan_member_is_indeterminate_in_every_member_order(
    values: list[object],
    member: int,
    operator: str,
    data: st.DataObject,
) -> None:
    def state(collection: list[object]) -> str:
        if operator in {"in", "not_in"}:
            left, right = member, collection
        elif operator in {"contains", "not_contains"}:
            left, right = collection, member
        else:
            left, right = collection, [member]
        condition = ContextAttribute("left").compare(operator, ContextAttribute("right"))
        request = AuthorizationRequest(
            Subject("subject-1"),
            "compare",
            context={"left": left, "right": right},
        )
        return condition.evaluate(request, AttributePolicy(condition).operators).state.value

    reordered = data.draw(st.permutations(values))

    assert state(values) == state(reordered) == "indeterminate"


@settings(max_examples=150, deadline=None)
@given(
    st.lists(st.sampled_from(["allow", "deny", "abstain"]), max_size=30),
)
def test_deny_overrides_matches_independent_truth_table(effects: list[str]) -> None:
    decisions = [
        Decision(Effect(effect), f"{effect} decision", policy=f"policy-{index}")
        for index, effect in enumerate(effects)
        if effect != "abstain"
    ]
    request = AuthorizationRequest(Subject("subject-1"), "read")

    actual = DenyOverrides().combine(request, decisions)

    assert actual.effect.value == deny_overrides(effects)


@settings(max_examples=150, deadline=None)
@given(JSON_SCALAR, JSON_SCALAR, st.text(min_size=1, max_size=30))
def test_policy_round_trip_preserves_identity_and_decision(
    configured: object,
    supplied: object,
    name_suffix: str,
) -> None:
    safe_suffix = name_suffix.encode("unicode_escape").hex()[:40] or "00"
    original = AttributePolicy(
        ContextAttribute("value").equals(configured),
        name=f"property_{safe_suffix}",
    )
    restored = loads_policy(dumps_policy(original, indent=None))
    request = AuthorizationRequest(Subject("subject-1"), "read", context={"value": supplied})

    assert restored.to_dict() == original.to_dict()
    assert policy_fingerprint(restored) == policy_fingerprint(original)
    assert restored.evaluate(request) == original.evaluate(request)


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(["in", "not_in"]), st.one_of(st.none(), st.integers(), st.text()))
def test_malformed_collection_operands_never_grant(operator: str, malformed: object) -> None:
    policy = AttributePolicy(ContextAttribute("role").compare(operator, malformed))
    request = AuthorizationRequest(
        Subject("subject-1"),
        "read",
        context={"role": "admin"},
    )

    assert not AuthorizationEngine([policy]).decide(request).allowed


@settings(max_examples=100, deadline=None)
@given(st.text(min_size=1), st.text(min_size=1))
def test_missing_data_under_negation_never_grants(attribute: str, action: str) -> None:
    safe_attribute = attribute.replace(".", "_")
    policy = AttributePolicy(Not(ContextAttribute(safe_attribute).equals(True)))

    decision = AuthorizationEngine([policy]).decide(
        AuthorizationRequest(Subject("subject-1"), action)
    )

    assert not decision.allowed


@settings(max_examples=100, deadline=None)
@given(st.text(min_size=1))
def test_no_applicable_grant_is_always_denied(action: str) -> None:
    policy = FunctionPolicy(
        "different_action",
        lambda request: Decision.allow("Allowed."),
        actions={"reserved.action"},
    )

    decision = AuthorizationEngine([policy]).decide(
        AuthorizationRequest(Subject("subject-1"), action)
    )

    assert action == "reserved.action" or not decision.allowed

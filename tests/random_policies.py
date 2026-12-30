"""Random policies, subjects and contexts for the tests of resource filters.

A case is likely to select some of the rows that hold the values below, and
some of what it compares is of another type or missing.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest

pytest.importorskip("hypothesis")

from hypothesis import strategies as st  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthenticatedPolicy,
    Effect,
    MissEffect,
    OwnerPolicy,
    RoleActionsPolicy,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.abac import (  # noqa: E402
    AllOf,
    AnyOf,
    AttributeRef,
    AttributeSource,
    Comparison,
    Literal,
    Not,
)

UUIDS = [uuid.UUID(int=number) for number in (0xA1, 0xB2, 0xC3)]
# To many a collation "a", "A", "á" and "a " are one text.
STRINGS = ["a", "b", "A", "", " a", "1", "0", "42", "á", "a "]
# Longer than the columns of the databases hold. Two of their values begin these.
LONGER = ["42nd", " ab"]
INTEGERS = [-2, -1, 0, 1, 2, 3, 42, 2**40]
SCALARS = ["s1", "s2", "i1", "i2", "b1", "owner", "uid", "tenant", "team"]
LISTS = ["readers", "labels", "numbers", "flags", "uids"]
ATTRIBUTES = SCALARS + LISTS

scalars = st.one_of(
    st.sampled_from(STRINGS + LONGER),
    st.sampled_from(INTEGERS),
    st.sampled_from([True, False, None]),
    st.sampled_from([str(value) for value in UUIDS] + [str(UUIDS[0]).upper(), UUIDS[0].hex]),
    st.sampled_from([1.0, 2.5, -0.5, 0.0, float("inf"), float("-inf"), float("nan"), 2.0**70, 3.0]),
    st.sampled_from(["01", "+1", "-0", "1 ", str(2**40), str(2**70), "x"]),
    st.sampled_from([2**63, -(2**63) - 1, 2**63 - 1, -(2**63)]),
    st.integers(-3, 50),
)
values = st.one_of(
    scalars,
    scalars,
    st.lists(scalars, max_size=5),
    st.lists(scalars, max_size=4).map(tuple),
    st.dictionaries(st.sampled_from(STRINGS), scalars, max_size=3),
    st.lists(st.lists(scalars, max_size=2), max_size=2),
)
resource_references = st.sampled_from(
    [f"attributes.{name}" for name in ATTRIBUTES] * 3
    + [
        "kind",
        "id",
        "attributes.gone",
        "attributes.s1.deep",
        "id.deep",
        "kind.deep",
        "other",
        "attributes.i1",
    ]
).map(lambda path: AttributeRef(AttributeSource.RESOURCE, path))
known_references = st.one_of(
    st.sampled_from(
        [
            "id",
            "authenticated",
            "roles",
            "attributes.x",
            "attributes.y",
            "attributes.z",
            "attributes.team",
            "attributes.nope",
            "attributes.x.deep",
        ]
    ).map(lambda path: AttributeRef(AttributeSource.SUBJECT, path)),
    st.sampled_from(["c1", "c2", "nope"]).map(
        lambda path: AttributeRef(AttributeSource.CONTEXT, path)
    ),
    st.sampled_from(["name", "attributes.a"]).map(
        lambda path: AttributeRef(AttributeSource.ACTION, path)
    ),
    values.map(Literal),
    values.map(Literal),
)
OPERATORS = [
    "eq",
    "neq",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "intersects",
    "subset_of",
    "superset_of",
    "gt",
    "gte",
    "lt",
    "lte",
]
POOLS: dict[str, list[Any]] = {
    "s1": STRINGS + LONGER,
    "s2": STRINGS,
    "tenant": ["a", "b", "", "A", "a ", *LONGER],
    "i1": INTEGERS,
    "i2": INTEGERS,
    "b1": [True, False],
    "owner": [str(number) for number in INTEGERS],
    "uid": [str(value) for value in UUIDS],
    "team": ["a", "b", "A", "", "42", "á", "a ", *LONGER],
    "readers": ["1", "2", "3", "4", "9"],
    "labels": ["a", "b", "A", "", "42", "x", "á", "a ", *LONGER],
    "numbers": INTEGERS,
    "flags": [True, False],
    "uids": [str(value) for value in UUIDS],
}
MIRRORED = {
    "gt": "lt",
    "lt": "gt",
    "gte": "lte",
    "lte": "gte",
    "contains": "in",
    "not_contains": "not_in",
    "subset_of": "superset_of",
    "superset_of": "subset_of",
}


@st.composite
def typed_comparison(draw: st.DrawFn, hints: list[Any]) -> Comparison:
    """A comparison likely to select some rows: an attribute against values of its kind."""

    name = draw(st.sampled_from(ATTRIBUTES))
    reference = AttributeRef(AttributeSource.RESOURCE, f"attributes.{name}")
    pool = POOLS[name] + ([None] if draw(st.integers(0, 5)) == 0 else [])
    if name in LISTS:
        listed = st.lists(st.sampled_from(pool), max_size=5)
        operator, known = draw(
            st.one_of(
                st.tuples(st.sampled_from(["contains", "not_contains"]), st.sampled_from(pool)),
                st.tuples(st.sampled_from(["intersects", "subset_of", "superset_of"]), listed),
            )
        )
        if draw(st.booleans()):
            return Comparison(reference, operator, Literal(known))
        return Comparison(Literal(known), MIRRORED.get(operator, operator), reference)
    numeric = name in ("i1", "i2")
    operator = draw(
        st.sampled_from(
            ["eq", "neq", "in", "not_in", "contains", "not_contains"]
            + (["gt", "gte", "lt", "lte"] * 2 if numeric else [])
        )
    )
    if operator in ("in", "not_in", "contains", "not_contains"):
        members = Literal(draw(st.lists(st.sampled_from(pool), max_size=4)))
        if operator in ("in", "not_in"):
            return Comparison(reference, operator, members)
        return Comparison(members, operator, reference)
    value = draw(st.sampled_from(pool + ([1.5, 2.0, -0.5] if numeric else [])))
    known: Any = (
        Literal(value) if draw(st.booleans()) else AttributeRef(AttributeSource.CONTEXT, "c1")
    )
    hints.append(value)
    if draw(st.booleans()):
        return Comparison(reference, operator, known)
    return Comparison(known, MIRRORED.get(operator, operator), reference)


@st.composite
def comparison(draw: st.DrawFn, hints: list[Any]) -> Comparison:
    if draw(st.integers(0, 3)) != 0:
        return draw(typed_comparison(hints))
    operator = draw(st.sampled_from(OPERATORS * 3 + ["exists", "not_exists", "bogus"]))
    shape = draw(st.sampled_from(["rk", "rk", "rk", "kr", "kr", "kk", "rr"]))
    left = draw(resource_references if shape[0] == "r" else known_references)
    if operator in ("exists", "not_exists"):
        return Comparison(left, operator)
    right = draw(resource_references if shape[1] == "r" else known_references)
    return Comparison(left, operator, right)


def conditions(hints: list[Any]) -> st.SearchStrategy[Any]:
    return st.recursive(
        comparison(hints),
        lambda inner: st.one_of(
            st.lists(inner, min_size=1, max_size=3).map(lambda parts: AllOf(*parts)),
            st.lists(inner, min_size=1, max_size=3).map(lambda parts: AnyOf(*parts)),
            inner.map(Not),
        ),
        max_leaves=6,
    )


miss = st.sampled_from([MissEffect.DENY, MissEffect.ABSTAIN])


@st.composite
def policy(draw: st.DrawFn, index: int, hints: list[Any]) -> Any:
    kind = draw(st.sampled_from(["abac"] * 6 + ["owner", "tenant", "role", "roles", "auth"]))
    actions = draw(st.sampled_from([None, None, ["read"], ["write"], ["read", "write"]]))
    name = f"p{index}"
    if kind == "abac":
        return AttributePolicy(
            draw(conditions(hints)),
            actions=actions,
            match_effect=draw(st.sampled_from([Effect.ALLOW, Effect.ALLOW, Effect.DENY])),
            on_no_match=draw(
                st.sampled_from([None, MissEffect.DENY, MissEffect.ABSTAIN, MissEffect.ABSTAIN])
            ),
            on_indeterminate=draw(
                st.sampled_from([MissEffect.DENY, MissEffect.ABSTAIN, MissEffect.ABSTAIN])
            ),
            name=name,
        )
    if kind == "owner":
        return OwnerPolicy(
            actions=actions,
            owner_attribute=draw(
                st.sampled_from(["owner", "s1", "i1", "uid", "gone", "tenant", "readers"])
            ),
            on_miss=draw(miss),
            name=name,
        )
    if kind == "tenant":
        return TenantBoundaryPolicy(
            actions=actions,
            resource_attribute=draw(
                st.sampled_from(["tenant", "tenant", "s1", "i1", "owner", "gone", "team", "labels"])
            ),
            name=name,
        )
    if kind == "role":
        roles = draw(st.sampled_from([["admin"], ["user"], ["admin", "user"]]))
        return RolePolicy(roles, actions=actions, on_miss=draw(miss), name=name)
    if kind == "roles":
        some = st.sets(st.sampled_from(["read", "write"]), min_size=1)
        grants = draw(st.dictionaries(st.sampled_from(["admin", "user"]), some, min_size=1))
        return RoleActionsPolicy(grants, on_miss=draw(miss), name=name)
    return AuthenticatedPolicy(actions=actions, name=name)


@st.composite
def cases(draw: st.DrawFn) -> tuple[Any, ...]:
    hints: list[Any] = []
    policies = [draw(policy(index, hints)) for index in range(draw(st.integers(1, 3)))]
    if draw(st.booleans()):
        policies.append(AuthenticatedPolicy(name="base"))
    authenticated = draw(st.sampled_from([True, True, True, False]))
    identifiers = ["42", "1", "a", "42", "1", "2", "3", str(UUIDS[0]), "-2", "0", str(2**40)]
    identifier = draw(st.sampled_from(identifiers + ([] if authenticated else [""])))
    attributes = draw(
        st.dictionaries(st.sampled_from(["x", "y", "z", "tenant_id", "team"]), values, max_size=5)
    )
    if draw(st.booleans()):
        attributes["tenant_id"] = draw(st.sampled_from(["a", "b", "", "A", None, 1]))
    roles = frozenset(draw(st.sampled_from([[], ["admin"], ["user"]])))
    subject = Subject(identifier, authenticated, roles, attributes)
    context = draw(st.dictionaries(st.sampled_from(["c1", "c2"]), values, max_size=2))
    if hints and draw(st.integers(0, 4)) != 0:
        context["c1"] = draw(st.sampled_from(hints))
    action_attributes = draw(st.dictionaries(st.sampled_from(["a"]), values, max_size=1))
    action = draw(st.sampled_from(["read", "read", "write", "other"]))
    return policies, subject, context, action_attributes, action

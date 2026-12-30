"""Conditions joined with ``&``, ``|`` and ``~``, and what is no condition at all."""

from __future__ import annotations

import copy
import functools
import operator
import pickle
import random
import warnings
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from access_gate import (
    ACTION_NAME,
    RESOURCE_ID,
    RESOURCE_KIND,
    SUBJECT_AUTHENTICATED,
    SUBJECT_ID,
    SUBJECT_ROLES,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Comparison,
    Condition,
    ConditionResult,
    ConditionState,
    ContextAttribute,
    Decision,
    FunctionPolicy,
    Not,
    OperatorRegistry,
    OwnerPolicy,
    Resource,
    ResourceAttribute,
    RoleActionsPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
    dumps_policy,
    loads_policy,
    policy_fingerprint,
)
from access_gate.abac import MISSING
from access_gate.proofs import Invariant, InvariantError

TENANT = ResourceAttribute("tenant_id").equals(SubjectAttribute("tenant_id"))
MINE = ResourceAttribute("owner_id").equals(SUBJECT_ID)
PUBLIC = ResourceAttribute("status").equals("public")
DRAFT = ResourceAttribute("status").equals("draft")


class Weekday:
    """A condition of an application's own."""

    def __init__(self, state: ConditionState = ConditionState.MATCH) -> None:
        self.state = state

    def evaluate(
        self, request: AuthorizationRequest, operators: OperatorRegistry
    ) -> ConditionResult:
        return ConditionResult(self.state, "The day was looked up.")

    def to_dict(self) -> dict[str, object]:
        return {"type": "weekday"}


# --- joining -----------------------------------------------------------------------------------


def test_the_signs_make_the_groups() -> None:
    assert TENANT & MINE == AllOf(TENANT, MINE)
    assert MINE | PUBLIC == AnyOf(MINE, PUBLIC)
    assert ~DRAFT == Not(DRAFT)
    assert ~(MINE | PUBLIC) == Not(AnyOf(MINE, PUBLIC))
    assert ~~DRAFT == Not(Not(DRAFT))
    # As in arithmetic: & before |, and ~ before both.
    assert TENANT & MINE | PUBLIC == AnyOf(AllOf(TENANT, MINE), PUBLIC)
    assert TENANT & (MINE | PUBLIC) & ~DRAFT == AllOf(TENANT, AnyOf(MINE, PUBLIC), Not(DRAFT))


def test_a_chain_is_one_group_in_the_order_it_is_written() -> None:
    assert TENANT & MINE & PUBLIC == AllOf(TENANT, MINE, PUBLIC)
    assert TENANT & (MINE & PUBLIC) == AllOf(TENANT, MINE, PUBLIC)
    assert (TENANT & MINE) & (PUBLIC & DRAFT) == AllOf(TENANT, MINE, PUBLIC, DRAFT)
    assert TENANT | (MINE | PUBLIC) == AnyOf(TENANT, MINE, PUBLIC)
    assert (TENANT | MINE) | (PUBLIC | DRAFT) == AnyOf(TENANT, MINE, PUBLIC, DRAFT)

    # A policy may nest 64 deep; a rule put together from many parts is not deep.
    parts = [ResourceAttribute("reader").equals(str(number)) for number in range(300)]
    for join in (operator.and_, operator.or_):
        AttributePolicy(functools.reduce(join, parts))


def test_a_group_is_not_changed_by_joining_it() -> None:
    first = TENANT & MINE
    second = first & PUBLIC
    either = first | PUBLIC
    first &= DRAFT

    assert second == AllOf(TENANT, MINE, PUBLIC)
    assert either == AnyOf(AllOf(TENANT, MINE), PUBLIC)
    assert first == AllOf(TENANT, MINE, DRAFT)


def test_a_condition_of_the_applications_own_joins_from_either_side() -> None:
    weekday: Condition = Weekday()

    assert (TENANT & weekday).conditions == (TENANT, weekday)
    assert (weekday & TENANT).conditions == (weekday, TENANT)
    assert (TENANT | weekday).conditions == (TENANT, weekday)
    assert (weekday | TENANT).conditions == (weekday, TENANT)
    assert (weekday & (TENANT & MINE)).conditions == (weekday, TENANT, MINE)
    assert (weekday | (TENANT | MINE)).conditions == (weekday, TENANT, MINE)
    assert (weekday | (TENANT & MINE)).conditions == (weekday, TENANT & MINE)


def test_the_policy_is_the_same_however_it_is_written() -> None:
    with_signs = AttributePolicy(TENANT & (MINE | PUBLIC) & ~DRAFT, actions={"read"})
    with_groups = AttributePolicy(AllOf(TENANT, AnyOf(MINE, PUBLIC), Not(DRAFT)), actions={"read"})

    assert policy_fingerprint(with_signs) == policy_fingerprint(with_groups)
    assert loads_policy(dumps_policy(with_signs)).condition == with_signs.condition


def test_conditions_still_copy_pickle_and_hash() -> None:
    rule = TENANT & (MINE | PUBLIC) & ~DRAFT

    assert pickle.loads(pickle.dumps(rule)) == rule == copy.deepcopy(rule)
    assert {rule: 1}[TENANT & (MINE | PUBLIC) & ~DRAFT] == 1
    assert {SUBJECT_ID, AttributeRef(AttributeSource.SUBJECT, "id")} == {SUBJECT_ID}
    assert not hasattr(TENANT, "__dict__") and not hasattr(rule, "__dict__")


def test_a_chain_decides_as_the_nested_groups_do() -> None:
    rng = random.Random(5)
    request = AuthorizationRequest(Subject("alice"), "read")
    operators = OperatorRegistry()
    states = list(ConditionState)
    for _ in range(400):
        a, b, c = (Weekday(rng.choice(states)) for _ in range(3))
        one, two, three = (AllOf(a), AllOf(b), AllOf(c))
        for chain, nested in (
            (one & two & three, AllOf(AllOf(one, two), three)),
            (one | two | three, AnyOf(AnyOf(one, two), three)),
            (one & two | three, AnyOf(AllOf(one, two), three)),
            (~(one & two), Not(AllOf(one, two))),
        ):
            assert (
                chain.evaluate(request, operators).state
                is nested.evaluate(request, operators).state
            )


# --- the parts every request has ---------------------------------------------------------------


def test_the_named_parts_read_what_they_say() -> None:
    request = AuthorizationRequest(
        Subject("alice", roles={"editor"}), "document.read", Resource("document", "7")
    )

    assert SUBJECT_ID.resolve(request) == "alice"
    assert SUBJECT_AUTHENTICATED.resolve(request) is True
    assert SUBJECT_ROLES.resolve(request) == {"editor"}
    assert RESOURCE_ID.resolve(request) == "7"
    assert RESOURCE_KIND.resolve(request) == "document"
    assert ACTION_NAME.resolve(request) == "document.read"


# --- Python's own words ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "mistake",
    [
        lambda: TENANT and MINE,
        lambda: TENANT or MINE,
        lambda: not DRAFT,
        lambda: all([TENANT, MINE]),
        lambda: any([TENANT, MINE]),
        lambda: MINE if TENANT & MINE else PUBLIC,
        lambda: (MINE | PUBLIC) and TENANT,
        lambda: ~DRAFT and TENANT,
    ],
)
def test_a_condition_used_as_a_boolean_warns_where_it_is_written(
    mistake: Callable[[], object],
) -> None:
    with pytest.warns(FutureWarning, match="join conditions with &, | and ~") as seen:
        mistake()

    assert {warning.filename for warning in seen} == {__file__}


@pytest.mark.filterwarnings("ignore::FutureWarning")
def test_what_the_warning_is_about() -> None:
    # Not a bug in the test: this is what Python makes of it, and why it warns.
    assert (TENANT and MINE) is MINE
    assert (TENANT or MINE) is TENANT
    assert (ResourceAttribute("status") != "draft" and MINE) is MINE


@pytest.mark.parametrize("value", ["draft", 1, 1.5, True, b"x", ("a",), ["a"], {"a"}, object()])
def test_an_attribute_compared_with_a_value_warns(value: object) -> None:
    status = ResourceAttribute("status")

    for compare in (operator.eq, operator.ne):
        with pytest.warns(FutureWarning, match=r"write \.equals\(\.\.\.\)") as seen:
            answer = compare(status, value)
        assert answer is (compare is operator.ne)
        assert [warning.filename for warning in seen] == [__file__]


def test_an_attribute_used_as_a_boolean_warns() -> None:
    with pytest.warns(FutureWarning, match=r"compare it, as in \.equals\(True\)") as seen:
        assert (ResourceAttribute("is_public") and MINE) is MINE
    assert [warning.filename for warning in seen] == [__file__]


@pytest.mark.parametrize("result", [ConditionResult(state, "because") for state in ConditionState])
def test_a_result_used_as_a_boolean_warns(result: ConditionResult) -> None:
    with pytest.warns(FutureWarning, match=r"test result\.matched") as seen:
        assert bool(result) is True
    assert [warning.filename for warning in seen] == [__file__]


def test_a_missing_attribute_used_as_a_boolean_warns() -> None:
    request = AuthorizationRequest(Subject("alice"), "read")

    found = SubjectAttribute("suspended").resolve(request)

    assert found is MISSING and repr(found) == "MISSING"
    with pytest.warns(FutureWarning, match="`value is MISSING`") as seen:
        assert bool(found) is True
    assert [warning.filename for warning in seen] == [__file__]


@pytest.fixture
def no_warning() -> Iterator[None]:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        yield


@pytest.mark.usefixtures("no_warning")
def test_ordinary_use_does_not_warn() -> None:
    status, other = ResourceAttribute("status"), ResourceAttribute("other")

    assert status == ResourceAttribute("status") and status != other
    assert status != SubjectAttribute("status") and status != None  # noqa: E711
    assert TENANT == ResourceAttribute("tenant_id").equals(SubjectAttribute("tenant_id"))
    assert TENANT != MINE and TENANT != "text" and TENANT is not None
    assert ResourceAttribute("a").exists() != ResourceAttribute("a").equals(status)
    assert status.equals("x") != status.equals(other)
    assert status in [other, status] and {status: 1}.get(other) is None

    engine = AuthorizationEngine([AttributePolicy(TENANT & (MINE | PUBLIC) & ~DRAFT)])
    document = Resource(
        "document", "7", {"tenant_id": "acme", "owner_id": "alice", "status": "private"}
    )
    alice = Subject("alice", attributes={"tenant_id": "acme"})
    assert engine.authorize(alice, "read", document).allowed
    assert not engine.authorize(Subject("alice"), "read", document).allowed


# --- what is no condition ----------------------------------------------------------------------

POLICIES: list[Any] = [
    AttributePolicy(MINE),
    AuthenticatedPolicy(),
    FunctionPolicy("own", lambda request: Decision.allow("yes")),
    OwnerPolicy(),
    RoleActionsPolicy({"admin": {"read"}}),
    RolePolicy({"admin"}),
    SessionAssurancePolicy(),
    TenantBoundaryPolicy(),
]
NO_CONDITIONS: list[tuple[Any, str]] = [
    (True, r"not True\. An attribute compared with == or !="),
    (False, r"not False\. .* So does `not`"),
    (ResourceAttribute("is_public"), r"not the attribute resource\.attributes\.is_public alone"),
    (ContextAttribute("mfa"), r"not the attribute context\.mfa alone"),
    ([MINE, PUBLIC], r"not a list\. Join the conditions first: AllOf\(\*conditions\)"),
    ((MINE, PUBLIC), "not a tuple"),
    ({MINE}, "not a set"),
    (frozenset({MINE}), "not a frozenset"),
    (None, "not an object of type NoneType"),
    ("status = draft", "not an object of type str"),
    *((policy, rf"not the policy '{policy.name}'\. .*SUBJECT_ROLES") for policy in POLICIES),
]


@pytest.mark.parametrize(("value", "message"), NO_CONDITIONS)
def test_what_is_no_condition_is_refused_when_it_is_written(value: Any, message: str) -> None:
    for name, make in (
        ("AllOf takes conditions, ", lambda: AllOf(MINE, value)),
        ("AnyOf takes conditions, ", lambda: AnyOf(value, MINE)),
        ("Not takes a condition, ", lambda: Not(value)),
        ("AttributePolicy takes a condition, ", lambda: AttributePolicy(value)),
        ("& and | join conditions, ", lambda: MINE & value),
        ("& and | join conditions, ", lambda: MINE | value),
        ("& and | join conditions, ", lambda: MINE.__rand__(value)),
        ("& and | join conditions, ", lambda: MINE.__ror__(value)),
    ):
        with pytest.raises(TypeError, match=name + message):
            make()
    if value is not None:
        with pytest.raises(InvariantError, match="^when takes a condition, " + message):
            Invariant("wall", expect="deny", when=value)


@pytest.mark.filterwarnings("ignore::FutureWarning")
def test_a_comparison_by_sign_cannot_become_a_rule() -> None:
    status, tenant = ResourceAttribute("status"), ResourceAttribute("tenant_id")
    for make in (
        lambda: AttributePolicy(status == "public"),  # type: ignore[arg-type]
        lambda: AttributePolicy((status == "public") & MINE),
        lambda: AttributePolicy(MINE & (status != "draft")),  # type: ignore[operator]
        lambda: AttributePolicy(tenant == SubjectAttribute("tenant_id")),  # type: ignore[arg-type]
        lambda: AttributePolicy(not DRAFT),  # type: ignore[arg-type]
    ):
        with pytest.raises(TypeError, match="takes a condition|join conditions"):
            make()


def test_comparisons_take_no_part_in_the_check() -> None:
    # What an attribute is compared with is a value: a list and True are fine there.
    assert ResourceAttribute("status").is_in(["a", "b"]).right is not None
    assert isinstance(ResourceAttribute("is_public").equals(True), Comparison)

from __future__ import annotations

import enum
import math
import operator
import warnings
from collections import UserList
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from types import MappingProxyType
from uuid import UUID

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from access_gate import (
    AttributePolicy,
    AuthorizationRequest,
    ConditionResult,
    ConditionState,
    ContextAttribute,
    Literal,
    MissEffect,
    Resource,
    Subject,
    SubjectAttribute,
    abac,
)
from access_gate.abac import (
    MISSING,
    AttributeRef,
    AttributeSource,
    Operand,
    OperatorRegistry,
    _operand,
)


class _Text(str):
    pass


class _Number(int):
    pass


class _TextEnum(str, enum.Enum):
    A = "a"


class _NumberEnum(enum.IntEnum):
    ONE = 1


class _Plain(enum.Enum):
    A = "a"
    ONE = 1


class _Other(enum.Enum):
    A = "a"


class _Ref(AttributeRef):
    pass


@dataclass(frozen=True)
class _DuckOperand:
    value: object = "duck"

    def resolve(self, request: AuthorizationRequest) -> object:
        return self.value

    def to_dict(self) -> dict[str, object]:
        return {"value": self.value}

    @property
    def label(self) -> str:
        return "duck"


def _reference_operand(value: object) -> Operand:
    """The 0.3.0a1 implementation, kept as the equivalence oracle."""

    if isinstance(value, Operand):
        return value
    return Literal(value)


SCALARS = (
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats()
    | st.text(max_size=8)
    | st.binary(max_size=4)
    | st.text(max_size=4).map(_Text)
    | st.integers().map(_Number)
    | st.sampled_from([_TextEnum.A, _NumberEnum.ONE, math.nan])
)
OPERANDS = (
    SCALARS
    | st.lists(SCALARS, max_size=3)
    | st.lists(SCALARS, max_size=3).map(tuple)
    | st.dictionaries(st.text(max_size=3), SCALARS, max_size=3)
    | st.frozensets(st.text(max_size=3), max_size=3)
    | st.sampled_from(
        [
            SubjectAttribute("tenant"),
            ContextAttribute("method"),
            _Ref(abac.AttributeSource.SUBJECT, "attributes.tenant"),
            Literal("x"),
            Literal(["x", 1]),
            _DuckOperand(),
        ]
    )
)


@settings(max_examples=1000, deadline=None)
@given(OPERANDS)
def test_operand_matches_the_reference_conversion(value: object) -> None:
    expected = _reference_operand(value)
    actual = _operand(value)
    if expected is value:
        assert actual is value
    else:
        assert type(actual) is Literal and type(expected) is Literal
        assert actual.to_dict() == expected.to_dict() or (
            isinstance(value, float) and math.isnan(value) and actual.value is value
        )
        assert type(actual.value) is type(expected.value)


def test_operand_fast_paths_skip_the_runtime_protocol_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    protocol_meta = type(Operand)
    calls: list[object] = []
    original = protocol_meta.__instancecheck__

    def counting(cls: type, instance: object) -> bool:
        calls.append(instance)
        return original(cls, instance)

    reference = SubjectAttribute("tenant")
    literal = Literal("acme")
    monkeypatch.setattr(protocol_meta, "__instancecheck__", counting)
    converted = [_operand(value) for value in ("acme", 1, 1.5, None, b"x")]
    same = [_operand(reference), _operand(literal)]
    subclassed = [_operand(value) for value in (True, _Text("acme"))]
    monkeypatch.undo()

    assert [operand.value for operand in converted] == ["acme", 1, 1.5, None, b"x"]
    assert same[0] is reference and same[1] is literal
    assert all(isinstance(operand, Literal) for operand in subclassed)
    assert calls == [True, _Text("acme")]


def test_default_policy_registry_is_built_without_revalidating_builtins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registrations: list[str] = []
    original = OperatorRegistry.register

    def counting(self: OperatorRegistry, name: str, *args: object, **kwargs: object) -> None:
        registrations.append(name)
        original(self, name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(OperatorRegistry, "register", counting)
    AttributePolicy(SubjectAttribute("tenant").equals("acme"))
    custom = OperatorRegistry({"same": lambda left, right: left == right})
    AttributePolicy(SubjectAttribute("tenant").equals("acme"), operators=custom)

    assert registrations == ["same", *abac._builtins(), "same"]


SAMPLE_OPERANDS = [
    None,
    True,
    1,
    2.5,
    math.nan,
    "a",
    "",
    ("a", "b"),
    frozenset({"a"}),
    MappingProxyType({"a": 1}),
    object(),
]


def test_default_policy_registry_is_equivalent_to_a_frozen_builtin_copy() -> None:
    first = AttributePolicy(SubjectAttribute("tenant").equals("acme"), name="first")
    second = AttributePolicy(SubjectAttribute("tenant").equals("acme"), name="second")
    reference = OperatorRegistry().copy(frozen=True)

    assert first.operators is not second.operators
    assert first.operators._operators is not second.operators._operators
    for registry in (first.operators, second.operators):
        assert type(registry) is OperatorRegistry
        assert registry.frozen
        assert registry.names == reference.names
        assert list(registry._operators) == list(reference._operators)
        with pytest.raises(TypeError, match="frozen"):
            registry.register("custom", lambda left, right: True)
        for name in reference._operators:
            for left in SAMPLE_OPERANDS:
                for right in SAMPLE_OPERANDS:
                    assert _evaluate(registry, name, left, right) == _evaluate(
                        reference, name, left, right
                    )


def test_custom_policy_registry_is_still_copied_and_frozen() -> None:
    custom = OperatorRegistry({"same": lambda left, right: left == right})
    policy = AttributePolicy(SubjectAttribute("tenant").compare("same", "acme"), operators=custom)
    custom.register("later", lambda left, right: True)
    request = AuthorizationRequest(Subject("subject-1", attributes={"tenant": "acme"}), "read")

    assert policy.operators is not custom
    assert policy.operators.frozen and not custom.frozen
    decision = policy.evaluate(request)
    assert not policy.operators.contains("later")
    assert decision is not None and decision.allowed


def _evaluate(registry: OperatorRegistry, name: str, left: object, right: object) -> object:
    try:
        return registry.evaluate(name, left, right)
    except Exception as error:  # noqa: BLE001 - the error itself is compared
        return (type(error), str(error))


_NEGATED = {"neq": "eq", "not_in": "in", "not_contains": "contains"}
_SWAPPED = {"in": "contains", "superset_of": "subset_of"}
_ORDER = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}


def _by_definition(name: str, left: object, right: object) -> bool:
    """Each built-in operator member by member, the equivalence oracle."""

    if name in _NEGATED:
        return not _by_definition(_NEGATED[name], left, right)
    if name in _SWAPPED:
        return _by_definition(_SWAPPED[name], right, left)
    if name == "eq":
        abac._reject_nested_nan((left, right))
        return abac._equal(left, right)
    if name in _ORDER:
        for value in (left, right):
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise TypeError("Ordered comparisons require int or float operands.")
        if math.isnan(left) or math.isnan(right):  # type: ignore[arg-type]
            raise ValueError("NaN is not a comparable authorization value.")
        return bool(_ORDER[name](left, right))
    sides = [(left, "collection")] if name == "contains" else [(left, "left"), (right, "right")]
    for values, operand in sides:
        if isinstance(values, str | bytes) or not isinstance(values, Collection):
            raise TypeError(f"{operand} operand must be a non-string collection.")
    assert isinstance(left, Collection)
    if name == "contains":
        abac._reject_nested_nan(left, (right,))
        return any(abac._equal(item, right) for item in left)
    assert isinstance(right, Collection)
    abac._reject_nested_nan(left, right)
    found = [any(abac._equal(item, other) for other in right) for item in left]
    return any(found) if name == "intersects" else all(found)


def _is_confusion(name: str, left: object, right: object) -> bool:
    """Whether members of an ordinary enum meet other values, and none of their enum.

    Said of each pair of values, for a comparison that finds no equal ones.
    """

    lists = (list, tuple, set, frozenset)
    if name in _ORDER:
        return False
    if name in {"eq", "neq"}:
        left, right = ([side] if not isinstance(side, lists) else side for side in (left, right))
    elif name in {"in", "not_in"}:
        left = [left]
    elif name in {"contains", "not_contains"}:
        right = [right]

    def kind(value: object) -> object:
        return type(value) if isinstance(value, _Plain | _Other) else "plain"

    assert isinstance(left, Collection) and isinstance(right, Collection)
    met = [
        (kind(one), kind(other))
        for one in left
        for other in right
        if one is not None and other is not None
    ]
    return bool(met) and all(mine != theirs for mine, theirs in met)


_IDS = st.integers(-3, 5) | st.sampled_from([-1, -2, 2**61 - 1, 2**62 - 2, -(2**61), 2**70])
_ENUMS = st.sampled_from([_Plain.A, _Plain.ONE, _Other.A])
_MEMBERS = (
    st.none()
    | st.booleans()
    | _IDS
    | st.sampled_from([0.0, -0.0, 1.0, 2.0**61, math.inf, math.nan, 1j])
    | st.sampled_from(["a", "b", "", "1", b"a", b"", _Text("a"), _TextEnum.A])
    | st.sampled_from([_Number(1), _NumberEnum.ONE, Decimal("1"), Decimal("NaN")])
    | st.sampled_from([UUID(int=1), date(2026, 1, 1)])
    | _ENUMS
)


def _collections(members: st.SearchStrategy[object]) -> st.SearchStrategy[object]:
    lists = st.lists(members, max_size=6)
    return (
        lists
        | lists.map(tuple)
        | lists.map(frozenset)
        | lists.map(set)
        | lists.map(UserList)
        | lists.map(lambda items: dict.fromkeys(items, 0))
    )


# Mostly collections of one type, as they are in practice and as the short way takes.
_COMPARED = (
    _MEMBERS
    | _collections(st.sampled_from(["a", "b", "c", ""]))
    | _collections(_IDS)
    | _collections(st.booleans())
    | _collections(st.none() | st.sampled_from([b"a", b"b"]))
    | _collections(st.none() | _ENUMS)
    | _collections(_MEMBERS)
    | st.lists(st.lists(_MEMBERS, max_size=2), max_size=3)
)


@settings(max_examples=3000, deadline=None)
@given(st.sampled_from(sorted(abac._builtins())), _COMPARED, _COMPARED)
def test_operators_match_their_definition(name: str, left: object, right: object) -> None:
    expected: object
    try:
        expected = _by_definition(name, left, right)
    except Exception as error:  # noqa: BLE001 - the error itself is compared
        expected = (type(error), str(error))

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert _evaluate(OperatorRegistry(), name, left, right) == expected
    finds_none = expected is (name in _NEGATED)
    assert bool(caught) == (finds_none and _is_confusion(name, left, right))
    assert {warning.category for warning in caught} <= {FutureWarning}


def test_a_collection_of_one_type_is_compared_without_a_call_for_each_member(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: object) -> None:
        raise AssertionError("A member was compared on its own.")

    for name in ("_equal", "_exact_key", "_reject_nested_nan", "_exact_key_set"):
        monkeypatch.setattr(abac, name, fail)
    evaluate = OperatorRegistry().evaluate
    names, ids = [f"role-{n}" for n in range(60)], list(range(60))
    for shape in (tuple, list, frozenset, set):
        for values, member, other in ((names, "role-7", "x"), (ids, 7, 99)):
            collection = shape(values)
            assert evaluate("contains", collection, member)
            assert evaluate("not_in", other, collection)
            assert evaluate("intersects", collection, [other, member])
            assert evaluate("superset_of", collection, (member,))
            assert not evaluate("subset_of", collection, {member, other})
    assert evaluate("eq", "a", "a") and evaluate("neq", 1, True) and evaluate("neq", "a", b"a")
    assert evaluate("subset_of", [], ()) and not evaluate("intersects", [], names)


def _reference_resolve(reference: AttributeRef, request: AuthorizationRequest) -> object:
    """The implementation of 1.2, kept as the equivalence oracle."""

    subject, resource = request.subject, request.resource
    root: object
    if reference.source is AttributeSource.SUBJECT:
        root = {
            "id": subject.identifier,
            "authenticated": subject.authenticated,
            "roles": subject.roles,
            "attributes": subject.attributes,
        }
    elif reference.source is AttributeSource.RESOURCE:
        if resource is None:
            return MISSING
        root = {
            "id": resource.identifier,
            "kind": resource.kind,
            "attributes": resource.attributes,
        }
    elif reference.source is AttributeSource.ACTION:
        root = {"name": request.action, "attributes": request.action_attributes}
    else:
        root = request.context
    current: object = root
    for segment in reference.path.split("."):
        if not isinstance(current, Mapping) or segment not in current:
            return MISSING
        current = current[segment]
    return current


class _Bag(Mapping[str, object]):
    """A mapping of the application's own, which a snapshot turns into a plain one."""

    def __getitem__(self, key: str) -> object:
        return {"a": 1}[key]

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(["a"])

    def __len__(self) -> int:
        return 1


@pytest.mark.parametrize("source", AttributeSource)
@pytest.mark.parametrize("with_resource", [True, False])
def test_attributes_are_read_as_from_a_dictionary(
    source: AttributeSource, with_resource: bool
) -> None:
    attributes = {
        "a": 1,
        "none": None,
        "text": "abc",
        "list": ["a"],
        "deep": {"a": {"b": "x", "": "empty"}, "none": None},
        "bag": _Bag(),
        "attributes": {"a": "inner"},
    }
    request = AuthorizationRequest(
        Subject("u", roles=frozenset({"r"}), attributes=attributes),
        "read",
        Resource("document", "d", attributes) if with_resource else None,
        attributes,
        attributes,
    )
    firsts = ["id", "kind", "authenticated", "roles", "name", "attributes", "a", "deep", "nope"]
    rests = [
        *("", ".a", ".none", ".none.a", ".text.a", ".list.a", ".list.0", ".missing", ".id"),
        *(".deep", ".deep.a", ".deep.a.b", ".deep.a.b.c", ".deep.none.a", ".bag.a", ".bag.b"),
        *(".attributes", ".attributes.a"),
    ]
    found = 0
    for path in (first + rest for first in firsts for rest in rests):
        reference = AttributeRef(source, path)
        expected = _reference_resolve(reference, request)
        assert reference.resolve(request) is expected, path
        found += expected is not MISSING
    assert found > 5 or (source is AttributeSource.RESOURCE and not with_resource)
    assert AttributeRef(source, "a.b").label == f"{source.value}.a.b"


def test_attributes_that_are_no_snapshot_are_read_as_well() -> None:
    class Unchecked(Subject):
        """An application's own subject, which keeps what it is given."""

        def __post_init__(self) -> None:
            pass

    subject = Unchecked("u", attributes={"plain": {"a": 1}, "bag": _Bag()})
    assert type(subject.attributes) is dict
    request = AuthorizationRequest(subject, "read")

    def read(path: str) -> object:
        return AttributeRef(AttributeSource.SUBJECT, f"attributes.{path}").resolve(request)

    assert (read("plain.a"), read("bag.a")) == (1, 1)
    assert (read("other"), read("plain.b"), read("bag.b"), read("plain.a.b")) == (MISSING,) * 4


@pytest.mark.parametrize("closes", [True, False])
def test_what_an_asynchronous_condition_returns_is_closed_and_refused(closes: bool) -> None:
    closed = []

    class Pending:
        def __await__(self):  # type: ignore[no-untyped-def]
            yield

    class Closing(Pending):
        def close(self) -> None:
            closed.append(self)

    class Asynchronous:
        def evaluate(self, *args: object) -> object:
            return Closing() if closes else Pending()

        def to_dict(self) -> dict[str, object]:
            return {"type": "asynchronous"}

    policy = AttributePolicy(Asynchronous(), on_no_match=MissEffect.ABSTAIN)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="must be synchronous"):
        policy.evaluate(AuthorizationRequest(Subject("u"), "read"))
    assert len(closed) == closes


def test_only_a_condition_result_is_a_result() -> None:
    @dataclass(frozen=True)
    class Alike:
        """What a condition returns, but not of its type."""

        state: ConditionState = ConditionState.MATCH
        metadata: Mapping[str, object] = field(default_factory=lambda: MappingProxyType({}))

    class Unchecked:
        def evaluate(self, *args: object) -> object:
            return Alike()

        def to_dict(self) -> dict[str, object]:
            return {"type": "unchecked"}

    policy = AttributePolicy(Unchecked())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="must return a ConditionResult"):
        policy.evaluate(AuthorizationRequest(Subject("u"), "read"))


def test_a_condition_with_wrong_metadata_fails_even_where_the_policy_would_abstain() -> None:
    @dataclass(frozen=True)
    class Broken:
        metadata: object

        def evaluate(self, *args: object) -> ConditionResult:
            return ConditionResult(ConditionState.NO_MATCH, "No.", self.metadata)  # type: ignore[arg-type]

        def to_dict(self) -> dict[str, object]:
            return {"type": "broken"}

    request = AuthorizationRequest(Subject("u"), "read")

    def policy(metadata: object) -> AttributePolicy:
        return AttributePolicy(Broken(metadata), on_no_match=MissEffect.ABSTAIN)  # type: ignore[arg-type]

    assert policy({"found": 1}).evaluate(request) is None
    with pytest.raises(TypeError):
        policy(None).evaluate(request)

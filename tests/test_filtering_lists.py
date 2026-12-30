"""An attribute that is a list: the people a document is shared with, its groups."""

from __future__ import annotations

import enum
import itertools
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest

from access_gate import (
    AnyOf,
    AttributePolicy,
    AuthorizationEngine,
    Comparison,
    FieldType,
    FilterNotSupported,
    Literal,
    MissEffect,
    Not,
    OperatorRegistry,
    OwnerPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.abac import MAX_COLLECTION_ITEMS, AttributeRef, AttributeSource
from access_gate.filtering import ALWAYS, NEVER, AllTests, FieldTest

READ = "document:read"
READERS = ResourceField("shared_with", FieldType.INTEGER_TEXT, nullable=False, many=True)
LABELS = ResourceField("labels", FieldType.STRING, many=True)
LEVELS = ResourceField("levels", FieldType.INTEGER, nullable=False, many=True)
SCHEMA = ResourceSchema("document", {"readers": READERS, "labels": LABELS, "levels": LEVELS})
R = ResourceAttribute
SUBJECT = Subject("7", attributes={"groups": ["red", "blue"], "tenant_id": "red"})


def document(readers: Any = (), labels: Any = (), levels: Any = ()) -> Resource:
    return Resource("document", "1", {"readers": readers, "labels": labels, "levels": levels})


def subsets(values: Iterable[object]) -> Iterator[tuple[object, ...]]:
    listed = list(values)
    for size in range(len(listed) + 1):
        yield from itertools.combinations(listed, size)


DOCUMENTS = [
    *(document(readers=held) for held in subsets(["7", "8", "9"])),
    *(document(labels=held) for held in subsets(["red", "blue", "RED", ""])),
    *(document(levels=held) for held in subsets([1, 2, -3])),
    document(labels=None),
    document(readers=["8", "7", "8"], labels={"red"}, levels=frozenset({2})),
]


def agrees(condition: Any, subject: Subject = SUBJECT, **options: Any) -> ResourceFilter:
    """The filter of one rule, checked against the engine for every document."""

    policy = condition
    if not isinstance(condition, OwnerPolicy | TenantBoundaryPolicy):
        policy = AttributePolicy(condition, name="rule", **options)
    engine = AuthorizationEngine([policy])
    rows = engine.resource_filter(subject, READ, SCHEMA)
    for resource in DOCUMENTS:
        allowed = engine.authorize(subject, READ, resource).allowed
        assert rows.matches(resource) is allowed, (resource.attributes, rows.describe())
    return rows


# -- what each comparison asks of a stored list -------------------------------


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        (R("readers").contains("7"), FieldTest("readers", READERS, "overlaps", (7,), False)),
        (
            R("readers").does_not_contain("7"),
            FieldTest("readers", READERS, "disjoint", (7,), False),
        ),
        (
            Comparison(AttributeRef(AttributeSource.SUBJECT, "id"), "in", R("readers")),
            FieldTest("readers", READERS, "overlaps", (7,), False),
        ),
        (
            R("labels").intersects(SubjectAttribute("groups")),
            FieldTest("labels", LABELS, "overlaps", ("blue", "red"), False),
        ),
        (
            SubjectAttribute("groups").intersects(R("labels")),
            FieldTest("labels", LABELS, "overlaps", ("blue", "red"), False),
        ),
        (
            R("labels").subset_of(["red"]),
            FieldTest("labels", LABELS, "within", ("red",), False),
        ),
        (
            SubjectAttribute("groups").superset_of(R("labels")),
            FieldTest("labels", LABELS, "within", ("blue", "red"), False),
        ),
        (
            R("levels").superset_of([2, 1]),
            AllTests(
                (
                    FieldTest("levels", LEVELS, "overlaps", (1,), False),
                    FieldTest("levels", LEVELS, "overlaps", (2,), False),
                )
            ),
        ),
        (
            Comparison(Literal([2]), "subset_of", R("levels")),
            FieldTest("levels", LEVELS, "overlaps", (2,), False),
        ),
        # Nothing is asked of a list that has to hold nothing in particular.
        (R("levels").superset_of([]), ALWAYS),
        (R("levels").intersects([]), NEVER),
        (R("levels").subset_of([]), FieldTest("levels", LEVELS, "within", (), False)),
        # A value that the column cannot store is in no list.
        (R("readers").contains("x"), NEVER),
        (R("readers").contains(7), NEVER),
        (R("readers").does_not_contain("x"), ALWAYS),
        (R("readers").superset_of(["7", "x"]), NEVER),
        (R("readers").subset_of(["x"]), FieldTest("readers", READERS, "within", (), False)),
        # A null is no value, so no list holds one either.
        (R("levels").contains(None), NEVER),
        (R("levels").intersects([None, 1]), FieldTest("levels", LEVELS, "overlaps", (1,), False)),
        (R("levels").superset_of([None]), NEVER),
        # The attribute is there, whatever the list holds, and even without a list.
        (R("levels").exists(), ALWAYS),
        (R("labels").exists(), ALWAYS),
        (R("labels").equals(None), FieldTest("labels", LABELS, "none", None, True)),
        (R("labels").not_equals(None), FieldTest("labels", LABELS, "any", None, False)),
        (R("levels").equals(None), NEVER),
        # It is no single value.
        (R("levels").equals(1), NEVER),
        (R("levels").not_equals(1), ALWAYS),
        (R("levels").is_in([1, 2]), NEVER),
        (R("levels").greater_than(0), NEVER),
        (Comparison(Literal("red"), "contains", R("labels")), NEVER),
    ],
)
def test_a_comparison_with_a_stored_list(condition: Any, expected: object) -> None:
    assert agrees(condition).predicate == expected


@pytest.mark.parametrize("negate", [False, True])
@pytest.mark.parametrize("no_match", [MissEffect.DENY, MissEffect.ABSTAIN])
@pytest.mark.parametrize(
    "condition",
    [
        R("labels").contains("red"),
        R("labels").does_not_contain("red"),
        R("labels").intersects(["red", "", "x"]),
        R("labels").subset_of(["red", "RED"]),
        R("labels").superset_of(["red", "blue"]),
        R("labels").superset_of([]),
        AnyOf(R("labels").superset_of(["red", ""]), R("readers").contains("8")),
    ],
)
def test_a_list_that_may_be_null(condition: Any, no_match: MissEffect, negate: bool) -> None:
    # What a comparison makes of a missing list, negated or not, is the engine's.
    agrees(Not(condition) if negate else condition, on_no_match=no_match)


def test_a_list_is_never_the_text_that_an_owner_or_a_tenant_is() -> None:
    assert agrees(OwnerPolicy(owner_attribute="readers")).is_never
    assert agrees(TenantBoundaryPolicy(resource_attribute="labels")).is_never


def test_describe_counts_the_values_and_shows_none() -> None:
    rows = agrees(AnyOf(R("labels").intersects(["red", "blue"]), R("readers").subset_of(["7"])))

    assert rows.describe() == "(labels overlaps ?[2] or readers within ?[1])"


# -- what no database can answer, or not as the engine does -------------------


@pytest.mark.parametrize(
    "condition",
    [
        R("levels").equals([1, 2]),
        R("levels").not_equals([1, 2]),
        R("levels").is_in([[1], [2]]),
        R("levels").is_not_in([3, [2]]),
        Comparison(Literal([[1], 2]), "contains", R("levels")),
        Comparison(Literal([1, 2]), "eq", R("levels")),
    ],
)
def test_a_list_as_a_whole_is_refused(condition: Any) -> None:
    # A database does not keep the order that eq compares.
    with pytest.raises(FilterNotSupported, match="a list as a whole. Use contains"):
        agrees(condition)


def test_the_number_of_values_is_bounded() -> None:
    agrees(R("levels").superset_of(range(100)))
    agrees(R("levels").intersects(range(1_000)))
    with pytest.raises(FilterNotSupported, match="requires 101 values in a stored list"):
        agrees(R("levels").superset_of(range(101)))
    for condition in (
        R("levels").intersects(range(1_001)),
        R("levels").subset_of(range(1_001)),
        SubjectAttribute("many").superset_of(R("levels")),
    ):
        with pytest.raises(FilterNotSupported, match="1001 values; the limit is 1000"):
            agrees(condition, Subject("7", attributes={"many": range(1_001)}))


def test_values_that_cost_the_engine_its_budget_are_refused() -> None:
    # Numbers of one hash: whether the engine still compares them with a stored
    # list depends on the list, and no query can tell.
    same_hash = [number * (2**61 - 1) for number in range(1, 200)]
    for operator in ("intersects", "subset_of", "superset_of"):
        for sides in ((R("levels"), Literal(same_hash)), (Literal(same_hash), R("levels"))):
            with pytest.raises(FilterNotSupported, match="cannot compare with every list"):
                agrees(Comparison(sides[0], operator, sides[1]))
    # What cannot be a member of a set is compared one by one.
    with pytest.raises(FilterNotSupported, match="cannot compare with every list"):
        agrees(R("levels").intersects([{"a": 1}, 1]))
    assert agrees(R("levels").contains({"a": 1})).is_never


def test_a_custom_operator_is_refused_on_a_list_too() -> None:
    operators = OperatorRegistry()
    operators.register("longer_than", lambda left, right: len(left) > right)
    policy = AttributePolicy(
        Comparison(R("levels"), "longer_than", Literal(1)), operators=operators, name="rule"
    )

    with pytest.raises(FilterNotSupported, match="longer_than"):
        AuthorizationEngine([policy]).resource_filter(SUBJECT, READ, SCHEMA)


# -- matches() ----------------------------------------------------------------


@pytest.mark.parametrize(
    "held",
    [
        "7",
        b"7",
        {"7": True},
        7,
        None,
        ["7", None],
        ["7", 8],
        ["07"],
        [["7"]],
        [True],
    ],
)
def test_matches_refuses_what_is_no_list_of_such_values(held: object) -> None:
    rows = AuthorizationEngine([AttributePolicy(R("readers").contains("7"), name="rule")])
    rows = rows.resource_filter(SUBJECT, READ, SCHEMA)

    with pytest.raises(ValueError, match=r"attributes.readers .* \(a list of integer_text\)"):
        rows.matches(document(readers=held))


def test_a_list_longer_than_a_policy_compares_is_refused() -> None:
    engine = AuthorizationEngine([AttributePolicy(R("levels").contains(1), name="rule")])
    rows = engine.resource_filter(SUBJECT, READ, SCHEMA)
    longest, longer = range(MAX_COLLECTION_ITEMS), range(MAX_COLLECTION_ITEMS + 1)

    assert rows.matches(document(levels=list(longest)))
    assert engine.authorize(SUBJECT, READ, document(levels=list(longest))).allowed
    # The engine does not compare more, and does not allow on what it did not compare.
    assert not engine.authorize(SUBJECT, READ, document(levels=list(longer))).allowed
    with pytest.raises(ValueError, match="more than 10,000 items"):
        rows.matches(document(levels=list(longer)))
    with pytest.raises(ValueError, match="more than 10,000 items"):
        SCHEMA.resource({"readers": [], "labels": [], "levels": longer})


# -- a resource from stored values --------------------------------------------

STORED = ResourceSchema(
    "document",
    {
        "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT),
        "token": ResourceField("token", FieldType.UUID_TEXT),
        "status": ResourceField("status", FieldType.STRING, nullable=False),
        "level": ResourceField("level", FieldType.INTEGER),
        "public": ResourceField("public", FieldType.BOOLEAN),
        "readers": READERS,
        "tokens": ResourceField("tokens", FieldType.UUID_TEXT, many=True),
    },
    identifier=ResourceField("id", FieldType.INTEGER_TEXT, nullable=False),
)
TOKEN = uuid.UUID(int=0xABCDEF)


class Status(str, enum.Enum):
    DRAFT = "draft"


def stored(**changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "owner_id": 7,
        "token": TOKEN,
        "status": "draft",
        "level": 2,
        "public": False,
        "readers": (number for number in (7, 8)),
        "tokens": {TOKEN},
        "something_else": object(),
    }
    values.update(changes)
    return values


def test_a_resource_has_the_form_that_the_schema_declares() -> None:
    resource = STORED.resource(stored(), 3)

    assert (resource.kind, resource.identifier) == ("document", "3")
    assert dict(resource.attributes) == {
        "owner_id": "7",
        "token": str(TOKEN),
        "status": "draft",
        "level": 2,
        "public": False,
        "readers": ("7", "8"),
        "tokens": (str(TOKEN),),
    }
    nothing = STORED.resource(
        stored(owner_id=None, token=None, level=None, public=None, readers=[], tokens=None), 3
    )
    assert dict(nothing.attributes) == {
        "owner_id": None,
        "token": None,
        "status": "draft",
        "level": None,
        "public": None,
        "readers": (),
        "tokens": None,
    }
    # A member of a text enum is its text.
    status = STORED.resource(stored(status=Status.DRAFT), 3).attributes["status"]
    assert type(status) is str and status == "draft"
    # The filter takes each of them.
    rows = AuthorizationEngine([OwnerPolicy()]).resource_filter(SUBJECT, READ, STORED)
    assert rows.matches(resource) and not rows.matches(nothing)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"owner_id": "7"}, r"'owner_id' is not one that its column stores \(integer_text\)"),
        ({"owner_id": True}, "'owner_id'"),
        ({"owner_id": 2**63}, "'owner_id'"),
        ({"token": str(TOKEN)}, "'token'"),
        ({"status": None}, "'status'"),
        ({"status": 1}, "'status'"),
        ({"status": "half of a pair: \ud83d"}, "'status'"),
        ({"level": True}, "'level'"),
        ({"level": 2.0}, "'level'"),
        ({"public": 1}, "'public'"),
        ({"readers": None}, r"'readers' is not one that .* \(a list of integer_text\)"),
        ({"readers": ["7"]}, "'readers'"),
        ({"readers": [None]}, "'readers'"),
        ({"readers": "78"}, "'readers'"),
        ({"readers": 7}, "'readers'"),
    ],
)
def test_a_value_that_its_column_does_not_store_is_refused(
    changes: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        STORED.resource(stored(**changes), 3)


def test_a_missing_value_is_not_taken_for_a_null() -> None:
    values = stored()
    del values["level"]

    with pytest.raises(ValueError, match="no value for the attribute 'level'"):
        STORED.resource(values, 3)
    with pytest.raises(TypeError, match="must map"):
        STORED.resource([("level", 1)], 3)  # type: ignore[arg-type]


def test_the_identifier_of_a_resource() -> None:
    for wrong in ("3", 3.0, True, 2**63):
        with pytest.raises(ValueError, match="The identifier is not one that its column stores"):
            STORED.resource(stored(), wrong)
    # A document that is not stored yet has none.
    assert STORED.resource(stored()).identifier is None
    # A schema that declares none takes the common kinds of key as they are.
    values: dict[str, object] = {"readers": [], "labels": [], "levels": []}
    for identifier, expected in ((3, "3"), ("a", "a"), (TOKEN, str(TOKEN)), (None, None)):
        assert SCHEMA.resource(values, identifier).identifier == expected
    assert SCHEMA.resource(values).identifier is None
    for unclear in (True, 3.0, b"3", object()):
        with pytest.raises(ValueError, match="string, an integer, a UUID, an ObjectId or None"):
            SCHEMA.resource(values, unclear)


class Int64(int):
    """The class that MongoDB's driver has for a large integer."""


@dataclass(frozen=True)
class ObjectId:
    """What an ``ObjectId`` is known by: 12 bytes, and its text is their digits."""

    binary: object = bytes(range(0xA0, 0xAC))


HEXADECIMAL = "a0a1a2a3a4a5a6a7a8a9aaab"


def test_the_values_of_a_driver_are_plain_values_to_the_policies() -> None:
    resource = STORED.resource(stored(owner_id=Int64(7), level=Int64(2), readers=[Int64(8)]), 3)
    assert dict(resource.attributes) == dict(STORED.resource(stored(readers=[8]), 3).attributes)
    assert type(resource.attributes["level"]) is int
    values: dict[str, object] = {"readers": [], "labels": [], "levels": []}
    assert STORED.resource(stored(), Int64(3)).identifier == "3"
    assert SCHEMA.resource(values, Int64(3)).identifier == "3"

    key = FieldType.OBJECT_ID_TEXT
    schema = ResourceSchema(
        "document",
        {"owner_id": ResourceField("owner", key), "readers": ResourceField("r", key, many=True)},
        identifier=ResourceField("_id", key, nullable=False),
    )
    resource = schema.resource({"owner_id": ObjectId(), "readers": [ObjectId()]}, ObjectId())
    assert dict(resource.attributes) == {"owner_id": HEXADECIMAL, "readers": (HEXADECIMAL,)}
    assert resource.identifier == HEXADECIMAL
    assert SCHEMA.resource(values, ObjectId()).identifier == HEXADECIMAL
    for wrong in (HEXADECIMAL, ObjectId(bytes(11)), ObjectId(HEXADECIMAL), bytes(12)):
        with pytest.raises(ValueError, match="'owner_id' is not one that its column stores"):
            schema.resource({"owner_id": wrong, "readers": []})
    for wrong in (ObjectId(bytes(13)), ObjectId(None), bytes(12)):
        with pytest.raises(ValueError, match="string, an integer, a UUID, an ObjectId or None"):
            SCHEMA.resource(values, wrong)


def test_a_field_is_checked() -> None:
    with pytest.raises(TypeError, match="many must be a boolean"):
        ResourceField("readers", FieldType.STRING, many=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="identifier must have a text form"):
        ResourceSchema("document", {}, identifier=READERS)

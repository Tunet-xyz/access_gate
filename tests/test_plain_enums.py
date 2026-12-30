"""A member of an ordinary enum equals only itself, and a comparison with another value says so.

With ``class State(Enum)``, which SQLAlchemy's documentation uses, a rule that
denies "archived" lets an object with ``State.ARCHIVED`` pass. The decision stays
as it is until AccessGate 2.0, and a warning tells the application.
"""

from __future__ import annotations

import enum
import uuid
import warnings
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from decimal import Decimal
from typing import Any

import pytest

from access_gate import (
    SUBJECT_ROLES,
    ActionAttribute,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthenticatedPolicy,
    AuthorizationEngine,
    Comparison,
    ContextAttribute,
    Decision,
    Effect,
    FieldType,
    FilterNotSupported,
    Literal,
    MissEffect,
    PolicyFinding,
    RequestSchema,
    RequestSchemaPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceSchema,
    Subject,
    SubjectAttribute,
    lint_policies,
)
from access_gate.proofs import UNKNOWN, Invariant, prove


class State(enum.Enum):
    DRAFT = "draft"
    ARCHIVED = "archived"


class Level(enum.Enum):
    LOW = 1
    HIGH = 2


class Stored(enum.Enum):
    """The same enumeration again, as in the models of an application and in its API."""

    ARCHIVED = "archived"


class WellKnown(enum.Enum):
    SYSTEM = uuid.UUID(int=1)


class Holiday(date, enum.Enum):
    NEW_YEAR = 2027, 1, 1


class Status(str, enum.Enum):
    ARCHIVED = "archived"


class Rank(enum.IntEnum):
    HIGH = 2


R = ResourceAttribute
WARNING = r"A condition compares a member of {}\.{} with a plain value\."


def decide(condition: Any, **attributes: object) -> Decision:
    engine = AuthorizationEngine([AttributePolicy(condition, name="rule")])
    return engine.authorize(Subject("1"), "read", Resource("document", "1", attributes))


@pytest.mark.parametrize(
    ("condition", "allowed"),
    [
        (R("state").equals("archived"), False),
        (R("state").not_equals("archived"), True),
        (R("state").is_in(["archived", "draft"]), False),
        (R("state").is_not_in(["archived"]), True),
        (R("states").contains("archived"), False),
        (R("states").does_not_contain("archived"), True),
        (R("states").intersects(["archived"]), False),
        (R("states").subset_of(["archived", "draft"]), False),
        (R("states").superset_of(["archived"]), False),
        (R("states").equals(["archived"]), False),
        (R("states").not_equals(["archived"]), True),
        (~R("states").intersects({"archived"}), True),
        # What an API was given, and a policy that is written with the member.
        (R("sent").equals(State.ARCHIVED), False),
        (R("sent").not_equals(State.ARCHIVED), True),
        (R("all_sent").does_not_contain(State.ARCHIVED), True),
        (R("sent").equals(R("state")), False),
        # A name is no more the member than its value is.
        (R("state").not_equals("ARCHIVED"), True),
    ],
)
def test_a_member_beside_text_warns_and_decides_nothing_else(condition: Any, allowed: bool) -> None:
    found = {
        "state": State.ARCHIVED,
        "states": [State.ARCHIVED],
        "sent": "archived",
        "all_sent": ["archived"],
    }

    with pytest.warns(FutureWarning, match=WARNING.format(__name__, "State")) as caught:
        decision = decide(condition, **found)

    assert decision.allowed is allowed
    # It is about the line that asked, which is the one of decide() here.
    assert {warning.filename for warning in caught} == {__file__}
    # Whoever does not want to wait for 2.0 makes it an error, as pytest can.
    with warnings.catch_warnings():
        warnings.filterwarnings("error", "A condition compares", FutureWarning)
        refused = decide(condition, **found)
    assert not refused.allowed
    assert refused.metadata["condition_state"] == "indeterminate"


@pytest.mark.parametrize("value", [2, 2.0, True, Decimal(2), date(2026, 1, 2), b"2", Rank.HIGH])
def test_a_member_beside_any_other_value_warns(value: object) -> None:
    with pytest.warns(FutureWarning, match=WARNING.format(__name__, "Level")):
        assert decide(R("level").not_equals(value), level=Level.HIGH).allowed
    # An order is refused, as for anything but numbers.
    assert not decide(R("level").less_than(3), level=Level.HIGH).allowed


def test_a_member_for_a_uuid_or_a_date_is_not_that_either() -> None:
    day = date(2027, 1, 1)
    assert Holiday.NEW_YEAR == day  # as Python has it

    for member, value in ((WellKnown.SYSTEM, uuid.UUID(int=1)), (Holiday.NEW_YEAR, day)):
        with pytest.warns(FutureWarning, match=WARNING.format(__name__, type(member).__name__)):
            assert decide(R("held").not_equals(member), held=value).allowed


def test_the_same_enumeration_in_two_places_is_two() -> None:
    both = rf"a member of {__name__}\.State with a member of {__name__}\.Stored\."

    for condition, status in (
        (R("state").not_equals(State.ARCHIVED), Stored.ARCHIVED),
        (R("state").not_equals(Stored.ARCHIVED), State.ARCHIVED),
    ):
        with pytest.warns(FutureWarning, match=both):
            assert decide(condition, state=status).allowed


@pytest.mark.parametrize(
    ("condition", "allowed"),
    [
        (R("state").equals(State.ARCHIVED), True),
        (R("state").not_equals(State.DRAFT), True),
        (R("state").is_in([State.DRAFT]), False),
        (R("states").subset_of([State.DRAFT]), False),
        (R("states").contains(State.DRAFT), False),
        # Both forms are asked for, so neither is a mistake.
        (R("state").is_in([State.DRAFT, "draft"]), False),
        (R("text").is_not_in([State.ARCHIVED, "draft"]), True),
        (R("mixed").contains("draft"), False),
        (R("mixed").contains(State.DRAFT), False),
        # A value that is not there.
        (R("nothing").equals(State.DRAFT), False),
        (R("state").not_equals(None), True),
        (R("nothings").intersects([State.DRAFT]), False),
        (R("none").intersects([State.DRAFT]), False),
        (R("none").subset_of([State.DRAFT]), True),
        # These are text and a number to Python as well.
        (R("status").equals("archived"), True),
        (R("status").equals("draft"), False),
        (R("rank").equals(3), False),
    ],
)
def test_what_is_no_mistake_does_not_warn(condition: Any, allowed: bool) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        decision = decide(
            condition,
            state=State.ARCHIVED,
            states=[State.ARCHIVED],
            text="archived",
            mixed=["archived", State.ARCHIVED],
            nothing=None,
            nothings=[None],
            none=[],
            status=Status.ARCHIVED,
            rank=Rank.HIGH,
        )
    assert decision.allowed is allowed
    assert decision.metadata["condition_state"] != "indeterminate"


def test_a_warning_names_each_enum_and_no_value() -> None:
    state, level = (f"a member of {__name__}.{name}" for name in ("State", "Level"))
    for held, sent, message in (
        ([State.ARCHIVED, Level.LOW], ["archived"], f"{level} or {state} with a plain value"),
        ([State.ARCHIVED, "archived"], [Level.LOW], f"{level} with {state} or a plain value"),
    ):
        with pytest.warns(FutureWarning) as caught:
            decide(R("held").intersects(sent), held=held)

        (warning,) = caught
        assert str(warning.message).startswith(f"A condition compares {message}. A member of ")
        assert "archived" not in str(warning.message)


def test_it_can_be_an_error_until_a_later_release_makes_it_one() -> None:
    """The rule that lets the archived document pass denies then."""

    archived = AttributePolicy(
        R("state").equals("archived"),
        name="archived",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    engine = AuthorizationEngine([archived, AuthenticatedPolicy()])
    document = Resource("document", "1", {"state": State.ARCHIVED})

    with pytest.warns(FutureWarning, match="equals only itself, not its value"):
        assert engine.authorize(Subject("1"), "read", document).allowed
    with warnings.catch_warnings():
        warnings.filterwarnings("error", "A condition compares", FutureWarning)
        decision = engine.authorize(Subject("1"), "read", document)
    assert (decision.allowed, decision.policy) == (False, "archived")
    assert decision.metadata["evaluation"]["error_type"] == "FutureWarning"  # type: ignore[index]


def test_a_warning_from_another_thread_or_from_code_without_a_name() -> None:
    engine = AuthorizationEngine([AttributePolicy(R("state").equals("draft"), name="rule")])
    asked = (Subject("1"), "read", Resource("document", "1", {"state": State.DRAFT}))
    scope: dict[str, Any] = {"decide": engine.authorize, "asked": asked}

    with pytest.warns(FutureWarning, match="ordinary Enum") as caught:
        with ThreadPoolExecutor(1) as pool:
            assert not pool.submit(engine.authorize, *asked).result().allowed
        exec(compile("decide(*asked)", "<asked>", "exec"), scope)  # noqa: S102

    assert caught[0].filename.endswith("thread.py")
    assert caught[1].filename == "<asked>"


TAGS = ResourceField("tags", FieldType.STRING, nullable=False, many=True)
ROWS = ResourceSchema(
    "document",
    {
        "state": ResourceField("state", FieldType.STRING),
        "level": ResourceField("level", FieldType.INTEGER),
        "tags": TAGS,
    },
)


@pytest.mark.parametrize(
    ("condition", "found"),
    [
        (R("state").equals(State.DRAFT), "never"),
        (R("state").not_equals(State.DRAFT), "always"),
        (R("level").is_not_in([Level.LOW]), "always"),
        (R("tags").contains(State.DRAFT), "never"),
        (R("tags").does_not_contain(State.DRAFT), "always"),
        (R("tags").intersects([State.DRAFT]), "never"),
    ],
)
def test_a_list_warns_as_a_decision_does(condition: Any, found: str) -> None:
    engine = AuthorizationEngine([AttributePolicy(condition, name="rule")])

    with pytest.warns(FutureWarning, match="A condition compares a member of"):
        rows = engine.resource_filter(Subject("1"), "read", ROWS)

    assert rows.describe() == found
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        # Not "a defect in AccessGate", and not a list that leaves rows out.
        with pytest.raises(FilterNotSupported, match="Policy 'rule': A condition compares"):
            engine.resource_filter(Subject("1"), "read", ROWS)


SCHEMA = RequestSchema(
    {
        "schema_version": "access_gate.request_schema.v1",
        "resources": {
            "document": {
                "attributes": {
                    "state": "string",
                    "kind": {"enum": ["draft", "archived"]},
                    "tags": {"type": "array", "items": "string"},
                    "extra": "any",
                }
            }
        },
        "actions": {"read": {"resource": "document"}},
    }
)


def lint(condition: Any, schema: RequestSchema | None = None) -> list[PolicyFinding]:
    # A policy that excludes and allows is a note of its own.
    rule = AttributePolicy(
        condition,
        name="rule",
        actions=["read"],
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    # The samples that the linter tries are not what the policy compares.
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        found = lint_policies([rule, AuthenticatedPolicy(actions=["read"])], schema=schema)
    return [finding for finding in found if finding.code != "condition-never-matches"]


@pytest.mark.parametrize(
    ("condition", "path"),
    [
        (R("state").equals(State.DRAFT), "condition.right"),
        (R("state").not_equals(State.DRAFT), "condition.right"),
        (~R("state").equals(State.DRAFT), "condition.condition.right"),
        (Comparison(Literal(State.DRAFT), "eq", R("state")), "condition.left"),
        (R("state").is_in([State.DRAFT, State.ARCHIVED]), "condition.right"),
        (R("state").is_not_in({State.DRAFT, None}), "condition.right"),
        (R("tags").contains(State.DRAFT), "condition.right"),
        (R("tags").intersects({State.DRAFT}), "condition.right"),
        (R("tags").superset_of([State.DRAFT]), "condition.right"),
        (R("tags").equals([State.DRAFT]), "condition.right"),
    ],
)
def test_the_linter_notes_a_member_that_a_policy_compares_with(condition: Any, path: str) -> None:
    (finding,) = lint(condition)

    assert (finding.code, finding.severity, finding.path) == ("enum-literal", "note", path)
    assert finding.message.startswith("A member of State equals only itself.")
    assert "draft" not in finding.message.lower()


def test_the_linter_names_each_enum_once() -> None:
    (finding,) = lint(R("state").is_in([State.DRAFT, Level.LOW, State.ARCHIVED, Level.HIGH]))

    assert finding.message.startswith("A member of Level, State equals only itself.")


@pytest.mark.parametrize(
    "condition",
    [
        R("state").equals(Status.ARCHIVED),
        R("state").equals(Rank.HIGH),
        # Both forms are asked for.
        R("state").is_in([State.DRAFT, "draft"]),
        R("state").equals(None),
        R("level").less_than(Rank.HIGH),
        R("level").is_in([Rank.HIGH]),
        R("tags").contains((Rank.HIGH, "draft")),
    ],
)
def test_the_linter_does_not_note_other_values(condition: Any) -> None:
    assert lint(condition) == []


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        (R("state").less_than(State.DRAFT), "cannot be applied to this literal (State)"),
        (R("state").is_in(State.DRAFT), "cannot be applied to this literal (State)"),
        (SUBJECT_ROLES.contains(State.DRAFT), "of the type State. Pass its value."),
    ],
)
def test_a_comparison_that_never_holds_is_reported_as_that(condition: Any, message: str) -> None:
    (finding,) = lint(condition)

    assert finding.severity == "warning" and finding.message.endswith(
        (message, "so this comparison can never be evaluated.")
    )
    assert message in finding.message


def test_with_a_request_schema_the_linter_knows_that_a_member_is_wrong() -> None:
    for condition in (
        R("state").equals(State.DRAFT),
        R("kind").equals(State.DRAFT),
        R("kind").is_in([State.DRAFT, State.ARCHIVED]),
        R("tags").contains(State.DRAFT),
        R("tags").intersects([State.DRAFT]),
    ):
        (finding,) = lint(condition, SCHEMA)
        assert finding.code == "type-mismatch"
        assert finding.message.endswith("never equals a value of the type State. Pass its value.")
    # A list in the place of text is the greater mistake, and "any" may be the member.
    (finding,) = lint(R("tags").equals(State.DRAFT), SCHEMA)
    assert finding.message.endswith("of the type State. Use contains.")
    (finding,) = lint(R("extra").equals(State.DRAFT), SCHEMA)
    assert finding.code == "enum-literal"


def test_a_proof_warns_of_a_policy_that_compares_one_with_text() -> None:
    archived = AttributePolicy(
        R("state").equals(State.ARCHIVED),
        name="archived",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    invariant = Invariant("archived", expect="deny", when=R("state").equals("archived"))

    with pytest.warns(FutureWarning, match=WARNING.format(__name__, "State")):
        report = prove(AuthorizationEngine([archived, AuthenticatedPolicy()]), [invariant])

    assert not report.ok


@pytest.mark.parametrize(
    "condition",
    [
        R("state").equals(State.ARCHIVED),
        R("state").is_in([State.ARCHIVED]),
        R("tags").contains(State.ARCHIVED),
        R("tags").intersects([State.ARCHIVED]),
    ],
)
def test_a_proof_says_what_to_do_about_a_member(condition: Any) -> None:
    engine = AuthorizationEngine(
        [AttributePolicy(condition, name="archived", match_effect=Effect.DENY)]
    )

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        (result,) = prove(engine, [Invariant("nobody", expect="deny")]).results

    assert result.status == UNKNOWN
    assert result.limits[0].endswith(". Pass the value of an Enum member.")


def test_a_proof_says_nothing_of_enums_where_there_are_none() -> None:
    engine = AuthorizationEngine([AttributePolicy(R("tags").equals(["a", "b"]), name="tags")])

    (result,) = prove(engine, [Invariant("nobody", expect="deny")]).results

    assert result.limits[0].endswith("with a value that is not a single value.")


def test_a_request_schema_refuses_a_member_where_it_declares_text() -> None:
    engine = AuthorizationEngine([RequestSchemaPolicy(SCHEMA), AuthenticatedPolicy()])

    for state, allowed in (("archived", True), (Status.ARCHIVED, True), (State.ARCHIVED, False)):
        others = {"kind": "draft", "tags": [], "extra": State.DRAFT}
        document = Resource("document", "1", {"state": state, **others})
        assert engine.authorize(Subject("1"), "read", document).allowed is allowed


@pytest.mark.parametrize(
    "refer",
    [
        SubjectAttribute,
        ResourceAttribute,
        ActionAttribute,
        ContextAttribute,
        lambda name: AttributeRef(AttributeSource.RESOURCE, name),
    ],
)
@pytest.mark.parametrize("name", [State.DRAFT, Level.LOW, Rank.HIGH, 5, None])
def test_an_attribute_is_named_by_text(refer: Callable[[Any], AttributeRef], name: object) -> None:
    """``f"{State.DRAFT}"`` is "State.DRAFT", and no request has an attribute of that name."""

    with pytest.raises(TypeError, match="path is text. Pass the value of an Enum member"):
        refer(name)


def test_two_literals_warn_too() -> None:
    comparison = Comparison(Literal(State.DRAFT), "eq", Literal("draft"))

    with pytest.warns(FutureWarning, match="ordinary Enum"):
        assert not decide(comparison).allowed

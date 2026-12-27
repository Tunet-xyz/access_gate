"""Which actions a subject may take, for showing controls: unaudited, never an authorization."""

from __future__ import annotations

from typing import Any

import pytest

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    FunctionPolicy,
    OwnerPolicy,
    Resource,
    RolePolicy,
    Subject,
)


class Sink:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


def frozen(request: AuthorizationRequest) -> Decision | None:
    if request.context.get("frozen"):
        return Decision.deny("The account is frozen.", policy="frozen")
    return None


def engine(sink: Sink | None = None, **options: Any) -> AuthorizationEngine:
    return AuthorizationEngine(
        [
            RolePolicy({"editor", "viewer"}, actions={"note.read"}, name="readers"),
            RolePolicy({"editor"}, actions={"note.edit"}, name="editors"),
            OwnerPolicy(actions={"note.delete"}, name="owners"),
            FunctionPolicy("frozen", frozen),
        ],
        audit_sink=sink,
        **options,
    )


ACTIONS = ("note.read", "note.edit", "note.delete", "note.share")
EDITOR = Subject("7", roles=frozenset({"editor"}))
VIEWER = Subject("8", roles=frozenset({"viewer"}))
MINE = Resource("note", "1", {"owner_id": "7"})
THEIRS = Resource("note", "2", {"owner_id": "9"})


def test_it_returns_exactly_the_actions_authorize_allows() -> None:
    gate = engine()

    for subject, resource in ((EDITOR, MINE), (EDITOR, THEIRS), (VIEWER, MINE), (EDITOR, None)):
        expected = {
            action for action in ACTIONS if gate.authorize(subject, action, resource).allowed
        }
        assert gate.permitted_actions(subject, ACTIONS, resource) == expected
    assert gate.permitted_actions(EDITOR, ACTIONS, MINE) == {
        "note.read",
        "note.edit",
        "note.delete",
    }
    assert gate.permitted_actions(VIEWER, ACTIONS, MINE) == {"note.read"}
    # An action no policy covers is denied by default, and so never listed.
    assert "note.share" not in gate.permitted_actions(EDITOR, ACTIONS, MINE)


def test_context_and_action_attributes_reach_the_policies() -> None:
    seen: list[tuple[str, object, object]] = []

    def spy(request: AuthorizationRequest) -> Decision | None:
        seen.append((request.action, request.context.get("k"), request.action_attributes.get("a")))
        return None

    gate = AuthorizationEngine([FunctionPolicy("spy", spy), FunctionPolicy("frozen", frozen)])
    gate.permitted_actions(EDITOR, ["x", "y"], context={"k": 1}, action_attributes={"a": 2})

    assert seen == [("x", 1, 2), ("y", 1, 2)]
    assert engine().permitted_actions(EDITOR, ACTIONS, MINE, context={"frozen": True}) == set()


def test_nothing_is_audited_because_nothing_was_attempted() -> None:
    sink = Sink()
    gate = engine(sink)

    assert gate.permitted_actions(VIEWER, ACTIONS, MINE) == {"note.read"}
    assert sink.records == []
    # The attempt is what is audited.
    gate.authorize(VIEWER, "note.edit", MINE)
    assert [(request.action, decision.allowed) for request, decision in sink.records] == [
        ("note.edit", False)
    ]


def test_a_failing_audit_sink_cannot_change_the_answer() -> None:
    class Broken:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            raise RuntimeError("sink down")

    gate = engine(Broken())  # type: ignore[arg-type]

    assert gate.permitted_actions(VIEWER, ACTIONS, MINE) == {"note.read"}
    assert not gate.authorize(VIEWER, "note.read", MINE).allowed


def test_a_failing_policy_is_a_denial_unless_errors_are_raised() -> None:
    def broken(request: AuthorizationRequest) -> Decision | None:
        if request.action == "note.edit":
            raise RuntimeError("policy bug")
        return None

    policies = [
        RolePolicy({"editor"}, actions={"note.read", "note.edit"}),
        FunctionPolicy("broken", broken),
    ]

    assert AuthorizationEngine(policies).permitted_actions(EDITOR, ACTIONS) == {"note.read"}
    with pytest.raises(RuntimeError, match="policy bug"):
        AuthorizationEngine(policies, policy_error_mode=ErrorMode.RAISE).permitted_actions(
            EDITOR, ACTIONS
        )


def test_repeats_are_decided_once_and_the_result_is_a_frozenset() -> None:
    calls: list[str] = []

    def count(request: AuthorizationRequest) -> Decision | None:
        calls.append(request.action)
        return Decision.allow("ok", policy="count")

    gate = AuthorizationEngine([FunctionPolicy("count", count)])
    result = gate.permitted_actions(EDITOR, ["a", "b", "a", "b", "a"])

    assert result == frozenset({"a", "b"}) and isinstance(result, frozenset)
    assert calls == ["a", "b"]
    assert gate.permitted_actions(EDITOR, []) == frozenset()
    assert gate.permitted_actions(EDITOR, (name for name in ("a",))) == {"a"}


@pytest.mark.parametrize("actions", ["note.read", b"note.read", {"note.read": True}, 5, None])
def test_one_string_is_not_a_list_of_actions(actions: object) -> None:
    with pytest.raises(TypeError, match="iterable of action names"):
        engine().permitted_actions(EDITOR, actions)  # type: ignore[arg-type]


@pytest.mark.parametrize("actions", [["note.read", ""], ["note.read", 5], [None]])
def test_every_action_must_be_a_non_empty_string(actions: list[object]) -> None:
    with pytest.raises(TypeError, match="non-empty strings"):
        engine().permitted_actions(EDITOR, actions)  # type: ignore[arg-type]


def test_a_call_is_bounded() -> None:
    gate = engine()

    assert gate.permitted_actions(EDITOR, [f"a{i}" for i in range(256)]) == set()
    with pytest.raises(ValueError, match="at most 256"):
        gate.permitted_actions(EDITOR, (f"a{i}" for i in range(10_000)))


def test_the_subject_is_validated_like_any_request() -> None:
    with pytest.raises(TypeError):
        engine().permitted_actions("user-7", ACTIONS)  # type: ignore[arg-type]

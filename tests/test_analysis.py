"""Static checks of a policy set: each finding, and that findings are true."""

from __future__ import annotations

import itertools
from typing import Any
from uuid import UUID

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from access_gate import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthorizationEngine,
    AuthorizationRequest,
    Comparison,
    ContextAttribute,
    Effect,
    FunctionPolicy,
    Literal,
    MissEffect,
    Not,
    OperatorRegistry,
    PolicyFinding,
    Resource,
    ResourceAttribute,
    RolePolicy,
    Subject,
    SubjectAttribute,
    lint_policies,
)
from access_gate.abac import ConditionResult, ConditionState
from access_gate.analysis import LINT_CODES, LINT_NOTES, MAX_LINT_POLICIES, _Analysis

READ, EDIT = "doc:read", "doc:edit"
STATUS = ResourceAttribute("status")
ROLE = SubjectAttribute("role")
ABSTAIN, DENY = MissEffect.ABSTAIN, MissEffect.DENY


def grant(condition: Any, name: str = "grant", actions: Any = (READ,), **options: Any) -> Any:
    options.setdefault("on_no_match", ABSTAIN)
    return AttributePolicy(condition, actions=actions, name=name, **options)


def deny(condition: Any, name: str = "deny", actions: Any = (READ,), **options: Any) -> Any:
    return AttributePolicy(
        condition, actions=actions, name=name, match_effect=Effect.DENY, **options
    )


def codes(*policies: Any, whole_set: bool = False) -> list[tuple[str, str]]:
    """The findings; without ``whole_set``, not the one about an action with no grant."""

    return [
        (finding.code, finding.policy)
        for finding in lint_policies(policies)
        if whole_set or finding.code != "action-never-allowed"
    ]


def only(code: str, *policies: Any) -> list[PolicyFinding]:
    return [finding for finding in lint_policies(policies) if finding.code == code]


# --- a set with nothing wrong ---------------------------------------------------------------


def test_an_ordinary_set_has_no_findings() -> None:
    policies = [
        AttributePolicy(
            SubjectAttribute("tenant").equals(ResourceAttribute("tenant")),
            actions={READ, EDIT},
            name="same-tenant",
        ),
        grant(STATUS.equals("published"), "published"),
        grant(ROLE.is_in(["editor", "admin"]), "editors", actions={READ, EDIT}),
        deny(STATUS.equals("archived"), "no-archived-edits", actions={EDIT}),
        grant(
            AnyOf(ROLE.equals("auditor"), ContextAttribute("external").equals(False)),
            "auditor-or-internal",
        ),
    ]

    assert lint_policies(policies) == ()
    assert lint_policies(iter(policies)) == ()


# --- paths and comparisons ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "path", "hint"),
    [
        (AttributeSource.SUBJECT, "department", "Did you mean subject.attributes.department?"),
        (AttributeSource.SUBJECT, "id.value", "subject.id holds one value"),
        (AttributeSource.SUBJECT, "roles.admin", "subject.roles holds one value"),
        (AttributeSource.RESOURCE, "owner_id", "Did you mean resource.attributes.owner_id?"),
        (AttributeSource.RESOURCE, "kind.name", "resource.kind holds one value"),
        (AttributeSource.ACTION, "scope", "Did you mean action.attributes.scope?"),
        (AttributeSource.ACTION, "name.first", "action.name holds one value"),
    ],
)
def test_a_path_that_can_never_resolve_is_reported_with_what_was_meant(
    source: AttributeSource, path: str, hint: str
) -> None:
    policy = grant(AllOf(ROLE.equals("x"), AttributeRef(source, path).equals("x")))

    (finding,) = only("unresolvable-path", policy)

    assert finding.path == "condition.conditions[1].left" and hint in finding.message
    assert finding.message.startswith(f"{source.value}.{path} can never resolve.")
    assert ("condition-never-matches", "grant") in codes(policy)


@pytest.mark.parametrize(
    "reference",
    [
        AttributeRef(AttributeSource.SUBJECT, "id"),
        AttributeRef(AttributeSource.SUBJECT, "attributes.team.name"),
        AttributeRef(AttributeSource.RESOURCE, "id"),
        AttributeRef(AttributeSource.RESOURCE, "kind"),
        AttributeRef(AttributeSource.ACTION, "name"),
        AttributeRef(AttributeSource.ACTION, "attributes.scope"),
        ContextAttribute("anything.at.all"),
    ],
)
def test_paths_a_request_can_carry_are_not_reported(reference: AttributeRef) -> None:
    assert lint_policies([grant(reference.equals("x"))]) == ()


def test_an_unresolvable_path_on_the_right_and_under_exists() -> None:
    right = grant(ROLE.equals(AttributeRef(AttributeSource.SUBJECT, "name")), "right")
    exists = grant(AttributeRef(AttributeSource.RESOURCE, "owner").exists(), "exists")
    absent = grant(AttributeRef(AttributeSource.RESOURCE, "owner").does_not_exist(), "absent")

    assert [f.path for f in only("unresolvable-path", right)] == ["condition.right"]
    assert ("condition-never-matches", "exists") in codes(exists)
    # "does not exist" of something that never exists is true of every request.
    assert codes(absent) == [
        ("unresolvable-path", "absent"),
        ("condition-always-matches", "absent"),
    ]


def test_existence_of_what_is_always_there_is_constant() -> None:
    always = grant(AttributeRef(AttributeSource.SUBJECT, "id").exists(), "always")
    never = grant(AttributeRef(AttributeSource.ACTION, "name").does_not_exist(), "never")
    sometimes = grant(AttributeRef(AttributeSource.RESOURCE, "id").exists(), "sometimes")

    assert codes(always) == [
        ("constant-comparison", "always"),
        ("condition-always-matches", "always"),
    ]
    assert "always matches" in only("constant-comparison", always)[0].message
    assert "never matches" in only("constant-comparison", never)[0].message
    assert ("condition-never-matches", "never") in codes(never)
    assert lint_policies([sometimes]) == ()


@pytest.mark.parametrize(
    ("comparison", "kind"),
    [
        (SubjectAttribute("level").greater_than("high"), "text"),
        (SubjectAttribute("level").less_than_or_equal(True), "a boolean"),
        (SubjectAttribute("level").greater_than(None), "null"),
        (ROLE.is_in("admin"), "text"),
        (ROLE.is_in(7), "a number"),
        (Comparison(Literal("admin"), "contains", ROLE), "text"),
        (SubjectAttribute("groups").intersects({"a": 1}.keys().__class__.__name__), "text"),
        (SubjectAttribute("groups").subset_of(3), "a number"),
        (SubjectAttribute("level").greater_than(["a"]), "a list"),
        (SubjectAttribute("level").greater_than({"a": 1}), "an object"),
        (SubjectAttribute("level").greater_than(b"a"), "text"),
        (SubjectAttribute("level").greater_than(UUID(int=1)), "UUID"),
        (Comparison(Literal(3), "superset_of", SubjectAttribute("groups")), "a number"),
    ],
)
def test_an_operator_that_cannot_be_applied_to_its_literal(
    comparison: Comparison, kind: str
) -> None:
    policy = grant(comparison)

    (finding,) = only("constant-comparison", policy)

    assert finding.path == "condition" and f"({kind})" in finding.message
    assert "can never be evaluated" in finding.message
    assert ("condition-never-matches", "grant") in codes(policy)


@pytest.mark.parametrize(
    "comparison",
    [
        SubjectAttribute("level").greater_than(3),
        SubjectAttribute("level").less_than(2.5),
        ROLE.is_in(["admin"]),
        ROLE.is_in({"admin": 1}),
        ROLE.equals(None),
        ROLE.not_equals(True),
        SubjectAttribute("groups").contains("x"),
        SubjectAttribute("groups").intersects(["a"]),
        Comparison(Literal(["a"]), "superset_of", SubjectAttribute("groups")),
    ],
)
def test_comparisons_that_can_go_either_way_are_not_reported(comparison: Comparison) -> None:
    # A grant that only excludes has a note of its own, which is not about the comparison.
    found = [f for f in lint_policies([grant(comparison)]) if f.code != "grant-by-exclusion"]

    assert found == []


@pytest.mark.parametrize(
    ("comparison", "result", "policy_code"),
    [
        (Comparison(Literal(1), "eq", Literal(1.0)), "always matches", "condition-always-matches"),
        (Comparison(Literal(True), "eq", Literal(1)), "never matches", "condition-never-matches"),
        (Comparison(Literal("a"), "in", Literal(["a", "b"])), "always matches", None),
        (Comparison(Literal("a"), "gt", Literal(1)), "can never be evaluated", None),
    ],
)
def test_two_literals_are_evaluated_as_the_engine_would(
    comparison: Comparison, result: str, policy_code: str | None
) -> None:
    policy = grant(comparison)

    assert result in only("constant-comparison", policy)[0].message
    if policy_code:
        assert (policy_code, "grant") in codes(policy)


def test_an_attribute_compared_with_itself() -> None:
    (finding,) = lint_policies([grant(AllOf(ROLE.equals("x"), STATUS.equals(STATUS)))])

    assert (finding.code, finding.path) == ("self-comparison", "condition.conditions[1]")
    assert finding.message == "resource.attributes.status is compared with itself."


def test_an_unregistered_operator_is_reported_and_a_custom_one_is_not_judged() -> None:
    unknown = grant(Comparison(ROLE, "matches", Literal("x")), "unknown")
    calls: list[object] = []
    registry = OperatorRegistry({"matches": lambda left, right: bool(calls.append(left))})
    custom = grant(Comparison(Literal("a"), "matches", Literal("b")), "custom", operators=registry)
    replaced = grant(
        Comparison(Literal(1), "eq", Literal(2)),
        "replaced",
        operators=OperatorRegistry({"eq": lambda left, right: True}),
    )

    assert codes(unknown) == [
        ("constant-comparison", "unknown"),
        ("condition-never-matches", "unknown"),
    ]
    assert "'matches' is not registered" in lint_policies([unknown])[0].message
    # Custom code is never called, and nothing is concluded about it.
    assert lint_policies([custom, replaced]) == () and calls == []


# --- one policy -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("policy", "ending"),
    [
        (
            AttributePolicy(Comparison(Literal(1), "eq", Literal(2)), actions={READ}, name="p"),
            "so the policy denies every request for 'doc:read'.",
        ),
        (
            grant(Comparison(Literal(1), "eq", Literal(2)), "p", on_indeterminate=ABSTAIN),
            "so the policy has no effect.",
        ),
        (
            grant(AllOf(STATUS.equals("a"), STATUS.equals("b")), "p"),
            "so the policy can only deny or abstain.",
        ),
        (
            AttributePolicy(Comparison(Literal(1), "eq", Literal(2)), name="p"),
            "so the policy denies every request for every action.",
        ),
    ],
)
def test_a_condition_that_never_matches_says_what_follows(
    policy: AttributePolicy, ending: str
) -> None:
    (finding,) = only("condition-never-matches", policy)

    assert finding.message == f"The condition can never match, {ending}"
    assert finding.path is None and finding.related is None


def test_a_condition_that_always_matches_says_what_the_policy_then_does() -> None:
    always = Comparison(Literal(1), "eq", Literal(1))
    actions = [f"a:{index}" for index in range(7)]

    assert only("condition-always-matches", grant(always, actions=actions))[0].message == (
        "The condition matches every request, so the policy allows every request for "
        "'a:0', 'a:1', 'a:2', 'a:3', 'a:4' and 2 more."
    )
    assert "denies every request for 'doc:read'" in (
        only("condition-always-matches", deny(always))[0].message
    )


def test_a_policy_whose_every_outcome_denies() -> None:
    policy = deny(STATUS.equals("x"), on_no_match=DENY)

    assert codes(policy) == [("always-denies", "deny")]
    assert only("always-denies", policy)[0].message == (
        "A match, a miss and a condition that cannot be evaluated all deny, "
        "so the policy denies every request for 'doc:read'."
    )
    assert codes(deny(STATUS.equals("x"))) == []


def test_a_deny_rule_that_abstains_on_what_it_cannot_evaluate() -> None:
    skips = deny(STATUS.equals("archived"), on_indeterminate=ABSTAIN)
    existence = deny(STATUS.exists(), on_indeterminate=ABSTAIN)  # never indeterminate
    a_grant = grant(STATUS.equals("x"), on_indeterminate=ABSTAIN)

    assert codes(skips) == [("deny-rule-skips-unknown", "deny")]
    assert codes(existence) == [] and codes(a_grant) == []


def test_a_grant_with_no_actions() -> None:
    assert codes(grant(ROLE.equals("admin"), actions=None)) == [("grants-every-action", "grant")]
    # A requirement or a deny rule for every action is how a boundary is written.
    assert codes(deny(STATUS.equals("x"), actions=None)) == []


# --- groups ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "condition",
    [
        AllOf(STATUS.equals("draft"), STATUS.equals("published")),
        AllOf(STATUS.equals("draft"), Comparison(Literal("published"), "eq", STATUS)),
        AllOf(STATUS.equals("draft"), STATUS.not_equals("draft")),
        AllOf(STATUS.equals("draft"), Not(STATUS.equals("draft"))),
        AllOf(SubjectAttribute("n").greater_than(3), SubjectAttribute("n").less_than_or_equal(3)),
        AllOf(ROLE.is_in(["a"]), ROLE.is_not_in(["a"])),
        AllOf(STATUS.equals(1), ROLE.equals("x"), STATUS.equals(True)),
        AllOf(ROLE.equals("x"), AllOf(STATUS.exists(), Not(STATUS.exists()))),
        AllOf(
            AnyOf(ROLE.equals("a"), ROLE.equals("b")),
            Not(AnyOf(ROLE.equals("b"), ROLE.equals("a"))),
        ),
        AllOf(ROLE.equals("a"), AnyOf(ROLE.equals("b"), ROLE.equals("c"))),
        AllOf(ROLE.equals("a"), Not(Not(ROLE.equals("b")))),
    ],
)
def test_conditions_required_together_that_cannot_all_match(condition: AllOf) -> None:
    policy = grant(condition)
    found = codes(policy)

    assert ("contradiction", "grant") in found and ("condition-never-matches", "grant") in found


@pytest.mark.parametrize(
    "condition",
    [
        AllOf(STATUS.equals(1), STATUS.equals(1.0)),  # the same number
        AllOf(STATUS.equals(1), Comparison(Literal(1.0), "eq", STATUS)),
        AllOf(STATUS.equals("a"), ROLE.equals("b")),
        AllOf(STATUS.equals("a"), STATUS.not_equals("b")),
        AllOf(STATUS.equals(["a"]), STATUS.equals(["a"])),
        AnyOf(STATUS.equals("a"), STATUS.equals("b")),
        AllOf(STATUS.equals("a"), AnyOf(STATUS.equals("b"), ROLE.equals("c"))),
        AllOf(SubjectAttribute("n").greater_than(3), SubjectAttribute("n").less_than(5)),
        AllOf(STATUS.equals(ROLE), STATUS.equals(SubjectAttribute("other"))),
    ],
)
def test_conditions_that_can_all_match_are_not_called_a_contradiction(condition: Any) -> None:
    assert lint_policies([grant(condition)]) == ()


def test_any_of_and_not_combine_states_as_the_evaluator_does() -> None:
    never = Comparison(Literal(1), "eq", Literal(2))
    always = Comparison(Literal(1), "eq", Literal(1))
    broken = Comparison(Literal("a"), "gt", Literal(1))

    def states(condition: Any) -> set[str]:
        return set(_Analysis(grant(condition), itertools.count()).states)

    assert states(AnyOf(never, STATUS.equals("x"))) == {"match", "no_match", "indeterminate"}
    assert states(AnyOf(never, never)) == {"no_match"}
    assert states(AnyOf(always, broken)) == {"match"}
    assert states(AnyOf(never, broken)) == {"indeterminate"}
    assert states(AllOf(always, broken)) == {"indeterminate"}
    assert states(AllOf(never, broken)) == {"no_match"}
    assert states(Not(never)) == {"match"} and states(Not(broken)) == {"indeterminate"}
    assert states(AllOf(always, STATUS.exists())) == {"match", "no_match"}


# --- policies compared with each other ------------------------------------------------------


def test_names_and_rules_used_twice() -> None:
    first = grant(ROLE.equals("admin"), "admins")
    again = grant(ROLE.equals("editor"), "admins")
    same_rule = grant(Not(ROLE.not_equals("admin")), "superusers")
    other_actions = grant(ROLE.equals("admin"), "admin-edit", actions={EDIT})

    findings = lint_policies([first, again, same_rule, other_actions])

    assert [(f.code, f.policy, f.related) for f in findings] == [
        ("duplicate-name", "admins", None),
        ("duplicate-rule", "superusers", "admins"),
    ]


def test_a_grant_another_policy_always_overrides() -> None:
    archived = STATUS.equals("archived")
    block = deny(archived, "no-archived", actions={READ, EDIT})
    dead = grant(AllOf(ROLE.equals("editor"), archived), "editors-archived")
    partly = grant(AllOf(archived, ROLE.equals("admin")), "admins-archived", actions={READ, "x"})
    fine = grant(ROLE.equals("editor"), "editors")
    elsewhere = grant(archived, "other-action", actions={"doc:export"})

    findings = only("grant-shadowed-by-deny", block, dead, partly, fine, elsewhere)

    assert [(f.policy, f.related) for f in findings] == [
        ("editors-archived", "no-archived"),
        ("admins-archived", "no-archived"),
    ]
    assert findings[0].message == (
        "The policy can never allow: whenever its condition matches, 'no-archived' "
        "denies, and a denial overrides."
    )
    assert "can never allow for 'doc:read':" in findings[1].message
    # Only a policy that can allow is called a grant that never takes effect.
    assert only("grant-shadowed-by-deny", block, deny(archived, "again")) == []


@pytest.mark.parametrize(
    ("grant_condition", "other"),
    [
        # A requirement the grant excludes.
        (
            AllOf(ROLE.equals("guest"), Not(ContextAttribute("mfa").equals(True))),
            AttributePolicy(ContextAttribute("mfa").equals(True), actions={READ}, name="other"),
        ),
        (
            STATUS.equals("draft"),
            AttributePolicy(STATUS.equals("published"), actions={READ}, name="other"),
        ),
        # A deny rule in any of its alternatives, or in all of its parts.
        (STATUS.equals("a"), deny(AnyOf(ROLE.equals("x"), STATUS.equals("a")), "other")),
        (
            AllOf(STATUS.equals("a"), ROLE.equals("x")),
            deny(AllOf(ROLE.equals("x"), STATUS.equals("a")), "other"),
        ),
        (STATUS.equals("a"), deny(Not(STATUS.not_equals("a")), "other")),
        (STATUS.equals("a"), deny(Not(STATUS.equals("b")), "other", actions=None)),
        # A policy that denies everything.
        (ROLE.equals("x"), deny(Comparison(Literal(1), "eq", Literal(1)), "other")),
    ],
)
def test_ways_a_grant_is_overridden(grant_condition: Any, other: AttributePolicy) -> None:
    (finding,) = only("grant-shadowed-by-deny", grant(grant_condition), other)

    assert (finding.policy, finding.related) == ("grant", "other")


@pytest.mark.parametrize(
    ("grant_condition", "other"),
    [
        (STATUS.equals("a"), deny(STATUS.equals("b"), "other")),
        # At exactly 3 the grant matches and the deny rule does not.
        (
            SubjectAttribute("n").greater_than_or_equal(3),
            deny(SubjectAttribute("n").greater_than(3), "other"),
        ),
        # A list can hold ("a",) and not be one of its members.
        (
            SubjectAttribute("n").is_not_in(("a",)),
            AttributePolicy(SubjectAttribute("n").contains(("a",)), actions={READ}, name="other"),
        ),
        (STATUS.equals("a"), deny(AllOf(STATUS.equals("a"), ROLE.equals("x")), "other")),
        (AnyOf(STATUS.equals("a"), ROLE.equals("x")), deny(STATUS.equals("a"), "other")),
        (STATUS.equals("a"), grant(STATUS.equals("b"), "other")),
        (STATUS.equals("a"), deny(STATUS.equals("a"), "other", actions={EDIT})),
        (
            STATUS.equals("a"),
            deny(
                Comparison(STATUS, "eq", Literal("a")),
                "other",
                operators=OperatorRegistry({"eq": lambda left, right: False}),
            ),
        ),
    ],
)
def test_a_grant_that_can_still_take_effect_is_not_reported(
    grant_condition: Any, other: AttributePolicy
) -> None:
    assert only("grant-shadowed-by-deny", grant(grant_condition), other) == []


def test_an_action_no_policy_can_allow() -> None:
    requirement = AttributePolicy(
        ContextAttribute("mfa").equals(True), actions={"doc:delete", EDIT}, name="mfa"
    )
    readers = grant(ROLE.equals("reader"), "readers")
    editors = grant(ROLE.equals("editor"), "editors", actions={EDIT})
    block = deny(STATUS.equals("x"), "block", actions={"doc:purge", READ})

    findings = only("action-never-allowed", block, requirement, readers, editors)

    # "mfa" matching allows doc:delete, so only doc:purge has no grant.
    assert [(f.policy, f.message) for f in findings] == [
        (
            "block",
            "Only deny rules apply to 'doc:purge': no policy can allow it, so every "
            "request for it is denied.",
        ),
    ]
    # A broken grant is reported as that, once, not also as a missing one.
    typo = grant(AttributeRef(AttributeSource.SUBJECT, "role").equals("x"), "typo", {"a:b"})
    assert codes(typo, whole_set=True) == [
        ("unresolvable-path", "typo"),
        ("condition-never-matches", "typo"),
    ]


def test_every_policy_that_overrides_a_grant_is_named() -> None:
    archived = STATUS.equals("archived")
    first = deny(archived, "first", actions={EDIT})
    second = deny(archived, "second", actions={READ})
    dead = grant(archived, "dead", actions={EDIT, READ})

    findings = lint_policies([first, second, dead])

    assert [(f.code, f.related, f.message.split(":")[0] + ":" + f.message.split(":")[1])
            for f in findings] == [
        ("grant-shadowed-by-deny", "first", "The policy can never allow for 'doc:edit'"),
        ("grant-shadowed-by-deny", "second", "The policy can never allow for 'doc:read'"),
    ]


def test_another_kind_of_policy_is_not_judged_and_may_allow_anything() -> None:
    block = deny(STATUS.equals("x"), "block")
    roles = RolePolicy({"admin"})
    function = FunctionPolicy("custom", lambda request: None)

    assert codes(block, whole_set=True) == [("action-never-allowed", "block")]
    assert codes(block, roles, whole_set=True) == []
    assert codes(function, block, whole_set=True) == []


def test_a_custom_condition_or_operand_is_never_called_or_judged() -> None:
    class Custom:
        def evaluate(self, request: Any, operators: Any) -> ConditionResult:
            raise AssertionError("a lint never evaluates a condition")

        def to_dict(self) -> dict[str, object]:
            return {"type": "comparison", "operator": "eq", "left": {"value": 1}}

    class Shifty(Comparison):
        """A subclass may evaluate differently from what its document says."""

    class Operand:
        label = "custom"

        def resolve(self, request: Any) -> object:
            raise AssertionError("a lint never resolves an operand")

        def to_dict(self) -> dict[str, object]:
            return {"value": 1}

    custom = Custom()
    policies = [
        grant(AllOf(custom, Not(custom)), "custom"),
        grant(AllOf(Shifty(Literal(1), "eq", Literal(2)), ROLE.equals("x")), "subclass"),
        grant(Comparison(Operand(), "eq", Literal(2)), "operand"),
        grant(AllOf(STATUS.equals([{"a": 1}]), STATUS.equals([{"a": 2}])), "unhashable"),
    ]

    assert lint_policies(policies) == ()


# --- arguments and the record ---------------------------------------------------------------


def test_arguments_are_checked() -> None:
    for wrong in ("policy", b"policy", {"a": 1}, [object()], [grant(ROLE.equals("x")), "p"]):
        with pytest.raises(TypeError, match="iterable of policies"):
            lint_policies(wrong)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        lint_policies(None)  # type: ignore[arg-type]
    one = grant(ROLE.equals("x"))
    with pytest.raises(ValueError, match=f"at most {MAX_LINT_POLICIES}"):
        lint_policies([one] * (MAX_LINT_POLICIES + 1))
    assert lint_policies([]) == ()


def test_a_finding_is_a_plain_record_and_every_code_is_documented() -> None:
    policy = grant(AllOf(ROLE.equals("x"), AttributeRef(AttributeSource.SUBJECT, "n").equals(1)))
    finding = lint_policies([policy])[0]

    assert finding.severity == "warning" and finding.to_dict() == {
        "code": "unresolvable-path",
        "severity": "warning",
        "policy": "grant",
        "message": finding.message,
        "path": "condition.conditions[1].left",
        "related": None,
    }
    with pytest.raises(AttributeError):
        finding.code = "other"  # type: ignore[misc]
    assert all(text.endswith(".") for text in LINT_CODES.values())
    assert LINT_NOTES < set(LINT_CODES)
    notes = lint_policies(
        [deny(STATUS.equals("x"), on_indeterminate=ABSTAIN), grant(ROLE.equals("a"), actions=None)]
    )
    assert [(f.code, f.severity) for f in notes] == [
        ("deny-rule-skips-unknown", "note"),
        ("grants-every-action", "note"),
    ]
    with pytest.raises(TypeError):
        LINT_CODES["new"] = "x"  # type: ignore[index]


# --- grants that only exclude ----------------------------------------------------------------


@pytest.mark.parametrize(
    "condition",
    [
        STATUS.not_equals("archived"),
        STATUS.is_not_in(["archived", "deleted"]),
        Not(STATUS.equals("archived")),
        Not(STATUS.is_in(["archived"])),
        AllOf(STATUS.not_equals("archived"), ROLE.not_equals("guest")),
        AnyOf(ROLE.equals("admin"), STATUS.not_equals("archived")),
        Not(AnyOf(STATUS.equals("archived"), STATUS.equals("deleted"))),
        Not(AllOf(STATUS.equals("archived"), ROLE.equals("guest"))),
    ],
)
def test_a_grant_that_only_excludes_is_a_note(condition: Any) -> None:
    found = lint_policies([grant(condition)])

    assert [(f.code, f.severity, f.policy) for f in found] == [
        ("grant-by-exclusion", "note", "grant")
    ]
    assert "a null" in found[0].message


@pytest.mark.parametrize(
    "condition",
    [
        ROLE.equals("admin"),
        AllOf(ROLE.equals("staff"), STATUS.not_equals("archived")),
        AnyOf(ROLE.equals("admin"), ROLE.equals("owner")),
        Not(STATUS.not_equals("published")),  # the same as equals
        Not(AnyOf(STATUS.not_equals("draft"), ROLE.not_equals("author"))),
        AllOf(ROLE.equals("staff"), Not(STATUS.is_in(["archived"]))),
    ],
)
def test_a_grant_that_also_requires_something_is_not(condition: Any) -> None:
    assert "grant-by-exclusion" not in {f.code for f in lint_policies([grant(condition)])}


def test_a_null_is_what_the_note_is_about() -> None:
    # The decision the note warns of: a null status is "not archived".
    policy = grant(STATUS.not_equals("archived"))
    engine = AuthorizationEngine([policy])
    (action,) = policy.actions or ()

    def allowed(attributes: dict[str, object]) -> bool:
        return engine.authorize(
            Subject("u"), action, Resource("document", "1", attributes=attributes)
        ).allowed

    assert allowed({"status": None}) and allowed({"status": "anything else"})
    assert not allowed({}) and not allowed({"status": "archived"})


def test_a_deny_rule_that_excludes_is_not_noted() -> None:
    codes = {f.code for f in lint_policies([deny(STATUS.not_equals("published"))])}

    assert "grant-by-exclusion" not in codes


def test_a_literal_value_never_appears_in_a_message() -> None:
    secret = "s3cret-value"
    policies = [
        grant(AllOf(STATUS.equals(secret), STATUS.equals(secret + "2")), "a"),
        grant(SubjectAttribute("n").greater_than(secret), "b"),
        grant(Comparison(Literal(secret), "eq", Literal(secret)), "c"),
        deny(STATUS.equals(secret), "d", on_indeterminate=ABSTAIN),
    ]

    findings = lint_policies(policies)

    assert len(findings) >= 7
    assert not any(secret in str(finding.to_dict()) for finding in findings)


# --- every finding is true ------------------------------------------------------------------

_REFS = [
    ROLE,
    STATUS,
    SubjectAttribute("n"),
    ContextAttribute("mfa"),
    AttributeRef(AttributeSource.SUBJECT, "id"),
    AttributeRef(AttributeSource.SUBJECT, "name"),
    AttributeRef(AttributeSource.RESOURCE, "kind"),
    AttributeRef(AttributeSource.ACTION, "name"),
]
_VALUES = [None, True, 1, 1.0, 2, "a", "b", ("a",), ("a", "b"), READ]
_OPERATORS = ["eq", "neq", "in", "not_in", "contains", "not_contains", "gt", "gte", "lt", "lte",
              "intersects", "subset_of", "superset_of"]

_operands = st.one_of(st.sampled_from(_REFS), st.sampled_from(_VALUES).map(Literal))
_comparisons = st.one_of(
    st.builds(Comparison, _operands, st.sampled_from(_OPERATORS), _operands),
    st.builds(lambda ref, op: Comparison(ref, op), st.sampled_from(_REFS),
              st.sampled_from(["exists", "not_exists"])),
)
# A few comparisons used again and again, so that policies share parts and
# the rules about complements, contradictions and overrides are exercised.
_POOL = [
    ROLE.equals("a"),
    ROLE.equals("b"),
    ROLE.not_equals("a"),
    Comparison(Literal("a"), "eq", ROLE),
    STATUS.equals(1),
    STATUS.equals(1.0),
    STATUS.equals(True),
    STATUS.is_in(["a", "b"]),
    STATUS.is_not_in(["a", "b"]),
    SubjectAttribute("n").greater_than(1),
    SubjectAttribute("n").less_than_or_equal(1),
    SubjectAttribute("n").greater_than_or_equal(1),
    SubjectAttribute("n").less_than(1),
    SubjectAttribute("n").contains("a"),
    SubjectAttribute("n").does_not_contain("a"),
    SubjectAttribute("n").contains(("a",)),
    SubjectAttribute("n").is_in(("a",)),
    SubjectAttribute("n").is_not_in(("a",)),
    STATUS.exists(),
    STATUS.does_not_exist(),
]
_conditions = st.recursive(
    st.one_of(_comparisons, st.sampled_from(_POOL), st.sampled_from(_POOL)),
    lambda inner: st.one_of(
        st.builds(Not, inner),
        st.lists(inner, min_size=1, max_size=3).map(lambda parts: AllOf(*parts)),
        st.lists(inner, min_size=1, max_size=3).map(lambda parts: AnyOf(*parts)),
    ),
    max_leaves=6,
)
_policies = st.builds(
    lambda condition, actions, effect, miss, unknown, index: AttributePolicy(
        condition,
        actions=actions,
        match_effect=effect,
        on_no_match=miss,
        on_indeterminate=unknown,
        name=f"p{index}",
    ),
    _conditions,
    st.sampled_from([None, {READ}, {EDIT}, {READ, EDIT}]),
    st.sampled_from(list(Effect)),
    st.sampled_from(list(MissEffect)),
    st.sampled_from(list(MissEffect)),
    st.integers(0, 2),
)
_attribute = st.sampled_from([..., *_VALUES])


def _attributes(**values: object) -> dict[str, object]:
    return {name: value for name, value in values.items() if value is not ...}


_requests = st.builds(
    lambda action, role, n, status, mfa, has_resource: AuthorizationRequest(
        Subject("user", attributes=_attributes(role=role, n=n)),
        action,
        Resource("doc", "1", _attributes(status=status)) if has_resource else None,
        context=_attributes(mfa=mfa),
    ),
    st.sampled_from([READ, EDIT]),
    _attribute,
    _attribute,
    _attribute,
    _attribute,
    st.booleans(),
)


@settings(max_examples=400, deadline=None)
@given(st.lists(_policies, min_size=1, max_size=3), st.lists(_requests, min_size=1, max_size=25))
def test_every_finding_holds_for_every_request(
    policies: list[AttributePolicy], requests: list[AuthorizationRequest]
) -> None:
    by_name = {policy.name: policy for policy in policies}
    unique = len(by_name) == len(policies)
    findings = lint_policies(policies)

    for policy in policies:
        analysis = _Analysis(policy, itertools.count())
        for request in requests:
            state = policy.condition.evaluate(request, policy.operators).state
            # The states the analysis allows for include the one that happens.
            assert state.value in analysis.states

    for finding in findings:
        assert finding.code in LINT_CODES
        if not unique:
            continue
        policy = by_name[finding.policy]
        for request in requests:
            state = policy.condition.evaluate(request, policy.operators).state
            decision = policy.evaluate(request)
            if finding.code == "condition-never-matches":
                assert state is not ConditionState.MATCH
            elif finding.code == "condition-always-matches":
                assert state is ConditionState.MATCH
            elif finding.code == "always-denies":
                assert decision is None or not decision.allowed
                if policy.actions is None or request.action in policy.actions:
                    assert decision is not None and not decision.allowed
            elif finding.code == "grant-shadowed-by-deny":
                other = by_name[str(finding.related)].evaluate(request)
                scope = finding.message.split(": whenever")[0]
                covered = " for " not in scope or f"'{request.action}'" in scope
                if decision is not None and decision.allowed and covered:
                    assert other is not None and not other.allowed
            elif finding.code == "action-never-allowed":
                action = finding.message.split("'")[1]
                if request.action == action:
                    assert not AuthorizationEngine(policies).decide(request).allowed
                    assert all(
                        (result := item.evaluate(request)) is None or not result.allowed
                        for item in policies
                    )


# Every request over a small grid of values, against policies built only from
# the shared comparisons: here a wrong rule has nowhere to hide.
_GRID = [
    AuthorizationRequest(
        Subject("user", attributes=_attributes(role=role, n=n)),
        READ,
        Resource("doc", "1", _attributes(status=status)),
    )
    for role in (..., "a", "b", "c")
    for n in (..., 0, 1, 2, "a", ("a",), ("b",), (("a",),))
    for status in (..., 1, True, "a", "c")
]
_pooled = st.recursive(
    st.sampled_from(_POOL),
    lambda inner: st.one_of(
        st.builds(Not, inner),
        st.lists(inner, min_size=2, max_size=3).map(lambda parts: AllOf(*parts)),
        st.lists(inner, min_size=2, max_size=3).map(lambda parts: AnyOf(*parts)),
    ),
    max_leaves=5,
)


@settings(max_examples=500, deadline=None)
@given(
    _pooled,
    _pooled,
    st.sampled_from(list(Effect)),
    st.sampled_from(list(MissEffect)),
    st.sampled_from(list(MissEffect)),
)
def test_findings_about_shared_conditions_hold_on_every_request_of_a_grid(
    first: Any, second: Any, effect: Effect, miss: MissEffect, unknown: MissEffect
) -> None:
    candidate = grant(first, "candidate")
    other = AttributePolicy(
        second,
        actions={READ},
        match_effect=effect,
        on_no_match=miss,
        on_indeterminate=unknown,
        name="other",
    )
    found = {finding.code: finding for finding in lint_policies([candidate, other])
             if finding.policy == "candidate"}
    states = {candidate.condition.evaluate(r, candidate.operators).state for r in _GRID}

    assert {state.value for state in states} <= _Analysis(candidate, itertools.count()).states
    if "condition-never-matches" in found:
        assert ConditionState.MATCH not in states
    if "condition-always-matches" in found:
        assert states == {ConditionState.MATCH}
    if "grant-shadowed-by-deny" in found:
        for request in _GRID:
            allowed = candidate.evaluate(request)
            if allowed is not None and allowed.allowed:
                denied = other.evaluate(request)
                assert denied is not None and not denied.allowed
    if "duplicate-rule" in found:
        for request in _GRID:
            mine, theirs = candidate.evaluate(request), other.evaluate(request)
            assert (mine is None) == (theirs is None)
            assert mine is None or theirs is None or mine.allowed == theirs.allowed

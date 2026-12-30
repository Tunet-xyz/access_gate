"""Proofs about what most applications have: roles, owners, tenants, lists and sessions."""

from __future__ import annotations

from itertools import chain, combinations, pairwise, repeat
from typing import Any

import pytest

from access_gate import (
    AuthenticatedPolicy,
    AuthorizationEngine,
    MissEffect,
    OwnerPolicy,
    RoleHierarchy,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)
from access_gate import _proof_requests as proof_requests
from access_gate.abac import (
    MAX_COLLECTION_ITEMS,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    Condition,
    ContextAttribute,
    Literal,
    Not,
    ResourceAttribute,
    SubjectAttribute,
)
from access_gate.proofs import (
    PROVED,
    UNKNOWN,
    VIOLATED,
    Invariant,
    ProofResult,
    compare_exactly,
    prove,
)
from access_gate.request_schema import RequestSchema
from access_gate.types import Effect

VERSION = "access_gate.request_schema.v1"
ROLES = AttributeRef(AttributeSource.SUBJECT, "roles")
SUBJECT_ID = AttributeRef(AttributeSource.SUBJECT, "id")
AUTHENTICATED = AttributeRef(AttributeSource.SUBJECT, "authenticated")
ACTION = AttributeRef(AttributeSource.ACTION, "name")
KIND = AttributeRef(AttributeSource.RESOURCE, "kind")
OWNER = ResourceAttribute("owner_id")
TENANT, ITS_TENANT = SubjectAttribute("tenant_id"), ResourceAttribute("tenant_id")
ABSTAIN = MissEffect.ABSTAIN


def one(policies: list[Any], rule: Invariant, **options: Any) -> ProofResult:
    """The answer about ``rule``, with any counterexample decided by the real engine."""

    engine = AuthorizationEngine(policies)
    (result,) = prove(engine, [rule], **options).results
    if result.counterexample is not None and not rule.trusted_session:
        assert engine.decide(result.counterexample).effect is not rule.expect
    return result


def grant(condition: Condition, name: str = "grant", **options: Any) -> AttributePolicy:
    """Allows what matches, and says nothing of anything else."""

    options = {"on_no_match": ABSTAIN, "on_indeterminate": ABSTAIN, **options}
    return AttributePolicy(condition, name=name, **options)


def never(condition: Condition | None = None, **options: Any) -> Invariant:
    return Invariant("never", expect="deny", when=condition, **options)


def always(condition: Condition | None = None, **options: Any) -> Invariant:
    return Invariant("always", expect="allow", when=condition, **options)


# -- an application -------------------------------------------------------------------------------

LEVELS = RoleHierarchy({"admin": ["editor"], "editor": ["viewer"]})
READ, EDIT, DELETE = "document.read", "document.edit", "document.delete"
HOLD = ResourceAttribute("legal_hold")
PERMISSIONS = SubjectAttribute("permissions")


def application(**options: Any) -> list[Any]:
    return [
        SessionAssurancePolicy(**options),
        TenantBoundaryPolicy(),
        RolePolicy({"viewer"}, actions=[READ], hierarchy=LEVELS, on_miss=ABSTAIN, name="read"),
        RolePolicy({"editor"}, actions=[EDIT], hierarchy=LEVELS, on_miss=ABSTAIN, name="edit"),
        OwnerPolicy(actions=[READ, EDIT, DELETE], on_miss=ABSTAIN),
        grant(PERMISSIONS.contains(ACTION), "granted one by one"),
        AttributePolicy(
            HOLD.equals(True),
            actions=[DELETE],
            match_effect=Effect.DENY,
            on_indeterminate=ABSTAIN,
            name="hold",
        ),
    ]


APPLICATION = RequestSchema(
    {
        "schema_version": VERSION,
        "subject": {
            "roles": ["viewer", "editor", "admin"],
            "attributes": {
                "tenant_id": "string",
                "permissions": {"type": "array", "items": "string"},
            },
        },
        "resources": {
            "document": {
                "attributes": {
                    "tenant_id": "string",
                    "owner_id": "string",
                    "legal_hold": "boolean",
                }
            }
        },
        "actions": {name: {"resource": "document"} for name in (READ, EDIT, DELETE)},
    }
)
OURS = AllOf(TENANT.equals(ITS_TENANT), Not(TENANT.equals("")))


@pytest.mark.parametrize(
    "rule",
    [
        never(TENANT.not_equals(ITS_TENANT)),
        never(AUTHENTICATED.equals(False)),
        never(HOLD.equals(True), actions=[DELETE]),
        # Not their own, not granted to them, and no role that is enough.
        never(
            AllOf(
                OWNER.not_equals(SUBJECT_ID),
                PERMISSIONS.does_not_contain(ACTION),
                Not(ROLES.intersects(["editor", "admin"])),
            ),
            actions=[EDIT, DELETE],
        ),
        always(AllOf(ROLES.contains("admin"), OURS), actions=[READ, EDIT], trusted_session=True),
        always(
            AllOf(OWNER.equals(SUBJECT_ID), OURS, HOLD.equals(False)),
            actions=[DELETE],
            trusted_session=True,
        ),
        always(AllOf(PERMISSIONS.contains(ACTION), OURS, HOLD.equals(False)), trusted_session=True),
    ],
)
def test_the_rules_of_an_application_are_proved(rule: Invariant) -> None:
    result = one(application(), rule, schema=APPLICATION)

    assert result.status == PROVED and not result.limits and not result.vacuous


def test_a_rule_that_does_not_hold_names_the_request() -> None:
    owned = AllOf(OWNER.equals(SUBJECT_ID), OURS)
    result = one(
        application(), always(owned, actions=[DELETE], trusted_session=True), schema=APPLICATION
    )

    request = result.counterexample
    assert result.status == VIOLATED and request is not None and request.resource is not None
    assert request.resource.attributes["legal_hold"] is True
    assert request.resource.attributes["owner_id"] == request.subject.identifier
    assert not APPLICATION.violations(request)
    # The session in it is one that the policy accepts: the clock stood still for the proof.
    evidence: Any = request.context["session_assurance"]
    assert evidence["status"] == "trusted"
    assert evidence["subject_identifier"] == request.subject.identifier
    # Without the trusted session the rule covers those who have none, too.
    result = one(application(), always(owned, actions=[READ]), schema=APPLICATION)
    assert result.status == VIOLATED and result.counterexample is not None
    assert result.decision is not None and result.decision.policy == "session_assurance"


def test_without_a_schema_a_tenant_can_be_anything_that_a_request_can_hold() -> None:
    wall = [*application(), grant(TENANT.equals(ITS_TENANT), "same tenant")]

    assert one(wall, never(TENANT.not_equals(ITS_TENANT))).proved
    assert one(wall, never(TENANT.does_not_exist())).proved
    # Two empty names are equal and are no tenant.
    result = one(wall, always(TENANT.equals(ITS_TENANT), actions=[READ], trusted_session=True))
    assert result.status == VIOLATED and result.counterexample is not None
    assert not isinstance(result.counterexample.subject.attributes["tenant_id"], str) or (
        result.counterexample.subject.attributes["tenant_id"] == ""
    )


# -- roles ----------------------------------------------------------------------------------------


def test_a_role_that_includes_another_one_counts() -> None:
    edit = [RolePolicy({"editor"}, hierarchy=LEVELS)]

    assert one(edit, never(Not(ROLES.intersects(["editor", "admin"])))).proved
    assert one(edit, always(ROLES.contains("admin"))).proved
    result = one(edit, never(ROLES.does_not_contain("editor")))
    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.subject.roles == {"admin"}


def test_every_role_that_is_required_has_to_be_there_or_be_included() -> None:
    both = RoleHierarchy({"chief": ["editor", "auditor"], "lead": ["editor"]})
    policies = [RolePolicy({"editor", "auditor"}, require_all=True, hierarchy=both)]

    assert one(policies, always(ROLES.contains("chief"))).proved
    assert one(policies, always(ROLES.superset_of(["lead", "auditor"]))).proved
    enough = AnyOf(ROLES.contains("auditor"), ROLES.contains("chief"))
    assert one(policies, never(Not(enough))).proved
    result = one(policies, always(ROLES.contains("lead")))
    assert result.status == VIOLATED and result.counterexample is not None
    assert not {"auditor", "chief"} & result.counterexample.subject.roles


def test_a_miss_that_abstains_leaves_the_decision_to_others() -> None:
    for on_miss, status in ((ABSTAIN, PROVED), (MissEffect.DENY, VIOLATED)):
        policies = [
            RolePolicy({"editor"}, on_miss=on_miss),
            OwnerPolicy(on_miss=on_miss),
            AuthenticatedPolicy(),
        ]
        assert one(policies, always(AUTHENTICATED.equals(True))).status == status


# -- owners and people ----------------------------------------------------------------------------


def test_an_owner_is_someone_who_is_signed_in_and_has_a_name() -> None:
    policies = [OwnerPolicy()]
    named = AllOf(OWNER.equals(SUBJECT_ID), AUTHENTICATED.equals(True), Not(SUBJECT_ID.equals("")))

    assert one(policies, always(named)).proved
    assert one(policies, never(AUTHENTICATED.equals(False))).proved
    assert one(policies, never(OWNER.not_equals(SUBJECT_ID))).proved
    result = one(policies, always(OWNER.equals(SUBJECT_ID)))
    assert result.status == VIOLATED and result.counterexample is not None
    assert not result.counterexample.subject.authenticated


def test_a_permission_named_like_the_action_is_followed_for_every_action() -> None:
    policies = [grant(PERMISSIONS.contains(ACTION)), grant(ACTION.is_in(["ping"]), "ping")]

    assert one(policies, always(PERMISSIONS.contains(ACTION))).proved
    result = one(policies, never(PERMISSIONS.does_not_contain(ACTION)))
    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.action == "ping"
    (named, every) = compare_exactly(
        AuthorizationEngine(policies), AuthorizationEngine(policies[:1])
    ).actions
    assert (named.action, named.relation) == ("ping", "narrower") and named.exact
    assert (every.action, every.relation) == (None, "equivalent") and every.exact


# -- sessions -------------------------------------------------------------------------------------


def test_a_session_policy_denies_whoever_has_no_trusted_session() -> None:
    policies = [SessionAssurancePolicy(actions=["pay"]), AuthenticatedPolicy()]

    assert one(policies, always(AUTHENTICATED.equals(True), trusted_session=True)).proved
    # It is about "pay" only: any other action is allowed without a session.
    result = one(policies, always(AUTHENTICATED.equals(True)))
    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.action == "pay"
    assert one(policies, always(AUTHENTICATED.equals(True), actions=["read"])).proved
    # A subject that is not signed in has no session either.
    assert one(policies, never(AUTHENTICATED.equals(False), trusted_session=True)).proved


@pytest.mark.parametrize(
    "stricter",
    [
        {"max_session_age": 3600},
        {"max_verification_age": 10},
        {"clock_skew": 0},
        {"required_binding_factors": ["mtls"]},
        {"required_authentication_methods": ["otp"]},
        {"max_authentication_age": 600},
        {"allow_impersonation": False},
    ],
)
def test_a_stricter_session_policy_is_narrower(stricter: dict[str, Any]) -> None:
    loose, strict = (
        AuthorizationEngine([SessionAssurancePolicy(**options), AuthenticatedPolicy()])
        for options in ({}, stricter)
    )

    (found,) = compare_exactly(loose, strict).actions
    assert found.relation == "narrower" and found.exact and found.newly_denied is not None
    (found,) = compare_exactly(strict, loose).actions
    assert found.relation == "wider" and found.exact
    (found,) = compare_exactly(strict, strict).actions
    assert found.relation == "equivalent" and found.exact
    # What it asks for makes no difference to a policy that asks for it as well.
    twice = AuthorizationEngine([*strict.policies[:1], *loose.policies[1:]])
    (found,) = compare_exactly(strict, twice).actions
    assert found.relation == "equivalent" and found.exact


def test_two_session_policies_can_each_accept_what_the_other_refuses() -> None:
    old, new = (
        AuthorizationEngine([SessionAssurancePolicy(**options), AuthenticatedPolicy()])
        for options in ({"max_session_age": 60}, {"required_authentication_methods": ["otp"]})
    )

    (found,) = compare_exactly(old, new).actions
    assert found.relation == "incomparable" and found.exact


def test_a_factor_and_a_method_that_nobody_names() -> None:
    """Where any will do there is one that no policy knows, whatever the names of theirs."""

    def required(names: int, option: str, **options: Any) -> Any:
        """Without and with a policy that requires the first ``names`` of these."""

        wanted = {option: [f"another-{number}" for number in range(1, names + 1)]}
        any_will_do = SessionAssurancePolicy(name="session", **options)
        (found,) = compare_exactly(
            AuthorizationEngine([any_will_do, AuthenticatedPolicy()]),
            AuthorizationEngine(
                [SessionAssurancePolicy(name="session", **options, **wanted), AuthenticatedPolicy()]
            ),
        ).actions
        return found.relation, found.exact

    for names in (1, 2, 3):
        assert required(names, "required_binding_factors") == ("narrower", True)
        methods = required(names, "required_authentication_methods", max_authentication_age=60)
        assert methods == ("narrower", True)


def test_clocks_that_differ_leave_the_answer_open() -> None:
    def compared(second: Any) -> Any:
        """Without and with a policy that has this clock. The first one shows 1,000."""

        first = SessionAssurancePolicy(name="first", clock=lambda: 1_000.0)
        other = SessionAssurancePolicy(name="second", clock=second)
        engines = (
            AuthorizationEngine([*policies, AuthenticatedPolicy()])
            for policies in ([first], [first, other])
        )
        (found,) = compare_exactly(*engines).actions
        return found

    # Read one after the other they show the same time, but for a moment.
    same = compared(lambda: 1_000.0002)
    assert same.relation == "equivalent" and same.exact
    # A session that was verified just now is one from the future to a slow clock.
    slow = compared(lambda: 996.0)
    assert slow.relation == "equivalent" and not slow.exact
    assert slow.limits == ("The clocks of the session policies show different times.",)


def test_a_session_policy_that_accepts_nothing_leaves_the_answer_open() -> None:
    def broken() -> float:
        raise OSError("no clock")

    for clock, text in ((broken, "raised OSError"), (lambda: -1.0, "No session was found")):
        for actions in (None, [READ]):
            policies = [SessionAssurancePolicy(clock=clock, actions=actions), AuthenticatedPolicy()]
            result = one(policies, never(actions=[READ]))
            assert result.status == UNKNOWN and any(text in limit for limit in result.limits)


def test_a_clock_is_read_once_for_all_policies_that_have_it() -> None:
    def status(*clocks: Any) -> str:
        policies = [
            SessionAssurancePolicy(name=f"policy {number}", clock=clock)
            for number, clock in enumerate(clocks)
        ]
        nobody_else = never(Not(AUTHENTICATED.equals(True)))
        return one([*policies, AuthenticatedPolicy()], nobody_else).status

    def clock_that_goes_on() -> Any:
        times = chain((1_000.0,), repeat(1_002.0))
        return lambda: next(times)

    clock = clock_that_goes_on()
    assert status(clock, clock) == PROVED
    assert status(clock_that_goes_on(), clock) == UNKNOWN  # Two of them, and two times.


def test_a_list_or_an_object_in_the_evidence_is_not_looked_into() -> None:
    evidence = ContextAttribute("session_assurance")
    result = one([SessionAssurancePolicy(), grant(evidence.contains("extra"))], never())
    assert result.status == UNKNOWN and "compares the evidence" in result.limits[0]

    # No trusted session is a text, whatever else may be in that place.
    odd = grant(evidence.equals("x"))
    assert one([SessionAssurancePolicy(), odd], never()).proved
    assert one([odd], never()).status == VIOLATED


# -- constants that hold something unusual --------------------------------------------------------


def test_constants_that_nothing_is_in() -> None:
    """No operator evaluates such a comparison, so it never matches."""

    tag = ResourceAttribute("tag")
    names = [f"name-{number}" for number in range(MAX_COLLECTION_ITEMS + 1)]
    for constant in (names, "name", 5, None):
        assert one([grant(tag.is_in(constant))], never()).proved
    assert one([grant(tag.is_in(names[:-1]))], never()).status == VIOLATED


@pytest.mark.parametrize("nested", [["a"], {"a": 1}])
def test_what_is_inside_an_item_of_a_constant_is_not_looked_into(nested: object) -> None:
    tags = ResourceAttribute("tags")
    for condition in (tags.intersects([nested]), tags.superset_of([nested])):
        result = one([grant(condition)], never())
        assert result.status == UNKNOWN
        assert "something other than a list of values" in result.limits[0]
    # A role is a name, so nobody has one like this.
    assert one([grant(ROLES.intersects([nested]))], never()).proved


# -- values that are easily taken for alike -------------------------------------------------------


def test_the_names_of_a_set_of_roles_are_not_alike() -> None:
    schema = RequestSchema(
        {
            "schema_version": VERSION,
            "subject": {"roles": ["a", "b", "c"]},
            "context": {"attributes": {"asked": {"enum": ["a", "b", "c"]}}},
        }
    )
    sets = ROLES.is_in([frozenset("ab"), frozenset("abc")])
    result = one(
        [grant(AllOf(sets, ROLES.does_not_contain(ContextAttribute("asked"))))],
        never(),
        schema=schema,
    )

    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.context["asked"] == "c"
    assert result.counterexample.subject.roles == {"a", "b"}


@pytest.mark.parametrize("names", [["", "mallory"], ["mallory", ""]])
def test_only_someone_who_is_not_signed_in_can_have_an_empty_name(names: list[str]) -> None:
    signed_in = AUTHENTICATED.equals(True)
    policies = [
        grant(signed_in, "signed in"),
        AttributePolicy(
            SUBJECT_ID.is_in(names), match_effect=Effect.DENY, on_no_match=ABSTAIN, name="blocked"
        ),
    ]

    result = one(policies, always(signed_in))
    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.subject.identifier == "mallory"
    assert one(policies, always(AllOf(signed_in, SUBJECT_ID.not_equals("mallory")))).proved


@pytest.mark.parametrize("names", [["", "secret"], ["secret", ""]])
def test_a_kind_of_resource_has_a_name(names: list[str]) -> None:
    result = one([grant(KIND.is_in(names))], never())

    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.resource is not None
    assert result.counterexample.resource.kind == "secret"
    assert one([grant(KIND.is_in(names[:1]))], never()).proved == (names[0] == "")


@pytest.mark.parametrize("tenants", [[5, 6, "acme"], ["acme", 5, 6], [None, 5, 6, "", "acme"]])
def test_only_text_names_a_tenant_or_an_owner(tenants: list[object]) -> None:
    listed = grant(TENANT.is_in(tenants), "listed")
    result = one([TenantBoundaryPolicy(), listed], never())
    assert result.status == VIOLATED and result.counterexample is not None
    assert result.counterexample.subject.attributes["tenant_id"] == "acme"
    numbers = grant(TENANT.is_in([5, 6]), "numbers")
    assert one([TenantBoundaryPolicy(), numbers], never()).proved

    listed = grant(AllOf(OWNER.is_in(tenants), OWNER.equals(ITS_TENANT)), "listed")
    result = one([OwnerPolicy(on_miss=ABSTAIN), listed], never(OWNER.not_equals("acme")))
    assert result.status == VIOLATED
    # Two resources can be alike in all that a policy compares, and one be text.
    owned = [OwnerPolicy()]
    same = AllOf(OWNER.equals(ITS_TENANT), TENANT.not_equals(ITS_TENANT))
    assert one(owned, never(same)).status == VIOLATED
    assert one(owned, never(AllOf(same, OWNER.is_in([5, 6])))).proved


def test_values_of_which_nothing_is_known_can_be_equal_and_be_no_text() -> None:
    """Two walls that numbers do not pass, and two numbers behind them that differ."""

    team, its_team = SubjectAttribute("team"), ResourceAttribute("team")
    alike = AllOf(
        TENANT.equals(ITS_TENANT),
        team.equals(its_team),
        TENANT.not_equals(team),
        Not(TENANT.equals("")),
        Not(team.equals("")),
    )
    walls = [
        TenantBoundaryPolicy(),
        TenantBoundaryPolicy(subject_attribute="team", resource_attribute="team", name="teams"),
    ]
    whoever = grant(ACTION.exists(), "whoever")
    for wall, other in (walls, walls[::-1]):
        old, new = (AuthorizationEngine([*some, whoever]) for some in ([other], [wall, other]))
        (found,) = compare_exactly(old, new).actions
        assert found.relation == "narrower" and found.exact
    result = one([*walls, whoever], always(alike))
    assert result.status == VIOLATED and result.counterexample is not None


def test_a_value_that_only_another_policy_names_can_be_in_a_list() -> None:
    few = {"enum": ["a", "b"]}
    schema = RequestSchema(
        {
            "schema_version": VERSION,
            "subject": {
                "attributes": {
                    "held": {"type": "array", "items": few},
                    "known": {"type": "array", "items": few},
                    "asked": few,
                }
            },
        }
    )
    held, known, asked = map(SubjectAttribute, ("held", "known", "asked"))
    condition = AllOf(
        asked.is_in(["a", "b"]), held.does_not_contain(asked), Not(held.subset_of(known))
    )

    assert one([grant(condition)], never(), schema=schema).status == VIOLATED


@pytest.mark.parametrize("operator", ["intersects", "subset_of", "superset_of"])
def test_lists_that_share_only_a_null_are_no_match_and_no_miss(operator: str) -> None:
    left, right = SubjectAttribute("groups"), ResourceAttribute("groups")
    related = Comparison(left, operator, right)
    alike = AllOf(left.contains("a"), right.contains("a"))
    apart = AllOf(
        left.contains("a"), right.contains("b"), Not(left.contains("b")), Not(right.contains("a"))
    )

    known = [grant(AnyOf(related, Not(related)))]
    result = one(known, always(apart if operator == "intersects" else alike))
    assert result.status == VIOLATED and result.counterexample is not None
    request = result.counterexample
    assert request.resource is not None
    lists: Any = request.subject.attributes["groups"], request.resource.attributes["groups"]
    assert None in lists[0] and None in lists[1]


def test_lists_that_overlap_and_of_which_none_is_in_another() -> None:
    lists = [SubjectAttribute("one"), SubjectAttribute("two"), ResourceAttribute("three")]
    pairs = [(left, right) for left in lists for right in lists if left is not right]
    mixed = [Not(left.subset_of(right)) for left, right in pairs]
    shared = [left.intersects(right) for left, right in combinations(lists, 2)]

    assert one([grant(AllOf(*mixed, *shared))], never()).status == VIOLATED
    apart = [Not(condition) for condition in shared]
    assert one([grant(AllOf(*mixed, *apart))], never()).status == VIOLATED
    # What is in the first and not in the second is not shared by all three.
    chain = [lists[0].subset_of(lists[1]), lists[1].subset_of(lists[2])]
    assert one([grant(Not(lists[0].subset_of(lists[2])))], never(AllOf(*chain))).proved


def test_an_empty_name_belongs_to_someone_who_is_not_signed_in() -> None:
    purpose = ContextAttribute("purpose")
    policies = [
        grant(AllOf(AnyOf(purpose.equals("x"), AUTHENTICATED.equals(True)), SUBJECT_ID.equals("")))
    ]

    result = one(policies, never(purpose.equals("x")))
    assert result.status == VIOLATED and result.counterexample is not None
    assert not result.counterexample.subject.authenticated
    assert one(policies, never(AllOf(purpose.equals("x"), AUTHENTICATED.equals(True)))).proved


@pytest.mark.parametrize("flip", [False, True])
def test_an_object_that_is_there_has_what_it_requires(flip: bool) -> None:
    """Whether the object is there is only known in one of the two ways to get to its member."""

    schema = RequestSchema(
        {
            "schema_version": VERSION,
            "context": {
                "attributes": {
                    "flag": "integer",
                    "device": {
                        "type": "object",
                        "optional": True,
                        "attributes": {
                            "model": {"type": "string", "optional": True},
                            "serial": "string",
                        },
                    },
                }
            },
        }
    )
    flag, model, serial = map(ContextAttribute, ("flag", "device.model", "device.serial"))
    either = AnyOf(flag.not_equals(1) if flip else flag.equals(1), model.equals("x"))
    policies = [grant(AllOf(either, serial.does_not_exist()))]

    result = one(policies, never(), schema=schema)
    assert result.status == VIOLATED and result.counterexample is not None
    assert "device" not in result.counterexample.context
    assert one(policies, never(model.exists()), schema=schema).proved


# -- how much there is to look at -----------------------------------------------------------------


def test_what_makes_no_difference_does_not_multiply() -> None:
    people = [ResourceAttribute(f"people{number}") for number in range(20)]
    listed = [grant(SUBJECT_ID.is_in(each), each.path) for each in people]
    stranger = AllOf(*(Not(SUBJECT_ID.is_in(each)) for each in people))
    assert one(listed, never(stranger), max_requests=1_000).proved

    roles = [
        grant(
            AllOf(ROLES.contains(f"role{number}"), ResourceAttribute(f"a{number}").equals(number)),
            f"role{number}",
        )
        for number in range(40)
    ]
    nobody = Not(ROLES.intersects([f"role{number}" for number in range(40)]))
    assert one(roles, never(nobody), max_requests=2_000).proved

    several = [SubjectAttribute(f"a{number}") for number in range(12)]
    apart = AllOf(*(left.not_equals(right) for left, right in combinations(several, 2)))
    assert one([grant(apart)], never(), max_requests=2_000).status == VIOLATED
    twice = AllOf(apart, several[0].equals("x"), several[11].equals("x"))
    assert one([grant(twice)], never(), max_requests=2_000).proved


SEVERAL = [SubjectAttribute(f"a{number}") for number in range(12)]
#: The first one of these is equal to none of the others.
ALONE = AllOf(*(SEVERAL[0].not_equals(other) for other in SEVERAL[1:]))


def paired(actions: list[str], size: int = 7) -> AttributePolicy:
    """Allows when each of these is equal to another one: many cases, few requests."""

    chosen = SEVERAL[:size]
    pairs = [AnyOf(*(one.equals(other) for other in chosen if other is not one)) for one in chosen]
    return grant(AllOf(*pairs, ROLES.contains("x")), "paired", actions=actions)


@pytest.fixture
def spent(monkeypatch: pytest.MonkeyPatch) -> dict[object, int]:
    """The cases that are looked at, by the requests that they are looked at for."""

    found: dict[object, int] = {}
    go_on = proof_requests._Requests.go_on

    def counting(self: Any, most: int) -> bool:
        before = self.spent
        settled = go_on(self, most)
        assert self.spent - before <= most
        found[self] = self.spent
        return settled

    monkeypatch.setattr(proof_requests._Requests, "go_on", counting)
    return found


@pytest.mark.parametrize("limit", [1, 2, 7, 300, 3_000, 30_000])
def test_the_limit_is_for_all_actions_together(limit: int, spent: dict[object, int]) -> None:
    policies = [paired([f"action{number}" for number in range(4)])]
    result = one(policies, never(ALONE), max_requests=limit)

    # Each of the four needs about as many as the last limit but one allows.
    assert 0 < sum(spent.values()) <= limit and result.requests_checked <= limit
    if limit == 30_000:
        assert result.status == PROVED and 10_000 < sum(spent.values())
    else:
        assert result.status == UNKNOWN and sum(spent.values()) == limit
        assert f"max_requests allows, which is {limit}" in result.limits[-1]
        assert limit < 300 or "too many values of subject.attributes.a0" in result.limits[-1]


def test_a_part_that_needs_little_leaves_the_rest_to_the_others(spent: dict[object, int]) -> None:
    assert one([paired(["middle"])], never(ALONE, actions=["middle"])).proved
    (needed,) = spent.values()
    assert needed > 2_000

    for names in (["zeta"], ["alpha", "beta"], ["alpha", "zeta"]):
        easy = grant(AllOf(Not(ALONE), ROLES.contains("x")), "easy", actions=names)
        rule = never(ALONE, actions=["middle", *names])
        spent.clear()
        # An equal part of it is not enough for the one that needs more. It
        # goes on from there: nothing is looked at twice.
        assert one([paired(["middle"]), easy], rule, max_requests=needed + 700).proved
        assert max(spent.values()) == needed and len(spent) == 1 + len(names)
        assert one([paired(["middle"]), easy], rule, max_requests=needed).status == UNKNOWN


def test_a_request_for_every_action_is_among_those_that_are_counted() -> None:
    whoever = [grant(ACTION.exists(), "whoever")]
    names = [f"action{number}" for number in range(9)]

    assert one(whoever, always(actions=names), max_requests=9).proved
    result = one(whoever, always(actions=names), max_requests=8)
    assert result.status == UNKNOWN and result.requests_checked <= 8


def test_an_action_with_too_many_cases_does_not_hide_the_others() -> None:
    for name in ("before", "zeta"):
        policies = [paired(["middle"], 12), grant(ROLES.contains("y"), "easy", actions=[name])]
        rule = never(actions=["middle", name], condition=ROLES.does_not_contain("x"))

        assert one([policies[1]], rule).status == VIOLATED
        assert one(policies, rule, max_requests=60).status == VIOLATED


# -- what is not worked out, and says so ----------------------------------------------------------

STATUS, MARKS = ResourceAttribute("status"), ContextAttribute("marks")
GROUPS, PEERS = SubjectAttribute("groups"), SubjectAttribute("peers")
LISTS = [GROUPS, PEERS, ResourceAttribute("labels"), ResourceAttribute("teams")]
NAN = float("nan")


def unless(condition: Condition) -> Invariant:
    """Nothing is allowed unless ``condition`` matches."""

    return never(Not(condition))


def test_more_lists_than_can_be_compared_leave_the_answer_open() -> None:
    chain = AllOf(*(some.intersects(other) for some, other in pairwise(LISTS)))
    assert one([grant(chain)], unless(chain)).proved
    assert one([grant(chain)], unless(LISTS[0].intersects(LISTS[3]))).status == VIOLATED

    longer = AllOf(chain, LISTS[3].intersects(MARKS))
    result = one([grant(longer)], unless(longer))
    assert result.status == UNKNOWN
    assert result.limits == ("More than 4 lists are compared with each other.",)


@pytest.mark.parametrize("types", [["array", "object"], "object"])
def test_a_list_that_can_be_an_object_leaves_the_answer_open(types: object) -> None:
    declared: dict[str, Any] = {"type": types, "attributes": {}}
    if types != "object":
        declared["items"] = "string"
    schema = RequestSchema(
        {"schema_version": VERSION, "subject": {"attributes": {"groups": declared}}}
    )
    condition = GROUPS.contains("staff")
    result = one([grant(condition)], unless(condition), schema=schema)
    assert result.status == UNKNOWN
    assert result.limits[0] == "subject.attributes.groups is read as a list, and can be an object."


def test_evidence_that_is_declared_as_something_else_leaves_the_answer_open() -> None:
    schema = RequestSchema(
        {"schema_version": VERSION, "context": {"attributes": {"evidence": "string"}}}
    )
    policies = [SessionAssurancePolicy(context_key="evidence"), AuthenticatedPolicy()]
    result = one(policies, never(), schema=schema)
    assert result.status == UNKNOWN
    assert result.limits[0] == (
        "The request schema declares context.evidence as something that a session's evidence is "
        "not."
    )


def test_an_engine_of_another_class_leaves_the_answer_open() -> None:
    class Stricter(AuthorizationEngine):
        """Which could decide anything."""

    rules = [never(ROLES.does_not_contain("x")), unless(ROLES.contains("admin"))]
    broken, unsure = prove(Stricter([RolePolicy({"admin"})]), rules).results
    assert broken.status == VIOLATED and unsure.status == UNKNOWN
    assert unsure.limits == ("The engine is a Stricter, which may decide differently.",)


@pytest.mark.parametrize(
    "condition",
    [
        STATUS.equals(NAN),
        Comparison(STATUS, "in", Literal("draft")),
        Comparison(STATUS, "in", Literal(["draft", NAN])),
        GROUPS.contains(NAN),
        Comparison(GROUPS, "intersects", Literal("staff")),
        GROUPS.intersects(["staff", NAN]),
        ROLES.subset_of(["staff", NAN]),
    ],
    ids=str,
)
def test_a_constant_that_cannot_be_compared_is_never_a_match_nor_a_miss(
    condition: Condition,
) -> None:
    denies = AttributePolicy(
        condition, match_effect=Effect.DENY, on_no_match=ABSTAIN, name="unknown denies"
    )
    for policies in ([grant(condition)], [grant(Not(condition))], [AuthenticatedPolicy(), denies]):
        result = one(policies, never())
        assert result.proved and not result.vacuous and not result.limits, (policies, result)


def test_a_subject_named_like_the_one_who_impersonates() -> None:
    support = grant(SUBJECT_ID.equals("an-impersonator"), "support")
    engines = [
        AuthorizationEngine([SessionAssurancePolicy(allow_impersonation=allowed), support])
        for allowed in (True, False)
    ]
    (found,) = compare_exactly(*engines).actions
    assert found.relation == "narrower" and found.exact and found.newly_denied is not None
    assert found.newly_denied.subject.identifier == "an-impersonator"
    evidence = found.newly_denied.context["session_assurance"]
    assert evidence["impersonator"] == "not-an-impersonator"  # Nobody impersonates themselves.


# -- the safety nets ------------------------------------------------------------------------------


def test_a_decision_that_was_worked_out_differently_leaves_the_answer_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = proof_requests._Requests.outcomes
    monkeypatch.setattr(
        proof_requests._Requests,
        "outcomes",
        lambda self: [
            (request, effects and tuple(Effect.ALLOW for _ in effects))
            for request, effects in real(self)
        ],
    )
    result = one([RolePolicy({"admin"})], unless(ROLES.contains("admin")))
    (reason,) = result.limits
    assert result.status == UNKNOWN and "decided a request differently" in reason
    # What the engine itself says is shown whatever was worked out.
    assert one([RolePolicy({"admin"})], never()).status == VIOLATED

    admins = AuthorizationEngine([RolePolicy({"admin"})])
    (found,) = compare_exactly(admins, admins).actions
    assert found.relation == "equivalent" and not found.exact and found.limits == (reason,)


def test_a_request_that_cannot_be_made_leaves_the_answer_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Someone who is signed in has a name. A case that says otherwise is dropped ...
    condition = AllOf(AUTHENTICATED.equals(True), SUBJECT_ID.equals(""))
    assert one([grant(condition)], never()).proved
    # ... or, were it not, noticed.
    monkeypatch.setattr(proof_requests._Walk, "_can_be", lambda self, ref, chosen: True)
    result = one([grant(condition)], never())
    assert result.status == UNKNOWN
    assert result.limits == ("A request that there should be cannot be made.",)


def test_an_attribute_without_a_value_to_try_leaves_the_answer_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attributes = {"tag": "string"}
    schema = RequestSchema(
        {"schema_version": VERSION, "resources": {"thing": {"attributes": attributes}}}
    )
    policies = [grant(ResourceAttribute("tag").exists())]
    assert one(policies, never(), schema=schema).status == VIOLATED

    # There are none to try, and still nothing is proved.
    monkeypatch.setattr(proof_requests, "_holds", lambda declared, value: False)
    result = one(policies, never(), schema=schema)
    assert result.status == UNKNOWN
    assert result.limits == ("No value was found that resource.attributes.tag can have.",)

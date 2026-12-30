"""Small worlds: request schemas for which all the requests there are can be listed.

What AccessGate says of "every request" has to agree with the listed ones.
Nothing here asks the code under test which requests there are. The lists are
made from what the schema says, as plainly as possible:

- where the schema lists the values, every combination of them;
- for free text, every way in which the attributes and the items of the lists
  can be equal to each other and to the constants in use, and in which some
  are numbers instead;
- for numbers, as many between two constants as there are attributes.
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cached_property
from itertools import combinations, product
from typing import Any

from access_gate import (
    AuthenticatedPolicy,
    AuthorizationRequest,
    OwnerPolicy,
    Resource,
    RoleActionsPolicy,
    RoleHierarchy,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.abac import (
    MAX_COLLECTION_ITEMS,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    Condition,
    ConditionState,
    Literal,
    Not,
    _frozen_builtin_registry,
)
from access_gate.policies import (
    SESSION_ASSURANCE_CONTEXT_KEY,
    SESSION_ASSURANCE_SCHEMA,
    MissEffect,
)
from access_gate.proofs import Invariant
from access_gate.request_schema import RequestSchema
from access_gate.types import Effect

S, R, A, C = (
    AttributeSource.SUBJECT,
    AttributeSource.RESOURCE,
    AttributeSource.ACTION,
    AttributeSource.CONTEXT,
)
VERSION = "access_gate.request_schema.v1"
OPERATORS = _frozen_builtin_registry()
NOW = 1_800_000_000.0

ROLES = AttributeRef(S, "roles")
SUBJECT_ID = AttributeRef(S, "id")
AUTHENTICATED = AttributeRef(S, "authenticated")
KIND = AttributeRef(R, "kind")
ACTION = AttributeRef(A, "name")

ABSENT = object()
#: A list that is too long to compare is one that nothing is known about.
TOO_LONG = ("a",) * (MAX_COLLECTION_ITEMS + 1)


@dataclass(frozen=True)
class World:
    """What requests there are, and what the policies drawn for them read."""

    document: Mapping[str, Any]
    #: Attributes with one value, and lists.
    single: Sequence[AttributeRef]
    lists: Sequence[AttributeRef]
    #: Constants to compare them with, and names of roles.
    items: Sequence[Any]
    names: Sequence[str]
    #: All requests for an action, or ``None`` if there are too many.
    requests: Callable[[str], list[AuthorizationRequest] | None]
    #: Numbers to compare by size, attributes and constants, and how often.
    numbers: Sequence[AttributeRef | Literal] = ()
    ordered: int = 1
    #: How often a condition is made of others.
    nested: float = 0.55
    #: Whether the requests are by everyone whom a policy can tell from others,
    #: and whether they carry the evidence of sessions.
    everyone: bool = False
    sessions: bool = False

    @cached_property
    def schema(self) -> RequestSchema:
        return RequestSchema(self.document)

    @property
    def actions(self) -> list[str]:
        return sorted(self.document["actions"])

    def policies(self, rng: random.Random, most: int, name: str = "p") -> list[Any]:
        return [policy(rng, self, f"{name}{number}") for number in range(rng.randint(1, most))]

    def invariant(self, rng: random.Random) -> Invariant:
        return Invariant(
            "drawn",
            expect=rng.choice(list(Effect)),
            actions=None if rng.random() < 0.5 else rng.sample(self.actions, 1),
            when=None if rng.random() < 0.1 else condition(rng, self),
            trusted_session=self.sessions and rng.random() < 0.3,
        )


def fewer(request: AuthorizationRequest) -> Iterator[AuthorizationRequest]:
    """``request`` without one of the things it holds, for each of them.

    The evidence of a session is one thing: SessionArmor makes all of it or none.
    """

    def bags_without_one(bag: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
        for name, value in bag.items():
            yield {other: held for other, held in bag.items() if other != name}
            if isinstance(value, Mapping) and name != SESSION_ASSURANCE_CONTEXT_KEY:
                yield from ({**bag, name: less} for less in bags_without_one(value))

    subject, resource = request.subject, request.resource
    for given in bags_without_one(subject.attributes):
        yield replace(request, subject=replace(subject, attributes=given))
    for role in subject.roles:
        yield replace(request, subject=replace(subject, roles=subject.roles - {role}))
    if resource is not None:
        yield replace(request, resource=None)
        for given in bags_without_one(resource.attributes):
            yield replace(request, resource=replace(resource, attributes=given))
    for given in bags_without_one(request.context):
        yield replace(request, context=given)


def subsets(items: Sequence[Any], least: int = 0) -> list[tuple[Any, ...]]:
    return [chosen for size in range(least, len(items) + 1) for chosen in combinations(items, size)]


# -- values that the schema lists -----------------------------------------------------------------

#: Of roles, tenants, people, teams and actions: what is equal is so on purpose.
NAMES = ["a", "b", "c"]
ITEMS: list[Any] = [*NAMES, 1, 2, None, True]
KINDS = ["doc", "a"]
ACTIONS = ["read", "b"]

SINGLE = {
    S: ["attributes.tenant_id", "attributes.team"],
    R: ["attributes.tenant_id", "attributes.owner_id", "attributes.team"],
    C: ["purpose", "limit"],
}
LISTS = {S: ["attributes.groups", "attributes.peers"], R: ["attributes.labels"], C: ["tags"]}
#: One in each part, of which some members are required and others are not.
OBJECT = {S: "attributes.profile", R: "attributes.profile", C: "device"}


def few(rng: random.Random, path: str, *, listed: bool = False) -> dict[str, Any]:
    """What one attribute can be: a list, or one of a few values."""

    declared: dict[str, Any]
    if listed:
        declared = {
            "type": "array" if rng.random() < 0.8 else ["array", "null"],
            "items": {"enum": rng.sample(ITEMS, rng.randint(1, 3))},
        }
    else:
        values = [*ITEMS, "", 1.5, 3] if rng.random() < 0.3 else [*NAMES, None]
        if path == "limit":
            values = [1, 1.5, 2, 3]
        declared = {"enum": rng.sample(values, rng.randint(1, 3))}
    if rng.random() < 0.35:
        declared["optional"] = True
    return declared


def nested(rng: random.Random, names: Sequence[str], most: int = 2) -> dict[str, Any]:
    """An object with some members of these ``names``: ``inner`` is one itself."""

    declared: dict[str, Any] = {
        "type": "object" if rng.random() < 0.8 else ["object", "null"],
        "attributes": {
            name: nested(rng, ["x", "y"])
            if name == "inner"
            else few(rng, name, listed=name == "tags")
            for name in rng.sample(names, rng.randint(1, most))
        },
    }
    if rng.random() < 0.6:
        declared["optional"] = True
    return declared


def described(rng: random.Random, source: AttributeSource, most: int) -> dict[str, Any]:
    paths = [*SINGLE[source], *LISTS[source], OBJECT[source]]
    return {
        path.removeprefix("attributes."): nested(rng, ["x", "y", "tags", "inner"])
        if path == OBJECT[source]
        else few(rng, path, listed=path in LISTS[source])
        for path in rng.sample(paths, rng.randint(0, most))
    }


def references(document: Mapping[str, Any]) -> tuple[list[AttributeRef], list[AttributeRef]]:
    """The attributes with one value, and the lists, that requests of a world can have."""

    single: dict[AttributeRef, None] = {}
    lists: dict[AttributeRef, None] = {}

    def read(source: AttributeSource, prefix: str, declared: Mapping[str, Any]) -> None:
        for name, about in declared.items():
            if "attributes" in about:
                read(source, f"{prefix}{name}.", about["attributes"])
            else:
                found = lists if "items" in about else single
                found[AttributeRef(source, prefix + name)] = None

    read(S, "attributes.", document["subject"]["attributes"])
    for kind in document["resources"].values():
        read(R, "attributes.", kind["attributes"])
    read(C, "", document["context"]["attributes"])
    return [*single], [ref for ref in lists if ref not in single]


def values(declared: Mapping[str, Any], required: bool) -> list[Any]:
    found: list[Any] = [ABSENT] if declared.get("optional") or not required else []
    if "enum" in declared:
        return [*found, *declared["enum"]]
    if "items" in declared:
        items = declared["items"]["enum"]
        found += [*subsets(items), items[:1] * len(TOO_LONG)]
    else:
        found += bags(declared["attributes"])
    return [*found, None] if "null" in declared["type"] else found


def bags(described: Mapping[str, Any], required: bool = True) -> list[dict[str, Any]]:
    return [
        {name: value for name, value in zip(described, chosen, strict=True) if value is not ABSENT}
        for chosen in product(*(values(declared, required) for declared in described.values()))
    ]


def every_listed(
    document: Mapping[str, Any], sessions: Mapping[str, Sequence[object]], limit: int
) -> Callable[[str], list[AuthorizationRequest] | None]:
    """The requests of the subjects that have ``sessions``, of which there are at most ``limit``."""

    known: dict[str, list[AuthorizationRequest] | None] = {}

    def requests(action: str) -> list[AuthorizationRequest] | None:
        if action in known:
            return known[action]
        who = document["subject"]
        subjects = [
            Subject(identifier, authenticated=authenticated, roles=roles, attributes=given)
            for authenticated in (True, False)
            for identifier in sessions
            if identifier or not authenticated
            for roles in subsets(who["roles"])
            for given in bags(who["attributes"], authenticated)
        ]
        resources: list[Resource | None] = [
            None if kind is None else Resource(kind, None, given)
            for kind in document["actions"][action]["resource"]
            for given in ([{}] if kind is None else bags(document["resources"][kind]["attributes"]))
        ]
        contexts = bags(document["context"]["attributes"])
        most = max(map(len, sessions.values()))
        if len(subjects) * len(resources) * len(contexts) * most > limit:
            known[action] = None
            return None
        known[action] = [
            AuthorizationRequest(
                subject,
                action,
                resource,
                context if session is ABSENT else {**context, "session_assurance": session},
            )
            for subject, resource, context in product(subjects, resources, contexts)
            for session in sessions[subject.identifier]
        ]
        return known[action]

    return requests


def mixed(rng: random.Random, limit: int, *, sessions: bool = False) -> World:
    """Some of everything, with few values each."""

    kinds = rng.sample(KINDS, rng.randint(1, 2))
    document = {
        "schema_version": VERSION,
        "subject": {
            "roles": rng.sample(NAMES, rng.choice([0, 1, 2, 2, 3])),
            "attributes": described(rng, S, 2),
        },
        "resources": {kind: {"attributes": described(rng, R, 2)} for kind in kinds},
        "actions": {
            action: {"resource": rng.sample([None, *kinds], rng.randint(1, len(kinds) + 1))}
            for action in rng.sample(ACTIONS, rng.randint(1, 2))
        },
        "context": {"attributes": described(rng, C, 2)},
    }
    single, lists = references(document)
    # Those that something can be equal to, one that nothing is, and none.
    who: dict[str, list[object]] = {
        name: [ABSENT] for name in [*NAMES, "doc", "read", "somebody", ""]
    }
    if sessions:
        who = {
            name: [ABSENT, *(evidence(rng, name) for _ in range(8))]
            for name in ("a", "somebody", "")
        }
    return World(
        document,
        [*single, *rng.sample([SUBJECT_ID, KIND, ACTION, AUTHENTICATED], 2)],
        [*lists, ROLES],
        [*ITEMS, "read", ""],
        NAMES,
        every_listed(document, who, limit),
        [AttributeRef(C, "limit"), Literal(2), *single],
        everyone=not sessions,
        sessions=sessions,
    )


def objects(rng: random.Random, limit: int) -> World:
    """Members of an object, where one that is there can require another one."""

    def members(names: Sequence[str]) -> dict[str, Any]:
        return {
            name: {
                **(
                    {"type": "object", "attributes": members(["x", "y"])}
                    if name == "inner"
                    else {"enum": rng.sample(["a", "b"], rng.randint(1, 2))}
                ),
                "optional": rng.random() < 0.5,
            }
            for name in rng.sample(names, rng.randint(2, len(names)))
        }

    whole = rng.random() < 0.5
    part: dict[str, Any] = {
        "about": {"type": "object", "attributes": members(["x", "y", "inner"]), "optional": True},
        "flag": {"enum": ["a", "b"], "optional": rng.random() < 0.5},
    }
    document = {
        "schema_version": VERSION,
        "subject": {"roles": [], "attributes": part if whole else {}},
        "resources": {"doc": {"attributes": {}}},
        "actions": {"read": {"resource": [None]}},
        "context": {"attributes": {} if whole else part},
    }
    single, _ = references(document)
    return World(
        document,
        [*single, AUTHENTICATED] if whole else single,
        [],
        ["a", "b"],
        [],
        every_listed(document, {"somebody": [ABSENT], "": [ABSENT]}, limit),
        nested=0.85,
    )


# -- free text ------------------------------------------------------------------------------------


def texts(rng: random.Random, limit: int) -> World:
    """Attributes and lists that can hold any text: which of it is equal is what matters."""

    held, listed = rng.choice(
        [(4, 0), (3, 0), (3, 1), (2, 1), (1, 1), (1, 2), (2, 2), (0, 2), (0, 3)]
    )
    single = rng.sample(
        [
            SUBJECT_ID,
            AttributeRef(S, "attributes.tenant_id"),
            AttributeRef(R, "attributes.tenant_id"),
            AttributeRef(R, "attributes.owner_id"),
            AttributeRef(C, "purpose"),
        ],
        held,
    )
    lists = rng.sample(
        [
            ROLES,
            AttributeRef(S, "attributes.groups"),
            AttributeRef(R, "attributes.labels"),
            AttributeRef(C, "tags"),
        ],
        listed,
    )
    if not single or rng.random() < 0.5:
        single.append(rng.choice([ACTION, AUTHENTICATED]))
    names = rng.sample(NAMES, rng.randint(1, 3 if held + listed < 3 else 2))
    constants: list[Any] = [*names, *([""] if rng.random() < 0.4 else [])]
    nulls = {ref for ref in lists if ref != ROLES} if rng.random() < 0.3 else set()
    given = [ref for ref in single if ref not in (ACTION, AUTHENTICATED)]
    fixed = (ROLES, SUBJECT_ID)
    optional = {ref for ref in (*given, *lists) if rng.random() < 0.3}.difference(fixed)
    # What is a number is nobody's name.
    numeric = {*given}.difference(fixed) if rng.random() < 0.3 else set()
    if numeric:
        constants += [5, 6][: rng.randint(0, 2)]
    in_use = [*constants, *(["read"] if ACTION in single else [])]

    def part(source: AttributeSource) -> dict[str, Any]:
        found: dict[str, Any] = {}
        for ref in (*given, *lists):
            if ref.source is source and ref not in fixed:
                about: dict[str, Any] = {
                    "type": ["string", "integer"] if ref in numeric else "string"
                }
                if ref in lists:
                    items = {"type": ["string", "null"]} if ref in nulls else {"type": "string"}
                    about = {"type": "array", "items": items}
                if ref in optional:
                    about["optional"] = True
                found[ref.path.removeprefix("attributes.")] = about
        return found

    document = {
        "schema_version": VERSION,
        "subject": {"attributes": part(S)},
        "resources": {"doc": {"attributes": part(R)}},
        "actions": {"read": {"resource": ["doc"]}},
        "context": {"attributes": part(C)},
    }

    def can_be_absent(ref: AttributeRef, authenticated: bool) -> bool:
        return ref in optional or (ref.source is S and not authenticated and ref not in fixed)

    def held_by(
        refs: Sequence[AttributeRef], used: Sequence[Any], authenticated: bool
    ) -> Iterator[dict[AttributeRef, Any]]:
        """Every way in which these are equal to a value in use, to nothing and to each other."""

        if not refs:
            yield {}
            return
        first, *rest = refs
        new = [f"t{len(used)}", 100 + len(used)]
        for value in dict.fromkeys([*in_use, "", *used, *new]):
            if type(value) is int and first not in numeric:
                continue
            if value or first != SUBJECT_ID or not authenticated:
                known = [*used, value] if value in new else used
                for others in held_by(rest, known, authenticated):
                    yield {first: value, **others}
        if can_be_absent(first, authenticated):
            for others in held_by(rest, used, authenticated):
                yield others

    def lists_with(
        there: Sequence[AttributeRef], known: Sequence[str]
    ) -> Iterator[dict[AttributeRef, tuple[Any, ...]]]:
        """Every way in which these lists have the ``known`` items, null, and others."""

        others = {holders: f"o{number}" for number, holders in enumerate(subsets(there, 1))}
        null = [None] if nulls.intersection(there) else []
        for holding in product(subsets(there), repeat=len(known) + len(null)):
            content = [*zip([*known, *null], holding, strict=True)]
            if any(ROLES in held and not item for item, held in content):
                continue
            if any(item is None and not nulls.issuperset(held) for item, held in content):
                continue
            for more in subsets([*others]):
                whole = [*content, *((others[holders], holders) for holders in more)]
                yield {ref: tuple(item for item, held in whole if ref in held) for ref in there}

    def every() -> Iterator[AuthorizationRequest]:
        for authenticated in (True, False):
            for chosen in held_by(given, [], authenticated):
                known = [
                    value
                    for value in dict.fromkeys([*in_use, *chosen.values()])
                    if type(value) is str
                ]
                instead = (
                    [None]
                    + [ABSENT] * can_be_absent(ref, authenticated)
                    + [TOO_LONG] * (ref != ROLES)
                    for ref in lists
                )
                for other in product(*instead):
                    odd = {ref: value for ref, value in zip(lists, other, strict=True) if value}
                    for content in lists_with([ref for ref in lists if ref not in odd], known):
                        whole = {**chosen, **odd, **content}
                        yield request(
                            {ref: value for ref, value in whole.items() if value is not ABSENT},
                            authenticated,
                        )

    return World(
        document,
        single,
        lists,
        constants,
        names,
        at_most(every, limit),
        everyone=SUBJECT_ID in single,
    )


def request(chosen: Mapping[AttributeRef, Any], authenticated: bool = True) -> AuthorizationRequest:
    """The request for ``read`` with these attributes."""

    def part(source: AttributeSource) -> dict[str, Any]:
        return {
            ref.path.removeprefix("attributes."): value
            for ref, value in chosen.items()
            if ref.source is source and ref not in (ROLES, SUBJECT_ID)
        }

    return AuthorizationRequest(
        Subject(
            chosen.get(SUBJECT_ID, "somebody"),
            authenticated=authenticated,
            roles=chosen.get(ROLES, ()),
            attributes=part(S),
        ),
        "read",
        Resource("doc", None, part(R)),
        part(C),
    )


def at_most(
    every: Callable[[], Iterator[AuthorizationRequest]], limit: int
) -> Callable[[str], list[AuthorizationRequest] | None]:
    known: list[AuthorizationRequest] = []
    for number, found in enumerate(every()):
        if number == limit:
            return lambda action: None
        known.append(found)
    return lambda action: known


# -- numbers in order -----------------------------------------------------------------------------


def numbers(rng: random.Random, limit: int) -> World:
    """Attributes that are compared by size, with each other and with constants."""

    refs = rng.sample(
        [
            AttributeRef(S, "attributes.level"),
            AttributeRef(R, "attributes.level"),
            AttributeRef(C, "limit"),
            AttributeRef(C, "amount"),
        ],
        rng.randint(1, 3),
    )
    whole = {ref for ref in refs if rng.random() < 0.5}
    optional = {ref for ref in refs if rng.random() < 0.3}
    constants = rng.sample([0, 2, 0.5, 1], rng.randint(1, 2))

    def part(source: AttributeSource) -> dict[str, Any]:
        return {
            ref.path.removeprefix("attributes."): {
                "type": "integer" if ref in whole else "number",
                "optional": ref in optional,
            }
            for ref in refs
            if ref.source is source
        }

    document = {
        "schema_version": VERSION,
        "subject": {"attributes": part(S)},
        "resources": {"doc": {"attributes": part(R)}},
        "actions": {"read": {"resource": ["doc"]}},
        "context": {"attributes": part(C)},
    }
    # As many whole numbers beside the constants as there are attributes, and
    # between two of these (and one half) as many others as there are of them.
    many, others = len(refs), len(refs) - len(whole)
    integers = [*range(math.floor(min(constants)) - many, math.ceil(max(constants)) + many + 1)]
    parts = 2 * others + 2 if whole or 0.5 in constants else others + 1
    steps = [number + step / parts for number in integers for step in range(parts)]

    def every() -> Iterator[AuthorizationRequest]:
        for authenticated in (True, False):
            for chosen in product(
                *(
                    [
                        *(integers if ref in whole else steps),
                        *(
                            [ABSENT]
                            if ref in optional or (ref.source is S and not authenticated)
                            else []
                        ),
                    ]
                    for ref in refs
                )
            ):
                yield request(
                    {
                        ref: value
                        for ref, value in zip(refs, chosen, strict=True)
                        if value is not ABSENT
                    },
                    authenticated,
                )

    return World(
        document,
        refs,
        [],
        constants,
        [],
        at_most(every, limit),
        [*refs, *refs, *map(Literal, constants)],
        ordered=12,
    )


# -- policies -------------------------------------------------------------------------------------


def comparison(rng: random.Random, world: World) -> Comparison:
    single, lists = world.single, world.lists
    kinds = {
        "exists": 2 * bool(single),
        "constant": 2 * bool(single),
        "one of": bool(single),
        "equal": 3 * (len(single) > 1),
        "order": world.ordered * bool(world.numbers),
        "has": 2 * bool(lists),
        "has the other": 4 * bool(lists and single),
        "constants": 2 * bool(lists),
        "both": 5 * (len(lists) > 1),
        "roles": 2 * (ROLES in lists),
    }
    ((kind,), yes) = rng.choices([*kinds], [*kinds.values()]), rng.random() < 0.5

    def items(least: int) -> list[Any]:
        return rng.sample(world.items, rng.randint(least, min(3, len(world.items))))

    def roles() -> frozenset[str]:
        return frozenset(rng.sample(world.names, rng.randint(0, len(world.names))))

    if kind == "exists":
        return Comparison(rng.choice(single), "exists" if yes else "not_exists")
    if kind == "constant":
        return Comparison(rng.choice(single), "eq" if yes else "neq", Literal(items(1)[0]))
    if kind == "one of":
        return Comparison(rng.choice(single), "in" if yes else "not_in", Literal(items(1)))
    if kind == "equal":
        left, right = rng.sample(single, 2)
        return Comparison(left, "eq" if yes else "neq", right)
    if kind == "order":
        smaller, greater = rng.sample(world.numbers, 2)
        return Comparison(smaller, rng.choice(["gt", "gte", "lt", "lte"]), greater)
    many = rng.choice(lists)
    if kind == "has":
        return Comparison(many, "contains" if yes else "not_contains", Literal(items(1)[0]))
    if kind == "has the other":
        if rng.random() < 0.5:
            return Comparison(rng.choice(single), "in" if yes else "not_in", many)
        return Comparison(many, "contains" if yes else "not_contains", rng.choice(single))
    if kind == "roles":
        if rng.random() < 0.5:
            return Comparison(ROLES, "eq" if yes else "neq", Literal(roles()))
        return Comparison(ROLES, "in" if yes else "not_in", Literal([roles(), roles()]))
    operator = rng.choice(["intersects", "subset_of", "superset_of"])
    if kind == "constants":
        wanted = Literal(items(0))
        return Comparison(many, operator, wanted) if yes else Comparison(wanted, operator, many)
    left, right = rng.sample(lists, 2) if rng.random() < 0.9 else (many, many)
    return Comparison(left, operator, right)


def condition(rng: random.Random, world: World, depth: int = 0) -> Condition:
    if depth > 1 or rng.random() > world.nested:
        return comparison(rng, world)
    roll = rng.random()
    if roll < 0.25:
        return Not(condition(rng, world, depth + 1))
    kind = AllOf if roll < 0.65 else AnyOf
    return kind(*(condition(rng, world, depth + 1) for _ in range(rng.randint(2, 3))))


def hierarchy(rng: random.Random, names: Sequence[str]) -> RoleHierarchy:
    """Each role can include any that come after it."""

    return RoleHierarchy(
        {
            name: rng.sample(names[number:], rng.randint(0, len(names) - number))
            for number, name in enumerate(names, 1)
        }
    )


#: What a session can be bound to, and how someone can have signed in. One of
#: the names is what the proofs would call a factor or a method that has none.
FACTORS = ("ip", "mtls", "another-1")
METHODS = ("otp", "pwd", "another-1")


def clock() -> float:
    return NOW


def session_policy(
    rng: random.Random, name: str, actions: Sequence[str] | None = None
) -> SessionAssurancePolicy:
    return SessionAssurancePolicy(
        actions=actions,
        max_verification_age=rng.choice([30, 300]),
        clock_skew=rng.choice([0, 5]),
        require_binding=rng.random() < 0.6,
        require_claim_binding=rng.random() < 0.6,
        max_session_age=rng.choice([None, None, 60, 3600]),
        required_binding_factors=rng.sample(FACTORS, rng.choice([0, 0, 1, 2])),
        required_authentication_methods=rng.sample(METHODS, rng.choice([0, 0, 1, 2])),
        max_authentication_age=rng.choice([None, None, 60, 600]),
        allow_impersonation=rng.choice([None, True, False]),
        name=name,
        clock=clock,
    )


def policy(rng: random.Random, world: World, name: str) -> Any:
    """A policy that reads nothing but what the requests of ``world`` say."""

    actions = None if rng.random() < 0.6 else rng.sample(world.actions, 1)
    on_miss = rng.choice(list(MissEffect))
    kind = rng.randrange(14 if world.sessions else 12)
    if kind < 3 and ROLES in world.lists:
        above = hierarchy(rng, world.names) if rng.random() < 0.6 else None
        some = rng.sample(world.names, rng.randint(1, len(world.names)))
        if kind == 0:
            grants = {
                role: rng.sample(world.actions, rng.randint(1, len(world.actions))) for role in some
            }
            return RoleActionsPolicy(grants, on_miss=on_miss, hierarchy=above, name=name)
        return RolePolicy(
            some,
            actions=actions,
            require_all=rng.random() < 0.5,
            on_miss=on_miss,
            hierarchy=above,
            name=name,
        )
    if kind == 3 and world.everyone:
        return OwnerPolicy(actions=actions, on_miss=on_miss, name=name)
    if kind == 4:
        return TenantBoundaryPolicy(actions=actions, name=name)
    if kind == 5:
        return AuthenticatedPolicy(actions=actions, name=name)
    if kind < 12:
        return AttributePolicy(
            condition(rng, world),
            actions=actions,
            match_effect=rng.choice(list(Effect)),
            on_no_match=rng.choice([None, *MissEffect]),
            on_indeterminate=rng.choice(list(MissEffect)),
            name=name,
        )
    return session_policy(rng, name, actions)


def questions(rng: random.Random, world: World, most: int) -> list[Any]:
    """Policies that each ask one thing, and whose effect says what the answer is."""

    found: dict[str, Any] = {}
    for _ in range(4 * most):
        if len(found) == most:
            break
        name, roll = f"q{len(found)}", rng.randrange(12)
        if roll > 3:
            asked = comparison(rng, world)
            one = AttributePolicy(asked, on_indeterminate=MissEffect.ABSTAIN, name=name)
            found.setdefault(repr(asked.to_dict()), one)
        elif roll == 0 and world.everyone:
            found.setdefault("owner", OwnerPolicy(name=name))
        elif roll == 1:
            found.setdefault("tenant", TenantBoundaryPolicy(name=name))
        elif roll == 2:
            found.setdefault("signed in", AuthenticatedPolicy(name=name))
        elif roll == 3 and ROLES in world.lists:
            wanted = rng.sample(world.names, rng.randint(1, len(world.names)))
            both = rng.random() < 0.5
            above = hierarchy(rng, world.names) if rng.random() < 0.6 else None
            role = RolePolicy(wanted, require_all=both, hierarchy=above, name=name)
            found.setdefault(repr((sorted(wanted), both, above)), role)
    return [*found.values()]


def combined(rng: random.Random, asked: Sequence[Any]) -> tuple[list[Any], Invariant]:
    """The same questions, some of them in one condition: of a policy, or of the invariant."""

    def together(parts: Sequence[Condition]) -> Condition:
        if len(parts) == 1:
            return parts[0] if rng.random() < 0.7 else Not(parts[0])
        cut = rng.randint(1, len(parts) - 1)
        return rng.choice([AllOf, AnyOf])(together(parts[:cut]), together(parts[cut:]))

    single = [one for one in asked if not isinstance(one, AttributePolicy) or rng.random() < 0.3]
    parts = [one.condition for one in asked if one not in single]
    if not parts or rng.random() < 0.3:
        return single, Invariant("it", expect="allow", when=together(parts) if parts else None)
    whole = AttributePolicy(together(parts), on_indeterminate=MissEffect.ABSTAIN, name="whole")
    return [*single, whole], Invariant("it", expect="allow")


def evidence(rng: random.Random, identifier: str) -> dict[str, Any] | object:
    """What SessionArmor could say of a session, some of it at the edge of a limit."""

    roll = rng.random()
    if roll < 0.1:
        return ABSENT
    found: dict[str, Any] = dict.fromkeys(
        ["session_identifier", "established_at", "verified_at", "last_activity_at"]
    )
    found.update(
        schema=SESSION_ASSURANCE_SCHEMA,
        status="unverified",
        reason="unauthenticated",
        subject_identifier=None,
        binding_factors=[],
        claims_bound=False,
        authentication={},
        impersonator=None,
        impersonation_expires_at=None,
    )
    if roll < 0.2:
        return found
    established = NOW - rng.choice([0, 1, 59, 60, 61, 3599, 3600, 3601, 90_000])
    verified = max(established, NOW - rng.choice([0, 0, 29, 30, 31, 299, 300, 301]))
    found.update(
        status="trusted",
        reason="validated",
        subject_identifier=identifier if rng.random() < 0.95 else "somebody-else",
        session_identifier="s",
        established_at=established,
        verified_at=verified,
        last_activity_at=verified,
        binding_factors=rng.sample([*FACTORS, "user_agent"], rng.randint(0, 3)),
        claims_bound=rng.random() < 0.8,
    )
    if rng.random() < 0.25:
        found.update(impersonator="helpdesk", impersonation_expires_at=NOW + rng.choice([-9, 60]))
    else:
        found["authentication"] = {
            name: max(established, NOW - rng.choice([0, 59, 60, 61, 599, 600, 601]))
            for name in rng.sample([*METHODS, "webauthn"], rng.randint(0, 3))
        }
    return found


def altered(rng: random.Random, session: Mapping[str, Any]) -> dict[str, Any]:
    """A session with something better than in this one, and now and then something worse."""

    def later(when: float | None) -> float | None:
        if when is None or rng.random() < 0.4:
            return when
        step = rng.choice([1, 4, 5, 6, 10, 11, 30, 60, 300, 600, 3_600])
        return max(0.0, when + step * rng.choice([1, 1, 1, -1]))

    found = dict(session)
    for name in ("established_at", "verified_at", "last_activity_at", "impersonation_expires_at"):
        found[name] = later(found[name])
    more = rng.sample([*FACTORS, "user_agent"], rng.randint(0, 2))
    held = dict.fromkeys([*found["binding_factors"], *more])
    found["binding_factors"] = tuple(name for name in held if rng.random() < 0.9)
    found["claims_bound"] = rng.random() < (0.95 if found["claims_bound"] else 0.5)
    if found["impersonator"] is None:
        proven = dict(found["authentication"])
        for name in rng.sample([*METHODS, "webauthn"], rng.randint(0, 2)):
            proven.setdefault(name, found["established_at"])
        found["authentication"] = {name: later(when) for name, when in proven.items()}
    return found


# -- what the requests come to --------------------------------------------------------------------


def applies(rule: Invariant, policies: Sequence[Any], request: AuthorizationRequest) -> bool:
    """Whether ``rule`` says something about ``request``, decided by these ``policies``."""

    if rule.actions is not None and request.action not in rule.actions:
        return False
    if rule.when is not None:
        if rule.when.evaluate(request, OPERATORS).state is not ConditionState.MATCH:
            return False
    return not rule.trusted_session or all(
        item.evaluate(request) is None
        for item in policies
        if isinstance(item, SessionAssurancePolicy)
    )


def drawn(
    make: Callable[..., World], seed: int, count: int, limit: int, **options: Any
) -> Iterator[tuple[random.Random, World]]:
    """``count`` worlds, each with at most ``limit`` requests for an action."""

    rng = random.Random(seed)
    while count:
        world = make(rng, limit, **options)
        if all(world.requests(action) is not None for action in world.actions):
            count -= 1
            yield rng, world


def effect_of(policy: Any, request: AuthorizationRequest) -> Effect | None:
    decision = policy.evaluate(request)
    return None if decision is None else decision.effect


def effects(
    policies: Sequence[Any], rule: Invariant, world: World, action: str
) -> set[tuple[Effect | None, ...] | None]:
    """Every combination of what ``policies`` say where ``rule`` applies, else ``None``."""

    return {
        tuple(effect_of(policy, request) for policy in policies)
        if applies(rule, policies, request)
        else None
        for request in world.requests(action) or ()
    }

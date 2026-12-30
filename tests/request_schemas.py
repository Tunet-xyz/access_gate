"""Request schemas drawn at random, and requests that conform to them.

What AccessGate says of "every request that conforms to the schema" must hold
for the requests drawn here. Nothing in this module asks the code under test
what conforms: :func:`conforms` and :func:`request_conforms` are the
documented rules, written down a second time and as plainly as possible.
"""

from __future__ import annotations

import math
import random
from collections.abc import Iterator, Mapping
from datetime import date, datetime, timezone
from decimal import Decimal
from itertools import product
from typing import Any
from uuid import UUID

from access_gate import AuthorizationRequest, Resource, Subject
from access_gate.request_schema import REQUEST_SCHEMA_VERSION

NAMES = ("a", "b", "c")
KINDS = ("doc", "inv")
ACTIONS = ("read", "write", "list")
ROLES = ("admin", "editor", "viewer")

#: What the web frameworks' adapters and the MCP server put into a context.
ADAPTER_CONTEXT = {
    "method": {"type": "string", "optional": True},
    "path": {"type": "string", "optional": True},
    "session_assurance": {"type": "object", "optional": True},
    "agent": {"type": "string", "optional": True},
    "scopes": {"type": "array", "items": "string", "optional": True},
}

#: Values of each type. Constants of the drawn policies are among them.
VALUES: dict[str, list[Any]] = {
    "string": ["x", "y", "", "doc", "admin", "zz", "read"],
    "integer": [0, 1, 2, 3, -5, 2.0, 7, 2**70],
    "number": [0, 1, 2.5, 0.5, 2.4999, 9, math.inf, -1e300],
    "boolean": [True, False],
    "null": [None],
    "uuid": [UUID(int=1), UUID(int=99)],
    "decimal": [Decimal(1), Decimal("2.5")],
    "date": [date(2027, 1, 1)],
    "datetime": [datetime(2027, 1, 1, tzinfo=timezone.utc)],
}
ENUM_VALUES = ["x", "y", "z", "", "doc", "inv", 0, 1, 2, 2.5, True, False, None]
WILD = [
    *(value for values in VALUES.values() for value in values),
    math.nan, b"x", (), ("x",), ("x", 1), (math.nan,), {}, {"a": 1}, {"a": math.nan},
    frozenset({"x"}),
]  # fmt: skip


# -- what conforms -------------------------------------------------------------------------------


def conforms(value: object, declared: object) -> bool:
    if isinstance(declared, str):
        declared = {"type": declared}
    assert isinstance(declared, dict)
    if "enum" in declared:
        return any(_same(value, item) for item in declared["enum"])
    types = declared["type"] if isinstance(declared["type"], list) else [declared["type"]]
    return any(_is(value, name, declared) for name in types)


def _same(value: object, item: object) -> bool:
    if type(item) in (int, float):
        return isinstance(value, int | float) and type(value) is not bool and value == item
    if isinstance(item, str):
        return isinstance(value, str) and str.__eq__(value, item)
    return type(value) is type(item) and value == item


def _is(value: object, name: str, declared: Mapping[str, Any]) -> bool:
    if name == "any":
        return True
    if name == "string":
        return isinstance(value, str)
    if name == "null":
        return value is None
    if name == "boolean":
        return value is True or value is False
    if name in ("integer", "number"):
        if isinstance(value, bool) or not isinstance(value, int | float) or value != value:
            return False
        return name == "number" or (value not in (math.inf, -math.inf) and value == int(value))
    if name == "array":
        items = declared.get("items", "any")
        return isinstance(value, list | tuple | set | frozenset) and all(
            conforms(item, items) for item in value
        )
    if name == "object":
        if not isinstance(value, Mapping):
            return False
        return "attributes" not in declared or attributes_conform(value, declared)
    python = {"uuid": UUID, "decimal": Decimal, "date": date, "datetime": datetime}[name]
    return type(value) is python and not (python is Decimal and value != value)


def attributes_conform(
    given: Mapping[str, object], described: Mapping[str, Any], required: bool = True
) -> bool:
    if "attributes" not in described:
        return True
    declared = described["attributes"]
    if not described.get("open", False) and not set(given) <= set(declared):
        return False
    return all(
        conforms(given[name], about)
        if name in given
        else not required or (isinstance(about, dict) and about.get("optional", False))
        for name, about in declared.items()
    )


def request_conforms(document: Mapping[str, Any], request: AuthorizationRequest) -> bool:
    subject, resource = request.subject, request.resource
    about = document.get("subject", {})
    if "roles" in about and not set(subject.roles) <= set(about["roles"]):
        return False
    if not attributes_conform(subject.attributes, about, required=subject.authenticated):
        return False
    if resource is not None and "resources" in document:
        if resource.kind not in document["resources"]:
            return False
        if not attributes_conform(resource.attributes, document["resources"][resource.kind]):
            return False
    if "actions" in document:
        if request.action not in document["actions"]:
            return False
        action = document["actions"][request.action]
        if "resource" in action and (None if resource is None else resource.kind) not in (
            kinds_of(action)
        ):
            return False
        if not attributes_conform(request.action_attributes, with_write(document, action)):
            return False
    context = document.get("context", {})
    if "attributes" in context:
        context = {**context, "attributes": {**ADAPTER_CONTEXT, **context["attributes"]}}
    return attributes_conform(request.context, context)


def kinds_of(action: Mapping[str, Any]) -> list[str | None]:
    kinds = action["resource"]
    return list(kinds) if isinstance(kinds, list) else [kinds]


def with_write(document: Mapping[str, Any], action: Mapping[str, Any]) -> Mapping[str, Any]:
    """The attributes of an action, with the two that it has if it ``writes``."""

    if not action.get("writes", False):
        return action
    previous: dict[str, Any] = {"type": "object", "optional": True}
    known = document.get("resources")
    if known is not None:
        names = [name for name in known if "resource" not in action or name in kinds_of(action)]
        kinds = [known[name] for name in names]
        if all("attributes" in kind for kind in kinds):
            if len(kinds) == 1:
                previous.update(kinds[0])
            else:
                anything = {"type": "any", "optional": True}
                previous["attributes"] = {
                    name: anything for kind in kinds for name in kind["attributes"]
                }
                previous["open"] = any(kind.get("open", False) for kind in kinds)
    declared = {"changed": {"type": "array", "items": "string", "optional": True}}
    return {
        "attributes": {**declared, "previous": previous, **action.get("attributes", {})},
        "open": action.get("open", "attributes" not in action),
    }


# -- schemas -------------------------------------------------------------------------------------


def declaration(rng: random.Random, depth: int = 0, *, finite: bool = False) -> Any:
    """What one attribute can be. ``finite``: something with few values, all of them listed."""

    roll = rng.random()
    if finite or roll < 0.3:
        if roll < 0.08:
            declared: dict[str, Any] = {"type": rng.choice(["boolean", ["boolean", "null"]])}
        else:
            declared = {"enum": rng.sample(ENUM_VALUES, rng.randint(1, 3))}
    elif roll < 0.62 or depth > 1:
        declared = {"type": rng.choice([*VALUES, "string", "integer", "number", "boolean"])}
    elif roll < 0.74:
        declared = {"type": rng.sample(list(VALUES), rng.randint(1, 3))}
    elif roll < 0.8:
        declared = {"type": "any"}
    elif roll < 0.88:
        declared = {"type": rng.choice(["array", ["array", "null"]])}
        if rng.random() < 0.8:
            declared["items"] = declaration(rng, depth + 1)
            if isinstance(declared["items"], dict):
                declared["items"].pop("optional", None)
    else:
        declared = {"type": rng.choice(["object", ["object", "null"], ["string", "object"]])}
        if rng.random() < 0.9:
            declared.update(attributes(rng, depth + 1))
    if rng.random() < 0.4:
        declared["optional"] = True
    if set(declared) == {"type"} and isinstance(declared["type"], str) and rng.random() < 0.5:
        return declared["type"]
    return declared


def attributes(rng: random.Random, depth: int = 0, *, finite: bool = False) -> dict[str, Any]:
    names = rng.sample(NAMES, rng.randint(0 if depth else 1, 2 if depth or finite else 3))
    found: dict[str, Any] = {
        "attributes": {name: declaration(rng, depth, finite=finite) for name in names}
    }
    if not finite and rng.random() < 0.15:
        found["open"] = True
    return found


def document(rng: random.Random, *, finite: bool = False) -> dict[str, Any]:
    """A schema, of which any part can be left out. A ``finite`` one says everything."""

    def said(likely: float) -> bool:
        return finite or rng.random() < likely

    found: dict[str, Any] = {"schema_version": REQUEST_SCHEMA_VERSION}
    if said(0.9):
        found["subject"] = attributes(rng, finite=finite) if said(0.9) else {}
        if said(0.8):
            found["subject"]["roles"] = rng.sample(ROLES, rng.randint(0, 2 if finite else 3))
    if said(0.85):
        found["resources"] = {
            kind: attributes(rng, finite=finite) if said(0.9) else {} for kind in KINDS
        }
    if said(0.8):
        found["actions"] = {}
        for action in ACTIONS[: 2 if finite else 3]:
            about = attributes(rng, finite=finite) if rng.random() < 0.4 else {}
            if finite:
                about.setdefault("attributes", {})
            if said(0.85):
                kinds = rng.sample([None, *KINDS], rng.randint(1, 2))
                about["resource"] = kinds[0] if len(kinds) == 1 else kinds
            # The previous state of one of several kinds can be anything, which has no end.
            written = len([kind for kind in kinds_of({"resource": "any", **about}) if kind])
            if (written == 1 if finite else written) and rng.random() < 0.3:
                about["writes"] = True
            found["actions"][action] = about
    if said(0.85):
        found["context"] = attributes(rng, finite=finite)
    return found


# -- requests that conform -----------------------------------------------------------------------


def value(rng: random.Random, declared: Any) -> Any:
    if isinstance(declared, str):
        declared = {"type": declared}
    if "enum" in declared:
        return rng.choice(declared["enum"])
    types = declared["type"] if isinstance(declared["type"], list) else [declared["type"]]
    kind = rng.choice(types)
    if kind == "any":
        return rng.choice(WILD)
    if kind == "array":
        items = declared.get("items", "any")
        return [value(rng, items) for _ in range(rng.randint(0, 2))]
    if kind == "object":
        return bag(rng, declared)
    return rng.choice(VALUES[kind])


def bag(rng: random.Random, described: Mapping[str, Any], required: bool = True) -> dict[str, Any]:
    if "attributes" not in described:
        return {name: rng.choice(WILD) for name in NAMES if rng.random() < 0.6}
    found = {}
    for name, about in described["attributes"].items():
        optional = not required or (isinstance(about, dict) and about.get("optional", False))
        if not (optional and rng.random() < 0.4):
            found[name] = value(rng, about)
    if described.get("open", False):
        for name in NAMES:
            if name not in described["attributes"] and rng.random() < 0.5:
                found[name] = rng.choice(WILD)
    return found


def request(
    rng: random.Random, document: Mapping[str, Any], action: str | None = None
) -> AuthorizationRequest:
    """A request that conforms to ``document``, for ``action`` if that is given."""

    actions = document.get("actions")
    chosen = action or rng.choice(list(actions) if actions else [*ACTIONS, "other"])
    about = {} if actions is None else actions[chosen]
    known = document.get("resources")
    kinds = (
        kinds_of(about)
        if "resource" in about
        else [None, *(known if known is not None else [*KINDS, "x"])]
    )
    kind = rng.choice(kinds)
    resource = None
    if kind is not None:
        resource = Resource(
            kind,
            rng.choice([None, "x", "y", ""]),
            bag(rng, {} if known is None else known[kind]),
        )
    who = document.get("subject", {})
    authenticated = rng.random() < 0.75
    roles = who.get("roles", [*ROLES, "stranger"])
    return AuthorizationRequest(
        Subject(
            rng.choice(["x", "y", "admin"] if authenticated else ["x", ""]),
            authenticated=authenticated,
            roles=rng.sample(list(roles), rng.randint(0, len(roles))),
            attributes=bag(rng, who, required=authenticated),
        ),
        chosen,
        resource,
        bag(rng, document.get("context", {})),
        bag(rng, with_write(document, about)),
    )


# -- every request of a finite schema ------------------------------------------------------------


def _every_value(declared: Any) -> list[Any]:
    if isinstance(declared, str):
        declared = {"type": declared}
    if "enum" in declared:
        return list(declared["enum"])
    types = declared["type"] if isinstance(declared["type"], list) else [declared["type"]]
    if types == ["object"]:
        return list(_every_bag(declared))
    if types == ["array"]:
        return []  # Endless. It is only what a write changes, which is optional.
    return [item for kind in types for item in VALUES[kind]]


def _every_bag(described: Mapping[str, Any], required: bool = True) -> Iterator[dict[str, Any]]:
    names = list(described["attributes"])
    choices = []
    for name in names:
        about = described["attributes"][name]
        optional = not required or (isinstance(about, dict) and about.get("optional", False))
        choices.append([*([...] if optional else []), *_every_value(about)])
    for chosen in product(*choices):
        yield {name: item for name, item in zip(names, chosen, strict=True) if item is not ...}


def every_request(
    document: Mapping[str, Any], action: str, identifiers: list[str], limit: int
) -> list[AuthorizationRequest] | None:
    """Every request for ``action`` of a finite schema, or ``None`` for more than ``limit``.

    Identifiers are the one thing in it without end: ``identifiers`` has those
    that matter.
    """

    who, about = document["subject"], document["actions"][action]
    subjects = [
        Subject(identifier, authenticated=authenticated, roles=roles, attributes=given)
        for authenticated in (True, False)
        for identifier in identifiers
        if identifier or not authenticated
        for roles in _every_set(who["roles"])
        for given in _every_bag(who, required=authenticated)
    ]
    resources: list[Resource | None] = []
    for kind in kinds_of(about):
        if kind is None:
            resources.append(None)
            continue
        for given in _every_bag(document["resources"][kind]):
            resources += [Resource(kind, name, given) for name in (None, *identifiers)]
    contexts = list(_every_bag(document["context"]))
    extras = list(_every_bag(with_write(document, about)))
    if len(subjects) * len(resources) * len(contexts) * len(extras) > limit:
        return None
    return [
        AuthorizationRequest(subject, action, resource, context, extra)
        for subject, resource, context, extra in product(subjects, resources, contexts, extras)
    ]


def _every_set(names: list[str]) -> Iterator[list[str]]:
    for chosen in product((False, True), repeat=len(names)):
        yield [name for name, held in zip(names, chosen, strict=True) if held]

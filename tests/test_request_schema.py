"""What requests may hold: reading a schema, checking requests, and the policy that enforces it."""

from __future__ import annotations

import json
import logging
import math
from collections.abc import Mapping
from datetime import date, datetime, timezone
from decimal import Decimal
from enum import Enum, IntEnum
from typing import Any
from uuid import UUID

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from request_schemas import conforms

from access_gate import (
    AuthorizationEngine,
    AuthorizationRequest,
    RequestSchema,
    RequestSchemaError,
    RequestSchemaPolicy,
    Resource,
    SchemaViolation,
    Subject,
)
from access_gate import request_schema as module
from access_gate.policies import AuthenticatedPolicy
from access_gate.request_schema import (
    _ANYTHING,
    _NO_SCHEMA,
    MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_ENTRIES,
    MAX_VIOLATIONS,
    REQUEST_SCHEMA_VERSION,
    _Declared,
    _Reader,
)

DOCUMENT: dict[str, Any] = {
    "schema_version": REQUEST_SCHEMA_VERSION,
    "description": "The document service.",
    "subject": {
        "roles": ["editor", "admin"],
        "attributes": {
            "tenant_id": "string",
            "level": {"type": "integer", "optional": True},
            "teams": {"type": "array", "items": "string", "optional": True},
        },
    },
    "resources": {
        "document": {
            "attributes": {
                "owner_id": "string",
                "status": {"enum": ["draft", "published", "archived"]},
                "folder": {
                    "type": ["object", "null"],
                    "optional": True,
                    "attributes": {"path": "string", "depth": {"type": "integer"}},
                },
            }
        },
        "invoice": {"attributes": {"amount": "number"}, "open": True},
        "anything": {},
    },
    "actions": {
        "document.read": {"resource": "document"},
        "document.create": {"resource": None},
        "document.move": {"resource": "document", "attributes": {"target": "string"}},
        "search": {"resource": ["document", "invoice", None]},
        "ping": {},
    },
    "context": {"attributes": {"mfa": "boolean"}},
}
SCHEMA = RequestSchema(DOCUMENT)


def user(*roles: str, **attributes: object) -> Subject:
    return Subject("user-1", roles=roles, attributes={"tenant_id": "t-1", **attributes})


def document(**attributes: object) -> Resource:
    return Resource("document", "1", {"owner_id": "user-1", "status": "draft", **attributes})


def read(
    subject: Subject | None = None,
    resource: Resource | None = None,
    action: str = "document.read",
    **options: Any,
) -> AuthorizationRequest:
    options.setdefault("context", {"mfa": True})
    return AuthorizationRequest(subject or user("editor"), action, resource, **options)


def problems(
    request: AuthorizationRequest, schema: RequestSchema = SCHEMA
) -> list[tuple[str, str]]:
    return [(item.path, item.problem) for item in schema.violations(request)]


def about(part: str, value: object, **document: object) -> RequestSchema:
    """A schema that says something of one part only."""

    return RequestSchema({"schema_version": REQUEST_SCHEMA_VERSION, part: value, **document})


def holds(declared: object, value: object) -> bool:
    """Whether a context attribute declared as ``declared`` can be ``value``."""

    schema = about("context", {"attributes": {"x": declared}})
    return not schema.violations(read(context={"x": value}))


# --- a request that conforms, and what is wrong with one that does not ----------------------


@pytest.mark.parametrize(
    "request_",
    [
        read(resource=document()),
        read(user(), document(folder={"path": "/a", "depth": 2})),
        read(user("admin", "editor", level=3, teams=["a", "b"]), document(folder=None)),
        read(user(teams=()), document(status="archived")),
        read(action="document.create"),
        read(action="document.move", resource=document(), action_attributes={"target": "/b"}),
        read(action="search"),
        read(action="search", resource=document()),
        read(action="search", resource=Resource("invoice", None, {"amount": 1, "x": object()})),
        # Nothing is said of these.
        read(
            action="ping", resource=Resource("anything", "1", {"a": 1}), action_attributes={"b": 2}
        ),
        # What the adapters add needs no declaration.
        read(
            resource=document(),
            context={
                "mfa": False,
                "method": "GET",
                "path": "/documents/1",
                "session_assurance": {"state": "verified"},
                "agent": "agent-7",
                "scopes": ["read"],
            },
        ),
        # Nobody is signed in, so nothing is known of the subject.
        read(Subject("", authenticated=False), document()),
        read(Subject("", authenticated=False, attributes={"tenant_id": "t"}), document()),
    ],
)
def test_requests_that_conform(request_: AuthorizationRequest) -> None:
    assert SCHEMA.violations(request_) == ()
    assert RequestSchemaPolicy(SCHEMA).evaluate(request_) is None


@pytest.mark.parametrize(
    ("request_", "path", "problem", "message"),
    [
        (
            read(resource=document(), action="document.raed"),
            "action",
            "unknown",
            "The schema declares no action 'document.raed'. Did you mean 'document.read'?",
        ),
        (
            read(user("editr"), document()),
            "subject.roles",
            "unknown",
            "The schema declares no role 'editr'. Did you mean 'editor'?",
        ),
        (
            read(user("zzz"), document()),
            "subject.roles",
            "unknown",
            "The schema declares no role 'zzz'.",
        ),
        (
            read(Subject("user-1"), document()),
            "subject.attributes.tenant_id",
            "missing",
            "subject.attributes.tenant_id is missing.",
        ),
        (
            read(user(level="3"), document()),
            "subject.attributes.level",
            "type",
            "subject.attributes.level is text, not an integer.",
        ),
        (
            read(user(teams="a"), document()),
            "subject.attributes.teams",
            "type",
            "subject.attributes.teams is text, not a list.",
        ),
        (
            read(user(teams=["a", 2, 3]), document()),
            "subject.attributes.teams[]",
            "type",
            "subject.attributes.teams[] is an integer, not text.",
        ),
        (
            read(Subject("", authenticated=False, attributes={"tenant_id": 1}), document()),
            "subject.attributes.tenant_id",
            "type",
            "subject.attributes.tenant_id is an integer, not text.",
        ),
        (
            read(resource=document(status="gone")),
            "resource.attributes.status",
            "value",
            "resource.attributes.status is not one of the values the schema lists.",
        ),
        (
            read(resource=document(status=1)),
            "resource.attributes.status",
            "type",
            "resource.attributes.status is an integer, not text.",
        ),
        (
            read(resource=document(ownr_id="user-1")),
            "resource.attributes.ownr_id",
            "unknown",
            "The schema declares no resource.attributes.ownr_id. "
            "Did you mean resource.attributes.owner_id?",
        ),
        (
            read(resource=document(folder={"path": "/a", "depth": 1, "deph": 1})),
            "resource.attributes.folder.deph",
            "unknown",
            "The schema declares no resource.attributes.folder.deph. "
            "Did you mean resource.attributes.folder.depth?",
        ),
        (
            read(resource=document(folder={"path": "/a"})),
            "resource.attributes.folder.depth",
            "missing",
            "resource.attributes.folder.depth is missing.",
        ),
        (
            read(resource=document(folder="/a")),
            "resource.attributes.folder",
            "type",
            "resource.attributes.folder is text, not null or an object.",
        ),
        (
            read(resource=Resource("documnt", "1", {"x": 1})),
            "resource.kind",
            "unknown",
            "The schema declares no resource kind 'documnt'. Did you mean 'document'?",
        ),
        (
            read(resource=Resource("anything", "1")),
            "resource.kind",
            "value",
            "A request for this action has no resource of kind 'anything'.",
        ),
        (
            read(action="document.create", resource=document()),
            "resource.kind",
            "value",
            "A request for this action has no resource.",
        ),
        (read(), "resource", "missing", "A request for this action has a resource."),
        (
            read(action="document.move", resource=document()),
            "action.attributes.target",
            "missing",
            "action.attributes.target is missing.",
        ),
        (
            read(resource=document(), context={"mfa": 1}),
            "context.mfa",
            "type",
            "context.mfa is an integer, not a boolean.",
        ),
        (
            read(resource=document(), context={"mfa": True, "path": 5}),
            "context.path",
            "type",
            "context.path is an integer, not text.",
        ),
    ],
)
def test_each_way_not_to_conform(
    request_: AuthorizationRequest, path: str, problem: str, message: str
) -> None:
    (found,) = SCHEMA.violations(request_)

    assert found == SchemaViolation(path, problem, message)
    assert found.to_dict() == {"path": path, "problem": problem, "message": message}


def test_every_difference_is_listed_in_the_order_of_the_request() -> None:
    request = AuthorizationRequest(
        user("ghost", level=2.5),
        "document.move",
        Resource("document", "1", {"status": "x"}),
        action_attributes={"target": None},
        context={},
    )

    assert problems(request) == [
        ("subject.roles", "unknown"),
        ("subject.attributes.level", "type"),
        ("action.attributes.target", "type"),
        ("context.mfa", "missing"),
        ("resource.attributes.owner_id", "missing"),
        ("resource.attributes.status", "value"),
    ]


def test_a_message_has_no_value_of_an_attribute_in_it() -> None:
    secret = "s3cr3t-value"
    request = read(
        user(level=secret, teams=[1], tenant_id=5),
        document(status=secret, owner_id=[secret], folder={"path": 7, "depth": secret}),
        context={"mfa": secret},
    )

    found = SCHEMA.violations(request)

    assert len(found) == 8 and secret not in repr(found)


def test_a_strange_name_is_quoted_and_a_long_one_cut() -> None:
    request = read(resource=document(), context={"mfa": True, "a b\n": 1, "x" * 300: 2, "": 3})

    messages = [item.message for item in SCHEMA.violations(request)]

    assert messages == [
        "The schema declares no context.'a b\\n'.",
        f"The schema declares no context.'{'x' * 97}...'.",
        "The schema declares no context.''.",
    ]
    (whole,) = SCHEMA.violations(read(action="x" * 100))
    (cut,) = SCHEMA.violations(read(action="x" * 101))
    assert f"'{'x' * 100}'" in whole.message and f"'{'x' * 97}...'" in cut.message


def test_one_role_of_a_subclass_of_text_is_found_among_others() -> None:
    schema = about("context", {"attributes": {}})
    roles = [f"role-{number}" for number in range(40)]

    def violations(*names: str) -> tuple[SchemaViolation, ...]:
        return schema.violations(AuthorizationRequest(Subject("u", roles=[*roles, *names]), "a"))

    assert violations("other") == ()
    (found,) = violations(Status.DRAFT)
    assert (found.path, found.problem) == ("subject.roles[]", "type")


def test_at_most_so_many_violations_are_reported() -> None:
    many = {f"n{index}": index for index in range(100)}

    roles = SCHEMA.violations(
        read(Subject("u", roles=many), document(**many), context=dict(many, mfa=1))
    )
    names = SCHEMA.violations(read(resource=document(**many)))
    required = about("context", {"attributes": dict.fromkeys(many, "string")}).violations(
        read(context={})
    )

    assert len(roles) == len(names) == len(required) == MAX_VIOLATIONS
    assert {item.path for item in roles} == {"subject.roles"}


# --- the types ------------------------------------------------------------------------------


class Status(str, Enum):
    DRAFT = "draft"


class Level(IntEnum):
    ONE = 1


VALUES: dict[str, list[object]] = {
    "string": ["", "a"],
    "integer": [0, -1, 2**70, 1.0, Level.ONE],
    "number": [0.5, math.inf, 1e-300],
    "boolean": [True, False],
    "null": [None],
    "array": [(), ["a"], {"a"}, frozenset({1}), [[1]]],
    "object": [{}, {"a": 1}],
    "uuid": [UUID(int=1)],
    "decimal": [Decimal("1.5"), Decimal(1)],
    "date": [date(2027, 1, 1)],
    "datetime": [datetime(2027, 1, 1, tzinfo=timezone.utc), datetime(2027, 1, 1)],
    "no type": [Status.DRAFT, math.nan, Decimal("NaN"), b"a", 1j, object()],
}


def test_a_value_has_one_type_and_an_integer_is_a_number() -> None:
    for declared in VALUES:
        if declared == "no type":
            continue
        for kind, values in VALUES.items():
            expected = kind == declared or (declared == "number" and kind == "integer")
            for value in values:
                assert holds(declared, value) is expected, (declared, value)
                assert holds({"type": [declared]}, value) is expected
                assert holds({"type": "array", "items": declared}, [value]) is expected
                assert holds("any", value)


def test_a_value_of_no_type_is_named_and_a_text_enum_explained() -> None:
    schema = about("context", {"attributes": {"x": "string", "y": "number"}})

    found = schema.violations(read(context={"x": Status.DRAFT, "y": math.nan}))

    assert [item.message for item in found] == [
        "context.x is a value of the type Status, not text. It is a subclass of str, which never "
        "equals text: pass its value.",
        "context.y is NaN, not a number.",
    ]


def test_what_a_request_always_has_is_plain_text() -> None:
    """A comparison finds a text enum different from its text, also without a schema."""

    class Name(str, Enum):
        USER = "user-1"
        EDITOR = "editor"
        READ = "document.read"
        DOCUMENT = "document"

    request = AuthorizationRequest(
        Subject(Name.USER, roles={Name.EDITOR, "admin"}, attributes={"tenant_id": "t-1"}),
        Name.READ,
        Resource(Name.DOCUMENT, Name.USER, {"owner_id": "user-1", "status": "draft"}),
        context={"mfa": True},
    )

    parts = ["action", "subject.id", "subject.roles[]", "resource.kind", "resource.id"]
    assert problems(request) == [(part, "type") for part in parts]
    assert [item.path for item in _NO_SCHEMA.violations(request)] == parts
    assert SCHEMA.violations(request)[0].message == (
        "action is a value of the type Name, not text. It is a subclass of str, which never "
        "equals text: pass its value."
    )


def test_listed_values_are_compared_as_the_policies_compare() -> None:
    declared = {"enum": ["1", 1, True, None, 2.5]}

    assert all(holds(declared, value) for value in ("1", 1, 1.0, True, None, 2.5, Level.ONE))
    assert not any(holds(declared, value) for value in ("2", 2, False, "", 0, (), "None"))
    assert not holds({"enum": [0]}, False) and not holds({"enum": [False]}, 0)
    assert holds({"type": "array", "items": {"enum": ["a", "b"]}}, ["a", "b", "a"])
    assert not holds({"type": "array", "items": {"enum": ["a", "b"]}}, ["a", "c"])


def test_an_object_is_closed_unless_it_says_that_it_is_open() -> None:
    inner = {
        "type": "object",
        "attributes": {"a": "string", "b": {"type": "null", "optional": True}},
    }

    assert holds(inner, {"a": "x"}) and holds(inner, {"a": "x", "b": None})
    assert not holds(inner, {"a": "x", "c": 1}) and not holds(inner, {})
    assert holds({**inner, "open": True}, {"a": "x", "c": 1})
    assert not holds({**inner, "open": True}, {"c": 1})
    assert holds("object", {"anything": [1]}) and holds({"type": "object", "open": True}, {"c": 1})
    assert not holds({"type": "object", "attributes": {}}, {"c": 1})


def test_what_is_left_out_is_not_checked() -> None:
    odd = AuthorizationRequest(
        Subject("u", roles={"any"}, attributes={"x": object()}),
        "any",
        Resource("any", None, {"y": object()}),
        action_attributes={"z": 1},
        context={"w": 1},
    )

    assert _NO_SCHEMA.violations(odd) == ()
    assert (_NO_SCHEMA.roles, _NO_SCHEMA.resource_kinds, _NO_SCHEMA.actions) == (None,) * 3
    assert problems(odd, about("subject", {"roles": []})) == [("subject.roles", "unknown")]
    assert problems(odd, about("subject", {"attributes": {}})) == [
        ("subject.attributes.x", "unknown")
    ]
    assert problems(odd, about("resources", {})) == [("resource.kind", "unknown")]
    assert problems(odd, about("resources", {"any": {}})) == []
    assert problems(odd, about("actions", {})) == [("action", "unknown")]
    assert problems(odd, about("actions", {"any": {"attributes": {}}})) == [
        ("action.attributes.z", "unknown")
    ]
    assert problems(odd, about("context", {"attributes": {}})) == [("context.w", "unknown")]
    assert problems(odd, about("context", {"open": True})) == []


def test_the_names_a_schema_declares() -> None:
    assert SCHEMA.roles == {"editor", "admin"}
    assert SCHEMA.resource_kinds == {"document", "invoice", "anything"}
    assert SCHEMA.actions is not None and "document.move" in SCHEMA.actions
    assert repr(SCHEMA) == "<RequestSchema: 2 role(s), 3 resource kind(s), 5 action(s)>"
    assert repr(_NO_SCHEMA) == "<RequestSchema: no names>"


def test_a_context_that_declares_an_adapter_name_differently_has_the_last_word() -> None:
    schema = about("context", {"attributes": {"path": "integer"}})

    assert problems(read(context={"path": 5, "method": "GET"}), schema) == []
    assert problems(read(context={}), schema) == [("context.path", "missing")]


# --- reading a document ---------------------------------------------------------------------


def test_a_document_is_kept_and_read_back() -> None:
    text = json.dumps({"$schema": "./request-schema.json", **DOCUMENT})

    loaded = RequestSchema.loads(text)

    assert loaded.to_dict() == DOCUMENT and loaded == SCHEMA and hash(loaded) == hash(SCHEMA)
    assert RequestSchema.from_dict(loaded.to_dict()) == SCHEMA
    assert SCHEMA != _NO_SCHEMA and SCHEMA != DOCUMENT
    loaded.to_dict()["subject"] = None  # A copy: the schema does not change.
    assert loaded == SCHEMA
    # The order of the names says nothing.
    turned = RequestSchema(json.loads(json.dumps(DOCUMENT), object_pairs_hook=_turned))
    assert turned == SCHEMA and hash(turned) == hash(SCHEMA)
    assert list(turned.to_dict()) != list(SCHEMA.to_dict())


def _turned(pairs: list[tuple[str, object]]) -> dict[str, object]:
    return dict(reversed(pairs))


def test_the_limits_themselves_are_allowed() -> None:
    assert RequestSchema({"schema_version": REQUEST_SCHEMA_VERSION, "description": "x" * 2000})
    text = json.dumps(DOCUMENT)
    assert RequestSchema.loads(text + " " * (1_000_000 - len(text))) == SCHEMA
    assert about("context", {"attributes": {"n" * 256: "string"}})
    with pytest.raises(RequestSchemaError, match="a name must be text of 1 to 256 characters"):
        about("context", {"attributes": {"n" * 257: "string"}})
    # Lists nest as deep as objects do.
    declared: object = "string"
    for _ in range(MAX_SCHEMA_DEPTH - 1):
        declared = {"type": "array", "items": declared}
    assert holds(declared, ())
    with pytest.raises(RequestSchemaError, match="nested more than"):
        about("context", {"attributes": {"x": {"type": "array", "items": declared}}})


def test_a_later_change_to_the_document_does_not_reach_the_schema() -> None:
    document = json.loads(json.dumps(DOCUMENT))
    schema = RequestSchema(document)

    document["subject"]["roles"].append("ghost")
    document["context"]["attributes"].clear()

    assert schema == SCHEMA and schema.roles == {"editor", "admin"}


def deep(levels: int) -> object:
    declared: object = "string"
    for _ in range(levels):
        declared = {"type": "object", "attributes": {"a": declared}}
    return declared


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"schema_version": "v2"}, "schema_version must be 'access_gate.request_schema.v1'"),
        ({"subjects": {}}, "has an unknown field 'subjects'. Did you mean 'subject'?"),
        ({"description": 5}, "description must be text of at most 2000 characters"),
        ({"description": "x" * 2001}, "description must be text of at most 2000 characters"),
        ({"subject": []}, "subject must be an object"),
        (
            {"subject": {"role": ["a"]}},
            "subject has an unknown field 'role'. Did you mean 'roles'?",
        ),
        ({"subject": {"roles": "admin"}}, "subject.roles must be a list of names"),
        ({"subject": {"roles": [1]}}, "subject.roles: a name must be text of 1 to 256 characters"),
        ({"subject": {"roles": [""]}}, "subject.roles: a name must be text"),
        ({"subject": {"roles": ["x" * 257]}}, "subject.roles: a name must be text"),
        ({"subject": {"roles": ["a", "a"]}}, "subject.roles has a role twice"),
        ({"subject": {"attributes": []}}, "subject.attributes must be an object"),
        ({"subject": {"attributes": {1: "string"}}}, "subject.attributes: a name must be text"),
        ({"subject": {"attributes": {"a.b": "string"}}}, "'a.b' has a dot in it"),
        ({"subject": {"open": False}}, "subject.open cannot be false without attributes"),
        ({"subject": {"open": 1, "attributes": {}}}, "subject.open must be true or false"),
        ({"resources": []}, "resources must be an object"),
        ({"resources": {"": {}}}, "resources: a name must be text"),
        ({"resources": {"a": "string"}}, "resources.a must be an object"),
        ({"resources": {"a": {"kind": 1}}}, "resources.a has an unknown field 'kind'"),
        ({"actions": {"a": None}}, "actions.a must be an object"),
        ({"actions": {"a": {"resources": "b"}}}, "Did you mean 'resource'?"),
        ({"actions": {"a": {"resource": []}}}, "actions.a.resource cannot be an empty list"),
        ({"actions": {"a": {"resource": 5}}}, "actions.a.resource: a name must be text"),
        (
            {"resources": {"document": {}}, "actions": {"a": {"resource": "documnt"}}},
            "names 'documnt', which is not one of the resources. Did you mean 'document'?",
        ),
        ({"context": {"mfa": "boolean"}}, "context has an unknown field 'mfa'"),
    ],
)
def test_a_document_that_is_not_valid(changes: dict[str, object], message: str) -> None:
    with pytest.raises(RequestSchemaError) as caught:
        RequestSchema({"schema_version": REQUEST_SCHEMA_VERSION, **changes})

    assert message in str(caught.value)


@pytest.mark.parametrize(
    ("declared", "message"),
    [
        ("text", "'text' is not a type. The types are string, integer, number, boolean, null, "),
        (5, "context.attributes.x must be an object"),
        ({}, "context.attributes.x needs a type or an enum"),
        ({"optional": True}, "needs a type or an enum"),
        ({"type": []}, "x.type must be a type or a list of types"),
        ({"type": 5}, "x.type must be a type or a list of types"),
        ({"type": [5]}, "x.type: '5' is not a type"),
        ({"type": ["string", "string"]}, "x.type has a type twice"),
        ({"type": ["string", "any"]}, "x.type: 'any' stands alone"),
        ({"type": "string", "optional": "yes"}, "x.optional must be true or false"),
        ({"type": "string", "required": True}, "x has an unknown field 'required'"),
        ({"type": "string", "items": "string"}, "x.items needs the type 'array'"),
        ({"type": "any", "items": "string"}, "x.items needs the type 'array'"),
        ({"type": "array", "attributes": {}}, "x.attributes and open need the type 'object'"),
        ({"type": "string", "open": True}, "x.attributes and open need the type 'object'"),
        ({"type": "object", "open": False}, "x.open cannot be false without attributes"),
        (
            {"type": "array", "items": {"type": "string", "optional": True}},
            "x.items cannot be optional",
        ),
        ({"enum": []}, "x.enum must be a list of values"),
        ({"enum": "draft"}, "x.enum must be a list of values"),
        ({"enum": [["a"]]}, "x.enum can have only text, numbers, booleans and null"),
        ({"enum": [math.nan]}, "x.enum can have only text"),
        ({"enum": [math.inf]}, "x.enum can have only text"),
        ({"enum": [Status.DRAFT]}, "x.enum can have only text"),
        ({"enum": [1, 1.0]}, "x.enum has a value twice"),
        ({"type": "string", "enum": ["a", 1]}, "x.enum has a value that is not text"),
        ({"type": "any", "enum": ["a"]}, "x.enum goes with a type only"),
        ({"type": "object", "enum": ["a"], "open": True}, "x.enum goes with a type only"),
        (
            {"type": ["string", "null"], "enum": ["a"]},
            "x.enum has no value that is null: add it to the enum, or take the type out",
        ),
        (deep(MAX_SCHEMA_DEPTH), f"is nested more than {MAX_SCHEMA_DEPTH} deep"),
    ],
)
def test_an_attribute_that_is_not_valid(declared: object, message: str) -> None:
    with pytest.raises(RequestSchemaError) as caught:
        about("context", {"attributes": {"x": declared}})

    assert message in str(caught.value) and str(caught.value).startswith("context.attributes.x")


def test_a_type_beside_an_enum_only_has_to_fit() -> None:
    declared = {"type": ["integer", "null"], "enum": [1, 2, None]}

    assert holds(declared, 2) and holds(declared, None) and not holds(declared, 3)
    assert holds(deep(MAX_SCHEMA_DEPTH - 1), {"a": {}}) is False


def test_a_schema_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "MAX_SCHEMA_ENTRIES", 5)

    about("subject", {"roles": ["a", "b"], "attributes": {"c": {"enum": [1, 2]}}})
    for value in (
        {"roles": ["a", "b", "c", "d", "e", "f"]},
        {"roles": ["a", "b"], "attributes": {"c": {"enum": [1, 2, 3]}}},
        {"attributes": dict.fromkeys("abcdef", "string")},
    ):
        with pytest.raises(RequestSchemaError, match="a schema has at most 5 names and values"):
            about("subject", value)
    assert MAX_SCHEMA_ENTRIES == 20_000


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{", "is not valid JSON"),
        ("[" * 100_000, "is not valid JSON"),
        ('{"schema_version": NaN}', "is not valid JSON"),
        ('{"schema_version": "a", "schema_version": "b"}', "is not valid JSON"),
        ("[]", "the request schema must be an object"),
        (" " * 1_000_001, "exceeds the size limit"),
    ],
)
def test_text_that_is_not_a_schema(text: str, message: str) -> None:
    with pytest.raises(RequestSchemaError, match=message):
        RequestSchema.loads(text)


def test_only_text_and_mappings_are_read() -> None:
    with pytest.raises(TypeError):
        RequestSchema.loads(b"{}")  # type: ignore[arg-type]
    with pytest.raises(RequestSchemaError, match="must be an object"):
        RequestSchema("{}")  # type: ignore[arg-type]
    assert issubclass(RequestSchemaError, ValueError)


# --- the policy -----------------------------------------------------------------------------


def test_the_policy_denies_what_does_not_conform_and_allows_nothing() -> None:
    policy = RequestSchemaPolicy(SCHEMA)
    alone = AuthorizationEngine([policy])
    engine = AuthorizationEngine([AuthenticatedPolicy(), policy])
    good, bad = read(resource=document()), read(resource=document(owner_id=7))

    assert not alone.decide(good).allowed and engine.decide(good).allowed
    denied = engine.decide(bad)

    assert not denied.allowed and denied.policy == "request_schema"
    assert denied.reason == "The request does not conform to the request schema."
    assert denied.metadata["violations"] == (
        {
            "path": "resource.attributes.owner_id",
            "problem": "type",
            "message": "resource.attributes.owner_id is an integer, not text.",
        },
    )
    # What was probably meant is looked for once, for the log.
    misspelled = engine.decide(read(resource=document(statu="x"))).metadata["violations"]
    assert misspelled[0]["message"] == "The schema declares no resource.attributes.statu."  # type: ignore[index]


def test_each_different_violation_is_logged_once(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, "access_gate.request_schema")
    for enforce in (True, False):
        policy = RequestSchemaPolicy(SCHEMA, enforce=enforce, name="shape")
        caplog.clear()

        decisions = [
            policy.evaluate(read(resource=document(owner_id=7))),
            policy.evaluate(read(resource=document(owner_id=8))),
            policy.evaluate(read(resource=document(owner_id=9, statu="x"))),
            policy.evaluate(read(action="search", resource=document(owner_id=7))),
            policy.evaluate(read(resource=document())),
        ]

        assert [item is not None and not item.allowed for item in decisions] == (
            [True, True, True, True, False] if enforce else [False] * 5
        )
        prefix = "A request for {} does not conform to the request schema: resource.attributes."
        owner = "owner_id is an integer, not text."
        assert [(record.levelname, record.getMessage()) for record in caplog.records] == [
            ("WARNING", prefix.format("'document.read'") + owner),
            (
                "WARNING",
                "A request for 'document.read' does not conform to the request schema: The "
                "schema declares no resource.attributes.statu. Did you mean "
                "resource.attributes.status?",
            ),
            ("WARNING", prefix.format("'search'") + owner),
        ]


def test_a_caller_cannot_fill_the_log(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_MAX_LOGGED", 10)
    policy = RequestSchemaPolicy(SCHEMA)

    for index in range(50):
        decision = policy.evaluate(read(resource=document(), action=f"made-up-{index}"))
        assert decision is not None and not decision.allowed

    messages = [record.getMessage() for record in caplog.records]
    assert len(messages) == 11 and len(policy._logged) == 10
    assert messages[-1] == "10 violations of the request schema were logged, and no more will be."


def test_the_arguments_of_the_policy() -> None:
    with pytest.raises(TypeError, match="schema must be a RequestSchema"):
        RequestSchemaPolicy(DOCUMENT)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="enforce must be a boolean"):
        RequestSchemaPolicy(SCHEMA, enforce="no")  # type: ignore[arg-type]
    for name in ("", None):
        with pytest.raises(TypeError, match="policy name"):
            RequestSchemaPolicy(SCHEMA, name=name)  # type: ignore[arg-type]


# --- against a second implementation --------------------------------------------------------

_NAMES = ("a", "b", "c")
_scalar_types = ("string", "integer", "number", "boolean", "null", "uuid", "decimal", "date")
_scalars = st.sampled_from(
    [
        value
        for name, values in VALUES.items()
        if name not in {"array", "object", "no type"}
        for value in values
    ]
    + [Status.DRAFT, math.nan, "b", 2, 2.5]
)
_values = st.recursive(
    _scalars,
    lambda inner: st.one_of(
        st.lists(inner, max_size=3), st.dictionaries(st.sampled_from(_NAMES), inner, max_size=3)
    ),
    max_leaves=6,
)


def _described(inner: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    return st.one_of(
        st.fixed_dictionaries({"type": st.just("array")}, optional={"items": inner}),
        st.fixed_dictionaries(
            {
                "type": st.sampled_from(["object", ["object", "null"], ["string", "object"]]),
                "attributes": st.dictionaries(
                    st.sampled_from(_NAMES),
                    st.tuples(inner, st.booleans()).map(
                        lambda pair: (
                            {**pair[0], "optional": pair[1]}
                            if isinstance(pair[0], dict)
                            else {"type": pair[0], "optional": pair[1]}
                        )
                    ),
                    max_size=3,
                ),
            },
            optional={"open": st.booleans()},
        ),
    )


_declarations = st.recursive(
    st.one_of(
        st.sampled_from([*_scalar_types, "datetime", "any", "array", "object"]),
        st.lists(st.sampled_from(_scalar_types), min_size=1, max_size=3, unique=True).map(
            lambda types: {"type": types}
        ),
        st.lists(
            st.sampled_from(["", "a", "b", 0, 1, 2.5, True, False, None]), min_size=1, max_size=4
        )
        .filter(lambda values: len({(type(item) is bool, item) for item in values}) == len(values))
        .map(lambda values: {"enum": values}),
    ),
    _described,
    max_leaves=6,
)


@settings(max_examples=1500, deadline=None)
@given(_declarations, _values)
def test_a_value_conforms_exactly_when_the_documented_rules_say_so(
    declared: Any, value: object
) -> None:
    assert holds(declared, value) is conforms(value, declared)


@settings(max_examples=600, deadline=None)
@given(_declarations)
def test_the_sample_of_a_declaration_conforms_to_it(declared: Any) -> None:
    read_ = _Reader().declared(declared, "x", 1)

    assert conforms(read_.sample({}), declared)


@settings(max_examples=1500, deadline=None)
@given(_declarations, _declarations, _values, _values)
def test_what_a_declaration_rules_out_never_happens(
    mine: Any, theirs: Any, one: object, two: object
) -> None:
    """``refuses``, ``can_equal`` and ``members`` against the operators of the evaluator."""

    from access_gate.abac import _BUILTIN_FUNCTIONS
    from access_gate.types import _freeze_value

    left, right = _Reader().declared(mine, "x", 1), _Reader().declared(theirs, "x", 1)
    first, second = _freeze_value(one, field_name="x"), _freeze_value(two, field_name="x")
    equal = _BUILTIN_FUNCTIONS["eq"]

    def same(a: object, b: object) -> bool:
        try:
            return equal(a, b)
        except ValueError:  # A NaN, which no policy can compare.
            return False

    if conforms(one, mine):
        if left.refuses(second) is not None:
            assert not same(first, second)
        if conforms(two, theirs) and not left.can_equal(right):
            assert not same(first, second) or first is None
        assert left.can_be_number() or not isinstance(first, int | float) or isinstance(first, bool)
        items = first if isinstance(first, tuple | frozenset | Mapping) else ()
        for item in items:
            assert any(member.refuses(item) is None for member in left.members())
    assert left.can_equal(right) is right.can_equal(left)


def test_a_declaration_of_anything_rules_out_nothing() -> None:
    assert _ANYTHING.refuses(object()) is None and _ANYTHING.can_be_number()
    assert _ANYTHING.can_equal(_Declared(frozenset({"null"}))) and _ANYTHING.members() == (
        _ANYTHING,
    )
    assert _ANYTHING.sample({}) is None

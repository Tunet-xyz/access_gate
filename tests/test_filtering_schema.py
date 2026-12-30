"""Filters over resources for an engine that enforces a request schema."""

from __future__ import annotations

import random
from dataclasses import replace
from typing import Any
from uuid import UUID

import pytest
import request_schemas as drawn
from test_proofs_schema import REFS, policy

from access_gate import (
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    FieldType,
    FilterNotSupported,
    FunctionPolicy,
    RequestSchema,
    RequestSchemaPolicy,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    RolePolicy,
    Subject,
    SubjectAttribute,
)
from access_gate.filtering import ALWAYS, NEVER, FieldTest, resource_filter

DOCUMENT: dict[str, Any] = {
    "schema_version": "access_gate.request_schema.v1",
    "subject": {"roles": ["editor"], "attributes": {"tenant": "string"}},
    "resources": {
        "document": {
            "attributes": {
                "owner_id": "string",
                "status": {"enum": ["draft", "published"]},
                "size": {"type": ["integer", "null"]},
                "summary": {"type": "string", "optional": True},
            }
        },
        "invoice": {},
    },
    "actions": {"document.read": {"resource": "document"}, "search": {}},
    "context": {"attributes": {"mfa": "boolean"}},
}
COLUMNS = {
    "owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT, nullable=False),
    "status": ResourceField("status", FieldType.STRING, nullable=False),
    "size": ResourceField("size", FieldType.INTEGER),
}
EDITORS = RolePolicy({"editor"}, name="editors")


def editor(**attributes: object) -> Subject:
    return Subject("7", roles=["editor"], attributes={"tenant": "t", **attributes})


def schema(
    columns: dict[str, ResourceField] = COLUMNS,
    absent: frozenset[str] = frozenset({"summary"}),
    kind: str = "document",
) -> ResourceSchema:
    return ResourceSchema(kind, columns, absent=absent)


def filtered(
    checking: RequestSchemaPolicy | dict[str, Any] = DOCUMENT,
    stored: ResourceSchema | None = None,
    subject: Subject | None = None,
    action: str = "document.read",
    context: dict[str, object] | None = None,
) -> ResourceFilter:
    if isinstance(checking, dict):
        checking = RequestSchemaPolicy(RequestSchema(checking))
    return resource_filter(
        AuthorizationEngine([checking, EDITORS]),
        subject or editor(),
        action,
        stored or schema(),
        context={"mfa": True} if context is None else context,
    )


def changed(**attributes: object) -> dict[str, Any]:
    """The document with other attributes for documents."""

    old = DOCUMENT["resources"]["document"]["attributes"]
    return {**DOCUMENT, "resources": {"document": {"attributes": {**old, **attributes}}}}


def test_a_row_whose_request_would_not_conform_is_left_out() -> None:
    rows = filtered()

    assert rows.describe() == "status in ?[2]"
    fine = {"owner_id": "7", "status": "draft", "size": None}
    assert rows.matches(Resource("document", "1", fine))
    assert not rows.matches(Resource("document", "1", {**fine, "status": "archived"}))
    # Without the policy these rows are allowed.
    plain = resource_filter(AuthorizationEngine([EDITORS]), editor(), "document.read", schema())
    assert plain.predicate == ALWAYS


@pytest.mark.parametrize(
    ("declared", "column", "shape"),
    [
        ("string", ResourceField("x", FieldType.STRING), "x is not null"),
        ("string", ResourceField("x", FieldType.STRING, nullable=False), "always"),
        ({"type": ["string", "null"]}, ResourceField("x", FieldType.UUID_TEXT), "always"),
        ({"type": ["integer", "null"]}, ResourceField("x", FieldType.STRING), "x is null"),
        ("null", ResourceField("x", FieldType.BOOLEAN), "x is null"),
        ("number", ResourceField("x", FieldType.INTEGER), "x is not null"),
        ("any", ResourceField("x", FieldType.INTEGER), "always"),
        ({"enum": [1, 2.0, 2.5, "3"]}, ResourceField("x", FieldType.INTEGER), "x in ?[2]"),
        ({"enum": [1, None]}, ResourceField("x", FieldType.INTEGER), "(x eq ? or x is null)"),
        ({"enum": [True]}, ResourceField("x", FieldType.BOOLEAN), "x eq ?"),
        ({"enum": ["1", "01"]}, ResourceField("x", FieldType.INTEGER_TEXT), "x eq ?"),
        ({"enum": [None, 5]}, ResourceField("x", FieldType.STRING), "x is null"),
        # A list: by what its items may be. An empty one has none that is wrong.
        ("array", ResourceField("x", FieldType.STRING, many=True), "x is not null"),
        ("any", ResourceField("x", FieldType.STRING, many=True), "always"),
        ("string", ResourceField("x", FieldType.STRING, many=True), "never"),
        ({"enum": ["a", None]}, ResourceField("x", FieldType.STRING, many=True), "x is null"),
        (
            {"type": ["array", "null"], "items": "string"},
            ResourceField("x", FieldType.INTEGER_TEXT, many=True),
            "always",
        ),
        (
            {"type": "array", "items": "integer"},
            ResourceField("x", FieldType.INTEGER_TEXT, many=True, nullable=False),
            "x within ?[0]",
        ),
        (
            {"type": ["array", "null"], "items": {"enum": ["1", "2", "x"]}},
            ResourceField("x", FieldType.INTEGER_TEXT, many=True),
            "(x within ?[2] or x is null)",
        ),
        (
            {"type": "array", "items": {"type": ["null", "array"]}},
            ResourceField("x", FieldType.BOOLEAN, many=True, nullable=False),
            "x within ?[0]",
        ),
    ],
)
def test_each_type_of_column(declared: object, column: ResourceField, shape: str) -> None:
    document = {**DOCUMENT, "resources": {"document": {"attributes": {"x": declared}}}}

    assert filtered(document, schema({"x": column}, frozenset())).describe() == shape


def test_values_in_the_type_of_the_column() -> None:
    document = {
        **DOCUMENT,
        "resources": {"document": {"attributes": {"x": {"enum": [str(UUID(int=5)), "no"]}}}},
    }
    column = ResourceField("x", FieldType.UUID_TEXT, nullable=False)

    rows = filtered(document, schema({"x": column}, frozenset()))

    assert rows.predicate == FieldTest("x", column, "eq", UUID(int=5), False)


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (
            {"subject": editor(level=3)},
            "The schema declares no subject.attributes.level.",
        ),
        ({"context": {}}, "context.mfa is missing."),
        (
            {"stored": schema(kind="invoice", columns={}, absent=frozenset())},
            "A request for this action has no resource of kind 'invoice'.",
        ),
        (
            {"stored": schema({**COLUMNS, "titel": COLUMNS["status"]})},
            "The schema declares no resource.attributes.titel.",
        ),
        (
            {"stored": schema({**COLUMNS, "sise": COLUMNS["size"]})},
            "The schema declares no resource.attributes.sise. "
            "Did you mean resource.attributes.size?",
        ),
        (
            {"checking": changed(owner_id="integer")},
            "resource.attributes.owner_id is text, not an integer.",
        ),
        (
            {"checking": changed(owner_id={"enum": ["alice", "bob"]})},
            "resource.attributes.owner_id is not one of the values the schema lists.",
        ),
        (
            {"checking": changed(summary="string")},
            "resource.attributes.summary is missing.",
        ),
        (
            {"stored": schema({**COLUMNS, "status": replace(COLUMNS["status"], many=True)})},
            "resource.attributes.status is a list, not text.",
        ),
    ],
)
def test_no_row_when_every_request_is_wrong_and_the_log_says_why(
    arguments: dict[str, Any], message: str, caplog: pytest.LogCaptureFixture
) -> None:
    rows = filtered(**arguments)

    assert rows.predicate == NEVER
    assert [item.getMessage() for item in caplog.records] == [
        f"A request for 'document.read' does not conform to the request schema: {message}"
    ]


def test_a_policy_that_only_logs_says_the_same_and_changes_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    logging_only = RequestSchemaPolicy(RequestSchema(changed(owner_id="integer")), enforce=False)

    for _ in range(2):
        rows = filtered(logging_only, context={"mfa": 1})
        assert rows.predicate == ALWAYS
    # It has no opinion on a column that nothing is known of either.
    assert filtered(logging_only, schema(absent=frozenset())).predicate == ALWAYS

    assert [item.getMessage().partition(": ")[2] for item in caplog.records] == [
        "context.mfa is an integer, not a boolean.",
        "resource.attributes.owner_id is text, not an integer.",
    ]


def test_an_attribute_without_a_column_has_to_be_named_absent() -> None:
    with pytest.raises(FilterNotSupported) as caught:
        filtered(stored=schema(absent=frozenset()))

    assert caught.value.policy == "request_schema"
    assert str(caught.value) == (
        "Policy 'request_schema': it checks resource.attributes.summary, which the schema does "
        "not declare. Declare its column, or name it in absent if resources of this kind never "
        "carry it."
    )


def test_what_the_request_schema_leaves_out_filters_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    nothing = {"schema_version": DOCUMENT["schema_version"]}
    any_document = {**nothing, "resources": {"document": {}}}
    open_document = {
        **nothing,
        "resources": {"document": {"open": True, "attributes": {"size": "integer"}}},
    }

    assert filtered(nothing).predicate == filtered(any_document).predicate == ALWAYS
    assert filtered(open_document).describe() == "size is not null"
    assert caplog.records == []


def test_too_many_listed_values_are_refused() -> None:
    values = {"enum": [f"s{index}" for index in range(1_001)]}
    several = schema({**COLUMNS, "status": replace(COLUMNS["status"], many=True)})

    with pytest.raises(FilterNotSupported, match="1001 values; the limit is 1000"):
        filtered(changed(status=values))
    with pytest.raises(FilterNotSupported, match="1001 values; the limit is 1000"):
        filtered(changed(status={"type": "array", "items": values}), several)


def test_a_subclass_of_the_policy_is_not_trusted_to_do_the_same() -> None:
    class Lenient(RequestSchemaPolicy):
        def evaluate(self, request: AuthorizationRequest) -> None:
            return None

    with pytest.raises(FilterNotSupported, match="a Lenient cannot be turned into a filter"):
        filtered(Lenient(RequestSchema(DOCUMENT)))


# --- against decide() -----------------------------------------------------------------------

_STORED: dict[FieldType, list[object]] = {
    FieldType.STRING: ["x", "y", "z", "", "doc", "0", "admin"],
    FieldType.INTEGER: [0, 1, 2, 3, -5],
    FieldType.BOOLEAN: [True, False],
    FieldType.INTEGER_TEXT: ["0", "1", "17"],
    FieldType.UUID_TEXT: [str(UUID(int=number)) for number in range(3)],
    FieldType.OBJECT_ID_TEXT: [f"{number:024x}" for number in range(3)],
}
_READ = [
    AttributeRef(AttributeSource.RESOURCE, "id"),
    AttributeRef(AttributeSource.RESOURCE, "kind"),
    ResourceAttribute("a"),
    ResourceAttribute("b"),
    ResourceAttribute("c"),
    SubjectAttribute("a"),
    *(ref for ref in REFS if ref.source in (AttributeSource.CONTEXT, AttributeSource.ACTION)),
]


_FITTING = {
    "string": [
        FieldType.STRING,
        FieldType.INTEGER_TEXT,
        FieldType.UUID_TEXT,
        FieldType.OBJECT_ID_TEXT,
    ],
    "integer": [FieldType.INTEGER],
    "number": [FieldType.INTEGER],
    "boolean": [FieldType.BOOLEAN],
}


def with_lists(rng: random.Random, document: dict[str, Any]) -> dict[str, Any]:
    """The schema with some attributes of its resources turned into lists of what they were."""

    for described in document.get("resources", {}).values():
        for name, declared in described.get("attributes", {}).items():
            if rng.random() < 0.3:
                items = dict(declared) if isinstance(declared, dict) else {"type": declared}
                items.pop("optional", None)
                several = rng.choice(["array", ["array", "null"]])
                described["attributes"][name] = {"type": several, "items": items}
    return document


def column(rng: random.Random, name: str, declared: Any) -> ResourceField:
    """A column, most often one of a type that is declared."""

    listed = isinstance(declared, dict) and "array" in declared.get("type", ())
    if listed or rng.random() < 0.05:
        items = declared.get("items", "string") if listed else "any"
        if not isinstance(items, dict) or "array" not in items.get("type", ()):
            return replace(column(rng, name, items), many=True)
    if isinstance(declared, dict) and "enum" in declared:
        kinds = [
            FieldType.BOOLEAN
            if type(item) is bool
            else FieldType.STRING
            if type(item) is str
            else FieldType.INTEGER
            for item in declared["enum"]
        ]
    else:
        types = declared["type"] if isinstance(declared, dict) else declared
        named = types if isinstance(types, list) else [types]
        kinds = [kind for item in named for kind in _FITTING.get(item, [])]
    if not kinds or rng.random() < 0.1:
        kinds = list(FieldType)
    return ResourceField(name, rng.choice(kinds), rng.random() < 0.5)


def columns(rng: random.Random, document: dict[str, Any], kind: str) -> ResourceSchema:
    """How resources of a kind are stored, most often as they are declared."""

    described = document.get("resources", {}).get(kind, {})
    declared = described.get("attributes", {})
    open_ = "attributes" not in described or described.get("open", False)
    names = [
        name
        for name in drawn.NAMES
        if rng.random() < (0.95 if name in declared else 0.5 if open_ else 0.05)
    ]
    return ResourceSchema(
        kind,
        {name: column(rng, name, declared.get(name, "any")) for name in names},
        identifier=ResourceField("id", FieldType.STRING),
        absent=frozenset(drawn.NAMES) - set(names),
    )


def row(rng: random.Random, stored: ResourceSchema) -> Resource:
    values = {
        name: None
        if field.nullable and rng.random() < 0.3
        else rng.choices(_STORED[field.type], k=rng.choice([0, 1, 1, 2, 3]))
        if field.many
        else rng.choice(_STORED[field.type])
        for name, field in stored.attributes.items()
    }
    return Resource(stored.kind, rng.choice([None, "x", "y", ""]), values)


@pytest.mark.parametrize("seed", range(6))
def test_the_filter_matches_exactly_the_rows_that_decide_allows(seed: int) -> None:
    rng = random.Random(seed)
    seen = dict.fromkeys(("constant", "rows", "lists", "True", "False"), 0)
    for _ in range(300):
        document = with_lists(rng, drawn.document(rng))
        request = drawn.request(rng, document)
        if request.resource is None:
            continue
        checking = RequestSchemaPolicy(RequestSchema(document), enforce=rng.random() < 0.9)
        refs = rng.sample(_READ, 3)
        policies = [policy(rng, refs, index) for index in range(rng.randint(0, 2))]
        engine = AuthorizationEngine(
            [checking, FunctionPolicy("all", lambda _: Decision.allow("all")), *policies]  # type: ignore[list-item]
        )
        stored = columns(rng, document, request.resource.kind)
        if rng.random() < 0.1:
            request = drawn.request(rng, {})
        try:
            rows = resource_filter(
                engine,
                request.subject,
                request.action,
                stored,
                context=request.context,
                action_attributes=request.action_attributes,
                resource_independent=["all"],
            )
        except FilterNotSupported as error:
            assert (
                "compares two resource attributes" in str(error)
                or "a list as a whole" in str(error)
            ), error
            continue

        seen["constant" if rows.is_never or rows.is_always else "rows"] += 1
        seen["lists"] += "within" in rows.describe() or "overlaps" in rows.describe()
        for _ in range(20):
            resource = row(rng, stored)
            decision = engine.decide(
                AuthorizationRequest(
                    request.subject,
                    request.action,
                    resource,
                    request.context,
                    request.action_attributes,
                )
            )
            assert rows.matches(resource) is decision.allowed, (document, rows, resource)
            seen[str(decision.allowed)] += 1
    assert seen["rows"] > 15 and seen["lists"] > 5, seen
    assert seen["True"] > 500 and seen["False"] > 500, seen


def test_a_policy_that_only_logs_leaves_the_filter_as_it_was() -> None:
    wall = AttributePolicy(
        ResourceAttribute("status").equals("draft"), actions=["document.read"], name="drafts"
    )
    logging_only = RequestSchemaPolicy(RequestSchema(DOCUMENT), enforce=False)

    with_it, without = (
        resource_filter(AuthorizationEngine(policies), editor(), "document.read", schema())
        for policies in ([wall, logging_only], [wall])
    )

    assert with_it == without

"""Resource filters against real queries: Django and SQLAlchemy select exactly
the rows the engine allows, one at a time."""

from __future__ import annotations

import random
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

pytest.importorskip("django")
sa = pytest.importorskip("sqlalchemy")
hypothesis = pytest.importorskip("hypothesis")

from django.db import connection, models  # noqa: E402
from django.db.models import Q  # noqa: E402
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationEngine,
    Effect,
    FieldType,
    FilterNotSupported,
    OwnerPolicy,
    Resource,
    ResourceField,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.abac import (  # noqa: E402
    AllOf,
    AnyOf,
    AttributeRef,
    AttributeSource,
    Comparison,
    Literal,
    Not,
)
from access_gate.adapters import django_orm  # noqa: E402
from access_gate.adapters import sqlalchemy as sqlalchemy_adapter  # noqa: E402
from access_gate.filtering import (  # noqa: E402
    ALWAYS,
    NEVER,
    AllTests,
    AnyTest,
    FieldTest,
    ResourceFilter,
)
from access_gate.policies import MissEffect  # noqa: E402

UUIDS = [uuid.UUID(int=number) for number in (0xA1, 0xB2, 0xC3)]
STRINGS = ["a", "b", "A", "", " a", "1", "0", "42"]
INTEGERS = [-2, -1, 0, 1, 2, 3, 42, 2**40]
ATTRIBUTES = ["s1", "s2", "i1", "i2", "b1", "owner", "uid", "tenant"]


class Team(models.Model):
    name = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Doc(models.Model):
    s1 = models.CharField(max_length=20, null=True)
    s2 = models.TextField()
    i1 = models.IntegerField(null=True)
    i2 = models.BigIntegerField()
    b1 = models.BooleanField(null=True)
    owner = models.BigIntegerField(null=True)
    uid = models.UUIDField(null=True)
    tenant = models.CharField(max_length=20, null=True)
    team = models.ForeignKey(Team, null=True, on_delete=models.CASCADE)
    score = models.FloatField(null=True)
    tags = models.ManyToManyField(Team, related_name="tagged")

    class Meta:
        app_label = "filtering_tests"


METADATA = sa.MetaData()
TABLE = sa.Table(
    "doc",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("s1", sa.String(20), nullable=True),
    sa.Column("s2", sa.Text, nullable=False),
    sa.Column("i1", sa.Integer, nullable=True),
    sa.Column("i2", sa.BigInteger, nullable=False),
    sa.Column("b1", sa.Boolean, nullable=True),
    sa.Column("owner", sa.BigInteger, nullable=True),
    sa.Column("uid", sa.Uuid, nullable=True),
    sa.Column("tenant", sa.String(20), nullable=True),
    sa.Column("score", sa.Float, nullable=True),
    sa.Column("raw_uid", sa.Uuid(as_uuid=False), nullable=True),
)
COLUMNS = {name: TABLE.c[name] for name in ATTRIBUTES}
SCHEMA = django_orm.model_schema(
    Doc,
    kind="doc",
    attributes=ATTRIBUTES,
    identifier="pk",
    text=("owner", "uid"),
    absent=("gone",),
)
SA_COLUMNS = {**COLUMNS, sqlalchemy_adapter.IDENTIFIER: TABLE.c.id}


def as_resource(row: Any) -> Resource:
    return Resource(
        "doc",
        str(row.pk),
        {
            "s1": row.s1,
            "s2": row.s2,
            "i1": row.i1,
            "i2": row.i2,
            "b1": row.b1,
            "owner": None if row.owner is None else str(row.owner),
            "uid": None if row.uid is None else str(row.uid),
            "tenant": row.tenant,
        },
    )


class Database:
    def __init__(self) -> None:
        with connection.schema_editor() as editor:
            editor.create_model(Team)
            editor.create_model(Doc)
        rng = random.Random(7)
        Doc.objects.bulk_create(
            Doc(
                s1=rng.choice([*STRINGS, None, None]),
                s2=rng.choice(STRINGS),
                i1=rng.choice([*INTEGERS, None, None]),
                i2=rng.choice(INTEGERS),
                b1=rng.choice([True, False, None]),
                owner=rng.choice([*INTEGERS, None]),
                uid=rng.choice([*UUIDS, None]),
                tenant=rng.choice(["a", "b", "", None]),
            )
            for _ in range(260)
        )
        rows = list(Doc.objects.order_by("pk"))
        self.resources = [(row.pk, as_resource(row)) for row in rows]
        self.engine = sa.create_engine("sqlite://")
        METADATA.create_all(self.engine)
        with self.engine.begin() as writer:
            writer.execute(
                TABLE.insert(),
                [
                    {
                        "id": row.pk,
                        "s1": row.s1,
                        "s2": row.s2,
                        "i1": row.i1,
                        "i2": row.i2,
                        "b1": row.b1,
                        "owner": row.owner,
                        "uid": row.uid,
                        "tenant": row.tenant,
                    }
                    for row in rows
                ],
            )

    def allowed(self, engine: AuthorizationEngine, subject: Subject, action: str, **options: Any):
        return {
            pk
            for pk, resource in self.resources
            if engine.authorize(subject, action, resource, **options).allowed
        }

    def django(self, rows: ResourceFilter) -> set[int]:
        return set(
            django_orm.filter_queryset(Doc.objects.all(), rows).values_list("pk", flat=True)
        )

    def sqlalchemy(self, rows: ResourceFilter, *, negate: bool = False) -> set[int]:
        clause = sqlalchemy_adapter.where_clause(rows, SA_COLUMNS)
        with self.engine.connect() as reader:
            statement = sa.select(TABLE.c.id).where(sa.not_(clause) if negate else clause)
            return set(reader.execute(statement).scalars())

    def close(self) -> None:
        self.engine.dispose()
        with connection.schema_editor() as editor:
            editor.delete_model(Doc)
            editor.delete_model(Team)


@pytest.fixture(scope="module")
def database(request: pytest.FixtureRequest) -> Iterator[Database]:
    # pytest-django, where it is installed, blocks the database by default.
    if request.config.pluginmanager.hasplugin("django"):
        blocker = request.getfixturevalue("django_db_blocker")
        with blocker.unblock():
            store = Database()
            yield store
            store.close()
        return
    store = Database()
    yield store
    store.close()


# -- the two schema readers agree ---------------------------------------------


def test_both_adapters_read_the_same_schema() -> None:
    from_columns = sqlalchemy_adapter.columns_schema(
        COLUMNS, kind="doc", identifier=TABLE.c.id, text=("owner", "uid"), absent=("gone",)
    )

    assert from_columns == SCHEMA
    assert SCHEMA.attributes["owner"] == ResourceField("owner", FieldType.INTEGER_TEXT, True)
    assert SCHEMA.attributes["uid"] == ResourceField("uid", FieldType.UUID_TEXT, True)
    assert SCHEMA.attributes["s2"] == ResourceField("s2", FieldType.STRING, False)
    assert SCHEMA.attributes["b1"] == ResourceField("b1", FieldType.BOOLEAN, True)
    assert SCHEMA.identifier == ResourceField("id", FieldType.INTEGER_TEXT, False)


def test_a_django_schema_names_attributes_and_follows_foreign_keys() -> None:
    schema = django_orm.model_schema(
        Doc,
        kind="doc",
        attributes={"team_id": "team", "title": "s1"},
        identifier="s2",
        text=["team_id"],
    )

    assert schema.attributes["team_id"] == ResourceField("team_id", FieldType.INTEGER_TEXT, True)
    assert schema.attributes["title"] == ResourceField("s1", FieldType.STRING, True)
    assert schema.identifier == ResourceField("s2", FieldType.STRING, False)
    as_number = django_orm.model_schema(Doc, kind="doc", attributes=["team_id"])
    assert as_number.attributes["team_id"].type is FieldType.INTEGER


def test_a_django_schema_refuses_what_it_cannot_compare() -> None:
    class Shouting(models.CharField):
        pass

    class Odd(models.Model):
        loud = Shouting(max_length=5)

        class Meta:
            app_label = "filtering_tests"

    with pytest.raises(TypeError, match="Django model class"):
        django_orm.model_schema(object, kind="doc", attributes=["s1"])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="not a string"):
        django_orm.model_schema(Doc, kind="doc", attributes="s1")
    with pytest.raises(TypeError, match="not a string"):
        django_orm.model_schema(Doc, kind="doc", attributes=["s1"], text="s1")
    with pytest.raises(ValueError, match="not declared"):
        django_orm.model_schema(Doc, kind="doc", attributes=["s1"], text=["owner"])
    with pytest.raises(ValueError, match="no field 'nope'"):
        django_orm.model_schema(Doc, kind="doc", attributes=["nope"])
    with pytest.raises(ValueError, match="not a column"):
        django_orm.model_schema(Doc, kind="doc", attributes=["tags"])
    with pytest.raises(ValueError, match="FloatField"):
        django_orm.model_schema(Doc, kind="doc", attributes=["score"])
    with pytest.raises(ValueError, match="name its attribute in text="):
        django_orm.model_schema(Doc, kind="doc", attributes=["uid"])
    with pytest.raises(ValueError, match="not an integer or UUID"):
        django_orm.model_schema(Doc, kind="doc", attributes=["s1"], text=["s1"])
    # A subclass may store another form of the value: only Django's own classes.
    with pytest.raises(ValueError, match="Shouting"):
        django_orm.model_schema(Odd, kind="odd", attributes=["loud"])


def test_a_sqlalchemy_schema_refuses_what_it_cannot_compare() -> None:
    with pytest.raises(TypeError, match="must map"):
        sqlalchemy_adapter.columns_schema(["s1"], kind="doc")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="not a string"):
        sqlalchemy_adapter.columns_schema(COLUMNS, kind="doc", text="owner")
    with pytest.raises(ValueError, match="not declared"):
        sqlalchemy_adapter.columns_schema({"s1": TABLE.c.s1}, kind="doc", text=["owner"])
    with pytest.raises(TypeError, match="not a SQLAlchemy column"):
        sqlalchemy_adapter.columns_schema({"s1": "s1"}, kind="doc")
    with pytest.raises(ValueError, match="Float"):
        sqlalchemy_adapter.columns_schema({"score": TABLE.c.score}, kind="doc")
    with pytest.raises(ValueError, match="UUID column"):
        sqlalchemy_adapter.columns_schema({"uid": TABLE.c.uid}, kind="doc")
    with pytest.raises(ValueError, match="as_uuid=True"):
        sqlalchemy_adapter.columns_schema(
            {"raw": TABLE.c.raw_uid}, kind="doc", text=["raw"]
        )
    with pytest.raises(ValueError, match="not an integer or UUID"):
        sqlalchemy_adapter.columns_schema({"s1": TABLE.c.s1}, kind="doc", text=["s1"])
    by_name = sqlalchemy_adapter.columns_schema(
        {"s1": TABLE.c.s1}, kind="doc", identifier=TABLE.c.s2
    )
    assert by_name.identifier == ResourceField("s2", FieldType.STRING, False)


# -- every operator, with and without nulls -----------------------------------

I1 = SCHEMA.attributes["i1"]
S1 = SCHEMA.attributes["s1"]


def expected_rows(database: Database, test: FieldTest) -> set[int]:
    attribute = test.attribute
    assert attribute is not None

    def holds(value: object) -> bool:
        if value is None:
            return test.matches_null
        operator, target = test.operator, test.value
        return {
            "eq": lambda: value == target,
            "ne": lambda: value != target,
            "in": lambda: value in target,  # type: ignore[operator]
            "not_in": lambda: value not in target,  # type: ignore[operator]
            "gt": lambda: value > target,  # type: ignore[operator]
            "gte": lambda: value >= target,  # type: ignore[operator]
            "lt": lambda: value < target,  # type: ignore[operator]
            "lte": lambda: value <= target,  # type: ignore[operator]
            "any": lambda: True,
            "none": lambda: False,
        }[operator]()

    return {pk for pk, resource in database.resources if holds(resource.attributes[attribute])}


TESTS = [
    FieldTest("i1", I1, operator, value, matches_null)
    for matches_null in (False, True)
    for operator, value in (
        ("eq", 2),
        ("ne", 2),
        ("in", (1, 2, 42)),
        ("not_in", (1, 2, 42)),
        ("in", ()),
        ("not_in", ()),
        ("gt", 1),
        ("gte", 1),
        ("lt", 1),
        ("lte", 1),
    )
] + [
    FieldTest("s1", S1, "eq", "a", False),
    FieldTest("s1", S1, "ne", "", True),
    FieldTest("s1", S1, "in", ("a", "A", ""), True),
    FieldTest("i1", I1, "any", None, False),
    FieldTest("i1", I1, "none", None, True),
]


@pytest.mark.parametrize("test", TESTS, ids=lambda test: f"{test.operator}-{test.matches_null}")
def test_each_operator_selects_the_same_rows_in_both_databases(
    database: Database, test: FieldTest
) -> None:
    rows = ResourceFilter(SCHEMA, "read", test)
    expected = expected_rows(database, test)
    everything = {pk for pk, _ in database.resources}

    assert database.django(rows) == expected
    assert database.sqlalchemy(rows) == expected
    assert {pk for pk, resource in database.resources if rows.matches(resource)} == expected
    # Each test is true or false, never unknown: its negation is the other rows.
    assert database.sqlalchemy(rows, negate=True) == everything - expected
    negated = set(Doc.objects.exclude(django_orm.to_q(test)).values_list("pk", flat=True))
    assert negated == everything - expected


def test_combinations_and_constants(database: Database) -> None:
    low = FieldTest("i1", I1, "lt", 2, False)
    named = FieldTest("s1", S1, "in", ("a", "b"), True)
    everything = {pk for pk, _ in database.resources}

    for predicate in (AllTests((low, named)), AnyTest((low, named))):
        rows = ResourceFilter(SCHEMA, "read", predicate)
        expected = {pk for pk, resource in database.resources if rows.matches(resource)}
        assert 0 < len(expected) < len(everything)
        assert database.django(rows) == database.sqlalchemy(rows) == expected

    always = ResourceFilter(SCHEMA, "read", ALWAYS)
    never = ResourceFilter(SCHEMA, "read", NEVER)
    assert database.django(always) == database.sqlalchemy(always) == everything
    assert database.django(never) == database.sqlalchemy(never) == set()
    assert django_orm.to_q(ALWAYS) == Q()
    assert set(Doc.objects.filter(django_orm.to_q(NEVER))) == set()
    # A filter narrows whatever queryset it is given.
    some = Doc.objects.filter(b1=True)
    assert set(django_orm.filter_queryset(some, always)) == set(some)


def test_translators_check_their_arguments() -> None:
    unknown = FieldTest("i1", I1, "like", "x", False)

    with pytest.raises(TypeError, match="ResourceFilter"):
        django_orm.filter_queryset(Doc.objects.all(), ALWAYS)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ResourceFilter"):
        sqlalchemy_adapter.where_clause(ALWAYS, SA_COLUMNS)  # type: ignore[arg-type]
    with pytest.raises(FilterNotSupported, match="unknown filter operator"):
        django_orm.to_q(unknown)
    with pytest.raises(FilterNotSupported, match="unknown filter operator"):
        sqlalchemy_adapter.where_clause(ResourceFilter(SCHEMA, "read", unknown), SA_COLUMNS)
    by_id = ResourceFilter(SCHEMA, "read", FieldTest(None, SCHEMA.identifier, "eq", 1, False))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="no column for '<resource.id>'"):
        sqlalchemy_adapter.where_clause(by_id, COLUMNS)
    with pytest.raises(ValueError, match="not the one in the schema"):
        sqlalchemy_adapter.where_clause(
            ResourceFilter(SCHEMA, "read", FieldTest("i1", I1, "eq", 1, False)),
            {"i1": TABLE.c.i2},
        )


def test_a_list_view_selects_what_the_engine_allows(database: Database) -> None:
    engine = AuthorizationEngine(
        [
            TenantBoundaryPolicy(resource_attribute="tenant"),
            OwnerPolicy(owner_attribute="owner", on_miss=MissEffect.ABSTAIN),
            RolePolicy({"editor"}, on_miss=MissEffect.ABSTAIN),
            AttributePolicy(
                Comparison(
                    AttributeRef(AttributeSource.RESOURCE, "attributes.b1"), "eq", Literal(True)
                ),
                match_effect=Effect.DENY,
                name="locked",
            ),
        ]
    )
    owner = Subject("42", attributes={"tenant_id": "a"})
    editor = Subject("5", roles=frozenset({"editor"}), attributes={"tenant_id": "b"})

    for subject in (owner, editor, Subject("42"), Subject("42", authenticated=False)):
        rows = engine.resource_filter(subject, "read", SCHEMA)
        expected = database.allowed(engine, subject, "read")
        assert database.django(rows) == expected
        assert database.sqlalchemy(rows) == expected
    assert 0 < len(database.allowed(engine, owner, "read")) < 30
    assert len(database.allowed(engine, editor, "read")) > 30


# -- random policies, subjects and contexts -----------------------------------

scalars = st.one_of(
    st.sampled_from(STRINGS),
    st.sampled_from(INTEGERS),
    st.sampled_from([True, False, None]),
    st.sampled_from(
        [str(value) for value in UUIDS] + [str(UUIDS[0]).upper(), UUIDS[0].hex]
    ),
    st.sampled_from(
        [1.0, 2.5, -0.5, 0.0, float("inf"), float("-inf"), float("nan"), 2.0**70, 3.0]
    ),
    st.sampled_from(["01", "+1", "-0", "1 ", str(2**40), str(2**70), "x"]),
    st.sampled_from([2**63, -(2**63) - 1, 2**63 - 1, -(2**63)]),
    st.integers(-3, 50),
)
values = st.one_of(
    scalars,
    scalars,
    st.lists(scalars, max_size=5),
    st.lists(scalars, max_size=4).map(tuple),
    st.dictionaries(st.sampled_from(STRINGS), scalars, max_size=3),
    st.lists(st.lists(scalars, max_size=2), max_size=2),
)
resource_references = st.sampled_from(
    [f"attributes.{name}" for name in ATTRIBUTES] * 3
    + [
        "kind",
        "id",
        "attributes.gone",
        "attributes.s1.deep",
        "id.deep",
        "kind.deep",
        "other",
        "attributes.i1",
    ]
).map(lambda path: AttributeRef(AttributeSource.RESOURCE, path))
known_references = st.one_of(
    st.sampled_from(
        [
            "id",
            "authenticated",
            "roles",
            "attributes.x",
            "attributes.y",
            "attributes.z",
            "attributes.team",
            "attributes.nope",
            "attributes.x.deep",
        ]
    ).map(lambda path: AttributeRef(AttributeSource.SUBJECT, path)),
    st.sampled_from(["c1", "c2", "nope"]).map(
        lambda path: AttributeRef(AttributeSource.CONTEXT, path)
    ),
    st.sampled_from(["name", "attributes.a"]).map(
        lambda path: AttributeRef(AttributeSource.ACTION, path)
    ),
    values.map(Literal),
    values.map(Literal),
)
OPERATORS = [
    "eq",
    "neq",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "intersects",
    "subset_of",
    "superset_of",
    "gt",
    "gte",
    "lt",
    "lte",
]
POOLS: dict[str, list[Any]] = {
    "s1": STRINGS,
    "s2": STRINGS,
    "tenant": ["a", "b", ""],
    "i1": INTEGERS,
    "i2": INTEGERS,
    "b1": [True, False],
    "owner": [str(number) for number in INTEGERS],
    "uid": [str(value) for value in UUIDS],
}
MIRRORED = {"gt": "lt", "lt": "gt", "gte": "lte", "lte": "gte"}


@st.composite
def typed_comparison(draw: st.DrawFn, hints: list[Any]) -> Comparison:
    """A comparison likely to select some rows: an attribute against values of its kind."""

    name = draw(st.sampled_from(ATTRIBUTES))
    reference = AttributeRef(AttributeSource.RESOURCE, f"attributes.{name}")
    pool = POOLS[name] + ([None] if draw(st.integers(0, 5)) == 0 else [])
    numeric = name in ("i1", "i2")
    operator = draw(
        st.sampled_from(
            ["eq", "neq", "in", "not_in", "contains", "not_contains"]
            + (["gt", "gte", "lt", "lte"] * 2 if numeric else [])
        )
    )
    if operator in ("in", "not_in", "contains", "not_contains"):
        members = Literal(draw(st.lists(st.sampled_from(pool), max_size=4)))
        if operator in ("in", "not_in"):
            return Comparison(reference, operator, members)
        return Comparison(members, operator, reference)
    value = draw(st.sampled_from(pool + ([1.5, 2.0, -0.5] if numeric else [])))
    known: Any = (
        Literal(value) if draw(st.booleans()) else AttributeRef(AttributeSource.CONTEXT, "c1")
    )
    hints.append(value)
    if draw(st.booleans()):
        return Comparison(reference, operator, known)
    return Comparison(known, MIRRORED.get(operator, operator), reference)


@st.composite
def comparison(draw: st.DrawFn, hints: list[Any]) -> Comparison:
    if draw(st.integers(0, 3)) != 0:
        return draw(typed_comparison(hints))
    operator = draw(st.sampled_from(OPERATORS * 3 + ["exists", "not_exists", "bogus"]))
    shape = draw(st.sampled_from(["rk", "rk", "rk", "kr", "kr", "kk", "rr"]))
    left = draw(resource_references if shape[0] == "r" else known_references)
    if operator in ("exists", "not_exists"):
        return Comparison(left, operator)
    right = draw(resource_references if shape[1] == "r" else known_references)
    return Comparison(left, operator, right)


def conditions(hints: list[Any]) -> st.SearchStrategy[Any]:
    return st.recursive(
        comparison(hints),
        lambda inner: st.one_of(
            st.lists(inner, min_size=1, max_size=3).map(lambda parts: AllOf(*parts)),
            st.lists(inner, min_size=1, max_size=3).map(lambda parts: AnyOf(*parts)),
            inner.map(Not),
        ),
        max_leaves=6,
    )


miss = st.sampled_from([MissEffect.DENY, MissEffect.ABSTAIN])


@st.composite
def policy(draw: st.DrawFn, index: int, hints: list[Any]) -> Any:
    kind = draw(st.sampled_from(["abac"] * 6 + ["owner", "tenant", "role", "auth"]))
    actions = draw(st.sampled_from([None, None, ["read"], ["write"], ["read", "write"]]))
    name = f"p{index}"
    if kind == "abac":
        return AttributePolicy(
            draw(conditions(hints)),
            actions=actions,
            match_effect=draw(st.sampled_from([Effect.ALLOW, Effect.ALLOW, Effect.DENY])),
            on_no_match=draw(
                st.sampled_from([None, MissEffect.DENY, MissEffect.ABSTAIN, MissEffect.ABSTAIN])
            ),
            on_indeterminate=draw(
                st.sampled_from([MissEffect.DENY, MissEffect.ABSTAIN, MissEffect.ABSTAIN])
            ),
            name=name,
        )
    if kind == "owner":
        return OwnerPolicy(
            actions=actions,
            owner_attribute=draw(st.sampled_from(["owner", "s1", "i1", "uid", "gone", "tenant"])),
            on_miss=draw(miss),
            name=name,
        )
    if kind == "tenant":
        return TenantBoundaryPolicy(
            actions=actions,
            resource_attribute=draw(st.sampled_from(["tenant", "s1", "i1", "owner", "gone"])),
            name=name,
        )
    if kind == "role":
        roles = draw(st.sampled_from([["admin"], ["user"], ["admin", "user"]]))
        return RolePolicy(roles, actions=actions, on_miss=draw(miss), name=name)
    return AuthenticatedPolicy(actions=actions, name=name)


@st.composite
def cases(draw: st.DrawFn) -> tuple[Any, ...]:
    hints: list[Any] = []
    policies = [draw(policy(index, hints)) for index in range(draw(st.integers(1, 3)))]
    if draw(st.booleans()):
        policies.append(AuthenticatedPolicy(name="base"))
    authenticated = draw(st.sampled_from([True, True, True, False]))
    identifiers = ["42", "1", "a", "42", "1", "2", "3", str(UUIDS[0]), "-2", "0", str(2**40)]
    identifier = draw(st.sampled_from(identifiers + ([] if authenticated else [""])))
    attributes = draw(
        st.dictionaries(st.sampled_from(["x", "y", "z", "tenant_id", "team"]), values, max_size=5)
    )
    if draw(st.booleans()):
        attributes["tenant_id"] = draw(st.sampled_from(["a", "b", "", "A", None, 1]))
    roles = frozenset(draw(st.sampled_from([[], ["admin"], ["user"]])))
    subject = Subject(identifier, authenticated, roles, attributes)
    context = draw(st.dictionaries(st.sampled_from(["c1", "c2"]), values, max_size=2))
    if hints and draw(st.integers(0, 4)) != 0:
        context["c1"] = draw(st.sampled_from(hints))
    action_attributes = draw(st.dictionaries(st.sampled_from(["a"]), values, max_size=1))
    action = draw(st.sampled_from(["read", "read", "write", "other"]))
    return policies, subject, context, action_attributes, action


@settings(max_examples=250, deadline=None, suppress_health_check=list(HealthCheck))
@given(case=cases())
def test_the_filter_the_databases_and_the_engine_agree_on_every_row(
    database: Database, case: tuple[Any, ...]
) -> None:
    policies, subject, context, action_attributes, action = case
    engine = AuthorizationEngine(policies)
    options = {"context": context, "action_attributes": action_attributes}
    try:
        rows = engine.resource_filter(subject, action, SCHEMA, **options)
    except FilterNotSupported as error:
        # Refusing is always safe; a failed self-check would be a defect.
        assert "defect" not in str(error)
        return

    expected = database.allowed(engine, subject, action, **options)

    in_python = {pk for pk, resource in database.resources if rows.matches(resource)}
    assert in_python == expected, rows.describe()
    assert database.django(rows) == expected, rows.describe()
    assert database.sqlalchemy(rows) == expected, rows.describe()

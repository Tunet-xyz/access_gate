"""Resource filters against real queries: Django and SQLAlchemy select exactly
the rows the engine allows, one at a time."""

from __future__ import annotations

import random
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, replace
from typing import Any

import pytest

pytest.importorskip("django")
sa = pytest.importorskip("sqlalchemy")
hypothesis = pytest.importorskip("hypothesis")

from django.db import connection, models  # noqa: E402
from django.db.models import Q  # noqa: E402
from hypothesis import HealthCheck, given, settings  # noqa: E402
from random_policies import (  # noqa: E402
    ATTRIBUTES,
    INTEGERS,
    LISTS,
    SCALARS,
    STRINGS,
    UUIDS,
    cases,
)
from sqlalchemy.orm import Session, registry, relationship  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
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
    AttributeRef,
    AttributeSource,
    Comparison,
    Literal,
)
from access_gate.adapters import django_orm  # noqa: E402
from access_gate.adapters import sqlalchemy as sqlalchemy_adapter  # noqa: E402
from access_gate.adapters.sqlalchemy import related  # noqa: E402
from access_gate.filtering import (  # noqa: E402
    ALWAYS,
    NEVER,
    AllTests,
    AnyTest,
    FieldTest,
    Predicate,
    ResourceFilter,
    ResourceSchema,
)
from access_gate.policies import MissEffect  # noqa: E402

# What a column of 32 bits can hold; policies compare it with the others too.
SHORT = INTEGERS[:-1]


class Team(models.Model):
    name = models.CharField(max_length=2)

    class Meta:
        app_label = "filtering_tests"


class Columns(models.Model):
    s1 = models.CharField(max_length=2, null=True)
    s2 = models.TextField()
    i1 = models.IntegerField(null=True)
    i2 = models.BigIntegerField()
    b1 = models.BooleanField(null=True)
    owner = models.BigIntegerField(null=True)
    uid = models.UUIDField(null=True)
    tenant = models.CharField(max_length=2, null=True)

    class Meta:
        abstract = True


class Doc(Columns):
    team = models.ForeignKey(Team, null=True, on_delete=models.CASCADE)
    score = models.FloatField(null=True)
    tags = models.ManyToManyField(Team, related_name="tagged")

    class Meta:
        app_label = "filtering_tests"


class Note(models.Model):
    doc = models.ForeignKey(Doc, on_delete=models.CASCADE, related_name="notes")
    number = models.IntegerField(null=True)
    flag = models.BooleanField(null=True)
    uid = models.UUIDField(null=True)

    class Meta:
        app_label = "filtering_tests"


METADATA = sa.MetaData()
TEAMS = sa.Table(
    "team",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("name", sa.String(2), nullable=False),
)
TABLE = sa.Table(
    "doc",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("s1", sa.String(2), nullable=True),
    sa.Column("s2", sa.Text, nullable=False),
    sa.Column("i1", sa.Integer, nullable=True),
    sa.Column("i2", sa.BigInteger, nullable=False),
    sa.Column("b1", sa.Boolean, nullable=True),
    sa.Column("owner", sa.BigInteger, nullable=True),
    sa.Column("uid", sa.Uuid, nullable=True),
    sa.Column("tenant", sa.String(2), nullable=True),
    sa.Column("team_id", sa.ForeignKey("team.id"), nullable=True),
    sa.Column("score", sa.Float, nullable=True),
    sa.Column("raw_uid", sa.Uuid(as_uuid=False), nullable=True),
)
TAGS = sa.Table(
    "doc_tags",
    METADATA,
    sa.Column("doc_id", sa.ForeignKey("doc.id"), index=True),
    sa.Column("team_id", sa.ForeignKey("team.id")),
)
NOTES = sa.Table(
    "note",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("doc_id", sa.ForeignKey("doc.id"), nullable=False, index=True),
    sa.Column("number", sa.Integer, nullable=True),
    sa.Column("flag", sa.Boolean, nullable=True),
    sa.Column("uid", sa.Uuid, nullable=True),
)


class MappedTeam:
    id: Any
    name: Any


class MappedNote:
    number: Any


class MappedDoc:
    team: Any
    tags: Any
    notes: Any


MAPPED = registry(metadata=METADATA)
MAPPED.map_imperatively(MappedTeam, TEAMS)
MAPPED.map_imperatively(MappedNote, NOTES)
MAPPED.map_imperatively(
    MappedDoc,
    TABLE,
    properties={
        "team": relationship(MappedTeam),
        "tags": relationship(MappedTeam, secondary=TAGS),
        "notes": relationship(MappedNote),
    },
)
COLUMNS = {
    **{name: TABLE.c[name] for name in SCALARS if name != "team"},
    # Through relationships of mapped classes, and through tables alone.
    "team": related(MappedDoc.team, MappedTeam.name),
    "readers": related(MappedDoc.tags),
    "labels": related(
        TABLE, TEAMS.c.name, TEAMS.c.id == TAGS.c.team_id, TAGS.c.doc_id == TABLE.c.id
    ),
    "numbers": related(MappedDoc.notes, MappedNote.number),
    "flags": related(TABLE, NOTES.c.flag, NOTES.c.doc_id == TABLE.c.id),
    "uids": related(TABLE, NOTES.c.uid, NOTES.c.doc_id == TABLE.c.id),
}
AS_TEXT = ("owner", "uid", "readers", "uids")
SCHEMA = django_orm.model_schema(
    Doc,
    kind="doc",
    attributes={
        **{name: name for name in SCALARS},
        "team": "team__name",
        "readers": "tags",
        "labels": "tags__name",
        "numbers": "notes__number",
        "flags": "notes__flag",
        "uids": "notes__uid",
    },
    identifier="pk",
    text=AS_TEXT,
    absent=("gone",),
)
SA_SCHEMA = sqlalchemy_adapter.columns_schema(
    COLUMNS, kind="doc", identifier=TABLE.c.id, text=AS_TEXT, absent=("gone",)
)


def renamed(predicate: Predicate, schema: ResourceSchema) -> Predicate:
    """The same condition on the columns that another schema of these documents names."""

    if isinstance(predicate, AllTests | AnyTest):
        return type(predicate)(tuple(renamed(part, schema) for part in predicate.parts))
    if isinstance(predicate, FieldTest) and predicate.attribute is not None:
        return replace(predicate, field=schema.attributes[predicate.attribute])
    return predicate


def as_resource(row: Any) -> Resource:
    tags, notes = list(row.tags.all()), list(row.notes.all())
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
            "team": None if row.team is None else row.team.name,
            "readers": [str(tag.pk) for tag in tags],
            "labels": [tag.name for tag in tags],
            "numbers": [note.number for note in notes if note.number is not None],
            "flags": [note.flag for note in notes if note.flag is not None],
            "uids": [str(note.uid) for note in notes if note.uid is not None],
        },
    )


@dataclass
class Database:
    """The same documents for Django and for SQLAlchemy, and as resources."""

    model: Any
    schema: ResourceSchema
    engine: Any
    sa_schema: sqlalchemy_adapter.ColumnsSchema
    resources: list[tuple[int, Resource]]

    def allowed(self, engine: AuthorizationEngine, subject: Subject, action: str, **options: Any):
        return {
            pk
            for pk, resource in self.resources
            if engine.authorize(subject, action, resource, **options).allowed
        }

    def django(self, rows: ResourceFilter) -> set[int]:
        found = django_orm.filter_queryset(self.model.objects.all(), rows)
        return set(found.values_list("pk", flat=True))

    def sqlalchemy(self, rows: ResourceFilter, *, negate: bool = False) -> set[int]:
        statement = sa.select(self.sa_schema.columns[sqlalchemy_adapter.IDENTIFIER])
        rows = replace(
            rows, schema=self.sa_schema, predicate=renamed(rows.predicate, self.sa_schema)
        )
        if negate:
            statement = statement.where(sa.not_(sqlalchemy_adapter.where_clause(rows)))
        else:
            statement = sqlalchemy_adapter.filter_select(statement, rows)
        with self.engine.connect() as reader:
            return set(reader.execute(statement).scalars())


@contextmanager
def tables(*made: Any) -> Iterator[None]:
    """The tables of these models, for as long as they are needed."""

    with connection.schema_editor() as editor:
        for model in made:
            editor.create_model(model)
    yield
    with connection.schema_editor() as editor:
        for model in reversed(made):
            editor.delete_model(model)


def fill() -> None:
    rng = random.Random(7)
    Team.objects.bulk_create(
        Team(pk=number, name=name)
        for number, name in enumerate(["a", "b", "A", "", "42", "a", "á", "a "], start=1)
    )
    Doc.objects.bulk_create(
        Doc(
            s1=rng.choice([*STRINGS, None, None]),
            s2=rng.choice(STRINGS),
            i1=rng.choice([*SHORT, None, None]),
            i2=rng.choice(INTEGERS),
            b1=rng.choice([True, False, None]),
            owner=rng.choice([*INTEGERS, None]),
            uid=rng.choice([*UUIDS, None]),
            tenant=rng.choice(["a", "b", "", "A", None]),
            team_id=rng.choice([1, 2, 3, 4, 5, 7, 8, None]),
        )
        for _ in range(260)
    )
    for row in Doc.objects.order_by("pk"):
        row.tags.set(rng.sample(range(1, 9), rng.choice([0, 0, 1, 1, 2, 3])))
        Note.objects.bulk_create(
            Note(
                doc=row,
                number=rng.choice([*SHORT, None]),
                flag=rng.choice([True, False, None]),
                uid=rng.choice([*UUIDS, None]),
            )
            for _ in range(rng.choice([0, 0, 1, 1, 2, 3]))
        )


SCALAR_COLUMNS = [name for name in SCALARS if name != "team"]


@contextmanager
def in_related_rows(engine: Any) -> Iterator[Database]:
    """What a document has a list of is in rows of its own."""

    with tables(Team, Doc, Note):
        fill()
        METADATA.create_all(engine)
        with engine.begin() as writer:
            writer.execute(TEAMS.insert(), list(Team.objects.values("id", "name")))
            writer.execute(
                TABLE.insert(), list(Doc.objects.values("id", "team_id", *SCALAR_COLUMNS))
            )
            tagged = Doc.tags.through.objects.values("doc_id", "team_id")
            writer.execute(TAGS.insert(), list(tagged))
            writer.execute(
                NOTES.insert(),
                list(Note.objects.values("id", "doc_id", "number", "flag", "uid")),
            )
        resources = [(row.pk, as_resource(row)) for row in Doc.objects.order_by("pk")]
        yield Database(Doc, SCHEMA, engine, SA_SCHEMA, resources)
        METADATA.drop_all(engine)


@contextmanager
def in_arrays(engine: Any) -> Iterator[Database]:
    """The same lists in arrays, or no list at all in some documents."""

    from django.contrib.postgres.fields import ArrayField

    class Flat(Columns):
        team = models.CharField(max_length=2, null=True)
        readers = ArrayField(models.BigIntegerField(), null=True)
        labels = ArrayField(models.CharField(max_length=2), null=True)
        numbers = ArrayField(models.IntegerField(), null=True)
        flags = ArrayField(models.BooleanField(), null=True)
        uids = ArrayField(models.UUIDField(), null=True)

        class Meta:
            app_label = "filtering_tests"

    names: dict[str, Any] = {"identifier": "pk", "text": AS_TEXT, "absent": ("gone",)}
    schema = django_orm.model_schema(Flat, kind="doc", attributes=ATTRIBUTES, **names)
    rng = random.Random(8)
    with tables(Flat):
        with tables(Team, Doc, Note):
            fill()
            for row in Doc.objects.order_by("pk"):
                lists = dict(as_resource(row).attributes)
                Flat.objects.create(
                    pk=row.pk,
                    team=lists["team"],
                    **{name: getattr(row, name) for name in SCALAR_COLUMNS},
                    **{
                        name: None
                        if rng.random() < 0.15
                        # One of them twice, in another order.
                        else [*reversed(lists[name]), *lists[name][:1]]
                        for name in LISTS
                    },
                )
        resources = [
            (row.pk, django_orm.model_resource(row, schema)) for row in Flat.objects.all()
        ]
        # What SQLAlchemy itself finds in the database.
        table = sa.Table(Flat._meta.db_table, sa.MetaData(), autoload_with=engine)
        columns = {name: table.c[name] for name in ATTRIBUTES}
        names["identifier"] = table.c.id
        sa_schema = sqlalchemy_adapter.columns_schema(columns, kind="doc", **names)
        assert sa_schema.attributes == schema.attributes
        yield Database(Flat, schema, engine, sa_schema, resources)


ARRAYS = [in_arrays] if connection.vendor == "postgresql" else []


@pytest.fixture(scope="module", params=[in_related_rows, *ARRAYS])
def database(request: pytest.FixtureRequest, sqlalchemy_url: str) -> Iterator[Database]:
    # pytest-django, where it is installed, blocks the database by default.
    blocked = request.config.pluginmanager.hasplugin("django")
    allowed = request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext()
    engine = sa.create_engine(sqlalchemy_url)
    with allowed, request.param(engine) as store:
        yield store
    engine.dispose()


# -- the two schema readers agree ---------------------------------------------


def test_both_adapters_read_the_same_schema() -> None:
    for part in ("kind", "identifier", "absent"):
        assert getattr(SA_SCHEMA, part) == getattr(SCHEMA, part)
    assert SA_SCHEMA.attributes.keys() == SCHEMA.attributes.keys()
    for name, field in SA_SCHEMA.attributes.items():
        in_django = SCHEMA.attributes[name]
        if name in LISTS or name == "team":
            # Another way to say where related rows are.
            in_django = replace(in_django, column=field.column)
        assert field == in_django
    assert SCHEMA.attributes["owner"] == ResourceField("owner", FieldType.INTEGER_TEXT, True)
    assert SCHEMA.attributes["uid"] == ResourceField("uid", FieldType.UUID_TEXT, True)
    assert SCHEMA.attributes["s2"] == ResourceField("s2", FieldType.STRING, False)
    assert SCHEMA.attributes["b1"] == ResourceField("b1", FieldType.BOOLEAN, True)
    assert SCHEMA.attributes["team"] == ResourceField("team__name", FieldType.STRING, True)
    assert [SCHEMA.attributes[name] for name in LISTS] == [
        ResourceField("tags__pk", FieldType.INTEGER_TEXT, False, many=True),
        ResourceField("tags__name", FieldType.STRING, False, many=True),
        ResourceField("notes__number", FieldType.INTEGER, False, many=True),
        ResourceField("notes__flag", FieldType.BOOLEAN, False, many=True),
        ResourceField("notes__uid", FieldType.UUID_TEXT, False, many=True),
    ]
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
        joined = models.ForeignObject(
            Doc, models.CASCADE, from_fields=["loud"], to_fields=["s1"], related_name="+"
        )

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
        django_orm.model_schema(Odd, kind="odd", attributes=["joined"])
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
    with pytest.raises(ValueError, match="UUID column"):
        sqlalchemy_adapter.columns_schema({"raw": TABLE.c.raw_uid}, kind="doc")
    with pytest.raises(ValueError, match="not an integer or UUID"):
        sqlalchemy_adapter.columns_schema({"s1": TABLE.c.s1}, kind="doc", text=["s1"])
    by_name = sqlalchemy_adapter.columns_schema(
        {"s1": TABLE.c.s1}, kind="doc", identifier=TABLE.c.s2
    )
    assert by_name.identifier == ResourceField("s2", FieldType.STRING, False)


# -- every operator, with and without nulls -----------------------------------

I1 = SCHEMA.attributes["i1"]
S1 = SCHEMA.attributes["s1"]
TEAM = SCHEMA.attributes["team"]
LABELS = SCHEMA.attributes["labels"]
NUMBERS = SCHEMA.attributes["numbers"]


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
            "overlaps": lambda: bool(set(value) & set(target)),  # type: ignore[call-overload]
            "disjoint": lambda: not set(value) & set(target),  # type: ignore[call-overload]
            "within": lambda: set(value) <= set(target),  # type: ignore[call-overload]
            "beyond": lambda: not set(value) <= set(target),  # type: ignore[call-overload]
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
        # More than the column has bits for.
        ("eq", 2**40),
        ("ne", 2**40),
        ("in", (1, 2**40)),
        ("not_in", (1, -(2**40))),
        ("gt", -(2**40)),
        ("lte", 2**40),
    )
] + [
    FieldTest("s1", S1, "eq", "a", False),
    FieldTest("s1", S1, "ne", "", True),
    FieldTest("s1", S1, "in", ("a", "A", ""), True),
    *(
        FieldTest("s1", S1, operator, value, False)
        for operator, value in (
            ("eq", "42nd"),
            ("ne", "42nd"),
            ("in", ("42nd", "a")),
            ("not_in", ("42nd", "a")),
        )
    ),
    FieldTest("i1", I1, "any", None, False),
    FieldTest("i1", I1, "none", None, True),
    *(
        FieldTest("team", TEAM, operator, value, matches_null)
        for matches_null in (False, True)
        for operator, value in (
            ("eq", "a"),
            ("ne", "a"),
            ("eq", "42nd"),
            ("in", ("a", "", "x", "42nd")),
            ("not_in", ("a", "")),
            ("in", ()),
            ("not_in", ()),
        )
    ),
    FieldTest("team", TEAM, "any", None, False),
    FieldTest("team", TEAM, "none", None, True),
    *(
        FieldTest(name, field, operator, values, False)
        for operator in ("overlaps", "disjoint", "within", "beyond")
        for name, field, values in (
            ("labels", LABELS, ("a", "", "x")),
            ("labels", LABELS, ("a", "b", "A", "", "42")),
            ("labels", LABELS, ("a", "b", "A", "", "42", "á", "a ")),
            ("labels", LABELS, ("a", "b", "A", "", "42nd")),
            ("labels", LABELS, ("42nd",)),
            ("labels", LABELS, ()),
            ("numbers", NUMBERS, (1, 2, 42)),
            ("numbers", NUMBERS, (-2,)),
            ("numbers", NUMBERS, (1, 2, 2**40)),
        )
    ),
]
# Related rows are a list always, but an array may be a null.
NO_LISTS = [
    FieldTest("labels", LABELS, "any", None, False),
    FieldTest("labels", LABELS, "none", None, True),
    *(replace(test, matches_null=True) for test in TESTS if test.attribute in LISTS),
]


@pytest.mark.parametrize(
    "test",
    TESTS + NO_LISTS if ARRAYS else TESTS,
    ids=lambda test: f"{test.attribute}-{test.operator}-{test.matches_null}",
)
def test_each_operator_selects_the_same_rows_in_both_databases(
    database: Database, test: FieldTest
) -> None:
    if test in NO_LISTS and database.model is Doc:
        pytest.skip("related rows are always a list")
    rows = ResourceFilter(database.schema, "read", renamed(test, database.schema))
    expected = expected_rows(database, test)
    everything = {pk for pk, _ in database.resources}

    assert database.django(rows) == expected
    assert database.sqlalchemy(rows) == expected
    assert {pk for pk, resource in database.resources if rows.matches(resource)} == expected
    # Each test is true or false, never unknown: its negation is the other rows.
    assert database.sqlalchemy(rows, negate=True) == everything - expected
    negated = database.model.objects.exclude(django_orm.to_q(rows))
    assert set(negated.values_list("pk", flat=True)) == everything - expected


def test_combinations_and_constants(database: Database) -> None:
    low = FieldTest("i1", I1, "lt", 2, False)
    named = FieldTest("s1", S1, "in", ("a", "b"), True)
    everything = {pk for pk, _ in database.resources}

    for predicate in (AllTests((low, named)), AnyTest((low, named))):
        rows = ResourceFilter(database.schema, "read", predicate)
        expected = {pk for pk, resource in database.resources if rows.matches(resource)}
        assert 0 < len(expected) < len(everything)
        assert database.django(rows) == database.sqlalchemy(rows) == expected

    always = ResourceFilter(database.schema, "read", ALWAYS)
    never = ResourceFilter(database.schema, "read", NEVER)
    assert database.django(always) == database.sqlalchemy(always) == everything
    assert database.django(never) == database.sqlalchemy(never) == set()
    # In a larger condition too: Q() | other would be the other alone.
    one = Q(pk=min(everything))
    for combined, count in (
        (django_orm.to_q(always), len(everything)),
        (django_orm.to_q(always) | one, len(everything)),
        (django_orm.to_q(always) & one, 1),
        (~django_orm.to_q(always), 0),
        (django_orm.to_q(never), 0),
        (django_orm.to_q(never) | one, 1),
        (~django_orm.to_q(never), len(everything)),
    ):
        assert database.model.objects.filter(combined).count() == count
    # A filter narrows whatever queryset it is given.
    some = database.model.objects.filter(b1=True)
    assert set(django_orm.filter_queryset(some, always)) == set(some)


@pytest.mark.skipif(not ARRAYS, reason="only PostgreSQL has arrays")
def test_an_array_that_is_no_list_of_values_passes_no_test(database: Database) -> None:
    if database.model is Doc:
        pytest.skip("related rows are always a list")
    model, broken = database.model, range(1001, 1007)
    arrays = ("{NULL}", "{a,NULL}", "{NULL,b,a}", "{{a,b}}", "{{a},{x}}", "{{NULL}}")
    try:
        for pk, value in zip(broken, arrays, strict=True):
            row = model.objects.create(pk=pk, s2="", i2=0)
            with connection.cursor() as cursor:
                cursor.execute(
                    f"UPDATE {model._meta.db_table} SET labels = %s WHERE id = %s", [value, pk]
                )
            row.refresh_from_db()
            with pytest.raises(ValueError, match="'labels'"):
                django_orm.model_resource(row, database.schema)
        for test in (*TESTS, *NO_LISTS):
            if test.attribute == "labels":
                rows = ResourceFilter(database.schema, "read", renamed(test, database.schema))
                assert database.django(rows).isdisjoint(broken), test
                assert database.sqlalchemy(rows).isdisjoint(broken), test
    finally:
        model.objects.filter(pk__in=broken).delete()


def test_translators_check_their_arguments() -> None:
    unknown = ResourceFilter(SCHEMA, "read", FieldTest("i1", I1, "like", "x", False))

    with pytest.raises(TypeError, match="ResourceFilter"):
        django_orm.filter_queryset(Doc.objects.all(), ALWAYS)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ResourceFilter"):
        django_orm.to_q(ALWAYS)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ResourceFilter"):
        sqlalchemy_adapter.where_clause(ALWAYS)  # type: ignore[arg-type]
    with pytest.raises(FilterNotSupported, match="unknown filter operator"):
        django_orm.to_q(unknown)
    with pytest.raises(FilterNotSupported, match="unknown filter operator"):
        sqlalchemy_adapter.where_clause(replace(unknown, schema=SA_SCHEMA))
    # A schema that no adapter built does not know where its columns are.
    key = ResourceField("id", FieldType.INTEGER_TEXT)
    by_hand = ResourceSchema("doc", {"i1": I1}, identifier=key)
    rows = ResourceFilter(by_hand, "read", FieldTest("i1", I1, "eq", 1, False))
    with pytest.raises(TypeError, match="columns are required"):
        sqlalchemy_adapter.where_clause(rows)
    clause = sqlalchemy_adapter.where_clause(rows, {"i1": TABLE.c.i1})
    assert str(clause) == "doc.i1 = :param_1 AND doc.i1 IS NOT NULL"
    with pytest.raises(ValueError, match="no column for 'i1'"):
        sqlalchemy_adapter.where_clause(rows, {"i2": TABLE.c.i2})
    with pytest.raises(ValueError, match="not the one in the schema"):
        sqlalchemy_adapter.where_clause(rows, {"i1": TABLE.c.i2})
    # MySQL would find the number 1 for the text "1st".
    for described in (replace(I1, type=FieldType.STRING), replace(I1, many=True)):
        wrong = replace(rows, predicate=FieldTest("i1", described, "eq", "1st", False))
        with pytest.raises(ValueError, match="not the one in the schema"):
            sqlalchemy_adapter.where_clause(wrong, {"i1": TABLE.c.i1})
    by_id = replace(rows, predicate=FieldTest(None, key, "eq", 1, False))
    with pytest.raises(ValueError, match="no column for '<resource.id>'"):
        sqlalchemy_adapter.where_clause(by_id, {"i1": TABLE.c.i1})
    clause = sqlalchemy_adapter.where_clause(by_id, {sqlalchemy_adapter.IDENTIFIER: TABLE.c.id})
    assert str(clause).startswith("doc.id = ")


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
        rows = engine.resource_filter(subject, "read", database.schema)
        expected = database.allowed(engine, subject, "read")
        assert database.django(rows) == expected
        assert database.sqlalchemy(rows) == expected
    assert 0 < len(database.allowed(engine, owner, "read")) < 30
    assert len(database.allowed(engine, editor, "read")) > 30


def test_an_object_is_the_resource_that_a_list_takes_it_for(database: Database) -> None:
    """Of every type of column, from a row, from other rows and from arrays."""

    mapped: Any = MappedDoc
    if database.model is not Doc:
        table = database.sa_schema.columns["i1"].table
        mapped = type("MappedFlat", (), {})
        registry(metadata=table.metadata).map_imperatively(mapped, table)

    def as_told(resource: Resource) -> dict[str, Any]:
        lists = {
            # Which one comes first is not told.
            name: (type(value), sorted(set(value), key=repr))
            for name, value in resource.attributes.items()
            if name in LISTS and value is not None
        }
        return {"kind": resource.kind, "id": resource.identifier, **resource.attributes, **lists}

    def typed(told: dict[str, Any]) -> dict[str, Any]:
        return {name: (type(value), value) for name, value in told.items()}

    with Session(database.engine) as session:
        found = {held.id: held for held in session.scalars(sa.select(mapped))}
        assert found.keys() == {key for key, _ in database.resources}
        for key, resource in database.resources:
            made = sqlalchemy_adapter.object_resource(found[key], database.sa_schema)
            assert typed(as_told(made)) == typed(as_told(resource))


# -- random policies, subjects and contexts -----------------------------------


@settings(max_examples=250, deadline=None, suppress_health_check=list(HealthCheck))
@given(case=cases())
def test_the_filter_the_databases_and_the_engine_agree_on_every_row(
    database: Database, case: tuple[Any, ...]
) -> None:
    policies, subject, context, action_attributes, action = case
    engine = AuthorizationEngine(policies)
    options = {"context": context, "action_attributes": action_attributes}
    try:
        rows = engine.resource_filter(subject, action, database.schema, **options)
    except FilterNotSupported as error:
        # Refusing is always safe; a failed self-check would be a defect.
        assert "defect" not in str(error)
        return

    expected = database.allowed(engine, subject, action, **options)

    in_python = {pk for pk, resource in database.resources if rows.matches(resource)}
    assert in_python == expected, rows.describe()
    assert database.django(rows) == expected, rows.describe()
    assert database.sqlalchemy(rows) == expected, rows.describe()

"""A list shows what the policies allow, whatever else a database takes for the same text.

The engine compares text by its characters. A collation has rules of its own:
the default ones of MySQL and of MariaDB leave out case and accents, and most of
theirs the spaces at the end. SQLite and PostgreSQL do so in a column that
declares such a collation, and that is what the columns here do.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("django")
sa = pytest.importorskip("sqlalchemy")

from django.core.exceptions import FullResultSet  # noqa: E402
from django.db import connection, models  # noqa: E402
from django.db.models import F  # noqa: E402
from sqlalchemy.dialects import mysql, postgresql, sqlite  # noqa: E402
from sqlalchemy.engine.default import DefaultDialect  # noqa: E402
from sqlalchemy.orm import registry, relationship  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationEngine,
    Comparison,
    Literal,
    Not,
    ResourceAttribute,
    Subject,
)
from access_gate.abac import AttributeRef, AttributeSource  # noqa: E402
from access_gate.adapters import django_orm  # noqa: E402
from access_gate.adapters import sqlalchemy as sqlalchemy_adapter  # noqa: E402

R = ResourceAttribute
IN_MYSQL = connection.vendor == "mysql"
LOOSE = "utf8mb4_general_ci" if IN_MYSQL else "access_gate_loose"
# All but "b" and "" are the same to that collation.
TEXTS = ["a", "A", "á", "a ", "b", ""]


def loose(one: str, other: str) -> int:
    """For SQLite, what such a collation says of two texts."""

    def key(text: str) -> str:
        apart = unicodedata.normalize("NFD", text.rstrip(" ").lower())
        return "".join(letter for letter in apart if not unicodedata.combining(letter))

    left, right = key(one), key(other)
    return (left > right) - (left < right)


class Holder(models.Model):
    # Without accents, because a key is unique by its collation.
    code = models.CharField(max_length=5, primary_key=True, db_collation=LOOSE)

    class Meta:
        app_label = "filtering_tests"


class Label(models.Model):
    name = models.CharField(max_length=5, null=True, db_collation=LOOSE)

    class Meta:
        app_label = "filtering_tests"


class Item(models.Model):
    tenant = models.CharField(max_length=5, null=True, db_collation=LOOSE, db_index=True)
    plain = models.CharField(max_length=5, null=True)
    # No index: for one of such texts Django 4.2 asks PostgreSQL what it refuses.
    holder = models.ForeignKey(Holder, null=True, db_index=False, on_delete=models.CASCADE)
    main = models.ForeignKey(Label, null=True, on_delete=models.CASCADE, related_name="+")
    labels = models.ManyToManyField(Label)

    class Meta:
        app_label = "filtering_tests"


MODELS = (Holder, Label, Item)
PATHS = {
    "tenant": "tenant",
    "plain": "plain",
    "holder": "holder",
    "main": "main__name",
    "labels": "labels__name",
}
SCHEMA = django_orm.model_schema(Item, kind="item", attributes=PATHS)

METADATA = sa.MetaData()
LABELS = sa.Table(
    "loose_label",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("name", sa.String(5, collation=LOOSE)),
)
ITEMS = sa.Table(
    "loose_item",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("tenant", sa.String(5, collation=LOOSE), index=True),
    sa.Column("plain", sa.String(5)),
    sa.Column("holder_id", sa.String(5, collation=LOOSE)),
    sa.Column("main_id", sa.ForeignKey("loose_label.id")),
)
LABELLED = sa.Table(
    "loose_labelled",
    METADATA,
    sa.Column("item_id", sa.ForeignKey("loose_item.id")),
    sa.Column("label_id", sa.ForeignKey("loose_label.id")),
)


class MappedLabel:
    name: Any


class MappedItem:
    main: Any


MAPPED = registry(metadata=METADATA)
MAPPED.map_imperatively(MappedLabel, LABELS)
MAPPED.map_imperatively(MappedItem, ITEMS, properties={"main": relationship(MappedLabel)})
SA_SCHEMA = sqlalchemy_adapter.columns_schema(
    {
        "tenant": ITEMS.c.tenant,
        "plain": ITEMS.c.plain,
        "holder": ITEMS.c.holder_id,
        "main": sqlalchemy_adapter.related(MappedItem.main, MappedLabel.name),
        "labels": sqlalchemy_adapter.related(
            ITEMS,
            LABELS.c.name,
            LABELS.c.id == LABELLED.c.label_id,
            LABELLED.c.item_id == ITEMS.c.id,
        ),
    },
    kind="item",
)


def fill() -> None:
    for code in ("a", "b"):
        Holder.objects.create(code=code)
    labels = [Label.objects.create(name=name) for name in (*TEXTS, None)]
    for number, text in enumerate((*TEXTS, None)):
        item = Item.objects.create(
            tenant=text, plain=text, holder_id=[None, "a", "b"][number % 3], main=labels[number]
        )
        # Each item has the label of the same number, and those before or after it.
        item.labels.set(labels[number:] if number % 2 else labels[: number + 1])
    Item.objects.create()


@pytest.fixture(scope="module")
def engine(request: pytest.FixtureRequest, sqlalchemy_url: str) -> Iterator[Any]:
    """The same items for Django and for SQLAlchemy."""

    blocked = request.config.pluginmanager.hasplugin("django")
    engine = sa.create_engine(sqlalchemy_url)
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        connection.ensure_connection()
        if connection.vendor == "sqlite":
            connection.connection.create_collation(LOOSE, loose)
            sa.event.listen(
                engine, "connect", lambda opened, _: opened.create_collation(LOOSE, loose)
            )
        elif connection.vendor == "postgresql":
            with connection.cursor() as cursor:
                cursor.execute(
                    f"CREATE COLLATION {LOOSE} (provider = icu, deterministic = false, "
                    "locale = 'und-u-ka-shifted-ks-level1')"
                )
        with connection.schema_editor() as editor:
            for model in MODELS:
                editor.create_model(model)
        fill()
        METADATA.create_all(engine)
        with engine.begin() as writer:
            writer.execute(LABELS.insert(), list(Label.objects.values("id", "name")))
            columns = [column.name for column in ITEMS.columns]
            writer.execute(ITEMS.insert(), list(Item.objects.values(*columns)))
            labelled = Item.labels.through.objects.values("item_id", "label_id")
            writer.execute(LABELLED.insert(), list(labelled))
        yield engine
        METADATA.drop_all(engine)
        with connection.schema_editor() as editor:
            for model in reversed(MODELS):
                editor.delete_model(model)
        if connection.vendor == "postgresql":
            with connection.cursor() as cursor:
                cursor.execute(f"DROP COLLATION {LOOSE}")
    engine.dispose()


def authorizing(condition: Any) -> AuthorizationEngine:
    return AuthorizationEngine([AttributePolicy(condition, name="rule")])


ONE_TEXT = [
    lambda name: R(name).equals("a"),
    lambda name: R(name).equals("ab"),
    lambda name: R(name).not_equals("a"),
    lambda name: R(name).is_in(["a", "b"]),
    lambda name: R(name).is_in(["a", "A"]),
    lambda name: R(name).is_not_in(["á", ""]),
    lambda name: Not(R(name).is_in(["a "])),
]
SEVERAL = [
    lambda name: R(name).contains("a"),
    lambda name: R(name).does_not_contain("A"),
    lambda name: R(name).intersects(["á", "b"]),
    lambda name: R(name).subset_of(["a", "A"]),
    lambda name: R(name).subset_of(["a", "b", ""]),
    lambda name: Not(R(name).subset_of(["a", "A", "á"])),
    lambda name: R(name).superset_of(["a", "A", "á"]),
]


@pytest.mark.parametrize(
    "condition",
    [
        *(make(name) for name in ("tenant", "plain", "holder", "main") for make in ONE_TEXT),
        *(make("labels") for make in SEVERAL),
    ],
)
def test_a_list_has_the_rows_that_the_engine_allows(engine: Any, condition: Any) -> None:
    gate = authorizing(condition)
    allowed = {
        item.pk
        for item in Item.objects.all()
        if gate.authorize(Subject("1"), "read", django_orm.model_resource(item, SCHEMA)).allowed
    }

    rows = gate.resource_filter(Subject("1"), "read", SCHEMA)
    assert {item.pk for item in django_orm.filter_queryset(Item.objects.all(), rows)} == allowed
    others = Item.objects.exclude(django_orm.to_q(rows))
    assert {item.pk for item in others} == {item.pk for item in Item.objects.all()} - allowed

    rows = gate.resource_filter(Subject("1"), "read", SA_SCHEMA)
    statement = sqlalchemy_adapter.filter_select(sa.select(ITEMS.c.id), rows)
    others = sa.select(ITEMS.c.id).where(sa.not_(sqlalchemy_adapter.where_clause(rows)))
    with engine.connect() as reader:
        assert set(reader.execute(statement).scalars()) == allowed
        everything = set(reader.execute(sa.select(ITEMS.c.id)).scalars())
        assert set(reader.execute(others).scalars()) == everything - allowed


def test_the_collation_is_as_loose_as_these_tests_take_it_to_be(engine: Any) -> None:
    """Or they would show nothing."""

    assert Item.objects.filter(tenant="a").count() == 4
    with engine.connect() as reader:
        statement = sa.select(sa.func.count()).where(ITEMS.c.tenant == "a")
        assert reader.execute(statement).scalar_one() == 4


def test_a_list_of_one_object_has_all_the_texts(engine: Any) -> None:
    """DISTINCT has one of those that the collation takes for the same."""

    last = Item.objects.get(main__name=None, main__isnull=False)

    held = django_orm.model_resource(last, SCHEMA).attributes["labels"]
    assert sorted(held) == sorted(TEXTS)  # type: ignore[call-overload]


def test_a_text_that_identifies_a_resource(engine: Any) -> None:
    holders = django_orm.model_schema(Holder, kind="holder", attributes=[], identifier="pk")
    items = sqlalchemy_adapter.columns_schema({}, kind="item", identifier=ITEMS.c.tenant)
    this = AttributeRef(AttributeSource.RESOURCE, "id")

    for code, with_that_key in (("a", 1), ("A", 0), ("b", 1)):
        gate = authorizing(Comparison(this, "eq", Literal(code)))
        rows = gate.resource_filter(Subject("1"), "read", holders)
        assert django_orm.filter_queryset(Holder.objects.all(), rows).count() == with_that_key
        rows = gate.resource_filter(Subject("1"), "read", items)
        statement = sqlalchemy_adapter.filter_select(sa.select(ITEMS.c.tenant), rows)
        with engine.connect() as reader:
            assert reader.execute(statement).scalars().all() == [code]


def test_each_request_has_its_own_texts(engine: Any) -> None:
    """SQLAlchemy writes a statement once, and takes the values from the next one like it."""

    written: dict[Any, Any] = {}
    for one, other in zip(TEXTS, [*TEXTS[1:], TEXTS[0]], strict=True):
        for condition, expected in (
            (R("tenant").equals(one), {one}),
            (R("tenant").is_in([one, other]), {one, other}),
            (R("tenant").not_equals(one), {None, *TEXTS} - {one}),
            (R("tenant").is_not_in([one, other]), {None, *TEXTS} - {one, other}),
        ):
            rows = authorizing(condition).resource_filter(Subject("1"), "read", SA_SCHEMA)
            statement = sqlalchemy_adapter.filter_select(sa.select(ITEMS.c.tenant), rows)
            with engine.connect().execution_options(compiled_cache=written) as reader:
                assert set(reader.execute(statement).scalars()) == expected
    assert len(written) == 4


def test_an_index_finds_the_rows(engine: Any) -> None:
    gate = authorizing(R("tenant").is_in(["a", "b"]))
    rows = gate.resource_filter(Subject("1"), "read", SCHEMA)
    in_django = django_orm.filter_queryset(Item.objects.all(), rows)
    rows = gate.resource_filter(Subject("1"), "read", SA_SCHEMA)
    in_sqlalchemy = sqlalchemy_adapter.filter_select(sa.select(ITEMS.c.id), rows)

    if connection.vendor == "sqlite":
        assert re.search(r"INDEX filtering_tests_item_tenant.*\(tenant=\?\)", in_django.explain())
        sql = str(in_sqlalchemy.compile(engine, compile_kwargs={"literal_binds": True}))
        with engine.connect() as reader:
            plan = reader.exec_driver_sql(f"EXPLAIN QUERY PLAN {sql}").all()
        assert re.search(r"INDEX ix_loose_item_tenant \(tenant=\?\)", str(plan))
    else:
        # What a server does with so few rows says nothing: that the ordinary
        # comparison is there does.
        assert "tenant" in str(in_django.query)
        assert " IN (" in str(in_sqlalchemy.compile(engine))


@pytest.mark.skipif(connection.vendor != "postgresql", reason="only PostgreSQL has arrays")
def test_an_array_of_texts_with_a_collation(engine: Any) -> None:
    from django.contrib.postgres.fields import ArrayField

    class LooseTags(models.Model):
        tags = ArrayField(models.CharField(max_length=5, db_collation=LOOSE), null=True)

        class Meta:
            app_label = "filtering_tests"

    schema = django_orm.model_schema(LooseTags, kind="tagged", attributes={"labels": "tags"})
    text = sa.String(5, collation=LOOSE)
    table = sa.Table(
        LooseTags._meta.db_table,
        sa.MetaData(),
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("tags", postgresql.ARRAY(text)),
    )
    sa_schema = sqlalchemy_adapter.columns_schema({"labels": table.c.tags}, kind="tagged")
    with connection.schema_editor() as editor:
        editor.create_model(LooseTags)
    try:
        for tags in (["a"], ["A"], ["a", "A", "á"], ["b", "a "], [""], [], None):
            LooseTags.objects.create(tags=tags)
        assert LooseTags.objects.filter(tags__contains=["a"]).count() == 4
        for make in SEVERAL:
            gate = authorizing(make("labels"))
            allowed = {
                row.pk
                for row in LooseTags.objects.all()
                if gate.authorize(
                    Subject("1"), "read", django_orm.model_resource(row, schema)
                ).allowed
            }
            rows = gate.resource_filter(Subject("1"), "read", schema)
            found = django_orm.filter_queryset(LooseTags.objects.all(), rows)
            assert {row.pk for row in found} == allowed
            rows = gate.resource_filter(Subject("1"), "read", sa_schema)
            statement = sqlalchemy_adapter.filter_select(sa.select(table.c.id), rows)
            with engine.connect() as reader:
                assert set(reader.execute(statement).scalars()) == allowed
        with connection.cursor() as cursor:
            cursor.execute(f"CREATE INDEX loose_tags ON {table} USING gin (tags)")
            cursor.execute("SET enable_seqscan = off")
        shared = authorizing(SEVERAL[0]("labels"))
        rows = shared.resource_filter(Subject("1"), "read", schema)
        assert "loose_tags" in django_orm.filter_queryset(LooseTags.objects.all(), rows).explain()
        rows = shared.resource_filter(Subject("1"), "read", sa_schema)
        asked = sqlalchemy_adapter.filter_select(sa.select(table.c.id), rows).compile(engine)
        # Some drivers take the values by name, and others in their order.
        order: Any = asked.positiontup
        values = asked.params if order is None else tuple(asked.params[name] for name in order)
        with engine.connect() as reader:
            reader.exec_driver_sql("SET LOCAL enable_seqscan = off")
            plan = reader.exec_driver_sql(f"EXPLAIN {asked}", values).scalars().all()
        assert "loose_tags" in "".join(plan)
    finally:
        with connection.schema_editor() as editor:
            editor.delete_model(LooseTags)
        with connection.cursor() as cursor:
            cursor.execute("RESET enable_seqscan")


# -- what each database is asked, without one ----------------------------------


@pytest.mark.parametrize("dialect", [mysql.dialect(), mysql.dialect(is_mariadb=True)])
def test_sqlalchemy_asks_mysql_for_the_characters(dialect: Any) -> None:
    def asked(condition: Any) -> str:
        rows = authorizing(condition).resource_filter(Subject("1"), "read", SA_SCHEMA)
        clause = sqlalchemy_adapter.where_clause(rows)
        return str(clause.compile(dialect=dialect, compile_kwargs={"literal_binds": True}))

    characters = "hex(convert(loose_item.plain USING utf8mb4))"
    assert asked(R("plain").equals("é")) == (
        f"(loose_item.plain = 'é' AND {characters} IN ('C3A9')) AND loose_item.plain IS NOT NULL"
    )
    assert asked(R("plain").is_in(["é", "Z"])) == (
        f"(loose_item.plain IN ('Z', 'é') AND {characters} IN ('5A', 'C3A9')) "
        "AND loose_item.plain IS NOT NULL"
    )
    # A text too long for HEX() has none. It is not one of these all the same.
    assert asked(R("plain").not_equals("é")).startswith(
        f"(NOT (loose_item.plain = 'é' AND {characters} IN ('C3A9'))) AND "
    )


def test_django_asks_mysql_for_the_characters() -> None:
    compiler = SimpleNamespace(compile=lambda column: ("`plain`", ()))
    same = django_orm._SameText(F("plain"), values=("é", "Z"))

    assert same.as_sql(compiler, SimpleNamespace(vendor="mysql")) == (
        "(HEX(CONVERT(`plain` USING utf8mb4)) IN (%s, %s))",
        ("C3A9", "5A"),
    )


def test_what_other_databases_are_asked() -> None:
    rows = authorizing(R("plain").equals("a")).resource_filter(Subject("1"), "read", SA_SCHEMA)
    clause = sqlalchemy_adapter.where_clause(rows)
    asked = {
        dialect.name: str(
            clause.compile(dialect=dialect, compile_kwargs={"render_postcompile": True})
        )
        for dialect in (postgresql.psycopg.dialect(), sqlite.dialect(), DefaultDialect())
    }
    # Where more parentheses than needed are depends on the version of SQLAlchemy.
    assert {name: re.sub(r"[()]", "", sql) for name, sql in asked.items()} == {
        "postgresql": (
            "loose_item.plain = %plain_1s::VARCHAR AND CASE WHEN CASTloose_item.plain AS TEXT "
            'COLLATE "C" NOT IN %param_1_1s::VARCHAR THEN NULL ELSE 1 END IS NOT NULL '
            "AND loose_item.plain IS NOT NULL"
        ),
        "sqlite": (
            'loose_item.plain = ? AND loose_item.plain COLLATE "BINARY" IN ? '
            "AND loose_item.plain IS NOT NULL"
        ),
        "default": "loose_item.plain = :plain_1 AND loose_item.plain IS NOT NULL",
    }

    compiler = SimpleNamespace(compile=lambda column: ('"plain"', ()))
    same = django_orm._SameText(F("plain"), values=("a", "b"))
    for vendor, sql in (
        ("sqlite", '("plain" COLLATE BINARY IN (%s, %s))'),
        (
            "postgresql",
            '(CASE WHEN NOT ("plain"::text COLLATE "C" IN (%s, %s)) '
            "THEN NULL ELSE 1 END IS NOT NULL)",
        ),
    ):
        assert same.as_sql(compiler, SimpleNamespace(vendor=vendor)) == (sql, ("a", "b"))
    for vendor in ("oracle", "microsoft", "cockroachdb"):
        for more in (same, django_orm._Confirms(same)):
            with pytest.raises(FullResultSet):
                more.as_sql(compiler, SimpleNamespace(vendor=vendor))


class Loosened(models.Model):
    """Its table has a collation that the model does not declare."""

    name = models.CharField(max_length=9, null=True)

    class Meta:
        app_label = "filtering_tests"


def test_a_collation_that_nobody_declared(engine: Any) -> None:
    schema = django_orm.model_schema(Loosened, kind="user", attributes=["name"])
    table = Loosened._meta.db_table
    made = f"CREATE TABLE {table} (id INTEGER PRIMARY KEY, name VARCHAR(9) COLLATE {LOOSE})"
    loosened = sa.table(table, sa.column("id", sa.Integer), sa.column("name", sa.String(9)))
    sa_schema = sqlalchemy_adapter.columns_schema({"name": loosened.c.name}, kind="user")
    texts = [{"id": number, "name": text} for number, text in enumerate((*TEXTS, None), 1)]
    with connection.cursor() as cursor:
        cursor.execute(made)
    try:
        Loosened.objects.bulk_create(Loosened(**row) for row in texts)
        if connection.vendor == "sqlite":  # Each of the two has a database of its own.
            with engine.begin() as writer:
                writer.exec_driver_sql(made)
                writer.execute(sa.insert(loosened), texts)
        assert Loosened.objects.filter(name="a").count() == 4
        for make in ONE_TEXT:
            gate = authorizing(make("name"))
            allowed = {
                row.pk
                for row in Loosened.objects.all()
                if gate.authorize(
                    Subject("1"), "read", django_orm.model_resource(row, schema)
                ).allowed
            }
            rows = gate.resource_filter(Subject("1"), "read", schema)
            found = django_orm.filter_queryset(Loosened.objects.all(), rows)
            assert {row.pk for row in found} == allowed
            rows = gate.resource_filter(Subject("1"), "read", sa_schema)
            statement = sqlalchemy_adapter.filter_select(sa.select(loosened.c.id), rows)
            with engine.connect() as reader:
                assert set(reader.execute(statement).scalars()) == allowed
    finally:
        with connection.schema_editor() as editor:
            editor.delete_model(Loosened)


@pytest.mark.skipif(connection.vendor != "postgresql", reason="is about PostgreSQL's planner")
def test_the_second_comparison_does_not_change_an_estimate(engine: Any) -> None:
    rows = authorizing(R("name").equals("name 7")).resource_filter(
        Subject("1"), "read", django_orm.model_schema(Loosened, kind="user", attributes=["name"])
    )
    with connection.schema_editor() as editor:
        editor.create_model(Loosened)
    try:
        Loosened.objects.bulk_create(Loosened(name=f"name {n % 50}") for n in range(5_000))
        with connection.cursor() as cursor:
            cursor.execute(f"ANALYZE {Loosened._meta.db_table}")
        plan = django_orm.filter_queryset(Loosened.objects.all(), rows).explain()
        (estimate,) = re.findall(r"rows=(\d+)", plan)
        assert 90 <= int(estimate) <= 100
    finally:
        with connection.schema_editor() as editor:
            editor.delete_model(Loosened)

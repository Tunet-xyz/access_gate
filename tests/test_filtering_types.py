"""What a column of SQLAlchemy is can depend on a decorator, on the database, or on an enum.

A decorator may choose another type for a database, a variant does, and an
enumeration stores a name where its members have a value. A list must still have
the rows that the engine allows, and what cannot be compared is refused when the
schema is made.
"""

from __future__ import annotations

import base64
import enum
import itertools
import secrets
import uuid
from collections.abc import Iterator, Mapping
from typing import Any

import pytest

sa = pytest.importorskip("sqlalchemy")

from sqlalchemy.dialects import mysql, postgresql, sqlite  # noqa: E402
from sqlalchemy.orm import registry, relationship  # noqa: E402
from sqlalchemy.types import TypeDecorator, UserDefinedType  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationEngine,
    FieldType,
    Not,
    ResourceAttribute,
    ResourceField,
    ResourceSchema,
    Subject,
)
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    IDENTIFIER,
    ColumnsSchema,
    columns_schema,
    filter_select,
    related,
    where_clause,
)

R = ResourceAttribute


class Status(str, enum.Enum):
    DRAFT = "draft"
    PUBLISHED = "published"
    SECRET = "secret"


class State(enum.Enum):
    """The same without being text, as in SQLAlchemy's own examples."""

    DRAFT = "draft"
    PUBLISHED = "published"
    SECRET = "secret"


class AutoString(TypeDecorator[str]):
    """The type that SQLModel gives every text."""

    impl = sa.String
    cache_ok = True

    def load_dialect_impl(self, dialect: Any) -> Any:
        if self.impl.length is None and dialect.name in {"mysql", "mariadb"}:  # type: ignore[union-attr]
            return dialect.type_descriptor(sa.String(255))
        return super().load_dialect_impl(dialect)


class Email(TypeDecorator[str]):
    """Text that ignores case, in whichever way the database can."""

    impl = sa.String(20)
    cache_ok = True

    def load_dialect_impl(self, dialect: Any) -> Any:
        if dialect.name == "postgresql":
            # SQLAlchemy 2.0.8 would make type_descriptor() of it a VARCHAR.
            return postgresql.CITEXT()
        if dialect.name == "sqlite":
            return dialect.type_descriptor(sa.String(20, collation="NOCASE"))
        return dialect.type_descriptor(mysql.VARCHAR(20, collation="utf8mb4_general_ci"))


class Level(TypeDecorator[int]):
    impl = sa.SmallInteger
    cache_ok = True


class Flag(TypeDecorator[bool]):
    impl = sa.Boolean
    cache_ok = True


class Key(TypeDecorator[uuid.UUID]):
    impl = sa.Uuid
    cache_ok = True


class Guid(TypeDecorator[uuid.UUID]):
    """A UUID as FastAPI Users has it: as a text where the database has no type for one."""

    impl = sa.CHAR
    cache_ok = True

    def load_dialect_impl(self, dialect: Any) -> Any:
        kind = postgresql.UUID() if dialect.name == "postgresql" else sa.CHAR(36)
        return dialect.type_descriptor(kind)

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        return None if value is None else str(value)

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return value if value is None or isinstance(value, uuid.UUID) else uuid.UUID(value)


class Packed(TypeDecorator[uuid.UUID]):
    """Its bytes, as SQLAlchemy-Utils and Advanced Alchemy store it."""

    impl = sa.LargeBinary(16)
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        return None if value is None else value.bytes

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return None if value is None else uuid.UUID(bytes=value)


class Spelled(TypeDecorator[str]):
    """A UUID of which objects have the text, whichever they are given."""

    impl = sa.Uuid
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        return None if value is None else uuid.UUID(str(value))

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return None if value is None else str(value)


VARIED = (
    sa.String(20)
    .with_variant(postgresql.CITEXT(), "postgresql")
    .with_variant(sa.String(20, collation="NOCASE"), "sqlite")
    .with_variant(mysql.VARCHAR(20, collation="utf8mb4_general_ci"), "mysql", "mariadb")
)
METADATA = sa.MetaData()
TYPED = sa.Table(
    "typed",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("plain", AutoString),
    sa.Column("short", AutoString(4)),
    sa.Column("email", Email),
    sa.Column("varied", VARIED),
    sa.Column("long", sa.Text().with_variant(mysql.LONGTEXT(), "mysql", "mariadb")),
    sa.Column("status", sa.Enum(Status)),
    sa.Column("state", sa.Enum(State)),
    sa.Column(
        "by_value",
        sa.Enum(Status, name="by_value", values_callable=lambda kind: [one.value for one in kind]),
    ),
    # Three texts that the default collations of MySQL and MariaDB take for one.
    sa.Column("word", sa.Enum("a", "A", "á", name="word", native_enum=False, length=5)),
    sa.Column("level", Level),
    sa.Column("number", sa.BigInteger().with_variant(sa.Integer, "sqlite")),
    sa.Column("flag", Flag),
    sa.Column("key", Key),
    sa.Column("guid", Guid),
    sa.Column("packed", Packed),
    sa.Column("text_key", sa.Uuid(as_uuid=False)),
    sa.Column("spelled", Spelled),
)
NOTES = sa.Table(
    "typed_note",
    METADATA,
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("typed_id", sa.ForeignKey("typed.id"), nullable=False),
    sa.Column("status", sa.Enum(Status), nullable=False),
    sa.Column("word", sa.Enum("a", "A", "á", name="word", native_enum=False, length=5)),
    sa.Column("guid", Guid),
    sa.Column("text_key", sa.Uuid(as_uuid=False)),
)
TEXTS = ("plain", "short", "email", "varied", "long")
ENUMS = ("status", "state", "by_value")
UUIDS = ("key", "guid", "packed", "text_key", "spelled")
KEYS = [uuid.UUID(int=0), uuid.UUID(int=1), uuid.UUID("abcdefab-0000-4000-8000-00000000000a")]


class Typed:
    notes: Any


class Note:
    typed: Any


MAPPED = registry(metadata=METADATA)
MAPPED.map_imperatively(Typed, TYPED, properties={"notes": relationship(Note)})
MAPPED.map_imperatively(Note, NOTES, properties={"typed": relationship(Typed, viewonly=True)})
SCHEMA = columns_schema(
    {
        **{column.name: column for column in TYPED.columns if column.name != "id"},
        "statuses": related(TYPED, NOTES.c.status, NOTES.c.typed_id == TYPED.c.id),
        "guids": related(TYPED, NOTES.c.guid, NOTES.c.typed_id == TYPED.c.id),
        "text_keys": related(TYPED, NOTES.c.text_key, NOTES.c.typed_id == TYPED.c.id),
    },
    kind="typed",
    text=[*UUIDS, "guids", "text_keys"],
    identifier=TYPED.c.id,
)
# Of a note, what the row that it belongs to has.
OF_NOTES = columns_schema(
    {
        "state": related(Note.typed, Typed.state),  # type: ignore[attr-defined]
        "varied": related(Note.typed, Typed.varied),  # type: ignore[attr-defined]
        **{name: related(Note.typed, getattr(Typed, name)) for name in UUIDS},
    },
    kind="note",
    text=UUIDS,
    identifier=NOTES.c.id,
)


def typed_rows() -> list[dict[str, Any]]:
    texts = ["a", "A", "abcd", "b", "", None]
    return [
        {
            "id": number,
            **dict.fromkeys(TEXTS, texts[number % 6]),
            "status": [*Status, None][number % 4],
            "state": [*State, None][number % 4],
            "by_value": [*Status, None][number % 4],
            "word": ["a", "A", "á", None][number % 4],
            "level": [1, 2, -3, None][number % 4],
            "number": [1, 2, 2**31 - 1, None][number % 4],
            "flag": [True, False, None][number % 3],
            **{
                name: key if key is None or name in {"key", "guid", "packed"} else str(key)
                for key in [[*KEYS, None][number % 4]]
                for name in UUIDS
            },
        }
        for number in range(1, 13)
    ]


@pytest.fixture(scope="module")
def engine(sqlalchemy_url: str) -> Iterator[Any]:
    engine = sa.create_engine(sqlalchemy_url)
    if engine.dialect.name == "postgresql":
        with engine.begin() as writer:
            writer.execute(sa.text("CREATE EXTENSION IF NOT EXISTS citext"))
        engine.dispose()
    if engine.driver == "psycopg":
        types = pytest.importorskip("psycopg.types")

        @sa.event.listens_for(engine, "connect")
        def knows_citext(opened: Any, _: Any) -> None:
            # Without it a CITEXT[] is read as text, and made a list of letters.
            types.TypeInfo.fetch(opened, "citext").register(opened)

    METADATA.create_all(engine)
    with engine.begin() as writer:
        writer.execute(TYPED.insert(), typed_rows())
        writer.execute(
            NOTES.insert(),
            [
                {
                    "typed_id": row,
                    "status": status,
                    "guid": KEYS[place],
                    "text_key": str(KEYS[place]),
                }
                for row in range(1, 9)
                for place, status in enumerate(Status)
                if row & (1 << place)
            ],
        )
    yield engine
    METADATA.drop_all(engine)
    engine.dispose()


def rows_of(reader: Any) -> dict[int, dict[str, Any]]:
    """What an application reads, with the notes of each row."""

    found = {row["id"]: dict(row) for row in reader.execute(sa.select(TYPED)).mappings()}
    for row in found.values():
        row |= {"statuses": [], "guids": [], "text_keys": []}
    for note in reader.execute(sa.select(NOTES)).mappings():
        for each, name in (("status", "statuses"), ("guid", "guids"), ("text_key", "text_keys")):
            found[note["typed_id"]][name].append(note[each])
    return found


def authorizing(condition: Any) -> AuthorizationEngine:
    return AuthorizationEngine([AttributePolicy(condition, name="rule")])


def agrees(
    engine: Any,
    condition: Any,
    schema: ColumnsSchema,
    stored: Mapping[int, Mapping[str, Any]],
    key: Any,
) -> set[int]:
    """The rows of the list, which are those that the engine allows and no others."""

    gate = authorizing(condition)
    allowed = {
        identifier
        for identifier, row in stored.items()
        if gate.authorize(Subject("1"), "read", schema.resource(row, identifier)).allowed
    }
    rows = gate.resource_filter(Subject("1"), "read", schema)
    with engine.connect() as reader:
        assert set(reader.execute(filter_select(sa.select(key), rows)).scalars()) == allowed
        others = sa.select(key).where(sa.not_(where_clause(rows)))
        assert set(reader.execute(others).scalars()) == stored.keys() - allowed
    return allowed


OF_A_TEXT = [
    lambda name: R(name).equals("a"),
    lambda name: R(name).equals("A"),
    # The column "short" has what this begins with.
    lambda name: R(name).equals("abcdef"),
    lambda name: R(name).not_equals("a"),
    lambda name: R(name).is_in(["a", "b", "abcdef"]),
    lambda name: R(name).is_not_in(["A", ""]),
    lambda name: Not(R(name).is_in(["B"])),
]
OF_AN_ENUM = [
    lambda name: R(name).equals("draft"),
    lambda name: R(name).equals(Status.PUBLISHED),
    # What the column stores, and not the value of a member.
    lambda name: R(name).equals("DRAFT"),
    lambda name: R(name).not_equals("DRAFT"),
    lambda name: R(name).not_equals("secret"),
    lambda name: R(name).is_in(["draft", "secret", "another"]),
    lambda name: R(name).is_not_in(["draft", "published", "secret"]),
    lambda name: Not(R(name).is_in(["draft", "published"])),
]
OF_A_UUID = [
    lambda name: R(name).equals(str(KEYS[2])),
    # None of these is what str() gives of a UUID.
    lambda name: R(name).equals(str(KEYS[2]).upper()),
    lambda name: R(name).equals(KEYS[2].hex),
    lambda name: R(name).not_equals(str(KEYS[2]).upper()),
    lambda name: R(name).not_equals(str(KEYS[2])),
    lambda name: R(name).is_in([str(KEYS[0]), str(KEYS[2]), "a"]),
    lambda name: R(name).is_not_in([str(KEYS[0]), str(KEYS[2])]),
    lambda name: Not(R(name).is_in([str(KEYS[1])])),
    lambda name: R(name).equals(None),
    lambda name: R(name).exists(),
]
OF_OTHERS = [
    *(R("word").equals(word) for word in ("a", "A", "á", "b")),
    R("word").not_equals("a"),
    R("word").is_in(["a", "á"]),
    R("word").is_not_in(["A"]),
    *(
        make(R(name))
        for name in ("level", "number")
        for make in (
            lambda ref: ref.equals(2),
            lambda ref: ref.not_equals(2),
            lambda ref: ref.is_in([1, 70_000, 2**40]),
            lambda ref: ref.is_not_in([1, 2**40]),
            lambda ref: ref.less_than(2),
            lambda ref: ref.greater_than(-(2**40)),
        )
    ),
    R("flag").equals(True),
    R("flag").not_equals(True),
    *(
        make(R(name))
        for name in ("guids", "text_keys")
        for make in (
            lambda ref: ref.contains(str(KEYS[2])),
            lambda ref: ref.contains(str(KEYS[2]).upper()),
            lambda ref: ref.does_not_contain(str(KEYS[2])),
            lambda ref: ref.subset_of([str(KEYS[0]), str(KEYS[2]), "a"]),
            lambda ref: Not(ref.subset_of([str(KEYS[0]), str(KEYS[2])])),
        )
    ),
    R("statuses").contains("draft"),
    R("statuses").does_not_contain("draft"),
    R("statuses").contains("DRAFT"),
    R("statuses").intersects(["published", "secret", "another"]),
    R("statuses").subset_of(["draft", "published"]),
    Not(R("statuses").subset_of(["draft", "published"])),
    R("statuses").subset_of([]),
    R("statuses").superset_of(["draft", "secret"]),
]


@pytest.mark.parametrize(
    "condition",
    [
        *(make(name) for name in TEXTS for make in OF_A_TEXT),
        *(make(name) for name in ENUMS for make in OF_AN_ENUM),
        *(make(name) for name in UUIDS for make in OF_A_UUID),
        *OF_OTHERS,
    ],
)
def test_a_list_has_the_rows_that_the_engine_allows(engine: Any, condition: Any) -> None:
    with engine.connect() as reader:
        stored = rows_of(reader)
    agrees(engine, condition, SCHEMA, stored, TYPED.c.id)


def test_the_columns_are_as_loose_as_these_tests_take_them_to_be(engine: Any) -> None:
    """Or they would show nothing."""

    with engine.connect() as reader:
        for name in ("email", "varied"):
            both = sa.text(f"SELECT count(*) FROM typed WHERE {name} = 'a'")
            assert reader.execute(both).scalar_one() == 4
            just = R(name).equals("a")
            assert len(agrees(engine, just, SCHEMA, rows_of(reader), TYPED.c.id)) == 2


@pytest.mark.parametrize(
    "condition",
    [
        *(make("state") for make in OF_AN_ENUM),
        *(make("varied") for make in OF_A_TEXT),
        *(make(name) for name in UUIDS for make in OF_A_UUID),
    ],
)
def test_a_value_of_the_one_row_that_is_related(engine: Any, condition: Any) -> None:
    with engine.connect() as reader:
        owners, notes = rows_of(reader), reader.execute(sa.select(NOTES)).mappings()
        stored = {note["id"]: owners[note["typed_id"]] for note in notes}
    agrees(engine, condition, OF_NOTES, stored, NOTES.c.id)


def test_what_an_enumeration_gives_a_resource() -> None:
    row = {**typed_rows()[0], "statuses": [Status.DRAFT, Status.SECRET]}
    row |= {"guids": [], "text_keys": []}

    resource = SCHEMA.resource(row, 1)
    assert resource.attributes["state"] == "published"
    assert type(resource.attributes["state"]) is str
    assert resource.attributes["status"] == resource.attributes["by_value"] == "published"
    assert resource.attributes["statuses"] == ("draft", "secret")
    assert SCHEMA.resource({**row, "state": None, "status": "draft"}, 1).attributes["state"] is None
    # What the column stores is the name of the member.
    for wrong in ({"state": "PUBLISHED"}, {"status": "another"}, {"statuses": ["draft", "DRAFT"]}):
        with pytest.raises(ValueError, match="not one of its enumeration's"):
            SCHEMA.resource({**row, **wrong}, 1)
    # A schema without columns takes the member too.
    by_hand = ResourceSchema("typed", {"state": ResourceField("state", FieldType.STRING)})
    assert by_hand.resource({"state": State.DRAFT}).attributes["state"] == "draft"

    class Priority(enum.Enum):
        HIGH = 1

    numbers = ResourceSchema("typed", {"level": ResourceField("level", FieldType.INTEGER)})
    assert numbers.resource({"level": Priority.HIGH}).attributes["level"] == 1
    with pytest.raises(ValueError, match="not one that its column stores"):
        by_hand.resource({"state": Priority.HIGH})


def test_the_text_of_a_uuid_gives_a_resource_its_ordinary_form() -> None:
    """An object that was read has the text like this, and a new one as it was given."""

    first, second = map(str, KEYS[1:])
    row = {**typed_rows()[0], "statuses": [], "guids": [], "text_keys": [second.upper()]}
    row |= {"text_key": KEYS[2].hex, "spelled": type("Text", (str,), {})(second.upper())}
    found = SCHEMA.resource(row, 1).attributes
    assert found["text_key"] == found["spelled"] == second
    assert found["text_keys"] == (second,)
    assert SCHEMA.resource({**row, "text_key": KEYS[1]}, 1).attributes["text_key"] == first

    for wrong in (
        {"text_key": "a"},
        {"text_key": 7},
        {"text_keys": first},
        {"text_keys": first.encode()},
        {"text_keys": {first: 1}},
        {"text_keys": [first, "a"]},
        {"text_keys": itertools.repeat(first)},
        # The objects have a UUID here, and no text.
        {"key": first},
        {"guids": [first]},
    ):
        with pytest.raises(ValueError, match="The value of "):
            SCHEMA.resource({**row, **wrong}, 1)
    with pytest.raises(TypeError, match="stored must map"):
        SCHEMA.resource([], 1)  # type: ignore[arg-type]

    table = sa.Table("t", sa.MetaData(), sa.Column("id", sa.Uuid(as_uuid=False)))
    schema = columns_schema({}, kind="t", identifier=table.c.id)
    assert schema.resource({}, second.upper()).identifier == second
    assert schema.resource({}).identifier is None
    with pytest.raises(ValueError, match="The identifier"):
        schema.resource({}, "a")


def test_a_text_that_no_member_has_passes_no_test(engine: Any) -> None:
    """SQLAlchemy cannot read such a row. A query for its other columns can."""

    outside = {"id": 100, "word": "zz"}
    with engine.connect() as reader, reader.begin() as transaction:
        plain = sa.table("typed", sa.column("id"), sa.column("word"))
        reader.execute(plain.insert(), outside)
        notes = sa.table(
            "typed_note", sa.column("typed_id"), sa.column("status"), sa.column("word")
        )
        reader.execute(notes.insert(), {"typed_id": 100, "status": "DRAFT", "word": "zz"})
        words = columns_schema(
            {
                "word": TYPED.c.word,
                "words": related(TYPED, NOTES.c.word, NOTES.c.typed_id == TYPED.c.id),
            },
            kind="typed",
        )
        for condition in (
            R("word").equals("zz"),
            R("word").not_equals("a"),
            R("word").is_not_in(["a"]),
            Not(R("word").is_in(["a", "A"])),
            R("words").contains("zz"),
            R("words").subset_of(["a", "A", "á"]),
        ):
            rows = authorizing(condition).resource_filter(Subject("1"), "read", words)
            found = reader.execute(filter_select(sa.select(TYPED.c.id), rows)).scalars().all()
            assert 100 not in found
        transaction.rollback()


def test_tables_that_are_read_from_the_database(engine: Any) -> None:
    """Their columns have the types of the database: MySQL has its own for each."""

    found = sa.Table("typed", sa.MetaData(), autoload_with=engine)
    names = [*TEXTS, *ENUMS, "word", "number", "level"]
    schema = columns_schema({name: found.c[name] for name in names}, kind="typed")

    with engine.connect() as reader:
        stored = {row["id"]: row for row in reader.execute(sa.select(found)).mappings()}
    # It knows the names that are stored, and nothing of the members.
    assert {row["status"] for row in stored.values()} == {"DRAFT", "PUBLISHED", "SECRET", None}
    for condition in (
        *(make(name) for name in (*TEXTS, "word") for make in OF_A_TEXT),
        *(
            make(name)
            for name in ENUMS
            for make in (
                lambda name: R(name).equals("DRAFT"),
                lambda name: R(name).equals("draft"),
                lambda name: R(name).not_equals("SECRET"),
                lambda name: R(name).is_not_in(["DRAFT", "secret"]),
            )
        ),
        R("number").less_than(2),
        R("level").is_in([1, 2**40]),
    ):
        agrees(engine, condition, schema, stored, found.c.id)


# -- arrays, which only PostgreSQL has ----------------------------------------


class Tags(TypeDecorator[list[str]]):
    impl = postgresql.ARRAY(sa.String(4))
    cache_ok = True


LISTS = ("varied", "decorated", "loose", "items")
OF_A_LIST = [
    make(R(name))
    for name in LISTS
    for make in (
        lambda ref: ref.contains("a"),
        lambda ref: ref.does_not_contain("A"),
        lambda ref: ref.intersects(["a", "abcdef"]),
        lambda ref: ref.contains("abcdef"),
        lambda ref: ref.subset_of(["a", "b"]),
        lambda ref: Not(ref.subset_of(["a", "b"])),
        lambda ref: ref.superset_of(["a", "A"]),
        lambda ref: ref.exists(),
        lambda ref: ref.equals(None),
        lambda ref: ref.not_equals(None),
        lambda ref: ref.equals(None) | ref.contains("a"),
    )
]


@pytest.fixture
def arrays(engine: Any) -> Iterator[Any]:
    if engine.dialect.name != "postgresql":
        pytest.skip("only PostgreSQL has arrays")
    metadata = sa.MetaData()
    table = sa.Table(
        "typed_lists",
        metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("varied", sa.JSON().with_variant(postgresql.ARRAY(sa.String(4)), "postgresql")),
        sa.Column("decorated", Tags),
        sa.Column("loose", postgresql.ARRAY(postgresql.CITEXT)),
        sa.Column("items", sa.ARRAY(AutoString(4)).with_variant(sa.JSON(), "sqlite")),
    )
    sa.Table(
        "typed_item",
        metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("lists_id", sa.ForeignKey("typed_lists.id")),
    )
    metadata.create_all(engine)
    lists: list[Any] = [["a", "b"], ["A"], ["a", "A"], ["abcd"], [], None]
    with engine.begin() as writer:
        rows = [{"id": number, **dict.fromkeys(LISTS, one)} for number, one in enumerate(lists)]
        writer.execute(table.insert(), rows)
        # And one item that has no row there.
        items = [{"id": 10 + (row or 0), "lists_id": row} for row in (*range(1, 6), None)]
        writer.execute(metadata.tables["typed_item"].insert(), items)
    yield table
    metadata.drop_all(engine)


def test_lists_in_an_array(engine: Any, arrays: Any) -> None:
    schema = columns_schema({name: arrays.c[name] for name in LISTS}, kind="typed")
    assert schema.attributes["varied"] == ResourceField("varied", FieldType.STRING, many=True)
    with engine.connect() as reader:
        stored = {row["id"]: row for row in reader.execute(sa.select(arrays)).mappings()}

    for condition in OF_A_LIST:
        agrees(engine, condition, schema, stored, arrays.c.id)


def test_the_array_of_the_one_row_that_is_related(engine: Any, arrays: Any) -> None:
    class Lists:
        varied: Any
        decorated: Any
        loose: Any
        items: Any

    class Item:
        lists: Any

    table, mapped = arrays.metadata.tables["typed_item"], registry(metadata=arrays.metadata)
    mapped.map_imperatively(Lists, arrays)
    mapped.map_imperatively(Item, table, properties={"lists": relationship(Lists)})
    schema = columns_schema(
        {name: related(Item.lists, getattr(Lists, name)) for name in LISTS}, kind="typed"
    )
    assert schema.attributes["items"].many and schema.attributes["items"].nullable
    with engine.connect() as reader:
        held = {row["id"]: row for row in reader.execute(sa.select(arrays)).mappings()}
        items = reader.execute(sa.select(table.c.id, table.c.lists_id)).all()
    nothing = dict.fromkeys(LISTS)
    stored = {item: nothing if row is None else held[row] for item, row in items}

    for condition in OF_A_LIST:
        agrees(engine, condition, schema, stored, table.c.id)


def test_uuids_in_an_array(engine: Any) -> None:
    if engine.dialect.name != "postgresql":
        pytest.skip("only PostgreSQL has arrays")
    metadata, names = sa.MetaData(), ("plain", "guid", "packed", "text")
    kinds = (sa.Uuid(), Guid(), Packed(), sa.Uuid(as_uuid=False))
    table = sa.Table(
        "typed_uuids",
        metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        *(sa.Column(name, postgresql.ARRAY(kind)) for name, kind in zip(names, kinds, strict=True)),
    )
    schema = columns_schema({name: table.c[name] for name in names}, kind="typed", text=names)
    metadata.create_all(engine)
    lists: list[Any] = [KEYS[:2], KEYS[2:], KEYS, [], None]
    with engine.begin() as writer:
        for number, one in enumerate(lists):
            texts = one and list(map(str, one))
            row = {"id": number, "plain": one, "guid": one, "packed": one, "text": texts}
            writer.execute(table.insert(), row)
    with engine.connect() as reader:
        stored = {row["id"]: row for row in reader.execute(sa.select(table)).mappings()}
    assert stored[1]["text"] == [str(KEYS[2])]

    zero, _, last = map(str, KEYS)
    for ref in map(R, names):
        assert agrees(engine, ref.contains(last), schema, stored, table.c.id) == {1, 2}
        assert not agrees(engine, ref.contains(last.upper()), schema, stored, table.c.id)
        for condition in (
            ref.does_not_contain(last),
            ref.intersects([zero, "a"]),
            ref.subset_of([zero, last]),
            Not(ref.subset_of([zero, last])),
            ref.superset_of([zero, last]),
            ref.equals(None),
        ):
            agrees(engine, condition, schema, stored, table.c.id)
    metadata.drop_all(engine)


def test_an_array_that_the_database_does_not_have_is_an_error() -> None:
    """And not a list of every row."""

    metadata = sa.MetaData()
    kind = sa.JSON().with_variant(postgresql.ARRAY(sa.String), "postgresql")
    table = sa.Table("t", metadata, sa.Column("id", sa.Integer), sa.Column("tags", kind))
    schema = columns_schema({"tags": table.c.tags}, kind="t")
    engine = sa.create_engine("sqlite://")
    metadata.create_all(engine)
    for condition in (R("tags").contains("a"), R("tags").does_not_contain("a"), R("tags").exists()):
        rows = authorizing(condition).resource_filter(Subject("1"), "read", schema)
        statement = filter_select(sa.select(table.c.id), rows)
        if rows.is_always:
            continue
        with engine.connect() as reader, pytest.raises(sa.exc.OperationalError):
            reader.execute(statement)


# -- what is refused ------------------------------------------------------------


def schema_of(kind: Any, **options: Any) -> ColumnsSchema:
    table = sa.Table("t", sa.MetaData(), sa.Column("id", sa.Integer), sa.Column("value", kind))
    return columns_schema({"value": table.c.value}, kind="t", **options)


def lower(self: Any, value: Any, *_: Any) -> Any:
    return value and value.lower()


@pytest.mark.parametrize(
    ("name", "way"),
    [
        ("process_bind_param", lower),
        ("process_literal_param", lower),
        ("process_result_value", lower),
        ("bind_processor", lambda self, dialect: str.lower),
        ("literal_processor", lambda self, dialect: str.lower),
        ("result_processor", lambda self, dialect, coltype: str.lower),
        ("bind_expression", lambda self, value: sa.func.lower(value)),
        ("column_expression", lambda self, column: sa.func.lower(column)),
        ("coerce_compared_value", lambda self, op, value: sa.Integer()),
        ("comparator_factory", sa.Integer.Comparator),
    ],
)
def test_a_decorator_that_can_change_what_is_compared_is_refused(name: str, way: Any) -> None:
    def deriving(*bases: type) -> Any:
        return type("Shouting", bases, {"impl": sa.String, "cache_ok": True, name: way})

    kind = deriving(TypeDecorator)
    # Also one level up, inside another decorator, and in one database alone.
    below = type("Quiet", (kind,), {"cache_ok": True})
    around = type("Around", (TypeDecorator,), {"impl": kind, "cache_ok": True})
    for one in (kind, below, around, sa.String().with_variant(kind(), "sqlite")):
        with pytest.raises(ValueError, match="Shouting column|Quiet column"):
            schema_of(one)


def uuid_type(name: str, **ways: Any) -> Any:
    """A decorator that stores UUIDs as texts, but for what is given."""

    parts = {
        "impl": sa.CHAR(36),
        "cache_ok": True,
        "process_bind_param": lambda self, value, dialect: value and str(value),
        "process_result_value": lambda self, value, dialect: value and uuid.UUID(value),
    }
    return type(name, (TypeDecorator,), {**parts, **ways})


class Loud(uuid.UUID):
    def __str__(self) -> str:
        return super().__str__().upper()


def one_or_a_text(self: Any, value: Any, dialect: Any) -> Any:
    try:
        return uuid.UUID(value)
    except ValueError:
        return value


def fails(*_: Any) -> Any:
    raise NotImplementedError


class Unknown(UserDefinedType[Any]):
    def get_col_spec(self, **_: Any) -> str:
        return "UNKNOWN"


def short(self: Any, value: Any, dialect: Any) -> Any:
    """In fewer characters, where capitals count."""

    return base64.b64encode(uuid.UUID(str(value)).bytes).decode()


REFUSED = {
    # Other bytes each time, so that nothing finds them.
    "Salted": {
        "impl": sa.LargeBinary,
        "process_bind_param": lambda self, value, dialect: secrets.token_bytes(4) + value.bytes,
        "process_result_value": lambda self, value, dialect: uuid.UUID(bytes=value[4:]),
    },
    # The same bytes for many UUIDs.
    "Halved": {
        "impl": sa.LargeBinary,
        "process_bind_param": lambda self, value, dialect: value.bytes[:8],
        "process_result_value": lambda self, value, dialect: uuid.UUID(bytes=value * 2),
    },
    # MySQL takes the texts of two UUIDs for the same.
    "Short": {
        "process_bind_param": short,
        "process_result_value": lambda self, value, dialect: uuid.UUID(
            bytes=base64.b64decode(value)
        ),
    },
    "Versioned": {"process_result_value": lambda self, value, dialect: uuid.UUID(value, version=4)},
    # What an object has is no UUID, or need not be one.
    "AnyText": {"process_result_value": lambda self, value, dialect: value},
    "Tolerant": {"process_result_value": one_or_a_text},
    "Counted": {"process_result_value": lambda self, value, dialect: uuid.UUID(value).int},
    "Louder": {"process_result_value": lambda self, value, dialect: Loud(value)},
    "OneWay": {
        "impl": sa.Uuid,
        "process_bind_param": lambda self, value, dialect: uuid.UUID(bytes=value.bytes),
        "process_result_value": lambda self, value, dialect: str(value),
    },
    # Stored in a type that compares otherwise, or changed there.
    "Numbered": {
        "impl": sa.Numeric(39, 0),
        "process_bind_param": lambda self, value, dialect: uuid.UUID(str(value)).int,
        "process_result_value": lambda self, value, dialect: uuid.UUID(int=int(value)),
    },
    "Documented": {"impl": sa.JSON},
    "Unknowable": {"impl": Unknown},
    "Written": {"bind_expression": lambda self, value: sa.func.upper(value)},
    "Selected": {"column_expression": lambda self, column: sa.func.upper(column)},
    "Unwritable": {"process_bind_param": fails},
    "Unreadable": {"process_result_value": fails},
}


@pytest.mark.parametrize("name", REFUSED)
def test_a_decorator_that_does_not_keep_a_uuid_is_refused(name: str) -> None:
    assert schema_of(uuid_type("Kept"), text=["value"]).attributes["value"].type is (
        FieldType.UUID_TEXT
    )
    kind = uuid_type(name, **REFUSED[name])
    around = type("Around", (TypeDecorator,), {"impl": kind, "cache_ok": True})
    for one in (kind, around, Guid().with_variant(kind(), "mysql"), postgresql.ARRAY(kind)):
        with pytest.raises(ValueError, match=f"'value' is a {name} column"):
            schema_of(one, text=["value"])


def test_a_uuid_is_compared_whatever_a_decorator_makes_of_a_comparison(engine: Any) -> None:
    class Odd(Guid):
        cache_ok = True

        class comparator_factory(TypeDecorator.Comparator[Any]):  # noqa: N801
            def operate(self, op: Any, *other: Any, **options: Any) -> Any:
                raise AssertionError(op)

        def coerce_compared_value(self, op: Any, value: Any) -> Any:
            return sa.Integer()

    metadata = sa.MetaData()
    table = sa.Table(
        "typed_odd", metadata, sa.Column("id", sa.Integer, primary_key=True), sa.Column("odd", Odd)
    )
    metadata.create_all(engine)
    with engine.begin() as writer:
        rows = [{"id": number, "odd": key} for number, key in enumerate([None, *KEYS], 1)]
        writer.execute(table.insert(), rows)
    schema = columns_schema({"odd": table.c.odd}, kind="typed", text=["odd"])
    stored = {row["id"]: row for row in rows}
    for make in OF_A_UUID:
        agrees(engine, make("odd"), schema, stored, table.c.id)
    metadata.drop_all(engine)


def test_a_uuid_can_be_stored_in_one_way_here_and_in_another_there() -> None:
    # Its digits in another order are those of a UUID as well.
    turned = uuid_type(
        "Turned",
        process_bind_param=lambda self, value, dialect: value and str(value)[::-1],
        process_result_value=lambda self, value, dialect: value and uuid.UUID(value[::-1]),
    )
    for kind in (
        turned,
        turned().with_variant(uuid_type("Native", impl=sa.Uuid), "postgresql"),
        Guid().with_variant(sa.Uuid(), "postgresql").with_variant(Packed(), "mysql", "mariadb"),
        sa.Uuid().with_variant(sa.Uuid(native_uuid=False), "postgresql"),
        sa.Uuid(as_uuid=False).with_variant(Spelled(), "sqlite"),
        postgresql.UUID(as_uuid=False),
    ):
        assert schema_of(kind, text=["value"]).attributes["value"] == ResourceField(
            "value", FieldType.UUID_TEXT
        )
    # The type of an object's value is not to depend on the database.
    for kind in (
        Guid().with_variant(Spelled(), "sqlite"),
        sa.Uuid(as_uuid=False).with_variant(postgresql.UUID(), "postgresql"),
    ):
        with pytest.raises(ValueError, match="'value' stores other values in another database"):
            schema_of(kind, text=["value"])
    # Nobody knows what a class of its own does.
    with pytest.raises(ValueError, match="'value' is a Uid column"):
        schema_of(type("Uid", (sa.Uuid,), {}), text=["value"])


def test_a_column_that_stores_something_else_in_another_database_is_refused() -> None:
    class Guid(TypeDecorator[Any]):
        impl = sa.String
        cache_ok = True

        def load_dialect_impl(self, dialect: Any) -> Any:
            if dialect.name == "postgresql":
                return dialect.type_descriptor(sa.Uuid())
            return dialect.type_descriptor(sa.String(32))

    for kind, message in (
        (sa.String().with_variant(sa.Integer(), "mysql"), "Integer and String"),
        (sa.Uuid().with_variant(sa.String(36), "sqlite"), "String and Uuid"),
        (sa.Integer().with_variant(sa.String(), "mariadb"), "Integer and String"),
        (sa.Boolean().with_variant(mysql.TINYINT(1), "mysql"), "Boolean and TINYINT"),
        (sa.String().with_variant(postgresql.INET(), "postgresql"), "INET column"),
        (sa.String().with_variant(sa.Enum("a", "b"), "mysql"), "Enum column"),
        (sa.String().with_variant(sa.CHAR(20), "postgresql"), "CHAR column"),
        # A dialect has a name of its own for a Uuid.
        (Guid, "in another database: .* and "),
        (sa.JSON().with_variant(postgresql.JSONB(), "postgresql"), "JSON"),
        (sqlite.JSON(), "JSON column"),
        (sa.PickleType(), "PickleType column"),
        (mysql.SET("a", "b"), "SET column"),
    ):
        with pytest.raises(ValueError, match=f"'value' .*{message}"):
            schema_of(kind)
    # Another database that no filter is written for does not count.
    assert schema_of(sa.String().with_variant(sa.Integer(), "oracle")).attributes[
        "value"
    ] == ResourceField("value", FieldType.STRING)


def test_an_enumeration_that_cannot_be_compared_is_refused() -> None:
    class Priority(enum.Enum):
        LOW = 1

    class Alias(enum.Enum):
        A = "a"
        ALSO_A = "a"

    class Crossed(str, enum.Enum):
        a = "b"
        b = "a"

    schema_of(sa.Enum(Alias))
    for kind, message in (
        (sa.Enum(Priority), "a member that is no text, <Priority.LOW: 1>"),
        (sa.Enum(Alias, omit_aliases=False), "'ALSO_A' is not read as it is stored"),
        (sa.Enum(Crossed), "'a' is not read as it is stored"),
        (postgresql.ARRAY(sa.Enum(Status)), "Enum column"),
        (sa.JSON().with_variant(postgresql.ARRAY(sa.Enum(Status)), "postgresql"), "Enum column"),
        (sa.Enum("a", "b").with_variant(mysql.ENUM("a", "c"), "mysql"), "another enumeration"),
    ):
        with pytest.raises(ValueError, match=message):
            schema_of(kind)
    with pytest.raises(ValueError, match="not an integer or UUID column"):
        schema_of(sa.Enum(Status), text=["value"])
    # The type that Alembic needs, to create the type itself.
    named = postgresql.ENUM(Status, name="status", create_type=False)
    each = sa.Enum(Status).with_variant(named, "postgresql")
    for kind in (each, each.with_variant(mysql.ENUM(Status), "mysql", "mariadb")):
        assert schema_of(kind).attributes["value"] == ResourceField("value", FieldType.STRING)


def test_the_value_of_a_member_is_its_characters() -> None:
    """As it is to the policies, whatever its class says of them."""

    class Loose(str, enum.Enum):
        A = "a"
        B = "b"

        def __eq__(self, other: object) -> bool:
            return isinstance(other, str) and str.lower(self) == str.lower(other)

        def __hash__(self) -> int:
            return hash(str.lower(self))

    class Ranked(str, enum.Enum):
        def __new__(cls, text: str, rank: int) -> Ranked:
            one = str.__new__(cls, text)
            one._value_ = rank  # type: ignore[assignment]
            return one

        A = ("a", 1)
        B = ("b", 2)

    metadata = sa.MetaData()
    names = {"loose": Loose, "ranked": Ranked}
    table = sa.Table(
        "t",
        metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        *(sa.Column(name, sa.Enum(kind)) for name, kind in names.items()),
    )
    engine = sa.create_engine("sqlite://")
    metadata.create_all(engine)
    with engine.begin() as writer:
        writer.execute(table.insert(), {"id": 1, "loose": Loose.A, "ranked": Ranked.A})
    stored = {1: {"loose": Loose.A, "ranked": Ranked.A}}
    schema = columns_schema({name: table.c[name] for name in names}, kind="t")
    for name in names:
        assert agrees(engine, R(name).equals("a"), schema, stored, table.c.id) == {1}
        assert agrees(engine, R(name).equals("A"), schema, stored, table.c.id) == set()
        assert agrees(engine, R(name).not_equals("A"), schema, stored, table.c.id) == {1}


def test_the_items_of_an_array_count_as_they_are_in_postgresql() -> None:
    """Which is the only one of these databases with arrays."""

    item = sa.String().with_variant(sa.Integer(), "mysql")
    assert schema_of(postgresql.ARRAY(item)).attributes["value"] == ResourceField(
        "value", FieldType.STRING, many=True
    )


def test_an_identifier_can_have_any_type_of_these() -> None:
    table = sa.Table("t", sa.MetaData(), sa.Column("id", AutoString), sa.Column("key", Key))
    for column, kind in ((table.c.id, FieldType.STRING), (table.c.key, FieldType.UUID_TEXT)):
        schema = columns_schema({}, kind="t", identifier=column)
        assert schema.identifier == ResourceField(column.name, kind)
        assert schema.columns[IDENTIFIER] is column
    with pytest.raises(ValueError, match="'identifier' is a JSON column"):
        columns_schema({}, kind="t", identifier=sa.Column("j", sa.JSON))

"""Filters and writes for the classes of SQLModel, which gives every text a type of its own."""

# Without the import of annotations from the future: SQLModel reads those of a
# relationship as they are.
import enum
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

sa = pytest.importorskip("sqlalchemy")
sqlmodel = pytest.importorskip("sqlmodel")

from sqlalchemy.orm import registry  # noqa: E402
from sqlmodel import Field, Relationship, Session, SQLModel, col, select  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    FieldType,
    Not,
    ResourceAttribute,
    ResourceField,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    GuardedWrite,
    columns_schema,
    filter_select,
    object_resource,
    related,
    where_clause,
)

R = ResourceAttribute


class Status(str, enum.Enum):
    DRAFT = "draft"
    PUBLISHED = "published"


class Phase(enum.Enum):
    """Not text itself, only its values are."""

    OPEN = "open"
    CLOSED = "closed"


class Base(SQLModel, registry=registry()):
    """A metadata of its own, beside that of other tests."""


class Reader(Base, table=True):
    __tablename__ = "model_reader"

    book_id: int = Field(foreign_key="model_book.id", primary_key=True)
    user_id: int = Field(primary_key=True)
    phase: Phase = Phase.OPEN


class Book(Base, table=True):
    __tablename__ = "model_book"

    id: int | None = Field(default=None, primary_key=True)
    tenant_id: str
    code: str | None = Field(default=None, max_length=4, index=True)
    owner_id: int | None = None
    number: uuid.UUID
    status: Status = Status.DRAFT
    public: bool = False
    readers: list[Reader] = Relationship()


BOOKS = columns_schema(
    {
        "tenant_id": Book.tenant_id,
        "code": Book.code,
        "owner_id": Book.owner_id,
        "number": Book.number,
        "status": Book.status,
        "public": Book.public,
        "readers": related(Book.readers, Reader.user_id, col(Reader.phase) == Phase.OPEN),
        "phases": related(Book.readers, Reader.phase),
    },
    kind="book",
    text=["owner_id", "number", "readers"],
    identifier=Book.id,
)
NUMBERS = [uuid.UUID(int=number) for number in (1, 2)]


def as_resource(book: Book) -> Any:
    return BOOKS.resource(
        {
            **book.model_dump(),
            "readers": [one.user_id for one in book.readers if one.phase is Phase.OPEN],
            "phases": [one.phase for one in book.readers],
        },
        book.id,
    )


@pytest.fixture(scope="module")
def database(sqlalchemy_url: str) -> Iterator[Any]:
    database = sa.create_engine(sqlalchemy_url)
    Base.metadata.create_all(database)
    with Session(database) as session:
        for number in range(12):
            readers = [
                Reader(user_id=user, phase=[*Phase][(number + user) % 2])
                for user in (1, 2)
                if number & user
            ]
            book = Book(
                tenant_id=["acme", "ACME", "acme "][number % 3],
                code=["abcd", "a", None][number % 3],
                owner_id=[1, 2, None][number % 3],
                number=NUMBERS[number % 2],
                status=[*Status][number % 2],
                public=number % 4 == 0,
                readers=readers,
            )
            session.add(book)
        session.commit()
    yield database
    Base.metadata.drop_all(database)
    database.dispose()


def test_the_schema_of_a_model() -> None:
    assert BOOKS.attributes["tenant_id"] == ResourceField(
        "tenant_id", FieldType.STRING, nullable=False
    )
    assert BOOKS.attributes["code"] == ResourceField("code", FieldType.STRING)
    assert BOOKS.attributes["owner_id"].type is FieldType.INTEGER_TEXT
    assert BOOKS.attributes["number"].type is FieldType.UUID_TEXT
    assert BOOKS.attributes["status"] == ResourceField("status", FieldType.STRING, nullable=False)
    assert BOOKS.attributes["phases"].many


@pytest.mark.parametrize(
    "condition",
    [
        R("tenant_id").equals("acme"),
        R("tenant_id").not_equals("acme"),
        R("tenant_id").is_in(["acme", "ACME"]),
        R("code").equals("abcdef"),
        R("code").is_not_in(["abcd"]),
        R("owner_id").equals("1"),
        R("number").equals(str(NUMBERS[0])),
        R("status").equals("published"),
        R("status").not_equals(Status.PUBLISHED),
        R("status").equals("PUBLISHED"),
        R("public").equals(True),
        R("readers").contains("1"),
        Not(R("readers").contains("2")),
        R("phases").contains("closed"),
        R("phases").subset_of(["open"]),
        R("public").equals(True) | (R("tenant_id").equals("acme") & R("readers").contains("1")),
    ],
)
def test_a_list_has_the_books_that_the_engine_allows(database: Any, condition: Any) -> None:
    gate = AuthorizationEngine([AttributePolicy(condition, name="rule")])
    rows = gate.resource_filter(Subject("1"), "read", BOOKS)

    with Session(database) as session:
        everything = session.exec(select(Book)).all()
        allowed = {
            book.id
            for book in everything
            if gate.authorize(Subject("1"), "read", as_resource(book)).allowed
        }
        found = session.exec(filter_select(select(Book), rows)).all()
        assert all(isinstance(book, Book) for book in found)
        assert {book.id for book in found} == allowed
        others = select(Book.id).where(sa.not_(where_clause(rows)))
        assert set(session.exec(others).all()) == {book.id for book in everything} - allowed


def test_a_write_is_decided_on_what_it_stores(database: Any) -> None:
    engine = AuthorizationEngine([TenantBoundaryPolicy(), AuthenticatedPolicy()])
    ann = Subject("7", attributes={"tenant_id": "acme"})

    def write(action: str, **options: Any) -> GuardedWrite:
        return GuardedWrite(engine, ann, f"book:{action}", BOOKS, **options)

    with Session(database) as session:
        for tenant in ("globex", "ACME"):
            with pytest.raises(AuthorizationDenied), write("create")(session):
                session.add(Book(tenant_id=tenant, number=NUMBERS[0]))
        new = Book(tenant_id="acme", number=NUMBERS[0], readers=[Reader(user_id=7)])
        with write("create")(session):
            session.add(new)
        session.commit()
        key = new.id
        with write("update")(session, Book, key) as book:
            assert book is new
            book.sqlmodel_update({"status": Status.PUBLISHED, "code": "new"})
        session.commit()
        with pytest.raises(AuthorizationDenied), write("update")(session, new):
            new.sqlmodel_update({"tenant_id": "globex", "code": "gone"})
        session.commit()
        found = object_resource(session.exec(select(Book).where(Book.id == key)).one(), BOOKS)
        assert found == as_resource(new)
        told = {name: found.attributes[name] for name in ("tenant_id", "code", "status", "readers")}
        assert told == {
            "tenant_id": "acme",
            "code": "new",
            "status": "published",
            "readers": ("7",),
        }
        session.delete(new.readers[0])
        session.commit()
        with write("delete", deletes=True)(session, new):
            session.delete(new)
        session.commit()
        assert session.get(Book, key) is None


def test_the_asynchronous_session_is_that_of_sqlalchemy() -> None:
    pytest.importorskip("greenlet")
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlmodel.ext.asyncio.session import AsyncSession as Same

    assert issubclass(Same, AsyncSession)

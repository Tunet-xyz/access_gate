"""WriteGuard: nothing is stored in some tables of an engine without a block that decides it."""

from __future__ import annotations

import asyncio
import gc
import logging
import threading
from collections.abc import Callable, Iterator
from contextlib import nullcontext, suppress
from contextvars import copy_context
from typing import Any
from uuid import uuid4

import pytest

sa = pytest.importorskip("sqlalchemy")

from sqlalchemy import (  # noqa: E402
    Column,
    ForeignKey,
    Identity,
    MetaData,
    String,
    Table,
    and_,
    bindparam,
    delete,
    event,
    false,
    func,
    insert,
    join,
    not_,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.exc import (  # noqa: E402
    InvalidRequestError,
    OperationalError,
    ProgrammingError,
)
from sqlalchemy.orm import (  # noqa: E402
    DeclarativeBase,
    Session,
    aliased,
    foreign,
    mapped_column,
    registry,
    relationship,
    remote,
)

from access_gate import (  # noqa: E402
    AuthorizationDenied,
    AuthorizationEngine,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.adapters import _sqlalchemy_guard  # noqa: E402
from access_gate.adapters._sqlalchemy_guard import HEARING, WriteGuard  # noqa: E402
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    GuardedWrite,
    columns_schema,
    related,
)

LOGGER = "access_gate.adapters.sqlalchemy"


def key(**options: Any) -> Any:
    return mapped_column(sa.Integer, Identity(start=100), primary_key=True, **options)


def words(default: str = "") -> Any:
    return mapped_column(String(20), default=default)


def to(table: str, rule: str | None = "CASCADE", **options: Any) -> Any:
    return mapped_column(ForeignKey(f"guard_{table}.id", ondelete=rule), **options)


class Base(DeclarativeBase):
    pass


def quoted(db: Session, name: str) -> str:
    return str(db.connection().dialect.identifier_preparer.quote_identifier(name))


class Owned:
    """What some classes have in common. It is no class of the database itself."""

    tenant = words("acme")


holding_keeper = Table(
    "guard_holding_keeper",
    Base.metadata,
    Column("holding_id", ForeignKey("guard_holding.id", ondelete="CASCADE"), primary_key=True),
    Column("keeper_id", ForeignKey("guard_keeper.id", ondelete="CASCADE"), primary_key=True),
)
ledger_clerk = Table(
    "guard_ledger_clerk",
    Base.metadata,
    Column("ledger_id", ForeignKey("guard_ledger.id", ondelete="CASCADE"), primary_key=True),
    Column("keeper_id", ForeignKey("guard_keeper.id"), primary_key=True),
)


class Safe(Base):
    __tablename__ = "guard_safe"
    id = key()
    name = words()


class Keeper(Base):
    __tablename__ = "guard_keeper"
    id = key()
    name = words()
    holdings = relationship(
        "Holding", secondary=holding_keeper, back_populates="keepers", passive_deletes=True
    )


class Lending(Base):
    """Says who else may see a holding, and one that is over does not."""

    __tablename__ = "guard_lending"
    id = key()
    holding_id = to("holding")
    person = words()
    is_over = mapped_column(sa.Boolean, default=False)


class Valuation(Base):
    """What a holding is worth, if anybody has said so."""

    __tablename__ = "guard_valuation"
    id = key()
    holding_id = to("holding")
    amount = mapped_column(sa.Integer, default=0)


class Audit(Base):
    """Refers to a holding, but no policy hears of it."""

    __tablename__ = "guard_audit"
    id = key()
    holding_id = to("holding", None, nullable=True)
    note = words()


class Holding(Owned, Base):
    __tablename__ = "guard_holding"
    id = key()
    kind = words("holding")
    name = words()
    safe_id = to("safe", nullable=True)
    spare_id = to("safe", "SET NULL", nullable=True)
    safe = relationship(Safe, foreign_keys=safe_id)
    keepers = relationship(
        Keeper, secondary=holding_keeper, back_populates="holdings", passive_deletes=True
    )
    lendings = relationship(Lending, passive_deletes="all")
    valuation = relationship(Valuation, uselist=False, passive_deletes="all")
    __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "holding"}


class Ledger(Holding):
    __tablename__ = "guard_ledger"
    id = mapped_column(ForeignKey("guard_holding.id", ondelete="CASCADE"), primary_key=True)
    pages = mapped_column(sa.Integer, default=0)
    clerks = relationship(Keeper, secondary=ledger_clerk, passive_deletes=True)
    __mapper_args__ = {"polymorphic_identity": "ledger"}


class Stock(Holding):
    """Has no table of its own."""

    __mapper_args__ = {"polymorphic_identity": "stock"}


HOLDINGS = columns_schema(
    {
        "tenant_id": Holding.tenant,
        "lent_to": related(Holding.lendings, Lending.person, Lending.is_over.is_(False)),
        "worth": related(Holding.valuation, Valuation.amount),
        "place": related(Holding.safe, Safe.name),
    },
    kind="holding",
)
SAFES = columns_schema({"tenant_id": Safe.name}, kind="safe")
KEEPERS = columns_schema({"tenant_id": Keeper.name}, kind="keeper")
LENDINGS = columns_schema({"tenant_id": Lending.person}, kind="lending")

ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})
EVE = Subject("8", roles={"editor"}, attributes={"tenant_id": "globex"})
ENGINE = AuthorizationEngine([TenantBoundaryPolicy(name="tenant"), RolePolicy({"editor"})])


def writing(schema: Any, subject: Any = ANN, **options: Any) -> GuardedWrite:
    return GuardedWrite(ENGINE, subject, "write", schema, **options)


def an_engine(url: str = "sqlite://", **options: Any) -> Any:
    engine = sa.create_engine(url, **options)
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def connect(connection: Any, _: object) -> None:
            connection.isolation_level = None
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA synchronous=OFF")

        @event.listens_for(engine, "begin")
        def begin(connection: Any) -> None:
            connection.exec_driver_sql("BEGIN")

    return engine


@pytest.fixture(scope="module")
def database(sqlalchemy_url: str, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Any]:
    if sqlalchemy_url == "sqlite://":
        # In memory all sessions of a thread would have one connection.
        sqlalchemy_url = f"sqlite:///{tmp_path_factory.mktemp('guard') / 'guard.db'}"
    engine = an_engine(sqlalchemy_url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def db(database: Any) -> Iterator[Session]:
    """A session with some rows. A guard of its engine is one of this test alone."""

    with Session(database) as session:
        for table in reversed(Base.metadata.sorted_tables):
            session.execute(delete(table))
        session.add_all(
            [
                Safe(id=1, name="acme"),
                *(Keeper(id=number, name="acme") for number in (1, 2)),
                *(Holding(id=number, name="first", safe_id=1, spare_id=1) for number in (1, 2)),
                Ledger(id=3),
                Stock(id=4),
                Lending(id=1, holding_id=1, person="acme"),
            ]
        )
        session.commit()
        yield session
        session.rollback()
    while GUARDS:
        event.remove(database, "before_cursor_execute", GUARDS.pop()._hear)
    assert _sqlalchemy_guard._EXEMPT.get() == ()


# Those that a test has made for the engine, which has them for good otherwise.
GUARDS: list[WriteGuard] = []


def guard(db: Session, *guarded: Any, **options: Any) -> WriteGuard:
    GUARDS.append(WriteGuard(db.get_bind(), *guarded, **options))
    return GUARDS[-1]


def everything(db: Session) -> dict[str, list[Any]]:
    """All that the tables have."""

    db.rollback()
    return {
        name: [*map(tuple, db.execute(select(table).order_by(*table.primary_key)))]
        for name, table in Base.metadata.tables.items()
    }


def add(db: Session, *objects: Any) -> None:
    db.add_all(objects)
    db.flush()


def change(db: Session, model: Any = Holding, number: int = 1, **values: Any) -> None:
    found = db.get(model, number)
    for name, value in values.items():
        setattr(found, name, value)
    db.flush()


def drop(db: Session, model: Any = Holding, number: int = 2) -> None:
    db.delete(db.get(model, number))
    db.flush()


def link(db: Session, number: int = 1, keeper: int = 1) -> None:
    holding, added = db.get(Holding, number), db.get(Keeper, keeper)
    holding.keepers.append(added)
    db.flush()


def link_back(db: Session) -> None:
    keeper, holding = db.get(Keeper, 1), db.get(Holding, 1)
    keeper.holdings.append(holding)
    db.flush()


def clerk(db: Session) -> None:
    ledger, keeper = db.get(Ledger, 3), db.get(Keeper, 1)
    ledger.clerks.append(keeper)
    db.flush()


def linked(db: Session, number: int = 1, keeper: int = 1) -> None:
    db.execute(insert(holding_keeper).values(holding_id=number, keeper_id=keeper))
    db.commit()


def by_driver(db: Session, statement: str, *values: Any) -> None:
    db.connection().exec_driver_sql(statement, *values)


HOLDING: Any = Holding.__table__
LEDGER: Any = Ledger.__table__

# What a guard of holdings refuses, and what it has to do with them.
REFUSED: dict[str, tuple[str, Callable[[Session], Any]]] = {
    "a new one": ("Holding", lambda db: add(db, Holding())),
    "several new ones": ("Holding", lambda db: add(db, Holding(), Holding())),
    "a change": ("Holding", lambda db: change(db, name="x")),
    "a delete": ("Holding", drop),
    "one that is merged": ("Holding", lambda db: (db.merge(Holding(id=1, name="x")), db.flush())),
    "objects without events": ("Holding", lambda db: db.bulk_save_objects([Holding(name="x")])),
    "a statement about a class": (
        "Holding",
        lambda db: db.execute(update(Holding).values(name="x")),
    ),
    "a new row": ("Holding", lambda db: db.execute(insert(HOLDING).values(tenant="acme"))),
    "several new rows": (
        "Holding",
        lambda db: db.execute(insert(HOLDING), [{"name": "x"}, {"name": "y"}]),
    ),
    "new rows of a query": (
        "Holding",
        lambda db: db.execute(
            insert(HOLDING).from_select(["name"], select(Safe.name).where(Safe.id == 1))
        ),
    ),
    "rows that go": ("Holding", lambda db: db.execute(delete(HOLDING).where(HOLDING.c.id == 2))),
    "one of a subclass": ("Holding", lambda db: add(db, Ledger())),
    "what a subclass adds": ("Holding", lambda db: db.execute(update(LEDGER).values(pages=2))),
    "one of a class that shares the table": ("Holding", lambda db: add(db, Stock())),
    "a text": (
        "Holding",
        lambda db: db.execute(text("UPDATE guard_holding SET name = :name"), {"name": "x"}),
    ),
    "a text with a comment": (
        "Holding",
        lambda db: db.execute(text("/* an import */ DELETE FROM guard_holding WHERE id = 2")),
    ),
    "a text in quotes": (
        "Holding",
        lambda db: db.execute(text(f"UPDATE {quoted(db, 'guard_ledger')} SET pages = 1")),
    ),
    "a text for many rows": (
        "Holding",
        lambda db: db.execute(
            text("UPDATE guard_holding SET name = :name"), [{"name": "x"}, {"name": "y"}]
        ),
    ),
    "a text for the driver": (
        "Holding",
        lambda db: by_driver(db, "UPDATE guard_holding SET name = 'x' WHERE id = 1"),
    ),
    "a link": ("Holding.keepers", link),
    "a link from the other side": ("Holding.keepers", link_back),
    "a row that links": (
        "Holding.keepers",
        lambda db: db.execute(insert(holding_keeper).values(holding_id=1, keeper_id=1)),
    ),
    "a link of a subclass": ("Ledger.clerks", clerk),
    "what a list is read from": (
        "'lent_to' of Holding",
        lambda db: add(db, Lending(holding_id=1, person="eve")),
    ),
    "a change of that": (
        "'lent_to' of Holding",
        lambda db: db.execute(update(Lending).values(is_over=True)),
    ),
    "one row that belongs to it": (
        "'worth' of Holding",
        lambda db: add(db, Valuation(holding_id=1)),
    ),
    # With the rows of another table.
    "what goes with another object": ("Holding", lambda db: drop(db, Safe, 1)),
    "a link that goes with a keeper": ("Holding.keepers", lambda db: drop(db, Keeper, 2)),
}


@pytest.mark.parametrize("what", REFUSED)
def test_a_statement_that_nobody_decides_is_not_sent(what: str, db: Session) -> None:
    linked(db, 2, 2)
    before = everything(db)
    guard(db, HOLDINGS)
    named, send = REFUSED[what]
    with pytest.raises(RuntimeError, match="Nobody decides") as refused:
        send(db)
    assert everything(db) == before
    assert f" ({named})" in str(refused.value)
    whose = named.partition(".")[0]
    # What the policies hear of other objects is up to the attributes of the schema.
    instead = (
        "" if whose.startswith("'") else f" for {whose}, or with one for what the rows refer to"
    )
    assert f"with a schema{instead} that has an attribute from this table." in str(refused.value)


@pytest.mark.parametrize("what", REFUSED)
def test_without_a_guard_it_is_sent(what: str, db: Session) -> None:
    linked(db, 2, 2)
    before = everything(db)
    REFUSED[what][1](db)
    db.commit()
    assert everything(db) != before


def savepoint_undone(db: Session) -> None:
    db.begin_nested().rollback()


# What it has nothing to do with.
PASSED: dict[str, Callable[[Session], Any]] = {
    "reading": lambda db: db.scalars(select(Holding).with_for_update()).all(),
    "a query as a text": lambda db: db.execute(text("SELECT name FROM guard_holding")).all(),
    "another object": lambda db: add(db, Safe(name="x"), Keeper(name="x")),
    # Its key stays, and the database does nothing for another change.
    "a change of another object": lambda db: change(db, Safe, name="x"),
    "a statement for its table": lambda db: db.execute(update(Safe).values(name="x")),
    "a text for its table": lambda db: db.execute(text("UPDATE guard_safe SET name = 'x'")),
    "what refers to a holding, but is not read": lambda db: add(db, Audit(holding_id=1)),
    "a savepoint": savepoint_undone,
    "a new table": lambda db: MetaData().create_all(db.connection()),
}


@pytest.mark.parametrize("what", PASSED)
def test_what_is_not_guarded_is_sent(what: str, db: Session) -> None:
    guard(db, HOLDINGS)
    PASSED[what](db)
    db.commit()


def test_tables_are_made_and_dropped(db: Session) -> None:
    metadata = MetaData()
    parent = Table("guard_parent", metadata, Column("id", sa.Integer, primary_key=True))
    child = Table(
        "guard_child",
        metadata,
        Column("id", ForeignKey(parent.c.id, ondelete="CASCADE", onupdate="CASCADE")),
        sa.Index("guard_child_id", "id"),
    )
    guard(db, metadata)
    db.rollback()
    metadata.create_all(db.get_bind())
    try:
        for table in (parent, child):
            with pytest.raises(RuntimeError, match="Nobody decides"):
                db.execute(insert(table).values(id=1))
    finally:
        db.rollback()
        metadata.drop_all(db.get_bind())


def in_block(write: GuardedWrite, *about: Any) -> Callable[[Callable[[Session, Any], Any]], Any]:
    """A function of a session that does something in a block of a write."""

    def decorated(send: Callable[[Session, Any], Any]) -> Callable[[Session], None]:
        def run(db: Session) -> None:
            with write(db, *about) as found:
                send(db, found)

        return run

    return decorated


@in_block(writing(HOLDINGS), Holding, 1)
def changed(db: Session, holding: Any) -> None:
    holding.name = "x"


@in_block(writing(HOLDINGS))
def created(db: Session, _: None) -> None:
    db.add_all([Holding(name="x"), Ledger(), Stock()])


@in_block(writing(HOLDINGS, deletes=True), Holding, 2)
def deleted(db: Session, holding: Any) -> None:
    db.delete(holding)


@in_block(writing(HOLDINGS), Holding, 3)
def subclass_changed(db: Session, ledger: Any) -> None:
    ledger.pages = 7


@in_block(writing(HOLDINGS), Holding, 1)
def links_changed(db: Session, holding: Any) -> None:
    holding.keepers = [db.get(Keeper, 1)]


@in_block(writing(HOLDINGS), Holding, 1)
def linked_by_a_statement(db: Session, holding: Any) -> None:
    db.execute(insert(holding_keeper).values(holding_id=1, keeper_id=1))


@in_block(writing(HOLDINGS), Holding, 1)
def linked_by_a_text(db: Session, holding: Any) -> None:
    db.execute(text("INSERT INTO guard_holding_keeper (holding_id, keeper_id) VALUES (1, 1)"))


@in_block(writing(HOLDINGS), Holding, 3)
def clerks_changed(db: Session, ledger: Any) -> None:
    ledger.clerks = [db.get(Keeper, 1)]


@in_block(writing(HOLDINGS), Holding, 1)
def lent(db: Session, holding: Any) -> None:
    db.add(Lending(holding_id=1, person="eve"))


@in_block(writing(HOLDINGS), Holding, 1)
def not_lent(db: Session, holding: Any) -> None:
    db.execute(update(Lending).where(Lending.holding_id == 1).values(is_over=True))


@in_block(writing(HOLDINGS), Holding, 1)
def valued(db: Session, holding: Any) -> None:
    db.add(Valuation(holding_id=1, amount=5))


@in_block(writing(HOLDINGS, allow_bulk=True), Holding, 1)
def several(db: Session, holding: Any) -> None:
    holding.name = "y"
    db.execute(update(Holding).where(Holding.id != 1).values(name="x"))


@in_block(writing(SAFES), Safe, 1)
def nested(db: Session, safe: Any) -> None:
    safe.name = "acme"
    changed(db)
    db.add(Keeper(name="x"))


@in_block(writing(HOLDINGS), Holding, 1)
def with_another_inside(db: Session, holding: Any) -> None:
    holding.name = "x"
    with writing(SAFES)(db):
        db.add(Safe(name="acme"))
        holding.name = "y"


def in_a_savepoint(db: Session) -> None:
    with db.begin_nested():
        changed(db)


# What it lets through, since a block decides it.
DECIDED: dict[str, Callable[[Session], Any]] = {
    "a change": changed,
    "new ones": created,
    "a delete": deleted,
    "one of a subclass": subclass_changed,
    "links": links_changed,
    "a link by a statement": linked_by_a_statement,
    "a link by a text": linked_by_a_text,
    "links of a subclass": clerks_changed,
    "what a list is read from": lent,
    "a change of that": not_lent,
    "one row that belongs to it": valued,
    "a statement for others, which it allows": several,
    "a block in a block about something else": nested,
    "a block around one about something else": with_another_inside,
    "a block in a savepoint": in_a_savepoint,
}


@pytest.mark.parametrize("what", DECIDED)
@pytest.mark.parametrize("given", [[HOLDINGS], [Base], [HOLDINGS, Base.metadata]], ids=str)
def test_a_block_that_decides_it_is_let_through(what: str, given: Any, db: Session) -> None:
    linked(db, 1, 2)
    before = everything(db)
    guard(db, *given, except_for=[Safe, Keeper])
    DECIDED[what](db)
    # A connection can outlive many blocks.
    assert not HEARING.get(db.connection())
    db.commit()
    assert everything(db) != before


@pytest.mark.parametrize("what", DECIDED)
def test_what_it_decides_can_be_denied(what: str, db: Session) -> None:
    """The guard has let it through, and the block says no."""

    linked(db, 1, 2)
    db.execute(update(Holding).values(tenant="globex"))
    db.commit()
    before = everything(db)
    guard(db, HOLDINGS)
    if what == "new ones":
        pytest.skip("They have a tenant of their own.")
    with pytest.raises(AuthorizationDenied):
        DECIDED[what](db)
    assert everything(db) == before


@in_block(writing(KEEPERS), Keeper, 1)
def linked_from_the_other_side(db: Session, keeper: Any) -> None:
    keeper.holdings = [db.get(Holding, 1)]


@in_block(writing(KEEPERS), Keeper, 1)
def linked_beside(db: Session, keeper: Any) -> None:
    db.execute(insert(holding_keeper).values(holding_id=1, keeper_id=1))


@in_block(writing(KEEPERS, deletes=True), Keeper, 2)
def deleted_with_its_links(db: Session, keeper: Any) -> None:
    db.delete(keeper)


@in_block(writing(SAFES, deletes=True), Safe, 1)
def deleted_with_its_holdings(db: Session, safe: Any) -> None:
    db.delete(safe)


@in_block(writing(LENDINGS), Lending, 1)
def about_what_belongs_to_it(db: Session, lending: Any) -> None:
    db.execute(update(Valuation).values(amount=2))


def in_another_transaction(db: Session) -> None:
    with writing(HOLDINGS)(db, Holding, 1), Session(db.get_bind()) as other:
        other.execute(insert(HOLDING).values(name="x"))


def after_the_block(db: Session) -> None:
    changed(db)
    change(db, name="y")


def after_its_commit(db: Session) -> None:
    with writing(HOLDINGS)(db, Holding, 1) as holding:
        holding.name = "x"
        db.commit()
        by_driver(db, "UPDATE guard_holding SET name = 'y'")


def before_the_block(db: Session) -> None:
    holding = db.get(Holding, 1)
    holding.name = "x"
    changed(db)


UNDECIDED: dict[str, Callable[[Session], Any]] = {
    "a link from the other side": linked_from_the_other_side,
    "a link by a statement": linked_beside,
    "a link that goes with a keeper": deleted_with_its_links,
    "what goes with a safe": deleted_with_its_holdings,
    "what belongs to a holding as well": about_what_belongs_to_it,
    "in another transaction": in_another_transaction,
    "after the block": after_the_block,
    "after its commit()": after_its_commit,
}


@pytest.mark.parametrize("what", UNDECIDED)
def test_a_block_about_something_else_is_not_enough(what: str, db: Session) -> None:
    linked(db, 2, 2)
    guard(db, HOLDINGS)
    # The block itself says so of what is sent after its commit().
    with pytest.raises(RuntimeError, match="Nobody decides what|Open another block for that"):
        UNDECIDED[what](db)
    # The next one with this connection is refused as well.
    db.rollback()
    with pytest.raises(RuntimeError, match="Nobody decides what"):
        change(db, name="z")


def test_both_ends_of_a_link_count_if_all_tables_are_guarded(db: Session) -> None:
    """Nobody has said then whose these rows are."""

    guard(db, Base)
    linked_from_the_other_side(db)
    db.commit()
    assert db.execute(select(holding_keeper)).all() == [(1, 1)]
    with pytest.raises(RuntimeError, match=r"'guard_holding_keeper' \(a table\)"):
        db.execute(delete(holding_keeper))
    db.rollback()
    guard(db, Base, Holding)
    with pytest.raises(RuntimeError, match=r"'guard_holding_keeper' \(Holding\.keepers\)"):
        with writing(KEEPERS)(db, Keeper, 1) as keeper:
            keeper.holdings = []


def test_a_block_refuses_what_it_is_not_about(db: Session) -> None:
    """What it stores of its own table is its matter: a guard says nothing about that."""

    guard(db, HOLDINGS)
    with pytest.raises(RuntimeError, match="bulk"):
        with writing(HOLDINGS)(db, Holding, 1):
            db.execute(update(Holding).values(name="x"))


# What it can be given, and the tables that are guarded then.
OWN = {"guard_holding", "guard_ledger"}
LINKS = {"guard_holding_keeper", "guard_ledger_clerk"}
READ = {"guard_lending", "guard_valuation"}
ALL = {*Base.metadata.tables}
SOME: dict[str, tuple[list[Any], list[Any], set[str]]] = {
    "a schema": ([HOLDINGS], [], OWN | LINKS | READ),
    "a class": ([Holding], [], OWN | LINKS),
    "a subclass": ([Ledger], [], OWN | LINKS),
    "a class that shares its table": ([Stock], [], {"guard_holding", "guard_holding_keeper"}),
    "a class without links": ([Safe], [], {"guard_safe"}),
    "a table": ([Holding.__table__], [], {"guard_holding"}),
    "a table between": ([holding_keeper], [], {"guard_holding_keeper"}),
    "what some classes have in common": ([Owned], [], OWN | LINKS),
    "the base class": ([Base], [], ALL),
    "all tables": ([Base.metadata], [], ALL),
    "several": ([Safe, holding_keeper], [], {"guard_safe", "guard_holding_keeper"}),
    "all but a class": ([Base], [Holding, Audit], ALL - {"guard_holding", "guard_audit"}),
    "all but a table": ([Base], [holding_keeper], ALL - {"guard_holding_keeper"}),
    "all but a schema": ([Base], [HOLDINGS], ALL - OWN),
    "all but what some classes have in common": ([Base], [Owned], ALL - OWN),
    "all but all": ([Base], [Base.metadata], set()),
    "all but the base class": ([Base.metadata], [Base], set()),
    "a class but not what a subclass adds": (
        [Holding],
        [Ledger, ledger_clerk],
        {"guard_holding", "guard_holding_keeper"},
    ),
}


def refused(db: Session, metadata: MetaData = Base.metadata) -> set[str]:
    """The tables that a new row would be refused for."""

    found = set()
    for name, table in metadata.tables.items():
        try:
            db.execute(insert(table).from_select([*table.c], select(table).where(false())))
        except RuntimeError as error:
            assert f"stores in {name!r}" in str(error)
            found.add(name)
        # What it can do to the rows of others is another matter.
    db.rollback()
    return found


@pytest.mark.parametrize("what", SOME)
def test_what_it_can_be_given(what: str, db: Session) -> None:
    given, but, expected = SOME[what]
    guard(db, *given, except_for=but)
    assert refused(db) == expected


class NotMapped:
    pass


class Abstract(Base):
    """Nobody inherits from it yet."""

    __abstract__ = True


# It does not say which rows are the objects.
OF_A_QUERY = columns_schema({"name": select(Holding.name).subquery().c.name}, kind="holding")


@pytest.mark.parametrize(
    "given",
    [
        None,
        "Holding",
        5,
        Holding(),
        [Holding],
        object,
        NotMapped,
        Abstract,
        Holding.name,
        OF_A_QUERY,
    ],
)
def test_what_it_cannot_be_given(given: Any, database: Any) -> None:
    before = len([*database.dispatch.before_cursor_execute])
    why = "A guard takes schemas|Make the guard after the classes|with a column of a table"
    with pytest.raises(TypeError, match=why):
        WriteGuard(database, given)
    with pytest.raises(TypeError, match=why):
        WriteGuard(database, Base, except_for=[given])
    assert len([*database.dispatch.before_cursor_execute]) == before


def test_wrong_ways_to_make_one(database: Any) -> None:
    with pytest.raises(TypeError, match="Say what to guard"):
        WriteGuard(database)
    for given in (Safe, HOLDINGS, holding_keeper, Base.metadata):
        with pytest.raises(TypeError, match="except_for takes a list"):
            WriteGuard(database, Base, except_for=given)
    with pytest.raises(ValueError, match="Stock has no table of its own .* 'guard_holding'"):
        WriteGuard(database, Base, except_for=[Stock])
    for engine in (None, "sqlite://", Session(database), Base):
        with pytest.raises(TypeError, match="requires an Engine"):
            WriteGuard(engine, Base)  # type: ignore[arg-type]


def test_classes_and_tables_that_come_later(db: Session) -> None:
    class Later(DeclarativeBase):
        pass

    class Common:
        pass

    class First(Common, Later):
        __tablename__ = "guard_first"
        id = key()

    all_of_them = guard(db, Later, except_for=[First])
    common = guard(db, Common, report_only=True)
    db.rollback()
    Later.metadata.create_all(db.get_bind())
    try:
        assert refused(db, Later.metadata) == set()

        class Second(Common, Later):
            __tablename__ = "guard_second"
            id = key()

        Table("guard_third", Later.metadata, Column("id", sa.Integer, primary_key=True))
        Later.metadata.create_all(db.get_bind())
        assert refused(db, Later.metadata) == {"guard_second", "guard_third"}
        assert {*all_of_them._about().names.tables} == {"guard_second", "guard_third"}
        assert {*common._about().names.tables} == {"guard_first", "guard_second"}

        # And a link that only a later class has, of one that the guard has known before.
        between = Table(
            "guard_between",
            Later.metadata,
            Column("one", ForeignKey("guard_second.id"), primary_key=True),
            Column("other", ForeignKey("guard_first.id"), primary_key=True),
        )

        class Third(Second):
            firsts = relationship(First, secondary=between)

        assert {*common._about().names.tables} == {"guard_first", "guard_second", "guard_between"}
        assert "guard_between" in _sqlalchemy_guard._between(sa.inspect(Second)).tables
    finally:
        db.rollback()
        Later.metadata.drop_all(db.get_bind())


def test_a_table_that_is_described_twice(db: Session) -> None:
    """Once more from the database itself, and its schema can be a name there."""

    again = Table("guard_holding", MetaData(), autoload_with=db.connection())
    guard(db, again)
    assert refused(db) == {"guard_holding"}
    changed(db)
    db.commit()
    with pytest.raises(RuntimeError, match="Nobody decides"):
        db.execute(update(again).values(name="y"))


def way(how: Callable[..., dict[str, Any]]) -> tuple[Any, Any, Any]:
    """Books, the copies of each, and how a relationship leads from a book to others."""

    class Local(DeclarativeBase):
        pass

    class Library(Local):
        __tablename__ = "library"
        id = mapped_column(sa.Integer, primary_key=True)

    class Room(Local):
        __tablename__ = "room"
        id = mapped_column(sa.Integer, primary_key=True)
        library_id = mapped_column(ForeignKey("library.id"))

    class Book(Local):
        __tablename__ = "book"
        id = mapped_column(sa.Integer, primary_key=True)
        tenant = words("acme")
        # Where the first copy was.
        room_id = mapped_column(ForeignKey("room.id"))

    class Copy(Local):
        __tablename__ = "copy"
        id = mapped_column(sa.Integer, primary_key=True)
        book_id = mapped_column(ForeignKey("book.id"))
        room_id = mapped_column(ForeignKey("room.id"))

    given = how(Book, Room, Copy, Library)
    Book.way = relationship(given.pop("to", Room), viewonly=True, **given)
    return Book, Copy, Local.metadata


def by_copies(Book: Any, Room: Any, Copy: Any, _: Any) -> dict[str, Any]:
    return {"secondary": Copy.__table__}


def by_an_alias(Book: Any, Room: Any, Copy: Any, _: Any) -> dict[str, Any]:
    copy = Copy.__table__.alias()
    first, second = Book.id == copy.c.book_id, Room.id == copy.c.room_id
    return {"secondary": copy, "primaryjoin": first, "secondaryjoin": second}


def by_a_query(Book: Any, Room: Any, Copy: Any, _: Any) -> dict[str, Any]:
    copy = select(Copy.book_id, Copy.room_id).where(Copy.id > 0).subquery()
    first, second = Book.id == copy.c.book_id, Room.id == copy.c.room_id
    return {"secondary": copy, "primaryjoin": first, "secondaryjoin": second}


def by_a_computed_key(Book: Any, Room: Any, Copy: Any, _: Any) -> dict[str, Any]:
    last = select(func.max(Copy.book_id).label("book"), Copy.room_id).group_by(Copy.room_id)
    copy = last.subquery()
    first, second = Book.id == foreign(copy.c.book), Room.id == foreign(copy.c.room_id)
    return {"secondary": copy, "primaryjoin": first, "secondaryjoin": second}


def by_no_equal_key(Book: Any, Room: Any, Copy: Any, _: Any) -> dict[str, Any]:
    first = Book.id.op("%", is_comparison=True)(foreign(Copy.book_id))
    second = Room.id == foreign(Copy.room_id)
    return {"secondary": Copy.__table__, "primaryjoin": first, "secondaryjoin": second}


def by_a_join(Book: Any, Room: Any, Copy: Any, Library: Any) -> dict[str, Any]:
    return {
        "to": Library,
        "secondary": join(Room, Copy, Copy.room_id == Room.id),
        "primaryjoin": and_(Book.id == Copy.book_id, Book.room_id == Room.id),
        "secondaryjoin": Room.library_id == Library.id,
    }


def by_a_class_with_a_join(Book: Any, Room: Any, Copy: Any, Library: Any) -> dict[str, Any]:
    rows = join(Library, Room, Room.library_id == Library.id)
    rows = rows.join(Copy, Copy.room_id == Room.id)
    return {
        "to": aliased(Library, rows, flat=True),
        "primaryjoin": Book.id == foreign(Copy.book_id),
    }


def by_its_room(Book: Any, Room: Any, Copy: Any, Library: Any) -> dict[str, Any]:
    first, second = Book.room_id == Room.id, Room.library_id == Library.id
    return {
        "to": Library,
        "secondary": Room.__table__,
        "primaryjoin": first,
        "secondaryjoin": second,
    }


def by_the_same_room(Book: Any, Room: Any, Copy: Any, _: Any) -> dict[str, Any]:
    first, second = Book.room_id == Room.id, Room.id == remote(Book.room_id)
    return {
        "to": Book,
        "secondary": Room.__table__,
        "primaryjoin": first,
        "secondaryjoin": second,
    }


@pytest.mark.parametrize(
    ("how", "with_a_schema", "with_the_class", "is_told"),
    [
        (by_copies, True, True, True),
        (by_no_equal_key, True, True, True),
        # Copies are other objects then, of which it tells only what they lead to.
        (by_an_alias, True, True, False),
        (by_a_query, True, True, False),
        (by_a_computed_key, True, True, False),
        (by_a_join, True, True, False),
        # No table is between the two.
        (by_a_class_with_a_join, True, False, False),
        # It is the book that refers to the room.
        (by_its_room, False, False, False),
        (by_the_same_room, False, False, False),
    ],
)
def test_what_belongs_to_an_object_by_a_relationship(
    how: Any, with_a_schema: bool, with_the_class: bool, is_told: bool
) -> None:
    """The rows that refer to it, whatever the relationship leads over."""

    book, copy, metadata = way(how)
    engine = an_engine()
    metadata.create_all(engine)
    schema = columns_schema({"tenant_id": book.tenant, "ways": related(book.way)}, kind="book")
    plain = columns_schema({"tenant_id": book.tenant}, kind="book")
    with Session(engine) as db:
        db.add(book(id=1))
        db.commit()
        for given, guarded in (
            (schema, {"book", "copy"} if with_a_schema else {"book"}),
            (book, {"book", "copy"} if with_the_class else {"book"}),
            (plain, {"book", "copy"} if with_the_class else {"book"}),
            # All tables that there are.
            (book.__base__, {*metadata.tables}),
        ):
            made = WriteGuard(engine, given)
            assert refused(db, metadata) == guarded
            for write, tells in ((writing(schema), with_a_schema), (writing(plain), is_told)):
                without = pytest.raises(RuntimeError, match="with a schema .*has an attribute")
                is_let = tells or "copy" not in guarded
                with nullcontext() if is_let else without, write(db, book, 1):
                    db.execute(insert(copy).values(book_id=1))
                db.commit()
            event.remove(engine, "before_cursor_execute", made._hear)
    engine.dispose()


NOTED = columns_schema(
    {
        "tenant_id": Holding.tenant,
        "notes": related(Holding, Audit.note, Audit.holding_id == Holding.id),
    },
    kind="holding",
)


@pytest.mark.parametrize(
    ("schema", "other", "add_one", "values"),
    [
        # No relationship leads there.
        (NOTED, HOLDINGS, lambda: Audit(id=8, holding_id=1), {"note": "x"}),
        # And one says only which lendings there are.
        (HOLDINGS, NOTED, lambda: Lending(id=8, holding_id=1, person="bob"), {"person": "eve"}),
    ],
    ids=["without a relationship", "with one"],
)
def test_a_block_with_another_schema_of_the_class(
    schema: Any, other: Any, add_one: Callable[[], Any], values: dict[str, str], db: Session
) -> None:
    """Its policies would not hear what becomes of the rows that only the first one reads."""

    row = add_one()
    kind = type(row)
    guard(db, schema)
    for send in (
        lambda: add(db, row),
        lambda: db.execute(update(kind).where(kind.id == 8).values(values)),
        lambda: db.execute(delete(kind).where(kind.id == 8)),
    ):
        without = pytest.raises(RuntimeError, match="of Holding.* with a schema that has an attr")
        with without, writing(other)(db, Holding, 1):
            send()
        db.rollback()
        with writing(schema)(db, Holding, 1):
            send()
        db.commit()
    assert db.get(kind, 8) is None


def by_its_key(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    return related(Book, Copy.id, Copy.book_id == Book.id)


def by_its_key_and_more(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    """A room is another object, also if it has something in common with the book."""

    return related(
        Book, Room.id, Copy.book_id == Book.id, Copy.room_id == Room.id, Room.id != Book.room_id
    )


def by_more_and_its_key(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    return related(
        Book, Room.id, Room.id != Book.room_id, Copy.room_id == Room.id, Copy.book_id == Book.id
    )


def by_one_of_two(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    return related(Book, Copy.id, or_(Copy.book_id == Book.id, not_(Copy.book_id != Book.id)))


def by_another_name(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    copy = aliased(Copy)
    return related(Book, copy.id, copy.book_id == Book.id)


def by_a_query_in_a_condition(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    query = select(Copy.room_id).where(Copy.book_id == Book.id).correlate(Book)
    return related(Book, Room.id, Room.id.in_(query))


def by_a_query_with_a_join(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    copies = join(Room, Copy, and_(Copy.room_id == Room.id, Copy.book_id == Book.id))
    query = select(Room.id).select_from(copies).where(Room.id != Book.room_id).correlate(Book)
    room = aliased(Room)
    return related(Book, room.id, room.id.in_(query))


def by_two_queries(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    copies = select(Copy.id).where(Copy.book_id == Book.id, Copy.room_id == Room.id)
    return related(Book, Room.id, copies.correlate(Book, Room).exists())


def by_a_function_in_a_query(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    query = select(func.abs(Book.id)).correlate(Book).scalar_subquery()
    return related(Book, Copy.id, Copy.book_id == query)


def by_the_object_with_another_name(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    same = aliased(Book)
    return related(Book, Copy.id, same.id == Book.id, Copy.book_id == same.id)


def by_the_object_in_a_query(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    same = aliased(Book)
    query = select(same.id).where(same.id == Book.id).correlate(Book).scalar_subquery()
    return related(Book, Copy.id, Copy.book_id == query)


def by_what_both_refer_to(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    return related(Book, Copy.id, Copy.room_id == Book.room_id)


def by_what_both_refer_to_and_more(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    return related(Book, Room.id, Copy.room_id == Book.room_id, Room.id == Copy.book_id)


def by_a_function(Book: Any, Room: Any, Copy: Any, _: Any) -> Any:
    return related(Book, Copy.id, func.coalesce(Copy.book_id, 0) == Book.id + 0)


@pytest.mark.parametrize(
    ("how", "expected"),
    [
        (by_its_key, {"copy"}),
        (by_its_key_and_more, {"copy"}),
        (by_more_and_its_key, {"copy"}),
        (by_one_of_two, {"copy"}),
        (by_another_name, {"copy"}),
        (by_a_function, {"copy"}),
        (by_a_query_in_a_condition, {"copy"}),
        (by_a_query_with_a_join, {"copy"}),
        (by_two_queries, {"copy"}),
        (by_a_function_in_a_query, {"copy"}),
        (by_the_object_with_another_name, {"copy"}),
        (by_the_object_in_a_query, {"copy"}),
        # They have something in common, and that is all that is known.
        (by_what_both_refer_to, {"copy"}),
        (by_what_both_refer_to_and_more, {"copy"}),
    ],
)
def test_what_belongs_to_an_object_by_a_condition(how: Any, expected: set[str]) -> None:
    given: list[Any] = []

    def keep(*classes: Any) -> dict[str, Any]:
        given.append(how(*classes))
        return by_copies(*classes)

    book, copy, metadata = way(keep)
    engine = an_engine()
    metadata.create_all(engine)
    schema = columns_schema({"tenant_id": book.tenant, "seen": given[0]}, kind="book")
    with Session(engine) as db:
        db.add(book(id=1))
        db.commit()
        WriteGuard(engine, schema)
        assert refused(db, metadata) == {"book", *expected}
        with writing(schema)(db, book, 1):
            db.execute(insert(copy).values(book_id=1))
        db.commit()
    engine.dispose()


def test_what_a_condition_reads_of_a_subclass() -> None:
    """What refers to the object can be in one table, and what is read in the next."""

    class Local(DeclarativeBase):
        pass

    class Paper(Local):
        __tablename__ = "paper"
        id = mapped_column(sa.Integer, primary_key=True)

    class Note(Local):
        __tablename__ = "note"
        id = mapped_column(sa.Integer, primary_key=True)
        paper_id = mapped_column(ForeignKey("paper.id"))

    class Signed(Note):
        __tablename__ = "signed"
        id = mapped_column(ForeignKey("note.id"), primary_key=True)
        by = words("ann")

    signed = related(Paper, Signed.by, Signed.paper_id == Paper.id)
    engine = an_engine()
    made = WriteGuard(engine, columns_schema({"signed": signed}, kind="paper"))
    assert {*made._about().names.tables} == {"paper", "note", "signed"}
    engine.dispose()


@pytest.mark.parametrize("with_the_book", [False, True])
def test_whose_an_object_between_two_others_is(with_the_book: bool) -> None:
    """A guard for its class alone says nothing of which one of them it belongs to."""

    book, copy, metadata = way(by_copies)
    engine = an_engine()
    metadata.create_all(engine)
    with Session(engine) as db:
        db.add(book(id=1))
        db.commit()
        WriteGuard(engine, *([book] if with_the_book else []), copy)
        plain = columns_schema({"tenant_id": book.tenant}, kind="book")
        without = pytest.raises(RuntimeError, match=r"'copy' \(Copy\).* with a schema for Copy, or")
        with nullcontext() if with_the_book else without, writing(plain)(db, book, 1):
            add(db, copy(book_id=1))
        db.rollback()
        reads = columns_schema({"tenant_id": book.tenant, "ways": related(book.way)}, kind="book")
        with writing(reads)(db, book, 1):
            db.add(copy(book_id=1))
        db.commit()
    engine.dispose()


def test_a_link_that_a_schema_of_the_other_side_reads(db: Session) -> None:
    guard(db, Keeper)
    with (
        pytest.raises(RuntimeError, match=r"\(Keeper\.holdings\)"),
        writing(HOLDINGS)(db, Holding, 1),
    ):
        link(db)
    db.rollback()
    kept = {"tenant_id": Holding.tenant, "kept_by": related(Holding.keepers)}
    with writing(columns_schema(kept, kind="holding"))(db, Holding, 1):
        link(db)
    db.commit()


def test_a_schema_that_does_not_say_which_class_it_is_of(db: Session) -> None:
    """Its objects do."""

    guard(db, Holding)
    with writing(columns_schema({"tenant_id": HOLDING.c.tenant}, kind="h"))(db, Holding, 1):
        link(db)
    db.commit()


def test_a_subclass_of_what_a_schema_reads_that_comes_later() -> None:
    class Local(DeclarativeBase):
        pass

    class Paper(Local):
        __tablename__ = "paper"
        id = mapped_column(sa.Integer, primary_key=True)
        notes = relationship("Note")

    class Note(Local):
        __tablename__ = "note"
        id = mapped_column(sa.Integer, primary_key=True)
        paper_id = mapped_column(ForeignKey("paper.id"))

    engine = an_engine()
    made = WriteGuard(engine, columns_schema({"notes": related(Paper.notes)}, kind="paper"))
    assert {*made._about().names.tables} == {"paper", "note"}

    class Signed(Note):
        __tablename__ = "signed"
        id = mapped_column(ForeignKey("note.id"), primary_key=True)

    assert {*made._about().names.tables} == {"paper", "note", "signed"}
    engine.dispose()


def test_the_names_in_a_message(db: Session) -> None:
    guard(db, Base)
    for table, name, of in (
        (HOLDING, "Holding", "Holding"),
        (LEDGER, "Ledger", "Ledger"),
        (holding_keeper, "a table", "'guard_holding_keeper'"),
    ):
        with pytest.raises(RuntimeError) as caught:
            db.execute(delete(table))
        db.rollback()
        assert f"in '{table.name}' ({name})" in str(caught.value)
        assert f"with a schema for {of}, or with one for what the rows" in str(caught.value)


def test_a_row_that_replaces_another(db: Session) -> None:
    """The database removes that first, and what refers to it goes with it."""

    guard(db, Holding)
    for statement in (
        insert(Safe).prefix_with("OR REPLACE").values(id=1, name="x"),
        text("REPLACE INTO guard_safe (id, name) VALUES (1, 'x')"),
    ):
        with pytest.raises(RuntimeError, match=r"\(Holding\) with the rows that this statement"):
            db.execute(statement)
        db.rollback()


def test_a_key_that_a_parameter_changes() -> None:
    """What a statement sets can be known by the names of its parameters alone."""

    tables = MetaData()
    parent = Table(
        "parent", tables, Column("id", sa.Integer, primary_key=True), Column("name", String(20))
    )
    child = Table(
        "child",
        tables,
        Column("id", sa.Integer, primary_key=True),
        Column("parent_id", ForeignKey("parent.id", onupdate="CASCADE")),
    )
    engine = an_engine()
    tables.create_all(engine)
    WriteGuard(engine, child)
    one = update(parent).where(parent.c.id == bindparam("number"))
    with engine.begin() as connection:
        connection.execute(insert(parent), [{"id": 1}, {"id": 2}])
        connection.execute(one, [{"number": 1, "name": "x"}, {"number": 2, "name": "y"}])
        with pytest.raises(RuntimeError, match="'child' .* with the rows that this statement"):
            connection.execute(one, [{"number": 1, "id": 3}, {"number": 2, "id": 4}])
        assert sorted(connection.execute(select(parent)).all()) == [(1, "x"), (2, "y")]
    engine.dispose()


def test_a_schema_of_a_table_without_a_class(db: Session) -> None:
    schema = columns_schema(
        {
            "tenant_id": HOLDING.c.tenant,
            "keepers": related(
                HOLDING, holding_keeper.c.keeper_id, holding_keeper.c.holding_id == HOLDING.c.id
            ),
        },
        kind="holding",
    )
    guard(db, schema)
    assert refused(db) == {"guard_holding", "guard_holding_keeper"}
    with writing(schema)(db, Holding, 1) as holding:
        holding.keepers.append(db.get(Keeper, 1))
    db.commit()
    with pytest.raises(RuntimeError, match=r"\('keepers' of 'guard_holding'\)"):
        db.execute(delete(holding_keeper))


def test_an_exemption(db: Session) -> None:
    exempted = guard(db, HOLDINGS)
    guard(db, Lending)
    change_it = exempted.exempt("The import checks each row by itself.")
    with change_it:
        change(db, name="x")
        with change_it:
            change(db, name="y")
        change(db, name="z")
        with pytest.raises(RuntimeError, match="Nobody decides"):
            add(db, Lending(holding_id=1, person="eve"))
    db.rollback()
    with pytest.raises(RuntimeError, match="Nobody decides"):
        change(db, name="x")
    db.rollback()
    change_it(change)(db, name="x")
    db.commit()
    with pytest.raises(ZeroDivisionError), change_it:
        _ = 1 / 0
    with pytest.raises(RuntimeError, match="Nobody decides"):
        change(db, name="y")


def test_an_exemption_is_one_of_the_code_that_has_it(db: Session) -> None:
    """Not one of other threads, and not one of a task that began before it."""

    found: list[tuple[WriteGuard, ...]] = []
    exempted, before = guard(db, HOLDINGS), copy_context()

    def look() -> None:
        found.append(_sqlalchemy_guard._EXEMPT.get())

    with exempted.exempt("a test"):
        look()
        before.run(look)
        thread = threading.Thread(target=before.run, args=[look])
        thread.start()
        thread.join()
    assert found == [(exempted,), (), ()]


@pytest.mark.parametrize("reason", ["", "  ", None, 5])
def test_an_exemption_needs_a_reason(reason: Any, db: Session) -> None:
    with pytest.raises(TypeError, match="needs the reason"):
        guard(db, HOLDINGS).exempt(reason)


def test_a_guard_that_only_reports(db: Session, caplog: pytest.LogCaptureFixture) -> None:
    guard(db, HOLDINGS, report_only=True)
    with caplog.at_level(logging.WARNING, LOGGER):
        changed(db)
        db.commit()
        assert caplog.messages == []
        change(db, name="very private")
        by_driver(db, "UPDATE guard_holding SET name = 'very private' WHERE id = 1")
        db.commit()
    assert db.get(Holding, 1).name == "very private"
    by_session, by_text = caplog.messages
    for message in (by_session, by_text):
        assert message.startswith("A guard would refuse this, sent by ")
        assert f"{__file__}:" in message
        assert "Nobody decides what this statement stores in 'guard_holding' (Holding)" in message
        assert "very private" not in message
    assert "UPDATE guard_holding SET name = WHERE id = 1" in by_text


def test_where_a_statement_was_sent(db: Session, caplog: pytest.LogCaptureFixture) -> None:
    # It looks beside the code that is running only if no code of the application is.
    pytest.importorskip("greenlet")
    guard(db, HOLDINGS, report_only=True)
    with caplog.at_level(logging.WARNING, LOGGER):
        change(db, name="x")
    (message,) = caplog.messages
    assert f"sent by {__file__}:" in message


def test_a_statement_that_is_sent_again(db: Session) -> None:
    """What SQLAlchemy has compiled is read once, and judged each time."""

    kept = guard(db, HOLDINGS)
    for name in "xyz":
        with pytest.raises(RuntimeError, match="Nobody decides"):
            change(db, name=name)
        db.rollback()
        changed(db)
        change(db, Safe, name=name)
        db.commit()
    gc.collect()
    assert 1 <= len(kept._about().written) <= 4


def test_an_engine_with_other_options(db: Session, database: Any) -> None:
    other = database.execution_options(isolation_level="AUTOCOMMIT")
    with suppress(InvalidRequestError):
        # An error of some versions, such as 2.0.36: such an engine cannot be given more.
        other = other.execution_options(logging_token="x")
    with other.connect() as connection:
        connection.execute(update(Holding).values(name="x"))
        guard(db, HOLDINGS)
        # Both have the connections of the one that they are made from.
        with pytest.raises(RuntimeError, match="Nobody decides"):
            connection.execute(update(Holding).values(name="y"))
    GUARDS.append(WriteGuard(other, Safe))
    with pytest.raises(RuntimeError, match=r"'guard_safe' \(Safe\)"):
        change(db, Safe, name="x")


def test_another_engine_is_not_guarded(db: Session, database: Any) -> None:
    guard(db, Base)
    engine = an_engine(database.url)
    with Session(engine) as other:
        change(other, name="x")
        other.commit()
    engine.dispose()
    assert db.get(Holding, 1).name == "x"


def test_a_delete_in_a_query(db: Session) -> None:
    if db.get_bind().dialect.name != "postgresql":
        pytest.skip("Only PostgreSQL has that.")
    linked(db, 2, 2)
    guard(db, Holding)
    gone = delete(holding_keeper).returning(holding_keeper.c.keeper_id).cte("gone")
    with pytest.raises(RuntimeError, match="Nobody decides"):
        db.execute(select(gone)).all()
    db.rollback()
    with pytest.raises(RuntimeError, match="Nobody decides"):
        db.execute(
            text("WITH gone AS (DELETE FROM guard_holding_keeper RETURNING 1) SELECT * FROM gone")
        )


def run(steps: Any) -> Any:
    return asyncio.run(steps)


def test_with_asyncio(tmp_path: Any, caplog: pytest.LogCaptureFixture) -> None:
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    async def steps() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'guard.db'}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        reporting = WriteGuard(engine, Safe, report_only=True)
        closed = WriteGuard(engine.execution_options(logging_token="x"), HOLDINGS)

        @closed.exempt("a test")
        async def fill(session: Any) -> None:
            session.add(Holding(id=1))
            await session.commit()

        async with AsyncSession(engine) as session:
            await fill(session)
            with caplog.at_level(logging.WARNING, LOGGER):
                session.add(Safe())
                await session.commit()
            with pytest.raises(RuntimeError, match="Nobody decides"):
                await session.execute(update(Holding).values(name="x"))
            await session.rollback()
            async with writing(HOLDINGS)(session, Holding, 1) as holding:
                holding.name = "y"
            await session.commit()
            async with closed.exempt("a test"), reporting.exempt("a test"):
                await session.execute(update(Holding).values(name=Holding.name + "z"))
                await session.execute(update(Safe).values(name="z"))
                await session.commit()
            assert (await session.scalars(select(Holding.name))).all() == ["yz"]
        await engine.dispose()

    run(steps())
    (message,) = caplog.messages
    assert f"sent by {__file__}:" in message


def test_a_class_that_is_mapped_by_hand(db: Session) -> None:
    mapped = registry()

    class Thing:
        pass

    table = Table("guard_thing", mapped.metadata, Column("id", sa.Integer, primary_key=True))
    mapped.map_imperatively(Thing, table)
    guard(db, Thing)
    with pytest.raises(RuntimeError, match=r"'guard_thing' \(Thing\)"):
        add(db, Thing())


def test_an_alias_and_a_table_of_the_same_name(db: Session) -> None:
    guard(db, Holding)
    with pytest.raises(RuntimeError, match="Nobody decides"):
        db.execute(update(aliased(Holding)).values(name="x"))
    db.rollback()
    # What the driver says of a table that does not exist.
    elsewhere = Table("guard_holding", MetaData(schema=f"x{uuid4().hex}"), Column("id"))
    with pytest.raises((OperationalError, ProgrammingError, RuntimeError)):
        db.execute(delete(elsewhere))

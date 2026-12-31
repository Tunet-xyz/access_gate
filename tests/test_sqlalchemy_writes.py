"""GuardedWrite: a change of mapped objects that is kept only if what it stores is allowed."""

from __future__ import annotations

import logging
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import suppress
from enum import Enum
from fractions import Fraction
from typing import Any

import pytest

sa = pytest.importorskip("sqlalchemy")

from sql_texts import ENDING, TEXTS  # noqa: E402
from sqlalchemy import (  # noqa: E402
    JSON,
    Column,
    Computed,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    event,
    insert,
    select,
    text,
    update,
)
from sqlalchemy.exc import (  # noqa: E402
    IntegrityError,
    NoResultFound,
    OperationalError,
    PendingRollbackError,
)
from sqlalchemy.ext.declarative import ConcreteBase  # noqa: E402
from sqlalchemy.ext.mutable import MutableDict  # noqa: E402
from sqlalchemy.orm import (  # noqa: E402
    DeclarativeBase,
    Session,
    aliased,
    column_property,
    mapped_column,
    relationship,
    scoped_session,
    sessionmaker,
    with_loader_criteria,
)

from access_gate import (  # noqa: E402
    ActionAttribute,
    AttributePolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    ErrorMode,
    FunctionPolicy,
    MissEffect,
    Not,
    Resource,
    ResourceAttribute,
    ResourceSchema,
    RolePolicy,
    SessionAssurancePolicy,
    ShadowAuthorizationEngine,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.adapters import _sqlalchemy_objects, _sqlalchemy_writes  # noqa: E402
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    GuardedWrite,
    columns_schema,
    filter_select,
    object_resource,
    related,
)

UPDATE, CREATE, DELETE, READ = "memo:update", "memo:create", "memo:delete", "memo:read"
ACTIONS = {UPDATE, CREATE, DELETE, READ}
LOGGER = "access_gate.adapters.sqlalchemy"


class Base(DeclarativeBase):
    pass


shares = Table(
    "write_share",
    Base.metadata,
    Column("memo_id", ForeignKey("write_memo.id"), primary_key=True),
    Column("reader_id", ForeignKey("write_reader.id"), primary_key=True),
)
cites = Table(
    "write_cite",
    Base.metadata,
    Column("citing_id", ForeignKey("write_memo.id"), primary_key=True),
    Column("cited_id", ForeignKey("write_memo.id"), primary_key=True),
)


class Folder(Base):
    """Its children go with it, and so does one that it no longer has."""

    __tablename__ = "write_folder"

    id = mapped_column(Integer, primary_key=True)
    tenant = mapped_column(String(20))
    parent_id = mapped_column(ForeignKey("write_folder.id"), nullable=True)

    children = relationship("Folder", cascade="all, delete-orphan", back_populates="parent")
    parent = relationship("Folder", back_populates="children", remote_side=[id])


class Crew(Base):
    __tablename__ = "write_crew"

    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String(20), default="")


class Reader(Base):
    __tablename__ = "write_reader"

    id = mapped_column(Integer, primary_key=True)
    active = mapped_column(Integer, default=1)
    shared = relationship("Memo", secondary=shares, back_populates="readers")
    # The same rows, in a relationship that does not say so.
    unheard = relationship("Memo", secondary=shares, overlaps="shared,readers")


class Note(Base):
    __tablename__ = "write_note"

    id = mapped_column(Integer, primary_key=True)
    memo_id = mapped_column(ForeignKey("write_memo.id"), nullable=True)
    said = mapped_column(String(20), default="")


class Memo(Base):
    __tablename__ = "write_memo"

    id = mapped_column(Integer, primary_key=True)
    form = mapped_column(String(20))
    tenant = mapped_column(String(20))
    owner = mapped_column(Integer, nullable=True)
    status = mapped_column(String(20), default="draft")
    title = mapped_column(String(20), default="")
    body = mapped_column(String(50), default="", deferred=True)
    labels = mapped_column(MutableDict.as_mutable(JSON), default=dict)
    score = mapped_column(sa.Float, nullable=True)
    stored = mapped_column(Integer, default=0, onupdate=lambda: next(CLOCK))
    revision = mapped_column(Integer, nullable=False)
    twice = mapped_column(Integer, Computed("owner * 2"))
    crew_id = mapped_column(ForeignKey("write_crew.id"), nullable=True)

    crew = relationship(Crew)
    readers = relationship(Reader, secondary=shares, back_populates="shared")
    notes = relationship(Note, cascade="all, delete-orphan")

    __mapper_args__ = {
        "polymorphic_on": form,
        "polymorphic_identity": "memo",
        "version_id_col": revision,
    }


class Letter(Memo):
    """In the same table."""

    __mapper_args__ = {"polymorphic_identity": "letter"}


class Report(Memo):
    """A row in the table of memos, and one in its own."""

    __tablename__ = "write_report"

    id = mapped_column(ForeignKey(Memo.id), primary_key=True)
    pages = mapped_column(Integer, default=1)

    __mapper_args__ = {"polymorphic_identity": "report"}


class Cell(Base):
    __tablename__ = "write_cell"

    tenant = mapped_column(String(20), primary_key=True)
    number = mapped_column(Integer, primary_key=True, autoincrement=False)
    said = mapped_column(String(20), default="")


class Kept(Base):
    """What a sink writes to the database of the application."""

    __tablename__ = "write_kept"

    id = mapped_column(Integer, primary_key=True)
    allowed = mapped_column(Integer)


CLOCK = iter(range(1, 1_000_000))
MEMOS = columns_schema(
    {"tenant_id": Memo.tenant, "owner_id": Memo.owner, "status": Memo.status},
    kind="memo",
    text=["owner_id"],
)
FOLDERS = columns_schema({"tenant_id": Folder.tenant}, kind="folder")
ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))

    @property
    def told(self) -> list[tuple[str, bool, str | None, object]]:
        """Which object, whether it was allowed, by which policy, and in which state."""

        return [
            (
                str(request.resource and request.resource.identifier),
                decision.allowed,
                decision.policy,
                decision.metadata.get("resource_state"),
            )
            for request, decision in self.records
        ]


def rules() -> list[Any]:
    return [TenantBoundaryPolicy(), RolePolicy({"editor"}, actions=ACTIONS, name="roles")]


def gate(trail: Trail | None = None, *more: Any, **options: Any) -> AuthorizationEngine:
    return AuthorizationEngine([*rules(), *more], audit_sink=trail, **options)


def guarded(
    action: str = UPDATE,
    trail: Trail | None = None,
    *more: Any,
    subject: Subject = ANN,
    schema: Any = MEMOS,
    **options: Any,
) -> GuardedWrite:
    return GuardedWrite(gate(trail, *more), subject, action, schema, **options)


SQLITE = ["as it is", "with BEGIN"] + ["autocommit=False"] * (sys.version_info >= (3, 12))


@pytest.fixture(scope="module", params=SQLITE)
def database(
    request: pytest.FixtureRequest, sqlalchemy_url: str, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Any]:
    """SQLite as its driver begins transactions, and in both ways that SQLAlchemy's guide has."""

    url, options = sqlalchemy_url, {}
    if url == "sqlite://":
        url = f"sqlite:///{tmp_path_factory.mktemp('writes')}/writes.db"
    elif request.param != "as it is":
        pytest.skip("Only SQLite's driver has more than one way to begin a transaction.")
    if request.param == "autocommit=False":
        options["connect_args"] = {"autocommit": False}
    engine = sa.create_engine(url, **options)
    if request.param == "with BEGIN":

        @event.listens_for(engine, "connect")
        def connect(connection: Any, _: object) -> None:
            connection.isolation_level = None

        @event.listens_for(engine, "begin")
        def begin(connection: Any) -> None:
            connection.exec_driver_sql("BEGIN")

    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def db(database: Any) -> Iterator[Session]:
    """Memos 1, 2 and 3 of acme and 4 of globex, a letter 5 and a report 6 of acme."""

    with Session(database) as session:
        session.add_all([Crew(id=1), Crew(id=2), Reader(id=1), Reader(id=2), Reader(id=3)])
        session.flush()
        session.add_all(
            [
                Memo(id=1, tenant="acme", owner=7, title="one"),
                Memo(id=2, tenant="acme", owner=8, title="two"),
                Memo(id=3, tenant="acme", owner=7, title="three"),
                Memo(id=4, tenant="globex", owner=9, title="four"),
                Letter(id=5, tenant="acme", owner=7, title="five"),
                Report(id=6, tenant="acme", owner=7, title="six", pages=10),
                Cell(tenant="acme", number=1),
                Cell(tenant="globex", number=1),
            ]
        )
        session.flush()
        session.add_all([Note(id=1, memo_id=1, said="a"), Note(id=2, memo_id=4, said="b")])
        session.execute(shares.insert(), [{"memo_id": 1, "reader_id": 1}])
        session.commit()
    with Session(database) as session:
        yield session
    with database.begin() as connection:
        connection.execute(update(Folder.__table__).values(parent_id=None))
        for table in reversed(Base.metadata.sorted_tables):
            connection.execute(table.delete())


def rows(session: Session) -> dict[int, tuple[str, int | None, str, str]]:
    """What is stored, as another connection sees it."""

    memo = Memo.__table__.c
    with session.get_bind().connect() as connection:
        found = connection.execute(
            select(memo.id, memo.tenant, memo.owner, memo.status, memo.title)
        )
        return {row.id: tuple(row[1:]) for row in found}


def titles(session: Session) -> dict[int, str]:
    return {key: row[-1] for key, row in rows(session).items()}


AT_FIRST = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}


# -- An object that exists ----------------------------------------------------------


def test_a_change_that_is_allowed_is_stored_and_recorded_once(db: Session) -> None:
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        assert isinstance(memo, Memo)
        memo.title, memo.status = "new", "final"
    assert trail.told == [("1", True, "roles", "written")]
    db.commit()

    assert rows(db)[1] == ("acme", 7, "final", "new")
    ((request, _),) = trail.records
    assert request.resource == Resource(
        "memo", "1", {"tenant_id": "acme", "owner_id": "7", "status": "final"}
    )
    assert request.action_attributes == {
        "changed": ("status", "title"),
        "previous": {"tenant_id": "acme", "owner_id": "7", "status": "draft"},
    }


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"tenant": "globex"}, id="another tenant"),
        pytest.param({"tenant": "globex", "title": "taken"}, id="and more"),
        pytest.param({"tenant": ""}, id="no tenant"),
    ],
)
def test_a_change_may_not_make_of_an_object_what_the_subject_may_not_change(
    db: Session, change: dict[str, Any]
) -> None:
    trail = Trail()
    with (
        pytest.raises(AuthorizationDenied) as refused,
        guarded(UPDATE, trail)(db, Memo, 1) as memo,
    ):
        for name, value in change.items():
            setattr(memo, name, value)

    assert refused.value.decision.policy == "tenant_boundary"
    assert trail.told == [("1", False, "tenant_boundary", "written")]
    assert trail.records[0][0].resource.attributes["tenant_id"] == change["tenant"]
    # The object has what is stored again, and nothing is left to be stored later.
    assert (memo.tenant, memo.title) == ("acme", "one")
    db.commit()
    assert rows(db)[1] == ("acme", 7, "draft", "one")


def test_an_object_that_may_not_be_changed_as_it_is_never_reaches_the_block(db: Session) -> None:
    trail, entered = Trail(), []
    with (
        pytest.raises(AuthorizationDenied) as refused,
        guarded(UPDATE, trail)(db, Memo, 4) as memo,
    ):
        entered.append(memo)

    assert not entered
    assert refused.value.decision.policy == "tenant_boundary"
    assert trail.told == [("4", False, "tenant_boundary", "stored")]
    assert trail.records[0][0].action_attributes["changed"] == ()


@pytest.mark.parametrize("key", [99, None])
def test_an_object_that_is_not_there(db: Session, key: int | None) -> None:
    trail = Trail()
    with pytest.raises(NoResultFound, match="no such Memo"), guarded(UPDATE, trail)(db, Memo, key):
        pass
    assert not trail.records and not db.in_nested_transaction()


def test_an_object_that_the_session_has_and_the_table_no_longer(db: Session) -> None:
    """Someone else has deleted it since it was loaded."""

    trail, memo = Trail(), db.get(Memo, 3)
    db.connection().exec_driver_sql("DELETE FROM write_memo WHERE id = 3")
    for target in ((Memo, 3), (memo,)):
        with (
            pytest.raises(NoResultFound, match="no such Memo"),
            guarded(UPDATE, trail)(db, *target),
        ):
            pass
    assert not trail.records and not db.in_nested_transaction()


def test_a_block_for_an_object_that_is_loaded(db: Session) -> None:
    memo = db.get(Memo, 1)
    with guarded()(db, memo) as same:
        assert same is memo
        memo.title = "new"
    db.commit()
    assert titles(db)[1] == "new"

    other = db.get(Memo, 4)
    with pytest.raises(AuthorizationDenied), guarded()(db, other):
        pass


def test_what_counts_is_the_row_and_not_the_object_that_was_loaded(db: Session) -> None:
    """Someone else has changed it since."""

    with Session(db.get_bind(), expire_on_commit=False) as mine:
        first, second = mine.get(Memo, 1), mine.get(Memo, 2)
        mine.commit()
        with Session(db.get_bind()) as other:
            other.execute(update(Memo).where(Memo.id == 1).values(title="theirs", status="final"))
            other.execute(update(Memo).where(Memo.id == 2).values(tenant="globex"))
            other.commit()

        with pytest.raises(AuthorizationDenied) as refused, guarded()(mine, second):
            pass
        assert refused.value.decision.metadata["resource_state"] == "stored"

        trail = Trail()
        assert first.title == "one"
        with guarded(UPDATE, trail)(mine, first):
            # It is what is stored now, so a form does not undo what someone else has done.
            assert (first.title, first.status) == ("theirs", "final")
            first.owner = 8
        assert trail.records[0][0].action_attributes["changed"] == ("owner_id",)
        mine.commit()
    assert rows(db)[1] == ("acme", 8, "final", "theirs")


def test_a_row_that_was_changed_since_the_transaction_began(db: Session) -> None:
    """What MySQL shows a transaction is what there was at its first query, unless it locks."""

    if db.get_bind().dialect.name == "sqlite":
        pytest.skip("Nobody else can write to it while this session reads.")
    with Session(db.get_bind()) as mine:
        first, second = mine.get(Memo, 1), mine.get(Memo, 2)
        with Session(db.get_bind()) as other:
            other.execute(update(Memo).where(Memo.id == 1).values(title="theirs"))
            other.execute(update(Memo).where(Memo.id == 2).values(tenant="globex"))
            other.commit()
        with pytest.raises(AuthorizationDenied), guarded()(mine, second):
            pass
        with guarded()(mine, first):
            assert first.title == "theirs"
            first.owner = 8
        mine.commit()
    assert rows(db)[1] == ("acme", 8, "draft", "theirs")


def not_final(request: AuthorizationRequest) -> Decision | None:
    """What is final is not changed, but something can be made so."""

    is_made_so = "status" in request.action_attributes.get("changed", ())
    if request.resource.attributes["status"] == "final" and not is_made_so:
        return Decision.deny("It is final.", policy="final")
    return None


def test_two_writers_of_one_object(db: Session) -> None:
    """The second waits for the first, and is decided on what that one has stored."""

    if db.get_bind().dialect.name == "sqlite":
        pytest.skip("SQLite does not lock a row.")
    write = guarded(UPDATE, None, FunctionPolicy("final", not_final))
    is_open, has_read, answers = threading.Event(), threading.Event(), []

    def second() -> None:
        with Session(db.get_bind()) as session:
            memo = session.get(Memo, 1)
            answers.append(memo.status)
            has_read.set()
            is_open.wait(30)
            try:
                with write(session, memo):
                    memo.title = "late"
                session.commit()
                answers.append("stored")
            except AuthorizationDenied as refused:
                answers.append(str(refused.decision.policy))

    other = threading.Thread(target=second)
    other.start()
    assert has_read.wait(30)
    with write(db, Memo, 1) as memo:
        is_open.set()
        other.join(0.5)
        assert other.is_alive() and answers == ["draft"]
        memo.status = "final"
    db.commit()
    other.join(30)
    assert answers == ["draft", "final"]
    assert rows(db)[1] == ("acme", 7, "final", "one")


@pytest.mark.parametrize("is_stale", [False, True])
def test_others_can_refer_to_the_object_meanwhile(db: Session, is_stale: bool) -> None:
    """PostgreSQL has a lock that lets them, for a comment on a memo that is being changed."""

    if db.get_bind().dialect.name != "postgresql":
        pytest.skip("Others have one lock for every change.")
    memo = db.get(Memo, 1)
    if is_stale:
        with Session(db.get_bind()) as other:
            other.execute(update(Memo).where(Memo.id == 1).values(title="theirs"))
            other.commit()
    with guarded()(db, memo), Session(db.get_bind()) as other:
        assert memo.title == ("theirs" if is_stale else "one")
        memo.status = "final"
        db.flush()
        other.execute(text("SET LOCAL lock_timeout = '3s'"))
        other.add(Note(id=9, memo_id=1, said="meanwhile"))
        other.commit()
    db.commit()
    assert db.get(Note, 9).said == "meanwhile" and rows(db)[1][2] == "final"


@pytest.mark.parametrize("journal", ["delete", "wal"])
def test_two_writers_of_one_object_in_sqlite(tmp_path: Any, journal: str) -> None:
    """It has no lock for a row, and stores no change that rests on what has changed since."""

    engine = sa.create_engine(f"sqlite:///{tmp_path}/two.db", connect_args={"timeout": 0})
    with engine.connect() as connection:
        connection.exec_driver_sql(f"PRAGMA journal_mode = {journal}")
    Base.metadata.create_all(engine)
    write = guarded(UPDATE, None, FunctionPolicy("final", not_final))
    with Session(engine) as one, Session(engine) as two:
        one.add(Memo(id=1, tenant="acme"))
        one.commit()
        stored = []
        with pytest.raises(OperationalError, match="database is locked"):
            with write(one, Memo, 1) as memo:
                try:
                    with write(two, Memo, 1) as same:
                        same.status = "final"
                    two.commit()
                    stored.append("final")
                except OperationalError:
                    two.rollback()
                    stored.append("draft")
                    raise
                memo.title = "late"
        one.rollback()
        assert stored == ["final" if journal == "wal" else "draft"]
        assert rows(one)[1] == ("acme", None, stored[0], "")
    engine.dispose()


def test_a_rollback_after_the_block_undoes_it_too(
    db: Session, request: pytest.FixtureRequest
) -> None:
    """But not where SQLite's driver has begun no transaction, as the guide says."""

    with guarded()(db, Memo, 1) as memo:
        memo.title = "new"
    db.rollback()
    is_lite = db.get_bind().dialect.name == "sqlite"
    is_stored = is_lite and "[as it is" in request.node.name
    assert titles(db)[1] == ("new" if is_stored else "one")


def test_a_block_that_changes_nothing(db: Session) -> None:
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1):
        pass
    assert trail.told == [("1", True, "roles", "written")]
    assert trail.records[0][0].action_attributes["changed"] == ()


def test_an_error_in_the_block_undoes_it_and_nothing_is_recorded(db: Session) -> None:
    trail = Trail()
    with pytest.raises(LookupError, match="mine"), guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.title = "new"
        db.flush()
        raise LookupError("mine")
    assert not trail.records
    assert memo.title == "one"
    db.commit()
    assert titles(db) == AT_FIRST


def test_what_the_database_refuses_is_undone_and_goes_on(db: Session) -> None:
    trail = Trail()
    with pytest.raises(IntegrityError), guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.title = "new"
        db.flush()
        db.add(Crew(id=1))
        db.flush()
    with pytest.raises(IntegrityError), guarded(UPDATE, trail)(db, Memo, 1) as memo:
        # Only at the end of the block.
        db.add(Crew(id=1))
    assert not trail.records

    # The session goes on.
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        assert memo.title == "one"
        memo.title = "new"
    db.commit()
    assert titles(db)[1] == "new"


def test_a_refusal_undoes_only_the_block(db: Session) -> None:
    db.add(Crew(id=9))
    with guarded()(db, Memo, 1) as memo:
        memo.title = "kept"
    with pytest.raises(AuthorizationDenied), guarded()(db, Memo, 2) as memo:
        memo.tenant = "globex"
    db.add(Crew(id=10))
    db.commit()

    assert titles(db) == {**AT_FIRST, 1: "kept"}
    assert rows(db)[2][0] == "acme"
    assert db.scalars(select(Crew.id).order_by(Crew.id)).all() == [1, 2, 9, 10]


def test_a_block_can_be_left_with_return(db: Session) -> None:
    def view(tenant: str) -> str:
        with guarded()(db, Memo, 1) as memo:
            memo.tenant = tenant
            return "done"
        raise AssertionError

    with pytest.raises(AuthorizationDenied):
        view("globex")
    assert view("acme") == "done"


# -- What is told of a change --------------------------------------------------------


def names(trail: Trail) -> tuple[str, ...]:
    ((request, _),) = trail.records
    return request.action_attributes["changed"]


HELD: list[Any] = []


def held(instance: Any) -> Any:
    """A session keeps no object that is not changed yet, if nobody else does."""

    HELD[:] = [*HELD[-9:], instance]
    return instance


CHANGES: dict[str, tuple[Callable[[Session, Memo], object], tuple[str, ...]]] = {
    "columns": (lambda _, memo: setattr(memo, "title", "new"), ("title",)),
    "attributes of the schema": (
        lambda _, memo: (setattr(memo, "owner", 8), setattr(memo, "tenant", "acme")),
        ("owner_id",),
    ),
    "a value that is the same": (lambda _, memo: setattr(memo, "title", "one"), ()),
    "back to what it was": (
        lambda db, memo: (
            setattr(memo, "title", "new"),
            db.flush(),
            setattr(memo, "title", "one"),
        ),
        (),
    ),
    "a document, in place": (lambda _, memo: memo.labels.update(a=1), ("labels",)),
    "a number that was null": (lambda _, memo: setattr(memo, "score", 1.5), ("score",)),
    "a column that is not loaded": (lambda _, memo: setattr(memo, "body", "long"), ("body",)),
    "one row that it refers to": (
        lambda db, memo: setattr(memo, "crew", db.get(Crew, 1)),
        ("crew_id",),
    ),
    "many rows that refer to it": (lambda _, memo: memo.notes.append(Note(id=3)), ("notes",)),
    "fewer of them": (lambda _, memo: memo.notes.clear(), ("notes",)),
    "links to many rows": (
        lambda db, memo: memo.readers.append(db.get(Reader, 2)),
        ("readers",),
    ),
    "the other side of the links": (
        lambda db, memo: held(db.get(Reader, 2)).shared.append(memo),
        ("readers",),
    ),
    "a time of the last change that the code sets": (
        lambda _, memo: setattr(memo, "stored", 77),
        ("stored",),
    ),
    "another key": (lambda _, memo: setattr(memo, "id", 100), ("id",)),
}


@pytest.mark.parametrize(("change", "expected"), CHANGES.values(), ids=CHANGES)
def test_the_policies_are_told_what_a_write_changes(
    db: Session, change: Callable[[Session, Memo], object], expected: tuple[str, ...]
) -> None:
    trail = Trail()
    if expected == ("id",):
        # Nothing may refer to it.
        db.execute(shares.delete())
        db.execute(Note.__table__.delete())
        db.commit()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        change(db, memo)
    assert names(trail) == expected
    db.commit()


def test_a_statement_for_the_row_of_the_object_is_seen_in_the_row(db: Session) -> None:
    """Of a mapping that has fewer columns, or of a trigger, as this one for all writes of notes."""

    if db.get_bind().dialect.name != "sqlite":
        pytest.skip("Triggers are written differently.")
    db.execute(
        text(
            "CREATE TRIGGER write_taken AFTER INSERT ON write_note BEGIN "
            "UPDATE write_memo SET tenant = NEW.said WHERE id = NEW.memo_id; END"
        )
    )
    db.commit()
    try:
        with guarded()(db, Memo, 1) as memo:
            memo.notes.append(Note(id=3, said="acme"))
        with pytest.raises(AuthorizationDenied), guarded()(db, Memo, 1) as memo:
            memo.notes.append(Note(id=4, said="globex"))
        db.commit()
        assert rows(db)[1][0] == "acme"
    finally:
        db.rollback()
        db.execute(text("DROP TRIGGER write_taken"))
        db.commit()


def test_links_that_are_an_attribute_have_changed_if_the_attribute_has(db: Session) -> None:
    schema = columns_schema(
        {"tenant_id": Memo.tenant, "readers": related(Memo.readers)}, kind="memo", text=["readers"]
    )
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
        reader = memo.readers.pop()
        db.flush()
        memo.readers.append(reader)
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
        memo.readers.append(db.get(Reader, 3))
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
        # From the other side, by a relationship that the one of the memo does not know.
        held(db.get(Reader, 2)).unheard.append(memo)
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
        db.execute(shares.delete())
    states = [
        (request.action_attributes["changed"], request.resource.attributes["readers"])
        for request, _ in trail.records
    ]
    assert states == [
        ((), ("1",)),
        (("readers",), ("1", "3")),
        (("readers",), ("1", "2", "3")),
        (("readers",), ()),
    ]


def test_links_that_the_attribute_does_not_show_are_told_as_well(db: Session) -> None:
    """One to a reader who does not count, or whose value another one has already."""

    db.get(Reader, 2).active = 0
    db.commit()
    active = columns_schema(
        {"tenant_id": Memo.tenant, "states": related(Memo.readers, Reader.active)}, kind="memo"
    )
    for schema, key in ((SHARED, 2), (active, 3)):
        trail = Trail()
        with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
            memo.readers.append(db.get(Reader, key))
        assert names(trail) == ("readers",)
        db.rollback()


def test_the_order_of_the_attributes_does_not_matter(db: Session) -> None:
    """Those of other rows first, and then those that have another name in the class."""

    schema = columns_schema(
        {"readers": related(Memo.readers), "tenant_id": Memo.tenant, "owner_id": Memo.owner},
        kind="memo",
        text=["readers", "owner_id"],
    )
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
        memo.owner = 8
    assert names(trail) == ("owner_id",)
    assert object_resource(memo, schema) == Resource(
        "memo", "1", {"readers": ("1",), "tenant_id": "acme", "owner_id": "8"}
    )


class Unclear:
    def __bool__(self) -> bool:
        raise ValueError("The truth value of an array is ambiguous.")


class Sealed:
    """A value of a column of which Python cannot say whether it equals another, as of an array."""

    def __init__(self, held: str, fails: bool = False) -> None:
        self.held, self.fails = held, fails

    def __eq__(self, other: object) -> Any:
        return Unclear()

    __hash__ = None  # type: ignore[assignment]


class SealedText(sa.TypeDecorator):
    impl = String(20)
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> str:
        if value.fails:
            raise ValueError("Not to be stored.")
        return value.held

    def process_result_value(self, value: Any, dialect: Any) -> Sealed:
        return Sealed(value, value == "unknown")


def test_values_that_only_their_column_can_compare(db: Session) -> None:
    class Other(DeclarativeBase):
        pass

    class Paper(Other):
        __tablename__ = "write_memo"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))
        title = mapped_column(String(20))
        status = mapped_column(SealedText)
        # What is computed by a query is no column that a write changes.
        loud = column_property(sa.func.upper(title))

    schema = columns_schema({"tenant_id": Paper.tenant}, kind="memo")
    for key, status, expected in ((1, "draft", ("title",)), (2, "sent", ("status", "title"))):
        trail = Trail()
        with guarded(UPDATE, trail, schema=schema)(db, Paper, key) as paper:
            assert paper.loud == AT_FIRST[key].upper()
            paper.status, paper.title = Sealed(status), "new"
        assert names(trail) == expected
    # What cannot be compared as it is stored has changed, for all that is known.
    db.execute(update(Memo).where(Memo.id == 3).values(status="unknown"))
    db.commit()
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Paper, 3) as paper:
        paper.title = "new"
    assert names(trail) == ("status", "title")


def test_a_role_that_may_change_only_some_columns(db: Session) -> None:
    only = AttributePolicy(
        Not(ActionAttribute("changed").subset_of(["title", "notes"])),
        name="only these",
        actions={UPDATE},
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    with guarded(UPDATE, None, only)(db, Memo, 1) as memo:
        memo.title = "new"
        memo.notes.append(Note(id=3))
    for name, value in {"labels": {"a": 1}, "body": "x", "crew_id": 1, "owner": 8}.items():
        with (
            pytest.raises(AuthorizationDenied) as refused,
            guarded(UPDATE, None, only)(db, Memo, 1) as memo,
        ):
            memo.title = "newer"
            setattr(memo, name, value)
        assert refused.value.decision.policy == "only these"


def test_a_name_that_would_mean_two_things_is_refused(db: Session) -> None:
    for attributes in ({"title": Memo.status}, {"notes": Memo.status}, {"id": Memo.owner}):
        schema = columns_schema({"tenant_id": Memo.tenant, **attributes}, kind="memo")
        if "id" in attributes:
            # The identifier is the key of the row, and says so.
            continue
        write = guarded(schema=schema)
        for _ in range(2):
            with (
                pytest.raises(ValueError, match="Name the attribute differently"),
                write(db, Memo, 1),
            ):
                pass
            # Where nothing is changed they mean one thing each.
            told = object_resource(db.get(Memo, 1), schema).attributes
            assert dict(told) == {"tenant_id": "acme", next(iter(attributes)): "draft"}


# -- What was changed before the block ------------------------------------------------


def test_changes_from_before_the_block_are_refused(db: Session) -> None:
    """They would be stored before the row is read, which would then have them already."""

    memo = db.get(Memo, 4)
    memo.tenant = "acme"
    with pytest.raises(RuntimeError, match="not stored yet"), guarded()(db, memo):
        pass
    assert titles(db) == AT_FIRST and memo.tenant == "acme"
    db.rollback()

    db.add(Memo(id=9, tenant="acme"))
    with pytest.raises(RuntimeError, match="not stored yet"), guarded(CREATE)(db):
        pass
    db.rollback()

    db.delete(db.get(Memo, 4))
    with pytest.raises(RuntimeError, match="not stored yet"), guarded()(db, Memo, 1):
        pass
    db.rollback()

    held(db.get(Memo, 4)).readers.append(db.get(Reader, 1))
    with pytest.raises(RuntimeError, match="not stored yet"), guarded()(db, Memo, 1):
        pass
    db.rollback()

    # What is assigned as it was is no change.
    memo = db.get(Memo, 1)
    memo.title = "one"
    assert memo in db.dirty
    with guarded()(db, memo):
        pass
    memo.title = "one"
    db.flush()
    with guarded()(db, memo):
        pass
    # Of others they are stored, as they were to be.
    db.add(Crew(id=9))
    db.get(Crew, 1).name = "new"
    with guarded()(db, Memo, 1) as memo:
        memo.crew_id = 9
    db.commit()
    assert db.get(Memo, 1).crew_id == 9


def test_what_a_query_has_stored_before_the_block_is_no_way_around_it(db: Session) -> None:
    memo = db.get(Memo, 4)
    memo.tenant = "acme"
    db.scalars(select(Crew)).all()  # stores it
    with (
        pytest.raises(RuntimeError, match="changed earlier in the transaction"),
        guarded()(db, memo),
    ):
        pass
    # Nor by its key, nor in a transaction inside of that one.
    with pytest.raises(RuntimeError, match="changed earlier"), guarded()(db, Memo, 4):
        pass
    with (
        db.begin_nested(),
        pytest.raises(RuntimeError, match="changed earlier"),
        guarded()(db, Memo, 4),
    ):
        pass
    # Other objects can be written, and this one in the next transaction.
    with guarded()(db, Memo, 1) as other:
        other.title = "new"
    db.rollback()
    with pytest.raises(AuthorizationDenied), guarded()(db, Memo, 4):
        pass
    db.get(Memo, 1).title = "newer"
    db.commit()
    with guarded()(db, Memo, 1) as other:
        other.title = "newest"


def test_a_change_of_what_the_schema_reads_from_other_rows_counts_too(db: Session) -> None:
    schema = columns_schema(
        {"tenant_id": Memo.tenant, "readers": related(Memo.readers)}, kind="memo", text=["readers"]
    )
    held(db.get(Memo, 1)).readers.append(db.get(Reader, 3))
    held(db.get(Memo, 2)).notes.append(Note(id=5))
    db.flush()
    with (
        pytest.raises(RuntimeError, match="changed earlier"),
        guarded(schema=schema)(db, Memo, 1),
    ):
        pass
    # What the policies cannot read is no such change.
    with guarded(schema=schema)(db, Memo, 2):
        pass
    with guarded()(db, Memo, 1):
        pass


def test_what_the_transaction_has_created_itself_can_be_written(db: Session) -> None:
    memo = Memo(id=9, tenant="acme")
    db.add(memo)
    db.flush()
    memo.title = "x"
    memo.id = 10
    db.flush()
    memo.title = "y"
    db.flush()
    with guarded()(db, Memo, 10):
        pass
    db.delete(memo)
    db.flush()
    db.add(Memo(id=10, tenant="acme"))
    db.flush()
    # That one could have been what another one was.
    with pytest.raises(RuntimeError, match="changed earlier"), guarded()(db, Memo, 10):
        pass


def test_a_row_that_a_statement_puts_where_a_deleted_one_was(db: Session) -> None:
    """It is not what was stored before the transaction, whoever has deleted that."""

    def put(key: int) -> None:
        values = {"form": "memo", "tenant": "acme", "title": "put", "revision": 1}
        db.execute(insert(Memo.__table__).values(id=key, **values))

    db.add(Memo(id=9, tenant="globex"))
    db.flush()
    db.delete(db.get(Memo, 9))
    db.flush()
    put(9)
    memo = db.get(Memo, 9)
    memo.id = 10
    db.flush()
    with pytest.raises(RuntimeError, match="changed earlier"), guarded()(db, memo):
        pass
    db.rollback()

    # Of one that is loaded the session knows it from a statement too.
    memo = db.get(Memo, 3)
    db.execute(sa.delete(Memo).where(Memo.id == 3))
    put(3)
    with pytest.raises(RuntimeError, match="changed earlier"), guarded()(db, Memo, 3):
        pass
    db.rollback()


def test_more_changes_than_are_remembered(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sqlalchemy_writes, "_MAX_REMEMBERED", 2)
    db.get(Memo, 1).title = "x"
    db.get(Memo, 2).title = "x"
    db.flush()
    with guarded()(db, Memo, 3):
        pass
    db.get(Memo, 5).title = "x"
    db.flush()
    with pytest.raises(RuntimeError, match="more than 2 objects"), guarded()(db, Memo, 3):
        pass
    db.commit()
    with guarded()(db, Memo, 3):
        pass
    # New ones are remembered as such as long as there is room.
    db.add_all([Memo(id=key, tenant="acme") for key in (10, 11, 12)])
    db.flush()
    for key in (10, 11, 12):
        db.get(Memo, key).title = "x"
        db.flush()
    changed = _sqlalchemy_writes.watch_of(db)._changed
    assert changed is not None and len(changed) == 1


# -- New objects ------------------------------------------------------------------------


def test_a_new_object_is_decided_as_it_is_stored(db: Session) -> None:
    trail = Trail()
    with guarded(CREATE, trail)(db) as nothing:
        assert nothing is None
        db.add(Memo(id=9, tenant="acme", owner=7))
    assert trail.told == [("9", True, "roles", "written")]
    ((request, _),) = trail.records
    # Its default comes from the class, and there was nothing before.
    assert request.resource.attributes["status"] == "draft"
    assert not request.action_attributes
    db.commit()
    assert rows(db)[9] == ("acme", 7, "draft", "")

    with pytest.raises(AuthorizationDenied) as refused, guarded(CREATE, trail)(db):
        db.add(Memo(id=10, tenant="globex"))
    assert refused.value.decision.policy == "tenant_boundary"
    db.commit()
    assert 10 not in rows(db)


def test_every_new_object_is_decided_and_one_refusal_undoes_them_all(db: Session) -> None:
    trail = Trail()
    with guarded(CREATE, trail)(db):
        db.add(Memo(id=9, tenant="acme"))
        db.flush()
        db.add_all([Letter(id=10, tenant="acme"), Report(id=11, tenant="acme")])
        db.add(Crew(id=9))
    assert trail.told == [(key, True, "roles", "written") for key in ("9", "10", "11")]
    db.commit()

    with pytest.raises(AuthorizationDenied), guarded(CREATE, trail)(db):
        db.add_all([Memo(id=12, tenant="acme"), Report(id=13, tenant="globex")])
        db.add(Crew(id=10))
    db.commit()
    assert set(rows(db)) == {*AT_FIRST, 9, 10, 11}
    assert db.get(Crew, 9) is not None and db.get(Crew, 10) is None


def test_what_the_block_does_with_its_new_object_counts(db: Session) -> None:
    trail = Trail()
    with pytest.raises(AuthorizationDenied), guarded(CREATE, trail)(db):
        memo = Memo(id=9, tenant="acme")
        db.add(memo)
        db.flush()
        memo.tenant = "globex"
    with guarded(CREATE, trail)(db):
        memo = Memo(id=9, tenant="globex")
        db.add(memo)
        db.flush()
        memo.tenant, memo.id = "acme", 10
        db.flush()
        memo.title = "x"
    assert trail.told[1:] == [("10", True, "roles", "written")]


def test_a_block_in_which_nothing_new_is_stored_is_an_error_and_undone(db: Session) -> None:
    trail = Trail()
    with pytest.raises(RuntimeError, match="stored no new object"), guarded(CREATE, trail)(db):
        db.add(Crew(id=9))
    with pytest.raises(RuntimeError, match="stored no new object"), guarded(CREATE, trail)(db):
        memo = Memo(id=9, tenant="acme")
        db.add(memo)
        db.flush()
        db.delete(memo)
    with guarded(CREATE, trail)(db):
        memo = Memo(id=9, tenant="acme")
        db.add_all([memo, Memo(id=10, tenant="acme")])
        db.flush()
        db.delete(memo)
    assert trail.told == [("10", True, "roles", "written")]
    db.commit()
    assert db.get(Crew, 9) is None and 9 not in rows(db)


TAKEOVERS: dict[str, Callable[[Session], object]] = {
    "merge() of an object with its key": lambda db: db.merge(Memo(id=2, tenant="acme", owner=7)),
    "deleting it and adding another with its key": lambda db: (
        db.delete(db.get(Memo, 2)),
        db.add(Memo(id=2, tenant="acme", owner=7)),
    ),
    "one after the other": lambda db: (
        db.delete(db.get(Memo, 2)),
        db.flush(),
        db.add(Memo(id=2, tenant="acme", owner=7)),
    ),
    "a change of it": lambda db: setattr(db.get(Memo, 2), "owner", 7),
    "the row that it refers to": lambda db: setattr(db.get(Memo, 2), "crew", db.get(Crew, 1)),
    "deleting it": lambda db: db.delete(db.get(Memo, 2)),
}


def test_links_of_other_objects_count_if_the_policies_read_them(db: Session) -> None:
    """Else whose they are nobody could tell: that of the memo, or that of the reader."""

    def from_here() -> None:
        held(db.get(Memo, 2)).readers.append(db.get(Reader, 2))

    def from_there() -> None:
        held(db.get(Reader, 3)).shared.append(held(db.get(Memo, 2)))

    schema = columns_schema(
        {"tenant_id": Memo.tenant, "readers": related(Memo.readers)}, kind="memo", text=["readers"]
    )
    for link in (from_here, from_there):
        with guarded()(db, Memo, 1):
            link()
        db.commit()
        db.execute(shares.delete())
        db.commit()
        with pytest.raises(AuthorizationDenied) as refused, guarded(schema=schema)(db, Memo, 1):
            link()
        assert refused.value.decision.policy == "access_gate.write"
        # Nor is it stored before the block.
        db.rollback()
        link()
        with (
            pytest.raises(RuntimeError, match="not stored yet"),
            guarded(schema=schema)(db, Memo, 1),
        ):
            pass
        db.flush()
        with (
            pytest.raises(RuntimeError, match="changed earlier"),
            guarded(schema=schema)(db, Memo, 2),
        ):
            pass
        db.rollback()


@pytest.mark.parametrize("take", TAKEOVERS.values(), ids=TAKEOVERS)
@pytest.mark.parametrize("named", [False, True])
def test_no_other_object_is_changed(
    db: Session, take: Callable[[Session], object], named: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """Neither beside a new one nor beside one that is named, though it could be decided too."""

    trail = Trail()
    write = guarded(UPDATE, trail)(db, Memo, 3) if named else guarded(CREATE, trail)(db)
    with (
        caplog.at_level(logging.ERROR, LOGGER),
        pytest.raises(AuthorizationDenied) as refused,
        write,
    ):
        if not named:
            db.add(Memo(id=9, tenant="acme"))
        take(db)

    decision = refused.value.decision
    assert (decision.policy, decision.reason) == (
        "access_gate.write",
        "The write stored an object that nobody decided.",
    )
    assert [state for _, _, _, state in trail.told] == ["written"]
    assert "the Memo object (2,)" in caplog.text
    db.commit()
    assert rows(db)[2] == ("acme", 8, "draft", "two")
    assert set(rows(db)) == set(AT_FIRST)


def test_a_new_object_in_a_block_that_names_one_is_refused(
    db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    trail = Trail()
    with (
        caplog.at_level(logging.ERROR, LOGGER),
        pytest.raises(AuthorizationDenied),
        guarded(UPDATE, trail)(db, Memo, 1) as memo,
    ):
        memo.title = "new"
        db.add(Memo(id=9, tenant="acme", owner=8))
    assert "has created the Memo object (9,)" in caplog.text
    ((request, _),) = trail.records
    assert request.resource == Resource(
        "memo", "9", {"tenant_id": "acme", "owner_id": "8", "status": "draft"}
    )
    db.commit()
    assert titles(db) == AT_FIRST


def test_blocks_in_blocks_decide_more_objects(db: Session) -> None:
    trail = Trail()
    update_, create = guarded(UPDATE, trail), guarded(CREATE, trail)
    with update_(db, Memo, 1) as memo:
        memo.title = "new"
        with create(db):
            db.add(Memo(id=9, tenant="acme", owner=memo.owner))
        with update_(db, Memo, 2) as other:
            other.title = "newer"
            # The one around it still can decide this.
            memo.status = "final"
    assert trail.told == [
        ("9", True, "roles", "written"),
        ("2", True, "roles", "written"),
        ("1", True, "roles", "written"),
    ]
    db.commit()
    assert titles(db) == {**AT_FIRST, 1: "new", 2: "newer", 9: ""}
    assert rows(db)[1][2] == "final"

    # One that is refused inside undoes only itself, if the code goes on.
    with update_(db, Memo, 1) as memo:
        memo.title = "newest"
        with pytest.raises(AuthorizationDenied), update_(db, Memo, 2) as other:
            other.tenant = "globex"
        with pytest.raises(AuthorizationDenied), create(db):
            db.add(Memo(id=10, tenant="globex"))
    db.commit()
    assert titles(db) == {**AT_FIRST, 1: "newest", 2: "newer", 9: ""}

    # What was decided inside is no more to be changed outside.
    with pytest.raises(AuthorizationDenied), update_(db, Memo, 1):
        with update_(db, Memo, 2) as other:
            other.title = "x"
        other.title = "y"
    # And the same object can be in both.
    with update_(db, Memo, 1) as memo:
        memo.tenant = "globex"
        with pytest.raises(AuthorizationDenied) as refused, update_(db, Memo, 1):
            pass
        assert refused.value.decision.metadata["resource_state"] == "stored"
        memo.tenant = "acme"
        with update_(db, memo) as same:
            same.title = "z"
    db.commit()
    assert titles(db) == {**AT_FIRST, 1: "z", 2: "newer", 9: ""}


def test_a_block_with_another_schema_for_another_class(db: Session) -> None:
    """Reports have a row in the table of memos. A memo is no report."""

    reports = columns_schema({"tenant_id": Report.tenant, "pages": Report.pages}, kind="report")
    trail = Trail()
    write, memos = guarded(CREATE, trail, schema=reports), guarded(CREATE, trail)
    with pytest.raises(AuthorizationDenied) as refused, write(db):
        db.add_all([Report(id=9, tenant="acme"), Memo(id=10, tenant="acme")])
    assert refused.value.decision.policy == "access_gate.write"

    # Each goes to the innermost block that knows what it is.
    trail.records.clear()
    with memos(db), write(db):
        db.add_all([Report(id=9, tenant="acme"), Memo(id=10, tenant="acme")])
    with write(db):
        db.add(Report(id=11, tenant="acme"))
        with memos(db):
            db.add_all([Report(id=12, tenant="acme"), Memo(id=13, tenant="acme")])
    kinds = [(request.resource.kind, request.resource.identifier) for request, _ in trail.records]
    assert kinds == [
        ("report", "9"),
        ("memo", "10"),
        ("memo", "12"),
        ("memo", "13"),
        ("report", "11"),
    ]
    with pytest.raises(AuthorizationDenied), write(db):
        db.add(Report(id=14, tenant="acme"))
        # A report that the block does not know is not changed as a memo either.
        db.get(Memo, 6).title = "new"


# -- Deletes ------------------------------------------------------------------------------


def test_a_delete_is_decided_on_what_was_stored(db: Session) -> None:
    trail = Trail()
    with guarded(DELETE, trail, deletes=True)(db, Memo, 3) as memo:
        db.delete(memo)
    assert trail.told == [("3", True, "roles", "stored")]
    db.commit()
    assert set(rows(db)) == {1, 2, 4, 5, 6}

    with pytest.raises(AuthorizationDenied), guarded(DELETE, trail, deletes=True)(db, Memo, 4):
        raise AssertionError
    # It may still change it instead, which is decided as any change.
    with pytest.raises(AuthorizationDenied), guarded(DELETE, deletes=True)(db, Memo, 1) as memo:
        memo.tenant = "globex"
    # Its notes go with it, and what refers to it as the class says.
    with guarded(DELETE, deletes=True)(db, Memo, 1) as memo:
        memo.title = "last words"
        db.flush()
        memo.readers.clear()
        db.delete(memo)
    db.commit()
    assert set(rows(db)) == {2, 4, 5, 6}


def test_a_block_that_is_not_for_deletes_deletes_nothing(
    db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    with (
        caplog.at_level(logging.ERROR, LOGGER),
        pytest.raises(AuthorizationDenied) as refused,
        guarded()(db, Memo, 3) as memo,
    ):
        db.delete(memo)
    assert refused.value.decision.policy == "access_gate.write"
    assert "has removed the Memo object (3,)" in caplog.text and "deletes=True" in caplog.text
    db.commit()
    assert titles(db) == AT_FIRST


def test_what_is_deleted_with_an_object_is_decided_with_it(db: Session) -> None:
    def store(tenant: str = "acme") -> None:
        db.add(Folder(id=1, tenant="acme"))
        db.flush()
        db.add_all([Folder(id=key, tenant=tenant, parent_id=1) for key in (2, 3)])
        db.commit()

    def stored() -> list[int]:
        return list(db.scalars(select(Folder.id).order_by(Folder.id)))

    store()
    # The class says that one goes which is no longer a child, or belongs to another. That is
    # refused in a block that may delete nothing, not even what it has named.
    for change in (
        lambda folder: folder.children.pop(),
        lambda folder: folder.children.append(Folder(id=9, tenant="acme")),
    ):
        with pytest.raises(AuthorizationDenied) as refused:
            with guarded(schema=FOLDERS)(db, Folder, 1) as folder:
                change(folder)
        assert refused.value.decision.policy == "access_gate.write"
    db.commit()
    assert stored() == [1, 2, 3]

    # It says so too that children go with their parent.
    trail = Trail()
    delete = guarded(DELETE, trail, schema=FOLDERS, deletes=True)
    with delete(db, Folder, 1) as folder:
        db.delete(folder)
    db.commit()
    assert stored() == []
    assert sorted(trail.told) == [(key, True, "roles", "stored") for key in ("1", "2", "3")]
    # If one of them may not go, none does.
    store("globex")
    with pytest.raises(AuthorizationDenied) as refused, delete(db, Folder, 1) as folder:
        db.delete(folder)
    db.commit()
    assert refused.value.decision.policy == "tenant_boundary" and stored() == [1, 2, 3]

    # Each can have a block of its own.
    db.execute(update(Folder).values(tenant="acme"))
    db.commit()
    trail.records.clear()
    with delete(db, Folder, 1) as folder:
        for child in list(folder.children):
            with delete(db, child):
                # Which deletes it.
                folder.children.remove(child)
        db.delete(folder)
    db.commit()
    assert stored() == []
    assert trail.told == [(key, True, "roles", "stored") for key in ("2", "3", "1")]


def test_another_object_that_takes_the_row_of_the_one_that_is_deleted(db: Session) -> None:
    trail = Trail()
    with guarded(DELETE, trail, deletes=True)(db, Memo, 3) as memo:
        db.delete(memo)
        db.add(Memo(id=3, tenant="acme", owner=8))
    assert trail.told == [("3", True, "roles", "written")]
    assert names(trail) == ("owner_id",)
    with pytest.raises(AuthorizationDenied) as refused:
        with guarded(DELETE, deletes=True)(db, Memo, 3) as memo:
            db.delete(memo)
            db.flush()
            db.add(Memo(id=3, tenant="globex"))
    assert refused.value.decision.policy == "tenant_boundary"
    # Of a new one that is all the same.
    with guarded(CREATE, trail)(db):
        first = Memo(id=9, tenant="globex")
        db.add(first)
        db.flush()
        db.delete(first)
        second = Memo(id=9, tenant="acme", title="second")
        db.add(second)
        db.flush()
        db.delete(second)
        db.add(Memo(id=9, tenant="acme", title="third"))
    assert trail.told[1:] == [("9", True, "roles", "written")]
    db.commit()
    assert titles(db)[9] == "third"


# -- Savepoints and commits in the block -------------------------------------------------


def test_what_a_savepoint_in_the_block_undoes(db: Session) -> None:
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.title = "new"
        with suppress(LookupError), db.begin_nested():
            memo.tenant = "globex"
            db.flush()
            raise LookupError
        assert memo.tenant == "acme"
    assert names(trail) == ("title",)
    db.commit()
    assert rows(db)[1] == ("acme", 7, "draft", "new")

    # One that is still open when the block ends is part of it.
    with pytest.raises(AuthorizationDenied), guarded()(db, Memo, 1) as memo:
        db.begin_nested()
        memo.tenant = "globex"
    with guarded()(db, Memo, 1) as memo:
        db.begin_nested()
        memo.title = "newer"
    db.commit()
    assert rows(db)[1] == ("acme", 7, "draft", "newer")


def test_another_key_that_a_savepoint_takes_back(db: Session) -> None:
    """The row has the key that it had. It is not gone, and what it is now counts."""

    for action, options in ((UPDATE, {}), (DELETE, {"deletes": True})):
        trail = Trail()
        with guarded(action, trail, **options)(db, Memo, 2) as memo:
            with suppress(LookupError), db.begin_nested():
                memo.id = 20
                db.flush()
                raise LookupError
        assert trail.told == [("2", True, "roles", "written")]
        assert names(trail) == ()
        with (
            pytest.raises(AuthorizationDenied),
            guarded(action, **options)(db, Memo, 2) as memo,
        ):
            memo.tenant = "globex"
            db.flush()
            with suppress(LookupError), db.begin_nested():
                memo.id = 20
                db.flush()
                raise LookupError
    db.commit()
    assert titles(db) == AT_FIRST


@pytest.mark.filterwarnings("ignore:New instance:sqlalchemy.exc.SAWarning")
def test_a_key_that_one_object_gives_up_and_another_takes(db: Session) -> None:
    """With one flush. The new object is not the one that the block was for."""

    with pytest.raises(AuthorizationDenied) as refused, guarded()(db, Memo, 3) as memo:
        memo.id = 20
        db.add(Memo(id=3, tenant="acme"))
    assert refused.value.decision.policy == "access_gate.write"
    trail = Trail()
    update, create = guarded(UPDATE, trail), guarded(CREATE, trail)
    with pytest.raises(AuthorizationDenied) as refused:
        with update(db, Memo, 3) as memo, create(db):
            memo.id = 20
            db.add(Memo(id=3, tenant="globex"))
    assert refused.value.decision.policy == "tenant_boundary"
    db.commit()
    assert titles(db) == AT_FIRST

    trail.records.clear()
    with update(db, Memo, 3) as memo, create(db):
        memo.id = 20
        db.add(Memo(id=3, tenant="acme", title="new"))
    db.commit()
    assert trail.told == [("3", True, "roles", "written"), ("20", True, "roles", "written")]
    assert titles(db) == {**AT_FIRST, 3: "new", 20: "three"}


def test_links_of_a_deleted_object_go_where_its_key_says(db: Session) -> None:
    """The row goes that it was read from. The links of the same flush are stored for the key
    that the object has by then, and that is another object."""

    for delete in (guarded(DELETE, schema=SHARED, deletes=True), guarded(DELETE, deletes=True)):
        reader = held(db.get(Reader, 3))
        with pytest.raises(AuthorizationDenied) as refused, delete(db, Memo, 3) as memo:
            with db.no_autoflush:
                memo.readers.append(reader)
                memo.id = 4
                db.delete(memo)
        assert refused.value.decision.policy == "access_gate.write"
    db.commit()
    assert titles(db) == AT_FIRST
    assert db.execute(select(shares)).all() == [(1, 1)]


def test_new_objects_of_a_savepoint_that_is_undone(db: Session) -> None:
    trail = Trail()
    with guarded(CREATE, trail)(db):
        with suppress(LookupError), db.begin_nested():
            db.add(Memo(id=9, tenant="globex"))
            db.flush()
            raise LookupError
        db.add(Memo(id=9, tenant="acme"))
    assert trail.told == [("9", True, "roles", "written")]
    with guarded(CREATE, trail)(db):
        with suppress(LookupError), db.begin_nested():
            db.add(Memo(id=10, tenant="globex"))
            db.flush()
            raise LookupError
        again = Memo(id=10, tenant="acme")
        db.add(again)
        db.flush()
        db.delete(again)
        db.add(Memo(id=11, tenant="acme"))
    assert trail.told[1:] == [("11", True, "roles", "written")]


def test_a_commit_in_the_block_is_decided_before_it_happens(db: Session) -> None:
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.title = "new"
        db.commit()
        assert titles(db)[1] == "new"
    assert trail.told == [("1", True, "roles", "written")]
    assert not db.in_nested_transaction()

    with pytest.raises(AuthorizationDenied), guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.tenant = "globex"
        db.commit()
    assert trail.told[1:] == [("1", False, "tenant_boundary", "written")]
    db.commit()
    assert rows(db)[1] == ("acme", 7, "draft", "new")

    with guarded(CREATE, trail)(db):
        db.add(Memo(id=9, tenant="acme"))
        db.commit()
    with pytest.raises(RuntimeError, match="stored no new object"), guarded(CREATE, trail)(db):
        db.commit()
    # And in all the blocks that it is in.
    with (
        pytest.raises(AuthorizationDenied),
        guarded(UPDATE, trail)(db, Memo, 1) as memo,
    ):
        memo.tenant = "globex"
        with guarded(UPDATE, trail)(db, Memo, 2) as other:
            other.title = "newer"
            db.commit()
    db.commit()
    assert rows(db)[1][0] == "acme" and titles(db)[2] == "two"


def test_a_refused_commit_that_the_code_deals_with(db: Session) -> None:
    def tenant() -> str:
        return rows(db)[1][0]

    # It gives up, and answers in its own way.
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.tenant = "globex"
        with pytest.raises(AuthorizationDenied):
            db.commit()
        db.rollback()
    assert trail.told == [("1", False, "tenant_boundary", "written")] and tenant() == "acme"
    trail = Trail()
    with pytest.raises(LookupError), guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.tenant = "globex"
        try:
            db.commit()
        except AuthorizationDenied:
            raise LookupError from None
    assert trail.told == [("1", False, "tenant_boundary", "written")] and tenant() == "acme"

    # It tries again, and may.
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        for value in ("globex", "initech"):
            memo.tenant = value
            with pytest.raises(AuthorizationDenied):
                db.commit()
        memo.tenant, memo.title = "acme", "new"
        db.commit()
    assert [(key, allowed) for key, allowed, _, _ in trail.told] == [
        ("1", True),
        ("1", False),
        ("1", False),
    ]
    assert [request.resource.attributes["tenant_id"] for request, _ in trail.records] == [
        "acme",
        "globex",
        "initech",
    ]
    assert rows(db)[1] == ("acme", 7, "draft", "new")

    # It goes on as if nothing had happened, and is told again.
    trail = Trail()
    with (
        pytest.raises(AuthorizationDenied) as refused,
        guarded(UPDATE, trail)(db, Memo, 1) as memo,
    ):
        memo.tenant = "globex"
        with suppress(AuthorizationDenied):
            db.commit()
    assert refused.value.decision.policy == "tenant_boundary"
    assert trail.told == [("1", False, "tenant_boundary", "written")] and tenant() == "acme"


@pytest.mark.parametrize("end", ["commit", "rollback", "refused"])
def test_nothing_is_stored_with_a_block_whose_transaction_is_over(db: Session, end: str) -> None:
    def finish(memo: Memo) -> None:
        if end == "refused":
            memo.tenant = "globex"
            with suppress(AuthorizationDenied):
                db.commit()
        if end == "commit":
            db.commit()
        else:
            db.rollback()

    with (
        pytest.raises(RuntimeError, match="after it has ended the transaction"),
        guarded()(db, Memo, 1) as memo,
    ):
        finish(memo)
        memo.title = "late"
        db.flush()
    db.rollback()
    # Also if it is only pending when the block ends.
    for late in (
        lambda memo: setattr(memo, "title", "late"),
        lambda memo: db.add(Memo(id=9, tenant="globex")),
        lambda memo: db.delete(memo),
    ):
        with (
            pytest.raises(RuntimeError, match="after it has ended the transaction"),
            guarded()(db, Memo, 1) as memo,
        ):
            finish(memo)
            late(memo)
        db.rollback()
    assert titles(db) == AT_FIRST
    # Of other tables it is not the block's business.
    with guarded()(db, Memo, 1) as memo:
        finish(memo)
        db.add(Crew(id=9))
    db.commit()
    assert db.get(Crew, 9) is not None


def test_a_session_that_is_closed_in_the_block_has_stored_nothing(db: Session) -> None:
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.tenant = "globex"
        db.flush()
        db.close()
    assert not trail.records
    assert titles(db) == AT_FIRST and rows(db)[1][0] == "acme"


@pytest.mark.parametrize("commits_inside", [False, True])
@pytest.mark.parametrize("before", [False, True])
def test_what_an_event_of_the_application_stores_with_the_commit_is_decided(
    db: Session, commits_inside: bool, before: bool
) -> None:
    """Also if it is called after the decision, which is then made again."""

    told = []

    def stamp(session: Session) -> None:
        for memo in list(session.identity_map.values()):
            if isinstance(memo, Memo) and memo.title == "stamp":
                memo.title, memo.tenant = "stamped", STAMP[0]
                told.append(memo.id)

    event.listen(db, "before_commit", stamp, insert=before)
    for tenant, is_allowed in (("acme", True), ("globex", False)):
        STAMP[0] = tenant
        trail = Trail()
        with suppress(AuthorizationDenied):
            with guarded(UPDATE, trail)(db, Memo, 1) as memo:
                memo.title = "stamp"
                if commits_inside:
                    db.commit()
        assert trail.records[-1][1].allowed is is_allowed
        assert trail.records[-1][0].resource.attributes["tenant_id"] == tenant
        db.commit()
        assert rows(db)[1] == (("acme", 7, "draft", "stamped"))
    assert len(told) == 2


STAMP = [""]


def test_what_an_event_stores_beside_the_objects_of_the_block(db: Session) -> None:
    """It is no reason to decide the write again, which would be audited twice."""

    event.listen(db, "before_commit", lambda session: session.add(Crew(id=9, name="seen")))
    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.title = "new"
    assert trail.told == [("1", True, "roles", "written")]
    assert db.get(Crew, 9).name == "seen"


# -- Statements that say nothing of the objects ------------------------------------------


other_metadata = MetaData()
another = Table("write_memo", other_metadata, Column("id", Integer), Column("title", String(20)))
BULK: dict[str, Callable[[Session], object]] = {
    "update()": lambda db: db.execute(update(Memo).values(title="all")),
    "update() of one row": lambda db: db.execute(
        update(Memo).where(Memo.id == 1).values(title="all")
    ),
    "update() of a subclass": lambda db: db.execute(update(Letter).values(title="all")),
    "update() of the table": lambda db: db.execute(Memo.__table__.update().values(title="all")),
    "update() of an alias": lambda db: db.execute(update(aliased(Memo)).values(title="all")),
    "update() of another Table for it": lambda db: db.execute(another.update().values(title="x")),
    "update() of its name": lambda db: db.execute(
        update(sa.table("write_memo", sa.column("title"))).values(title="x")
    ),
    "a query's update()": lambda db: db.query(Memo).update({"title": "all"}),
    "delete()": lambda db: db.execute(sa.delete(Memo).where(Memo.id == 1)),
    "a query's delete()": lambda db: db.query(Memo).delete(),
    "insert()": lambda db: db.execute(insert(Memo).values(id=9, tenant="acme", form="memo")),
    "insert() of many": lambda db: db.execute(
        insert(Memo), [{"id": 9, "tenant": "acme"}, {"id": 10, "tenant": "acme"}]
    ),
    "insert() from a select": lambda db: db.execute(
        insert(Memo).from_select(["id", "tenant"], select(Reader.id + 20, sa.literal("acme")))
    ),
    "in a CTE of a select": lambda db: db.execute(
        select(update(Memo).values(title="all").returning(Memo.id).cte("changed"))
    ),
    "a text in a CTE of a select": lambda db: db.execute(
        select(text("DELETE FROM write_memo RETURNING id").columns(id=Integer).cte("gone"))
    ),
    "columns of it beside those of another": lambda db: db.execute(
        update(Crew).where(Crew.id == Memo.crew_id).values({Crew.name: "x", Memo.title: "all"})
    ),
    "in the order that is given": lambda db: db.execute(
        update(Crew).ordered_values((Crew.name, "x"), (Memo.title, "all"))
    ),
    "bulk_save_objects()": lambda db: db.bulk_save_objects([Memo(id=9, tenant="acme")]),
    "bulk_insert_mappings()": lambda db: db.bulk_insert_mappings(
        Memo, [{"id": 9, "tenant": "acme"}]
    ),
    "bulk_update_mappings()": lambda db: db.bulk_update_mappings(
        Memo, [{"id": 1, "title": "all", "revision": 1}]
    ),
    "through the connection": lambda db: db.connection().execute(update(Memo).values(title="x")),
}


@pytest.mark.parametrize(
    "send",
    [
        *(pytest.param(send, id=name) for name, send in BULK.items()),
        *(pytest.param(lambda db, sql=sql: db.execute(text(sql)), id=sql) for sql in TEXTS),
        *(
            pytest.param(lambda db, sql=sql: db.connection().exec_driver_sql(sql), id=f"raw {sql}")
            for sql in TEXTS
        ),
    ],
)
def test_a_statement_that_writes_to_the_table_is_refused(
    db: Session, send: Callable[[Session], object]
) -> None:
    trail = Trail()
    with (
        pytest.raises(RuntimeError, match="A statement writes to '(?i:write_memo)'"),
        guarded(UPDATE, trail)(db, Memo, 1) as memo,
    ):
        memo.title = "new"
        send(db)
    assert not trail.records
    db.commit()
    assert titles(db) == AT_FIRST


def test_a_refused_statement_that_the_code_catches_has_done_nothing(db: Session) -> None:
    with guarded()(db, Memo, 1) as memo:
        with suppress(RuntimeError):
            db.execute(update(Memo).values(title="all"))
        memo.owner = 8
    db.commit()
    assert titles(db) == AT_FIRST and rows(db)[1][1] == 8


@pytest.mark.parametrize("name", ["before_flush", "after_flush", "after_flush_postexec"])
def test_a_statement_that_an_event_sends_beside_a_flush_is_refused(db: Session, name: str) -> None:
    """Only those that store the objects are known."""

    def send(session: Session, *_: object) -> None:
        if session is db:
            db.execute(update(Memo).values(title="all"))

    # Before those that the block has.
    event.listen(Session, name, send, insert=True)
    try:
        with (
            pytest.raises(RuntimeError, match="A statement writes to"),
            guarded()(db, Memo, 1) as memo,
        ):
            memo.title = "new"
    finally:
        event.remove(Session, name, send)
    db.commit()
    assert titles(db) == AT_FIRST


def test_a_statement_after_a_flush_that_has_failed_is_refused(db: Session) -> None:
    """In the database, or in an event before it."""

    everything = update(Memo.__table__).values(title="all")
    with pytest.raises(RuntimeError, match="A statement writes to"), guarded()(db, Memo, 1):
        with pytest.raises(IntegrityError), db.begin_nested():
            db.add(Crew(id=1))
            db.flush()
        db.execute(everything)

    def refuse(*_: object) -> None:
        raise LookupError

    event.listen(db, "before_flush", refuse)
    with (
        pytest.raises(RuntimeError, match="A statement writes to"),
        guarded()(db, Memo, 1) as memo,
    ):
        memo.title = "new"
        with pytest.raises(LookupError):
            db.flush()
        with db.no_autoflush:
            db.execute(everything)
    event.remove(db, "before_flush", refuse)
    db.commit()
    assert titles(db) == AT_FIRST


def test_a_statement_for_another_database_of_the_session_is_refused_too(db: Session) -> None:
    """That could be the same one, by another connection, and is not undone with the block."""

    other = sa.create_engine("sqlite://", poolclass=sa.StaticPool)
    Base.metadata.create_all(other)
    everything = update(Memo.__table__).values(title="all")
    with Session(binds={Memo: db.get_bind(), Crew: other}) as session:
        for _ in range(2):
            with (
                pytest.raises(RuntimeError, match="A statement writes to"),
                guarded()(session, Memo, 1),
            ):
                session.execute(everything, bind_arguments={"mapper": Crew})
            # The second time the session has a connection to it before the block.
            assert not session.scalars(select(Crew)).all()
    other.dispose()


def test_statements_that_write_nothing_to_the_table(db: Session) -> None:
    """Whatever reads it, and what writes to others."""

    trail = Trail()
    with guarded(UPDATE, trail)(db, Memo, 1):
        assert db.scalars(select(Memo.id).with_for_update().order_by(Memo.id)).all() == [*AT_FIRST]
        db.execute(update(Crew).where(Crew.id.in_(select(Memo.crew_id))).values(name="x"))
        db.execute(insert(Crew).values(id=9, name="write_memo"))
        db.execute(
            insert(Crew).from_select(["id", "name"], select(Memo.id + 20, Memo.title).limit(1))
        )
        db.execute(text("UPDATE write_crew SET name = 'y' WHERE id IN (SELECT id FROM write_memo)"))
        db.connection().exec_driver_sql("DELETE FROM write_crew WHERE id = 9")
        db.execute(text("INSERT INTO write_crew (id, name) VALUES (30, 'x')"))
        db.query(Crew).filter(Crew.id == 30).delete()
        assert db.execute(sa.func.max(Memo.id)).scalar() == 6
    assert trail.told == [("1", True, "roles", "written")]
    # And nothing is looked at once the block is over.
    db.execute(update(Memo).values(title="all"))
    db.connection().exec_driver_sql("DELETE FROM write_memo WHERE id = 5")
    db.rollback()


# -- Statements that nobody has to decide ----------------------------------------------


NEW = {"tenant": "globex", "form": "memo", "title": "nine", "revision": 1}


@pytest.mark.parametrize(
    ("send", "stored"),
    [
        pytest.param(
            lambda db: db.execute(update(Memo).where(Memo.id < 3).values(title="all")),
            {1: "all", 2: "all"},
            id="update()",
        ),
        pytest.param(
            lambda db: db.query(Memo).filter(Memo.id == 2).update({"title": "all"}),
            {2: "all"},
            id="a query's update()",
        ),
        pytest.param(
            lambda db: db.execute(sa.delete(Memo).where(Memo.id == 2)), {2: None}, id="delete()"
        ),
        pytest.param(
            lambda db: db.query(Memo).filter(Memo.id == 2).delete(),
            {2: None},
            id="a query's delete()",
        ),
        pytest.param(
            lambda db: db.execute(insert(Memo).values(id=9, **NEW)), {9: "nine"}, id="insert()"
        ),
        pytest.param(
            lambda db: db.execute(insert(Memo), [{"id": 9, **NEW}, {"id": 10, **NEW}]),
            {9: "nine", 10: "nine"},
            id="insert() of many",
        ),
        pytest.param(
            lambda db: db.bulk_save_objects([Memo(id=9, tenant="globex", title="nine")]),
            {9: "nine"},
            id="bulk_save_objects()",
        ),
        pytest.param(
            lambda db: db.connection().execute(
                update(Memo.__table__).where(Memo.id == 2).values(title="all")
            ),
            {2: "all"},
            id="through the connection",
        ),
    ],
)
def test_a_statement_that_nobody_has_to_decide(
    db: Session, send: Callable[[Session], object], stored: dict[int, str | None]
) -> None:
    trail = Trail()
    with guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 1) as memo:
        memo.status = "final"
        send(db)
    db.commit()

    expected = {**AT_FIRST, **stored}
    assert titles(db) == {key: title for key, title in expected.items() if title is not None}
    assert rows(db)[1][2] == "final"
    # Only the object that the block names is decided, as it is after that.
    assert trail.told == [("1", True, "roles", "written")]
    names = ("status", "title") if 1 in stored else ("status",)
    assert trail.records[0][0].action_attributes["changed"] == names


def test_a_statement_that_deletes_the_object_of_the_block(db: Session) -> None:
    trail = Trail()
    gone = sa.delete(Memo).where(Memo.id == 3)
    with (
        pytest.raises(AuthorizationDenied),
        guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 3),
    ):
        db.execute(gone)
    db.commit()
    assert titles(db) == AT_FIRST
    # Of what is gone, nothing is known but which one it was.
    assert trail.told == [("3", False, "access_gate.write", "written")]
    with guarded(DELETE, trail, deletes=True, allow_bulk=True)(db, Memo, 3):
        db.execute(gone)
    db.commit()
    assert 3 not in titles(db) and trail.told[-1] == ("3", True, "roles", "stored")


@pytest.mark.parametrize("how", ["text()", "raw", "of another table"])
def test_a_text_that_nobody_has_to_decide(db: Session, how: str) -> None:
    trail = Trail()
    sql = "UPDATE write_memo SET title = 'all' WHERE tenant = 'acme'"
    with guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 1) as memo:
        memo.owner = 8
        db.flush()
        if how == "raw":
            db.connection().exec_driver_sql(sql)
        elif how == "text()":
            db.execute(text(sql))
        else:
            db.execute(text("UPDATE write_crew SET name = 'all'"))
    db.commit()

    changed = {} if how == "of another table" else dict.fromkeys((1, 2, 3, 5, 6), "all")
    assert titles(db) == {**AT_FIRST, **changed}
    names = ("owner_id", "title") if changed else ("owner_id",)
    assert trail.records[0][0].action_attributes["changed"] == names


@pytest.mark.parametrize("is_new", [False, True])
def test_whatever_a_statement_does_to_the_object_of_the_block_is_decided(
    db: Session, is_new: bool
) -> None:
    trail = Trail()
    write = guarded(CREATE if is_new else UPDATE, trail, allow_bulk=True)
    with pytest.raises(AuthorizationDenied), write(db, *([] if is_new else [Memo, 1])) as memo:
        if is_new:
            memo = Memo(id=9, tenant="acme", owner=7, title="nine")
            db.add(memo)
            db.flush()
        assert memo is not None
        db.execute(update(Memo).values(tenant="globex"))
    db.commit()

    # With it all of what the statement did is undone.
    assert titles(db) == AT_FIRST and rows(db)[2][0] == "acme"
    assert trail.told == [("9" if is_new else "1", False, "tenant_boundary", "written")]


def test_a_block_that_sends_nothing_but_such_statements_decides_nothing(db: Session) -> None:
    with (
        pytest.raises(RuntimeError, match="has stored no new object"),
        guarded(CREATE, allow_bulk=True)(db),
    ):
        db.execute(insert(Memo).values(id=9, tenant="globex", form="memo", revision=1))
    db.commit()
    assert titles(db) == AT_FIRST


@pytest.mark.parametrize("how", ["evaluate", "fetch", False])
def test_a_statement_deletes_objects_that_the_session_has(db: Session, how: Any) -> None:
    """The session tells of these as it does of those that it deletes itself."""

    trail = Trail()
    with guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 1) as memo:
        other = db.get(Memo, 3)
        memo.title = "new"
        db.flush()
        gone = sa.delete(Memo).where(Memo.id == 3).execution_options(synchronize_session=how)
        db.execute(gone)
        assert sa.inspect(other).persistent is (how is False)
    db.commit()
    assert titles(db) == {key: value for key, value in AT_FIRST.items() if key != 3} | {1: "new"}
    assert trail.told == [("1", True, "roles", "written")]

    # What is deleted as an object is one that nobody has decided, as ever.
    with (
        pytest.raises(AuthorizationDenied),
        guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 1),
    ):
        db.delete(db.get(Memo, 2))
    db.commit()
    assert 2 in titles(db) and trail.told[-1] == ("None", False, "access_gate.write", "written")
    # And so is one that it changes or creates.
    for change in (
        lambda: setattr(db.get(Memo, 2), "title", "new"),
        lambda: db.add(Memo(id=9, tenant="acme", owner=7)),
    ):
        with (
            pytest.raises(AuthorizationDenied),
            guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 1),
        ):
            change()
        db.commit()
    assert titles(db)[2] == "two" and 9 not in titles(db)


def test_a_statement_deletes_an_object_before_the_session_has_stored_any(db: Session) -> None:
    trail = Trail()
    with guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 1) as memo:
        assert db.get(Memo, 3) is not None
        db.execute(sa.delete(Memo).where(Memo.id == 3))
        memo.title = "new"
    db.commit()

    assert 3 not in titles(db) and titles(db)[1] == "new"
    assert trail.told == [("1", True, "roles", "written")]


def test_a_statement_that_writes_to_several_tables(db: Session) -> None:
    """Of the first one the block only has to hear, and the second one is its own."""

    for statement in (
        text("UPDATE write_note, write_memo SET title = 'x'"),
        text("UPDATE write_memo, write_note SET title = 'x'"),
        sa.delete(Note.__table__).add_cte(update(Memo.__table__).values(title="x").cte("all")),
    ):
        with (
            pytest.raises(RuntimeError, match="A statement writes to 'write_memo'"),
            guarded()(db, Memo, 1),
        ):
            db.execute(statement)
    db.commit()
    assert titles(db) == AT_FIRST


def test_the_innermost_block_about_a_table_says_who_decides_statements(db: Session) -> None:
    everything = update(Memo.__table__).values(title="all")
    refused = pytest.raises(RuntimeError, match="A statement writes to 'write_memo'")
    strict, free = guarded(), guarded(allow_bulk=True)

    with strict(db, Memo, 1):
        with free(db, Memo, 3):
            db.execute(everything)
        with refused:
            db.execute(everything)
    with free(db, Memo, 1):
        with strict(db, Memo, 3), refused:
            db.execute(everything)
        # One about another table says nothing of this one.
        with guarded(CREATE, schema=FOLDERS)(db):
            db.add(Folder(id=1, tenant="acme"))
            db.execute(everything)
    with (
        free(db, Memo, 1),
        guarded(CREATE, schema=FOLDERS)(db),
        pytest.raises(RuntimeError, match="A statement writes to 'write_folder'"),
    ):
        db.add(Folder(id=2, tenant="acme"))
        # One of the two tables is that of the strict block.
        db.connection().exec_driver_sql("UPDATE write_memo, write_folder SET title = 'x'")
    db.commit()
    assert set(titles(db).values()) == {"all"}


@pytest.mark.parametrize("ends", ["the block", "commit()"])
@pytest.mark.parametrize("key", [None, 1, 6])
@pytest.mark.parametrize(
    ("statement", "table"),
    [
        pytest.param(
            update(Memo.__table__).values(tenant="globex"), "write_memo", id="of the class"
        ),
        # Of what a subclass adds, the schema says nothing. But the object has it.
        pytest.param(update(Report.__table__).values(pages=99), "write_report", id="of a subclass"),
        pytest.param(text("UPDATE write_report SET pages = 99"), "write_report", id="text()"),
    ],
)
def test_nothing_changes_what_the_block_has_decided(
    db: Session, statement: Any, table: str, key: int | None, ends: str
) -> None:
    """Not even an event of the application between that and the end of the transaction."""

    def send(session: Session) -> None:
        if session is db:
            db.connection().execute(statement)

    # After those that the block has.
    event.listen(Session, "before_commit", send)
    try:
        with (
            pytest.raises(RuntimeError, match=f"'{table}' after the block has decided what it"),
            guarded(allow_bulk=True)(db, *() if key is None else (Memo, key)) as memo,
        ):
            if key is None:
                db.add(Report(id=9, tenant="acme"))
            else:
                memo.title = "new"
            if ends == "commit()":
                db.commit()
    finally:
        event.remove(Session, "before_commit", send)
    db.rollback()
    assert rows(db)[1] == ("acme", 7, "draft", "one") and titles(db) == AT_FIRST
    assert db.scalars(select(Report.pages)).all() == [10]


@pytest.mark.parametrize("ends", ["commit", "rollback"])
def test_a_statement_after_the_transaction_of_the_block(db: Session, ends: str) -> None:
    """Nobody would decide what it does to the object of the block."""

    for statement in (
        update(Memo).values(tenant="globex"),
        update(Report.__table__).values(pages=99),
        text("UPDATE write_memo SET tenant = 'globex'"),
    ):
        for allow_bulk in (False, True):
            with (
                pytest.raises(RuntimeError, match="The code writes to 'write_.*' after it has end"),
                guarded(allow_bulk=allow_bulk)(db, Memo, 6),
            ):
                getattr(db, ends)()
                db.execute(statement)
            db.rollback()
    assert rows(db)[6][0] == "acme" and db.scalars(select(Report.pages)).all() == [10]
    # In a block of its own, somebody does.
    trail = Trail()
    with guarded()(db, Memo, 1):
        getattr(db, ends)()
        with guarded(UPDATE, trail, allow_bulk=True)(db, Memo, 6):
            db.execute(update(Report.__table__).values(pages=99))
    assert names(trail) == ("pages",)


def test_a_statement_after_the_savepoint_of_a_block_in_another_one(db: Session) -> None:
    """The one around it goes on, and says what may be sent."""

    everything = update(Memo.__table__).values(title="all")
    strict, free = guarded(), guarded(allow_bulk=True)
    with strict(db, Memo, 1), free(db, Memo, 3):
        db.get_nested_transaction().rollback()
        with pytest.raises(RuntimeError, match="or run the statement outside"):
            db.execute(everything)
    db.commit()
    assert titles(db) == AT_FIRST
    with free(db, Memo, 1), strict(db, Memo, 3):
        db.get_nested_transaction().rollback()
        db.execute(everything)
    db.commit()
    assert set(titles(db).values()) == {"all"}


def test_objects_of_two_classes_with_one_table(db: Session) -> None:
    """A schema of columns does not say of which classes its objects are."""

    class Local(DeclarativeBase):
        pass

    class Plain(Local):
        __table__ = Memo.__table__
        __mapper_args__ = {
            "include_properties": ["id", "form", "tenant", "revision"],
            "version_id_col": Memo.__table__.c.revision,
        }

    schema = columns_schema({"tenant_id": Memo.__table__.c.tenant}, kind="memo")
    late = [lambda: db.execute(update(Report.__table__).values(pages=99))]
    event.listen(db, "before_commit", lambda _: late.pop()() if late else None)
    with (
        pytest.raises(RuntimeError, match="'write_report' after the block has decided"),
        guarded(CREATE, schema=schema, allow_bulk=True)(db),
    ):
        # Only the first of them knows that a memo can be a report.
        for new in (Report(id=9, tenant="acme"), Plain(id=10, tenant="acme", form="memo")):
            db.add(new)
            db.flush()
    db.rollback()
    assert 9 not in titles(db) and 10 not in titles(db)


# -- Statements that end the transaction ------------------------------------------------


@pytest.mark.parametrize("allow_bulk", [False, True])
@pytest.mark.parametrize("how", ["text()", "raw"])
@pytest.mark.parametrize("sql", ENDING)
def test_a_statement_that_ends_the_transaction_is_not_sent(
    db: Session, sql: str, how: str, allow_bulk: bool
) -> None:
    """It would store what the block did until then, and nothing could undo that."""

    trail = Trail()
    with (
        pytest.raises(RuntimeError, match="ends the transaction of the block") as refused,
        guarded(UPDATE, trail, allow_bulk=allow_bulk)(db, Memo, 1) as memo,
    ):
        memo.tenant = "globex"
        db.flush()
        if how == "raw":
            db.connection().exec_driver_sql(sql)
        else:
            db.execute(text(sql))
    db.commit()
    assert rows(db)[1][0] == "acme" and not trail.records
    # Which one is told without the values in it, and what to do instead.
    assert "';'" not in str(refused.value) and "it's" not in str(refused.value)
    assert "call commit() of the session" in str(refused.value)


@pytest.mark.parametrize(
    ("statement", "told"),
    [
        ("COMMIT", "ends the transaction of the block"),
        ("UPDATE write_memo SET title = 'all'", "A statement writes to 'write_memo'"),
    ],
)
def test_a_text_that_an_event_sends_while_objects_are_flushed(
    db: Session, statement: str, told: str
) -> None:
    def after_update(mapper: object, connection: Any, memo: Memo) -> None:
        connection.execute(text(statement))

    event.listen(Memo, "after_update", after_update)
    try:
        with pytest.raises(RuntimeError, match=told), guarded()(db, Memo, 1) as memo:
            memo.tenant = "globex"
    finally:
        event.remove(Memo, "after_update", after_update)
    db.commit()
    assert rows(db)[1] == ("acme", 7, "draft", "one")


def test_a_table_that_is_created_in_the_block(db: Session) -> None:
    """A database that can undo that does so with the block. The others are not asked to do it."""

    new = Table("write_new", MetaData(), Column("id", Integer))
    engine = db.get_bind()
    stores = engine.dialect.name in ("mysql", "mariadb")
    with (
        pytest.raises(RuntimeError if stores else AuthorizationDenied),
        guarded()(db, Memo, 1) as memo,
    ):
        memo.tenant = "globex"
        db.flush()
        new.create(db.connection())
    db.commit()
    assert rows(db)[1][0] == "acme"
    assert not sa.inspect(engine).has_table("write_new")
    # A temporary one is of the connection alone, whatever becomes of the transaction.
    passing = Table("write_new", MetaData(), Column("id", Integer), prefixes=["TEMPORARY"])
    with guarded()(db, Memo, 1) as memo:
        memo.title = "new"
        passing.create(db.connection())
        if stores:
            db.execute(text("DROP TEMPORARY TABLE write_new"))
        else:
            passing.drop(db.connection())
    db.commit()
    assert titles(db)[1] == "new"


@pytest.mark.filterwarnings("ignore:.*already deassociated from connection")
def test_a_commit_of_the_connection_in_the_block_is_refused(db: Session) -> None:
    """The session is not asked then, so nothing would be decided before it."""

    trail = Trail()
    with (
        pytest.raises(RuntimeError, match="Call commit\\(\\) of the session"),
        guarded(UPDATE, trail)(db, Memo, 1) as memo,
    ):
        memo.tenant = "globex"
        db.flush()
        db.connection().commit()
    assert not trail.records
    is_unusable(db)
    # Not by the next one who gets the connection either.
    with Session(db.get_bind()) as other:
        assert other.scalars(select(Memo.tenant).where(Memo.id == 1)).one() == "acme"
        other.commit()
    assert rows(db)[1][0] == "acme"
    with guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.title = "new"
    db.connection().commit()
    db.rollback()
    assert titles(db)[1] == "new"


@pytest.mark.filterwarnings("ignore:.*already deassociated from connection")
def test_a_session_that_is_closed_after_that_leaves_nothing_in_the_pool(db: Session) -> None:
    """``with Session(…)`` closes it without a ``rollback()``."""

    with (
        pytest.raises(RuntimeError, match="Call commit\\(\\) of the session"),
        guarded()(db, Memo, 1) as memo,
    ):
        memo.tenant = "globex"
        db.flush()
        db.connection().commit()
    db.close()
    with Session(db.get_bind()) as other:
        assert other.scalars(select(Memo.tenant).where(Memo.id == 1)).one() == "acme"
        other.commit()
    assert rows(db)[1][0] == "acme"


@pytest.mark.filterwarnings("ignore:.*already deassociated from connection")
@pytest.mark.parametrize("step", ["prepare", "commit"])
def test_a_commit_of_a_connection_in_two_phases_is_refused_too(db: Session, step: str) -> None:
    """SQLAlchemy has other events for it."""

    if db.get_bind().dialect.name == "sqlite":
        pytest.skip("SQLite has no transaction in two phases.")
    with Session(db.get_bind(), twophase=True) as session:
        with (
            pytest.raises(RuntimeError, match="Call commit\\(\\) of the session"),
            guarded()(session, Memo, 1) as memo,
        ):
            memo.tenant = "globex"
            session.flush()
            getattr(session.connection().get_transaction(), step)()
    assert rows(db)[1][0] == "acme"


def test_a_session_that_commits_in_two_phases(db: Session) -> None:
    connection = db.connection()
    if connection.dialect.name == "sqlite":
        pytest.skip("SQLite has no transaction in two phases.")
    if connection.dialect.name == "postgresql":
        if connection.exec_driver_sql("SHOW max_prepared_transactions").scalar() == "0":
            pytest.skip("The server does not allow them.")
    db.rollback()
    trail = Trail()
    with Session(db.get_bind(), twophase=True) as session:
        with guarded(UPDATE, trail)(session, Memo, 1) as memo:
            memo.title = "in the block"
            session.commit()
        with guarded(UPDATE, trail)(session, Memo, 2) as memo:
            memo.title = "after it"
        session.commit()
        with pytest.raises(AuthorizationDenied), guarded(UPDATE, trail)(session, Memo, 3) as memo:
            memo.tenant = "globex"
            session.commit()
    assert titles(db) == {**AT_FIRST, 1: "in the block", 2: "after it"}
    assert [allowed for _, allowed, _, _ in trail.told] == [True, True, False]


def is_unusable(db: Session) -> None:
    """Until the code rolls it back, so that it cannot take for stored what is not."""

    with pytest.raises(PendingRollbackError):
        held(db.get(Memo, 2)).title = "after"
        db.commit()
    db.rollback()


@pytest.mark.parametrize("error", [RuntimeError("Lost."), KeyboardInterrupt()])
@pytest.mark.parametrize("fails", [False, True])
def test_a_block_that_cannot_be_undone_gives_up_the_transaction(
    db: Session, error: BaseException, fails: bool
) -> None:
    """Otherwise the next commit() would store what was refused."""

    trail = Trail()
    held(db.get(Memo, 3)).title = "before"
    db.flush()
    connection = db.connection()

    @event.listens_for(connection, "rollback_savepoint")
    def rollback_savepoint(*_: object) -> None:
        raise error

    with pytest.raises(type(error)), guarded(UPDATE, trail)(db, Memo, 1) as memo:
        memo.tenant = "globex"
        db.flush()
        if fails:
            raise ValueError("The code has failed.")
    assert trail.told == ([] if fails else [("1", False, "tenant_boundary", "written")])
    is_unusable(db)
    db.commit()
    assert titles(db) == AT_FIRST and rows(db)[1][0] == "acme"


def test_the_objects_of_the_table_in_another_mapping(db: Session) -> None:
    """Of another registry, as an application has that maps a legacy table twice."""

    class Other(DeclarativeBase):
        pass

    class Legacy(Other):
        __tablename__ = "write_memo"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))
        form = mapped_column(String(20), default="memo")
        revision = mapped_column(Integer, default=1)

    trail = Trail()
    with pytest.raises(AuthorizationDenied) as refused, guarded(UPDATE, trail)(db, Memo, 1):
        db.get(Legacy, 2).tenant = "globex"
    assert refused.value.decision.policy == "access_gate.write"
    with pytest.raises(AuthorizationDenied) as refused, guarded(CREATE, trail)(db):
        db.add_all([Memo(id=9, tenant="acme"), Legacy(id=10, tenant="acme")])
    assert refused.value.decision.policy == "access_gate.write"
    # It is the same row, so that this one is known.
    with pytest.raises(AuthorizationDenied) as refused, guarded(UPDATE, trail)(db, Memo, 1):
        db.get(Legacy, 1).tenant = "globex"
    assert refused.value.decision.policy == "tenant_boundary"
    with guarded(UPDATE, trail)(db, Memo, 1):
        db.get(Legacy, 1).revision = 7
    db.get(Legacy, 1).tenant = "initech"
    db.flush()
    with pytest.raises(RuntimeError, match="changed earlier"), guarded(UPDATE, trail)(db, Memo, 1):
        pass
    db.rollback()


# -- Classes and keys ----------------------------------------------------------------------


@pytest.mark.parametrize("asked", ["class", "base", "object"])
def test_an_object_of_a_subclass_has_columns_of_its_own(db: Session, asked: str) -> None:
    trail = Trail()
    target: tuple[Any, ...] = {
        "class": (Report, 6),
        "base": (Memo, 6),
        "object": (db.get(Memo, 6),),
    }[asked]
    with guarded(UPDATE, trail)(db, *target) as report:
        assert type(report) is Report
        report.pages, report.title = 11, "new"
    assert names(trail) == ("pages", "title")
    with pytest.raises(AuthorizationDenied), guarded(UPDATE, trail)(db, *target) as report:
        report.pages, report.tenant = 12, "globex"
    db.commit()
    assert db.execute(select(Report.pages, Report.tenant)).all() == [(11, "acme")]


def test_a_schema_with_columns_of_two_tables(db: Session) -> None:
    schema = columns_schema({"tenant_id": Memo.tenant, "pages": Report.pages}, kind="report")
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Report, 6) as report:
        report.pages = 12
    ((request, _),) = trail.records
    assert request.resource == Resource("report", "6", {"tenant_id": "acme", "pages": 12})
    assert names(trail) == ("pages",)
    # A memo has no pages.
    for target in ((Memo, 1), (db.get(Memo, 1),)):
        with (
            pytest.raises(TypeError, match="does not describe Memo objects"),
            guarded(schema=schema)(db, *target),
        ):
            pass
    assert not db.in_nested_transaction()


@pytest.mark.parametrize("how", ["with_polymorphic", "polymorphic_load"])
def test_a_class_that_is_loaded_together_with_its_subclasses(db: Session, how: str) -> None:
    """A query for its attributes selects from their tables too, and it is about its own."""

    class Local(DeclarativeBase):
        metadata = Base.metadata

    is_theirs = how == "polymorphic_load"

    class Paper(Local):
        __table__ = Memo.__table__
        __mapper_args__ = {
            "polymorphic_on": Memo.__table__.c.form,
            "polymorphic_identity": "memo",
            "include_properties": ["id", "form", "tenant", "title", "revision"],
            "version_id_col": Memo.__table__.c.revision,
        } | ({} if is_theirs else {"with_polymorphic": "*"})

        notes = relationship(Note, overlaps="notes")

    class Study(Paper):
        __table__ = Report.__table__
        __mapper_args__ = {"polymorphic_identity": "report"} | (
            {"polymorphic_load": "inline"} if is_theirs else {}
        )

    papers = columns_schema(
        {"tenant_id": Paper.tenant, "notes": related(Paper.notes)}, kind="memo", text=["notes"]
    )
    assert "write_report" in str(select(Paper.tenant))
    trail = Trail()
    with guarded(UPDATE, trail, schema=papers)(db, Paper, 1) as paper:
        paper.title = "new"
    with guarded(UPDATE, trail, schema=papers)(db, Paper, 6) as study:
        study.pages = 11
    assert [request.resource for request, _ in trail.records] == [
        object_resource(paper, papers),
        object_resource(study, papers),
    ]
    assert trail.records[0][0].resource.attributes == {"tenant_id": "acme", "notes": ("1",)}
    assert [request.action_attributes["changed"] for request, _ in trail.records] == [
        ("title",),
        ("pages",),
    ]
    for key, kind in ((1, Paper), (6, Study)):
        with (
            pytest.raises(AuthorizationDenied),
            guarded(UPDATE, trail, schema=papers)(db, kind, key) as paper,
        ):
            paper.tenant = "globex"
    with (
        pytest.raises(RuntimeError, match="A statement writes to 'write_memo'"),
        guarded(UPDATE, trail, schema=papers)(db, Paper, 1),
    ):
        db.execute(update(Paper).values(tenant="globex"))
    # What a subclass adds has a table of its own, and is a part of the object all the same.
    with (
        pytest.raises(RuntimeError, match="A statement writes to 'write_report'"),
        guarded(UPDATE, trail, schema=papers)(db, Paper, 1),
    ):
        db.execute(update(Study.__table__).values(pages=12))
    for key, changed in ((1, ()), (6, ("pages",))):
        with guarded(UPDATE, trail, schema=papers, allow_bulk=True)(db, Paper, key):
            db.execute(update(Study.__table__).values(pages=Study.__table__.c.pages + 1))
        assert trail.records[-1][0].action_attributes["changed"] == changed
    with pytest.raises(AuthorizationDenied), guarded(CREATE, trail, schema=papers)(db):
        db.add(Study(id=9, tenant="globex"))
    with guarded(CREATE, trail, schema=papers)(db):
        db.add(Study(id=9, tenant="acme"))
    db.commit()
    assert rows(db)[9][0] == "acme" and rows(db)[1] == ("acme", 7, "draft", "new")


def test_a_schema_of_the_columns_of_a_table(db: Session) -> None:
    """It names no class. So a block that names none has to do with the table."""

    schema = columns_schema({"tenant_id": Memo.__table__.c.tenant}, kind="memo")
    trail = Trail()
    with guarded(CREATE, trail, schema=schema)(db):
        db.add(Memo(id=9, tenant="acme"))
    with pytest.raises(AuthorizationDenied), guarded(CREATE, trail, schema=schema)(db):
        db.add(Memo(id=10, tenant="globex"))
    with (
        pytest.raises(AuthorizationDenied),
        guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as m,
    ):
        m.tenant = "globex"
    assert [(key, allowed) for key, allowed, _, _ in trail.told] == [
        ("9", True),
        ("10", False),
        ("1", False),
    ]


def test_an_object_of_a_class_that_has_all_its_columns_in_a_table_of_its_own(db: Session) -> None:
    """Asked for by its base, whose table has no row of it. The schema is about that table."""

    class Own(DeclarativeBase):
        pass

    class Paid(ConcreteBase, Own):
        __tablename__ = "write_paid"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))

        __mapper_args__ = {"polymorphic_identity": "paid", "concrete": True}

    class Refund(Paid):
        __tablename__ = "write_refund"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))

        __mapper_args__ = {"polymorphic_identity": "refund", "concrete": True}

    bind = db.get_bind()
    Own.metadata.create_all(bind)
    try:
        db.add_all([Paid(id=1, tenant="acme"), Refund(id=2, tenant="acme")])
        db.commit()
        # The attribute of the class is one of a union of the two tables.
        with pytest.raises(TypeError, match="with a column of a table"):
            guarded(schema=columns_schema({"tenant_id": Paid.tenant}, kind="paid"))
        schema = columns_schema({"tenant_id": Paid.__table__.c.tenant}, kind="paid")
        with guarded(schema=schema)(db, Paid, 1):
            pass
        for target in ((Paid, 2), (Refund, 2)):
            with (
                pytest.raises(TypeError, match="does not describe Refund objects"),
                guarded(schema=schema)(db, *target),
            ):
                pass
    finally:
        db.rollback()
        Own.metadata.drop_all(bind)


def test_a_key_of_two_columns(db: Session) -> None:
    cells = columns_schema({"tenant_id": Cell.tenant}, kind="cell")
    trail = Trail()
    with guarded(UPDATE, trail, schema=cells)(db, Cell, ("acme", 1)) as cell:
        cell.said = "x"
    with (
        pytest.raises(AuthorizationDenied),
        guarded(UPDATE, trail, schema=cells)(db, Cell, {"tenant": "acme", "number": 1}) as cell,
    ):
        cell.tenant, cell.number = "globex", 2
    with guarded(UPDATE, trail, schema=cells)(db, Cell, ("acme", 1)) as cell:
        cell.number = 2
    with pytest.raises(AuthorizationDenied), guarded(CREATE, trail, schema=cells)(db):
        db.add(Cell(tenant="globex", number=7))
    assert [(key, allowed) for key, allowed, _, _ in trail.told] == [
        ('["acme", "1"]', True),
        ('["globex", "2"]', False),
        ('["acme", "2"]', True),
        ('["globex", "7"]', False),
    ]
    assert trail.records[1][0].action_attributes["changed"] == ("id", "tenant_id")
    assert trail.records[2][0].action_attributes["changed"] == ("id",)


def test_an_identifier_of_ones_own(db: Session) -> None:
    schema = columns_schema({"tenant_id": Memo.tenant}, kind="memo", identifier=Memo.title)
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
        memo.title = "new"
    ((request, _),) = trail.records
    assert request.resource.identifier == "new"
    assert request.action_attributes["changed"] == ("id",)
    # Another key of the row is told in the same way, though that is none of it.
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 3) as memo:
        memo.id = 30
    assert trail.records[0][0].resource.identifier == "three" and names(trail) == ("id",)


# -- Values of other rows ---------------------------------------------------------------------


SHARED = columns_schema(
    {
        "tenant_id": Memo.tenant,
        "readers": related(Memo.readers, Reader.id, Reader.active == 1),
        "crew": related(Memo.crew, Crew.name),
        "cited_by": related(Memo, cites.c.citing_id, cites.c.cited_id == Memo.id),
    },
    kind="memo",
    text=["readers"],
)


def test_values_of_other_rows_are_those_that_the_block_leaves(db: Session) -> None:
    trail = Trail()
    with guarded(UPDATE, trail, schema=SHARED)(db, Memo, 1) as memo:
        memo.readers.append(db.get(Reader, 2))
        memo.readers.append(Reader(id=4, active=0))
        memo.crew = Crew(id=5, name="five")
        db.execute(
            cites.insert(), [{"citing_id": 2, "cited_id": 1}, {"citing_id": 1, "cited_id": 1}]
        )
    ((request, _),) = trail.records
    assert request.resource.attributes == {
        "tenant_id": "acme",
        "readers": ("1", "2"),
        "crew": "five",
        "cited_by": (1, 2),
    }
    assert request.action_attributes["previous"]["readers"] == ("1",)
    assert names(trail) == ("cited_by", "crew", "crew_id", "readers")


def test_whoever_an_object_is_shared_with_may_not_take_it_from_them(db: Session) -> None:
    """One who may write it by way of the list cannot leave the list, nor can one who may not
    write it put themselves on it."""

    listed = AttributePolicy(
        ResourceAttribute("readers").contains("1"), name="listed", on_no_match=MissEffect.DENY
    )
    engine = AuthorizationEngine([listed, RolePolicy({"editor"}, actions=ACTIONS)])
    write = GuardedWrite(engine, ANN, UPDATE, SHARED)
    with write(db, Memo, 1) as memo:
        memo.title = "new"
    with pytest.raises(AuthorizationDenied), write(db, Memo, 1) as memo:
        memo.readers.clear()
    with pytest.raises(AuthorizationDenied) as refused, write(db, Memo, 2) as memo:
        memo.readers.append(db.get(Reader, 1))
    assert refused.value.decision.metadata["resource_state"] == "stored"


RELATED = {
    "a relationship": related(Memo.readers),
    "with a condition": related(Memo.readers, Reader.id, Reader.id > 0),
    "a condition instead": related(
        Memo, Reader.id, Reader.id == shares.c.reader_id, shares.c.memo_id == Memo.id
    ),
    "the table between": related(Memo, shares.c.reader_id, shares.c.memo_id == Memo.id),
    "the condition by name": related(Memo.readers, Reader.id, Reader.active == 1),
}


@pytest.mark.parametrize("how", RELATED)
def test_related_rows_count_here_if_they_do_in_a_list(db: Session, how: str) -> None:
    """Which of them the criteria reach that an application adds to all its queries depends on
    the version of SQLAlchemy. What must not is whether a list and a write agree."""

    schema = columns_schema(
        {"tenant_id": Memo.tenant, "shared": RELATED[how]}, kind="memo", text=["shared"]
    )
    held(db.get(Memo, 1)).readers.append(Reader(id=4, active=0))
    db.commit()
    event.listen(db, "do_orm_execute", only_active)

    listed = set()
    for reader in ("1", "2", "4"):
        rule = AttributePolicy(ResourceAttribute("shared").contains(reader), name="reader")
        rows_of_reader = AuthorizationEngine([rule]).resource_filter(ANN, READ, schema)
        if db.scalars(filter_select(select(Memo), rows_of_reader)).all():
            listed.add(reader)
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Memo, 1) as memo:
        memo.owner = 8
    assert set(trail.records[0][0].resource.attributes["shared"]) == listed
    assert set(object_resource(memo, schema).attributes["shared"]) == listed
    # A condition about rows of a class is one that the criteria always reach.
    if how in ("the condition by name", "a condition instead"):
        assert listed == {"1"}


def only_active(state: Any) -> None:
    if state.is_select and not state.is_column_load and not state.is_relationship_load:
        state.statement = state.statement.options(
            with_loader_criteria(Reader, Reader.active == 1),
            with_loader_criteria(Memo, Memo.title != "gone", include_aliases=True),
        )


def test_an_object_that_the_application_hides_is_not_there(db: Session) -> None:
    event.listen(db, "do_orm_execute", only_active)
    # What the block makes such an object is still decided, though no list shows it.
    with (
        pytest.raises(AuthorizationDenied) as refused,
        guarded(schema=SHARED)(db, Memo, 1) as memo,
    ):
        memo.title, memo.tenant = "gone", "globex"
    assert refused.value.decision.policy == "tenant_boundary"
    with guarded(schema=SHARED)(db, Memo, 1) as memo:
        memo.title = "gone"
    db.commit()
    db.expunge_all()
    with pytest.raises(NoResultFound), guarded()(db, Memo, 1):
        pass


def test_one_value_of_many_rows_is_no_value(db: Session) -> None:
    """A relationship to one row that leads to two."""

    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Pinned(Local):
        __table__ = Memo.__table__
        __mapper_args__ = {"include_properties": ["id", "tenant"]}

        note = relationship(
            Note,
            primaryjoin=Memo.__table__.c.id == Note.memo_id,
            foreign_keys=Note.memo_id,
            uselist=False,
            viewonly=True,
        )

    schema = columns_schema(
        {"tenant_id": Pinned.tenant, "note": related(Pinned.note, Note.said)}, kind="memo"
    )
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, Pinned, 1):
        pass
    assert trail.records[0][0].resource.attributes["note"] == "a"
    db.add(Note(id=3, memo_id=1, said="c"))
    db.commit()
    with (
        pytest.raises(ValueError, match="'note' is the value of one related row"),
        guarded(schema=schema)(db, Pinned, 1),
    ):
        pass
    db.rollback()


@pytest.mark.parametrize("lazy", ["write_only", "dynamic"])
def test_relationships_that_are_never_loaded(db: Session, lazy: Any) -> None:
    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Loose(Local):
        __table__ = Memo.__table__
        __mapper_args__ = {"include_properties": ["id", "tenant"]}

        given = {"lazy": lazy, "passive_deletes": True, "overlaps": "shared,unheard,readers,notes"}
        readers = relationship(Reader, secondary=shares, **given)
        notes = relationship(Note, **given)

    schema = columns_schema(
        {"tenant_id": Loose.tenant, "readers": related(Loose.readers)},
        kind="memo",
        text=["readers"],
    )
    first, second = (held(db.get(Reader, key)) for key in (1, 2))

    def unshared(request: AuthorizationRequest) -> Decision | None:
        if "2" in request.resource.attributes["readers"]:
            return Decision.deny("Not for reader 2.", policy="unshared")
        return None

    trail = Trail()
    write = guarded(UPDATE, trail, FunctionPolicy("unshared", unshared), schema=schema)
    with pytest.raises(AuthorizationDenied) as refused, write(db, Loose, 1) as memo:
        memo.readers.add(second)
    assert refused.value.decision.policy == "unshared"
    trail.records.clear()
    with write(db, Loose, 1) as memo:
        memo.readers.remove(first)
        memo.notes.add(Note(id=9, said="new"))
    changed = trail.records[0][0]
    assert changed.action_attributes["changed"] == ("notes", "readers")
    assert changed.action_attributes["previous"]["readers"] == ("1",)
    assert changed.resource.attributes["readers"] == ()

    # The links of another object, in the block and pending before it.
    other = held(db.get(Loose, 2))
    with pytest.raises(AuthorizationDenied) as refused, write(db, Loose, 1):
        other.readers.add(first)
    assert refused.value.decision.policy == "access_gate.write"
    other.readers.add(first)
    with pytest.raises(RuntimeError, match="a Loose with changes that are not stored"):
        with write(db, Loose, 1):
            pass
    db.rollback()
    assert db.execute(select(shares)).all() == [(1, 1)]


# -- One object, without a write ----------------------------------------------------------------


def test_an_object_is_decided_as_a_list_decides_it(db: Session) -> None:
    engine, trail = gate(), Trail()
    listed = filter_select(select(Memo), engine.resource_filter(ANN, READ, SHARED))
    memos = db.scalars(select(Memo).order_by(Memo.id)).all()
    allowed = [
        memo for memo in memos if engine.authorize(ANN, READ, object_resource(memo, SHARED)).allowed
    ]
    assert [*db.scalars(listed.order_by(Memo.id))] == allowed != memos

    # And as the block of a write takes it for.
    for memo in allowed:
        trail.records.clear()
        with guarded(UPDATE, trail, schema=SHARED)(db, Memo, memo.id):
            pass
        assert trail.records[0][0].resource == object_resource(memo, SHARED)


def test_the_resource_of_an_object(db: Session) -> None:
    # Of a subclass too, whichever table has the column.
    for key in (1, 5, 6):
        assert object_resource(db.get(Memo, key), MEMOS) == Resource(
            "memo", str(key), {"tenant_id": "acme", "owner_id": "7", "status": "draft"}
        )
    cells = columns_schema({"tenant_id": Cell.tenant}, kind="cell")
    cell = db.get(Cell, ("globex", 1))
    assert object_resource(cell, cells) == Resource(
        "cell", '["globex", "1"]', {"tenant_id": "globex"}
    )

    # Whatever the class calls its columns, and by the column of the table alone.
    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Renamed(Local):
        __table__ = Memo.__table__

        whose = __table__.c.tenant
        number = __table__.c.id

    schema = columns_schema(
        {"tenant_id": Memo.__table__.c.tenant}, kind="memo", identifier=Memo.__table__.c.title
    )
    for held in (db.get(Renamed, 4), db.get(Memo, 4)):
        assert object_resource(held, schema) == Resource("memo", "four", {"tenant_id": "globex"})


def test_a_schema_for_a_subclass_is_for_no_other_class_of_its_table(db: Session) -> None:
    for attributes in (
        {"tenant_id": Letter.tenant},
        {"cited_by": related(Letter, cites.c.citing_id, cites.c.cited_id == Letter.id)},
    ):
        letters = columns_schema(attributes, kind="letter")
        assert object_resource(db.get(Letter, 5), letters).identifier == "5"
        with pytest.raises(TypeError, match="does not describe Memo objects"):
            object_resource(db.get(Memo, 1), letters)


def test_a_list_that_is_longer_than_any_condition_reads(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It has one value too many, and no more: what is too long says nothing to a policy."""

    db.add_all([Reader(id=4), Reader(id=5)])
    db.get(Memo, 1).readers = db.scalars(select(Reader)).all()
    db.commit()
    schema = columns_schema({"readers": related(Memo.readers)}, kind="memo")
    for limit, expected in ((5, 5), (4, 5), (3, 4), (2, 3)):
        monkeypatch.setattr(_sqlalchemy_objects, "MAX_COLLECTION_ITEMS", limit)
        assert len(object_resource(db.get(Memo, 1), schema).attributes["readers"]) == expected


def test_keys_and_values_of_types_of_ones_own(db: Session) -> None:
    """A key that is no text or number, and values that have no order."""

    class Whole(sa.TypeDecorator):
        impl = Integer
        cache_ok = True

        def process_bind_param(self, value: Any, dialect: Any) -> int | None:
            return None if value is None else int(value)

        def process_result_value(self, value: Any, dialect: Any) -> Fraction | None:
            return None if value is None else Fraction(value)

    class Said(Enum):
        a = "a"
        b = "b"

    class Other(DeclarativeBase):
        pass

    class Remark(Other):
        __tablename__ = "write_note"

        id = mapped_column(Integer, primary_key=True)
        memo_id = mapped_column(ForeignKey("write_memo.id"))
        said = mapped_column(sa.Enum(Said, native_enum=False, length=20))

    class Paper(Other):
        __tablename__ = "write_memo"

        id = mapped_column(Whole, primary_key=True)
        tenant = mapped_column(String(20))
        remarks = relationship(Remark)

    db.add(Note(id=3, memo_id=1, said="b"))
    db.commit()
    schema = columns_schema(
        {"tenant_id": Paper.tenant, "said": related(Paper.remarks, Remark.said)}, kind="memo"
    )
    paper = db.get(Paper, 1)
    assert object_resource(paper, schema) == Resource(
        "memo", "1", {"tenant_id": "acme", "said": ("a", "b")}
    )
    trail = Trail()
    with guarded(UPDATE, trail, schema=schema)(db, paper):
        paper.remarks.pop()
    assert trail.told == [("1", True, "roles", "written")]
    assert names(trail) == ("remarks", "said")


def test_what_is_looked_up_for_a_schema_is_no_part_of_it(db: Session) -> None:
    used, other = (columns_schema({"tenant_id": Memo.tenant}, kind="memo") for _ in range(2))
    before = repr(used), used == other
    with guarded(schema=used)(db, Memo, 1):
        pass
    assert (repr(used), used == other) == before


def test_the_resource_of_an_object_is_what_it_has_in_memory(db: Session) -> None:
    memo, reader, crew = db.get(Memo, 1), db.get(Reader, 2), db.get(Crew, 1)
    memo.readers.append(reader)
    memo.owner, memo.tenant, memo.crew = None, "globex", crew
    sent: list[str] = []

    def note(*args: Any) -> None:
        sent.append(args[2])

    event.listen(db.get_bind(), "before_cursor_execute", note)
    try:
        made = object_resource(memo, SHARED)
    finally:
        event.remove(db.get_bind(), "before_cursor_execute", note)
    # The links are read where they are stored, and nothing is stored for that.
    assert made.attributes == {
        "tenant_id": "globex",
        "readers": ("1",),
        "crew": None,
        "cited_by": (),
    }
    assert [sql.split()[0] for sql in sent] == ["SELECT"] * 3 and memo in db.dirty
    assert object_resource(memo, MEMOS).attributes["owner_id"] is None
    db.rollback()
    # Which has expired, so that it is read again.
    assert object_resource(memo, MEMOS).attributes["owner_id"] == "7"


def test_the_resource_of_an_object_that_no_session_has(db: Session) -> None:
    new = Memo(tenant="acme")
    # Without the defaults, which it gets when it is stored.
    assert object_resource(new, MEMOS) == Resource(
        "memo", None, {"tenant_id": "acme", "owner_id": None, "status": None}
    )
    memo = db.get(Memo, 1)
    db.expunge(memo)
    assert object_resource(memo, MEMOS).identifier == "1"
    other = Memo(id=9, tenant="acme")
    db.add(other)
    for held in (new, memo, other):
        with pytest.raises(ValueError, match="'readers' is a value of other rows, and this Memo"):
            object_resource(held, SHARED)
    db.expunge(other)


def test_what_is_no_object_of_the_schema(db: Session) -> None:
    for wrong in (None, "memo", Memo, object(), db.execute(select(Memo.id)).first()):
        with pytest.raises(TypeError, match="requires an object of a mapped class"):
            object_resource(wrong, MEMOS)
    with pytest.raises(TypeError, match="does not describe Reader objects"):
        object_resource(db.get(Reader, 1), MEMOS)
    pages = columns_schema({"tenant_id": Memo.tenant, "pages": Report.pages}, kind="report")
    assert object_resource(db.get(Report, 6), pages).attributes["pages"] == 10
    with pytest.raises(TypeError, match="does not describe Memo objects"):
        object_resource(db.get(Memo, 1), pages)
    plain = ResourceSchema(kind="memo", attributes={})
    with pytest.raises(TypeError, match=r"a schema that columns_schema\(\) returned"):
        object_resource(db.get(Memo, 1), plain)  # type: ignore[arg-type]
    title = sa.func.upper(Memo.title, type_=String(20)).label("title")
    loud = columns_schema({"title": title}, kind="memo")
    with pytest.raises(ValueError, match="'title' is an expression, which only the database"):
        object_resource(db.get(Memo, 1), loud)


# -- Whom it is asked for, and by what --------------------------------------------------------


def test_someone_who_is_refused_anyway_is_refused_before_the_block(db: Session) -> None:
    trail, sent = Trail(), []

    def note(*args: Any) -> None:
        sent.append(args[2])

    event.listen(db.get_bind(), "before_cursor_execute", note)
    try:
        guest = Subject("8", roles={"guest"}, attributes={"tenant_id": "acme"})
        for subject in (guest, Subject("", authenticated=False)):
            with pytest.raises(AuthorizationDenied):
                guarded(UPDATE, trail, subject=subject)
    finally:
        event.remove(db.get_bind(), "before_cursor_execute", note)
    assert not sent
    assert trail.told == [
        ("None", False, "roles", None),
        ("None", False, "tenant_boundary", None),
    ]
    assert trail.records[0][0].resource == Resource("memo")


def test_policies_that_may_not_be_used_any_more_let_nobody_write() -> None:
    trail, denial = Trail(), Decision.deny("The policy set has expired.")

    class Expired:
        """What a managed policy set is to a write when its last release has expired."""

        def _deciding(self) -> tuple[AuthorizationEngine, Decision | None]:
            return gate(trail), denial

    expired: Any = Expired()
    with pytest.raises(AuthorizationDenied, match="has expired"):
        GuardedWrite(expired, ANN, UPDATE, MEMOS)
    assert trail.told == [("None", False, None, None)]
    assert trail.records[0][0].resource == Resource("memo")


def test_a_denied_object_can_look_like_none(db: Session) -> None:
    trail = Trail()
    for hidden in (READ, "memo:unknown"):
        with (
            pytest.raises(NoResultFound, match="no such Memo"),
            guarded(UPDATE, trail, hidden_without=hidden)(db, Memo, 4),
        ):
            pass
    # It is a denial all the same.
    assert trail.told == [("4", False, "tenant_boundary", "stored")] * 2

    # Whoever may see it is told that they may not change it.
    engine = AuthorizationEngine(
        [
            TenantBoundaryPolicy(actions={UPDATE}),
            RolePolicy({"editor"}, actions=ACTIONS),
        ]
    )
    write = GuardedWrite(engine, ANN, UPDATE, MEMOS, hidden_without=READ)
    with pytest.raises(AuthorizationDenied), write(db, Memo, 4):
        pass
    with pytest.raises(AuthorizationDenied), write(db, Memo, 1) as memo:
        memo.tenant = "globex"


def test_context_and_attributes_of_the_action(db: Session) -> None:
    seen: list[AuthorizationRequest] = []

    def rule(request: AuthorizationRequest) -> Decision:
        seen.append(request)
        return Decision.allow("yes", policy="rule")

    write = GuardedWrite(
        AuthorizationEngine([FunctionPolicy("rule", rule)]),
        ANN,
        UPDATE,
        MEMOS,
        context={"path": "/memos"},
        action_attributes={"purpose": "repair"},
        hidden_without=READ,
    )
    with write(db, Memo, 1) as memo:
        memo.title = "new"
    assert [dict(request.context) for request in seen] == [{"path": "/memos"}] * len(seen)
    assert all(request.action_attributes["purpose"] == "repair" for request in seen)
    assert [request.action_attributes.get("changed") for request in seen][-2:] == [(), ("title",)]

    # An attribute of the action is not one of reading.
    def closed(request: AuthorizationRequest) -> Decision:
        seen.append(request)
        return Decision.deny("no", policy="closed")

    seen.clear()
    engine = AuthorizationEngine([FunctionPolicy("closed", closed)])
    write = GuardedWrite(
        engine, ANN, UPDATE, MEMOS, action_attributes={"purpose": "x"}, hidden_without=READ
    )
    with pytest.raises(NoResultFound), write(db, Memo, 1):
        pass
    asked = seen[-1]
    assert (asked.action, dict(asked.action_attributes)) == (READ, {})

    for name in ("changed", "previous"):
        with pytest.raises(ValueError, match=name):
            GuardedWrite(engine, ANN, UPDATE, MEMOS, action_attributes={name: ()})


def test_a_rule_about_the_steps_that_a_status_may_take(db: Session) -> None:
    steps = {("draft", "review"), ("review", "final")}

    def rule(request: AuthorizationRequest) -> Decision | None:
        before = request.action_attributes["previous"]["status"]
        after = request.resource.attributes["status"]
        if before == after or (before, after) in steps:
            return None
        return Decision.deny("Not that step.", policy="steps")

    for status, is_allowed in (
        ("final", False),
        ("review", True),
        ("draft", False),
        ("final", True),
    ):
        try:
            with guarded(UPDATE, None, FunctionPolicy("steps", rule))(db, Memo, 1) as memo:
                memo.status = status
        except AuthorizationDenied as refused:
            assert not is_allowed and refused.decision.policy == "steps"
        else:
            assert is_allowed


class Broken:
    def __init__(self, after: int = 0) -> None:
        self.left = after

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.left -= 1
        if self.left < 0:
            raise OSError("no audit")


@pytest.mark.parametrize("commits_inside", [False, True])
def test_a_write_that_cannot_be_audited_is_not_stored(db: Session, commits_inside: bool) -> None:
    engine = AuthorizationEngine(rules(), audit_sink=Broken(), audit_error_mode=ErrorMode.DENY)
    with (
        pytest.raises(AuthorizationDenied) as refused,
        GuardedWrite(engine, ANN, UPDATE, MEMOS)(db, Memo, 1) as memo,
    ):
        memo.title = "new"
        if commits_inside:
            db.commit()
    assert refused.value.decision.policy == "access_gate.audit"
    engine = AuthorizationEngine(rules(), audit_sink=Broken(1), audit_error_mode=ErrorMode.DENY)
    with pytest.raises(AuthorizationDenied), GuardedWrite(engine, ANN, CREATE, MEMOS)(db):
        db.add_all([Memo(id=9, tenant="acme"), Memo(id=10, tenant="acme")])
    engine = AuthorizationEngine(rules(), audit_sink=Broken(), audit_error_mode=ErrorMode.RAISE)
    with pytest.raises(OSError, match="no audit"):
        with GuardedWrite(engine, ANN, UPDATE, MEMOS)(db, Memo, 1) as memo:
            memo.title = "new"
    engine = AuthorizationEngine(rules(), audit_sink=Broken(), audit_error_mode=ErrorMode.DENY)
    with pytest.raises(AuthorizationDenied):
        with GuardedWrite(engine, ANN, DELETE, MEMOS, deletes=True)(db, Memo, 3) as memo:
            db.delete(memo)
    db.commit()
    assert titles(db) == AT_FIRST


def test_a_sink_that_writes_to_the_same_session(db: Session) -> None:
    """The denial is recorded after the transaction of the block, so that it stays."""

    class Sink:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            db.add(Kept(allowed=int(decision.allowed)))
            db.flush()

    engine = AuthorizationEngine(rules(), audit_sink=Sink())
    with GuardedWrite(engine, ANN, UPDATE, MEMOS)(db, Memo, 1) as memo:
        memo.title = "new"
    with pytest.raises(AuthorizationDenied):
        with GuardedWrite(engine, ANN, UPDATE, MEMOS)(db, Memo, 2) as memo:
            memo.tenant = "globex"
    with pytest.raises(AuthorizationDenied), GuardedWrite(engine, ANN, UPDATE, MEMOS)(db, Memo, 4):
        pass
    db.commit()
    assert db.scalars(select(Kept.allowed).order_by(Kept.id)).all() == [1, 0, 0]


def test_a_shadow_engine_sees_each_state_once(db: Session) -> None:
    candidate = AuthorizationEngine([TenantBoundaryPolicy()])
    engine = ShadowAuthorizationEngine(rules(), candidate=candidate)
    with GuardedWrite(engine, ANN, UPDATE, MEMOS)(db, Memo, 1) as memo:
        memo.title = "new"
    with GuardedWrite(engine, ANN, CREATE, MEMOS)(db):
        db.add(Memo(id=9, tenant="acme"))
    assert engine.summary()["decided"] == 3


def test_the_release_that_was_serving_decides_all_of_a_write(db: Session) -> None:
    """The one that was when the write was made, which is for one request."""

    asked: list[tuple[int, object]] = []

    class Reloading:
        """What a managed policy set is to a write: each decision may be a new release."""

        def __init__(self) -> None:
            self.release = 0

        def _deciding(self) -> tuple[AuthorizationEngine, Decision | None]:
            self.release += 1
            number = self.release

            def note(request: AuthorizationRequest) -> Decision:
                if request.resource is not None and request.resource.identifier is not None:
                    asked.append((number, request.action_attributes.get("changed")))
                return Decision.allow("Fine.")

            return AuthorizationEngine([FunctionPolicy("note", note)]), None

    engine: Any = Reloading()
    write, create = (GuardedWrite(engine, ANN, action, MEMOS) for action in (UPDATE, CREATE))
    for title in ("new", "newer"):
        with write(db, Memo, 1) as memo:
            memo.title = title
    with create(db):
        db.add_all([Memo(id=9, tenant="acme"), Memo(id=10, tenant="acme")])

    assert asked == [(1, ()), (1, ("title",)), (1, ()), (1, ("title",)), (2, None), (2, None)]


# -- Sessions ------------------------------------------------------------------------------------


def test_the_sessions_that_an_application_has(db: Session) -> None:
    bind = db.get_bind()

    class Own(Session):
        pass

    registry = scoped_session(sessionmaker(bind))
    for session in (Own(bind), sessionmaker(bind)(), registry, sessionmaker(bind, class_=Own)()):
        with guarded()(session, Memo, 1) as memo:
            memo.title = "new"
        with pytest.raises(AuthorizationDenied), guarded()(session, Memo, 1) as memo:
            memo.tenant = "globex"
        with pytest.raises(AuthorizationDenied), guarded(CREATE)(session):
            session.add(Memo(id=9, tenant="globex"))
        session.rollback()
        session.close()
    registry.remove()

    # In a transaction that a block of SQLAlchemy commits.
    with sessionmaker(bind).begin() as session, guarded()(session, Memo, 1) as memo:
        memo.title = "newer"
    assert titles(db)[1] == "newer"
    # And on a connection whose transaction the application has begun, as tests do.
    with bind.connect() as connection, connection.begin() as outer:
        with Session(connection, join_transaction_mode="create_savepoint") as session:
            with guarded()(session, Memo, 1) as memo:
                memo.title = "newest"
            with pytest.raises(AuthorizationDenied), guarded()(session, Memo, 1) as memo:
                memo.tenant = "globex"
            session.commit()
            assert session.get(Memo, 1).title == "newest"
        outer.rollback()


def test_a_session_that_reads_from_a_replica(db: Session) -> None:
    """Whatever is decided is read where it is written, or not at all."""

    bind = db.get_bind()
    replica = sa.create_engine("sqlite://", poolclass=sa.StaticPool)
    Base.metadata.create_all(replica)
    with Session(replica) as copy:
        # As it was some time ago.
        copy.add_all(
            [
                Memo(id=1, tenant="acme", owner=7, title="one"),
                Memo(id=2, tenant="acme", owner=7, title="before"),
                Memo(id=4, tenant="acme", owner=9, title="four"),
            ]
        )
        copy.commit()

    class Routed(Session):
        def get_bind(self, mapper: Any = None, clause: Any = None, **_: Any) -> Any:
            writes = self._flushing or isinstance(clause, sa.UpdateBase)
            return bind if writes else replica

    with Routed() as session:
        memo = session.get(Memo, 1)
        session.commit()
        for _ in range(2):
            # First one that has to be read again.
            with guarded()(session, memo):
                assert (memo.tenant, memo.title) == ("acme", "one")
                memo.title = "one"
        with guarded()(session, memo):
            memo.title = "new"
        # Two that the replica has as they were: the other one was still in the tenant.
        with (
            pytest.raises(RuntimeError, match="which does not have what is stored now"),
            guarded()(session, Memo, 2),
        ):
            pass
        with pytest.raises(AuthorizationDenied), guarded()(session, Memo, 4):
            pass
        with pytest.raises(AuthorizationDenied), guarded(CREATE)(session):
            session.add(Memo(id=9, tenant="globex"))
        with (
            pytest.raises(RuntimeError, match="has not asked the database .* for 'readers'"),
            guarded(schema=SHARED)(session, Memo, 1),
        ):
            pass
        session.commit()
    assert titles(db) == {**AT_FIRST, 1: "new"}

    class Moved(Session):
        """The objects of the class are stored elsewhere than the table is updated."""

        def get_bind(self, mapper: Any = None, clause: Any = None, **_: Any) -> Any:
            return bind if clause is not None else replica

    with Moved() as session:
        with (
            pytest.raises(RuntimeError, match="stored in another database"),
            guarded()(session, Memo, 2) as memo,
        ):
            memo.title = "newer"
    replica.dispose()


def test_a_session_that_chooses_the_database_by_the_class_alone(db: Session) -> None:
    """By that of the object, also for a block that names none and for values of other rows."""

    bind, other = db.get_bind(), sa.create_engine("sqlite://")

    class Partitioned(Session):
        def get_bind(self, mapper: Any = None, clause: Any = None, **_: Any) -> Any:
            return bind if mapper is not None and mapper.class_ is Memo else other

    # What names no class does not hide what does.
    mixed = columns_schema(
        {"status": Memo.__table__.c.status, "tenant_id": Memo.tenant}, kind="memo"
    )
    with Partitioned() as session:
        with guarded(CREATE, schema=mixed)(session):
            session.add(Memo(id=9, tenant="acme"))
        with pytest.raises(AuthorizationDenied), guarded(CREATE, schema=mixed)(session):
            session.add(Memo(id=10, tenant="globex"))
        with guarded(schema=SHARED)(session, Memo, 1) as memo:
            memo.title = "new"
        session.commit()
        assert object_resource(memo, SHARED) == object_resource(db.get(Memo, 1), SHARED)
    assert titles(db) == {**AT_FIRST, 1: "new", 9: ""}
    other.dispose()


def test_a_session_for_which_nothing_can_be_undone(db: Session) -> None:
    """By an option of SQLAlchemy, or because the driver commits each statement by itself."""

    bind = db.get_bind()
    engines = [
        bind.execution_options(isolation_level="AUTOCOMMIT"),
        sa.create_engine(bind.url, isolation_level="AUTOCOMMIT"),
    ]
    if bind.dialect.name != "sqlite":
        # SQLite begins a transaction with a savepoint.
        engines.append(sa.create_engine(bind.url, connect_args={"autocommit": True}))
    for engine in engines:
        with Session(engine) as session:
            with (
                pytest.raises(RuntimeError, match="autocommit mode"),
                guarded()(session, Memo, 1) as memo,
            ):
                memo.tenant = "globex"
        engine.dispose()
    assert titles(db) == AT_FIRST


@pytest.mark.parametrize("how", ["option", "driver", "driver's method", "nothing"])
def test_how_a_connection_tells_that_it_commits_by_itself(how: str) -> None:
    """Also to a version of SQLAlchemy that does not know it by another name."""

    class Driver:
        autocommit: Any = how == "driver" or -1

    if how == "driver's method":
        Driver.get_autocommit = lambda self: True  # type: ignore[attr-defined]

    class Pooled:
        dbapi_connection = Driver()

    class Connection:
        connection = Pooled()

        def get_execution_options(self) -> dict[str, str]:
            return {"isolation_level": "AUTOCOMMIT" if how == "option" else "SERIALIZABLE"}

    connection: Any = Connection()
    assert _sqlalchemy_writes._is_autocommit(connection) is (how != "nothing")


def test_a_session_with_a_database_for_each_object(db: Session) -> None:
    from sqlalchemy.ext.horizontal_shard import ShardedSession

    session = ShardedSession(
        shard_chooser=lambda *_, **__: "one",
        identity_chooser=lambda *_, **__: ["one"],
        execute_chooser=lambda *_: ["one"],
        shards={"one": db.get_bind()},
    )
    with pytest.raises(TypeError, match="chooses a database for each object"):
        with guarded()(session, Memo, 1):
            pass
    session.close()


def test_a_session_that_begins_only_when_it_is_told_to(db: Session) -> None:
    with Session(db.get_bind(), autobegin=False) as session:
        # As begin_nested() does, the block tells it.
        with guarded()(session, Memo, 1) as memo:
            memo.title = "new"
        assert session.in_transaction() and not session.in_nested_transaction()
        session.commit()
        with session.begin(), guarded()(session, Memo, 2) as memo:
            memo.title = "newer"
    assert titles(db) == {**AT_FIRST, 1: "new", 2: "newer"}


def test_sessions_without_a_block_are_as_they_were(db: Session) -> None:
    memo = db.get(Memo, 4)
    memo.tenant = "acme"
    db.add(Memo(id=9, tenant="globex"))
    db.flush()
    db.delete(db.get(Memo, 3))
    db.execute(update(Memo).where(Memo.id == 1).values(title="all"))
    db.commit()
    assert titles(db) == {1: "all", 2: "two", 4: "four", 5: "five", 6: "six", 9: ""}
    # Nor does one know of the block of another.
    with Session(db.get_bind()) as other, guarded()(other, Memo, 1):
        db.get(Memo, 2)
        assert not _sqlalchemy_writes.watch_of(db).blocks
    assert not _sqlalchemy_writes.watch_of(other).blocks


# -- What it cannot be asked for -------------------------------------------------------------------


def test_arguments_that_cannot_be_right(db: Session) -> None:
    engine = gate()
    for schema in (
        ResourceSchema("memo", {}),
        columns_schema({}, kind="memo"),
        None,
        columns_schema({"readers": related(aliased(Memo).readers)}, kind="memo"),
    ):
        with pytest.raises(TypeError, match="requires a schema that columns_schema"):
            GuardedWrite(engine, ANN, UPDATE, schema)
    write = guarded()
    for session in (None, db.get_bind(), db.connection(), Session):
        with pytest.raises(TypeError, match="a Session or an AsyncSession"):
            write(session, Memo, 1)
    for target, reason in (
        ((Memo,), "Give the key of the Memo as well"),
        ((None, 1), "A key needs the mapped class"),
        ((db.get(Memo, 1), 1), "Give an object, or a mapped class and a key"),
        ((Subject, 1), "A write names an object"),
        (("memo", 1), "A write names an object"),
        ((aliased(Memo), 1), "A write names an object"),
        ((Memo.__table__, 1), "A write names an object"),
        ((Crew, 1), "does not describe Crew objects"),
        ((db.get(Crew, 1),), "does not describe Crew objects"),
    ):
        with pytest.raises(TypeError, match=reason), write(db, *target):
            pass
    with Session(db.get_bind()) as other:
        foreign = other.get(Memo, 1)
        gone = other.get(Memo, 2)
        other.expunge(gone)
        for instance in (foreign, gone, Memo(id=1, tenant="acme")):
            with pytest.raises(ValueError, match="not a stored object of the session"):
                with write(db, instance):
                    pass
    block = write(db, Memo, 1)
    with block:
        with pytest.raises(RuntimeError, match="entered once"), block:
            pass
    with pytest.raises(RuntimeError, match="entered once"), block:
        pass
    assert not db.in_nested_transaction() and not _sqlalchemy_writes.watch_of(db).blocks


def test_a_policy_that_reads_the_session_of_someone(db: Session) -> None:
    with pytest.raises(AuthorizationDenied) as refused:
        guarded(UPDATE, None, SessionAssurancePolicy(actions={UPDATE}))
    assert refused.value.decision.policy == "session_assurance"

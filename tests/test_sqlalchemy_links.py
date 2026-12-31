"""GuardedWrite: a relationship to many rows has changed if the rows behind it differ.

It does not matter how that came about: by the relationship, by an object of a class for the
rows between two tables, by a statement, or by a rule of a foreign key.
"""

from __future__ import annotations

import random
import warnings
from collections.abc import Callable, Iterator
from contextlib import nullcontext, suppress
from typing import Any

import pytest

sa = pytest.importorskip("sqlalchemy")

from sqlalchemy import (  # noqa: E402
    Column,
    Computed,
    FetchedValue,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    and_,
    bindparam,
    delete,
    event,
    func,
    insert,
    join,
    select,
    text,
    update,
)
from sqlalchemy.exc import (  # noqa: E402
    IntegrityError,
    ObjectNotExecutableError,
    OperationalError,
    SAWarning,
)
from sqlalchemy.ext.declarative import ConcreteBase  # noqa: E402
from sqlalchemy.orm import (  # noqa: E402
    DeclarativeBase,
    Session,
    aliased,
    column_property,
    foreign,
    mapped_column,
    relationship,
)
from sqlalchemy.orm.exc import StaleDataError  # noqa: E402

from access_gate import (  # noqa: E402
    ActionAttribute,
    AttributePolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    ErrorMode,
    MissEffect,
    Not,
    ResourceAttribute,
    RolePolicy,
    Subject,
)
from access_gate.adapters import _sqlalchemy_objects  # noqa: E402
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    GuardedWrite,
    columns_schema,
    object_resource,
    related,
)

UPDATE, DELETE = "team:update", "team:delete"


class Base(DeclarativeBase):
    pass


class Office(Base):
    __tablename__ = "link_office"

    id = mapped_column(Integer, primary_key=True)


class Person(Base):
    __tablename__ = "link_person"

    id = mapped_column(Integer, primary_key=True)
    office_id = mapped_column(ForeignKey("link_office.id", ondelete="CASCADE"), nullable=True)
    name = mapped_column(String(20), default="")

    teams = relationship("Team", secondary="link_member", viewonly=True)


class Member(Base):
    """A row between two tables that says more than whose it is, and has a number of its own."""

    __tablename__ = "link_member"

    # Those that PostgreSQL gives do not collide with those of the tests.
    number = mapped_column(Integer, Identity(start=100), primary_key=True)
    team_id = mapped_column(
        ForeignKey("link_team.id", ondelete="CASCADE", onupdate="CASCADE"), nullable=True
    )
    person_id = mapped_column(
        ForeignKey("link_person.id", ondelete="CASCADE", onupdate="CASCADE"), nullable=True
    )
    # What the column is called is not what the class calls it.
    role = mapped_column("part", String(20), default="member", server_default="member")
    seen = mapped_column(Integer, default=0, onupdate=lambda: next(CLOCK))


class Guest(Base):
    """An association object, as the guides of SQLAlchemy and SQLModel have them."""

    __tablename__ = "link_guest"

    team_id = mapped_column(
        ForeignKey("link_team.id", ondelete="CASCADE", onupdate="CASCADE"), primary_key=True
    )
    person_id = mapped_column(
        ForeignKey("link_person.id", ondelete="CASCADE", onupdate="CASCADE"), primary_key=True
    )
    way = mapped_column(String(20), default="reads")
    seen = mapped_column(Integer, default=0, onupdate=lambda: next(CLOCK))


class Rating(Base):
    """One with a number of its own."""

    __tablename__ = "link_rating"

    id = mapped_column(Integer, Identity(start=100), primary_key=True)
    team_id = mapped_column(ForeignKey("link_team.id", ondelete="CASCADE", onupdate="CASCADE"))
    person_id = mapped_column(ForeignKey("link_person.id", ondelete="CASCADE"))
    stars = mapped_column(Integer, default=0)

    __table_args__ = (UniqueConstraint("team_id", "person_id"),)


class Task(Base):
    __tablename__ = "link_task"

    id = mapped_column(Integer, Identity(start=100), primary_key=True)
    team_id = mapped_column(ForeignKey("link_team.id"), nullable=True)
    person_id = mapped_column(
        ForeignKey("link_person.id", ondelete="SET NULL", onupdate="SET NULL"), nullable=True
    )
    state = mapped_column(String(20), default="open")
    title = mapped_column(String(20), default="")
    kind = mapped_column(String(20), default="task", server_default="task")

    __mapper_args__ = {"polymorphic_on": kind, "polymorphic_identity": "task"}


class Bug(Task):
    """In the same table."""

    __mapper_args__ = {"polymorphic_identity": "bug"}


pairs = Table(
    "link_pair",
    Base.metadata,
    Column("one_id", ForeignKey("link_team.id", ondelete="CASCADE"), primary_key=True),
    Column("other_id", ForeignKey("link_team.id", ondelete="CASCADE"), primary_key=True),
)


class Team(Base):
    __tablename__ = "link_team"

    id = mapped_column(Integer, primary_key=True)
    tenant = mapped_column(String(20), default="acme")
    name = mapped_column(String(20), default="")
    up_id = mapped_column(ForeignKey("link_team.id"), nullable=True)

    members = relationship(Member, passive_deletes=True)
    guests = relationship(Guest, passive_deletes=True)
    ratings = relationship(Rating, passive_deletes=True)
    people = relationship(Person, secondary="link_member", viewonly=True)
    leaders = relationship(
        Person,
        secondary="link_member",
        primaryjoin=lambda: and_(Team.id == Member.team_id, Member.role == "leader"),
        viewonly=True,
    )
    tasks = relationship(Task)
    open_tasks = relationship(
        Task,
        primaryjoin=lambda: and_(Team.id == Task.team_id, Task.state == "open"),
        viewonly=True,
    )
    bugs = relationship(Bug, viewonly=True)
    assigned = relationship(
        Task,
        primaryjoin=lambda: and_(Team.id == Task.team_id, Task.person_id.is_not(None)),
        viewonly=True,
    )
    below = relationship("Team", back_populates="up")
    up = relationship("Team", back_populates="below", remote_side=[id])
    # Those that it has named, and those that have named it.
    partners = relationship(
        "Team",
        secondary=pairs,
        primaryjoin=id == pairs.c.one_id,
        secondaryjoin=id == pairs.c.other_id,
        back_populates="named_by",
        passive_deletes=True,
    )
    named_by = relationship(
        "Team",
        secondary=pairs,
        primaryjoin=id == pairs.c.other_id,
        secondaryjoin=id == pairs.c.one_id,
        back_populates="partners",
        passive_deletes=True,
    )
    # With two tables between.
    offices = relationship(
        Office,
        secondary=lambda: join(Member.__table__, Person.__table__, Member.person_id == Person.id),
        primaryjoin=lambda: Team.id == Member.team_id,
        secondaryjoin=lambda: Office.id == Person.office_id,
        viewonly=True,
    )


# By a query for which rows belong to it, and to a query in place of a table.
Team.own_tasks = relationship(
    Task,
    primaryjoin=and_(
        Team.id == Task.team_id,
        Task.person_id.in_(
            select(Member.person_id).where(Member.team_id == Team.id).correlate(Team)
        ),
    ),
    viewonly=True,
)
_place = func.row_number().over(order_by=Task.id.desc(), partition_by=Task.team_id)
_ranked = select(Task, _place.label("place")).subquery()
Latest = aliased(Task, _ranked)
Team.latest = relationship(
    Latest, primaryjoin=and_(Team.id == Latest.team_id, _ranked.c.place < 3), viewonly=True
)

bookings = Table(
    "link_booking",
    Base.metadata,
    Column("house", String(20), primary_key=True),
    Column("floor", Integer, primary_key=True, autoincrement=False),
    Column("person_id", ForeignKey("link_person.id"), primary_key=True),
    Column("hour", Integer, primary_key=True, autoincrement=False),
    Column("note", String(20), server_default=""),
    ForeignKeyConstraint(["house", "floor"], ["link_room.house", "link_room.floor"]),
)


class Desk(Base):
    __tablename__ = "link_desk"

    house = mapped_column(String(20), primary_key=True)
    floor = mapped_column(Integer, primary_key=True, autoincrement=False)
    place = mapped_column(Integer, primary_key=True, autoincrement=False)
    colour = mapped_column(String(20), default="")

    __table_args__ = (
        ForeignKeyConstraint(["house", "floor"], ["link_room.house", "link_room.floor"]),
    )


class Lamp(Base):
    """One to one: its key is that of the room."""

    __tablename__ = "link_lamp"

    house = mapped_column(String(20), primary_key=True)
    floor = mapped_column(Integer, primary_key=True, autoincrement=False)
    colour = mapped_column(String(20), default="")

    __table_args__ = (
        ForeignKeyConstraint(["house", "floor"], ["link_room.house", "link_room.floor"]),
    )


class Room(Base):
    __tablename__ = "link_room"

    house = mapped_column(String(20), primary_key=True)
    floor = mapped_column(Integer, primary_key=True, autoincrement=False)
    tenant = mapped_column(String(20), default="acme")

    booked_by = relationship(Person, secondary=bookings)
    desks = relationship(Desk)
    lamp = relationship(Lamp, uselist=False)


CLOCK = iter(range(1, 1_000_000))
TEAMS = columns_schema({"tenant_id": Team.tenant}, kind="team")
ROOMS = columns_schema({"tenant_id": Room.tenant}, kind="room")
ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})


class Trail:
    """What the policies were told of each write that was decided on what it stores."""

    def __init__(self) -> None:
        self.changed: list[Any] = []
        self.attributes: list[dict[str, Any]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        if decision.metadata.get("resource_state") == "written":
            # That is nothing for an object which the write creates.
            self.changed.append(request.action_attributes.get("changed"))
            self.attributes.append(dict(request.resource.attributes))


def guarded(trail: Trail | None = None, *more: Any, schema: Any = TEAMS, **options: Any) -> Any:
    engine = AuthorizationEngine([RolePolicy({"editor"}), *more], audit_sink=trail)
    return GuardedWrite(engine, ANN, UPDATE, schema, **options)


def an_engine(url: str = "sqlite://") -> Any:
    engine = sa.create_engine(url)
    if engine.dialect.name == "sqlite":
        # Transactions as SQLAlchemy's guide has them: the driver begins none for a savepoint.

        @event.listens_for(engine, "connect")
        def connect(connection: Any, _: object) -> None:
            connection.isolation_level = None
            connection.execute("PRAGMA foreign_keys=ON")

        @event.listens_for(engine, "begin")
        def begin(connection: Any) -> None:
            connection.exec_driver_sql("BEGIN")

    return engine


@pytest.fixture(scope="module")
def database(sqlalchemy_url: str, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Any]:
    url = sqlalchemy_url
    if url == "sqlite://":
        url = f"sqlite:///{tmp_path_factory.mktemp('links')}/links.db"
    engine = an_engine(url)
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def db(database: Any) -> Iterator[Session]:
    """Team 1 has the people 1 (who leads it) and 2, the guest 3, and the tasks 1 (open) and 2."""

    with Session(database) as session:
        for objects in (
            [Office(id=1), Office(id=2), Team(id=1), Team(id=2), Team(id=4)],
            [Person(id=1, office_id=1), Person(id=2, office_id=1), Person(id=3, office_id=2)],
            [Person(id=4), Team(id=3, up_id=1), Room(house="a", floor=1), Room(house="a", floor=2)],
            [
                Member(number=1, team_id=1, person_id=1, role="leader"),
                Member(number=2, team_id=1, person_id=2),
                Member(number=3, team_id=2, person_id=1),
                Guest(team_id=1, person_id=3),
                Guest(team_id=2, person_id=3),
                Rating(id=1, team_id=1, person_id=3, stars=3),
                Task(id=1, team_id=1, person_id=1),
                Task(id=2, team_id=1, person_id=2, state="done"),
                Task(id=3, team_id=2, person_id=3),
                Desk(house="a", floor=1, place=1),
                Desk(house="a", floor=2, place=1),
                Lamp(house="a", floor=1),
            ],
        ):
            session.add_all(objects)
            session.flush()
        session.execute(
            pairs.insert(), [{"one_id": 1, "other_id": 2}, {"one_id": 4, "other_id": 1}]
        )
        session.execute(
            bookings.insert(), [{"house": "a", "floor": 1, "person_id": 3, "hour": 9, "note": ""}]
        )
        session.commit()
    with Session(database) as session:
        yield session
    with database.begin() as connection:
        connection.execute(update(Team.__table__).values(up_id=None))
        for table in reversed(Base.metadata.sorted_tables):
            connection.execute(table.delete())


def told(
    db: Session, change: Callable[[], object], what: Any = (Team, 1), **options: Any
) -> tuple[str, ...]:
    """What the policies are told of a write, of team 1 if no other, that calls ``change``."""

    trail = Trail()
    with guarded(trail, **options)(db, *what):
        change()
    (changed,) = trail.changed
    return changed


@pytest.fixture
def sent(db: Session) -> Iterator[list[str]]:
    """The queries that read what is behind a relationship."""

    queries: list[str] = []

    def note(connection: object, cursor: object, statement: str, *_: object) -> None:
        if statement.startswith("SELECT") and " JOIN " in statement:
            queries.append(statement)

    event.listen(db.get_bind(), "before_cursor_execute", note)
    yield queries
    event.remove(db.get_bind(), "before_cursor_execute", note)


# -- However it is changed ---------------------------------------------------------------

BOTH = ("members", "people")
# With whom a task goes, and no office: another member has the same one.
GONE = ("members", "own_tasks", "people")
# Then nobody has that task any more.
DELETED = ("assigned", *GONE)
member = Member.__table__
CHANGES: dict[str, tuple[Callable[[Session], object], tuple[str, ...]]] = {
    "an object for the row": (lambda db: db.add(Member(team_id=1, person_id=4)), BOTH),
    "one that the relationship gets": (
        lambda db: db.get(Team, 1).members.append(Member(person_id=4)),
        BOTH,
    ),
    "one of a person with an office": (
        lambda db: db.add(Member(team_id=1, person_id=3)),
        ("members", "offices", "people"),
    ),
    "insert()": (lambda db: db.execute(insert(Member).values(team_id=1, person_id=4)), BOTH),
    "insert() of many": (
        lambda db: db.execute(
            insert(Member), [{"team_id": 2, "person_id": 4}, {"team_id": 1, "person_id": 4}]
        ),
        BOTH,
    ),
    "insert() from a select": (
        lambda db: db.execute(
            insert(member).from_select(
                ["team_id", "person_id"], select(Team.id, sa.literal(4)).where(Team.id == 1)
            )
        ),
        BOTH,
    ),
    "insert() of the table": (
        lambda db: db.connection().execute(member.insert(), {"team_id": 1, "person_id": 4}),
        BOTH,
    ),
    "INSERT": (
        lambda db: db.execute(text("INSERT INTO link_member (team_id, person_id) VALUES (1, 4)")),
        BOTH,
    ),
    "INSERT of the driver": (
        lambda db: db.connection().exec_driver_sql(
            "INSERT INTO link_member (team_id, person_id) VALUES (1, 4)"
        ),
        BOTH,
    ),
    "another role": (lambda db: setattr(db.get(Member, 2), "role", "guest"), ("people",)),
    "the role of the leader": (
        lambda db: setattr(db.get(Member, 1), "role", "member"),
        ("leaders", "people"),
    ),
    "update()": (
        lambda db: db.execute(update(Member).where(Member.number == 2).values(role="guest")),
        ("people",),
    ),
    "update() in an order": (
        lambda db: db.execute(
            update(Member).where(Member.number == 2).ordered_values((Member.role, "guest"))
        ),
        ("people",),
    ),
    "update() by the key": (
        lambda db: db.execute(update(Member), [{"number": 2, "role": "guest"}]),
        ("people",),
    ),
    "update() of the table": (
        lambda db: db.connection().execute(
            update(member).where(member.c.number == 2), {"part": "guest"}
        ),
        ("people",),
    ),
    "update() of the table for many": (
        lambda db: db.connection().execute(
            update(member).where(member.c.number == bindparam("which")),
            [{"which": 9, "part": "guest"}, {"which": 2, "part": "guest"}],
        ),
        ("people",),
    ),
    "UPDATE": (
        lambda db: db.execute(text("UPDATE link_member SET part = 'guest' WHERE number = 2")),
        ("people",),
    ),
    "another person": (
        lambda db: setattr(db.get(Member, 1), "person_id", 2),
        ("leaders", "own_tasks", "people"),
    ),
    "another team": (lambda db: setattr(db.get(Member, 2), "team_id", 2), GONE),
    "from another team": (lambda db: setattr(db.get(Member, 3), "team_id", 1), BOTH),
    "a deleted object": (lambda db: db.delete(db.get(Member, 2)), GONE),
    "delete()": (lambda db: db.execute(delete(Member).where(Member.number == 2)), GONE),
    "DELETE": (lambda db: db.execute(text("DELETE FROM link_member WHERE number = 2")), GONE),
    "one that leaves the relationship": (
        lambda db: db.get(Team, 1).members.remove(db.get(Member, 2)),
        GONE,
    ),
    "the same with another number": (
        lambda db: (
            db.delete(db.get(Member, 2)),
            db.flush(),
            db.add(Member(number=9, team_id=1, person_id=2)),
        ),
        ("members",),
    ),
    "a task": (
        lambda db: db.add(Task(team_id=1)),
        ("latest", "open_tasks", "tasks"),
    ),
    "a task that is done": (
        lambda db: db.add(Task(team_id=1, state="done")),
        ("latest", "tasks"),
    ),
    "the end of a task": (lambda db: setattr(db.get(Task, 1), "state", "done"), ("open_tasks",)),
    "a task that is a bug": (
        lambda db: db.execute(update(Task.__table__).values(kind="bug")),
        ("bugs",),
    ),
    "a task for nobody": (
        lambda db: setattr(db.get(Task, 1), "person_id", None),
        ("assigned", "own_tasks"),
    ),
    "a task of another team": (
        lambda db: setattr(db.get(Task, 1), "team_id", 2),
        ("assigned", "latest", "open_tasks", "own_tasks", "tasks"),
    ),
    "a partner": (
        lambda db: db.get(Team, 1).partners.append(db.get(Team, 4)),
        ("partners",),
    ),
    "a partner, from the other side": (
        lambda db: db.execute(pairs.insert(), [{"one_id": 2, "other_id": 1}]),
        ("named_by",),
    ),
    "the office of a member": (
        lambda db: setattr(db.get(Person, 1), "office_id", 2),
        ("offices",),
    ),
    # An association object is the link, with all that it says.
    "a guest": (lambda db: db.add(Guest(team_id=1, person_id=4)), ("guests",)),
    "what a guest may do": (
        lambda db: setattr(db.get(Guest, (1, 3)), "way", "writes"),
        ("guests",),
    ),
    "the same, by a statement": (lambda db: db.execute(update(Guest).values(way="w")), ("guests",)),
    "a rating": (lambda db: setattr(db.get(Rating, 1), "stars", 5), ("ratings",)),
    "the rating of somebody else": (
        lambda db: db.execute(update(Rating).values(person_id=4)),
        ("ratings",),
    ),
    # What the database does by the rule of a foreign key.
    "a person who is deleted": (lambda db: db.delete(db.get(Person, 2)), DELETED),
    "an office that is deleted": (
        lambda db: db.execute(delete(Office).where(Office.id == 1)),
        ("assigned", "leaders", "members", "offices", "own_tasks", "people"),
    ),
    "a partner that is deleted": (
        lambda db: db.execute(text("DELETE FROM link_pair WHERE other_id = 2")),
        ("partners",),
    ),
    # And what makes no difference to the team.
    "another title of a task": (lambda db: setattr(db.get(Task, 1), "title", "new"), ()),
    "another name of a person": (lambda db: setattr(db.get(Person, 1), "name", "Ann"), ()),
    "when a row was last seen": (lambda db: setattr(db.get(Member, 1), "seen", 77), ()),
    "a member of another team": (lambda db: db.add(Member(team_id=2, person_id=4)), ()),
    "a person of no team who is deleted": (lambda db: db.delete(db.get(Person, 4)), ()),
    "when a guest was last seen": (lambda db: setattr(db.get(Guest, (1, 3)), "seen", 77), ()),
    "a guest of another team": (
        lambda db: setattr(db.get(Guest, (2, 3)), "way", "writes"),
        (),
    ),
    "a guest, removed and added again": (
        lambda db: (
            db.execute(delete(Guest).where(Guest.team_id == 1)),
            db.add(Guest(team_id=1, person_id=3)),
        ),
        (),
    ),
    "a rating with another number": (
        lambda db: (
            db.execute(delete(Rating)),
            db.add(Rating(id=9, team_id=1, person_id=3, stars=3)),
        ),
        (),
    ),
    "another role, and back": (
        lambda db: (
            setattr(db.get(Member, 2), "role", "guest"),
            db.flush(),
            setattr(db.get(Member, 2), "role", "member"),
        ),
        (),
    ),
    "a pair, removed and added again": (
        lambda db: (
            db.execute(pairs.delete()),
            db.execute(
                pairs.insert(), [{"one_id": 4, "other_id": 1}, {"one_id": 1, "other_id": 2}]
            ),
        ),
        (),
    ),
}


@pytest.mark.parametrize(("change", "expected"), CHANGES.values(), ids=CHANGES)
def test_the_rows_behind_a_relationship_tell_whether_it_has_changed(
    db: Session, change: Callable[[Session], object], expected: tuple[str, ...]
) -> None:
    assert told(db, lambda: change(db)) == expected
    db.commit()


def test_what_a_savepoint_takes_back_has_not_changed(db: Session) -> None:
    def change() -> None:
        with db.begin_nested() as inner:
            db.add(Member(team_id=1, person_id=4))
            db.flush()
            inner.rollback()

    assert told(db, change) == ()


def test_a_statement_that_may_do_more_than_to_add_a_row(db: Session) -> None:
    """An INSERT that takes over a row which is there. This one was of the team."""

    name = db.get_bind().dialect.name
    values = {"number": 2, "team_id": 2, "person_id": 2}
    if name in {"mysql", "mariadb"}:
        from sqlalchemy.dialects import mysql

        upsert: Any = mysql.insert(Member).values(values).on_duplicate_key_update(team_id=2)
        replace: Any = text(
            "REPLACE INTO link_member (number, team_id, person_id) VALUES (2, 2, 2)"
        )
    else:
        from sqlalchemy.dialects import postgresql, sqlite

        dialect: Any = {"postgresql": postgresql, "sqlite": sqlite}[name]
        upsert = (
            dialect.insert(Member)
            .values(values)
            .on_conflict_do_update(index_elements=["number"], set_={"team_id": 2})
        )
        replace = insert(member).values(values).prefix_with("OR REPLACE", dialect="sqlite")
    for statement in [upsert] + [replace] * (name != "postgresql"):
        assert told(db, lambda statement=statement: db.execute(statement)) == GONE
        db.rollback()


def test_a_statement_that_takes_over_the_row_of_a_person(db: Session) -> None:
    """To add a person changes no team. But this one is there, and has another key then."""

    name = db.get_bind().dialect.name
    if name in {"mysql", "mariadb"}:
        from sqlalchemy.dialects import mysql

        upsert: Any = mysql.insert(Person).values(id=2).on_duplicate_key_update(id=20)
        replace: Any = text("REPLACE INTO link_person (id) VALUES (2)")
    else:
        from sqlalchemy.dialects import postgresql, sqlite

        dialect: Any = {"postgresql": postgresql, "sqlite": sqlite}[name]
        upsert = (
            dialect.insert(Person)
            .values(id=2)
            .on_conflict_do_update(index_elements=["id"], set_={"id": 20})
        )
        replace = insert(Person.__table__).values(id=2).prefix_with("OR REPLACE", dialect="sqlite")
    assert told(db, lambda: db.execute(upsert)) == ("assigned", "own_tasks", "people")
    db.rollback()
    if name != "postgresql":
        # What was there is deleted, with all that goes with it. But MySQL 9 keeps the latter.
        changed = told(db, lambda: db.execute(replace))
        is_kept = db.scalar(select(Member.number).where(Member.number == 2)) is not None
        assert changed == (() if is_kept else DELETED) and (name == "mysql" or not is_kept)


def test_what_only_some_databases_have(db: Session) -> None:
    name = db.get_bind().dialect.name
    removed = delete(member).where(member.c.number == 2).returning(member.c.number)
    statements: list[tuple[Any, tuple[str, ...]]] = []
    if name == "postgresql":
        statements = [
            (select(removed.cte("removed")), GONE),
            (text("TRUNCATE link_member"), ("leaders", *GONE)),
        ]
    elif name in {"mysql", "mariadb"}:
        both = update(member).where(member.c.person_id == Person.id, member.c.number == 1)
        statements = [(both.values({Person.office_id: 2}), ("offices",))]
    else:
        pytest.skip("SQLite has neither.")
    for statement, expected in statements:
        changed = told(db, lambda statement=statement: db.execute(statement))
        assert {*expected} <= {*changed} <= {*expected, "offices"}
        db.rollback()


def test_a_table_that_an_application_describes_twice(db: Session) -> None:
    """Once with the schema of the database, as a reflection can have it."""

    name = sa.inspect(db.get_bind()).default_schema_name
    again = Table(
        "link_member",
        MetaData(schema=name),
        Column("team_id", Integer),
        Column("person_id", Integer),
    )
    assert again.fullname != member.fullname
    assert told(db, lambda: db.execute(again.insert(), {"team_id": 1, "person_id": 4})) == BOTH

    # And one that the block has to decide itself.
    class Local(DeclarativeBase):
        metadata = MetaData(schema=name)

    class Again(Local):
        __tablename__ = "link_team"

        id = mapped_column(Integer, primary_key=True)
        name = mapped_column(String(20))

    with pytest.raises(RuntimeError, match="writes to 'link_team'"), guarded()(db, Team, 1):
        db.execute(update(Again.__table__).values(name="new"))
    with pytest.raises(AuthorizationDenied), guarded()(db, Team, 1):
        db.get(Again, 2).name = "new"
    db.rollback()
    assert {*db.scalars(select(Team.name))} == {""}

    names = _sqlalchemy_objects.Names(
        [Table("one", MetaData()), Table("two", MetaData(schema="a"))]
    )
    for table, known in {
        ("one", None): ["one"],
        ("one", "a"): ["one"],
        ("One", "a"): [],
        ("two", None): ["a.two"],
        ("two", "a"): ["a.two"],
        ("two", "b"): [],
        ("three", None): [],
    }.items():
        assert names.of(sa.table(table[0], schema=table[1])) == known


def test_which_objects_count_with_what_they_hold() -> None:
    """Those that link two others: there is one at most for each pair of them.

    Of others it is told which ones they are, and what changes in them is for a write of
    their own to decide.
    """

    class Local(DeclarativeBase):
        pass

    class Person(Local):
        __tablename__ = "person"
        id = mapped_column(Integer, primary_key=True)

    def linking(name: str, *more: Any, keys: str = "", **columns: Any) -> Any:
        """A class with the columns ``team_id``, ``person_id`` and ``note``."""

        given = {
            "team_id": mapped_column(ForeignKey("team.id"), primary_key="team_id" in keys),
            "person_id": mapped_column(ForeignKey("person.id"), primary_key="person_id" in keys),
            "number": mapped_column(Integer, default=1, primary_key="number" in keys),
            "note": mapped_column(String(20), default=""),
        }
        return type(name, (Local,), {"__tablename__": name, "__table_args__": more, **given})

    of_two = {
        "by_key": linking("by_key", keys="team_id person_id"),
        "by_constraint": linking(
            "by_constraint", UniqueConstraint("person_id", "team_id"), keys="number"
        ),
        "by_index": linking(
            "by_index", Index("one", "team_id", "person_id", unique=True), keys="number"
        ),
    }
    of_one = {
        "numbered": linking("numbered", keys="number"),
        # One of many in a tenant, or in a class of children.
        "by_tenant": linking("by_tenant", keys="team_id number"),
        "of_a_kind": linking(
            "of_a_kind", UniqueConstraint("team_id", "person_id", "number"), keys="number"
        ),
        "not_unique": linking("not_unique", Index("some", "team_id", "person_id"), keys="number"),
        "of_others": linking("of_others", UniqueConstraint("person_id"), keys="number"),
        # The rest of the object itself, or what there is one of.
        "extension": linking("extension", keys="team_id"),
    }
    named = {name: relationship(one) for name, one in {**of_two, **of_one}.items()}
    Team = type(  # noqa: N806
        "Team",
        (Local,),
        {
            "__tablename__": "team",
            "id": mapped_column(Integer, primary_key=True),
            "tenant": mapped_column(String(20)),
            **named,
        },
    )
    engine = an_engine()
    Local.metadata.create_all(engine)
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    with Session(engine) as db:
        db.add_all([Person(id=1), Person(id=2), Team(id=1, tenant="acme")])
        db.flush()
        db.add_all([one(team_id=1, person_id=1) for one in (*of_two.values(), *of_one.values())])
        db.commit()

        def change(**values: Any) -> None:
            for one in (*of_two.values(), *of_one.values()):
                db.execute(update(one.__table__).values(**values))

        assert told(db, lambda: change(note="new"), (Team, 1), schema=schema) == (*sorted(of_two),)
        assert told(db, lambda: change(person_id=2), (Team, 1), schema=schema) == (*sorted(of_two),)
        assert told(db, lambda: change(note="new"), (Team, 1), schema=schema) == ()
    engine.dispose()


def test_rows_that_are_some_of_those_between(db: Session) -> None:
    """By a subclass or a query, it is about these and not about all that the table has."""

    class Local(DeclarativeBase):
        metadata = Base.metadata

    guests = Guest.__table__

    class Access(Local):
        __table__ = guests
        __mapper_args__ = {"polymorphic_on": guests.c.way, "polymorphic_identity": "reads"}

    class Writing(Access):
        __mapper_args__ = {"polymorphic_identity": "writes"}

    Reading = aliased(  # noqa: N806
        Access, select(guests).where(guests.c.way == "reads").subquery()
    )

    class Asked(Local):
        __table__ = Team.__table__

        writing = relationship(Writing, viewonly=True)
        reading = relationship(
            Reading,
            primaryjoin=Team.__table__.c.id == foreign(Reading.team_id),
            viewonly=True,
        )

    schema = columns_schema({"tenant_id": Asked.tenant}, kind="team")
    for change, expected in (
        (lambda: db.add(Guest(team_id=1, person_id=4)), ("reading",)),
        (lambda: db.add(Guest(team_id=1, person_id=4, way="writes")), ("writing",)),
        (lambda: db.execute(update(Guest).values(way="writes")), ("reading", "writing")),
        (lambda: db.add(Guest(team_id=1, person_id=4, way="none")), ()),
    ):
        assert told(db, change, (Asked, 1), schema=schema) == expected
        db.rollback()


def test_objects_that_a_query_finds(db: Session) -> None:
    """All that it asks counts, and one that it finds twice is there once."""

    named = (
        select(Task)
        .join(Member, Member.team_id == Task.team_id)
        .join(Person, Person.id == Task.person_id)
        .where(Person.name == "")
        .subquery()
    )
    Found = aliased(Task, named)  # noqa: N806

    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Asked(Local):
        __table__ = Team.__table__

        found = relationship(
            Found, primaryjoin=Team.__table__.c.id == foreign(Found.team_id), viewonly=True
        )

    schema = columns_schema({"tenant_id": Asked.tenant}, kind="team")
    for change, expected in (
        (lambda: db.execute(update(Person).where(Person.id == 1).values(name="new")), ("found",)),
        (lambda: db.add(Member(team_id=1, person_id=4)), ()),
        (lambda: db.execute(delete(Member).where(Member.number == 1)), ()),
        (lambda: db.execute(delete(Member)), ("found",)),
    ):
        assert told(db, change, (Asked, 1), schema=schema) == expected
        db.rollback()


def test_a_foreign_key_of_two_columns_is_no_pair() -> None:
    """There can be many visits of one guest, each with a number."""

    class Local(DeclarativeBase):
        pass

    class Guest(Local):
        __tablename__ = "guest"

        team_id = mapped_column(ForeignKey("team.id"), primary_key=True)
        person_id = mapped_column(Integer, primary_key=True)

    class Visit(Local):
        __tablename__ = "visit"

        id = mapped_column(Integer, primary_key=True)
        team_id = mapped_column(ForeignKey("team.id"))
        person_id = mapped_column(Integer)
        note = mapped_column(String(20), default="")

        __table_args__ = (
            ForeignKeyConstraint(["team_id", "person_id"], ["guest.team_id", "guest.person_id"]),
        )

    class Team(Local):
        __tablename__ = "team"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))
        visits = relationship(Visit)

    engine = an_engine()
    Local.metadata.create_all(engine)
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    with Session(engine) as db:
        db.add(Team(id=1, tenant="acme"))
        db.flush()
        db.add(Guest(team_id=1, person_id=1))
        db.flush()
        db.add_all([Visit(id=1, team_id=1, person_id=1), Visit(id=2, team_id=1, person_id=1)])
        db.commit()
        for change, expected in (
            (update(Visit).values(note="new"), ()),
            (update(Visit.__table__).where(Visit.id == 2).values(id=3), ("visits",)),
        ):
            changed = told(db, lambda it=change: db.execute(it), (Team, 1), schema=schema)
            assert changed == expected
    engine.dispose()


def test_a_row_between_that_changes_by_itself() -> None:
    """When it was changed last is nothing that it says. Nor is what follows from the rest."""

    class Local(DeclarativeBase):
        pass

    class Share(Local):
        __tablename__ = "share"

        team_id = mapped_column(ForeignKey("team.id"), primary_key=True)
        person_id = mapped_column(ForeignKey("person.id"), primary_key=True)
        way = mapped_column(String(20), default="reads")
        upper = mapped_column(String(20), Computed("upper(way)"))
        times = mapped_column(Integer, server_default="0", server_onupdate=FetchedValue())

    class Person(Local):
        __tablename__ = "person"

        id = mapped_column(Integer, primary_key=True)

    class Team(Local):
        __tablename__ = "team"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))
        shares = relationship(Share, viewonly=True)
        # A trigger counts the changes. So any UPDATE can be one of that.
        changed = relationship(
            Share, viewonly=True, primaryjoin=lambda: and_(Team.id == Share.team_id, Share.times)
        )

    engine = an_engine()
    Local.metadata.create_all(engine)
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    with Session(engine) as db:
        db.execute(
            text(
                "CREATE TRIGGER counting AFTER UPDATE OF way ON share "
                "BEGIN UPDATE share SET times = times + 1 WHERE rowid = NEW.rowid; END"
            )
        )
        db.add_all([Team(id=1, tenant="acme"), Person(id=1)])
        db.flush()
        db.add(Share(team_id=1, person_id=1))
        db.commit()
        for value, expected in (
            ("reads", ("changed",)),
            ("reads", ()),
            ("writes", ("changed", "shares")),
        ):
            change = update(Share).values(way=value)
            changed = told(db, lambda it=change: db.execute(it), (Team, 1), schema=schema)
            assert changed == expected
        assert db.execute(select(Share.times, Share.upper)).all() == [(3, "WRITES")]
    engine.dispose()


def test_a_relationship_over_an_object_that_this_one_refers_to() -> None:
    """The row between is that of another object, which can have changed without a new link."""

    class Local(DeclarativeBase):
        pass

    class Office(Local):
        __tablename__ = "office"

        id = mapped_column(Integer, primary_key=True)

    class Person(Local):
        __tablename__ = "person"

        id = mapped_column(Integer, primary_key=True)
        name = mapped_column(String(20), default="")
        office_id = mapped_column(ForeignKey("office.id"))

    class Team(Local):
        __tablename__ = "team"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))
        leader_id = mapped_column(ForeignKey("person.id"))
        offices = relationship(
            Office,
            secondary=Person.__table__,
            primaryjoin=lambda: Team.leader_id == Person.id,
            secondaryjoin=lambda: Office.id == Person.office_id,
            viewonly=True,
        )

    engine = an_engine()
    Local.metadata.create_all(engine)
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    with Session(engine) as db:
        db.add_all([Office(id=1), Office(id=2)])
        db.flush()
        db.add_all([Person(id=1, office_id=1), Person(id=2, office_id=1), Person(id=3)])
        db.flush()
        db.add(Team(id=1, tenant="acme", leader_id=1))
        db.commit()
        for changed, values, expected in (
            ((Person, 1), {"name": "Ann"}, ()),
            ((Person, 2), {"office_id": 2}, ()),
            ((Person, 1), {"office_id": 2}, ("offices",)),
            ((Team, 1), {"leader_id": 2}, ("leader_id",)),
            ((Person, 3), {"office_id": 1}, ()),
            ((Team, 1), {"leader_id": 3}, ("leader_id", "offices")),
        ):

            def change(it: Any = changed, values: dict[str, Any] = values) -> None:
                for name, value in values.items():
                    setattr(db.get(*it), name, value)

            assert told(db, change, (Team, 1), schema=schema) == expected
    engine.dispose()


def test_a_query_in_a_condition_that_relates_the_rows() -> None:
    """SQLAlchemy would warn that nothing does. An application can take warnings for errors."""

    class Local(DeclarativeBase):
        pass

    class Paper(Local):
        __tablename__ = "paper"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20), default="acme")

    class Share(Local):
        __tablename__ = "share"

        id = mapped_column(Integer, primary_key=True)
        paper_id = mapped_column(Integer)
        crew_id = mapped_column(Integer)

    class Member(Local):
        __tablename__ = "member"

        id = mapped_column(Integer, primary_key=True)
        crew_id = mapped_column(Integer)
        name = mapped_column(String(20))

    crews = select(Share.crew_id).where(Share.paper_id == Paper.id).correlate(Paper)
    readers = related(Paper, Member.name, Member.crew_id.in_(crews))
    schema = columns_schema({"tenant_id": Paper.tenant, "readers": readers}, kind="paper")
    engine = an_engine()
    Local.metadata.create_all(engine)
    with warnings.catch_warnings(), Session(engine) as db:
        warnings.simplefilter("error", SAWarning)
        db.add_all([Paper(id=1), Paper(id=2), Member(id=1, crew_id=1), Member(id=2, crew_id=2)])
        db.commit()
        for statement, expected in (
            (update(Member).where(Member.id == 1).values(name="ann"), ()),
            (insert(Share).values(id=1, paper_id=1, crew_id=1), ("readers",)),
            (update(Member).where(Member.id == 1).values(name="bob"), ("readers",)),
            (update(Member).where(Member.id == 2).values(name="eve"), ()),
            (delete(Share).where(Share.id == 1), ("readers",)),
        ):
            changed = told(db, lambda it=statement: db.execute(it), (Paper, 1), schema=schema)
            assert changed == expected
        db.add(Share(paper_id=2, crew_id=2))
        db.commit()
        # Those of several objects are read at once.
        read = dict[str, Any]()

        class Kept(Trail):
            def record(self, request: AuthorizationRequest, decision: Decision) -> None:
                read[request.resource.identifier] = request.resource.attributes["readers"]

        with guarded(Kept(), schema=schema, deletes=True)(db):
            for paper in db.scalars(select(Paper)):
                db.delete(paper)
        assert read == {"1": (), "2": ("eve",)}
    engine.dispose()
    # One that says by itself how they belong together is asked for as it is.
    crews_of = related(Paper, Share.crew_id, Share.paper_id == Paper.id)
    for given, has_more in ((readers, True), (crews_of, False)):
        asked = _sqlalchemy_objects.Related("readers", given, Paper.__mapper__)
        assert ("CASE" in str(asked.statement)) is has_more


def test_a_relationship_to_a_table_that_the_database_does_not_have() -> None:
    """That is a mistake to be told of, and no change."""

    class Local(DeclarativeBase):
        pass

    class Share(Local):
        __tablename__ = "share"

        team_id = mapped_column(ForeignKey("team.id"), primary_key=True)
        person_id = mapped_column(ForeignKey("person.id"), primary_key=True)

    class Person(Local):
        __tablename__ = "person"

        id = mapped_column(Integer, primary_key=True)
        office_id = mapped_column(ForeignKey("office.id"))

    class Office(Local):
        __tablename__ = "office"

        id = mapped_column(Integer, primary_key=True)

    class Team(Local):
        __tablename__ = "team"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))
        offices = relationship(
            Office,
            viewonly=True,
            secondary=lambda: join(Share.__table__, Person.__table__, Share.person_id == Person.id),
            primaryjoin=lambda: Team.id == Share.team_id,
            secondaryjoin=lambda: Office.id == Person.office_id,
        )

    engine = sa.create_engine("sqlite://")
    Local.metadata.create_all(engine, [Team.__table__, Share.__table__, Person.__table__])
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    with Session(engine) as db:
        db.add(Team(id=1, tenant="acme"))
        db.commit()
        with (
            pytest.raises(OperationalError, match="no such table: office"),
            guarded(schema=schema)(db, Team, 1),
        ):
            db.execute(insert(Share).values(team_id=1, person_id=1))
        db.rollback()
        assert db.scalars(select(Share.person_id)).all() == []
    engine.dispose()


def test_a_condition_on_what_changes_by_itself() -> None:
    """An UPDATE does not name a column that the database computes, or that has a default."""

    class Local(DeclarativeBase):
        pass

    class Item(Local):
        __tablename__ = "item"

        id = mapped_column(Integer, primary_key=True)
        team_id = mapped_column(ForeignKey("team.id", ondelete="CASCADE"))
        state = mapped_column(String(20), default="open")
        is_open = mapped_column(Integer, Computed("CASE WHEN state = 'open' THEN 1 ELSE 0 END"))
        seen = mapped_column(Integer, default=0, onupdate=5)
        note = mapped_column(String(20), default="")

    class Team(Local):
        __tablename__ = "team"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20))

        open_ones = relationship(
            Item, viewonly=True, primaryjoin=and_(id == Item.team_id, Item.is_open == 1)
        )
        unseen = relationship(
            Item, viewonly=True, primaryjoin=and_(id == Item.team_id, Item.seen == 0)
        )
        # Of a text nobody knows what it is about, and this one is about the team, too.
        noted = relationship(
            Item,
            viewonly=True,
            primaryjoin=and_(id == Item.team_id, text("(item.note = 'x' OR team.tenant = 'x')")),
        )

    engine = an_engine()
    Local.metadata.create_all(engine)
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    with Session(engine) as db:
        db.add(Team(id=1, tenant="acme"))
        db.flush()
        db.add_all([Item(id=1, team_id=1), Item(id=2, team_id=1)])
        db.commit()
        for change, expected in (
            (lambda: db.execute(update(Item).values(state="done")), ("open_ones", "unseen")),
            (lambda: setattr(db.get(Item, 1), "state", "done"), ("open_ones", "unseen")),
            (lambda: setattr(db.get(Item, 1), "note", "x"), ("noted", "unseen")),
            (lambda: db.execute(update(Item).values(team_id=None)), ("open_ones", "unseen")),
        ):
            assert told(db, change, (Team, 1), schema=schema) == expected
            db.rollback()
    engine.dispose()


def test_a_text_about_a_table_that_has_another_name_in_a_query(db: Session) -> None:
    """Then it cannot be read, and has changed if a statement may have changed it."""

    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Upper(Local):
        __table__ = Team.__table__

        # The table of the teams is there twice.
        named = relationship(
            Team,
            viewonly=True,
            primaryjoin=and_(
                Team.__table__.c.id == foreign(Team.up_id), text("link_team.name = 'x'")
            ),
        )
        # SQLAlchemy has other names for the two tables between.
        led_from = relationship(
            Office,
            viewonly=True,
            secondary=join(Member.__table__, Person.__table__, Member.person_id == Person.id),
            primaryjoin=and_(
                Team.__table__.c.id == foreign(Member.team_id), text("link_member.part = 'leader'")
            ),
            secondaryjoin=Office.id == foreign(Person.office_id),
        )
        # And not for one.
        leaders = relationship(
            Person,
            viewonly=True,
            secondary=Member.__table__,
            primaryjoin=and_(
                Team.__table__.c.id == foreign(Member.team_id), text("link_member.part = 'leader'")
            ),
            secondaryjoin=Person.id == foreign(Member.person_id),
        )

    schema = columns_schema({"tenant_id": Upper.tenant}, kind="team")
    teams = Team.__table__.update()
    for change, expected in (
        # The text about the members could be about any of the columns of the teams, too.
        (teams.where(Team.id == 4).values(name="new"), ("led_from", "named")),
        (insert(Member).values(team_id=2, person_id=4), ("led_from",)),
        (update(Member).where(Member.number == 2).values(role="leader"), ("leaders", "led_from")),
        (update(Desk).values(colour="red"), ()),
    ):
        send = lambda change=change: db.connection().execute(change)  # noqa: E731
        assert told(db, send, (Upper, 1), schema=schema, allow_bulk=True) == expected
        db.rollback()


def test_an_object_of_a_class_whose_rows_are_a_union() -> None:
    """A class that has a table of its own, as each of its subclasses has."""

    class Local(DeclarativeBase):
        pass

    class Said(Local):
        __tablename__ = "said"

        id = mapped_column(Integer, primary_key=True)
        # A key of either table.
        about = mapped_column(Integer)
        text = mapped_column(String(20), default="")

    class Paid(ConcreteBase, Local):
        __tablename__ = "paid"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20), default="acme")
        said = relationship(Said, viewonly=True, primaryjoin=lambda: Paid.id == foreign(Said.about))
        loud = relationship(
            Said,
            viewonly=True,
            primaryjoin=lambda: and_(Paid.id == foreign(Said.about), text("said.text = 'x'")),
        )

        __mapper_args__ = {"polymorphic_identity": "paid", "concrete": True}

    class Refund(Paid):
        __tablename__ = "refund"

        id = mapped_column(Integer, primary_key=True)
        tenant = mapped_column(String(20), default="acme")
        said = relationship(
            Said, viewonly=True, primaryjoin=lambda: Refund.id == foreign(Said.about)
        )

        __mapper_args__ = {"polymorphic_identity": "refund", "concrete": True}

    engine = an_engine()
    Local.metadata.create_all(engine)
    with Session(engine) as db:
        db.add_all([Paid(id=1), Paid(id=2), Refund(id=3), Refund(id=4)])
        db.add_all([Said(id=key, about=key) for key in range(1, 5)])
        db.commit()
        for kind, own, other, loud in ((Paid, 1, 2, ("loud",)), (Refund, 3, 4, ())):
            schema = columns_schema({"tenant_id": kind.__table__.c.tenant}, kind="paid")
            for about, expected in ((own, ("said",)), (other, ())):
                assert told(
                    db, lambda about=about: db.add(Said(about=about)), (kind, own), schema=schema
                ) == (*loud, *expected)
                db.rollback()
    engine.dispose()


def test_a_statement_that_is_compiled_before(db: Session) -> None:
    """Until 2.1 a connection takes one that is."""

    compiled = member.insert().compile(db.get_bind(), column_keys=["team_id", "person_id"])
    send = lambda: db.connection().execute(compiled, {"team_id": 1, "person_id": 4})  # noqa: E731
    teams = Team.__table__.update().values(name="all").compile(db.get_bind())
    if sa.__version__ < "2.1":
        assert told(db, send) == BOTH
        with pytest.raises(RuntimeError, match="A statement writes to"), guarded()(db, Team, 1):
            db.connection().execute(teams)
    else:
        for one in (compiled, teams):
            with pytest.raises(ObjectNotExecutableError), guarded()(db, Team, 1):
                db.connection().execute(one)


# -- What is read ------------------------------------------------------------------------


def test_the_rules_of_foreign_keys_that_are_none_of_a_relationship(
    db: Session, sent: list[str]
) -> None:
    """By them, and by keys that have none, a statement changes nothing behind it."""

    # With a person the database deletes who is a member, a guest or a judge, and takes tasks
    # away from it. That is nothing to the tasks of a team, but to those that are assigned.
    assert told(db, lambda: db.execute(delete(Person).where(Person.id == 77))) == ()
    about_tasks = [query for query in sent if "link_task" in query]
    assert len(sent) == 2 * 8 and len(about_tasks) == 2 * 2
    assert all("person_id" in query for query in about_tasks)
    sent.clear()
    another = update(Person).where(Person.id == 77).values(id=78)
    room = Room, ("a", 1)
    assert told(db, lambda: db.execute(another), room, schema=ROOMS) == () and not sent


def test_the_rows_are_read_only_if_a_statement_can_change_them(
    db: Session, sent: list[str]
) -> None:
    """Once before, however many statements there are, and once after."""

    def nothing() -> None:
        db.get(Team, 1).name = "new"
        db.get(Task, 1).title = "new"
        db.get(Member, 1).seen = 5
        db.add(Desk(house="a", floor=2, place=9))
        db.flush()
        db.execute(update(Desk).values(colour="red"))
        db.execute(update(Person).values(name="new"))

    assert told(db, nothing) == ("name",) and not sent
    # One person more can be in an office of the team, and is none of its people.
    assert told(db, lambda: db.add(Person(id=9))) == ()
    assert len(sent) == 2 * 1 and all("link_office" in query for query in sent)
    sent.clear()

    def several() -> None:
        for key in (3, 4):
            db.add(Member(team_id=1, person_id=key))
            db.flush()
        db.execute(update(Member).where(Member.number == 2).values(role="guest"))

    assert told(db, several) == ("members", "offices", "people")
    # The members, the people, the leaders, their offices, and the tasks that are theirs.
    assert len(sent) == 2 * 5
    # Of an object that the block creates, there is no before.
    sent.clear()
    with guarded()(db):
        db.add(Team(id=9, members=[Member(person_id=1)]))
    assert not sent


def test_more_rows_than_are_compared_have_changed_if_one_may_have(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_sqlalchemy_objects, "_MOST_ROWS", 1)
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    # The team has two members, and one leader.
    change = lambda: setattr(db.get(Member, 3), "role", "guest")  # noqa: E731
    assert told(db, change, schema=schema) == ("people",)
    db.rollback()
    monkeypatch.setattr(_sqlalchemy_objects, "_MOST_ROWS", 2)
    schema = columns_schema({"tenant_id": Team.tenant}, kind="team")
    assert told(db, change, schema=schema) == ()


def test_a_relationship_that_a_key_is_not_enough_for_has_changed_if_it_may_have(
    db: Session,
) -> None:
    """The query of an application gives it the value of a parameter."""

    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Asked(Local):
        __table__ = Team.__table__

        named = relationship(
            Task,
            primaryjoin=and_(
                Team.__table__.c.id == foreign(Task.team_id), Task.title == bindparam("title")
            ),
            viewonly=True,
        )

    schema = columns_schema({"tenant_id": Asked.tenant}, kind="team")
    what = (Asked, 1)
    assert told(db, lambda: db.add(Task(team_id=1)), what, schema=schema) == ("named",)
    assert told(db, lambda: db.add(Member(team_id=1)), what, schema=schema) == ()
    db.commit()


# -- Relationships and attributes ----------------------------------------------------------


def test_a_relationship_that_is_an_attribute_too(db: Session) -> None:
    """It is told under one name, and for what the attribute does not show as well."""

    def schema(**attributes: Any) -> Any:
        given = {"tenant_id": Team.tenant, **attributes}
        return columns_schema(given, kind="team", text=attributes)

    def role() -> None:
        db.get(Member, 2).role = "guest" if db.get(Member, 2).role == "member" else "member"

    by_people = schema(people=related(Team.people))
    by_members = schema(people=related(Team.members, Member.person_id))
    for one in (by_people, by_members):
        assert told(db, role, schema=one) == ("people",)
        assert told(db, lambda: db.add(Member(team_id=1, person_id=4)), schema=one) == BOTH
        db.rollback()
    # What a member holds, who is an object and no more to the relationship.
    roles = columns_schema({"roles": related(Team.members, Member.role)}, kind="team")
    assert told(db, role, schema=roles) == ("people", "roles")
    partners = schema(partners=related(Team.partners))
    pair = pairs.insert().values(one_id=1, other_id=4)
    assert told(db, lambda: db.execute(pair), schema=partners) == ("partners",)
    # By one side of two that show the same rows.
    db.rollback()
    assert told(db, lambda: db.get(Team, 1).partners.clear(), schema=partners) == ("partners",)

    # Of other rows, or a column.
    for other in (related(Team.tasks, Task.id), Team.up_id):
        with (
            pytest.raises(ValueError, match="Team.people is not what 'people' is"),
            guarded(schema=schema(people=other))(db, Team, 1),
        ):
            pass


def test_an_attribute_with_another_name_than_its_relationship(db: Session) -> None:
    """It is told by the name that the policies know, and not by the other one, too."""

    given = {
        "tenant_id": Team.tenant,
        "task_ids": related(Team.tasks),
        "partner_ids": related(Team.partners),
        "person_ids": related(Team.people),
    }
    schema = columns_schema(given, kind="team")
    pair = pairs.insert().values(one_id=1, other_id=4)
    for change, expected in (
        (lambda: db.add(Task(team_id=1, state="done")), ("latest", "task_ids")),
        (lambda: db.execute(pair), ("partner_ids",)),
        # What is between them says more than who they are.
        (lambda: db.add(Member(team_id=1, person_id=4)), ("members", "people", "person_ids")),
        (lambda: db.execute(update(Member).values(role="guest")), ("leaders", "people")),
    ):
        assert told(db, change, schema=schema) == expected
        db.rollback()


def test_a_rule_about_who_may_change_what_is_linked(db: Session) -> None:
    """The reason for all of this: whoever renames a team does not give roles in it."""

    only = AttributePolicy(
        Not(ActionAttribute("changed").subset_of(["name"])),
        name="only the name",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    before = db.execute(select(member).order_by(member.c.number)).all()
    for change, expected in CHANGES.values():
        with pytest.raises(AuthorizationDenied) if expected else nullcontext() as refused:
            with guarded(None, only)(db, Team, 1) as team:
                team.name = "new"
                change(db)
        if expected:
            assert refused.value.decision.policy == "only the name"
            assert db.execute(select(member).order_by(member.c.number)).all() == before
        db.rollback()


def test_rows_that_the_policies_are_told_of_by_two_objects(db: Session) -> None:
    """A member who goes from one team to another has left one and joined the other."""

    people = columns_schema({"name": Person.name}, kind="person")
    one, two, three = Trail(), Trail(), Trail()
    with guarded(one)(db, Team, 1), guarded(two)(db, Team, 2):
        with guarded(three, schema=people)(db, Person, 2):
            db.get(Member, 2).team_id = 2
    assert one.changed == [GONE] and three.changed == [("teams",)]
    # The task of team 2 is one that person 3 has to do.
    assert two.changed == [("members", "people")]


# -- When it is changed -------------------------------------------------------------------


def test_rows_that_an_event_changes_after_the_decision(db: Session) -> None:
    """What the session stores is decided again. Of a statement nobody would know."""

    how: list[Callable[[], object]] = []

    def late(session: Session) -> None:
        if how:
            how.pop()()

    event.listen(db, "before_commit", late)
    trail = Trail()
    how.append(lambda: db.add(Member(team_id=1, person_id=4)))
    with guarded(trail)(db, Team, 1) as team:
        team.name = "new"
    assert trail.changed == [("name",), ("members", "name", "people")]
    db.rollback()

    how.append(lambda: db.execute(update(Member).values(role="leader")))
    with (
        pytest.raises(RuntimeError, match="'link_member' after the block has decided"),
        guarded()(db, Team, 1) as team,
    ):
        team.name = "new"
    db.rollback()
    # What can change nothing of the object is no business of the block, and what has not
    # changed anything is not decided twice.
    for harmless in (
        lambda: db.execute(update(Member).values(seen=5)),
        lambda: db.add(Member(team_id=2, person_id=4)),
        lambda: setattr(db.get(Team, 1), "name", "newer"),
    ):
        how.append(harmless)
        with guarded(trail := Trail())(db, Team, 1) as team:
            team.name = "new"
        assert trail.changed == [("name",)] and not how
        db.rollback()


def test_another_object_that_an_event_links_after_the_decision(db: Session) -> None:
    """By a column of its own, or by one of the others. Either is decided again."""

    for late, name in (
        (lambda: setattr(db.get(Team, 1), "up", db.get(Team, 4)), "up_id"),
        (lambda: db.get(Team, 1).tasks.append(db.get(Task, 3)), "tasks"),
        (lambda: db.get(Team, 1).partners.append(db.get(Team, 4)), "partners"),
    ):
        how = [late]
        note = lambda _, how=how: how.pop()() if how else None  # noqa: E731
        event.listen(db, "before_commit", note)
        with guarded(trail := Trail())(db, Team, 1) as team:
            team.name = "new"
        event.remove(db, "before_commit", note)
        assert trail.changed[0] == ("name",) and name in trail.changed[1]
        assert len(trail.changed) == 2
        db.rollback()


class Shelved(DeclarativeBase):
    pass


class Crew(Shelved):
    __tablename__ = "shelved_crew"

    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String(20), default="")


class Shelf(Shelved):
    __tablename__ = "shelved_shelf"

    id = mapped_column(Integer, primary_key=True)


class Sheet(Shelved):
    """One that the database changes with the crew that it is of, and deletes with its shelf."""

    __tablename__ = "shelved_sheet"

    id = mapped_column(Integer, primary_key=True)
    tenant = mapped_column(String(20), default="acme")
    title = mapped_column(String(20), default="")
    kind = mapped_column(String(20), default="sheet")
    crew_id = mapped_column(
        ForeignKey("shelved_crew.id", ondelete="SET NULL", onupdate="CASCADE"), nullable=True
    )
    shelf_id = mapped_column(ForeignKey("shelved_shelf.id", ondelete="CASCADE"), nullable=True)

    __mapper_args__ = {"polymorphic_on": kind, "polymorphic_identity": "sheet"}


class Drawing(Sheet):
    __tablename__ = "shelved_drawing"

    id = mapped_column(ForeignKey("shelved_sheet.id", ondelete="CASCADE"), primary_key=True)
    by_id = mapped_column(
        ForeignKey("shelved_crew.id", ondelete="SET DEFAULT", onupdate="CASCADE"), nullable=True
    )

    __mapper_args__ = {"polymorphic_identity": "drawing"}


class Cover(Sheet):
    __tablename__ = "shelved_cover"

    id = mapped_column(ForeignKey("shelved_sheet.id", ondelete="CASCADE"), primary_key=True)
    colour = mapped_column(String(20), default="")

    __mapper_args__ = {"polymorphic_identity": "cover"}


@pytest.fixture
def shelved() -> Iterator[Session]:
    """The drawing 1, by the crew 1 as well as of it, and the cover 2."""

    engine = an_engine()
    Shelved.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all([Crew(id=1), Crew(id=2), Shelf(id=1), Cover(id=2)])
        session.flush()
        session.add(Drawing(id=1, crew_id=1, shelf_id=1, by_id=1))
        session.commit()
        yield session
    engine.dispose()


def test_the_tables_of_the_subclasses_that_a_schema_describes(shelved: Session) -> None:
    """Which it does by its class, before the block has an object of any."""

    sheets = columns_schema({"tenant_id": Sheet.tenant}, kind="sheet")
    drawings = columns_schema({"tenant_id": Sheet.tenant, "by_id": Drawing.by_id}, kind="drawing")
    paint, take = update(Cover.__table__).values(colour="red"), update(Drawing.__table__)
    for schema, what, statements in (
        (sheets, (), (paint, take.values(by_id=2))),
        (sheets, (Drawing, 1), (paint, take.values(by_id=2))),
        (drawings, (), (take.values(by_id=2),)),
        (drawings, (Drawing, 1), (take.values(by_id=2),)),
    ):
        for statement in statements:
            with (
                pytest.raises(RuntimeError, match=f"writes to '{statement.table.name}'"),
                guarded(schema=schema)(shelved, *what),
            ):
                shelved.execute(statement)
    # To the other schema a cover is something else, and nobody has to decide it.
    trail = Trail()
    with guarded(trail, schema=drawings)(shelved, Drawing, 1) as drawing:
        drawing.title = "new"
        shelved.execute(paint)
    shelved.commit()
    assert trail.changed == [("title",)] and shelved.get(Cover, 2).colour == "red"
    assert shelved.get(Drawing, 1).by_id == 1


# What an application does then, the names that a second decision is told, and the table by
# which it is refused if that comes too late.
RULES: dict[str, tuple[Callable[[Session], object], tuple[str, ...], str | None]] = {
    "a crew is deleted": (
        lambda db: db.execute(delete(Crew).where(Crew.id == 1)),
        ("by_id", "crew_id", "title"),
        "shelved_crew",
    ),
    "an object is deleted": (
        lambda db: db.delete(db.get(Crew, 1)),
        ("by_id", "crew_id", "title"),
        None,
    ),
    "a crew gets another key": (
        lambda db: db.connection().execute(update(Crew).where(Crew.id == 1).values(id=9)),
        ("by_id", "crew_id", "title"),
        "shelved_crew",
    ),
    "a text": (
        lambda db: db.connection().exec_driver_sql("DELETE FROM shelved_crew WHERE id = 1"),
        ("by_id", "crew_id", "title"),
        "shelved_crew",
    ),
    "another crew is deleted": (
        lambda db: db.execute(delete(Crew).where(Crew.id == 2)),
        ("title",),
        "shelved_crew",
    ),
    "a crew gets a name": (
        lambda db: db.execute(update(Crew).values(name="new")),
        ("title",),
        None,
    ),
    "a new crew": (lambda db: db.execute(insert(Crew).values(id=3)), ("title",), None),
    "a shelf is deleted": (
        lambda db: db.execute(delete(Shelf).where(Shelf.id == 1)),
        (),
        "shelved_shelf",
    ),
}


@pytest.mark.parametrize("is_late", [False, True], ids=["in time", "late"])
@pytest.mark.parametrize("attributes", ["crew", "none"])
@pytest.mark.parametrize(("change", "changed", "table"), RULES.values(), ids=RULES)
def test_a_rule_by_which_the_database_changes_the_object_itself(
    shelved: Session,
    change: Callable[[Session], object],
    changed: tuple[str, ...],
    table: str | None,
    attributes: str,
    is_late: bool,
) -> None:
    """Which a statement for another table makes it do."""

    schema = columns_schema(
        {"tenant_id": Sheet.tenant} | ({"crew_id": Sheet.crew_id} if attributes == "crew" else {}),
        kind="sheet",
    )
    db, trail, late = shelved, Trail(), [change]
    # Nobody can tell what else a text changes by such a rule.
    options = {"allow_bulk": True} if change is RULES["a text"][0] and not is_late else {}

    def send(session: Session) -> None:
        if late:
            late.pop()(session)

    expected: Any = nullcontext()
    if is_late and table is not None:
        expected = pytest.raises(
            RuntimeError, match=f"'{table}' after the block has .*, and may change the object. "
        )
    elif not changed:
        expected = pytest.raises(AuthorizationDenied)
    with expected as refused, guarded(trail, schema=schema, **options)(db, Sheet, 1) as sheet:
        sheet.title = "new"
        if is_late:
            event.listen(db, "before_commit", send)
        else:
            db.flush()
            send(db)
    db.commit()
    db.expire_all()
    assert db.get(Sheet, 1).title == ("new" if refused is None else "")
    if refused is None:
        # The first of two decisions, if it is one that was not in time.
        told = [("title",), changed] if is_late and len(changed) > 1 else [changed]
        assert trail.changed == told
        is_moved = "crew_id" in changed
        assert (db.get(Sheet, 1).crew_id == 1) != is_moved
        if attributes == "crew" and is_moved:
            assert trail.attributes[-1]["crew_id"] != 1


def test_an_attribute_that_a_query_computes(db: Session) -> None:
    """It is none of ``related()``, and depends on other rows all the same."""

    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Asked(Local):
        __table__ = Team.__table__

        size = column_property(
            Team.__table__.c.id * 100
            + select(func.count(Member.number))
            .where(Member.team_id == Team.__table__.c.id)
            .correlate(Team.__table__)
            .scalar_subquery()
        )

    schema = columns_schema({"tenant_id": Asked.tenant, "size": Asked.size}, kind="team")
    how: list[Callable[[], object]] = []
    event.listen(db, "before_commit", lambda _: how.pop()() if how else None)
    trail = Trail()
    how.append(lambda: db.add(Member(team_id=1, person_id=4)))
    with guarded(trail, schema=schema)(db, Asked, 1) as team:
        team.name = "new"
    assert [told["size"] for told in trail.attributes] == [102, 103]
    db.rollback()
    how.append(lambda: db.execute(insert(Member).values(team_id=1, person_id=4)))
    with (
        pytest.raises(RuntimeError, match="'link_member' after the block has decided"),
        guarded(trail, schema=schema)(db, Asked, 1) as team,
    ):
        team.name = "new"


def test_rows_that_an_event_adds_to_a_flush(db: Session) -> None:
    """They are pending after that, and stored before the block decides."""

    def add(session: Session, _: object) -> None:
        if any(isinstance(one, Team) for one in session.dirty):
            session.add(Member(team_id=1, person_id=4))

    event.listen(db, "after_flush", add)
    trail = Trail()
    with guarded(trail)(db, Team, 1) as team:
        team.name = "new"
    assert trail.changed == [("members", "name", "people")]


@pytest.mark.parametrize("creates", [False, True])
def test_a_related_value_that_an_event_changes_after_the_decision(
    db: Session, creates: bool
) -> None:
    """The policies decide on it, so a decision on what it was before is none."""

    schema = columns_schema({"tenant_id": Team.tenant, "people": related(Team.people)}, kind="team")
    key, how = 9 if creates else 1, []
    event.listen(db, "before_commit", lambda session: how.pop()() if how else None)

    def write(late: Callable[[], object], *rules: Any) -> list[Any]:
        how.append(late)
        trail = Trail()
        with guarded(trail, *rules, schema=schema)(db, *() if creates else (Team, 1)):
            db.merge(Team(id=key, name="new"))
        return [told["people"] for told in trail.attributes]

    first, later = ((), (4,)) if creates else ((1, 2), (1, 2, 4))
    late = lambda: db.add(Member(team_id=key, person_id=4))  # noqa: E731
    assert write(late) == [first, later]
    db.rollback()
    nobody_else = AttributePolicy(
        ResourceAttribute("people").contains(4),
        name="not that one",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    with pytest.raises(AuthorizationDenied):
        write(late, nobody_else)
    # A statement would have to be decided before it is known what it does.
    for statement in (
        insert(Member).values(team_id=key, person_id=4),
        delete(Member).where(Member.team_id == key),
        text("DELETE FROM link_member WHERE team_id = 0"),
    ):
        with pytest.raises(RuntimeError, match="'link_member' after the block has decided"):
            write(lambda statement=statement: db.execute(statement))
    db.commit()
    assert db.scalars(select(Team.name)).all() == [""] * 4
    assert db.scalars(select(func.count()).select_from(Member)).one() == 3


def test_what_an_object_was_linked_to_before_it_is_deleted(db: Any) -> None:
    """The database deletes nothing by itself here, and the block names no object."""

    schema = columns_schema(
        {"tenant_id": Room.tenant, "visitors": related(Room.booked_by, Person.id)}, kind="room"
    )
    known: list[Any] = []

    class Known:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            known.append((decision.metadata.get("resource_state"), request.resource.attributes))

    room = {"house": "a", "floor": 1}
    engine = AuthorizationEngine([RolePolicy({"editor"})], audit_sink=Known())
    with GuardedWrite(engine, ANN, DELETE, schema, deletes=True)(db):
        gone = db.get(Room, room)
        gone.booked_by = []
        for one in (*gone.desks, gone.lamp):
            db.delete(one)
        db.flush()
        db.expire(gone, ["desks", "lamp"])
        db.delete(gone)
    db.rollback()
    assert known == [("stored", {"tenant_id": "acme", "visitors": (3,)})]


def test_what_another_block_changes_after_the_end_of_one(db: Any) -> None:
    """A block that is over decides nothing, and leaves it to one that is open."""

    schema = columns_schema(
        {"tenant_id": Team.tenant, "member_ids": related(Team.members, Member.person_id)},
        kind="team",
    )
    people = columns_schema({"name": Person.name}, kind="person")

    def unlink() -> None:
        db.execute(delete(Member).where(Member.team_id == 1))

    outer, inner = Trail(), Trail()
    with guarded(outer, schema=schema)(db, Team, 1) as team:
        team.name = "new"
        db.commit()
        with guarded(inner, schema=schema)(db, Team, 1):
            unlink()
        db.commit()
        # Nobody would decide this one. Another one is about what has nothing to do with it.
        with pytest.raises(RuntimeError, match="after it has ended the transaction of its block"):
            unlink()
        db.rollback()
        with (
            pytest.raises(RuntimeError, match="after it has ended the transaction of its block"),
            guarded(schema=ROOMS)(db),
        ):
            unlink()
        db.rollback()
        # But a block for the people decides what it changes there.
        with guarded(schema=people)(db, Person, 1) as person:
            person.name = "other"
            db.execute(update(Member).values(role="x"))
        db.rollback()
    assert outer.changed == [("name",)] and len(inner.changed) == 1


@pytest.mark.parametrize(
    ("bugs", "changed"),
    [
        (related(Team.bugs), ("bug_ids",)),
        (related(Team, Bug.id, Bug.team_id == Team.id), ("bug_ids", "bugs")),
        (related(Team, Task.id, Bug.team_id == Team.id), ("bug_ids", "bugs")),
        (
            related(Team, Person.id, Person.id == Bug.person_id, Bug.team_id == Team.id),
            ("bug_ids", "bugs"),
        ),
    ],
    ids=["a relationship", "a condition", "the class above", "two classes"],
)
def test_rows_that_become_ones_of_another_class(
    db: Session, bugs: Any, changed: tuple[str, ...]
) -> None:
    """What tells the classes of a table apart is read as well, whoever adds it to the query."""

    schema = columns_schema({"tenant_id": Team.tenant, "bug_ids": bugs}, kind="team")
    tasks = Task.__table__
    becomes = update(tasks).where(tasks.c.id == 2).values(kind="bug")
    trail = Trail()
    with guarded(trail, schema=schema)(db, Team, 1):
        db.execute(becomes)
    assert trail.attributes == [{"tenant_id": "acme", "bug_ids": (2,)}]
    assert trail.changed == [changed]
    db.rollback()
    event.listen(db, "before_commit", lambda _: db.execute(becomes))
    with (
        pytest.raises(RuntimeError, match="'link_task' after .*, and may change 'bug_ids' of"),
        guarded(schema=schema)(db, Team, 1) as team,
    ):
        team.name = "new"


def test_a_value_of_another_row_of_the_same_class(db: Session) -> None:
    """It is that of the other row, by whatever name the class has there."""

    above, below = aliased(Team), Team.__table__.alias()
    given = {
        "tenant_id": Team.tenant,
        "names_above": related(Team, above.name, above.id == Team.up_id),
        "names_below": related(Team, below.c.name, below.c.up_id == Team.id),
    }
    schema = columns_schema(given, kind="team")
    db.execute(update(Team).values(name=func.concat("team ", Team.id)))
    db.commit()
    trail = Trail()
    for key, name in ((3, "new"), (1, "one")):
        with guarded(trail, schema=schema)(db, Team, key) as team:
            team.name = name
    assert trail.changed == [("name",)] * 2
    assert trail.attributes == [
        {"tenant_id": "acme", "names_above": ("team 1",), "names_below": ()},
        {"tenant_id": "acme", "names_above": (), "names_below": ("new",)},
    ]
    told = object_resource(db.get(Team, 3), schema).attributes
    assert dict(told) == {"tenant_id": "acme", "names_above": ("one",), "names_below": ()}


class Auditing(Trail):
    """An audit sink that does something with the session of the request for each write."""

    def __init__(self, act: Callable[[], object], times: int = 1_000) -> None:
        super().__init__()
        self.act, self.left = act, times

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        super().record(request, decision)
        if decision.metadata.get("resource_state") == "written" and self.left:
            self.left -= 1
            self.act()


def in_a_savepoint(db: Session) -> None:
    with db.begin_nested():
        db.add(Member(team_id=1, person_id=4))


# The events of an application can be linked to what they are about. Here they are members.
AUDITS: dict[str, Callable[[Session], object]] = {
    "adds an object": lambda db: db.add(Member(team_id=1, person_id=4)),
    "adds it by the relationship": lambda db: db.get(Team, 1).members.append(Member(person_id=4)),
    "flushes it": lambda db: (db.add(Member(team_id=1, person_id=4)), db.flush()),
    "sends a statement": lambda db: db.execute(insert(Member).values(team_id=1, person_id=4)),
    "sends a text": lambda db: db.execute(
        text("INSERT INTO link_member (team_id, person_id) VALUES (1, 4)")
    ),
    "has a savepoint": in_a_savepoint,
}


@pytest.mark.parametrize("commits_inside", [False, True])
@pytest.mark.parametrize("act", AUDITS.values(), ids=AUDITS)
def test_what_an_audit_sink_adds_is_no_change_of_the_object(
    db: Session, act: Callable[[Session], object], commits_inside: bool
) -> None:
    trail = Auditing(lambda: act(db))
    with guarded(trail)(db, Team, 1) as team:
        team.name = "new"
        if commits_inside:
            db.commit()
    assert trail.changed == [("name",)]
    db.commit()
    people = select(Member.person_id).where(Member.team_id == 1).order_by(Member.number)
    assert db.scalars(people).all() == [1, 2, 4]

    # Nor if the block has changed that relationship itself.
    trail = Auditing(lambda: act(db))
    with guarded(trail)(db, Team, 1) as team:
        team.members.append(Member(person_id=3))
        if commits_inside:
            db.commit()
    assert trail.changed == [("members", "offices", "people")]
    db.commit()
    assert db.scalars(people).all() == [1, 2, 4, 3, 4]


def test_what_an_audit_sink_changes_of_the_object_is_decided_again(db: Session) -> None:
    schema = columns_schema({"tenant_id": Team.tenant, "people": related(Team.people)}, kind="team")

    def write(act: Callable[[], object], times: int, *rules: Any) -> Trail:
        trail = Auditing(act, times)
        with guarded(trail, *rules, schema=schema, allow_bulk=True)(db, Team, 1) as team:
            team.name = "new"
        return trail

    number = iter(range(100))
    for acts, name in (
        (lambda: setattr(db.get(Team, 1), "tenant", f"t{next(number)}"), "tenant_id"),
        (
            lambda: db.execute(update(Team).where(Team.id == 1).values(tenant=f"t{next(number)}")),
            "tenant_id",
        ),
        (lambda: db.add(Member(team_id=1, person_id=4)), "people"),
        (lambda: db.execute(insert(Member).values(team_id=1, person_id=4)), "people"),
    ):
        trail = write(acts, 1)
        assert trail.changed == [("name",), tuple(sorted(("name", name)))]
        assert trail.attributes[0] == {"tenant_id": "acme", "people": (1, 2)}
        assert trail.attributes[1] != trail.attributes[0]
        db.rollback()
        # A rule can refuse it, too.
        only = AttributePolicy(
            Not(ActionAttribute("changed").subset_of(["name"])),
            name="only the name",
            match_effect=Effect.DENY,
            on_no_match=MissEffect.ABSTAIN,
        )
        with pytest.raises(AuthorizationDenied):
            write(acts, 1, only)
    # With each decision there is something else to decide.
    first = next(number)
    with pytest.raises(RuntimeError, match="changes with each decision on it"):
        write(lambda: setattr(db.get(Team, 1), "tenant", f"t{next(number)}"), 1_000)
    assert next(number) - first == 20 + 1
    db.commit()
    assert db.execute(select(Team.tenant, Team.name).where(Team.id == 1)).all() == [("acme", "")]
    assert db.scalars(select(func.count()).select_from(Member)).one() == 3


@pytest.mark.parametrize("ends", ["commit", "rollback", "close"])
def test_an_audit_sink_that_ends_the_transaction(db: Session, ends: str) -> None:
    """It is that of the request, which has not been decided yet."""

    trail = Auditing(lambda: getattr(db, ends)())
    engine = AuthorizationEngine(
        [RolePolicy({"editor"})], audit_sink=trail, audit_error_mode=ErrorMode.RAISE
    )
    for write in (guarded(trail), GuardedWrite(engine, ANN, UPDATE, TEAMS)):
        with suppress(AuthorizationDenied, RuntimeError, sa.exc.InvalidRequestError):
            with write(db, Team, 1) as team:
                team.name = "new"
        assert trail.changed.pop() == ("name",)
        db.commit()
        assert db.scalars(select(Team.name).where(Team.id == 1)).one() == ""
    if ends == "commit":
        with pytest.raises(AuthorizationDenied) as refused, guarded(trail)(db, Team, 1) as team:
            team.name = "new"
        assert refused.value.decision.policy == "access_gate.audit"
        with (
            pytest.raises(RuntimeError, match="has to leave the commit"),
            GuardedWrite(engine, ANN, UPDATE, TEAMS)(db, Team, 1) as team,
        ):
            team.name = "new"


@pytest.mark.parametrize("ends", ["commit", "rollback"])
def test_rows_that_are_changed_after_the_transaction_of_the_block(db: Session, ends: str) -> None:
    for late in (
        lambda: db.add(Member(team_id=1, person_id=4)),
        lambda: db.execute(update(Member).values(role="leader")),
    ):
        with (
            pytest.raises(RuntimeError, match="changes what is linked to a Team after it has end"),
            guarded()(db, Team, 1),
        ):
            getattr(db, ends)()
            late()
        db.rollback()
    with guarded()(db, Team, 1):
        getattr(db, ends)()
        db.add(Desk(house="a", floor=2, place=9))
    db.commit()
    assert db.scalars(select(func.count()).select_from(Member)).one() == 3


def test_a_hook_that_sends_a_statement_while_an_object_is_stored(db: Session) -> None:
    def hook(mapper: object, connection: Any, team: Team) -> None:
        connection.execute(member.insert(), {"team_id": team.id, "person_id": 4})

    event.listen(Team, "after_update", hook)
    try:
        changed = told(db, lambda: setattr(db.get(Team, 1), "name", "new"))
    finally:
        event.remove(Team, "after_update", hook)
    assert changed == ("members", "name", "people")


def test_rows_in_another_database_have_changed_if_they_may_have(db: Session) -> None:
    other = sa.create_engine("sqlite://", poolclass=sa.StaticPool)
    Base.metadata.create_all(other)
    with Session(binds={Member: other, Base: db.get_bind()}) as session:
        changed = told(session, lambda: session.add(Member(team_id=2, person_id=1)))
        assert changed == ("leaders", "members", "offices", "own_tasks", "people")
        assert told(session, lambda: session.add(Task(team_id=2))) == ()
    other.dispose()


def test_an_object_that_is_deleted_with_what_is_linked_to_it(db: Session, sent: list[str]) -> None:
    trail = Trail()
    db.execute(update(Task).values(team_id=None))
    db.commit()
    with guarded(trail, deletes=True)(db, Team, 2) as team:
        db.delete(team)
    db.commit()
    assert not trail.changed
    # Another team that is deleted could be one below it or a partner, on either side. And
    # its members count for the tasks that are theirs. Nothing else is read.
    assert len(sent) == 4
    assert db.scalars(select(Member.number)).all() == [1, 2]
    assert db.execute(select(pairs)).all() == [(4, 1)]


# -- Keys ----------------------------------------------------------------------------------


def test_another_key_of_the_object_changes_nothing_behind_it(db: Session) -> None:
    """The rows go along by the rule of their foreign key, and are read by the new one."""

    db.execute(update(Task).values(team_id=None))
    db.execute(pairs.delete())
    db.commit()
    assert told(db, lambda: setattr(db.get(Team, 2), "id", 20), (Team, 2)) == ("id",)
    assert db.scalars(select(Member.team_id).order_by(Member.number)).all() == [1, 1, 20]


def test_another_key_of_what_is_linked(db: Session) -> None:
    """The rows that refer to it have it, or none, by the rules of their foreign keys."""

    db.add(Guest(team_id=1, person_id=4))
    db.commit()
    for person, expected in ((2, ("assigned", "own_tasks", "people")), (4, ("guests",))):
        another = update(Person).where(Person.id == person).values(id=person * 10)
        for statement in (another, text(f"UPDATE link_person SET id = 40 WHERE id = {person}")):
            assert told(db, lambda it=statement: db.execute(it)) == expected
            db.rollback()


def test_what_a_deleted_row_leaves(db: Session) -> None:
    """A task of team 2 is for a person who is no member of it, but a guest."""

    db.execute(bookings.delete())
    db.commit()
    for gone in (
        delete(Person).where(Person.id == 3),
        text("DELETE FROM link_person WHERE id = 3"),
    ):
        changed = told(db, lambda it=gone: db.execute(it), (Team, 2))
        assert changed == ("assigned", "guests")
        db.rollback()


def test_keys_of_more_than_one_column(db: Session) -> None:
    booked = {"house": "a", "floor": 1, "person_id": 3, "hour": 9}
    changes: tuple[tuple[Any, tuple[str, ...]], ...] = (
        (bookings.insert().values({**booked, "hour": 10}), ("booked_by",)),
        (bookings.insert().values({**booked, "floor": 2}), ()),
        (bookings.update().values(note="new"), ("booked_by",)),
        (bookings.update().values(hour=11), ("booked_by",)),
        (bookings.update().values(floor=2), ("booked_by",)),
        (Desk(house="a", floor=1, place=2), ("desks",)),
        (Desk(house="a", floor=2, place=2), ()),
        (update(Desk).values(colour="red"), ()),
        (update(Desk).values(place=3), ("desks",)),
        (update(Lamp).values(colour="red"), ()),
        (update(Lamp).values(floor=2), ("lamp",)),
        (delete(Lamp), ("lamp",)),
    )
    for change, expected in changes:
        send = db.add if isinstance(change, Desk) else db.execute
        assert (
            told(db, lambda send=send, change=change: send(change), (Room, ("a", 1)), schema=ROOMS)
            == expected
        )
        db.rollback()


def test_a_table_between_that_names_no_foreign_key(db: Session) -> None:
    """As ``table()`` makes one, which the session writes to all the same."""

    loose = sa.table("link_pair", sa.column("one_id", Integer), sa.column("other_id", Integer))

    class Local(DeclarativeBase):
        metadata = Base.metadata

    class Free(Local):
        __table__ = Team.__table__

        partners = relationship(
            Team,
            secondary=loose,
            primaryjoin=Team.__table__.c.id == foreign(loose.c.one_id),
            secondaryjoin=Team.id == foreign(loose.c.other_id),
        )

    schema = columns_schema({"tenant_id": Free.tenant}, kind="team")
    for change in (
        lambda: db.get(Free, 1).partners.append(db.get(Team, 4)),
        lambda: db.execute(loose.insert().values(one_id=1, other_id=4)),
        lambda: db.execute(pairs.insert().values(one_id=1, other_id=4)),
    ):
        assert told(db, change, (Free, 1), schema=schema) == ("partners",)
        db.rollback()
    another = loose.insert().values(one_id=2, other_id=4)
    assert told(db, lambda: db.execute(another), (Free, 1), schema=schema) == ()


# -- Whatever happens ------------------------------------------------------------------------

# What is behind each relationship of a team, as one would ask for it by hand.
BEHIND = {
    "members": "SELECT number FROM link_member WHERE team_id = :team",
    "people": "SELECT person_id, part FROM link_member WHERE team_id = :team",
    "leaders": "SELECT person_id FROM link_member WHERE team_id = :team AND part = 'leader'",
    "guests": "SELECT person_id, way FROM link_guest WHERE team_id = :team",
    "ratings": "SELECT person_id, stars FROM link_rating WHERE team_id = :team",
    "tasks": "SELECT id FROM link_task WHERE team_id = :team",
    "open_tasks": "SELECT id FROM link_task WHERE team_id = :team AND state = 'open'",
    "bugs": "SELECT id FROM link_task WHERE team_id = :team AND kind = 'bug'",
    "assigned": "SELECT id FROM link_task WHERE team_id = :team AND person_id IS NOT NULL",
    "own_tasks": (
        "SELECT id FROM link_task WHERE team_id = :team AND person_id IN "
        "(SELECT person_id FROM link_member WHERE team_id = :team)"
    ),
    "latest": "SELECT id FROM link_task WHERE team_id = :team ORDER BY id DESC LIMIT 2",
    "below": "SELECT id FROM link_team WHERE up_id = :team",
    "partners": "SELECT other_id FROM link_pair WHERE one_id = :team",
    "named_by": "SELECT one_id FROM link_pair WHERE other_id = :team",
    "offices": (
        "SELECT DISTINCT office_id FROM link_person WHERE office_id IS NOT NULL AND id IN "
        "(SELECT person_id FROM link_member WHERE team_id = :team)"
    ),
    # And the columns of its row that are no attributes.
    "name": "SELECT name FROM link_team WHERE id = :team",
    "up_id": "SELECT up_id FROM link_team WHERE id = :team",
}


def behind(db: Session, team: int = 1) -> dict[str, list[Any]]:
    connection = db.connection()
    return {
        name: sorted(map(tuple, connection.execute(text(query), {"team": team})), key=repr)
        for name, query in BEHIND.items()
    }


ROWS: dict[Any, tuple[int, dict[str, list[Any]]]] = {
    Member: (
        6,
        {
            "team_id": [1, 1, 2, None],
            "person_id": [1, 2, 3, 4, None],
            "role": ["member", "leader", "guest"],
            "seen": [1, 2],
        },
    ),
    Task: (
        6,
        {
            "team_id": [1, 1, 2, None],
            "person_id": [1, 2, 3, None],
            "state": ["open", "done"],
            "title": ["", "new"],
            "kind": ["task", "bug"],
        },
    ),
    Rating: (3, {"team_id": [1, 1, 2], "person_id": [1, 2, 3, 4], "stars": [1, 2, 3]}),
    Person: (4, {"office_id": [1, 2, None], "name": ["", "new"]}),
    Office: (2, {"id": [1, 2, 3]}),
}


def anything(db: Session, choose: random.Random) -> str:
    """Do one thing to one or more rows, in one of the ways there are. Returns what it did."""

    kind = choose.choice(
        [Member, Member, Task, Task, Person, Office, Team, pairs, Rating, Rating, Guest]
    )
    if kind is Guest:
        key = {"team_id": choose.choice([1, 1, 2]), "person_id": choose.choice([1, 2, 3])}
        way, does = choose.choice(["reads", "writes"]), choose.choice(["merge", "update", "delete"])
        this = and_(*(getattr(Guest, name) == value for name, value in key.items()))
        if does == "merge":
            db.merge(Guest(**key, way=way))
        elif does == "update":
            db.execute(update(Guest).where(this).values(way=way))
        else:
            db.execute(delete(Guest).where(this))
        return f"{does} {key} {way}"
    if kind is pairs:
        pair = {"one_id": choose.choice([1, 1, 2, 4]), "other_id": choose.choice([1, 1, 2, 4])}
        way = choose.choice(["insert", "delete", "append", "remove"])
        team, other = db.get(Team, 1), db.get(Team, pair["other_id"])
        held = getattr(team, choose.choice(["partners", "named_by"]))
        if way == "append":
            held.append(other)
        elif way == "remove":
            held[:] = held[1:]
        elif way == "insert":
            db.execute(pairs.insert(), [pair])
        else:
            db.execute(pairs.delete().where(pairs.c.one_id == pair["one_id"]))
        return f"{way} {pair}"
    if kind is Team:
        if choose.random() < 0.3:
            db.get(Team, 1).name = name = choose.choice(["", "new"])
            return f"name {name!r}"
        key, up = choose.choice([1, 2, 3, 4]), choose.choice([1, 2, None])
        db.execute(update(Team.__table__).where(Team.__table__.c.id == key).values(up_id=up))
        return f"team {key} below {up}"
    most, columns = ROWS[kind]
    table = kind.__table__
    (primary,) = table.primary_key
    key = choose.randint(1, most)
    names = choose.sample(sorted(columns), choose.randint(1, min(2, len(columns))))
    values = {name: choose.choice(columns[name]) for name in names}
    what = choose.choice(["add", "change", "change", "remove"])
    way = choose.choice(["object", "statement", "table", "text"])
    stored = {{"role": "part"}.get(name, name): value for name, value in values.items()}
    if what == "add":
        if way == "object":
            db.add(kind(**values))
        elif way == "statement":
            db.execute(insert(kind), [values, values])
        elif way == "table":
            db.connection().execute(table.insert(), stored)
        else:
            named, marks = ", ".join(stored), ", ".join(f":{name}" for name in stored)
            db.execute(text(f"INSERT INTO {table.name} ({named}) VALUES ({marks})"), stored)
    elif what == "change":
        if kind is Office:
            values = stored = {"id": choose.choice([1, 2, 3])}
        if way == "object" and "kind" not in values:
            one = db.get(kind, key)
            for name, value in values.items():
                if one is not None:
                    setattr(one, name, value)
        elif way == "statement" and "id" not in values:
            db.execute(update(kind), [{primary.key: key, **values}])
        elif way == "table":
            db.connection().execute(table.update().where(primary == key), stored)
        else:
            to = ", ".join(f"{name} = :{name}" for name in stored)
            sql = f"UPDATE {table.name} SET {to} WHERE {primary.name} = :key"
            db.execute(text(sql), {**stored, "key": key})
    elif way == "object":
        one = db.get(kind, key)
        if one is not None:
            db.delete(one)
    elif way == "statement":
        db.execute(delete(kind).where(getattr(kind, primary.key) == key))
    elif way == "table":
        db.connection().execute(table.delete().where(primary == key))
    else:
        db.execute(text(f"DELETE FROM {table.name} WHERE {primary.name} = :key"), {"key": key})
    return f"{what} {table.name} {key} by {way}: {values}"


def program(db: Session, choose: random.Random) -> tuple[set[str], set[str], list[str]]:
    """Do several things in a block, and something with its commit().

    Returns what differs then, what the policies were told of last, and the program.
    """

    before, trail, log = behind(db), Trail(), []
    late = [lambda: log.append(anything(db, choose) + ", late")] * (choose.random() < 0.3)
    is_over = False

    def finish(_: Session) -> None:
        if is_over and late:
            late.pop()()

    event.listen(db, "before_commit", finish)
    try:
        with guarded(trail, allow_bulk=True)(db, Team, 1):
            for _ in range(choose.randint(1, 6)):
                is_undone = choose.random() < 0.15
                # What is refused, or finds no such row, is undone, and the block goes on.
                with suppress(IntegrityError, StaleDataError), db.begin_nested() as inner:
                    db.expire_all()
                    log.append(anything(db, choose) + ", undone" * is_undone)
                    if is_undone:
                        inner.rollback()
            is_over = True
        changed = trail.changed[-1]
    except (IntegrityError, StaleDataError, RuntimeError) as error:
        # Too late, or what the database refuses: then all of it is undone.
        if (
            late
            or not is_over
            or "A statement writes" not in str(error)
            and (isinstance(error, RuntimeError))
        ):
            raise
        log.append(f"undone for {error}")
        changed = ()
    finally:
        event.remove(db, "before_commit", finish)
    after = behind(db)
    return {name for name in BEHIND if before[name] != after[name]}, {*changed}, log


@pytest.mark.parametrize("seed", range(5))
def test_whatever_is_done_is_told_as_the_tables_have_it(db: Session, seed: int) -> None:
    for number in range(20):
        differs, changed, log = program(db, random.Random(f"{seed}.{number}"))
        assert changed == differs, log
        db.rollback()

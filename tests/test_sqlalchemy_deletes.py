"""GuardedWrite: what goes with an object that a block deletes.

The children of a folder can be deleted with it by the session, by the rule of a foreign key in
the database, or by hand. Each object that the schema describes is decided as it was before the
block, whichever way an application takes, and one denial keeps all of them.
"""

from __future__ import annotations

import random
import threading
from collections.abc import Callable, Iterator
from contextlib import nullcontext, suppress
from functools import partial
from itertools import permutations
from typing import Any

import pytest

sa = pytest.importorskip("sqlalchemy")

from sqlalchemy import (  # noqa: E402
    CHAR,
    Column,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    case,
    delete,
    event,
    func,
    insert,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects import mysql, postgresql, sqlite  # noqa: E402
from sqlalchemy.exc import DBAPIError, IntegrityError  # noqa: E402
from sqlalchemy.orm import (  # noqa: E402
    DeclarativeBase,
    Session,
    aliased,
    column_property,
    mapped_column,
    relationship,
)
from sqlalchemy.orm.exc import ObjectDeletedError, StaleDataError  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    MissEffect,
    Resource,
    ResourceAttribute,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.adapters import (  # noqa: E402
    _sqlalchemy_objects,
    _sqlalchemy_rules,
    _sqlalchemy_writes,
)
from access_gate.adapters._statements import read  # noqa: E402
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    GuardedWrite,
    columns_schema,
    filter_select,
    object_resource,
    related,
)

UPDATE, DELETE = "folder:update", "folder:delete"
ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})
UNDECIDED = "access_gate.write"


class Trail:
    """What was recorded of each object: its key, the decision, and what the policies knew."""

    def __init__(self) -> None:
        self.told: list[tuple[str, bool, str | None, object]] = []
        self.known: dict[str, dict[str, Any]] = {}
        self.changed: dict[str, object] = {}

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        resource, state = request.resource, decision.metadata.get("resource_state")
        key = str(resource.identifier)
        self.told.append((key, decision.allowed, decision.policy, state))
        self.known[key] = dict(resource.attributes)
        self.changed[key] = request.action_attributes.get("changed")

    def allowed(self, *keys: object) -> bool:
        """Whether these are the objects that were allowed to go, each once, and nothing else."""

        expected = [(str(key), True, "roles", "stored") for key in keys]
        return sorted(self.told) == sorted(expected)


def an_engine(url: str, *, follows: bool = True) -> Any:
    engine = sa.create_engine(url)
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def connect(connection: Any, _: object) -> None:
            connection.isolation_level = None
            if follows:
                connection.execute("PRAGMA foreign_keys=ON")

        @event.listens_for(engine, "begin")
        def begin(connection: Any) -> None:
            connection.exec_driver_sql("BEGIN")

    return engine


class World:
    """Folders in folders, and what is linked to them, by the rules that a test is about."""

    def __init__(
        self,
        url: str,
        *,
        # What the database does with the folders in one that is deleted.
        rule: str | None = None,
        # What the session does with them.
        cascade: str = "save-update, merge",
        passive: Any = False,
        # What the database does with the folders of a project, and with who can read one.
        by_project: str | None = "CASCADE",
        by_key: str | None = None,
        follows: bool = True,
    ) -> None:
        class Base(DeclarativeBase):
            pass

        class Area(Base):
            __tablename__ = "tree_area"

            id = mapped_column(Integer, primary_key=True, autoincrement=False)
            code = mapped_column(String(20), unique=True)
            note = mapped_column(String(20), default="")

        class Project(Base):
            __tablename__ = "tree_project"

            id = mapped_column(Integer, primary_key=True, autoincrement=False)
            # Not by the key of an area.
            area_code = mapped_column(
                ForeignKey("tree_area.code", ondelete="CASCADE", onupdate="CASCADE"), nullable=True
            )
            name = mapped_column(String(20), default="")
            note = mapped_column(String(20), default="")

        class Person(Base):
            __tablename__ = "tree_person"

            id = mapped_column(Integer, primary_key=True, autoincrement=False)
            name = mapped_column(String(20), default="")

        readers = Table(
            "tree_reader",
            Base.metadata,
            Column("folder_id", ForeignKey("tree_folder.id", ondelete="CASCADE"), primary_key=True),
            Column("person_id", ForeignKey("tree_person.id", ondelete="CASCADE"), primary_key=True),
            Column("role", String(20), nullable=True),
        )

        class Hold(Base):
            """What keeps a folder. It has no rule, so an application removes it first."""

            __tablename__ = "tree_hold"

            id = mapped_column(Integer, primary_key=True, autoincrement=False)
            folder_id = mapped_column(ForeignKey("tree_folder.id"), nullable=True)
            reason = mapped_column(String(20), default="legal")
            seen = mapped_column(Integer, default=0)

        class Folder(Base):
            __tablename__ = "tree_folder"

            id = mapped_column(Integer, primary_key=True, autoincrement=False)
            tenant = mapped_column(String(20), default="acme")
            title = mapped_column(String(20), default="")
            parent_id = mapped_column(ForeignKey("tree_folder.id", ondelete=rule), nullable=True)
            project_id = mapped_column(
                ForeignKey("tree_project.id", ondelete=by_project, onupdate=by_key), nullable=True
            )

            children = relationship(
                "Folder", cascade=cascade, passive_deletes=passive, back_populates="parent"
            )
            parent = relationship("Folder", remote_side=[id], back_populates="children")
            project = relationship(Project)
            readers = relationship(Person, secondary=lambda: readers_of)
            holds = relationship(Hold)

        readers_of = readers
        self.Area, self.Project, self.Person, self.Hold = Area, Project, Person, Hold
        self.Folder, self.readers, self.metadata = Folder, readers, Base.metadata
        self.engine = an_engine(url, follows=follows)
        Base.metadata.drop_all(self.engine)
        Base.metadata.create_all(self.engine)
        self.db = Session(self.engine)
        self.schema = columns_schema({"tenant_id": Folder.tenant}, kind="folder")

    def close(self) -> None:
        self.db.close()
        self.metadata.drop_all(self.engine)
        self.engine.dispose()

    def put(self, *objects: object) -> None:
        for one in objects:
            self.db.add(one)
            self.db.flush()
        self.db.commit()
        self.db.expunge_all()

    def tree(self, **others: str) -> None:
        """The folders 2 and 3 in 1, and 4 in 2. Folder 5 is in none.

        ``others`` has the tenant of one that is not of the same: ``f4="globex"``.
        """

        parents = {1: None, 2: 1, 3: 1, 4: 2, 5: None}
        self.put(
            *(
                self.Folder(id=key, parent_id=parent, tenant=others.get(f"f{key}", "acme"))
                for key, parent in parents.items()
            )
        )

    def stored(self) -> dict[int, tuple[Any, ...]]:
        """The tenant, the title, the parent and the project of each folder, by its key."""

        self.db.rollback()
        with self.engine.connect() as connection:
            found = connection.execute(select(self.Folder.__table__)).all()
        return {key: tuple(others) for key, *others in found}

    def write(self, trail: Trail | None = None, *more: Any, **options: Any) -> GuardedWrite:
        """A write that may delete folders of the tenant, if its options do not say otherwise."""

        options = {"deletes": True, "schema": self.schema, "action": DELETE, **options}
        policies = [TenantBoundaryPolicy(), RolePolicy({"editor"}, name="roles"), *more]
        engine = AuthorizationEngine(policies, audit_sink=trail)
        action, schema = options.pop("action"), options.pop("schema")
        return GuardedWrite(engine, ANN, action, schema, **options)


@pytest.fixture
def world(sqlalchemy_url: str) -> Iterator[Callable[..., World]]:
    """Makes the database of a test, with the rules that it is about."""

    made: list[World] = []

    def make(**rules: Any) -> World:
        made.append(World(sqlalchemy_url, **rules))
        return made[-1]

    yield make
    for one in made:
        one.close()


# How the folders in a folder are deleted with it.
TREES: dict[str, dict[str, Any]] = {
    "by the session": {"cascade": "all, delete-orphan"},
    "by the database": {"rule": "CASCADE", "cascade": "all", "passive": True},
    "by both": {"rule": "CASCADE", "cascade": "all"},
    "unknown to the session": {"rule": "CASCADE", "passive": "all"},
}
BY_RULE = "unknown to the session"


# -- However they are deleted ---------------------------------------------------------------


@pytest.mark.parametrize("rules", TREES.values(), ids=TREES)
@pytest.mark.parametrize("names_one", [True, False], ids=["one is named", "none is"])
def test_each_object_that_goes_with_another_is_decided(
    world: Callable[..., World], rules: dict[str, Any], names_one: bool
) -> None:
    here, trail = world(**rules), Trail()
    here.tree()
    db, Folder = here.db, here.Folder
    with here.write(trail)(db, *((Folder, 1) if names_one else ())) as folder:
        db.delete(folder or db.get(Folder, 1))
    db.commit()
    assert here.stored().keys() == {5}
    assert trail.allowed(1, 2, 3, 4)


@pytest.mark.parametrize("rules", TREES.values(), ids=TREES)
@pytest.mark.parametrize("names_one", [True, False], ids=["one is named", "none is"])
def test_one_that_may_not_go_keeps_them_all(
    world: Callable[..., World], rules: dict[str, Any], names_one: bool
) -> None:
    here, trail = world(**rules), Trail()
    here.tree(f4="globex")
    db, Folder, before = here.db, here.Folder, here.stored()
    with pytest.raises(AuthorizationDenied) as refused:
        with here.write(trail)(db, *((Folder, 1) if names_one else ())) as folder:
            db.delete(folder or db.get(Folder, 1))
    db.commit()
    assert here.stored() == before
    # It is the decision of a policy on that one, and the audit says which one it was.
    assert refused.value.decision.policy == "tenant_boundary"
    assert trail.told == [("4", False, "tenant_boundary", "stored")]


@pytest.mark.parametrize("rules", TREES.values(), ids=TREES)
def test_a_write_that_may_not_delete_keeps_them_too(
    world: Callable[..., World], rules: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    here, trail = world(**rules), Trail()
    here.tree()
    db, Folder, before = here.db, here.Folder, here.stored()
    with pytest.raises(AuthorizationDenied) as refused:
        with here.write(trail, action=UPDATE, deletes=False)(db, Folder, 5) as folder:
            folder.title = "new"
            db.delete(db.get(Folder, 1))
    db.commit()
    assert here.stored() == before and refused.value.decision.policy == UNDECIDED
    assert "has removed the Folder object" in caplog.text and "deletes=True" in caplog.text
    # The first of them is one that the session was told to delete.
    assert "by the rule of a foreign key" not in caplog.text


def test_a_write_that_may_not_delete_says_by_what_they_would_go(
    world: Callable[..., World], caplog: pytest.LogCaptureFixture
) -> None:
    here = with_projects(world(**TREES[BY_RULE]))
    db, Folder, before = here.db, here.Folder, here.stored()
    with pytest.raises(AuthorizationDenied) as refused:
        with here.write(action=UPDATE, deletes=False)(db, Folder, 1):
            run(here, delete(here.Project).where(here.Project.id == 2))
    db.commit()
    assert here.stored() == before and refused.value.decision.policy == UNDECIDED
    assert "has removed the Folder object (5,)" in caplog.text
    assert "The database did that by itself, by the rule of a foreign key" in caplog.text
    assert "Decide a delete as an action of its own, with deletes=True" in caplog.text


def test_the_children_that_a_folder_loses(
    world: Callable[..., World], caplog: pytest.LogCaptureFixture
) -> None:
    """The session deletes one that is in no folder any more, if the class says so."""

    here, trail = world(cascade="all, delete-orphan"), Trail()
    here.tree()
    db, Folder = here.db, here.Folder
    with here.write(trail)(db, Folder, 1) as folder:
        folder.children = [one for one in folder.children if one.id == 3]
    db.commit()
    assert here.stored().keys() == {1, 3, 5}
    # The folder is stored, and those that it had are not.
    assert trail.told[0] == ("1", True, "roles", "written")
    assert sorted(trail.told[1:]) == [(key, True, "roles", "stored") for key in ("2", "4")]
    with (
        pytest.raises(AuthorizationDenied),
        here.write(action=UPDATE, deletes=False)(db, Folder, 1) as folder,
    ):
        # It is gone, whatever else was to change of it.
        folder.children[0].tenant = "globex"
        folder.children = []
    assert "has removed the Folder object (3,)" in caplog.text
    assert "has changed" not in caplog.text


def test_several_that_are_deleted_one_by_one(world: Callable[..., World]) -> None:
    """In a block that names none of them."""

    here, trail = world(), Trail()
    here.tree(f3="globex")
    db, Folder = here.db, here.Folder
    with here.write(trail)(db):
        for key in (4, 2, 5):
            db.delete(db.get(Folder, key))
            db.flush()
    db.commit()
    assert here.stored().keys() == {1, 3}
    assert trail.allowed(2, 4, 5)
    with pytest.raises(AuthorizationDenied):
        with here.write()(db):
            db.delete(db.get(Folder, 3))
            db.delete(db.get(Folder, 1))
    db.commit()
    assert here.stored().keys() == {1, 3}


def test_a_block_that_finds_nothing_to_delete(world: Callable[..., World]) -> None:
    here = world()
    here.tree()
    trail = Trail()
    with here.write(trail)(here.db):
        assert here.db.get(here.Folder, 9) is None
    here.db.commit()
    assert trail.told == []


def test_one_that_is_changed_before_it_goes(world: Callable[..., World]) -> None:
    """It is decided as it was stored, and not as the code has made it."""

    here, trail = world(), Trail()
    here.tree(f4="globex")
    db, Folder, before = here.db, here.Folder, here.stored()
    for flushes in (False, True):
        with pytest.raises(AuthorizationDenied) as refused, here.write()(db, Folder, 5):
            folder = db.get(Folder, 4)
            folder.tenant = "acme"
            if flushes:
                db.flush()
            db.delete(folder)
        assert refused.value.decision.policy == "tenant_boundary"
        db.commit()
        assert here.stored() == before
    with here.write(trail)(db, Folder, 5):
        folder = db.get(Folder, 3)
        folder.tenant = "globex"
        db.flush()
        folder.title = "again"
        db.flush()
        db.delete(folder)
    db.commit()
    assert here.stored().keys() == {1, 2, 4, 5}
    assert trail.told == [("5", True, "roles", "written"), ("3", True, "roles", "stored")]
    assert trail.known["3"] == {"tenant_id": "acme"}
    # One that is changed and stays is one that nobody has decided.
    with pytest.raises(AuthorizationDenied) as refused, here.write()(db, Folder, 5):
        db.get(Folder, 2).title = "new"
    assert refused.value.decision.policy == UNDECIDED
    # Unless it is as it was in the end.
    with here.write()(db, Folder, 5):
        db.get(Folder, 2).title = "new"
        db.flush()
        db.get(Folder, 2).title = ""
    db.commit()


def test_folders_that_are_in_each_other(world: Callable[..., World]) -> None:
    here, trail = world(**TREES[BY_RULE]), Trail()
    here.tree()
    db, Folder = here.db, here.Folder
    db.execute(update(Folder).where(Folder.id == 1).values(parent_id=4))
    db.commit()
    with here.write(trail)(db):
        db.delete(db.get(Folder, 1))
    db.commit()
    assert here.stored().keys() == {5} and trail.allowed(1, 2, 3, 4)


def test_a_key_that_is_used_again(world: Callable[..., World]) -> None:
    """The one that had it is decided as it was, and the new one as it is, in one flush or two."""

    here = world()
    here.tree(f4="globex")
    db, Folder, Hold, before = here.db, here.Folder, here.Hold, here.stored()
    here.put(Hold(id=5, reason="acme"), Hold(id=4, reason="globex"))
    holds = columns_schema({"tenant_id": Hold.reason}, kind="hold")
    # In one flush SQLAlchemy itself loses the new one of a class that is related to itself.
    for one, schema, new, flushes in (
        (Folder, here.schema, {"title": "new"}, True),
        (Hold, holds, {"reason": "acme"}, True),
        (Hold, holds, {"reason": "acme"}, False),
    ):
        trail = Trail()
        for key in (5, 4):
            expected = nullcontext() if key == 5 else pytest.raises(AuthorizationDenied)
            with expected, here.write(trail, schema=schema)(db):
                db.delete(db.get(one, key))
                if flushes:
                    db.flush()
                db.add(one(id=key, **new))
            db.rollback()
        assert sorted(trail.told, reverse=True) == [
            ("5", True, "roles", "written"),
            ("5", True, "roles", "stored"),
            ("4", False, "tenant_boundary", "stored"),
        ]
    # It is no new one if that is undone.
    with (
        pytest.raises(AuthorizationDenied) as refused,
        here.write()(db),
    ):
        with suppress(LookupError), db.begin_nested():
            db.delete(db.get(Folder, 5))
            db.flush()
            db.add(Folder(id=5))
            db.flush()
            raise LookupError
        db.get(Folder, 5).title = "new"
    db.commit()
    assert refused.value.decision.policy == UNDECIDED and here.stored() == before


def test_one_goes_and_another_one_comes_or_stays(world: Callable[..., World]) -> None:
    here, trail = with_links(world()), Trail()
    db, Folder, known = here.db, here.Folder, as_they_are(here)
    with here.write(trail)(db):
        db.add(Folder(id=9, title="new"))
        # It is as it was in the end.
        for title in ("other", known["3"]["title"]):
            db.get(Folder, 3).title = title
            db.flush()
        db.execute(delete(here.Hold).where(here.Hold.folder_id == 4))
        db.add(Folder(id=8, title="new"))
        db.delete(db.get(Folder, 4))
    db.commit()
    assert here.stored().keys() == {1, 2, 3, 5, 8, 9}
    assert sorted(trail.told) == [
        ("4", True, "roles", "stored"),
        ("8", True, "roles", "written"),
        ("9", True, "roles", "written"),
    ]
    assert trail.known["4"] == known["4"]


def test_what_another_folder_is_linked_to(world: Callable[..., World]) -> None:
    """The session can change that and nothing else of it, which nobody has decided either."""

    here = with_links(world())
    db, Folder, links = here.db, here.Folder, select(here.readers).order_by("folder_id")
    before = [*map(tuple, db.execute(links))]
    db.rollback()
    for is_undone in (False, True):
        with nullcontext() if is_undone else pytest.raises(AuthorizationDenied) as refused:
            with here.write()(db, Folder, 5):
                folder = db.get(Folder, 4)
                readers, folder.readers = [*folder.readers], []
                assert len(readers) == 1
                db.flush()
                folder.readers = readers if is_undone else []
        db.commit()
        assert is_undone or refused.value.decision.policy == UNDECIDED
        assert sorted(map(str, map(tuple, db.execute(links)))) == sorted(map(str, before))
        db.rollback()


def test_one_that_was_changed_before_the_block(world: Callable[..., World]) -> None:
    here = world(rule="CASCADE", passive="all")
    here.tree()
    db, Folder = here.db, here.Folder
    for change in (
        lambda: setattr(db.get(Folder, 4), "tenant", "globex"),
        lambda: setattr(db.get(Folder, 4), "title", "new"),
    ):
        change()
        db.flush()
        with (
            pytest.raises(RuntimeError, match="Folder was changed earlier in the transaction"),
            here.write()(db, Folder, 1) as folder,
        ):
            db.delete(folder)
        db.rollback()


# -- By the rules of other tables -----------------------------------------------------------

# How an application deletes the area 1. Its projects go with it, and their folders with those.
AREA_GOES: dict[str, Callable[[World], object]] = {
    "by the session": lambda here: here.db.delete(here.db.get(here.Area, 1)),
    "by its key": lambda here: here.db.execute(delete(here.Area).where(here.Area.id == 1)),
    "the other way round": lambda here: here.db.execute(delete(here.Area).where(1 == here.Area.id)),
    "by another key": lambda here: here.db.execute(
        delete(here.Area).where(here.Area.code == "north")
    ),
    "with more conditions": lambda here: here.db.execute(
        delete(here.Area).where(here.Area.note == "", here.Area.id == 1)
    ),
    "as one of several": lambda here: here.db.execute(
        delete(here.Area).where(here.Area.id.in_([1, 7]))
    ),
    "through the connection": lambda here: here.db.connection().execute(
        delete(here.Area.__table__).where(here.Area.id == sa.bindparam("key")), {"key": 1}
    ),
    "with several parameters": lambda here: here.db.connection().execute(
        delete(here.Area.__table__).where(here.Area.id == sa.bindparam("key")),
        [{"key": 7}, {"key": 1}],
    ),
}


def with_projects(here: World) -> World:
    """The folder 2 is in the project 1, and 5 in 2. Both projects are in the area 1."""

    here.tree()
    db, Folder = here.db, here.Folder
    here.put(
        here.Area(id=1, code="north"),
        here.Area(id=2, code="south"),
        here.Project(id=1, area_code="north", name="one"),
        here.Project(id=2, area_code="north", name="two"),
        here.Project(id=3, area_code="south", name="three"),
    )
    db.execute(update(Folder).where(Folder.id == 2).values(project_id=1))
    db.execute(update(Folder).where(Folder.id == 5).values(project_id=2))
    db.commit()
    return here


def what_goes(here: World, act: Callable[[World], object]) -> list[int]:
    """The folders that go if there is no block. All of these are to go with the area 1.

    MySQL 9.7.4 leaves those of the second project, though that is gone: it goes astray when
    there are more tables with a cascade behind them. So it is asked what it does.
    """

    act(here)
    here.db.flush()
    left = {*here.db.scalars(select(here.Folder.id))}
    here.db.rollback()
    here.db.expunge_all()
    gone = sorted(here.stored().keys() - left)
    assert gone == [2, 4, 5] or here.engine.dialect.name == "mysql"
    return gone


@pytest.mark.parametrize("act", AREA_GOES.values(), ids=AREA_GOES)
def test_what_goes_with_the_rows_of_other_tables(
    world: Callable[..., World], act: Callable[[World], object]
) -> None:
    here, trail = with_projects(world(rule="CASCADE")), Trail()
    db, Folder, gone = here.db, here.Folder, what_goes(here, act)
    with here.write(trail)(db):
        act(here)
    db.commit()
    # The folder 4 goes with 2.
    assert {2, 4} <= {*gone} == {1, 2, 3, 4, 5} - here.stored().keys()
    assert trail.allowed(*gone)

    here.put(here.Area(id=1, code="north"), here.Project(id=1, area_code="north"))
    here.put(Folder(id=6, tenant="globex", project_id=1))
    before = here.stored()
    with pytest.raises(AuthorizationDenied) as refused, here.write(trail)(db):
        act(here)
    db.commit()
    assert refused.value.decision.policy == "tenant_boundary"
    assert trail.told[-1] == ("6", False, "tenant_boundary", "stored")
    assert here.stored() == before
    # What goes with it is none of a write that only changes an object.
    with pytest.raises(AuthorizationDenied) as refused:
        with here.write(action=UPDATE, deletes=False)(db, Folder, 1):
            act(here)
    db.commit()
    assert refused.value.decision.policy == UNDECIDED and here.stored() == before


def test_the_object_that_a_block_names_goes_with_others(world: Callable[..., World]) -> None:
    here, trail = with_projects(world(rule="CASCADE")), Trail()
    db, Folder, gone = here.db, here.Folder, what_goes(here, AREA_GOES["by its key"])
    with here.write(trail)(db, Folder, 4):
        db.execute(delete(here.Area).where(here.Area.id == 1))
    db.commit()
    assert here.stored().keys() == {1, 2, 3, 4, 5} - {*gone} and trail.allowed(*gone)


# What does not say which rows it is about, or not in a way that can be read, and the folders that
# there are after it.
UNNAMED: dict[str, tuple[Callable[[World], Any], set[int]]] = {
    "all of them": (lambda here: delete(here.Project), {1, 3}),
    "by no key": (lambda here: delete(here.Project).where(here.Project.note == ""), {1, 3}),
    "one or another": (
        lambda here: delete(here.Project).where(or_(here.Project.id == 1, here.Project.id == 7)),
        {1, 3, 5},
    ),
    "all but one": (lambda here: delete(here.Project).where(here.Project.id != 2), {1, 3, 5}),
    "a text": (lambda here: text("DELETE FROM tree_project WHERE id = 1"), {1, 3, 5}),
    "a text for the driver": (lambda here: "DELETE FROM tree_project WHERE id = 1", {1, 3, 5}),
    "a key that a query finds": (
        lambda here: delete(here.Project).where(
            here.Project.id
            == select(func.min(here.Folder.project_id)).correlate(None).scalar_subquery()
        ),
        {1, 3, 5},
    ),
    "keys that are computed": (
        lambda here: (
            update(here.Project).where(here.Project.note == "").values(id=here.Project.id + 10)
        ),
        {1, 2, 3, 4, 5},
    ),
}


@pytest.mark.parametrize(("make", "left"), UNNAMED.values(), ids=UNNAMED)
def test_a_statement_that_does_not_say_which_rows_it_is_about(
    world: Callable[..., World], make: Callable[[World], Any], left: set[int]
) -> None:
    here = with_projects(world(rule="CASCADE", by_key="CASCADE"))
    db, before, statement = here.db, here.stored(), make(here)

    def send() -> None:
        if isinstance(statement, str):
            db.connection().exec_driver_sql(statement)
        else:
            run(here, statement)

    for names in ((), (here.Folder, 1)):
        with (
            pytest.raises(RuntimeError, match=r"'tree_project' has the database .*'tree_folder' "),
            here.write()(db, *names),
        ):
            send()
        db.commit()
        assert here.stored() == before
    # If nobody has to decide that, only what the block names is decided.
    trail = Trail()
    with here.write(trail, allow_bulk=True)(db, here.Folder, 1):
        send()
    db.commit()
    assert trail.told == [("1", True, "roles", "written")]
    assert here.stored().keys() == left


# What a text does to a table, as far as that can be read.
DONE: dict[str, frozenset[str] | None] = {
    "DELETE FROM tree_area WHERE id = 1": frozenset({"DELETE"}),
    "UPDATE tree_area SET note = 'a'": frozenset({"UPDATE", "note"}),
    "UPDATE tree_area SET note = 'a', id = 2": frozenset({"UPDATE", "note", "id"}),
    "UPDATE tree_area SET note = 'a', id = 2, code = 'b'": frozenset(
        {"UPDATE", "note", "id", "code"}
    ),
    "UPDATE tree_area SET (note, id) = ('a', 2)": frozenset({"UPDATE", "*"}),
    "UPDATE tree_area SET other = 1": frozenset({"UPDATE", "*"}),
    "INSERT INTO tree_area (id) VALUES (1)": frozenset({"INSERT"}),
    "INSERT INTO tree_area (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET note = 'a'": frozenset(
        {"INSERT", "UPDATE", "*"}
    ),
    "INSERT OR REPLACE INTO tree_area (id) VALUES (1)": None,
    "REPLACE INTO tree_area (id) VALUES (1)": None,
}


def test_what_a_text_does(world: Callable[..., World]) -> None:
    here = world(by_key="CASCADE")
    tables = _sqlalchemy_objects.Names([here.Area.__table__])
    for sql, does in DONE.items():
        written = [*_sqlalchemy_writes._written_in(read(sql, "sqlite"), tables)]
        assert written == [("tree_area", does)], sql
    # What takes a folder along is that a project goes, or gets another key.
    here = with_projects(here)
    db, before = here.db, here.stored()
    with here.write()(db, here.Folder, 1):
        db.execute(text("INSERT INTO tree_project (id, name, note) VALUES (9, '', '')"))
        db.execute(text("UPDATE tree_project SET note = 'new' WHERE id = 1"))
    db.commit()
    assert here.stored() == before
    with (
        pytest.raises(RuntimeError, match=r"'tree_project' has the database .*'tree_folder' "),
        here.write()(db, here.Folder, 1),
    ):
        db.execute(text("UPDATE tree_project SET id = 10 WHERE id = 9"))
    db.rollback()


def test_a_statement_that_does_nothing_to_the_folders(world: Callable[..., World]) -> None:
    """It may be about a table that a rule refers to, and needs to name no rows."""

    here, trail = with_projects(world(rule="CASCADE")), Trail()
    db, Area, Project, before = here.db, here.Area, here.Project, here.stored()
    with here.write(trail)(db, here.Folder, 1) as folder:
        folder.title = "new"
        db.execute(update(Area).values(note="new"))
        db.execute(text("UPDATE tree_project SET note = 'new'"))
        db.execute(insert(Area).values(id=9, code="east"))
        # No folder is in one of these.
        db.execute(delete(Area).where(Area.id.in_([2, 9])))
        db.execute(delete(Project).where(Project.id == 7))
        db.execute(delete(Project).where(Project.id.in_([])))
    db.commit()
    assert here.stored() == {**before, 1: ("acme", "new", None, None)}
    assert trail.told == [("1", True, "roles", "written")]


@pytest.mark.parametrize("deletes", [True, False])
def test_folders_that_the_database_would_change(
    world: Callable[..., World], caplog: pytest.LogCaptureFixture, deletes: bool
) -> None:
    """That is a change that nobody has decided, whatever the write may delete."""

    here = with_projects(world(by_project="SET NULL", by_key="CASCADE"))
    db, Project, Folder, before = here.db, here.Project, here.Folder, here.stored()
    write = here.write(deletes=deletes, action=DELETE if deletes else UPDATE)
    for act in (
        lambda: db.execute(delete(Project).where(Project.id == 1)),
        lambda: db.delete(db.get(Project, 1)),
        lambda: db.execute(update(Project).where(Project.id == 1).values(id=9)),
        lambda: setattr(db.get(Project, 1), "id", 9),
    ):
        caplog.clear()
        with pytest.raises(AuthorizationDenied) as refused, write(db, Folder, 1):
            act()
        db.commit()
        assert refused.value.decision.policy == UNDECIDED and here.stored() == before
        assert "has changed the Folder object (2,)" in caplog.text
        assert "by the rule of a foreign key" in caplog.text
        assert "Change the object before that, in a block of its own." in caplog.text
    # The one that the block names may be changed like that, and is decided as it is then.
    trail = Trail()
    with here.write(trail, deletes=deletes)(db, Folder, 2):
        db.execute(delete(Project).where(Project.id == 1))
    db.commit()
    assert here.stored()[2][-1] is None
    assert trail.told == [("2", True, "roles", "written")]


def test_what_the_code_takes_back(world: Callable[..., World]) -> None:
    here, trail = with_projects(world(by_key="CASCADE")), Trail()
    db, Project, before = here.db, here.Project, here.stored()
    with here.write(trail)(db, here.Folder, 1) as folder:
        for one, other in ((1, 9), (9, 1)):
            db.execute(update(Project).where(Project.id == one).values(id=other))
        folder.title = "new"
    db.commit()
    assert here.stored() == {**before, 1: ("acme", "new", None, None)}
    assert trail.told == [("1", True, "roles", "written")]


def test_a_rule_that_a_savepoint_has_undone(
    world: Callable[..., World], caplog: pytest.LogCaptureFixture
) -> None:
    """What is wrong with the folder is not what the database would have done."""

    here = with_projects(world(**TREES[BY_RULE]))
    db, Folder, Project, before = here.db, here.Folder, here.Project, here.stored()
    with pytest.raises(AuthorizationDenied) as refused, here.write()(db):
        db.get(Folder, 5).tenant = "globex"
        db.flush()
        with suppress(LookupError), db.begin_nested():
            run(here, delete(Project).where(Project.id == 2))
            raise LookupError
    db.commit()
    assert here.stored() == before and refused.value.decision.policy == UNDECIDED
    assert "has changed the Folder object (5,)" in caplog.text
    assert "by the rule of a foreign key" not in caplog.text


def test_a_change_that_a_savepoint_has_undone(world: Callable[..., World]) -> None:
    """The folder is as it was. That its project has another name is no change of it."""

    here, trail = with_projects(world()), Trail()
    db, Project, Folder = here.db, here.Project, here.Folder
    here.schema = columns_schema(
        {"tenant_id": Folder.tenant, "project": related(Folder.project, Project.name)},
        kind="folder",
    )
    with here.write(trail)(db):
        with suppress(LookupError), db.begin_nested():
            db.get(Folder, 5).tenant = "globex"
            db.flush()
            raise LookupError
        run(here, update(Project).where(Project.id == 2).values(name="new"))
        db.delete(db.get(Folder, 4))
    db.commit()
    assert here.stored().keys() == {1, 2, 3, 5} and trail.allowed(4)


def test_folders_that_are_changed_and_deleted_after_that(world: Callable[..., World]) -> None:
    """By a rule and by the code: they are decided as they were before both."""

    here = with_projects(world(by_project="SET NULL"))
    db, Project, Folder = here.db, here.Project, here.Folder
    here.schema = columns_schema(
        {"tenant_id": Folder.tenant, "project": related(Folder.project, Project.name)},
        kind="folder",
    )
    trail = Trail()
    with here.write(trail)(db):
        db.execute(delete(Project).where(Project.id == 2))
        db.delete(db.get(Folder, 5))
    db.commit()
    assert here.stored().keys() == {1, 2, 3, 4} and trail.allowed(5)
    assert trail.known["5"] == {"tenant_id": "acme", "project": "two"}


def test_a_database_that_does_not_follow_a_rule(world: Callable[..., World]) -> None:
    """The class says that there is one. What happens is what counts."""

    here, trail = world(rule="CASCADE", passive="all", follows=False), Trail()
    if here.db.get_bind().dialect.name != "sqlite":
        pytest.skip("only SQLite can leave them out")
    here = with_projects(here)
    db, Folder = here.db, here.Folder
    with here.write(trail)(db, Folder, 1) as folder:
        db.execute(delete(here.Project).where(here.Project.id == 2))
        db.delete(folder)
    db.commit()
    assert here.stored().keys() == {2, 3, 4, 5} and trail.allowed(1)
    # That one stays does not say anything about another one, which may not go.
    db.execute(update(Folder).where(Folder.id == 3).values(tenant="globex"))
    db.commit()
    with pytest.raises(AuthorizationDenied) as refused, here.write()(db):
        db.execute(delete(here.Project).where(here.Project.id == 1))
        db.delete(db.get(Folder, 3))
    db.commit()
    assert refused.value.decision.policy == "tenant_boundary" and 3 in here.stored()


def test_the_links_of_a_folder_that_stays(world: Callable[..., World]) -> None:
    """Those of an object that no block names are nobody's to tell, if it does not go after all."""

    here, trail = world(follows=False), Trail()
    if here.db.get_bind().dialect.name != "sqlite":
        pytest.skip("only SQLite can leave them out")
    here = with_links(here)
    db, before = here.db, here.stored()
    with here.write(trail)(db):
        run(here, delete(here.Project).where(here.Project.id == 1))
        run(here, delete(here.readers).where(here.readers.c.folder_id == 2))
        run(here, delete(here.Hold).where(here.Hold.folder_id == 2))
    db.commit()
    assert here.stored() == before and trail.told == []


# -- What they have from other rows -----------------------------------------------------------


def everything(here: World) -> Any:
    """A schema with what a folder can have from other rows, each by a way of its own."""

    Area, Project, Person, Hold, Folder = (
        here.Area,
        here.Project,
        here.Person,
        here.Hold,
        here.Folder,
    )
    readers, above, below = here.readers, aliased(Folder), Folder.__table__.alias("below")
    return columns_schema(
        {
            "tenant_id": Folder.tenant,
            "title": Folder.title,
            "reader_ids": related(Folder.readers, Person.id),
            "reader_names": related(Folder.readers, Person.name),
            "owner_ids": related(
                Folder, readers.c.person_id, readers.c.folder_id == Folder.id, readers.c.role == "o"
            ),
            "holds": related(Folder.holds, Hold.reason),
            "seen": related(Folder, Hold.reason, Hold.folder_id == Folder.id, Hold.seen > 0),
            "project": related(Folder.project, Project.name),
            "area": related(
                Folder,
                Area.note,
                Area.code == Project.area_code,
                Project.id == Folder.project_id,
            ),
            "above": related(Folder.parent, Folder.title),
            "above_too": related(Folder, above.title, above.id == Folder.parent_id),
            "inside": related(Folder.children, Folder.title),
            "inside_too": related(Folder, below.c.title, below.c.parent_id == Folder.id),
        },
        kind="folder",
    )


def with_links(here: World) -> World:
    """The folder 2 in the project 1 and 4 in that have readers, and what keeps them."""

    with_projects(here)
    db, Folder, Person, Hold = here.db, here.Folder, here.Person, here.Hold
    here.put(*(Person(id=key, name=name) for key, name in ((6, "eve"), (7, "ann"), (8, "bob"))))
    for folder, person, role in ((1, 6, None), (2, 7, "o"), (2, 8, None), (4, 7, None)):
        db.execute(insert(here.readers).values(folder_id=folder, person_id=person, role=role))
    here.put(
        Hold(id=1, folder_id=2),
        Hold(id=2, folder_id=2, reason="tax", seen=1),
        Hold(id=3, folder_id=4),
        Hold(id=4, folder_id=5, reason="tax"),
        Hold(id=5, folder_id=1, reason="none"),
    )
    db.execute(update(here.Area).values(note="cold"))
    # One without a name.
    db.execute(update(Person).where(Person.id == 8).values(name=None))
    for key in (1, 2, 4):
        db.execute(update(Folder).where(Folder.id == key).values(title=f"title {key}"))
    db.commit()
    here.schema = everything(here)
    return here


def as_they_are(here: World) -> dict[str, dict[str, Any]]:
    """What each folder is to the policies, by its key."""

    folders = here.db.scalars(select(here.Folder))
    known = {str(one.id): dict(object_resource(one, here.schema).attributes) for one in folders}
    here.db.rollback()
    here.db.expunge_all()
    return known


def run(here: World, statement: Any, *parameters: Any) -> None:
    here.db.execute(statement, *parameters, execution_options={"synchronize_session": False})


def assign(one: Any, **values: Any) -> None:
    for name, value in values.items() if one is not None else ():
        setattr(one, name, value)


def drop(here: World, kind: Any, key: int) -> None:
    one = here.db.get(kind, key)
    if one is not None:
        here.db.delete(one)


# What an application changes before it deletes the folder 2, and 4 with it: something of what is
# linked to them, in every way in which it can say what.
CHANGED_BEFORE: dict[str, Callable[[World], object]] = {
    "nothing": lambda here: None,
    "the list of a relationship": lambda here: assign(here.db.get(here.Folder, 2), readers=[]),
    "links of a folder": lambda here: run(
        here, delete(here.readers).where(here.readers.c.folder_id == 2)
    ),
    "links of some folders": lambda here: run(
        here, delete(here.readers).where(here.readers.c.folder_id.in_([2, 4]))
    ),
    "links of a person": lambda here: run(
        here, delete(here.readers).where(here.readers.c.person_id == 7)
    ),
    "a link by its key": lambda here: run(
        here,
        delete(here.readers).where(here.readers.c.person_id == 7, here.readers.c.folder_id == 2),
    ),
    "links that a query finds": lambda here: run(
        here,
        delete(here.readers).where(
            here.readers.c.person_id.in_(select(here.Person.id).where(here.Person.name == "ann"))
        ),
    ),
    "links that a text finds": lambda here: run(
        here, delete(here.readers).where(text("person_id = 7"))
    ),
    "all links": lambda here: run(here, delete(here.readers)),
    "a role": lambda here: run(
        here, update(here.readers).where(here.readers.c.folder_id == 2).values(role="o")
    ),
    "a new link": lambda here: run(
        here, insert(here.readers).values(folder_id=4, person_id=8, role="o")
    ),
    "new links in one statement": lambda here: run(
        here,
        insert(here.readers).values(
            [{"folder_id": 4, "person_id": 8}, {"folder_id": 3, "person_id": 8}]
        ),
    ),
    "new links as tuples": lambda here: run(
        here, insert(here.readers).values([(4, 8, None), (3, 8, "o")])
    ),
    "new links without their roles": lambda here: run(
        here, insert(here.readers).values([(4, 8), (3, 8)])
    ),
    "new links by their parameters": lambda here: run(
        here,
        insert(here.readers),
        [{"folder_id": 4, "person_id": 8}, {"folder_id": 3, "person_id": 8}],
    ),
    "links that are moved": lambda here: run(
        here,
        update(here.readers)
        .where(here.readers.c.folder_id == 2, here.readers.c.person_id == 8)
        .values(folder_id=4),
    ),
    "links that are moved in order": lambda here: run(
        here,
        update(here.readers)
        .where(here.readers.c.person_id == 8)
        .ordered_values((here.readers.c.folder_id, 4), (here.readers.c.role, "o")),
    ),
    "links that are moved here": lambda here: run(
        here, update(here.readers).where(here.readers.c.person_id == 6).values(folder_id=4)
    ),
    "links that are moved by parameters": lambda here: here.db.connection().execute(
        update(here.readers).where(
            here.readers.c.folder_id == sa.bindparam("one"), here.readers.c.person_id == 8
        ),
        [{"one": 2, "folder_id": 3}, {"one": 9, "folder_id": 4}],
    ),
    "a person who goes": lambda here: run(here, delete(here.Person).where(here.Person.id == 7)),
    "a person whom the session deletes": lambda here: drop(here, here.Person, 7),
    "a name": lambda here: assign(here.db.get(here.Person, 7), name="new"),
    "a name that one folder has": lambda here: assign(here.db.get(here.Person, 8), name="new"),
    "all names": lambda here: run(here, update(here.Person).values(name="new")),
    "a hold that is over": lambda here: drop(here, here.Hold, 1),
    "a hold of another reason": lambda here: assign(here.db.get(here.Hold, 1), reason="new"),
    "a hold that is moved": lambda here: assign(here.db.get(here.Hold, 1), folder_id=5),
    "a hold that is moved here": lambda here: assign(here.db.get(here.Hold, 4), folder_id=4),
    "a new hold": lambda here: here.db.add(here.Hold(id=9, folder_id=4, reason="new")),
    "a hold that is seen": lambda here: run(here, update(here.Hold).values(seen=1)),
    "holds by a mapped class": lambda here: run(
        here, delete(here.Hold).where(here.Hold.reason == "legal")
    ),
    "a hold of none": lambda here: run(
        here, update(here.Hold).where(here.Hold.id == 1).values(folder_id=None)
    ),
    "holds that are moved, by no key": lambda here: here.db.connection().execute(
        update(here.Hold).where(
            here.Hold.id > sa.bindparam("low"), here.Hold.id < sa.bindparam("high")
        ),
        [{"low": 2, "high": 4, "folder_id": 3}, {"low": 4, "high": 9, "folder_id": 4}],
    ),
    "a hold of null": lambda here: run(
        here, update(here.Hold).where(sa.literal(1) == here.Hold.id).values(folder_id=sa.null())
    ),
    "a new hold of none": lambda here: run(here, insert(here.Hold).values(id=9, reason="new")),
    "the name of the project": lambda here: assign(here.db.get(here.Project, 1), name="new"),
    "another project": lambda here: assign(here.db.get(here.Folder, 2), project_id=2),
    "the note of the area": lambda here: run(here, update(here.Area).values(note="warm")),
    "another area": lambda here: run(
        here, update(here.Project).where(here.Project.id == 1).values(area_code="south")
    ),
    "another code of the area": lambda here: run(
        here, update(here.Area).where(here.Area.id == 1).values(code="east")
    ),
    "the title of what it is in": lambda here: assign(here.db.get(here.Folder, 1), title="new"),
    "another parent": lambda here: assign(here.db.get(here.Folder, 2), parent_id=5),
}


@pytest.mark.parametrize("change", CHANGED_BEFORE.values(), ids=CHANGED_BEFORE)
@pytest.mark.parametrize("by", ["the session", "the database"])
def test_each_is_decided_as_it_was_before_the_block(
    world: Callable[..., World], change: Callable[[World], object], by: str
) -> None:
    here = with_links(world(**(TREES[BY_RULE] if by == "the database" else {})))
    db, Folder, Hold, before = here.db, here.Folder, here.Hold, as_they_are(here)
    assert before["2"]["above"] == "title 1" and before["2"]["above_too"] == ("title 1",)
    assert before["2"]["area"] == ("cold",) and before["2"]["owner_ids"] == (7,)
    for flushes in (True, False):
        trail = Trail()
        with here.write(trail)(db, Folder, 1):
            change(here)
            if flushes:
                db.flush()
            # Which has no rule, so that this has to be done first.
            run(here, delete(Hold).where(Hold.folder_id.in_([2, 4])))
            if by == "the session":
                db.delete(db.get(Folder, 4))
            db.delete(db.get(Folder, 2))
        assert db.scalars(select(Folder.id).order_by(Folder.id)).all() == [1, 3, 5]
        gone = {key: trail.known[key] for key, _, _, state in trail.told if state == "stored"}
        assert gone == {key: before[key] for key in ("2", "4")}
        db.rollback()
        db.expunge_all()


@pytest.mark.parametrize("change", CHANGED_BEFORE.values(), ids=CHANGED_BEFORE)
def test_what_a_savepoint_undoes_was_not_changed(
    world: Callable[..., World], change: Callable[[World], object]
) -> None:
    here, trail = with_links(world(**TREES[BY_RULE])), Trail()
    db, Folder, Hold, before = here.db, here.Folder, here.Hold, as_they_are(here)
    with here.write(trail)(db):
        with suppress(LookupError), db.begin_nested():
            change(here)
            db.flush()
            raise LookupError
        run(here, delete(Hold).where(Hold.folder_id.in_([2, 4])))
        db.delete(db.get(Folder, 2))
    db.commit()
    assert here.stored().keys() == {1, 3, 5} and trail.allowed(2, 4)
    assert trail.known == {key: before[key] for key in ("2", "4")}


def with_another(statement: Any, other: Any) -> Any:
    """A statement that has another one in a WITH, as PostgreSQL can."""

    return statement.where(statement.table.c[0].in_(select(other.cte("others").c[0])))


def add_or_change(here: World, link: dict[str, int]) -> Any:
    """A statement that adds a link, or changes the one that is there."""

    name = here.engine.dialect.name
    if name in {"mysql", "mariadb"}:
        return mysql.insert(here.readers).values(link).on_duplicate_key_update(role="o")
    added = (postgresql if name == "postgresql" else sqlite).insert(here.readers).values(link)
    return added.on_conflict_do_update(index_elements=[*link], set_={"role": "o"})


# What changes something that is linked to folders, and does not say to which.
UNTOLD: dict[str, tuple[str, Callable[[World], object]]] = {
    "a text": (
        "tree_hold",
        lambda here: run(here, text("DELETE FROM tree_hold WHERE folder_id = 4")),
    ),
    "a value that is computed": (
        "tree_hold",
        lambda here: run(
            here,
            update(here.Hold).where(here.Hold.id == 3).values(folder_id=here.Hold.folder_id + 1),
        ),
    ),
    "a value that a query finds": (
        "tree_hold",
        lambda here: run(
            here,
            update(here.Hold)
            .where(here.Hold.id == 3)
            .values(folder_id=select(func.max(here.Folder.id)).scalar_subquery()),
        ),
    ),
    "a text for the driver": (
        "tree_hold",
        lambda here: here.db.connection().exec_driver_sql(
            "DELETE FROM tree_hold WHERE folder_id = 4"
        ),
    ),
    "several at once by no key": (
        "tree_hold",
        lambda here: here.db.connection().execute(
            update(here.Hold).where(
                here.Hold.id > sa.bindparam("low"), here.Hold.id < sa.bindparam("high")
            ),
            [{"low": 2, "high": 4, "reason": "a"}, {"low": 6, "high": 9, "reason": "b"}],
        ),
    ),
    "links that a query adds": (
        "tree_reader",
        lambda here: run(
            here,
            insert(here.readers).from_select(
                ["folder_id", "person_id"],
                select(here.Folder.id, sa.literal(6)).where(here.Folder.id == 4),
            ),
        ),
    ),
    "links with a prefix": (
        "tree_reader",
        lambda here: run(
            here,
            insert(here.readers)
            .prefix_with("OR REPLACE", dialect="sqlite")
            .prefix_with("IGNORE", dialect="mysql")
            .prefix_with("IGNORE", dialect="mariadb")
            .values(folder_id=4, person_id=6),
        ),
    ),
    "links that may be there": (
        "tree_reader",
        lambda here: run(here, add_or_change(here, {"folder_id": 4, "person_id": 6})),
    ),
    "a link by a value that is computed": (
        "tree_reader",
        lambda here: run(
            here, insert(here.readers).values(folder_id=sa.literal(2) + 2, person_id=6)
        ),
    ),
}


@pytest.mark.parametrize(("table", "change"), UNTOLD.values(), ids=UNTOLD)
def test_what_was_linked_to_an_object_that_cannot_be_told_any_more(
    world: Callable[..., World], table: str, change: Callable[[World], object]
) -> None:
    here = with_links(world(**TREES[BY_RULE]))
    db, Folder, Hold = here.db, here.Folder, here.Hold
    before, known = here.stored(), as_they_are(here)
    # The folder 4 goes with 2, and nobody has asked for what is linked to it before that.
    with (
        pytest.raises(RuntimeError, match=rf"changed rows of '{table}', from which .* \(4,\)"),
        here.write()(db, Folder, 2) as folder,
    ):
        change(here)
        run(here, delete(Hold).where(Hold.folder_id.in_([2, 4])))
        db.delete(folder)
    db.commit()
    assert here.stored() == before
    # That matters to none that is not deleted, and to none of which it is known.
    trail = Trail()
    with here.write(trail)(db, Folder, 4) as folder:
        change(here)
        run(here, delete(Hold).where(Hold.folder_id == 4))
        db.delete(folder)
    db.rollback()
    assert trail.allowed(4) and trail.known == {"4": known["4"]}
    # Or what was read of all of them before that.
    trail = Trail()
    with here.write(trail)(db, Folder, 2) as folder:
        run(here, update(Hold).where(Hold.id.in_([1, 3])).values(folder_id=3, reason="", seen=9))
        of_four = here.readers.c.folder_id == 4
        run(here, update(here.readers).where(of_four).values(person_id=8, role="o"))
        change(here)
        run(here, update(Hold).where(Hold.id == 2).values(folder_id=None))
        run(here, update(Hold).where(Hold.id == 3).values(folder_id=None))
        db.delete(folder)
    db.rollback()
    assert trail.allowed(2, 4) and trail.known == {key: known[key] for key in ("2", "4")}
    # Nor to one that was looked at before a savepoint that is undone.
    trail = Trail()
    with here.write(trail)(db):
        with suppress(LookupError), db.begin_nested():
            change(here)
            raise LookupError
        run(here, delete(Hold).where(Hold.folder_id.in_([2, 4])))
        db.delete(db.get(Folder, 2))
    db.rollback()
    assert trail.allowed(2, 4) and trail.known == {key: known[key] for key in ("2", "4")}
    # If nobody has to decide what such statements do, an object is decided as it is after them.
    trail = Trail()
    with here.write(trail, allow_bulk=True)(db):
        change(here)
        run(here, delete(Hold).where(Hold.folder_id == 4))
        db.delete(db.get(Folder, 4))
    db.commit()
    assert here.stored().keys() == {1, 2, 3, 5} and trail.allowed(4)
    now = {"holds": ()} if table == "tree_hold" else {"reader_ids": (6, 7)}
    assert {name: trail.known["4"][name] for name in now} == now


def test_a_value_of_which_nobody_can_tell_whose_it_is(world: Callable[..., World]) -> None:
    """Nothing that is linked may change before one goes that nobody has looked at."""

    here = with_links(world(**TREES[BY_RULE]))
    db, Folder, Hold, Project = here.db, here.Folder, here.Hold, here.Project
    count = select(func.count(Hold.id)).where(Hold.folder_id == Folder.id).correlate_except(Hold)
    Folder.count = column_property(Folder.id * 0 + count.scalar_subquery(), deferred=True)
    either = or_(Hold.folder_id == Folder.id, Hold.id == Folder.project_id)
    there = sa.literal_column("tree_hold.seen") >= 0
    Folder.there = relationship(
        Hold, primaryjoin=sa.and_(Hold.folder_id == Folder.id, there), viewonly=True
    )
    for attribute, name in (
        (Folder.count, "count"),
        (related(Folder, Hold.reason, either), "either"),
        (related(Folder, Hold.reason, Hold.folder_id == Folder.id, text("1 = 1")), "text"),
        (
            related(Folder, Hold.reason, Hold.folder_id == Folder.id, sa.literal_column("1") == 1),
            "number",
        ),
        (related(Folder.holds, Hold.reason, Hold.id.in_(select(Project.id))), "query"),
        (related(Folder.there, Hold.reason), "relationship"),
        # It is about rows that nothing leads to.
        (related(Folder, Hold.reason, Hold.id > Folder.id), "more"),
    ):
        here.schema = columns_schema({"tenant_id": Folder.tenant, name: attribute}, kind="folder")
        for changes in (True, False):
            trail, expected = Trail(), nullcontext()
            if changes:
                expected = pytest.raises(RuntimeError, match=f"from which '{name}' is read, before")
            with expected, here.write(trail)(db, Folder, 1):
                if changes:
                    run(here, update(Hold).where(Hold.id == 4).values(reason="new", folder_id=3))
                db.delete(db.get(Folder, 5))
                run(here, update(Hold).where(Hold.folder_id == 5).values(folder_id=None))
            assert changes or trail.told[-1] == ("5", True, "roles", "stored")
            db.rollback()


def test_a_value_that_is_there_twice(world: Callable[..., World]) -> None:
    """As for a list or a view of one object, that is an error of the schema."""

    here = with_links(world(**TREES[BY_RULE]))
    db, Folder, Hold = here.db, here.Folder, here.Hold
    Folder.hold = relationship(Hold, uselist=False, viewonly=True)
    here.schema = columns_schema(
        {"tenant_id": Folder.tenant, "hold": related(Folder.hold, Hold.reason)}, kind="folder"
    )
    twice = "'hold' is the value of one related row, and there are several"
    unknown = "changed rows of 'tree_hold', from which 'hold' is read"
    for error, message, values in (
        (ValueError, twice, {}),
        # This is not what the value is.
        (ValueError, twice, {"seen": 1}),
        (RuntimeError, unknown, {"reason": "new"}),
    ):
        with pytest.raises(error, match=message), here.write()(db):
            if values:
                run(here, update(Hold).where(Hold.folder_id.in_([2, 4])).values(**values))
            db.delete(db.get(Folder, 2))
        db.rollback()
    run(here, delete(Hold).where(Hold.id == 1))
    db.commit()
    trail = Trail()
    with here.write(trail)(db):
        run(here, delete(Hold).where(Hold.folder_id.in_([2, 4])))
        db.delete(db.get(Folder, 2))
    db.commit()
    assert {key: known["hold"] for key, known in trail.known.items()} == {"2": "tax", "4": "legal"}


# -- Blocks and savepoints --------------------------------------------------------------------


def test_what_a_savepoint_keeps_and_what_it_undoes(world: Callable[..., World]) -> None:
    here = with_projects(world(**TREES[BY_RULE]))
    db, Folder, Project = here.db, here.Folder, here.Project
    trail = Trail()
    with here.write(trail)(db):
        for undoes in (True, False):
            with suppress(LookupError), db.begin_nested():
                db.delete(db.get(Folder, 2))
                if undoes:
                    run(here, delete(Project).where(Project.id == 2))
                db.flush()
                if undoes:
                    raise LookupError
    db.commit()
    assert here.stored().keys() == {1, 3, 5} and trail.allowed(2, 4)
    # Nothing is left of one that may not go, if that is undone.
    here.put(Folder(id=6, tenant="globex", project_id=2))
    trail = Trail()
    with here.write(trail)(db):
        with suppress(LookupError), db.begin_nested():
            run(here, delete(Project).where(Project.id == 2))
            raise LookupError
        db.delete(db.get(Folder, 5))
    db.commit()
    assert here.stored().keys() == {1, 3, 6} and trail.allowed(5)


def test_what_a_savepoint_undoes_did_not_happen(
    world: Callable[..., World], cases: Session
) -> None:
    here, trail = with_projects(world(**TREES[BY_RULE])), Trail()
    db, Folder, before = here.db, here.Folder, here.stored()
    with here.write(trail, action=UPDATE, deletes=False)(db, Folder, 5) as folder:
        for act in (
            lambda: db.add(Folder(id=9)),
            lambda: db.delete(db.get(Folder, 3)),
            lambda: assign(db.get(Folder, 3), title="new"),
            lambda: assign(folder, id=9),
        ):
            with suppress(LookupError), db.begin_nested():
                act()
                db.flush()
                raise LookupError
        folder.title = "new"
        # One that has the key which the folder had for a while is another one.
        with here.write()(db):
            db.add(Folder(id=9, tenant="acme", title="other"))
    db.commit()
    assert here.stored() == {
        **before,
        5: ("acme", "new", None, 2),
        9: ("acme", "other", None, None),
    }
    assert trail.told == [("5", True, "roles", "written")]
    # An inner block can still change what the outer one was about to delete.
    with here.write()(db):
        with suppress(LookupError), db.begin_nested():
            db.delete(db.get(Folder, 3))
            db.flush()
            raise LookupError
        with here.write(action=UPDATE, deletes=False)(db, Folder, 3) as folder:
            folder.title = "newer"
    db.commit()
    assert here.stored()[3] == ("acme", "newer", 1, None)

    # What only the session knows to have changed, and keys that the database has changed.
    db, papers = cases, Paper.__table__
    sheets = columns_schema({"tenant_id": Sheet.tenant}, kind="sheet")
    db.add_all([Sheet(paper_id=paper, nr=1) for paper in (1, 3)])
    db.commit()
    told: list[Any] = []

    class Changes:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            told.append((request.resource.identifier, request.action_attributes.get("changed")))

    engine = AuthorizationEngine([RolePolicy({"editor"})], audit_sink=Changes())
    write = GuardedWrite(engine, ANN, DELETE, sheets, deletes=True)
    with write(db, Sheet, (1, 1)) as sheet:
        other = db.get(Sheet, (3, 1))
        for tenant in ("globex", "acme"):
            other.tenant = tenant
            db.flush()
        with suppress(LookupError), db.begin_nested():
            assign(sheet, body="new", writes=5)
            assign(other, body="new", writes=5)
            db.flush()
            raise LookupError
        sheet.tenant = "globex"
    assert told == [('["1", "1"]', ("tenant_id",))]
    db.rollback()
    for names in ((), (Sheet, (3, 1))):
        trail = Trail()
        with deleting(sheets, trail)(db, *names):
            with suppress(LookupError), db.begin_nested():
                db.execute(update(papers).where(papers.c.id == 3).values(id=9))
                raise LookupError
            db.delete(db.get(Sheet, (3, 1)))
        assert trail.allowed('["3", "1"]')
        db.rollback()


def test_a_block_that_is_over_decides_nothing(world: Callable[..., World]) -> None:
    here, trail = with_projects(world(**TREES[BY_RULE])), Trail()
    db, Folder, Project = here.db, here.Folder, here.Project
    with here.write(action=UPDATE, deletes=False)(db, Folder, 5) as folder:
        folder.title = "new"
        db.commit()
        with here.write(trail)(db):
            run(here, delete(Project).where(Project.id == 2))
    db.commit()
    assert here.stored().keys() == {1, 2, 3, 4} and trail.allowed(5)


def test_a_block_in_a_block(world: Callable[..., World]) -> None:
    here = with_projects(world(**TREES[BY_RULE]))
    db, Folder, Project, before = here.db, here.Folder, here.Project, here.stored()
    outer, inner = Trail(), Trail()
    with here.write(outer, action=UPDATE, deletes=False)(db, Folder, 1) as folder:
        folder.title = "new"
        with here.write(inner)(db):
            run(here, delete(Project).where(Project.id == 1))
    db.commit()
    assert here.stored() == {1: ("acme", "new", None, None), 3: before[3], 5: before[5]}
    assert outer.told == [("1", True, "roles", "written")] and inner.allowed(2, 4)
    # The object of the outer block may not go with those of the inner one.
    for names in ((), (Folder, 1)):
        with pytest.raises(AuthorizationDenied) as refused:
            with here.write(action=UPDATE, deletes=False)(db, Folder, 5) as folder:
                with here.write()(db, *names):
                    run(here, delete(Project).where(Project.id == 2))
        db.commit()
        assert refused.value.decision.policy == UNDECIDED and 5 in here.stored()
    # And an inner one that may not delete says so for both.
    with pytest.raises(AuthorizationDenied) as refused:
        with here.write()(db, Folder, 1), here.write(action=UPDATE, deletes=False)(db, Folder, 3):
            run(here, delete(Project).where(Project.id == 2))
    db.commit()
    assert refused.value.decision.policy == UNDECIDED and 5 in here.stored()


def test_a_statement_after_the_decision(world: Callable[..., World]) -> None:
    here = with_projects(world(**TREES[BY_RULE]))
    db, Folder, Project, before = here.db, here.Folder, here.Project, here.stored()

    def send(session: Session) -> None:
        session.execute(delete(Project).where(Project.id == 2))

    event.listen(db, "before_commit", send)
    for names, what in (((Folder, 1), "the object"), ((), "rows of 'tree_folder'")):
        with (
            pytest.raises(RuntimeError, match=f"'tree_project' after .*, and may change {what}. "),
            here.write()(db, *names),
        ):
            pass
        db.rollback()
    event.remove(db, "before_commit", send)
    assert here.stored() == before

    # What the session stores then is decided, too, with all that goes with it.
    def drop_the_project(session: Session) -> None:
        drop(here, Project, 2)

    for tenant in ("globex", "acme"):
        run(here, update(Folder).where(Folder.id == 5).values(tenant=tenant))
        db.commit()
        event.listen(db, "before_commit", drop_the_project)
        trail, is_allowed = Trail(), tenant == "acme"
        with nullcontext() if is_allowed else pytest.raises(AuthorizationDenied):
            with here.write(trail)(db, Folder, 1) as folder:
                folder.title = "new"
                db.commit()
        event.remove(db, "before_commit", drop_the_project)
        db.rollback()
        assert trail.told[-1] == (
            ("5", True, "roles", "stored")
            if is_allowed
            else ("5", False, "tenant_boundary", "stored")
        )
        assert (5 in here.stored()) != is_allowed


def test_a_text_that_a_hook_sends_while_the_session_deletes(world: Callable[..., World]) -> None:
    here, trail = with_links(world(cascade="all, delete-orphan")), Trail()
    db, Folder, known = here.db, here.Folder, as_they_are(here)

    @event.listens_for(Folder, "before_delete")
    def release(_: object, connection: Any, folder: Any) -> None:
        free = "UPDATE tree_hold SET folder_id = NULL WHERE folder_id = "
        if folder.id == 2:
            connection.execute(text(f"{free}:key"), {"key": folder.id})
        else:
            connection.exec_driver_sql(f"{free}{folder.id}")

    with here.write(trail)(db):
        db.delete(db.get(Folder, 2))
    db.commit()
    assert here.stored().keys() == {1, 3, 5} and trail.allowed(2, 4)
    assert trail.known == {key: known[key] for key in ("2", "4")}


def test_a_text_that_a_hook_sends_before_all_else(world: Callable[..., World]) -> None:
    """What the session will delete is looked at before that."""

    here = with_links(world())
    db, Folder, Hold, known = here.db, here.Folder, here.Hold, as_they_are(here)
    assert known["5"]["holds"] == ("tax",)
    for sends in (
        lambda connection, sql: connection.execute(text(sql)),
        lambda connection, sql: connection.exec_driver_sql(sql),
    ):

        def release(_: object, connection: Any, hold: Any, sends: Any = sends) -> None:
            sends(connection, "UPDATE tree_hold SET reason = 'none', seen = 9")

        event.listen(Hold, "before_delete", release)
        trail = Trail()
        with here.write(trail)(db):
            for one in (db.get(Folder, 5), db.get(Hold, 4)):
                db.delete(one)
        event.remove(Hold, "before_delete", release)
        assert trail.allowed(5) and trail.known == {"5": known["5"]}
        assert db.scalar(select(Hold.seen).where(Hold.id == 1)) == 9
        db.rollback()


@pytest.mark.parametrize("rules", TREES.values(), ids=TREES)
def test_a_text_that_an_application_sends_before_a_flush(
    world: Callable[..., World], rules: dict[str, Any]
) -> None:
    """The session does not know then what it will delete."""

    here, trail = world(**rules), Trail()
    here.tree()
    here.put(here.Area(id=1, code="north"))
    db, Folder = here.db, here.Folder

    def note(session: Session, *_: object) -> None:
        session.execute(text("UPDATE tree_area SET note = 'x'"))
        session.connection().exec_driver_sql("DELETE FROM tree_hold WHERE id = 5")

    event.listen(db, "before_flush", note)
    with here.write(trail)(db):
        db.delete(db.get(Folder, 1))
    event.remove(db, "before_flush", note)
    db.commit()
    assert here.stored().keys() == {5} and trail.allowed(1, 2, 3, 4)
    assert db.scalars(select(here.Area.note)).all() == ["x"]


def test_another_object_gets_another_key(
    world: Callable[..., World], caplog: pytest.LogCaptureFixture
) -> None:
    here = world()
    here.tree()
    db, Folder, before = here.db, here.Folder, here.stored()
    for names in ((), (Folder, 1)):
        caplog.clear()
        with pytest.raises(AuthorizationDenied) as refused, here.write()(db, *names):
            db.get(Folder, 5).id = 9
        db.commit()
        assert refused.value.decision.policy == UNDECIDED and here.stored() == before
        # It is told by the key that it would have now.
        assert "has changed the Folder object (9,)" in caplog.text


def test_more_objects_than_a_block_decides(
    world: Callable[..., World], monkeypatch: pytest.MonkeyPatch
) -> None:
    here = with_projects(world(**TREES[BY_RULE]))
    db, Folder, Project = here.db, here.Folder, here.Project
    here.put(*(Folder(id=key, parent_id=5) for key in range(10, 20)))
    here.put(*(Project(id=key, area_code="south") for key in range(10, 20)))
    before = here.stored()
    acts: list[Callable[[], object]] = [
        lambda: db.delete(db.get(Folder, 5)),
        lambda: run(here, delete(Project).where(Project.id == 2)),
        # The rows that the statement names count as well, also if no folder goes with them.
        lambda: run(here, delete(Project).where(Project.id.in_(range(2, 30)))),
        lambda: run(here, delete(Project).where(Project.id.in_(range(3, 30)))),
    ]
    for most, limited, too_many in (
        (9, [_sqlalchemy_objects, _sqlalchemy_rules, _sqlalchemy_writes], acts),
        # The folder 5 is one of them.
        (10, [_sqlalchemy_writes], acts[:3]),
        (9, [_sqlalchemy_rules], acts),
    ):
        with monkeypatch.context() as patched:
            for module in limited:
                patched.setattr(module, "_MOST_ROWS", most)
            for act in too_many:
                with (
                    pytest.raises(RuntimeError, match=r"More than \d+ other objects would be"),
                    here.write()(db),
                ):
                    act()
                db.commit()
                assert here.stored() == before
    # As many as that are not too many.
    for module in (_sqlalchemy_objects, _sqlalchemy_rules, _sqlalchemy_writes):
        monkeypatch.setattr(module, "_MOST_ROWS", 10)
    with here.write()(db):
        run(here, delete(Project).where(Project.id.in_([3, *range(10, 19)])))
    assert db.scalars(select(Project.id).order_by(Project.id)).all() == [1, 2, 19]
    db.rollback()
    trail = Trail()
    with here.write(trail)(db, Folder, 5) as folder:
        db.delete(folder)
    db.commit()
    assert trail.allowed(5, *range(10, 20))


def test_what_is_linked_to_an_object_is_read_once(world: Callable[..., World]) -> None:
    here, trail, sent = with_links(world()), Trail(), list[str]()
    db, Folder, readers, known = here.db, here.Folder, here.readers, as_they_are(here)
    names = {"tenant_id": Folder.tenant, "reader_ids": related(Folder.readers, here.Person.id)}
    here.schema = columns_schema(names, kind="folder")
    db.expire_all()
    event.listen(here.engine, "before_cursor_execute", lambda *told: sent.append(told[2]))
    with here.write(trail)(db, Folder, 4) as folder:
        for _ in range(2):
            assert len([text for text in sent if "tree_person" in text]) == 1
            run(here, delete(readers).where(readers.c.folder_id == 4))
        assert len([text for text in sent if "tree_person" in text]) == 1
        db.delete(folder)
    db.rollback()
    assert trail.allowed(4)
    assert trail.known["4"] == {name: known["4"][name] for name in names}


def test_many_objects_take_as_many_queries_as_a_few(world: Callable[..., World]) -> None:
    here = with_links(world(**TREES[BY_RULE]))
    db, Folder, sent = here.db, here.Folder, list[str]()
    event.listen(here.engine, "before_cursor_execute", lambda *told: sent.append(told[2]))
    counts = []
    for count in (3, 60):
        here.put(*(Folder(id=100 + key, parent_id=3) for key in range(count)))
        trail = Trail()
        sent.clear()
        with here.write(trail)(db, Folder, 3) as folder:
            db.delete(folder)
        counts.append(len(sent))
        assert trail.allowed(3, *(100 + key for key in range(count)))
        db.rollback()
        db.expunge_all()
        run(here, delete(Folder).where(Folder.id >= 100))
        db.commit()
    assert counts[0] == counts[1]


# -- Classes and tables -----------------------------------------------------------------------


def test_a_schema_that_names_columns_of_a_table(world: Callable[..., World]) -> None:
    """It does not say which class the rows are of, which an object of the block does."""

    here = with_projects(world(**TREES[BY_RULE]))
    db, Folder, Project = here.db, here.Folder, here.Project
    here.schema = columns_schema({"tenant_id": Folder.__table__.c.tenant}, kind="folder")
    with (
        pytest.raises(RuntimeError, match="does not say which class they are of"),
        here.write()(db),
    ):
        run(here, delete(Project).where(Project.id == 1))
    db.commit()
    for names in ((), (Folder, 1)):
        trail = Trail()
        with here.write(trail)(db, *names):
            db.delete(db.get(Folder, 2))
            db.flush()
            run(here, delete(Project).where(Project.id == 2))
        assert [one for one in sorted(trail.told) if one[3] == "stored"] == [
            (key, True, "roles", "stored") for key in ("2", "4", "5")
        ]
        db.rollback()
    # Nor whose value one of other rows is, so that nothing may be changed there before that.
    folders, links = Folder.__table__, here.readers
    here.schema = columns_schema(
        {
            "tenant_id": folders.c.tenant,
            "reader_ids": related(folders, links.c.person_id, links.c.folder_id == folders.c.id),
        },
        kind="folder",
    )
    here.put(here.Person(id=7))
    db.execute(insert(links).values(folder_id=2, person_id=7))
    db.commit()
    for names in ((), (Folder, 1)):
        expected = nullcontext() if names else pytest.raises(RuntimeError, match="'reader_ids' is")
        trail = Trail()
        with expected, here.write(trail)(db, *names):
            run(here, delete(links).where(links.c.folder_id == 2))
            db.delete(db.get(Folder, 2))
        assert not names or trail.known["2"] == {"tenant_id": "acme", "reader_ids": (7,)}
        db.rollback()


def test_rows_in_another_database(world: Callable[..., World]) -> None:
    here = with_projects(world(**TREES[BY_RULE]))
    if here.engine.dialect.name != "sqlite":
        pytest.skip("SQLite has another one at hand")
    Folder, Project, Hold = here.Folder, here.Project, here.Hold
    other = an_engine("sqlite://")
    here.metadata.create_all(other)
    here.schema = columns_schema(
        {"tenant_id": Folder.tenant, "holds": related(Folder.holds, Hold.reason)}, kind="folder"
    )
    with Session(here.engine, binds={Project: other}) as db:
        db.add(Project(id=1))
        db.commit()
        for names in ((), (Folder, 1)):
            with (
                pytest.raises(RuntimeError, match="'tree_project' in another connection than"),
                here.write()(db, *names),
            ):
                db.delete(db.get(Project, 1))
            db.rollback()
        # What is linked to a folder is not looked for there either.
        away = {"bind_arguments": {"bind": other}}
        with (
            pytest.raises(RuntimeError, match="changed rows of 'tree_hold', from which 'holds' is"),
            here.write()(db),
        ):
            db.execute(delete(Hold.__table__).where(Hold.__table__.c.id == 1), **away)
            db.delete(db.get(Folder, 4))
        db.rollback()
        with here.write(allow_bulk=True)(db, Folder, 1):
            db.delete(db.get(Project, 1))
        db.commit()
    other.dispose()
    assert here.stored().keys() == {1, 2, 3, 4, 5}


class Cased(DeclarativeBase):
    pass


OLD = text("old > 0")


class Case(Cased):
    __tablename__ = "case_case"
    __table_args__ = (
        Index("case_code", "code", unique=True),
        # These do not say that there is one row at most with a value.
        Index("case_old", "old", unique=True, sqlite_where=OLD, postgresql_where=OLD),
        Index("case_nick", func.lower(text("nick")), unique=True).ddl_if(
            dialect=("sqlite", "postgresql", "mysql")
        ),
        Index("case_loud", text("upper(nick)"), unique=True).ddl_if(
            dialect=("sqlite", "postgresql")
        ),
    )

    id = mapped_column(Integer, primary_key=True, autoincrement=False, default=77)
    code = mapped_column(String(20), nullable=True)
    old = mapped_column(Integer, nullable=True)
    nick = mapped_column(String(20), nullable=True)


# Who has seen a paper in which case. It has no key.
sights = Table(
    "case_sight",
    Cased.metadata,
    Column("paper_id", ForeignKey("case_paper.id", ondelete="CASCADE")),
    Column("case_id", ForeignKey("case_case.id", ondelete="CASCADE")),
)


class Paper(Cased):
    """Of three kinds. A report has a row in another table, and a memo has none of its own."""

    __tablename__ = "case_paper"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    tenant = mapped_column(String(20), default="acme")
    kind = mapped_column(String(20))
    case_id = mapped_column(ForeignKey("case_case.id", ondelete="CASCADE"), nullable=True)
    case = relationship(Case)
    seen_in = relationship(Case, secondary=sights, passive_deletes=True)
    __mapper_args__ = {"polymorphic_on": kind, "polymorphic_identity": "paper"}


class Memo(Paper):
    __mapper_args__ = {"polymorphic_identity": "memo"}


Case.memos = relationship(Memo, viewonly=True)


class Report(Paper):
    __tablename__ = "case_report"

    id = mapped_column(ForeignKey("case_paper.id", ondelete="CASCADE"), primary_key=True)
    court = mapped_column(String(20), default="low")
    # What goes with it is not the whole object.
    by_id = mapped_column(ForeignKey("case_case.id", ondelete="CASCADE"), nullable=True)
    __mapper_args__ = {"polymorphic_identity": "report", "inherit_condition": id == Paper.id}


class Sheet(Cased):
    """A part of a paper, by a key of two columns, and parts of that."""

    __tablename__ = "case_sheet"
    __table_args__ = (
        ForeignKeyConstraint(
            ["paper_id", "up"], ["case_sheet.paper_id", "case_sheet.nr"], ondelete="CASCADE"
        ),
    )

    paper_id = mapped_column(
        ForeignKey("case_paper.id", ondelete="CASCADE", onupdate="CASCADE"), primary_key=True
    )
    nr = mapped_column(Integer, primary_key=True, autoincrement=False)
    up = mapped_column(Integer, nullable=True)
    tenant = mapped_column(String(20), default="acme")
    # Of these only the session knows whether the code has changed them.
    body = mapped_column(String(20), default="", deferred=True)
    writes = mapped_column(Integer, default=0, onupdate=1)
    notes = relationship("SheetNote", passive_deletes=True)


class SheetNote(Cased):
    __tablename__ = "case_note"
    __table_args__ = (
        ForeignKeyConstraint(
            ["paper_id", "nr"],
            ["case_sheet.paper_id", "case_sheet.nr"],
            ondelete="CASCADE",
            onupdate="CASCADE",
        ),
    )

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    paper_id = mapped_column(Integer)
    nr = mapped_column(Integer, default=3)
    text = mapped_column(String(20), default="")


@pytest.fixture
def cases(sqlalchemy_url: str) -> Iterator[Session]:
    """In the case 1 the memo 1, the report 2 and the paper 3, and by it the report 4."""

    engine = an_engine(sqlalchemy_url)
    Cased.metadata.drop_all(engine)
    Cased.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all([Case(id=1), Case(id=2)])
        session.flush()
        session.add_all([Memo(id=1, case_id=1), Report(id=2, case_id=1), Paper(id=3, case_id=1)])
        session.add(Report(id=4, by_id=1))
        session.commit()
        yield session
    Cased.metadata.drop_all(engine)
    engine.dispose()


def deleting(schema: Any, trail: Trail | None = None, **options: Any) -> GuardedWrite:
    engine = AuthorizationEngine(
        [TenantBoundaryPolicy(), RolePolicy({"editor"}, name="roles")], audit_sink=trail
    )
    return GuardedWrite(engine, ANN, DELETE, schema, deletes=True, **options)


def test_objects_of_the_subclasses_of_a_class(
    cases: Session, caplog: pytest.LogCaptureFixture
) -> None:
    db, trail = cases, Trail()
    papers = columns_schema({"tenant_id": Paper.tenant}, kind="paper")
    # Columns do not say of which class the objects are, but the one that is named does.
    columns = columns_schema({"tenant_id": Paper.__table__.c.tenant}, kind="paper")
    gone = delete(Case).where(Case.id == 1)
    # The report 4 would lose the row that makes it one, and still be a paper.
    for schema, names in (
        (papers, ()),
        (papers, (Report, 4)),
        (columns, (Report, 4)),
        (columns, (Paper, 3)),
    ):
        caplog.clear()
        with pytest.raises(AuthorizationDenied) as refused, deleting(schema)(db, *names):
            db.execute(gone)
        db.rollback()
        assert refused.value.decision.policy == UNDECIDED
        assert "has changed the Report object (4,)" in caplog.text
    db.execute(update(Report.__table__).values(by_id=None))
    db.commit()
    # One of a kind that no class is for is still one of them.
    db.execute(insert(Paper.__table__).values(id=9, kind="other", tenant="acme", case_id=1))
    with deleting(papers, trail)(db):
        db.execute(gone)
    assert trail.allowed(1, 2, 3, 9) and db.scalars(select(Paper.__table__.c.id)).all() == [4]


@pytest.mark.parametrize("one", [Memo, Report], ids=["in the same table", "with one of its own"])
def test_a_schema_that_is_about_one_of_the_classes(
    cases: Session, caplog: pytest.LogCaptureFixture, one: Any
) -> None:
    db, key, trail = cases, 1 if one is Memo else 2, Trail()
    db.execute(update(Report.__table__).values(by_id=None))
    db.commit()
    attributes = {"tenant_id": one.tenant}
    if one is Report:
        attributes["court"] = Report.court
    schema = columns_schema(attributes, kind=one.__name__.lower())
    # Papers of other classes go as well, and nobody can say what they are to the policies.
    with pytest.raises(AuthorizationDenied) as refused, deleting(schema)(db):
        db.execute(delete(Case).where(Case.id == 1))
    assert refused.value.decision.policy == UNDECIDED
    assert "has removed the " in caplog.text and "by the rule of a foreign key" in caplog.text
    assert "The schema does not describe it, but its table" in caplog.text
    db.rollback()
    with deleting(schema, trail, allow_bulk=True)(db):
        db.execute(delete(Case).where(Case.id == 1))
    assert trail.told == [] and db.scalars(select(Paper.id)).all() == [4]
    db.rollback()
    # That is so for the session, too.
    caplog.clear()
    with pytest.raises(AuthorizationDenied) as refused, deleting(schema)(db):
        db.delete(db.get(Paper, 3))
    assert refused.value.decision.policy == UNDECIDED
    assert "has removed the Paper object (3,)" in caplog.text and "not describe it" in caplog.text
    db.rollback()
    # If they are in no case, they stay.
    db.execute(update(Paper).where(Paper.id != key).values(case_id=None))
    db.commit()
    with deleting(schema, trail)(db):
        db.execute(delete(Case).where(Case.id == 1))
    db.commit()
    assert trail.allowed(key)
    assert db.scalars(select(Paper.id).order_by(Paper.id)).all() == sorted({1, 2, 3, 4} - {key})


def test_papers_that_a_database_does_not_delete(cases: Session) -> None:
    """Though the classes say so, and the schema does not describe all of them."""

    db, engine = cases, cases.get_bind()
    if engine.dialect.name != "sqlite":
        pytest.skip("only SQLite can leave them out")
    connection = engine.raw_connection()
    connection.driver_connection.execute("PRAGMA foreign_keys=OFF")
    connection.close()
    schema, trail = (
        columns_schema({"tenant_id": Report.tenant, "court": Report.court}, kind="report"),
        Trail(),
    )
    with deleting(schema, trail)(db):
        db.execute(delete(Case).where(Case.id == 1))
    assert trail.told == [] and len(db.scalars(select(Paper.id)).all()) == 4
    db.rollback()
    with pytest.raises(AuthorizationDenied) as refused, deleting(schema)(db):
        db.execute(delete(Case).where(Case.id == 2))
        db.execute(delete(Case).where(Case.id == 1))
        db.get(Paper, 3).tenant = "globex"
    assert refused.value.decision.policy == UNDECIDED


def test_values_of_rows_that_share_a_table_with_others(cases: Session) -> None:
    """A memo that is no memo any more is none of a case, by a relationship or by a condition."""

    db, papers = cases, Paper.__table__
    engine = AuthorizationEngine(
        [RolePolicy({"editor"}, name="roles")], audit_sink=(trail := Trail())
    )
    for memos in (related(Case.memos, Memo.id), related(Case, Memo.id, Memo.case_id == Case.id)):
        schema = columns_schema({"memo_ids": memos}, kind="case")
        with GuardedWrite(engine, ANN, DELETE, schema, deletes=True)(db):
            db.execute(update(papers).where(papers.c.id == 1).values(kind="paper"))
            db.delete(db.get(Case, 1))
        assert trail.known.pop("1") == {"memo_ids": (1,)}
        db.rollback()


def test_a_schema_that_reads_only_what_a_subclass_adds(cases: Session) -> None:
    """The papers that are no reports have nothing there, so it is not about them."""

    db, trail, reports = cases, Trail(), Report.__table__
    db.execute(update(reports).values(by_id=None))
    db.commit()
    courts = columns_schema({"court": reports.c.court}, kind="report", identifier=reports.c.id)
    engine = AuthorizationEngine([RolePolicy({"editor"}, name="roles")], audit_sink=trail)
    # Columns do not say of which class the objects are, but the one that is named does.
    with GuardedWrite(engine, ANN, DELETE, courts, deletes=True)(db, Report, 4):
        db.execute(delete(Case).where(Case.id == 1))
    db.commit()
    assert trail.known.keys() == {"2", "4"} and trail.known["2"] == {"court": "low"}
    assert db.scalars(select(Paper.id)).all() == [4]


def test_a_table_of_which_an_inner_block_knows_nothing(
    cases: Session, caplog: pytest.LogCaptureFixture
) -> None:
    """The outer one still answers for that, and the inner one for what both are about."""

    db, trail, gone = cases, Trail(), delete(Case).where(Case.id == 1)
    reports = columns_schema({"tenant_id": Report.tenant, "court": Report.court}, kind="report")
    papers = columns_schema({"tenant_id": Paper.__table__.c.tenant}, kind="paper")
    with (
        pytest.raises(AuthorizationDenied) as refused,
        deleting(reports)(db),
        deleting(papers, allow_bulk=True)(db),
    ):
        db.execute(gone)
    db.rollback()
    assert refused.value.decision.policy == UNDECIDED
    assert "has changed the Report object (4,)" in caplog.text
    db.execute(update(Report.__table__).values(by_id=None))
    db.commit()
    # The report 2 is one of the papers, of which nobody has to decide what the statement does.
    with deleting(reports, trail)(db), deleting(papers, allow_bulk=True)(db):
        db.execute(gone)
    db.commit()
    assert trail.told == [] and db.scalars(select(Paper.id)).all() == [4]


def test_keys_of_more_than_one_column(cases: Session) -> None:
    db, trail = cases, Trail()
    sheets = columns_schema(
        {"tenant_id": Sheet.tenant, "notes": related(Sheet.notes, SheetNote.text)}, kind="sheet"
    )
    parents = {1: None, 2: 1, 3: 2}
    for paper in (1, 2):
        for nr, up in parents.items():
            db.add(Sheet(paper_id=paper, nr=nr, up=up))
            db.flush()
        db.add(SheetNote(id=paper, paper_id=paper, nr=3, text=f"note {paper}"))
        db.add(SheetNote(id=paper + 2, paper_id=paper, nr=2, text="other"))
    db.commit()
    keys, there = [f'["1", "{nr}"]' for nr in parents], Sheet.__table__.c
    notes = dict(zip(keys, [(), ("other",), ("note 1",)], strict=True))
    for act in (
        lambda: db.execute(delete(Paper.__table__).where(Paper.__table__.c.id == 1)),
        lambda: db.delete(db.get(Sheet, (1, 1))),
    ):
        act()
        db.flush()
        # MySQL 9.7.4 leaves some of them, and those that are to go with another sheet.
        left = [f'["1", "{nr}"]' for nr in db.scalars(select(there.nr).where(there.paper_id == 1))]
        db.rollback()
        assert left == [] or db.get_bind().dialect.name == "mysql"
        trail = Trail()
        with deleting(sheets, trail)(db):
            db.execute(delete(SheetNote).where(SheetNote.id.in_([1, 2])))
            act()
        gone = [key for key in keys if key not in left]
        assert gone and trail.allowed(*gone)
        assert {key: trail.known[key]["notes"] for key in gone} == {key: notes[key] for key in gone}
        assert db.scalar(select(func.count()).select_from(Sheet)) == 3 + len(left)
        db.rollback()
    # A note that does not say to which sheet it belongs gets that by itself.
    with (
        pytest.raises(RuntimeError, match="changed rows of 'case_note', from which 'notes' is"),
        deleting(sheets)(db),
    ):
        db.execute(insert(SheetNote).values(id=9, paper_id=1))
        db.delete(db.get(Sheet, (1, 3)))
    db.rollback()
    db.execute(update(Sheet).where(Sheet.paper_id == 1, Sheet.nr == 2).values(tenant="globex"))
    db.commit()
    trail = Trail()
    expected = nullcontext() if keys[1] in left else pytest.raises(AuthorizationDenied)
    with expected, deleting(sheets, trail)(db, Sheet, (1, 1)) as sheet:
        db.delete(sheet)
    assert trail.told[0] == (
        (keys[0], True, "roles", "stored")
        if keys[1] in left
        else (keys[1], False, "tenant_boundary", "stored")
    )
    db.rollback()


def test_keys_that_the_database_changes_by_a_rule(
    cases: Session, caplog: pytest.LogCaptureFixture
) -> None:
    db, papers = cases, Paper.__table__
    sheets = columns_schema({"tenant_id": Sheet.tenant}, kind="sheet")
    db.add_all([Sheet(paper_id=3, nr=1), Sheet(paper_id=1, nr=1)])
    db.commit()

    def rename(old: int, new: int) -> None:
        db.execute(update(papers).where(papers.c.id == old).values(id=new))

    for names in ((Sheet, (3, 1)), (), (Sheet, (1, 1))):
        caplog.clear()
        with pytest.raises(AuthorizationDenied) as refused, deleting(sheets)(db, *names):
            rename(3, 9)
        db.rollback()
        assert refused.value.decision.policy == UNDECIDED
        assert "has changed the Sheet object (3, 1)" in caplog.text
        assert "by the rule of a foreign key" in caplog.text
        with deleting(sheets)(db, *names):
            with suppress(LookupError), db.begin_nested():
                rename(3, 9)
                raise LookupError
        db.commit()


def test_what_only_the_session_knows_to_have_changed(
    cases: Session, caplog: pytest.LogCaptureFixture
) -> None:
    """Of an object that is deleted after that it does not matter."""

    db, sheets = cases, columns_schema({"tenant_id": Sheet.tenant}, kind="sheet")
    db.add_all([Sheet(paper_id=1, nr=nr) for nr in (1, 2)])
    db.commit()
    for values in ({"body": "new"}, {"writes": 5}, {"body": "new", "tenant": "globex"}):
        for deletes in (True, False):
            trail, expected = Trail(), nullcontext()
            if not deletes:
                expected = pytest.raises(AuthorizationDenied)
            with expected, deleting(sheets, trail)(db, Sheet, (1, 1)):
                sheet = db.get(Sheet, (1, 2))
                assign(sheet, **values)
                db.flush()
                with suppress(LookupError), db.begin_nested():
                    assign(sheet, body="other", writes=7)
                    raise LookupError
                if deletes:
                    db.delete(sheet)
            assert (trail.told[-1][1:] == (True, "roles", "stored")) == deletes
            db.rollback()
        assert "has changed the Sheet object (1, 2)" in caplog.text
        with deleting(sheets)(db, Sheet, (1, 1)):
            with suppress(LookupError), db.begin_nested():
                assign(db.get(Sheet, (1, 2)), **values)
                db.flush()
                raise LookupError
        db.rollback()


def test_rows_that_a_statement_names_by_another_key(cases: Session) -> None:
    db, papers = cases, columns_schema({"tenant_id": Paper.tenant}, kind="paper")
    db.execute(update(Report.__table__).values(by_id=None))
    db.execute(update(Case).where(Case.id == 1).values(code="one", old=1, nick="One"))
    db.execute(update(Case).where(Case.id == 2).values(code="two", old=2, nick="Two"))
    db.commit()
    for gone in (
        delete(Case).where(Case.code == "one"),
        delete(Case).where(Case.code.in_(["one", "three"]), Case.nick == "x", Case.old > 5),
        delete(Case).where(sa.and_(Case.old == 7, sa.and_(Case.code == "two"))),
    ):
        with deleting(papers)(db):
            db.execute(gone)
        db.rollback()
    is_whole = db.get_bind().dialect.name in {"mysql", "mariadb"}
    for gone in (
        delete(Case).where(Case.nick == "x"),
        delete(Case).where(func.lower(Case.nick) == "x"),
        delete(Case).where(or_(Case.code == "one", Case.code == "x")),
        delete(Case).where(Case.old == 7),
    ):
        with (
            pytest.raises(RuntimeError, match="by the rule of a foreign key, .* cannot tell which"),
            deleting(papers)(db),
        ):
            db.execute(gone)
            # As the class says, PostgreSQL and SQLite have it for some rows only.
            assert not is_whole or gone.whereclause.left is Case.old
        db.rollback()


def test_links_in_a_table_that_has_no_key(cases: Session) -> None:
    db = cases
    papers = columns_schema(
        {
            "tenant_id": Paper.tenant,
            "seen_in": related(Paper.seen_in, Case.id),
            "code": related(Paper.case, Case.code),
        },
        kind="paper",
    )
    db.execute(update(Case).where(Case.id == 2).values(code="two"))
    db.execute(insert(sights), [{"paper_id": 3, "case_id": 1}, {"paper_id": 3, "case_id": 2}])
    db.execute(update(Paper).where(Paper.id == 3).values(case_id=2))
    db.commit()
    changes: tuple[Callable[[], object], ...] = (
        lambda: assign(db.get(Paper, 3), seen_in=[db.get(Case, 2)]),
        lambda: assign(db.get(Paper, 3), seen_in=[]),
        lambda: db.execute(delete(sights).where(sights.c.case_id == 2)),
        # A new case is one that no paper is in, whatever key it gets.
        lambda: db.execute(insert(Case).values(code="new")),
        lambda: db.add(Case(code="new")),
        lambda: assign(db.get(Case, 2), code="new"),
    )
    for change in changes:
        trail = Trail()
        with deleting(papers, trail)(db):
            change()
            db.flush()
            db.delete(db.get(Paper, 3))
        assert trail.allowed(3)
        assert trail.known["3"] == {"tenant_id": "acme", "seen_in": (1, 2), "code": "two"}
        db.rollback()


@pytest.mark.parametrize("by", ["the session", "the database"])
def test_an_adapter_that_takes_what_cannot_be_read_for_a_denial(
    world: Callable[..., World], by: str
) -> None:
    here, trail, errors = with_links(world(**TREES[BY_RULE])), Trail(), list[Exception]()
    db, Folder, Hold, Project = here.db, here.Folder, here.Hold, here.Project
    Folder.hold = relationship(Hold, uselist=False, viewonly=True)
    schema = columns_schema({"hold": related(Folder.hold, Hold.reason)}, kind="folder")
    engine = AuthorizationEngine([RolePolicy({"editor"}, name="roles")], audit_sink=trail)
    asked = AuthorizationRequest(ANN, DELETE, Resource("folder", "?"))

    def failed(error: Exception) -> tuple[AuthorizationRequest, Decision]:
        errors.append(error)
        return asked, Decision(Effect.DENY, "It cannot be read.", "reader")

    adapter = _sqlalchemy_writes.Framework(failed=failed)
    write = _sqlalchemy_writes.guarded_write(
        engine, asked, schema, adapter, deletes=True, allow_bulk=False, hidden=None
    )
    before = here.stored()
    with pytest.raises(AuthorizationDenied) as refused, write(db):
        if by == "the session":
            db.delete(db.get(Folder, 2))
        else:
            run(here, delete(Project).where(Project.id == 1))
    db.commit()
    assert refused.value.decision.policy == "reader" and here.stored() == before
    assert [type(error) for error in errors] == [ValueError]
    assert trail.told == [("?", False, "reader", None)]


# -- Other transactions -----------------------------------------------------------------------


def test_a_folder_that_another_transaction_adds_meanwhile(world: Callable[..., World]) -> None:
    here = world(**TREES[BY_RULE])
    if here.engine.dialect.name == "sqlite":
        pytest.skip("SQLite has one transaction that writes at a time")
    here.tree()
    db, Folder, failed = here.db, here.Folder, list[Exception]()

    def add(key: int, parent: int) -> None:
        with Session(here.engine) as other:
            other.add(Folder(id=key, parent_id=parent, tenant="globex"))
            try:
                other.commit()
            except DBAPIError as error:
                # There is no such parent any more, or for MariaDB it is a deadlock.
                failed.append(error)

    thread = threading.Thread(target=add, args=(9, 4))
    with here.write()(db, Folder, 1) as folder:
        db.delete(folder)
        db.flush()
        thread.start()
        thread.join(0.5)
        # It waits for the folder that it is to be in.
        assert thread.is_alive()
    db.commit()
    thread.join(20)
    assert len(failed) == 1 and here.stored().keys() == {5}

    # The other way round the block waits for the new one, and has to decide it as well.
    here.put(Folder(id=1), Folder(id=2, parent_id=1))
    trail = Trail()
    with Session(here.engine) as other:
        other.add(Folder(id=9, parent_id=2, tenant="globex"))
        other.flush()
        timer = threading.Timer(0.5, other.commit)
        with (
            pytest.raises(AuthorizationDenied) as refused,
            here.write(trail)(db, Folder, 1) as folder,
        ):
            timer.start()
            db.delete(folder)
        timer.join()
    db.commit()
    assert refused.value.decision.policy == "tenant_boundary"
    assert trail.told == [("9", False, "tenant_boundary", "stored")]
    assert here.stored().keys() == {1, 2, 5, 9}


# -- What the policies are told in each place -------------------------------------------------


def test_lists_writes_and_single_objects_agree_on_what_is_related(
    world: Callable[..., World],
) -> None:
    """Rows of the same table too, which a class by another name stands for."""

    here = with_links(world())
    db, Folder, known = here.db, here.Folder, as_they_are(here)
    assert known["2"]["above_too"] == ("title 1",) and known["1"]["above_too"] == ()
    assert known["1"]["inside_too"] == ("", "title 2") and known["4"]["inside_too"] == ()
    for key, attributes in known.items():
        trail = Trail()
        with here.write(trail, action=UPDATE, deletes=False)(db, Folder, int(key)):
            pass
        db.rollback()
        assert trail.known == {key: attributes}
    for name in ("above", "above_too", "inside", "inside_too", "area", "owner_ids", "seen"):
        for value in {"", "title 1", "title 2", "title 4", "cold", 7, "tax"}:
            attribute = ResourceAttribute(name)
            is_so = attribute.equals(value) if name == "above" else attribute.contains(value)
            engine = AuthorizationEngine([AttributePolicy(is_so)])
            with suppress(ValueError):
                rows = engine.resource_filter(ANN, DELETE, here.schema)
                listed = {str(one.id) for one in db.scalars(filter_select(select(Folder), rows))}
                assert listed == {
                    key
                    for key, attributes in known.items()
                    if (value == attributes[name] if name == "above" else value in attributes[name])
                }


# -- Whatever a program does ------------------------------------------------------------------

# What the database refuses, and what the session does if a statement has deleted a row of its own.
IMPOSSIBLE = (IntegrityError, ObjectDeletedError, StaleDataError)


def folders_of(here: World) -> tuple[dict[int, Any], dict[str, dict[str, Any]]]:
    """The rows of the folders as the transaction has them, and what they are to the policies."""

    db, Folder = here.db, here.Folder
    db.flush()
    rows = {key: tuple(others) for key, *others in db.execute(select(Folder.__table__))}
    loaded = db.scalars(select(Folder).execution_options(populate_existing=True))
    return rows, {str(one.id): dict(object_resource(one, here.schema).attributes) for one in loaded}


def goes(here: World, table: str, key: int, by_session: bool) -> None:
    kind = getattr(here, table)
    if by_session:
        drop(here, kind, key)
    else:
        run(here, delete(kind.__table__).where(kind.__table__.c.id == key))


class Program:
    """Some of the changes above and some deletes, in savepoints that can be undone."""

    def __init__(self, choose: random.Random) -> None:
        # What each step does, whether that is sent at once, and whether it is undone.
        self.steps: list[tuple[str, tuple[Any, ...], bool, bool]] = []
        # A list of a folder that stays is a change of that folder, and nobody decides it.
        changes = [name for name in CHANGED_BEFORE if name != "the list of a relationship"]
        for _ in range(choose.randint(1, 4)):
            what: tuple[Any, ...]
            kind = choose.choice(["change", "holds", "Folder", "Folder", "Project", "Area"])
            if kind == "change":
                what = (choose.choice(changes),)
            elif kind == "holds":
                what = tuple(choose.sample(range(1, 6), choose.randint(2, 5)))
            else:
                key = choose.randint(1, {"Folder": 5, "Project": 3, "Area": 2}[kind])
                what = (key, kind == "Folder" or choose.random() < 0.5)
            self.steps.append((kind, what, choose.random() < 0.5, choose.random() < 0.15))

    def __repr__(self) -> str:
        return "\n".join(map(str, self.steps))

    def __call__(self, here: World) -> None:
        db, Hold = here.db, here.Hold
        for kind, what, flushes, is_undone in self.steps:
            with suppress(LookupError), db.begin_nested() if is_undone else nullcontext():
                if kind == "change":
                    CHANGED_BEFORE[what[0]](here)
                elif kind == "holds":
                    run(here, delete(Hold).where(Hold.folder_id.in_(what)))
                else:
                    goes(here, kind, *what)
                if flushes or is_undone:
                    db.flush()
                if is_undone:
                    raise LookupError


@pytest.mark.parametrize("seed", range(8))
def test_whatever_goes_is_decided_as_it_was(world: Callable[..., World], seed: int) -> None:
    choose = random.Random(seed)
    rules = [*TREES.values(), {}, {"by_project": "SET NULL"}]
    here = with_links(world(**choose.choice(rules)))
    db, Folder, Hold = here.db, here.Folder, here.Hold
    count = 25 if here.engine.dialect.name == "sqlite" else 6
    for _ in range(count):
        other = choose.choice([None, None, None, 1, 2, 3, 4, 5])
        run(here, update(Folder).values(tenant=case((Folder.id == other, "globex"), else_="acme")))
        holds = {1: 2, 2: 2, 3: 4, 4: 5, 5: 1} if choose.random() < 0.3 else {0: 0}
        run(here, update(Hold).values(folder_id=case(holds, value=Hold.id)))
        db.commit()
        (rows, known), program = folders_of(here), Program(choose)
        db.rollback()
        named, person = choose.choice([None, 1, 2, 3, 4, 5]), choose.choice([6, 7, 8, 9, 9, 9])
        after, now, stored = None, None, None
        with suppress(*IMPOSSIBLE):
            program(here)
            after, now = folders_of(here)
        db.rollback()
        db.expunge_all()

        trail, readers = Trail(), ResourceAttribute("reader_ids")
        rule = AttributePolicy(
            readers.contains(person), match_effect=Effect.DENY, on_no_match=MissEffect.ABSTAIN
        )
        with suppress(AuthorizationDenied, *IMPOSSIBLE):
            with here.write(trail, rule)(db, *(() if named is None else (Folder, named))):
                program(here)
            stored = folders_of(here)[0]
        db.rollback()
        db.expunge_all()

        def may(folder: dict[str, Any], person: int = person) -> bool:
            return folder["tenant_id"] == "acme" and person not in folder["reader_ids"]

        gone = [] if after is None else [str(key) for key in rows if key not in after]
        if after is None or now is None:
            assert stored is None, program
        elif (
            any(rows[key] != after[key] for key in after if key != named)
            or not all(may(known[key]) for key in gone)
            or (named is not None and not may(known[str(named)]))
            or (named in after and not may(now[str(named)]))
        ):
            assert stored is None and trail.told[-1][1] is False, program
        else:
            assert stored == after, program
            told = {key: trail.known[key] for key, _, _, state in trail.told if state == "stored"}
            assert told == {key: known[key] for key in gone}, program


# -- What else a statement, a class or an adapter can be --------------------------------------


def test_another_write_in_the_same_statement(world: Callable[..., World]) -> None:
    """As PostgreSQL can have it, by WITH. Its rows are not those of the statement around it."""

    here = with_links(world(**TREES[BY_RULE]))
    db, before = here.db, here.stored()
    areas, projects, holds = (one.__table__ for one in (here.Area, here.Project, here.Hold))
    other = delete(areas).where(areas.c.id == 2).returning(areas.c.id)
    gone = with_another(delete(projects).where(projects.c.id == 9), other)
    # Whichever of the two takes folders along.
    beside = with_another(update(holds).values(reason="new").where(holds.c.id == 9), other)
    for statement in (gone, beside):
        with (
            pytest.raises(RuntimeError, match="rows of 'tree_folder' as well, by the rule of a"),
            here.write()(db),
        ):
            run(here, statement)
        db.commit()
    other = update(holds).values(folder_id=5).where(holds.c.id == 3).returning(holds.c.id)
    changed = with_another(update(holds).values(reason="new").where(holds.c.id == 9), other)
    with here.write()(db):
        with suppress(DBAPIError), db.begin_nested():
            run(here, changed)
        known = db.info["access_gate.writes"].blocks[-1]
        if here.engine.dialect.name != "postgresql":
            # The database has refused it, and the savepoint has taken back what was noted.
            assert known._unsure == {}
        else:
            assert known._unsure.keys() == {"holds", "seen"}
            known._unsure.clear()
    db.rollback()
    assert here.stored() == before


def test_an_update_of_two_tables(world: Callable[..., World]) -> None:
    """As MySQL can have it. What it sets in one table is nothing that it sets in the other."""

    here = with_links(world(**TREES[BY_RULE]))
    db, Folder, Hold, Person = here.db, here.Folder, here.Hold, here.Person
    if here.engine.dialect.name not in {"mysql", "mariadb"}:
        pytest.skip("only MySQL and MariaDB do that")
    known = as_they_are(here)
    # The person 7 can read the folders 2 and 4, to which the hold 3 belongs.
    both = update(Hold).where(Hold.id == 3, Person.id == 7)
    trail = Trail()
    with here.write(trail)(db, Folder, 4) as folder:
        run(here, both.values({Hold.folder_id: None, Person.name: "new"}))
        db.delete(folder)
    db.rollback()
    assert trail.allowed(4) and trail.known == {"4": known["4"]}
    with (
        pytest.raises(RuntimeError, match="changed rows of 'tree_person', from which 'reader_nam"),
        here.write()(db),
    ):
        run(here, both.values({Hold.folder_id: None, Person.name: "new"}))
        db.delete(db.get(Folder, 4))
    db.rollback()


def test_more_linked_rows_than_a_block_keeps(
    world: Callable[..., World], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Then what an object had before a change of them is not known, but what it has is."""

    here = with_links(world(**TREES[BY_RULE]))
    db, Folder, Hold, known = here.db, here.Folder, here.Hold, as_they_are(here)
    # A reader of more than one folder.
    Person, who = here.Person, here.Person.id == 7
    for module, change in (
        # The rows that are changed, the objects to which they belong, and what these have.
        (_sqlalchemy_rules, lambda: run(here, update(Hold).values(reason="new"))),
        (_sqlalchemy_rules, lambda: run(here, update(here.Area).values(note="new"))),
        (_sqlalchemy_rules, lambda: run(here, update(Person).where(who).values(name="new"))),
        (_sqlalchemy_objects, lambda: run(here, update(Hold).values(reason="new"))),
    ):
        for changes in (True, False):
            trail, expected = Trail(), nullcontext()
            if changes:
                expected = pytest.raises(RuntimeError, match="is read, before the block deletes")
            with monkeypatch.context() as patched, expected, here.write(trail)(db):
                run(here, update(Hold).where(Hold.id == 0).values(folder_id=None))
                patched.setattr(module, "_MOST_ROWS", 1)
                if changes:
                    change()
                patched.undo()
                patched.setattr(_sqlalchemy_objects, "_MOST_ROWS", 1)
                with db.no_autoflush:
                    db.delete(db.get(Folder, 3))
                db.flush()
            db.rollback()
            assert changes or trail.known == {"3": known["3"]}
    # As many as that are kept.
    trail = Trail()
    with monkeypatch.context() as patched, here.write(trail)(db):
        for module in (_sqlalchemy_objects, _sqlalchemy_rules):
            patched.setattr(module, "_MOST_ROWS", 1)
        run(here, update(Hold).where(Hold.id == 4).values(reason="new"))
        patched.undo()
        db.delete(db.get(Folder, 5))
    db.rollback()
    assert trail.known == {"5": known["5"]}


def test_rows_that_are_asked_for_in_parts(
    world: Callable[..., World], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Databases take so many values at once. All rows are found, or one more than are kept."""

    here = with_links(world())
    db, own = here.db, here.Hold.__table__.c
    holds = [tuple(row) for row in db.execute(select(own.id, own.folder_id).order_by(own.id))]
    assert len(holds) > 3
    for columns, values in (
        ([own.id], [(key,) for key, _ in holds]),
        ([own.id, own.folder_id], holds),
    ):
        query = select(own.id, own.folder_id)
        for at_once in (2, 4, 500):
            for most in (1, 2, 3, len(holds) - 1, len(holds), 500):
                monkeypatch.setattr(_sqlalchemy_objects, "_AT_ONCE", at_once)
                monkeypatch.setattr(_sqlalchemy_objects, "_MOST_ROWS", most)
                found = _sqlalchemy_objects.fetch_among(db.execute, query, columns, values)
                assert len(found) == min(len(holds), most + 1)
                assert {*map(tuple, found)} <= {*holds} and len({*found}) == len(found)


class Loose(DeclarativeBase):
    pass


# Texts that the database takes for the same, whatever case their letters have.
ANY_CASE = String(20).with_variant(String(20, collation="NOCASE"), "sqlite")
# Those of PostgreSQL are the same with spaces after them, and are given with these.
ANY_CASE = ANY_CASE.with_variant(CHAR(5), "postgresql")


class Box(Loose):
    __tablename__ = "loose_box"

    code = mapped_column(ANY_CASE, primary_key=True)


class Thing(Loose):
    __tablename__ = "loose_thing"

    code = mapped_column(ANY_CASE, primary_key=True)
    box_code = mapped_column(ForeignKey("loose_box.code", ondelete="CASCADE"), nullable=True)
    tenant = mapped_column(String(20), default="acme")
    labels = relationship("Label")


class Label(Loose):
    __tablename__ = "loose_label"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    thing_code = mapped_column(ANY_CASE)
    word = mapped_column(String(20))
    __table_args__ = (ForeignKeyConstraint(["thing_code"], ["loose_thing.code"]),)


THINGS = columns_schema(
    {"tenant_id": Thing.tenant, "words": related(Thing.labels, Label.word)}, kind="thing"
)


@pytest.fixture
def loose(sqlalchemy_url: str) -> Iterator[Any]:
    engine = an_engine(sqlalchemy_url)
    Loose.metadata.drop_all(engine)
    Loose.metadata.create_all(engine)
    yield engine
    Loose.metadata.drop_all(engine)
    engine.dispose()


def test_keys_that_are_the_same_to_the_database(loose: Any) -> None:
    if loose.dialect.name == "postgresql":
        pytest.skip("PostgreSQL compares characters")
    things = THINGS
    with Session(loose) as db:
        db.add_all([Box(code="box"), Box(code="other")])
        db.flush()
        db.add_all([Thing(code="Pen", box_code="BOX"), Thing(code="cap", box_code="Other")])
        db.flush()
        db.execute(insert(Label).values(id=1, thing_code="PEN", word="blue"))
        db.execute(insert(Label).values(id=2, thing_code="Cap", word="red"))
        db.commit()
        for gone in (
            lambda: db.execute(delete(Box.__table__).where(Box.__table__.c.code == "BoX")),
            lambda: db.execute(delete(Box.__table__).where(Box.__table__.c.code.in_(["bOx"]))),
            lambda: db.delete(db.get(Thing, "pen")),
        ):
            trail = Trail()
            with deleting(things, trail)(db):
                db.execute(delete(Label.__table__).where(Label.__table__.c.id == 1))
                gone()
            assert trail.allowed("Pen") and trail.known["Pen"]["words"] == ("blue",)
            db.rollback()
        # Another transaction has written the key in another way since the session has read it.
        thing = db.get(Thing, "cap")
        db.commit()
        db.connection().execute(update(Label.__table__).values(thing_code=None))
        db.connection().execute(
            update(Thing.__table__).where(Thing.__table__.c.code == "cap").values(code="CAP")
        )
        db.commit()
        trail = Trail()
        with deleting(things, trail)(db):
            db.delete(thing)
        db.commit()
        assert [(key.lower(), *others) for key, *others in trail.told] == [
            ("cap", True, "roles", "stored")
        ]
        assert db.scalars(select(Thing.code)).all() == ["Pen"]
        # The same of one that stays, while another one goes.
        db.add(Thing(code="cap"))
        db.commit()
        stays = db.get(Thing, "cap")
        db.commit()
        db.connection().execute(
            update(Thing.__table__).where(Thing.__table__.c.code == "cap").values(code="CAP")
        )
        db.commit()
        trail = Trail()
        with deleting(things, trail)(db):
            for tenant in ("globex", "acme"):
                stays.tenant = tenant
                db.flush()
            db.delete(db.get(Thing, "Pen"))
        db.commit()
        assert trail.allowed("Pen")
        assert db.scalars(select(Thing.code)).all() == ["CAP"]


@pytest.fixture
def cap(loose: Any) -> Iterator[tuple[Session, Any]]:
    """A thing in a box, of which the session has the key in another form than the database."""

    with Session(loose) as db:
        db.add(Box(code="box"))
        db.flush()
        thing = Thing(code="cap", box_code="box")
        db.add(thing)
        db.commit()
        if loose.dialect.name != "postgresql":
            own = Thing.__table__
            db.connection().execute(update(own).where(own.c.code == "cap").values(code="CAP"))
            db.commit()
        assert thing.code != "cap" and sa.inspect(thing).identity == ("cap",)
        db.commit()
        yield db, thing


@pytest.mark.parametrize("order", [1, -1], ids=["the session first", "the rule first"])
@pytest.mark.filterwarnings("ignore:DELETE statement on table 'loose_thing' expected to delete")
def test_an_object_that_goes_by_two_forms_of_its_key(cap: Any, order: int) -> None:
    """It is one object, to the session and to the rule by which the database deletes it."""

    (db, thing), trail = cap, Trail()

    def by_the_session() -> None:
        db.delete(thing)
        db.flush()

    def by_the_rule() -> None:
        db.execute(delete(Box).where(Box.code == "box"))

    with deleting(THINGS, trail)(db):
        assert thing.labels == []
        for act in (by_the_session, by_the_rule)[::order]:
            act()
    db.commit()
    assert [(key.strip().lower(), *others) for key, *others in trail.told] == [
        ("cap", True, "roles", "stored")
    ]
    assert db.scalars(select(Thing.code)).all() == []


def test_an_object_that_a_block_names_by_another_form_of_its_key(cap: Any) -> None:
    (db, thing), trail = cap, Trail()
    with deleting(THINGS, trail)(db, thing) as same:
        assert same is thing
        for tenant in ("globex", "acme"):
            # The session has it by the key of the database from the second time on.
            thing.tenant = tenant
            db.flush()
    db.commit()
    assert [(key.strip().lower(), *others) for key, *others in trail.told] == [
        ("cap", True, "roles", "written")
    ]
    with deleting(THINGS, trail)(db, thing):
        db.delete(thing)
    db.commit()
    assert trail.told[-1][1:] == (True, "roles", "stored") and len(trail.told) == 2


@pytest.mark.parametrize("act", ["changed", "deleted"])
def test_an_object_that_was_changed_before_by_another_form_of_its_key(cap: Any, act: str) -> None:
    """What it was then is not what is stored, by whichever form of its key a block finds it."""

    db, thing = cap
    held = thing.code
    if act == "changed":
        thing.tenant = "globex"
    else:
        db.delete(thing)
    db.flush()
    if act == "deleted":
        db.connection().execute(insert(Thing.__table__).values(code=held, box_code="box"))
    db.expunge_all()
    for names, drop_it in (
        ((), lambda: db.execute(delete(Box).where(Box.code == "box"))),
        ((), lambda: db.delete(db.get(Thing, held))),
        ((Thing, held), lambda: None),
        ((Thing, "cap"), lambda: None),
    ):
        with (
            pytest.raises(RuntimeError, match="This Thing was changed earlier in the transaction"),
            deleting(THINGS)(db, *names),
        ):
            drop_it()
    db.rollback()
    # That is over with the transaction.
    trail = Trail()
    with deleting(THINGS, trail)(db):
        db.execute(delete(Box).where(Box.code == "box"))
    assert len(trail.told) == 1 and trail.told[0][1:] == (True, "roles", "stored")


def test_an_object_that_was_changed_before_and_whose_key_was_never_read(loose: Any) -> None:
    """The session has it by the key that the code gave it, and not by the one that is stored."""

    with Session(loose, expire_on_commit=False) as db:
        db.add(Box(code="box"))
        db.flush()
        thing = Thing(code="cap", box_code="box")
        db.add(thing)
        db.commit()
        if loose.dialect.name != "postgresql":
            own = Thing.__table__
            db.connection().execute(update(own).where(own.c.code == "cap").values(code="CAP"))
            db.commit()
        thing.tenant = "globex"
        db.flush()
        assert thing.code == "cap"
        with (
            pytest.raises(RuntimeError, match="This Thing was changed earlier in the transaction"),
            deleting(THINGS)(db),
        ):
            db.execute(delete(Box).where(Box.code == "box"))
        db.rollback()


class Varied(DeclarativeBase):
    pass


class Owner(Varied):
    """One that has a name or a nick, by which others refer to it."""

    __tablename__ = "varied_owner"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    name = mapped_column(String(20), unique=True, nullable=True)
    nick = mapped_column(String(20), unique=True, nullable=True)
    badges = relationship("Badge")


class Badge(Varied):
    """It has no rule, so an application removes it first."""

    __tablename__ = "varied_badge"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    owner_id = mapped_column(ForeignKey("varied_owner.id"), nullable=True)
    word = mapped_column(String(20))


class Pet(Varied):
    __tablename__ = "varied_pet"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    tenant = mapped_column(String(20), default="acme")
    by_name = mapped_column(ForeignKey("varied_owner.name", ondelete="CASCADE"), nullable=True)
    by_nick = mapped_column(ForeignKey("varied_owner.nick", ondelete="CASCADE"), nullable=True)
    tricks = relationship("Trick", passive_deletes="all")


class Passport(Varied):
    """An object of its own, with the key of the pet that it is for."""

    __tablename__ = "varied_passport"

    id = mapped_column(ForeignKey("varied_pet.id", ondelete="CASCADE"), primary_key=True)
    tenant = mapped_column(String(20), default="acme")


class Trick(Varied):
    """The class says what the key is, and the table does not."""

    __table__ = Table(
        "varied_trick",
        Varied.metadata,
        Column("nr", Integer),
        Column("pet_id", ForeignKey("varied_pet.id", ondelete="CASCADE")),
        Column("word", String(20)),
    )
    __mapper_args__ = {"primary_key": [__table__.c.nr]}


class Event(Varied):
    __tablename__ = "varied_event"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    tenant = mapped_column(String(20), default="acme")
    kind = mapped_column(String(20))
    __mapper_args__ = {"polymorphic_on": kind, "polymorphic_identity": "event"}


class Talk(Event):
    __tablename__ = "varied_talk"

    id = mapped_column(ForeignKey("varied_event.id", ondelete="CASCADE"), primary_key=True)
    __mapper_args__ = {"polymorphic_identity": "talk"}


class Keynote(Talk):
    __tablename__ = "varied_keynote"

    id = mapped_column(ForeignKey("varied_talk.id", ondelete="CASCADE"), primary_key=True)
    __mapper_args__ = {"polymorphic_identity": "keynote"}


class Visit(Event):
    """It goes with another event, but only what the class adds."""

    __tablename__ = "varied_visit"

    id = mapped_column(ForeignKey("varied_event.id", ondelete="CASCADE"), primary_key=True)
    after_id = mapped_column(ForeignKey("varied_event.id", ondelete="CASCADE"), nullable=True)
    pet_id = mapped_column(ForeignKey("varied_pet.id"), nullable=True)
    __mapper_args__ = {"polymorphic_identity": "visit", "inherit_condition": id == Event.id}


class Shown(Varied):
    """A trick that is shown as long as there is any event, of whatever kind."""

    __table__ = sa.join(Trick.__table__, Event.__table__, sa.true())
    __mapper_args__ = {"primary_key": [Trick.__table__.c.nr]}


# Whose badges have the numbers of a pet's tricks, as long as there is any event.
Pet.fans = relationship(
    Badge,
    secondary=Shown.__table__,
    primaryjoin=Pet.id == sa.orm.foreign(Trick.pet_id),
    secondaryjoin=sa.orm.foreign(Trick.nr) == Badge.id,
    viewonly=True,
)


@pytest.fixture
def varied(sqlalchemy_url: str) -> Iterator[Session]:
    engine = an_engine(sqlalchemy_url)
    Varied.metadata.drop_all(engine)
    Varied.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    Varied.metadata.drop_all(engine)
    engine.dispose()


def test_rows_that_refer_to_another_one_in_more_than_one_way(varied: Session) -> None:
    """What refers to a name that is not there refers to nothing, and the other way counts."""

    db, pets = varied, columns_schema({"tenant_id": Pet.tenant}, kind="pet")
    db.add_all([Owner(id=1, name="ann"), Owner(id=2, nick="bee"), Owner(id=3)])
    db.flush()
    db.add_all([Pet(id=1, by_name="ann"), Pet(id=2, by_nick="bee"), Pet(id=3)])
    db.commit()
    for key, gone in ((1, [1]), (2, [2]), (3, [])):
        trail = Trail()
        with deleting(pets, trail)(db):
            db.execute(delete(Owner).where(Owner.id == key))
        assert trail.allowed(*gone)
        assert {*db.scalars(select(Pet.id))} == {1, 2, 3} - {*gone}
        db.rollback()


def test_an_object_with_the_key_of_another_one(varied: Session) -> None:
    db, passports = varied, columns_schema({"tenant_id": Passport.tenant}, kind="passport")
    db.add_all([Pet(id=1), Pet(id=2)])
    db.flush()
    db.add_all([Passport(id=1), Passport(id=2, tenant="globex")])
    db.commit()
    for key in (1, 2):
        trail = Trail()
        with nullcontext() if key == 1 else pytest.raises(AuthorizationDenied):
            with deleting(passports, trail)(db):
                db.execute(delete(Pet).where(Pet.id == key))
        db.commit()
        policy = "roles" if key == 1 else "tenant_boundary"
        assert trail.told == [(str(key), key == 1, policy, "stored")]
    assert db.scalars(select(Passport.id)).all() == [2]


def test_a_class_whose_table_has_no_key(varied: Session) -> None:
    db, pets = (
        varied,
        columns_schema(
            {"tenant_id": Pet.tenant, "tricks": related(Pet.tricks, Trick.word)}, kind="pet"
        ),
    )
    db.add_all([Pet(id=key) for key in range(1, 6)])
    db.flush()
    db.add_all([Trick(nr=nr, pet_id=nr, word=f"trick {nr}") for nr in range(1, 6)])
    db.commit()
    trail, sent = Trail(), list[tuple[str, int]]()
    connection = db.connection()
    event.listen(
        connection, "before_execute", lambda *told: sent.append((str(told[1])[:6], len(told[2])))
    )
    with deleting(pets, trail)(db):
        one, two, *others = [db.get(Trick, nr) for nr in (1, 2, 3, 4)]
        one.pet_id = two.pet_id = 5
        for trick in others:
            db.delete(trick)
        db.flush()
        for key in (1, 2, 3, 4):
            db.delete(db.get(Pet, key))
    db.commit()
    # Both are deleted by one statement.
    assert ("DELETE", 2) in sent
    assert trail.allowed(1, 2, 3, 4)
    assert all(trail.known[key]["tricks"] == (f"trick {key}",) for key in ("1", "2", "3", "4"))


def test_values_of_rows_that_no_rule_is_about(varied: Session) -> None:
    db, trail = varied, Trail()
    owners = columns_schema({"badges": related(Owner.badges, Badge.word)}, kind="owner")
    db.add_all([Owner(id=1), Owner(id=2)])
    db.flush()
    db.add_all([Badge(id=key, owner_id=1, word=f"badge {key}") for key in (1, 2)])
    db.commit()
    engine = AuthorizationEngine([RolePolicy({"editor"}, name="roles")], audit_sink=trail)
    with GuardedWrite(engine, ANN, DELETE, owners, deletes=True)(db):
        db.get(Badge, 1).owner_id = 2
        db.delete(db.get(Badge, 2))
        db.flush()
        db.delete(db.get(Owner, 1))
    db.commit()
    assert trail.allowed(1) and trail.known == {"1": {"badges": ("badge 1", "badge 2")}}


def test_values_of_a_class_that_joins_tables(varied: Session) -> None:
    """One of them has the value, and the other says of whom it is."""

    db, trail = varied, Trail()
    db.add_all([Pet(id=1), Pet(id=2)])
    db.flush()
    db.add_all([Visit(id=3, pet_id=1, tenant="acme"), Visit(id=4, pet_id=2, tenant="globex")])
    # This one is in three tables.
    db.add(Keynote(id=1, tenant="acme"))
    db.commit()
    seen = related(Pet, Visit.tenant, Visit.pet_id == Pet.id)
    heard = related(Pet, Keynote.tenant, Keynote.id == Pet.id)
    pets = columns_schema({"tenant_id": Pet.tenant, "seen": seen, "heard": heard}, kind="pet")
    with deleting(pets, trail)(db):
        for one in db.scalars(select(Event)).all():
            one.tenant = "new"
        db.flush()
        for key in (3, 4):
            db.get(Visit, key).pet_id = None
        db.flush()
        for key in (1, 2):
            db.delete(db.get(Pet, key))
    db.commit()
    assert trail.allowed(1, 2)
    assert [trail.known[key]["seen"] for key in ("1", "2")] == [("acme",), ("globex",)]
    assert [trail.known[key]["heard"] for key in ("1", "2")] == [("acme",), ()]


def test_values_from_a_table_of_which_nothing_says_whose_they_are(varied: Session) -> None:
    db, there = varied, Event.__table__
    db.add_all([Pet(id=1), Event(id=2)])
    db.flush()
    db.add_all([Trick(nr=1, pet_id=1, word="sit"), Badge(id=1, word="fan")])
    db.commit()
    for name, given, value in (
        ("shown", related(Pet, Shown.word, Shown.pet_id == Pet.id), "sit"),
        ("fans", related(Pet.fans, Badge.word), "fan"),
    ):
        pets = columns_schema({"tenant_id": Pet.tenant, name: given}, kind="pet")
        with (
            pytest.raises(RuntimeError, match=f"rows of 'varied_event', from which '{name}' is"),
            deleting(pets)(db),
        ):
            db.execute(delete(there).where(there.c.id == 2))
            db.delete(db.get(Pet, 1))
        db.rollback()
        trail = Trail()
        with deleting(pets, trail)(db):
            # Its own rows say that, and the other ones are not changed.
            db.execute(delete(Trick).where(Trick.nr == 1))
            db.delete(db.get(Pet, 1))
        db.rollback()
        assert trail.allowed(1) and trail.known["1"][name] == (value,)


def test_the_conditions_of_a_join_of_joins() -> None:
    owners, badges, pets = Owner.__table__, Badge.__table__, Pet.__table__
    inner, outer = badges.c.owner_id == owners.c.id, pets.c.by_name == owners.c.name
    for joined in (
        sa.join(sa.join(owners, badges, inner), pets, outer),
        sa.join(pets, sa.join(owners, badges, inner), outer),
    ):
        found = [*_sqlalchemy_rules._joined_by(joined)]
        assert found[0] is outer and found[1] is inner and len(found) == 2


class Shared(DeclarativeBase):
    """Documents that are shared with teams. Without foreign keys, so nothing stops a delete."""


class Doc(Shared):
    __tablename__ = "shared_doc"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    tenant = mapped_column(String(20), default="acme")


class Team(Shared):
    __tablename__ = "shared_team"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    label = mapped_column(String(20), default="")


class Share(Shared):
    __tablename__ = "shared_share"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    doc_id = mapped_column(Integer)
    team_id = mapped_column(Integer)


class Member(Shared):
    __tablename__ = "shared_member"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    team_id = mapped_column(Integer)
    login_id = mapped_column(Integer)


class Login(Shared):
    __tablename__ = "shared_login"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    name = mapped_column(String(20))


Doc.logins = relationship(
    Login,
    secondary=sa.join(
        Share.__table__,
        sa.join(Team.__table__, Member.__table__, Team.id == Member.team_id),
        Team.id == Share.team_id,
    ),
    primaryjoin=Doc.id == sa.orm.foreign(Share.doc_id),
    secondaryjoin=sa.orm.foreign(Member.login_id) == Login.id,
    viewonly=True,
)

# What an application changes in one of the tables, before it deletes the documents.
SHARED: dict[str, Any] = {
    "a share goes": delete(Share).where(Share.id == 1),
    "a share is for another document": update(Share).where(Share.id == 1).values(doc_id=2),
    "a team goes": delete(Team).where(Team.id == 1),
    "a member goes": delete(Member).where(Member.id == 1),
    "a member joins another team": update(Member).where(Member.id == 1).values(team_id=2),
    "a member joins": insert(Member).values(id=3, team_id=1, login_id=2),
    "a login has another name": update(Login).where(Login.id == 1).values(name="new"),
    "a login goes": delete(Login).where(Login.id == 1),
    "a team has another label": update(Team).where(Team.id == 1).values(label="new"),
}


@pytest.mark.parametrize("change", SHARED.values(), ids=SHARED)
def test_a_relationship_over_a_join_of_tables(sqlalchemy_url: str, change: Any) -> None:
    engine, trail = an_engine(sqlalchemy_url), Trail()
    Shared.metadata.drop_all(engine)
    Shared.metadata.create_all(engine)
    names = {"tenant_id": Doc.tenant, "logins": related(Doc.logins, Login.name)}
    with Session(engine) as db:
        for key, name in ((1, "ann"), (2, "bob")):
            db.add_all([Doc(id=key), Team(id=key), Share(id=key, doc_id=key, team_id=key)])
            db.add_all([Member(id=key, team_id=key, login_id=key), Login(id=key, name=name)])
        db.commit()
        with deleting(columns_schema(names, kind="doc"), trail)(db):
            db.execute(change, execution_options={"synchronize_session": False})
            for key in (1, 2):
                db.delete(db.get(Doc, key))
        db.commit()
    Shared.metadata.drop_all(engine)
    engine.dispose()
    assert trail.allowed(1, 2)
    assert [trail.known[key]["logins"] for key in ("1", "2")] == [("ann",), ("bob",)]


class Talked(DeclarativeBase):
    """Threads with posts, each of which can be an answer to one in another thread."""


class Thread(Talked):
    __tablename__ = "talked_thread"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    tenant = mapped_column(String(20), default="acme")
    posts = relationship("Post", cascade="save-update, merge", passive_deletes=True)


class Post(Talked):
    __tablename__ = "talked_post"

    id = mapped_column(Integer, primary_key=True, autoincrement=False)
    thread_id = mapped_column(ForeignKey("talked_thread.id", ondelete="CASCADE"))
    answers = mapped_column(ForeignKey("talked_post.id", ondelete="CASCADE"), nullable=True)
    word = mapped_column(String(20))


@pytest.fixture
def talked(sqlalchemy_url: str) -> Iterator[Session]:
    """The post 3 in the thread 3 answers the post 2 in the thread 2, and that the first one."""

    engine = an_engine(sqlalchemy_url)
    Talked.metadata.drop_all(engine)
    Talked.metadata.create_all(engine)
    with Session(engine) as db:
        db.add_all([Thread(id=key) for key in (1, 2, 3)])
        db.flush()
        for key, answers in ((1, None), (2, 1), (3, 2)):
            db.add(Post(id=key, thread_id=key, answers=answers, word=f"word {key}"))
            db.flush()
        db.commit()
        yield db
    Talked.metadata.drop_all(engine)
    engine.dispose()


@pytest.mark.parametrize("is_by_relationship", [True, False])
def test_rows_of_an_object_that_go_with_those_of_another(
    talked: Session, is_by_relationship: bool
) -> None:
    by_column = related(Thread, Post.word, Post.thread_id == Thread.id)
    words = related(Thread.posts, Post.word) if is_by_relationship else by_column
    threads = columns_schema({"tenant_id": Thread.tenant, "words": words}, kind="thread")
    db, trail = talked, Trail()
    with deleting(threads, trail)(db):
        for key in (1, 2, 3):
            db.delete(db.get(Thread, key))
            # The database takes its post along, and with that the answers in other threads.
            db.flush()
            assert db.scalars(select(Post.id)).all() == []
    assert trail.allowed(1, 2, 3)
    assert [trail.known[key]["words"] for key in "123"] == [("word 1",), ("word 2",), ("word 3",)]


@pytest.mark.parametrize("is_inner", [True, False])
def test_an_object_that_loses_a_row_with_those_of_another(talked: Session, is_inner: bool) -> None:
    db, trail = talked, Trail()
    threads = columns_schema({"tenant_id": Thread.tenant}, kind="thread")
    engine = AuthorizationEngine([RolePolicy({"editor"}, name="roles")], audit_sink=trail)
    change = GuardedWrite(engine, ANN, UPDATE, threads)(db, Thread, 3)
    remove = deleting(threads)(db, Thread, 1)
    with remove if is_inner else change, change if is_inner else remove:
        db.delete(db.get(Thread, 1))
    assert trail.told == [("3", True, "roles", "written")]
    assert trail.changed == {"3": ("posts",)}


def test_a_class_of_a_class_of_a_class(varied: Session, caplog: pytest.LogCaptureFixture) -> None:
    db = varied
    talks = columns_schema({"tenant_id": Talk.tenant}, kind="talk")
    # Its rows are one object, so none of them goes with it.
    tables = _sqlalchemy_objects.tables_with(talks, sa.inspect(Talk))
    assert {table.name for table in tables} == {"varied_event", "varied_talk", "varied_keynote"}
    for some in permutations(tables):
        assert not _sqlalchemy_rules.Rules(some, sa.inspect(Talk)).tables.tables
    db.add_all([Keynote(id=1), Talk(id=2), Event(id=3)])
    db.flush()
    db.add(Visit(id=4, after_id=3))
    db.commit()
    trail = Trail()
    with deleting(talks, trail)(db):
        db.delete(db.get(Talk, 1))
        db.delete(db.get(Talk, 2))
    assert trail.allowed(1, 2)
    db.rollback()
    # The visit would be an event without what makes it a visit.
    events = columns_schema({"tenant_id": Event.tenant}, kind="event")
    with pytest.raises(AuthorizationDenied) as refused, deleting(events)(db):
        db.delete(db.get(Event, 3))
    db.rollback()
    assert refused.value.decision.policy == UNDECIDED
    assert "has changed the Visit object (4,)" in caplog.text


def test_a_delete_of_an_object_is_about_others_if_rows_refer_to_its_rows() -> None:
    # The foreign keys of a table are a set, so they are looked at in any order.
    for number in range(40):
        rule = "CASCADE" if number % 2 else None
        tables = MetaData()
        one = Table("one", tables, Column("id", Integer, primary_key=True))
        rows = Table(
            "rows",
            tables,
            Column("id", Integer, primary_key=True),
            Column("one_id", ForeignKey("one.id", ondelete="CASCADE")),
            Column("to_id", ForeignKey("rows.id", ondelete=rule)),
        )
        reads = _sqlalchemy_objects.Reads([rows], {rows.c.one_id}, {one})
        others = {} if rule is None else {"one": {"DELETE"}}
        assert reads.counts == {"rows": {"INSERT", "DELETE"}, **others}
        assert reads.tables.keys() == reads.counts.keys()


def test_what_other_rows_have_to_do_with_an_object(varied: Session) -> None:
    """The tables behind a value, and not the one with the objects: a block hears of that anyway."""

    prop = related(Pet.tricks, Trick.word)
    condition = related(Pet, Badge.word, Badge.owner_id == Pet.id)
    for given, there in ((prop, {"varied_trick"}), (condition, {"varied_badge"})):
        holders = _sqlalchemy_rules.Holders("it", given, sa.inspect(Pet))
        assert holders.reads.tables.keys() == there
        # A statement can be for other tables as well.
        other, (table,) = ("varied_owner", None), there
        assert holders.reads.changed_by([other, (table, frozenset({"DELETE"}))]) == table
        assert holders.reads.changed_by([other]) is None
    # MySQL can set columns of two tables with one, whose rows are not told apart then.
    both = update(Badge.__table__).values({Trick.__table__.c.word: "new"})
    both = both.where(Badge.__table__.c.id == 1)
    named = partial(_sqlalchemy_rules.keys_named, is_stored=False)
    assert named(both, "varied_badge", [{}]) == (["id"], {(1,): None})
    assert named(both, "varied_trick", [{}]) is None

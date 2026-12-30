"""Papers in a database, for the tests of writes in the frameworks and with asyncio."""

from __future__ import annotations

from enum import Enum
from typing import Any

import pytest

sa = pytest.importorskip("sqlalchemy")

from sqlalchemy import Column, Engine, ForeignKey, Integer, String, Table, select  # noqa: E402
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column, relationship  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    MissEffect,
    ResourceAttribute,
    RolePolicy,
    TenantBoundaryPolicy,
)
from access_gate.adapters.sqlalchemy import columns_schema, related  # noqa: E402

READ, UPDATE, CREATE, DELETE = "paper:read", "paper:update", "paper:create", "paper:delete"


class Action(str, Enum):
    READ = "paper:read"
    UPDATE = "paper:update"


class Base(DeclarativeBase):
    pass


shares = Table(
    "paper_share",
    Base.metadata,
    Column("paper_id", ForeignKey("paper.id"), primary_key=True),
    Column("person_id", ForeignKey("paper_person.id"), primary_key=True),
)


class Person(Base):
    __tablename__ = "paper_person"

    id = mapped_column(Integer, primary_key=True)


class Seal(Base):
    __tablename__ = "paper_seal"

    id = mapped_column(Integer, primary_key=True)
    paper_id = mapped_column(ForeignKey("paper.id", ondelete="CASCADE"))
    color = mapped_column(String(20))


class Paper(Base):
    __tablename__ = "paper"

    id = mapped_column(Integer, primary_key=True)
    tenant = mapped_column(String(20))
    title = mapped_column(String(20), default="")

    readers = relationship(Person, secondary=shares)
    seal = relationship(Seal, uselist=False, viewonly=True)


PAPERS = columns_schema(
    {"tenant_id": Paper.tenant, "title": Paper.title, "readers": related(Paper.readers)},
    kind="paper",
    text=["readers"],
)
# Paper 2 has two seals, so it is not known which of them its resource has.
SEALED = columns_schema(
    {
        "tenant_id": Paper.tenant,
        "title": Paper.title,
        "seal": related(Paper.seal, Seal.color),
    },
    kind="paper",
)
AT_FIRST = {1: ("acme", "one"), 2: ("acme", "two"), 3: ("globex", "three"), 4: ("acme", "final")}


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))

    @property
    def told(self) -> list[tuple[bool, str | None, object]]:
        """Whether each was allowed, by which policy, and in which state of the object."""

        return [
            (decision.allowed, decision.policy, decision.metadata.get("resource_state"))
            for _, decision in self.records
        ]


def gate(trail: Trail | None = None, *more: Any) -> AuthorizationEngine:
    """Editors change what their tenant has, unless it is final."""

    return AuthorizationEngine(
        [
            TenantBoundaryPolicy(),
            RolePolicy({"editor"}, actions={UPDATE, CREATE, DELETE}, name="editors"),
            RolePolicy({"editor", "reader"}, actions={READ}, name="readers"),
            AttributePolicy(
                ResourceAttribute("title").equals("final"),
                name="final",
                match_effect=Effect.DENY,
                on_no_match=MissEffect.ABSTAIN,
                actions={UPDATE, DELETE},
            ),
            *more,
        ],
        audit_sink=trail,
    )


def address(sqlalchemy_url: str, folder: object) -> str:
    """The database of the tests. One in memory would be another for each connection."""

    return f"sqlite:///{folder}/papers.db" if sqlalchemy_url == "sqlite://" else sqlalchemy_url


def for_asyncio(url: str) -> str:
    """The same database, by a driver for asyncio."""

    pytest.importorskip("greenlet")
    found = sa.engine.make_url(url)
    driver = {"pysqlite": "aiosqlite", "pymysql": "aiomysql"}.get(found.get_driver_name())
    if driver is not None:
        pytest.importorskip(driver)
        found = found.set(drivername=f"{found.get_backend_name()}+{driver}")
    return str(found.render_as_string(hide_password=False))


def fill(engine: Engine) -> None:
    """Papers 1, 2 and 4 of acme, the last of them final, and paper 3 of globex."""

    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all([Person(id=7), Person(id=8)])
        for tenant, title in AT_FIRST.values():
            # One after the other, so that the database gives them the keys 1 to 4.
            session.add(Paper(tenant=tenant, title=title))
            session.flush()
        session.add_all([Seal(paper_id=1, color="red")])
        session.add_all([Seal(paper_id=2, color="red"), Seal(paper_id=2, color="blue")])
        session.commit()


def stored(engine: Engine) -> dict[int, tuple[str, str]]:
    """The tenant and the title of each paper, as another connection sees them."""

    paper = Paper.__table__.c
    with engine.connect() as connection:
        found = connection.execute(select(paper.id, paper.tenant, paper.title))
        return {row.id: (row.tenant, row.title) for row in found}

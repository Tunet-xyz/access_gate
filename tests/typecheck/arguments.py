"""Type-checked by tests/test_typing.py: what the package takes, its types take as well.

An unused ``type: ignore`` is an error there, so each one shows a mistake that a
type checker finds.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import Enum

from sqlalchemy import select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship
from starlette.requests import Request

from access_gate import (
    SUBJECT_ID,
    AllOf,
    AnyOf,
    AttributePolicy,
    AuthorizationEngine,
    Condition,
    ErrorMode,
    FieldType,
    ManagedPolicySet,
    Not,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    RoleActionsPolicy,
    RoleHierarchy,
    RolePolicy,
    Subject,
    SubjectAttribute,
)
from access_gate.adapters.django import DjangoAuthorizer
from access_gate.adapters.fastapi import FastAPIAuthorizer
from access_gate.adapters.flask import FlaskAuthorizer
from access_gate.adapters.sqlalchemy import columns_schema, filter_select, related

subjects = [
    Subject("u", roles={"admin"}),
    Subject("u", roles=["admin"]),
    Subject("u", roles=("admin", "editor")),
    Subject("u", roles=frozenset({"admin"})),
    Subject("u", roles={"admin": "a label"}.keys()),
    Subject("u", True, {"admin"}, {"tenant_id": "acme"}),
    Subject("", authenticated=False),
]
kept: frozenset[str] = subjects[1].roles
Subject("u", roles="admin")  # type: ignore[arg-type]
Subject("u", roles={1})  # type: ignore[arg-type]
Subject(1)  # type: ignore[arg-type]


class Role(str, Enum):
    READER = "reader"
    EDITOR = "editor"


class Action(str, Enum):
    READ = "report.read"


granted = {Role.READER: {Action.READ}}
listed = {"reader": ["report.read"]}
above = {Role.EDITOR: [Role.READER]}
maps = [
    RoleActionsPolicy(granted, hierarchy=RoleHierarchy(above)),
    RoleActionsPolicy(listed, hierarchy=RoleHierarchy({"editor": {"reader"}})),
    RoleActionsPolicy({"reader": ("report.read",), "guest": frozenset()}),
]
read_back: Mapping[str, frozenset[str]] = maps[0].grants
RolePolicy({Role.READER}, actions=[Action.READ])
RoleActionsPolicy([("reader", {"report.read"})])  # type: ignore[arg-type]
RoleActionsPolicy({"reader": {1}})  # type: ignore[arg-type]
RoleActionsPolicy({1: {"report.read"}})  # type: ignore[type-var]
RoleHierarchy({"editor": 1})  # type: ignore[dict-item]

columns = {"status": ResourceField("status", FieldType.STRING)}
schemas = [
    ResourceSchema("document", columns, absent=["legacy_flag"]),
    ResourceSchema("document", columns, absent={"legacy_flag"}),
]
left_out: frozenset[str] = schemas[0].absent
ResourceSchema("document", columns, absent="legacy_flag")  # type: ignore[arg-type]

readers = ResourceField("shared_with__pk", FieldType.INTEGER_TEXT, nullable=False, many=True)
documents = ResourceSchema("document", {"readers": readers})
resources: list[Resource] = [
    documents.resource({"readers": [1, 2]}, 7),
    documents.resource({"readers": (1, 2), "title": "left out"}),
]
documents.resource(["readers"])  # type: ignore[arg-type]


def joined(own: Condition) -> None:
    """A condition class of an application joins with those of the package."""

    owner = ResourceAttribute("owner_id")
    mine = owner.equals(SUBJECT_ID)
    every: list[AllOf] = [mine & own, own & mine, mine & own & ~mine]
    either: list[AnyOf] = [mine | own, own | mine, every[0] | every[1]]
    other: Not = ~(mine | own)
    AttributePolicy(every[0] & (either[0] | other), name="joined")
    # What Python makes of these is no condition, or not the one that was meant.
    AttributePolicy(owner == SUBJECT_ID)  # type: ignore[arg-type]
    AttributePolicy(owner != SubjectAttribute("id") and mine)  # type: ignore[arg-type]
    AttributePolicy(not mine)  # type: ignore[arg-type]
    AttributePolicy(owner)  # type: ignore[arg-type]
    AttributePolicy(AttributePolicy(mine))  # type: ignore[arg-type]
    AllOf(mine, owner)  # type: ignore[arg-type]
    (owner == SUBJECT_ID) & mine  # type: ignore[operator]
    AttributePolicy(~owner)  # type: ignore[operator]


class Base(DeclarativeBase):
    pass


class Share(Base):
    __tablename__ = "share"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int]
    revoked: Mapped[bool]


class Document(Base):
    __tablename__ = "document"
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None]
    shares: Mapped[list[Share]] = relationship()


by_columns = columns_schema(
    {
        "owner_id": Document.owner_id,
        "readers": related(Document.shares, Share.user_id, Share.revoked.is_(False)),
    },
    kind="document",
    text=["owner_id", "readers"],
    identifier=Document.id,
)


def narrowed(session: Session, rows: ResourceFilter) -> Sequence[Document]:
    # A statement keeps its type, and with it that of the objects it loads.
    return session.scalars(filter_select(select(Document).order_by(Document.id), rows)).all()


def misused(rows: ResourceFilter) -> None:
    filter_select(Document, rows)  # type: ignore[type-var]
    filter_select(select(Document), by_columns)  # type: ignore[arg-type]


def current(request: Request) -> Subject:
    return subjects[0]


def signed_in() -> Subject:
    return subjects[0]


def authorizers(engine: AuthorizationEngine, managed: ManagedPolicySet) -> None:
    """A set that is replaced while it serves goes wherever an engine goes."""

    django = [DjangoAuthorizer(engine), DjangoAuthorizer(managed)]
    fastapi = [FastAPIAuthorizer(engine, current), FastAPIAuthorizer(managed, current)]
    flask = [FlaskAuthorizer(engine, signed_in), FlaskAuthorizer(managed, signed_in)]
    FlaskAuthorizer(managed, signed_in, resolver_error_mode=ErrorMode.DENY)
    # Whoever reads it finds an engine, as before.
    decides: list[AuthorizationEngine] = [
        *(each.engine for each in django),
        *(each.engine for each in fastapi),
        *(each.engine for each in flask),
    ]
    decides[0].decide_many([])
    DjangoAuthorizer("engine")  # type: ignore[arg-type]
    FastAPIAuthorizer(managed)  # type: ignore[call-arg]

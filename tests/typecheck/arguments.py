"""Type-checked by tests/test_typing.py: what the package takes, its types take as well.

An unused ``type: ignore`` is an error there, so each one shows a mistake that a
type checker finds.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import Enum

from django.contrib.auth.models import User
from django.db.models import QuerySet
from django.http import HttpRequest
from sqlalchemy import Engine, Table, select
from sqlalchemy.ext.asyncio import AsyncEngine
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
from access_gate.adapters.django import DjangoAuthorizer, WriteGuard
from access_gate.adapters.django_orm import ModelSchema, model_schema
from access_gate.adapters.fastapi import FastAPIAuthorizer
from access_gate.adapters.flask import FlaskAuthorizer
from access_gate.adapters.sqlalchemy import WriteGuard as EngineGuard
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


class Users(QuerySet[User]):
    """That of an application, with methods of its own."""

    def retire(self) -> int:
        return self.update(is_active=False)


USERS: ModelSchema = model_schema(User, kind="user", attributes={"name": "username"})


def blocks(authorizer: DjangoAuthorizer, request: HttpRequest, user: User, users: Users) -> int:
    """The block of several objects gives a queryset of those, and the others give nothing."""

    maybe = user if user.is_active else None
    with (
        authorizer.writing(request, "user:create", USERS),
        authorizer.writing(request, "user:update", USERS, maybe),
    ):
        user.save()
    with authorizer.writing(request, "user:retire", USERS, users) as retiring:
        retired = retiring.retire()
    with authorizer.writing(request, "user:delete", USERS, [user], deletes=True) as going:
        left: int = going.exclude(username="ann").count()
        going.delete()
    with authorizer.writing(request, "user:update", USERS, user) as nothing:
        nothing.update(is_active=False)  # type: ignore[attr-defined]
    authorizer.writing(request, "user:update", USERS, 7)  # type: ignore[call-overload]
    authorizer.writing(request, "user:update", USERS, ["7"])  # type: ignore[type-var]
    return retired + left


def guards(engine: Engine, asynchronous: AsyncEngine, table: Table) -> int:
    """What a guard and an exemption are around keeps its type."""

    guard = WriteGuard(USERS, User, "library", except_for=["library.Audit"], report_only=True)
    WriteGuard.for_all_models(except_for=[User, "sessions"])
    of_engine = EngineGuard(engine, by_columns, Document, Document.__table__, table)
    EngineGuard(asynchronous, Base, Base.metadata, except_for=[Share], report_only=True)

    @guard
    @of_engine.exempt("The import checks each row by itself.")
    def imported(number: int) -> int:
        return number

    @guard.exempt("The import checks each row by itself.")
    async def awaited(number: int) -> int:
        return await awaited(imported(number))

    with guard, guard.exempt("A sample."), of_engine.exempt("A sample."):
        count: int = imported(7)
    imported("7")  # type: ignore[arg-type]
    guard.exempt()  # type: ignore[call-arg]
    WriteGuard(7)  # type: ignore[arg-type]
    EngineGuard(Document)  # type: ignore[arg-type]
    return count

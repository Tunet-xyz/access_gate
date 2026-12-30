"""Type-checked by tests/test_typing.py: what the package takes, its types take as well.

An unused ``type: ignore`` is an error there, so each one shows a mistake that a
type checker finds.
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from access_gate import FieldType, Resource, ResourceField, ResourceFilter, ResourceSchema, Subject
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

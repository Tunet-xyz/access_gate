"""Type-checked by tests/test_typing.py: what the package takes, its types take as well.

An unused ``type: ignore`` is an error there, so each one shows a mistake that a
type checker finds.
"""

from __future__ import annotations

from access_gate import FieldType, ResourceField, ResourceSchema, Subject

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

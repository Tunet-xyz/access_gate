"""Role inheritance for role-based policies."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from types import MappingProxyType
from typing import TypeVar, final

from .types import _plain_text

# Of text, or of the members of a text enum: the keys of a mapping have one type.
_Role = TypeVar("_Role", bound=str)
MAX_HIERARCHY_ROLES = 1_024
MAX_HIERARCHY_EDGES = 16_384
MAX_ROLE_NAME_LENGTH = 512
# A cycle error names the roles on the cycle, and no more of them than this.
_MAX_CYCLE_NAMES = 8


def _role_name(value: object) -> str:
    # The rule RolePolicy and Subject apply to a role, plus a length bound.
    if not isinstance(value, str) or not value:
        raise TypeError("role names must be non-empty strings.")
    if len(value) > MAX_ROLE_NAME_LENGTH:
        raise ValueError("A role name exceeds the maximum length.")
    return _plain_text(value)


def _cycle_error(cycle: list[str]) -> ValueError:
    shown = cycle if len(cycle) <= _MAX_CYCLE_NAMES else [*cycle[: _MAX_CYCLE_NAMES - 1], "..."]
    names = " -> ".join(name if name == "..." else repr(name) for name in shown)
    return ValueError(f"Role inheritance must not contain a cycle: {names} -> {cycle[0]!r}.")


@final
class RoleHierarchy:
    """Which roles include which others, fixed when it is built.

    ``RoleHierarchy({"admin": {"editor"}, "editor": {"viewer"}})`` says that an
    admin is also an editor and an editor is also a viewer, so an admin is a
    viewer too. A role named only as an inherited one (``viewer`` here) is
    known and inherits nothing.

    A hierarchy widens access: every role that inherits another is granted what
    the other is. It is configuration to review like a policy, and it applies
    only where it is handed over, for example ``RolePolicy(..., hierarchy=...)``.
    The engine never expands a subject's roles by itself.

    At most 1,024 roles and 16,384 inheritance edges, no cycles. Two
    hierarchies are equal when they name the same roles with the same direct
    inheritance.
    """

    __slots__ = ("_closure", "_direct", "_hash", "_roles")

    _direct: tuple[tuple[str, tuple[str, ...]], ...]
    _closure: Mapping[str, frozenset[str]]
    _roles: frozenset[str]
    _hash: int

    def __init__(self, inherits: Mapping[_Role, Collection[str]]) -> None:
        if not isinstance(inherits, Mapping):
            raise TypeError("inherits must map each role to the roles it inherits.")
        if len(inherits) > MAX_HIERARCHY_ROLES:
            raise ValueError("The role hierarchy exceeds the maximum number of roles.")
        direct: dict[str, frozenset[str]] = {}
        edges = 0
        for role, parents in inherits.items():
            name = _role_name(role)
            if isinstance(parents, str | bytes | Mapping) or not isinstance(parents, Collection):
                raise TypeError(
                    "Each role must map to a collection of role names, not a string or a mapping."
                )
            edges += len(parents)
            if edges > MAX_HIERARCHY_EDGES:
                raise ValueError("The role hierarchy exceeds the maximum number of edges.")
            direct[name] = frozenset(map(_role_name, frozenset(parents)))
        for inherited in tuple(direct.values()):
            for parent in inherited:
                direct.setdefault(parent, frozenset())
        if len(direct) > MAX_HIERARCHY_ROLES:
            raise ValueError("The role hierarchy exceeds the maximum number of roles.")
        closure = _transitive_closure(direct)
        canonical = tuple((role, tuple(sorted(direct[role]))) for role in sorted(direct))
        object.__setattr__(self, "_direct", canonical)
        object.__setattr__(
            self,
            "_closure",
            MappingProxyType({role: roles for role, roles in closure.items() if roles}),
        )
        object.__setattr__(self, "_roles", frozenset(direct))
        object.__setattr__(self, "_hash", hash(canonical))

    @property
    def roles(self) -> frozenset[str]:
        """Every role the hierarchy names, inheriting or inherited."""

        return self._roles

    def expand(self, roles: Collection[str]) -> frozenset[str]:
        """Return ``roles`` and every role they inherit, directly or not.

        A role the hierarchy does not name is returned as it is.
        """

        if isinstance(roles, str | bytes):
            raise TypeError("roles must be a collection of role names, not a string.")
        given = roles if isinstance(roles, frozenset) else frozenset(roles)
        expanded: set[str] | None = None
        for role in given:
            inherited = self._closure.get(role)
            if inherited is not None:
                if expanded is None:
                    expanded = set(given)
                expanded |= inherited
        return given if expanded is None else frozenset(expanded)

    def to_dict(self) -> dict[str, list[str]]:
        """Every role and the roles it inherits directly, both sorted."""

        return {role: list(parents) for role, parents in self._direct}

    @classmethod
    def from_dict(cls, document: Mapping[str, object]) -> RoleHierarchy:
        """Build a hierarchy from what :meth:`to_dict` returns, read back from JSON.

        Stricter than the constructor: every role maps to a list, and a list
        names a role once.
        """

        if not isinstance(document, Mapping):
            raise TypeError("A role hierarchy document must be an object.")
        if len(document) > MAX_HIERARCHY_ROLES:
            raise ValueError("The role hierarchy exceeds the maximum number of roles.")
        inherits: dict[str, frozenset[str]] = {}
        for role, parents in document.items():
            if not isinstance(parents, list | tuple):
                raise TypeError("Each role must map to a list of role names.")
            if len(parents) > MAX_HIERARCHY_EDGES:
                raise ValueError("The role hierarchy exceeds the maximum number of edges.")
            names = frozenset(parents)
            if len(names) != len(parents):
                raise ValueError("A role must not list an inherited role twice.")
            inherits[role] = names
        return RoleHierarchy(inherits)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RoleHierarchy):
            return NotImplemented
        return self._direct == other._direct

    def __hash__(self) -> int:
        return self._hash

    def __repr__(self) -> str:
        edges = sum(len(parents) for _, parents in self._direct)
        return f"RoleHierarchy(roles={len(self._direct)}, edges={edges})"

    def __reduce__(self) -> tuple[type[RoleHierarchy], tuple[dict[str, list[str]]]]:
        return (RoleHierarchy, (self.to_dict(),))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("A RoleHierarchy cannot be changed after it is built.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("A RoleHierarchy cannot be changed after it is built.")


def _transitive_closure(direct: Mapping[str, frozenset[str]]) -> dict[str, frozenset[str]]:
    """Map every role to all it inherits, or raise ValueError for a cycle.

    A depth-first walk without recursion: a chain of roles may be longer than
    the interpreter's recursion limit.
    """

    closure: dict[str, frozenset[str]] = {}
    for root in sorted(direct):
        if root in closure:
            continue
        path = [root]
        on_path = {root}
        pending = [iter(sorted(direct[root]))]
        while path:
            role = path[-1]
            parent = next(pending[-1], None)
            if parent is None:
                inherited = set(direct[role])
                for name in direct[role]:
                    inherited |= closure[name]
                closure[role] = frozenset(inherited)
                on_path.discard(path.pop())
                pending.pop()
            elif parent in on_path:
                raise _cycle_error(path[path.index(parent) :])
            elif parent not in closure:
                path.append(parent)
                on_path.add(parent)
                pending.append(iter(sorted(direct[parent])))
    return closure

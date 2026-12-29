"""Prove a rule about a policy set for every request, or show the request that breaks it.

An :class:`Invariant` states something that must always hold: "nobody without
the role ``admin`` is ever allowed ``document:delete``", "a suspended account
is denied everything". :func:`prove` answers for each one:

``proved``
    No request can break it.
``violated``
    Here is a request that breaks it: a real one, decided by the engine.
``unknown``
    No request that was tried breaks it, but the policies contain something
    whose behaviour cannot be worked out for every request, so nothing is
    claimed.

How it works. The policies carry no expression language, so a decision can
only depend on a request through the comparisons the policies make. For each
attribute a comparison reads, the values it can hold fall into a small number
of cases: each constant it is compared with, the gaps between and around the
numbers it is ordered against, some other value, null, a value no comparison
can evaluate, and absent. One request is built for every combination of
cases, and the engine decides each of them: nothing is modelled, so a
counterexample is always real.

"Proved" needs more: that every request there could be behaves like one of
the requests that were built. That holds for the comparisons listed in
``docs/policy-proofs.md``, and for nothing else. A custom condition, a custom
operator, a Python policy with logic of its own, a decision strategy other
than deny-overrides: each makes the answer ``unknown``, never ``proved``.

Without more to go by, "every request" includes those the application never
makes: a document without an owner, a level that is text. With a
:class:`~access_gate.RequestSchema` only requests that conform to it are
built, and each of them is complete: it has everything the schema requires.
"""

from __future__ import annotations

import math
from bisect import bisect_left
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from itertools import combinations, count, islice, product
from typing import Final, cast
from uuid import UUID

from .abac import (
    _BUILTIN_OPERATORS,
    MISSING,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    Comparison,
    Condition,
    ConditionState,
    Literal,
    Not,
    OperatorRegistry,
    PolicySchemaError,
    _exact_key,
    _frozen_builtin_registry,
    condition_from_dict,
)
from .engine import AuthorizationEngine
from .policies import (
    AuthenticatedPolicy,
    FunctionPolicy,
    OwnerPolicy,
    RolePolicy,
    TenantBoundaryPolicy,
)
from .request_schema import (
    _IMPOSSIBLE,
    _NO_SCHEMA,
    _NOT_DESCRIBED,
    RequestSchema,
    RequestSchemaPolicy,
    SchemaViolation,
    _Absent,
    _Attributes,
    _Check,
    _Declared,
    _Scope,
    _walk,
)
from .strategies import DenyOverrides
from .types import AuthorizationRequest, Decision, Effect, Resource, Subject

INVARIANT_SCHEMA_VERSION: Final = "access_gate.invariants.v1"
DEFAULT_MAX_REQUESTS: Final = 50_000
MAX_INVARIANTS: Final = 1_000

PROVED: Final = "proved"
VIOLATED: Final = "violated"
UNKNOWN: Final = "unknown"

_Ref = tuple[AttributeSource, str]
_ROLES: Final[_Ref] = (AttributeSource.SUBJECT, "roles")
_SUBJECT_ID: Final[_Ref] = (AttributeSource.SUBJECT, "id")
_AUTHENTICATED: Final[_Ref] = (AttributeSource.SUBJECT, "authenticated")
_ACTION_NAME: Final[_Ref] = (AttributeSource.ACTION, "name")
_RESOURCE_KIND: Final[_Ref] = (AttributeSource.RESOURCE, "kind")
_RESOURCE_ID: Final[_Ref] = (AttributeSource.RESOURCE, "id")
_EQUALITY: Final = frozenset({"eq", "neq"})
_MEMBERSHIP: Final = frozenset({"in", "not_in"})
_ORDERING: Final = frozenset({"gt", "gte", "lt", "lte"})
_EXISTENCE: Final = frozenset({"exists", "not_exists"})
# What a request carries under each source besides free-form attributes.
_FIXED: Final[Mapping[AttributeSource, frozenset[str]]] = {
    AttributeSource.SUBJECT: frozenset({"id", "authenticated", "roles"}),
    AttributeSource.RESOURCE: frozenset({"id", "kind"}),
    AttributeSource.ACTION: frozenset({"name"}),
}
# Policies that are known to abstain on an action outside their ``actions``.
_TARGETED: Final = (
    AttributePolicy,
    RolePolicy,
    AuthenticatedPolicy,
    OwnerPolicy,
    TenantBoundaryPolicy,
    FunctionPolicy,
)
_CONTAINERS: Final = frozenset({"array", "object"})
_SCALARS_ASSUMED: Final = (
    "Attributes that are compared with each other hold text, numbers, booleans or null."
)
_CONFORMING_ASSUMED: Final = (
    "Requests that do not conform to the request schema are left out: a RequestSchemaPolicy "
    "in the engine denies them."
)
_CONFORMING_DENIED: Final = (
    "Requests that do not conform to the request schema are left out: the engine denies them."
)


class InvariantError(ValueError):
    """An invariant document is not valid."""


@dataclass(frozen=True, slots=True, init=False)
class Invariant:
    """Something that must hold for every request.

    ``expect`` is the decision every request it applies to must get. It
    applies to a request whose action is in ``actions`` (every action when
    ``None``) and for which ``when`` matches (every such request when
    ``None``). A ``when`` that cannot be evaluated for a request, because an
    attribute it reads is absent, does not match it: say so with ``exists``
    or ``not_exists`` when absence should be covered too.
    """

    name: str
    expect: Effect
    actions: frozenset[str] | None
    when: Condition | None

    def __init__(
        self,
        name: str,
        *,
        expect: Effect | str,
        actions: Collection[str] | None = None,
        when: Condition | None = None,
    ) -> None:
        if not isinstance(name, str) or not name or len(name) > 256:
            raise InvariantError("an invariant needs a name of 1 to 256 characters.")
        try:
            effect = expect if isinstance(expect, Effect) else Effect(expect)
        except ValueError:
            raise InvariantError("expect must be 'allow' or 'deny'.") from None
        if isinstance(actions, str):
            raise InvariantError("actions must be a collection of names, not a string.")
        chosen = None if actions is None else frozenset(actions)
        if chosen is not None and (
            not chosen or not all(isinstance(action, str) and action for action in chosen)
        ):
            raise InvariantError("actions must hold at least one non-empty name when given.")
        if when is not None and not callable(getattr(when, "evaluate", None)):
            raise InvariantError("when must be a condition.")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "expect", effect)
        object.__setattr__(self, "actions", chosen)
        object.__setattr__(self, "when", when)

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "expect": self.expect.value,
            "actions": None if self.actions is None else sorted(self.actions),
            "when": None if self.when is None else self.when.to_dict(),
        }

    @classmethod
    def from_dict(cls, document: Mapping[str, object]) -> Invariant:
        if not isinstance(document, Mapping):
            raise InvariantError("an invariant must be an object.")
        unknown = set(document) - {"name", "expect", "actions", "when", "description"}
        if unknown:
            raise InvariantError(f"unknown invariant fields: {sorted(map(str, unknown))}.")
        when = document.get("when")
        actions = document.get("actions")
        if actions is not None and not isinstance(actions, list | tuple):
            raise InvariantError("actions must be an array of names or null.")
        if when is not None and not isinstance(when, Mapping):
            raise InvariantError("when must be a condition object or null.")
        try:
            condition = None if when is None else condition_from_dict(when)
        except PolicySchemaError as error:
            raise InvariantError(f"when: {error}") from None
        return cls(
            cast(str, document.get("name")),
            expect=cast(str, document.get("expect")),
            actions=cast("Sequence[str] | None", actions),
            when=condition,
        )


def invariants_from_dict(document: object) -> tuple[Invariant, ...]:
    """Read ``{"schema_version": "access_gate.invariants.v1", "invariants": [...]}``.

    Names must be unique.
    """

    if not isinstance(document, Mapping):
        raise InvariantError("an invariants document must be an object.")
    if document.get("schema_version") != INVARIANT_SCHEMA_VERSION:
        raise InvariantError(f"schema_version must be {INVARIANT_SCHEMA_VERSION!r}.")
    unknown = set(document) - {"schema_version", "invariants"}
    if unknown:
        raise InvariantError(f"unknown fields: {sorted(map(str, unknown))}.")
    items = document.get("invariants")
    if not isinstance(items, list | tuple) or not items:
        raise InvariantError("invariants must be a non-empty array.")
    if len(items) > MAX_INVARIANTS:
        raise InvariantError(f"at most {MAX_INVARIANTS} invariants are read.")
    found: list[Invariant] = []
    for index, item in enumerate(items):
        try:
            found.append(Invariant.from_dict(cast("Mapping[str, object]", item)))
        except InvariantError as error:
            raise InvariantError(f"invariant at index {index}: {error}") from None
    names = [invariant.name for invariant in found]
    if len(set(names)) != len(names):
        raise InvariantError("invariant names must be unique.")
    return tuple(found)


@dataclass(frozen=True, slots=True)
class ProofResult:
    """What is known of one invariant."""

    invariant: Invariant
    status: str
    #: Requests the engine decided, and how many of them the invariant applies to.
    requests_checked: int
    requests_applied: int
    #: With ``violated``: a request that breaks the invariant, and its decision.
    counterexample: AuthorizationRequest | None = None
    decision: Decision | None = None
    #: With ``unknown``: what kept the answer from being ``proved``.
    limits: tuple[str, ...] = ()
    #: With ``proved``: what the proof takes for granted about requests.
    assumptions: tuple[str, ...] = ()

    @property
    def proved(self) -> bool:
        return self.status == PROVED

    @property
    def vacuous(self) -> bool:
        """Proved because the invariant applies to no request at all."""

        return self.status == PROVED and self.requests_applied == 0

    def to_dict(self) -> dict[str, object]:
        document: dict[str, object] = {
            "invariant": self.invariant.name,
            "expect": self.invariant.expect.value,
            "status": self.status,
            "vacuous": self.vacuous,
            "requests_checked": self.requests_checked,
            "requests_applied": self.requests_applied,
            "limits": list(self.limits),
            "assumptions": list(self.assumptions),
        }
        if self.counterexample is not None:
            document["counterexample"] = _request_document(self.counterexample)
        if self.decision is not None:
            document["decision"] = {
                "effect": self.decision.effect.value,
                "reason": self.decision.reason,
                "policy": self.decision.policy,
            }
        return document


@dataclass(frozen=True, slots=True)
class ProofReport:
    """The results for every invariant, in the order they were given."""

    results: tuple[ProofResult, ...]

    @property
    def ok(self) -> bool:
        """Whether every invariant was proved."""

        return all(result.proved for result in self.results)

    @property
    def violated(self) -> tuple[ProofResult, ...]:
        return tuple(result for result in self.results if result.status == VIOLATED)

    @property
    def unknown(self) -> tuple[ProofResult, ...]:
        return tuple(result for result in self.results if result.status == UNKNOWN)

    def to_dict(self) -> dict[str, object]:
        return {"ok": self.ok, "results": [result.to_dict() for result in self.results]}


def _request_document(request: AuthorizationRequest) -> dict[str, object]:
    return {
        "subject": _plain(request.subject.to_dict()),
        "action": request.action,
        "resource": None if request.resource is None else _plain(request.resource.to_dict()),
        "context": _plain(request.context),
        "action_attributes": _plain(request.action_attributes),
    }


def _plain(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_plain(item) for item in value]
    if isinstance(value, frozenset | set):
        return sorted((_plain(item) for item in value), key=repr)
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return repr(value)
    if value is None or isinstance(value, str | int | float):
        return value
    return str(value)  # A UUID, a date: what JSON has no form for.


def _names(value: object) -> set[str]:
    """Every name inside a literal, at any depth, that a role could be."""

    found: set[str] = set()
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is str:
            if item:
                found.add(item)
        elif isinstance(item, Mapping):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, tuple | list | frozenset | set):
            pending.extend(item)
    return found


def _is_scalar(value: object) -> bool:
    kind = type(value)
    if kind is float:
        return not math.isnan(cast(float, value))
    return kind in (str, int, bool, type(None))


def _is_number(value: object) -> bool:
    if type(value) is float:
        return not math.isnan(value)
    return type(value) is int


class _World:
    """Everything the policies and one invariant can tell apart in a request."""

    def __init__(self, schema: RequestSchema) -> None:
        self.schema = schema
        self.refs: dict[_Ref, None] = {}
        self.constants: dict[_Ref, dict[object, object]] = {}
        self.ordered: set[_Ref] = set()
        self.links: list[tuple[_Ref, _Ref]] = []
        self.roles: set[str] = set()
        self.uses_roles = False
        self.uses_authentication = False
        self.actions: set[str] = set()
        self.limits: dict[str, None] = {}
        self.assumptions: dict[str, None] = {}

    def limit(self, text: str) -> None:
        self.limits.setdefault(text)

    # -- reading policies -----------------------------------------------------------------

    def read_engine(self, engine: AuthorizationEngine, actions: frozenset[str] | None) -> None:
        if type(engine) is not AuthorizationEngine:
            self.limit(f"The engine is a {type(engine).__name__}, which may decide differently.")
        if type(engine._strategy) is not DenyOverrides:
            self.limit(
                f"The decision strategy is a {type(engine._strategy).__name__}: only "
                "deny-overrides is analysed."
            )
        for policy in engine.policies:
            targets = getattr(policy, "actions", None)
            if (
                actions is not None
                and type(policy) in _TARGETED
                and isinstance(targets, frozenset)
                and not targets & actions
            ):
                continue  # Never asked about an action the invariant covers.
            self._policy(policy)

    def _policy(self, policy: object) -> None:
        kind = type(policy)
        name = str(getattr(policy, "name", kind.__name__))
        if kind is RequestSchemaPolicy:
            checking = cast(RequestSchemaPolicy, policy)
            if checking.enforce and checking.schema != self.schema:
                self.limit(f"Policy {name!r} denies by a request schema that is not this one.")
            return
        actions = getattr(policy, "actions", None)
        if isinstance(actions, frozenset):
            self.actions.update(action for action in actions if isinstance(action, str))
        if kind is AttributePolicy:
            attribute = cast(AttributePolicy, policy)
            self.condition(attribute.condition, attribute.operators, f"Policy {name!r}")
        elif kind is RolePolicy and cast(RolePolicy, policy).hierarchy is None:
            self.uses_roles = True
            self.roles.update(cast(RolePolicy, policy).required_roles)
        elif kind is AuthenticatedPolicy:
            self.uses_authentication = True
        else:
            if kind is OwnerPolicy:
                # Not analysed, but worth trying: the values it compares.
                owner = cast(OwnerPolicy, policy)
                self._pair(
                    _SUBJECT_ID, (AttributeSource.RESOURCE, "attributes"), owner.owner_attribute
                )
                self.uses_authentication = True
            elif kind is TenantBoundaryPolicy:
                tenant = cast(TenantBoundaryPolicy, policy)
                self._pair(
                    (AttributeSource.SUBJECT, f"attributes.{tenant.subject_attribute}"),
                    (AttributeSource.RESOURCE, "attributes"),
                    tenant.resource_attribute,
                )
            elif kind is RolePolicy:
                self.uses_roles = True
                self.roles.update(cast(RolePolicy, policy).required_roles)
            detail = " with a role hierarchy" if kind is RolePolicy else ""
            self.limit(
                f"Policy {name!r} is a {kind.__name__}{detail}, whose decision is not "
                "worked out for every request."
            )

    def _pair(self, left: _Ref, right_root: _Ref, attribute: str) -> None:
        if "." in attribute or (left[1].count(".") > 1):
            return
        right = (right_root[0], f"{right_root[1]}.{attribute}")
        for ref in (left, right):
            self.refs.setdefault(ref)
            for extra in ("", 0):
                self.constants.setdefault(ref, {})[_exact_key(extra)] = extra
        self.links.append((left, right))

    def condition(self, condition: object, operators: OperatorRegistry, where: str) -> None:
        # Exact types only: a subclass may evaluate differently.
        kind = type(condition)
        if kind is Comparison:
            self._comparison(cast(Comparison, condition), operators, where)
        elif kind is Not:
            self.condition(cast(Not, condition).condition, operators, where)
        elif kind is AllOf or kind is AnyOf:
            for child in cast("AllOf | AnyOf", condition).conditions:
                self.condition(child, operators, where)
        else:
            self.limit(
                f"{where} holds a condition of type {kind.__name__}, whose result is "
                "not worked out for every request."
            )

    def _operand(self, operand: object, where: str) -> _Ref | Literal | None:
        if type(operand) is Literal:
            return operand
        if type(operand) is AttributeRef:
            ref = (operand.source, operand.path)
            self.refs.setdefault(ref)
            return ref
        self.limit(
            f"{where} compares an operand of type {type(operand).__name__}, which is "
            "not worked out for every request."
        )
        return None

    def _comparison(self, comparison: Comparison, operators: OperatorRegistry, where: str) -> None:
        operator = comparison.operator
        left = self._operand(comparison.left, where)
        if operator in _EXISTENCE:
            return
        right = None if comparison.right is None else self._operand(comparison.right, where)
        if left is None or right is None:
            return
        if not operators.contains(operator):
            return  # Never evaluated: indeterminate for every request.
        if operators._operators.get(operator) is not _BUILTIN_OPERATORS.get(operator):
            self.limit(f"{where} uses the custom operator {operator!r}.")
            return
        left_literal, right_literal = isinstance(left, Literal), isinstance(right, Literal)
        if left_literal and right_literal:
            return  # The same for every request.
        if not left_literal and not right_literal:
            self._two_references(cast(_Ref, left), cast(_Ref, right), operator, where)
            return
        ref = cast(_Ref, right if left_literal else left)
        value = cast(Literal, left if left_literal else right).value
        label = f"{ref[0].value}.{ref[1]}"
        if ref == _ROLES:
            # A subject's roles are a set of names: any built-in operator on
            # them depends only on which of the names it is given they hold.
            self.uses_roles = True
            self.roles.update(_names(value))
        elif operator in _EQUALITY:
            if _is_scalar(value):
                self._constant(ref, value)
            else:
                self.limit(f"{where} compares {label} with a value that is not a single value.")
        elif operator in _MEMBERSHIP and not left_literal:
            if type(value) in (tuple, frozenset) and all(
                _is_scalar(member) for member in cast("Collection[object]", value)
            ):
                for member in cast("Collection[object]", value):
                    self._constant(ref, member)
            else:
                self.limit(f"{where} looks for {label} in something other than a list of values.")
        elif operator in _ORDERING:
            if _is_number(value):
                self._constant(ref, value)
                self.ordered.add(ref)
            # Ordered against anything else it is never evaluated.
        else:
            self.limit(f"{where} reads {label} as a collection.")

    def _two_references(self, left: _Ref, right: _Ref, operator: str, where: str) -> None:
        if operator not in _EQUALITY or _ROLES in (left, right) or _ACTION_NAME in (left, right):
            self.limit(
                f"{where} compares {left[0].value}.{left[1]} with {right[0].value}.{right[1]} "
                f"using {operator!r}: only eq and neq between two attributes are analysed."
            )
            return
        self.links.append((left, right))

    def _constant(self, ref: _Ref, value: object) -> None:
        self.constants.setdefault(ref, {})[_exact_key(value)] = value

    # -- what a request can hold ----------------------------------------------------------

    def settle(self) -> None:
        """Note what the built requests cannot stand for."""

        by_source: dict[AttributeSource, list[str]] = {}
        for source, path in self.refs:
            by_source.setdefault(source, []).append(path)
            if path == "attributes" and source is not AttributeSource.CONTEXT:
                self.limit(f"{source.value}.attributes is read as one value.")
        for source, paths in by_source.items():
            for shorter, longer in combinations(sorted(paths, key=len), 2):
                if longer.startswith(shorter + ".") and not (
                    source is not AttributeSource.CONTEXT and shorter in _FIXED[source]
                ):
                    self.limit(
                        f"{source.value}.{shorter} and {source.value}.{longer} are both "
                        "read: one lies inside the other."
                    )
        for group in self._groups():
            if len(group) > 1 and any(ref in self.ordered for ref in group):
                self.limit(
                    "An attribute that is ordered against a number is also compared "
                    "with another attribute."
                )

    def _groups(self) -> list[list[_Ref]]:
        """References joined by a comparison between them, and the rest one by one."""

        parent: dict[_Ref, _Ref] = {ref: ref for ref in self.refs}

        def find(ref: _Ref) -> _Ref:
            while parent[ref] != ref:
                parent[ref] = parent[parent[ref]]
                ref = parent[ref]
            return ref

        for left, right in self.links:
            parent[find(left)] = find(right)
        groups: dict[_Ref, list[_Ref]] = {}
        for ref in self.refs:
            groups.setdefault(find(ref), []).append(ref)
        return list(groups.values())

    def _always_absent(self, ref: _Ref) -> bool:
        source, path = ref
        if source is AttributeSource.CONTEXT:
            return False
        first, *rest = path.split(".")
        if first == "attributes":
            return not rest
        return first not in _FIXED[source] or bool(rest)

    def scopes(self, action: str) -> list[_Scope]:
        """The requests there are for ``action``, by what their resource can be.

        Of the resource kinds that look the same to the policies there is one.
        """

        schema = self.schema
        if schema.actions is not None and action not in schema.actions:
            return []
        scope = schema._scope(frozenset({action}))
        kinds: Collection[str | None] | None = scope.kinds
        if kinds is None:
            if schema.resource_kinds is None:
                return [scope]
            kinds = [None, *schema.resource_kinds]
        told_apart: set[object] = set()
        for group in self._groups():
            if _RESOURCE_KIND in group:
                for ref in group:
                    told_apart.update(self.constants.get(ref, {}).values())
                    if ref != _RESOURCE_KIND:  # What the kind is compared with.
                        for declared in scope.find(*ref).declared:
                            told_apart.update(declared.values or ())
        found: list[_Scope] = []
        looks: list[object] = []
        for kind in sorted(kinds, key=lambda kind: (kind is not None, kind or "")):
            at = scope.at(kind)
            look: list[object] = [self._look(at)]
            if _RESOURCE_KIND in self.refs:
                look.append(kind if kind is None or kind in told_apart else ...)
            if look not in looks:
                looks.append(look)
                found.append(at)
        return found

    def _look(self, scope: _Scope) -> list[object]:
        """What the policies can see of the resources in ``scope``, but for their kind."""

        roots = scope.roots(AttributeSource.RESOURCE)
        found: list[object] = []
        for source, path in self.refs:
            if source is AttributeSource.RESOURCE and path != "kind":
                # All the attributes together, of which most are not read, are
                # one kind's own.
                first, *rest = path.split(".")
                found += [
                    _walk(roots, [first, *rest[:length]]).declared
                    for length in range(min(len(rest), 1), len(rest) + 1)
                ]
        return found

    def values(self, taken: set[str], scope: _Scope) -> dict[_Ref, list[object]]:
        """For each reference, one value for every case a comparison can tell apart.

        The values are ones that the requests of ``scope`` can have. A
        reference that none of them has is left out.
        """

        can: dict[_Ref, _Declared] = {}
        for ref in self.refs:
            described = scope.find(*ref).declared
            if described and ref not in (_ROLES, _ACTION_NAME) and not self._always_absent(ref):
                (can[ref],) = described  # One action and one kind: one description.
        for pair in self.links:
            self._compared([can[ref] for ref in pair if ref in can])
        found: dict[_Ref, list[object]] = {}
        for group in self._groups():
            constants: dict[object, object] = {}
            for ref in group:
                constants.update(self.constants.get(ref, {}))
            if _SUBJECT_ID in group:
                # Empty for a subject that is not authenticated, and for no other.
                constants[_exact_key("")] = ""
            members = {ref: can[ref] for ref in group if ref in can}
            ordered = any(ref in self.ordered for ref in group)
            others = _others(members, constants, ordered, taken)
            for ref, declared in members.items():
                if ref == _AUTHENTICATED:
                    found[ref] = [True, False]
                    continue
                candidates = [None, declared.with_nan(), *constants.values(), *others]
                fits = [value for value in candidates if _holds(declared, value)]
                absent = [MISSING] if scope.find(*ref).missing else []
                found[ref] = _distinct([*absent, *fits])
        return found

    def _compared(self, pair: Sequence[_Declared]) -> None:
        """Note when two attributes that are compared can both be lists or objects."""

        if len(pair) == 2 and all(
            declared.types is None or declared.types & _CONTAINERS for declared in pair
        ):
            if all(declared.types is None for declared in pair):
                self.assumptions.setdefault(_SCALARS_ASSUMED)
            else:
                self.limit("Two attributes that can be lists or objects are compared.")


def _holds(declared: _Declared, value: object) -> bool:
    if value is _IMPOSSIBLE:
        return False
    check = _Check(suggest=False)
    declared.check(value, "", check)
    return not check.found


def _others(
    can: Mapping[_Ref, _Declared],
    constants: Mapping[object, object],
    ordered: bool,
    taken: set[str],
) -> list[object]:
    """Values beside the constants, for the attributes of one group.

    Which values they are makes no difference, only which of them are equal
    and, for numbers in order, between which constants they lie. So for each
    set of attributes that can share a value there are as many values as it
    has members, or as there are. A value that fewer attributes can have is
    left out where there is no end of values that these and more can have.
    """

    values = [value for declared in can.values() for value in declared.values or ()]
    # Each of them once: they are counted below.
    listed = {_exact_key(value): value for value in (True, False, *values) if value is not None}
    numbers = sorted({cast(float, value) for value in constants.values() if _is_number(value)})
    found: list[object] = []
    endless: list[frozenset[_Ref]] = []

    def holders(value: object) -> frozenset[_Ref]:
        return frozenset(ref for ref, declared in can.items() if _holds(declared, value))

    def needed(who: frozenset[_Ref]) -> bool:
        return bool(who) and not any(who <= other for other in endless)

    integers = (n for n in count(1) if not {_exact_key(n)} & (constants.keys() | listed.keys()))
    makers: list[Callable[[], object]] = [lambda: _fresh(taken), *_python_values()]
    if not ordered:
        makers.insert(1, lambda: next(integers))
    for make in makers:
        value = make()
        who = holders(value)
        if needed(who):
            endless.append(who)
            found += [value, *(make() for _ in range(len(who) - 1))]

    counted: dict[tuple[int | None, frozenset[_Ref]], int] = {}
    for value in listed.values():
        if _exact_key(value) in constants:
            continue
        who = holders(value)
        in_order = ordered and _is_number(value)
        between = bisect_left(numbers, cast(float, value)) if in_order else None
        so_far = counted.get((between, who), 0)
        if so_far < len(who) and (between is not None or needed(who)):
            counted[between, who] = so_far + 1
            found.append(value)

    for declared in can.values():
        for kind in sorted(_CONTAINERS & (declared.types or frozenset())):
            only = _Declared(
                frozenset({kind}), items=declared.items, attributes=declared.attributes
            )
            value = only.sample({})
            if needed(holders(value)):
                found.append(value)
    return [*found, *(_gaps(numbers) if ordered else ())]


def _python_values() -> list[Callable[[], object]]:
    """Makers of values that an application can pass and that no policy document can hold."""

    number = count(1)
    start = datetime(2000, 1, 1, tzinfo=timezone.utc)
    return [
        lambda: UUID(int=next(number)),
        lambda: Decimal(next(number)),
        lambda: start.date() + timedelta(days=next(number)),
        lambda: start + timedelta(days=next(number)),
    ]


def _fresh(taken: set[str]) -> str:
    index = len(taken)
    while True:
        index += 1
        name = f"other-{index}"
        if name not in taken:
            taken.add(name)
            return name


def _distinct(values: Iterable[object]) -> list[object]:
    seen: set[object] = set()
    kept: list[object] = []
    for value in values:
        if value is MISSING:
            key: object = ("missing",)
        elif _is_scalar(value):
            key = _exact_key(value)
        else:
            key = (type(value), repr(value))
        if key not in seen:
            seen.add(key)
            kept.append(value)
    return kept


def _infinite(number: float) -> bool:
    # An integer can be too large to ask math.isinf about.
    return isinstance(number, float) and math.isinf(number)


def _floats_near(number: float) -> list[float]:
    try:
        near = float(number)
    except OverflowError:  # An integer beyond every float.
        return []
    return [near, math.nextafter(near, math.inf), math.nextafter(near, -math.inf)]


def _strictly_between(low: float | None, high: float | None) -> float | int | None:
    """A number above ``low`` and below ``high``, or None when there is none.

    If any integer lies between them, the one after ``low`` does; if any
    float does, the first float above ``low`` does. Both are tried.
    """

    candidates: list[float | int] = [0]
    if low is not None and not _infinite(low):
        candidates += [math.floor(low) + 1, *_floats_near(low)]
    if high is not None and not _infinite(high):
        candidates += [math.ceil(high) - 1, *_floats_near(high)]
    for candidate in candidates:
        if isinstance(candidate, float) and (math.isnan(candidate) or math.isinf(candidate)):
            continue
        if (low is None or candidate > low) and (high is None or candidate < high):
            return candidate
    return None


def _gaps(numbers: Sequence[float]) -> list[float | int]:
    """One number below, between each neighbouring pair of, and above ``numbers``."""

    if not numbers:
        return []
    edges: list[float | None] = [None, *numbers, None]
    found = (_strictly_between(low, high) for low, high in zip(edges, edges[1:], strict=False))
    return [number for number in found if number is not None]


def _nest(target: dict[str, object], path: Sequence[str], value: object) -> None:
    for segment in path[:-1]:
        inner = target.get(segment)
        if not isinstance(inner, dict):
            inner = {}
            target[segment] = inner
        target = inner
    target[path[-1]] = value


_BUILTINS: Final = _frozen_builtin_registry()


class _Requests:
    """The requests that stand for every request of one scope."""

    def __init__(self, world: _World, action: str, taken: set[str], scope: _Scope) -> None:
        taken = set(taken)
        self.action = action
        self.schema = world.schema
        self.roles = sorted(world.roles)
        if world.uses_roles:
            declared = world.schema.roles
            if declared is None:
                self.roles.append(_fresh(taken))
            else:
                # One of the roles that no policy names stands for all of them.
                others = sorted(declared - world.roles)
                self.roles = [role for role in self.roles if role in declared] + others[:1]
        self.subject_id = _fresh(taken)
        values = world.values(taken, scope)
        if world.uses_authentication or _SUBJECT_ID in values:
            values.setdefault(_AUTHENTICATED, [True, False])
        self._resource = [ref for ref in values if ref[0] is AttributeSource.RESOURCE]
        self._others = [ref for ref in values if ref[0] is not AttributeSource.RESOURCE]
        self._values = values
        self.kind = _fresh(taken)
        self._without_resource = self._with_resource = True
        if scope.kinds is None:
            self._with_resource = any(ref[0] is AttributeSource.RESOURCE for ref in world.refs)
        else:
            (kind,) = scope.kinds
            self._without_resource, self._with_resource = kind is None, kind is not None
            self.kind = kind or self.kind

    @property
    def count(self) -> int:
        """How many cases there are. Some may not be a request there can be."""

        resources = 1 if self._with_resource else 0
        for ref in self._resource:
            resources *= len(self._values[ref])
        resources += self._without_resource
        total: int = (1 << len(self.roles)) * resources
        for ref in self._others:
            total *= len(self._values[ref])
        return total

    def _resources(self) -> Iterator[dict[_Ref, object] | None]:
        if self._without_resource:
            yield None
        if self._with_resource:
            for chosen in product(*(self._values[ref] for ref in self._resource)):
                yield dict(zip(self._resource, chosen, strict=True))

    def _role_sets(self) -> Iterator[frozenset[str]]:
        for size in range(len(self.roles) + 1):
            for chosen in combinations(self.roles, size):
                yield frozenset(chosen)

    def __iter__(self) -> Iterator[AuthorizationRequest | None]:
        """Every case: its request, or ``None`` when there can be no such request."""

        for others in product(*(self._values[ref] for ref in self._others)):
            assigned = dict(zip(self._others, others, strict=True))
            for resource in self._resources():
                for roles in self._role_sets():
                    yield self._build(self.action, assigned, resource, roles)

    def _build(
        self,
        action: str,
        assigned: Mapping[_Ref, object],
        resource: Mapping[_Ref, object] | None,
        roles: frozenset[str],
    ) -> AuthorizationRequest | None:
        # For each part of the request, what is at which path, and which have nothing.
        trees: dict[AttributeSource, dict[str, object]] = {part: {} for part in AttributeSource}
        absent: dict[AttributeSource, dict[str, object]] = {part: {} for part in AttributeSource}
        for (source, path), value in (*assigned.items(), *(resource or {}).items()):
            if value is MISSING:
                _nest(absent[source], path.split("."), None)
            else:
                _nest(trees[source], path.split("."), value)

        def attributes(
            described: _Attributes, source: AttributeSource, required: bool = True
        ) -> dict[str, object]:
            """What was chosen, and beside it what the schema requires."""

            given, lacking = trees[source], absent[source]
            if source is not AttributeSource.CONTEXT:
                given = cast("dict[str, object]", given.get("attributes", {}))
                lacking = cast("dict[str, object]", lacking.get("attributes", {}))
            whole = described.complete(given, cast(_Absent, lacking), required=required)
            if whole is None:
                raise ValueError("an attribute is to be absent that the schema requires.")
            return whole

        schema = self.schema
        subject, held = trees[AttributeSource.SUBJECT], trees[AttributeSource.RESOURCE]
        kind = cast(str, held.get("kind", self.kind))
        try:
            return AuthorizationRequest(
                subject=self._subject(subject, roles, attributes),
                action=action,
                resource=None
                if resource is None
                else Resource(
                    kind,
                    cast("str | None", held.get("id")),
                    attributes(
                        _NOT_DESCRIBED if schema._kinds is None else schema._kinds[kind],
                        AttributeSource.RESOURCE,
                    ),
                ),
                context=attributes(schema._context, AttributeSource.CONTEXT),
                action_attributes=attributes(
                    _NOT_DESCRIBED
                    if schema._actions is None
                    else schema._actions[action].attributes,
                    AttributeSource.ACTION,
                ),
            )
        except (TypeError, ValueError):
            # Not a request there can be: an authenticated subject with no
            # identifier, a value a request refuses to carry, a required
            # attribute that is absent.
            return None

    def _subject(
        self,
        chosen: Mapping[str, object],
        roles: frozenset[str],
        attributes: Callable[[_Attributes, AttributeSource, bool], dict[str, object]],
    ) -> Subject:
        described = self.schema._subject
        authenticated = cast("bool | None", chosen.get("authenticated"))
        if authenticated is None:
            # No policy asks. Only a subject that is not authenticated can lack
            # an attribute that the schema requires.
            try:
                attributes(described, AttributeSource.SUBJECT, True)
                authenticated = True
            except ValueError:
                authenticated = False
        return Subject(
            cast(str, chosen.get("id", self.subject_id)),
            authenticated=authenticated,
            roles=roles,
            attributes=attributes(described, AttributeSource.SUBJECT, authenticated),
        )


def _world(
    engine: AuthorizationEngine, invariant: Invariant, action: str | None, schema: RequestSchema
) -> _World:
    world = _World(schema)
    actions = invariant.actions if action is None else frozenset({action})
    world.read_engine(engine, actions)
    if invariant.when is not None:
        world.condition(invariant.when, _BUILTINS, f"Invariant {invariant.name!r}")
    world.settle()
    return world


def _names_in_use(world: _World) -> set[str]:
    taken = {
        value
        for constants in world.constants.values()
        for value in constants.values()
        if isinstance(value, str)
    }
    return taken | world.roles | world.actions | _names(world.schema._document)


def _every_action(world: _World, taken: set[str]) -> tuple[list[str], list[str]]:
    """Every action a policy or a comparison names, and those that stand for the others."""

    named = {
        value
        for value in world.constants.get(_ACTION_NAME, {}).values()
        if type(value) is str and value
    } | world.actions
    described = world.schema._actions
    if described is None:
        return sorted(named), [_fresh(taken)]
    others: list[str] = []
    for action in sorted(described.keys() - named):
        # Of the actions with the same requests, one stands for all.
        if not any(described[action] == described[other] for other in others):
            others.append(action)
    return sorted(named & described.keys()), others


class _SilentRequestSchemaPolicy(RequestSchemaPolicy):
    """Decides the same, and logs nothing: these requests are not the application's."""

    __slots__ = ()

    def _log(
        self,
        action: str,
        found: Sequence[SchemaViolation],
        with_suggestions: Callable[[], Sequence[SchemaViolation]],
    ) -> None:
        pass


def _quiet(engine: AuthorizationEngine) -> AuthorizationEngine:
    """The same policies and settings, without the audit sink and the log."""

    policies = [
        _SilentRequestSchemaPolicy(policy.schema, enforce=policy.enforce, name=policy.name)
        if type(policy) is RequestSchemaPolicy
        else policy
        for policy in engine.policies
    ]
    return AuthorizationEngine(
        policies,
        strategy=engine._strategy,
        policy_error_mode=engine._policy_error_mode,
        strategy_error_mode=engine._strategy_error_mode,
    )


def _decide(engine: AuthorizationEngine, request: AuthorizationRequest) -> Decision | None:
    try:
        return engine.decide(request)
    except Exception:
        # A policy raised and the engine is set to raise: nothing is allowed.
        return None


def _enforced(engine: AuthorizationEngine) -> RequestSchema | None:
    """The request schema by which the engine denies, if it has one."""

    for policy in engine.policies:
        if type(policy) is RequestSchemaPolicy and policy.enforce:
            return policy.schema
    return None


def _prove_one(
    engine: AuthorizationEngine,
    quiet: AuthorizationEngine,
    invariant: Invariant,
    max_requests: int,
    schema: RequestSchema,
    enforced: bool,
) -> ProofResult:
    # First everything that is read for any action the invariant covers, for
    # the names in use; then one action at a time, with only the policies
    # that are asked about it.
    whole = _world(engine, invariant, None, schema)
    taken = _names_in_use(whole) | set(invariant.actions or ())
    if invariant.actions is None:
        named, others = _every_action(whole, taken)
        actions = [*named, *others]
    else:
        actions = sorted(invariant.actions)

    limits: dict[str, None] = dict(whole.limits)
    assumptions: dict[str, None] = {}
    if schema is not _NO_SCHEMA and not (enforced and invariant.expect is Effect.DENY):
        assumptions[_CONFORMING_DENIED if enforced else _CONFORMING_ASSUMED] = None
    tried = checked = applied = cases = 0
    for action in actions:
        world = _world(engine, invariant, action, schema)
        for scope in world.scopes(action):
            requests = _Requests(world, action, taken, scope)
            cases += requests.count
            for request in islice(requests, max(0, max_requests - tried)):
                tried += 1
                if request is None:
                    continue
                checked += 1
                if invariant.when is not None:
                    try:
                        state = invariant.when.evaluate(request, _BUILTINS).state
                    except Exception:
                        limits.setdefault(
                            f"Invariant {invariant.name!r} has a condition that raised."
                        )
                        continue
                    if state is not ConditionState.MATCH:
                        continue
                applied += 1
                decision = _decide(quiet, request)
                effect = Effect.DENY if decision is None else decision.effect
                if effect is not invariant.expect:
                    return ProofResult(invariant, VIOLATED, checked, applied, request, decision)
        limits.update(world.limits)
        assumptions.update(world.assumptions)
    if cases > max_requests:
        limits.setdefault(
            f"There are {cases} cases to check, more than the limit of {max_requests}: "
            f"only the first {max_requests} were."
        )
    if limits:
        return ProofResult(invariant, UNKNOWN, checked, applied, limits=tuple(limits))
    return ProofResult(invariant, PROVED, checked, applied, assumptions=tuple(assumptions))


def prove(
    engine: AuthorizationEngine,
    invariants: Iterable[Invariant],
    *,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    schema: RequestSchema | None = None,
) -> ProofReport:
    """Check each invariant against ``engine``'s policies for every request.

    With ``schema`` "every request" is every one that conforms to it. Without
    it, the schema of a ``RequestSchemaPolicy`` that denies is used, if the
    engine has one. An answer that leaves requests out says so in its
    ``assumptions``.

    Nothing is audited and nothing is enforced: the requests are decided by a
    copy of the engine without its audit sink. ``max_requests`` bounds the
    work for one invariant; a policy set that needs more is answered
    ``unknown``, never ``proved``.
    """

    if not isinstance(engine, AuthorizationEngine):
        raise TypeError("prove requires an AuthorizationEngine.")
    if type(max_requests) is not int or max_requests < 1:
        raise ValueError("max_requests must be a positive integer.")
    if schema is not None and not isinstance(schema, RequestSchema):
        raise TypeError("schema must be a RequestSchema.")
    chosen = tuple(invariants)
    if not all(isinstance(invariant, Invariant) for invariant in chosen):
        raise TypeError("invariants must be Invariant objects.")
    quiet, denies = _quiet(engine), _enforced(engine)
    schema = schema or denies or _NO_SCHEMA
    return ProofReport(
        tuple(
            _prove_one(engine, quiet, invariant, max_requests, schema, schema == denies)
            for invariant in chosen
        )
    )


# -- comparing two policy sets ---------------------------------------------------------------

EQUIVALENT: Final = "equivalent"
WIDER: Final = "wider"
NARROWER: Final = "narrower"
INCOMPARABLE: Final = "incomparable"


def _relation(allowed: bool, denied: bool) -> str:
    if allowed and denied:
        return INCOMPARABLE
    if allowed:
        return WIDER
    return NARROWER if denied else EQUIVALENT


@dataclass(frozen=True, slots=True)
class ActionComparison:
    """How two policy sets differ for one action.

    ``action`` is ``None`` for every action neither set names. ``relation``
    says what was found: ``wider`` when the new set allows a request the old
    one denies, ``narrower`` when it denies one the old one allows,
    ``incomparable`` when both, ``equivalent`` when neither.

    ``exact`` says whether that is the whole truth. A request that was found
    is always real, so ``incomparable`` is always exact; for the others,
    ``exact`` is false when the policies hold something that is not worked out
    for every request (``limits`` says what), and then a difference that was
    not found may still exist.
    """

    action: str | None
    relation: str
    exact: bool
    requests_checked: int
    newly_allowed: AuthorizationRequest | None = None
    newly_denied: AuthorizationRequest | None = None
    limits: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        document: dict[str, object] = {
            "action": self.action,
            "relation": self.relation,
            "exact": self.exact,
            "requests_checked": self.requests_checked,
            "limits": list(self.limits),
            "assumptions": list(self.assumptions),
        }
        if self.newly_allowed is not None:
            document["newly_allowed"] = _request_document(self.newly_allowed)
        if self.newly_denied is not None:
            document["newly_denied"] = _request_document(self.newly_denied)
        return document


@dataclass(frozen=True, slots=True)
class ExactComparison:
    """What :func:`compare_exactly` found, action by action."""

    actions: tuple[ActionComparison, ...]

    @property
    def relation(self) -> str:
        """The relation over every action together."""

        return _relation(
            any(item.newly_allowed is not None for item in self.actions),
            any(item.newly_denied is not None for item in self.actions),
        )

    @property
    def exact(self) -> bool:
        """Whether no difference can exist beyond the ones found."""

        return self.relation == INCOMPARABLE or all(item.exact for item in self.actions)

    @property
    def widened(self) -> tuple[ActionComparison, ...]:
        return tuple(item for item in self.actions if item.newly_allowed is not None)

    @property
    def narrowed(self) -> tuple[ActionComparison, ...]:
        return tuple(item for item in self.actions if item.newly_denied is not None)

    @property
    def unsettled(self) -> tuple[ActionComparison, ...]:
        """The actions for which a difference could exist that was not found."""

        return tuple(item for item in self.actions if not item.exact)

    def to_dict(self) -> dict[str, object]:
        return {
            "relation": self.relation,
            "exact": self.exact,
            "actions": [item.to_dict() for item in self.actions],
        }


def compare_exactly(
    before: AuthorizationEngine,
    after: AuthorizationEngine,
    *,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    schema: RequestSchema | None = None,
) -> ExactComparison:
    """Compare what two policy sets decide for every request, with no test cases.

    For each action either set names, and once for every other action, the
    answer is whether ``after`` is ``equivalent`` to ``before``, ``wider``
    (it allows a request ``before`` denies), ``narrower`` or
    ``incomparable``, with a real request for each difference found. Only
    allow and deny are compared, not which policy decided or the reason.

    With ``schema`` only requests that conform to it are compared. Without
    it, the schema by which both engines deny is used, if it is the same.

    ``max_requests`` bounds the work for one action. Nothing is audited.
    """

    engines = (before, after)
    if not all(isinstance(engine, AuthorizationEngine) for engine in engines):
        raise TypeError("compare_exactly requires two AuthorizationEngine objects.")
    if type(max_requests) is not int or max_requests < 1:
        raise ValueError("max_requests must be a positive integer.")

    if schema is not None and not isinstance(schema, RequestSchema):
        raise TypeError("schema must be a RequestSchema.")
    denies = [_enforced(engine) for engine in engines]
    if schema is None and denies[0] == denies[1]:
        schema = denies[0]
    compared = schema or _NO_SCHEMA
    assumed = compared is not _NO_SCHEMA and denies != [compared, compared]
    # Requests for a schema that only one engine has can still show a difference.
    schemas = [compared, *(other for other in denies if other not in (None, compared))]

    def world(action: str | None, requests: RequestSchema) -> _World:
        found = _World(requests)
        for engine in engines:
            found.read_engine(engine, None if action is None else frozenset({action}))
        found.settle()
        return found

    taken = {name for each in schemas for name in _names_in_use(world(None, each))}
    named, others = _every_action(world(None, compared), taken)
    asked: list[tuple[str | None, list[str]]] = [(name, [name]) for name in named]
    if others:
        asked.append((None, others))
    old, new = _quiet(before), _quiet(after)
    results = []
    for label, actions in asked:
        limits: dict[str, None] = {}
        assumptions = dict.fromkeys([_CONFORMING_ASSUMED] if assumed else [])
        tried = checked = cases = 0
        allowed: AuthorizationRequest | None = None
        denied: AuthorizationRequest | None = None
        for action, each in product(actions, schemas):
            found = world(action, each)
            for scope in found.scopes(action):
                requests = _Requests(found, action, taken, scope)
                cases += requests.count
                for request in islice(requests, max(0, max_requests - tried)):
                    if allowed is not None and denied is not None:
                        break
                    tried += 1
                    if request is None:
                        continue
                    checked += 1
                    was, now = _decide(old, request), _decide(new, request)
                    was_allowed = was is not None and was.effect is Effect.ALLOW
                    now_allowed = now is not None and now.effect is Effect.ALLOW
                    if now_allowed and not was_allowed and allowed is None:
                        allowed = request
                    elif was_allowed and not now_allowed and denied is None:
                        denied = request
            if each is compared:
                limits.update(found.limits)
                assumptions.update(found.assumptions)
        if cases > max_requests:
            limits.setdefault(
                f"There are {cases} cases to check, more than the limit of "
                f"{max_requests}: only the first {max_requests} were."
            )
        both = allowed is not None and denied is not None
        results.append(
            ActionComparison(
                label,
                _relation(allowed is not None, denied is not None),
                both or not limits,
                checked,
                allowed,
                denied,
                () if both else tuple(limits),
                tuple(assumptions),
            )
        )
    return ExactComparison(tuple(results))


__all__ = [
    "DEFAULT_MAX_REQUESTS",
    "INVARIANT_SCHEMA_VERSION",
    "PROVED",
    "UNKNOWN",
    "VIOLATED",
    "Invariant",
    "InvariantError",
    "ProofReport",
    "ProofResult",
    "invariants_from_dict",
    "prove",
]

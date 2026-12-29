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
"""

from __future__ import annotations

import math
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import combinations, islice, product
from typing import Final, cast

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
_SCALARS_ASSUMED: Final = (
    "Attributes that are compared with each other hold text, numbers, booleans or null."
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
    return value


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

    def __init__(self) -> None:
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
        self.assumptions.setdefault(_SCALARS_ASSUMED)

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

    def values(self, taken: set[str]) -> dict[_Ref, list[object]]:
        """For each reference, one value for every case a comparison can tell apart."""

        found: dict[_Ref, list[object]] = {}
        for group in self._groups():
            constants: dict[object, object] = {}
            for ref in group:
                constants.update(self.constants.get(ref, {}))
            if len(group) > 1:
                # What a reference with a fixed type can hold, the one it is
                # compared with can hold too.
                typed: tuple[object, ...] = ()
                if _AUTHENTICATED in group:
                    typed += (True, False)
                if _SUBJECT_ID in group:
                    typed += ("",)
                for value in typed:
                    constants[_exact_key(value)] = value
            fresh = [_fresh(taken) for _ in group]
            numbers = sorted(
                {cast(float, value) for value in constants.values() if _is_number(value)}
            )
            between = _gaps(numbers) if any(ref in self.ordered for ref in group) else []
            for ref in group:
                if ref in (_ROLES, _ACTION_NAME) or self._always_absent(ref):
                    continue
                if ref == _AUTHENTICATED:
                    found[ref] = [True, False]
                    continue
                candidates: list[object] = [*constants.values(), *fresh, *between]
                if ref == _SUBJECT_ID:
                    # Text, and empty only for a subject that is not authenticated.
                    candidates = [*candidates, ""]
                    candidates = [value for value in candidates if type(value) is str]
                elif ref == _RESOURCE_KIND:
                    candidates = [value for value in candidates if type(value) is str and value]
                elif ref == _RESOURCE_ID:
                    candidates = [None, *(value for value in candidates if type(value) is str)]
                else:
                    candidates = [MISSING, None, math.nan, *candidates]
                found[ref] = _distinct(candidates)
        return found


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
        elif type(value) is float and math.isnan(value):
            key = ("nan",)
        else:
            key = _exact_key(value)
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
    """The requests that stand for every request an invariant applies to."""

    def __init__(self, world: _World, action: str, taken: set[str]) -> None:
        taken = set(taken)
        self.action = action
        roles = sorted(world.roles)
        if world.uses_roles:
            roles.append(_fresh(taken))
        self.roles = roles
        self.subject_id = _fresh(taken)
        values = world.values(taken)
        if world.uses_authentication or _SUBJECT_ID in values:
            values.setdefault(_AUTHENTICATED, [True, False])
        self._resource = [ref for ref in values if ref[0] is AttributeSource.RESOURCE]
        self._others = [ref for ref in values if ref[0] is not AttributeSource.RESOURCE]
        self._values = values
        self._uses_resource = any(ref[0] is AttributeSource.RESOURCE for ref in world.refs)
        self.kind = _fresh(taken)

    @property
    def count(self) -> int:
        resources = 1
        if self._uses_resource:
            for ref in self._resource:
                resources *= len(self._values[ref])
            resources += 1
        total: int = (1 << len(self.roles)) * resources
        for ref in self._others:
            total *= len(self._values[ref])
        return total

    def _resources(self) -> Iterator[dict[_Ref, object] | None]:
        yield None
        if self._uses_resource:
            for chosen in product(*(self._values[ref] for ref in self._resource)):
                yield dict(zip(self._resource, chosen, strict=True))

    def _role_sets(self) -> Iterator[frozenset[str]]:
        for size in range(len(self.roles) + 1):
            for chosen in combinations(self.roles, size):
                yield frozenset(chosen)

    def __iter__(self) -> Iterator[AuthorizationRequest]:
        for others in product(*(self._values[ref] for ref in self._others)):
            assigned = dict(zip(self._others, others, strict=True))
            for resource in self._resources():
                for roles in self._role_sets():
                    request = self._build(self.action, assigned, resource, roles)
                    if request is not None:
                        yield request

    def _build(
        self,
        action: str,
        assigned: Mapping[_Ref, object],
        resource: Mapping[_Ref, object] | None,
        roles: frozenset[str],
    ) -> AuthorizationRequest | None:
        trees: dict[AttributeSource, dict[str, object]] = {source: {} for source in AttributeSource}
        for (source, path), value in (*assigned.items(), *(resource or {}).items()):
            if value is not MISSING:
                _nest(trees[source], path.split("."), value)
        subject, held, about = (
            trees[AttributeSource.SUBJECT],
            trees[AttributeSource.RESOURCE],
            trees[AttributeSource.ACTION],
        )
        try:
            return AuthorizationRequest(
                subject=Subject(
                    cast(str, subject.get("id", self.subject_id)),
                    authenticated=cast(bool, subject.get("authenticated", True)),
                    roles=roles,
                    attributes=cast("dict[str, object]", subject.get("attributes", {})),
                ),
                action=action,
                resource=None
                if resource is None
                else Resource(
                    cast(str, held.get("kind", self.kind)),
                    cast("str | None", held.get("id")),
                    cast("dict[str, object]", held.get("attributes", {})),
                ),
                context=trees[AttributeSource.CONTEXT],
                action_attributes=cast("dict[str, object]", about.get("attributes", {})),
            )
        except (TypeError, ValueError):
            # Not a request there can be: an authenticated subject with no
            # identifier, a value a request refuses to carry.
            return None


def _world(engine: AuthorizationEngine, invariant: Invariant, action: str | None) -> _World:
    world = _World()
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
    return taken | world.roles | world.actions


def _every_action(world: _World, taken: set[str]) -> list[str]:
    """Every action a policy or a comparison names, and one that none does."""

    named = {
        value
        for value in world.constants.get(_ACTION_NAME, {}).values()
        if type(value) is str and value
    }
    return [*sorted(world.actions | named), _fresh(taken)]


def _quiet(engine: AuthorizationEngine) -> AuthorizationEngine:
    """The same policies and settings, without the audit sink."""

    return AuthorizationEngine(
        engine.policies,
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


def _prove_one(
    engine: AuthorizationEngine,
    quiet: AuthorizationEngine,
    invariant: Invariant,
    max_requests: int,
) -> ProofResult:
    # First everything that is read for any action the invariant covers, for
    # the names in use; then one action at a time, with only the policies
    # that are asked about it.
    whole = _world(engine, invariant, None)
    taken = _names_in_use(whole) | set(invariant.actions or ())
    if invariant.actions is None:
        actions = _every_action(whole, taken)
    else:
        actions = sorted(invariant.actions)

    limits: dict[str, None] = dict(whole.limits)
    assumptions: dict[str, None] = {}
    checked = applied = cases = 0
    for action in actions:
        world = _world(engine, invariant, action)
        limits.update(world.limits)
        assumptions.update(world.assumptions)
        requests = _Requests(world, action, taken)
        cases += requests.count
        for request in islice(requests, max(0, max_requests - checked)):
            checked += 1
            if invariant.when is not None:
                try:
                    state = invariant.when.evaluate(request, _BUILTINS).state
                except Exception:
                    limits.setdefault(f"Invariant {invariant.name!r} has a condition that raised.")
                    continue
                if state is not ConditionState.MATCH:
                    continue
            applied += 1
            decision = _decide(quiet, request)
            effect = Effect.DENY if decision is None else decision.effect
            if effect is not invariant.expect:
                return ProofResult(invariant, VIOLATED, checked, applied, request, decision)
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
) -> ProofReport:
    """Check each invariant against ``engine``'s policies for every request.

    Nothing is audited and nothing is enforced: the requests are decided by a
    copy of the engine without its audit sink. ``max_requests`` bounds the
    work for one invariant; a policy set that needs more is answered
    ``unknown``, never ``proved``.
    """

    if not isinstance(engine, AuthorizationEngine):
        raise TypeError("prove requires an AuthorizationEngine.")
    if type(max_requests) is not int or max_requests < 1:
        raise ValueError("max_requests must be a positive integer.")
    chosen = tuple(invariants)
    if not all(isinstance(invariant, Invariant) for invariant in chosen):
        raise TypeError("invariants must be Invariant objects.")
    quiet = _quiet(engine)
    return ProofReport(
        tuple(_prove_one(engine, quiet, invariant, max_requests) for invariant in chosen)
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
) -> ExactComparison:
    """Compare what two policy sets decide for every request, with no test cases.

    For each action either set names, and once for every other action, the
    answer is whether ``after`` is ``equivalent`` to ``before``, ``wider``
    (it allows a request ``before`` denies), ``narrower`` or
    ``incomparable``, with a real request for each difference found. Only
    allow and deny are compared, not which policy decided or the reason.

    ``max_requests`` bounds the work for one action. Nothing is audited.
    """

    engines = (before, after)
    if not all(isinstance(engine, AuthorizationEngine) for engine in engines):
        raise TypeError("compare_exactly requires two AuthorizationEngine objects.")
    if type(max_requests) is not int or max_requests < 1:
        raise ValueError("max_requests must be a positive integer.")

    def world(action: str | None) -> _World:
        found = _World()
        for engine in engines:
            found.read_engine(engine, None if action is None else frozenset({action}))
        found.settle()
        return found

    whole = world(None)
    taken = _names_in_use(whole)
    actions = _every_action(whole, taken)
    old, new = _quiet(before), _quiet(after)
    results = []
    for index, action in enumerate(actions):
        found = world(action)
        limits = dict(found.limits)
        requests = _Requests(found, action, taken)
        checked = 0
        allowed: AuthorizationRequest | None = None
        denied: AuthorizationRequest | None = None
        for request in islice(requests, max_requests):
            checked += 1
            was, now = _decide(old, request), _decide(new, request)
            was_allowed = was is not None and was.effect is Effect.ALLOW
            now_allowed = now is not None and now.effect is Effect.ALLOW
            if now_allowed and not was_allowed and allowed is None:
                allowed = request
            elif was_allowed and not now_allowed and denied is None:
                denied = request
            if allowed is not None and denied is not None:
                break
        else:
            if requests.count > max_requests:
                limits.setdefault(
                    f"There are {requests.count} cases to check, more than the limit of "
                    f"{max_requests}: only the first {max_requests} were."
                )
        both = allowed is not None and denied is not None
        results.append(
            ActionComparison(
                None if index == len(actions) - 1 else action,
                _relation(allowed is not None, denied is not None),
                both or not limits,
                checked,
                allowed,
                denied,
                () if both else tuple(limits),
                tuple(found.assumptions),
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

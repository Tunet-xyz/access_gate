"""Small, composable policies for common authorization models."""

from __future__ import annotations

import math
import time
import warnings
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import cast

from .challenge import (
    CHALLENGE_KEY,
    MAX_AUTHENTICATION_METHODS,
    METHOD_NAME,
    SIGN_IN,
    STEP_UP,
    challenge_metadata,
)
from .roles import MAX_HIERARCHY_ROLES, RoleHierarchy, _Role, _role_name
from .types import (
    AuthorizationRequest,
    Decision,
    _FrozenMapping,
    _plain_text,
    _warn_of_flags,
)


class MissEffect(str, Enum):
    """What a granting policy should do when its condition does not match."""

    DENY = "deny"
    ABSTAIN = "abstain"


_MAX_CONFIGURED_NAMES = 4_096
# Of a role with an action, in one map.
_MAX_GRANTS = 65_536
# The interoperability contract SessionArmor publishes as ASSURANCE_SCHEMA and
# ASSURANCE_CONTEXT_KEY; AccessGate has no dependency on SessionArmor.
SESSION_ASSURANCE_SCHEMA = "session-armor.assurance/v1"
SESSION_ASSURANCE_CONTEXT_KEY = "session_assurance"
_MAX_BINDING_FACTORS = 32
_MAX_BINDING_FACTOR_LENGTH = 64
_MAX_SESSION_AGE = 31_536_000
# Reasons SessionArmor gives for evidence it did not verify because of how the
# application is put together, not because of the user's session: signing in
# again changes none of them.
_UNVERIFIED_BY_INTEGRATION = frozenset(
    {"exempt_path", "not_evaluated", "session_evaluation_error"}
)
def _assurance_timestamp(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    result = float(value)
    if not math.isfinite(result) or result < 0:
        return None
    return result


_MAX_IMPERSONATOR_LENGTH = 512
# What evidence says about impersonation when it cannot be what SessionArmor wrote.
_INVALID_IMPERSONATOR = object()


def _impersonator(evidence: Mapping[str, object]) -> object:
    """Who uses the session in the user's place: a subject, ``None`` or invalid.

    ``None`` when the evidence names nobody, as evidence does for a user's own
    session and as evidence from before SessionArmor had impersonation does.
    """

    value = evidence.get("impersonator")
    deadline = evidence.get("impersonation_expires_at")
    if value is None:
        # A deadline with nobody named is not what SessionArmor writes.
        return None if deadline is None else _INVALID_IMPERSONATOR
    if (
        not isinstance(value, str)
        or not value
        or len(value) > _MAX_IMPERSONATOR_LENGTH
        # Nobody impersonates themselves: such evidence describes no session.
        or value == evidence.get("subject_identifier")
        # An impersonated session always ends, and proved nothing of the user's.
        or _assurance_timestamp(deadline) is None
        or bool(evidence.get("authentication"))
    ):
        return _INVALID_IMPERSONATOR
    return value


def impersonator(
    request: AuthorizationRequest, *, context_key: str = SESSION_ASSURANCE_CONTEXT_KEY
) -> str | None:
    """The subject of the person using this session in the user's place, or ``None``.

    Read from SessionArmor's evidence in the request context. ``None`` for a
    user's own session, and for evidence that is missing, not trusted, of
    another subject or malformed: use it to describe a request (an audit
    line, a banner), and :class:`SessionAssurancePolicy` to decide about one.
    """

    evidence = request.context.get(context_key)
    if (
        not isinstance(evidence, Mapping)
        or evidence.get("schema") != SESSION_ASSURANCE_SCHEMA
        or evidence.get("status") != "trusted"
        or evidence.get("subject_identifier") != request.subject.identifier
    ):
        return None
    found = _impersonator(evidence)
    return found if isinstance(found, str) else None


def _targets(action: str, actions: frozenset[str] | None) -> bool:
    return actions is None or action in actions


def _names(
    values: Collection[str],
    *,
    field_name: str,
    allow_empty: bool = False,
) -> frozenset[str]:
    if isinstance(values, str):
        raise TypeError(f"{field_name} must be a collection of names, not a string.")
    names = frozenset(values)
    if not allow_empty and not names:
        raise ValueError(f"{field_name} must contain at least one name.")
    if len(names) > _MAX_CONFIGURED_NAMES:
        raise ValueError(f"{field_name} exceeds the maximum item count.")
    if not all(isinstance(value, str) and value for value in names):
        raise TypeError(f"{field_name} must contain only non-empty strings.")
    return frozenset(map(_plain_text, names))


def _actions(values: Collection[str] | None) -> frozenset[str] | None:
    if values is None:
        return None
    _warn_of_flags(values, "actions", stacklevel=4)
    return _names(values, field_name="actions")


def _policy_name(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise TypeError("policy name must be a non-empty string.")
    return _plain_text(value)


@dataclass(frozen=True, slots=True, init=False)
class FunctionPolicy:
    """Adapt an application callable to the Policy protocol."""

    name: str
    evaluator: Callable[[AuthorizationRequest], Decision | None]
    actions: frozenset[str] | None = None

    def __init__(
        self,
        name: str,
        evaluator: Callable[[AuthorizationRequest], Decision | None],
        *,
        actions: Collection[str] | None = None,
    ) -> None:
        object.__setattr__(self, "name", _policy_name(name))
        if not callable(evaluator):
            raise TypeError("policy evaluator must be callable.")
        object.__setattr__(self, "evaluator", evaluator)
        object.__setattr__(self, "actions", _actions(actions))

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if not _targets(request.action, self.actions):
            return None
        return self.evaluator(request)


@dataclass(frozen=True, slots=True)
class RolePolicy:
    """Allow subjects possessing any or all required roles.

    With ``hierarchy`` the subject's roles are matched together with every role
    they inherit, so a role that includes a required one satisfies it. Only this
    policy sees the inherited roles: the subject, other policies and the audit
    record keep the roles the resolver supplied.
    """

    required_roles: frozenset[str]
    actions: frozenset[str] | None = None
    require_all: bool = False
    on_miss: MissEffect = MissEffect.DENY
    name: str = "role"
    hierarchy: RoleHierarchy | None = None

    def __init__(
        self,
        required_roles: Collection[str],
        *,
        actions: Collection[str] | None = None,
        require_all: bool = False,
        on_miss: MissEffect = MissEffect.DENY,
        name: str = "role",
        hierarchy: RoleHierarchy | None = None,
    ) -> None:
        if isinstance(required_roles, Mapping):
            warnings.warn(
                "RolePolicy reads only the names of the roles from a mapping, so each of them "
                "may do everything that the policy is for. Give a map of roles to their actions "
                "to RoleActionsPolicy, or pass the names alone. AccessGate 2.0 will raise "
                "TypeError.",
                FutureWarning,
                stacklevel=2,
            )
        object.__setattr__(
            self,
            "required_roles",
            _names(required_roles, field_name="required_roles"),
        )
        if not isinstance(require_all, bool):
            raise TypeError("require_all must be a boolean.")
        if not isinstance(on_miss, MissEffect):
            raise TypeError("on_miss must be a MissEffect value.")
        if hierarchy is not None and not isinstance(hierarchy, RoleHierarchy):
            raise TypeError("hierarchy must be a RoleHierarchy or None.")
        object.__setattr__(self, "actions", _actions(actions))
        object.__setattr__(self, "require_all", require_all)
        object.__setattr__(self, "on_miss", on_miss)
        object.__setattr__(self, "name", _policy_name(name))
        object.__setattr__(self, "hierarchy", hierarchy)

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if not _targets(request.action, self.actions):
            return None
        roles = request.subject.roles
        if self.hierarchy is not None:
            roles = self.hierarchy.expand(roles)
        matches = (
            self.required_roles <= roles
            if self.require_all
            else bool(self.required_roles & roles)
        )
        if matches:
            return Decision.allow("The subject has a required role.", policy=self.name)
        if self.on_miss is MissEffect.ABSTAIN:
            return None
        return Decision.deny("The subject lacks a required role.", policy=self.name)


@dataclass(frozen=True, slots=True)
class RoleActionsPolicy:
    """Allow what the roles of the subject may do, from one map of roles to their actions.

    ``RoleActionsPolicy({"reader": {"paper:read"}, "editor": {"paper:read", "paper:update"}})``
    decides like one :class:`RolePolicy` for each action, which requires a role that has it. On
    an action that no role has it abstains, so that is denied if no other policy allows it.

    With ``hierarchy`` a role has the actions of the roles that it inherits, too. An action is
    its exact name: there are no wildcards.
    """

    grants: Mapping[str, frozenset[str]] = field(hash=False)
    hierarchy: RoleHierarchy | None = None
    on_miss: MissEffect = MissEffect.DENY
    name: str = "role_actions"
    #: Every action that a role has.
    actions: frozenset[str] = field(init=False, repr=False)
    _roles: Mapping[str, frozenset[str]] = field(init=False, repr=False, compare=False)

    def __init__(
        self,
        grants: Mapping[_Role, Collection[str]],
        *,
        hierarchy: RoleHierarchy | None = None,
        on_miss: MissEffect = MissEffect.DENY,
        name: str = "role_actions",
    ) -> None:
        if not isinstance(grants, Mapping):
            raise TypeError("grants must map each role to its actions.")
        if hierarchy is not None and not isinstance(hierarchy, RoleHierarchy):
            raise TypeError("hierarchy must be a RoleHierarchy or None.")
        if not isinstance(on_miss, MissEffect):
            raise TypeError("on_miss must be a MissEffect value.")
        if len(grants) > MAX_HIERARCHY_ROLES:
            raise ValueError("grants exceeds the maximum number of roles.")
        granted: dict[object, object] = {}
        roles: dict[str, set[str]] = {}
        count = 0
        for given, names in grants.items():
            role = _role_name(given)
            if role in granted:
                raise ValueError(f"grants names the role {role!r} twice.")
            if isinstance(names, str | bytes | Mapping) or not isinstance(names, Collection):
                raise TypeError(
                    "grants must map each role to a collection of action names. That of "
                    f"{role!r} is of type {type(names).__name__}."
                )
            actions = _names(names, field_name="grants", allow_empty=True)
            count += len(actions)
            if count > _MAX_GRANTS:
                raise ValueError("grants exceeds the maximum number of actions of its roles.")
            for action in actions:
                if "*" in action:
                    raise ValueError(
                        f"grants has the action {action!r}, but there are no wildcards: name each "
                        "action, or let the role inherit others with a hierarchy."
                    )
                roles.setdefault(action, set()).add(role)
            granted[role] = actions
        if not roles:
            raise ValueError("grants must give a role at least one action.")
        if len(roles) > _MAX_CONFIGURED_NAMES:
            raise ValueError("grants exceeds the maximum number of actions.")
        object.__setattr__(self, "grants", _FrozenMapping(granted))
        object.__setattr__(self, "hierarchy", hierarchy)
        object.__setattr__(self, "on_miss", on_miss)
        object.__setattr__(self, "name", _policy_name(name))
        object.__setattr__(self, "actions", frozenset(roles))
        object.__setattr__(
            self,
            "_roles",
            _FrozenMapping({action: frozenset(those) for action, those in roles.items()}),
        )

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        required = self._roles.get(request.action)
        if required is None:
            return None
        roles = request.subject.roles
        if self.hierarchy is not None:
            roles = self.hierarchy.expand(roles)
        if not required.isdisjoint(roles):
            return Decision.allow("The subject has a required role.", policy=self.name)
        if self.on_miss is MissEffect.ABSTAIN:
            return None
        return Decision.deny("The subject lacks a required role.", policy=self.name)


@dataclass(frozen=True, slots=True)
class OwnerPolicy:
    """Allow when a resource owner attribute equals the subject identifier."""

    actions: frozenset[str] | None = None
    owner_attribute: str = "owner_id"
    on_miss: MissEffect = MissEffect.DENY
    name: str = "owner"

    def __init__(
        self,
        *,
        actions: Collection[str] | None = None,
        owner_attribute: str = "owner_id",
        on_miss: MissEffect = MissEffect.DENY,
        name: str = "owner",
    ) -> None:
        object.__setattr__(self, "actions", _actions(actions))
        if not isinstance(owner_attribute, str) or not owner_attribute:
            raise TypeError("owner_attribute must be a non-empty string.")
        if not isinstance(on_miss, MissEffect):
            raise TypeError("on_miss must be a MissEffect value.")
        object.__setattr__(self, "owner_attribute", _plain_text(owner_attribute))
        object.__setattr__(self, "on_miss", on_miss)
        object.__setattr__(self, "name", _policy_name(name))

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if not _targets(request.action, self.actions):
            return None
        owner_id = None
        if request.resource is not None:
            owner_id = request.resource.attributes.get(self.owner_attribute)
        if (
            request.subject.authenticated
            and request.subject.identifier
            and isinstance(owner_id, str)
            and _plain_text(owner_id) == _plain_text(request.subject.identifier)
        ):
            return Decision.allow("The subject owns the resource.", policy=self.name)
        if self.on_miss is MissEffect.ABSTAIN:
            return None
        return Decision.deny("The subject does not own the resource.", policy=self.name)


@dataclass(frozen=True, slots=True)
class TenantBoundaryPolicy:
    """Deny cross-tenant access without granting same-tenant access by itself."""

    actions: frozenset[str] | None = None
    subject_attribute: str = "tenant_id"
    resource_attribute: str = "tenant_id"
    name: str = "tenant_boundary"

    def __init__(
        self,
        *,
        actions: Collection[str] | None = None,
        subject_attribute: str = "tenant_id",
        resource_attribute: str = "tenant_id",
        name: str = "tenant_boundary",
    ) -> None:
        object.__setattr__(self, "actions", _actions(actions))
        if not isinstance(subject_attribute, str) or not subject_attribute:
            raise TypeError("subject_attribute must be a non-empty string.")
        if not isinstance(resource_attribute, str) or not resource_attribute:
            raise TypeError("resource_attribute must be a non-empty string.")
        object.__setattr__(self, "subject_attribute", _plain_text(subject_attribute))
        object.__setattr__(self, "resource_attribute", _plain_text(resource_attribute))
        object.__setattr__(self, "name", _policy_name(name))

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if not _targets(request.action, self.actions):
            return None
        subject_tenant = request.subject.attributes.get(self.subject_attribute)
        resource_tenant = None
        if request.resource is not None:
            resource_tenant = request.resource.attributes.get(self.resource_attribute)
        if subject_tenant is None or resource_tenant is None:
            return Decision.deny("Tenant scope is missing.", policy=self.name)
        if (
            not isinstance(subject_tenant, str)
            or not subject_tenant
            or not isinstance(resource_tenant, str)
            or not resource_tenant
        ):
            return Decision.deny("Tenant scope is invalid.", policy=self.name)
        if _plain_text(subject_tenant) != _plain_text(resource_tenant):
            return Decision.deny("Cross-tenant access is forbidden.", policy=self.name)
        return None


@dataclass(frozen=True, slots=True)
class AuthenticatedPolicy:
    """Allow authenticated subjects for selected actions."""

    actions: frozenset[str] | None = field(default=None)
    name: str = "authenticated"

    def __init__(
        self,
        *,
        actions: Collection[str] | None = None,
        name: str = "authenticated",
    ) -> None:
        object.__setattr__(self, "actions", _actions(actions))
        object.__setattr__(self, "name", _policy_name(name))

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if not _targets(request.action, self.actions):
            return None
        if request.subject.authenticated:
            return Decision.allow("The subject is authenticated.", policy=self.name)
        return Decision.deny("Authentication is required.", policy=self.name)


@dataclass(frozen=True, slots=True, init=False)
class SessionAssurancePolicy:
    """Deny unless a fresh SessionArmor assurance record matches the subject.

    This is a boundary policy: on success it abstains so application policies
    remain responsible for granting access. No dependency on SessionArmor is
    required; the versioned interoperability record travels in request context.

    ``max_session_age`` (seconds) also denies a session established longer ago,
    however recently it was verified: use it on sensitive actions that need a
    recent sign-in. ``required_binding_factors`` names continuity factors the
    session must be bound to (for example ``{"ip"}`` or a custom ``"mtls"``);
    without it any one factor satisfies ``require_binding``.

    ``required_authentication_methods`` names authentication methods the
    session must have proven (all of them), as SessionArmor's evidence lists
    them: ``{"otp"}`` for a one-time code, for example. The names are the
    application's own. ``max_authentication_age`` (seconds) also requires each
    of those to have been proven that recently; with no methods named, the
    most recent proof of any method. Evidence that lists no methods, including
    evidence from a SessionArmor release that predates the list, meets neither.

    ``allow_impersonation`` decides about an impersonated session: one that
    SessionArmor's evidence says someone else is using in the user's place.
    By default (``None``) such a session meets no requirement about how or
    when the user authenticated (``max_session_age``,
    ``required_authentication_methods``, ``max_authentication_age``), because
    the user did not. ``False`` denies it whatever else is asked: use it, with
    ``actions``, for what is the user's alone. ``True`` judges it like any
    session. The denial is ``impersonation_not_allowed`` and has no challenge:
    nothing the impersonator can do clears it.

    A denial's metadata names the cause in ``assurance_failure``. When the
    user can clear it by signing in or by proving a method, it also carries a
    challenge that :func:`access_gate.session_challenge` reads.
    """

    actions: frozenset[str] | None
    context_key: str
    max_verification_age: int
    clock_skew: int
    require_binding: bool
    require_claim_binding: bool
    max_session_age: int | None
    required_binding_factors: frozenset[str]
    required_authentication_methods: frozenset[str]
    max_authentication_age: int | None
    allow_impersonation: bool | None
    name: str
    clock: Callable[[], float]

    def __init__(
        self,
        *,
        actions: Collection[str] | None = None,
        context_key: str = SESSION_ASSURANCE_CONTEXT_KEY,
        max_verification_age: int = 30,
        clock_skew: int = 5,
        require_binding: bool = True,
        require_claim_binding: bool = True,
        max_session_age: int | None = None,
        required_binding_factors: Collection[str] = (),
        required_authentication_methods: Collection[str] = (),
        max_authentication_age: int | None = None,
        allow_impersonation: bool | None = None,
        name: str = "session_assurance",
        clock: Callable[[], float] = time.time,
    ) -> None:
        object.__setattr__(self, "actions", _actions(actions))
        if allow_impersonation is not None and not isinstance(allow_impersonation, bool):
            raise TypeError("allow_impersonation must be True, False or None.")
        if not isinstance(context_key, str) or not context_key or len(context_key) > 128:
            raise TypeError("context_key must be a bounded non-empty string.")
        for field_name, value, minimum in (
            ("max_verification_age", max_verification_age, 1),
            ("clock_skew", clock_skew, 0),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not minimum <= value <= 3600
            ):
                raise ValueError(f"{field_name} is outside its secure range.")
        if not isinstance(require_binding, bool) or not isinstance(require_claim_binding, bool):
            raise TypeError("session assurance requirements must be booleans.")
        for field_name, age in (
            ("max_session_age", max_session_age),
            ("max_authentication_age", max_authentication_age),
        ):
            if age is not None and (
                isinstance(age, bool)
                or not isinstance(age, int)
                or not 1 <= age <= _MAX_SESSION_AGE
            ):
                raise ValueError(f"{field_name} is outside its secure range.")
        required_methods = _names(
            required_authentication_methods,
            field_name="required_authentication_methods",
            allow_empty=True,
        )
        if len(required_methods) > MAX_AUTHENTICATION_METHODS or not all(
            METHOD_NAME.fullmatch(method) for method in required_methods
        ):
            # Evidence never names more methods or names of another form.
            raise ValueError("required_authentication_methods exceeds what evidence can name.")
        required_factors = _names(
            required_binding_factors, field_name="required_binding_factors", allow_empty=True
        )
        if len(required_factors) > _MAX_BINDING_FACTORS or any(
            len(factor) > _MAX_BINDING_FACTOR_LENGTH for factor in required_factors
        ):
            # Evidence never names more or longer factors, so these could never match.
            raise ValueError("required_binding_factors exceeds what evidence can name.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        object.__setattr__(self, "context_key", context_key)
        object.__setattr__(self, "max_verification_age", max_verification_age)
        object.__setattr__(self, "clock_skew", clock_skew)
        object.__setattr__(self, "require_binding", require_binding)
        object.__setattr__(self, "require_claim_binding", require_claim_binding)
        object.__setattr__(self, "max_session_age", max_session_age)
        object.__setattr__(self, "required_binding_factors", required_factors)
        object.__setattr__(self, "required_authentication_methods", required_methods)
        object.__setattr__(self, "max_authentication_age", max_authentication_age)
        object.__setattr__(self, "allow_impersonation", allow_impersonation)
        object.__setattr__(self, "name", _policy_name(name))
        object.__setattr__(self, "clock", clock)

    def evaluate(self, request: AuthorizationRequest) -> Decision | None:
        if not _targets(request.action, self.actions):
            return None
        if not request.subject.authenticated or not request.subject.identifier:
            return self._deny("unauthenticated_subject", challenge_metadata(SIGN_IN))
        evidence = request.context.get(self.context_key)
        if not isinstance(evidence, Mapping):
            return self._deny("missing")
        if evidence.get("schema") != SESSION_ASSURANCE_SCHEMA:
            return self._deny("unsupported_schema")
        if evidence.get("status") != "trusted":
            if evidence.get("reason") in _UNVERIFIED_BY_INTEGRATION:
                return self._deny("untrusted")
            # Not signed in, or the session was just terminated.
            return self._deny("untrusted", challenge_metadata(SIGN_IN))
        if evidence.get("subject_identifier") != request.subject.identifier:
            return self._deny("subject_mismatch")
        session_identifier = evidence.get("session_identifier")
        if (
            not isinstance(session_identifier, str)
            or not session_identifier
            or len(session_identifier) > 512
        ):
            return self._deny("missing_session_identifier")
        established = _assurance_timestamp(evidence.get("established_at"))
        verified = _assurance_timestamp(evidence.get("verified_at"))
        last_activity = _assurance_timestamp(evidence.get("last_activity_at"))
        if established is None or verified is None or last_activity is None:
            return self._deny("invalid_verification_time")
        try:
            clock_value = self.clock()
            if isinstance(clock_value, bool):
                raise TypeError
            now = float(clock_value)
        except (TypeError, ValueError, OverflowError):
            return self._deny("invalid_verification_time")
        if not math.isfinite(now) or now < 0:
            return self._deny("invalid_verification_time")
        if (
            established > last_activity + self.clock_skew
            or last_activity > verified + self.clock_skew
        ):
            return self._deny("invalid_session_timeline")
        age = now - verified
        if age < -self.clock_skew:
            return self._deny("future_verification")
        if age > self.max_verification_age:
            return self._deny("stale_verification")
        acting = _impersonator(evidence)
        if acting is _INVALID_IMPERSONATOR:
            return self._deny("invalid_impersonation_evidence")
        if acting is not None and now > (
            cast(float, _assurance_timestamp(evidence.get("impersonation_expires_at")))
            + self.clock_skew
        ):
            # SessionArmor ends the session at its deadline; evidence from
            # before it must not outlive it. No challenge: it is over.
            return self._deny("impersonation_expired")
        if acting is not None and self.allow_impersonation is not True:
            about_the_user = (
                self.max_session_age is not None
                or self.max_authentication_age is not None
                or bool(self.required_authentication_methods)
            )
            if self.allow_impersonation is False or about_the_user:
                # A session someone started a minute ago in the user's place
                # is not a recent sign-in of the user. No challenge: nothing
                # the impersonator can do clears this.
                return self._deny("impersonation_not_allowed")
        if self.max_session_age is not None and now - established > self.max_session_age:
            # Fresh verification does not make an old sign-in recent.
            return self._deny(
                "session_too_old", challenge_metadata(SIGN_IN, max_age=self.max_session_age)
            )
        factors = evidence.get("binding_factors")
        if (self.require_binding or self.required_binding_factors) and (
            not isinstance(factors, tuple | list)
            or not factors
            or len(factors) > _MAX_BINDING_FACTORS
            or not all(
                isinstance(value, str) and value and len(value) <= _MAX_BINDING_FACTOR_LENGTH
                for value in factors
            )
            or len(set(factors)) != len(factors)
        ):
            return self._deny("binding_required")
        if self.required_binding_factors and not self.required_binding_factors <= frozenset(
            cast(Collection[str], factors)  # validated above whenever a factor is required
        ):
            return self._deny("binding_factor_required")
        if self.require_claim_binding and evidence.get("claims_bound") is not True:
            return self._deny("claim_binding_required")
        if self.required_authentication_methods or self.max_authentication_age is not None:
            return self._authentication(
                evidence, established=established, verified=verified, now=now
            )
        return None

    def _authentication(
        self, evidence: Mapping[str, object], *, established: float, verified: float, now: float
    ) -> Decision | None:
        """Deny unless the session proved the required methods, recently enough."""

        listed = evidence.get("authentication")
        if listed is None:
            # Evidence from a SessionArmor release that does not list methods.
            listed = {}
        if not isinstance(listed, Mapping) or len(listed) > MAX_AUTHENTICATION_METHODS:
            return self._deny("invalid_authentication_evidence")
        proven: dict[str, float] = {}
        for method, value in listed.items():
            when = _assurance_timestamp(value)
            if (
                not isinstance(method, str)
                or not METHOD_NAME.fullmatch(method)
                or when is None
                # A method is proven during the session that reports it.
                or not established - self.clock_skew <= when <= verified + self.clock_skew
            ):
                return self._deny("invalid_authentication_evidence")
            proven[method] = when
        limit = self.max_authentication_age
        required = self.required_authentication_methods
        missing = required - proven.keys()
        stale = (
            frozenset()
            if limit is None
            else frozenset(m for m in required - missing if now - proven[m] > limit)
        )
        if missing or stale:
            # One challenge names everything to prove, so the user is not sent
            # back a second time for a method that was listed but too old.
            return self._deny(
                "authentication_method_required"
                if missing
                else "recent_authentication_required",
                challenge_metadata(STEP_UP, methods=tuple(sorted(missing | stale)), max_age=limit),
            )
        if limit is None or required or (proven and now - max(proven.values()) <= limit):
            return None
        # No method is named, so any will do.
        return self._deny(
            "recent_authentication_required", challenge_metadata(STEP_UP, max_age=limit)
        )

    def _deny(self, code: str, challenge: Mapping[str, object] | None = None) -> Decision:
        metadata: dict[str, object] = {"assurance_failure": code}
        if challenge is not None:
            metadata[CHALLENGE_KEY] = challenge
        return Decision.deny(
            "Trusted session assurance is required.", policy=self.name, metadata=metadata
        )

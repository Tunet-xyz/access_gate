"""The framework-neutral authorization engine."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from enum import Enum
from inspect import isawaitable
from operator import itemgetter
from typing import TYPE_CHECKING, cast

from .exceptions import AuthorizationDenied
from .protocols import AuditSink, DecisionStrategy, Policy
from .strategies import DenyOverrides
from .trace import DecisionTrace, PolicyStep, StepOutcome
from .types import (
    AuthorizationRequest,
    Decision,
    Effect,
    Resource,
    Subject,
    _as_text,
    _plain_text,
)
from .writes import _in_state, _states

if TYPE_CHECKING:
    from collections.abc import Collection

    from .filtering import ResourceFilter, ResourceSchema


#: The most actions one ``permitted_actions()`` call evaluates.
MAX_PERMITTED_ACTIONS = 256
#: The most actions whose policies an engine keeps at hand.
_MAX_KEPT_ACTIONS = 1_024


def action_names(actions: object) -> tuple[str, ...]:
    """Validate the actions of a ``permitted_actions()`` call, without repeats."""

    if isinstance(actions, str | bytes | Mapping) or not isinstance(actions, Iterable):
        raise TypeError("actions must be an iterable of action names, not one string.")
    names: dict[str, None] = {}
    for name in actions:
        if not isinstance(name, str) or not name:
            raise TypeError("actions must contain only non-empty strings.")
        names[name] = None
        if len(names) > MAX_PERMITTED_ACTIONS:
            raise ValueError(
                f"permitted_actions() evaluates at most {MAX_PERMITTED_ACTIONS} actions."
            )
    return tuple(names)


def _failed(policy: object, error: Exception) -> Decision:
    return Decision.deny(
        "A policy failed during evaluation.",
        policy=getattr(policy, "name", type(policy).__name__),
        metadata={"error_type": type(error).__name__},
    )


class ErrorMode(str, Enum):
    """How extension failures are handled."""

    DENY = "deny"
    RAISE = "raise"
    IGNORE = "ignore"


class AuthorizationEngine:
    """Evaluate policies with secure defaults and explicit extension points."""

    def __init__(
        self,
        policies: Iterable[Policy],
        *,
        strategy: DecisionStrategy | None = None,
        audit_sink: AuditSink | None = None,
        policy_error_mode: ErrorMode = ErrorMode.DENY,
        strategy_error_mode: ErrorMode = ErrorMode.DENY,
        audit_error_mode: ErrorMode = ErrorMode.DENY,
        policy_set_id: str | None = None,
    ) -> None:
        if not isinstance(policy_error_mode, ErrorMode):
            raise TypeError("policy_error_mode must be an ErrorMode value.")
        if not isinstance(strategy_error_mode, ErrorMode):
            raise TypeError("strategy_error_mode must be an ErrorMode value.")
        if strategy_error_mode is ErrorMode.IGNORE:
            raise ValueError("strategy_error_mode cannot ignore a missing final decision.")
        if not isinstance(audit_error_mode, ErrorMode):
            raise TypeError("audit_error_mode must be an ErrorMode value.")
        if policy_set_id is not None and (
            not isinstance(policy_set_id, str)
            or len(policy_set_id) > 256
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/+-]*", policy_set_id) is None
        ):
            raise ValueError(
                "policy_set_id must be a bounded identifier containing safe characters."
            )
        self._policies = tuple(policies)
        policy_names: list[str] = []
        for policy in self._policies:
            name = getattr(policy, "name", None)
            if not isinstance(name, str) or not name:
                raise TypeError("Every policy must have a non-empty string name.")
            policy_names.append(_plain_text(name))
        if len(set(policy_names)) != len(policy_names):
            raise ValueError("Policy names must be unique within an authorization engine.")
        global_policies: list[tuple[int, Policy]] = []
        policies_by_action: dict[str, list[tuple[int, Policy]]] = {}
        for index, policy in enumerate(self._policies):
            actions = getattr(policy, "actions", None)
            if isinstance(actions, frozenset) and actions and all(
                isinstance(action, str) and action for action in actions
            ):
                for action in actions:
                    policies_by_action.setdefault(action, []).append((index, policy))
            else:
                global_policies.append((index, policy))
        self._global_policies = tuple(global_policies)
        self._policies_by_action = {
            action: tuple(indexed) for action, indexed in policies_by_action.items()
        }
        self._policies_for_any_action = tuple(policy for _, policy in global_policies)
        self._kept: dict[str, tuple[Policy, ...]] = {}
        self._strategy = strategy or DenyOverrides()
        self._audit_sink = audit_sink
        self._policy_error_mode = policy_error_mode
        self._strategy_error_mode = strategy_error_mode
        self._audit_error_mode = audit_error_mode
        self._policy_set_id = policy_set_id

    @property
    def policies(self) -> tuple[Policy, ...]:
        return self._policies

    @property
    def policy_set_id(self) -> str | None:
        return self._policy_set_id

    @property
    def audit_sink(self) -> AuditSink | None:
        return self._audit_sink

    def decide(self, request: AuthorizationRequest) -> Decision:
        return self._record(request, self._evaluate(request, None))

    def explain(self, request: AuthorizationRequest) -> DecisionTrace:
        """Return the decision for ``request`` with every policy's part in it.

        A dry run for debugging and tests: the decision is the one ``decide()``
        reaches, but it is not sent to the audit sink and nothing is enforced.
        With ``policy_error_mode=ErrorMode.RAISE`` a failing policy raises here
        as it does in ``decide()``.
        """

        if not isinstance(request, AuthorizationRequest):
            raise TypeError("explain requires an AuthorizationRequest.")
        evaluated: dict[str, PolicyStep] = {}
        decision = self._evaluate(request, evaluated)
        steps = tuple(
            evaluated.get(name) or PolicyStep(name, StepOutcome.NOT_APPLICABLE)
            for name in (_plain_text(policy.name) for policy in self._policies)
        )
        return DecisionTrace(request, decision, steps)

    def _evaluate(
        self, request: AuthorizationRequest, steps: dict[str, PolicyStep] | None
    ) -> Decision:
        decisions: list[Decision] = []
        ignored: list[str] = []
        for policy in self._policies_for_action(request.action):
            try:
                decision = policy.evaluate(request)
                if decision is not None and not isinstance(decision, Decision):
                    self._close_awaitable(decision)
                    raise TypeError("A policy returned an invalid decision value.")
            except Exception as error:
                if self._policy_error_mode is ErrorMode.RAISE:
                    raise
                if steps is not None:
                    name = _plain_text(policy.name)
                    steps[name] = PolicyStep(
                        name,
                        StepOutcome.ERROR,
                        "A policy failed during evaluation."
                        if self._policy_error_mode is ErrorMode.DENY
                        else "A policy failed during evaluation and was ignored.",
                        type(error).__name__,
                    )
                if self._policy_error_mode is ErrorMode.DENY:
                    decisions.append(_failed(policy, error))
                else:
                    ignored.append(_as_text(getattr(policy, "name", type(policy).__name__)))
                continue
            if steps is not None:
                name = _plain_text(policy.name)
                steps[name] = (
                    PolicyStep(name, StepOutcome.ABSTAIN)
                    if decision is None
                    else PolicyStep(
                        name,
                        StepOutcome.ALLOW if decision.effect is Effect.ALLOW else StepOutcome.DENY,
                        _plain_text(decision.reason),
                    )
                )
            if decision is not None:
                decisions.append(decision)

        try:
            final = self._strategy.combine(request, decisions)
            if not isinstance(final, Decision):
                self._close_awaitable(final)
                raise TypeError("The decision strategy returned an invalid value.")
            if final.effect is Effect.ALLOW and not any(
                decision.effect is Effect.ALLOW for decision in decisions
            ):
                # No applicable allow is a deny, whichever strategy combines them.
                raise ValueError("The decision strategy allowed without an applicable allow.")
        except Exception as error:
            if self._strategy_error_mode is ErrorMode.RAISE:
                raise
            final = Decision.deny(
                "The decision strategy failed.",
                policy="access_gate.strategy",
                metadata={"error_type": type(error).__name__},
            )
        return self._annotate(final, ignored_policy_errors=ignored)

    def resource_filter(
        self,
        subject: Subject,
        action: str,
        schema: ResourceSchema,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
        resource_independent: Collection[str] = (),
        max_in_values: int = 1000,
    ) -> ResourceFilter:
        """Return the filter that matches the resources ``subject`` may ``action``.

        The answer to "which rows may this subject see?", for a list view or a
        search: a condition on stored attributes that a database applies, built
        to match a resource exactly when :meth:`decide` would allow it. Raises
        :class:`~access_gate.filtering.FilterNotSupported` when a policy cannot
        be translated with that certainty; nothing is approximated. See
        :func:`access_gate.filtering.resource_filter`.

        Building a filter writes no audit event: it is a query, not a decision
        about one resource. To answer a request with the list, use
        :meth:`enforce_filter`, which decides about the list and is audited.
        """

        from .filtering import resource_filter

        return resource_filter(
            self,
            subject,
            action,
            schema,
            context=context,
            action_attributes=action_attributes,
            resource_independent=resource_independent,
            max_in_values=max_in_values,
        )

    def enforce_filter(
        self,
        subject: Subject,
        action: str,
        schema: ResourceSchema,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
        resource_independent: Collection[str] = (),
        max_in_values: int = 1000,
    ) -> ResourceFilter:
        """Return the filter for a list, or raise :class:`AuthorizationDenied`.

        :meth:`resource_filter` for the endpoint that answers with the list.
        It is audited as one decision about the list, and it refuses a subject
        who may see nothing for a reason of their own: a session that is not
        verified, a missing role, no tenant, no policy that allows the action,
        nobody signed in. A subject who may see resources and has none yet
        gets the filter, and with it an empty list. See
        :func:`access_gate.filtering.enforce_filter`.
        """

        from .filtering import enforce_filter

        return enforce_filter(
            self,
            subject,
            action,
            schema,
            context=context,
            action_attributes=action_attributes,
            resource_independent=resource_independent,
            max_in_values=max_in_values,
        )

    def decide_many(self, requests: Iterable[AuthorizationRequest]) -> tuple[Decision, ...]:
        """Evaluate a batch while preserving request order and audit behavior."""

        return tuple(self.decide(request) for request in requests)

    def permitted_actions(
        self,
        subject: Subject,
        actions: Iterable[str],
        resource: Resource | None = None,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
    ) -> frozenset[str]:
        """Return which of ``actions`` the subject may take, for showing controls.

        Use it to decide which buttons, menu entries or links a page shows.
        Each action is decided as ``authorize()`` would decide it, with the
        same resource, context and action attributes, but nothing is sent to
        the audit sink: nobody attempted anything, and a page of hidden buttons
        is not a page of denials.

        It is a hint for the interface and never an authorization. Whatever it
        returned, call ``authorize()`` or ``enforce()`` when the action is
        attempted: the answer may have changed, and that call is the one that
        is audited. A failing policy counts as a denial unless
        ``policy_error_mode`` is ``RAISE``. At most 256 actions per call.
        """

        names = action_names(actions)
        permitted: list[str] = []
        for name in names:
            request = AuthorizationRequest(
                subject=subject,
                action=name,
                resource=resource,
                context=context or {},
                action_attributes=action_attributes or {},
            )
            if self._evaluate(request, None).effect is Effect.ALLOW:
                permitted.append(name)
        return frozenset(permitted)

    def authorize(
        self,
        subject: Subject,
        action: str,
        resource: Resource | None = None,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
    ) -> Decision:
        """Convenience API for callers that do not need to construct a request."""

        return self.decide(
            AuthorizationRequest(
                subject=subject,
                action=action,
                resource=resource,
                context=context or {},
                action_attributes=action_attributes or {},
            )
        )

    def authorize_write(
        self,
        subject: Subject,
        action: str,
        before: Resource | None,
        after: Resource,
        *,
        changed: Collection[str] = (),
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
    ) -> Decision:
        """Decide a write on the resource as it is stored and on what it makes of it.

        ``before`` is the resource as it is stored, ``None`` if the write
        creates it, and ``after`` is the resource as it will be stored. The
        write is allowed only if the policies allow the action on both. So
        whoever may change the documents of one tenant cannot move one to
        another, whichever fields the request had in it::

            decision = engine.authorize_write(
                subject, "document:update", before=stored, after=written
            )

        Two action attributes tell the policies more. ``changed`` has the
        names of the attributes that differ (and ``id`` if the identifier
        does), and those that you name in ``changed=`` because the resource
        does not carry them, such as a title. ``previous`` has the attributes
        of the resource as it is stored. In the decision on the stored state
        ``changed`` is empty. For a new resource there is neither, and a rule
        that reads one cannot be evaluated.

        It is audited as one decision: the denial, or the one on the resource
        as it will be. ``resource_state`` in the metadata says which of the two
        states it is about, ``"stored"`` or ``"written"``.

        Decide before the write is final: roll it back unless it is allowed. The
        adapter for Django does all of that in ``writing()``.
        """

        asked = AuthorizationRequest(subject, action, None, context or {}, action_attributes or {})
        return self._decide_write(asked, before, after, changed)

    def enforce_write(
        self,
        subject: Subject,
        action: str,
        before: Resource | None,
        after: Resource,
        *,
        changed: Collection[str] = (),
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
    ) -> Decision:
        """:meth:`authorize_write`, but a denial raises :class:`AuthorizationDenied`."""

        decision = self.authorize_write(
            subject,
            action,
            before,
            after,
            changed=changed,
            context=context,
            action_attributes=action_attributes,
        )
        if not decision.allowed:
            raise AuthorizationDenied(decision)
        return decision

    def record_denial(self, request: AuthorizationRequest, decision: Decision) -> Decision:
        """Audit a denial reached without policy evaluation and return it.

        Framework adapters use this when authorization inputs cannot be
        resolved. The decision is annotated and audited like any final decision,
        so ``policy_set_id`` and ``audit_error_mode`` apply.
        """

        if not isinstance(request, AuthorizationRequest):
            raise TypeError("record_denial requires an AuthorizationRequest.")
        if not isinstance(decision, Decision):
            raise TypeError("record_denial requires a Decision.")
        if decision.effect is not Effect.DENY:
            raise ValueError("record_denial only records deny decisions.")
        return self._record(request, self._annotate(decision))

    def enforce(self, request: AuthorizationRequest) -> Decision:
        """Return an allowed decision or raise :class:`AuthorizationDenied`."""

        decision = self.decide(request)
        if not decision.allowed:
            raise AuthorizationDenied(decision)
        return decision

    def _deciding(self) -> tuple[AuthorizationEngine, Decision | None]:
        """The engine that decides a write from beginning to end, and its denial of any."""

        return self, None

    def _decide_write(
        self,
        asked: AuthorizationRequest,
        before: Resource | None,
        after: Resource,
        changed: Collection[str],
    ) -> Decision:
        """Decide a write, and audit the decision on the state that settled it."""

        for state, request in _states(asked, before, after, changed):
            decision = self._decide_state(request, state)
            if not decision.allowed:
                break
        return self._record(request, decision)

    def _decide_state(self, request: AuthorizationRequest, state: str) -> Decision:
        """Decide one state of a write. Auditing it is up to the write."""

        return _in_state(self._evaluate(request, None), state)

    def _record(self, request: AuthorizationRequest, decision: Decision) -> Decision:
        if self._audit_sink is None:
            return decision
        try:
            audit_record = cast(
                Callable[[AuthorizationRequest, Decision], object],
                self._audit_sink.record,
            )
            audit_result = audit_record(request, decision)
            if audit_result is not None:
                self._close_awaitable(audit_result)
                raise TypeError("The audit sink returned an invalid value.")
        except Exception as error:
            if self._audit_error_mode is ErrorMode.RAISE:
                raise
            if self._audit_error_mode is ErrorMode.DENY:
                return self._annotate(
                    Decision.deny(
                        "The authorization decision could not be audited.",
                        policy="access_gate.audit",
                        metadata={"error_type": type(error).__name__},
                    )
                )
        return decision

    def _annotate(
        self, decision: Decision, *, ignored_policy_errors: Iterable[str] = ()
    ) -> Decision:
        ignored = tuple(ignored_policy_errors)
        if self._policy_set_id is None and not ignored:
            return decision
        metadata = dict(decision.metadata)
        if ignored:
            # ErrorMode.IGNORE drops a failed policy from the decision, never
            # from its record: the audit sink sees which policies did not run.
            metadata["ignored_policy_errors"] = ignored
        if self._policy_set_id is not None:
            metadata["policy_set_id"] = self._policy_set_id
        return Decision(decision.effect, decision.reason, decision.policy, metadata)

    @staticmethod
    def _close_awaitable(value: object) -> None:
        if not isawaitable(value):
            return
        close = getattr(value, "close", None)
        if callable(close):
            close()

    def _policies_for_action(self, action: str) -> tuple[Policy, ...]:
        """The policies to ask about an action, in the order they were given."""

        kept = self._kept.get(action)
        if kept is not None:
            return kept
        targeted = self._policies_by_action.get(action)
        if targeted is None:
            # A caller can ask for any name, so nothing is kept for this one.
            return self._policies_for_any_action
        ordered = sorted((*self._global_policies, *targeted), key=itemgetter(0))
        selected = tuple(policy for _, policy in ordered)
        if type(action) is str and len(self._kept) < _MAX_KEPT_ACTIONS:
            self._kept[action] = selected
        return selected

"""An OpenID AuthZEN decision point over an AccessGate engine.

`Authorization API 1.0 <https://openid.net/specs/authorization-api-1_0.html>`_
is the interoperable wire format between a policy enforcement point (an API
gateway, an identity provider, another service) and a policy decision point.
:class:`AuthZENDecisionPoint` answers its Access Evaluation and Access
Evaluations requests with an engine's decisions, so that anything that speaks
AuthZEN can ask AccessGate.

The Search APIs are not implemented, and the metadata document does not
advertise them.

**Everything in a request is the caller's claim.** The subject, its
properties, the resource's properties and the context are whatever the
enforcement point sent. So the caller must be authenticated before a request
is answered (``handle()`` refuses one without a caller's name), and the
application decides what a claimed subject is worth: ``subject_resolver`` is
required, and there is no default that believes a role in a request.

The module needs no web framework. ``handle()`` takes a method, a path,
headers and a body, and returns a status, headers and a body; :func:`asgi_app`
wraps it for any ASGI server.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import logging
import re
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Protocol, cast
from urllib.parse import urlsplit

from .challenge import challenge_response
from .policies import SESSION_ASSURANCE_CONTEXT_KEY, SessionAssurancePolicy
from .types import AuthorizationRequest, Decision, Resource, Subject, _freeze_mapping

__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "DEFAULT_MAX_EVALUATIONS",
    "EVALUATIONS_PATH",
    "EVALUATION_PATH",
    "METADATA_PATH",
    "AuthZENDecisionPoint",
    "AuthZENRequestError",
    "AuthZENResponse",
    "asgi_app",
    "bearer_authenticator",
    "denial_context",
    "subject_asserted_by_caller",
]

logger = logging.getLogger("access_gate.authzen")

EVALUATION_PATH = "/access/v1/evaluation"
EVALUATIONS_PATH = "/access/v1/evaluations"
METADATA_PATH = "/.well-known/authzen-configuration"
DEFAULT_MAX_BODY_BYTES = 1_048_576
DEFAULT_MAX_EVALUATIONS = 256

_SEMANTICS = ("execute_all", "deny_on_first_deny", "permit_on_first_permit")
# Deeper than the engine accepts in any value (64) inside the deepest place a
# request can put one. Checked before parsing: a JSON parser recurses.
_MAX_JSON_DEPTH = 96
# A string, or a bracket outside one. A string that never closes runs to the
# end of the body and still matches, so no position is scanned twice.
_JSON_TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*(?:"|\\?\Z)|[\[\]{}]', re.DOTALL)
_MISSING = object()
_MAX_REQUEST_ID_CHARS = 256
_REQUEST_ID = re.compile(r"[\x20-\x7e]+", re.ASCII)
_MAX_CALLER_CHARS = 256
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_JSON = "application/json"
_TEXT = "text/plain; charset=utf-8"

#: Says who a claimed subject is: ``resolver(subject, caller)`` gets the
#: request's subject object and the authenticated enforcement point's name, and
#: returns the :class:`~access_gate.Subject` to decide for, or ``None`` when it
#: does not know or accept that subject (the decision is then ``false``).
SubjectResolver = Callable[[Mapping[str, object], str], Subject | None]
#: Builds the context policies see: ``resolver(context, caller)`` gets the
#: request's context object and returns the mapping to evaluate with.
ContextResolver = Callable[[Mapping[str, object], str], Mapping[str, object]]
#: Adds a ``context`` object to a decision's response, or returns ``None``.
DecisionContext = Callable[[Decision], Mapping[str, object] | None]


class _Decider(Protocol):
    def decide(self, request: AuthorizationRequest) -> Decision: ...


class AuthZENRequestError(ValueError):
    """The request is not a valid AuthZEN request: answered with ``400``."""


@dataclass(frozen=True, slots=True)
class AuthZENResponse:
    """An HTTP response for the adapter to send as it is."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


def subject_asserted_by_caller(
    *,
    types: Iterable[str] = ("user",),
    roles_property: str | None = None,
) -> SubjectResolver:
    """Return a resolver that takes the caller's word for the subject.

    The subject's ``id`` becomes the identifier, and its properties become the
    attributes together with ``"type"``. A subject of a type not in ``types``
    is not accepted. With ``roles_property``, the list of strings under that
    property becomes the subject's roles.

    Use it only where every authenticated caller is trusted to say who the
    user is and, with ``roles_property``, what the user may do: a role in the
    request is then as good as a role in your directory. Where callers differ
    in that, write a resolver that looks the subject up instead.
    """

    accepted = _names(types, "types")
    if roles_property is not None and (not isinstance(roles_property, str) or not roles_property):
        raise TypeError("roles_property must be a non-empty string or None.")

    def resolve(subject: Mapping[str, object], caller: str) -> Subject | None:
        kind = subject["type"]
        if kind not in accepted:
            return None
        properties = dict(cast(Mapping[str, object], subject.get("properties") or {}))
        roles: frozenset[str] = frozenset()
        if roles_property is not None:
            claimed = properties.pop(roles_property, [])
            if not isinstance(claimed, list) or not all(
                isinstance(role, str) and role for role in claimed
            ):
                return None
            roles = frozenset(claimed)
        properties["type"] = kind
        return Subject(cast(str, subject["id"]), roles=roles, attributes=properties)

    return resolve


def denial_context(decision: Decision) -> Mapping[str, object] | None:
    """A ``decision_context`` that tells the caller why a request was denied.

    A denial gets ``reason_admin`` with the engine's reason and the deciding
    policy's name. A denial that the user can clear by signing in or proving
    an authentication method also gets ``reason_user`` and the ``challenge``
    that :func:`~access_gate.challenge_response` describes. An allowed
    decision gets nothing.

    The reason and the policy name describe your policies to whoever may call
    the decision point. Use this only where every caller may know them.
    """

    if decision.allowed:
        return None
    reason: dict[str, object] = {"reason": decision.reason}
    if decision.policy is not None:
        reason["policy"] = decision.policy
    context: dict[str, object] = {"reason_admin": {"403": reason}}
    challenge = challenge_response(decision)
    if challenge is not None:
        status, body = challenge
        context["reason_user"] = {str(status): body["error"]}
        context["challenge"] = body["challenge"]
    return context


def bearer_authenticator(tokens: Mapping[str, str]) -> Callable[[Mapping[str, str]], str | None]:
    """Return an ``authenticate`` function for callers that hold a bearer token.

    ``tokens`` maps each caller's name to its token of at least 32 characters.
    A request whose ``Authorization`` header is ``Bearer <token>`` is answered
    as that caller. Tokens are compared in constant time, and every token is
    compared on every request.

    Keep the tokens in a secret manager and send them over TLS only. A token
    that leaks lets its holder ask any question: give each caller its own, so
    one can be replaced without the others.
    """

    if not isinstance(tokens, Mapping) or not tokens:
        raise TypeError("tokens must be a non-empty mapping of caller name to token.")
    digests: list[tuple[str, bytes]] = []
    for name, token in tokens.items():
        _caller(name)
        if not isinstance(token, str) or len(token) < 32 or not token.isascii():
            raise ValueError("a bearer token must be an ASCII string of at least 32 characters.")
        digests.append((name, hashlib.sha256(token.encode("ascii")).digest()))
    if len({digest for _, digest in digests}) != len(digests):
        raise ValueError("two callers must not share a bearer token.")

    def authenticate(headers: Mapping[str, str]) -> str | None:
        scheme, _, presented = headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not presented:
            return None
        offered = hashlib.sha256(presented.strip(" ").encode("utf-8", "surrogatepass")).digest()
        found: str | None = None
        for name, digest in digests:
            if hmac.compare_digest(offered, digest):
                found = name
        return found

    return authenticate


def _shown(owner: object, name: str) -> object:
    """An attribute, or None when there is none or reading it fails."""

    try:
        return getattr(owner, name, None)
    except Exception:
        return None


def _held(owner: object) -> list[object]:
    """What an object holds: its attributes, and what is in those that are collections."""

    try:
        attributes = list(vars(owner).values())
    except TypeError:
        attributes = []
    # A property is not among them, and neither is the engine of a bound decide().
    attributes += [_shown(owner, name) for name in ("engine", "primary", "candidate")]
    attributes.append(_shown(_shown(owner, "decide"), "__self__"))
    found: list[object] = []
    for value in attributes:
        if isinstance(value, Mapping):
            value = tuple(value.values())
        found.extend(value if isinstance(value, list | tuple | set | frozenset) else (value,))
    return found


def _session_keys(decider: object) -> frozenset[str]:
    """The context keys the session policies of a decider read, where they can be seen.

    Looked for in the ``policies`` of the decider and of every decider it
    holds, as they are now. Looking never fails and ends after 256 deciders;
    one that shows nothing gives nothing.
    """

    found: set[str] = set()
    seen: list[object] = []
    pending = [decider]
    while pending and len(seen) < 256:
        current = pending.pop()
        if any(current is each for each in seen):
            continue
        seen.append(current)
        # An inspection must not refuse a decider.
        with suppress(Exception):
            policies = _shown(current, "policies")
            if isinstance(policies, Mapping):
                policies = policies.values()
            for policy in policies if isinstance(policies, Collection) else ():
                if isinstance(policy, SessionAssurancePolicy):
                    key = _shown(policy, "context_key")
                    if isinstance(key, str):
                        found.add(key)
        with suppress(Exception):
            pending.extend(
                each
                for each in _held(current)
                if not isinstance(each, type) and callable(_shown(each, "decide"))
            )
    return frozenset(found)


class AuthZENDecisionPoint:
    """Answer AuthZEN access evaluation requests with an engine's decisions.

    ``decider`` is an :class:`~access_gate.AuthorizationEngine` or a
    :class:`~access_gate.ManagedPolicySet`. Every evaluation that reaches it
    goes through its ``decide()``, so it is audited like any other decision.
    One that is answered ``false`` before that (a subject the resolver does
    not accept, a failure) is recorded with the decider's ``record_denial()``:
    the claimed subject as an unauthenticated one, the action and the
    resource, without properties or context.

    A request is mapped onto an :class:`~access_gate.AuthorizationRequest`:

    - ``subject`` goes to ``subject_resolver(subject, caller)``, which returns
      the :class:`~access_gate.Subject` or ``None``;
    - ``action.name`` is the action and ``action.properties`` its attributes;
    - ``resource.type``, ``.id`` and ``.properties`` are the resource's kind,
      identifier and attributes;
    - ``context`` is the context, after ``context_resolver(context, caller)``
      when there is one.

    A caller cannot supply what a policy reads as verified evidence: the keys
    in ``reserved_context_keys`` are removed from a request's context before
    the resolver sees it. Only the resolver can put them there. By default
    they are ``session_assurance`` and the ``context_key`` of every
    :class:`~access_gate.SessionAssurancePolicy` that the decider shows. Give
    the whole set when another policy of yours trusts a key in that way.

    The answer is ``{"decision": true}`` or ``{"decision": false}``, and
    nothing more unless ``decision_context`` adds a ``context`` (see
    :func:`denial_context`). A subject the resolver returns ``None`` for, a
    resolver that raises and a request the engine cannot evaluate are all
    ``false``, and a failure's cause is logged on ``access_gate.authzen``.

    Within one request, a subject, resource, action or context that several
    evaluations share (a top-level default) is resolved once: the resolvers
    are called once for it, not once for each evaluation.

    ``issuer`` is the decision point's ``https`` URL, without a query or a
    fragment. It is needed for the metadata document and nothing else.
    """

    def __init__(
        self,
        decider: _Decider,
        *,
        subject_resolver: SubjectResolver,
        context_resolver: ContextResolver | None = None,
        decision_context: DecisionContext | None = None,
        issuer: str | None = None,
        max_evaluations: int = DEFAULT_MAX_EVALUATIONS,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        reserved_context_keys: Collection[str] | None = None,
    ) -> None:
        if not callable(getattr(decider, "decide", None)):
            raise TypeError("decider must have a decide() method.")
        if not callable(subject_resolver):
            raise TypeError("subject_resolver must be callable.")
        for name, value in (
            ("context_resolver", context_resolver),
            ("decision_context", decision_context),
        ):
            if value is not None and not callable(value):
                raise TypeError(f"{name} must be callable or None.")
        for name, number, most in (
            ("max_evaluations", max_evaluations, 1_000),
            ("max_body_bytes", max_body_bytes, 64 * 1_048_576),
        ):
            if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= most:
                raise ValueError(f"{name} must be an integer between 1 and {most}.")
        read = _session_keys(decider)
        if reserved_context_keys is None:
            reserved = read | {SESSION_ASSURANCE_CONTEXT_KEY}
        else:
            if isinstance(reserved_context_keys, (str, bytes)) or not isinstance(
                reserved_context_keys, Collection
            ):
                raise TypeError("reserved_context_keys must be a collection of strings.")
            reserved = frozenset(reserved_context_keys)
            if len(reserved) > 64 or not all(isinstance(key, str) and key for key in reserved):
                raise TypeError("reserved_context_keys must be at most 64 non-empty strings.")
        self._reserved_context_keys = reserved
        for key in sorted(read - reserved):
            logger.warning(
                "AccessGate AuthZEN: a SessionAssurancePolicy reads its evidence from "
                "the context key %r, which is not in reserved_context_keys, so a "
                "caller can supply it",
                key,
            )
        self._decider = decider
        self._subject_resolver = subject_resolver
        self._context_resolver = context_resolver
        self._decision_context = decision_context
        self._issuer = None if issuer is None else _issuer(issuer)
        self.max_evaluations = max_evaluations
        self.max_body_bytes = max_body_bytes

    # --- the two APIs ------------------------------------------------------------------------

    def evaluate(self, body: Mapping[str, object], *, caller: str) -> dict[str, object]:
        """Answer one Access Evaluation request (section 6 of the specification).

        Raises :class:`AuthZENRequestError` for a request that is not valid.
        """

        _caller(caller)
        return self._decide(_evaluation(_object(body, "the request"), {}, {}), caller, {})

    def evaluations(self, body: Mapping[str, object], *, caller: str) -> dict[str, object]:
        """Answer an Access Evaluations request (section 7 of the specification).

        Without an ``evaluations`` array, or with an empty one, the request is
        a single evaluation and so is the answer. Otherwise the answer holds
        one decision for each evaluation, in order, up to where
        ``options.evaluations_semantic`` stops.
        """

        _caller(caller)
        request = _object(body, "the request")
        items = request.get("evaluations")
        # Checked whether or not it is used: a request that is not valid is refused.
        semantic = _semantic(request.get("options"))
        if items is None or items == []:
            return self._decide(_evaluation(request, {}, {}), caller, {})
        if not isinstance(items, list):
            raise AuthZENRequestError("evaluations must be an array.")
        if len(items) > self.max_evaluations:
            raise AuthZENRequestError(
                f"evaluations holds more than {self.max_evaluations} requests."
            )
        # Every evaluation is checked before any is decided: a request that is
        # not valid is refused whole, and has changed nothing in the audit log.
        no_context: dict[str, object] = {}
        prepared = [
            _evaluation(
                _object(item, f"evaluations[{index}]"),
                request,
                no_context,
                f"evaluations[{index}].",
            )
            for index, item in enumerate(items)
        ]
        # A default that many evaluations share is resolved and snapshotted
        # once for the request, not once for each of them.
        memo: dict[tuple[str, int], object] = {}
        results: list[dict[str, object]] = []
        for evaluation in prepared:
            result = self._decide(evaluation, caller, memo)
            results.append(result)
            if (semantic == "deny_on_first_deny" and result["decision"] is False) or (
                semantic == "permit_on_first_permit" and result["decision"] is True
            ):
                break
        return {"evaluations": results}

    def metadata(self) -> dict[str, object]:
        """The metadata document (section 9), for ``/.well-known/authzen-configuration``."""

        if self._issuer is None:
            raise LookupError("The decision point has no issuer, so it has no metadata.")
        return {
            "policy_decision_point": self._issuer,
            "access_evaluation_endpoint": self._issuer + EVALUATION_PATH,
            "access_evaluations_endpoint": self._issuer + EVALUATIONS_PATH,
        }

    # --- HTTP --------------------------------------------------------------------------------

    def handle(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        caller: str | None,
    ) -> AuthZENResponse:
        """Answer an HTTP request (section 10): the adapter's whole job.

        ``path`` is the path below wherever the decision point is mounted.
        ``caller`` is the name of the enforcement point that the adapter
        authenticated, or ``None`` when it did not: the answer is then ``401``
        for everything but the metadata document, which is public. Authenticate
        from the headers before you read the body, and do not read the body of
        a caller you refused.
        """

        oversize = not isinstance(body, bytes | bytearray) or len(body) > self.max_body_bytes
        return self._respond(
            method, path, headers, b"" if oversize else bytes(body), caller, oversize
        )

    def _respond(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        caller: str | None,
        oversize: bool,
    ) -> AuthZENResponse:
        lowered = {str(name).lower(): str(value) for name, value in headers.items()}
        echoed: tuple[tuple[str, str], ...] = ()
        request_id = lowered.get("x-request-id")
        bad_request_id = request_id is not None and (
            len(request_id) > _MAX_REQUEST_ID_CHARS or not _REQUEST_ID.fullmatch(request_id)
        )
        if request_id is not None and not bad_request_id:
            echoed = (("X-Request-ID", request_id),)

        if path == METADATA_PATH:
            if bad_request_id:
                return _text(400, "X-Request-ID must be at most 256 printable ASCII characters.")
            if self._issuer is None:
                return _text(404, "Not found.", echoed)
            if method not in ("GET", "HEAD"):
                return _text(405, "Method not allowed.", (*echoed, ("Allow", "GET, HEAD")))
            return _json(200, self.metadata(), (*echoed, ("Cache-Control", "max-age=3600")))
        if path not in (EVALUATION_PATH, EVALUATIONS_PATH):
            return _text(404, "Not found.", echoed)
        if caller is None:
            challenge = ("WWW-Authenticate", 'Bearer realm="authzen"')
            return _text(401, "The caller is not authenticated.", (*echoed, challenge))
        try:
            _caller(caller)
        except (TypeError, ValueError):
            logger.error("AccessGate AuthZEN adapter passed an invalid caller name")
            return _text(500, "Internal error.", echoed)
        if bad_request_id:
            # Not echoed: it cannot be sent back as a header.
            return _text(400, "X-Request-ID must be at most 256 printable ASCII characters.")
        if method != "POST":
            return _text(405, "Method not allowed.", (*echoed, ("Allow", "POST")))
        media_type = lowered.get("content-type", "").partition(";")[0].strip().lower()
        if media_type != _JSON:
            return _text(415, "The request must be application/json.", echoed)
        if oversize:
            return _text(413, "The request body is too large.", echoed)
        try:
            request = _parse(body)
            answer = (
                self.evaluate(request, caller=caller)
                if path == EVALUATION_PATH
                else self.evaluations(request, caller=caller)
            )
        except AuthZENRequestError as error:
            return _text(400, str(error), echoed)
        except Exception as error:
            _log_failure("AccessGate AuthZEN request failed", error)
            return _text(500, "Internal error.", echoed)
        return _json(200, answer, (*echoed, ("Cache-Control", "no-store")))

    # --- one decision ------------------------------------------------------------------------

    def _decide(
        self, evaluation: _Evaluation, caller: str, memo: dict[tuple[str, int], object]
    ) -> dict[str, object]:
        def once(kind: str, raw: object, build: Callable[[], object]) -> object:
            # Keyed by the request's own object: it lives as long as the request.
            key = (kind, id(raw))
            value = memo.get(key, _MISSING)
            if value is _MISSING:
                value = memo[key] = build()
            return value

        def resolved_subject() -> object:
            subject = self._subject_resolver(evaluation.subject, caller)
            if subject is not None and not isinstance(subject, Subject):
                raise TypeError("subject_resolver must return a Subject or None.")
            return subject

        def resolved_context() -> object:
            context = evaluation.context
            claimed = sorted(self._reserved_context_keys.intersection(context))
            if claimed:
                # Evidence a policy trusts is the resolver's to supply, never the caller's.
                context = {
                    key: value
                    for key, value in context.items()
                    if key not in self._reserved_context_keys
                }
                logger.warning(
                    "AccessGate AuthZEN removed reserved context keys sent by caller %r: %s",
                    caller,
                    ", ".join(claimed),
                )
            if self._context_resolver is not None:
                context = self._context_resolver(context, caller)
                if not isinstance(context, Mapping):
                    raise TypeError("context_resolver must return a mapping.")
            return _freeze_mapping(context, field_name="context")

        try:
            subject = once("subject", evaluation.subject, resolved_subject)
            if subject is None:
                self._record_refusal(evaluation, caller, "The subject was not accepted.")
                return {"decision": False}
            decision = self._decider.decide(
                AuthorizationRequest(
                    subject=cast(Subject, subject),
                    action=evaluation.action,
                    resource=cast(
                        Resource,
                        once(
                            "resource",
                            evaluation.resource,
                            lambda: Resource(
                                evaluation.resource_type,
                                evaluation.resource_id,
                                _properties(evaluation.resource, "resource"),
                            ),
                        ),
                    ),
                    context=cast(
                        Mapping[str, object], once("context", evaluation.context, resolved_context)
                    ),
                    action_attributes=cast(
                        Mapping[str, object],
                        once(
                            "action",
                            evaluation.action_entity,
                            lambda: _freeze_mapping(
                                _properties(evaluation.action_entity, "action"),
                                field_name="action_attributes",
                            ),
                        ),
                    ),
                )
            )
            if not isinstance(decision, Decision):
                raise TypeError("decide() must return a Decision.")
        except Exception as error:
            # Closed by default: what cannot be evaluated is not permitted.
            _log_failure("AccessGate AuthZEN evaluation failed; the decision is false", error)
            self._record_refusal(evaluation, caller, "The request could not be evaluated.")
            return {"decision": False}
        result: dict[str, object] = {"decision": decision.allowed is True}
        if self._decision_context is not None:
            try:
                extra = self._decision_context(decision)
                if extra is not None:
                    if not isinstance(extra, Mapping):
                        raise TypeError("decision_context must return a mapping or None.")
                    # A context that cannot be sent is left out, not half sent.
                    result["context"] = json.loads(json.dumps(dict(extra), allow_nan=False))
            except Exception as error:
                _log_failure("AccessGate AuthZEN decision context failed; it is left out", error)
                result.pop("context", None)
        return result

    def _record_refusal(self, evaluation: _Evaluation, caller: str, reason: str) -> None:
        """Audit a ``false`` that never reached ``decide()``, where the decider can."""

        record = getattr(self._decider, "record_denial", None)
        if not callable(record):
            return
        try:
            # Only what was checked when the request was read: the claimed
            # subject as an unauthenticated one, and no properties or context.
            claimed = Subject(
                cast(str, evaluation.subject["id"]),
                authenticated=False,
                attributes={"type": evaluation.subject["type"], "asserted_by": caller},
            )
            record(
                AuthorizationRequest(
                    subject=claimed,
                    action=evaluation.action,
                    resource=Resource(evaluation.resource_type, evaluation.resource_id),
                ),
                Decision.deny(reason, policy="access_gate.authzen"),
            )
        except Exception as error:
            _log_failure("AccessGate AuthZEN could not audit a refused evaluation", error)


@dataclass(frozen=True, slots=True)
class _Evaluation:
    # The request's own objects, checked. Evaluations that take a default share it.
    subject: Mapping[str, object]
    action: str
    action_entity: Mapping[str, object]
    resource_type: str
    resource_id: str
    resource: Mapping[str, object]
    context: Mapping[str, object]


def _log_failure(message: str, error: BaseException) -> None:
    """Log a failure by the kind of error and where it was raised.

    Not its text, and no traceback with it: an exception's message can hold a
    header, a token or an attribute value, and a traceback prints the message.
    """

    where = error.__traceback__
    while where is not None and where.tb_next is not None:
        where = where.tb_next
    place = (
        "unknown"
        if where is None
        else f"{where.tb_frame.f_code.co_filename}:{where.tb_lineno}"
    )
    logger.error("%s (%s at %s)", message, type(error).__name__, place)


def _object(value: object, name: str) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise AuthZENRequestError(f"{name} must be a JSON object.")
    return cast(Mapping[str, object], value)


def _text_field(entity: Mapping[str, object], key: str, name: str) -> str:
    value = entity.get(key)
    if not isinstance(value, str) or not value:
        raise AuthZENRequestError(f"{name}.{key} must be a non-empty string.")
    return value


def _properties(entity: Mapping[str, object], name: str) -> Mapping[str, object]:
    value = entity.get("properties")
    if value is None:
        return {}
    return _object(value, f"{name}.properties")


def _evaluation(
    item: Mapping[str, object],
    defaults: Mapping[str, object],
    no_context: Mapping[str, object],
    prefix: str = "",
) -> _Evaluation:
    """Check one evaluation, with the request's top-level keys as its defaults."""

    def part(key: str, *, required: bool = True) -> Mapping[str, object]:
        # A null is an absent key, here and at the top level: the default applies.
        value = item.get(key)
        if value is None:
            value = defaults.get(key)
        if value is None:
            if required:
                raise AuthZENRequestError(f"{prefix}{key} is required.")
            return no_context
        return _object(value, f"{prefix}{key}")

    subject = part("subject")
    action = part("action")
    resource = part("resource")
    _text_field(subject, "type", f"{prefix}subject")
    _text_field(subject, "id", f"{prefix}subject")
    _properties(subject, f"{prefix}subject")
    _properties(action, f"{prefix}action")
    _properties(resource, f"{prefix}resource")
    return _Evaluation(
        subject=subject,
        action=_text_field(action, "name", f"{prefix}action"),
        action_entity=action,
        resource_type=_text_field(resource, "type", f"{prefix}resource"),
        resource_id=_text_field(resource, "id", f"{prefix}resource"),
        resource=resource,
        context=part("context", required=False),
    )


def _semantic(options: object) -> str:
    if options is None:
        return _SEMANTICS[0]
    semantic = _object(options, "options").get("evaluations_semantic", _SEMANTICS[0])
    if semantic not in _SEMANTICS:
        # The specification does not say what an unknown value means, and a
        # guess could turn "all of these" into "any of these".
        raise AuthZENRequestError(
            "options.evaluations_semantic must be execute_all, deny_on_first_deny or "
            "permit_on_first_permit."
        )
    return str(semantic)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    members: dict[str, object] = {}
    for name, value in pairs:
        if name in members:
            raise AuthZENRequestError("A JSON object must not repeat a member name.")
        members[name] = value
    return members


def _constant(name: str) -> object:
    raise AuthZENRequestError("NaN and Infinity are not JSON numbers.")


def _finite(text: str) -> float:
    number = float(text)
    if number in (float("inf"), float("-inf")):
        raise AuthZENRequestError("A number is too large.")
    return number


def _too_deep(body: bytes) -> bool:
    """True when arrays and objects nest deeper than ``_MAX_JSON_DEPTH``."""

    if body.count(b"[") + body.count(b"{") <= _MAX_JSON_DEPTH:
        return False
    depth = 0
    # Brackets inside strings do not nest. Malformed text is the parser's to refuse.
    for match in _JSON_TOKEN.finditer(body):
        token = match.group()
        if token in (b"[", b"{"):
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                return True
        elif depth and token in (b"]", b"}"):
            depth -= 1
    return False


def _parse(body: bytes) -> Mapping[str, object]:
    if _too_deep(body):
        # Before the parser, which recurses and can exhaust a small thread stack.
        raise AuthZENRequestError("The request body is nested too deeply.")
    try:
        value = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_constant,
            parse_float=_finite,
        )
    except AuthZENRequestError:
        raise
    except (ValueError, RecursionError):
        raise AuthZENRequestError("The request body is not valid JSON.") from None
    return _object(value, "the request")


def _names(values: Iterable[str], name: str) -> frozenset[str]:
    if isinstance(values, str | bytes) or not isinstance(values, Iterable):
        raise TypeError(f"{name} must be a collection of strings.")
    names = frozenset(values)
    if not names or not all(isinstance(value, str) and value for value in names):
        raise TypeError(f"{name} must hold at least one non-empty string.")
    return names


def _caller(caller: object) -> str:
    if not isinstance(caller, str):
        raise TypeError("caller must be the authenticated enforcement point's name.")
    if (
        not caller
        or len(caller) > _MAX_CALLER_CHARS
        or not caller.isprintable()
        or caller != caller.strip()
    ):
        raise ValueError("caller must be 1 to 256 printable characters, without spaces around it.")
    return caller


def _issuer(issuer: object) -> str:
    if not isinstance(issuer, str):
        raise TypeError("issuer must be a URL string.")
    try:
        parts = urlsplit(issuer)
        host = parts.hostname
        parts.port  # noqa: B018  (raises for a port that is not a number)
    except ValueError:
        raise ValueError("issuer is not a valid URL.") from None
    local = parts.scheme == "http" and host in _LOCAL_HOSTS
    if (parts.scheme != "https" and not local) or not host:
        raise ValueError("issuer must be an https URL (http is accepted for localhost only).")
    if parts.query or parts.fragment or "?" in issuer or "#" in issuer or "@" in parts.netloc:
        raise ValueError("issuer must not have a query, a fragment or credentials.")
    if not issuer.isascii() or any(character.isspace() for character in issuer):
        raise ValueError("issuer must be an ASCII URL without spaces.")
    return issuer.rstrip("/")


def _json(
    status: int, value: Mapping[str, object], headers: tuple[tuple[str, str], ...] = ()
) -> AuthZENResponse:
    body = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return AuthZENResponse(status, (("Content-Type", _JSON), *headers), body)


def _text(status: int, message: str, headers: tuple[tuple[str, str], ...] = ()) -> AuthZENResponse:
    return AuthZENResponse(status, (("Content-Type", _TEXT), *headers), message.encode("utf-8"))


# --- ASGI -------------------------------------------------------------------------------------

Authenticator = Callable[[Mapping[str, str]], "str | None | Awaitable[str | None]"]


def asgi_app(point: AuthZENDecisionPoint, *, authenticate: Authenticator) -> Any:
    """Return an ASGI application that serves ``point``.

    ``authenticate(headers)`` gets the request's headers with lower-case names
    and returns the calling enforcement point's name, or ``None`` to refuse it
    with ``401``. It may be ``async``. It is required: see
    :func:`bearer_authenticator`, or check a client certificate or an OAuth
    access token that your server or gateway verified. A function that raises
    refuses the request.

    Mount it where the enforcement points expect it, for example with
    Starlette's ``Mount("/", app=...)`` or FastAPI's ``app.mount``. Decisions
    are made on the event loop: an engine's policies are pure and fast, but a
    resolver that blocks (a database query) blocks the loop with it.
    """

    if not isinstance(point, AuthZENDecisionPoint):
        raise TypeError("point must be an AuthZENDecisionPoint.")
    if not callable(authenticate):
        raise TypeError("authenticate must be callable.")

    async def application(scope: Any, receive: Any, send: Any) -> None:
        kind = scope.get("type")
        if kind == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if kind != "http":
            if kind == "websocket":
                await receive()
                await send({"type": "websocket.close", "code": 1008})
            return
        headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", ()):
            name = raw_name.decode("latin-1").lower()
            value = raw_value.decode("latin-1")
            # A header sent twice is not one this API can take a single value from.
            headers[name] = f"{headers[name]},{value}" if name in headers else value
        path = scope.get("path", "")
        root = scope.get("root_path", "")
        if root and path.startswith(root):
            path = path[len(root) :]

        method = scope.get("method", "")
        caller: str | None = None
        if path in (EVALUATION_PATH, EVALUATIONS_PATH):
            try:
                answer = authenticate(headers)
                if inspect.isawaitable(answer):
                    answer = await answer
                caller = answer if isinstance(answer, str) and answer else None
            except Exception as error:
                _log_failure(
                    "AccessGate AuthZEN authentication failed; the caller is refused", error
                )

        # Only an authenticated caller's body is read, and no more of it than
        # the limit: everything else is answered from the headers alone.
        body = bytearray()
        too_large = False
        if caller is not None and method == "POST":
            declared = headers.get("content-length", "")
            if declared.isascii() and declared.isdigit() and int(declared) > point.max_body_bytes:
                too_large = True
            while not too_large:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                body.extend(message.get("body") or b"")
                if len(body) > point.max_body_bytes:
                    too_large = True
                    body.clear()
                if not message.get("more_body", False):
                    break
        response = point._respond(method, path, headers, bytes(body), caller, too_large)
        payload = b"" if method == "HEAD" else response.body
        raw_headers = [
            (name.lower().encode("latin-1"), value.encode("latin-1"))
            for name, value in response.headers
        ]
        raw_headers.append((b"content-length", str(len(response.body)).encode("ascii")))
        await send(
            {"type": "http.response.start", "status": response.status, "headers": raw_headers}
        )
        await send({"type": "http.response.body", "body": payload})

    return application

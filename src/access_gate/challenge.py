"""What a user can do about a denial that their session caused.

``SessionAssurancePolicy`` denies for many reasons. Most are faults in the
integration, which no user can fix. Three kinds are the user's to clear: they
are not signed in, their sign-in is too old, or they have not proven an
authentication method the action requires (or not recently enough). For those,
the denial carries a challenge, and :func:`session_challenge` reads it so the
application can answer "sign in" or "enter your code" instead of a bare 403.

The challenge says what the session lacks. It does not say that the request
would be allowed once the session has it: every policy is evaluated again.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from .types import Decision, _as_text, _plain_text

__all__ = ["SIGN_IN", "STEP_UP", "SessionChallenge", "challenge_response", "session_challenge"]

#: The user must sign in (again): there is no trusted session, or it is too old.
SIGN_IN = "sign_in"
#: The user is signed in and must prove an authentication method (again).
STEP_UP = "step_up"

CHALLENGE_KEY = "challenge"
MAX_AUTHENTICATION_METHODS = 16
METHOD_NAME = re.compile(r"[a-z0-9][a-z0-9_.:+-]{0,63}")
MAX_AGE_LIMIT = 31_536_000


@dataclass(frozen=True, slots=True)
class SessionChallenge:
    """What the user must do before the denied request can pass the session check.

    ``action`` is ``"sign_in"`` or ``"step_up"``. For a step-up, ``methods``
    names the authentication methods to prove (empty means any method) and
    ``max_age`` how recent, in seconds, the proof must be when the request is
    retried, if the policy sets a limit. For a sign-in required because the
    session is too old, ``max_age`` is the oldest sign-in the action accepts.
    ``reason`` is the denial's ``assurance_failure`` code.
    """

    action: str
    reason: str
    methods: tuple[str, ...] = ()
    max_age: int | None = None

    def to_dict(self) -> dict[str, object]:
        """A JSON-ready mapping, for the body of a 401 or 403 response."""

        result: dict[str, object] = {"action": self.action, "reason": self.reason}
        if self.action == STEP_UP:
            result["methods"] = list(self.methods)
        if self.max_age is not None:
            result["max_age"] = self.max_age
        return result


def challenge_metadata(
    action: str, *, methods: tuple[str, ...] = (), max_age: int | None = None
) -> dict[str, object]:
    """The value ``SessionAssurancePolicy`` stores under ``metadata["challenge"]``."""

    value: dict[str, object] = {"action": action}
    if action == STEP_UP:
        value["methods"] = methods
    if max_age is not None:
        value["max_age"] = max_age
    return value


def session_challenge(decision: Decision) -> SessionChallenge | None:
    """Return what the user can do about a denial, or None if nothing.

    None for an allowed decision, for a denial that is not about the session,
    and for a session denial that only a fix to the integration clears (stale
    or missing evidence, for example: see the ``assurance_failure`` codes).

    Send the result only to the user the request came from. It names
    authentication methods and ages, never anything about the session or the
    resource.
    """

    if not isinstance(decision, Decision):
        raise TypeError("session_challenge() needs a Decision.")
    if decision.allowed:
        return None
    reason = decision.metadata.get("assurance_failure")
    value = decision.metadata.get(CHALLENGE_KEY)
    if not isinstance(reason, str) or not reason or not isinstance(value, Mapping):
        return None
    action = value.get("action")
    methods = value.get("methods", ())
    max_age = value.get("max_age")
    # Metadata is whatever a policy wrote: a custom policy may use these keys
    # too, so anything that is not exactly a challenge is not treated as one.
    if (
        action not in (SIGN_IN, STEP_UP)
        or not isinstance(methods, tuple | list)
        or len(methods) > MAX_AUTHENTICATION_METHODS
        or not all(isinstance(name, str) and METHOD_NAME.fullmatch(name) for name in methods)
        or (action == SIGN_IN and methods)
        or (
            max_age is not None
            and (
                isinstance(max_age, bool)
                or not isinstance(max_age, int)
                or not 1 <= max_age <= MAX_AGE_LIMIT
            )
        )
    ):
        return None
    return SessionChallenge(
        action=_as_text(action),
        reason=_plain_text(reason),
        methods=tuple(sorted(set(map(_plain_text, methods)))),
        max_age=max_age,
    )


def challenge_response(decision: Decision) -> tuple[int, dict[str, object]] | None:
    """Return the HTTP status and JSON body that tell a client how to clear a denial.

    ``(401, {"error": "sign_in_required", "challenge": {...}})`` when the user
    must sign in, ``(403, {"error": "step_up_required", "challenge": {...}})``
    when a signed-in user must prove an authentication method, and None when
    the denial carries no challenge: answer that one with a plain 403.

    The body holds what :meth:`SessionChallenge.to_dict` holds and nothing
    else: never the denial's reason text, its policy or its other metadata.
    The adapters' ``challenge_denial`` handlers send it; use this directly in
    an exception handler of your own. Send it with ``Cache-Control: no-store``.
    """

    challenge = session_challenge(decision)
    if challenge is None:
        return None
    if challenge.action == SIGN_IN:
        return 401, {"error": "sign_in_required", "challenge": challenge.to_dict()}
    return 403, {"error": "step_up_required", "challenge": challenge.to_dict()}

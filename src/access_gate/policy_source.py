"""Keep a signed policy set loaded from a source, and replace it safely while running.

Nothing here opens a network connection or starts a thread. A source is read
when the application asks for a refresh, or lazily by the thread that makes a
decision once ``refresh_interval`` has passed.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import math
import os
import re
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from inspect import isawaitable
from pathlib import Path
from typing import NoReturn, Protocol

from .abac import OperatorRegistry
from .engine import AuthorizationEngine, action_names
from .exceptions import AuthorizationDenied
from .filtering import NEVER, ResourceFilter, ResourceSchema, _request
from .integrity import (
    _MAX_SAFE_INTEGER,
    MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS,
    PolicyIntegrityError,
    PolicySetRelease,
    PolicySignatureVerifier,
    _accepted_identifiers,
    _argument_audience,
    _argument_integer,
    _close_awaitable,
    _validated_clock_skew,
    loads_signed_policy_set,
)
from .proofs import DEFAULT_MAX_REQUESTS, Invariant, ProofReport, ProofResult, prove
from .trace import DecisionTrace, PolicyStep, StepOutcome
from .types import AuthorizationRequest, Decision, Resource, Subject, _plain_text
from .writes import _in_state, _states

logger = logging.getLogger("access_gate.policy_source")

#: The policy named by a denial made because the policy set may no longer be served.
POLICY_SOURCE_POLICY = "access_gate.policy_source"
# A UTF-8 document of the largest accepted length never needs more bytes.
MAX_POLICY_FILE_BYTES = 4 * MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS
MIN_REFRESH_INTERVAL = 1.0
MAX_REFRESH_INTERVAL = 86_400.0
MAX_RETRY_INTERVAL = 3_600.0

_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
_NO_FOLLOW = getattr(os, "O_NOFOLLOW", 0)
_READ_CHUNK_BYTES = 1_048_576
_MAX_NAMED = 5
# The largest sequence has 16 digits; a trailing newline is allowed.
_MAX_SEQUENCE_FILE_BYTES = 17
_SEQUENCE_TEXT = re.compile(rb"(0|[1-9][0-9]{0,15})\n?")

_REASON_UPDATED = "A newer release was accepted."
_REASON_UNCHANGED = "The source holds the release already in use."
_REASON_BUSY = "A refresh is already running in this thread."
_REASON_SOURCE = "The policy source could not be read."
_REASON_CLOCK = "The clock could not be read."
_REASON_STORE_READ = "The sequence store could not be read."
_REASON_STORE_WRITE = "The new sequence could not be stored."
_REASON_SEQUENCE_REUSED = "The release reuses the current sequence for different policies."
_REASON_ENGINE = "The engine could not be built for the new release."
_REASON_INVARIANT = "The new release breaks an invariant."
_REASON_UNPROVED = "An invariant could not be proved for the new release."
_REASON_UNCHECKED = "The invariants could not be checked for the new release."
_REASON_EXPIRED = "The policy set has expired and the source holds no newer release."
_REASON_INVALID = "The signed policy set is invalid."
_REASON_TOO_LARGE = "The signed policy document exceeds the size limit."
# Messages loads_signed_policy_set() raises that are fixed text. A refusal with
# any other message is reported as _REASON_INVALID, so a reason never carries
# document content or a verifier's exception text.
_LOADER_REASONS = frozenset(
    {
        _REASON_TOO_LARGE,
        "The signed policy document is not valid JSON.",
        "The signed policy envelope must be an object.",
        "The signed policy envelope has missing or unknown fields.",
        "The signed policy envelope version is unsupported.",
        "The signed policy canonicalization is unsupported.",
        "The signed policy algorithm is not accepted.",
        "The signed policy key is not accepted.",
        "The policy signature verifier failed.",
        "The policy signature is invalid.",
        "The signed policy set is for a different audience.",
        "The signed policy set is older than the minimum accepted sequence.",
        "The signed policy set is not valid yet.",
        "The signed policy set has expired.",
    }
)

_FAILURE_EXPIRED = "expired"
_FAILURE_CLOCK = "clock_unavailable"
_DENIALS = {
    _FAILURE_EXPIRED: Decision.deny(
        "The policy set has expired.",
        policy=POLICY_SOURCE_POLICY,
        metadata={"policy_source_failure": _FAILURE_EXPIRED},
    ),
    _FAILURE_CLOCK: Decision.deny(
        "The policy set's expiry could not be checked.",
        policy=POLICY_SOURCE_POLICY,
        metadata={"policy_source_failure": _FAILURE_CLOCK},
    ),
}


class PolicySourceError(ValueError):
    """Raised when a policy source cannot supply a document.

    The message is fixed text: it never holds what the source returned.
    """


class SequenceStoreError(PolicySourceError):
    """Raised when the last accepted sequence cannot be read or stored."""


class PolicyInvariantError(ValueError):
    """Raised at start when the policy set breaks, or is not proved to keep, an invariant.

    The message names the invariants. ``report`` holds the rest, a request
    that breaks one included.
    """

    def __init__(self, message: str, report: ProofReport) -> None:
        super().__init__(message, report)
        self.report = report

    def __str__(self) -> str:
        return str(self.args[0])


class PolicySource(Protocol):
    """Supply the current signed policy set document."""

    def read(self) -> str: ...


class SequenceStore(Protocol):
    """Remember the sequence of the release last accepted.

    ``load()`` returns ``None`` before anything was saved. ``save()`` must
    never lower the stored number, and must raise when it could not store it.
    """

    def load(self) -> int | None: ...

    def save(self, sequence: int) -> None: ...


def _path_argument(path: object, *, field_name: str) -> Path:
    if not isinstance(path, str | os.PathLike):
        raise TypeError(f"{field_name} must be a string or a path.")
    value = os.fspath(path)
    if not isinstance(value, str) or not value or "\0" in value:
        raise ValueError(f"{field_name} must be a non-empty text path.")
    return Path(value)


def _sequence_argument(value: object) -> int:
    return _argument_integer(value, field_name="sequence")


def _read_bounded(descriptor: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_text(reader: Callable[[], object]) -> str:
    """Call ``reader`` and return its text, or raise PolicySourceError with fixed text."""

    try:
        document = reader()
    except PolicySourceError:
        raise
    except Exception as error:
        raise PolicySourceError(_REASON_SOURCE) from error
    if isawaitable(document):
        _close_awaitable(document)
        raise PolicySourceError("Policy sources must be synchronous.")
    if not isinstance(document, str):
        raise PolicySourceError("The policy source did not return text.")
    return document


class FilePolicySource:
    """Read the signed document from a regular file as UTF-8.

    A symbolic link is followed, because mounted configuration is often one,
    but what it leads to must be a regular file. A file larger than
    ``max_bytes`` is refused before it is read. Raise ``max_bytes`` (up to four
    times the default) for a document with much non-ASCII text.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        max_bytes: int = MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS,
    ) -> None:
        self._path = _path_argument(path, field_name="path")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise TypeError("max_bytes must be an integer.")
        if not 1 <= max_bytes <= MAX_POLICY_FILE_BYTES:
            raise ValueError(f"max_bytes must be between 1 and {MAX_POLICY_FILE_BYTES}.")
        self._max_bytes = max_bytes

    @property
    def path(self) -> Path:
        return self._path

    def read(self) -> str:
        try:
            descriptor = os.open(self._path, _READ_FLAGS)
        except OSError as error:
            raise PolicySourceError("The policy file could not be opened.") from error
        try:
            status = os.fstat(descriptor)
            if not stat.S_ISREG(status.st_mode):
                raise PolicySourceError("The policy file is not a regular file.")
            if status.st_size > self._max_bytes:
                raise PolicySourceError("The policy file exceeds the size limit.")
            # One byte more than allowed shows a file that grew after the check.
            data = _read_bounded(descriptor, self._max_bytes + 1)
        except OSError as error:
            raise PolicySourceError("The policy file could not be read.") from error
        finally:
            os.close(descriptor)
        if len(data) > self._max_bytes:
            raise PolicySourceError("The policy file exceeds the size limit.")
        text: str | None = None
        with contextlib.suppress(UnicodeDecodeError):
            text = data.decode("utf-8")
        if text is None:
            # Raised outside a handler: the decoding error holds the file's
            # bytes and must not travel with this one as its context.
            raise PolicySourceError("The policy file is not valid UTF-8.")
        return text


class CallablePolicySource:
    """Read the signed document by calling ``reader()``, which returns it as text.

    For a secret manager, an object store or an HTTPS endpoint. The connection,
    its TLS verification and its timeouts belong to the callable; whatever it
    raises becomes a :class:`PolicySourceError` with fixed text.
    """

    def __init__(self, reader: Callable[[], str]) -> None:
        if not callable(reader):
            raise TypeError("reader must be callable.")
        self._reader = reader

    def read(self) -> str:
        return _read_text(self._reader)


class MemorySequenceStore:
    """Keep the last accepted sequence in memory.

    For tests, and for a deployment that accepts rollback protection only
    within one process lifetime: after a restart nothing is remembered.
    """

    def __init__(self, sequence: int | None = None) -> None:
        self._sequence = None if sequence is None else _sequence_argument(sequence)
        self._lock = threading.Lock()

    def load(self) -> int | None:
        with self._lock:
            return self._sequence

    def save(self, sequence: int) -> None:
        value = _sequence_argument(sequence)
        with self._lock:
            if self._sequence is not None and value < self._sequence:
                raise SequenceStoreError("The sequence store already holds a higher sequence.")
            self._sequence = value


class FileSequenceStore:
    """Keep the last accepted sequence in a small text file.

    The file holds one non-negative integer. It is replaced atomically, so a
    crash leaves the old number or the new one, never part of either. Content
    that is not exactly a sequence number raises: it is never read as ``0``. A
    missing file means nothing was accepted yet.

    The file and its directory must be writable by the application only.
    Whoever can replace the policy file must not be able to write, replace or
    delete this one, or rollback protection is lost. Two processes that accept
    different releases at the same moment are not serialised against each
    other; use a database row for that.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = _path_argument(path, field_name="path")

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> int | None:
        try:
            descriptor = os.open(self._path, _READ_FLAGS | _NO_FOLLOW)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise SequenceStoreError("The sequence file could not be opened.") from error
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise SequenceStoreError("The sequence file is not a regular file.")
            data = _read_bounded(descriptor, _MAX_SEQUENCE_FILE_BYTES + 1)
        except OSError as error:
            raise SequenceStoreError("The sequence file could not be read.") from error
        finally:
            os.close(descriptor)
        match = _SEQUENCE_TEXT.fullmatch(data)
        if match is None or int(match.group(1)) > _MAX_SAFE_INTEGER:
            raise SequenceStoreError("The sequence file does not hold a sequence number.")
        return int(match.group(1))

    def save(self, sequence: int) -> None:
        value = _sequence_argument(sequence)
        current = self.load()
        if current is not None:
            if value < current:
                raise SequenceStoreError("The sequence store already holds a higher sequence.")
            if value == current:
                return
        payload = b"%d\n" % value
        try:
            descriptor, temporary = tempfile.mkstemp(
                dir=self._path.parent, prefix=f".{self._path.name}.", suffix=".tmp"
            )
        except OSError as error:
            raise SequenceStoreError("The sequence file could not be written.") from error
        try:
            try:
                if os.write(descriptor, payload) != len(payload):
                    raise OSError("The sequence was written only in part.")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, self._path)
        except OSError as error:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise SequenceStoreError("The sequence file could not be written.") from error
        # Makes the rename durable where a directory can be opened and synced.
        with contextlib.suppress(OSError):
            directory = os.open(self._path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)


class RefreshStatus(str, Enum):
    """What a refresh did."""

    #: The source holds the release already in use.
    UNCHANGED = "unchanged"
    #: A newer release was verified and is now in use.
    UPDATED = "updated"
    #: What the source holds was refused. The release in use did not change.
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class RefreshResult:
    """The outcome of one refresh.

    ``sequence`` and ``fingerprint`` describe the release in use after the
    refresh, never a document that was refused. ``reason`` is fixed text: it
    holds no document content and no exception message. ``proof`` is what is
    known of each invariant for the release that was read, when the refresh
    got as far as checking them.
    """

    status: RefreshStatus
    sequence: int
    fingerprint: str
    reason: str
    # A request that breaks an invariant holds mappings, which have no hash.
    proof: ProofReport | None = field(default=None, hash=False)

    def __bool__(self) -> NoReturn:
        raise TypeError("A RefreshResult is no yes or no; test result.status.")


@dataclass(frozen=True, slots=True)
class _Serving:
    """One release, its engine and its document's digest, replaced together."""

    engine: AuthorizationEngine
    release: PolicySetRelease
    digest: bytes
    proof: ProofReport | None


def _digest(document: str) -> bytes:
    return hashlib.sha256(document.encode("utf-8", "surrogatepass")).digest()


def _clock_reading(clock: Callable[[], float], *, allow_negative: bool) -> float | None:
    try:
        value = clock()
    except Exception:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or (value < 0 and not allow_negative)
    ):
        return None
    return float(value)


def _interval(value: object, *, field_name: str, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError(f"{field_name} must be a number of seconds.")
    if not MIN_REFRESH_INTERVAL <= value <= maximum:
        raise ValueError(
            f"{field_name} must be between {MIN_REFRESH_INTERVAL:g} and {maximum:g} seconds."
        )
    return float(value)


def _pinned(values: Collection[str], *, field_name: str, max_length: int) -> frozenset[str]:
    accepted = _accepted_identifiers(values, field_name=field_name, max_length=max_length)
    if accepted is None:
        raise TypeError(f"{field_name} must name what this deployment signs with.")
    return accepted


def _named(results: Collection[ProofResult]) -> str:
    """The invariants' names for a message: the application's own words, escaped."""

    names = [repr(result.invariant.name) for result in results]
    shown = ", ".join(names[:_MAX_NAMED])
    return shown if len(names) <= _MAX_NAMED else f"{shown} and {len(names) - _MAX_NAMED} more"


def _loader_reason(error: Exception) -> str:
    message = str(error) if isinstance(error, PolicyIntegrityError) else ""
    return message if message in _LOADER_REASONS else _REASON_INVALID


class ManagedPolicySet:
    """Serve decisions from a signed policy set that is re-read and replaced safely.

    The constructor reads the source, verifies the release with
    :func:`~access_gate.loads_signed_policy_set` and builds its engine with
    ``engine_factory(release)``; it raises when any of that fails, so an
    application never starts without policies. ``algorithms`` and ``key_ids``
    pin what the deployment signs with and are required.

    Make decisions through this object (``decide``, ``authorize``, ``enforce``,
    ``explain``, ``decide_many``, ``record_denial``), not through an engine
    taken from it once: each call uses the release in use at that moment and
    applies its expiry.

    A refresh replaces the release only with a verified one that has a higher
    sequence. Anything else keeps the release in use: an unreadable source, an
    invalid, unpinned, misdirected, early, expired or older document, a
    document reusing the current sequence for different policies, an
    ``engine_factory`` that fails, or a sequence that cannot be stored. The new
    engine is built first, then the sequence is stored, then the engine is
    swapped in one assignment.

    ``invariants`` are rules every release must obey for every request (see
    :mod:`access_gate.proofs`), whoever signed it. They are checked against
    the engine ``engine_factory`` built, policies added in code included. A
    release that breaks one is refused like any other that is not valid, and
    so is one for which an invariant is ``unknown``, unless
    ``allow_unknown_invariants`` is true. The constructor raises
    :class:`PolicyInvariantError` for them. The thread that refreshes does the
    checking.

    When the release in use passes ``expires_at`` (plus ``clock_skew``) and no
    newer one has been accepted, every decision is a denial by
    ``access_gate.policy_source``, recorded through the last engine's audit
    sink, until a refresh accepts a newer release.

    ``refresh()`` forces a refresh. With ``refresh_interval`` set, the thread
    that makes a decision after the interval has passed refreshes first; other
    threads keep deciding with the release in use and do not wait. While the
    set is expired the interval is ``retry_interval`` if that is shorter. With
    ``refresh_interval=None`` a decision never reads the source.
    """

    def __init__(
        self,
        source: PolicySource,
        verifier: PolicySignatureVerifier,
        *,
        engine_factory: Callable[[PolicySetRelease], AuthorizationEngine],
        algorithms: Collection[str],
        key_ids: Collection[str],
        audience: str | None = None,
        sequence_store: SequenceStore | None = None,
        minimum_sequence: int = 0,
        refresh_interval: float | None = 60.0,
        retry_interval: float = 5.0,
        clock_skew: int = 60,
        operators: OperatorRegistry | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        on_refresh: Callable[[RefreshResult], None] | None = None,
        invariants: Iterable[Invariant] = (),
        allow_unknown_invariants: bool = False,
        invariant_max_requests: int = DEFAULT_MAX_REQUESTS,
    ) -> None:
        if not callable(getattr(source, "read", None)):
            raise TypeError("source must have a read() method.")
        if not callable(getattr(verifier, "verify", None)):
            raise TypeError("verifier must have a verify() method.")
        if not callable(engine_factory):
            raise TypeError("engine_factory must be callable.")
        if sequence_store is not None and not (
            callable(getattr(sequence_store, "load", None))
            and callable(getattr(sequence_store, "save", None))
        ):
            raise TypeError("sequence_store must have load() and save() methods.")
        if operators is not None and not isinstance(operators, OperatorRegistry):
            raise TypeError("operators must be an OperatorRegistry or None.")
        if not callable(clock) or not callable(monotonic):
            raise TypeError("clock and monotonic must be callable.")
        if on_refresh is not None and not callable(on_refresh):
            raise TypeError("on_refresh must be callable.")
        self._invariants = tuple(invariants)
        if not all(isinstance(invariant, Invariant) for invariant in self._invariants):
            raise TypeError("invariants must be Invariant objects.")
        if not isinstance(allow_unknown_invariants, bool):
            raise TypeError("allow_unknown_invariants must be a boolean.")
        if type(invariant_max_requests) is not int or invariant_max_requests < 1:
            raise ValueError("invariant_max_requests must be a positive integer.")
        self._allow_unknown_invariants = allow_unknown_invariants
        self._invariant_max_requests = invariant_max_requests
        #: The last document an invariant refused, with the reason and the proof.
        self._refused: tuple[bytes, str, ProofReport] | None = None
        self._source = source
        self._verifier = verifier
        self._engine_factory = engine_factory
        self._algorithms = _pinned(algorithms, field_name="algorithms", max_length=128)
        self._key_ids = _pinned(key_ids, field_name="key_ids", max_length=512)
        self._audience = _argument_audience(audience)
        self._sequence_store = sequence_store
        self._minimum_sequence = _argument_integer(minimum_sequence, field_name="minimum_sequence")
        self._refresh_interval = (
            None
            if refresh_interval is None
            else _interval(
                refresh_interval, field_name="refresh_interval", maximum=MAX_REFRESH_INTERVAL
            )
        )
        self._retry_interval = _interval(
            retry_interval, field_name="retry_interval", maximum=MAX_RETRY_INTERVAL
        )
        self._clock_skew = _validated_clock_skew(clock_skew)
        self._operators = operators
        self._clock = clock
        self._monotonic = monotonic
        self._on_refresh = on_refresh
        self._lock = threading.Lock()
        self._refreshing: set[int] = set()
        self._report_lock = threading.Lock()
        self._reported_expired: int | None = None

        now = _clock_reading(clock, allow_negative=False)
        if now is None:
            raise TypeError("clock must return a non-negative finite number of seconds.")
        started = _clock_reading(monotonic, allow_negative=True)
        if started is None:
            raise TypeError("monotonic must return a finite number of seconds.")
        self._last_attempt = started
        stored = self._stored_sequence()
        document = _read_text(source.read)
        release = self._verify(document, now, max(self._minimum_sequence, stored or 0))
        engine = self._build_engine(release)
        proof = self._prove(engine)
        if proof is not None and self._refusal(proof) is not None:
            broken = proof.violated or proof.unknown
            verb = "breaks" if proof.violated else "is not proved to keep"
            raise PolicyInvariantError(
                f"The policy set {verb} {len(broken)} invariant(s): {_named(broken)}.", proof
            )
        self._store_sequence(release.sequence)
        self._serving = _Serving(engine, release, _digest(document), proof)
        logger.info(
            "Policy set loaded: sequence=%d fingerprint=%s key_id=%s",
            release.sequence,
            release.fingerprint,
            release.key_id,
        )
        self._report_proof(release, proof)

    @property
    def engine(self) -> AuthorizationEngine:
        """The engine of the release in use now.

        A snapshot: an engine kept from here is not replaced by a refresh and
        does not apply the release's expiry. Decide through this object.
        """

        return self._serving.engine

    @property
    def release(self) -> PolicySetRelease:
        """The release in use now."""

        return self._serving.release

    @property
    def proof(self) -> ProofReport | None:
        """What is known of each invariant for the release in use, if there are any."""

        return self._serving.proof

    def is_expired(self) -> bool:
        """Whether decisions are being denied because the release has expired.

        Also true when the release has an expiry and the clock cannot be read.
        """

        return self._failure(self._serving.release) is not None

    def refresh(self) -> RefreshResult:
        """Read the source now and replace the release if it holds a newer valid one.

        Safe to call from any thread, a management command or a signal handler.
        One refresh runs at a time: a call waits for a refresh running in
        another thread, then does its own. A call made inside a refresh of the
        same thread, as a signal handler's can be, returns ``UNCHANGED`` at
        once; with ``refresh_interval`` set, the next decision refreshes again.
        """

        result = self._attempt(None)
        if result is None:
            serving = self._serving
            return RefreshResult(
                RefreshStatus.UNCHANGED,
                serving.release.sequence,
                serving.release.fingerprint,
                _REASON_BUSY,
            )
        return result

    def decide(self, request: AuthorizationRequest) -> Decision:
        serving, failure = self._current()
        if failure is not None:
            return serving.engine.record_denial(request, _DENIALS[failure])
        return serving.engine.decide(request)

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
        """The serving engine's filter, or one that matches nothing while the
        policy set is expired. See :meth:`AuthorizationEngine.resource_filter`."""

        serving, failure = self._current()
        rows = serving.engine.resource_filter(
            subject,
            action,
            schema,
            context=context,
            action_attributes=action_attributes,
            resource_independent=resource_independent,
            max_in_values=max_in_values,
        )
        if failure is not None:
            return ResourceFilter(schema=rows.schema, action=rows.action, predicate=NEVER)
        return rows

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
        """The serving engine's filter for a list, audited; denied while the
        policy set is expired. See :meth:`AuthorizationEngine.enforce_filter`."""

        serving, failure = self._current()
        if failure is not None:
            request = _request(subject, action, schema, context, action_attributes)
            raise AuthorizationDenied(serving.engine.record_denial(request, _DENIALS[failure]))
        return serving.engine.enforce_filter(
            subject,
            action,
            schema,
            context=context,
            action_attributes=action_attributes,
            resource_independent=resource_independent,
            max_in_values=max_in_values,
        )

    def explain(self, request: AuthorizationRequest) -> DecisionTrace:
        """Return the decision ``decide()`` reaches and each policy's part, unaudited.

        While the set is expired no policy is evaluated: every step is
        ``not_applicable`` and the decision is the expiry denial.
        """

        if not isinstance(request, AuthorizationRequest):
            raise TypeError("explain requires an AuthorizationRequest.")
        serving, failure = self._current()
        if failure is None:
            return serving.engine.explain(request)
        steps = tuple(
            PolicyStep(_plain_text(policy.name), StepOutcome.NOT_APPLICABLE)
            for policy in serving.engine.policies
        )
        return DecisionTrace(request, serving.engine._annotate(_DENIALS[failure]), steps)

    def decide_many(self, requests: Iterable[AuthorizationRequest]) -> tuple[Decision, ...]:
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
        """Which of ``actions`` the serving engine permits, unaudited; none
        while the policy set is expired. A hint for the interface, never an
        authorization. See :meth:`AuthorizationEngine.permitted_actions`."""

        names = action_names(actions)
        serving, failure = self._current()
        if failure is not None:
            return frozenset()
        return serving.engine.permitted_actions(
            subject, names, resource, context=context, action_attributes=action_attributes
        )

    def authorize(
        self,
        subject: Subject,
        action: str,
        resource: Resource | None = None,
        *,
        context: Mapping[str, object] | None = None,
        action_attributes: Mapping[str, object] | None = None,
    ) -> Decision:
        return self.decide(
            AuthorizationRequest(
                subject=subject,
                action=action,
                resource=resource,
                context=context or {},
                action_attributes=action_attributes or {},
            )
        )

    def enforce(self, request: AuthorizationRequest) -> Decision:
        decision = self.decide(request)
        if not decision.allowed:
            raise AuthorizationDenied(decision)
        return decision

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
        """The serving engine's decision on both states of a write, audited; denied
        while the policy set is expired. See :meth:`AuthorizationEngine.authorize_write`."""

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
        serving, _ = self._current()
        return serving.engine.record_denial(request, decision)

    def _deciding(self) -> tuple[AuthorizationEngine, Decision | None]:
        serving, failure = self._current()
        return serving.engine, None if failure is None else _DENIALS[failure]

    def _decide_write(
        self,
        asked: AuthorizationRequest,
        before: Resource | None,
        after: Resource,
        changed: Collection[str],
    ) -> Decision:
        engine, denial = self._deciding()
        if denial is None:
            return engine._decide_write(asked, before, after, changed)
        state, request = _states(asked, before, after, changed)[0]
        return engine.record_denial(request, _in_state(denial, state))

    def _current(self) -> tuple[_Serving, str | None]:
        """The release to decide with, and why it may not be served, if so."""

        serving = self._serving
        failure = self._failure(serving.release)
        if self._refresh_interval is not None:
            spacing = self._refresh_interval
            if failure == _FAILURE_EXPIRED:
                spacing = min(spacing, self._retry_interval)
            if self._is_due(spacing):
                self._attempt(spacing)
            if self._serving is not serving:
                serving = self._serving
                failure = self._failure(serving.release)
        if failure == _FAILURE_EXPIRED:
            self._report_expired(serving.release)
        return serving, failure

    def _failure(self, release: PolicySetRelease) -> str | None:
        if release.expires_at is None:
            return None
        now = _clock_reading(self._clock, allow_negative=False)
        if now is None:
            # Without the time the expiry cannot be shown to be in the future.
            return _FAILURE_CLOCK
        return _FAILURE_EXPIRED if release.is_expired(now, clock_skew=self._clock_skew) else None

    def _report_expired(self, release: PolicySetRelease) -> None:
        with self._report_lock:
            if self._reported_expired == release.sequence:
                return
            self._reported_expired = release.sequence
        logger.error(
            "Policy set sequence=%d has expired: every decision is denied until a newer "
            "release is accepted.",
            release.sequence,
        )

    def _is_due(self, spacing: float) -> bool:
        tick = _clock_reading(self._monotonic, allow_negative=True)
        return tick is not None and tick - self._last_attempt >= spacing

    def _attempt(self, spacing: float | None) -> RefreshResult | None:
        """Refresh unless one is running. ``spacing`` is None for a forced refresh."""

        thread = threading.get_ident()
        if thread in self._refreshing:
            # A call from inside this thread's own refresh: a signal handler, or
            # the source or factory deciding. Waiting for the lock would never end.
            if spacing is None:
                self._last_attempt = -math.inf
            return None
        try:
            # Inside the try, so an interrupted thread is never left marked.
            self._refreshing.add(thread)
            if not self._lock.acquire(blocking=spacing is None):
                return None
            try:
                if spacing is not None and not self._is_due(spacing):
                    # Another thread refreshed between the check and the lock.
                    return None
                result = self._refresh_locked(forced=spacing is None)
            finally:
                self._lock.release()
        finally:
            self._refreshing.discard(thread)
        self._notify(result)
        return result

    def _refresh_locked(self, *, forced: bool) -> RefreshResult:
        tick = _clock_reading(self._monotonic, allow_negative=True)
        if tick is not None:
            self._last_attempt = tick
        serving = self._serving
        try:
            document = _read_text(self._source.read)
        except PolicySourceError:
            return self._rejected(_REASON_SOURCE)
        if len(document) > MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS:
            return self._rejected(_REASON_TOO_LARGE)
        digest = _digest(document)
        if digest == serving.digest:
            return self._unchanged(serving)
        if self._refused is not None and self._refused[0] == digest and not forced:
            # Only a refresh that was asked for checks the same document again.
            return self._rejected(*self._refused[1:])
        now = _clock_reading(self._clock, allow_negative=False)
        if now is None:
            return self._rejected(_REASON_CLOCK)
        try:
            stored = self._stored_sequence()
        except SequenceStoreError:
            return self._rejected(_REASON_STORE_READ)
        minimum = max(self._minimum_sequence, stored or 0, serving.release.sequence)
        try:
            release = self._verify(document, now, minimum)
        except Exception as error:
            return self._rejected(_loader_reason(error))
        if release.sequence == serving.release.sequence:
            if release.fingerprint != serving.release.fingerprint:
                # A sequence names exactly one release.
                return self._rejected(_REASON_SEQUENCE_REUSED)
            return self._unchanged(serving)
        try:
            engine = self._build_engine(release)
        except Exception:
            return self._rejected(_REASON_ENGINE)
        try:
            proof = self._prove(engine)
        except Exception:
            return self._rejected(_REASON_UNCHECKED)
        if proof is not None:
            refusal = self._refusal(proof)
            if refusal is not None:
                self._refused = (digest, refusal, proof)
                return self._rejected(refusal, proof)
        try:
            self._store_sequence(release.sequence)
        except SequenceStoreError:
            return self._rejected(_REASON_STORE_WRITE)
        self._serving = _Serving(engine, release, digest, proof)
        self._refused = None
        logger.info(
            "Policy set updated: sequence=%d fingerprint=%s key_id=%s",
            release.sequence,
            release.fingerprint,
            release.key_id,
        )
        self._report_proof(release, proof)
        return RefreshResult(
            RefreshStatus.UPDATED, release.sequence, release.fingerprint, _REASON_UPDATED, proof
        )

    def _unchanged(self, serving: _Serving) -> RefreshResult:
        if self._failure(serving.release) == _FAILURE_EXPIRED:
            return self._rejected(_REASON_EXPIRED)
        return RefreshResult(
            RefreshStatus.UNCHANGED,
            serving.release.sequence,
            serving.release.fingerprint,
            _REASON_UNCHANGED,
        )

    def _rejected(self, reason: str, proof: ProofReport | None = None) -> RefreshResult:
        release = self._serving.release
        if proof is None:
            logger.warning("Policy set refresh rejected: %s", reason)
        else:
            logger.warning(
                "Policy set refresh rejected: %s Invariants: %s",
                reason,
                _named(proof.violated or proof.unknown),
            )
        return RefreshResult(
            RefreshStatus.REJECTED, release.sequence, release.fingerprint, reason, proof
        )

    def _prove(self, engine: AuthorizationEngine) -> ProofReport | None:
        if not self._invariants:
            return None
        return prove(engine, self._invariants, max_requests=self._invariant_max_requests)

    def _refusal(self, proof: ProofReport) -> str | None:
        """Why the invariants refuse a release, or ``None`` when they do not."""

        if proof.violated:
            return _REASON_INVARIANT
        if proof.unknown and not self._allow_unknown_invariants:
            return _REASON_UNPROVED
        return None

    def _report_proof(self, release: PolicySetRelease, proof: ProofReport | None) -> None:
        """Log what the invariants do not say about a release that was accepted."""

        if proof is None:
            return
        for results, meaning in (
            (proof.unknown, "could not be proved and are not guaranteed"),
            (
                tuple(result for result in proof.results if result.vacuous),
                "apply to no request and protect nothing",
            ),
        ):
            if results:
                logger.warning(
                    "Policy set sequence=%d: invariants that %s: %s",
                    release.sequence,
                    meaning,
                    _named(results),
                )

    def _notify(self, result: RefreshResult) -> None:
        if self._on_refresh is None:
            return
        try:
            self._on_refresh(result)
        except Exception as error:
            logger.warning("The on_refresh callback raised %s.", type(error).__name__)

    def _verify(self, document: str, now: float, minimum: int) -> PolicySetRelease:
        return loads_signed_policy_set(
            document,
            self._verifier,
            minimum_sequence=minimum,
            audience=self._audience,
            now=now,
            clock_skew=self._clock_skew,
            operators=self._operators,
            algorithms=self._algorithms,
            key_ids=self._key_ids,
        )

    def _build_engine(self, release: PolicySetRelease) -> AuthorizationEngine:
        engine = self._engine_factory(release)
        if not isinstance(engine, AuthorizationEngine):
            raise TypeError("engine_factory must return an AuthorizationEngine.")
        return engine

    def _stored_sequence(self) -> int | None:
        if self._sequence_store is None:
            return None
        try:
            value = self._sequence_store.load()
        except SequenceStoreError:
            raise
        except Exception as error:
            raise SequenceStoreError(_REASON_STORE_READ) from error
        if value is None:
            return None
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value <= _MAX_SAFE_INTEGER
        ):
            raise SequenceStoreError("The sequence store returned an invalid sequence.")
        return value

    def _store_sequence(self, sequence: int) -> None:
        if self._sequence_store is None:
            return
        try:
            self._sequence_store.save(sequence)
        except SequenceStoreError:
            raise
        except Exception as error:
            raise SequenceStoreError(_REASON_STORE_WRITE) from error

"""Deterministic policy identity and externally supplied signature verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import time
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from inspect import isawaitable
from typing import Protocol, cast

from .abac import (
    MAX_POLICY_DOCUMENT_CHARS,
    AttributePolicy,
    OperatorRegistry,
    PolicySchemaError,
    _validate_lossless_literals,
    attribute_policy_from_dict,
)

CANONICAL_POLICY_FORMAT = "access_gate.canonical-json.v1"
POLICY_SET_SCHEMA_VERSION = "access_gate.policy_set.v1"
SIGNED_POLICY_ENVELOPE_VERSION = "access_gate.signed_policy.v1"
SIGNED_POLICY_SET_ENVELOPE_VERSION = "access_gate.signed_policy_set.v1"
# Post-quantum signatures are large: ML-DSA-87 is 4,627 bytes and SLH-DSA up to
# 49,856. The limit leaves room for one of them next to a classical signature
# in a hybrid envelope; the envelope allowance covers its base64url text.
MAX_SIGNATURE_BYTES = 65_536
MAX_SIGNED_POLICY_DOCUMENT_CHARS = MAX_POLICY_DOCUMENT_CHARS + 131_072
MAX_POLICY_SET_POLICIES = 256
MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS = 4 * MAX_POLICY_DOCUMENT_CHARS + 131_072
MAX_POLICY_SET_CLOCK_SKEW = 300
# The largest integer every JSON implementation reads back exactly.
_MAX_SAFE_INTEGER = 2**53 - 1
# Joins the component key identifiers and algorithms of a hybrid signature.
HYBRID_SIGNATURE_SEPARATOR = "+"
_MAX_HYBRID_COMPONENTS = 4
_FRAME_LENGTH_BYTES = 4

_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+@-]*$")
_BASE64URL = re.compile(r"^[A-Za-z0-9_-]+$")


class PolicyIntegrityError(PolicySchemaError):
    """Raised when policy identity or signature verification fails."""


class PolicySigner(Protocol):
    """Sign canonical bytes using keys managed outside AccessGate."""

    key_id: str
    algorithm: str

    def sign(self, payload: bytes) -> bytes: ...


class PolicySignatureVerifier(Protocol):
    """Verify canonical bytes using an application-controlled trust store."""

    def verify(
        self,
        payload: bytes,
        signature: bytes,
        *,
        key_id: str,
        algorithm: str,
    ) -> bool: ...


def _component_identifier(value: object, *, field_name: str, max_length: int) -> str:
    identifier = _validated_identifier(value, field_name=field_name, max_length=max_length)
    if HYBRID_SIGNATURE_SEPARATOR in identifier:
        raise PolicyIntegrityError(
            f"A hybrid component {field_name} must not contain {HYBRID_SIGNATURE_SEPARATOR!r}."
        )
    return identifier


def _joined_identifier(parts: Iterable[str], *, field_name: str, max_length: int) -> str:
    return _validated_identifier(
        HYBRID_SIGNATURE_SEPARATOR.join(parts), field_name=field_name, max_length=max_length
    )


def _split_framed_signatures(value: bytes, count: int) -> tuple[bytes, ...] | None:
    """Split ``count`` length-prefixed signatures, or None unless they fill ``value`` exactly."""

    parts: list[bytes] = []
    offset = 0
    for _ in range(count):
        end = offset + _FRAME_LENGTH_BYTES
        if end > len(value):
            return None
        length = int.from_bytes(value[offset:end], "big")
        offset = end + length
        if length == 0 or offset > len(value):
            return None
        parts.append(value[end:offset])
    return tuple(parts) if offset == len(value) else None


class HybridPolicySigner:
    """Sign a policy with every component signer, for example Ed25519 and ML-DSA.

    The envelope then verifies only while *all* component signatures verify, so
    it stays unforgeable as long as one of the algorithms does: a classical
    algorithm against a flaw in a young post-quantum one, a post-quantum
    algorithm against a quantum computer. AccessGate still implements no
    algorithm; each component signs with keys managed outside it.

    The envelope's ``algorithm`` and ``key_id`` join the components' values with
    ``+`` in the given order, and every component signs them as part of the
    protected document, so one component's signature cannot be presented alone.
    """

    key_id: str
    algorithm: str

    def __init__(self, signers: Iterable[PolicySigner]) -> None:
        components = tuple(signers)
        if not 2 <= len(components) <= _MAX_HYBRID_COMPONENTS:
            raise ValueError(
                f"A hybrid signer needs between 2 and {_MAX_HYBRID_COMPONENTS} component signers."
            )
        algorithms = [
            _component_identifier(signer.algorithm, field_name="algorithm", max_length=128)
            for signer in components
        ]
        if len(set(algorithms)) != len(algorithms):
            # Two signatures of one algorithm fall together.
            raise ValueError("Hybrid component algorithms must differ.")
        key_ids = [
            _component_identifier(signer.key_id, field_name="key_id", max_length=512)
            for signer in components
        ]
        self._signers = components
        self.algorithm = _joined_identifier(algorithms, field_name="algorithm", max_length=128)
        self.key_id = _joined_identifier(key_ids, field_name="key_id", max_length=512)

    def sign(self, payload: bytes) -> bytes:
        framed = bytearray()
        for signer in self._signers:
            signature = signer.sign(payload)
            if isawaitable(signature):
                _close_awaitable(signature)
                raise TypeError("Policy signers must be synchronous.")
            if not isinstance(signature, bytes) or not signature:
                raise TypeError("Policy signers must return non-empty bytes.")
            if len(signature) > MAX_SIGNATURE_BYTES:
                raise ValueError("A component signature has an invalid size.")
            framed += len(signature).to_bytes(_FRAME_LENGTH_BYTES, "big")
            framed += signature
        return bytes(framed)


class HybridPolicySignatureVerifier:
    """Verify a :class:`HybridPolicySigner` envelope: every component must verify.

    ``verifiers`` maps each component algorithm to its verifier, in signing
    order. Only an envelope whose ``algorithm`` is exactly their ``+``-joined
    names is considered, so an envelope signed with one component alone, with
    the components reordered, or with any other algorithm is rejected, and a
    verifier is never asked about an algorithm it was not configured for. Each
    verifier still decides which key identifiers it trusts.
    """

    algorithm: str

    def __init__(self, verifiers: Mapping[str, PolicySignatureVerifier]) -> None:
        if not isinstance(verifiers, Mapping):
            raise TypeError("verifiers must map each component algorithm to its verifier.")
        if not 2 <= len(verifiers) <= _MAX_HYBRID_COMPONENTS:
            raise ValueError(
                f"A hybrid verifier needs between 2 and {_MAX_HYBRID_COMPONENTS} components."
            )
        algorithms = [
            _component_identifier(algorithm, field_name="algorithm", max_length=128)
            for algorithm in verifiers
        ]
        self._verifiers = tuple(zip(algorithms, verifiers.values(), strict=True))
        self.algorithm = _joined_identifier(algorithms, field_name="algorithm", max_length=128)

    def verify(
        self,
        payload: bytes,
        signature: bytes,
        *,
        key_id: str,
        algorithm: str,
    ) -> bool:
        if algorithm != self.algorithm:
            return False
        key_ids = key_id.split(HYBRID_SIGNATURE_SEPARATOR)
        if len(key_ids) != len(self._verifiers) or not all(key_ids):
            return False
        signatures = _split_framed_signatures(signature, len(self._verifiers))
        if signatures is None:
            return False
        verified = True
        # Every component is asked, whatever the ones before it answered.
        for (component_algorithm, verifier), component_key_id, component_signature in zip(
            self._verifiers, key_ids, signatures, strict=True
        ):
            result = verifier.verify(
                payload,
                component_signature,
                key_id=component_key_id,
                algorithm=component_algorithm,
            )
            if isawaitable(result):
                _close_awaitable(result)
                raise TypeError("Policy signature verifiers must be synchronous.")
            if not isinstance(result, bool):
                raise TypeError("Policy signature verifiers must return a boolean.")
            verified = verified and result
        return verified


def _canonical_json_bytes(value: object) -> bytes:
    try:
        _validate_lossless_literals(value)
        document = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        return document.encode("utf-8")
    except (TypeError, ValueError) as error:
        raise PolicyIntegrityError("The policy is not canonically serializable.") from error


def canonical_policy_bytes(policy: AttributePolicy) -> bytes:
    """Return deterministic UTF-8 bytes for one validated ABAC policy."""

    if not isinstance(policy, AttributePolicy):
        raise TypeError("policy must be an AttributePolicy.")
    return _canonical_json_bytes(policy.to_dict())


def policy_fingerprint(policy: AttributePolicy) -> str:
    """Return a stable, algorithm-labelled digest for a policy."""

    return f"sha256:{hashlib.sha256(canonical_policy_bytes(policy)).hexdigest()}"


def policy_set_fingerprint(policies: Iterable[AttributePolicy]) -> str:
    """Fingerprint an ordered ABAC policy set, including evaluation order."""

    normalized = tuple(policies)
    if not all(isinstance(policy, AttributePolicy) for policy in normalized):
        raise TypeError("policies must contain only AttributePolicy instances.")
    names = [policy.name for policy in normalized]
    if len(set(names)) != len(names):
        raise PolicyIntegrityError("Policy names must be unique within a policy set.")
    payload = {
        "schema_version": POLICY_SET_SCHEMA_VERSION,
        "policies": [policy.to_dict() for policy in normalized],
    }
    return f"sha256:{hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()}"


def _validated_identifier(value: object, *, field_name: str, max_length: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_length
        or _SAFE_IDENTIFIER.fullmatch(value) is None
    ):
        raise PolicyIntegrityError(
            f"{field_name} must be a bounded identifier containing only safe characters."
        )
    return value


def _protected_document(
    policy: AttributePolicy,
    *,
    key_id: str,
    algorithm: str,
) -> dict[str, object]:
    return {
        "envelope_version": SIGNED_POLICY_ENVELOPE_VERSION,
        "canonicalization": CANONICAL_POLICY_FORMAT,
        "key_id": key_id,
        "algorithm": algorithm,
        "policy": policy.to_dict(),
    }


def dumps_signed_policy(policy: AttributePolicy, signer: PolicySigner) -> str:
    """Create a signed policy envelope without owning signing keys or algorithms."""

    if not isinstance(policy, AttributePolicy):
        raise TypeError("policy must be an AttributePolicy.")
    key_id = _validated_identifier(signer.key_id, field_name="key_id", max_length=512)
    algorithm = _validated_identifier(signer.algorithm, field_name="algorithm", max_length=128)
    protected = _protected_document(policy, key_id=key_id, algorithm=algorithm)
    return _signed_document(protected, signer, limit=MAX_SIGNED_POLICY_DOCUMENT_CHARS)


def _signed_document(protected: dict[str, object], signer: PolicySigner, *, limit: int) -> str:
    payload = _canonical_json_bytes(protected)
    try:
        signature = signer.sign(payload)
    except Exception as error:
        raise PolicyIntegrityError("The policy signer failed.") from error
    if isawaitable(signature):
        _close_awaitable(signature)
        raise PolicyIntegrityError("Policy signers must be synchronous.")
    if not isinstance(signature, bytes):
        raise PolicyIntegrityError("Policy signers must return bytes.")
    if not signature or len(signature) > MAX_SIGNATURE_BYTES:
        raise PolicyIntegrityError("The policy signature has an invalid size.")
    envelope = {
        **protected,
        "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
    }
    document = _canonical_json_bytes(envelope).decode("utf-8")
    if len(document) > limit:
        raise PolicyIntegrityError("The signed policy document exceeds the size limit.")
    return document


def _decode_signature(value: object) -> bytes:
    if not isinstance(value, str) or not value or _BASE64URL.fullmatch(value) is None:
        raise PolicyIntegrityError("signature must be canonical unpadded base64url.")
    try:
        signature = base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError) as error:
        raise PolicyIntegrityError("signature must be canonical unpadded base64url.") from error
    canonical = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    if canonical != value or not signature or len(signature) > MAX_SIGNATURE_BYTES:
        raise PolicyIntegrityError("The policy signature is not canonical or has an invalid size.")
    return signature


def _accepted_identifiers(
    values: Collection[str] | None, *, field_name: str, max_length: int
) -> frozenset[str] | None:
    if values is None:
        return None
    if isinstance(values, str | bytes) or not isinstance(values, Collection):
        raise TypeError(f"{field_name} must be a collection of identifiers, not a string.")
    accepted = frozenset(values)
    if not accepted:
        # An empty allowlist would read as "no restriction" to a hurried reviewer.
        raise ValueError(f"{field_name} must name at least one identifier, or be None.")
    for value in accepted:
        _validated_identifier(value, field_name=field_name, max_length=max_length)
    return accepted


def loads_signed_policy(
    document: str,
    verifier: PolicySignatureVerifier,
    *,
    operators: OperatorRegistry | None = None,
    algorithms: Collection[str] | None = None,
    key_ids: Collection[str] | None = None,
) -> AttributePolicy:
    """Verify a signed envelope before constructing its policy.

    The envelope's ``algorithm`` and ``key_id`` are read before anything is
    verified, so they are chosen by whoever wrote the document. Pass
    ``algorithms`` (and ``key_ids``) to pin what this deployment signs with: an
    envelope naming anything else is refused before the verifier is called,
    which keeps a verifier that dispatches on those fields from being steered
    to a weaker algorithm or an unexpected key.
    """

    if not isinstance(document, str):
        raise TypeError("signed policy document must be a string.")
    accepted_algorithms = _accepted_identifiers(
        algorithms, field_name="algorithms", max_length=128
    )
    accepted_key_ids = _accepted_identifiers(key_ids, field_name="key_ids", max_length=512)
    envelope, key_id, algorithm = _open_envelope(
        document,
        limit=MAX_SIGNED_POLICY_DOCUMENT_CHARS,
        version=SIGNED_POLICY_ENVELOPE_VERSION,
        content_fields=("policy",),
        algorithms=accepted_algorithms,
        key_ids=accepted_key_ids,
    )
    policy_document = _policy_object(envelope["policy"])
    _verify_envelope(envelope, verifier, key_id=key_id, algorithm=algorithm)
    return attribute_policy_from_dict(policy_document, operators=operators)


def _policy_object(value: object) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise PolicyIntegrityError("policy must be an object.")
    return cast(Mapping[str, object], value)


def _open_envelope(
    document: str,
    *,
    limit: int,
    version: str,
    content_fields: tuple[str, ...],
    algorithms: frozenset[str] | None,
    key_ids: frozenset[str] | None,
) -> tuple[Mapping[str, object], str, str]:
    """Parse an envelope and apply the caller's pins. Nothing is verified yet."""

    if len(document) > limit:
        raise PolicyIntegrityError("The signed policy document exceeds the size limit.")
    try:
        value = json.loads(
            document,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_object,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise PolicyIntegrityError("The signed policy document is not valid JSON.") from error
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise PolicyIntegrityError("The signed policy envelope must be an object.")
    envelope = cast(Mapping[str, object], value)
    expected_fields = {
        "envelope_version",
        "canonicalization",
        "key_id",
        "algorithm",
        "signature",
        *content_fields,
    }
    if set(envelope) != expected_fields:
        raise PolicyIntegrityError("The signed policy envelope has missing or unknown fields.")
    if envelope["envelope_version"] != version:
        raise PolicyIntegrityError("The signed policy envelope version is unsupported.")
    if envelope["canonicalization"] != CANONICAL_POLICY_FORMAT:
        raise PolicyIntegrityError("The signed policy canonicalization is unsupported.")
    key_id = _validated_identifier(envelope["key_id"], field_name="key_id", max_length=512)
    algorithm = _validated_identifier(envelope["algorithm"], field_name="algorithm", max_length=128)
    if algorithms is not None and algorithm not in algorithms:
        raise PolicyIntegrityError("The signed policy algorithm is not accepted.")
    if key_ids is not None and key_id not in key_ids:
        raise PolicyIntegrityError("The signed policy key is not accepted.")
    return envelope, key_id, algorithm


def _verify_envelope(
    envelope: Mapping[str, object],
    verifier: PolicySignatureVerifier,
    *,
    key_id: str,
    algorithm: str,
) -> None:
    """Verify the signature over every envelope field except the signature."""

    signature = _decode_signature(envelope["signature"])
    protected = {name: item for name, item in envelope.items() if name != "signature"}
    payload = _canonical_json_bytes(protected)
    try:
        verified = verifier.verify(
            payload,
            signature,
            key_id=key_id,
            algorithm=algorithm,
        )
    except Exception as error:
        raise PolicyIntegrityError("The policy signature verifier failed.") from error
    if isawaitable(verified):
        _close_awaitable(verified)
        raise PolicyIntegrityError("Policy signature verifiers must be synchronous.")
    if not isinstance(verified, bool):
        raise PolicyIntegrityError("Policy signature verifiers must return a boolean.")
    if not verified:
        raise PolicyIntegrityError("The policy signature is invalid.")


@dataclass(frozen=True, slots=True)
class PolicySetRelease:
    """A verified, ordered policy set and the release facts its signature covers."""

    policies: tuple[AttributePolicy, ...]
    sequence: int
    issued_at: int
    expires_at: int | None
    audience: str | None
    fingerprint: str
    key_id: str
    algorithm: str

    def is_expired(self, now: float | None = None, *, clock_skew: int = 60) -> bool:
        """Report whether the release has passed its expiry.

        A long-lived process should ask again before it keeps serving a release
        it loaded earlier.
        """

        if self.expires_at is None:
            return False
        return _current_time(now) > self.expires_at + _validated_clock_skew(clock_skew)


def _current_time(now: float | None) -> float:
    current = time.time() if now is None else now
    if (
        isinstance(current, bool)
        or not isinstance(current, int | float)
        or not math.isfinite(current)
        or current < 0
    ):
        raise TypeError("now must be a non-negative finite number of seconds, or None.")
    return current


def _validated_clock_skew(clock_skew: object) -> int:
    if isinstance(clock_skew, bool) or not isinstance(clock_skew, int):
        raise TypeError("clock_skew must be an integer number of seconds.")
    if not 0 <= clock_skew <= MAX_POLICY_SET_CLOCK_SKEW:
        raise ValueError(
            f"clock_skew must be between 0 and {MAX_POLICY_SET_CLOCK_SKEW} seconds."
        )
    return clock_skew


def _release_integer(value: object, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_SAFE_INTEGER:
        raise PolicyIntegrityError(f"{field_name} must be a non-negative integer.")
    return value


def _argument_integer(value: object, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an integer.")
    if not 0 <= value <= _MAX_SAFE_INTEGER:
        raise ValueError(f"{field_name} must be a non-negative integer.")
    return value


def _argument_audience(audience: object) -> str | None:
    if audience is None:
        return None
    if not isinstance(audience, str):
        raise TypeError("audience must be a string or None.")
    try:
        return _validated_identifier(audience, field_name="audience", max_length=256)
    except PolicyIntegrityError as error:
        raise ValueError(str(error)) from None


def dumps_signed_policy_set(
    policies: Iterable[AttributePolicy],
    signer: PolicySigner,
    *,
    sequence: int,
    issued_at: int | None = None,
    expires_at: int | None = None,
    audience: str | None = None,
) -> str:
    """Sign an ordered policy set as one numbered release.

    ``sequence`` must grow with every release: readers refuse a release whose
    number is lower than the one they last accepted, which is what stops a
    genuine but withdrawn policy set from being put back. ``expires_at``
    bounds how long a reader may keep trusting the release, and ``audience``
    names the deployment it is for, so a release signed for one environment
    is refused by another that trusts the same key.
    """

    normalized = tuple(policies)
    if not all(isinstance(policy, AttributePolicy) for policy in normalized):
        raise TypeError("policies must contain only AttributePolicy instances.")
    if not normalized:
        raise ValueError("A signed policy set must contain at least one policy.")
    if len(normalized) > MAX_POLICY_SET_POLICIES:
        raise ValueError(f"A signed policy set holds at most {MAX_POLICY_SET_POLICIES} policies.")
    names = [policy.name for policy in normalized]
    if len(set(names)) != len(names):
        raise PolicyIntegrityError("Policy names must be unique within a policy set.")
    sequence = _argument_integer(sequence, field_name="sequence")
    issued = int(time.time())
    if issued_at is not None:
        issued = _argument_integer(issued_at, field_name="issued_at")
    expires = None
    if expires_at is not None:
        expires = _argument_integer(expires_at, field_name="expires_at")
    if expires is not None and expires <= issued:
        raise ValueError("expires_at must be later than issued_at.")
    key_id = _validated_identifier(signer.key_id, field_name="key_id", max_length=512)
    algorithm = _validated_identifier(signer.algorithm, field_name="algorithm", max_length=128)
    protected: dict[str, object] = {
        "envelope_version": SIGNED_POLICY_SET_ENVELOPE_VERSION,
        "canonicalization": CANONICAL_POLICY_FORMAT,
        "key_id": key_id,
        "algorithm": algorithm,
        "sequence": sequence,
        "issued_at": issued,
        "expires_at": expires,
        "audience": _argument_audience(audience),
        "policies": [policy.to_dict() for policy in normalized],
    }
    return _signed_document(protected, signer, limit=MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS)


def loads_signed_policy_set(
    document: str,
    verifier: PolicySignatureVerifier,
    *,
    minimum_sequence: int,
    audience: str | None = None,
    now: float | None = None,
    clock_skew: int = 60,
    operators: OperatorRegistry | None = None,
    algorithms: Collection[str] | None = None,
    key_ids: Collection[str] | None = None,
) -> PolicySetRelease:
    """Verify a signed policy set and refuse one that is old, early, expired or misdirected.

    ``minimum_sequence`` is the sequence of the release this deployment last
    accepted (``0`` before the first). Store ``release.sequence`` somewhere an
    attacker who can replace the policy file cannot also rewrite, and pass it
    back on the next load: a lower-numbered release is refused even though its
    signature is genuine. The same number is accepted, so a restart can reload
    the current release.

    The signature is verified before any release fact is trusted, so the
    reason for a refusal never comes from unsigned data.
    """

    if not isinstance(document, str):
        raise TypeError("signed policy set document must be a string.")
    minimum = _argument_integer(minimum_sequence, field_name="minimum_sequence")
    expected_audience = _argument_audience(audience)
    skew = _validated_clock_skew(clock_skew)
    current = _current_time(now)
    accepted_algorithms = _accepted_identifiers(
        algorithms, field_name="algorithms", max_length=128
    )
    accepted_key_ids = _accepted_identifiers(key_ids, field_name="key_ids", max_length=512)
    envelope, key_id, algorithm = _open_envelope(
        document,
        limit=MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS,
        version=SIGNED_POLICY_SET_ENVELOPE_VERSION,
        content_fields=("sequence", "issued_at", "expires_at", "audience", "policies"),
        algorithms=accepted_algorithms,
        key_ids=accepted_key_ids,
    )
    raw_policies = envelope["policies"]
    if not isinstance(raw_policies, list) or not 0 < len(raw_policies) <= MAX_POLICY_SET_POLICIES:
        raise PolicyIntegrityError(
            f"policies must be a list of 1 to {MAX_POLICY_SET_POLICIES} policy objects."
        )
    policy_documents = [_policy_object(item) for item in raw_policies]
    _verify_envelope(envelope, verifier, key_id=key_id, algorithm=algorithm)

    sequence = _release_integer(envelope["sequence"], field_name="sequence")
    issued_at = _release_integer(envelope["issued_at"], field_name="issued_at")
    raw_expires_at = envelope["expires_at"]
    expires_at = (
        None
        if raw_expires_at is None
        else _release_integer(raw_expires_at, field_name="expires_at")
    )
    raw_audience = envelope["audience"]
    release_audience = (
        None
        if raw_audience is None
        else _validated_identifier(raw_audience, field_name="audience", max_length=256)
    )
    if expires_at is not None and expires_at <= issued_at:
        raise PolicyIntegrityError("expires_at must be later than issued_at.")
    if release_audience != expected_audience:
        raise PolicyIntegrityError("The signed policy set is for a different audience.")
    if sequence < minimum:
        raise PolicyIntegrityError(
            "The signed policy set is older than the minimum accepted sequence."
        )
    if issued_at > current + skew:
        raise PolicyIntegrityError("The signed policy set is not valid yet.")
    if expires_at is not None and current > expires_at + skew:
        raise PolicyIntegrityError("The signed policy set has expired.")
    policies = tuple(
        attribute_policy_from_dict(item, operators=operators) for item in policy_documents
    )
    return PolicySetRelease(
        policies=policies,
        sequence=sequence,
        issued_at=issued_at,
        expires_at=expires_at,
        audience=release_audience,
        fingerprint=policy_set_fingerprint(policies),
        key_id=key_id,
        algorithm=algorithm,
    )


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _reject_duplicate_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"Duplicate JSON object key: {key}")
        value[key] = item
    return value


def _close_awaitable(value: object) -> None:
    close = getattr(value, "close", None)
    if callable(close):
        close()

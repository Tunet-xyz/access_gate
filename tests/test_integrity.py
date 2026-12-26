from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

import pytest

from access_gate import (
    AttributePolicy,
    ContextAttribute,
    PolicyIntegrityError,
    PolicySchemaError,
    canonical_policy_bytes,
    dumps_policy,
    dumps_signed_policy,
    loads_policy,
    loads_signed_policy,
    policy_fingerprint,
    policy_set_fingerprint,
)
from access_gate import integrity as integrity_module


@dataclass
class HmacSigner:
    secret: bytes
    key_id: str = "test-key-1"
    algorithm: str = "test-hmac-sha256"

    def sign(self, payload: bytes) -> bytes:
        return hmac.digest(self.secret, payload, "sha256")


@dataclass
class HmacVerifier:
    secret: bytes

    def verify(
        self,
        payload: bytes,
        signature: bytes,
        *,
        key_id: str,
        algorithm: str,
    ) -> bool:
        return (
            key_id == "test-key-1"
            and algorithm == "test-hmac-sha256"
            and hmac.compare_digest(signature, hmac.digest(self.secret, payload, "sha256"))
        )


def policy(name: str = "trusted_device") -> AttributePolicy:
    return AttributePolicy(
        ContextAttribute("device.trusted").equals(True),
        actions={"document.read"},
        name=name,
    )


def test_canonical_policy_identity_is_stable_and_algorithm_labelled() -> None:
    first = policy()
    restored = loads_signed_policy(
        dumps_signed_policy(first, HmacSigner(b"secret")),
        HmacVerifier(b"secret"),
    )

    assert canonical_policy_bytes(restored) == canonical_policy_bytes(first)
    assert policy_fingerprint(restored) == policy_fingerprint(first)
    assert policy_fingerprint(first) == (
        "sha256:" + hashlib.sha256(canonical_policy_bytes(first)).hexdigest()
    )


def test_policy_set_fingerprint_preserves_order_and_rejects_duplicate_names() -> None:
    first = policy("first")
    second = policy("second")

    assert policy_set_fingerprint([first, second]) != policy_set_fingerprint([second, first])
    with pytest.raises(PolicyIntegrityError, match="unique"):
        policy_set_fingerprint([first, first])


def test_v1_golden_policy_fingerprint_is_stable() -> None:
    fixture = Path(__file__).parent / "fixtures" / "policies" / "v1" / "trusted-device.json"
    golden = loads_policy(fixture.read_text(encoding="utf-8"))

    assert policy_fingerprint(golden) == (
        "sha256:38e6408b17ee1e83c6b14f44593678e46264f4133ccaac116b5ced51ce3d87a7"
    )


def test_signed_policy_verifies_before_it_is_constructed() -> None:
    document = dumps_signed_policy(policy(), HmacSigner(b"secret"))

    restored = loads_signed_policy(document, HmacVerifier(b"secret"))

    assert restored.to_dict() == policy().to_dict()


class RecordingVerifier:
    """Accepts anything, like a verifier that dispatches on the envelope's fields."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
        del payload, signature
        self.calls.append((key_id, algorithm))
        return True


def test_pinned_algorithms_and_keys_are_refused_before_the_verifier_runs() -> None:
    weak = dumps_signed_policy(policy(), HmacSigner(b"secret", algorithm="none"))
    other_key = dumps_signed_policy(policy(), HmacSigner(b"secret", key_id="attacker-key"))
    verifier = RecordingVerifier()

    with pytest.raises(PolicyIntegrityError, match="algorithm is not accepted"):
        loads_signed_policy(weak, verifier, algorithms={"test-hmac-sha256"})
    with pytest.raises(PolicyIntegrityError, match="key is not accepted"):
        loads_signed_policy(other_key, verifier, key_ids=["test-key-1"])
    assert verifier.calls == []

    # Unpinned, the same documents reach the verifier, which alone decides.
    loads_signed_policy(weak, verifier)
    assert verifier.calls == [("test-key-1", "none")]


def test_pinned_algorithm_and_key_still_require_a_valid_signature() -> None:
    document = dumps_signed_policy(policy(), HmacSigner(b"secret"))
    pins = {"algorithms": ("test-hmac-sha256", "ed25519"), "key_ids": {"test-key-1"}}

    assert loads_signed_policy(document, HmacVerifier(b"secret"), **pins).to_dict() == (
        policy().to_dict()
    )
    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        loads_signed_policy(document, HmacVerifier(b"different"), **pins)


@pytest.mark.parametrize(
    ("pins", "error"),
    [
        ({"algorithms": "ed25519"}, TypeError),
        ({"algorithms": b"ed25519"}, TypeError),
        ({"algorithms": 5}, TypeError),
        ({"algorithms": []}, ValueError),
        ({"algorithms": ["bad value"]}, PolicyIntegrityError),
        ({"key_ids": "test-key-1"}, TypeError),
        ({"key_ids": ()}, ValueError),
        ({"key_ids": [None]}, PolicyIntegrityError),
    ],
)
def test_pins_are_validated_before_the_document_is_read(
    pins: dict[str, object], error: type[Exception]
) -> None:
    with pytest.raises(error):
        loads_signed_policy("not json", RecordingVerifier(), **pins)  # type: ignore[arg-type]


def test_signed_policy_rejects_duplicate_json_keys() -> None:
    document = dumps_signed_policy(policy(), HmacSigner(b"secret"))
    duplicated = document.replace(
        '"algorithm":"test-hmac-sha256",',
        '"algorithm":"test-hmac-sha256","algorithm":"test-hmac-sha256",',
    )

    with pytest.raises(PolicyIntegrityError, match="valid JSON"):
        loads_signed_policy(duplicated, HmacVerifier(b"secret"))


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("envelope_version", "access_gate.signed_policy.v0"),
        ("canonicalization", "other"),
        ("key_id", "other-key"),
        ("algorithm", "other-algorithm"),
        ("signature", "AAAA"),
    ],
)
def test_signed_policy_rejects_tampered_protected_fields(
    field: str,
    replacement: object,
) -> None:
    envelope = json.loads(dumps_signed_policy(policy(), HmacSigner(b"secret")))
    envelope[field] = replacement

    with pytest.raises(PolicyIntegrityError):
        loads_signed_policy(json.dumps(envelope), HmacVerifier(b"secret"))


def test_signed_policy_rejects_policy_tampering_unknown_fields_and_wrong_key() -> None:
    envelope = json.loads(dumps_signed_policy(policy(), HmacSigner(b"secret")))
    envelope["policy"]["name"] = "tampered"
    with pytest.raises(PolicyIntegrityError, match="invalid"):
        loads_signed_policy(json.dumps(envelope), HmacVerifier(b"secret"))

    envelope = json.loads(dumps_signed_policy(policy(), HmacSigner(b"secret")))
    envelope["unknown"] = True
    with pytest.raises(PolicyIntegrityError, match="missing or unknown"):
        loads_signed_policy(json.dumps(envelope), HmacVerifier(b"secret"))

    with pytest.raises(PolicyIntegrityError, match="invalid"):
        loads_signed_policy(
            dumps_signed_policy(policy(), HmacSigner(b"secret")),
            HmacVerifier(b"wrong"),
        )


class InvalidSigner:
    key_id = "test-key-1"
    algorithm = "test-hmac-sha256"

    def sign(self, payload: bytes) -> bytes:
        del payload
        return "not-bytes"  # type: ignore[return-value]


class InvalidVerifier:
    def verify(
        self,
        payload: bytes,
        signature: bytes,
        *,
        key_id: str,
        algorithm: str,
    ) -> bool:
        del payload, signature, key_id, algorithm
        return 1  # type: ignore[return-value]


class FailingSigner(InvalidSigner):
    def sign(self, payload: bytes) -> bytes:
        del payload
        raise RuntimeError("signer unavailable")


class FailingVerifier:
    def verify(
        self,
        payload: bytes,
        signature: bytes,
        *,
        key_id: str,
        algorithm: str,
    ) -> bool:
        del payload, signature, key_id, algorithm
        raise RuntimeError("trust store unavailable")


class AsyncSigner(InvalidSigner):
    async def sign(self, payload: bytes) -> bytes:
        del payload
        return b"signature"


class AsyncVerifier:
    async def verify(
        self,
        payload: bytes,
        signature: bytes,
        *,
        key_id: str,
        algorithm: str,
    ) -> bool:
        del payload, signature, key_id, algorithm
        return True


def test_signer_and_verifier_contracts_are_fail_closed() -> None:
    with pytest.raises(PolicyIntegrityError, match="return bytes"):
        dumps_signed_policy(policy(), InvalidSigner())

    document = dumps_signed_policy(policy(), HmacSigner(b"secret"))
    with pytest.raises(PolicyIntegrityError, match="return a boolean"):
        loads_signed_policy(document, InvalidVerifier())

    with pytest.raises(PolicyIntegrityError, match="signer failed"):
        dumps_signed_policy(policy(), FailingSigner())
    with pytest.raises(PolicyIntegrityError, match="verifier failed"):
        loads_signed_policy(document, FailingVerifier())
    with pytest.raises(PolicyIntegrityError, match="synchronous"):
        dumps_signed_policy(policy(), AsyncSigner())
    with pytest.raises(PolicyIntegrityError, match="synchronous"):
        loads_signed_policy(document, AsyncVerifier())


@pytest.mark.parametrize("signature", [b"", b"x" * 16_385])
def test_signed_policy_rejects_invalid_signer_output_sizes(signature: bytes) -> None:
    signer = InvalidSigner()
    signer.sign = lambda payload: signature  # type: ignore[method-assign]

    with pytest.raises(PolicyIntegrityError, match="invalid size"):
        dumps_signed_policy(policy(), signer)


def test_integrity_api_rejects_wrong_types_and_non_json_literals() -> None:
    with pytest.raises(TypeError, match="AttributePolicy"):
        canonical_policy_bytes("policy")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="AttributePolicy"):
        dumps_signed_policy("policy", HmacSigner(b"secret"))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="only AttributePolicy"):
        policy_set_fingerprint([object()])  # type: ignore[list-item]
    with pytest.raises(PolicyIntegrityError, match="canonically serializable"):
        canonical_policy_bytes(AttributePolicy(ContextAttribute("scope").equals({"read"})))
    with pytest.raises(TypeError, match="must be a string"):
        loads_signed_policy(b"{}", HmacVerifier(b"secret"))  # type: ignore[arg-type]


def test_signed_policy_parser_rejects_malformed_and_oversized_documents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(PolicyIntegrityError, match="valid JSON"):
        loads_signed_policy("NaN", HmacVerifier(b"secret"))
    with pytest.raises(PolicyIntegrityError, match="must be an object"):
        loads_signed_policy("[]", HmacVerifier(b"secret"))

    document = dumps_signed_policy(policy(), HmacSigner(b"secret"))
    monkeypatch.setattr(integrity_module, "MAX_SIGNED_POLICY_DOCUMENT_CHARS", 1)
    with pytest.raises(PolicyIntegrityError, match="exceeds"):
        loads_signed_policy(document, HmacVerifier(b"secret"))
    with pytest.raises(PolicyIntegrityError, match="exceeds"):
        dumps_signed_policy(policy(), HmacSigner(b"secret"))


@pytest.mark.parametrize("signature", ["=", "A", "AA=="])
def test_signed_policy_rejects_noncanonical_base64url(signature: str) -> None:
    envelope = json.loads(dumps_signed_policy(policy(), HmacSigner(b"secret")))
    envelope["signature"] = signature

    with pytest.raises(PolicyIntegrityError, match="base64url"):
        loads_signed_policy(json.dumps(envelope), HmacVerifier(b"secret"))


def test_signed_policy_rejects_non_object_policy_before_verification() -> None:
    envelope = json.loads(dumps_signed_policy(policy(), HmacSigner(b"secret")))
    envelope["policy"] = []

    with pytest.raises(PolicyIntegrityError, match="policy must be an object"):
        loads_signed_policy(json.dumps(envelope), HmacVerifier(b"secret"))


@pytest.mark.parametrize("bad_value", ["", "bad key", "x" * 513])
def test_signed_policy_rejects_unsafe_key_identifiers(bad_value: str) -> None:
    signer = HmacSigner(b"secret", key_id=bad_value)

    with pytest.raises(PolicyIntegrityError, match="key_id"):
        dumps_signed_policy(policy(), signer)


class _Role(str, Enum):
    ADMIN = "admin"


def test_literals_that_json_would_retype_cannot_be_identified_or_dumped() -> None:
    for condition in (
        ContextAttribute("role").is_in([_Role.ADMIN]),
        ContextAttribute("labels").equals({1: "x"}),
        ContextAttribute("grants").equals({_Role.ADMIN: True}),
    ):
        lossy = AttributePolicy(condition, name="lossy")
        with pytest.raises(PolicyIntegrityError, match="canonically serializable"):
            policy_fingerprint(lossy)
        with pytest.raises(PolicyIntegrityError):
            dumps_signed_policy(lossy, HmacSigner(b"secret"))
        with pytest.raises(PolicySchemaError, match="not JSON serializable"):
            dumps_policy(lossy)

    targets = AttributePolicy(
        ContextAttribute("role").equals("admin"),
        actions=[_Role.ADMIN],
        name="enum_targets",
    )
    restored = loads_policy(dumps_policy(targets))
    assert policy_fingerprint(restored) == policy_fingerprint(targets)


def test_unencodable_policy_text_is_an_integrity_error_before_verification() -> None:
    document = policy().to_dict()
    document["name"] = "trusted\ud800"
    loaded = loads_policy(json.dumps(document))
    envelope = json.loads(dumps_signed_policy(policy(), HmacSigner(b"secret")))
    envelope["policy"]["name"] = "trusted\ud800"
    calls: list[bytes] = []

    class RecordingVerifier:
        def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
            calls.append(payload)
            return True

    with pytest.raises(PolicyIntegrityError, match="canonically serializable"):
        policy_fingerprint(loaded)
    with pytest.raises(PolicyIntegrityError, match="canonically serializable"):
        dumps_signed_policy(loaded, HmacSigner(b"secret"))
    with pytest.raises(PolicyIntegrityError, match="canonically serializable"):
        loads_signed_policy(json.dumps(envelope), RecordingVerifier())
    assert calls == []

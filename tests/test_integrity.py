from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

from access_gate import (
    AttributePolicy,
    ContextAttribute,
    HybridPolicySignatureVerifier,
    HybridPolicySigner,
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


def _hybrid_signer(
    classical: bytes = b"classical-secret", post_quantum: bytes = b"post-quantum-secret"
) -> HybridPolicySigner:
    return HybridPolicySigner(
        [
            HmacSigner(classical, key_id="key-c", algorithm="alg-classical"),
            HmacSigner(post_quantum, key_id="key-pq", algorithm="alg-pq"),
        ]
    )


@dataclass
class ComponentVerifier:
    """Verifies one component, and records what it was asked."""

    secret: bytes
    key_id: str
    algorithm: str
    calls: int = 0

    def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
        self.calls += 1
        return (
            key_id == self.key_id
            and algorithm == self.algorithm
            and hmac.compare_digest(signature, hmac.digest(self.secret, payload, "sha256"))
        )


def _hybrid_verifier(
    classical: bytes = b"classical-secret", post_quantum: bytes = b"post-quantum-secret"
) -> HybridPolicySignatureVerifier:
    return HybridPolicySignatureVerifier(
        {
            "alg-classical": ComponentVerifier(classical, "key-c", "alg-classical"),
            "alg-pq": ComponentVerifier(post_quantum, "key-pq", "alg-pq"),
        }
    )


def test_hybrid_envelope_names_and_requires_every_component() -> None:
    signer = _hybrid_signer()
    assert (signer.algorithm, signer.key_id) == ("alg-classical+alg-pq", "key-c+key-pq")
    document = dumps_signed_policy(policy(), signer)
    envelope = json.loads(document)
    assert envelope["algorithm"] == "alg-classical+alg-pq"
    assert envelope["key_id"] == "key-c+key-pq"

    verifier = _hybrid_verifier()
    assert verifier.algorithm == signer.algorithm
    restored = loads_signed_policy(document, verifier, algorithms={verifier.algorithm})
    assert restored.to_dict() == policy().to_dict()


@pytest.mark.parametrize(
    "verifier",
    [
        _hybrid_verifier(classical=b"forged-classical-key"),
        _hybrid_verifier(post_quantum=b"forged-post-quantum-key"),
    ],
)
def test_hybrid_envelope_fails_when_either_component_fails(
    verifier: HybridPolicySignatureVerifier,
) -> None:
    document = dumps_signed_policy(policy(), _hybrid_signer())
    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        loads_signed_policy(document, verifier)
    # Both components were asked, whichever one failed.
    assert [component.calls for _, component in verifier._verifiers] == [1, 1]  # type: ignore[attr-defined]


def test_a_single_component_signature_is_not_a_hybrid_envelope() -> None:
    classical_only = dumps_signed_policy(
        policy(), HmacSigner(b"classical-secret", key_id="key-c", algorithm="alg-classical")
    )
    verifier = _hybrid_verifier()
    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        loads_signed_policy(classical_only, verifier)
    # The component verifier is never consulted about a downgraded envelope.
    assert [component.calls for _, component in verifier._verifiers] == [0, 0]  # type: ignore[attr-defined]


def test_a_component_signature_cannot_be_lifted_out_of_a_hybrid_envelope() -> None:
    # The classical component signed a document that names the hybrid algorithm,
    # so its signature does not verify as a classical-only envelope.
    hybrid = json.loads(dumps_signed_policy(policy(), _hybrid_signer()))
    framed = base64.urlsafe_b64decode(hybrid["signature"] + "=" * (-len(hybrid["signature"]) % 4))
    classical_signature = framed[4 : 4 + int.from_bytes(framed[:4], "big")]
    lifted = {
        **hybrid,
        "algorithm": "alg-classical",
        "key_id": "key-c",
        "signature": base64.urlsafe_b64encode(classical_signature).rstrip(b"=").decode(),
    }
    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        loads_signed_policy(
            json.dumps(lifted),
            ComponentVerifier(b"classical-secret", "key-c", "alg-classical"),
        )


@pytest.mark.parametrize(
    ("algorithm", "key_id"),
    [
        ("alg-pq+alg-classical", "key-pq+key-c"),
        ("alg-classical+alg-pq+alg-extra", "key-c+key-pq+key-x"),
        ("alg-classical+alg-pq", "key-c"),
        ("alg-classical+alg-pq", "key-c+key-pq+key-x"),
        ("alg-classical+alg-pq", "key-c+"),
    ],
)
def test_hybrid_verifier_rejects_other_component_lists(algorithm: str, key_id: str) -> None:
    verifier = _hybrid_verifier()
    frame = (4).to_bytes(4, "big") + b"abcd"
    assert verifier.verify(b"payload", frame * 2, key_id=key_id, algorithm=algorithm) is False
    assert [component.calls for _, component in verifier._verifiers] == [0, 0]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "signature",
    [
        b"",
        b"\x00\x00\x00",
        (4).to_bytes(4, "big") + b"abcd",
        (4).to_bytes(4, "big") + b"abcd" + (5).to_bytes(4, "big") + b"abcd",
        (4).to_bytes(4, "big") + b"abcd" + (0).to_bytes(4, "big"),
        ((4).to_bytes(4, "big") + b"abcd") * 2 + b"trailing",
        ((4).to_bytes(4, "big") + b"abcd") * 3,
    ],
)
def test_hybrid_verifier_rejects_malformed_signature_framing(signature: bytes) -> None:
    verifier = _hybrid_verifier()
    assert (
        verifier.verify(
            b"payload", signature, key_id="key-c+key-pq", algorithm="alg-classical+alg-pq"
        )
        is False
    )
    assert [component.calls for _, component in verifier._verifiers] == [0, 0]  # type: ignore[attr-defined]


def test_hybrid_components_are_validated() -> None:
    one = HmacSigner(b"secret", key_id="key-1", algorithm="alg-1")
    two = HmacSigner(b"secret", key_id="key-2", algorithm="alg-2")
    with pytest.raises(ValueError, match="between 2 and 4"):
        HybridPolicySigner([one])
    with pytest.raises(ValueError, match="between 2 and 4"):
        HybridPolicySigner(
            [HmacSigner(b"s", key_id=f"k{index}", algorithm=f"a{index}") for index in range(5)]
        )
    with pytest.raises(ValueError, match="must differ"):
        HybridPolicySigner([one, HmacSigner(b"other", key_id="key-2", algorithm="alg-1")])
    with pytest.raises(PolicyIntegrityError, match="must not contain"):
        HybridPolicySigner([one, HmacSigner(b"secret", key_id="key+2", algorithm="alg-2")])
    with pytest.raises(PolicyIntegrityError, match="must not contain"):
        HybridPolicySigner([one, HmacSigner(b"secret", key_id="key-2", algorithm="alg+2")])
    with pytest.raises(PolicyIntegrityError, match="bounded identifier"):
        HybridPolicySigner([one, HmacSigner(b"secret", key_id="key-2", algorithm="x" * 128)])

    with pytest.raises(TypeError, match="must map"):
        HybridPolicySignatureVerifier([HmacVerifier(b"a"), HmacVerifier(b"b")])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="between 2 and 4"):
        HybridPolicySignatureVerifier({"alg-1": HmacVerifier(b"a")})
    with pytest.raises(PolicyIntegrityError, match="must not contain"):
        HybridPolicySignatureVerifier({"alg-1": HmacVerifier(b"a"), "a+b": HmacVerifier(b"b")})
    assert HybridPolicySigner([one, two]).algorithm == "alg-1+alg-2"


def test_hybrid_signer_and_verifier_fail_closed_on_bad_components() -> None:
    good = HmacSigner(b"secret", key_id="key-1", algorithm="alg-1")

    def signer_returning(value: object) -> HybridPolicySigner:
        bad = HmacSigner(b"secret", key_id="key-2", algorithm="alg-2")
        bad.sign = lambda payload: value  # type: ignore[method-assign,assignment,return-value]
        return HybridPolicySigner([good, bad])

    for value in (b"", "text", None, b"x" * (integrity_module.MAX_SIGNATURE_BYTES + 1)):
        with pytest.raises(PolicyIntegrityError, match="signer failed"):
            dumps_signed_policy(policy(), signer_returning(value))
    with pytest.raises(PolicyIntegrityError, match="signer failed"):
        dumps_signed_policy(policy(), HybridPolicySigner([good, AsyncSigner()]))

    document = dumps_signed_policy(
        policy(), HybridPolicySigner([good, HmacSigner(b"s", key_id="key-2", algorithm="alg-2")])
    )
    for bad_verifier in (InvalidVerifier(), AsyncVerifier(), FailingVerifier()):
        verifier = HybridPolicySignatureVerifier(
            {"alg-1": ComponentVerifier(b"secret", "key-1", "alg-1"), "alg-2": bad_verifier}
        )
        with pytest.raises(PolicyIntegrityError, match="verifier failed"):
            loads_signed_policy(document, verifier)


def test_hybrid_ed25519_and_ml_dsa_round_trip_with_real_keys() -> None:
    asymmetric = pytest.importorskip("cryptography.hazmat.primitives.asymmetric")
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    del asymmetric

    @dataclass
    class KeySigner:
        key: Any
        key_id: str
        algorithm: str

        def sign(self, payload: bytes) -> bytes:
            return bytes(self.key.sign(payload))

    @dataclass
    class KeyVerifier:
        keys: dict[str, Any]

        def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
            del algorithm  # fixed per component by HybridPolicySignatureVerifier
            public_key = self.keys.get(key_id)
            if public_key is None:
                return False
            try:
                public_key.verify(signature, payload)
            except InvalidSignature:
                return False
            return True

    classical = ed25519.Ed25519PrivateKey.generate()
    post_quantum = mldsa.MLDSA65PrivateKey.generate()
    signer = HybridPolicySigner(
        [
            KeySigner(classical, "policy-2026-ed25519", "ed25519"),
            KeySigner(post_quantum, "policy-2026-ml-dsa-65", "ml-dsa-65"),
        ]
    )
    document = dumps_signed_policy(policy(), signer)

    def verifier(classical_key: Any, post_quantum_key: Any) -> HybridPolicySignatureVerifier:
        return HybridPolicySignatureVerifier(
            {
                "ed25519": KeyVerifier({"policy-2026-ed25519": classical_key}),
                "ml-dsa-65": KeyVerifier({"policy-2026-ml-dsa-65": post_quantum_key}),
            }
        )

    trusted = verifier(classical.public_key(), post_quantum.public_key())
    restored = loads_signed_policy(document, trusted, algorithms={"ed25519+ml-dsa-65"})
    assert restored.to_dict() == policy().to_dict()

    # Breaking either algorithm alone does not forge the envelope.
    other_classical = ed25519.Ed25519PrivateKey.generate().public_key()
    other_post_quantum = mldsa.MLDSA65PrivateKey.generate().public_key()
    for untrusted in (
        verifier(other_classical, post_quantum.public_key()),
        verifier(classical.public_key(), other_post_quantum),
    ):
        with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
            loads_signed_policy(document, untrusted)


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


def test_the_largest_signature_round_trips_within_the_envelope_limit() -> None:
    # Room for a post-quantum signature: SLH-DSA-SHA2-256f is 49,856 bytes.
    largest = b"\xff" * integrity_module.MAX_SIGNATURE_BYTES
    assert integrity_module.MAX_SIGNATURE_BYTES >= 49_856 + 64 + 8

    class LargeSigner(HmacSigner):
        def sign(self, payload: bytes) -> bytes:
            return largest

    class LargeVerifier:
        def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
            return signature == largest

    document = dumps_signed_policy(policy(), LargeSigner(b"secret"))
    overhead = len(document) - len(dumps_policy(policy(), indent=None))
    assert overhead < (
        integrity_module.MAX_SIGNED_POLICY_DOCUMENT_CHARS
        - integrity_module.MAX_POLICY_DOCUMENT_CHARS
    )
    assert loads_signed_policy(document, LargeVerifier()).to_dict() == policy().to_dict()


@pytest.mark.parametrize(
    "signature", [b"", b"x" * (integrity_module.MAX_SIGNATURE_BYTES + 1)]
)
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


@dataclass(frozen=True)
class _MemberOperand:
    """An operand of the application's own, which may tell a member from its text."""

    value: object

    def resolve(self, request: object) -> object:
        return self.value

    def to_dict(self) -> dict[str, object]:
        return {"value": self.value}

    @property
    def label(self) -> str:
        return "member"


def test_literals_that_json_would_retype_cannot_be_identified_or_dumped() -> None:
    role = ContextAttribute("role")
    for condition in (
        ContextAttribute("labels").equals({1: "x"}),
        role.equals(_MemberOperand(_Role.ADMIN)),
        role.is_in(_MemberOperand([_Role.ADMIN])),
        role.equals(_MemberOperand({_Role.ADMIN: True})),
    ):
        lossy = AttributePolicy(condition, name="lossy")
        with pytest.raises(PolicyIntegrityError, match="canonically serializable"):
            policy_fingerprint(lossy)
        with pytest.raises(PolicyIntegrityError):
            dumps_signed_policy(lossy, HmacSigner(b"secret"))
        with pytest.raises(PolicySchemaError, match="not JSON serializable"):
            dumps_policy(lossy)

    # A literal and a name are stored as their text.
    for member in (_Role.ADMIN, [_Role.ADMIN], {_Role.ADMIN: True}):
        written = AttributePolicy(role.equals(member), actions=[_Role.ADMIN], name="enum")
        restored = loads_policy(dumps_policy(written))
        assert policy_fingerprint(restored) == policy_fingerprint(written)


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

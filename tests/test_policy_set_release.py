from __future__ import annotations

import hmac
import json
from dataclasses import dataclass
from typing import Any

import pytest

from access_gate import (
    SIGNED_POLICY_SET_ENVELOPE_VERSION,
    AttributePolicy,
    AuthorizationEngine,
    ContextAttribute,
    HybridPolicySignatureVerifier,
    HybridPolicySigner,
    PolicyIntegrityError,
    PolicySchemaError,
    PolicySetRelease,
    dumps_signed_policy,
    dumps_signed_policy_set,
    loads_signed_policy,
    loads_signed_policy_set,
    policy_set_fingerprint,
)
from access_gate import integrity as integrity_module

SECRET = b"release-secret"
ISSUED = 1_800_000_000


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

    def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
        return (
            key_id == "test-key-1"
            and algorithm == "test-hmac-sha256"
            and hmac.compare_digest(signature, hmac.digest(self.secret, payload, "sha256"))
        )


class RecordingVerifier:
    """Accepts anything, like a verifier that dispatches on the envelope's fields."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
        del payload, signature
        self.calls.append((key_id, algorithm))
        return True


def policy(name: str = "trusted_device") -> AttributePolicy:
    return AttributePolicy(
        ContextAttribute("device.trusted").equals(True),
        actions={"document.read"},
        name=name,
    )


def release_document(**overrides: Any) -> str:
    arguments: dict[str, Any] = {"sequence": 7, "issued_at": ISSUED}
    arguments.update(overrides)
    policies = arguments.pop("policies", [policy("first"), policy("second")])
    return dumps_signed_policy_set(policies, HmacSigner(SECRET), **arguments)


def load(document: str, **overrides: Any) -> PolicySetRelease:
    arguments: dict[str, Any] = {"minimum_sequence": 0, "now": ISSUED + 10}
    arguments.update(overrides)
    return loads_signed_policy_set(document, HmacVerifier(SECRET), **arguments)


def resigned(document: str, **changes: Any) -> str:
    """Return the release with fields changed and a genuine signature over them."""

    envelope = json.loads(document)
    envelope.update(changes)
    envelope.pop("signature")
    return integrity_module._signed_document(
        envelope,
        HmacSigner(SECRET),
        limit=integrity_module.MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS,
    )


def test_a_release_round_trips_with_its_signed_facts_and_order() -> None:
    document = release_document(expires_at=ISSUED + 3_600, audience="prod")

    release = load(document, audience="prod")

    assert [item.name for item in release.policies] == ["first", "second"]
    assert release.sequence == 7
    assert release.issued_at == ISSUED
    assert release.expires_at == ISSUED + 3_600
    assert release.audience == "prod"
    assert release.key_id == "test-key-1"
    assert release.algorithm == "test-hmac-sha256"
    assert release.fingerprint == policy_set_fingerprint([policy("first"), policy("second")])
    assert json.loads(document)["envelope_version"] == SIGNED_POLICY_SET_ENVELOPE_VERSION


def test_a_release_feeds_the_engine_with_its_fingerprint() -> None:
    release = load(release_document())

    engine = AuthorizationEngine(release.policies, policy_set_id=release.fingerprint)

    assert engine.policy_set_id == release.fingerprint


def test_an_older_genuine_release_is_refused_and_the_current_one_reloads() -> None:
    old = release_document(sequence=6)
    current = release_document(sequence=7)

    with pytest.raises(PolicyIntegrityError, match="older than the minimum accepted sequence"):
        load(old, minimum_sequence=7)

    assert load(current, minimum_sequence=7).sequence == 7
    assert load(release_document(sequence=8), minimum_sequence=7).sequence == 8


def test_changing_the_sequence_breaks_the_signature() -> None:
    envelope = json.loads(release_document(sequence=6))
    envelope["sequence"] = 9

    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        load(json.dumps(envelope), minimum_sequence=7)


@pytest.mark.parametrize(
    "field, value",
    [
        ("issued_at", ISSUED - 1),
        ("expires_at", ISSUED + 999_999),
        ("audience", "prod"),
        ("policies", [policy("first").to_dict()]),
        ("policies", [policy("second").to_dict(), policy("first").to_dict()]),
    ],
)
def test_every_release_fact_is_covered_by_the_signature(field: str, value: object) -> None:
    envelope = json.loads(release_document(expires_at=ISSUED + 60))
    envelope[field] = value

    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        load(json.dumps(envelope), audience=envelope["audience"])


def test_an_expired_release_is_refused_after_the_clock_skew() -> None:
    document = release_document(expires_at=ISSUED + 100)

    assert load(document, now=ISSUED + 100).expires_at == ISSUED + 100
    assert load(document, now=ISSUED + 160).sequence == 7
    with pytest.raises(PolicyIntegrityError, match="has expired"):
        load(document, now=ISSUED + 161)
    with pytest.raises(PolicyIntegrityError, match="has expired"):
        load(document, now=ISSUED + 101, clock_skew=0)


def test_a_release_from_the_future_is_refused_after_the_clock_skew() -> None:
    document = release_document()

    assert load(document, now=ISSUED - 60).sequence == 7
    with pytest.raises(PolicyIntegrityError, match="not valid yet"):
        load(document, now=ISSUED - 61)
    with pytest.raises(PolicyIntegrityError, match="not valid yet"):
        load(document, now=ISSUED - 1, clock_skew=0)


def test_the_clock_is_read_when_no_time_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(integrity_module.time, "time", lambda: ISSUED + 5.5)
    document = dumps_signed_policy_set([policy()], HmacSigner(SECRET), sequence=1)

    assert json.loads(document)["issued_at"] == ISSUED + 5
    release = loads_signed_policy_set(document, HmacVerifier(SECRET), minimum_sequence=1)
    assert release.issued_at == ISSUED + 5

    monkeypatch.setattr(integrity_module.time, "time", lambda: ISSUED - 3_600.0)
    with pytest.raises(PolicyIntegrityError, match="not valid yet"):
        loads_signed_policy_set(document, HmacVerifier(SECRET), minimum_sequence=1)


@pytest.mark.parametrize(
    "signed_for, expected",
    [("staging", "prod"), ("staging", None), (None, "prod")],
)
def test_a_release_for_another_audience_is_refused(
    signed_for: str | None, expected: str | None
) -> None:
    document = release_document(audience=signed_for)

    with pytest.raises(PolicyIntegrityError, match="different audience"):
        load(document, audience=expected)

    assert load(document, audience=signed_for).audience == signed_for


def test_is_expired_lets_a_running_process_notice_a_lapsed_release() -> None:
    release = load(release_document(expires_at=ISSUED + 100))
    forever = load(release_document())

    assert release.is_expired(ISSUED + 160) is False
    assert release.is_expired(ISSUED + 161) is True
    assert release.is_expired(ISSUED + 101, clock_skew=0) is True
    assert release.is_expired(ISSUED + 100, clock_skew=0) is False
    assert forever.is_expired(ISSUED * 2) is False
    with pytest.raises(TypeError):
        release.is_expired(float("nan"))
    with pytest.raises(ValueError):
        release.is_expired(ISSUED, clock_skew=301)


def test_is_expired_reads_the_clock_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    release = load(release_document(expires_at=ISSUED + 100))

    monkeypatch.setattr(integrity_module.time, "time", lambda: ISSUED + 50.0)
    assert release.is_expired() is False
    monkeypatch.setattr(integrity_module.time, "time", lambda: ISSUED + 500.0)
    assert release.is_expired() is True


def test_release_facts_are_not_trusted_before_the_signature() -> None:
    """A forged release is refused for its signature, never for a fact it chose."""

    envelope = json.loads(release_document(sequence=1, expires_at=ISSUED + 1, audience="staging"))
    envelope["signature"] = "AAAA"

    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        load(json.dumps(envelope), minimum_sequence=5, now=ISSUED + 9_999, audience="prod")


def test_pins_are_applied_before_the_verifier_runs() -> None:
    verifier = RecordingVerifier()
    document = release_document()

    with pytest.raises(PolicyIntegrityError, match="algorithm is not accepted"):
        loads_signed_policy_set(
            document, verifier, minimum_sequence=0, now=ISSUED, algorithms={"ml-dsa-65"}
        )
    with pytest.raises(PolicyIntegrityError, match="key is not accepted"):
        loads_signed_policy_set(
            document, verifier, minimum_sequence=0, now=ISSUED, key_ids={"other-key"}
        )
    assert verifier.calls == []

    release = loads_signed_policy_set(
        document,
        verifier,
        minimum_sequence=0,
        now=ISSUED,
        algorithms={"test-hmac-sha256"},
        key_ids={"test-key-1"},
    )
    assert release.sequence == 7
    assert verifier.calls == [("test-key-1", "test-hmac-sha256")]


def test_a_hybrid_signature_protects_a_release() -> None:
    signer = HybridPolicySigner(
        [
            HmacSigner(b"classical", key_id="k-ed", algorithm="ed25519"),
            HmacSigner(b"post-quantum", key_id="k-pq", algorithm="ml-dsa-65"),
        ]
    )

    class Component:
        def __init__(self, secret: bytes) -> None:
            self.secret = secret

        def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
            return HmacSigner(self.secret).sign(payload) == signature

    verifier = HybridPolicySignatureVerifier(
        {"ed25519": Component(b"classical"), "ml-dsa-65": Component(b"post-quantum")}
    )
    document = dumps_signed_policy_set([policy()], signer, sequence=3, issued_at=ISSUED)

    release = loads_signed_policy_set(
        document, verifier, minimum_sequence=3, now=ISSUED, algorithms={verifier.algorithm}
    )

    assert release.algorithm == "ed25519+ml-dsa-65"
    broken = HybridPolicySignatureVerifier(
        {"ed25519": Component(b"classical"), "ml-dsa-65": Component(b"wrong")}
    )
    with pytest.raises(PolicyIntegrityError, match="signature is invalid"):
        loads_signed_policy_set(document, broken, minimum_sequence=3, now=ISSUED)


def test_a_single_policy_envelope_and_a_release_cannot_stand_in_for_each_other() -> None:
    single = dumps_signed_policy(policy(), HmacSigner(SECRET))
    release = release_document()

    with pytest.raises(PolicyIntegrityError, match="missing or unknown fields"):
        load(single)
    with pytest.raises(PolicyIntegrityError, match="missing or unknown fields"):
        loads_signed_policy(release, HmacVerifier(SECRET))

    relabelled = json.loads(release)
    relabelled["envelope_version"] = integrity_module.SIGNED_POLICY_ENVELOPE_VERSION
    with pytest.raises(PolicyIntegrityError, match="version is unsupported"):
        load(json.dumps(relabelled))


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"sequence": True}, "sequence must be a non-negative integer"),
        ({"sequence": -1}, "sequence must be a non-negative integer"),
        ({"sequence": 1.0}, "sequence must be a non-negative integer"),
        ({"sequence": "7"}, "sequence must be a non-negative integer"),
        ({"sequence": 2**53}, "sequence must be a non-negative integer"),
        ({"issued_at": None}, "issued_at must be a non-negative integer"),
        ({"issued_at": 1.5}, "issued_at must be a non-negative integer"),
        ({"expires_at": False}, "expires_at must be a non-negative integer"),
        ({"expires_at": ISSUED}, "expires_at must be later than issued_at"),
        ({"expires_at": ISSUED - 1}, "expires_at must be later than issued_at"),
        ({"audience": ""}, "audience must be a bounded identifier"),
        ({"audience": 5}, "audience must be a bounded identifier"),
        ({"audience": "a b"}, "audience must be a bounded identifier"),
    ],
)
def test_genuinely_signed_but_malformed_release_facts_are_refused(
    changes: dict[str, object], message: str
) -> None:
    document = resigned(release_document(), **changes)

    with pytest.raises(PolicyIntegrityError, match=message):
        load(document)


@pytest.mark.parametrize("policies", [[], {}, "policies", None, [1], ["policy"], [[]]])
def test_the_policy_list_is_checked_before_the_verifier_runs(policies: object) -> None:
    envelope = json.loads(release_document())
    envelope["policies"] = policies
    verifier = RecordingVerifier()

    with pytest.raises(PolicyIntegrityError, match="polic"):
        loads_signed_policy_set(json.dumps(envelope), verifier, minimum_sequence=0, now=ISSUED)

    assert verifier.calls == []


def test_a_signed_release_with_an_invalid_or_duplicate_policy_is_refused() -> None:
    duplicate = resigned(
        release_document(), policies=[policy("same").to_dict(), policy("same").to_dict()]
    )
    with pytest.raises(PolicyIntegrityError, match="unique"):
        load(duplicate)

    invalid = resigned(release_document(), policies=[{"name": "broken"}])
    with pytest.raises(PolicySchemaError, match="schema_version"):
        load(invalid)


def test_the_number_of_policies_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(integrity_module, "MAX_POLICY_SET_POLICIES", 2)
    three = [policy("a"), policy("b"), policy("c")]

    with pytest.raises(ValueError, match="at most 2 policies"):
        release_document(policies=three)

    two = release_document(policies=three[:2])
    assert len(load(two).policies) == 2
    monkeypatch.setattr(integrity_module, "MAX_POLICY_SET_POLICIES", 1)
    with pytest.raises(PolicyIntegrityError, match="1 to 1 policy objects"):
        load(two)


def test_the_release_document_size_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    document = release_document()
    monkeypatch.setattr(integrity_module, "MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS", len(document) - 1)

    with pytest.raises(PolicyIntegrityError, match="exceeds the size limit"):
        release_document()
    with pytest.raises(PolicyIntegrityError, match="exceeds the size limit"):
        load(document)

    monkeypatch.setattr(integrity_module, "MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS", len(document))
    assert load(release_document()).sequence == 7


def test_the_release_limits_leave_room_for_full_sized_policies() -> None:
    assert integrity_module.MAX_POLICY_SET_POLICIES == 256
    assert integrity_module.MAX_POLICY_SET_CLOCK_SKEW == 300
    assert (
        integrity_module.MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS
        == 4 * integrity_module.MAX_POLICY_DOCUMENT_CHARS + 131_072
    )


@pytest.mark.parametrize(
    "arguments, error",
    [
        ({"sequence": True}, TypeError),
        ({"sequence": "1"}, TypeError),
        ({"sequence": 1.0}, TypeError),
        ({"sequence": -1}, ValueError),
        ({"sequence": 2**53}, ValueError),
        ({"issued_at": 1.5}, TypeError),
        ({"issued_at": -1}, ValueError),
        ({"expires_at": "soon"}, TypeError),
        ({"expires_at": ISSUED}, ValueError),
        ({"expires_at": ISSUED - 1}, ValueError),
        ({"audience": 5}, TypeError),
        ({"audience": ""}, ValueError),
        ({"audience": "two words"}, ValueError),
        ({"audience": "a" * 257}, ValueError),
        ({"policies": []}, ValueError),
        ({"policies": [policy(), "policy"]}, TypeError),
    ],
)
def test_signing_rejects_unusable_release_facts(
    arguments: dict[str, Any], error: type[Exception]
) -> None:
    with pytest.raises(error):
        release_document(**arguments)


def test_signing_accepts_the_boundary_values() -> None:
    document = release_document(
        sequence=2**53 - 1, issued_at=0, expires_at=1, audience="a" * 256
    )

    release = load(document, now=0, audience="a" * 256, minimum_sequence=2**53 - 1)

    assert (release.sequence, release.issued_at, release.expires_at) == (2**53 - 1, 0, 1)


def test_signing_rejects_duplicate_policy_names() -> None:
    with pytest.raises(PolicyIntegrityError, match="unique"):
        release_document(policies=[policy("same"), policy("same")])


@pytest.mark.parametrize(
    "arguments, error",
    [
        ({"minimum_sequence": True}, TypeError),
        ({"minimum_sequence": None}, TypeError),
        ({"minimum_sequence": 1.0}, TypeError),
        ({"minimum_sequence": -1}, ValueError),
        ({"minimum_sequence": 2**53}, ValueError),
        ({"audience": b"prod"}, TypeError),
        ({"audience": "not valid"}, ValueError),
        ({"now": "now"}, TypeError),
        ({"now": True}, TypeError),
        ({"now": float("inf")}, TypeError),
        ({"now": -1}, TypeError),
        ({"clock_skew": 1.5}, TypeError),
        ({"clock_skew": True}, TypeError),
        ({"clock_skew": -1}, ValueError),
        ({"clock_skew": 301}, ValueError),
        ({"algorithms": "test-hmac-sha256"}, TypeError),
        ({"key_ids": []}, ValueError),
    ],
)
def test_loading_rejects_unusable_arguments_before_reading_the_document(
    arguments: dict[str, Any], error: type[Exception]
) -> None:
    with pytest.raises(error):
        load("not a release", **arguments)


def test_loading_accepts_the_boundary_arguments() -> None:
    document = release_document()

    assert load(document, clock_skew=300, now=ISSUED - 300).sequence == 7
    assert load(document, clock_skew=0, now=ISSUED).sequence == 7


def test_loading_requires_a_string_document_and_a_stated_minimum_sequence() -> None:
    with pytest.raises(TypeError, match="must be a string"):
        loads_signed_policy_set(b"{}", HmacVerifier(SECRET), minimum_sequence=0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        loads_signed_policy_set(release_document(), HmacVerifier(SECRET))  # type: ignore[call-arg]


@pytest.mark.parametrize("document", ["", "[]", "{", '{"a":1,"a":2}', '{"sequence": NaN}'])
def test_malformed_release_documents_are_integrity_errors(document: str) -> None:
    with pytest.raises(PolicyIntegrityError):
        load(document)


def test_a_release_is_immutable() -> None:
    release = load(release_document())

    with pytest.raises(AttributeError):
        release.sequence = 99  # type: ignore[misc]
    assert isinstance(release.policies, tuple)

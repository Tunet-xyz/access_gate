# Policy format and migration

`access_gate.policy.v1` is the only executable serialized policy version in this
release. Parsing is exact: unknown fields, unknown operators, duplicate actions,
wrong types, unsupported versions, excess size/depth/nodes, and ambiguous
condition shapes are rejected. There is no implicit migration or best-effort
interpretation.

Canonical policy bytes use UTF-8 JSON with sorted object keys, compact
separators, Unicode preserved, and non-finite numbers rejected. A member of a
text enum in a literal, a name or a list of actions is written as
[its text](abac.md#text-enums). Literal object keys must be text, and a custom
operand can give only plain `str` values, so the bytes reload as the same
policy. The identifier
`access_gate.canonical-json.v1` describes this package-specific representation;
it is not a claim of RFC 8785 compatibility. Policy-set fingerprints include
configured order because order can affect diagnostic selection.

Signed envelopes protect the envelope version, canonicalization identifier,
key identifier, declared algorithm, and complete policy. AccessGate owns no keys
and chooses no algorithm. A caller-supplied synchronous verifier must validate
the declared algorithm and key against an allowlisted trust store; returning
anything except exact `True` rejects the policy. The declared algorithm and key
identifier are read from the document before anything is verified, so pass
`algorithms` and `key_ids` to `loads_signed_policy()` as well: an envelope
naming a value outside them is refused before the verifier is called, whatever
the verifier would have answered. A single-policy envelope carries no release
number or expiry: it shows which policy was signed, not that it is current. Use
a signed policy set when that matters.

## Signed policy sets: rollback, expiry and audience

An attacker who can replace a policy file does not need to forge a signature
if an older, more permissive policy was ever signed: they can put the old file
back. `dumps_signed_policy_set()` signs the whole ordered set as one release
(`access_gate.signed_policy_set.v1`) and binds these facts into the signature:

| Field | Meaning | Reader's check |
| --- | --- | --- |
| `sequence` | Release number, growing with every release | Refused when lower than `minimum_sequence` |
| `issued_at` | Seconds since the epoch when it was signed | Refused when later than now plus `clock_skew` |
| `expires_at` | Optional end of validity | Refused when earlier than now minus `clock_skew` |
| `audience` | Optional deployment name, such as `prod` | Must equal the reader's `audience`, including both being absent |
| `policies` | The policies, in evaluation order | Unique names, 1 to 256 policies |

```python
from access_gate import AuthorizationEngine, dumps_signed_policy_set, loads_signed_policy_set

document = dumps_signed_policy_set(
    policies,
    signer,
    sequence=42,
    expires_at=issued_at + 30 * 86_400,
    audience="prod",
)

release = loads_signed_policy_set(
    document,
    verifier,
    minimum_sequence=last_accepted_sequence,
    audience="prod",
    algorithms={"ed25519+ml-dsa-65"},
    key_ids={"policy-2026-ed25519+policy-2026-ml-dsa-65"},
)
engine = AuthorizationEngine(release.policies, policy_set_id=release.fingerprint)
save_last_accepted_sequence(release.sequence)
```

- `minimum_sequence` has no default. Pass `0` before the first release, then the
  `sequence` of the release last accepted. The same number is accepted again, so
  a restart can reload the current release; a lower one is refused.
- Rollback protection is as strong as the place the last accepted sequence is
  kept. Store it where whoever can replace the policy file cannot also rewrite
  it: a database row, a secret manager, or a value built into the deployment.
  A number kept in a file next to the policy protects nothing.
- The signature is verified first. A release that fails for its sequence, dates
  or audience was genuinely signed, so the reason can be logged and trusted.
- `expires_at` makes a release stop loading, which turns "we forgot to renew" into
  an outage. Choose it with a renewal process in place, and call
  `release.is_expired()` in a long-running process that should not keep serving a
  release past its end. `clock_skew` defaults to 60 seconds and may be at most 300.
- `ManagedPolicySet` does the loading, the stored sequence, the expiry check and
  the replacement of a running engine for you
  ([reloading a signed policy set](policy-source.md)).
- The envelope version differs from a single policy's, so neither can be
  presented as the other.
- Key custody, distribution, and approval of what gets signed stay with the
  deployment.

## Post-quantum and hybrid signatures

Nothing AccessGate computes itself is weakened by a quantum computer in a way
that matters here: policy fingerprints are SHA-256, and no public-key
cryptography is built in. The signature on a signed envelope is different. It
uses whatever algorithm the caller's signer implements, and RSA, ECDSA, and
Ed25519 signatures can be forged by a large quantum computer. A policy signed
today with one of them stays valid for as long as its key is trusted.

Two things make the move to post-quantum signatures a configuration change:

- A signature may be up to 65,536 bytes, which fits ML-DSA (FIPS 204, up to
  4,627 bytes) and SLH-DSA (FIPS 205, up to 49,856 bytes), alone or next to a
  classical signature.
- `HybridPolicySigner` and `HybridPolicySignatureVerifier` sign and verify with
  two to four algorithms at once. Every component must verify, so the envelope
  stays unforgeable while any one of the algorithms does: Ed25519 covers a flaw
  found in a young post-quantum scheme, and ML-DSA covers a quantum computer.

```python
from access_gate import (
    HybridPolicySignatureVerifier,
    HybridPolicySigner,
    dumps_signed_policy,
    loads_signed_policy,
)

signer = HybridPolicySigner([
    KeySigner(ed25519_private_key, "policy-2026-ed25519", "ed25519"),
    KeySigner(ml_dsa_private_key, "policy-2026-ml-dsa-65", "ml-dsa-65"),
])
document = dumps_signed_policy(policy, signer)

verifier = HybridPolicySignatureVerifier({
    "ed25519": KeyVerifier({"policy-2026-ed25519": ed25519_public_key}),
    "ml-dsa-65": KeyVerifier({"policy-2026-ml-dsa-65": ml_dsa_public_key}),
})
restored = loads_signed_policy(document, verifier, algorithms={"ed25519+ml-dsa-65"})
```

`KeySigner` and `KeyVerifier` are the application's own implementations of the
`PolicySigner` and `PolicySignatureVerifier` protocols over its key store; the
algorithm names are labels the application chooses. The envelope's `algorithm`
and `key_id` are the components' values joined with `+`, in signing order, and
each component signs them as part of the protected document. The verifier
accepts only that exact list, so an envelope signed with one component alone,
or with the components reordered, is rejected without consulting a component
verifier, and a component signature copied into a single-algorithm envelope
does not verify. A component's `algorithm` or `key_id` must not contain `+`.

To migrate, sign new policies with the hybrid signer, switch readers to the
hybrid verifier and pin `algorithms` to the hybrid name, re-sign the policies
still in use, and then stop trusting the classical-only key. AccessGate still
implements no algorithm and holds no key: take ML-DSA or SLH-DSA from a
maintained cryptography library or an HSM.

Future formats require a new schema identifier, threat-model update, schema and
golden fixtures, explicit one-way migration code, negative tests, and a release
note. A v1 parser must never silently accept a future version.

The golden v1 fixture under `tests/fixtures/policies/v1` has fingerprint
`sha256:38e6408b17ee1e83c6b14f44593678e46264f4133ccaac116b5ced51ce3d87a7`.

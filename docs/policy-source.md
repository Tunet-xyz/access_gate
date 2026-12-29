# Reloading a signed policy set while the application runs

`ManagedPolicySet` keeps a [signed policy set](policy-format.md#signed-policy-sets-rollback-expiry-and-audience)
loaded from a file, or from anything a callable can read. It reads the source
again when asked or after an interval, and replaces the engine only with a
newer release that verifies. Everything else keeps the release in use. It
needs AccessGate 1.3 or later.

The library opens no network connection and starts no thread.

```python
from access_gate import (
    AuthorizationEngine,
    FilePolicySource,
    FileSequenceStore,
    ManagedPolicySet,
)

managed = ManagedPolicySet(
    FilePolicySource("/etc/myapp/policies.signed.json"),
    verifier,
    engine_factory=lambda release: AuthorizationEngine(
        [*code_policies, *release.policies],
        policy_set_id=release.fingerprint,
        audit_sink=sink,
    ),
    algorithms={"ed25519"},
    key_ids={"release-2027"},
    audience="prod",
    sequence_store=FileSequenceStore("/var/lib/myapp/policy-sequence"),
)

decision = managed.authorize(subject, "report.read", resource)
```

The file is what `dumps_signed_policy_set()` or `accessgate sign --set` wrote.
`verifier` is the application's `PolicySignatureVerifier`, as for
`loads_signed_policy_set()`.

## Starting

The constructor reads the source, verifies the release and calls
`engine_factory(release)`. It raises when any of that fails, so an application
does not start without policies.

| Failure at start | Raises |
| --- | --- |
| The source cannot be read | `PolicySourceError` |
| The document does not verify, is older than the stored or configured sequence, is for another audience, is not valid yet, or has expired | `PolicyIntegrityError` |
| `engine_factory` raises | That exception |
| `engine_factory` returns something that is not an `AuthorizationEngine` | `TypeError` |
| The policy set breaks one of the `invariants`, or is not proved to keep it | `PolicyInvariantError` |
| The sequence store cannot be read or written, or holds something that is not a sequence | `SequenceStoreError` |

`algorithms` and `key_ids` have no default. They pin what the deployment signs
with, and a document that names anything else is refused before the verifier
is called.

## Deciding

Decide through the managed set. It has the engine's methods: `decide()`,
`authorize()`, `enforce()`, `explain()`, `decide_many()` and
`record_denial()`. Each call uses the release in use at that moment and
applies its expiry.

`managed.engine` and `managed.release` return the engine and the release in
use now. They are snapshots. An engine kept from `managed.engine` is not
replaced by a refresh and does not stop at the release's expiry, so do not
store it or hand it to an adapter.

The framework adapters call only `decide()` and `record_denial()` on the engine
they are given, so the managed set works in its place:

```python
from typing import cast

from access_gate import AuthorizationEngine
from access_gate.adapters.flask import FlaskAuthorizer

authorizer = FlaskAuthorizer(cast(AuthorizationEngine, managed), resolve_subject)
```

## What a refresh accepts

`managed.refresh()` returns a `RefreshResult` with a `status`, the `sequence`
and `fingerprint` of the release in use after the refresh, and a `reason`.

| The source holds | Status | What happens |
| --- | --- | --- |
| The same document, or the same sequence with the same policies | `UNCHANGED` | Nothing |
| A valid release with a higher sequence | `UPDATED` | The new engine replaces the old one |
| The current sequence with different policies | `REJECTED` | The release in use keeps serving. A sequence names exactly one release |
| A lower sequence than the release in use, the stored sequence or `minimum_sequence` | `REJECTED` | The release in use keeps serving |
| A bad signature, an unpinned algorithm or key, another audience, a release that has expired or is not valid yet, or anything that is not a signed policy set | `REJECTED` | The release in use keeps serving |
| A release that breaks [a rule every release must keep](#rules-every-release-must-keep), or is not proved to keep it | `REJECTED` | The release in use keeps serving |
| Nothing: the source cannot be read | `REJECTED` | The release in use keeps serving |

A newer release is taken into use in four steps: `engine_factory(release)`
builds the new engine, the `invariants` are checked against it, the sequence
store saves the new sequence, and the engine is swapped in one assignment. If
the factory raises or returns something else, an invariant refuses the
release, or the sequence cannot be saved, the result is `REJECTED` and the old
engine keeps serving. A sequence is never recorded for a release that
is not serving.

The minimum sequence for every load is the largest of `minimum_sequence`, the
stored sequence and the sequence of the release in use.

The `reason` is fixed text, such as `The policy signature is invalid.` or
`The policy source could not be read.` It never holds document content, file
content, or the message of an exception from the source, the verifier or the
factory. `sequence` and `fingerprint` never describe a document that was
refused. `proof` is what is known of each invariant for the release that was
read, when the refresh got as far as checking them.

To renew a release that is about to expire, sign the policies again with a
higher sequence. The same sequence with a later expiry is `UNCHANGED`: the
release in use keeps the expiry it was loaded with.

## Rules every release must keep

A signature shows who published a release, not that its policies are right.
`invariants` are rules that the application states in its own code and that no
release may break for any request, whoever signed it:

```python
from access_gate import (
    AllOf,
    AttributeRef,
    AttributeSource,
    Not,
    ResourceAttribute,
    SubjectAttribute,
)
from access_gate.proofs import Invariant

ROLES = AttributeRef(AttributeSource.SUBJECT, "roles")
TENANT, OWNING_TENANT = SubjectAttribute("tenant_id"), ResourceAttribute("tenant_id")

managed = ManagedPolicySet(
    FilePolicySource("/etc/myapp/policies.signed.json"),
    verifier,
    engine_factory=build_engine,
    algorithms={"ed25519"},
    key_ids={"release-2027"},
    invariants=[
        Invariant(
            "only admins delete",
            expect="deny",
            actions={"document.delete"},
            when=Not(ROLES.contains("admin")),
        ),
        Invariant(
            "another tenant's data is out of reach",
            expect="deny",
            when=TENANT.not_equals(OWNING_TENANT),
        ),
        Invariant(
            "admins are never locked out of their own tenant",
            expect="allow",
            actions={"user.manage"},
            when=AllOf(ROLES.contains("admin"), TENANT.equals(OWNING_TENANT)),
        ),
    ],
)
```

[Proving a rule for every request](policy-proofs.md) explains how to write an
invariant and what a proof rests on. `invariants_from_dict()` reads them from
the file that `accessgate prove` uses. Here:

- They are checked against the engine that `engine_factory` returned, so
  policies added in code count too.
- A release that breaks one is refused with the reason `The new release
  breaks an invariant.` The result's `proof.violated` holds a request that
  breaks it and the decision that request would have got.
- A release for which an invariant is `unknown` is refused as well, with the
  reason `An invariant could not be proved for the new release.`
  `allow_unknown_invariants=True` accepts it and logs which rules are not
  guaranteed. It never accepts a violation.
- An invariant that applies to no request protects nothing. That is logged as
  a warning when a release is taken into use.
- `managed.proof` is what is known of each invariant for the release in use.

A release that is refused stays in the source, where a process that starts
reads it and raises `PolicyInvariantError`. So run `accessgate prove` with the
same rules before a release is published, and treat this check as the last
line. Publish the correction with a higher sequence.

**Time.** The check runs in the thread that refreshes, once for each new
release in each process. Four invariants take about 0.1 seconds with 13
policies, 0.5 seconds with 43 and 2 seconds with 163, on one server core. One
that is `unknown`, because the engine holds a Python policy for example, takes
about two seconds of its own, and up to ten in a policy set with many
attributes: `invariant_max_requests` (50,000) bounds the requests that are then
decided to look for one that breaks the rule. A document that was refused is
not checked again until it changes or `refresh()` is called. Where a request
must not wait that long, and in an application that decides on an event loop,
set `refresh_interval=None` and refresh from a job of your own, for example
with `await asyncio.to_thread(managed.refresh)`.

## Triggering a refresh

**After an interval.** With `refresh_interval=60.0`, the default, the first
decision made 60 seconds or more after the last refresh reads the source
before it decides. That thread pays for the read. Other threads deciding at
the same time do not wait: they use the release in use. A refresh that was
rejected is tried again after the next interval, not on every request. The
interval is measured with the monotonic clock and may be 1 to 86,400 seconds.

**On demand.** `managed.refresh()` reads the source now, from any thread. Use
it in a management command, a deploy hook, or a signal handler:

```python
import signal

signal.signal(signal.SIGHUP, lambda signum, frame: managed.refresh())
```

One refresh runs at a time. A call waits for a refresh running in another
thread and then does its own. A call made while the same thread is already
refreshing, which is what a signal handler can do, returns `UNCHANGED` at once
with the reason `A refresh is already running in this thread.` With
`refresh_interval` set, the next decision then refreshes again; without it,
call `refresh()` again outside the handler.

**Only on demand.** With `refresh_interval=None` a decision never reads the
source, also not when the release has expired. Call `refresh()` yourself.

`on_refresh` is called with the `RefreshResult` of every refresh that ran.
Use it for a metric or an alert on `REJECTED`. If it raises, the exception's
type is logged and the refresh result stands.

```python
from access_gate import RefreshResult, RefreshStatus


def on_refresh(result: RefreshResult) -> None:
    if result.status is RefreshStatus.REJECTED:
        alert("policy refresh rejected", result.reason, result.sequence)
```

## Expiry

When the release in use passes its `expires_at`, plus `clock_skew` as in
`loads_signed_policy_set()`, and no newer release has been accepted:

- Every decision is a denial with the reason `The policy set has expired.`,
  made by the policy `access_gate.policy_source`, with
  `policy_source_failure: "expired"` in its metadata.
- The denial goes through the audit sink of the last engine, and `explain()`
  returns the same decision with every policy `not_applicable`.
- The expiry is checked on every decision, not only when a refresh is due.
- While expired, the source is read every `retry_interval` seconds (5 by
  default) instead of every `refresh_interval`, if that is shorter.
- One `ERROR` is logged when serving stops.

A refresh that accepts a newer valid release ends this. An expired release
offered again, or the same sequence signed again with a later expiry, is
`REJECTED`.

`managed.is_expired()` reports this state, for a readiness check. If the
release has an expiry and the clock cannot be read, decisions are denied with
`The policy set's expiry could not be checked.`

An expiry turns a missed renewal into an outage. Set one only with a renewal
process in place, and alert on `REJECTED` refreshes well before it.

## The sequence store

Rollback protection is the stored sequence. If whoever can replace the policy
file can also change the stored sequence, they can put an old release back
after a restart.

| Store | Use |
| --- | --- |
| `FileSequenceStore(path)` | One host. The file and its directory must be writable by the application only: never by the deploy user, the pipeline or the configuration mount that delivers the policy file |
| `MemorySequenceStore()` | Tests, and deployments that accept protection only within one process lifetime: a restart forgets the sequence |
| `sequence_store=None` | The same as a memory store. Only `minimum_sequence` protects a restart |
| Your own | A database row or a secret manager entry: any object with `load()` and `save(sequence)` |

`FileSequenceStore` keeps one ASCII integer in a small file.

- It writes a temporary file in the same directory, syncs it and renames it
  over the old one. A crash leaves the old number or the new one.
- Content that is not exactly one non-negative integer raises
  `SequenceStoreError`. It is never read as `0`.
- A missing file means nothing was accepted yet. Deleting the file therefore
  resets the protection, which is why the directory must be protected too.
- It refuses to lower the number, and refuses a path that is a directory or,
  where the platform has `O_NOFOLLOW`, a symbolic link.
- It does not lock between processes. Two processes that accept different
  releases at the same instant can leave the lower number stored. Use a
  database row with a compare-and-set for that.

`minimum_sequence` is a floor that needs no storage. Raise it in the
deployment's own configuration when a release must never load again.

A store of your own:

```python
class DatabaseSequenceStore:
    def load(self) -> int | None:
        row = PolicySequence.objects.filter(pk=1).first()
        return None if row is None else row.sequence

    def save(self, sequence: int) -> None:
        # Never lower the number; raise if it could not be stored.
        updated = PolicySequence.objects.filter(pk=1, sequence__lte=sequence).update(
            sequence=sequence
        )
        if not updated and not PolicySequence.objects.filter(pk=1).exists():
            PolicySequence.objects.create(pk=1, sequence=sequence)
        elif not updated:
            raise RuntimeError("a higher sequence is already stored")
```

## Sources

`FilePolicySource(path, max_bytes=...)` reads a regular file as UTF-8.

- A symbolic link is followed, because mounted configuration is often one. It
  must lead to a regular file: a directory, a named pipe or a device is
  refused.
- A file larger than `max_bytes` is refused before it is read. The default is
  the signed policy set document limit, 4,131,072. That limit counts
  characters, so a document with much non-ASCII text may need a larger
  `max_bytes`, up to four times the default.
- A missing, unreadable, oversized or non-UTF-8 file raises
  `PolicySourceError`. The message never holds the file's content.

Replace the policy file atomically: write a new file next to it and rename it.
A file read halfway through a write fails its signature and is `REJECTED`, so
the worst case is one refused refresh.

`CallablePolicySource(reader)` calls `reader()` and expects the document as a
string. Fetching over a network is the host's job. AccessGate has no HTTP
client: the callable owns the connection, its TLS verification and its
timeouts, and should bound how much it reads.

```python
import urllib.request

from access_gate import CallablePolicySource

POLICY_URL = "https://config.internal.example/policies.signed.json"


def fetch() -> str:
    # Certificate verification is on by default; the timeout is yours to set.
    with urllib.request.urlopen(POLICY_URL, timeout=5) as response:
        return response.read(8_000_000).decode("utf-8")


source = CallablePolicySource(fetch)
```

A lazy refresh runs `fetch()` in a thread that is serving a request. Keep the
timeout short, or set `refresh_interval=None` and call `managed.refresh()`
from a scheduled job. Whatever the callable raises becomes a
`PolicySourceError` with fixed text.

Transport security does not replace the signature. The release is trusted
because it verifies and its sequence is not lower, wherever it came from.

## Logging

The logger is `access_gate.policy_source`.

| Level | When | Fields |
| --- | --- | --- |
| `INFO` | A release is loaded at start, or a newer one is accepted | `sequence`, `fingerprint`, `key_id` |
| `WARNING` | A refresh is rejected | The fixed reason, and the names of the invariants that refused the release |
| `WARNING` | A release is taken into use with invariants that are unknown, or that apply to no request | `sequence` and their names |
| `WARNING` | `on_refresh` raised | The exception's type |
| `ERROR` | The release in use has expired and decisions are denied | `sequence` |

Document content, file content, signatures and the text of exceptions from the
source, the verifier or the factory are never logged.

## Arguments

| Argument | Default | Meaning |
| --- | --- | --- |
| `source` | Required | An object with `read() -> str` |
| `verifier` | Required | A `PolicySignatureVerifier` |
| `engine_factory` | Required | `callable(release) -> AuthorizationEngine`, called for each accepted release |
| `algorithms`, `key_ids` | Required | The accepted signature algorithms and key identifiers |
| `audience` | `None` | Must equal the release's audience, including both being absent |
| `sequence_store` | `None` | Where the last accepted sequence is kept |
| `minimum_sequence` | `0` | A floor below which no release loads |
| `refresh_interval` | `60.0` | Seconds between lazy refreshes; `None` for none |
| `retry_interval` | `5.0` | Seconds between lazy refreshes while the set is expired |
| `clock_skew` | `60` | Seconds of tolerance for `issued_at` and `expires_at`, at most 300 |
| `operators` | `None` | The `OperatorRegistry` for policies that use custom operators |
| `clock`, `monotonic` | `time.time`, `time.monotonic` | Replace them in tests |
| `on_refresh` | `None` | Called with every `RefreshResult` |
| `invariants` | None | Rules every release must keep for every request, as `Invariant` objects |
| `allow_unknown_invariants` | `False` | Accept a release for which an invariant could not be proved |
| `invariant_max_requests` | `50000` | The most cases to look at for one invariant |

## What it does not do

- It does not fetch anything over a network, verify TLS or retry a download.
- It does not start a thread, a timer or a file watcher. A source is read by
  the thread that calls `refresh()` or makes a decision when a refresh is due.
- It does not hold keys or choose an algorithm. The verifier does.
- It does not coordinate processes. Each process has its own managed set and
  refreshes by itself, so for up to one interval two processes can serve
  different releases.
- It does not go back to an older release. To withdraw a release, sign its
  replacement with a higher sequence.
- It does not keep policies that are not in the release. Policies defined in
  code belong in `engine_factory`.
- It does not protect the sequence store. Who can write it is a deployment
  decision.
- It does not judge what your code puts in a request. An invariant holds for
  every request the engine could be given, so it is as good as the roles and
  attributes your resolvers supply.

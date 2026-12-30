"""A managed policy set replaces its release only with a newer verified one."""

from __future__ import annotations

import hmac
import inspect
import json
import logging
import math
import os
import threading
from collections.abc import Callable
from dataclasses import FrozenInstanceError, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

from access_gate import (
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    CallablePolicySource,
    ContextAttribute,
    Decision,
    FilePolicySource,
    FileSequenceStore,
    FunctionPolicy,
    ManagedPolicySet,
    MemorySequenceStore,
    MissEffect,
    Not,
    OperatorRegistry,
    PolicyIntegrityError,
    PolicyInvariantError,
    PolicySetRelease,
    PolicySourceError,
    RefreshResult,
    RefreshStatus,
    Resource,
    RolePolicy,
    SequenceStoreError,
    StepOutcome,
    Subject,
    SubjectAttribute,
    dumps_signed_policy_set,
    write_requests,
)
from access_gate import integrity as integrity_module
from access_gate import policy_source as module
from access_gate.proofs import Invariant, ProofReport

SECRET = b"release-secret"
ISSUED = 1_800_000_000
KEY = "release-2027"
ALGORITHM = "test-hmac-sha256"
READ = "document.read"
LOGGER = "access_gate.policy_source"
MARKER = "SECRET-MARKER-7f3a"
REQUEST = AuthorizationRequest(Subject("user-1"), READ, context={"device": {"trusted": True}})
UNTRUSTED = AuthorizationRequest(Subject("user-2"), READ, context={"device": {"trusted": False}})


@dataclass
class HmacSigner:
    secret: bytes = SECRET
    key_id: str = KEY
    algorithm: str = ALGORITHM

    def sign(self, payload: bytes) -> bytes:
        return hmac.digest(self.secret, payload, "sha256")


class Verifier:
    """HMAC verifier. ``strict=False`` accepts any key id and algorithm."""

    def __init__(self, *, strict: bool = True) -> None:
        self.strict = strict
        self.calls = 0
        self.error: Exception | None = None

    def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
        self.calls += 1
        if self.error is not None:
            raise self.error
        if self.strict and (key_id != KEY or algorithm != ALGORITHM):
            return False
        return hmac.compare_digest(signature, hmac.digest(SECRET, payload, "sha256"))


class Clock:
    def __init__(self, now: float) -> None:
        self.now: Any = now
        self.error: Exception | None = None
        self.calls = 0
        #: Readings returned first, one for each call, before ``now`` is used.
        self.readings: list[float] = []

    def __call__(self) -> float:
        self.calls += 1
        if self.error is not None:
            raise self.error
        if self.readings:
            return self.readings.pop(0)
        return self.now  # type: ignore[no-any-return]


class Source:
    def __init__(self, document: Any) -> None:
        self.document = document
        self.reads = 0

    def read(self) -> str:
        self.reads += 1
        if isinstance(self.document, Exception):
            raise self.document
        return self.document  # type: ignore[no-any-return]


class Sink:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


class FailingStore:
    """A sequence store whose load or save can be made to fail."""

    def __init__(self, sequence: Any = None) -> None:
        self.sequence = sequence
        self.load_error: Exception | None = None
        self.save_error: Exception | None = None
        self.saved: list[int] = []

    def load(self) -> int | None:
        if self.load_error is not None:
            raise self.load_error
        return self.sequence  # type: ignore[no-any-return]

    def save(self, sequence: int) -> None:
        if self.save_error is not None:
            raise self.save_error
        self.saved.append(sequence)
        self.sequence = sequence


def policy(name: str) -> AttributePolicy:
    return AttributePolicy(
        ContextAttribute("device.trusted").equals(True), actions={READ}, name=name
    )


def release(sequence: int, *, name: str | None = None, signer: Any = None, **facts: Any) -> str:
    """A signed release whose one policy is named after its sequence."""

    facts.setdefault("issued_at", ISSUED)
    return dumps_signed_policy_set(
        [policy(name or f"v{sequence}")], signer or HmacSigner(), sequence=sequence, **facts
    )


def resigned(document: str, **changes: Any) -> str:
    """The release with fields changed and a genuine signature over them."""

    envelope = json.loads(document)
    envelope.update(changes)
    envelope.pop("signature")
    return integrity_module._signed_document(
        envelope, HmacSigner(), limit=integrity_module.MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS
    )


class Harness:
    def __init__(self) -> None:
        self.clock = Clock(ISSUED + 10)
        self.monotonic = Clock(1_000.0)
        self.sink = Sink()
        self.verifier = Verifier()
        self.source = Source(release(1))
        self.built: list[int] = []
        self.results: list[RefreshResult] = []

    def factory(self, verified: PolicySetRelease) -> AuthorizationEngine:
        self.built.append(verified.sequence)
        return AuthorizationEngine(
            verified.policies, policy_set_id=verified.fingerprint, audit_sink=self.sink
        )

    def managed(self, **overrides: Any) -> ManagedPolicySet:
        arguments: dict[str, Any] = {
            "engine_factory": self.factory,
            "algorithms": {ALGORITHM},
            "key_ids": {KEY},
            "clock": self.clock,
            "monotonic": self.monotonic,
            "on_refresh": self.results.append,
        }
        arguments.update(overrides)
        source = arguments.pop("source", self.source)
        verifier = arguments.pop("verifier", self.verifier)
        return ManagedPolicySet(source, verifier, **arguments)


@pytest.fixture
def harness() -> Harness:
    return Harness()


@pytest.fixture
def log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    return caplog


def levels(log: pytest.LogCaptureFixture) -> list[tuple[int, str]]:
    return [(record.levelno, record.getMessage()) for record in log.records]


@pytest.fixture
def descriptors(monkeypatch: pytest.MonkeyPatch) -> tuple[list[int], list[int]]:
    """Every descriptor the code under test opened, and every one it closed."""

    opened: list[int] = []
    closed: list[int] = []
    real_open, real_close = os.open, os.close

    def spy_open(*arguments: Any, **options: Any) -> int:
        descriptor = real_open(*arguments, **options)
        opened.append(descriptor)
        return descriptor

    def spy_close(descriptor: int) -> None:
        closed.append(descriptor)
        real_close(descriptor)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "close", spy_close)
    return opened, closed


# --- FilePolicySource ------------------------------------------------------


def test_a_file_source_reads_the_document_as_utf8(
    tmp_path: Path, descriptors: tuple[list[int], list[int]]
) -> None:
    path = tmp_path / "policies.signed.json"
    path.write_text('{"note": "caf\u00e9"}', encoding="utf-8")

    assert FilePolicySource(path).read() == '{"note": "caf\u00e9"}'
    assert FilePolicySource(str(path)).read() == '{"note": "caf\u00e9"}'
    assert FilePolicySource(path).path == path
    opened, closed = descriptors
    assert len(opened) == 2 and sorted(opened) == sorted(closed)


def test_a_file_source_reads_a_file_in_several_chunks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "policies.json"
    path.write_text("abcdefghij")
    monkeypatch.setattr(module, "_READ_CHUNK_BYTES", 4)

    assert FilePolicySource(path).read() == "abcdefghij"
    assert FilePolicySource(path, max_bytes=10).read() == "abcdefghij"


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PolicySourceError, match="could not be opened") as caught:
        FilePolicySource(tmp_path / "absent.json").read()

    assert isinstance(caught.value, ValueError)
    assert isinstance(caught.value.__cause__, FileNotFoundError)


def test_a_directory_is_refused(tmp_path: Path, descriptors: tuple[list[int], list[int]]) -> None:
    with pytest.raises(PolicySourceError, match="not a regular file"):
        FilePolicySource(tmp_path).read()

    opened, closed = descriptors
    assert sorted(opened) == sorted(closed)


def test_a_symbolic_link_is_followed_only_to_a_regular_file(tmp_path: Path) -> None:
    target = tmp_path / "..data"
    target.write_text("document")
    link = tmp_path / "policies.json"
    link.symlink_to(target)
    to_directory = tmp_path / "directory-link"
    to_directory.symlink_to(tmp_path, target_is_directory=True)
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "nowhere")

    assert FilePolicySource(link).read() == "document"
    with pytest.raises(PolicySourceError, match="not a regular file"):
        FilePolicySource(to_directory).read()
    with pytest.raises(PolicySourceError, match="could not be opened"):
        FilePolicySource(dangling).read()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_is_refused_without_waiting_for_a_writer(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)

    with pytest.raises(PolicySourceError, match="not a regular file"):
        FilePolicySource(pipe).read()


def test_a_file_over_the_limit_is_refused_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "policies.json"
    path.write_text("x" * 11)
    assert FilePolicySource(path, max_bytes=11).read() == "x" * 11

    def no_read(*arguments: object) -> bytes:
        raise AssertionError("an oversized file was read")

    monkeypatch.setattr(os, "read", no_read)
    with pytest.raises(PolicySourceError, match="exceeds the size limit"):
        FilePolicySource(path, max_bytes=10).read()


def test_a_file_that_grows_after_the_size_check_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "policies.json"
    path.write_text("x" * 50)
    real_fstat = os.fstat

    @dataclass
    class Status:
        st_mode: int
        st_size: int = 1

    monkeypatch.setattr(os, "fstat", lambda descriptor: Status(real_fstat(descriptor).st_mode))
    monkeypatch.setattr(module, "_READ_CHUNK_BYTES", 4)

    with pytest.raises(PolicySourceError, match="exceeds the size limit"):
        FilePolicySource(path, max_bytes=10).read()


def test_the_default_limit_is_the_signed_set_document_limit() -> None:
    default = inspect.signature(FilePolicySource).parameters["max_bytes"].default

    assert default == integrity_module.MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS
    assert module.MAX_POLICY_FILE_BYTES == 4 * default


def test_a_file_that_is_not_utf8_is_refused_without_its_bytes(tmp_path: Path) -> None:
    path = tmp_path / "policies.json"
    path.write_bytes(MARKER.encode() + b"\xff\xfe")

    with pytest.raises(PolicySourceError, match="not valid UTF-8") as caught:
        FilePolicySource(path).read()

    assert MARKER not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_a_failing_read_is_refused_and_the_descriptor_is_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    descriptors: tuple[list[int], list[int]],
) -> None:
    path = tmp_path / "policies.json"
    path.write_text(MARKER)

    def broken(*arguments: object) -> bytes:
        raise OSError("input/output error")

    monkeypatch.setattr(os, "read", broken)
    with pytest.raises(PolicySourceError, match="could not be read") as caught:
        FilePolicySource(path).read()

    opened, closed = descriptors
    assert len(opened) == 1 and opened == closed
    assert MARKER not in str(caught.value)


@pytest.mark.parametrize("max_bytes", [True, "10", 1.5, None])
def test_max_bytes_must_be_an_integer(tmp_path: Path, max_bytes: Any) -> None:
    with pytest.raises(TypeError, match="max_bytes must be an integer"):
        FilePolicySource(tmp_path / "p", max_bytes=max_bytes)


@pytest.mark.parametrize("max_bytes", [0, -1, module.MAX_POLICY_FILE_BYTES + 1])
def test_max_bytes_is_bounded(tmp_path: Path, max_bytes: int) -> None:
    with pytest.raises(ValueError, match="max_bytes must be between"):
        FilePolicySource(tmp_path / "p", max_bytes=max_bytes)
    assert FilePolicySource(tmp_path / "p", max_bytes=module.MAX_POLICY_FILE_BYTES)


class BytesPath:
    def __fspath__(self) -> bytes:
        return b"/tmp/policies.json"


@pytest.mark.parametrize("factory", [FilePolicySource, FileSequenceStore])
def test_a_path_must_be_a_non_empty_text_path(factory: Callable[[Any], object]) -> None:
    for path in (None, 7, b"/tmp/policies.json", ["policies.json"]):
        with pytest.raises(TypeError, match="path must be a string or a path"):
            factory(path)
    for path in ("", "policies\0.json", BytesPath()):
        with pytest.raises(ValueError, match="non-empty text path"):
            factory(path)


# --- CallablePolicySource --------------------------------------------------


def test_a_callable_source_returns_what_the_callable_returns() -> None:
    assert CallablePolicySource(lambda: "document").read() == "document"


@pytest.mark.parametrize("reader", [None, "document", 7])
def test_a_callable_source_needs_a_callable(reader: Any) -> None:
    with pytest.raises(TypeError, match="reader must be callable"):
        CallablePolicySource(reader)


def test_a_failing_callable_becomes_a_source_error_with_fixed_text() -> None:
    def fetch() -> str:
        raise ConnectionError(f"https://policies.internal/{MARKER} refused")

    with pytest.raises(PolicySourceError) as caught:
        CallablePolicySource(fetch).read()

    assert str(caught.value) == "The policy source could not be read."
    assert isinstance(caught.value.__cause__, ConnectionError)


def test_a_source_error_from_the_callable_is_kept() -> None:
    error = PolicySourceError("The policy bucket is empty.")

    def fetch() -> str:
        raise error

    with pytest.raises(PolicySourceError) as caught:
        CallablePolicySource(fetch).read()

    assert caught.value is error


@pytest.mark.parametrize("value", [None, b"document", 7, ["document"]])
def test_a_callable_must_return_text(value: Any) -> None:
    with pytest.raises(PolicySourceError, match="did not return text") as caught:
        CallablePolicySource(lambda: value).read()

    assert "document" not in str(caught.value)


def test_an_asynchronous_callable_is_refused_and_closed() -> None:
    async def fetch() -> str:
        return "document"

    with pytest.raises(PolicySourceError, match="must be synchronous"):
        CallablePolicySource(fetch).read()  # type: ignore[arg-type]


# --- MemorySequenceStore ---------------------------------------------------


def test_a_memory_store_remembers_the_highest_sequence() -> None:
    store = MemorySequenceStore()
    assert store.load() is None

    store.save(0)
    assert store.load() == 0
    store.save(7)
    store.save(7)
    assert store.load() == 7
    with pytest.raises(SequenceStoreError, match="already holds a higher sequence"):
        store.save(6)
    assert store.load() == 7
    assert MemorySequenceStore(41).load() == 41


@pytest.mark.parametrize("store", [MemorySequenceStore(), FileSequenceStore("unused")])
def test_a_store_refuses_a_value_that_is_not_a_sequence(store: Any) -> None:
    for value in (True, "7", 7.0, None):
        with pytest.raises(TypeError, match="sequence must be an integer"):
            store.save(value)
    for value in (-1, 2**53):
        with pytest.raises(ValueError, match="non-negative integer"):
            store.save(value)
    with pytest.raises(TypeError):
        MemorySequenceStore("7")  # type: ignore[arg-type]


# --- FileSequenceStore -----------------------------------------------------


def test_a_file_store_writes_reads_and_replaces_the_sequence(
    tmp_path: Path, descriptors: tuple[list[int], list[int]]
) -> None:
    path = tmp_path / "sequence"
    store = FileSequenceStore(path)

    assert store.path == path
    assert store.load() is None
    store.save(7)
    assert path.read_bytes() == b"7\n"
    assert store.load() == 7
    store.save(2**53 - 1)
    assert store.load() == 2**53 - 1
    assert os.listdir(tmp_path) == ["sequence"]
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    opened, closed = descriptors
    assert opened and sorted(opened) == sorted(closed)


def test_a_file_store_never_lowers_the_sequence_and_skips_an_equal_one(tmp_path: Path) -> None:
    path = tmp_path / "sequence"
    store = FileSequenceStore(path)
    store.save(7)
    before = path.stat()

    store.save(7)

    assert (path.stat().st_ino, path.stat().st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    with pytest.raises(SequenceStoreError, match="already holds a higher sequence"):
        store.save(6)
    assert store.load() == 7


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"\n",
        b"abc",
        b"07",
        b"-1",
        b"+7",
        b"1.0",
        b" 7",
        b"7 ",
        b"7\n\n",
        b"7\r\n",
        b"0x10",
        b"9007199254740992",
        b"99999999999999999999999999",
        "\uff17".encode(),
        b"\xff",
        b"7\x00",
    ],
)
def test_corrupt_content_raises_and_is_never_read_as_zero(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "sequence"
    path.write_bytes(content)
    store = FileSequenceStore(path)

    with pytest.raises(SequenceStoreError, match="does not hold a sequence number"):
        store.load()
    with pytest.raises(SequenceStoreError, match="does not hold a sequence number"):
        store.save(99)
    assert path.read_bytes() == content


@pytest.mark.parametrize(
    "content, expected",
    [(b"0", 0), (b"0\n", 0), (b"42", 42), (b"9007199254740991\n", 2**53 - 1)],
)
def test_a_file_store_reads_exactly_one_ascii_integer(
    tmp_path: Path, content: bytes, expected: int
) -> None:
    path = tmp_path / "sequence"
    path.write_bytes(content)

    assert FileSequenceStore(path).load() == expected


def test_a_crash_before_the_replace_leaves_the_old_sequence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, descriptors: tuple[list[int], list[int]]
) -> None:
    path = tmp_path / "sequence"
    store = FileSequenceStore(path)
    store.save(7)
    written: list[bytes] = []
    real_write = os.write

    def record_write(descriptor: int, data: bytes) -> int:
        written.append(data)
        return real_write(descriptor, data)

    def crash(source: object, destination: object) -> None:
        # The temporary file is complete and in the same directory at this point.
        assert Path(str(source)).parent == tmp_path
        assert Path(str(source)).read_bytes() == b"8\n"
        raise OSError("crashed before the rename")

    monkeypatch.setattr(os, "write", record_write)
    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(SequenceStoreError, match="could not be written") as caught:
        store.save(8)

    assert written == [b"8\n"]
    assert isinstance(caught.value.__cause__, OSError)
    assert store.load() == 7 and path.read_bytes() == b"7\n"
    assert os.listdir(tmp_path) == ["sequence"]
    opened, closed = descriptors
    assert sorted(opened) == sorted(closed)


def test_a_failed_sync_or_a_partial_write_leaves_the_old_sequence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sequence"
    store = FileSequenceStore(path)
    store.save(7)

    def no_sync(descriptor: int) -> None:
        raise OSError("no space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", no_sync)
        with pytest.raises(SequenceStoreError, match="could not be written"):
            store.save(8)
    with monkeypatch.context() as patch:
        patch.setattr(os, "write", lambda descriptor, data: 1)
        with pytest.raises(SequenceStoreError, match="could not be written"):
            store.save(8)

    assert store.load() == 7
    assert os.listdir(tmp_path) == ["sequence"]


def test_a_temporary_file_that_cannot_be_removed_does_not_hide_the_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FileSequenceStore(tmp_path / "sequence")

    def refuse(*arguments: object) -> None:
        raise OSError("refused")

    monkeypatch.setattr(os, "replace", refuse)
    monkeypatch.setattr(os, "unlink", refuse)
    with pytest.raises(SequenceStoreError, match="could not be written"):
        store.save(8)

    assert store.load() is None


def test_a_store_in_a_missing_directory_cannot_save(tmp_path: Path) -> None:
    store = FileSequenceStore(tmp_path / "absent" / "sequence")

    assert store.load() is None
    with pytest.raises(SequenceStoreError, match="could not be written"):
        store.save(1)


def test_the_directory_sync_is_best_effort(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "sequence"
    synced: list[int] = []
    real_fsync = os.fsync

    def sync_files_only(descriptor: int) -> None:
        synced.append(descriptor)
        if len(synced) > 1:
            raise OSError("directories cannot be synced here")
        real_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", sync_files_only)
    FileSequenceStore(path).save(3)

    assert len(synced) == 2
    assert FileSequenceStore(path).load() == 3


def test_a_sequence_path_that_is_a_link_or_a_directory_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.write_text("7\n")
    link = tmp_path / "link"
    link.symlink_to(real)
    directory = tmp_path / "directory"
    directory.mkdir()

    with pytest.raises(SequenceStoreError, match="could not be opened"):
        FileSequenceStore(link).load()
    with pytest.raises(SequenceStoreError, match="could not be opened"):
        FileSequenceStore(link).save(9)
    with pytest.raises(SequenceStoreError, match="not a regular file"):
        FileSequenceStore(directory).load()
    assert real.read_text() == "7\n"


def test_a_sequence_file_that_cannot_be_read_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, descriptors: tuple[list[int], list[int]]
) -> None:
    path = tmp_path / "sequence"
    path.write_text("7\n")

    def broken(*arguments: object) -> bytes:
        raise OSError("input/output error")

    monkeypatch.setattr(os, "read", broken)
    with pytest.raises(SequenceStoreError, match="could not be read"):
        FileSequenceStore(path).load()

    opened, closed = descriptors
    assert len(opened) == 1 and opened == closed


# --- ManagedPolicySet: start -----------------------------------------------


def test_the_first_release_is_loaded_verified_and_served(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    store = MemorySequenceStore()
    document = release(3, expires_at=ISSUED + 3_600, audience="prod")
    harness.source.document = document

    managed = harness.managed(audience="prod", sequence_store=store)

    assert managed.release.sequence == 3
    assert managed.release.audience == "prod"
    assert isinstance(managed.engine, AuthorizationEngine)
    assert managed.engine.policy_set_id == managed.release.fingerprint
    assert store.load() == 3
    assert harness.built == [3] and harness.source.reads == 1
    assert managed.is_expired() is False
    decision = managed.decide(REQUEST)
    assert decision.allowed and decision.policy == "v3"
    assert decision.metadata["policy_set_id"] == managed.release.fingerprint
    assert not managed.decide(UNTRUSTED).allowed
    assert levels(log) == [
        (
            logging.INFO,
            f"Policy set loaded: sequence=3 fingerprint={managed.release.fingerprint} key_id={KEY}",
        )
    ]
    assert harness.results == []


def test_a_managed_set_reads_a_real_file_and_a_real_sequence_file(tmp_path: Path) -> None:
    harness = Harness()
    policies = tmp_path / "policies.signed.json"
    policies.write_text(release(4), encoding="utf-8")
    store = FileSequenceStore(tmp_path / "state" / "sequence")
    (tmp_path / "state").mkdir()

    managed = harness.managed(source=FilePolicySource(policies), sequence_store=store)
    assert store.load() == 4

    policies.write_text(release(5), encoding="utf-8")
    assert managed.refresh().status is RefreshStatus.UPDATED
    assert store.load() == 5 and managed.decide(REQUEST).policy == "v5"

    policies.write_text(release(4), encoding="utf-8")
    assert managed.refresh().status is RefreshStatus.REJECTED
    # A restart finds the stored sequence and refuses the older file as well.
    with pytest.raises(PolicyIntegrityError, match="older than the minimum accepted sequence"):
        harness.managed(source=FilePolicySource(policies), sequence_store=store)


def test_an_unreadable_source_stops_the_start(harness: Harness) -> None:
    harness.source.document = ConnectionError(MARKER)

    with pytest.raises(PolicySourceError, match="could not be read") as caught:
        harness.managed()

    assert MARKER not in str(caught.value)
    assert harness.built == []


@pytest.mark.parametrize(
    "document, options, message",
    [
        ("not json", {}, "not valid JSON"),
        (release(1)[:-3] + 'AA"}', {}, "signature is invalid"),
        (release(1, signer=HmacSigner(key_id="other-key")), {}, "key is not accepted"),
        (release(1, signer=HmacSigner(algorithm="other-alg")), {}, "algorithm is not accepted"),
        (release(1, audience="staging"), {"audience": "prod"}, "different audience"),
        (release(1, audience="staging"), {}, "different audience"),
        (release(1, expires_at=ISSUED + 5), {}, "has expired"),
        (release(1, issued_at=ISSUED + 9_999), {}, "not valid yet"),
        (release(4), {"minimum_sequence": 5}, "older than the minimum accepted sequence"),
        (
            release(4),
            {"sequence_store": MemorySequenceStore(5)},
            "older than the minimum accepted sequence",
        ),
    ],
)
def test_a_first_release_that_does_not_verify_stops_the_start(
    harness: Harness, document: str, options: dict[str, Any], message: str
) -> None:
    harness.source.document = document
    harness.clock.now = ISSUED + 100
    harness.verifier.strict = False

    with pytest.raises(PolicyIntegrityError, match=message):
        harness.managed(**options)

    assert harness.built == []


def test_a_failing_or_wrong_engine_factory_stops_the_start(harness: Harness) -> None:
    def broken(verified: PolicySetRelease) -> AuthorizationEngine:
        raise RuntimeError("no audit sink configured")

    store = MemorySequenceStore()
    with pytest.raises(RuntimeError, match="no audit sink configured"):
        harness.managed(engine_factory=broken, sequence_store=store)
    for value in (None, object(), [policy("v1")]):
        with pytest.raises(TypeError, match="must return an AuthorizationEngine"):
            harness.managed(engine_factory=lambda verified, value=value: value)
    # A release that never served leaves no sequence behind.
    assert store.load() is None


def test_a_sequence_store_that_fails_stops_the_start(harness: Harness) -> None:
    store = FailingStore()
    store.load_error = OSError(MARKER)
    with pytest.raises(SequenceStoreError, match="could not be read") as caught:
        harness.managed(sequence_store=store)
    assert MARKER not in str(caught.value) and isinstance(caught.value, PolicySourceError)

    store.load_error = SequenceStoreError("The sequence row is locked.")
    with pytest.raises(SequenceStoreError, match="row is locked"):
        harness.managed(sequence_store=store)

    store.load_error = None
    store.save_error = OSError(MARKER)
    with pytest.raises(SequenceStoreError, match="could not be stored"):
        harness.managed(sequence_store=store)

    store.save_error = SequenceStoreError("The sequence row is read-only.")
    with pytest.raises(SequenceStoreError, match="read-only"):
        harness.managed(sequence_store=store)
    assert harness.source.reads == 2


@pytest.mark.parametrize("stored", [True, -1, "7", 7.0, 2**53])
def test_a_sequence_store_that_returns_no_sequence_stops_the_start(
    harness: Harness, stored: Any
) -> None:
    with pytest.raises(SequenceStoreError, match="returned an invalid sequence"):
        harness.managed(sequence_store=FailingStore(stored))
    assert harness.source.reads == 0


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -1.0, True, "now", None])
def test_a_clock_that_cannot_be_read_stops_the_start(harness: Harness, value: Any) -> None:
    harness.clock.now = value
    with pytest.raises(TypeError, match="clock must return a non-negative finite number"):
        harness.managed()

    harness.clock.now = ISSUED + 10
    harness.monotonic.now = float("nan") if value == -1.0 else value
    with pytest.raises(TypeError, match="monotonic must return a finite number"):
        harness.managed()


def test_a_clock_that_raises_stops_the_start(harness: Harness) -> None:
    harness.clock.error = OSError("no clock")
    with pytest.raises(TypeError, match="clock must return"):
        harness.managed()
    harness.clock.error = None
    harness.monotonic.error = OSError("no clock")
    with pytest.raises(TypeError, match="monotonic must return"):
        harness.managed()
    assert harness.source.reads == 0


def test_a_monotonic_clock_may_be_negative(harness: Harness) -> None:
    harness.monotonic.now = -50.0
    managed = harness.managed()
    harness.source.document = release(2)

    harness.monotonic.now = 9.9
    assert managed.decide(REQUEST).policy == "v1"
    harness.monotonic.now = 10.0
    assert managed.decide(REQUEST).policy == "v2"


@pytest.mark.parametrize(
    "overrides, error, message",
    [
        ({"source": object()}, TypeError, "source must have a read"),
        ({"source": "policies.json"}, TypeError, "source must have a read"),
        ({"verifier": object()}, TypeError, "verifier must have a verify"),
        ({"engine_factory": None}, TypeError, "engine_factory must be callable"),
        ({"sequence_store": object()}, TypeError, "sequence_store must have load"),
        ({"sequence_store": Source("x")}, TypeError, "sequence_store must have load"),
        ({"operators": {"eq": None}}, TypeError, "operators must be an OperatorRegistry"),
        ({"clock": None}, TypeError, "clock and monotonic must be callable"),
        ({"monotonic": 5.0}, TypeError, "clock and monotonic must be callable"),
        ({"on_refresh": "log"}, TypeError, "on_refresh must be callable"),
        ({"algorithms": None}, TypeError, "algorithms must name what this deployment"),
        ({"key_ids": None}, TypeError, "key_ids must name what this deployment"),
        ({"algorithms": ALGORITHM}, TypeError, "not a string"),
        ({"key_ids": set()}, ValueError, "at least one identifier"),
        ({"algorithms": {"bad algorithm"}}, PolicyIntegrityError, "safe characters"),
        ({"audience": 7}, TypeError, "audience must be a string"),
        ({"audience": "bad audience"}, ValueError, "safe characters"),
        ({"minimum_sequence": "1"}, TypeError, "minimum_sequence must be an integer"),
        ({"minimum_sequence": -1}, ValueError, "non-negative"),
        ({"refresh_interval": "60"}, TypeError, "refresh_interval must be a number"),
        ({"refresh_interval": True}, TypeError, "refresh_interval must be a number"),
        ({"refresh_interval": 0}, ValueError, "refresh_interval must be between 1 and 86400"),
        ({"refresh_interval": 0.5}, ValueError, "refresh_interval must be between"),
        ({"refresh_interval": 86_401}, ValueError, "refresh_interval must be between"),
        ({"refresh_interval": math.nan}, ValueError, "refresh_interval must be between"),
        ({"retry_interval": None}, TypeError, "retry_interval must be a number"),
        ({"retry_interval": 3_601}, ValueError, "retry_interval must be between 1 and 3600"),
        ({"clock_skew": 1.5}, TypeError, "clock_skew must be an integer"),
        ({"clock_skew": 301}, ValueError, "clock_skew must be between"),
    ],
)
def test_arguments_are_checked_before_anything_is_read(
    harness: Harness, overrides: dict[str, Any], error: type[Exception], message: str
) -> None:
    with pytest.raises(error, match=message):
        harness.managed(**overrides)
    assert harness.source.reads == 0 and harness.built == []


@pytest.mark.parametrize("missing", ["algorithms", "key_ids", "engine_factory"])
def test_the_pins_and_the_factory_have_no_default(harness: Harness, missing: str) -> None:
    arguments: dict[str, Any] = {
        "engine_factory": harness.factory,
        "algorithms": {ALGORITHM},
        "key_ids": {KEY},
    }
    del arguments[missing]

    with pytest.raises(TypeError, match=missing):
        ManagedPolicySet(harness.source, harness.verifier, **arguments)
    with pytest.raises(TypeError):
        ManagedPolicySet(  # type: ignore[misc]
            harness.source, harness.verifier, harness.factory, {ALGORITHM}, {KEY}
        )


def test_custom_operators_and_the_clock_skew_reach_the_loader(harness: Harness) -> None:
    registry = OperatorRegistry({"same_text": lambda left, right: left == right})
    custom = AttributePolicy(
        ContextAttribute("device.trusted").compare("same_text", True),
        actions={READ},
        name="custom",
        operators=registry,
    )
    harness.source.document = dumps_signed_policy_set(
        [custom], HmacSigner(), sequence=1, issued_at=ISSUED, expires_at=ISSUED + 100
    )
    harness.clock.now = ISSUED + 130

    with pytest.raises(PolicyIntegrityError, match="has expired"):
        harness.managed(operators=registry, clock_skew=0)
    with pytest.raises(ValueError, match="same_text"):
        harness.managed()
    managed = harness.managed(operators=registry)

    assert managed.decide(REQUEST).policy == "custom"


# --- ManagedPolicySet: refresh ---------------------------------------------


def test_a_newer_valid_release_replaces_the_engine(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    store = MemorySequenceStore()
    managed = harness.managed(sequence_store=store)
    first_engine, first = managed.engine, managed.release
    log.clear()
    harness.source.document = release(2)

    result = managed.refresh()

    assert result == RefreshResult(
        RefreshStatus.UPDATED, 2, managed.release.fingerprint, "A newer release was accepted."
    )
    assert managed.release.sequence == 2 and managed.release.fingerprint != first.fingerprint
    assert managed.engine is not first_engine
    assert managed.decide(REQUEST).policy == "v2"
    assert store.load() == 2 and harness.built == [1, 2]
    assert harness.results == [result]
    assert levels(log) == [
        (
            logging.INFO,
            f"Policy set updated: sequence=2 fingerprint={result.fingerprint} key_id={KEY}",
        )
    ]


def test_the_same_document_is_unchanged_and_is_not_verified_again(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    store = FailingStore()
    managed = harness.managed(sequence_store=store)
    engine = managed.engine
    log.clear()
    store.load_error = OSError("the store is not consulted for an unchanged document")
    harness.clock.calls = 0

    result = managed.refresh()

    assert result == RefreshResult(
        RefreshStatus.UNCHANGED,
        1,
        managed.release.fingerprint,
        "The source holds the release already in use.",
    )
    assert managed.engine is engine
    assert harness.verifier.calls == 1 and harness.built == [1] and store.saved == [1]
    assert harness.clock.calls == 0
    assert levels(log) == [] and harness.results == [result]


def test_the_same_sequence_and_policies_signed_again_are_unchanged(harness: Harness) -> None:
    harness.source.document = release(1, expires_at=ISSUED + 1_000)
    managed = harness.managed()
    engine = managed.engine
    harness.source.document = release(1, expires_at=ISSUED + 9_000)

    result = managed.refresh()

    assert result.status is RefreshStatus.UNCHANGED
    assert harness.verifier.calls == 2
    assert managed.engine is engine and harness.built == [1]
    # The release in use keeps its own signed facts: a renewal needs a higher sequence.
    assert managed.release.expires_at == ISSUED + 1_000


def test_the_same_sequence_with_other_policies_is_rejected(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    managed = harness.managed()
    engine, fingerprint = managed.engine, managed.release.fingerprint
    log.clear()
    harness.source.document = release(1, name="other")

    result = managed.refresh()

    assert result == RefreshResult(
        RefreshStatus.REJECTED,
        1,
        fingerprint,
        "The release reuses the current sequence for different policies.",
    )
    assert managed.engine is engine and managed.decide(REQUEST).policy == "v1"
    assert levels(log) == [
        (
            logging.WARNING,
            "Policy set refresh rejected: The release reuses the current sequence for "
            "different policies.",
        )
    ]


OLDER = "The signed policy set is older than the minimum accepted sequence."
OTHER_AUDIENCE = "The signed policy set is for a different audience."


def for_prod(sequence: int = 6, **facts: Any) -> str:
    return release(sequence, audience="prod", **facts)


REJECTED_DOCUMENTS: list[tuple[str, Any, str]] = [
    ("lower sequence", for_prod(4), OLDER),
    ("bad signature", for_prod()[:-3] + 'AA"}', "The policy signature is invalid."),
    (
        "unpinned key",
        for_prod(signer=HmacSigner(key_id="other-key")),
        "The signed policy key is not accepted.",
    ),
    (
        "unpinned algorithm",
        for_prod(signer=HmacSigner(algorithm="other-alg")),
        "The signed policy algorithm is not accepted.",
    ),
    ("wrong audience", release(6, audience="staging"), OTHER_AUDIENCE),
    ("no audience", release(6), OTHER_AUDIENCE),
    ("expired", for_prod(expires_at=ISSUED + 5), "The signed policy set has expired."),
    ("early", for_prod(issued_at=ISSUED + 9_999), "The signed policy set is not valid yet."),
    ("not json", "{" + MARKER, "The signed policy document is not valid JSON."),
    ("not an object", json.dumps([MARKER]), "The signed policy envelope must be an object."),
    (
        "unknown field",
        json.dumps({**json.loads(for_prod()), MARKER: 1}),
        "The signed policy envelope has missing or unknown fields.",
    ),
    (
        "single policy envelope",
        json.dumps({**json.loads(for_prod()), "envelope_version": "access_gate.signed_policy.v1"}),
        "The signed policy envelope version is unsupported.",
    ),
    (
        "other canonicalization",
        json.dumps({**json.loads(for_prod()), "canonicalization": MARKER}),
        "The signed policy canonicalization is unsupported.",
    ),
    (
        "too large",
        "x" * (integrity_module.MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS + 1),
        "The signed policy document exceeds the size limit.",
    ),
    (
        "signed but invalid policy",
        resigned(for_prod(), policies=[{"schema_version": MARKER}]),
        "The signed policy set is invalid.",
    ),
    (
        "signed but invalid sequence",
        resigned(for_prod(), sequence=-6),
        "The signed policy set is invalid.",
    ),
    ("unreadable", ConnectionError(MARKER), "The policy source could not be read."),
    ("not text", MARKER.encode(), "The policy source could not be read."),
]


@pytest.mark.parametrize(
    "document, reason",
    [pytest.param(document, reason, id=name) for name, document, reason in REJECTED_DOCUMENTS],
)
def test_anything_else_is_rejected_and_the_release_in_use_keeps_serving(
    harness: Harness, log: pytest.LogCaptureFixture, document: Any, reason: str
) -> None:
    harness.source.document = for_prod(5)
    harness.verifier.strict = False
    store = MemorySequenceStore()
    managed = harness.managed(audience="prod", sequence_store=store)
    engine, serving = managed.engine, managed.release
    log.clear()
    harness.clock.now = ISSUED + 100
    harness.source.document = document

    result = managed.refresh()

    assert result == RefreshResult(RefreshStatus.REJECTED, 5, serving.fingerprint, reason)
    assert managed.engine is engine and managed.release is serving
    assert managed.decide(REQUEST).policy == "v5"
    assert store.load() == 5 and harness.built == [5]
    assert levels(log) == [(logging.WARNING, f"Policy set refresh rejected: {reason}")]
    assert MARKER not in log.text
    assert harness.results == [result]


def test_every_loader_reason_is_a_message_the_loader_raises() -> None:
    source = inspect.getsource(integrity_module)

    assert len(module._LOADER_REASONS) == 14
    for reason in module._LOADER_REASONS:
        assert f'"{reason}"' in source, reason


def test_a_failing_verifier_is_reported_without_its_message(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    managed = harness.managed()
    log.clear()
    harness.source.document = release(2)
    harness.verifier.error = RuntimeError(f"kms://keys/{MARKER} unavailable")

    result = managed.refresh()

    assert result.status is RefreshStatus.REJECTED
    assert result.reason == "The policy signature verifier failed."
    assert MARKER not in log.text and MARKER not in repr(result)
    assert managed.release.sequence == 1


def test_a_failing_engine_factory_keeps_the_release_in_use(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    store = MemorySequenceStore()
    outcomes: list[Any] = [None]

    def factory(verified: PolicySetRelease) -> Any:
        outcome = outcomes[-1]
        if isinstance(outcome, Exception):
            raise outcome
        return harness.factory(verified) if outcome is None else outcome

    managed = harness.managed(engine_factory=factory, sequence_store=store)
    engine = managed.engine
    log.clear()
    harness.source.document = release(2)

    for outcome in (RuntimeError(MARKER), "not an engine", object()):
        outcomes.append(outcome)
        result = managed.refresh()
        assert result.status is RefreshStatus.REJECTED
        assert result.reason == "The engine could not be built for the new release."
        assert result.sequence == 1
        assert managed.engine is engine and managed.release.sequence == 1
        # The sequence of a release that is not serving is never recorded.
        assert store.load() == 1
    assert MARKER not in log.text

    outcomes.append(None)
    assert managed.refresh().status is RefreshStatus.UPDATED
    assert store.load() == 2 and managed.decide(REQUEST).policy == "v2"


def test_a_sequence_that_cannot_be_stored_keeps_the_release_in_use(harness: Harness) -> None:
    store = FailingStore()
    managed = harness.managed(sequence_store=store)
    engine = managed.engine
    harness.source.document = release(2)

    for error in (OSError(MARKER), SequenceStoreError("The sequence row is read-only.")):
        store.save_error = error
        result = managed.refresh()
        assert result.status is RefreshStatus.REJECTED
        assert result.reason == "The new sequence could not be stored."
        assert managed.engine is engine and managed.release.sequence == 1
        assert store.sequence == 1
    assert managed.decide(REQUEST).policy == "v1"

    store.save_error = None
    assert managed.refresh().status is RefreshStatus.UPDATED
    assert store.saved == [1, 2] and managed.decide(REQUEST).policy == "v2"


def test_a_sequence_store_that_cannot_be_read_rejects_the_refresh(harness: Harness) -> None:
    store = FailingStore()
    managed = harness.managed(sequence_store=store)
    harness.source.document = release(2)

    for error in (OSError(MARKER), SequenceStoreError("The sequence row is locked.")):
        store.load_error = error
        result = managed.refresh()
        assert result.status is RefreshStatus.REJECTED
        assert result.reason == "The sequence store could not be read."
    store.load_error = None
    store.sequence = "2"
    assert managed.refresh().reason == "The sequence store could not be read."
    assert managed.release.sequence == 1 and harness.verifier.calls == 1


def test_the_engine_is_built_then_the_sequence_stored_then_the_engine_swapped(
    harness: Harness,
) -> None:
    events: list[tuple[str, int, int | None]] = []
    managed: ManagedPolicySet

    class Store(MemorySequenceStore):
        def save(self, sequence: int) -> None:
            if events:
                events.append(("save", managed.release.sequence, self.load()))
            super().save(sequence)

    store = Store()

    def factory(verified: PolicySetRelease) -> AuthorizationEngine:
        if verified.sequence == 2:
            events.append(("build", managed.release.sequence, store.load()))
        return harness.factory(verified)

    managed = harness.managed(engine_factory=factory, sequence_store=store)
    harness.source.document = release(2)

    assert managed.refresh().status is RefreshStatus.UPDATED
    # While building and while saving, the old release was still the one in use.
    assert events == [("build", 1, 1), ("save", 1, 1)]
    assert managed.release.sequence == 2 and store.load() == 2


def test_the_minimum_is_the_largest_of_the_floor_the_store_and_the_release_in_use(
    harness: Harness,
) -> None:
    older = OLDER
    # The store, written by another process, is ahead of the release in use.
    store = MemorySequenceStore(3)
    harness.source.document = release(3)
    managed = harness.managed(sequence_store=store)
    store.save(8)
    harness.source.document = release(7)
    assert managed.refresh().reason == older
    harness.source.document = release(8)
    assert managed.refresh().status is RefreshStatus.UPDATED

    # The configured floor is ahead: it applies at the start, and the release in use after it.
    harness.source.document = release(10)
    floor = harness.managed(minimum_sequence=10)
    harness.source.document = release(9)
    assert floor.refresh().reason == older
    harness.source.document = release(11)
    assert floor.refresh().status is RefreshStatus.UPDATED
    harness.source.document = release(10)
    assert floor.refresh().reason == older

    # The release in use is ahead of a store that was reset.
    reset = FailingStore()
    harness.source.document = release(5)
    served = harness.managed(sequence_store=reset)
    reset.sequence = None
    harness.source.document = release(4)
    assert served.refresh().reason == older
    assert served.release.sequence == 5


def test_a_clock_that_fails_rejects_a_new_release_but_not_decisions(harness: Harness) -> None:
    managed = harness.managed()
    harness.source.document = release(2)
    harness.clock.error = OSError("no clock")

    result = managed.refresh()

    assert result.status is RefreshStatus.REJECTED
    assert result.reason == "The clock could not be read."
    # The release has no expiry, so deciding does not need the clock.
    assert managed.decide(REQUEST).allowed and managed.is_expired() is False
    harness.clock.error = None
    assert managed.refresh().status is RefreshStatus.UPDATED


def test_a_failing_callback_is_logged_by_type_and_swallowed(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    def callback(result: RefreshResult) -> None:
        raise RuntimeError(MARKER)

    managed = harness.managed(on_refresh=callback)
    log.clear()
    harness.source.document = release(2)

    result = managed.refresh()

    assert result.status is RefreshStatus.UPDATED and managed.release.sequence == 2
    assert levels(log)[-1] == (logging.WARNING, "The on_refresh callback raised RuntimeError.")
    assert MARKER not in log.text


def test_no_callback_is_needed(harness: Harness) -> None:
    managed = harness.managed(on_refresh=None)
    harness.source.document = release(2)

    assert managed.refresh().status is RefreshStatus.UPDATED


def test_a_refresh_result_is_immutable_and_its_statuses_are_strings() -> None:
    result = RefreshResult(RefreshStatus.UNCHANGED, 1, "sha256:00", "reason")

    with pytest.raises(FrozenInstanceError):
        result.status = RefreshStatus.UPDATED  # type: ignore[misc]
    assert [status.value for status in RefreshStatus] == ["unchanged", "updated", "rejected"]
    assert RefreshStatus.UPDATED == "updated"


def test_nothing_secret_is_logged_across_a_start_and_refreshes(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    managed = harness.managed()
    first = harness.source.document
    harness.source.document = release(2)
    managed.refresh()
    harness.source.document = release(2, name=MARKER)
    managed.refresh()

    for document in (first, release(2)):
        assert json.loads(document)["signature"] not in log.text
    assert MARKER not in log.text and SECRET.decode() not in log.text
    assert "trusted" not in log.text


# --- ManagedPolicySet: lazy refresh ----------------------------------------


def test_a_decision_refreshes_first_once_the_interval_has_passed(harness: Harness) -> None:
    managed = harness.managed(refresh_interval=60)
    harness.source.document = release(2)

    harness.monotonic.now += 59.9
    assert managed.decide(REQUEST).policy == "v1"
    assert harness.source.reads == 1 and harness.results == []

    harness.monotonic.now += 0.1
    # The decision that finds the refresh due already uses the new release.
    assert managed.decide(REQUEST).policy == "v2"
    assert harness.source.reads == 2
    assert [result.status for result in harness.results] == [RefreshStatus.UPDATED]

    harness.monotonic.now += 59.9
    assert managed.decide(REQUEST).policy == "v2"
    assert harness.source.reads == 2


def test_every_way_to_decide_refreshes_when_due(harness: Harness) -> None:
    managed = harness.managed(refresh_interval=60)
    denial = Decision.deny("The resource could not be resolved.", policy="access_gate.resolver")
    calls: list[Callable[[], object]] = [
        lambda: managed.decide(REQUEST),
        lambda: managed.authorize(REQUEST.subject, READ, context=REQUEST.context),
        lambda: managed.explain(REQUEST),
        lambda: managed.enforce(REQUEST),
        lambda: managed.record_denial(REQUEST, denial),
        lambda: managed.decide_many([REQUEST, REQUEST]),
    ]

    for index, call in enumerate(calls, start=2):
        harness.source.document = release(index)
        harness.monotonic.now += 60
        call()
        assert managed.release.sequence == index
    assert harness.source.reads == 1 + len(calls)


def test_a_rejected_refresh_waits_a_full_interval_before_the_next(harness: Harness) -> None:
    managed = harness.managed(refresh_interval=60)
    harness.source.document = ConnectionError("unreachable")

    harness.monotonic.now += 60
    for _ in range(5):
        assert managed.decide(REQUEST).policy == "v1"
    assert harness.source.reads == 2
    harness.monotonic.now += 60
    managed.decide(REQUEST)
    assert harness.source.reads == 3
    assert [result.status for result in harness.results] == [RefreshStatus.REJECTED] * 2


def test_a_forced_refresh_restarts_the_interval(harness: Harness) -> None:
    managed = harness.managed(refresh_interval=60)

    harness.monotonic.now += 50
    managed.refresh()
    harness.monotonic.now += 50
    managed.decide(REQUEST)

    assert harness.source.reads == 2


def test_without_an_interval_a_decision_never_reads_the_source(harness: Harness) -> None:
    harness.source.document = release(1, expires_at=ISSUED + 100)
    managed = harness.managed(refresh_interval=None)
    harness.source.document = release(2)

    harness.monotonic.now += 1_000_000
    assert managed.decide(REQUEST).policy == "v1"
    harness.clock.now = ISSUED + 500
    assert not managed.decide(REQUEST).allowed
    assert harness.source.reads == 1 and harness.monotonic.calls == 1

    assert managed.refresh().status is RefreshStatus.UPDATED
    assert managed.decide(REQUEST).policy == "v2"


def test_a_monotonic_clock_that_fails_skips_the_lazy_refresh_only(harness: Harness) -> None:
    managed = harness.managed(refresh_interval=60)
    harness.source.document = release(2)

    for failure in (OSError("no clock"), None):
        harness.monotonic.error = failure
        harness.monotonic.now = math.inf
        assert managed.decide(REQUEST).policy == "v1"
    assert harness.source.reads == 1

    # A forced refresh needs no monotonic reading, and leaves the interval as it was.
    harness.monotonic.error = OSError("no clock")
    assert managed.refresh().status is RefreshStatus.UPDATED
    harness.monotonic.error = None
    harness.monotonic.now = 1_060.0
    harness.source.document = release(3)
    assert managed.decide(REQUEST).policy == "v3"


def test_a_refresh_another_thread_finished_first_is_not_repeated(harness: Harness) -> None:
    managed = harness.managed(refresh_interval=60)
    harness.source.document = release(2)
    # Due when the decision looks, no longer due once it holds the lock.
    harness.monotonic.readings = [1_060.0, 1_000.0]

    assert managed.decide(REQUEST).policy == "v1"
    assert harness.source.reads == 1 and harness.results == []
    assert harness.monotonic.readings == []
    assert managed._lock.acquire(blocking=False)
    managed._lock.release()


# --- ManagedPolicySet: deciding --------------------------------------------


def test_decisions_are_the_engines_decisions_and_are_audited_once(harness: Harness) -> None:
    managed = harness.managed()

    allowed = managed.decide(REQUEST)
    denied = managed.decide(UNTRUSTED)
    batch = managed.decide_many(iter([REQUEST, UNTRUSTED, REQUEST]))
    authorized = managed.authorize(
        Subject("user-1"), READ, None, context={"device": {"trusted": True}}, action_attributes={}
    )
    plain = managed.authorize(Subject("user-1"), READ)

    assert allowed == managed.engine.explain(REQUEST).decision
    assert [decision.allowed for decision in batch] == [True, False, True]
    assert authorized.allowed and not plain.allowed
    assert harness.sink.records[:2] == [(REQUEST, allowed), (UNTRUSTED, denied)]
    assert len(harness.sink.records) == 7


def test_enforce_returns_an_allow_and_raises_a_denial(harness: Harness) -> None:
    managed = harness.managed()

    assert managed.enforce(REQUEST).allowed
    with pytest.raises(AuthorizationDenied) as caught:
        managed.enforce(UNTRUSTED)
    assert caught.value.decision == harness.sink.records[-1][1]
    assert not caught.value.decision.allowed


def test_record_denial_goes_through_the_engines_audit_path(harness: Harness) -> None:
    managed = harness.managed()
    denial = Decision.deny("The resource could not be resolved.", policy="access_gate.resolver")

    recorded = managed.record_denial(REQUEST, denial)

    assert recorded.metadata["policy_set_id"] == managed.release.fingerprint
    assert harness.sink.records == [(REQUEST, recorded)]
    with pytest.raises(ValueError, match="only records deny decisions"):
        managed.record_denial(REQUEST, Decision.allow("no", policy="x"))


def test_explain_is_the_engines_trace_and_is_not_audited(harness: Harness) -> None:
    managed = harness.managed()

    trace = managed.explain(REQUEST)

    assert trace.decision == managed.decide(REQUEST)
    assert [(step.policy, step.outcome) for step in trace.steps] == [("v1", StepOutcome.ALLOW)]
    assert len(harness.sink.records) == 1
    with pytest.raises(TypeError, match="explain requires an AuthorizationRequest"):
        managed.explain("request")  # type: ignore[arg-type]


def test_permitted_actions_come_from_the_serving_engine_and_stop_at_expiry(
    harness: Harness,
) -> None:
    managed = expiring(harness)
    context = REQUEST.context

    assert managed.permitted_actions(REQUEST.subject, [READ, "other"], context=context) == {READ}
    assert harness.sink.records == []
    harness.clock.now = ISSUED + 500
    assert managed.permitted_actions(REQUEST.subject, [READ, "other"], context=context) == set()
    # Still nothing audited, and the arguments are still checked.
    assert harness.sink.records == []
    with pytest.raises(TypeError, match="iterable of action names"):
        managed.permitted_actions(REQUEST.subject, READ, context=context)


def test_a_framework_adapter_decides_through_the_managed_set(harness: Harness) -> None:
    flask = pytest.importorskip("flask")
    from access_gate import FieldType, ResourceField, ResourceSchema
    from access_gate.adapters.flask import FlaskAuthorizer

    schema = ResourceSchema("document", {"status": ResourceField("status", FieldType.STRING)})
    harness.source.document = release(1, expires_at=ISSUED + 100)
    managed = harness.managed()
    authorizer = FlaskAuthorizer(
        managed,
        lambda: Subject("user-1"),
        context_resolver=lambda: {"device": {"trusted": True}},
    )
    app = flask.Flask(__name__)

    @app.get("/document")
    @authorizer.require(READ)
    def read_document() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/documents")
    @authorizer.require_filter(READ, schema)
    def list_documents(rows: Any) -> dict[str, bool]:
        return {"every": rows.is_always}

    @app.get("/count")
    def count_documents() -> dict[str, bool]:
        return {"every": authorizer.resource_filter(READ, schema).is_always}

    client = app.test_client()
    assert client.get("/document").status_code == 200
    assert client.get("/documents").json == {"every": True}
    assert client.get("/count").json == {"every": True}
    assert len(harness.sink.records) == 2
    harness.clock.now = ISSUED + 500
    for path in ("/document", "/documents"):
        assert client.get(path).status_code == 403
        assert harness.sink.records[-1][1].policy == "access_gate.policy_source"
    assert client.get("/count").json == {"every": False}
    assert len(harness.sink.records) == 4


def test_the_other_adapters_decide_through_the_managed_set_too(harness: Harness) -> None:
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("django")
    from django.conf import settings

    if not settings.configured:
        settings.configure()
    from django.core.exceptions import PermissionDenied
    from django.http import HttpResponse
    from django.test import RequestFactory
    from starlette.testclient import TestClient

    from access_gate import FieldType, ResourceField, ResourceSchema
    from access_gate.adapters.django import DjangoAuthorizer
    from access_gate.adapters.fastapi import FastAPIAuthorizer

    trusted = {"device": {"trusted": True}}
    schema = ResourceSchema("document", {"status": ResourceField("status", FieldType.STRING)})
    managed = expiring(harness)

    django = DjangoAuthorizer(managed, lambda request: Subject("user-1"), lambda request: trusted)

    @django.require(READ)
    def read(request: Any) -> HttpResponse:
        return HttpResponse("read")

    @django.require_filter(READ, schema)
    def listed(request: Any, rows: Any) -> HttpResponse:
        return HttpResponse(str(rows.is_always))

    guard = FastAPIAuthorizer(
        managed, lambda request: Subject("user-1"), context_resolver=lambda request: trusted
    )
    app = fastapi.FastAPI()
    allowed = fastapi.Depends(guard.require(READ))
    given = fastapi.Depends(guard.require_filter(READ, schema))
    app.get("/read", dependencies=[allowed])(lambda: "read")

    @app.get("/listed")
    async def give(rows: Any = given) -> bool:
        return bool(rows.is_always)

    client, page = TestClient(app), RequestFactory().get("/")

    assert (read(page).content, listed(page).content) == (b"read", b"True")
    assert (client.get("/read").json(), client.get("/listed").json()) == ("read", True)
    harness.clock.now = ISSUED + 500
    for view in (read, listed):
        with pytest.raises(PermissionDenied):
            view(page)
    assert [client.get(path).status_code for path in ("/read", "/listed")] == [403, 403]
    assert [decision.policy for _, decision in harness.sink.records[-4:]] == [
        "access_gate.policy_source"
    ] * 4
    assert len(harness.sink.records) == 8


# --- ManagedPolicySet: expiry ----------------------------------------------


def expiring(harness: Harness, **options: Any) -> ManagedPolicySet:
    harness.source.document = release(1, expires_at=ISSUED + 100)
    return harness.managed(**options)


def test_a_policy_of_ones_own_goes_by_its_text_before_and_after_the_expiry(
    harness: Harness,
) -> None:
    class Name(str, Enum):
        HOURS = "office hours"

    class Hours:
        name = Name.HOURS

        def evaluate(self, request: AuthorizationRequest) -> None:
            return None

    def factory(verified: PolicySetRelease) -> AuthorizationEngine:
        return AuthorizationEngine([*verified.policies, Hours()])

    managed = expiring(harness, engine_factory=factory)
    for now, outcome in ((ISSUED + 10, "abstain"), (ISSUED + 500, "not_applicable")):
        harness.clock.now = now
        step = managed.explain(REQUEST).steps[1]
        assert f"{step.policy}: {step.outcome.value}" == f"office hours: {outcome}"


def test_an_expired_set_denies_every_decision_and_says_so_once(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    managed = expiring(harness)
    fingerprint = managed.release.fingerprint
    log.clear()

    # The loader's rule: expired once the clock is past expires_at plus the skew.
    harness.clock.now = ISSUED + 160
    assert managed.decide(REQUEST).allowed and managed.is_expired() is False
    harness.clock.now = ISSUED + 160.5
    denied = managed.decide(REQUEST)

    assert managed.is_expired() is True
    assert denied == Decision.deny(
        "The policy set has expired.",
        policy="access_gate.policy_source",
        metadata={"policy_source_failure": "expired", "policy_set_id": fingerprint},
    )
    assert harness.sink.records[-1] == (REQUEST, denied)
    assert not managed.authorize(Subject("user-1"), READ, context=REQUEST.context).allowed
    assert [decision.reason for decision in managed.decide_many([REQUEST, UNTRUSTED])] == [
        "The policy set has expired."
    ] * 2
    with pytest.raises(AuthorizationDenied) as caught:
        managed.enforce(REQUEST)
    assert caught.value.decision == denied
    assert len(harness.sink.records) == 6
    errors = [entry for entry in levels(log) if entry[0] == logging.ERROR]
    assert errors == [
        (
            logging.ERROR,
            "Policy set sequence=1 has expired: every decision is denied until a newer "
            "release is accepted.",
        )
    ]
    # The engine and release in use stay readable; deciding through them is the mistake.
    assert managed.release.sequence == 1 and managed.engine.decide(REQUEST).allowed


def test_a_resource_filter_follows_the_serving_release_and_matches_nothing_once_expired(
    harness: Harness,
) -> None:
    from access_gate import FieldType, ResourceField, ResourceSchema

    schema = ResourceSchema("document", {"status": ResourceField("status", FieldType.STRING)})
    managed = expiring(harness)
    subject = Subject("user-1")

    trusted = managed.resource_filter(subject, READ, schema, context=REQUEST.context)
    untrusted = managed.resource_filter(subject, READ, schema, context=UNTRUSTED.context)
    assert trusted.is_always and untrusted.is_never

    harness.clock.now = ISSUED + 500
    expired = managed.resource_filter(subject, READ, schema, context=REQUEST.context)

    assert managed.is_expired() and expired.is_never
    assert expired.schema is schema and expired.action == READ
    # A filter is a query, not a decision: nothing was audited.
    assert harness.sink.records == []


def test_a_list_is_decided_by_the_serving_release_and_refused_once_expired(
    harness: Harness,
) -> None:
    from access_gate import FieldType, ResourceField, ResourceSchema

    schema = ResourceSchema("document", {"status": ResourceField("status", FieldType.STRING)})
    managed = expiring(harness)
    subject = Subject("user-1")
    asked = AuthorizationRequest(
        subject,
        READ,
        Resource("document"),
        REQUEST.context,
        {"export": False},
    )

    rows = managed.enforce_filter(
        subject, READ, schema, context=REQUEST.context, action_attributes={"export": False}
    )

    assert rows.is_always
    [(request, allowed)] = harness.sink.records
    assert request == asked and allowed.policy == "access_gate.filter"
    assert allowed.metadata["policy_set_id"] == managed.release.fingerprint
    with pytest.raises(AuthorizationDenied) as refused:
        managed.enforce_filter(subject, READ, schema, context=UNTRUSTED.context)
    assert refused.value.decision == harness.sink.records[-1][1]
    assert refused.value.decision.policy != "access_gate.policy_source"

    harness.clock.now = ISSUED + 500
    with pytest.raises(AuthorizationDenied) as expired:
        managed.enforce_filter(
            subject, READ, schema, context=REQUEST.context, action_attributes={"export": False}
        )

    assert harness.sink.records[-1] == (asked, expired.value.decision)
    assert expired.value.decision == managed.decide(REQUEST)
    assert len(harness.sink.records) == 4
    # What cannot be asked is a mistake then too, and no denial.
    with pytest.raises(TypeError, match="ResourceSchema"):
        managed.enforce_filter(subject, READ, "document")  # type: ignore[arg-type]
    assert len(harness.sink.records) == 4


def test_the_options_of_a_list_reach_the_serving_engine(harness: Harness) -> None:
    from access_gate import FieldType, ResourceField, ResourceSchema

    schema = ResourceSchema("document", {"status": ResourceField("status", FieldType.STRING)})
    managed = expiring(harness)

    with pytest.raises(ValueError, match="max_in_values"):
        managed.enforce_filter(Subject("1"), READ, schema, max_in_values=0)
    with pytest.raises(ValueError, match="elsewhere"):
        managed.enforce_filter(Subject("1"), READ, schema, resource_independent={"elsewhere"})
    assert harness.sink.records == []


def test_a_write_is_decided_by_the_serving_release_and_refused_once_expired(
    harness: Harness,
) -> None:
    managed = expiring(harness)
    before = Resource("document", "1", {"status": "draft"})
    after = Resource("document", "1", {"status": "public"})
    subject, options = REQUEST.subject, {"changed": ["title"], "action_attributes": {"b": 2}}
    asked: Any = (subject, READ, before, after)
    stored, written = write_requests(*asked, context=REQUEST.context, **options)

    for write in (managed.authorize_write, managed.enforce_write):
        allowed = write(*asked, context=REQUEST.context, **options)

        assert allowed.allowed and harness.sink.records.pop() == (written, allowed)
        assert allowed.metadata["resource_state"] == "written"
        assert allowed.metadata["policy_set_id"] == managed.release.fingerprint
        assert harness.sink.records == []
    refused = managed.authorize_write(*asked, context=UNTRUSTED.context)
    assert not refused.allowed and refused.metadata["resource_state"] == "stored"
    assert refused.policy != "access_gate.policy_source"

    harness.clock.now = ISSUED + 500
    harness.sink.records.clear()
    expired = managed.authorize_write(*asked, context=REQUEST.context, **options)

    assert harness.sink.records == [(stored, expired)]
    assert (expired.reason, expired.policy) == (
        "The policy set has expired.",
        "access_gate.policy_source",
    )
    assert expired.metadata["resource_state"] == "stored"
    assert expired.metadata["policy_source_failure"] == "expired"
    assert expired.metadata["policy_set_id"] == managed.release.fingerprint
    with pytest.raises(AuthorizationDenied) as denied:
        managed.enforce_write(subject, READ, None, after, context=REQUEST.context)
    assert denied.value.decision == harness.sink.records[-1][1]
    assert denied.value.decision.metadata["resource_state"] == "written"
    # What cannot be asked is a mistake then too, and no denial.
    with pytest.raises(TypeError, match="after must be the Resource"):
        managed.authorize_write(subject, READ, before, None)  # type: ignore[arg-type]
    assert len(harness.sink.records) == 2


def test_one_release_decides_both_states_of_a_write(harness: Harness) -> None:
    seen: list[tuple[int, object]] = []

    def factory(verified: PolicySetRelease) -> AuthorizationEngine:
        def note(request: AuthorizationRequest) -> Decision:
            seen.append((verified.sequence, request.action_attributes["changed"]))
            # A newer release is there, and looking for one is due.
            harness.source.document = release(verified.sequence + 1)
            harness.monotonic.now += 1_000
            return Decision.allow("Fine.")

        return AuthorizationEngine([FunctionPolicy("note", note)], audit_sink=harness.sink)

    managed = harness.managed(engine_factory=factory, refresh_interval=5)
    document = Resource("document", "1")

    for _ in range(2):
        managed.authorize_write(Subject("1"), READ, document, document, changed=["title"])

    assert seen == [(1, ()), (1, ("title",)), (2, ()), (2, ("title",))]


def test_the_engine_that_an_adapter_keeps_for_a_write_that_takes_a_while(
    harness: Harness,
) -> None:
    managed = expiring(harness)

    first, denial = managed._deciding()
    assert denial is None and first.decide(REQUEST) == managed.decide(REQUEST)
    # A newer release is for the writes that begin after it.
    harness.source.document = release(2)
    managed.refresh()
    assert managed.release.sequence == 2
    assert managed._deciding()[0] is not first
    assert first.policy_set_id != managed.release.fingerprint

    managed = expiring(harness)
    harness.clock.now = ISSUED + 500
    engine, denial = managed._deciding()
    assert denial is not None and denial.policy == "access_gate.policy_source"
    assert engine.record_denial(REQUEST, denial) == managed.decide(REQUEST)


def test_explain_agrees_with_decide_while_the_set_is_expired(harness: Harness) -> None:
    harness.source.document = dumps_signed_policy_set(
        [policy("first"), policy("second")],
        HmacSigner(),
        sequence=1,
        issued_at=ISSUED,
        expires_at=ISSUED + 100,
    )
    managed = harness.managed()
    harness.clock.now = ISSUED + 500

    trace = managed.explain(REQUEST)
    audited = len(harness.sink.records)

    assert trace.decision == managed.decide(REQUEST)
    assert trace.request is REQUEST and audited == 0
    assert [(step.policy, step.outcome, step.reason) for step in trace.steps] == [
        ("first", StepOutcome.NOT_APPLICABLE, None),
        ("second", StepOutcome.NOT_APPLICABLE, None),
    ]
    assert trace.decisive is None
    assert trace.describe().startswith(
        "DENY document.read: The policy set has expired. [access_gate.policy_source]"
    )


def test_the_clock_skew_given_applies_to_the_expiry(harness: Harness) -> None:
    managed = expiring(harness, clock_skew=0)

    harness.clock.now = ISSUED + 100
    assert managed.decide(REQUEST).allowed
    harness.clock.now = ISSUED + 100.5
    assert not managed.decide(REQUEST).allowed


def test_expiry_is_checked_on_every_decision_not_only_when_a_refresh_is_due(
    harness: Harness,
) -> None:
    managed = expiring(harness, refresh_interval=3_600, retry_interval=3_600)

    assert managed.decide(REQUEST).allowed
    harness.clock.now = ISSUED + 500
    assert not managed.decide(REQUEST).allowed
    assert harness.source.reads == 1


def test_an_expired_set_retries_the_source_at_the_retry_interval(harness: Harness) -> None:
    managed = expiring(harness, refresh_interval=60, retry_interval=5)
    harness.clock.now = ISSUED + 500

    for _ in range(10):
        assert not managed.decide(REQUEST).allowed
    assert harness.source.reads == 1
    harness.monotonic.now += 5
    for _ in range(10):
        assert not managed.decide(REQUEST).allowed
    assert harness.source.reads == 2
    harness.monotonic.now += 4.9
    managed.decide(REQUEST)
    assert harness.source.reads == 2
    harness.monotonic.now += 0.1
    managed.decide(REQUEST)
    assert harness.source.reads == 3
    assert {result.reason for result in harness.results} == {
        "The policy set has expired and the source holds no newer release."
    }


def test_the_retry_interval_never_lengthens_the_refresh_interval(harness: Harness) -> None:
    managed = expiring(harness, refresh_interval=2, retry_interval=30)
    harness.clock.now = ISSUED + 500

    harness.monotonic.now += 2
    managed.decide(REQUEST)

    assert harness.source.reads == 2


def test_an_expired_release_offered_again_is_rejected_not_unchanged(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    managed = expiring(harness)
    harness.clock.now = ISSUED + 500
    log.clear()

    same_bytes = managed.refresh()
    harness.source.document = release(1, expires_at=ISSUED + 9_000)
    signed_again = managed.refresh()

    reason = "The policy set has expired and the source holds no newer release."
    assert same_bytes == RefreshResult(RefreshStatus.REJECTED, 1, same_bytes.fingerprint, reason)
    assert signed_again == same_bytes
    assert not managed.decide(REQUEST).allowed
    assert levels(log)[:2] == [(logging.WARNING, f"Policy set refresh rejected: {reason}")] * 2


def test_a_newer_valid_release_ends_the_expiry(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    store = MemorySequenceStore()
    managed = expiring(harness, refresh_interval=60, retry_interval=5, sequence_store=store)
    harness.clock.now = ISSUED + 500
    assert not managed.decide(REQUEST).allowed

    # An expired or older replacement does not help.
    harness.source.document = release(2, expires_at=ISSUED + 200)
    assert managed.refresh().reason == "The signed policy set has expired."
    assert not managed.decide(REQUEST).allowed

    harness.source.document = release(3, issued_at=ISSUED + 400, expires_at=ISSUED + 900)
    harness.monotonic.now += 5
    log.clear()
    recovered = managed.decide(REQUEST)

    assert recovered.allowed and recovered.policy == "v3"
    assert managed.is_expired() is False and store.load() == 3
    assert [entry[0] for entry in levels(log)] == [logging.INFO]
    # The new release expires in its turn, and that is reported again.
    harness.clock.now = ISSUED + 1_000
    assert not managed.decide(REQUEST).allowed
    assert not managed.decide(REQUEST).allowed
    assert [entry[0] for entry in levels(log)].count(logging.ERROR) == 1


def test_an_expiry_that_cannot_be_checked_denies(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    managed = expiring(harness, refresh_interval=60, retry_interval=5)
    log.clear()

    for value, error in ((None, OSError("no clock")), (float("nan"), None), (-5, None)):
        harness.clock.now, harness.clock.error = value, error
        denied = managed.decide(REQUEST)
        assert denied.reason == "The policy set's expiry could not be checked."
        assert denied.policy == "access_gate.policy_source"
        assert denied.metadata["policy_source_failure"] == "clock_unavailable"
        assert managed.is_expired() is True
        assert managed.explain(REQUEST).decision == denied
    # A refresh cannot repair a clock: the source is not read more often for it.
    harness.monotonic.now += 59
    managed.decide(REQUEST)
    assert harness.source.reads == 1 and levels(log) == []

    assert managed.refresh().status is RefreshStatus.UNCHANGED
    harness.clock.now, harness.clock.error = ISSUED + 10, None
    assert managed.decide(REQUEST).allowed


def test_an_expiry_denial_that_cannot_be_audited_follows_the_engines_audit_mode(
    harness: Harness,
) -> None:
    class BrokenSink:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            raise OSError("audit log unavailable")

    managed = expiring(
        harness,
        engine_factory=lambda verified: AuthorizationEngine(
            verified.policies, audit_sink=BrokenSink()
        ),
    )
    harness.clock.now = ISSUED + 500

    denied = managed.decide(REQUEST)

    assert not denied.allowed and denied.policy == "access_gate.audit"


# --- ManagedPolicySet: threads ---------------------------------------------


def run_threads(targets: list[Callable[[], None]]) -> list[BaseException]:
    errors: list[BaseException] = []

    def guarded(target: Callable[[], None]) -> Callable[[], None]:
        def run() -> None:
            try:
                target()
            except BaseException as error:  # noqa: BLE001
                errors.append(error)

        return run

    threads = [threading.Thread(target=guarded(target), daemon=True) for target in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads)
    return errors


def test_concurrent_decisions_during_swaps_use_one_whole_release(harness: Harness) -> None:
    last = 40
    fingerprints = {
        integrity_module.policy_set_fingerprint([policy(f"v{sequence}")]): f"v{sequence}"
        for sequence in range(1, last + 1)
    }
    managed = harness.managed(refresh_interval=None, on_refresh=None)
    stop = threading.Event()
    seen: list[list[int]] = [[] for _ in range(6)]

    def decide(bucket: list[int]) -> Callable[[], None]:
        def run() -> None:
            while not stop.is_set():
                decision = managed.decide(REQUEST)
                assert decision.allowed
                # The engine and the fingerprint belong to the same release.
                assert fingerprints[str(decision.metadata["policy_set_id"])] == decision.policy
                bucket.append(int(str(decision.policy)[1:]))

        return run

    def swap() -> None:
        try:
            for sequence in range(2, last + 1):
                harness.source.document = release(sequence)
                assert managed.refresh().status is RefreshStatus.UPDATED
        finally:
            stop.set()

    errors = run_threads([swap, *(decide(bucket) for bucket in seen)])

    assert errors == []
    assert managed.release.sequence == last
    for bucket in seen:
        # A thread never goes back to an older release once it has seen a newer one.
        assert bucket == sorted(bucket)


def test_only_one_thread_refreshes_and_the_others_do_not_wait(harness: Harness) -> None:
    entered = threading.Event()
    proceed = threading.Event()
    active: list[int] = []
    most_active: list[int] = []

    class SlowSource:
        def __init__(self) -> None:
            self.document = release(1)
            self.reads = 0
            self.lock = threading.Lock()

        def read(self) -> str:
            with self.lock:
                self.reads += 1
                active.append(1)
                most_active.append(len(active))
                first = self.reads == 1
            if not first:
                entered.set()
                assert proceed.wait(timeout=30)
            with self.lock:
                active.pop()
            return self.document

    source = SlowSource()
    managed = harness.managed(source=source, refresh_interval=60, on_refresh=None)
    source.document = release(2)
    harness.monotonic.now += 60
    refreshed: list[str] = []
    refresher = threading.Thread(
        target=lambda: refreshed.append(str(managed.decide(REQUEST).policy)), daemon=True
    )
    refresher.start()
    assert entered.wait(timeout=30)

    # The refresher is inside the source. A refresh is due again for everyone else, who find
    # the lock taken and decide at once with the old release.
    harness.monotonic.now += 60
    decided: list[str] = []
    errors = run_threads(
        [lambda: decided.append(str(managed.decide(REQUEST).policy)) for _ in range(8)]
    )
    assert errors == [] and decided == ["v1"] * 8
    assert source.reads == 2 and refresher.is_alive()

    proceed.set()
    refresher.join(timeout=30)
    assert not refresher.is_alive()
    assert refreshed == ["v2"] and managed.release.sequence == 2
    assert source.reads == 2 and max(most_active) == 1


def test_forced_refreshes_from_several_threads_run_one_at_a_time(harness: Harness) -> None:
    active: list[int] = []
    most_active: list[int] = []
    guard = threading.Lock()
    barrier = threading.Barrier(4)

    class CountingSource:
        def __init__(self) -> None:
            self.reads = 0

        def read(self) -> str:
            with guard:
                self.reads += 1
                active.append(1)
                most_active.append(len(active))
            threading.Event().wait(0.02)
            with guard:
                active.pop()
            return release(1)

    source = CountingSource()
    managed = harness.managed(source=source, refresh_interval=None, on_refresh=None)
    statuses: list[RefreshStatus] = []

    def force() -> None:
        barrier.wait(timeout=30)
        statuses.append(managed.refresh().status)

    errors = run_threads([force] * 4)

    assert errors == []
    assert statuses == [RefreshStatus.UNCHANGED] * 4
    assert source.reads == 5 and max(most_active) == 1


def test_a_refresh_asked_for_inside_a_refresh_returns_at_once_and_is_done_next(
    harness: Harness,
) -> None:
    inner: list[RefreshResult] = []
    managed: ManagedPolicySet

    class InterruptedSource:
        """As when a signal handler calls refresh() while this thread is refreshing."""

        def __init__(self) -> None:
            self.document = release(1)
            self.reads = 0
            self.interrupt = False

        def read(self) -> str:
            self.reads += 1
            document = self.document
            if self.interrupt:
                self.interrupt = False
                self.document = release(3)
                inner.append(managed.refresh())
            return document

    source = InterruptedSource()
    managed = harness.managed(source=source, refresh_interval=60)
    source.document = release(2)
    source.interrupt = True

    outer = managed.refresh()

    assert outer.status is RefreshStatus.UPDATED and outer.sequence == 2
    assert inner == [
        RefreshResult(
            RefreshStatus.UNCHANGED,
            1,
            inner[0].fingerprint,
            "A refresh is already running in this thread.",
        )
    ]
    # Only the refresh that ran reached the callback.
    assert harness.results == [outer]
    # The interrupted request is not lost: the next decision refreshes without waiting.
    assert managed.decide(REQUEST).policy == "v3"
    assert source.reads == 3


def test_a_factory_or_source_may_decide_during_a_refresh(harness: Harness) -> None:
    during: list[str] = []
    managed: ManagedPolicySet

    def factory(verified: PolicySetRelease) -> AuthorizationEngine:
        if verified.sequence == 2:
            harness.monotonic.now += 600
            during.append(str(managed.decide(REQUEST).policy))
        return harness.factory(verified)

    managed = harness.managed(engine_factory=factory, refresh_interval=60)
    harness.source.document = release(2)

    assert managed.refresh().status is RefreshStatus.UPDATED
    assert during == ["v1"] and harness.source.reads == 2
    assert managed.decide(REQUEST).policy == "v2"


def test_the_lock_is_released_when_a_refresh_is_interrupted(harness: Harness) -> None:
    managed = harness.managed()
    harness.source.document = release(2)

    def interrupted() -> str:
        raise KeyboardInterrupt

    harness.source.read = interrupted  # type: ignore[method-assign]
    with pytest.raises(KeyboardInterrupt):
        managed.refresh()
    del harness.source.read  # type: ignore[method-assign]

    assert managed.decide(REQUEST).policy == "v1"
    assert managed.refresh().status is RefreshStatus.UPDATED


# --- invariants --------------------------------------------------------------

TRUSTED = ContextAttribute("device.trusted").equals(True)
KNOWN_DEVICES = Invariant(
    "only trusted devices read",
    expect="deny",
    actions={READ},
    when=ContextAttribute("device.trusted").equals(False),
)
OWNERS_READ = Invariant(
    "a trusted device is never locked out", expect="allow", actions={READ}, when=TRUSTED
)
VIP_ANYWHERE = AnyOf(TRUSTED, SubjectAttribute("vip").equals(True))
# A list compared as one value is not worked out for every request.
TAGGED = AllOf(TRUSTED, ContextAttribute("tags").equals([MARKER]))


def ruled(sequence: int, condition: Any) -> str:
    """A signed release with one policy, which allows reading when ``condition`` matches."""

    return dumps_signed_policy_set(
        [AttributePolicy(condition, actions={READ}, name=f"v{sequence} {MARKER}")],
        HmacSigner(),
        sequence=sequence,
        issued_at=ISSUED,
    )


def test_a_release_that_breaks_an_invariant_is_not_taken_into_use(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    store = MemorySequenceStore()
    managed = harness.managed(invariants=[KNOWN_DEVICES], sequence_store=store)
    before = managed.engine
    assert managed.proof is not None and managed.proof.ok
    log.clear()

    harness.source.document = ruled(2, VIP_ANYWHERE)
    result = managed.refresh()

    assert result.status is RefreshStatus.REJECTED and result.sequence == 1
    assert result.reason == "The new release breaks an invariant."
    assert managed.engine is before and store.load() == 1
    # The proof is of the release that was refused, with a request it really allows.
    assert result.proof is not None and result.proof is not managed.proof
    (broken,) = result.proof.violated
    assert broken.invariant is KNOWN_DEVICES and broken.counterexample is not None
    refused = AuthorizationEngine([AttributePolicy(VIP_ANYWHERE, actions={READ})])
    assert refused.decide(broken.counterexample).allowed
    assert not managed.decide(broken.counterexample).allowed
    assert harness.results == [result]
    assert levels(log) == [
        (
            logging.WARNING,
            "Policy set refresh rejected: The new release breaks an invariant. "
            "Invariants: 'only trusted devices read'",
        )
    ]

    # A correction with a higher sequence is taken into use.
    harness.source.document = ruled(3, TRUSTED)
    corrected = managed.refresh()
    assert corrected.status is RefreshStatus.UPDATED and store.load() == 3
    assert corrected.proof is managed.proof and managed.proof is not None and managed.proof.ok


def test_a_release_that_locks_someone_out_is_refused_alike(harness: Harness) -> None:
    managed = harness.managed(invariants=[KNOWN_DEVICES, OWNERS_READ])

    harness.source.document = ruled(2, AllOf(TRUSTED, SubjectAttribute("vip").equals(True)))
    result = managed.refresh()

    assert result.status is RefreshStatus.REJECTED and result.proof is not None
    assert [item.invariant for item in result.proof.violated] == [OWNERS_READ]
    assert managed.decide(REQUEST).allowed


def test_the_first_release_must_keep_the_invariants(harness: Harness) -> None:
    store = FailingStore()
    harness.source.document = ruled(1, VIP_ANYWHERE)
    with pytest.raises(PolicyInvariantError) as caught:
        harness.managed(invariants=[KNOWN_DEVICES, OWNERS_READ], sequence_store=store)

    error = caught.value
    assert str(error) == "The policy set breaks 1 invariant(s): 'only trusted devices read'."
    assert isinstance(error, ValueError) and MARKER not in str(error)
    assert [item.invariant for item in error.report.violated] == [KNOWN_DEVICES]
    assert store.saved == []

    harness.source.document = ruled(1, TAGGED)
    with pytest.raises(PolicyInvariantError) as caught:
        harness.managed(invariants=[KNOWN_DEVICES], sequence_store=store)
    assert str(caught.value) == (
        "The policy set is not proved to keep 1 invariant(s): 'only trusted devices read'."
    )
    assert store.saved == []


def test_an_invariant_that_is_unknown_refuses_a_release_unless_allowed(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    strict = harness.managed(invariants=[KNOWN_DEVICES])
    lenient = harness.managed(invariants=[KNOWN_DEVICES], allow_unknown_invariants=True)
    log.clear()
    harness.source.document = ruled(2, TAGGED)

    refused = strict.refresh()
    assert refused.status is RefreshStatus.REJECTED and strict.release.sequence == 1
    assert refused.reason == "An invariant could not be proved for the new release."
    assert refused.proof is not None and refused.proof.unknown and not refused.proof.violated

    accepted = lenient.refresh()
    assert accepted.status is RefreshStatus.UPDATED and lenient.release.sequence == 2
    assert accepted.proof is lenient.proof and accepted.proof is not None
    assert [item.invariant for item in accepted.proof.unknown] == [KNOWN_DEVICES]
    messages = [message for level, message in levels(log) if level == logging.WARNING]
    assert messages == [
        "Policy set refresh rejected: An invariant could not be proved for the new release. "
        "Invariants: 'only trusted devices read'",
        "Policy set sequence=2: invariants that could not be proved and are not guaranteed: "
        "'only trusted devices read'",
    ]
    assert MARKER not in log.text

    # Allowing the unknown never allows a violation.
    harness.source.document = ruled(3, AnyOf(TAGGED, SubjectAttribute("vip").equals(True)))
    assert lenient.refresh().reason == "The new release breaks an invariant."


def test_policies_added_by_the_factory_are_covered(harness: Harness) -> None:
    def with_support(verified: PolicySetRelease) -> AuthorizationEngine:
        support = RolePolicy({"support"}, actions={READ}, name="support")
        return AuthorizationEngine([*verified.policies, support])

    signed = AttributePolicy(TRUSTED, actions={READ}, on_no_match=MissEffect.ABSTAIN)
    harness.source.document = dumps_signed_policy_set(
        [signed], HmacSigner(), sequence=1, issued_at=ISSUED
    )
    proof = harness.managed(invariants=[KNOWN_DEVICES]).proof
    assert proof is not None and proof.ok
    with pytest.raises(PolicyInvariantError):
        harness.managed(engine_factory=with_support, invariants=[KNOWN_DEVICES])
    support_too = Invariant(
        "only trusted devices and support read",
        expect="deny",
        actions={READ},
        when=AllOf(
            ContextAttribute("device.trusted").equals(False),
            Not(AttributeRef(AttributeSource.SUBJECT, "roles").contains("support")),
        ),
    )
    proof = harness.managed(engine_factory=with_support, invariants=[support_too]).proof
    assert proof is not None and proof.ok


def test_a_refused_document_is_checked_again_only_when_asked(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    checked: list[AuthorizationEngine] = []
    real = module.prove

    def counted(engine: AuthorizationEngine, *arguments: Any, **options: Any) -> ProofReport:
        checked.append(engine)
        return real(engine, *arguments, **options)

    monkeypatch.setattr(module, "prove", counted)
    managed = harness.managed(invariants=[KNOWN_DEVICES], refresh_interval=60.0)
    harness.source.document = ruled(2, VIP_ANYWHERE)
    assert len(checked) == 1

    for _ in range(3):
        harness.monotonic.now += 60
        assert not managed.decide(UNTRUSTED).allowed
    assert len(checked) == 2 and len(harness.results) == 3
    # The same result, proof included. A result has a hash, whatever its proof holds.
    assert harness.results[0] == harness.results[1] == harness.results[2]
    assert len(set(harness.results)) == 1 and harness.results[0].proof is not None

    assert managed.refresh() == harness.results[0] and len(checked) == 3
    # The verdict is about that document only.
    harness.source.document = ruled(3, VIP_ANYWHERE)
    harness.monotonic.now += 60
    managed.decide(REQUEST)
    assert len(checked) == 4 and managed.release.sequence == 1
    harness.source.document = ruled(4, TRUSTED)
    harness.monotonic.now += 60
    managed.decide(REQUEST)
    assert len(checked) == 5 and managed.release.sequence == 4


def test_invariants_that_cannot_be_checked_refuse_the_release(
    harness: Harness, monkeypatch: pytest.MonkeyPatch, log: pytest.LogCaptureFixture
) -> None:
    managed = harness.managed(invariants=[KNOWN_DEVICES])

    def failing(*arguments: Any, **options: Any) -> ProofReport:
        raise RuntimeError(MARKER)

    monkeypatch.setattr(module, "prove", failing)
    harness.source.document = ruled(2, TRUSTED)
    result = managed.refresh()

    assert result.status is RefreshStatus.REJECTED and result.proof is None
    assert result.reason == "The invariants could not be checked for the new release."
    assert managed.release.sequence == 1 and MARKER not in log.text
    with pytest.raises(RuntimeError, match=MARKER):
        harness.managed(invariants=[KNOWN_DEVICES])


def test_an_invariant_that_applies_to_nothing_is_reported(
    harness: Harness, log: pytest.LogCaptureFixture
) -> None:
    contradiction = AllOf(TRUSTED, ContextAttribute("device.trusted").equals(False))
    empty = [
        Invariant(f"never\napplies {number}", expect="deny", when=contradiction)
        for number in range(7)
    ]

    managed = harness.managed(invariants=[*empty, KNOWN_DEVICES])

    assert managed.proof is not None and managed.proof.ok
    (warning,) = [message for level, message in levels(log) if level == logging.WARNING]
    assert warning == (
        "Policy set sequence=1: invariants that apply to no request and protect nothing: "
        + ", ".join(rf"'never\napplies {number}'" for number in range(5))
        + " and 2 more"
    )


def test_the_most_requests_for_an_invariant_can_be_set(harness: Harness) -> None:
    with pytest.raises(PolicyInvariantError) as caught:
        harness.managed(invariants=[KNOWN_DEVICES], invariant_max_requests=1)
    (unsettled,) = caught.value.report.unknown
    assert unsettled.requests_checked == 1

    for arguments in (
        {"invariants": [KNOWN_DEVICES, "only admins delete"]},
        {"invariants": 1},
        {"allow_unknown_invariants": "yes"},
    ):
        with pytest.raises(TypeError):
            harness.managed(**arguments)
    for limit in (0, True, 1.5):
        with pytest.raises(ValueError, match="invariant_max_requests"):
            harness.managed(invariant_max_requests=limit)


def test_without_invariants_nothing_is_proved(harness: Harness) -> None:
    managed = harness.managed()
    harness.source.document = ruled(2, VIP_ANYWHERE)

    result = managed.refresh()

    assert result.status is RefreshStatus.UPDATED and result.proof is None
    assert managed.proof is None

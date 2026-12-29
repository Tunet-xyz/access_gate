"""The ``accessgate`` command: check, test, explain, sign and verify policy files.

Every subcommand ends with the same exit status:

* ``0``: success.
* ``1``: the check failed: an invalid policy, a failing test case, or a
  signature or release that does not verify.
* ``2``: a usage error, or input that could not be read: a missing file, text
  that is not JSON, a file that is too large, a missing optional dependency or
  an unreadable key.

Policy files hold one ``access_gate.policy.v1`` object or a JSON array of them.
A file named ``-`` is read from standard input. Signing and verifying use
Ed25519 keys through the ``cryptography`` package, which is imported only by
those two subcommands (``pip install 'AccessGate[signing]'``).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING, Final, TextIO, cast

from . import __version__
from .abac import AttributePolicy, PolicySchemaError, attribute_policy_from_dict, loads_policy
from .analysis import LINT_CODES, LINT_NOTES, lint_policies
from .engine import AuthorizationEngine
from .integrity import (
    MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS,
    SIGNED_POLICY_ENVELOPE_VERSION,
    SIGNED_POLICY_SET_ENVELOPE_VERSION,
    dumps_signed_policy,
    dumps_signed_policy_set,
    loads_signed_policy,
    loads_signed_policy_set,
    policy_fingerprint,
    policy_set_fingerprint,
)
from .proofs import (
    DEFAULT_MAX_REQUESTS,
    EQUIVALENT,
    UNKNOWN,
    VIOLATED,
    ExactComparison,
    InvariantError,
    compare_exactly,
    invariants_from_dict,
    prove,
)
from .request_schema import RequestSchema, RequestSchemaError
from .testing import PolicyCase, compare_policy_sets, policy_coverage, run_policy_cases
from .types import AuthorizationRequest, Resource, Subject

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

#: The largest policy, cases or request file the command reads: 1 MiB.
MAX_INPUT_FILE_BYTES = 1_048_576
#: A PEM Ed25519 key is a few hundred bytes; nothing larger is read as a key.
MAX_KEY_FILE_BYTES = 65_536
#: A signed document is bounded in characters by the library; UTF-8 needs at
#: most four bytes for each.
MAX_SIGNED_FILE_BYTES = 4 * MAX_SIGNED_POLICY_SET_DOCUMENT_CHARS
ED25519_ALGORITHM = "ed25519"

_STDIN = "-"
_MAX_MESSAGE_CHARS = 1_000
# Everything a terminal could act on, and the characters that start a new line.
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
# The same identifier rule the library applies to key ids.
_KEY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+@-]*$")
_MAX_KEY_ID_CHARS = 512
_MAX_SAFE_INTEGER = 2**53 - 1
_SUBJECT_FIELDS = frozenset({"identifier", "authenticated", "roles", "attributes"})
_RESOURCE_FIELDS = frozenset({"kind", "identifier", "attributes"})
_REQUEST_FIELDS = frozenset({"subject", "action", "resource", "context", "action_attributes"})
_CASE_FIELDS = _REQUEST_FIELDS | {"name", "expect", "policy"}
_SIGNING_EXTRA = (
    "Signing and verifying need the cryptography package. "
    "Install it with: pip install 'AccessGate[signing]'"
)


class _Exit(Exception):
    """Stop the command with an exit status and the lines to print on stderr."""

    def __init__(self, status: int, *messages: str) -> None:
        super().__init__(*messages)
        self.status = status
        self.messages = messages


def _printable(text: str) -> str:
    """Return one line of text with every control character replaced."""

    return _CONTROL_CHARACTERS.sub("?", text)


@dataclass
class _Streams:
    """The three streams of one run, and whether standard input was consumed."""

    stdin: TextIO
    stdout: TextIO
    stderr: TextIO
    stdin_read: bool = False

    def out(self, text: str) -> None:
        self.stdout.write(_printable(text) + "\n")

    def out_lines(self, text: str) -> None:
        for line in text.split("\n"):
            self.out(line)

    def err(self, text: str) -> None:
        self.stderr.write(_printable(text)[:_MAX_MESSAGE_CHARS] + "\n")

    def out_json(self, value: object) -> None:
        # ASCII-only output: a name in a policy cannot reach the terminal raw.
        self.stdout.write(json.dumps(value, indent=2, sort_keys=True) + "\n")


# --- reports for CI: JUnit XML and SARIF --------------------------------------------------

# What XML 1.0 cannot hold at all, whatever the escaping.
_NOT_XML = re.compile(r"[^\x09\x0a\x0d\x20-\x7e\x80-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_PROJECT_URL = "https://github.com/Tunet-xyz/access_gate"


def _xml(text: str, *, attribute: bool = False) -> str:
    """Escape text for an XML document, as ASCII: no name reaches a terminal raw."""

    text = _NOT_XML.sub("?", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if attribute:
        text = text.replace('"', "&quot;").replace("\n", "&#10;").replace("\t", "&#9;")
    text = text.replace("\r", "&#13;")
    return text.encode("ascii", "xmlcharrefreplace").decode("ascii")


def _junit(suite: str, tests: Sequence[tuple[str, str | None, str]]) -> str:
    """A JUnit XML document: one test for each (name, failure message, detail)."""

    failures = sum(message is not None for _, message, _ in tests)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites name="accessgate" tests="{len(tests)}" failures="{failures}" errors="0">',
        f'  <testsuite name="{_xml(suite, attribute=True)}" tests="{len(tests)}" '
        f'failures="{failures}" errors="0" skipped="0">',
    ]
    for name, message, detail in tests:
        case = f'    <testcase classname="accessgate" name="{_xml(name, attribute=True)}"'
        if message is None:
            lines.append(case + "/>")
            continue
        lines.append(case + ">")
        lines.append(
            f'      <failure message="{_xml(message, attribute=True)}">{_xml(detail)}</failure>'
        )
        lines.append("    </testcase>")
    lines += ["  </testsuite>", "</testsuites>"]
    return "\n".join(lines) + "\n"


def _sarif_uri(shown: str) -> str | None:
    if shown == "<stdin>":
        return None
    path = Path(shown)
    return path.as_uri() if path.is_absolute() else path.as_posix()


def _display(name: str) -> str:
    return "<stdin>" if name == _STDIN else name


def _read_bytes(name: str, streams: _Streams, *, limit: int) -> bytes:
    """Read at most ``limit`` bytes of a file, or of standard input for ``-``."""

    shown = _display(name)
    try:
        if name == _STDIN:
            if streams.stdin_read:
                raise _Exit(EXIT_USAGE, "accessgate: standard input (-) can be read only once.")
            streams.stdin_read = True
            text = streams.stdin.read(limit + 1)
            data = text.encode("utf-8")
        else:
            with open(name, "rb") as handle:
                data = handle.read(limit + 1)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise _Exit(EXIT_USAGE, f"{shown}: could not be read: {reason}.") from None
    except UnicodeError:
        raise _Exit(EXIT_USAGE, f"{shown}: is not UTF-8 text.") from None
    if len(data) > limit:
        raise _Exit(EXIT_USAGE, f"{shown}: is larger than the limit of {limit} bytes.")
    return data


def _read_text(name: str, streams: _Streams, *, limit: int = MAX_INPUT_FILE_BYTES) -> str:
    data = _read_bytes(name, streams, limit=limit)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise _Exit(EXIT_USAGE, f"{_display(name)}: is not UTF-8 text.") from None


class _JsonRefused(ValueError):
    """Raised for JSON the library's own loader refuses as well."""


def _refuse_constant(value: str) -> None:
    raise _JsonRefused("it uses NaN or Infinity, which JSON does not define")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            # The key is not repeated here: the message never quotes the file.
            raise _JsonRefused("an object repeats a key")
        value[key] = item
    return value


def _parse_json(name: str, text: str) -> object:
    """Parse as strictly as the policy loader: no duplicate keys, no NaN."""

    shown = _display(name)
    try:
        return json.loads(text, parse_constant=_refuse_constant, object_pairs_hook=_unique_object)
    except json.JSONDecodeError as error:
        raise _Exit(
            EXIT_USAGE,
            f"{shown}: is not valid JSON (line {error.lineno}, column {error.colno}).",
        ) from None
    except _JsonRefused as error:
        raise _Exit(EXIT_USAGE, f"{shown}: is not valid JSON: {error}.") from None
    except RecursionError:
        raise _Exit(EXIT_USAGE, f"{shown}: is not valid JSON: it is nested too deeply.") from None


def _load_policy_file(name: str, streams: _Streams) -> tuple[AttributePolicy, ...]:
    """Load one policy file with the library's loader, or stop with its message."""

    shown = _display(name)
    text = _read_text(name, streams)
    value = _parse_json(name, text)
    if isinstance(value, dict):
        try:
            return (loads_policy(text),)
        except PolicySchemaError as error:
            raise _Exit(EXIT_FAILED, f"{shown}: {error}") from None
    if not isinstance(value, list):
        raise _Exit(EXIT_FAILED, f"{shown}: must hold a policy object or an array of them.")
    if not value:
        raise _Exit(EXIT_FAILED, f"{shown}: holds no policies.")
    policies: list[AttributePolicy] = []
    problems: list[str] = []
    for index, item in enumerate(value):
        try:
            if not isinstance(item, dict):
                raise PolicySchemaError("a policy must be an object.")
            policies.append(attribute_policy_from_dict(cast("Mapping[str, object]", item)))
        except PolicySchemaError as error:
            problems.append(f"{shown}: policy at index {index}: {error}")
    if problems:
        raise _Exit(EXIT_FAILED, *problems)
    return tuple(policies)


def _load_policy_files(
    names: Sequence[str], streams: _Streams
) -> tuple[list[tuple[str, tuple[AttributePolicy, ...]]], list[_Exit]]:
    """Load every file, so one run reports the problems of all of them."""

    loaded: list[tuple[str, tuple[AttributePolicy, ...]]] = []
    problems: list[_Exit] = []
    defined_in: dict[str, str] = {}
    for name in names:
        shown = _display(name)
        try:
            policies = _load_policy_file(name, streams)
        except _Exit as problem:
            problems.append(problem)
            continue
        repeated: list[str] = []
        for policy in policies:
            if policy.name in defined_in:
                repeated.append(
                    f"{shown}: the policy name {policy.name!r} is already used in "
                    f"{defined_in[policy.name]}; names must be unique."
                )
            else:
                defined_in[policy.name] = shown
        if repeated:
            problems.append(_Exit(EXIT_FAILED, *repeated))
        else:
            loaded.append((shown, policies))
    return loaded, problems


def _combined(problems: Sequence[_Exit]) -> _Exit:
    return _Exit(
        max(problem.status for problem in problems),
        *(message for problem in problems for message in problem.messages),
    )


def _policies(names: Sequence[str], streams: _Streams) -> tuple[AttributePolicy, ...]:
    loaded, problems = _load_policy_files(names, streams)
    if problems:
        raise _combined(problems)
    return tuple(policy for _, policies in loaded for policy in policies)


# --- synthetic requests and test cases -------------------------------------------------


class _Shape(ValueError):
    """A cases or request file whose JSON is not in the documented shape."""


def _object(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _Shape(f"{where} must be an object.")
    return cast("dict[str, object]", value)


def _only_known_fields(document: Mapping[str, object], known: frozenset[str], where: str) -> None:
    unknown = sorted(set(document) - known)
    if unknown:
        raise _Shape(f"{where} has unknown fields: {', '.join(unknown)}.")


def _attributes(document: Mapping[str, object], field: str, where: str) -> dict[str, object]:
    if field not in document:
        return {}
    return _object(document[field], f"{where}.{field}")


def _subject(value: object, where: str) -> Subject:
    document = _object(value, where)
    _only_known_fields(document, _SUBJECT_FIELDS, where)
    identifier = document.get("identifier")
    if not isinstance(identifier, str):
        raise _Shape(f"{where}.identifier is required and must be a string.")
    authenticated = document.get("authenticated", True)
    if not isinstance(authenticated, bool):
        raise _Shape(f"{where}.authenticated must be true or false.")
    roles = document.get("roles", [])
    if not isinstance(roles, list) or not all(isinstance(role, str) and role for role in roles):
        raise _Shape(f"{where}.roles must be an array of non-empty strings.")
    return Subject(
        identifier,
        authenticated=authenticated,
        roles=frozenset(roles),
        attributes=_attributes(document, "attributes", where),
    )


def _resource(value: object, where: str) -> Resource | None:
    if value is None:
        return None
    document = _object(value, where)
    _only_known_fields(document, _RESOURCE_FIELDS, where)
    kind = document.get("kind")
    if not isinstance(kind, str) or not kind:
        raise _Shape(f"{where}.kind is required and must be a non-empty string.")
    identifier = document.get("identifier")
    if identifier is not None and not isinstance(identifier, str):
        raise _Shape(f"{where}.identifier must be a string or null.")
    return Resource(kind, identifier, _attributes(document, "attributes", where))


def _request(document: Mapping[str, object], where: str) -> AuthorizationRequest:
    """Build one synthetic request from its JSON object, checking every field."""

    if "subject" not in document:
        raise _Shape(f"{where}.subject is required.")
    action = document.get("action")
    if not isinstance(action, str) or not action:
        raise _Shape(f"{where}.action is required and must be a non-empty string.")
    try:
        return AuthorizationRequest(
            _subject(document["subject"], f"{where}.subject"),
            action,
            _resource(document.get("resource"), f"{where}.resource"),
            context=_attributes(document, "context", where),
            action_attributes=_attributes(document, "action_attributes", where),
        )
    except _Shape:
        raise
    except (TypeError, ValueError) as error:
        # The value objects refuse some input themselves, for example an
        # authenticated subject without an identifier.
        raise _Shape(f"{where}: {error}") from None


def _case(value: object, where: str) -> PolicyCase:
    document = _object(value, where)
    # An unknown key is an error, so a typo such as "expects" cannot pass.
    _only_known_fields(document, _CASE_FIELDS, where)
    expect = document.get("expect")
    if expect not in ("allow", "deny"):
        raise _Shape(f'{where}.expect is required and must be "allow" or "deny".')
    name = document.get("name", "")
    if not isinstance(name, str):
        raise _Shape(f"{where}.name must be a string.")
    policy = document.get("policy")
    if policy is not None and (not isinstance(policy, str) or not policy):
        raise _Shape(f"{where}.policy must be a non-empty string.")
    return PolicyCase(_request(document, where), expect == "allow", policy, name)


def _load_cases(name: str, streams: _Streams) -> list[PolicyCase]:
    shown = _display(name)
    value = _parse_json(name, _read_text(name, streams))
    try:
        if isinstance(value, dict):
            # "$schema" is for editors (accessgate schema cases) and is not read.
            _only_known_fields(value, frozenset({"cases", "$schema"}), "the cases file")
            value = value.get("cases")
        if not isinstance(value, list):
            raise _Shape('must hold {"cases": [...]} or an array of cases.')
        if not value:
            # No cases would pass without testing anything.
            raise _Shape("holds no cases.")
        return [_case(item, f"cases[{index}]") for index, item in enumerate(value)]
    except _Shape as error:
        raise _Exit(EXIT_USAGE, f"{shown}: {error}") from None


def _load_request(name: str, streams: _Streams) -> AuthorizationRequest:
    shown = _display(name)
    value = _parse_json(name, _read_text(name, streams))
    try:
        document = _object(value, "the request")
        _only_known_fields(document, _REQUEST_FIELDS, "request")
        return _request(document, "request")
    except _Shape as error:
        raise _Exit(EXIT_USAGE, f"{shown}: {error}") from None


def _load_request_schema(name: str | None, streams: _Streams) -> RequestSchema | None:
    """The request schema given with ``--request-schema``, if one was."""

    if name is None:
        return None
    value = _parse_json(name, _read_text(name, streams))
    try:
        return RequestSchema(cast("Mapping[str, object]", value))
    except RequestSchemaError as error:
        raise _Exit(EXIT_USAGE, f"{_display(name)}: {error}") from None


# --- Ed25519 keys ------------------------------------------------------------------------


def _read_key(name: str, streams: _Streams) -> bytes:
    if name == _STDIN:
        raise _Exit(
            EXIT_USAGE, "accessgate: a key is read from a file, never from standard input (-)."
        )
    return _read_bytes(name, streams, limit=MAX_KEY_FILE_BYTES)


class _Ed25519Signer:
    """A ``PolicySigner`` over one Ed25519 private key."""

    algorithm = ED25519_ALGORITHM

    def __init__(self, private_key: Ed25519PrivateKey, key_id: str) -> None:
        self._private_key = private_key
        self.key_id = key_id

    def sign(self, payload: bytes) -> bytes:
        return self._private_key.sign(payload)


class _Ed25519Verifier:
    """A ``PolicySignatureVerifier`` that trusts one Ed25519 public key under one key id."""

    def __init__(self, public_key: Ed25519PublicKey, key_id: str) -> None:
        self._public_key = public_key
        self._key_id = key_id

    def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
        from cryptography.exceptions import InvalidSignature

        if key_id != self._key_id or algorithm != ED25519_ALGORITHM:
            return False
        try:
            self._public_key.verify(signature, payload)
        except InvalidSignature:
            return False
        return True


def _load_signer(name: str, key_id: str, streams: _Streams) -> _Ed25519Signer:
    """Read an unencrypted PEM Ed25519 private key. Its bytes never leave this function."""

    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError:
        raise _Exit(EXIT_USAGE, f"accessgate: {_SIGNING_EXTRA}") from None
    data = _read_key(name, streams)
    # No library error text is passed on: it may describe the key.
    try:
        key = load_pem_private_key(data, password=None)
    except TypeError:
        raise _Exit(
            EXIT_USAGE,
            f"{name}: the private key is encrypted. This command reads only an unencrypted key.",
        ) from None
    except (ValueError, UnsupportedAlgorithm):
        raise _Exit(EXIT_USAGE, f"{name}: is not an unencrypted PEM private key.") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise _Exit(EXIT_USAGE, f"{name}: is not an Ed25519 private key.")
    return _Ed25519Signer(key, key_id)


def _load_verifier(name: str, key_id: str, streams: _Streams) -> _Ed25519Verifier:
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError:
        raise _Exit(EXIT_USAGE, f"accessgate: {_SIGNING_EXTRA}") from None
    data = _read_key(name, streams)
    try:
        key = load_pem_public_key(data)
    except (ValueError, UnsupportedAlgorithm):
        raise _Exit(EXIT_USAGE, f"{name}: is not a PEM public key.") from None
    if not isinstance(key, Ed25519PublicKey):
        raise _Exit(EXIT_USAGE, f"{name}: is not an Ed25519 public key.")
    return _Ed25519Verifier(key, key_id)


# --- subcommands -------------------------------------------------------------------------


def _validate(args: argparse.Namespace, streams: _Streams) -> int:
    loaded, problems = _load_policy_files(args.files, streams)
    for shown, policies in loaded:
        streams.out(f"{shown}: {len(policies)} policy(ies) valid")
    if problems:
        raise _combined(problems)
    return EXIT_OK


def _lint(args: argparse.Namespace, streams: _Streams) -> int:
    ignored = frozenset(args.ignore)
    schema = _load_request_schema(args.request_schema, streams)
    loaded, problems = _load_policy_files(args.files, streams)
    if problems:
        # A set with a file missing would be judged as if those policies did
        # not exist, so nothing is reported for part of one.
        raise _combined(problems)
    defined_in = {policy.name: shown for shown, policies in loaded for policy in policies}
    policies = [policy for _, group in loaded for policy in group]
    findings = [
        finding for finding in lint_policies(policies, schema=schema) if finding.code not in ignored
    ]
    warnings = sum(finding.severity == "warning" for finding in findings)
    failed = bool(warnings) or (args.strict and bool(findings))
    if args.sarif:
        reported = sorted({finding.code for finding in findings})
        results: list[dict[str, object]] = []
        for finding in findings:
            where = "" if finding.path is None else f" at {finding.path}"
            location: dict[str, object] = {
                "logicalLocations": [
                    {
                        "name": finding.policy,
                        "fullyQualifiedName": finding.policy
                        + ("" if finding.path is None else f".{finding.path}"),
                    }
                ]
            }
            uri = _sarif_uri(defined_in[finding.policy])
            if uri is not None:
                location["physicalLocation"] = {"artifactLocation": {"uri": uri}}
            results.append(
                {
                    "ruleId": finding.code,
                    "ruleIndex": reported.index(finding.code),
                    "level": finding.severity,
                    "message": {"text": f"{finding.policy!r}{where}: {finding.message}"},
                    "locations": [location],
                }
            )
        streams.out_json(
            {
                "$schema": _SARIF_SCHEMA,
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "accessgate lint",
                                "version": __version__,
                                "informationUri": _PROJECT_URL,
                                "rules": [
                                    {
                                        "id": code,
                                        "shortDescription": {"text": LINT_CODES[code]},
                                        "defaultConfiguration": {
                                            "level": "note" if code in LINT_NOTES else "warning"
                                        },
                                    }
                                    for code in reported
                                ],
                            }
                        },
                        "results": results,
                    }
                ],
            }
        )
    elif args.json:
        streams.out_json(
            {
                "ok": not failed,
                "policies": len(policies),
                "findings": [
                    {"file": defined_in[finding.policy], **finding.to_dict()}
                    for finding in findings
                ],
            }
        )
    else:
        for finding in findings:
            where = "" if finding.path is None else f" at {finding.path}"
            streams.out(
                f"{defined_in[finding.policy]}: {finding.policy!r}{where}: "
                f"{finding.severity}: {finding.code}: {finding.message}"
            )
        streams.out(
            f"{len(policies)} policy(ies) checked: {warnings} warning(s), "
            f"{len(findings) - warnings} note(s)"
        )
    return EXIT_FAILED if failed else EXIT_OK


def _prove(args: argparse.Namespace, streams: _Streams) -> int:
    shown = _display(args.invariants)
    document = _parse_json(args.invariants, _read_text(args.invariants, streams))
    if isinstance(document, dict):
        # "$schema" is for editors and is not read.
        document = {key: value for key, value in document.items() if key != "$schema"}
    try:
        invariants = invariants_from_dict(document)
    except InvariantError as error:
        raise _Exit(EXIT_USAGE, f"{shown}: {error}") from None
    schema = _load_request_schema(args.request_schema, streams)
    loaded, problems = _load_policy_files(args.files, streams)
    if problems:
        # Proving something of part of a policy set proves nothing of the set.
        raise _combined(problems)
    policies = [policy for _, group in loaded for policy in group]
    report = prove(
        AuthorizationEngine(policies), invariants, max_requests=args.max_requests, schema=schema
    )
    failed = bool(report.violated) or any(
        (result.status == UNKNOWN and not args.allow_unknown) or (result.vacuous and args.strict)
        for result in report.results
    )
    if args.json:
        streams.out_json({**report.to_dict(), "ok": not failed, "policies": len(policies)})
        return EXIT_FAILED if failed else EXIT_OK
    for result in report.results:
        name = repr(result.invariant.name)
        if result.status == VIOLATED:
            details = result.to_dict()
            streams.out(f"{name}: VIOLATED by this request:")
            streams.out_lines(json.dumps(details["counterexample"], indent=2, sort_keys=True))
            decision = cast("dict[str, object]", details["decision"])
            streams.out(
                f"  decided {decision['effect']} by {decision['policy']!r}; "
                f"the invariant expects {result.invariant.expect.value}."
            )
        elif result.status == UNKNOWN:
            streams.out(
                f"{name}: unknown: no request that breaks it was found in "
                f"{result.requests_checked} case(s), but it is not proved:"
            )
            for limit in result.limits:
                streams.out(f"  {limit}")
        elif result.vacuous:
            streams.out(
                f"{name}: proved, but it applies to no request at all"
                f"{'' if schema is None else ' that conforms to the request schema'}: check its "
                "actions and its condition."
            )
        else:
            streams.out(
                f"{name}: proved for every request ({result.requests_applied} of "
                f"{result.requests_checked} case(s) apply)."
            )
            for assumption in result.assumptions:
                streams.out(f"  assuming: {assumption}")
    proved = sum(result.proved for result in report.results)
    streams.out(
        f"{len(report.results)} invariant(s) over {len(policies)} policy(ies): {proved} proved, "
        f"{len(report.violated)} violated, {len(report.unknown)} unknown"
    )
    return EXIT_FAILED if failed else EXIT_OK


def _lint_code(value: str) -> str:
    if value not in LINT_CODES:
        raise argparse.ArgumentTypeError(
            "is not a lint code; the codes are: " + ", ".join(sorted(LINT_CODES))
        )
    return value


def _fingerprint(args: argparse.Namespace, streams: _Streams) -> int:
    policies = _policies(args.files, streams)
    set_fingerprint = policy_set_fingerprint(policies)
    fingerprints = [(policy.name, policy_fingerprint(policy)) for policy in policies]
    if args.json:
        streams.out_json(
            {
                "policy_set_fingerprint": set_fingerprint,
                "policies": [
                    {"name": name, "fingerprint": fingerprint} for name, fingerprint in fingerprints
                ],
            }
        )
        return EXIT_OK
    streams.out(f"{set_fingerprint}  policy set of {len(policies)}, in this order")
    for name, fingerprint in fingerprints:
        streams.out(f"{fingerprint}  {name}")
    return EXIT_OK


def _test(args: argparse.Namespace, streams: _Streams) -> int:
    policies = _policies(args.policies, streams)
    cases = _load_cases(args.cases, streams)
    schema = _load_request_schema(args.request_schema, streams)
    engine = AuthorizationEngine(policies)
    report = run_policy_cases(engine, cases, schema=schema)
    failed = bool(report.failures) or (args.require_exercised and bool(report.unexercised))
    coverage = None
    if args.coverage or args.min_coverage is not None:
        coverage = policy_coverage(engine, cases)
        if args.min_coverage is not None and not coverage.meets(args.min_coverage):
            failed = True
    if args.junit:
        failing = {failure.index: failure for failure in report.failures}
        tests: list[tuple[str, str | None, str]] = []
        for index, case in enumerate(cases, start=1):
            failure = failing.get(index)
            tests.append(
                (f"{index}: {case.label}", None, "")
                if failure is None
                else (f"{index}: {case.label}", failure.message, failure.trace.describe())
            )
        if args.require_exercised:
            for name in report.unexercised:
                tests.append(
                    (
                        f"exercised: {name}",
                        "No case made this policy allow or deny.",
                        "Add a case this policy decides, or remove the policy.",
                    )
                )
        if coverage is not None and args.min_coverage is not None:
            below = not coverage.meets(args.min_coverage)
            tests.append(
                (
                    f"coverage of at least {args.min_coverage:g}%",
                    f"Coverage is {coverage.percent:.1f}%." if below else None,
                    coverage.describe() if below else "",
                )
            )
        streams.stdout.write(_junit("accessgate test", tests))
    elif args.json:
        streams.out_json(
            {
                "ok": not failed,
                "cases": report.cases,
                "failures": [
                    {
                        "index": failure.index,
                        "case": failure.case.label,
                        "message": failure.message,
                        "trace": failure.trace.to_dict(),
                    }
                    for failure in report.failures
                ],
                "unexercised": list(report.unexercised),
                "outcomes": {name: sorted(outcomes) for name, outcomes in report.outcomes.items()},
                **({} if coverage is None else {"coverage": coverage.to_dict()}),
            }
        )
    else:
        streams.out_lines(report.describe())
        if coverage is not None:
            streams.out_lines(coverage.describe())
            if args.min_coverage is not None and not coverage.meets(args.min_coverage):
                streams.out(f"Coverage is below the required {args.min_coverage:g}%.")
    return EXIT_FAILED if failed else EXIT_OK


def _diff(args: argparse.Namespace, streams: _Streams) -> int:
    if args.request_schema is not None and args.cases is not None and not args.exact:
        raise _Exit(
            EXIT_USAGE,
            "accessgate diff: --request-schema is for the comparison of every request. With "
            "--cases, add --exact.",
        )
    schema = _load_request_schema(args.request_schema, streams)
    # Each side is loaded by itself: the same policy name is expected in both.
    problems: list[_Exit] = []
    sides: list[tuple[AttributePolicy, ...]] = []
    for names in (args.old, args.new):
        try:
            sides.append(_policies(names, streams))
        except _Exit as problem:
            problems.append(problem)
    if problems:
        raise _combined(problems)
    cases = [] if args.cases is None else _load_cases(args.cases, streams)
    old, new = AuthorizationEngine(sides[0]), AuthorizationEngine(sides[1])
    comparison = compare_policy_sets(old, new, cases)
    # Without cases there is nothing else to compare, so every request is.
    exact = (
        compare_exactly(old, new, max_requests=args.max_requests, schema=schema)
        if args.exact or args.cases is None
        else None
    )
    widened = bool(comparison.newly_allowed)
    changed = not comparison.same_outcomes
    if exact is not None:
        # A difference that could exist and was not found fails the check too.
        unsettled = bool(exact.unsettled) and not args.allow_unknown
        widened = widened or bool(exact.widened) or unsettled
        changed = changed or exact.relation != EQUIVALENT or unsettled
    failed = args.fail_on == "widened" and widened or args.fail_on == "changed" and changed
    if args.json:
        document = {"ok": not failed, **comparison.to_dict()}
        if exact is not None:
            document["every_request"] = exact.to_dict()
        streams.out_json(document)
        return EXIT_FAILED if failed else EXIT_OK
    streams.out_lines(comparison.describe())
    if exact is not None:
        _describe_exact(exact, streams)
    return EXIT_FAILED if failed else EXIT_OK


_RELATIONS: Final = {
    "equivalent": "decide as the old ones do",
    "wider": "allow requests the old ones deny, and deny none the old ones allow",
    "narrower": "deny requests the old ones allow, and allow none the old ones deny",
    "incomparable": "allow requests the old ones deny, and deny requests the old ones allow",
}


def _describe_exact(exact: ExactComparison, streams: _Streams) -> None:
    for item in exact.actions:
        if item.relation == EQUIVALENT and item.exact:
            continue
        name = "Every other action" if item.action is None else f"Action {item.action!r}"
        streams.out(f"{name}: {item.relation}{'' if item.exact else ', as far as it was checked'}.")
        for title, request in (
            ("newly allowed", item.newly_allowed),
            ("newly denied", item.newly_denied),
        ):
            if request is not None:
                streams.out(f"  {title}:")
                shown = json.dumps(item.to_dict()[title.replace(" ", "_")], sort_keys=True)
                streams.out(f"    {shown}")
        for limit in item.limits:
            streams.out(f"  not compared for every request: {limit}")
    for assumption in dict.fromkeys(text for item in exact.actions for text in item.assumptions):
        streams.out(f"  assuming: {assumption}")
    alike = sum(item.relation == EQUIVALENT and item.exact for item in exact.actions)
    certainty = "" if exact.exact else " A difference that was not found may still exist."
    streams.out(
        f"For every request, the new policies {_RELATIONS[exact.relation]}"
        f"{'' if exact.exact else ', as far as that was checked,'} "
        f"({alike} of {len(exact.actions)} action(s) are decided alike for certain, "
        f"counting every action no policy names as one).{certainty}"
    )


def _explain(args: argparse.Namespace, streams: _Streams) -> int:
    policies = _policies(args.policies, streams)
    request = _load_request(args.request, streams)
    schema = _load_request_schema(args.request_schema, streams)
    trace = AuthorizationEngine(policies).explain(request)
    violations = () if schema is None else schema.violations(request)
    if args.json:
        document = trace.to_dict()
        if schema is not None:
            document["request_schema_violations"] = [item.to_dict() for item in violations]
        streams.out_json(document)
        return EXIT_OK
    streams.out_lines(trace.describe())
    if violations:
        streams.out("The request does not conform to the request schema:")
        for item in violations:
            streams.out(f"  {item.message}")
    return EXIT_OK


def _timestamp(seconds: int) -> str:
    try:
        moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return str(seconds)
    return f"{moment:%Y-%m-%dT%H:%M:%SZ} ({seconds})"


def _describe_signed(
    *,
    key_id: str,
    fingerprint: str,
    names: Sequence[str],
    release: tuple[int, int, int | None, str | None] | None = None,
) -> list[str]:
    lines = [
        f"  key id       {key_id}",
        f"  algorithm    {ED25519_ALGORITHM}",
        f"  fingerprint  {fingerprint}",
    ]
    if release is not None:
        sequence, issued_at, expires_at, audience = release
        lines += [
            f"  sequence     {sequence}",
            f"  issued       {_timestamp(issued_at)}",
            f"  expires      {'never' if expires_at is None else _timestamp(expires_at)}",
            f"  audience     {'none' if audience is None else audience}",
        ]
    lines += [f"  policy       {name}" for name in names]
    return lines


def _sign(args: argparse.Namespace, streams: _Streams) -> int:
    if args.set and args.sequence is None:
        raise _Exit(EXIT_USAGE, "accessgate sign: --set needs --sequence N.")
    if not args.set:
        for option, value in (
            ("--sequence", args.sequence),
            ("--expires-in", args.expires_in),
            ("--audience", args.audience),
        ):
            if value is not None:
                raise _Exit(EXIT_USAGE, f"accessgate sign: {option} is only for --set.")
    output: str = args.output
    # Checked before the key is read; mode "x" settles it again at the write.
    mode = "w" if args.force else "x"
    if not args.force and os.path.lexists(output):
        raise _Exit(EXIT_USAGE, f"{output}: already exists. Pass --force to overwrite it.")
    policies = _policies(args.files, streams)
    if not args.set and len(policies) != 1:
        raise _Exit(
            EXIT_USAGE,
            f"accessgate sign: {len(policies)} policies were given. Pass --set --sequence N "
            "to sign them as one policy set.",
        )
    signer = _load_signer(args.private_key, args.key_id, streams)
    try:
        if args.set:
            issued_at = int(time.time())
            expires_at = None if args.expires_in is None else issued_at + args.expires_in
            document = dumps_signed_policy_set(
                policies,
                signer,
                sequence=args.sequence,
                issued_at=issued_at,
                expires_at=expires_at,
                audience=args.audience,
            )
            kind = "signed policy set"
            lines = _describe_signed(
                key_id=signer.key_id,
                fingerprint=policy_set_fingerprint(policies),
                names=[policy.name for policy in policies],
                release=(args.sequence, issued_at, expires_at, args.audience),
            )
        else:
            document = dumps_signed_policy(policies[0], signer)
            kind = "signed policy"
            lines = _describe_signed(
                key_id=signer.key_id,
                fingerprint=policy_fingerprint(policies[0]),
                names=[policies[0].name],
            )
    except (TypeError, ValueError) as error:
        raise _Exit(EXIT_USAGE, f"accessgate sign: {error}") from None
    try:
        with open(output, mode, encoding="utf-8", newline="\n") as handle:
            handle.write(document + "\n")
    except FileExistsError:
        raise _Exit(
            EXIT_USAGE, f"{output}: already exists. Pass --force to overwrite it."
        ) from None
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise _Exit(EXIT_USAGE, f"{output}: could not be written: {reason}.") from None
    streams.out(f"{output}: {kind} written")
    for line in lines:
        streams.out(line)
    return EXIT_OK


def _verify(args: argparse.Namespace, streams: _Streams) -> int:
    name: str = args.file
    shown = _display(name)
    text = _read_text(name, streams, limit=MAX_SIGNED_FILE_BYTES)
    envelope = _parse_json(name, text)
    # The version is unsigned, so it only chooses which check runs: each loader
    # then accepts nothing but its own version, under the signature.
    version = envelope.get("envelope_version") if isinstance(envelope, dict) else None
    if version == SIGNED_POLICY_SET_ENVELOPE_VERSION:
        is_set = True
    elif version == SIGNED_POLICY_ENVELOPE_VERSION:
        is_set = False
    else:
        raise _Exit(EXIT_FAILED, f"{shown}: is not a signed policy or a signed policy set.")
    if is_set and args.minimum_sequence is None:
        raise _Exit(
            EXIT_USAGE,
            "accessgate verify: a signed policy set needs --minimum-sequence N, the sequence "
            "of the release you last accepted (0 before the first). Without it an older "
            "release could be put back.",
        )
    if not is_set and (args.minimum_sequence is not None or args.audience is not None):
        # A single signed policy must not pass where a release was asked for.
        raise _Exit(
            EXIT_FAILED,
            f"{shown}: is a single signed policy, which has no sequence or audience to "
            "check. --minimum-sequence and --audience need a signed policy set.",
        )
    verifier = _load_verifier(args.public_key, args.key_id, streams)
    algorithms = {ED25519_ALGORITHM}
    key_ids = {cast(str, args.key_id)}
    try:
        if is_set:
            release = loads_signed_policy_set(
                text,
                verifier,
                minimum_sequence=args.minimum_sequence,
                audience=args.audience,
                algorithms=algorithms,
                key_ids=key_ids,
            )
            kind = "signed policy set"
            lines = _describe_signed(
                key_id=release.key_id,
                fingerprint=release.fingerprint,
                names=[policy.name for policy in release.policies],
                release=(
                    release.sequence,
                    release.issued_at,
                    release.expires_at,
                    release.audience,
                ),
            )
        else:
            policy = loads_signed_policy(text, verifier, algorithms=algorithms, key_ids=key_ids)
            kind = "signed policy"
            lines = _describe_signed(
                key_id=args.key_id,
                fingerprint=policy_fingerprint(policy),
                names=[policy.name],
            )
    except PolicySchemaError as error:
        raise _Exit(EXIT_FAILED, f"{shown}: {error}") from None
    except (TypeError, ValueError) as error:
        raise _Exit(EXIT_USAGE, f"accessgate verify: {error}") from None
    streams.out(f"{shown}: {kind} verified")
    for line in lines:
        streams.out(line)
    return EXIT_OK


_SCHEMA_FILES = {
    "policy": "abac-policy-v1.json",
    "policy-file": "abac-policy-file-v1.json",
    "cases": "policy-cases-v1.json",
    "request-schema": "request-schema-v1.json",
}


def _schema(args: argparse.Namespace, streams: _Streams) -> int:
    name = _SCHEMA_FILES[args.kind]
    text = files("access_gate").joinpath(f"schema/{name}").read_text(encoding="utf-8")
    streams.stdout.write(text if text.endswith("\n") else text + "\n")
    return EXIT_OK


# --- the parser ----------------------------------------------------------------------------


def _key_id(value: str) -> str:
    if len(value) > _MAX_KEY_ID_CHARS or _KEY_ID.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            "a key id starts with a letter or digit and holds only letters, digits "
            "and . _ : / + @ -"
        )
    return value


def _percent(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        number = -1.0
    if not 0 <= number <= 100:  # also refuses nan
        raise argparse.ArgumentTypeError("must be a number from 0 to 100")
    return number


def _non_negative_integer(value: str) -> int:
    try:
        number = int(value, 10)
    except ValueError:
        number = -1
    if not 0 <= number <= _MAX_SAFE_INTEGER:
        raise argparse.ArgumentTypeError("must be a whole number, 0 or more")
    return number


def _positive_integer(value: str) -> int:
    number = _non_negative_integer(value)
    if number == 0:
        raise argparse.ArgumentTypeError("must be a whole number, 1 or more")
    return number


_Handler = Callable[[argparse.Namespace, _Streams], int]

_EPILOG = """\
exit status:
  0  success
  1  the check failed: an invalid policy, a lint finding, a failing test case,
     a difference `diff --fail-on` names, an invariant that is not proved, or a
     signature or release that does not verify
  2  a usage error, or input that could not be read

A policy FILE holds one access_gate.policy.v1 object or a JSON array of them.
A FILE named - is read from standard input.
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="accessgate",
        description="Check, test, compare, explain, sign and verify AccessGate policy files.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"accessgate {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)

    def command(
        name: str, handler: _Handler, summary: str, detail: str = ""
    ) -> argparse.ArgumentParser:
        sub = commands.add_parser(
            name,
            help=summary,
            description=f"{summary}\n\n{detail}".strip(),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        sub.set_defaults(handler=handler)
        return sub

    def request_schema(sub: argparse.ArgumentParser, use: str) -> None:
        sub.add_argument("--request-schema", metavar="FILE", help=use)

    validate = command(
        "validate",
        _validate,
        "Check that every policy in the files is valid.",
        "Prints one line for each valid file. Every problem is reported, not only the first.",
    )
    validate.add_argument("files", nargs="+", metavar="FILE", help="a policy file")

    lint = command(
        "lint",
        _lint,
        "Report mistakes in the policies that hold for every request.",
        "Give every policy file of the set: the policies are also compared with each\n"
        "other, assuming the default deny-overrides strategy. A finding is something\n"
        "true of every request, such as a condition that can never match, a path\n"
        "that can never resolve, or a grant another policy always overrides.\n"
        "A warning is something that cannot do what it was written to do, and makes\n"
        "the exit status 1. A note is a choice to review, and does so only with\n"
        "--strict. No finding does not mean the policies are right: test them too.\n\n"
        "Any attribute name is valid in a policy, so a misspelled one is found only\n"
        "with --request-schema. The same file finds roles, actions and values that\n"
        "do not exist, and comparisons between values that are never equal.\n\n"
        "codes:\n"
        + "\n".join(
            f"  {code}{' (note)' if code in LINT_NOTES else ''}\n      {text}"
            for code, text in LINT_CODES.items()
        ),
    )
    lint.add_argument("files", nargs="+", metavar="FILE", help="a policy file")
    lint.add_argument(
        "--ignore",
        action="append",
        default=[],
        type=_lint_code,
        metavar="CODE",
        help="do not report this code (may be repeated)",
    )
    lint.add_argument(
        "--strict", action="store_true", help="exit with 1 for a note as well as a warning"
    )
    request_schema(
        lint, "the roles, attributes, resource kinds and actions there are, to check names against"
    )
    lint_format = lint.add_mutually_exclusive_group()
    lint_format.add_argument("--json", action="store_true", help="print a JSON object")
    lint_format.add_argument(
        "--sarif",
        action="store_true",
        help="print a SARIF 2.1.0 log, for code scanning (the exit status is unchanged)",
    )

    proving = command(
        "prove",
        _prove,
        "Prove that a rule holds for every request, or show the request that breaks it.",
        "Give every policy file of the set. Each invariant in the invariants file names\n"
        "the decision every request it applies to must get:\n\n"
        '  {"schema_version": "access_gate.invariants.v1", "invariants": [\n'
        '    {"name": "only admins delete", "actions": ["document:delete"],\n'
        '     "when": {"type": "not", "condition": {"type": "comparison",\n'
        '       "operator": "contains", "left": {"source": "subject", "path": "roles"},\n'
        '       "right": {"value": "admin"}}},\n'
        '     "expect": "deny"}]}\n\n'
        "An invariant is proved (no request can break it), violated (a request that\n"
        "breaks it is printed), or unknown (none was found, but the policies hold\n"
        "something that is not worked out for every request). The exit status is 1\n"
        "when one is violated or unknown. The default deny-overrides strategy is\n"
        "assumed.",
    )
    proving.add_argument("files", nargs="+", metavar="FILE", help="a policy file")
    proving.add_argument(
        "--invariants", required=True, metavar="FILE", help="the invariants to prove"
    )
    proving.add_argument(
        "--max-requests",
        type=_positive_integer,
        default=DEFAULT_MAX_REQUESTS,
        metavar="N",
        help=f"the most cases to look at for one invariant (default {DEFAULT_MAX_REQUESTS}); "
        "an invariant that needs more is unknown",
    )
    proving.add_argument(
        "--allow-unknown",
        action="store_true",
        help="do not fail for an invariant that could be neither proved nor broken",
    )
    proving.add_argument(
        "--strict",
        action="store_true",
        help="also fail for an invariant that is proved only because it applies to no request",
    )
    request_schema(
        proving,
        "prove only for requests that conform to this schema; true of your application only if "
        "a RequestSchemaPolicy denies the others",
    )
    proving.add_argument("--json", action="store_true", help="print a JSON object")

    fingerprint = command(
        "fingerprint",
        _fingerprint,
        "Print the fingerprint of the policy set and of each policy.",
        "The policy set fingerprint covers the policies in the order given, because\n"
        "order can change which policy a decision names.",
    )
    fingerprint.add_argument("files", nargs="+", metavar="FILE", help="a policy file")
    fingerprint.add_argument("--json", action="store_true", help="print a JSON object")

    test = command(
        "test",
        _test,
        "Run a table of test cases against the policies.",
        'CASES.json holds {"cases": [...]} or an array of cases. A case is\n'
        '  {"name"?: str, "subject": {"identifier": str, "authenticated"?: bool,\n'
        '   "roles"?: [str], "attributes"?: {}}, "action": str,\n'
        '   "resource"?: {"kind": str, "identifier"?: str, "attributes"?: {}},\n'
        '   "context"?: {}, "action_attributes"?: {},\n'
        '   "expect": "allow" | "deny", "policy"?: str}\n'
        "where policy names the policy that must decide the case. An unknown field\n"
        "is an error.",
    )
    test.add_argument(
        "--policies", nargs="+", required=True, metavar="FILE", help="the policy files"
    )
    test.add_argument("--cases", required=True, metavar="CASES.json", help="the test cases")
    test.add_argument(
        "--require-exercised",
        action="store_true",
        help="also fail when no case made a policy allow or deny",
    )
    test.add_argument(
        "--coverage",
        action="store_true",
        help="also report the conditions no case made true, or no case made false",
    )
    test.add_argument(
        "--min-coverage",
        type=_percent,
        metavar="PERCENT",
        help="report coverage, and fail when it is below PERCENT (0 to 100)",
    )
    request_schema(test, "also fail a case whose request does not conform to this schema")
    test_format = test.add_mutually_exclusive_group()
    test_format.add_argument("--json", action="store_true", help="print a JSON object")
    test_format.add_argument(
        "--junit",
        action="store_true",
        help="print a JUnit XML report, one test for each case (the exit status is unchanged)",
    )

    diff = command(
        "diff",
        _diff,
        "Show what a change to the policies does: to every request, or to your cases.",
        "Without --cases, compares the two sets for every request: for each action,\n"
        "whether the new policies are equivalent to the old ones, wider (they allow a\n"
        "request the old ones deny), narrower or incomparable, with a real request\n"
        "for each difference. Policies that are not worked out for every request\n"
        "make an answer uncertain, which is said and never passed as equivalent.\n\n"
        "With --cases, decides every case with the old policies and with the new\n"
        "ones, and prints the cases they decide differently: newly allowed (the\n"
        "change widens access), newly denied (someone loses access), or decided by\n"
        "another policy. Cases that are decided alike do not show that the two sets\n"
        "are equivalent; add --exact for that. What a case expects is not looked at;\n"
        "`accessgate test` does that. The policies added, removed and changed are\n"
        "listed either way.\n\n"
        "The exit status is 0 whatever differs, unless --fail-on is given.\n\n"
        "To compare with the policies on a branch:\n"
        "  git show main:policies.json > old.json\n"
        "  accessgate diff --old old.json --new policies.json --cases cases.json",
    )
    diff.add_argument(
        "--old", nargs="+", required=True, metavar="FILE", help="the policy files in use"
    )
    diff.add_argument(
        "--new", nargs="+", required=True, metavar="FILE", help="the proposed policy files"
    )
    diff.add_argument(
        "--cases", metavar="CASES.json", help="the test cases, as for `accessgate test`"
    )
    diff.add_argument(
        "--fail-on",
        choices=("widened", "changed"),
        help="exit with 1 when a request is newly allowed (widened), or when one is "
        "newly allowed or newly denied (changed); in the comparison of every request, "
        "also when that could not be ruled out",
    )
    diff.add_argument(
        "--exact",
        action="store_true",
        help="with --cases, also compare the two sets for every request",
    )
    diff.add_argument(
        "--max-requests",
        type=_positive_integer,
        default=DEFAULT_MAX_REQUESTS,
        metavar="N",
        help=f"the most cases to look at for one action (default {DEFAULT_MAX_REQUESTS})",
    )
    diff.add_argument(
        "--allow-unknown",
        action="store_true",
        help="with --fail-on, do not fail for a difference that could not be ruled out",
    )
    request_schema(diff, "compare the two sets only for requests that conform to this schema")
    diff.add_argument("--json", action="store_true", help="print a JSON object")

    explain = command(
        "explain",
        _explain,
        "Show the decision for one request and what every policy did.",
        "REQUEST.json holds one request: subject, action, and optionally resource,\n"
        "context and action_attributes, as in a test case. The exit status is 0\n"
        "whether the request is allowed or denied: this is a diagnostic.",
    )
    explain.add_argument(
        "--policies", nargs="+", required=True, metavar="FILE", help="the policy files"
    )
    explain.add_argument("--request", required=True, metavar="REQUEST.json", help="the request")
    request_schema(explain, "also list how the request differs from this schema")
    explain.add_argument("--json", action="store_true", help="print a JSON object")

    sign = command(
        "sign",
        _sign,
        "Sign one policy, or a policy set, with an Ed25519 private key.",
        "With one policy and no --set, writes a signed policy. With --set, writes all\n"
        "the policies as one numbered release that readers can refuse when it is\n"
        "older than the one they last accepted.\n\n"
        "The key is read from an unencrypted PEM file and is never printed. Create\n"
        "one with: openssl genpkey -algorithm ed25519 -out KEY.pem",
    )
    sign.add_argument(
        "--private-key", required=True, metavar="KEY.pem", help="the Ed25519 private key file"
    )
    sign.add_argument(
        "--key-id", required=True, type=_key_id, metavar="ID", help="the name readers pin"
    )
    sign.add_argument("--output", required=True, metavar="OUT", help="the file to write")
    sign.add_argument("--force", action="store_true", help="overwrite OUT when it exists")
    sign.add_argument("--set", action="store_true", help="sign a policy set release")
    sign.add_argument(
        "--sequence",
        type=_non_negative_integer,
        metavar="N",
        help="the release number of the set; it must grow with every release",
    )
    sign.add_argument(
        "--expires-in",
        type=_positive_integer,
        metavar="SECONDS",
        help="how long readers may trust the set from now",
    )
    sign.add_argument("--audience", metavar="NAME", help="the deployment the set is for")
    sign.add_argument("files", nargs="+", metavar="POLICYFILE", help="a policy file")

    verify = command(
        "verify",
        _verify,
        "Verify a signed policy or a signed policy set with an Ed25519 public key.",
        "Only the algorithm ed25519 and the key id given are accepted. A policy set\n"
        "needs --minimum-sequence: the sequence of the release you last accepted, or\n"
        "0 before the first.\n\n"
        "Get the public key with: openssl pkey -in KEY.pem -pubout -out PUB.pem",
    )
    verify.add_argument(
        "--public-key", required=True, metavar="PUB.pem", help="the Ed25519 public key file"
    )
    verify.add_argument(
        "--key-id", required=True, type=_key_id, metavar="ID", help="the only key id accepted"
    )
    verify.add_argument(
        "--minimum-sequence",
        type=_non_negative_integer,
        metavar="N",
        help="refuse a policy set with a lower sequence",
    )
    verify.add_argument(
        "--audience", metavar="NAME", help="the audience the policy set must be signed for"
    )
    verify.add_argument("file", metavar="FILE", help="the signed file")

    schema = command(
        "schema",
        _schema,
        "Print a JSON Schema, for an editor to complete and check your files.",
        "policy is one policy object. policy-file is what the other commands read: one\n"
        "policy or an array of them. cases is the file for `accessgate test --cases`.\n"
        "request-schema is the file for --request-schema.",
    )
    schema.add_argument(
        "kind",
        nargs="?",
        default="policy",
        choices=sorted(_SCHEMA_FILES),
        help="which schema to print (default: policy)",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the ``accessgate`` command and return its exit status."""

    streams = _Streams(
        sys.stdin if stdin is None else stdin,
        sys.stdout if stdout is None else stdout,
        sys.stderr if stderr is None else stderr,
    )
    parser = _build_parser()
    try:
        # argparse writes help and usage errors to the process streams.
        with redirect_stdout(streams.stdout), redirect_stderr(streams.stderr):
            args = parser.parse_args(argv)
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else EXIT_USAGE
    handler = cast("_Handler", args.handler)
    try:
        return handler(args, streams)
    except _Exit as failure:
        for message in failure.messages:
            streams.err(message)
        return failure.status


if __name__ == "__main__":
    raise SystemExit(main())

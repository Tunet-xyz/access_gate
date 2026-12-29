"""Dependency-free JSON-RPC stdio MCP server for AccessGate."""

from __future__ import annotations

import io
import json
import math
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

from ..abac import (
    AttributePolicy,
    OperatorRegistry,
    PolicySchemaError,
    load_policy_schema,
    loads_policy,
)
from ..analysis import lint_policies
from ..engine import AuthorizationEngine
from ..integrity import (
    HYBRID_SIGNATURE_SEPARATOR,
    SIGNED_POLICY_ENVELOPE_VERSION,
    SIGNED_POLICY_SET_ENVELOPE_VERSION,
    policy_fingerprint,
    policy_set_fingerprint,
)
from ..proofs import INVARIANT_SCHEMA_VERSION, InvariantError, invariants_from_dict, prove
from ..request_schema import RequestSchema, RequestSchemaError
from ..types import AuthorizationRequest, Resource, Subject

PROTOCOL_VERSION = "2025-06-18"
CONTRACT_PATH = Path(__file__).with_name("agent-contract.json")
MAX_MESSAGE_CHARS = 1_100_000
MAX_JSON_NUMBER_CHARS = 256
MAX_ERROR_DETAIL_CHARS = 200
MAX_TOOL_POLICIES = 16
MAX_TOOL_REQUESTS = 32
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
JSON_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "array": (list,),
    "object": (dict,),
    "boolean": (bool,),
    "integer": (int,),
    "number": (int, float),
}


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _reject_duplicate_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"Duplicate JSON object key: {key}")
        value[key] = item
    return value


def _parse_json_integer(value: str) -> int:
    if len(value) > MAX_JSON_NUMBER_CHARS:
        raise ValueError("JSON integer exceeds the digit limit.")
    return int(value)


def _parse_json_float(value: str) -> float:
    if len(value) > MAX_JSON_NUMBER_CHARS:
        raise ValueError("JSON number exceeds the digit limit.")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON numbers must be finite.")
    return number


def parse_message(document: str) -> object:
    """Parse one bounded, unambiguous JSON-RPC message."""

    if not isinstance(document, str):
        raise TypeError("MCP messages must be strings.")
    if len(document) > MAX_MESSAGE_CHARS:
        raise ValueError("MCP message exceeds the size limit.")
    try:
        document.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError("MCP messages must be valid UTF-8.") from error
    return json.loads(
        document,
        parse_constant=_reject_json_constant,
        parse_float=_parse_json_float,
        parse_int=_parse_json_integer,
        object_pairs_hook=_reject_duplicate_json_object,
    )


def load_contract() -> dict[str, Any]:
    with CONTRACT_PATH.open("r", encoding="utf-8") as handle:
        return cast(dict[str, Any], json.load(handle))


def compact_json(value: Any) -> str:
    # ASCII output is valid UTF-8 under any locale and keeps lone surrogates as escapes.
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def pretty_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2)


def write_message(message: dict[str, Any]) -> None:
    try:
        document = compact_json(message)
    except (RecursionError, TypeError, ValueError):
        request_id = message.get("id")
        if isinstance(request_id, bool) or not isinstance(request_id, str | int):
            request_id = None
        document = compact_json(error(request_id, -32603, "Internal error"))
    sys.stdout.write(document + "\n")
    sys.stdout.flush()


def result(request_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": payload}


def error(request_id: Any, code: int, message: str, data: Any | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        body["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": body}


def list_resources(contract: dict[str, Any]) -> dict[str, Any]:
    offering_id = contract["offering"]["id"]
    resources = [
        {
            "uri": f"opensource://{offering_id}/agent-contract",
            "name": "agent-contract",
            "title": "Full Agent Contract",
            "description": "The complete public MCP operating contract for AccessGate.",
            "mimeType": "application/json",
        },
        {
            "uri": f"opensource://{offering_id}/policy-schema",
            "name": "policy-schema",
            "title": "ABAC Policy JSON Schema",
            "description": "The packaged access_gate.policy.v1 JSON Schema.",
            "mimeType": "application/schema+json",
        },
    ]
    for resource in contract.get("resources", []):
        resources.append(
            {
                "uri": resource["uri"],
                "name": resource.get("name", resource["uri"].rsplit("/", 1)[-1]),
                "title": resource.get("title", resource.get("name", resource["uri"])),
                "description": resource.get("description", ""),
                "mimeType": resource.get("mimeType", "application/json"),
            }
        )
    return {"resources": resources}


def read_resource(contract: dict[str, Any], uri: str) -> dict[str, Any]:
    offering_id = contract["offering"]["id"]
    if uri == f"opensource://{offering_id}/agent-contract":
        text = pretty_json(contract)
        mime_type = "application/json"
    elif uri == f"opensource://{offering_id}/policy-schema":
        text = pretty_json(load_policy_schema())
        mime_type = "application/schema+json"
    else:
        for resource in contract.get("resources", []):
            if resource.get("uri") == uri:
                value = resource.get("content", resource.get("data", resource))
                text = value if isinstance(value, str) else pretty_json(value)
                mime_type = resource.get("mimeType", "application/json")
                break
        else:
            raise KeyError(uri)
    return {"contents": [{"uri": uri, "mimeType": mime_type, "text": text}]}


def list_tools(contract: dict[str, Any]) -> dict[str, Any]:
    return {
        "tools": [
            {
                "name": tool["name"],
                "title": tool.get("title", tool["name"].replace("_", " ").title()),
                "description": tool.get("description", ""),
                "inputSchema": tool.get("inputSchema", {"type": "object", "properties": {}}),
                **({"outputSchema": tool["outputSchema"]} if "outputSchema" in tool else {}),
                "annotations": tool.get("annotations", {}),
            }
            for tool in contract.get("tools", [])
        ]
    }


def _shorten(value: object) -> str:
    text = str(value)
    if len(text) > MAX_ERROR_DETAIL_CHARS:
        return text[:MAX_ERROR_DETAIL_CHARS] + "..."
    return text


def _matches_schema(value: Any, schema: Mapping[str, Any], where: str) -> bool:
    try:
        _check_value(value, schema, where)
    except (TypeError, ValueError):
        return False
    return True


def _check_value(value: Any, schema: Mapping[str, Any], where: str) -> None:
    """Check *value* against the JSON Schema keywords the contract uses."""

    expected = schema.get("type")
    if expected in JSON_TYPES:
        is_bool = isinstance(value, bool)
        if not isinstance(value, JSON_TYPES[expected]) or (is_bool and expected != "boolean"):
            raise TypeError(f"{where} must be of type {expected}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{where} must be one of {', '.join(map(str, schema['enum']))}")
    if expected == "array" and isinstance(schema.get("items"), Mapping):
        for index, item in enumerate(value):
            _check_value(item, schema["items"], f"{where}[{index}]")
    if "oneOf" in schema:
        matches = sum(_matches_schema(value, option, where) for option in schema["oneOf"])
        if matches != 1:
            raise TypeError(f"{where} must match exactly one schema in oneOf")


def check_tool_arguments(tool: Mapping[str, Any], arguments: Mapping[str, Any]) -> None:
    """Enforce a tool's inputSchema: required arguments, types, enums and oneOf."""

    schema = tool.get("inputSchema", {})
    missing = [name for name in schema.get("required", []) if name not in arguments]
    if missing:
        raise ValueError(f"missing required arguments: {', '.join(missing)}")
    for name, spec in schema.get("properties", {}).items():
        if name in arguments:
            _check_value(arguments[name], spec, f"argument {name}")


def render_prompt(prompt: Mapping[str, Any], arguments: Mapping[str, Any]) -> str:
    """Fill the template in one pass, so argument values are never substituted again."""

    declared = {argument["name"]: argument for argument in prompt.get("arguments", [])}
    unknown = [name for name in arguments if name not in declared]
    if unknown:
        raise ValueError(f"unknown prompt arguments: {_shorten(', '.join(unknown))}")
    missing = [
        name
        for name, argument in declared.items()
        if argument.get("required") and name not in arguments
    ]
    if missing:
        raise ValueError(f"missing required prompt arguments: {', '.join(missing)}")
    for name, value in arguments.items():
        if not isinstance(value, str):
            raise TypeError(f"prompt argument {name} must be a string")
    return PLACEHOLDER.sub(
        lambda match: arguments.get(match.group(1), match.group(0)),
        prompt.get("template", ""),
    )


def _validation_result(arguments: dict[str, Any]) -> dict[str, Any]:
    policy_value = arguments.get("policy")
    try:
        if isinstance(policy_value, str):
            policy = loads_policy(policy_value)
        elif isinstance(policy_value, Mapping):
            policy = AttributePolicy.from_dict(cast(Mapping[str, object], policy_value))
        else:
            raise PolicySchemaError("policy must be a JSON object or JSON string.")
    except PolicySchemaError as validation_error:
        message = str(validation_error)
        return {
            "content": [{"type": "text", "text": f"Policy validation failed: {message}"}],
            "structuredContent": {"valid": False, "errors": [message]},
            "isError": True,
        }
    return {
        "content": [{"type": "text", "text": "Policy is valid for access_gate.policy.v1."}],
        "structuredContent": {"valid": True, "policy": policy.to_dict(), "errors": []},
        "isError": False,
    }


def _tool_error(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "structuredContent": {"errors": [message]},
        "isError": True,
    }


def _tool_policies(arguments: Mapping[str, Any]) -> tuple[AttributePolicy, ...]:
    """Parse the ``policies`` argument: one to sixteen v1 objects or JSON strings."""

    values = arguments.get("policies")
    if not isinstance(values, list) or not 0 < len(values) <= MAX_TOOL_POLICIES:
        raise PolicySchemaError(
            f"policies must be a list of 1 to {MAX_TOOL_POLICIES} policy documents."
        )
    policies = []
    for index, value in enumerate(values):
        try:
            if isinstance(value, str):
                policies.append(loads_policy(value))
            elif isinstance(value, Mapping):
                policies.append(AttributePolicy.from_dict(cast(Mapping[str, object], value)))
            else:
                raise PolicySchemaError("a policy must be a JSON object or JSON string.")
        except PolicySchemaError as error:
            raise PolicySchemaError(f"policies[{index}]: {error}") from error
    return tuple(policies)


def _tool_request_schema(arguments: Mapping[str, Any]) -> RequestSchema | None:
    """Parse the optional ``request_schema`` argument: an object or a JSON string."""

    value = arguments.get("request_schema")
    if value is None:
        return None
    try:
        if isinstance(value, str):
            return RequestSchema.loads(value)
        return RequestSchema(cast(Mapping[str, object], value))
    except RequestSchemaError as error:
        raise RequestSchemaError(f"request_schema: {error}") from error


def _optional_mapping(value: object, where: str) -> Mapping[str, object]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise TypeError(f"{where} must be an object.")
    return cast(Mapping[str, object], value)


def _tool_request(value: object, where: str) -> tuple[AuthorizationRequest, str | None]:
    """Build one synthetic request, and the effect the caller expects for it."""

    if not isinstance(value, Mapping):
        raise TypeError(f"{where} must be an object.")
    unknown = set(value) - {
        "subject", "action", "resource", "context", "action_attributes", "expect",
    }
    if unknown:
        raise ValueError(f"{where} has unknown fields: {_shorten(', '.join(sorted(unknown)))}")
    raw_subject = value.get("subject")
    if not isinstance(raw_subject, Mapping):
        raise TypeError(f"{where}.subject must be an object.")
    roles = raw_subject.get("roles", [])
    if not isinstance(roles, list):
        raise TypeError(f"{where}.subject.roles must be a list of role names.")
    subject = Subject(
        cast(str, raw_subject.get("identifier", "")),
        authenticated=cast(bool, raw_subject.get("authenticated", True)),
        roles=frozenset(roles),
        attributes=_optional_mapping(raw_subject.get("attributes"), f"{where}.subject.attributes"),
    )
    raw_resource = value.get("resource")
    resource = None
    if raw_resource is not None:
        if not isinstance(raw_resource, Mapping):
            raise TypeError(f"{where}.resource must be an object.")
        resource = Resource(
            cast(str, raw_resource.get("kind", "")),
            cast("str | None", raw_resource.get("identifier")),
            _optional_mapping(raw_resource.get("attributes"), f"{where}.resource.attributes"),
        )
    expect = value.get("expect")
    if expect is not None and expect not in ("allow", "deny"):
        raise ValueError(f"{where}.expect must be 'allow' or 'deny'.")
    request = AuthorizationRequest(
        subject,
        cast(str, value.get("action", "")),
        resource,
        context=_optional_mapping(value.get("context"), f"{where}.context"),
        action_attributes=_optional_mapping(
            value.get("action_attributes"), f"{where}.action_attributes"
        ),
    )
    return request, cast("str | None", expect)


def _evaluation_result(arguments: dict[str, Any]) -> dict[str, Any]:
    """Decide synthetic requests against declarative policies, default deny."""

    requests = arguments.get("requests")
    try:
        policies = _tool_policies(arguments)
        if not isinstance(requests, list) or not 0 < len(requests) <= MAX_TOOL_REQUESTS:
            raise ValueError(f"requests must be a list of 1 to {MAX_TOOL_REQUESTS} requests.")
        prepared = [
            _tool_request(value, f"requests[{index}]") for index, value in enumerate(requests)
        ]
        schema = _tool_request_schema(arguments)
        engine = AuthorizationEngine(policies, policy_set_id=policy_set_fingerprint(policies))
    except (PolicySchemaError, TypeError, ValueError) as error:
        return _tool_error(f"Policy evaluation was not run: {_shorten(error)}")
    results: list[dict[str, Any]] = []
    for request, expect in prepared:
        trace = engine.explain(request)
        decision = trace.decision
        effect = "allow" if decision.allowed else "deny"
        results.append(
            {
                "action": request.action,
                "effect": effect,
                "reason": decision.reason,
                "policy": decision.policy,
                # Every policy's part, so a default deny shows which rules abstained.
                "steps": [
                    {"policy": step.policy, "outcome": step.outcome.value, "reason": step.reason}
                    for step in trace.steps
                ],
                "expected": expect,
                "matchesExpectation": None if expect is None else expect == effect,
            }
        )
        if schema is not None:
            results[-1]["requestSchemaViolations"] = [
                violation.to_dict() for violation in schema.violations(request)
            ]
    mismatches = sum(1 for item in results if item["matchesExpectation"] is False)
    unlike = [index for index, item in enumerate(results) if item.get("requestSchemaViolations")]
    allowed = sum(1 for item in results if item["effect"] == "allow")
    text = (
        f"Evaluated {len(results)} synthetic request(s) against {len(policies)} policy(ies): "
        f"{allowed} allowed, {len(results) - allowed} denied"
        + (f", {mismatches} not as expected." if mismatches else ".")
        + " Default deny applies. This shows what the policies decide for these inputs; it "
        "does not show that the application supplies such inputs."
        + (
            " Not requests as the request schema declares them: "
            + ", ".join(f"requests[{index}]" for index in unlike)
            + " (see requestSchemaViolations)."
            if unlike
            else ""
        )
    )
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": {
            "policySetFingerprint": engine.policy_set_id,
            "results": results,
            "allMatchExpectations": mismatches == 0,
            "errors": [],
        },
        "isError": False,
    }


def _fingerprint_result(arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        policies = _tool_policies(arguments)
        set_fingerprint = policy_set_fingerprint(policies)
    except PolicySchemaError as error:
        return _tool_error(f"Fingerprinting failed: {_shorten(error)}")
    return {
        "content": [
            {
                "type": "text",
                "text": f"Policy set fingerprint (order matters): {set_fingerprint}",
            }
        ],
        "structuredContent": {
            "policySetFingerprint": set_fingerprint,
            "policies": [
                {"name": policy.name, "fingerprint": policy_fingerprint(policy)}
                for policy in policies
            ],
            "errors": [],
        },
        "isError": False,
    }


def _lint_result(arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        policies = _tool_policies(arguments)
        schema = _tool_request_schema(arguments)
    except (PolicySchemaError, RequestSchemaError) as error:
        return _tool_error(f"Lint failed: {_shorten(error)}")
    findings = [finding.to_dict() for finding in lint_policies(policies, schema=schema)]
    warnings = sum(finding["severity"] == "warning" for finding in findings)
    lines = [
        f"{len(policies)} policy(ies) checked: {warnings} warning(s), "
        f"{len(findings) - warnings} note(s). A warning cannot do what it was written "
        "to do; a note is a choice to review. No finding does not mean the policies "
        "are right: test them too."
        + (
            " Without request_schema, a misspelled attribute, role or action is not found."
            if schema is None
            else ""
        )
    ]
    lines.extend(
        f"- {_shorten(finding['policy'])}: {finding['severity']}: {finding['code']}: "
        f"{_shorten(finding['message'])}"
        for finding in findings
    )
    return {
        "content": [{"type": "text", "text": "\n".join(lines)}],
        "structuredContent": {"ok": not warnings, "findings": findings, "errors": []},
        "isError": False,
    }


#: The most invariants one prove_invariants call reads, and the most cases it
#: checks for each: enough for a policy set a tool call can hold, and bounded.
MAX_TOOL_INVARIANTS = 16
MAX_TOOL_PROOF_REQUESTS = 10_000


def _prove_result(arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        policies = _tool_policies(arguments)
        schema = _tool_request_schema(arguments)
    except (PolicySchemaError, RequestSchemaError) as error:
        return _tool_error(f"Proof failed: {_shorten(error)}")
    items = arguments.get("invariants")
    if not isinstance(items, list) or not 0 < len(items) <= MAX_TOOL_INVARIANTS:
        return _tool_error(
            f"Proof failed: invariants must be a list of 1 to {MAX_TOOL_INVARIANTS} invariants."
        )
    try:
        invariants = invariants_from_dict(
            {"schema_version": INVARIANT_SCHEMA_VERSION, "invariants": items}
        )
    except InvariantError as error:
        return _tool_error(f"Proof failed: {_shorten(error)}")
    report = prove(
        AuthorizationEngine(policies),
        invariants,
        max_requests=MAX_TOOL_PROOF_REQUESTS,
        schema=schema,
    )
    lines = [
        f"{len(invariants)} invariant(s) over {len(policies)} policy(ies): "
        f"{sum(result.proved for result in report.results)} proved, "
        f"{len(report.violated)} violated, {len(report.unknown)} unknown. Proved means no "
        "request can break it; violated comes with a request that does; unknown means "
        "none was found but nothing is claimed."
        + (
            ""
            if schema is None
            else " Requests that do not conform to request_schema are left out: that is true of "
            "an application only if a RequestSchemaPolicy denies them."
        )
    ]
    for result in report.results:
        note = " (it applies to no request at all)" if result.vacuous else ""
        lines.append(f"- {_shorten(result.invariant.name)}: {result.status}{note}")
        lines.extend(f"  {_shorten(limit)}" for limit in result.limits)
    return {
        "content": [{"type": "text", "text": "\n".join(lines)}],
        "structuredContent": {**report.to_dict(), "errors": []},
        "isError": False,
    }


#: The schemas get_policy_schema returns, by the names `accessgate schema` has for them.
SCHEMA_FILES = {
    "policy": "abac-policy-v1.json",
    "policy-file": "abac-policy-file-v1.json",
    "cases": "policy-cases-v1.json",
    "request-schema": "request-schema-v1.json",
}


def _schema_result(arguments: dict[str, Any]) -> dict[str, Any]:
    path = CONTRACT_PATH.parents[1] / "schema" / SCHEMA_FILES[arguments.get("kind", "policy")]
    schema = json.loads(path.read_text(encoding="utf-8"))
    return {
        "content": [{"type": "text", "text": f"JSON Schema: {schema['title']}."}],
        "structuredContent": {"schema": schema},
        "isError": False,
    }


def _policy_names(value: object) -> list[str]:
    documents = value if isinstance(value, list) else [value]
    return [
        _shorten(document.get("name"))
        for document in documents
        if isinstance(document, Mapping) and isinstance(document.get("name"), str)
    ]


def _inspection_result(arguments: dict[str, Any]) -> dict[str, Any]:
    """Describe a signed envelope's declared fields. Nothing is verified."""

    document = arguments.get("document")
    try:
        envelope = parse_message(cast(str, document))
    except (TypeError, ValueError) as error:
        return _tool_error(f"The document is not a signed policy envelope: {_shorten(error)}")
    if not isinstance(envelope, Mapping):
        return _tool_error("The document is not a signed policy envelope: it is not an object.")
    version = envelope.get("envelope_version")
    kinds = {
        SIGNED_POLICY_ENVELOPE_VERSION: "policy",
        SIGNED_POLICY_SET_ENVELOPE_VERSION: "policy_set",
    }
    kind = kinds.get(version) if isinstance(version, str) else None
    if kind is None:
        return _tool_error("The document has no supported signed policy envelope_version.")
    algorithm = envelope.get("algorithm")
    key_id = envelope.get("key_id")
    algorithms = algorithm.split(HYBRID_SIGNATURE_SEPARATOR) if isinstance(algorithm, str) else []
    key_ids = key_id.split(HYBRID_SIGNATURE_SEPARATOR) if isinstance(key_id, str) else []
    signature = envelope.get("signature")
    notes = [
        "NOT VERIFIED: this tool holds no keys. Only loads_signed_policy() or "
        "loads_signed_policy_set() with your verifier can accept this document.",
        "Every field shown was written by whoever produced the document.",
    ]
    if kind == "policy":
        notes.append(
            "A single-policy envelope has no sequence or expiry: an older signed policy can "
            "be put back. Use a signed policy set where rollback matters."
        )
    if len(algorithms) < 2:
        notes.append(
            "One signature algorithm. If it is RSA, ECDSA or Ed25519, a large quantum "
            "computer could forge it; a hybrid signature adds a post-quantum algorithm."
        )
    structured: dict[str, Any] = {
        "verified": False,
        "kind": kind,
        "envelopeVersion": version,
        "canonicalization": _shorten(envelope.get("canonicalization")),
        "algorithm": _shorten(algorithm),
        "keyId": _shorten(key_id),
        "hybrid": len(algorithms) > 1,
        "components": [
            {"algorithm": _shorten(name), "keyId": _shorten(key)}
            for name, key in zip(algorithms, key_ids, strict=False)
        ],
        "signatureChars": len(signature) if isinstance(signature, str) else None,
        "policyNames": _policy_names(
            envelope.get("policies" if kind == "policy_set" else "policy")
        ),
        "notes": notes,
        "errors": [],
    }
    if kind == "policy_set":
        for field, key in (
            ("sequence", "sequence"),
            ("issued_at", "issuedAt"),
            ("expires_at", "expiresAt"),
            ("audience", "audience"),
        ):
            value = envelope.get(field)
            structured[key] = _shorten(value) if isinstance(value, str) else value
    return {
        "content": [
            {
                "type": "text",
                "text": f"Unverified signed {kind.replace('_', ' ')} envelope, algorithm "
                f"{structured['algorithm']}. {notes[0]}",
            }
        ],
        "structuredContent": structured,
        "isError": False,
    }


def _reference(contract: Mapping[str, Any]) -> Mapping[str, Any]:
    offering_id = contract["offering"]["id"]
    for resource in contract.get("resources", []):
        if resource.get("uri") == f"opensource://{offering_id}/reference":
            return cast(Mapping[str, Any], resource.get("data", {}))
    return {}


def _reference_result(contract: Mapping[str, Any], arguments: dict[str, Any]) -> dict[str, Any]:
    """Look up one topic, or one entry of it, in the contract's reference tables."""

    reference = _reference(contract)
    topic = arguments.get("topic")
    entries = reference.get(topic) if isinstance(topic, str) else None
    if not isinstance(entries, Mapping):
        raise ValueError(f"topic must be one of {', '.join(sorted(reference))}")
    name = arguments.get("name")
    if name is None:
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"{topic}: {', '.join(entries)}. Pass name for one entry.",
                }
            ],
            "structuredContent": {"topic": topic, "names": list(entries), "entries": entries},
            "isError": False,
        }
    entry = entries.get(name)
    if entry is None:
        return _tool_error(
            f"No {topic} entry named {_shorten(name)}. Known names: {', '.join(entries)}"
        )
    text = entry if isinstance(entry, str) else pretty_json(entry)
    if isinstance(entry, Mapping) and isinstance(entry.get("code"), str):
        text = f"{entry.get('summary', name)}\n\n{entry['code']}"
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": {"topic": topic, "name": name, "entry": entry},
        "isError": False,
    }


def call_tool(contract: dict[str, Any], name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    configured = next(
        (tool for tool in contract.get("tools", []) if tool.get("name") == name),
        None,
    )
    if configured is None:
        raise KeyError(name)
    check_tool_arguments(configured, arguments)
    if name == "validate_policy_document":
        return _validation_result(arguments)
    if name == "evaluate_policy":
        return _evaluation_result(arguments)
    if name == "fingerprint_policies":
        return _fingerprint_result(arguments)
    if name == "lint_policies":
        return _lint_result(arguments)
    if name == "prove_invariants":
        return _prove_result(arguments)
    if name == "inspect_signed_policy":
        return _inspection_result(arguments)
    if name == "get_reference":
        return _reference_result(contract, arguments)
    if name == "list_builtin_operators":
        names = OperatorRegistry().names
        return {
            "content": [
                {"type": "text", "text": "Built-in ABAC operators: " + ", ".join(names)}
            ],
            "structuredContent": {"operators": list(names)},
            "isError": False,
        }
    if name == "get_policy_schema":
        return _schema_result(arguments)

    structured = {
        "offering": contract["offering"],
        "tool": configured,
        "arguments": arguments,
        "executionMode": configured.get("executionMode", "contract"),
        "access": contract.get("publicAccess", {}),
        "security": contract.get("security", {}),
    }
    return {
        "content": [
            {
                "type": "text",
                "text": (
                    f"{configured.get('title', name)} is available for AccessGate.\n\n"
                    f"Purpose: {configured.get('description', '')}\n\n"
                    "Use the structured content to prepare a reviewed authorization design. "
                    "The tool returns this contract's guidance and your arguments; it does not "
                    "run AccessGate, draft a policy, or generate code."
                ),
            }
        ],
        "structuredContent": structured,
        "isError": False,
    }


def list_prompts(contract: dict[str, Any]) -> dict[str, Any]:
    return {
        "prompts": [
            {
                "name": prompt["name"],
                "title": prompt.get("title", prompt["name"].replace("_", " ").title()),
                "description": prompt.get("description", ""),
                "arguments": prompt.get("arguments", []),
            }
            for prompt in contract.get("prompts", [])
        ]
    }


def get_prompt(contract: dict[str, Any], name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    for prompt in contract.get("prompts", []):
        if prompt.get("name") == name:
            text = render_prompt(prompt, arguments)
            return {
                "description": prompt.get("description", ""),
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
    raise KeyError(name)


def handle(message: object, contract: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(message, Mapping):
        return error(None, -32600, "Invalid Request")

    is_notification = "id" not in message
    request_id = message.get("id")
    if not is_notification and (
        isinstance(request_id, bool) or not isinstance(request_id, str | int)
    ):
        return error(None, -32600, "Invalid Request")
    if message.get("jsonrpc") != "2.0":
        return None if is_notification else error(request_id, -32600, "Invalid Request")
    method = message.get("method")
    if not isinstance(method, str) or not method:
        return None if is_notification else error(request_id, -32600, "Invalid Request")
    raw_params = message.get("params", {})
    if raw_params is None:
        raw_params = {}
    if not isinstance(raw_params, Mapping):
        return None if is_notification else error(request_id, -32602, "Invalid params")
    params = cast(Mapping[str, Any], raw_params)

    response: dict[str, Any]
    try:
        if method == "initialize":
            response = result(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "resources": {"listChanged": False},
                        "tools": {"listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": contract["server"]["name"],
                        "title": contract["server"].get("title", "AccessGate"),
                        "version": contract["server"]["version"],
                    },
                    "instructions": contract.get("instructions", ""),
                },
            )
        elif method == "ping":
            response = result(request_id, {})
        elif method == "resources/list":
            response = result(request_id, list_resources(contract))
        elif method == "resources/read":
            uri = params["uri"]
            if not isinstance(uri, str):
                raise TypeError("uri must be a string")
            response = result(request_id, read_resource(contract, uri))
        elif method == "tools/list":
            response = result(request_id, list_tools(contract))
        elif method == "tools/call":
            name = params["name"]
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(name, str) or not isinstance(arguments, Mapping):
                raise TypeError("tool name and arguments have invalid types")
            response = result(
                request_id,
                call_tool(contract, name, dict(arguments)),
            )
        elif method == "prompts/list":
            response = result(request_id, list_prompts(contract))
        elif method == "prompts/get":
            name = params["name"]
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(name, str) or not isinstance(arguments, Mapping):
                raise TypeError("prompt name and arguments have invalid types")
            response = result(
                request_id,
                get_prompt(contract, name, dict(arguments)),
            )
        else:
            response = error(request_id, -32601, f"Method not found: {_shorten(method)}")
    except (KeyError, TypeError, ValueError) as request_error:
        response = error(
            request_id,
            -32602,
            f"Unknown or invalid parameter: {_shorten(request_error)}",
        )
    except Exception as internal_error:  # pragma: no cover - defensive protocol boundary
        response = error(
            request_id,
            -32603,
            "Internal error",
            {"detail": type(internal_error).__name__},
        )
    return None if is_notification else response


def main() -> None:
    contract = load_contract()
    if isinstance(sys.stdin, io.TextIOWrapper):
        # MCP stdio is UTF-8 whatever the locale; parse_message rejects undecodable bytes.
        sys.stdin.reconfigure(encoding="utf-8", errors="surrogateescape")
    while True:
        line = sys.stdin.readline(MAX_MESSAGE_CHARS + 1)
        if not line:
            break
        if len(line) > MAX_MESSAGE_CHARS:
            while line and not line.endswith("\n"):
                line = sys.stdin.readline(MAX_MESSAGE_CHARS + 1)
            write_message(error(None, -32700, "Message exceeds the size limit"))
            continue
        if not line.strip():
            continue
        try:
            message = parse_message(line)
        except (json.JSONDecodeError, RecursionError, TypeError, ValueError) as parse_error:
            write_message(error(None, -32700, "Parse error", {"detail": _shorten(parse_error)}))
            continue
        response = handle(message, contract)
        if response is not None:
            write_message(response)


if __name__ == "__main__":
    main()

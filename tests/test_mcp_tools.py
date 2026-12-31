"""The MCP tools that compute: evaluation, fingerprints, envelope inspection, reference."""

from __future__ import annotations

import ast
import hmac
import importlib
import importlib.util
import json
import logging
import re
import time
import warnings
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_docs_code import Example, misfits

import access_gate
from access_gate import (
    AttributePolicy,
    ContextAttribute,
    HybridPolicySigner,
    Not,
    dumps_policy,
    dumps_signed_policy,
    dumps_signed_policy_set,
    policy_fingerprint,
    policy_set_fingerprint,
)
from access_gate import policies as policies_module
from access_gate.mcp import server as mcp_server
from access_gate.mcp.server import call_tool, handle, load_contract, read_resource

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = load_contract()
REFERENCE = mcp_server._reference(CONTRACT)


@dataclass
class DemoSigner:
    key_id: str = "key-1"
    algorithm: str = "ed25519"

    def sign(self, payload: bytes) -> bytes:
        return hmac.digest(b"demo-only", payload, "sha256")


def policy(name: str = "trusted_device") -> AttributePolicy:
    return AttributePolicy(
        ContextAttribute("device.trusted").equals(True), actions={"document.read"}, name=name
    )


def request(action: str = "document.read", trusted: object = True, **extra: Any) -> dict[str, Any]:
    value: dict[str, Any] = {"subject": {"identifier": "user-1"}, "action": action, **extra}
    if trusted is not None:
        value["context"] = {"device": {"trusted": trusted}}
    return value


def evaluate(policies: list[Any], requests: list[Any]) -> dict[str, Any]:
    return call_tool(CONTRACT, "evaluate_policy", {"policies": policies, "requests": requests})


def test_evaluation_decides_with_the_real_engine_and_default_deny() -> None:
    result = evaluate(
        [policy().to_dict()],
        [
            request(expect="allow"),
            request(trusted=False, expect="deny"),
            request(trusted=None, expect="deny"),
            request(action="document.write"),
        ],
    )

    assert result["isError"] is False
    content = result["structuredContent"]
    assert [item["effect"] for item in content["results"]] == ["allow", "deny", "deny", "deny"]
    assert content["results"][0]["policy"] == "trusted_device"
    assert content["results"][3]["policy"] == "access_gate.default_deny"
    assert [item["matchesExpectation"] for item in content["results"]] == [True, True, True, None]
    for item in content["results"]:
        assert [step["policy"] for step in item["steps"]] == [policy().name]
        assert item["steps"][0]["outcome"] in {"allow", "deny", "abstain", "not_applicable"}
    decided = {item["effect"] for item in content["results"] if item["policy"] == policy().name}
    assert decided <= {item["steps"][0]["outcome"] for item in content["results"]}
    assert content["allMatchExpectations"] is True
    assert content["policySetFingerprint"] == policy_set_fingerprint([policy()])
    assert "4 synthetic request(s) against 1 policy(ies): 1 allowed, 3 denied." in (
        result["content"][0]["text"]
    )


def test_evaluation_reports_a_failed_expectation() -> None:
    result = evaluate([dumps_policy(policy())], [request(trusted=False, expect="allow")])

    content = result["structuredContent"]
    assert result["isError"] is False
    assert content["results"][0]["matchesExpectation"] is False
    assert content["allMatchExpectations"] is False
    assert "1 not as expected" in result["content"][0]["text"]


def test_evaluation_uses_subject_resource_and_action_attributes() -> None:
    department = {
        "schema_version": "access_gate.policy.v1",
        "type": "attribute_policy",
        "name": "department",
        "actions": ["document.read"],
        "match_effect": "allow",
        "on_no_match": "deny",
        "on_indeterminate": "deny",
        "condition": {
            "type": "comparison",
            "operator": "eq",
            "left": {"source": "subject", "path": "attributes.department"},
            "right": {"source": "resource", "path": "attributes.department"},
        },
    }
    subject = {"identifier": "u", "roles": ["analyst"], "attributes": {"department": "fin"}}

    result = evaluate(
        [department],
        [
            {
                "subject": subject,
                "action": "document.read",
                "resource": {"kind": "document", "identifier": "D1",
                             "attributes": {"department": "fin"}},
                "action_attributes": {"risk": 1},
            },
            {
                "subject": subject,
                "action": "document.read",
                "resource": {"kind": "document", "attributes": {"department": "hr"}},
            },
        ],
    )

    assert [item["effect"] for item in result["structuredContent"]["results"]] == ["allow", "deny"]


@pytest.mark.parametrize(
    "policies, requests, message",
    [
        ([], [request()], "policies must be a list of 1 to 16"),
        ([5], [request()], r"policies\[0\]: a policy must be a JSON object or JSON string"),
        (["{"], [request()], r"policies\[0\]: "),
        ([{"name": "x"}], [request()], r"policies\[0\]: "),
        (None, [], "requests must be a list of 1 to 32"),
        (None, [{"action": "a"}], r"requests\[0\].subject must be an object"),
        (None, [{"subject": {"identifier": 5}, "action": "a"}], "subject.identifier must be"),
        (None, [{"subject": {"identifier": "u"}}], "action must be a non-empty string"),
        (None, [request(expect="maybe")], r"requests\[0\].expect must be 'allow' or 'deny'"),
        (None, [request(extra=1)], r"requests\[0\] has unknown fields: extra"),
        (None, [request(resource="doc")], r"requests\[0\].resource must be an object"),
        (None, [request(resource={})], "resource.kind must be a non-empty string"),
        (None, [request(trusted=None, context=[])], r"requests\[0\].context must be an object"),
        (
            None,
            [{"subject": {"identifier": "u", "roles": "admin"}, "action": "a"}],
            "subject.roles must be a list",
        ),
        (
            None,
            [{"subject": {"identifier": "u", "attributes": 5}, "action": "a"}],
            "subject.attributes must be an object",
        ),
    ],
)
def test_evaluation_refuses_unusable_input_without_deciding(
    policies: Any, requests: Any, message: str
) -> None:
    result = evaluate([policy().to_dict()] if policies is None else policies, requests)

    assert result["isError"] is True
    text = result["content"][0]["text"]
    assert text.startswith("Policy evaluation was not run: ")
    assert re.search(message, text), text
    assert result["structuredContent"] == {"errors": [text]}


@pytest.mark.parametrize(
    "arguments, message",
    [
        ({"policies": "policy", "requests": [request()]}, "argument policies must be of type"),
        ({"policies": [policy().to_dict()], "requests": "r"}, "argument requests must be of type"),
        ({"policies": [policy().to_dict()], "requests": ["r"]}, r"requests\[0\] must be of type"),
        ({"requests": [request()]}, "missing required arguments: policies"),
    ],
)
def test_evaluation_arguments_follow_the_input_schema(
    arguments: dict[str, Any], message: str
) -> None:
    with pytest.raises((TypeError, ValueError), match=message):
        call_tool(CONTRACT, "evaluate_policy", arguments)


def test_request_values_are_checked_even_without_the_schema() -> None:
    with pytest.raises(TypeError, match=r"requests\[0\] must be an object"):
        mcp_server._tool_request("request", "requests[0]")
    assert mcp_server._evaluation_result({"policies": "p", "requests": []})["isError"] is True
    assert (
        mcp_server._evaluation_result({"policies": [policy().to_dict()], "requests": "r"})[
            "isError"
        ]
        is True
    )


def test_evaluation_bounds_the_work() -> None:
    document = policy().to_dict()
    many_policies = [policy(f"p{index}").to_dict() for index in range(17)]

    assert evaluate([document], [request()] * 32)["isError"] is False
    assert evaluate([document], [request()] * 33)["isError"] is True
    assert evaluate(many_policies[:16], [request()])["isError"] is False
    assert evaluate(many_policies, [request()])["isError"] is True
    assert evaluate([document, document], [request()])["isError"] is True  # duplicate names


def test_fingerprints_match_the_library_and_depend_on_order() -> None:
    first, second = policy("first"), policy("second")

    result = call_tool(
        CONTRACT, "fingerprint_policies", {"policies": [first.to_dict(), dumps_policy(second)]}
    )
    reversed_result = call_tool(
        CONTRACT, "fingerprint_policies", {"policies": [second.to_dict(), first.to_dict()]}
    )

    content = result["structuredContent"]
    assert result["isError"] is False
    assert content["policySetFingerprint"] == policy_set_fingerprint([first, second])
    assert content["policies"] == [
        {"name": "first", "fingerprint": policy_fingerprint(first)},
        {"name": "second", "fingerprint": policy_fingerprint(second)},
    ]
    assert content["policySetFingerprint"] in result["content"][0]["text"]
    assert reversed_result["structuredContent"]["policySetFingerprint"] != (
        content["policySetFingerprint"]
    )


def test_lint_reports_what_the_library_reports() -> None:
    from access_gate import (
        AttributeRef,
        AttributeSource,
        Effect,
        MissEffect,
        lint_policies,
    )

    typo = AttributePolicy(
        AttributeRef(AttributeSource.SUBJECT, "department").equals("finance"),
        actions={"report.export"},
        name="export",
    )
    skips = AttributePolicy(
        ContextAttribute("blocked").equals(True),
        match_effect=Effect.DENY,
        on_indeterminate=MissEffect.ABSTAIN,
        name="blocked",
    )

    result = call_tool(
        CONTRACT, "lint_policies", {"policies": [typo.to_dict(), dumps_policy(skips)]}
    )
    notes_only = call_tool(CONTRACT, "lint_policies", {"policies": [skips.to_dict()]})
    clean = call_tool(CONTRACT, "lint_policies", {"policies": [policy().to_dict()]})

    content = result["structuredContent"]
    assert result["isError"] is False and content["ok"] is False and content["errors"] == []
    assert content["findings"] == [
        finding.to_dict() for finding in lint_policies([typo, skips])
    ]
    assert [finding["code"] for finding in content["findings"]] == [
        "unresolvable-path",
        "condition-never-matches",
        "deny-rule-skips-unknown",
    ]
    text = result["content"][0]["text"]
    assert text.startswith("2 policy(ies) checked: 2 warning(s), 1 note(s).")
    assert "- export: warning: unresolvable-path: subject.department can never resolve." in text
    assert notes_only["structuredContent"]["ok"] is True
    assert clean["structuredContent"] == {"ok": True, "findings": [], "errors": []}


@pytest.mark.parametrize("policies", [[], [5], [{"name": "x"}]])
def test_linting_reports_unusable_policies(policies: Any) -> None:
    result = call_tool(CONTRACT, "lint_policies", {"policies": policies})

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("Lint failed: ")


@pytest.mark.parametrize("policies", [[], [5], [{"name": "x"}]])
def test_fingerprinting_reports_unusable_policies(policies: Any) -> None:
    result = call_tool(CONTRACT, "fingerprint_policies", {"policies": policies})

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("Fingerprinting failed: ")


def test_fingerprinting_refuses_duplicate_names() -> None:
    result = call_tool(
        CONTRACT, "fingerprint_policies", {"policies": [policy().to_dict(), policy().to_dict()]}
    )

    assert result["isError"] is True
    assert "unique" in result["content"][0]["text"]


def inspect(document: object) -> dict[str, Any]:
    return call_tool(CONTRACT, "inspect_signed_policy", {"document": document})


def test_inspection_describes_a_single_policy_envelope_without_verifying_it() -> None:
    result = inspect(dumps_signed_policy(policy(), DemoSigner()))

    content = result["structuredContent"]
    assert result["isError"] is False
    assert content["verified"] is False
    assert content["kind"] == "policy"
    assert content["envelopeVersion"] == "access_gate.signed_policy.v1"
    assert content["canonicalization"] == "access_gate.canonical-json.v1"
    assert (content["algorithm"], content["keyId"]) == ("ed25519", "key-1")
    assert content["hybrid"] is False
    assert content["components"] == [{"algorithm": "ed25519", "keyId": "key-1"}]
    assert content["policyNames"] == ["trusted_device"]
    assert content["signatureChars"] == 43
    assert "sequence" not in content
    assert content["notes"][0].startswith("NOT VERIFIED")
    assert any("no sequence or expiry" in note for note in content["notes"])
    assert any("quantum" in note for note in content["notes"])
    assert "Unverified signed policy envelope" in result["content"][0]["text"]
    assert "NOT VERIFIED" in result["content"][0]["text"]


def test_inspection_describes_a_hybrid_policy_set_release() -> None:
    signer = HybridPolicySigner(
        [DemoSigner("k-ed", "ed25519"), DemoSigner("k-pq", "ml-dsa-65")]
    )
    document = dumps_signed_policy_set(
        [policy("first"), policy("second")],
        signer,
        sequence=42,
        issued_at=1_800_000_000,
        expires_at=1_800_086_400,
        audience="prod",
    )

    content = inspect(document)["structuredContent"]

    assert content["verified"] is False
    assert content["kind"] == "policy_set"
    assert content["hybrid"] is True
    assert content["components"] == [
        {"algorithm": "ed25519", "keyId": "k-ed"},
        {"algorithm": "ml-dsa-65", "keyId": "k-pq"},
    ]
    assert content["policyNames"] == ["first", "second"]
    assert (content["sequence"], content["issuedAt"], content["expiresAt"]) == (
        42,
        1_800_000_000,
        1_800_086_400,
    )
    assert content["audience"] == "prod"
    assert len(content["notes"]) == 2
    assert not any("no sequence" in note or "quantum" in note for note in content["notes"])


def test_inspection_never_trusts_or_repeats_oversized_declared_fields() -> None:
    envelope = json.loads(dumps_signed_policy_set([policy()], DemoSigner(), sequence=1))
    envelope["audience"] = "a" * 5_000
    envelope["key_id"] = "k" * 5_000
    envelope["algorithm"] = 7
    envelope["policies"] = [{"name": "n" * 5_000}, "not-a-policy", {"name": 5}]

    content = inspect(json.dumps(envelope))["structuredContent"]

    assert content["verified"] is False
    assert len(content["audience"]) == 203
    assert len(content["keyId"]) == 203
    assert content["algorithm"] == "7"
    assert content["components"] == []
    assert [len(name) for name in content["policyNames"]] == [203]


@pytest.mark.parametrize(
    "document, message",
    [
        ("{", "not a signed policy envelope"),
        ("[]", "it is not an object"),
        ("{}", "no supported signed policy envelope_version"),
        ('{"envelope_version": 1}', "no supported signed policy envelope_version"),
        ('{"envelope_version": "access_gate.signed_policy.v9"}', "no supported"),
        ('{"envelope_version": "x", "envelope_version": "y"}', "not a signed policy envelope"),
    ],
)
def test_inspection_reports_documents_that_are_not_envelopes(document: str, message: str) -> None:
    result = inspect(document)

    assert result["isError"] is True
    assert message in result["content"][0]["text"]


def test_inspection_requires_a_string_document() -> None:
    with pytest.raises(TypeError, match="argument document must be of type string"):
        inspect({"envelope_version": "access_gate.signed_policy.v1"})


def reference(topic: object, name: object = None) -> dict[str, Any]:
    arguments = {"topic": topic} if name is None else {"topic": topic, "name": name}
    return call_tool(CONTRACT, "get_reference", arguments)


def test_reference_lists_a_topic_and_returns_one_entry() -> None:
    listing = reference("recipes")
    entry = reference("denial-reasons", "session_too_old")

    assert listing["isError"] is False
    assert listing["structuredContent"]["names"] == list(REFERENCE["recipes"])
    assert listing["structuredContent"]["entries"] == REFERENCE["recipes"]
    assert "rbac_with_tenant_boundary" in listing["content"][0]["text"]
    assert entry["structuredContent"] == {
        "topic": "denial-reasons",
        "name": "session_too_old",
        "entry": REFERENCE["denial-reasons"]["session_too_old"],
    }
    assert "max_session_age" in entry["content"][0]["text"]


def test_a_recipe_is_returned_as_its_summary_and_code() -> None:
    result = reference("recipes", "rbac_with_tenant_boundary")
    recipe = REFERENCE["recipes"]["rbac_with_tenant_boundary"]

    assert result["content"][0]["text"] == f"{recipe['summary']}\n\n{recipe['code']}"


def test_a_text_entry_is_returned_as_text() -> None:
    result = reference("error-modes", "ignore")

    assert result["content"][0]["text"] == REFERENCE["error-modes"]["ignore"]


def test_an_unknown_entry_names_the_known_ones_and_an_unknown_topic_is_invalid() -> None:
    result = reference("recipes", "n" * 500)

    assert result["isError"] is True
    text = result["content"][0]["text"]
    assert "Known names: rbac_with_tenant_boundary" in text
    assert "n" * 201 not in text
    with pytest.raises(ValueError, match="argument topic must be one of"):
        reference("secrets")
    with pytest.raises(ValueError, match="topic must be one of"):
        mcp_server._reference_result(CONTRACT, {"topic": 5})


def test_the_reference_topics_match_the_tool_schema_and_the_resource() -> None:
    tool = next(tool for tool in CONTRACT["tools"] if tool["name"] == "get_reference")
    resource = json.loads(
        read_resource(CONTRACT, "opensource://access_gate/reference")["contents"][0]["text"]
    )

    assert tool["inputSchema"]["properties"]["topic"]["enum"] == sorted(REFERENCE)
    assert resource == REFERENCE
    assert mcp_server._reference({"offering": {"id": "access_gate"}, "resources": []}) == {}


@pytest.fixture
def audit_logger_is_put_back() -> Iterator[None]:
    """A recipe may configure the audit logger, which later tests listen to."""

    audit = logging.getLogger("access_gate.audit")
    before = (list(audit.handlers), audit.level, audit.propagate)
    yield
    audit.handlers[:], level, audit.propagate = before
    audit.setLevel(level)


@pytest.mark.parametrize("name", REFERENCE["recipes"])
@pytest.mark.usefixtures("audit_logger_is_put_back")
def test_every_recipe_runs_against_this_package(name: str) -> None:
    recipe = REFERENCE["recipes"][name]
    if "cryptography" in recipe["code"]:
        pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

    for framework in ("django", "rest_framework", "fastapi", "flask", "sqlalchemy", "fastmcp"):
        if f"from {framework}" in recipe["code"]:
            pytest.importorskip(framework)
    if "from django" in recipe["code"] or "from rest_framework" in recipe["code"]:
        # Django reads its settings when a model is defined, and DRF when a view is.
        import django
        from django.conf import settings

        if not settings.configured:
            settings.configure()
        django.setup()

    # Dataclasses look their module up by name, so run the recipe as a script.
    code = compile(recipe["code"], f"recipe:{name}", "exec", dont_inherit=True)
    exec(code, {"__name__": "__main__"})  # noqa: S102


@pytest.fixture
def with_table(request: pytest.FixtureRequest) -> Iterator[Callable[[str, str], Any]]:
    """Runs a recipe that defines a Django model, and creates the model's table."""

    pytest.importorskip("django")
    from django.db import connection

    made = []

    def ready(recipe: str, model: str) -> Any:
        names: dict[str, Any] = {"__name__": "__main__"}
        code = compile(REFERENCE["recipes"][recipe]["code"], recipe, "exec", dont_inherit=True)
        with warnings.catch_warnings():
            # The test that runs every recipe has defined the model as well.
            warnings.simplefilter("ignore", RuntimeWarning)
            exec(code, names)  # noqa: S102
        with connection.schema_editor() as editor:
            editor.create_model(names[model])
        made.append(names[model])
        return SimpleNamespace(**names)

    # pytest-django, where it is installed, blocks the database by default.
    django = request.config.pluginmanager.hasplugin("django")
    blocker = request.getfixturevalue("django_db_blocker") if django else None
    with blocker.unblock() if blocker else nullcontext():
        yield ready
        for model in made:
            with connection.schema_editor() as editor:
                editor.delete_model(model)


def test_the_django_recipe_lists_what_is_the_callers(with_table: Callable[[str, str], Any]) -> None:
    from django.core.exceptions import PermissionDenied
    from django.test import RequestFactory

    page = with_table("django_view_authorization", "Invoice")
    hers, _, _ = (
        page.Invoice.objects.create(owner_id=owner, total=total)
        for owner, total in ((7, 10), (8, 20), (None, 30))
    )

    def ask(verified: bool) -> Any:
        now = time.time()
        evidence = {
            "schema": "session-armor.assurance/v1",
            "status": "trusted" if verified else "invalid",
            "reason": "validated",
            "subject_identifier": "7",
            "session_identifier": "session",
            "established_at": now - 60,
            "verified_at": now,
            "last_activity_at": now,
            "binding_factors": ["user_agent"],
            "claims_bound": True,
            "authentication": {},
        }
        asked = RequestFactory().get("/invoices")
        asked.user = SimpleNamespace(pk=7, is_authenticated=True)
        asked.session_assurance = SimpleNamespace(to_authorization_context=lambda: evidence)
        return page.invoice_list(asked)

    listed = json.loads(ask(verified=True).content)
    assert listed == {"invoices": [{"id": hers.pk, "total": "10.00"}]}
    with pytest.raises(PermissionDenied):
        ask(verified=False)


def test_the_rest_framework_recipe_lists_what_is_the_callers(
    with_table: Callable[[str, str], Any],
) -> None:
    pytest.importorskip("rest_framework")
    from rest_framework.test import APIRequestFactory, force_authenticate

    page = with_table("drf_filtered_list", "Report")
    hers, theirs, nobodys = (
        page.Report.objects.create(owner_id=owner, title=title)
        for owner, title in ((7, "hers"), (8, "theirs"), (None, "nobody's"))
    )
    ann = SimpleNamespace(pk=7, is_authenticated=True)
    auditor = SimpleNamespace(pk=9, is_authenticated=True, access_gate_roles=["auditor"])

    def ask(user: Any, method: str = "get", pk: int | None = None) -> Any:
        asked = getattr(APIRequestFactory(), method)("/", {"title": "new"}, format="json")
        force_authenticate(asked, user)
        actions = {"get": "list", "post": "create"}
        if pk is not None:
            actions = {"get": "retrieve", "patch": "partial_update", "delete": "destroy"}
        return page.ReportViewSet.as_view(actions)(asked, **({} if pk is None else {"pk": pk}))

    assert [each["title"] for each in ask(ann).data] == ["hers"]
    assert [each["title"] for each in ask(auditor).data] == ["hers", "theirs", "nobody's"]
    assert ask(None).status_code in (401, 403)
    # A hidden report is one that does not exist. One that may be read is not hidden.
    for method in ("get", "patch"):
        hidden, missing = ask(ann, method, theirs.pk), ask(ann, method, 0)
        assert (hidden.status_code, hidden.data) == (404, missing.data)
    assert ask(auditor, "get", nobodys.pk).status_code == 200
    assert ask(auditor, "patch", nobodys.pk).status_code == 403
    assert ask(ann, "patch", hers.pk).data["title"] == "new"
    # What the recipe says of actions that it does not list.
    assert [ask(ann, "post").status_code, ask(ann, "delete", hers.pk).status_code] == [403, 403]


def test_the_recipe_for_a_guard_makes_a_forgotten_block_an_error(
    with_table: Callable[[str, str], Any],
) -> None:
    from django.test import RequestFactory

    page = with_table("refuse_undecided_writes", "Contract")
    contracts = page.Contract.objects
    ours = contracts.create(tenant_id="acme", title="old")

    def ask(view: Any, title: str) -> int:
        asked = RequestFactory().post("/", {"title": title})
        asked.user = SimpleNamespace(
            pk=7, is_authenticated=True, access_gate_attributes={"tenant_id": "acme"}
        )
        # As Django puts a middleware around a view.
        return int(page.guard(view)(asked, pk=ours.pk).status_code)

    def kept() -> list[str]:
        return list(contracts.order_by("pk").values_list("title", flat=True))

    assert ask(page.contract_rename, "new") == 200
    with pytest.raises(RuntimeError, match="Nobody decides what this statement stores"):
        ask(page.contract_touch, "touched")
    assert kept() == ["new"]
    page.nightly_import([{"tenant_id": "globex", "title": "imported"}])
    assert kept() == ["new", "imported"]


def test_the_recipe_for_writes_keeps_documents_in_their_tenant(
    with_table: Callable[[str, str], Any],
) -> None:
    from django.core.exceptions import PermissionDenied
    from django.http import Http404
    from django.test import RequestFactory

    page = with_table("guard_writes", "Document")
    ours, theirs = (
        page.Document.objects.create(tenant_id=tenant, title="old") for tenant in ("acme", "globex")
    )
    ann = SimpleNamespace(
        pk=7,
        is_authenticated=True,
        access_gate_attributes={"tenant_id": "acme"},
        access_gate_roles=(),
    )

    def ask(view: Any, tenant: str, title: str = "new", **arguments: int) -> int:
        asked = RequestFactory().post("/", {"title": title, "tenant_id": tenant})
        asked.user = ann
        return int(view(asked, **arguments).status_code)

    def kept() -> list[tuple[str, str]]:
        return list(page.Document.objects.order_by("pk").values_list("tenant_id", "title"))

    assert ask(page.document_update, "acme", pk=ours.pk) == 200
    assert ask(page.document_create, "acme") == 201
    assert ask(page.document_update, "acme", title="", pk=ours.pk) == 400
    stored = [("acme", "new"), ("globex", "old"), ("acme", "new")]
    assert kept() == stored
    with pytest.raises(PermissionDenied):
        ask(page.document_update, "globex", title="moved", pk=ours.pk)
    with pytest.raises(PermissionDenied):
        ask(page.document_create, "globex")
    with pytest.raises(Http404):
        ask(page.document_update, "acme", title="taken", pk=theirs.pk)
    with pytest.raises(PermissionDenied):
        ask(page.document_delete, "acme", pk=ours.pk)
    ann.access_gate_roles = ("editor",)
    with pytest.raises(Http404):
        ask(page.document_delete, "acme", pk=theirs.pk)
    assert kept() == stored
    assert ask(page.document_delete, "acme", pk=ours.pk) == 200
    assert kept() == stored[1:]
    last = page.Document.objects.get(tenant_id="acme")
    asked = RequestFactory().post("/", {"chosen": [theirs.pk, last.pk]})
    ann.access_gate_roles, asked.user = (), ann
    with pytest.raises(PermissionDenied):
        page.documents_delete(asked)
    assert kept() == stored[1:]
    ann.access_gate_roles = ("editor",)
    assert page.documents_delete(asked).status_code == 200
    assert kept() == stored[1:2]


def test_the_recipes_fit_the_types_of_the_package(tmp_path: Path) -> None:
    pytest.importorskip("mypy")
    recipes = [Example(name, 1, each["code"]) for name, each in REFERENCE["recipes"].items()]
    if importlib.util.find_spec("cryptography.hazmat.primitives.asymmetric.mldsa") is None:
        recipes = [each for each in recipes if "mldsa" not in each.source]

    assert misfits(recipes, tmp_path / "recipes", whole=True) == []


def test_every_recipe_imports_only_public_names_and_states_its_requirements() -> None:
    for name, recipe in REFERENCE["recipes"].items():
        assert set(recipe) == {"summary", "requires", "code"}, name
        for block in re.findall(r"from access_gate import \(([^)]*)\)", recipe["code"]):
            for imported in re.findall(r"\w+", block):
                assert imported in access_gate.__all__, (name, imported)


def denial_reasons() -> set[str]:
    """The text of every denial in the package that is written out where it is made."""

    found = set()
    for path in Path(access_gate.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"deny", "_record", "_record_refusal"}:
                    found |= {
                        argument.value
                        for argument in node.args
                        if isinstance(argument, ast.Constant)
                        and isinstance(argument.value, str)
                        and argument.value.endswith(".")
                    }
    return found


def test_every_denial_reason_and_failure_code_is_documented() -> None:
    source = Path(policies_module.__file__).read_text(encoding="utf-8")
    codes = set(re.findall(r'self\._deny\(\s*"([a-z_]+)"', source))
    reasons = denial_reasons()
    # It comes with a code, and the code says more.
    reasons.remove("Trusted session assurance is required.")
    # Held in a variable before it is used.
    reasons.add("The server has nothing by that name.")

    assert codes and reasons
    assert codes | reasons == set(REFERENCE["denial-reasons"])
    for entry in REFERENCE["denial-reasons"].values():
        assert set(entry) == {"policy", "meaning", "fix"}


def test_the_public_api_list_names_real_exports() -> None:
    for name in CONTRACT["publicAccess"]["pythonApi"]:
        module, _, attribute = name.rpartition(".")
        if module:
            assert attribute in vars(importlib.import_module(module)), name
        else:
            assert name in access_gate.__all__, name


def test_the_signed_policy_reference_matches_the_library_limits() -> None:
    from access_gate import integrity

    signed = REFERENCE["signed-policies"]
    assert signed["limits"]["signatureBytes"] == integrity.MAX_SIGNATURE_BYTES
    assert signed["limits"]["policiesPerSet"] == integrity.MAX_POLICY_SET_POLICIES
    assert signed["limits"]["clockSkewSecondsMax"] == integrity.MAX_POLICY_SET_CLOCK_SKEW
    assert signed["single_policy_envelope"]["version"] == integrity.SIGNED_POLICY_ENVELOPE_VERSION
    assert signed["policy_set_release"]["version"] == integrity.SIGNED_POLICY_SET_ENVELOPE_VERSION
    assert REFERENCE["quantum-readiness"]["recipe"] in REFERENCE["recipes"]


def test_the_new_tools_work_over_json_rpc() -> None:
    response = handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "evaluate_policy",
                "arguments": {"policies": [policy().to_dict()], "requests": [request()]},
            },
        },
        CONTRACT,
    )

    assert response is not None
    assert response["result"]["structuredContent"]["results"][0]["effect"] == "allow"


def test_computing_tools_are_marked_local_read_and_read_only() -> None:
    computing = {
        tool["name"] for tool in CONTRACT["tools"] if tool["executionMode"] == "local-read"
    }

    assert computing == {
        "get_policy_schema",
        "list_builtin_operators",
        "validate_policy_document",
        "evaluate_policy",
        "fingerprint_policies",
        "lint_policies",
        "prove_invariants",
        "inspect_signed_policy",
        "get_reference",
    }
    for tool in CONTRACT["tools"]:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False


def test_proving_invariants_answers_each_one_and_claims_nothing_it_cannot_show() -> None:
    from access_gate import AttributeRef, AttributeSource, Effect

    roles = AttributeRef(AttributeSource.SUBJECT, "roles")
    tenants = (
        AttributeRef(AttributeSource.SUBJECT, "attributes.tenant"),
        AttributeRef(AttributeSource.RESOURCE, "attributes.tenant"),
    )
    admins = AttributePolicy(roles.contains("admin"), actions={"document.delete"}, name="admins")
    wall = AttributePolicy(tenants[0].not_equals(tenants[1]), match_effect=Effect.DENY, name="wall")
    groups = AttributePolicy(
        AttributeRef(AttributeSource.SUBJECT, "attributes.groups").equals(["staff"]),
        actions={"document.read"},
        name="staff",
    )
    invariants = [
        {
            "name": "only admins delete",
            "actions": ["document.delete"],
            "when": Not(roles.contains("admin")).to_dict(),
            "expect": "deny",
        },
        {"name": "admins delete", "actions": ["document.delete"], "expect": "allow",
         "when": roles.contains("admin").to_dict()},
        {"name": "readers", "actions": ["document.read"], "expect": "deny",
         "when": Not(groups.condition).to_dict()},
        {"name": "typo", "actions": ["document.remove"], "expect": "allow",
         "when": roles.contains("nobody").to_dict() | {"operator": "gt"}},
    ]  # fmt: skip

    result = call_tool(
        CONTRACT,
        "prove_invariants",
        {
            "policies": [admins.to_dict(), dumps_policy(wall), groups.to_dict()],
            "invariants": invariants,
        },
    )

    content = result["structuredContent"]
    assert result["isError"] is False and content["ok"] is False and content["errors"] == []
    assert [item["status"] for item in content["results"]] == [
        "proved",
        "violated",
        "unknown",
        "proved",
    ]
    assert content["results"][1]["counterexample"]["subject"]["roles"] == ["admin"]
    assert content["results"][3]["vacuous"] is True
    text = result["content"][0]["text"]
    assert text.startswith("4 invariant(s) over 3 policy(ies): 2 proved, 1 violated, 1 unknown.")
    assert "- readers: unknown" in text and "a value that is not a single value" in text
    assert "- typo: proved (it applies to no request at all)" in text


@pytest.mark.parametrize(
    "arguments",
    [
        {"policies": [], "invariants": [{"name": "a", "expect": "deny"}]},
        {"policies": [policy().to_dict()], "invariants": []},
        {"policies": [policy().to_dict()], "invariants": [{"name": "a"}]},
        {"policies": [policy().to_dict()], "invariants": [{"name": "a", "expect": "deny"}] * 17},
        {"policies": [policy().to_dict()], "invariants": [5]},
    ],
)
def test_proving_reports_unusable_input(arguments: Any) -> None:
    result = call_tool(CONTRACT, "prove_invariants", arguments)

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("Proof failed: ")


# --- with a request schema ------------------------------------------------------------------

REQUEST_SCHEMA = {
    "schema_version": "access_gate.request_schema.v1",
    "context": {"attributes": {"device": {"type": "object", "attributes": {"trusted": "boolean"}}}},
    "actions": {"document.read": {}},
}


@pytest.mark.parametrize("form", [dict, json.dumps])
def test_lint_uses_the_request_schema(form: Any) -> None:
    misspelled = AttributePolicy(
        ContextAttribute("device.trustd").equals(True),
        actions={"document.read"},
        name="trusted_device",
    )
    policies = [misspelled.to_dict()]

    without = call_tool(CONTRACT, "lint_policies", {"policies": policies})
    result = call_tool(
        CONTRACT, "lint_policies", {"policies": policies, "request_schema": form(REQUEST_SCHEMA)}
    )

    assert without["structuredContent"]["ok"] is True
    assert "Without request_schema, a misspelled" in without["content"][0]["text"]
    assert result["structuredContent"]["ok"] is False
    assert "Did you mean context.device.trusted?" in result["content"][0]["text"]
    assert "Without request_schema" not in result["content"][0]["text"]


def test_evaluation_says_which_requests_are_not_as_declared() -> None:
    good, bad = request(), request(trusted=None, context={"device": {"trustd": True}})
    arguments = {"policies": [policy().to_dict()], "requests": [good, bad]}

    without = call_tool(CONTRACT, "evaluate_policy", arguments)
    result = call_tool(
        CONTRACT, "evaluate_policy", {**arguments, "request_schema": REQUEST_SCHEMA}
    )

    first, second = result["structuredContent"]["results"]
    assert first["requestSchemaViolations"] == []
    assert [item["problem"] for item in second["requestSchemaViolations"]] == ["missing", "unknown"]
    text = result["content"][0]["text"]
    assert "as the request schema declares them: requests[1] (see requestSchemaViolations)" in text
    assert "requestSchemaViolations" not in json.dumps(without)
    assert [item["effect"] for item in without["structuredContent"]["results"]] == [
        item["effect"] for item in result["structuredContent"]["results"]
    ]


def test_proving_leaves_out_requests_that_do_not_conform() -> None:
    invariant = {
        "name": "always a device",
        "actions": ["document.read"],
        "when": Not(ContextAttribute("device.trusted").exists()).to_dict(),
        "expect": "allow",
    }
    arguments = {"policies": [policy().to_dict()], "invariants": [invariant]}

    without = call_tool(CONTRACT, "prove_invariants", arguments)
    result = call_tool(
        CONTRACT, "prove_invariants", {**arguments, "request_schema": REQUEST_SCHEMA}
    )

    assert without["structuredContent"]["ok"] is False
    assert result["structuredContent"]["ok"] is True
    assert result["structuredContent"]["results"][0]["vacuous"] is True
    assert "only if a RequestSchemaPolicy denies them" in result["content"][0]["text"]


@pytest.mark.parametrize(
    ("tool", "extra", "start"),
    [
        ("lint_policies", {}, "Lint failed: "),
        (
            "evaluate_policy",
            {"requests": [{"subject": {"identifier": "u"}, "action": "a"}]},
            "Policy evaluation was not run: ",
        ),
        (
            "prove_invariants",
            {"invariants": [{"name": "a", "expect": "deny"}]},
            "Proof failed: ",
        ),
    ],
)
def test_a_request_schema_that_cannot_be_used_is_reported(
    tool: str, extra: dict[str, Any], start: str
) -> None:
    for value, message in (
        ({}, "request_schema: schema_version must be 'access_gate.request_schema.v1'."),
        ("{", "request_schema: the request schema is not valid JSON"),
    ):
        arguments = {"policies": [policy().to_dict()], "request_schema": value, **extra}
        result = call_tool(CONTRACT, tool, arguments)
        assert result["isError"] is True
        assert result["content"][0]["text"].startswith(start + message)
    with pytest.raises(TypeError, match="must match exactly one schema in oneOf"):
        call_tool(CONTRACT, tool, {**arguments, "request_schema": 5})


def test_the_readme_names_every_tool_and_recipe() -> None:
    readme = (ROOT / "mcp" / "README.md").read_text(encoding="utf-8")
    rows = set(re.findall(r"^\| `([a-z_]+)` \|", readme, re.MULTILINE))

    assert rows == {tool["name"] for tool in CONTRACT["tools"]} | set(REFERENCE["recipes"])

"""The examples in the documentation run, with what a reader brings to them.

``test_docs_code.py`` compares them with the package's types. Those do not show
that two policies of an engine have one name, or that a policy denies what the
text beside it says it allows. Each test here takes the examples of a document
by name, so one that is added to the document has to be added here as well.
"""

from __future__ import annotations

import ast
import asyncio
import hmac
import io
import json
import re
import signal
import sys
import time
import urllib.request
import warnings
from collections.abc import AsyncIterator, Iterator
from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from itertools import takewhile
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any
from uuid import UUID

import document_stores as stores
import pytest
from test_authzen import call
from test_docs_code import DOCUMENTS, ROOT, Example, examples

from access_gate import (
    SESSION_ASSURANCE_CONTEXT_KEY,
    SESSION_ASSURANCE_SCHEMA,
    AllOf,
    AnyOf,
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthenticatedPolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    FieldType,
    FilePolicySource,
    FilterNotSupported,
    ManagedPolicySet,
    MissEffect,
    OwnerPolicy,
    PolicyInvariantError,
    RefreshStatus,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceSchema,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
    dumps_signed_policy_set,
    routes,
    time_facts,
    write_requests,
)
from access_gate.adapters.chroma import chroma_where
from access_gate.adapters.elasticsearch import elasticsearch_filter
from access_gate.adapters.mongodb import mongodb_filter, mongodb_vector_filter
from access_gate.adapters.qdrant import qdrant_filter
from access_gate.proofs import EQUIVALENT, Invariant, compare_exactly, prove
from access_gate.testing import PolicyCase

README = "README.md"


def read(document: str) -> list[Example]:
    return list(examples([ROOT / document]))


def printed_in(document: str) -> list[str]:
    """The blocks of plain text, which show what an example prints."""

    text = (ROOT / document).read_text(encoding="utf-8")
    return [block.rstrip("\n") for block in re.findall(r"(?ms)^```text\n(.*?)^```", text)]


def run(*found: Example, replace: dict[str, str] | None = None, **brought: object) -> Any:
    """Run the examples one after the other, as one module, and return its names."""

    names: dict[str, Any] = {"__name__": "an_example", "print": str, **brought}
    for example in found:
        source = example.source
        for old, new in (replace or {}).items():
            assert old in source, old
            source = source.replace(old, new)
        # The lines before it are empty, so an error names the document's line.
        source = "\n" * (example.line - 1) + source
        exec(compile(source, example.document, "exec", dont_inherit=True), names)  # noqa: S102
    return SimpleNamespace(**names)


def value(example: Example, **brought: object) -> Any:
    """What the last line of an example is, which is an expression."""

    *lines, last = ast.parse(example.source).body
    assert isinstance(last, ast.Expr)
    names = dict(brought)
    exec(compile(ast.Module(lines, []), example.document, "exec"), names)  # noqa: S102
    return eval(compile(ast.Expression(last.value), example.document, "eval"), names)  # noqa: S307


class Key:
    """Signs and verifies, as a reader's own key would."""

    def __init__(self, key_id: str = "release-2027", algorithm: str = "ed25519") -> None:
        self.key_id, self.algorithm = key_id, algorithm

    def sign(self, payload: bytes) -> bytes:
        return hmac.digest(b"a key", payload, "sha256")

    def verify(self, payload: bytes, signature: bytes, *, key_id: str, algorithm: str) -> bool:
        named = (key_id, algorithm) == (self.key_id, self.algorithm)
        return named and hmac.compare_digest(signature, self.sign(payload))


def person(identifier: str, *roles: str, **attributes: object) -> Subject:
    return Subject(identifier, roles=roles, attributes=attributes)


def report(identifier: str, **attributes: object) -> Resource:
    return Resource("report", identifier, attributes)


REPORTS = [TenantBoundaryPolicy(), RolePolicy({"analyst"}, actions={"report.read"})]
ROLES = AttributeRef(AttributeSource.SUBJECT, "roles")
# Only a policy without code can be signed.
ANALYSTS = AttributePolicy(ROLES.contains("analyst"), actions={"report.read"}, name="analysts")
ADA, GUEST = person("ada", "analyst", tenant_id="acme"), person("guest", tenant_id="acme")
OWN, FOREIGN = report("r-1", tenant_id="acme"), report("r-2", tenant_id="globex")


class MemorySink:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


class Evidence:
    """What SessionArmor says of a session that began so many seconds ago."""

    def __init__(self, began: float = 60, **changes: object) -> None:
        now = time.time()
        self.said = {
            "schema": SESSION_ASSURANCE_SCHEMA,
            "status": "trusted",
            "reason": "validated",
            "subject_identifier": "7",
            "session_identifier": "a-session",
            "established_at": now - began,
            "verified_at": now,
            "last_activity_at": now,
            "binding_factors": ["ip", "user_agent"],
            "claims_bound": True,
            "authentication": {"otp": now - began},
            **changes,
        }

    def to_authorization_context(self) -> dict[str, object]:
        return self.said


def decide(engine: Any, action: str, *roles: str, **session: Any) -> bool:
    context = {SESSION_ASSURANCE_CONTEXT_KEY: Evidence(**session).said}
    return engine.authorize(person("7", *roles), action, context=context).allowed


def test_each_document_with_examples_has_a_test_that_runs_them() -> None:
    tests = "".join(
        (ROOT / "tests" / name).read_text(encoding="utf-8")
        for name in ("test_docs_run.py", "test_request_schema_docs.py", "test_siem_docs.py")
    )
    documents = {example.document for example in examples(DOCUMENTS)}

    assert {name for name in documents if Path(name).name not in tests} == set()


# -- the readme --------------------------------------------------------------


def test_the_readme_from_its_first_policy_to_a_signed_release() -> None:
    _, start, roles, abac, serialize, identify, release, shadow, *_ = read(README)
    differences: list[Any] = []

    page = run(
        *(start, roles, abac, serialize, identify, release, shadow),
        signer=Key(),
        verifier=Key(),
        expires_at=int(time.time()) + 60,
        last_accepted_sequence=41,
        current_policies=REPORTS,
        new_policies=[AuthenticatedPolicy()],
        report_difference=differences.append,
    )

    assert page.restored.to_dict() == page.document_access.to_dict()
    assert page.release.sequence == 42 and page.release.fingerprint == page.policy_set_id
    assert page.engine.authorize(ADA, "report.read", OWN).allowed
    assert not page.engine.authorize(ADA, "report.read", FOREIGN).allowed
    assert [each.outcome.value for each in differences] == ["would_allow"]


def test_the_readme_explains_and_tests_policies_and_decides_what_a_page_shows() -> None:
    explain, cases = read(README)[8:10]
    function, permitted = read(README)[12:14]
    printed: list[str] = []
    engine = AuthorizationEngine(REPORTS)

    run(explain, print=printed.append, engine=engine, subject=ADA, report=FOREIGN)
    run(cases, engine=engine, admin=ADA, own_report=OWN, foreign_report=FOREIGN)
    page = run(function, permitted, engine=engine, subject=ADA, report=OWN)

    assert printed == printed_in(README)
    assert page.can == {"report.read"} and page.show_delete_button is False
    public = AuthorizationEngine([page.policy])
    assert public.authorize(GUEST, "report.read", report("r-3", published=True)).allowed
    assert not public.authorize(GUEST, "report.read", OWN).allowed


def test_the_readme_in_a_django_project() -> None:
    http = pytest.importorskip("django.http")
    from django.core.exceptions import PermissionDenied
    from django.test import override_settings

    from access_gate.adapters.django import DjangoAuthorizer

    *_, view, check, session, export, payout, challenge, impersonation = read(README)
    request = http.HttpRequest()
    request.META["HTTP_HOST"], request.path = "testserver", "/payouts/7/"
    request.user = SimpleNamespace(
        pk=7, is_authenticated=True, access_gate_roles=["admin"], access_gate_attributes={}
    )
    assert run(view).user_list(request) is None  # The view ran, and answers nothing.
    request.user.access_gate_roles = []
    with pytest.raises(PermissionDenied):
        run(view).user_list(request)
    with pytest.raises(PermissionDenied):
        run(view, check).update_incident(request, 1)

    everyone = RolePolicy({"member"})
    page = run(session)
    assert decide(page.engine, "records.read", "records_reader")
    assert not decide(page.engine, "records.read", "records_reader", status="unverified")
    engine = AuthorizationEngine([value(export, **vars(page)), everyone])
    assert decide(engine, "records.export", "member")
    assert not decide(engine, "records.export", "member", began=1000)
    assert not decide(engine, "records.export", "member", binding_factors=["user_agent"])

    engine = AuthorizationEngine([value(payout, **vars(page)), everyone])
    approve = run(challenge, authorizer=DjangoAuthorizer(engine)).approve_payout
    request.user.access_gate_roles = ["member"]
    request.session_assurance = Evidence(authentication={})
    with override_settings(ROOT_URLCONF=()):
        answer = approve(request)
    assert (answer.status_code, answer["Location"]) == (302, "/verify/?next=/payouts/7/")
    request.session_assurance = Evidence()
    assert approve(request) is None
    # Nothing that the user does clears this, so there is nothing to offer.
    request.session_assurance = Evidence(subject_identifier="8")
    with pytest.raises(PermissionDenied):
        approve(request)

    engine = run(session, impersonation).engine
    helped = {
        "impersonator": "staff-1",
        "impersonation_expires_at": time.time() + 600,
        "authentication": {},
    }
    for action in ("profile.read", "account.delete", "password.change", "payout.approve"):
        assert decide(engine, action, "member")
        assert decide(engine, action, "member", **helped) is (action == "profile.read")
    assert not decide(engine, "payout.approve", "member", began=1000)


# -- policies ----------------------------------------------------------------


def test_the_abac_guide_on_joining_conditions() -> None:
    page = run(read("docs/abac.md")[0])
    engine = AuthorizationEngine([page.readable])
    ada, bob = person("ada", tenant_id="acme"), person("bob", tenant_id="globex")
    shared = {"tenant_id": "acme", "owner_id": "eve", "readers": ["ada", "bob"], "status": "draft"}
    for reader, facts, allowed in (
        (ada, shared, True),
        (ada, {**shared, "readers": [], "owner_id": "ada"}, True),
        (ada, {**shared, "readers": []}, False),
        (ada, {**shared, "status": "archived"}, False),
        (bob, shared, False),
    ):
        decision = engine.authorize(reader, "document.read", Resource("document", "7", facts))
        assert decision.allowed is allowed, (reader.identifier, facts)

    # What the guide says Python makes of it is what Python makes of it.
    rows = table_under("docs/abac.md", "a part of the rule is gone")[2:]
    assert len(rows) == 4
    names = {**vars(page), "ResourceAttribute": ResourceAttribute}
    for written, outcome in rows:
        with pytest.warns(FutureWarning):
            left = eval(written.strip("`"), names)
        assert left is eval(outcome.split("`")[1], names), written


def test_the_abac_guide_on_enums_grants_and_boundaries() -> None:
    _, archived, strict, _, grant, boundary, *_ = read("docs/abac.md")
    everyone = AuthenticatedPolicy()

    class Status(str, Enum):
        ARCHIVED = "archived"
        DRAFT = "draft"

    engine = AuthorizationEngine([value(archived, Status=Status), everyone])
    for status, allowed in ((Status.ARCHIVED, False), ("archived", False), (Status.DRAFT, True)):
        assert engine.authorize(GUEST, "read", report("r-1", status=status)).allowed is allowed

    member = report("r-1", status=Enum("Ordinary", {"ARCHIVED": "archived"})("archived"))
    with pytest.warns(FutureWarning, match="compares a member of .*Ordinary with a plain"):
        assert engine.authorize(GUEST, "read", member).allowed
    with warnings.catch_warnings():
        run(strict)
        assert not engine.authorize(GUEST, "read", member).allowed

    engine = AuthorizationEngine([run(grant).policy])
    for clearance, allowed in ((1, False), (2, True), (3, True)):
        subject, document = person("ada", clearance=clearance), report("r-1", classification=2)
        assert engine.authorize(subject, "document.read", document).allowed is allowed

    engine = AuthorizationEngine([run(boundary).blocked_country, everyone])
    assert engine.authorize(GUEST, "read", context={"country": "elsewhere"}).allowed
    assert not engine.authorize(GUEST, "read", context={"country": "blocked"}).allowed


def test_the_abac_guide_on_time_operators_and_shadowing() -> None:
    zoneinfo = pytest.importorskip("zoneinfo")
    about_time, in_context, operator, shadow = read("docs/abac.md")[6:]
    try:
        zoneinfo.ZoneInfo("Europe/London")
    except zoneinfo.ZoneInfoNotFoundError:
        pytest.skip("there is no time zone database")

    page = run(
        *(about_time, in_context),
        engine=AuthorizationEngine([AuthenticatedPolicy()]),
        subject=GUEST,
        default_context_resolver=lambda request: {"path": request},
    )
    engine = AuthorizationEngine([page.office_hours, page.unexpired])
    for hour, allowed in ((8, False), (9, True), (17, True), (18, False)):
        monday = datetime(2027, 3, 15, hour, tzinfo=timezone.utc)
        context = {"time": time_facts(monday, timezone="Europe/London")}
        assert engine.authorize(GUEST, "payout.approve", context=context).allowed is allowed
    link = Resource("link", "l-1", {"expires_at": time.time() + 60})
    assert engine.authorize(GUEST, "link.open", link, context=page.context("/")).allowed
    assert page.context("/").keys() == {"path", "time"}

    policy = run(operator, same_prefix=lambda left, right: left[:2] == right[:2]).policy
    engine, books = AuthorizationEngine([policy]), report("r-1", cost_center="42-7")
    assert engine.authorize(person("ada", cost_center="42-1"), "read", books).allowed
    assert not engine.authorize(person("ada", cost_center="17-1"), "read", books).allowed

    counted: list[tuple[str, str]] = []
    audited = MemorySink()
    metrics = SimpleNamespace(increment=lambda name, *, action: counted.append((name, action)))
    engine = run(
        shadow,
        metrics=metrics,
        current_policies=REPORTS,
        new_policies=[AuthenticatedPolicy()],
        audit_sink=audited,
    ).engine
    assert not engine.authorize(GUEST, "report.read", OWN).allowed
    assert counted == [("authz.shadow.would_allow", "report.read")]
    assert [decision.allowed for _, decision in audited.records] == [False]


def test_the_customization_guide() -> None:
    (hours,) = read("docs/customization.md")
    engine = AuthorizationEngine([run(hours).BusinessHoursPolicy(), AuthenticatedPolicy()])

    for hour, allowed in ((7, False), (8, True), (17, True), (18, False)):
        assert engine.authorize(GUEST, "read", context={"hour": hour}).allowed is allowed


def test_the_guide_to_roles() -> None:
    start, _, together, inherited, stored, resolver = read("docs/roles.md")

    page = run(start)
    may = page.engine.permitted_actions(page.editor, page.roles.actions)
    assert may == {"report.read", "report.update"}
    run(together)
    page = run(inherited, resolver)
    user = SimpleNamespace(pk=1, role_names=["editor"])
    assert page.resolve_subject(user).roles == {"editor", "viewer"}
    for row in table_under("docs/roles.md", "How a hierarchy reads")[2:]:
        called, says = (cell.partition("`")[2].partition("`")[0] for cell in row)
        assert eval(called, {"hierarchy": page.hierarchy}) == ast.literal_eval(says)  # noqa: S307
    # What each role adds is what the first example gives it in full.
    policy, first = run(stored).policy, AuthorizationEngine([run(start).roles])
    assert compare_exactly(AuthorizationEngine([policy]), page.engine).relation == EQUIVALENT
    assert compare_exactly(first, page.engine).relation == EQUIVALENT


def test_the_guide_to_roles_on_owners_and_admins() -> None:
    _, owners, *_ = read("docs/roles.md")
    engine = run(owners).engine
    whole = {"report.read", "report.update", "report.delete"}
    own, others = report("r-1", tenant_id="acme", owner_id="ada"), report("r-2", tenant_id="acme")
    foreign = report("r-3", tenant_id="globex", owner_id="ada")

    def may(*roles: str) -> list[set[str]]:
        ada = person("ada", *roles, tenant_id="acme")
        return [set(engine.permitted_actions(ada, whole, one)) for one in (own, others, foreign)]

    assert may() == [whole - {"report.delete"}, set(), set()]
    assert may("viewer") == [whole - {"report.delete"}, {"report.read"}, set()]
    assert may("editor") == [whole - {"report.delete"}, whole - {"report.delete"}, set()]
    assert may("admin") == [whole, whole, set()]


def test_the_guide_to_roles_on_maps_that_are_misread() -> None:
    switches: Any = {"admin": False}

    with pytest.warns(FutureWarning, match="RoleActionsPolicy"):
        misread = RolePolicy({"viewer": {"report.read"}})
    assert AuthorizationEngine([misread]).authorize(person("1", "viewer"), "report.delete").allowed
    with pytest.warns(FutureWarning, match="although its value is false"):
        assert Subject("user-3", roles=switches).roles == {"admin"}


def test_the_guide_to_testing_policies() -> None:
    explain, table, coverage, change, lint = read("docs/testing-policies.md")
    traced, unexercised, covered = printed_in("docs/testing-policies.md")
    printed: list[str] = []
    editors = RolePolicy({"editor"}, actions={"report.write"}, name="editors_write")
    engine = AuthorizationEngine([*REPORTS, editors])

    run(explain, print=printed.append, engine=engine, subject=ADA, report=FOREIGN)
    assert printed == [traced]
    asked = {"admin": ADA, "guest": GUEST, "own_report": OWN, "other_tenants_report": FOREIGN}
    run(table, engine=AuthorizationEngine(REPORTS), **asked).test_report_access()
    with pytest.raises(AssertionError) as failed:
        run(table, engine=engine, **asked).test_report_access()
    assert f"AssertionError: {failed.value}" == unexercised

    owner_or_finance = AttributePolicy(
        AllOf(
            SubjectAttribute("active").equals(True),
            AnyOf(
                SubjectAttribute("department").equals("finance"),
                ResourceAttribute("owner").equals(SubjectAttribute("id")),
            ),
        ),
        actions={"report.read"},
        name="owner_or_finance",
    )
    device = AttributePolicy(
        ResourceAttribute("device").equals("known"), actions={"device.use"}, name="device"
    )
    active = person("ada", active=True, department="sales", id="ada")
    cases = [
        PolicyCase.allow(active, "report.read", report("r-1", owner="ada")),
        PolicyCase.allow(active, "report.read", report("r-2", owner="ada")),
    ]
    printed.clear()
    engine = AuthorizationEngine([owner_or_finance, device])
    run(coverage, print=printed.append, engine=engine, cases=cases)
    assert printed == [covered]

    narrower = AuthorizationEngine([RolePolicy({"nobody"})])
    printed.clear()
    run(
        change,
        print=lambda *words: printed.append(" ".join(words)),
        current_engine=engine,
        proposed_engine=narrower,
        cases=cases,
    )
    assert len(printed) == 2
    with pytest.raises(AssertionError):
        run(change, current_engine=narrower, proposed_engine=engine, cases=cases)
    run(lint, POLICIES=[owner_or_finance, device]).test_policies_have_no_lint_warnings()


# -- signed policies ---------------------------------------------------------


def test_the_guide_to_the_policy_format() -> None:
    release, hybrid = read("docs/policy-format.md")
    pair = {"policy-2026-ed25519": "ed25519", "policy-2026-ml-dsa-65": "ml-dsa-65"}
    kept: list[int] = []

    page = run(
        hybrid,
        KeySigner=lambda key, key_id, algorithm: Key(key_id, algorithm),
        KeyVerifier=lambda keys: Key(*next((name, pair[name]) for name in keys)),
        policy=ANALYSTS,
        **dict.fromkeys(["ed25519_private_key", "ed25519_public_key"]),
        **dict.fromkeys(["ml_dsa_private_key", "ml_dsa_public_key"]),
    )

    assert page.restored.to_dict() == ANALYSTS.to_dict()
    # The release of the first example is signed with the keys of the second.
    page = run(
        release,
        policies=[ANALYSTS],
        signer=page.signer,
        verifier=page.verifier,
        issued_at=int(time.time()),
        last_accepted_sequence=42,
        save_last_accepted_sequence=kept.append,
    )
    assert page.engine.authorize(ADA, "report.read", OWN).allowed and kept == [42]


def test_the_guide_to_reloading_a_policy_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    start, _, rules, hangup, refreshed, _, fetched = read("docs/policy-source.md")
    file, stored = tmp_path / "policies.signed.json", tmp_path / "policy-sequence"
    path = {"/etc/myapp/policies.signed.json": file.as_posix()}
    everyone = AttributePolicy(ROLES.exists(), actions={"report.read"}, name="everyone")

    def publish(sequence: int, *policies: AttributePolicy) -> None:
        document = dumps_signed_policy_set(policies, Key(), sequence=sequence, audience="prod")
        file.write_text(document, encoding="utf-8")

    publish(1, ANALYSTS)
    alerts: list[tuple[object, ...]] = []
    page = run(
        start,
        replace={**path, "/var/lib/myapp/policy-sequence": stored.as_posix()},
        verifier=Key(),
        code_policies=[TenantBoundaryPolicy()],
        sink=None,
        subject=ADA,
        resource=OWN,
    )
    assert page.decision.allowed and stored.read_text(encoding="ascii").strip() == "1"
    publish(2, everyone)
    if hasattr(signal, "SIGHUP"):
        before = signal.getsignal(signal.SIGHUP)
        try:
            run(hangup, managed=page.managed)
            signal.raise_signal(signal.SIGHUP)
        finally:
            signal.signal(signal.SIGHUP, before)
        assert page.managed.authorize(GUEST, "report.read", OWN).allowed
        assert not page.managed.authorize(GUEST, "report.read", FOREIGN).allowed
    page.managed.refresh()
    publish(1, ANALYSTS)
    result = page.managed.refresh()
    assert result.status is RefreshStatus.REJECTED
    run(refreshed, alert=lambda *words: alerts.append(words)).on_refresh(result)
    assert alerts == [("policy refresh rejected", result.reason, result.sequence)]

    asked: list[tuple[str, float]] = []
    answer = io.BytesIO(file.read_bytes())
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda url, timeout: asked.append((url, timeout)) or nullcontext(answer),
    )
    page = run(fetched)
    assert page.source.read() == file.read_text(encoding="utf-8")
    assert asked == [(page.POLICY_URL, 5)]

    # The rules a release must keep.
    admins = AttributePolicy(
        AllOf(
            ROLES.contains("admin"),
            SubjectAttribute("tenant_id").equals(ResourceAttribute("tenant_id")),
        ),
        actions={"user.manage", "document.delete"},
        name="admins",
    )
    ours = {
        "ManagedPolicySet": ManagedPolicySet,
        "FilePolicySource": FilePolicySource,
        "verifier": Key(),
        "build_engine": lambda release: AuthorizationEngine(release.policies),
    }
    text = {**path, 'key_ids={"release-2027"},': 'key_ids={"release-2027"}, audience="prod",'}
    publish(3, admins)
    managed = run(rules, replace=text, **ours).managed
    assert managed.authorize(person("root", "admin", tenant_id="acme"), "user.manage", OWN).allowed
    publish(4, admins, everyone)
    result = managed.refresh()
    assert (result.status, result.reason) == (
        RefreshStatus.REJECTED,
        "The new release breaks an invariant.",
    )
    with pytest.raises(PolicyInvariantError):
        run(rules, replace=text, **ours)


def test_the_guide_to_proofs() -> None:
    rules, exports, compared, in_a_test = read("docs/policy-proofs.md")
    printed: list[tuple[object, ...]] = []
    delete = RolePolicy({"admin"}, actions={"document.delete"})
    engine = AuthorizationEngine([TenantBoundaryPolicy(), delete])

    page = run(*(rules, in_a_test), engine=engine)
    page.test_the_policy_invariants_hold()
    with pytest.raises(AssertionError, match="only admins delete"):
        run(rules, engine=AuthorizationEngine([AuthenticatedPolicy()]))

    exported = value(exports, Invariant=page.Invariant, SUBJECT_ROLES=page.SUBJECT_ROLES)
    export = RolePolicy({"admin"}, actions={"report.export"})
    session = SessionAssurancePolicy()
    assert page.prove(AuthorizationEngine([session, export]), [exported]).ok
    assert not page.prove(AuthorizationEngine([session, delete]), [exported]).ok

    page = run(
        compared,
        print=lambda *words: printed.append(words),
        current_engine=engine,
        proposed_engine=AuthorizationEngine([delete]),
    )
    assert (page.comparison.relation, page.comparison.exact) == ("wider", True)
    ((action, request),) = printed
    assert action == request.action == "document.delete"
    assert page.proposed_engine.decide(request).allowed and not engine.decide(request).allowed


# -- logs --------------------------------------------------------------------


def test_the_guide_to_logs(caplog: pytest.LogCaptureFixture) -> None:
    pytest.importorskip("prometheus_client")
    (sinks,) = read("docs/observability.md")
    caplog.set_level("INFO", logger="access_gate.audit")

    engine = run(sinks, policies=REPORTS).engine
    engine.authorize(person("user-8", tenant_id="acme"), "report.read", OWN)

    assert [record.getMessage() for record in caplog.records] == printed_in("docs/observability.md")


# -- stored rows -------------------------------------------------------------


@pytest.fixture(scope="module")
def stored(request: pytest.FixtureRequest) -> Iterator[Any]:
    """Tables for Django's users and for the models that the guides name."""

    pytest.importorskip("django")
    from django.contrib.auth.models import Group, User
    from django.core.management import call_command
    from django.db import connection, models

    class Project(models.Model):
        tenant_id = models.CharField(max_length=20)

        class Meta:
            app_label = "filtering_tests"

    class Document(models.Model):
        title = models.CharField(max_length=20, default="", blank=True)
        owner = models.ForeignKey(User, null=True, on_delete=models.CASCADE)
        tenant_id = models.CharField(max_length=20, null=True)
        status = models.CharField(max_length=20)
        shared_with = models.ManyToManyField(User, related_name="+")
        project = models.ForeignKey(Project, null=True, on_delete=models.CASCADE)
        groups = models.ManyToManyField(Group, related_name="+")

        class Meta:
            app_label = "filtering_tests"

    class Share(models.Model):
        document = models.ForeignKey(Document, on_delete=models.CASCADE, related_name="shares")
        user = models.ForeignKey(User, on_delete=models.CASCADE)
        revoked = models.BooleanField(default=False)
        expires_at = models.DateTimeField()

        class Meta:
            app_label = "filtering_tests"

    class Passage(models.Model):
        document = models.ForeignKey(Document, on_delete=models.CASCADE)
        text = models.CharField(max_length=20)
        embedding = models.FloatField()

        class Meta:
            app_label = "filtering_tests"

    class PolicySequence(models.Model):
        sequence = models.BigIntegerField()

        class Meta:
            app_label = "documents"

    # pytest-django, where it is installed, blocks the database by default.
    django = request.config.pluginmanager.hasplugin("django")
    blocker = request.getfixturevalue("django_db_blocker") if django else None
    made = (Project, Document, Share, Passage, PolicySequence)
    with blocker.unblock() if blocker else nullcontext():
        call_command("migrate", verbosity=0)
        with connection.schema_editor() as editor:
            for model in made:
                editor.create_model(model)
        yield SimpleNamespace(User=User, Group=Group, **{model.__name__: model for model in made})
        with connection.schema_editor() as editor:
            for model in reversed(made):
                editor.delete_model(model)


def test_a_sequence_store_of_ones_own(stored: Any) -> None:
    _, _, _, _, _, store, _ = read("docs/policy-source.md")
    sequences = run(store, PolicySequence=stored.PolicySequence).DatabaseSequenceStore()

    assert sequences.load() is None
    for sequence in (3, 3, 7):
        sequences.save(sequence)
        assert sequences.load() == sequence
    with pytest.raises(RuntimeError, match="a higher sequence"):
        sequences.save(6)
    assert sequences.load() == 7


def test_a_user_without_a_team_has_a_list_with_a_null(stored: Any) -> None:
    _, _, _, teams, *_ = read("docs/abac.md")
    user = stored.User.objects.create(username="without a team")
    # Django's own groups are such a relation.
    source = teams._replace(source=teams.source.replace("teams__id", "groups__id"))

    assert value(source, User=stored.User, user=user) == [None]
    assert list(user.groups.values_list("id", flat=True)) == []


READERS = [
    TenantBoundaryPolicy(),
    OwnerPolicy(on_miss=MissEffect.ABSTAIN),
    AttributePolicy(
        ResourceAttribute("status").equals("published"),
        on_no_match=MissEffect.ABSTAIN,
        name="published",
    ),
]


def test_the_readme_lists_what_the_policies_allow(stored: Any) -> None:
    lists, search = read(README)[10:12]
    ada, bob = (stored.User.objects.create(username=name) for name in ("ada m.", "bob m."))
    documents = [
        stored.Document.objects.create(owner=owner, tenant_id=tenant, status="draft")
        for owner, tenant in ((ada, "acme"), (bob, "acme"), (bob, "acme"), (ada, "globex"))
    ]
    documents[1].shared_with.add(ada)
    readers = AttributePolicy(
        ResourceAttribute("readers").contains(AttributeRef(AttributeSource.SUBJECT, "id")),
        on_no_match=MissEffect.ABSTAIN,
        name="readers",
    )
    engine = AuthorizationEngine([*READERS[:2], readers])
    subject = person(str(ada.pk), tenant_id="acme")

    page = run(lists, Document=stored.Document, engine=engine)
    assert set(page.list_documents(subject)) == set(documents[:2])
    assert [page.may_read(subject, each) for each in documents] == [True, True, False, False]

    storing = run(read(RETRIEVAL)[0])
    passages = [storing.facts_about(each) for each in documents]
    collection = SimpleNamespace(
        query=lambda *, query_texts, where, n_results: [
            number for number, each in enumerate(passages) if stores.in_chroma(where, each)
        ]
    )
    page = run(search, engine=engine, collection=collection, PASSAGES=storing.PASSAGES)
    assert page.passages_for(subject, "How many days off do I have?") == [0, 1]


def test_the_guide_to_filters_in_django(stored: Any) -> None:
    model, schema, _, can_be, _, form, *_, checked = read("docs/filtering.md")
    ada, bob = (stored.User.objects.create(username=name) for name in ("ada", "bob"))
    documents = [
        stored.Document.objects.create(owner=owner, tenant_id=tenant, status=status)
        for owner in (ada, bob, None)
        for tenant in ("acme", "globex", None)
        for status in ("draft", "published")
    ]
    for document in documents[8:]:
        document.shared_with.add(bob, *[ada] * (document.tenant_id != "globex"))
    subject = person(str(ada.pk), tenant_id="acme")
    readers = AttributePolicy(
        ResourceAttribute("readers").contains(AttributeRef(AttributeSource.SUBJECT, "id")),
        on_no_match=MissEffect.ABSTAIN,
        name="readers",
    )
    engine = AuthorizationEngine([*READERS, readers])

    page = run(model, Document=stored.Document, engine=engine, subject_for=lambda request: subject)
    seen = set(page.list_documents(None))
    assert seen == {document for document in documents if page.may_read(None, document)}
    # Two that are hers, a published one, and two that are shared with her.
    assert len(seen) == 5
    run(
        checked,
        rows=engine.resource_filter(subject, "document:read", page.DOCUMENTS),
        SAMPLE_DOCUMENTS=documents,
        object_resource=page.model_resource,
        DOCUMENTS=page.DOCUMENTS,
        engine=engine,
        subject=subject,
    )

    # Of someone else, and then with what was submitted.
    from django import forms
    from django.core.exceptions import PermissionDenied

    from access_gate.adapters.django import DjangoAuthorizer

    fields = forms.modelform_factory(stored.Document, fields=["owner", "title"])
    view = run(
        form,
        authorizer=DjangoAuthorizer(engine, lambda request: subject),
        DOCUMENTS=page.DOCUMENTS,
        Document=stored.Document,
        DocumentForm=fields,
    )

    def submit(document: Any, **submitted: object) -> None:
        request = SimpleNamespace(POST=submitted, method="POST", path="/")
        view.edit_document(request, document.pk)
        document.refresh_from_db()

    document = documents[6]
    with pytest.raises(PermissionDenied):
        submit(document, owner=ada.pk)
    # The mistake that the guide warns of: whoever submits themselves may.
    assert not page.may_read(None, document)
    assert fields({"owner": ada.pk}, instance=document).is_valid()
    assert page.may_read(None, document)
    submit(documents[0], owner=ada.pk, title="new")
    assert documents[0].title == "new"
    # Hers and a draft, so nobody else's rule lets her give it to him.
    with pytest.raises(PermissionDenied):
        submit(documents[0], owner=bob.pk, title="given away")
    documents[0].refresh_from_db()
    assert (documents[0].owner, documents[0].title) == (ada, "new")

    # The schema that the guide writes by hand is the one it takes from the model.
    by_hand = run(schema).DOCUMENTS
    assert by_hand.attributes == page.DOCUMENTS.attributes and by_hand.absent == {"legacy_flag"}
    people = dict.fromkeys(("READER", "EDITOR", "AUDITOR"), ADA)
    page = run(schema, can_be, engine=engine, ANONYMOUS=Subject("", authenticated=False), **people)
    page.test_the_document_list_can_be_filtered()


def test_the_guide_to_filters_over_shares_and_groups(stored: Any) -> None:
    _, _, shared, _, paths, *_ = read("docs/filtering.md")
    ada, bob = (stored.User.objects.create(username=name) for name in ("ada s.", "bob s."))
    staff, guests = (stored.Group.objects.create(name=name) for name in ("staff", "guests"))
    acme, globex = (stored.Project.objects.create(tenant_id=name) for name in ("acme", "globex"))
    now, hour = datetime.now(timezone.utc), timedelta(hours=1)

    def document(project: Any, *shares: tuple[Any, bool, datetime], groups: Any = ()) -> Any:
        made = stored.Document.objects.create(owner=bob, project=project)
        made.groups.set(groups)
        for user, revoked, until in shares:
            made.shares.create(user=user, revoked=revoked, expires_at=until)
        return made

    visible = [
        document(acme, (ada, False, now + hour), (bob, False, now + hour)),
        document(acme, groups=[staff, guests]),
        document(acme, (ada, True, now + hour), (ada, False, now + hour)),
    ]
    hidden = [
        document(acme, (ada, True, now + hour), (bob, False, now + hour)),
        document(acme, (ada, False, now - hour)),
        document(acme, groups=[guests]),
        document(globex, (ada, False, now + hour), groups=[staff]),
        document(None, (ada, False, now + hour), groups=[staff]),
    ]
    subject = person(str(ada.pk), tenant_id="acme", groups=["staff"])

    page = run(shared, paths, Document=stored.Document)
    rows = page.engine.resource_filter(subject, "document:read", page.DOCUMENTS)
    mine = stored.Document.objects.filter(pk__in=[each.pk for each in (*visible, *hidden)])

    assert list(page.filter_queryset(mine, rows).order_by("pk")) == visible
    assert list(mine.filter(page.to_q(rows)).order_by("pk")) == visible
    for each in (*visible, *hidden):
        resource = page.model_resource(each, page.DOCUMENTS)
        decision = page.engine.authorize(subject, "document:read", resource)
        assert decision.allowed is (each in visible)


def test_the_guide_to_filters_in_sqlalchemy() -> None:
    sa = pytest.importorskip("sqlalchemy")
    from sqlalchemy.orm import DeclarativeBase, Session, mapped_column, relationship

    _, _, shared, *_, query, others, resource, _, _ = read("docs/filtering.md")

    class Base(DeclarativeBase):
        pass

    grouped, members = (
        sa.Table(
            name,
            Base.metadata,
            *(sa.Column(column, sa.Integer) for column in ("document_id", "group_id")),
            *(sa.Column(column, sa.Integer) for column in ("project_id", "user_id")),
        )
        for name in ("grouped", "members")
    )

    class Project(Base):
        __tablename__ = "project"
        id = mapped_column(sa.Integer, primary_key=True)
        tenant_id = mapped_column(sa.String(20))

    class Share(Base):
        __tablename__ = "share"
        id = mapped_column(sa.Integer, primary_key=True)
        document_id = mapped_column(sa.ForeignKey("document.id"))
        user_id = mapped_column(sa.Integer)
        revoked = mapped_column(sa.Boolean, default=False)

    class Group(Base):
        __tablename__ = "group"
        id = mapped_column(sa.Integer, primary_key=True)
        name = mapped_column(sa.String(20))

    class Document(Base):
        __tablename__ = "document"
        id = mapped_column(sa.Integer, primary_key=True)
        owner_id = mapped_column(sa.Integer)
        project_id = mapped_column(sa.ForeignKey("project.id"))
        project = relationship(Project)
        shares = relationship(Share)
        groups = relationship(
            Group,
            secondary=grouped,
            primaryjoin=id == sa.orm.foreign(grouped.c.document_id),
            secondaryjoin=Group.id == sa.orm.foreign(grouped.c.group_id),
        )

    page = run(
        *(shared, query, others, resource),
        Document=Document,
        Project=Project,
        Share=Share,
        Group=Group,
        members=members,
        subject=person("7", tenant_id="acme", groups=["staff"]),
    )

    database = sa.create_engine("sqlite://")
    Base.metadata.create_all(database)
    with Session(database) as session:
        acme, globex = Project(tenant_id="acme"), Project(tenant_id="globex")
        staff, guests = Group(name="staff"), Group(name="guests")
        for owner, project, shares, groups in [
            (7, acme, [], []),
            (8, acme, [Share(user_id=7)], [guests]),
            (8, acme, [Share(user_id=9)], [guests, staff]),
            (8, acme, [Share(user_id=7, revoked=True), Share(user_id=9)], [guests]),
            (7, globex, [Share(user_id=7)], [staff]),
            (None, None, [Share(user_id=7)], [staff]),
        ]:
            session.add(Document(owner_id=owner, project=project, shares=shares, groups=groups))
            session.flush()
        assert [each.id for each in session.scalars(page.statement)] == [1, 2, 3]
        for document in session.scalars(sa.select(Document)):
            assert page.may_read(page.subject, document) is (document.id in {1, 2, 3})
        # Whoever is a member of its project is in the list of a document.
        session.execute(members.insert(), [{"project_id": 2, "user_id": 5}])
        schema = page.columns_schema({"members": page.MEMBERS}, kind="document", text=["members"])
        engine = AuthorizationEngine(
            [AttributePolicy(ResourceAttribute("members").contains("5"), name="members")]
        )
        rows = engine.resource_filter(ADA, "document:read", schema)
        found = session.scalars(page.filter_select(sa.select(Document), rows))
        assert [each.id for each in found] == [5]
    database.dispose()


def test_the_guide_to_filters_in_sqlmodel() -> None:
    sa, sqlmodel = pytest.importorskip("sqlalchemy"), pytest.importorskip("sqlmodel")
    from access_gate.adapters.sqlalchemy import columns_schema, filter_select, related

    *_, models, _ = read("docs/filtering.md")
    text = (ROOT / "docs/filtering.md").read_text(encoding="utf-8")
    (rule,) = re.findall(r"A policy for it says `(.*)`", text)
    published = AttributePolicy(
        eval(rule, {"ResourceAttribute": ResourceAttribute}),  # noqa: S307
        on_no_match=MissEffect.ABSTAIN,
        name="published",
    )
    shared = AttributePolicy(
        ResourceAttribute("readers").contains(SubjectAttribute("number")),
        on_no_match=MissEffect.ABSTAIN,
        name="shared",
    )
    engine = AuthorizationEngine([TenantBoundaryPolicy(), published, shared])
    page = run(
        models,
        columns_schema=columns_schema,
        filter_select=filter_select,
        related=related,
        engine=engine,
    )
    subject = person("7", tenant_id="acme", number="7")

    database = sa.create_engine("sqlite://")
    sqlmodel.SQLModel.metadata.create_all(database)
    draft, public = page.Status
    with sqlmodel.Session(database) as session:
        for tenant, status, readers in (
            ("acme", public, {}),
            ("acme", draft, {7: False}),
            ("acme", draft, {7: True, 8: False}),
            ("globex", public, {7: False}),
        ):
            shares = [page.ReportReader(user_id=who, revoked=no) for who, no in readers.items()]
            session.add(page.Report(tenant_id=tenant, owner_id=1, status=status, readers=shares))
            session.flush()
        assert [each.id for each in page.visible_reports(session, subject)] == [1, 2]
        for report in session.exec(sqlmodel.select(page.Report)):
            held = [one.user_id for one in report.readers if not one.revoked]
            resource = page.REPORTS.resource({**report.model_dump(), "readers": held}, report.id)
            decision = engine.authorize(subject, "report:read", resource)
            assert decision.allowed is (report.id in {1, 2})
        with pytest.raises(AuthorizationDenied):
            page.visible_reports(session, person("7"))
    database.dispose()
    engine = AuthorizationEngine([AttributePolicy(ResourceAttribute("status").equals(public))])
    with pytest.warns(FutureWarning, match="compares a member of .*Status with a plain"):
        assert engine.resource_filter(subject, "report:read", page.REPORTS).is_never


# -- frameworks --------------------------------------------------------------

MEMBERS = [
    SessionAssurancePolicy(actions={"payout.approve"}, required_authentication_methods={"otp"}),
    RolePolicy({"member"}, on_miss=MissEffect.ABSTAIN),
    OwnerPolicy(actions={"report.read", "report.update"}, on_miss=MissEffect.ABSTAIN),
]
MEMBER = SimpleNamespace(id=7, roles=["member"])
OWNER, STRANGER = SimpleNamespace(id=8, roles=[]), SimpleNamespace(id=9, roles=[])
STORED = {"r-1": SimpleNamespace(id="r-1", owner_id="8")}
STEP_UP = ("step_up", ["otp"])
# Of the list, of a report that there is, and of one that there is not.
ANSWERS = {None: [403, 403, 404], 7: [200, 200, 404], 8: [403, 200, 404], 9: [403, 403, 404]}


RETRIEVAL = "docs/retrieval.md"


def a_document(tenant: str | None, owner: int | None, status: str, *readers: int) -> Any:
    people = [SimpleNamespace(pk=number) for number in readers]
    shared_with = SimpleNamespace(all=lambda: people)
    return SimpleNamespace(
        tenant_id=tenant, owner_id=owner, status=status, shared_with=shared_with
    )


def test_the_guide_to_retrieval_in_each_store(monkeypatch: pytest.MonkeyPatch) -> None:
    facts, policies, qdrant, chroma, mongodb, elastic, _, _, agent, custom, _ = read(RETRIEVAL)
    page = run(facts, policies)
    subject = person("7", tenant_id="acme")
    documents = {
        "mine": a_document("acme", 7, "draft"),
        "shared with me": a_document("acme", 1, "published", 2, 7),
        "shared with others": a_document("acme", 1, "published", 2),
        "of another tenant": a_document("globex", 7, "published", 7),
    }
    shelf = {name: {**page.facts_about(each), "text": name} for name, each in documents.items()}
    assert shelf["shared with me"]["readers"] == [2, 7]
    decided = [
        name
        for name, each in shelf.items()
        if page.engine.authorize(subject, "document:read", page.PASSAGES.resource(each)).allowed
    ]
    assert decided == ["mine", "shared with me"]
    # What the text beside it says of a fact that is missing.
    for tenant, owner, missing in ((None, 7, "tenant_id"), ("acme", None, "owner_id")):
        with pytest.raises(ValueError, match=missing):
            page.facts_about(a_document(tenant, owner, "draft"))
    with pytest.raises(AuthorizationDenied):
        page.readable_by(person("7"))

    def found(holds: Any, condition: Any, **passage: Any) -> list[str]:
        return [name for name, each in shelf.items() if holds(condition, {**each, **passage})]

    # Qdrant, whose client has a class for a filter.
    def query_points(name: str, *, query: Any, query_filter: Any, limit: int) -> Any:
        texts = found(stores.in_qdrant, query_filter)
        return SimpleNamespace(points=[SimpleNamespace(payload={"text": text}) for text in texts])

    client = ModuleType("qdrant_client")
    client.models = SimpleNamespace(  # type: ignore[attr-defined]
        Filter=SimpleNamespace(model_validate=dict)
    )
    monkeypatch.setitem(sys.modules, "qdrant_client", client)
    brought = {
        **vars(page),
        "subject": subject,
        "question": "How many days off do I have?",
        "embed": lambda text: [1.0, 0.5],
    }
    searching = run(qdrant, **{**brought, "client": SimpleNamespace(query_points=query_points)})
    assert searching.search(subject, "days off") == decided
    # In an agent, with nobody else to ask for.
    tools_for = run(agent, search=searching.search).tools_for
    [tool] = tools_for(subject)
    assert tool("days off") == decided and list(tool.__annotations__) == ["question", "return"]
    [tool] = tools_for(person("7"))
    assert tool("days off") == ["You may not read any of these documents."]

    collection = SimpleNamespace(
        query=lambda *, query_texts, where, n_results: found(stores.in_chroma, where)
    )
    done = run(chroma, **brought, collection=collection)
    assert done.found == decided

    def aggregate(stages: list[dict[str, Any]]) -> list[str]:
        [stage] = stages
        return found(stores.in_vector_search, stage["$vectorSearch"]["filter"])

    database = SimpleNamespace(
        documents=SimpleNamespace(find=lambda query: found(stores.in_mongodb, query)),
        passages=SimpleNamespace(aggregate=aggregate),
    )
    asked = run(mongodb, **{**brought, "rows": done.rows}, database=database)
    assert (asked.documents, asked.passages) == (decided, decided)

    mapped = {name: {"type": "keyword"} for name in ("tenant_id", "status")}
    mapped |= {name: {"type": "long"} for name in ("owner_id", "readers")}
    mappings = {"passages-1": {"mappings": {"properties": mapped}}}

    def search(*, index: str, query: Any, knn: Any) -> list[str]:
        halves = (query["bool"]["filter"], knn["filter"])
        hits = [found(stores.in_elasticsearch, {"bool": {"filter": half}}) for half in halves]
        assert hits[0] == hits[1]
        return hits[0]

    indices = SimpleNamespace(get_mapping=lambda *, index: mappings)
    brought |= {"rows": done.rows, "client": SimpleNamespace(search=search, indices=indices)}
    asked = run(elastic, **brought)
    assert asked.found == decided
    mapped["status"] = {"type": "text"}
    with pytest.raises(ValueError, match="passages-1: status is mapped as text, not as keyword"):
        run(elastic, **brought)

    published = {"term": {"status": {"value": "published"}}}
    also = run(custom, rows=done.rows, elasticsearch_filter=asked.elasticsearch_filter)
    body = also.also_readable({"knn": {"filter": [published]}}, "days off")
    assert body == {"knn": {"filter": [published, asked.readable]}}


ME = AttributeRef(AttributeSource.SUBJECT, "id")
IN_STORES = {
    "Qdrant": (qdrant_filter, stores.in_qdrant),
    "Chroma": (chroma_where, stores.in_chroma),
    "MongoDB": (mongodb_filter, stores.in_mongodb),
    "`$vectorSearch`": (mongodb_vector_filter, stores.in_vector_search),
    "Elasticsearch": (elasticsearch_filter, stores.in_elasticsearch),
}


def table_under(document: str, title: str) -> list[list[str]]:
    """The cells of the first table after these words."""

    _, _, rest = (ROOT / document).read_text(encoding="utf-8").partition(title)
    lines = rest[rest.index("\n|") + 1 :].splitlines()
    table = takewhile(lambda line: line.startswith("|"), lines)
    return [[cell.strip() for cell in row.strip("|").split("|")] for row in table]


def rows_for(condition: Any, subject: Subject, name: str, *declared: Any, **options: Any) -> Any:
    schema = ResourceSchema("document", {name: ResourceField(name, *declared, **options)})
    engine = AuthorizationEngine([AttributePolicy(condition)])
    return engine.resource_filter(subject, "document:read", schema)


def test_the_guide_to_retrieval_on_a_passage_that_lacks_a_fact() -> None:
    status, barred = ResourceAttribute("status"), ResourceAttribute("barred")
    one = (ADA, "status", FieldType.STRING)
    several = (ADA, "barred", FieldType.STRING)
    whole = {"nullable": False}
    ruled_out = {
        '`status.not_equals("draft")`, no status': rows_for(
            status.not_equals("draft"), *one, **whole
        ),
        "`barred.does_not_contain(me)`, no list": rows_for(
            barred.does_not_contain(ME), *several, many=True, **whole
        ),
    }
    asked_for = [
        rows_for(status.equals("published"), *one, **whole),
        rows_for(barred.contains(ME), *several, many=True, **whole),
    ]
    _, _, *rows = table_under(RETRIEVAL, "rules something out can:")
    said = {rule: set(where.split(":")[0].split(", ")) - {"OpenSearch"} for rule, where in rows}

    assert said == {
        rule: {name for name, (made, holds) in IN_STORES.items() if holds(made(condition), {})}
        for rule, condition in ruled_out.items()
    }
    for condition in asked_for:
        assert not any(holds(made(condition), {}) for made, holds in IN_STORES.values())


def test_the_guide_to_retrieval_on_what_a_store_cannot_ask() -> None:
    text, whole = FieldType.STRING, {"nullable": False}
    subject = Subject(str(UUID(int=7)), attributes={"labels": ["a"]})
    asked: dict[str, tuple[str, Any]] = {
        "`labels.subset_of(mine)`: nothing else in the list": (
            "labels",
            rows_for(
                ResourceAttribute("labels").subset_of(SubjectAttribute("labels")),
                *(subject, "labels", text),
                many=True,
                **whole,
            ),
        ),
        "`status.equals(None)`: there is no value": (
            "status",
            rows_for(ResourceAttribute("status").equals(None), subject, "status", text),
        ),
        "`barred.does_not_contain(me)`, and the list can be null": (
            "barred",
            rows_for(
                ResourceAttribute("barred").does_not_contain(ME), subject, "barred", text, many=True
            ),
        ),
        "A key that is a `UUID` or an `ObjectId`, not its text": (
            "owner_id",
            rows_for(
                ResourceAttribute("owner_id").equals(ME), subject, "owner_id", FieldType.UUID_TEXT
            ),
        ),
        "A list of booleans": (
            "flags",
            rows_for(
                ResourceAttribute("flags").contains(True),
                *(subject, "flags", FieldType.BOOLEAN),
                many=True,
                **whole,
            ),
        ),
    }
    [_, *names], _, *rows = table_under(RETRIEVAL, "Of the rest:")
    assert [name.removesuffix(", OpenSearch") for name in names] == list(IN_STORES)
    assert [rule for rule, *_ in rows] == list(asked)
    for rule, *cells in rows:
        name, condition = asked[rule]
        for cell, (made, _) in zip(cells, IN_STORES.values(), strict=True):
            if cell == "yes":
                assert made(condition), rule
            else:
                with pytest.raises(FilterNotSupported, match=f"resource.attributes.{name}: "):
                    made(condition)
                assert cell == "no", rule


def test_the_guide_to_retrieval_in_postgresql(
    stored: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, policies, *_, nearest, options, _, _, again = read(RETRIEVAL)
    from access_gate.adapters.django_orm import model_schema

    settings: dict[str, Any] = {"default": {"ENGINE": "django.db.backends.postgresql"}}
    run(options, DATABASES=settings)
    assert settings["default"]["OPTIONS"]["options"].startswith("-c hnsw.iterative_scan=")

    ada, bob = (stored.User.objects.create(username=name) for name in ("ada r.", "bob r."))
    documents = [
        stored.Document.objects.create(owner=owner, tenant_id=tenant, status="published")
        for owner, tenant in ((ada, "acme"), (bob, "acme"), (bob, "acme"), (ada, "globex"))
    ]
    documents[1].shared_with.add(ada)
    for number, each in enumerate(documents * 2):
        each.passage_set.create(text=f"{number}", embedding=-number)

    # The type of the column and the distance come with pgvector.
    pgvector = ModuleType("pgvector.django")
    pgvector.CosineDistance = lambda column, vector: column  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "pgvector", ModuleType("pgvector"))
    monkeypatch.setitem(sys.modules, "pgvector.django", pgvector)
    subject = person(str(ada.pk), tenant_id="acme")
    page = run(
        policies,
        nearest,
        Passage=stored.Passage,
        subject=subject,
        question="",
        embed=lambda text: [1.0],
    )
    assert [passage.text for passage in page.nearest] == ["5", "4", "1", "0"]

    # What a store found, some of it from before a share was revoked.
    found = [{"document_id": each.pk, "text": str(each.pk)} for each in documents]
    readable = run(
        again,
        **{name: vars(page)[name] for name in ("engine", "filter_queryset")},
        Document=stored.Document,
        DOCUMENTS=model_schema(
            stored.Document,
            kind="document",
            attributes={"tenant_id": "tenant_id", "owner_id": "owner", "readers": "shared_with"},
            text=["owner_id", "readers"],
        ),
    ).still_readable
    assert readable(subject, found) == found[:2]
    documents[1].shared_with.clear()
    assert readable(subject, found) == found[:1]


def challenge_of(body: dict[str, Any]) -> dict[str, Any]:
    """The challenge in what ``challenge_denial`` answers."""

    return body["detail"]["challenge"] if "detail" in body else body["challenge"]


def test_the_guide_to_frameworks_with_django_rest_framework(stored: Any) -> None:
    pytest.importorskip("rest_framework")
    from rest_framework.response import Response
    from rest_framework.test import APIRequestFactory, force_authenticate

    page = run(read("docs/frameworks.md")[0], engine=AuthorizationEngine(MEMBERS))
    owner = stored.User.objects.create(username="an owner")
    kept = stored.Document.objects.create(owner=owner, status="draft")

    class Reports(page.ReportViewSet):  # type: ignore[misc,name-defined]
        queryset = stored.Document.objects.all()

        def list(self, request: Any) -> Response:
            return Response("listed")

        def retrieve(self, request: Any, pk: int) -> Response:
            return Response(self.get_object().pk)

    def ask(user: Any, action: str, **arguments: object) -> int:
        request = APIRequestFactory().get("/")
        force_authenticate(request, user)
        return Reports.as_view({"get": action})(request, **arguments).status_code

    owner.access_gate_roles = []
    assert (ask(owner, "list"), ask(owner, "retrieve", pk=kept.pk)) == (403, 200)
    owner.access_gate_roles = ["member"]
    assert ask(owner, "list") == 200
    stranger = stored.User.objects.create(username="a stranger")
    assert ask(stranger, "retrieve", pk=kept.pk) == 403


# Whoever owns a document may do everything with it, and everyone read a published one.
LISTED = [
    OwnerPolicy(
        actions={"document.read", "document.update", "document.delete"},
        on_miss=MissEffect.ABSTAIN,
    ),
    AttributePolicy(
        ResourceAttribute("status").equals("published"),
        actions={"document.read"},
        on_no_match=MissEffect.ABSTAIN,
        name="published",
    ),
    AuthenticatedPolicy(actions={"document.create"}),
    AttributePolicy(
        ResourceAttribute("tenant_id").equals(SubjectAttribute("tenant_id")),
        actions={"project.use"},
        name="own projects",
    ),
]
VISITOR = SimpleNamespace(pk=None, is_authenticated=False)


def test_the_guide_to_lists_with_django_rest_framework(stored: Any) -> None:
    pytest.importorskip("rest_framework")
    from rest_framework.test import APIRequestFactory, force_authenticate

    reports, view, serializer, *_ = read("docs/frameworks.md")
    names = {"Document": stored.Document, "Project": stored.Project}
    page = run(reports, serializer, view, engine=AuthorizationEngine(LISTED), **names)
    ada, bob = (stored.User.objects.create(username=name) for name in ("ada l.", "bob l."))
    ada.access_gate_attributes = {"tenant_id": "acme"}
    acme, globex = (stored.Project.objects.create(tenant_id=name) for name in ("acme", "globex"))
    mine, theirs, published = (
        stored.Document.objects.create(owner=owner, status=status)
        for owner, status in ((ada, "draft"), (bob, "draft"), (bob, "published"))
    )

    class Documents(page.DocumentViewSet):  # type: ignore[misc,name-defined]
        queryset = stored.Document.objects.filter(owner__in=[ada, bob]).order_by("pk")

    one = {"get": "retrieve", "patch": "partial_update", "delete": "destroy"}

    def ask(method: str, pk: int | None = None, user: Any = ada, **fields: object) -> Any:
        request = getattr(APIRequestFactory(), method)("/", fields, format="json")
        force_authenticate(request, user)
        served = Documents.as_view({"get": "list", "post": "create"} if pk is None else one)
        return served(request, **({} if pk is None else {"pk": pk}))

    assert [each["id"] for each in ask("get").data] == [mine.pk, published.pk]
    # What is published is for everyone. What is not is for nobody without an account.
    assert [each["id"] for each in ask("get", user=None).data] == [published.pk]
    assert ask("post", user=None, status="draft").status_code == 403
    for method in ("get", "patch", "delete"):
        hidden, missing = ask(method, theirs.pk), ask(method, 0)
        assert (hidden.status_code, hidden.data) == (missing.status_code, missing.data)
        assert hidden.status_code == 404
    assert ask("patch", published.pk, status="draft").status_code == 403
    assert ask("patch", mine.pk, status="sent").data["status"] == "sent"

    # A project of another tenant is one that does not exist.
    assert ask("post", status="draft", project=acme.pk).status_code == 201
    foreign, missing = (ask("post", status="draft", project=pk) for pk in (globex.pk, 0))
    assert (foreign.status_code, missing.status_code) == (400, 400)
    said = [str(answer.data["project"][0]) for answer in (foreign, missing)]
    assert said[0].replace(str(globex.pk), "0") == said[1]


def test_the_guide_to_lists_with_django(stored: Any) -> None:
    from django.core.exceptions import PermissionDenied
    from django.test import RequestFactory, override_settings

    _, _, _, _, _, listed, *_ = read("docs/frameworks.md")
    ada, bob = (stored.User.objects.create(username=name) for name in ("ada d.", "bob d."))
    for owner, status in ((ada, "draft"), (bob, "draft"), (bob, "published")):
        stored.Document.objects.create(owner=owner, status=status)
    page = run(listed, engine=AuthorizationEngine(LISTED), Document=stored.Document)
    every = "{% for one in LISTED %}{{ one.owner }}: {{ one.status }}; {% endfor %}"
    named = {"documents.html": "documents", "filtering_tests/document_list.html": "page_obj"}
    pages = {name: every.replace("LISTED", rows) for name, rows in named.items()}
    engine = {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "OPTIONS": {"loaders": [("django.template.loaders.locmem.Loader", pages)]},
    }

    def ask(view: Any, user: Any) -> str:
        request = RequestFactory().get("/")
        request.user = user
        answer = view(request)
        return (answer.render() if hasattr(answer, "render") else answer).content.decode()

    with override_settings(TEMPLATES=[engine]):
        for route in page.urlpatterns:
            for user, hers in ((ada, True), (bob, False), (VISITOR, False)):
                shown = ask(route.callback, user)
                assert "bob d.: published" in shown
                assert ("ada d.: draft" in shown) is hers
                assert ("bob d.: draft" in shown) is (user is bob)

    may_change = page.authorizer.require_filter("document.update", page.DOCUMENTS)
    with pytest.raises(PermissionDenied):
        ask(may_change(lambda request, rows: pytest.fail("the view ran")), VISITOR)


def test_the_guide_to_lists_with_fastapi_and_flask() -> None:
    sa = pytest.importorskip("sqlalchemy")
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("flask")
    from typing import Annotated

    from fastapi.testclient import TestClient
    from sqlalchemy.orm import DeclarativeBase, Session, mapped_column

    _, _, _, _, _, _, in_fastapi, in_flask, *_ = read("docs/frameworks.md")

    class Base(DeclarativeBase):
        pass

    class Document(Base):
        __tablename__ = "document"
        id = mapped_column(sa.Integer, primary_key=True)
        owner_id = mapped_column(sa.Integer)
        status = mapped_column(sa.String(20))

    database = sa.create_engine(
        "sqlite://", poolclass=sa.pool.StaticPool, connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(database)
    with Session(database) as session:
        for owner, status in ((7, "draft"), (8, "draft"), (8, "published")):
            session.add(Document(owner_id=owner, status=status))
        session.commit()

        who = SimpleNamespace(subject=person("7"))
        brought = {
            "engine": AuthorizationEngine(LISTED),
            "Document": Document,
            "Database": Annotated[Session, fastapi.Depends(lambda: session)],
            "database": session,
        }
        page = run(in_fastapi, current_subject=lambda request: who.subject, **brought)
        flask_names = {"DOCUMENTS": page.DOCUMENTS, "current_subject": lambda: who.subject}
        other = run(in_flask, **flask_names, **brought)
        with TestClient(page.app) as client:
            assert client.get("/documents").json() == [1, 3]
            assert other.app.test_client().get("/documents").json == [1, 3]
            who.subject = Subject("", authenticated=False)
            # What is published is public, so there is a list for everyone.
            assert client.get("/documents").json() == [3]
            assert other.app.test_client().get("/documents").json == [3]

    # What the guide warns of: a filter that nothing receives.
    guard = page.authorizer.require_filter("document.read", page.DOCUMENTS)
    page.app.get("/every", dependencies=[fastapi.Depends(guard)])(lambda: "every row")
    [listed, every] = (
        next(row for row in routes.fastapi_routes(page.app).routes if row.path == path)
        for path in ("/documents", "/every")
    )
    assert (listed.actions, every.actions) == (("document.read",), ())
    assert every.status is routes.RouteStatus.UNGUARDED
    [listed] = [row for row in routes.flask_routes(other.app).routes if row.path == "/documents"]
    assert listed.actions == ("document.read",)


def test_the_guide_to_frameworks_with_fastapi() -> None:
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    _, _, _, start, _, _, _, _, challenged, _, _, checked, _ = read("docs/frameworks.md")
    who = SimpleNamespace(user=None, session_assurance=None)

    async def load_report(identifier: str) -> Any:
        return STORED.get(identifier)

    def client(app: Any) -> Any:
        @app.middleware("http")
        async def sign_in(request: Any, call_next: Any) -> Any:
            request.state.user = who.user
            request.state.session_assurance = who.session_assurance
            return await call_next(request)

        return TestClient(app)

    engine = AuthorizationEngine(MEMBERS)
    page = run(start, engine=engine, load_report=load_report)
    http = client(page.app)
    answers = {}
    for user in (None, MEMBER, OWNER, STRANGER):
        who.user = user
        paths = ("/reports", "/reports/r-1", "/reports/r-2")
        answers[user and user.id] = [http.get(path).status_code for path in paths]
    assert answers == ANSWERS

    who.user = MEMBER
    inside = client(run(checked, engine=engine, current_subject=page.subject).app)
    authorizer = run(challenged, engine=engine, current_subject=page.subject).authorizer
    guarded = fastapi.FastAPI(dependencies=[fastapi.Depends(authorizer.require("payout.approve"))])
    guarded.post("/payouts/1/approval")(lambda: None)
    for app, told in ((inside, lambda answer: answer["detail"]), (client(guarded), challenge_of)):
        who.session_assurance = Evidence(authentication={})
        answer = app.post("/payouts/1/approval")
        assert answer.status_code == 403
        assert (told(answer.json())["action"], told(answer.json())["methods"]) == STEP_UP
        who.session_assurance = Evidence(status="unverified")
        answer = app.post("/payouts/1/approval")
        assert (answer.status_code, told(answer.json())["action"]) == (401, "sign_in")
        who.session_assurance = Evidence()
        assert app.post("/payouts/1/approval").status_code == 200


def test_the_guide_to_frameworks_with_flask() -> None:
    flask = pytest.importorskip("flask")
    _, _, _, _, start, _, _, _, _, challenged, *_ = read("docs/frameworks.md")
    _, managed, *_ = read("docs/policy-source.md")
    who = SimpleNamespace(user=None, session_assurance=None)

    def client(app: Any) -> Any:
        @app.before_request
        def sign_in() -> None:
            flask.g.user = who.user
            flask.g.session_assurance = who.session_assurance

        return app.test_client()

    engine = AuthorizationEngine(MEMBERS)
    page = run(start, engine=engine, load_report=STORED.get)
    page.app.get("/reports")(page.authorizer.require("report.list")(lambda: "listed"))
    http = client(page.app)
    who.user = OWNER
    assert http.get("/reports/r-2").status_code == 404
    who.user = STRANGER
    assert http.get("/reports/r-1").status_code == 403

    def approve(authorizer: Any) -> tuple[Any, Any]:
        app = flask.Flask("an_example")
        app.post("/")(authorizer.require("payout.approve")(lambda: "approved"))
        http = client(app)
        who.user, who.session_assurance = MEMBER, Evidence()
        approved = http.post("/")
        who.session_assurance = Evidence(authentication={})
        return approved.data, http.post("/")

    approved, refused = approve(
        run(challenged, engine=engine, current_subject=page.subject).authorizer
    )
    assert (approved, refused.status_code) == (b"approved", 403)
    told = challenge_of(refused.get_json())
    assert (told["action"], told["methods"]) == STEP_UP
    # An engine that reloads its policies takes the place of the engine.
    approved, refused = approve(
        run(managed, managed=engine, resolve_subject=page.subject).authorizer
    )
    assert (approved, refused.status_code) == (b"approved", 403)


def test_the_guide_to_frameworks_with_django() -> None:
    http = pytest.importorskip("django.http")
    from django.core.exceptions import PermissionDenied
    from django.test import override_settings

    *_, for_json, _, for_pages = read("docs/frameworks.md")
    request = http.HttpRequest()
    request.path = "/payouts/1/"
    engine = AuthorizationEngine(MEMBERS)

    def ask(example: Example, **session: Any) -> Any:
        guard = run(example, engine=engine).authorizer.require("payout.approve")
        roles = ["member"] if session.pop("member", True) else []
        request.user = SimpleNamespace(pk=7, is_authenticated=True, access_gate_roles=roles)
        request.session_assurance = Evidence(**session)
        with override_settings(ROOT_URLCONF=(), LOGIN_URL="/login/"):
            return guard(lambda request: "approved")(request)

    for example in (for_json, for_pages):
        assert ask(example) == "approved"
    answer = ask(for_json, authentication={})
    assert (answer.status_code, challenge_of(json.loads(answer.content))["action"]) == (
        403,
        "step_up",
    )
    assert ask(for_pages, authentication={})["Location"] == "/verify/?next=/payouts/1/"
    assert ask(for_pages, status="unverified")["Location"] == "/login/?next=/payouts/1/"
    with pytest.raises(PermissionDenied):
        ask(for_pages, member=False)


# -- writes ------------------------------------------------------------------

WRITES = "docs/writes.md"
A_MEMBERS = [
    TenantBoundaryPolicy(),
    AuthenticatedPolicy(actions={"document:read", "document:create", "document:update"}),
]


def test_the_guide_to_writes_on_both_states() -> None:
    engine = AuthorizationEngine(A_MEMBERS)
    title, _, *rows = table_under(WRITES, "`USING` and `WITH CHECK`")
    assert title[0] == "Someone of the tenant `acme`" and len(rows) == 5

    for what, stored_cell, written_cell, end in rows:
        # The tenants that it names, in their order, are those before the write and after it.
        named = re.findall(r"`(\w+)`", what)
        before, after = (
            Resource("document", "1", {"tenant_id": tenant}) for tenant in (named[0], named[-1])
        )
        if what.startswith("creates"):
            before = None
        decision = engine.authorize_write(ADA, "document:update", before, after)
        found = [
            engine.decide(request).allowed
            for request in write_requests(ADA, "document:update", before, after)
        ]
        said = ["denied", "allowed"]
        expected = [said[allowed] for allowed in found]
        if before is None:
            expected = ["there is none", *expected]
        elif not found[0]:
            expected = [expected[0], "not asked"]
        assert [stored_cell, written_cell] == expected, what
        refused = {"stored": "is not made", "written": "is undone"}
        state = str(decision.metadata["resource_state"])
        assert end == ("stays" if decision.allowed else refused[state]), what


def a_form(stored: Any) -> Any:
    from django import forms

    fields = ["title", "status", "tenant_id", "owner"]
    return forms.modelform_factory(stored.Document, fields=fields)


def test_the_guide_to_writes_in_django(stored: Any) -> None:
    from django.core.exceptions import PermissionDenied
    from django.http import Http404
    from django.test import RequestFactory

    in_views, renaming, *_ = read(WRITES)
    sink, ada = MemorySink(), stored.User.objects.create(username="ada w.")
    ada.access_gate_attributes = {"tenant_id": "acme"}
    page = run(
        in_views,
        engine=AuthorizationEngine(A_MEMBERS, audit_sink=sink),
        Document=stored.Document,
        DocumentForm=a_form(stored),
    )
    documents = stored.Document.objects
    ours, theirs = (
        documents.create(title="one", tenant_id=tenant, owner=ada, status="draft")
        for tenant in ("acme", "globex")
    )

    def submit(view: Any, tenant: str = "acme", **arguments: object) -> Any:
        submitted = {"title": "two", "status": "draft", "tenant_id": tenant, "owner": ada.pk}
        request = RequestFactory().post("/", submitted)
        request.user = ada
        return view.as_view()(request, **arguments)

    def kept(document: Any) -> tuple[str, str]:
        return documents.values_list("title", "tenant_id").get(pk=document.pk)

    assert submit(page.DocumentUpdate, pk=ours.pk)["Location"] == "/documents/"
    assert kept(ours) == ("two", "acme")
    with pytest.raises(PermissionDenied):
        submit(page.DocumentUpdate, "globex", pk=ours.pk)
    with pytest.raises(Http404):
        submit(page.DocumentUpdate, pk=theirs.pk)
    assert (kept(ours), kept(theirs)) == (("two", "acme"), ("one", "globex"))
    there_are = documents.count()
    with pytest.raises(PermissionDenied):
        submit(page.DocumentCreate, "globex")
    assert documents.count() == there_are
    assert submit(page.DocumentCreate).status_code == 302
    assert documents.count() == there_are + 1
    assert [(asked.action, decision.allowed) for asked, decision in sink.records] == [
        ("document:update", True),
        ("document:update", False),
        ("document:create", False),
        ("document:create", True),
    ]

    # What the user can do something about reaches them.
    second_factor = SessionAssurancePolicy(required_authentication_methods={"otp"})
    page = run(
        in_views,
        renaming,
        engine=AuthorizationEngine([*A_MEMBERS, second_factor]),
        Document=stored.Document,
        DocumentForm=a_form(stored),
    )

    def rename(**session: Any) -> Any:
        sent = json.dumps({"title": "three"})
        request = RequestFactory().post("/", sent, content_type="application/json")
        request.user = ada
        request.session_assurance = Evidence(subject_identifier=str(ada.pk), **session)
        return page.rename_document(request, ours.pk)

    answer = rename(authentication={})
    told = challenge_of(json.loads(answer.content))
    assert (answer.status_code, told["action"], told["methods"]) == (403, *STEP_UP)
    assert kept(ours) == ("two", "acme")
    assert json.loads(rename().content) == {"title": "three"}
    assert kept(ours) == ("three", "acme")


def test_the_guide_to_writes_on_several_objects_in_django(stored: Any) -> None:
    from django.core.exceptions import PermissionDenied
    from django.test import RequestFactory, override_settings

    in_views, _, archiving, *_ = read(WRITES)
    sink, ada = MemorySink(), stored.User.objects.create(username="ada of several")
    ada.access_gate_attributes = {"tenant_id": "acme"}
    policies = [
        TenantBoundaryPolicy(),
        OwnerPolicy(actions={"document:update", "document:delete"}),
        AuthenticatedPolicy(actions={"document:read"}),
    ]
    page = run(
        in_views,
        archiving,
        engine=AuthorizationEngine(policies, audit_sink=sink),
        Document=stored.Document,
        DocumentForm=None,
    )
    documents, project = stored.Document.objects, stored.Project.objects.create(tenant_id="acme")
    one, two, shared, theirs = (
        documents.create(tenant_id=tenant, owner=owner, status="draft", project=project)
        for tenant, owner in (("acme", ada), ("acme", ada), ("acme", None), ("globex", ada))
    )

    def ask(*chosen: Any, method: str = "post") -> int:
        request = getattr(RequestFactory(), method)("/", {"chosen": [one.pk for one in chosen]})
        request.user = ada
        with override_settings(ROOT_URLCONF=()):
            return int(page.archive_documents(request).status_code)

    def archived() -> set[int]:
        there = documents.filter(project=project, status="archived")
        return {*there.values_list("pk", flat=True)}

    assert ask(one, method="get") == 405
    # One of them may be read, and not changed.
    with pytest.raises(PermissionDenied):
        ask(one, shared)
    assert not archived()
    # Of one that she may not read she is told as little as of one that does not exist.
    assert ask(one, two, theirs) == 302
    assert archived() == {one.pk, two.pk}
    assert decided_in(sink) == [
        ("update", False, "stored", ()),
        ("update", True, "written", ("status",)),
        ("update", True, "written", ("status",)),
    ]

    # As the guide says of deletes: a project with the documents in it.
    request = RequestFactory().post("/")
    request.user = ada

    def delete_project() -> None:
        inside = documents.filter(project=project)
        with page.authorizer.writing(
            request, "document:delete", page.DOCUMENTS, inside, deletes=True
        ):
            project.delete()

    with pytest.raises(PermissionDenied):
        delete_project()
    assert documents.filter(project=project).count() == 4
    documents.filter(pk__in=[shared.pk, theirs.pk]).update(owner=ada, tenant_id="acme")
    project.refresh_from_db()
    sink.records.clear()
    delete_project()
    assert not documents.filter(pk__in=[one.pk, two.pk, shared.pk, theirs.pk]).exists()
    assert decided_in(sink) == [("delete", True, "stored", ())] * 4


def test_the_guide_to_writes_on_deletes_in_django(stored: Any) -> None:
    from django.core.exceptions import PermissionDenied
    from django.http import Http404
    from django.test import RequestFactory
    from django.views.generic import DeleteView

    in_views, _, _, deleting, *_ = read(WRITES)
    sink, ada = MemorySink(), stored.User.objects.create(username="ada of the deletes")
    ada.access_gate_attributes = {"tenant_id": "acme"}
    policies = [
        TenantBoundaryPolicy(),
        OwnerPolicy(actions={"document:delete"}),
        AuthenticatedPolicy(actions={"document:read"}),
    ]
    page = run(
        in_views,
        deleting,
        engine=AuthorizationEngine(policies, audit_sink=sink),
        Document=stored.Document,
        DocumentForm=None,
    )
    documents = stored.Document.objects
    ours, shared, theirs = (
        documents.create(title="one", tenant_id=tenant, owner=owner, status="draft")
        for tenant, owner in (("acme", ada), ("acme", None), ("globex", ada))
    )

    def ask(document: Any, method: str = "post", view: Any = page.DocumentDelete) -> Any:
        request = getattr(RequestFactory(), method)("/")
        request.user = ada
        return view.as_view()(request, pk=document.pk)

    # The page that asks whether to delete it is for those who may read it.
    assert ask(ours, "get").status_code == 200
    for method in ("get", "post"):
        with pytest.raises(Http404):
            ask(theirs, method)
    with pytest.raises(PermissionDenied):
        ask(shared)
    # This would go past the block.
    assert ask(ours, "delete").status_code == ask(shared, "delete").status_code == 405
    assert {one.pk for one in (ours, shared, theirs)} <= {*documents.values_list("pk", flat=True)}
    assert ask(ours)["Location"] == "/documents/"
    assert not documents.filter(pk=ours.pk).exists()
    assert decided_in(sink) == [("delete", False, "stored", ()), ("delete", True, "stored", ())]

    # As the guide says of it.
    class Careless(page.DocumentDelete):  # type: ignore[misc,name-defined]
        http_method_names = DeleteView.http_method_names

    assert ask(shared, "delete", Careless).status_code == 302
    assert not documents.filter(pk=shared.pk).exists() and len(sink.records) == 2


def test_the_guide_to_writes_in_django_rest_framework(stored: Any) -> None:
    pytest.importorskip("rest_framework")
    from rest_framework.decorators import action
    from rest_framework.response import Response
    from rest_framework.serializers import ModelSerializer
    from rest_framework.test import APIRequestFactory, force_authenticate

    class DocumentSerializer(ModelSerializer):  # type: ignore[misc]
        class Meta:
            model = stored.Document
            fields = ["id", "title", "status", "tenant_id", "owner"]

    in_views, _, _, _, in_a_view_set, *_ = read(WRITES)
    sink, ada = MemorySink(), stored.User.objects.create(username="ada v.")
    ada.access_gate_attributes = {"tenant_id": "acme"}
    owners = OwnerPolicy(actions={"document:delete"})
    page = run(
        in_views,
        in_a_view_set,
        engine=AuthorizationEngine([*A_MEMBERS, owners], audit_sink=sink),
        Document=stored.Document,
        DocumentForm=None,
        DocumentSerializer=DocumentSerializer,
    )
    documents = stored.Document.objects
    ours, theirs = (
        documents.create(title="one", tenant_id=tenant, owner=ada, status="draft")
        for tenant in ("acme", "globex")
    )
    there_are = documents.count()

    def ask(
        method: str, document: Any = None, view: Any = page.DocumentViewSet, **sent: object
    ) -> int:
        request = getattr(APIRequestFactory(), method)("/", sent, format="json")
        force_authenticate(request, ada)
        served = view.as_view(
            {"post": "create"}
            if document is None
            else {"patch": "partial_update", "delete": "destroy"}
        )
        answer = served(request, **({} if document is None else {"pk": document.pk}))
        return int(answer.status_code)

    new = {"title": "new", "status": "draft", "owner": ada.pk}
    assert ask("patch", ours, title="two") == 200
    assert ask("patch", ours, title="three", tenant_id="globex") == 403
    assert ask("patch", theirs, tenant_id="acme") == 404
    assert ask("post", **new, tenant_id="globex") == 403
    recorded = len(sink.records)
    # Without what a document needs there is nothing to decide.
    assert ask("post", title="new") == 400 and len(sink.records) == recorded
    assert documents.count() == there_are
    assert ask("post", **new, tenant_id="acme") == 201
    assert documents.count() == there_are + 1
    ours.refresh_from_db()
    assert (ours.title, ours.tenant_id) == ("two", "acme")
    shared = documents.create(title="shared", tenant_id="acme", status="draft")
    assert [ask("delete", one) for one in (theirs, shared, ours)] == [404, 403, 204]
    left = documents.filter(pk__in=[ours.pk, shared.pk, theirs.pk])
    assert {*left.values_list("pk", flat=True)} == {shared.pk, theirs.pk}
    assert [line[1:3] for line in decided_in(sink)[-3:]] == [
        (False, "stored"),
        (False, "stored"),
        (True, "stored"),
    ]

    # With the policy for owners, a document of nobody is not stored.
    class ForOwners(page.DocumentViewSet):  # type: ignore[misc,name-defined]
        access_gate_authorizer = page.DjangoAuthorizer(AuthorizationEngine([OwnerPolicy()]))

    class OfOnesOwn(ForOwners):
        def perform_create(self, serializer: Any) -> None:
            serializer.save(owner=self.request.user)

    del new["owner"]
    for view, status in ((ForOwners, 403), (OfOnesOwn, 201)):
        assert ask("post", view=view, **new, tenant_id="acme") == status

    # An action of one's own that changes several, as the guide says.
    class Archive(page.DocumentViewSet):  # type: ignore[misc,name-defined]
        access_gate_actions = {"archive": page.filtered_action("document:read")}

        @action(detail=False, methods=["post"])
        def archive(self, request: Any) -> Any:
            rows = self.filter_queryset(self.get_queryset())
            chosen = rows.filter(pk__in=request.data["chosen"])
            with self.access_gate_authorizer.writing(
                request, "document:update", page.DOCUMENTS, chosen
            ) as mine:
                return Response(mine.update(status="archived"))

    mine = documents.create(title="mine", tenant_id="acme", owner=ada, status="draft")
    sent = {"chosen": [shared.pk, mine.pk, theirs.pk]}
    request = APIRequestFactory().post("/", sent, format="json")
    force_authenticate(request, ada)
    sink.records.clear()
    assert Archive.as_view({"post": "archive"})(request).data == 2
    archived = documents.filter(status="archived", pk__in=sent["chosen"])
    assert {*archived.values_list("pk", flat=True)} == {shared.pk, mine.pk}
    assert [(asked.action, decision.allowed) for asked, decision in sink.records] == [
        ("document:read", True),
        ("document:update", True),
        ("document:update", True),
    ]


def sqlalchemy_documents(folder: Path) -> Any:
    """A table of documents: the first of acme, the second of globex. And one of shares."""

    sa = pytest.importorskip("sqlalchemy")
    from sqlalchemy.orm import DeclarativeBase, Session, mapped_column

    class Base(DeclarativeBase):
        pass

    class Document(Base):
        __tablename__ = "document"
        id = mapped_column(sa.Integer, primary_key=True)
        title = mapped_column(sa.String(20))
        owner_id = mapped_column(sa.Integer)
        tenant_id = mapped_column(sa.String(20))
        status = mapped_column(sa.String(20))

    class Share(Base):
        __tablename__ = "share"
        id = mapped_column(sa.Integer, primary_key=True)
        document_id = mapped_column(sa.ForeignKey(Document.id))
        user_id = mapped_column(sa.Integer)

    path = folder / "documents.db"
    database = sa.create_engine(f"sqlite:///{path}", poolclass=sa.pool.NullPool)
    Base.metadata.create_all(database)
    with Session(database) as session:
        for tenant in ("acme", "globex"):
            session.add(Document(title="one", owner_id=7, tenant_id=tenant, status="draft"))
            session.flush()
        session.commit()

    def kept() -> dict[int, tuple[str, str]]:
        found = sa.select(Document.id, Document.title, Document.tenant_id)
        with database.connect() as connection:
            return {number: (title, tenant) for number, title, tenant in connection.execute(found)}

    def write(kind: Any, key: int | None = None, **values: Any) -> None:
        """Change what is stored, as nobody has to decide it."""

        which = [] if key is None else [kind.id == key]
        with database.begin() as connection:
            connection.execute(sa.update(kind).where(*which).values(**values))

    return SimpleNamespace(
        Document=Document,
        Share=Share,
        path=path,
        kept=kept,
        write=write,
        session=lambda: Session(database),
    )


def decided_in(sink: MemorySink) -> list[tuple[str, bool, object, object]]:
    return [
        (
            asked.action.partition(":")[2],
            decision.allowed,
            decision.metadata["resource_state"],
            asked.action_attributes.get("changed"),
        )
        for asked, decision in sink.records
    ]


def test_the_guide_to_writes_in_fastapi(tmp_path: Path) -> None:
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("aiosqlite")
    pytest.importorskip("greenlet")
    from typing import Annotated

    from fastapi.testclient import TestClient
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    _, _, _, _, _, in_fastapi, *_ = read(WRITES)
    store, sink = sqlalchemy_documents(tmp_path), MemorySink()
    engine = create_async_engine(f"sqlite+aiosqlite:///{store.path}", poolclass=NullPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    async def database() -> Any:
        async with sessions() as session:
            yield session

    who = SimpleNamespace(subject=person("7", tenant_id="acme"))
    page = run(
        in_fastapi,
        engine=AuthorizationEngine(A_MEMBERS, audit_sink=sink),
        Document=store.Document,
        Database=Annotated[AsyncSession, fastapi.Depends(database)],
        current_subject=lambda request: who.subject,
    )
    with TestClient(page.app) as client:

        def ask(method: str, path: str, **sent: object) -> Any:
            return getattr(client, method)(path, json=sent)

        assert ask("patch", "/documents/1", title="two").json() == {"id": 1, "title": "two"}
        assert ask("patch", "/documents/1", title="x", tenant_id="globex").status_code == 403
        # Which one there is and which not is told alike.
        theirs, missing = (
            ask("patch", f"/documents/{number}", tenant_id="acme") for number in (2, 9)
        )
        assert theirs.status_code == missing.status_code == 404
        assert theirs.json() == missing.json()
        assert store.kept() == {1: ("two", "acme"), 2: ("one", "globex")}
        assert ask("post", "/documents", title="new", tenant_id="globex").status_code == 403
        made = ask("post", "/documents", title="new", tenant_id="acme")
        assert (made.status_code, made.json()) == (201, {"id": 3, "title": "new"})
        assert store.kept()[3] == ("new", "acme")
        assert decided_in(sink) == [
            ("update", True, "written", ("title",)),
            ("update", False, "written", ("tenant_id", "title")),
            ("update", False, "stored", ()),
            ("create", False, "written", None),
            ("create", True, "written", None),
        ]
        who.subject = Subject("", authenticated=False)
        assert ask("patch", "/documents/1", title="x").status_code == 403

    listed = {row.path: row for row in routes.fastapi_routes(page.app).routes}
    assert listed["/documents/{document_id}"].actions == ("document:update",)
    assert listed["/documents"].actions == ("document:create",)
    note = "a write: the handler stores in a block of the write it is given"
    assert {row.note for row in listed.values() if row.actions} == {note}


def test_the_guide_to_writes_in_flask(tmp_path: Path) -> None:
    pytest.importorskip("flask")
    _, _, _, _, _, in_fastapi, in_flask, several, _, elsewhere, *_ = read(WRITES)
    schema = in_fastapi.source[in_fastapi.source.index("DOCUMENTS = ") :].partition("authorizer")
    store, sink = sqlalchemy_documents(tmp_path), MemorySink()
    from access_gate.adapters.sqlalchemy import columns_schema

    names: dict[str, Any] = {"columns_schema": columns_schema, "Document": store.Document}
    exec(schema[0], names)  # noqa: S102

    class Notes:
        """As much of a collection of MongoDB as the guide uses."""

        def __init__(self, *notes: dict[str, Any]) -> None:
            self.held = {note["_id"]: note for note in notes}
            self.meanwhile = 0

        def find_one(self, wanted: dict[str, Any]) -> dict[str, Any] | None:
            found = self.held.get(wanted["_id"])
            return found and dict(found)

        def replace_one(self, wanted: dict[str, Any], note: dict[str, Any]) -> Any:
            held = self.held[wanted["_id"]]
            held["version"] += self.meanwhile
            is_it = wanted.items() <= held.items()
            if is_it:
                self.held[wanted["_id"]] = note
            return SimpleNamespace(matched_count=int(is_it))

    note = {"_id": "n1", "title": "one", "owner_id": "7", "version": 1}
    notes = Notes({**note, "tenant_id": "acme"}, {**note, "_id": "n2", "tenant_id": "globex"})
    also = AuthenticatedPolicy(actions={"document:delete", "note:update"}, name="members too")
    with store.session() as session:
        page = run(
            in_flask,
            several,
            elsewhere,
            engine=AuthorizationEngine([*A_MEMBERS, also], audit_sink=sink),
            DOCUMENTS=names["DOCUMENTS"],
            Document=store.Document,
            database=session,
            notes=notes,
            current_subject=lambda: person("7", tenant_id="acme"),
        )
        client = page.app.test_client()

        answer = client.patch("/documents/1", json={"title": "two", "id": 9})
        assert answer.json == {"id": 1, "title": "two"}
        assert client.patch("/documents/1", json={"tenant_id": "globex"}).status_code == 403
        assert client.patch("/documents/2", json={"tenant_id": "acme"}).status_code == 404
        assert client.patch("/documents/9", json={"title": "two"}).status_code == 404
        assert client.delete("/documents/2").status_code == 404
        assert client.delete("/trash").status_code == 204
        both = {1: ("two", "acme"), 2: ("one", "globex")}
        assert store.kept() == both
        # Whoever empties the trash deletes nothing of globex, and nothing at all with that.
        store.write(store.Document, status="trash")
        assert client.delete("/trash").status_code == 403
        assert store.kept() == both
        # As at the end of a request.
        session.rollback()
        store.write(store.Document, 2, status="draft")
        assert client.delete("/trash").status_code == 204
        assert store.kept() == {2: ("one", "globex")}
        store.write(store.Document, 2, tenant_id="acme")
        assert client.delete("/documents/2").status_code == 204
        assert store.kept() == {}
    assert decided_in(sink) == [
        ("update", True, "written", ("title",)),
        ("update", False, "written", ("tenant_id",)),
        ("update", False, "stored", ()),
        ("delete", False, "stored", ()),
        ("delete", False, "stored", ()),
        ("delete", True, "stored", ()),
        ("delete", True, "stored", ()),
    ]

    sink.records.clear()
    assert client.patch("/notes/n1", json={"title": "two"}).json == {"id": "n1", "title": "two"}
    assert client.patch("/notes/n1", json={"tenant_id": "globex"}).status_code == 403
    assert client.patch("/notes/n2", json={"tenant_id": "acme"}).status_code == 403
    assert client.patch("/notes/n3", json={"title": "two"}).status_code == 404
    notes.meanwhile = 1
    assert client.patch("/notes/n1", json={"title": "three"}).status_code == 409
    told = [(held["title"], held["tenant_id"]) for held in notes.held.values()]
    assert told == [("two", "acme"), ("one", "globex")]
    assert [allowed for _, allowed, *_ in decided_in(sink)] == [True, False, False, True]


def test_the_guide_to_writes_without_a_framework(tmp_path: Path) -> None:
    from access_gate import AuthorizationDenied

    pytest.importorskip("sqlalchemy")
    _, _, _, _, _, _, _, _, alone, *_ = read(WRITES)
    from sqlalchemy.exc import NoResultFound

    from access_gate.adapters.sqlalchemy import columns_schema

    store = sqlalchemy_documents(tmp_path)
    page = run(
        alone,
        engine=AuthorizationEngine(A_MEMBERS),
        Document=store.Document,
        DOCUMENTS=columns_schema({"tenant_id": store.Document.tenant_id}, kind="document"),
    )
    ada = person("7", tenant_id="acme")
    with store.session() as session:
        page.archive(session, ada, 1)
        with pytest.raises(AuthorizationDenied):
            page.archive(session, ada, 2)
        with pytest.raises(NoResultFound):
            page.archive(session, ada, 3)
        assert [each.status for each in session.query(store.Document)] == ["archived", "draft"]


def test_the_guide_to_writes_names_the_number_of_rows_that_are_compared() -> None:
    pytest.importorskip("django")
    pytest.importorskip("sqlalchemy")
    from access_gate.adapters import _django_writes, _sqlalchemy_objects

    most = [_django_writes._MOST_LINKS, _sqlalchemy_objects._MOST_ROWS]
    guide = (ROOT / WRITES).read_text(encoding="utf-8")
    assert re.findall(r"more\s+than ([0-9,]+)(?: such)? rows", guide) == [f"{n:,}" for n in most]
    assert f"block decides {_sqlalchemy_objects._MOST_ROWS:,} objects at most." in guide
    assert f"**A block takes {_django_writes._MOST_ROWS:,} objects at most.**" in guide
    assert f"**Not more than {_django_writes._MOST_ROWS:,} objects** can go with those" in guide


def test_the_guide_to_writes_on_ones_own_account(
    stored: Any, caplog: pytest.LogCaptureFixture
) -> None:
    from django import forms
    from django.contrib.auth.models import AnonymousUser
    from django.core.exceptions import PermissionDenied
    from django.test import RequestFactory, override_settings
    from django.utils.functional import SimpleLazyObject

    in_views, *_, rules, own_account, _, _, _ = read(WRITES)
    ada, bob = (stored.User.objects.create(username=f"{name} a.") for name in ("ada", "bob"))
    staff = stored.Group.objects.create(name="staff of the guide")
    fields = ["first_name", "is_superuser", "groups"]
    page = run(
        in_views,
        rules,
        own_account,
        engine=AuthorizationEngine([]),
        Document=stored.Document,
        DocumentForm=None,
        AccountForm=forms.modelform_factory(stored.User, fields=fields),
    )

    def submit(user: Any, **sent: object) -> Any:
        request = RequestFactory().post("/", {"first_name": "Ada", **sent})
        # As the middleware of Django does it.
        request.user = SimpleLazyObject(lambda: user)
        with override_settings(ROOT_URLCONF=()):
            return page.update_account(request)

    assert submit(ada)["Location"] == "/account/"
    for sent in ({"is_superuser": "on"}, {"groups": [staff.pk]}):
        caplog.clear()
        with pytest.raises(PermissionDenied), caplog.at_level("INFO", "access_gate.audit"):
            submit(ada, **sent)
        [line] = caplog.messages
        assert json.loads(line.removeprefix("AUTHZ "))["changed"] == list(sent)
    ada = stored.User.objects.get(pk=ada.pk)
    assert (ada.first_name, ada.is_superuser, ada.groups.count()) == ("Ada", False, 0)
    assert submit(AnonymousUser()).status_code == 302
    # Nobody changes the account of someone else.
    request = RequestFactory().post("/")
    request.user = ada
    with (
        pytest.raises(PermissionDenied),
        page.authorizer.writing(request, "account:update", page.ACCOUNTS, bob),
    ):
        pytest.fail("the block ran")


def test_the_guide_to_writes_on_what_policies_can_ask() -> None:
    *_, rules, _, buttons, tests, proof = read(WRITES)
    page = run(rules)
    policies = [
        TenantBoundaryPolicy(),
        page.steps,
        page.owners,
        OwnerPolicy(actions={"document:read", "document:delete"}),
    ]
    engine = AuthorizationEngine(policies)
    ada, mine = person("7", tenant_id="acme"), {"owner_id": "7", "tenant_id": "acme"}

    def write(changed: tuple[str, ...] = (), *, by: Any = engine, was: str = "draft", **now: str):
        before = Resource("document", "1", {**mine, "status": was})
        after = Resource("document", "1", {**mine, "status": was, **now})
        return by.authorize_write(ada, "document:update", before, after, changed=changed)

    assert write(("title",)).allowed and not write(("title", "number")).allowed
    # She may give it away, and not take it: then it was not hers before.
    assert write(owner_id="8").allowed
    theirs = Resource("document", "1", {**mine, "owner_id": "8", "status": "draft"})
    taken = Resource("document", "1", {**mine, "status": "draft"})
    assert not engine.authorize_write(ada, "document:update", theirs, taken).allowed
    # With the policy for owners, nobody may.
    kept = AuthorizationEngine([OwnerPolicy()])
    assert write(by=kept).allowed and not write(by=kept, owner_id="8").allowed

    steps = {("draft", "review"), ("review", "draft"), ("review", "published")}
    for was in ("draft", "review", "published"):
        for status in ("draft", "review", "published"):
            decision = write(was=was, status=status)
            assert decision.allowed is (was == status or (was, status) in steps), (was, status)
            assert decision.allowed or decision.policy == "status-steps"

    # What has neither attribute: a create, a read, a list.
    before = Resource("document", "1", {**mine, "status": "draft"})
    assert not engine.authorize_write(ada, "document:update", None, before).allowed
    everywhere = AttributePolicy(page.owners.condition, name="owners")
    assert not AuthorizationEngine([everywhere]).authorize(ada, "document:read", before).allowed
    text = {name: ResourceField(name, FieldType.STRING) for name in before.attributes}
    documents = ResourceSchema("document", text)
    assert engine.resource_filter(ada, "document:update", documents).is_never
    assert not engine.resource_filter(ada, "document:read", documents).is_never

    for subject, shown in ((ada, {"document:update", "document:delete"}), (ADA, set())):
        page = run(buttons, engine=engine, subject=subject, resource=before)
        assert page.buttons == shown

    page = run(tests, engine=engine)
    page.test_a_document_stays_in_its_tenant()
    page.test_a_draft_is_not_published_without_a_review()
    [proved] = run(proof, engine=engine).report.results
    assert proved.proved and not proved.vacuous
    moved = ResourceAttribute("tenant_id").not_equals(
        AttributeRef(AttributeSource.ACTION, "attributes.previous.tenant_id")
    )
    [refuted] = prove(engine, [Invariant("moved", expect="deny", when=moved)]).results
    assert refuted.counterexample is not None
    asked = refuted.counterexample
    assert asked.resource is not None
    was = replace(asked.resource, attributes=asked.action_attributes["previous"])
    whole = engine.authorize_write(asked.subject, asked.action, was, asked.resource)
    assert not whole.allowed and whole.metadata["resource_state"] == "stored"


GUARDS = "docs/write-guard.md"


def is_printed(shown: str, told: str, **names: str) -> bool:
    """Whether a message is one that a guide shows, with ``...`` for what it leaves out."""

    pattern = re.escape(" ".join(shown.split())).replace(re.escape("..."), ".*")
    for name, real in names.items():
        assert name in shown, name
        pattern = pattern.replace(re.escape(name), re.escape(real))
    return re.fullmatch(pattern, " ".join(told.split())) is not None


def place_of(function: Any, line: int) -> str:
    """A line of a function, counted from that of its name."""

    code = function.__code__
    return f"{code.co_filename}:{code.co_firstlineno + line}"


def test_the_guide_to_guards_in_django(
    stored: Any, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    from django.http import HttpResponse
    from django.test import Client, override_settings
    from django.urls import path as address

    making, listing, running, _, _, exempting = read(GUARDS)
    refusal, report_line = printed_in(GUARDS)
    ada = stored.User.objects.create(username="ada of the guards")
    ada.access_gate_attributes = {"tenant_id": "acme"}
    ours = stored.Document.objects.create(title="one", tenant_id="acme", owner=ada, status="draft")
    writes = run(
        read(WRITES)[0],
        engine=AuthorizationEngine(A_MEMBERS),
        Document=stored.Document,
        DocumentForm=None,
    )
    brought = {"DOCUMENTS": writes.DOCUMENTS, "Share": stored.Share}

    def save(title: str) -> None:
        ours.title = title
        ours.save(update_fields=["title"])

    def kept() -> str:
        return str(stored.Document.objects.values_list("title", flat=True).get(pk=ours.pk))

    guard = run(making, **brought).guard
    page = run(
        running,
        replace={"documents():\n    ...": "documents():\n    save('archived')"},
        guard=guard,
        save=save,
    )
    for job in (page.archive_old_documents, page.nightly):
        with pytest.raises(RuntimeError) as refused:
            job()
        told = f"RuntimeError: {refused.value}"
        assert is_printed(refusal, told, library_document=stored.Document._meta.db_table)
        assert kept() == "one"

    # In the list of the middleware, it is around every request.
    library = ModuleType("library.security")
    library.guard = guard  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "library", ModuleType("library"))
    monkeypatch.setitem(sys.modules, "library.security", library)

    def forgotten(request: Any) -> HttpResponse:
        save("by a view")
        return HttpResponse()

    def decided(request: Any) -> HttpResponse:
        request.user = ada
        with writes.authorizer.writing(request, "document:update", writes.DOCUMENTS, ours):
            return forgotten(request)

    class Addresses:
        urlpatterns = [address("forgotten", forgotten), address("decided", decided)]

    with override_settings(
        ROOT_URLCONF=Addresses, MIDDLEWARE=run(listing).MIDDLEWARE, DEBUG_PROPAGATE_EXCEPTIONS=True
    ):
        with pytest.raises(RuntimeError, match="Nobody decides"):
            Client().get("/forgotten")
        assert kept() == "one"
        assert Client().get("/decided").status_code == 200
    assert kept() == "by a view"

    # Of what it would refuse it only tells, with the line that did it.
    reports = {"(DOCUMENTS, Share)": "(DOCUMENTS, Share, report_only=True)"}
    with run(making, replace=reports, **brought).guard:
        save("reported")
    assert kept() == "reported"
    (record,) = caplog.records
    assert is_printed(report_line, record.message, **{"/srv/library/jobs.py:31": place_of(save, 2)})
    assert f"`{record.name}`" in (ROOT / GUARDS).read_text(encoding="utf-8")

    page = run(exempting, guard=guard, import_documents=lambda: save("imported"))
    with guard:
        page.nightly_import()
        with pytest.raises(RuntimeError, match="Nobody decides"):
            save("after it")
    assert kept() == "imported"


def test_the_guide_to_guards_with_sqlalchemy(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = sqlalchemy_documents(tmp_path)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from access_gate.adapters.sqlalchemy import GuardedWrite, WriteGuard, columns_schema

    _, _, _, making, reporting, exempting = read(GUARDS)
    _, report_line = printed_in(GUARDS)
    url = f"sqlite:///{store.path}"
    documents = columns_schema({"tenant_id": store.Document.tenant_id}, kind="document")
    brought = {"DOCUMENTS": documents, "Share": store.Share}
    page = run(making, replace={"postgresql+psycopg://localhost/library": url}, **brought)

    def save(title: str, database: Any = page.database) -> None:
        with Session(database) as session:
            session.get(store.Document, 1).title = title
            session.commit()

    def share(database: Any = page.database) -> None:
        with Session(database) as session:
            session.add(store.Share(document_id=1, user_id=8))
            session.commit()

    for forgotten in (lambda: save("two"), share):
        with pytest.raises(RuntimeError, match="Nobody decides"):
            forgotten()
    assert store.kept()[1] == ("one", "acme")
    update = GuardedWrite(AuthorizationEngine(A_MEMBERS), ADA, "document:update", documents)
    with Session(page.database) as session:
        with update(session, store.Document, 1) as document:
            document.title = "decided"
        session.commit()
    assert store.kept()[1] == ("decided", "acme")
    run(exempting, guard=page.guard, import_documents=lambda: save("imported")).nightly_import()
    assert store.kept()[1] == ("imported", "acme")
    with pytest.raises(RuntimeError, match="Nobody decides"):
        save("after it")

    database = create_engine(url)
    run(reporting, WriteGuard=WriteGuard, database=database, **brought)
    assert not caplog.records
    save("reported", database)
    assert store.kept()[1] == ("reported", "acme")
    (record,) = caplog.records
    assert is_printed(report_line, record.message, **{"/srv/library/jobs.py:31": place_of(save, 3)})
    assert f"`{record.name}`" in (ROOT / GUARDS).read_text(encoding="utf-8")
    for one in (database, page.database):
        one.dispose()


def test_the_guide_to_guards_on_dependencies_of_fastapi(tmp_path: Path) -> None:
    fastapi = pytest.importorskip("fastapi")
    store = sqlalchemy_documents(tmp_path)
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from access_gate.adapters.sqlalchemy import WriteGuard

    database = create_engine(f"sqlite:///{store.path}")
    guard = WriteGuard(database, store.Document)
    app = fastapi.FastAPI()

    def plain() -> Iterator[None]:
        with guard.exempt("This does not hold for the endpoint."):
            yield

    async def asynchronous() -> AsyncIterator[None]:
        with guard.exempt("This does."):
            yield

    def save() -> None:
        with Session(database) as session:
            session.get(store.Document, 1).title += "!"
            session.commit()

    def endpoint() -> None:
        save()

    async def awaited() -> None:
        save()

    for opened in (plain, asynchronous):
        for asked in (endpoint, awaited):
            around = [fastapi.Depends(opened)]
            app.get(f"/{opened.__name__}/{asked.__name__}", dependencies=around)(asked)
    with TestClient(app) as client:
        for asked in (endpoint, awaited):
            with pytest.raises(RuntimeError, match="Nobody decides"):
                client.get(f"/plain/{asked.__name__}")
            assert client.get(f"/asynchronous/{asked.__name__}").status_code == 200
    assert store.kept()[1] == ("one!!", "acme")
    database.dispose()


def test_the_guide_to_route_audits(monkeypatch: pytest.MonkeyPatch) -> None:
    flask = pytest.importorskip("flask")
    from access_gate.adapters.flask import FlaskAuthorizer

    first, inside, _, wrapped, vouched, _ = read("docs/route-audit.md")
    said, _ = printed_in("docs/route-audit.md")
    text = (ROOT / "docs" / "route-audit.md").read_text(encoding="utf-8")
    (listed,) = re.findall(r"(?ms)^\$ python -m access_gate.routes flask shop:app\n(.*?)^\$", text)
    shop: Any = ModuleType("shop")
    shop.app = flask.Flask("shop")
    shop.authz = FlaskAuthorizer(AuthorizationEngine(MEMBERS), lambda: ADA)
    monkeypatch.setitem(sys.modules, "shop", shop)
    order = '@app.get("/orders/<int:order_id>")\n@authz.require("order:read")\ndef order(): ...'
    for source in (order, inside.source, '@app.get("/export")\ndef export(): ...'):
        exec(source, vars(shop))  # noqa: S102

    with pytest.raises(AssertionError) as open_route:
        run(first).test_every_route_is_guarded()
    assert f"AssertionError: {open_route.value}" == said
    out = io.StringIO()
    assert routes.main(["flask", "shop:app"], stdout=out) == 1
    assert out.getvalue() == listed

    limiter = SimpleNamespace(limit=lambda rate: lambda view: view)
    app = flask.Flask("reports")
    page = run(
        *(wrapped, vouched),
        app=app,
        authz=shop.authz,
        limiter=limiter,
        timer=lambda name: nullcontext(),
    )
    app.get("/timed")(page.timed(shop.authz.require("report:read")(lambda: "timed")))
    assert routes.flask_routes(app).strictly_ok


def test_the_guide_to_route_audits_in_django_and_fastapi() -> None:
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("django")
    from django.http import HttpResponse
    from django.test import override_settings
    from django.urls import path

    from access_gate.adapters.django import DjangoAuthorizer
    from access_gate.adapters.fastapi import FastAPIAuthorizer

    _, _, patterns, *_, every = read("docs/route-audit.md")
    guard = DjangoAuthorizer(AuthorizationEngine(MEMBERS)).require("order.read")

    def view(request: Any) -> HttpResponse:
        return HttpResponse("anyone")

    ours = path("orders/", guard(view))
    others = [path("admin/", view), path("static/x.css", view)]
    with override_settings(ROOT_URLCONF=(ours, *others)):
        assert len(run(patterns).audit.routes) == 3
    with override_settings(ROOT_URLCONF=(ours, *others, path("open/", view))):
        with pytest.raises(AssertionError, match="open/"):
            run(patterns)

    app = fastapi.FastAPI(redoc_url=None, openapi_url="/docs.json")
    authorizer = FastAPIAuthorizer(AuthorizationEngine(MEMBERS), lambda request: ADA)
    app.get("/orders", dependencies=[fastapi.Depends(authorizer.require("order.read"))])(view)
    printed: list[str] = []
    audit = run(every, app=app, print=printed.append).audit
    assert audit.strictly_ok and not audit.unguarded and not audit.unused_exemptions
    assert printed == [audit.describe()] and "order.read" in printed[0]


# -- other systems -----------------------------------------------------------


def test_the_guide_to_authzen(monkeypatch: pytest.MonkeyPatch) -> None:
    start, in_django, reserved = read("docs/authzen.md")
    text = (ROOT / "docs" / "authzen.md").read_text(encoding="utf-8")
    (body, answer), *_ = re.findall(r"(?ms)^    -d '(\{.*?\})'\n(.*?)\n", text)
    token = "a token of thirty-two characters or more"
    monkeypatch.setenv("GATEWAY_AUTHZEN_TOKEN", token)
    alice = SimpleNamespace(id="alice@example.com", roles=["editor"])

    page = run(start, directory={alice.id: alice})
    headers = {"content-type": "application/json", "authorization": f"Bearer {token}"}
    path = "/access/v1/evaluation"
    status, _, content = call(page.app, "POST", path, body.encode(), headers)
    assert (status, content.decode()) == (200, answer)
    alice.roles = []
    assert b"false" in call(page.app, "POST", path, body.encode(), headers)[2]
    assert call(page.app, "POST", path, body.encode())[0] == 401

    # What a caller says of a session or a device never reaches a policy.
    seen: list[Any] = []
    point = value(
        reserved,
        AuthZENDecisionPoint=page.AuthZENDecisionPoint,
        engine=page.engine,
        directory=page.subject,
        add_verified_facts=lambda context, caller: seen.append(dict(context)) or context,
    )
    asked = json.loads(body) | {"context": {"device_trusted": True, "session_assurance": 1, "a": 2}}
    point.handle("POST", path, headers, json.dumps(asked).encode(), caller="gateway")
    assert seen == [{"a": 2}]

    test = pytest.importorskip("django.test")
    alice.roles = ["editor"]
    view = run(in_django, point=page.point, authenticate_enforcement_point=lambda _: "gateway")
    request = test.RequestFactory().post("/authzen" + path, body, "application/json")
    served = view.authzen(request, path.removeprefix("/"))
    assert (served.status_code, served.content.decode()) == (200, answer)


def test_the_guide_to_fastmcp_servers() -> None:
    fastmcp = pytest.importorskip("fastmcp")
    from test_fastmcp_adapter import token

    server, objects, searching, local = read("docs/fastmcp.md")
    who = SimpleNamespace(token=None)
    page = run(
        server,
        # In the place of a verifier, which would need a server to ask.
        replace={"auth=...,": "", "            engine,\n": "engine, get_token=lambda: who.token,"},
        who=who,
    )

    @page.mcp.tool(tags={"admin"})
    def wipe() -> str:
        return "wiped"

    @page.mcp.tool
    def get_customer(id: str) -> str:
        return f"customer {id}"

    def ask(tool: str, **arguments: str) -> Any:
        async def main() -> Any:
            async with fastmcp.Client(page.mcp) as client:
                return (await client.call_tool(tool, arguments)).data

        try:
            return asyncio.run(main())
        except fastmcp.exceptions.MCPError as refused:
            return refused.error.code

    who.token = token(roles=["agent"], customers=["42"])
    assert (ask("get_customer", id="42"), ask("get_customer", id="43")) == ("customer 42", -32001)
    assert ask("wipe") == -32001
    who.token = token(roles=["admin"])
    assert ask("wipe") == "wiped"
    # The tool that searches gets the caller of the request, and nobody else's.
    module = "from fastmcp.server.dependencies import get_access_token\n"
    run(
        searching,
        replace={module: ""},
        get_access_token=lambda: who.token,
        **{name: vars(page)[name] for name in ("mcp", "subject_from_token")},
        search=lambda subject, question: [subject.identifier, *sorted(subject.roles), question],
    )
    assert ask("search_documents", question="days off") == ["alice", "admin", "days off"]
    who.token = None
    assert ask("get_customer", id="42") == -32001
    assert ask("search_documents", question="days off") == -32001

    copy = run(objects, Resource=Resource).objects["copy_report"]({"source": "a", "target": "b"})
    assert copy == [("report:read", report("a")), ("report:write", report("b"))]
    resolve = run(local, subject_from_token=page.subject_from_token).local_or_token
    assert resolve(None) == Subject("local-user", roles={"owner"})
    assert resolve(token("alice")).identifier == "alice"

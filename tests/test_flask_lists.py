"""Lists in Flask: require_filter() and resource_filter()."""

from __future__ import annotations

from functools import wraps
from typing import Any

import pytest

pytest.importorskip("flask")

from flask import Flask, abort, jsonify, request  # noqa: E402
from flask.views import MethodView  # noqa: E402

from access_gate import (  # noqa: E402
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    FieldType,
    FilterNotSupported,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    Resource,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    RolePolicy,
    Subject,
)
from access_gate.adapters.flask import FlaskAuthorizer  # noqa: E402
from access_gate.routes import RouteStatus, flask_routes, passes_through  # noqa: E402

READ = "document:read"
DOCUMENTS = ResourceSchema(
    kind="document",
    attributes={"owner_id": ResourceField("owner_id", FieldType.INTEGER_TEXT)},
    identifier=ResourceField("id", FieldType.INTEGER_TEXT, nullable=False),
)
STORED = [
    Resource("document", "1", {"owner_id": "7"}),
    Resource("document", "2", {"owner_id": "8"}),
    Resource("document", "3", {"owner_id": "7"}),
]


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


def who() -> Subject:
    identifier = request.headers.get("X-User", "")
    roles = frozenset(request.headers.get("X-Roles", "").split())
    return Subject(identifier, authenticated=bool(identifier), roles=roles)


def authorizer(trail: Trail | None = None, *extra: Any, **options: Any) -> FlaskAuthorizer:
    policies = [OwnerPolicy(on_miss=MissEffect.ABSTAIN), *extra]
    options.setdefault("subject_resolver", who)
    return FlaskAuthorizer(AuthorizationEngine(policies, audit_sink=trail), **options)


def shown(rows: ResourceFilter) -> list[str | None]:
    return [resource.identifier for resource in STORED if rows.matches(resource)]


def application(guard: FlaskAuthorizer, **options: Any) -> Flask:
    app = Flask(__name__)
    app.testing = True

    @app.get("/documents")
    @app.get("/years/<int:year>/documents")
    @guard.require_filter(READ, DOCUMENTS, **options)
    def documents(rows: ResourceFilter, year: int = 0) -> Any:
        return jsonify([year, *shown(rows)])

    @app.get("/later")
    @guard.require_filter(READ, DOCUMENTS, argument="visible", **options)
    async def later(visible: ResourceFilter) -> Any:
        return jsonify([0, *shown(visible)])

    class Listing(MethodView):
        init_every_request = False

        @guard.require_filter(READ, DOCUMENTS, **options)
        def get(self, rows: ResourceFilter) -> Any:
            return jsonify([0, *shown(rows)])

    app.add_url_rule("/class", view_func=Listing.as_view("class"))

    @app.get("/count")
    def count() -> Any:
        return jsonify(len(shown(guard.resource_filter(READ, DOCUMENTS, **options))))

    return app


ANN = {"X-User": "7"}
LISTS = pytest.mark.parametrize("path", ["/documents", "/later", "/class"])


# == require_filter() ========================================================


@LISTS
def test_the_view_gets_the_filter_of_the_list(path: str) -> None:
    trail = Trail()

    answer = application(authorizer(trail)).test_client().get(path, headers=ANN)

    assert (answer.status_code, answer.json) == (200, [0, "1", "3"])
    [(asked, decision)] = trail.records
    assert (asked.subject.identifier, asked.action) == ("7", READ)
    assert asked.resource == Resource("document")
    assert dict(asked.context) == {"method": "GET", "path": path}
    assert (decision.policy, dict(decision.metadata)) == ("access_gate.filter", {"rows": "some"})


def test_the_view_gets_its_own_arguments_as_well() -> None:
    client = application(authorizer()).test_client()

    assert client.get("/years/2026/documents", headers=ANN).json == [2026, "1", "3"]


@LISTS
def test_a_refused_list_is_a_403_without_a_reason(path: str) -> None:
    trail = Trail()
    client = application(authorizer(trail, RolePolicy({"auditor"}))).test_client()

    refused = client.get(path, headers=ANN)
    assert refused.status_code == 403
    assert "role" not in refused.text
    auditor = client.get(path, headers={**ANN, "X-Roles": "auditor"})
    assert auditor.json == [0, "1", "2", "3"]
    assert [decision.policy for _, decision in trail.records] == ["role", "access_gate.filter"]


def test_whoever_is_not_signed_in_gets_no_empty_list() -> None:
    assert application(authorizer()).test_client().get("/documents").status_code == 403


def test_the_denial_handler_answers_a_refused_list() -> None:
    answers = authorizer(denial_handler=lambda decision: ({"policy": decision.policy}, 401))
    silent = authorizer(denial_handler=lambda decision: None)

    answer = application(answers).test_client().get("/documents")
    assert (answer.status_code, answer.json) == (401, {"policy": "access_gate.default_deny"})
    # One that does not answer admits nobody.
    assert application(silent).test_client().get("/documents").status_code == 403


def test_the_options_reach_the_engine() -> None:
    trail = Trail()
    asked = FunctionPolicy("asked", lambda request: Decision.deny("No.", policy="asked"))
    guard = authorizer(trail, asked)

    for path in ("/documents", "/count"):
        with pytest.raises(FilterNotSupported, match="asked"):
            application(guard).test_client().get(path, headers=ANN)
    assert trail.records == []

    named = application(guard, resource_independent={"asked"}).test_client()
    assert named.get("/documents", headers=ANN).status_code == 403
    assert [decision.policy for _, decision in trail.records] == ["asked"]
    assert named.get("/count", headers=ANN).json == 0
    assert len(trail.records) == 1


@pytest.mark.parametrize(
    ("given", "options", "error"),
    [
        (("", DOCUMENTS), {}, TypeError),
        ((READ, "document"), {}, TypeError),
        ((READ, DOCUMENTS), {"resource_independent": "asked"}, TypeError),
        ((READ, DOCUMENTS), {"max_in_values": 0}, ValueError),
    ],
)
def test_a_wrong_argument_is_found_when_the_view_is_decorated(
    given: Any, options: Any, error: type[Exception]
) -> None:
    with pytest.raises(error):
        authorizer().require_filter(*given, **options)


# == resource_filter() =======================================================


def test_a_filter_inside_a_view_refuses_nobody_and_is_not_audited() -> None:
    trail = Trail()
    client = application(authorizer(trail, RolePolicy({"auditor"}))).test_client()

    assert client.get("/count", headers={**ANN, "X-Roles": "auditor"}).json == 3
    assert client.get("/count", headers=ANN).json == 0
    assert client.get("/count").json == 0
    assert trail.records == []


# == resolvers that fail =====================================================


def broken(*args: object) -> Any:
    raise ConnectionError("no answer")


@pytest.mark.parametrize(
    "resolver", ["subject_resolver", "context_resolver", "action_attributes_resolver"]
)
def test_a_failing_resolver_follows_the_error_mode(resolver: str) -> None:
    trail = Trail()
    denies = authorizer(trail, resolver_error_mode=ErrorMode.DENY, **{resolver: broken})
    client = application(denies).test_client()

    assert client.get("/documents", headers=ANN).status_code == 403
    assert client.get("/count", headers=ANN).json == 0
    for asked, decision in trail.records:
        assert asked.resource == Resource("document")
        assert decision.policy == "access_gate.resolver"
        assert decision.metadata["resolver"] == resolver
    assert len(trail.records) == 2

    raises = application(authorizer(trail, **{resolver: broken})).test_client()
    for path in ("/documents", "/count"):
        with pytest.raises(ConnectionError):
            raises.get(path, headers=ANN)
    assert len(trail.records) == 2


def test_what_a_resolver_answers_stays_the_answer() -> None:
    def gone() -> Subject:
        abort(410)

    app = application(authorizer(subject_resolver=gone, resolver_error_mode=ErrorMode.DENY))
    client = app.test_client()

    assert [client.get(path).status_code for path in ("/documents", "/count")] == [410, 410]


# == the route audit =========================================================


def test_the_route_audit_sees_a_cache_below_the_filter() -> None:
    app, guard = Flask(__name__), authorizer()

    class PageCache:
        """What an extension for caching does: it keeps an answer for each address."""

        def __init__(self) -> None:
            self.kept: dict[str, Any] = {}

        def cached(self, view: Any) -> Any:
            @wraps(view)
            def kept(*args: Any, **kwargs: Any) -> Any:
                if request.path not in self.kept:
                    self.kept[request.path] = view(*args, **kwargs)
                return self.kept[request.path]

            return kept

    pages = PageCache()

    @app.get("/pages")
    @guard.require_filter(READ, DOCUMENTS)
    @pages.cached
    def cached(rows: ResourceFilter) -> Any:
        return jsonify(shown(rows))

    @app.get("/vouched")
    @guard.require_filter(READ, DOCUMENTS)
    @passes_through
    @pages.cached
    def vouched(rows: ResourceFilter) -> Any:
        return jsonify(shown(rows))

    @app.get("/data")
    @guard.require_filter(READ, DOCUMENTS)
    def uses_a_cache(rows: ResourceFilter) -> Any:
        return jsonify([pages.kept.get("exchange rates"), shown(rows)])

    client = app.test_client()
    for user in ("7", "8"):
        assert client.get("/pages", headers={"X-User": user}).json == ["1", "3"]

    rows = {row.path: (row.status, row.note) for row in flask_routes(app).routes}
    applied = "a list: the handler applies the filter it is given"
    below = "a cache below the filter can answer with the rows of another caller"
    assert rows["/pages"] == (RouteStatus.DECLARED, below)
    assert rows["/data"] == rows["/vouched"] == (RouteStatus.GUARDED, applied)


def test_the_route_audit_knows_a_filtered_view() -> None:
    rows = {
        row.path: (row.status, row.actions, row.note)
        for row in flask_routes(application(authorizer())).routes
    }

    guarded = (
        RouteStatus.GUARDED,
        (READ,),
        "a list: the handler applies the filter it is given",
    )
    for path in ("/documents", "/years/<int:year>/documents", "/later", "/class"):
        assert rows[path] == guarded
    assert rows["/count"][0] is RouteStatus.UNGUARDED

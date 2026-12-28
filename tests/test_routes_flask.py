"""The route audit over a Flask application."""

from __future__ import annotations

import pytest

flask = pytest.importorskip("flask")

from flask.views import MethodView  # noqa: E402

from access_gate import AuthorizationEngine, RolePolicy, Subject  # noqa: E402
from access_gate.adapters.flask import FlaskAuthorizer  # noqa: E402
from access_gate.routes import (  # noqa: E402
    assert_routes_guarded,
    checks_inside,
    exempt,
    flask_routes,
)

authz = FlaskAuthorizer(
    AuthorizationEngine([RolePolicy({"admin"})]),
    subject_resolver=lambda: Subject("alice", roles=frozenset({"user"})),
)


def build() -> flask.Flask:
    app = flask.Flask(__name__)

    @app.get("/reports/<int:pk>")
    @authz.require("report:read")
    def report(pk: int) -> str:
        return "report"

    @app.route("/open", methods=["GET", "POST"])
    def open_page() -> str:
        return "open"

    @app.get("/health")
    @exempt("a health check for the load balancer")
    def health() -> str:
        return "ok"

    @app.post("/inside")
    @checks_inside("report:update")
    def inside() -> str:
        return "ok"

    class Item(MethodView):
        decorators = [authz.require("item:any")]

        def get(self) -> str:
            return "x"

        def put(self) -> str:
            return "x"

    class Mixed(MethodView):
        @authz.require("mixed:read")
        def get(self) -> str:
            return "x"

        def delete(self) -> str:
            return "no decision was made"

    class Undecorated(Item):
        decorators = []

    app.add_url_rule("/item", view_func=Item.as_view("item"))
    app.add_url_rule("/mixed", view_func=Mixed.as_view("mixed"))
    app.add_url_rule("/undecorated", view_func=Undecorated.as_view("undecorated"))

    blueprint = flask.Blueprint("admin", __name__, url_prefix="/admin", static_folder="static")

    @blueprint.post("/run")
    @authz.require("admin:run")
    def run() -> str:
        return "ran"

    @blueprint.get("/log")
    def log() -> str:
        return "log"

    app.register_blueprint(blueprint)
    return app


def found(app: flask.Flask) -> dict[str, list[tuple[tuple[str, ...], str, tuple[str, ...], str]]]:
    by_path: dict[str, list[tuple[tuple[str, ...], str, tuple[str, ...], str]]] = {}
    for route in flask_routes(app).routes:
        by_path.setdefault(route.path, []).append(
            (route.methods, route.status.value, route.actions, route.note)
        )
    return by_path


def test_views_blueprints_and_method_views() -> None:
    routes = found(build())

    assert routes["/reports/<int:pk>"] == [(("GET",), "guarded", ("report:read",), "")]
    assert routes["/open"] == [(("GET", "POST"), "unguarded", (), "")]
    assert routes["/health"] == [(("GET",), "exempt", (), "a health check for the load balancer")]
    assert routes["/inside"] == [(("POST",), "declared", ("report:update",), "")]
    assert routes["/admin/run"] == [(("POST",), "guarded", ("admin:run",), "")]
    assert routes["/admin/log"] == [(("GET",), "unguarded", (), "")]
    # ``decorators`` covers every method; a decorated method covers itself.
    assert routes["/item"] == [(("GET", "PUT"), "guarded", ("item:any",), "")]
    assert sorted(routes["/mixed"]) == [
        (("DELETE",), "unguarded", (), ""),
        (("GET",), "guarded", ("mixed:read",), ""),
    ]
    assert routes["/undecorated"] == [(("GET", "PUT"), "unguarded", (), "")]


def test_flasks_own_static_routes_are_exempt_and_say_so() -> None:
    routes = found(build())
    static = "static files, served by Flask"

    assert routes["/static/<path:filename>"] == [(("GET",), "exempt", (), static)]
    assert routes["/admin/static/<path:filename>"] == [(("GET",), "exempt", (), static)]

    # A view of your own named "static" is not Flask's.
    app = flask.Flask(__name__, static_folder=None)
    app.add_url_rule("/files", endpoint="static", view_func=lambda: "mine")
    app.view_functions["static"].__name__ = "my_files"
    assert found(app)["/files"] == [(("GET",), "unguarded", (), "")]


def test_what_the_audit_says_is_what_a_request_gets() -> None:
    client = build().test_client()

    assert client.get("/reports/1").status_code == 403  # alice is not an admin
    assert client.get("/item").status_code == 403
    assert client.delete("/mixed").data == b"no decision was made"
    assert client.get("/undecorated").status_code == 200


def test_the_assertion_names_what_is_open() -> None:
    app = build()

    with pytest.raises(AssertionError) as caught:
        assert_routes_guarded(flask_routes(app))
    message = str(caught.value)
    assert "4 route(s) without an AccessGate decision" in message
    assert "unguarded  DELETE /mixed" in message

    audit = flask_routes(
        app,
        exempt={
            "/open": "the landing page",
            "/admin/log": "checked in before_request",
            "/mixed": "to be fixed",
            "/undecorated": "to be fixed",
        },
    )
    assert_routes_guarded(audit)
    assert audit.unused_exemptions == ()
    assert {r.note for r in audit.routes if r.path == "/admin/log"} == {"checked in before_request"}


def test_a_rule_without_a_view_function_is_unguarded() -> None:
    app = flask.Flask(__name__, static_folder=None)
    app.url_map.add(flask.Flask.url_rule_class("/orphan", endpoint="orphan", methods=["GET"]))

    assert found(app)["/orphan"] == [(("GET",), "unguarded", (), "no view function")]


def test_only_a_flask_application_is_taken() -> None:
    with pytest.raises(TypeError, match="Flask application"):
        flask_routes(object())

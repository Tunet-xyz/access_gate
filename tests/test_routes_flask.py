"""The route audit over a Flask application."""

from __future__ import annotations

import sys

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

    class OwnHeadAndOptions(MethodView):
        @authz.require("own:read")
        def get(self) -> str:
            return "x"

        def head(self) -> str:
            return "no decision was made"

        def options(self) -> str:
            return "no decision was made"

    class OwnDispatch(Mixed):
        def dispatch_request(self, **kwargs: object) -> str:
            return "no decision was made"

    app.add_url_rule("/own", view_func=OwnHeadAndOptions.as_view("own"))
    app.add_url_rule("/own-dispatch", view_func=OwnDispatch.as_view("own_dispatch"))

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
    assert "6 route(s) without an AccessGate decision" in message
    assert "unguarded  DELETE /mixed" in message

    audit = flask_routes(
        app,
        exempt={
            "/open": "the landing page",
            "/admin/log": "checked in before_request",
            "/mixed": "to be fixed",
            "/undecorated": "to be fixed",
            "/own*": "to be fixed",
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


# --- found in review ---------------------------------------------------------------------------


def test_a_classes_own_head_and_options_handlers_are_rows() -> None:
    app = build()
    routes = found(app)

    # Flask answers HEAD with get() and OPTIONS itself, unless the class has its own.
    assert sorted(routes["/mixed"])[1][0] == ("GET",)
    assert sorted(routes["/own"]) == [
        (("GET",), "guarded", ("own:read",), ""),
        (("HEAD", "OPTIONS"), "unguarded", (), ""),
    ]
    client = app.test_client()
    assert client.get("/own").status_code == 403
    assert client.options("/own").data == b"no decision was made"
    assert client.head("/own").status_code == 200


def test_a_handlers_guard_under_a_replaced_dispatch_is_only_declared() -> None:
    app = build()
    note = "dispatch_request() is replaced, so the handler's guard is not verified"

    assert sorted(found(app)["/own-dispatch"]) == [
        (("DELETE",), "unguarded", (), ""),
        (("GET",), "declared", ("mixed:read",), note),
    ]
    assert app.test_client().get("/own-dispatch").data == b"no decision was made"


# --- found in a second review: what runs before the guard ---------------------------------------


# Before Python 3.11 a function's code does not say what it was written in.
WRAPPER = f"{__name__}.{'_memo.<locals>.' if sys.version_info >= (3, 11) else ''}wrapper"


def _memo(view):  # type: ignore[no-untyped-def]
    import functools

    answers: dict[str, object] = {}

    @functools.wraps(view)
    def wrapper(*args, **kwargs):  # type: ignore[no-untyped-def]
        if flask.request.path not in answers:
            answers[flask.request.path] = view(*args, **kwargs)
        return answers[flask.request.path]

    return wrapper


def test_a_decorator_outside_a_method_views_guard_is_not_taken_for_harmless() -> None:
    class Outside(MethodView):
        decorators = [_memo]

        @authz.require("report:read")
        def get(self) -> str:
            return "for admins"

    class OutsideInTheList(MethodView):
        # Flask applies the list in order: the last one is the outermost.
        decorators = [authz.require("report:read"), _memo]

        def get(self) -> str:
            return "for admins"

    class GuardOutermost(MethodView):
        decorators = [_memo, authz.require("report:read")]

        def get(self) -> str:
            return "for admins"

    app = flask.Flask(__name__)
    app.add_url_rule("/outside", view_func=Outside.as_view("outside"))
    app.add_url_rule("/in-the-list", view_func=OutsideInTheList.as_view("in_the_list"))
    app.add_url_rule("/guard-outermost", view_func=GuardOutermost.as_view("guard_outermost"))
    app.add_url_rule("/function", view_func=_memo(authz.require("report:read")(lambda: "x")))

    routes_ = found(app)
    note = f"{WRAPPER} runs before the guard and is not known to call it"

    assert routes_["/outside"] == [(("GET",), "declared", ("report:read",), note)]
    assert routes_["/in-the-list"] == [(("GET",), "declared", ("report:read",), note)]
    assert routes_["/function"] == [(("GET",), "declared", ("report:read",), note)]
    assert routes_["/guard-outermost"] == [(("GET",), "guarded", ("report:read",), "")]
    with pytest.raises(AssertionError, match="/outside"):
        assert_routes_guarded(flask_routes(app), strict=True)


# --- found in a third review --------------------------------------------------------------------


def test_every_decorator_of_a_method_views_list_is_read() -> None:
    from access_gate.routes import passes_through

    def vouched(view):  # type: ignore[no-untyped-def]
        import functools

        @functools.wraps(view)
        def wrapper(*args, **kwargs):  # type: ignore[no-untyped-def]
            return view(*args, **kwargs)

        return passes_through(wrapper)

    class UnderTheVouched(MethodView):
        # The last one is the outermost: the vouched one, then the one that keeps answers.
        decorators = [_memo, vouched]

        @authz.require("report:read")
        def get(self) -> str:
            return "for admins"

    class GuardUnderTheVouched(MethodView):
        decorators = [authz.require("report:read"), vouched]

        def get(self) -> str:
            return "for admins"

    app = flask.Flask(__name__)
    app.add_url_rule("/kept", view_func=UnderTheVouched.as_view("kept"))
    app.add_url_rule("/vouched", view_func=GuardUnderTheVouched.as_view("vouched"))
    routes_ = found(app)

    note = f"{WRAPPER} runs before the guard and is not known to call it"
    assert routes_["/kept"] == [(("GET",), "declared", ("report:read",), note)]
    assert routes_["/vouched"] == [(("GET",), "guarded", ("report:read",), "")]


def test_a_partial_of_a_class_based_view_is_read_as_the_class() -> None:
    import functools

    class Page(MethodView):
        @authz.require("report:read")
        def get(self) -> str:
            return "for admins"

        def post(self) -> str:
            return "no decision was made"

    app = flask.Flask(__name__)
    view = functools.partial(Page.as_view("page"))
    app.add_url_rule("/page", "page", view, methods=["GET", "POST"])

    assert sorted(found(app)["/page"]) == [
        (("GET",), "guarded", ("report:read",), ""),
        (("POST",), "unguarded", (), ""),
    ]


def test_a_method_the_rule_allows_and_the_class_has_no_handler_for() -> None:
    class Page(MethodView):
        methods = {"GET", "PURGE"}

        @authz.require("report:read")
        def get(self) -> str:
            return "for admins"

    class Answers(Page):
        def dispatch_request(self, **kwargs) -> str:  # type: ignore[no-untyped-def,override]
            return "no decision was made"

    app = flask.Flask(__name__)
    app.add_url_rule("/page", view_func=Page.as_view("page"))
    app.add_url_rule("/answers", view_func=Answers.as_view("answers"))
    routes_ = found(app)

    # Flask has nothing to answer PURGE with; the replaced dispatcher does.
    assert routes_["/page"] == [(("GET",), "guarded", ("report:read",), "")]
    note = "dispatch_request() is replaced, so the handler's guard is not verified"
    assert routes_["/answers"] == [(("GET", "PURGE"), "declared", ("report:read",), note)]
    assert app.test_client().open("/answers", method="PURGE").data == b"no decision was made"

"""The route audit: marks, the report, and the command. No framework is needed here."""

from __future__ import annotations

import functools
import io
import json
import sys
import types

import pytest

from access_gate import routes
from access_gate.routes import (
    RouteAudit,
    RouteReport,
    RouteStatus,
    assert_routes_guarded,
    checks_inside,
    exempt,
)


def view() -> str:
    return "ok"


def report(status: RouteStatus, path: str = "/x", **fields: object) -> RouteReport:
    return RouteReport(path=path, methods=("GET",), view="app.view", status=status, **fields)  # type: ignore[arg-type]


def test_a_mark_changes_nothing_about_the_view() -> None:
    marked = exempt("a health check")(view)

    assert marked is view and view() == "ok"
    assert routes._answer(routes._marks(view)) == (RouteStatus.EXEMPT, (), "a health check")


@pytest.mark.parametrize("reason", ["", "   ", None, 5])
def test_an_exemption_needs_its_reason(reason: object) -> None:
    with pytest.raises(TypeError):
        exempt(reason)  # type: ignore[arg-type]


@pytest.mark.parametrize("actions", [(), ("",), (5,), ("a", None)])
def test_a_declared_check_names_its_actions(actions: tuple[object, ...]) -> None:
    with pytest.raises(TypeError):
        checks_inside(*actions)  # type: ignore[arg-type]


def test_a_guard_counts_before_a_word_and_a_word_before_nothing() -> None:
    def handler() -> None: ...

    assert routes._answer(routes._marks(handler))[0] is RouteStatus.UNGUARDED
    exempt("public")(handler)
    assert routes._answer(routes._marks(handler))[0] is RouteStatus.EXEMPT
    checks_inside("a:read", "a:write")(handler)
    assert routes._answer(routes._marks(handler)) == (
        RouteStatus.DECLARED,
        ("a:read", "a:write"),
        "",
    )
    routes._guard(handler, "a:read")
    routes._guard(handler, "a:read")
    assert routes._answer(routes._marks(handler)) == (RouteStatus.GUARDED, ("a:read",), "")


def test_marks_are_read_through_the_usual_wrappers() -> None:
    def handler() -> None: ...

    routes._guard(handler, "a:read")

    @functools.wraps(handler)
    def wrapper() -> None: ...

    class Holder:
        method = handler

    for wrapped in (wrapper, functools.partial(handler), Holder().method):
        assert routes._answer(routes._marks(wrapped))[1] == ("a:read",)
    # A wrapper marked later does not mark what it wraps.
    exempt("public")(wrapper)
    assert len(routes._marks(handler)) == 1


def test_what_takes_no_attributes_stays_unguarded() -> None:
    assert routes._guard(len, "x") is len
    assert routes._marks(len) == ()
    assert routes._marks(None) == ()


def test_a_wrapper_that_wraps_itself_ends() -> None:
    def handler() -> None: ...

    handler.__wrapped__ = handler  # type: ignore[attr-defined]

    assert routes._marks(handler) == ()


def test_an_audit_is_ok_when_nothing_is_unguarded() -> None:
    fine = RouteAudit(
        (
            report(RouteStatus.GUARDED, actions=("a:read",)),
            report(RouteStatus.EXEMPT, "/health", note="health check"),
        )
    )
    declared = RouteAudit((report(RouteStatus.DECLARED, actions=("a:read",)),))
    stale = RouteAudit((report(RouteStatus.GUARDED),), unused_exemptions=("/old/*",))
    open_ = RouteAudit((report(RouteStatus.GUARDED), report(RouteStatus.UNGUARDED, "/open")))

    assert fine.ok() and fine.ok(strict=True)
    assert declared.ok() and not declared.ok(strict=True)
    assert stale.ok() and not stale.ok(strict=True)
    assert not open_.ok()
    assert [route.path for route in open_.unguarded] == ["/open"]
    # No route at all is the wrong application, which only strictness refuses.
    assert RouteAudit(()).ok() and not RouteAudit(()).ok(strict=True)
    assert_routes_guarded(RouteAudit(()))
    with pytest.raises(AssertionError, match="No route was found"):
        assert_routes_guarded(RouteAudit(()), strict=True)

    assert_routes_guarded(fine, strict=True)
    assert_routes_guarded(declared)
    with pytest.raises(AssertionError, match=r"1 route\(s\) without an AccessGate decision"):
        assert_routes_guarded(declared, strict=True)
    with pytest.raises(AssertionError, match="'/old/\\*' matched no route"):
        assert_routes_guarded(stale, strict=True)
    with pytest.raises(AssertionError) as caught:
        assert_routes_guarded(open_)
    assert "unguarded  GET /open  (app.view)" in str(caught.value)
    with pytest.raises(TypeError):
        assert_routes_guarded([])  # type: ignore[arg-type]


def test_the_description_is_a_table_and_a_line_of_totals() -> None:
    audit = RouteAudit(
        (
            report(RouteStatus.GUARDED, "/reports", actions=("report:read",), note="per object"),
            report(RouteStatus.UNGUARDED, "/open"),
        ),
        unused_exemptions=("/old/*",),
    )

    assert audit.describe().splitlines() == [
        "guarded    GET  /reports  app.view  report:read (per object)",
        "unguarded  GET  /open     app.view",
        "2 route(s): 1 guarded, 1 unguarded",
        "The exemption '/old/*' matched no route.",
    ]
    assert RouteAudit(()).describe() == "0 route(s): none"
    assert audit.to_dict()["counts"] == {"guarded": 1, "declared": 0, "exempt": 0, "unguarded": 1}
    assert audit.to_dict()["routes"][0] == {  # type: ignore[index]
        "path": "/reports",
        "methods": ["GET"],
        "view": "app.view",
        "status": "guarded",
        "actions": ["report:read"],
        "note": "per object",
        "name": "",
    }


def test_an_exemption_pattern_covers_only_what_would_be_unguarded() -> None:
    guard = routes._Mark(RouteStatus.GUARDED, ("a:read",))
    rows = [
        routes._Row("/admin/users", "GET", "admin.users", ()),
        routes._Row("/admin/users", "POST", "admin.users", ()),
        routes._Row("/admin/reports", "GET", "app.reports", (guard,)),
        routes._Row("/open", "GET", "app.open", ()),
    ]

    audit = routes._audit(rows, {"/admin/*": " the admin site has its own permissions ", "/x": "y"})

    assert [(r.path, r.methods, r.status.value, r.note) for r in audit.routes] == [
        ("/admin/users", ("GET", "POST"), "exempt", "the admin site has its own permissions"),
        ("/admin/reports", ("GET",), "guarded", ""),
        ("/open", ("GET",), "unguarded", ""),
    ]
    assert audit.unused_exemptions == ("/x",)


@pytest.mark.parametrize("exemptions", [["/x"], {"": "reason"}, {"/x": ""}, {"/x": None}, {5: "r"}])
def test_exemptions_are_patterns_with_reasons(exemptions: object) -> None:
    with pytest.raises(TypeError):
        routes._audit([], exemptions)  # type: ignore[arg-type]


# --- the command -------------------------------------------------------------------------------


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    return routes.main(list(argv), stdout=out), out.getvalue()


def test_the_command_refuses_what_it_cannot_load(capsys: pytest.CaptureFixture[str]) -> None:
    assert run("flask", "no_such_module_anywhere:app")[0] == 2
    assert "could not be loaded: ModuleNotFoundError" in capsys.readouterr().err
    assert run("fastapi", "json:no_such_attribute")[0] == 2
    assert run("flask", "json")[0] == 2
    assert "MODULE:ATTRIBUTE" in capsys.readouterr().err
    # Neither a Flask application nor a factory of one.
    assert run("flask", "json:dumps")[0] == 2
    for argv in (["flask"], ["rails", "app:app"], ["flask", "a:b", "--exempt", "no-reason"]):
        with pytest.raises(SystemExit) as caught:
            routes.main(argv)
        assert caught.value.code == 2


def test_the_command_reads_an_application_or_its_factory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flask = pytest.importorskip("flask")

    def create_app() -> object:
        app = flask.Flask("audited")
        app.add_url_rule("/open", view_func=lambda: "x", endpoint="open")
        app.add_url_rule("/health", view_func=exempt("health check")(lambda: "ok"), endpoint="h")
        return app

    module = types.ModuleType("audited_app")
    module.create_app = create_app  # type: ignore[attr-defined]
    module.app = create_app()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "audited_app", module)

    status, text = run("flask", "audited_app:app")
    assert status == 1
    assert "unguarded  GET  /open" in text
    assert text.splitlines()[-1] == "3 route(s): 2 exempt, 1 unguarded"

    status, text = run(
        "flask", "audited_app:create_app", "--exempt", "/open=a public page", "--json"
    )
    assert status == 0
    assert json.loads(text)["counts"] == {"guarded": 0, "declared": 0, "exempt": 3, "unguarded": 0}

    status, text = run(
        "flask", "audited_app:app", "--exempt", "/open=public", "--exempt", "/gone=old", "--strict"
    )
    assert status == 1
    assert "The exemption '/gone' matched no route." in text


def test_run_as_a_module_it_sees_the_marks_the_adapters_made(tmp_path: object) -> None:
    """``python -m`` loads the module a second time; the marks must still be read."""

    import pathlib
    import subprocess
    import textwrap

    pytest.importorskip("flask")
    folder = pathlib.Path(str(tmp_path))
    (folder / "shop.py").write_text(
        textwrap.dedent(
            """
            from flask import Flask

            from access_gate import AuthorizationEngine, RolePolicy, Subject
            from access_gate.adapters.flask import FlaskAuthorizer
            from access_gate.routes import exempt

            app = Flask(__name__, static_folder=None)
            authz = FlaskAuthorizer(
                AuthorizationEngine([RolePolicy({"staff"})]),
                subject_resolver=lambda: Subject("anonymous", authenticated=False),
            )

            @app.get("/orders")
            @authz.require("order:read")
            def orders():
                return "orders"

            @app.get("/health")
            @exempt("the load balancer's health check")
            def health():
                return "ok"
            """
        )
    )

    done = subprocess.run(  # noqa: S603 - this interpreter, on a file written above
        [sys.executable, "-m", "access_gate.routes", "flask", "shop:app", "--strict"],
        cwd=folder,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert done.stdout.splitlines() == [
        "guarded  GET  /orders  shop.orders  order:read",
        "exempt   GET  /health  shop.health  the load balancer's health check",
        "2 route(s): 1 guarded, 1 exempt",
    ], done.stderr
    assert done.returncode == 0


def test_the_command_says_why_strictness_refuses_an_application_with_no_routes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = types.ModuleType("empty_app")
    module.app = types.SimpleNamespace(routes=[])  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "empty_app", module)

    assert run("starlette", "empty_app:app")[0] == 0
    assert "No route was found" not in capsys.readouterr().err
    assert run("starlette", "empty_app:app", "--strict")[0] == 1
    assert "No route was found: is this the right application" in capsys.readouterr().err

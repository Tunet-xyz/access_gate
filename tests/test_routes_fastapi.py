"""The route audit over FastAPI and Starlette applications."""

from __future__ import annotations

from typing import Annotated, Any

import pytest

pytest.importorskip("fastapi")

from fastapi import APIRouter, Depends, FastAPI, WebSocket  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.endpoints import HTTPEndpoint  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import PlainTextResponse  # noqa: E402
from starlette.routing import Mount, Route  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from access_gate import AuthorizationEngine, RolePolicy, Subject  # noqa: E402
from access_gate.adapters.fastapi import FastAPIAuthorizer  # noqa: E402
from access_gate.routes import (  # noqa: E402
    assert_routes_guarded,
    checks_inside,
    exempt,
    fastapi_routes,
    starlette_routes,
)

authz = FastAPIAuthorizer(
    AuthorizationEngine([RolePolicy({"admin"})]),
    subject_resolver=lambda request: Subject("alice", roles=frozenset({"user"})),
)
DOCS = {"/docs*": "the API's documentation is public", "/openapi.json": "as above", "/redoc": "x"}


async def through_another(decision: Annotated[Any, Depends(authz.require("deep:use"))]) -> Any:
    return decision


async def plain_endpoint(request: Request) -> PlainTextResponse:
    return PlainTextResponse("no decision was made")


@checks_inside("page:read")
async def declared_endpoint(request: Request) -> PlainTextResponse:
    await authz.require("page:read")(request)
    return PlainTextResponse("page")


class Endpoint(HTTPEndpoint):
    @checks_inside("endpoint:read")
    async def get(self, request: Request) -> PlainTextResponse:
        return PlainTextResponse("x")

    async def post(self, request: Request) -> PlainTextResponse:
        return PlainTextResponse("x")


class OwnHeadAndOptions(HTTPEndpoint):
    @checks_inside("endpoint:read")
    async def get(self, request: Request) -> PlainTextResponse:
        return PlainTextResponse("x")

    async def head(self, request: Request) -> PlainTextResponse:
        return PlainTextResponse("no decision was made")

    async def options(self, request: Request) -> PlainTextResponse:
        return PlainTextResponse("no decision was made")


class NotAnApp:
    async def __call__(self, scope: Any, receive: Any, send: Any) -> None: ...


def build() -> FastAPI:
    app = FastAPI()
    router = APIRouter(prefix="/reports", dependencies=[Depends(authz.require("report:read"))])

    @router.get("/{pk}")
    async def report(pk: int) -> str:
        return "report"

    inner = APIRouter(prefix="/drafts")

    @inner.post("/new")
    async def draft(decision: Annotated[Any, Depends(through_another)]) -> str:
        return "draft"

    router.include_router(inner)
    app.include_router(router, prefix="/v1")

    @app.get("/open")
    async def open_page() -> str:
        return "no decision was made"

    @app.get("/parameter")
    async def parameter(
        decision: Annotated[Any, Depends(authz.require("parameter:read"))],
    ) -> str:
        return "x"

    @app.put("/listed", dependencies=[Depends(authz.require("listed:write"))])
    async def listed() -> str:
        return "x"

    @app.get("/health")
    @exempt("a health check for the load balancer")
    async def health() -> str:
        return "ok"

    @app.websocket("/socket")
    async def socket(websocket: WebSocket) -> None: ...

    unguarded_router = APIRouter()

    @unguarded_router.delete("/unguarded-router")
    async def delete_everything() -> str:
        return "x"

    app.include_router(unguarded_router)

    child = FastAPI(
        dependencies=[Depends(authz.require("child:any"))],
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @child.get("/thing")
    async def thing() -> str:
        return "x"

    app.mount("/child", child)
    app.mount("/files", NotAnApp(), name="files")
    app.mount(
        "/plain",
        Starlette(
            routes=[
                Route("/open", plain_endpoint),
                Route("/declared", declared_endpoint),
                Route("/endpoint", Endpoint),
                Mount("/deeper", routes=[Route("/post", plain_endpoint, methods=["POST"])]),
            ]
        ),
    )
    return app


def found(
    app: Any, **options: Any
) -> dict[str, list[tuple[tuple[str, ...], str, tuple[str, ...]]]]:
    by_path: dict[str, list[tuple[tuple[str, ...], str, tuple[str, ...]]]] = {}
    for route in fastapi_routes(app, **options).routes:
        by_path.setdefault(route.path, []).append(
            (route.methods, route.status.value, route.actions)
        )
    return by_path


def test_a_dependency_guards_wherever_it_is_declared() -> None:
    routes = found(build())

    # On the router that includes the route, under a prefix given at inclusion.
    assert routes["/v1/reports/{pk}"] == [(("GET",), "guarded", ("report:read",))]
    # Inside another dependency, on a router included by a router.
    (draft,) = routes["/v1/reports/drafts/new"]
    assert draft[:2] == (("POST",), "guarded")
    assert set(draft[2]) == {"deep:use", "report:read"}
    assert routes["/parameter"] == [(("GET",), "guarded", ("parameter:read",))]
    assert routes["/listed"] == [(("PUT",), "guarded", ("listed:write",))]
    # On the application that was mounted.
    assert routes["/child/thing"] == [(("GET",), "guarded", ("child:any",))]


def test_what_has_no_dependency_is_unguarded() -> None:
    routes = found(build())

    assert routes["/open"] == [(("GET",), "unguarded", ())]
    assert routes["/unguarded-router"] == [(("DELETE",), "unguarded", ())]
    assert routes["/socket"] == [(("WEBSOCKET",), "unguarded", ())]
    assert routes["/health"] == [(("GET",), "exempt", ())]
    # FastAPI's documentation is a set of routes like any other.
    for path in ("/docs", "/openapi.json", "/redoc", "/docs/oauth2-redirect"):
        assert routes[path] == [(("GET",), "unguarded", ())]
    assert all(
        r[1] == "exempt" for path in ("/docs", "/redoc") for r in found(build(), exempt=DOCS)[path]
    )


def test_starlette_routes_and_mounts() -> None:
    routes = found(build())

    assert routes["/plain/open"] == [(("GET",), "unguarded", ())]
    assert routes["/plain/declared"] == [(("GET",), "declared", ("page:read",))]
    assert sorted(routes["/plain/endpoint"]) == [
        (("GET",), "declared", ("endpoint:read",)),
        (("POST",), "unguarded", ()),
    ]
    assert routes["/plain/deeper/post"] == [(("POST",), "unguarded", ())]
    # Something mounted that has no routes to read is one row, and not guarded.
    (files,) = [r for r in fastapi_routes(build()).routes if r.path == "/files/*"]
    assert (files.methods, files.status.value, files.name) == (("*",), "unguarded", "files")
    assert files.note == "a mounted application whose routes cannot be read"
    assert files.view.endswith("NotAnApp")
    assert starlette_routes is fastapi_routes


def test_what_the_audit_says_is_what_a_request_gets() -> None:
    client = TestClient(build())

    assert client.get("/v1/reports/1").status_code == 403  # alice is not an admin
    assert client.post("/v1/reports/drafts/new").status_code == 403
    assert client.get("/child/thing").status_code == 403
    assert client.put("/listed").status_code == 403
    assert client.get("/open").json() == "no decision was made"
    assert client.get("/plain/open").text == "no decision was made"
    assert client.get("/plain/declared").status_code == 403


def test_the_assertion_and_strictness() -> None:
    app = build()

    with pytest.raises(AssertionError, match="/unguarded-router"):
        assert_routes_guarded(fastapi_routes(app))

    exemptions = {
        **DOCS,
        "/open": "the landing page",
        "/socket": "authenticated in its first message",
        "/unguarded-router": "to be fixed",
        "/files/*": "public downloads",
        "/plain/*": "an older application behind its own sign-in",
    }
    audit = fastapi_routes(app, exempt=exemptions)
    assert_routes_guarded(audit)
    assert audit.unused_exemptions == ()
    # /plain/declared keeps its own word; strict asks for more than a word.
    assert [r.path for r in audit.declared] == ["/plain/declared", "/plain/endpoint"]
    with pytest.raises(AssertionError):
        assert_routes_guarded(audit, strict=True)


def test_a_route_that_cannot_be_read_is_unguarded() -> None:
    class Unknown:
        path = "/mystery"

    class Blank:
        pass

    app = type("App", (), {"routes": [Unknown(), Blank()]})()
    audit = fastapi_routes(app)

    assert [(r.path, r.status.value, r.note) for r in audit.routes] == [
        ("/mystery", "unguarded", "a route that cannot be read"),
        ("?", "unguarded", "a route that cannot be read"),
    ]
    with pytest.raises(TypeError, match="FastAPI or Starlette"):
        fastapi_routes(object())


# --- found in review ---------------------------------------------------------------------------


def test_an_endpoints_own_head_and_options_handlers_are_rows() -> None:
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.testclient import TestClient

    app = Starlette(routes=[Route("/own", OwnHeadAndOptions), Route("/usual", Endpoint)])
    routes = found(app)

    # Starlette sends HEAD to get() unless the class has a handler for it.
    assert sorted(routes["/usual"]) == [
        (("GET",), "declared", ("endpoint:read",)),
        (("POST",), "unguarded", ()),
    ]
    assert sorted(routes["/own"]) == [
        (("GET",), "declared", ("endpoint:read",)),
        (("HEAD", "OPTIONS"), "unguarded", ()),
    ]
    assert TestClient(app).options("/own").text == "no decision was made"


# --- found in a second review: the handlers Starlette will call ---------------------------------


def test_an_endpoints_query_handler_is_a_row() -> None:
    class Search(HTTPEndpoint):
        @checks_inside("search:read")
        async def get(self, request: Request) -> PlainTextResponse:
            return PlainTextResponse("x")

        async def query(self, request: Request) -> PlainTextResponse:
            return PlainTextResponse("no decision was made")

    app = Starlette(routes=[Route("/search", Search)])
    by_method = {route.methods: route.status.value for route in starlette_routes(app).routes}

    assert by_method == {("GET",): "declared", ("QUERY",): "unguarded"}
    with pytest.raises(AssertionError, match="QUERY"):
        assert_routes_guarded(starlette_routes(app))
    answer = TestClient(app).request("QUERY", "/search")
    assert answer.status_code in (200, 405)
    if answer.status_code == 200:
        assert answer.text == "no decision was made"


def test_an_endpoint_that_sends_any_method_to_the_attribute_of_that_name() -> None:
    from access_gate import routes

    class AnyMethod:
        """Shaped like the HTTPEndpoint of older Starlette releases."""

        __module__ = "starlette.endpoints"

        async def dispatch(self) -> None:
            handler = getattr(self, self.method.lower(), self.method_not_allowed)  # type: ignore[attr-defined]
            await handler(None)

        async def method_not_allowed(self, request: Request) -> None: ...

    AnyMethod.dispatch.__module__ = "starlette.endpoints"

    class Reports(AnyMethod):
        __module__ = __name__

        @checks_inside("report:read")
        async def get(self, request: Request) -> None: ...

        async def purge(self, request: Request) -> None: ...

        async def _load(self, request: Request) -> None: ...

        async def helper(self, first: int, second: int) -> None: ...

        async def camelCase(self, request: Request) -> None: ...  # noqa: N802

        label = "not a handler"

    assert routes._endpoint_methods(Reports) == ["get", "purge", "_load"]
    # The release installed here keeps a list of the methods it allows.
    assert routes._endpoint_methods(OwnHeadAndOptions) == ["get", "head", "options"]

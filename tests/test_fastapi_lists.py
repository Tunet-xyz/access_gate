"""Lists in FastAPI and Starlette: require_filter() and resource_filter().

The handlers here are made inside functions, where FastAPI could not find what
the names in their annotations mean if these were text. So this module does not
import ``annotations`` from ``__future__``.
"""

import threading
from typing import Annotated, Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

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
from access_gate.adapters.fastapi import FastAPIAuthorizer  # noqa: E402
from access_gate.routes import RouteStatus, checks_inside, fastapi_routes  # noqa: E402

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
NOTE = "a list: the handler applies the filter it is given"


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))


def who(request: Request) -> Subject:
    identifier = request.headers.get("x-user", "")
    roles = frozenset(request.headers.get("x-roles", "").split())
    return Subject(identifier, authenticated=bool(identifier), roles=roles)


def authorizer(trail: Trail | None = None, *extra: Any, **options: Any) -> FastAPIAuthorizer:
    policies = [OwnerPolicy(on_miss=MissEffect.ABSTAIN), *extra]
    options.setdefault("subject_resolver", who)
    return FastAPIAuthorizer(AuthorizationEngine(policies, audit_sink=trail), **options)


def shown(rows: ResourceFilter) -> list[str | None]:
    return [resource.identifier for resource in STORED if rows.matches(resource)]


def client(guard: FastAPIAuthorizer, **options: Any) -> TestClient:
    app = FastAPI()
    Visible = Annotated[ResourceFilter, Depends(guard.require_filter(READ, DOCUMENTS, **options))]

    @app.get("/documents")
    async def documents(rows: Visible) -> list[str | None]:
        return shown(rows)

    @app.get("/documents/later")
    def documents_in_a_thread(rows: Visible) -> list[str | None]:
        return shown(rows)

    @app.get("/count")
    async def count(request: Request) -> int:
        return len(shown(await guard.resource_filter(request, READ, DOCUMENTS, **options)))

    return TestClient(app)


ANN = {"x-user": "7"}
BOTH = pytest.mark.parametrize("path", ["/documents", "/documents/later"])


# == require_filter() ========================================================


@BOTH
def test_the_handler_gets_the_filter_of_the_list(path: str) -> None:
    trail = Trail()

    answer = client(authorizer(trail)).get(path, headers=ANN)

    assert (answer.status_code, answer.json()) == (200, ["1", "3"])
    [(request, decision)] = trail.records
    assert (request.subject.identifier, request.action) == ("7", READ)
    assert request.resource == Resource("document")
    assert dict(request.context) == {"method": "GET", "path": path}
    assert (decision.policy, dict(decision.metadata)) == ("access_gate.filter", {"rows": "some"})


@BOTH
def test_a_refused_list_is_a_403_without_a_reason(path: str) -> None:
    trail = Trail()
    app = client(authorizer(trail, RolePolicy({"auditor"})))

    refused = app.get(path, headers=ANN)
    assert (refused.status_code, refused.json()) == (403, {"detail": "Forbidden"})
    assert app.get(path, headers={**ANN, "x-roles": "auditor"}).json() == ["1", "2", "3"]
    assert [decision.policy for _, decision in trail.records] == ["role", "access_gate.filter"]


def test_whoever_is_not_signed_in_gets_no_empty_list() -> None:
    assert client(authorizer()).get("/documents").status_code == 403


def test_the_denial_handler_answers_a_refused_list() -> None:
    async def challenge(request: Request, decision: Decision) -> None:
        raise HTTPException(401, detail=decision.policy, headers={"WWW-Authenticate": "Test"})

    def silent(request: Request, decision: Decision) -> None:
        return None

    answer = client(authorizer(denial_handler=challenge)).get("/documents")
    assert (answer.status_code, answer.headers["WWW-Authenticate"]) == (401, "Test")
    # One that does not answer admits nobody.
    assert client(authorizer(denial_handler=silent)).get("/documents").status_code == 403


def test_two_places_that_take_the_same_filter_share_one_decision() -> None:
    trail = Trail()
    guard = authorizer(trail)
    Visible = Annotated[ResourceFilter, Depends(guard.require_filter(READ, DOCUMENTS))]
    app = FastAPI()

    def titles(rows: Visible) -> list[str | None]:
        return shown(rows)

    @app.get("/documents")
    def documents(rows: Visible, titles: Annotated[list[str], Depends(titles)]) -> list[Any]:
        return [shown(rows), titles]

    assert TestClient(app).get("/documents", headers=ANN).json() == [["1", "3"], ["1", "3"]]
    assert len(trail.records) == 1


def test_plain_starlette_awaits_the_dependency() -> None:
    visible = authorizer().require_filter(READ, DOCUMENTS)

    @checks_inside(READ)
    async def documents(request: Request) -> JSONResponse:
        return JSONResponse(shown(await visible(request)))

    app = Starlette(routes=[Route("/documents", documents)])

    assert TestClient(app).get("/documents", headers=ANN).json() == ["1", "3"]
    assert TestClient(app).get("/documents").status_code == 403


def test_the_options_reach_the_engine() -> None:
    trail = Trail()
    asked = FunctionPolicy("asked", lambda request: Decision.deny("No.", policy="asked"))
    guard = authorizer(trail, asked)

    for path in ("/documents", "/count"):
        with pytest.raises(FilterNotSupported, match="asked"):
            client(guard).get(path, headers=ANN)
    assert trail.records == []

    named = client(guard, resource_independent={"asked"})
    assert named.get("/documents", headers=ANN).status_code == 403
    assert [decision.policy for _, decision in trail.records] == ["asked"]
    assert named.get("/count", headers=ANN).json() == 0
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
def test_a_wrong_argument_is_found_when_the_route_is_made(
    given: Any, options: Any, error: type[Exception]
) -> None:
    with pytest.raises(error):
        authorizer().require_filter(*given, **options)


# == resource_filter() =======================================================


def test_a_filter_inside_a_handler_refuses_nobody_and_is_not_audited() -> None:
    trail = Trail()
    app = client(authorizer(trail, RolePolicy({"auditor"})))

    assert app.get("/count", headers={**ANN, "x-roles": "auditor"}).json() == 3
    assert app.get("/count", headers=ANN).json() == 0
    assert app.get("/count").json() == 0
    assert trail.records == []


# == resolvers that fail =====================================================


def broken(*args: object) -> Any:
    raise ConnectionError("no answer")


@pytest.mark.parametrize(
    "resolver", ["subject_resolver", "context_resolver", "action_attributes_resolver"]
)
def test_a_failing_resolver_follows_the_error_mode(resolver: str) -> None:
    trail = Trail()
    denies = client(authorizer(trail, resolver_error_mode=ErrorMode.DENY, **{resolver: broken}))

    assert denies.get("/documents", headers=ANN).status_code == 403
    assert denies.get("/count", headers=ANN).json() == 0
    for request, decision in trail.records:
        assert request.resource == Resource("document")
        assert decision.policy == "access_gate.resolver"
        assert decision.metadata["resolver"] == resolver
    assert len(trail.records) == 2

    raises = client(authorizer(trail, **{resolver: broken}))
    for path in ("/documents", "/count"):
        with pytest.raises(ConnectionError):
            raises.get(path, headers=ANN)
    assert len(trail.records) == 2


def test_what_a_resolver_answers_stays_the_answer() -> None:
    def gone(request: Request) -> Subject:
        raise HTTPException(410, detail="Gone")

    app = client(authorizer(subject_resolver=gone, resolver_error_mode=ErrorMode.DENY))

    assert [app.get(path).status_code for path in ("/documents", "/count")] == [410, 410]


# == threads =================================================================


@pytest.mark.parametrize("in_thread", [True, False])
def test_the_engine_runs_beside_the_event_loop(in_thread: bool) -> None:
    engine_threads: list[int] = []
    loops: list[int] = []

    def where(request: AuthorizationRequest) -> None:
        engine_threads.append(threading.get_ident())

    async def context(request: Request) -> dict[str, object]:
        loops.append(threading.get_ident())
        return {}

    guard = authorizer(
        None, FunctionPolicy("where", where), context_resolver=context, engine_in_thread=in_thread
    )
    app = client(guard, resource_independent={"where"})

    assert app.get("/documents", headers=ANN).json() == ["1", "3"]
    assert app.get("/count", headers=ANN).json() == 2
    assert len(engine_threads) == len(loops) == 2
    for engine, loop in zip(engine_threads, loops, strict=True):
        assert (engine != loop) is in_thread


# == the route audit =========================================================


def audited(app: FastAPI, path: str = "/documents") -> tuple[RouteStatus, tuple[str, ...], str]:
    [row] = [row for row in fastapi_routes(app).routes if row.path == path]
    return row.status, row.actions, row.note


def test_a_filter_that_the_handler_takes_guards_the_route() -> None:
    app = client(authorizer()).app

    assert audited(app) == (RouteStatus.GUARDED, (READ,), NOTE)  # type: ignore[arg-type]
    assert audited(app, "/documents/later") == (  # type: ignore[arg-type]
        RouteStatus.GUARDED,
        (READ,),
        NOTE,
    )


def test_a_filter_that_another_dependency_takes_guards_the_route() -> None:
    app = FastAPI()
    visible = Depends(authorizer().require_filter(READ, DOCUMENTS))

    def documents(rows: Annotated[ResourceFilter, visible]) -> list[str | None]:
        return shown(rows)

    @app.get("/documents")
    def listed(documents: Annotated[list[str], Depends(documents)]) -> list[str]:
        return documents

    # Even one of a route's own dependencies: what takes the filter can apply it.
    @app.get("/warmed", dependencies=[Depends(documents)])
    def warmed() -> list[str]:
        return []

    assert audited(app) == (RouteStatus.GUARDED, (READ,), NOTE)
    assert audited(app, "/warmed") == (RouteStatus.GUARDED, (READ,), NOTE)


@pytest.mark.parametrize("place", ["route", "router", "include", "application"])
def test_a_filter_that_nothing_takes_guards_nothing(place: str) -> None:
    dropped = [Depends(authorizer().require_filter(READ, DOCUMENTS))]

    def given(where: str) -> dict[str, Any]:
        return {"dependencies": dropped} if place == where else {}

    app = FastAPI(**given("application"))
    router = APIRouter(**given("router"))

    @router.get("/documents", **given("route"))
    def documents() -> list[str | None]:
        return [resource.identifier for resource in STORED]

    app.include_router(router, **given("include"))

    # It refuses whoever may see nothing, and shows the others every row.
    assert TestClient(app).get("/documents").status_code == 403
    assert TestClient(app).get("/documents", headers=ANN).json() == ["1", "2", "3"]
    assert audited(app) == (
        RouteStatus.UNGUARDED,
        (),
        "no parameter takes the filter for document:read",
    )


def test_another_guard_of_the_route_still_counts() -> None:
    guard = authorizer()
    app = FastAPI()
    dropped = Depends(guard.require_filter(READ, DOCUMENTS))

    @app.get("/documents", dependencies=[dropped, dropped, Depends(guard.require("report:list"))])
    def documents() -> list[str]:
        return []

    status, actions, note = audited(app)

    assert (status, actions) == (RouteStatus.GUARDED, ("report:list",))
    assert note == "no parameter takes the filter for document:read"


def test_a_dependency_that_checks_for_itself_needs_nobody_to_take_it() -> None:
    @checks_inside("report:list")
    def checked() -> None: ...

    app = FastAPI()

    @app.get("/documents", dependencies=[Depends(checked)])
    def documents() -> list[str]:
        return []

    assert audited(app) == (RouteStatus.DECLARED, ("report:list",), "")


def test_a_filter_put_in_the_place_of_another_dependency_counts_where_it_is_taken() -> None:
    app = FastAPI()

    def everything() -> None:
        return None

    @app.get("/documents")
    def documents(rows: Annotated[Any, Depends(everything)]) -> list[str | None]:
        return shown(rows)

    @app.get("/dropped", dependencies=[Depends(everything)])
    def dropped() -> list[str]:
        return []

    assert audited(app)[0] is RouteStatus.UNGUARDED
    app.dependency_overrides[everything] = authorizer().require_filter(READ, DOCUMENTS)

    assert TestClient(app).get("/documents", headers=ANN).json() == ["1", "3"]
    assert audited(app) == (RouteStatus.GUARDED, (READ,), NOTE)
    assert audited(app, "/dropped") == (
        RouteStatus.UNGUARDED,
        (),
        "no parameter takes the filter for document:read",
    )


def test_a_filter_that_an_override_replaces_guards_nothing() -> None:
    visible = authorizer().require_filter(READ, DOCUMENTS)
    app = FastAPI()

    @app.get("/documents")
    def documents(rows: Annotated[ResourceFilter, Depends(visible)]) -> list[str | None]:
        return shown(rows)

    app.dependency_overrides[visible] = lambda: None

    assert audited(app) == (
        RouteStatus.UNGUARDED,
        (),
        "dependency_overrides replaces the guard",
    )

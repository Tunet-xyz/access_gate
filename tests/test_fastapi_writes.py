"""Writes in FastAPI and Starlette: require_write(), whose block decides what it stores.

The handlers here are made inside functions, where FastAPI could not find what
the names in their annotations mean if these were text. So this module does not
import ``annotations`` from ``__future__``.
"""

import contextlib
import threading
from collections.abc import AsyncIterator, Iterator
from typing import Annotated, Any

import pytest

sa = pytest.importorskip("sqlalchemy")
pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import Depends, FastAPI, HTTPException, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.exceptions import HTTPException as StarletteHTTPException  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402
from stored_papers import (  # noqa: E402
    AT_FIRST,
    CREATE,
    DELETE,
    PAPERS,
    READ,
    SEALED,
    UPDATE,
    Action,
    Base,
    Paper,
    Trail,
    address,
    fill,
    for_asyncio,
    gate,
    stored,
)

from access_gate import (  # noqa: E402
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    FunctionPolicy,
    Subject,
)
from access_gate.adapters.fastapi import FastAPIAuthorizer  # noqa: E402
from access_gate.adapters.sqlalchemy import GuardedWrite  # noqa: E402
from access_gate.routes import RouteStatus, fastapi_routes  # noqa: E402

ANN = {"x-user": "7", "x-tenant": "acme", "x-roles": "editor"}
READER = {**ANN, "x-roles": "reader"}
FORBIDDEN = (403, {"detail": "Forbidden"})
MISSING = (404, {"detail": "Not Found"})


def who(request: Request) -> Subject:
    identifier = request.headers.get("x-user", "")
    return Subject(
        identifier,
        authenticated=bool(identifier),
        roles=frozenset(request.headers.get("x-roles", "").split()),
        attributes={"tenant_id": request.headers.get("x-tenant", "")},
    )


def authorizer(trail: Trail | None = None, *more: Any, **options: Any) -> FastAPIAuthorizer:
    options.setdefault("subject_resolver", who)
    return FastAPIAuthorizer(gate(trail, *more), **options)


@pytest.fixture
def database(sqlalchemy_url: str, tmp_path: Any) -> Iterator[Any]:
    engine = sa.create_engine(address(sqlalchemy_url, tmp_path))
    fill(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


def client(guard: FastAPIAuthorizer, database: Any, **options: Any) -> TestClient:
    """An application with asynchronous handlers, and with others that run in a thread."""

    app = FastAPI()
    schema = options.pop("schema", PAPERS)
    url = database.url.render_as_string(hide_password=False)
    # The test client has an event loop for each request.
    later = create_async_engine(for_asyncio(url), poolclass=sa.NullPool)

    async def asynchronous() -> AsyncIterator[AsyncSession]:
        async with AsyncSession(later, expire_on_commit=False) as session:
            yield session

    def synchronous() -> Iterator[Session]:
        with Session(database, expire_on_commit=False) as session:
            yield session

    Later = Annotated[AsyncSession, Depends(asynchronous)]
    Now = Annotated[Session, Depends(synchronous)]
    updating = guard.require_write(options.pop("action", UPDATE), schema, **options)
    Update = Annotated[GuardedWrite, Depends(updating)]
    Create = Annotated[GuardedWrite, Depends(guard.require_write(CREATE, schema))]
    Delete = Annotated[GuardedWrite, Depends(guard.require_write(DELETE, schema, deletes=True))]

    @app.patch("/async/papers/{key}")
    async def update(key: int, title: str, write: Update, db: Later, tenant: str = "") -> Any:
        async with write(db, Paper, key) as paper:
            paper.title = title
            if tenant:
                paper.tenant = tenant
            if title == "taken":
                raise HTTPException(409, "There is one with this title.")
        await db.commit()
        return {"title": paper.title}

    @app.patch("/papers/{key}")
    def update_in_a_thread(key: int, title: str, write: Update, db: Now, tenant: str = "") -> Any:
        with write(db, Paper, key) as paper:
            paper.title = title
            if tenant:
                paper.tenant = tenant
            if title == "taken":
                raise HTTPException(409, "There is one with this title.")
        db.commit()
        return {"title": paper.title}

    @app.post("/async/papers", status_code=201)
    async def create(title: str, tenant: str, write: Create, db: Later) -> Any:
        async with write(db):
            db.add(Paper(title=title, tenant=tenant))
        await db.commit()
        return {}

    @app.post("/papers", status_code=201)
    def create_in_a_thread(title: str, tenant: str, write: Create, db: Now) -> Any:
        with write(db):
            db.add(Paper(title=title, tenant=tenant))
        db.commit()
        return {}

    @app.delete("/async/papers/{key}")
    async def delete(key: int, write: Delete, db: Later) -> Any:
        async with write(db, Paper, key) as paper:
            await db.delete(paper)
        await db.commit()
        return {}

    @app.delete("/papers/{key}")
    def delete_in_a_thread(key: int, write: Delete, db: Now) -> Any:
        with write(db, Paper, key) as paper:
            db.delete(paper)
        db.commit()
        return {}

    @app.patch("/async/papers/{key}/first")
    async def first(key: int, write: Update, db: Later) -> Any:
        async with write(db, Paper, key) as paper:
            paper.title = "first"
            await db.execute(sa.update(Paper).where(Paper.id != key).values(title="other"))
        await db.commit()
        return {}

    @app.patch("/papers/{key}/first")
    def first_in_a_thread(key: int, write: Update, db: Now) -> Any:
        with write(db, Paper, key) as paper:
            paper.title = "first"
            db.execute(sa.update(Paper).where(Paper.id != key).values(title="other"))
        db.commit()
        return {}

    @app.patch("/async/friendly/{key}")
    async def friendly(key: int, tenant: str, write: Update, db: Later) -> Any:
        try:
            async with write(db, Paper, key) as paper:
                paper.tenant = tenant
        except AuthorizationDenied as refused:
            return {"sorry": refused.decision.policy}
        await db.commit()
        return {}

    @app.patch("/own/{key}")
    def own_answers(key: int, write: Update, db: Now, tenant: str = "") -> Any:
        try:
            with write(db, Paper, key) as paper:
                if tenant:
                    paper.tenant = tenant
                else:
                    db.delete(paper)
        except StarletteHTTPException as error:
            return JSONResponse({"own": error.detail}, error.status_code)
        db.commit()
        return {}

    return TestClient(app)


BOTH = pytest.mark.parametrize("path", ["/papers", "/async/papers"])


def answered(answer: Any) -> tuple[int, Any]:
    return (answer.status_code, answer.json())


@BOTH
def test_what_the_handler_makes_of_the_object_is_decided(database: Any, path: str) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)

    assert answered(app.patch(f"{path}/1?title=new", headers=ANN)) == (200, {"title": "new"})
    assert answered(app.patch(f"{path}/2?title=new&tenant=globex", headers=ANN)) == FORBIDDEN
    assert answered(app.patch(f"{path}/3?title=new&tenant=acme", headers=ANN)) == FORBIDDEN
    assert answered(app.patch(f"{path}/9?title=new", headers=ANN)) == MISSING

    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}
    assert trail.told == [
        (True, "editors", "written"),
        (False, "tenant_boundary", "written"),
        (False, "tenant_boundary", "stored"),
    ]
    request, _ = trail.records[1]
    assert request.subject.identifier == "7"
    assert dict(request.context) == {"method": "PATCH", "path": f"{path}/2"}
    assert request.action_attributes["changed"] == ("tenant_id", "title")


@BOTH
def test_new_and_deleted_objects(database: Any, path: str) -> None:
    app = client(authorizer(), database)

    assert app.post(f"{path}?title=five&tenant=acme", headers=ANN).status_code == 201
    assert answered(app.post(f"{path}?title=six&tenant=globex", headers=ANN)) == FORBIDDEN
    assert app.delete(f"{path}/1", headers=ANN).status_code == 200
    assert answered(app.delete(f"{path}/3", headers=ANN)) == FORBIDDEN
    assert answered(app.delete(f"{path}/4", headers=ANN)) == FORBIDDEN

    found = stored(database)
    assert sorted(found.values()) == [
        ("acme", "final"),
        ("acme", "five"),
        ("acme", "two"),
        ("globex", "three"),
    ]


@BOTH
@pytest.mark.parametrize("headers", [READER, {}])
def test_whoever_is_refused_anyway_gets_no_block(
    database: Any, path: str, headers: dict[str, str]
) -> None:
    """Not a 404 either, which would tell them that there is no such paper."""

    trail = Trail()
    app = client(authorizer(trail), database)
    assert answered(app.patch(f"{path}/9?title=new", headers=headers)) == FORBIDDEN
    assert stored(database) == AT_FIRST
    [(request, decision)] = trail.records
    assert request.resource is not None and request.resource.identifier is None
    assert not decision.allowed


@BOTH
def test_a_hidden_object_is_answered_like_one_that_is_not_there(database: Any, path: str) -> None:
    trail = Trail()
    app = client(authorizer(trail), database, hidden_without=READ)
    hidden = app.patch(f"{path}/3?title=new", headers=ANN)
    missing = app.patch(f"{path}/9?title=new", headers=ANN)

    assert answered(hidden) == answered(missing) == MISSING
    assert hidden.headers == missing.headers
    assert trail.told == [(False, "tenant_boundary", "stored")]
    # What the subject can read is refused openly, and so is what the block makes of it.
    assert answered(app.patch(f"{path}/4?title=new", headers=ANN)) == FORBIDDEN
    assert answered(app.patch(f"{path}/1?title=x&tenant=globex", headers=ANN)) == FORBIDDEN
    assert stored(database) == AT_FIRST


@BOTH
def test_what_else_the_handler_raises_is_answered_as_ever(database: Any, path: str) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)
    assert app.patch(f"{path}/1?title=taken", headers=ANN).status_code == 409
    assert stored(database) == AT_FIRST and not trail.records


def test_a_handler_can_deal_with_a_denial(database: Any) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)
    answer = app.patch("/async/friendly/1?tenant=globex", headers=ANN)
    assert answered(answer) == (200, {"sorry": "tenant_boundary"})
    assert stored(database) == AT_FIRST
    assert trail.told == [(False, "tenant_boundary", "written")]


def test_a_denial_is_an_error_of_the_framework_too(database: Any) -> None:
    """For a handler that answers those itself. They are Starlette's, as FastAPI's own are."""

    app = client(authorizer(), database)
    for key, status, said in ((1, 403, "Forbidden"), (3, 403, "Forbidden"), (9, 404, "Not Found")):
        answer = app.patch(f"/own/{key}?tenant=globex", headers=ANN)
        assert answered(answer) == (status, {"own": said})
    assert stored(database) == AT_FIRST


def test_a_write_deletes_only_where_that_is_what_it_is_for(database: Any) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)
    assert app.patch("/own/1", headers=ANN).status_code == 403
    assert stored(database) == AT_FIRST
    assert trail.told == [(False, "access_gate.write", "written")]


@BOTH
def test_a_statement_that_changes_others_too_needs_a_word(database: Any, path: str) -> None:
    trail = Trail()
    with pytest.raises(RuntimeError, match="A statement writes to 'paper'.*allow_bulk=True"):
        client(authorizer(trail), database).patch(f"{path}/1/first", headers=ANN)
    assert stored(database) == AT_FIRST

    app = client(authorizer(trail), database, allow_bulk=True)
    assert app.patch(f"{path}/3/first", headers=ANN).status_code == 403
    assert stored(database) == AT_FIRST
    assert app.patch(f"{path}/1/first", headers=ANN).status_code == 200
    assert {key: row[1] for key, row in stored(database).items()} == {
        key: "first" if key == 1 else "other" for key in AT_FIRST
    }
    # The paper alone is decided.
    assert trail.told[-1] == (True, "editors", "written")


def test_actions_that_are_members_of_a_text_enumeration(database: Any) -> None:
    trail = Trail()
    options = {"action": Action.UPDATE, "hidden_without": Action.READ}
    app = client(authorizer(trail), database, **options)
    assert app.patch("/papers/1?title=new", headers=ANN).status_code == 200
    assert answered(app.patch("/papers/3?title=new", headers=ANN)) == MISSING
    assert [request.action for request, _ in trail.records] == [UPDATE, UPDATE]


@BOTH
def test_the_denial_handler_answers_every_denial_and_nothing_else(database: Any, path: str) -> None:
    async def challenge(request: Request, decision: Decision) -> None:
        raise HTTPException(401, decision.policy, headers={"WWW-Authenticate": "Test"})

    app = client(authorizer(denial_handler=challenge), database, hidden_without=READ)
    early = app.patch(f"{path}/1?title=new", headers=READER)
    before = app.patch(f"{path}/4?title=new", headers=ANN)
    after = app.patch(f"{path}/1?title=new&tenant=globex", headers=ANN)
    assert [answer.status_code for answer in (early, before, after)] == [401] * 3
    assert [answer.json()["detail"] for answer in (early, before, after)] == [
        "editors",
        "final",
        "tenant_boundary",
    ]
    assert after.headers["www-authenticate"] == "Test"
    for key in (3, 9):
        assert answered(app.patch(f"{path}/{key}?title=new", headers=ANN)) == MISSING
    assert stored(database) == AT_FIRST

    silent = client(authorizer(denial_handler=lambda request, decision: None), database)
    assert answered(silent.patch(f"{path}/3?title=new", headers=ANN)) == FORBIDDEN


@BOTH
@pytest.mark.parametrize("in_thread", [True, False])
def test_where_the_policies_run(database: Any, path: str, in_thread: bool) -> None:
    """Not on the event loop, as those of the other dependencies, unless that is asked for."""

    is_loop = []

    def look(request: AuthorizationRequest) -> None:
        import asyncio

        with contextlib.suppress(RuntimeError):
            asyncio.get_running_loop()
            is_loop.append(threading.get_ident())
        seen.append(threading.get_ident())

    seen: list[int] = []
    guard = authorizer(None, FunctionPolicy("look", look), engine_in_thread=in_thread)
    app = client(guard, database)
    assert app.patch(f"{path}/1?title=new", headers=ANN).status_code == 200
    # On the object as it was, and on what has become of it.
    assert len(seen) == 2
    if path == "/papers":
        # The whole block of a synchronous handler is in its thread.
        assert not is_loop and len({*seen}) == 1
    else:
        assert bool(is_loop) is not in_thread


# -- What cannot be found out -------------------------------------------------------------


def broken(*_: object) -> Any:
    raise LookupError("The database is away.")


@BOTH
@pytest.mark.parametrize("resolver", ["subject_resolver", "context_resolver"])
def test_a_resolver_that_fails_refuses_the_write(database: Any, path: str, resolver: str) -> None:
    trail = Trail()
    refusing = authorizer(trail, resolver_error_mode=ErrorMode.DENY, **{resolver: broken})
    app = client(refusing, database)
    assert answered(app.patch(f"{path}/1?title=new", headers=ANN)) == FORBIDDEN
    [(_, decision)] = trail.records
    assert decision.policy == "access_gate.resolver"
    assert dict(decision.metadata) == {"resolver": resolver, "error_type": "LookupError"}

    with pytest.raises(LookupError):
        client(authorizer(**{resolver: broken}), database).patch(f"{path}/1?title=new", headers=ANN)
    assert stored(database) == AT_FIRST


@BOTH
def test_a_resource_that_cannot_be_made_refuses_the_write(database: Any, path: str) -> None:
    """Paper 2 has two seals, where the schema has one."""

    trail = Trail()
    refusing = authorizer(trail, resolver_error_mode=ErrorMode.DENY)
    app = client(refusing, database, schema=SEALED)
    assert app.patch(f"{path}/1?title=new", headers=ANN).status_code == 200
    trail.records.clear()
    assert answered(app.patch(f"{path}/2?title=new", headers=ANN)) == FORBIDDEN
    [(request, decision)] = trail.records
    assert dict(decision.metadata) == {"resolver": "resource_resolver", "error_type": "ValueError"}
    assert (request.subject.identifier, request.action, request.resource) == ("7", UPDATE, None)

    with pytest.raises(ValueError, match="'seal' is the value of one related row"):
        client(authorizer(), database, schema=SEALED).patch(f"{path}/2?title=new", headers=ANN)
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}


@BOTH
def test_the_attributes_of_the_action(database: Any, path: str) -> None:
    """Those of the action that hides an object are asked for as well."""

    asked = []

    async def attributes(request: Request, action: str) -> dict[str, object]:
        asked.append(action)
        if action == READ and request.headers.get("x-fails"):
            raise LookupError("Not known.")
        if action == READ and request.headers.get("x-stops"):
            raise HTTPException(503, "Later.")
        return {"purpose": "work"}

    trail = Trail()
    refusing = authorizer(
        trail, action_attributes_resolver=attributes, resolver_error_mode=ErrorMode.DENY
    )
    app = client(refusing, database, hidden_without=READ)
    assert app.patch(f"{path}/1?title=new", headers=ANN).status_code == 200
    assert asked == [UPDATE, READ]
    [(request, _)] = trail.records
    assert request.action_attributes["purpose"] == "work"

    trail.records.clear()
    failing = app.patch(f"{path}/1?title=x", headers={**ANN, "x-fails": "1"})
    assert answered(failing) == FORBIDDEN
    [(request, decision)] = trail.records
    assert decision.metadata["resolver"] == "action_attributes_resolver"
    assert app.patch(f"{path}/1?title=x", headers={**ANN, "x-stops": "1"}).status_code == 503

    raising = authorizer(action_attributes_resolver=attributes)
    with pytest.raises(LookupError):
        client(raising, database, hidden_without=READ).patch(
            f"{path}/1?title=x", headers={**ANN, "x-fails": "1"}
        )
    # An action attribute that the engine gives itself is a mistake of the application.
    taken = authorizer(action_attributes_resolver=lambda request, action: {"changed": ()})
    with pytest.raises(ValueError, match="changed"):
        client(taken, database).patch(f"{path}/1?title=x", headers=ANN)
    assert stored(database)[1] == ("acme", "new")


# -- Other ways to use it --------------------------------------------------------------------


def test_starlette_without_fastapi(database: Any) -> None:
    write_of = contextlib.asynccontextmanager(authorizer().require_write(UPDATE, PAPERS))
    url = database.url.render_as_string(hide_password=False)
    later = create_async_engine(for_asyncio(url), poolclass=sa.NullPool)

    async def update(request: Request) -> JSONResponse:
        async with write_of(request) as write, AsyncSession(later) as db:
            async with write(db, Paper, request.path_params["key"]) as paper:
                paper.tenant = request.query_params["tenant"]
            await db.commit()
        return JSONResponse({})

    app = TestClient(Starlette(routes=[Route("/papers/{key:int}", update, methods=["PATCH"])]))
    assert app.patch("/papers/1?tenant=acme", headers=ANN).status_code == 200
    for key, tenant, headers, status in (
        (1, "globex", ANN, 403),
        (3, "acme", ANN, 403),
        (1, "acme", READER, 403),
        (9, "acme", ANN, 404),
    ):
        answer = app.patch(f"/papers/{key}?tenant={tenant}", headers=headers)
        assert answer.status_code == status
    assert stored(database) == AT_FIRST


def test_the_route_audit_knows_the_guard() -> None:
    guard = authorizer()
    app = FastAPI()

    @app.patch("/papers")
    async def update(
        write: Annotated[GuardedWrite, Depends(guard.require_write(UPDATE, PAPERS))],
    ) -> None:
        """Changes one."""

    @app.post("/papers", dependencies=[Depends(guard.require_write(CREATE, PAPERS))])
    async def create() -> None:
        """Would store what nobody decides."""

    @app.put("/papers")
    async def replace(
        write: Annotated[
            GuardedWrite, Depends(guard.require_write(UPDATE, PAPERS, allow_bulk=True))
        ],
    ) -> None:
        """Changes many."""

    found = {tuple(route.methods): route for route in fastapi_routes(app).routes}
    changing, creating, replacing = found["PATCH",], found["POST",], found["PUT",]
    assert (changing.status, changing.actions) == (RouteStatus.GUARDED, (UPDATE,))
    assert changing.note == "a write: the handler stores in a block of the write it is given"
    assert (replacing.status, replacing.actions) == (RouteStatus.GUARDED, (UPDATE,))
    assert replacing.note == (
        "a write: the handler stores in a block of the write it is given, and nobody decides what "
        "its bulk statements change"
    )
    assert creating.status is RouteStatus.UNGUARDED
    assert creating.note == f"no parameter takes the write for {CREATE}"


@pytest.mark.parametrize(
    ("action", "schema", "options"),
    [
        ("", PAPERS, {}),
        (None, PAPERS, {}),
        (UPDATE, None, {}),
        (UPDATE, "paper", {}),
        (UPDATE, PAPERS, {"hidden_without": ""}),
        (UPDATE, PAPERS, {"hidden_without": 1}),
    ],
)
def test_a_mistake_is_told_when_the_application_starts(
    action: Any, schema: Any, options: Any
) -> None:
    with pytest.raises(TypeError):
        authorizer().require_write(action, schema, **options)


def test_one_release_of_the_policies_decides_the_whole_write(database: Any) -> None:
    """Also if another one is published while the handler runs."""

    allowing = AuthorizationEngine([FunctionPolicy("first", lambda _: Decision.allow("first"))])
    refusing = AuthorizationEngine([FunctionPolicy("second", lambda _: Decision.deny("second"))])

    class Publishing:
        """What a ManagedPolicySet offers to the adapters."""

        engine = allowing

        def _deciding(self) -> Any:
            return self.engine, None

    engine: Any = Publishing()
    guard = FastAPIAuthorizer(engine, who)
    app = FastAPI()

    @app.patch("/papers/{key}")
    def update(
        key: int, write: Annotated[GuardedWrite, Depends(guard.require_write(UPDATE, PAPERS))]
    ) -> dict[str, str]:
        engine.engine = refusing
        with Session(database) as db:
            with write(db, Paper, key) as paper:
                paper.title = "new"
            db.commit()
        return {}

    app_client = TestClient(app)
    assert app_client.patch("/papers/1", headers=ANN).status_code == 200
    assert app_client.patch("/papers/2", headers=ANN).status_code == 403
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}

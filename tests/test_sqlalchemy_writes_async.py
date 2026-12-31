"""GuardedWrite with the asynchronous sessions of SQLAlchemy."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from typing import Any, TypeVar

import pytest

sa = pytest.importorskip("sqlalchemy")
pytest.importorskip("greenlet")

from sqlalchemy import insert, select, update  # noqa: E402
from sqlalchemy.exc import NoResultFound, PendingRollbackError  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncEngine,
    AsyncSession,
    async_scoped_session,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import selectinload  # noqa: E402
from stored_papers import (  # noqa: E402
    AT_FIRST,
    CREATE,
    DELETE,
    PAPERS,
    UPDATE,
    Base,
    Paper,
    Person,
    Seal,
    Trail,
    address,
    fill,
    for_asyncio,
    gate,
    shares,
    stored,
)

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    FunctionPolicy,
    MissEffect,
    Resource,
    ResourceAttribute,
    RolePolicy,
    Subject,
)
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    GuardedWrite,
    columns_schema,
    related,
)

Result = TypeVar("Result")
ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})


def guarded(
    action: str = UPDATE, trail: Trail | None = None, *more: Any, **options: Any
) -> GuardedWrite:
    return GuardedWrite(gate(trail, *more), ANN, action, PAPERS, **options)


@pytest.fixture
def database(sqlalchemy_url: str, tmp_path: Any) -> Iterator[Any]:
    engine = sa.create_engine(address(sqlalchemy_url, tmp_path))
    fill(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


def run(database: Any, scenario: Callable[[AsyncEngine], Awaitable[Result]]) -> Result:
    """The result of a scenario, which gets the engine for the same database."""

    async def everything() -> Result:
        url = database.url.render_as_string(hide_password=False)
        engine = create_async_engine(for_asyncio(url))
        try:
            return await scenario(engine)
        finally:
            await engine.dispose()

    # Not asyncio.run(), which cancels the tasks that are left once, and then waits for
    # them. If a rollback was cancelled, SQLAlchemy has left one that closes a connection
    # of aiosqlite: it waits twice for a thread that has other things to do, or has ended.
    before = {*threading.enumerate()}
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(everything())
    finally:
        for _ in range(5):
            for task in asyncio.all_tasks(loop):
                task.cancel()
            loop.run_until_complete(asyncio.sleep(0))
        loop.run_until_complete(loop.shutdown_default_executor())
        for thread in {*threading.enumerate()} - before:
            thread.join(10)
        loop.close()


def test_an_allowed_change_is_stored_and_a_refused_one_undone(database: Any) -> None:
    trail = Trail()

    async def scenario(engine: AsyncEngine) -> None:
        write = guarded(UPDATE, trail)
        async with AsyncSession(engine) as session:
            async with write(session, Paper, 1) as paper:
                assert isinstance(paper, Paper)
                paper.title = "new"
            await session.commit()
            for key, tenant in ((2, "globex"), (3, "acme")):
                with pytest.raises(AuthorizationDenied) as refused:
                    async with write(session, Paper, key) as paper:
                        paper.tenant = tenant
                assert refused.value.decision.policy == "tenant_boundary"
            with pytest.raises(NoResultFound):
                async with write(session, Paper, 9):
                    raise AssertionError("There is none.")
            # What was undone is not stored with what comes after it.
            await session.commit()

    run(database, scenario)
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}
    assert trail.told == [
        (True, "editors", "written"),
        (False, "tenant_boundary", "written"),
        (False, "tenant_boundary", "stored"),
    ]


def test_a_loaded_object_a_new_one_and_a_deleted_one(database: Any) -> None:
    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine) as session:
            one, two = await session.get(Paper, 1), await session.get(Paper, 2)
            async with guarded()(session, one) as same:
                assert same is one
                same.title = "new"
            async with guarded(CREATE)(session):
                session.add(Paper(id=5, tenant="acme", title="five"))
            with pytest.raises(AuthorizationDenied):
                async with guarded(CREATE)(session):
                    session.add(Paper(id=6, tenant="globex"))
            async with guarded(DELETE, deletes=True)(session, two):
                await session.delete(two)
            await session.commit()

    run(database, scenario)
    assert stored(database) == {
        1: ("acme", "new"),
        3: AT_FIRST[3],
        4: AT_FIRST[4],
        5: ("acme", "five"),
    }


def test_a_statement_that_nobody_has_to_decide(database: Any) -> None:
    trail = Trail()
    others = update(Paper).where(Paper.id != 1).values(title="other")

    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine) as session:
            with pytest.raises(RuntimeError, match="A statement writes to 'paper'"):
                async with guarded(UPDATE, trail)(session, Paper, 1):
                    await session.execute(others)
            await session.rollback()
            async with guarded(UPDATE, trail, allow_bulk=True)(session, Paper, 1) as paper:
                paper.title = "first"
                await session.execute(others)
            await session.commit()

    run(database, scenario)
    assert {key: row[1] for key, row in stored(database).items()} == {
        key: "first" if key == 1 else "other" for key in AT_FIRST
    }
    assert trail.told == [(True, "editors", "written")]


def test_the_session_of_a_registry(database: Any) -> None:
    async def scenario(engine: AsyncEngine) -> None:
        scoped = async_scoped_session(async_sessionmaker(engine), scopefunc=asyncio.current_task)
        try:
            async with guarded()(scoped, Paper, 1) as paper:
                paper.title = "new"
            with pytest.raises(AuthorizationDenied):
                async with guarded()(scoped, Paper, 2) as paper:
                    paper.tenant = "globex"
            await scoped.commit()
        finally:
            await scoped.remove()

    run(database, scenario)
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}


def test_a_commit_in_the_block_is_decided_before_it(database: Any) -> None:
    trail = Trail()

    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with guarded(UPDATE, trail)(session, Paper, 1) as paper:
                paper.title = "new"
                await session.commit()
                assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}
            with pytest.raises(AuthorizationDenied):
                async with guarded(UPDATE, trail)(session, Paper, 2) as paper:
                    paper.tenant = "globex"
                    await session.commit()

    run(database, scenario)
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}
    assert trail.told == [(True, "editors", "written"), (False, "tenant_boundary", "written")]


def test_related_rows_are_read_in_the_transaction_of_the_block(database: Any) -> None:
    trail = Trail()
    shared = AttributePolicy(
        ResourceAttribute("readers").contains("8"), name="shared", actions={UPDATE}
    )

    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine) as session:
            eight = await session.get(Person, 8)
            with pytest.raises(AuthorizationDenied) as refused:
                async with GuardedWrite(AuthorizationEngine([shared]), ANN, UPDATE, PAPERS)(
                    session, Paper, 1
                ):
                    raise AssertionError("Nobody has shared it.")
            assert refused.value.decision.policy == "shared"
            write = guarded(UPDATE, trail)
            async with write(session, Paper, 1) as paper:
                await session.refresh(paper, ["readers"])
                paper.readers.append(eight)
            [found] = await session.scalars(
                select(Paper).where(Paper.id == 1).options(selectinload(Paper.readers))
            )
            assert found.readers == [eight]

    run(database, scenario)
    [(request, _)] = trail.records
    assert request.resource == Resource(
        "paper", "1", {"tenant_id": "acme", "title": "one", "readers": ("8",)}
    )
    assert request.action_attributes["changed"] == ("readers",)
    assert request.action_attributes["previous"]["readers"] == ()


def test_whatever_changes_what_is_linked_is_told(database: Any) -> None:
    """The block reads that beside the statements that the code awaits."""

    trail = Trail()

    async def scenario(engine: AsyncEngine) -> None:
        write = guarded(UPDATE, trail)
        async with AsyncSession(engine) as session:
            async with write(session, Paper, 1):
                await session.execute(insert(Seal).values(paper_id=1, color="blue"))
            async with write(session, Paper, 1):
                await session.execute(insert(Seal).values(paper_id=2, color="blue"))
            async with write(session, Paper, 1):
                session.add(Seal(paper_id=1, color="green"))
            async with write(session, Paper, 1):
                await session.execute(shares.insert().values(paper_id=1, person_id=8))
            await session.commit()

    run(database, scenario)
    changed = [request.action_attributes["changed"] for request, _ in trail.records]
    assert changed == [("seal",), (), ("seal",), ("readers",)]


def test_the_policies_run_on_the_event_loop(database: Any) -> None:
    """As the engine does for whoever asks it. FastAPI's authorizer has it run in a thread."""

    seen = []

    def look(request: AuthorizationRequest) -> None:
        seen.append(asyncio.get_running_loop())

    async def scenario(engine: AsyncEngine) -> asyncio.AbstractEventLoop:
        async with AsyncSession(engine) as session:
            write = guarded(UPDATE, None, FunctionPolicy("look", look))
            async with write(session, Paper, 1) as paper:
                paper.title = "new"
        return asyncio.get_running_loop()

    loop = run(database, scenario)
    # On the object as it was, and on what has become of it.
    assert seen == [loop, loop]


def test_it_is_a_block_for_async_with(database: Any) -> None:
    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine) as session:
            block: Any = guarded()(session, Paper, 1)
            with pytest.raises((TypeError, AttributeError)), block:
                raise AssertionError("Not entered.")
            sync: Any = guarded()(session.sync_session, Paper, 1)
            with pytest.raises((TypeError, AttributeError)):
                async with sync:
                    raise AssertionError("Not entered.")
            await session.commit()

    run(database, scenario)
    assert stored(database) == AT_FIRST


def test_a_block_in_run_sync(database: Any) -> None:
    """There the session is an ordinary one, and so is its block."""

    def change(session: Any, tenant: str) -> None:
        with guarded()(session, Paper, 1) as paper:
            paper.title, paper.tenant = "new", tenant

    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine) as session:
            with pytest.raises(AuthorizationDenied):
                await session.run_sync(change, "globex")
            await session.run_sync(change, "acme")
            await session.commit()

    run(database, scenario)
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}


def test_a_statement_for_many_rows_is_refused(database: Any) -> None:
    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine) as session:
            with pytest.raises(RuntimeError, match="writes to 'paper'"):
                async with guarded()(session, Paper, 1):
                    await session.execute(update(Paper).values(tenant="acme"))
            await session.commit()

    run(database, scenario)
    assert stored(database) == AT_FIRST


# -- A block that does not get to its end --------------------------------------------


async def by_a_timeout(work: Awaitable[None]) -> None:
    await asyncio.wait_for(work, 0.1)


async def by_a_scope(work: Awaitable[None]) -> None:
    """As Starlette and FastAPI end what they run: every ``await`` in it raises again."""

    anyio = pytest.importorskip("anyio")
    with anyio.fail_after(0.1):
        await work


async def by_cancel(work: Awaitable[None]) -> None:
    task = asyncio.ensure_future(work)
    await asyncio.sleep(0.1)
    for _ in range(3):
        task.cancel()
        await asyncio.sleep(0)
    await task


@pytest.mark.parametrize("when", ["in the block", "while it is decided"])
@pytest.mark.parametrize("how", [by_a_timeout, by_a_scope, by_cancel])
def test_a_block_that_is_cancelled_stores_nothing(database: Any, how: Any, when: str) -> None:
    """Whatever the code does after that, such as to commit."""

    async def work(session: AsyncSession) -> None:
        async with write(session, Paper, 1) as paper:
            paper.tenant = "globex"
            await session.flush()
            if when == "in the block":
                await asyncio.sleep(10)

    write = guarded()
    if when != "in the block":
        write._framework.run = asyncio.to_thread
        write._engine = AuthorizationEngine([FunctionPolicy("slow", slow)])

    async def scenario(engine: AsyncEngine) -> None:
        async with AsyncSession(engine) as session:
            with pytest.raises((TimeoutError, asyncio.TimeoutError, asyncio.CancelledError)):
                await how(work(session))
            try:
                second = await session.get(Paper, 2)
                assert second is not None
                second.title = "after"
                await session.commit()
            except PendingRollbackError:
                # The cancellation has hit the rollback too, so the connection is given up.
                await session.rollback()

    run(database, scenario)
    found = stored(database)
    assert found[1] == AT_FIRST[1]
    # What came after it is stored if the session could go on.
    assert found[2] in (AT_FIRST[2], ("acme", "after"))


def slow(request: AuthorizationRequest) -> Decision:
    if request.action_attributes["changed"]:
        time.sleep(0.4)
    return Decision.allow("slow")


def test_what_goes_with_an_object_that_is_deleted(database: Any) -> None:
    """The seals of a paper, by the rule of a foreign key, each as it was before the block."""

    trail = Trail()
    readers = related(Seal, shares.c.person_id, shares.c.paper_id == Seal.paper_id)
    seals = columns_schema({"color": Seal.color, "readers": readers}, kind="seal")
    blue = AttributePolicy(
        ResourceAttribute("color").equals("blue"),
        name="blue",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    engine = AuthorizationEngine([blue, RolePolicy({"editor"}, name="editors")], audit_sink=trail)
    write = GuardedWrite(engine, ANN, "seal:delete", seals, deletes=True)

    def follow_rules(connection: Any, record: Any) -> None:
        if database.dialect.name == "sqlite":
            connection.execute("PRAGMA foreign_keys=ON").close()

    async def scenario(engine: AsyncEngine) -> None:
        sa.event.listen(engine.sync_engine, "connect", follow_rules)
        async with AsyncSession(engine) as session:
            await session.execute(insert(shares).values(paper_id=1, person_id=7))
            await session.commit()
            async with write(session):
                await session.execute(shares.delete())
                await session.delete(await session.get(Paper, 1))
            await session.commit()
            with pytest.raises(AuthorizationDenied) as refused:
                async with write(session):
                    await session.delete(await session.get(Paper, 2))
            assert refused.value.decision.policy == "blue"
            await session.commit()

    run(database, scenario)
    assert stored(database).keys() == {2, 3, 4}
    assert trail.told == [(True, "editors", "stored"), (False, "blue", "stored")]
    assert trail.records[0][0].resource.attributes == {"color": "red", "readers": (7,)}

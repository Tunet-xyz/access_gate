"""Writes in Flask: require_write(), whose block decides what it stores."""

from __future__ import annotations

from collections.abc import Iterator
from functools import wraps
from typing import Any

import pytest

sa = pytest.importorskip("sqlalchemy")
pytest.importorskip("flask")

from flask import Flask, abort, jsonify, request  # noqa: E402
from flask.views import MethodView  # noqa: E402
from sqlalchemy.orm import scoped_session, sessionmaker  # noqa: E402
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
    gate,
    stored,
)
from werkzeug.exceptions import HTTPException  # noqa: E402

from access_gate import (  # noqa: E402
    AuthorizationDenied,
    AuthorizationEngine,
    Decision,
    ErrorMode,
    FunctionPolicy,
    Subject,
)
from access_gate.adapters.flask import FlaskAuthorizer  # noqa: E402
from access_gate.adapters.sqlalchemy import GuardedWrite  # noqa: E402
from access_gate.routes import RouteStatus, flask_routes  # noqa: E402

ANN = {"X-User": "7", "X-Tenant": "acme", "X-Roles": "editor"}
READER = {**ANN, "X-Roles": "reader"}


def who() -> Subject:
    identifier = request.headers.get("X-User", "")
    return Subject(
        identifier,
        authenticated=bool(identifier),
        roles=frozenset(request.headers.get("X-Roles", "").split()),
        attributes={"tenant_id": request.headers.get("X-Tenant", "")},
    )


def authorizer(trail: Trail | None = None, *more: Any, **options: Any) -> FlaskAuthorizer:
    options.setdefault("subject_resolver", who)
    return FlaskAuthorizer(gate(trail, *more), **options)


@pytest.fixture
def database(sqlalchemy_url: str, tmp_path: Any) -> Iterator[Any]:
    engine = sa.create_engine(address(sqlalchemy_url, tmp_path))
    fill(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


def client(guard: FlaskAuthorizer, database: Any, **options: Any) -> Any:
    """An application with a function for each action, and with a class for all of them."""

    app = Flask(__name__)
    app.testing = True
    schema = options.pop("schema", PAPERS)
    # As Flask-SQLAlchemy has it.
    db = scoped_session(sessionmaker(database, expire_on_commit=False))
    app.teardown_appcontext(lambda error: db.remove())
    updating = guard.require_write(options.pop("action", UPDATE), schema, **options)
    creating = guard.require_write(CREATE, schema, argument="created")
    deleting = guard.require_write(DELETE, schema, deletes=True)

    def change(write: GuardedWrite, session: Any, key: int) -> Any:
        with write(session, Paper, key) as paper:
            paper.title = request.args["title"]
            paper.tenant = request.args.get("tenant", paper.tenant)
            if paper.title == "taken":
                abort(409)
        db.commit()
        return jsonify(title=paper.title)

    def add(write: GuardedWrite) -> Any:
        with write(db):
            db.add(Paper(title=request.args["title"], tenant=request.args["tenant"]))
        db.commit()
        return jsonify({}), 201

    def remove(write: GuardedWrite, key: int) -> Any:
        with write(db, Paper, key) as paper:
            db.delete(paper)
        db.commit()
        return jsonify({})

    @app.patch("/papers/<int:key>")
    @updating
    def update_paper(key: int, write: GuardedWrite) -> Any:
        return change(write, db, key)

    @app.post("/papers")
    @creating
    def create_paper(created: GuardedWrite) -> Any:
        return add(created)

    @app.delete("/papers/<int:key>")
    @deleting
    def delete_paper(key: int, write: GuardedWrite) -> Any:
        return remove(write, key)

    @app.patch("/async/papers/<int:key>")
    @updating
    async def update_paper_later(key: int, write: GuardedWrite) -> Any:
        # Not the one of the registry: this runs in another thread.
        with db.session_factory() as session:
            with write(session, Paper, key) as paper:
                paper.title = request.args["title"]
                paper.tenant = request.args.get("tenant", paper.tenant)
                if paper.title == "taken":
                    abort(409)
            session.commit()
        return jsonify(title=paper.title)

    @app.patch("/papers/<int:key>/first")
    @updating
    def first(key: int, write: GuardedWrite) -> Any:
        with write(db, Paper, key) as paper:
            paper.title = "first"
            db.execute(sa.update(Paper).where(Paper.id != key).values(title="other"))
        db.commit()
        return jsonify({})

    class Papers(MethodView):
        @updating
        def patch(self, key: int, write: GuardedWrite) -> Any:
            return change(write, db, key)

        @creating
        def post(self, created: GuardedWrite) -> Any:
            return add(created)

        @deleting
        def delete(self, key: int, write: GuardedWrite) -> Any:
            return remove(write, key)

    view = Papers.as_view("papers")
    app.add_url_rule("/class/papers/<int:key>", view_func=view, methods=["PATCH", "DELETE"])
    app.add_url_rule("/class/papers", view_func=view, methods=["POST"])

    @app.patch("/friendly/<int:key>")
    @updating
    def friendly(key: int, write: GuardedWrite) -> Any:
        try:
            with write(db, Paper, key) as paper:
                paper.tenant = request.args["tenant"]
        except AuthorizationDenied as refused:
            return jsonify(sorry=refused.decision.policy)
        db.commit()
        return jsonify({})

    @app.patch("/own/<int:key>")
    @updating
    def own_answers(key: int, write: GuardedWrite) -> Any:
        try:
            with write(db, Paper, key) as paper:
                if "tenant" in request.args:
                    paper.tenant = request.args["tenant"]
                else:
                    db.delete(paper)
        except HTTPException as error:
            answer = error.get_response()
            answer.headers["X-Answer"] = "own"
            return answer
        db.commit()
        return jsonify({})

    return app.test_client()


EVERY = pytest.mark.parametrize("path", ["/papers", "/class/papers", "/async/papers"])
BOTH = pytest.mark.parametrize("path", ["/papers", "/class/papers"])


@pytest.fixture(autouse=True)
def asynchronous(request: pytest.FixtureRequest) -> None:
    if "async" in request.node.name:
        pytest.importorskip("asgiref")


@EVERY
def test_what_the_view_makes_of_the_object_is_decided(database: Any, path: str) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)

    changed = app.patch(f"{path}/1?title=new", headers=ANN)
    assert (changed.status_code, changed.json) == (200, {"title": "new"})
    assert app.patch(f"{path}/2?title=new&tenant=globex", headers=ANN).status_code == 403
    assert app.patch(f"{path}/3?title=new&tenant=acme", headers=ANN).status_code == 403
    assert app.patch(f"{path}/9?title=new", headers=ANN).status_code == 404

    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}
    assert trail.told == [
        (True, "editors", "written"),
        (False, "tenant_boundary", "written"),
        (False, "tenant_boundary", "stored"),
    ]
    asked, _ = trail.records[1]
    assert asked.subject.identifier == "7"
    assert dict(asked.context) == {"method": "PATCH", "path": f"{path}/2"}
    assert asked.action_attributes["changed"] == ("tenant_id", "title")


@BOTH
def test_new_and_deleted_objects(database: Any, path: str) -> None:
    app = client(authorizer(), database)

    assert app.post(f"{path}?title=five&tenant=acme", headers=ANN).status_code == 201
    assert app.post(f"{path}?title=six&tenant=globex", headers=ANN).status_code == 403
    assert app.delete(f"{path}/1", headers=ANN).status_code == 200
    assert app.delete(f"{path}/3", headers=ANN).status_code == 403
    assert app.delete(f"{path}/4", headers=ANN).status_code == 403

    assert sorted(stored(database).values()) == [
        ("acme", "final"),
        ("acme", "five"),
        ("acme", "two"),
        ("globex", "three"),
    ]


@EVERY
@pytest.mark.parametrize("headers", [READER, {}])
def test_whoever_is_refused_anyway_gets_no_block(
    database: Any, path: str, headers: dict[str, str]
) -> None:
    """Not a 404 either, which would tell them that there is no such paper."""

    trail = Trail()
    app = client(authorizer(trail), database)
    assert app.patch(f"{path}/9?title=new", headers=headers).status_code == 403
    assert stored(database) == AT_FIRST
    [(asked, decision)] = trail.records
    assert asked.resource is not None and asked.resource.identifier is None
    assert not decision.allowed


@EVERY
def test_a_hidden_object_is_answered_like_one_that_is_not_there(database: Any, path: str) -> None:
    trail = Trail()
    app = client(authorizer(trail), database, hidden_without=READ)
    hidden = app.patch(f"{path}/3?title=new", headers=ANN)
    missing = app.patch(f"{path}/9?title=new", headers=ANN)

    assert hidden.status_code == missing.status_code == 404
    assert (hidden.data, list(hidden.headers)) == (missing.data, list(missing.headers))
    assert trail.told == [(False, "tenant_boundary", "stored")]
    # What the subject can read is refused openly, and so is what the block makes of it.
    assert app.patch(f"{path}/4?title=new", headers=ANN).status_code == 403
    assert app.patch(f"{path}/1?title=x&tenant=globex", headers=ANN).status_code == 403
    assert stored(database) == AT_FIRST


@EVERY
def test_what_else_the_view_raises_is_answered_as_ever(database: Any, path: str) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)
    assert app.patch(f"{path}/1?title=taken", headers=ANN).status_code == 409
    assert stored(database) == AT_FIRST and not trail.records


def test_a_view_can_deal_with_a_denial(database: Any) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)
    answer = app.patch("/friendly/1?tenant=globex", headers=ANN)
    assert (answer.status_code, answer.json) == (200, {"sorry": "tenant_boundary"})
    assert stored(database) == AT_FIRST
    assert trail.told == [(False, "tenant_boundary", "written")]


def test_a_denial_is_an_error_of_the_framework_too(database: Any) -> None:
    """For a view that answers those itself."""

    app = client(authorizer(), database)
    for key, status in ((1, 403), (3, 403), (9, 404)):
        answer = app.patch(f"/own/{key}?tenant=globex", headers=ANN)
        assert (answer.status_code, answer.headers["X-Answer"]) == (status, "own")
    assert stored(database) == AT_FIRST


def test_a_write_deletes_only_where_that_is_what_it_is_for(database: Any) -> None:
    trail = Trail()
    app = client(authorizer(trail), database)
    assert app.patch("/own/1", headers=ANN).status_code == 403
    assert stored(database) == AT_FIRST
    assert trail.told == [(False, "access_gate.write", "written")]


def test_a_statement_that_changes_others_too_needs_a_word(database: Any) -> None:
    trail = Trail()
    with pytest.raises(RuntimeError, match="A statement writes to 'paper'.*allow_bulk=True"):
        client(authorizer(trail), database).patch("/papers/1/first", headers=ANN)
    assert stored(database) == AT_FIRST

    app = client(authorizer(trail), database, allow_bulk=True)
    assert app.patch("/papers/3/first", headers=ANN).status_code == 403
    assert stored(database) == AT_FIRST
    assert app.patch("/papers/1/first", headers=ANN).status_code == 200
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
    assert app.patch("/papers/3?title=new", headers=ANN).status_code == 404
    assert [asked.action for asked, _ in trail.records] == [UPDATE, UPDATE]


@EVERY
def test_the_denial_handler_answers_every_denial_and_nothing_else(database: Any, path: str) -> None:
    def challenge(decision: Decision) -> Any:
        return jsonify(policy=decision.policy), 401

    app = client(authorizer(denial_handler=challenge), database, hidden_without=READ)
    early = app.patch(f"{path}/1?title=new", headers=READER)
    before = app.patch(f"{path}/4?title=new", headers=ANN)
    after = app.patch(f"{path}/1?title=new&tenant=globex", headers=ANN)
    assert [answer.status_code for answer in (early, before, after)] == [401] * 3
    assert [answer.json["policy"] for answer in (early, before, after)] == [
        "editors",
        "final",
        "tenant_boundary",
    ]
    for key in (3, 9):
        assert app.patch(f"{path}/{key}?title=new", headers=ANN).status_code == 404
    assert stored(database) == AT_FIRST

    silent = client(authorizer(denial_handler=lambda decision: None), database)
    assert silent.patch(f"{path}/3?title=new", headers=ANN).status_code == 403


# -- What cannot be found out -------------------------------------------------------------


def broken(*_: object) -> Any:
    raise LookupError("The database is away.")


@EVERY
@pytest.mark.parametrize("resolver", ["subject_resolver", "context_resolver"])
def test_a_resolver_that_fails_refuses_the_write(database: Any, path: str, resolver: str) -> None:
    trail = Trail()
    refusing = authorizer(trail, resolver_error_mode=ErrorMode.DENY, **{resolver: broken})
    app = client(refusing, database)
    assert app.patch(f"{path}/1?title=new", headers=ANN).status_code == 403
    [(_, decision)] = trail.records
    assert decision.policy == "access_gate.resolver"
    assert dict(decision.metadata) == {"resolver": resolver, "error_type": "LookupError"}

    with pytest.raises(LookupError):
        client(authorizer(**{resolver: broken}), database).patch(f"{path}/1?title=x", headers=ANN)
    assert stored(database) == AT_FIRST


@EVERY
def test_a_resource_that_cannot_be_made_refuses_the_write(database: Any, path: str) -> None:
    """Paper 2 has two seals, where the schema has one."""

    trail = Trail()
    refusing = authorizer(trail, resolver_error_mode=ErrorMode.DENY)
    app = client(refusing, database, schema=SEALED)
    assert app.patch(f"{path}/1?title=new", headers=ANN).status_code == 200
    trail.records.clear()
    assert app.patch(f"{path}/2?title=new", headers=ANN).status_code == 403
    [(asked, decision)] = trail.records
    assert dict(decision.metadata) == {"resolver": "resource_resolver", "error_type": "ValueError"}
    assert (asked.subject.identifier, asked.action, asked.resource) == ("7", UPDATE, None)

    with pytest.raises(ValueError, match="'seal' is the value of one related row"):
        client(authorizer(), database, schema=SEALED).patch(f"{path}/2?title=new", headers=ANN)
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}


@EVERY
def test_the_attributes_of_the_action(database: Any, path: str) -> None:
    """Those of the action that hides an object are asked for as well."""

    asked = []

    def attributes(action: str) -> dict[str, object]:
        asked.append(action)
        if action == READ and "X-Fails" in request.headers:
            raise LookupError("Not known.")
        if action == READ and "X-Stops" in request.headers:
            abort(503)
        return {"purpose": "work"}

    trail = Trail()
    refusing = authorizer(
        trail, action_attributes_resolver=attributes, resolver_error_mode=ErrorMode.DENY
    )
    app = client(refusing, database, hidden_without=READ)
    assert app.patch(f"{path}/1?title=new", headers=ANN).status_code == 200
    assert asked == [UPDATE, READ]
    [(found, _)] = trail.records
    assert found.action_attributes["purpose"] == "work"

    trail.records.clear()
    fails, stops = {**ANN, "X-Fails": "1"}, {**ANN, "X-Stops": "1"}
    assert app.patch(f"{path}/1?title=x", headers=fails).status_code == 403
    [(found, decision)] = trail.records
    assert decision.metadata["resolver"] == "action_attributes_resolver"
    assert app.patch(f"{path}/1?title=x", headers=stops).status_code == 503

    raising = authorizer(action_attributes_resolver=attributes)
    with pytest.raises(LookupError):
        client(raising, database, hidden_without=READ).patch(f"{path}/1?title=x", headers=fails)
    # An action attribute that the engine gives itself is a mistake of the application.
    taken = authorizer(action_attributes_resolver=lambda action: {"changed": ()})
    with pytest.raises(ValueError, match="changed"):
        client(taken, database).patch(f"{path}/1?title=x", headers=ANN)
    assert stored(database)[1] == ("acme", "new")


# -- Other ways to use it --------------------------------------------------------------------


def test_the_route_audit_knows_the_guard() -> None:
    guard = authorizer()
    app = Flask(__name__)

    @app.patch("/papers")
    @guard.require_write(UPDATE, PAPERS)
    def update(write: GuardedWrite) -> str:
        return ""

    def shouting(view: Any) -> Any:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            return view(*args, **kwargs).upper()

        return wrapped

    @app.post("/papers")
    @shouting
    @guard.require_write(CREATE, PAPERS)
    def create(write: GuardedWrite) -> str:
        return ""

    @app.put("/papers")
    @guard.require_write(UPDATE, PAPERS, allow_bulk=True)
    def replace(write: GuardedWrite) -> str:
        return ""

    found = {route.methods[0]: route for route in flask_routes(app).routes if "p" in route.path}
    guarded, below, many = found["PATCH"], found["POST"], found["PUT"]
    note = "a write: the handler stores in a block of the write it is given"
    assert (guarded.status, guarded.actions, guarded.note) == (RouteStatus.GUARDED, (UPDATE,), note)
    note += ", and nobody decides what its bulk statements change"
    assert (many.status, many.actions, many.note) == (RouteStatus.GUARDED, (UPDATE,), note)
    # Nobody knows whether the decorator above calls what it wraps.
    assert (below.status, below.actions) == (RouteStatus.DECLARED, (CREATE,))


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
def test_a_mistake_is_told_when_the_view_is_decorated(
    action: Any, schema: Any, options: Any
) -> None:
    with pytest.raises(TypeError):
        authorizer().require_write(action, schema, **options)


def test_one_release_of_the_policies_decides_the_whole_write(database: Any) -> None:
    """Also if another one is published while the view runs."""

    allowing = AuthorizationEngine([FunctionPolicy("first", lambda _: Decision.allow("first"))])
    refusing = AuthorizationEngine([FunctionPolicy("second", lambda _: Decision.deny("second"))])

    class Publishing:
        """What a ManagedPolicySet offers to the adapters."""

        engine = allowing

        def _deciding(self) -> Any:
            return self.engine, None

    engine: Any = Publishing()
    app = Flask(__name__)
    db = scoped_session(sessionmaker(database))
    app.teardown_appcontext(lambda error: db.remove())

    @app.patch("/papers/<int:key>")
    @FlaskAuthorizer(engine, who).require_write(UPDATE, PAPERS)
    def update(key: int, write: GuardedWrite) -> str:
        engine.engine = refusing
        with write(db, Paper, key) as paper:
            paper.title = "new"
        db.commit()
        return ""

    assert app.test_client().patch("/papers/1", headers=ANN).status_code == 200
    assert app.test_client().patch("/papers/2", headers=ANN).status_code == 403
    assert stored(database) == {**AT_FIRST, 1: ("acme", "new")}

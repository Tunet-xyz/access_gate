"""What a block of writing() makes of the statements that are sent while it is open."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from contextvars import copy_context
from typing import Any

import pytest

pytest.importorskip("django")

from django.core.exceptions import PermissionDenied  # noqa: E402
from django.core.management.color import no_style  # noqa: E402
from django.db import (  # noqa: E402
    DatabaseError,
    IntegrityError,
    connection,
    connections,
    models,
    transaction,
)
from django.db.models import F, Value  # noqa: E402
from django.db.models.functions import Concat  # noqa: E402
from django.db.models.signals import post_save, pre_save  # noqa: E402
from django.test import RequestFactory  # noqa: E402
from sql_texts import ENDING, ENDING_THERE, STORING  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Policy,
    ResourceAttribute,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.adapters import _django_guard, _django_writes  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.django_orm import model_schema  # noqa: E402

UPDATE, CREATE, DELETE = "slip:update", "slip:create", "slip:delete"
UNDECIDED = "access_gate.write"
LOGGER = "access_gate.adapters.django"


class Shelf(models.Model):
    name = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Stamp(models.Model):
    """What has nothing to do with the others."""

    name = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Lent(models.Model):
    """The columns that a slip and a book have both."""

    owner = models.IntegerField(null=True)
    version = models.IntegerField(default=1)
    code = models.CharField(max_length=20, unique=True, null=True)
    shelf = models.ForeignKey(Shelf, models.SET_NULL, null=True, related_name="+")
    after = models.ForeignKey("self", models.CASCADE, null=True, related_name="+")

    class Meta:
        abstract = True


class Slip(Lent):
    """All that there is of it is in one table."""

    tenant = models.CharField(max_length=20)
    title = models.CharField(max_length=20, default="")

    class Meta:
        app_label = "filtering_tests"


class SlipRow(models.Model):
    """The same table by another name, as a report of it might have."""

    title = models.CharField(max_length=20, default="")

    class Meta:
        app_label = "filtering_tests"
        db_table = "filtering_tests_slip"
        managed = False


class Work(models.Model):
    """Every book is one, too."""

    tenant = models.CharField(max_length=20)
    title = models.CharField(max_length=20, default="")

    class Meta:
        app_label = "filtering_tests"


class Book(Work, Lent):
    class Meta:
        app_label = "filtering_tests"


class Novel(Book):
    genre = models.CharField(max_length=20, default="")

    class Meta:
        app_label = "filtering_tests"


class Drawn(Work):
    """Has no table, and a parent class that has one."""

    scale = models.IntegerField(default=1)

    class Meta:
        abstract = True


class Chart(Drawn):
    """A work that is no book."""

    class Meta:
        app_label = "filtering_tests"


MODELS = (Shelf, Stamp, Slip, Work, Book, Novel, Chart)
SCHEMAS = {
    model: model_schema(
        model,
        kind="slip",
        attributes={"tenant_id": "tenant", "owner_id": "owner"},
        text={"owner_id"},
    )
    for model in (Slip, Book)
}
both = pytest.mark.parametrize("model", [Slip, Book])


@pytest.fixture(scope="module", autouse=True)
def tables(request: pytest.FixtureRequest) -> Iterator[None]:
    blocked = request.config.pluginmanager.hasplugin("django")
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        for database in (connection, connections["other"]):
            with database.schema_editor() as editor:
                for model in MODELS:
                    editor.create_model(model)
        yield
        for database in (connection, connections["other"]):
            with database.schema_editor() as editor:
                for model in reversed(MODELS):
                    editor.delete_model(model)


def wrappers(database: Any) -> list[Any]:
    """What a connection calls for a statement, but for the guard of another test module."""

    return [one for one in database.execute_wrappers if one is not _django_guard._hear]


@pytest.fixture(autouse=True)
def rows() -> Iterator[None]:
    """Of each kind 1 and 2 of acme, of the owners 7 and 8, and 3 of globex."""

    Shelf(id=1, name="left").save()
    for model in (Slip, Book):
        model(id=1, tenant="acme", owner=7, title="one", shelf_id=1).save()
        model(id=2, tenant="acme", owner=8, title="two", after_id=1).save()
        model(id=3, tenant="globex", owner=7, title="three", code="taken").save()
    with connection.cursor() as cursor:
        # PostgreSQL would give these keys to the next rows, too.
        for statement in connection.ops.sequence_reset_sql(no_style(), MODELS):
            cursor.execute(statement)
    yield
    assert _django_writes._WRITES.get() == ()
    for database in (connection, connections["other"]):
        assert wrappers(database) == []
        for model in (Slip, Work, Shelf, Stamp):
            model.objects.using(database.alias).all().delete()


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))

    def lines(self) -> list[tuple[str, str | None, object, str | None]]:
        """Each decision: action, resource, state, and the policy if it denies."""

        return [
            (
                request.action,
                request.resource and request.resource.identifier,
                decision.metadata.get("resource_state"),
                None if decision.allowed else decision.policy,
            )
            for request, decision in self.records
        ]


RULES: tuple[Policy, ...] = (
    TenantBoundaryPolicy(name="tenant"),
    AttributePolicy(
        ResourceAttribute("owner_id").equals(SubjectAttribute("staff_id")), name="owner"
    ),
)
ANN = Subject("7", attributes={"tenant_id": "acme", "staff_id": "7"})


def block(
    model: type[models.Model],
    action: str = UPDATE,
    key: int | None = 1,
    trail: Trail | None = None,
    **options: Any,
) -> Any:
    """The block of a write that names the object with a key, or none."""

    authorizer = DjangoAuthorizer(
        AuthorizationEngine(RULES, audit_sink=trail), subject_resolver=lambda request: ANN
    )
    instance = None if key is None else model._default_manager.get(pk=key)
    request = RequestFactory().post("/")
    return authorizer.writing(request, action, SCHEMAS[model], instance, **options)


def everything(model: type[models.Model]) -> list[dict[str, Any]]:
    return list(model._default_manager.order_by("pk").values())


def table(model: type[models.Model], column: str) -> str:
    """The table in which a model has a column."""

    own: Any = model._meta.get_field(column).model
    return str(own._meta.db_table)


def key_of(model: type[models.Model], column: str = "owner") -> str:
    """The column by which the rows of that table are found."""

    own: Any = model._meta.get_field(column).model
    return str(own._meta.pk.column)


@contextmanager
def noting(model: type[models.Model]) -> Iterator[list[str]]:
    """What a block that is open lets pass of the statements that change a model."""

    sent: list[str] = []

    def note(execute: Any, sql: str, params: Any, many: bool, context: Any) -> Any:
        if table(model, "owner") in sql or table(model, "title") in sql:
            sent.extend([sql] * (";" in sql or not sql.startswith("SELECT ")))
        return execute(sql, params, many, context)

    with connection.execute_wrapper(note):
        yield sent


def send(statement: Any, params: Any = None, many: bool = False) -> int:
    with connection.cursor() as cursor:
        (cursor.executemany if many else cursor.execute)(statement, params)
        return cursor.rowcount


def savepoint() -> str:
    # Django 6.1 has another name for it.
    make = getattr(transaction, "savepoint_create", None) or transaction.savepoint
    return str(make())


def send_unheard(statement: str) -> None:
    """Over the connection of the driver, as another transaction would."""

    cursor = connection.connection.cursor()
    cursor.execute(statement)
    cursor.close()


@contextmanager
def receiving(
    signal: Any, receiver: Callable[..., object], *, first: bool = False
) -> Iterator[None]:
    """Have a receiver called: before the one of the block, as most of those of an application
    are, or after it."""

    ours = {pre_save: _django_writes._saving, post_save: _django_writes._saved}[signal]
    if first:
        signal.disconnect(dispatch_uid=_django_writes._RECEIVER)
    signal.connect(receiver, dispatch_uid="a test")
    if first:
        signal.connect(ours, dispatch_uid=_django_writes._RECEIVER)
    try:
        yield
    finally:
        signal.disconnect(dispatch_uid="a test")


# -- Statements that say which rows they change ---------------------------------------------


def bulk_update(model: Any, *keys: int) -> None:
    objects = [model.objects.get(pk=key) for key in keys]
    for one in objects:
        one.owner, one.version = 7, 5
    assert model.objects.bulk_update(objects, ["owner", "version"]) == len(keys)


BY_KEY: dict[str, Callable[[Any, int], object]] = {
    "filter": lambda model, key: model.objects.filter(pk=key).update(version=5),
    "in": lambda model, key: model.objects.filter(pk__in=[key]).update(version=5),
    "expression": lambda model, key: model.objects.filter(pk=key).update(version=F("version") + 4),
    "more to be true": lambda model, key: model.objects.filter(
        version=1, pk=key, owner__in=[7, 8]
    ).update(version=5),
    "bulk_update": bulk_update,
    "text": lambda model, key: send(
        f"UPDATE {table(model, 'owner')} SET version = %s WHERE {key_of(model)} = %s", [5, key]
    ),
    "texts": lambda model, key: send(
        f"UPDATE {table(model, 'owner')} SET version = %s WHERE {key_of(model)} = %s",
        ((version, key) for version in (4, 5)),
        many=True,
    ),
    "save": lambda model, key: model.objects.filter(pk=key).get().save_base(),
    "delete": lambda model, key: model.objects.filter(pk=key).delete(),
}
CHANGING = pytest.mark.parametrize(
    "name", [name for name in BY_KEY if name not in ("save", "delete")]
)


@both
@CHANGING
def test_a_statement_about_the_object_of_the_block_is_decided(model: Any, name: str) -> None:
    trail, before = Trail(), everything(model)

    with block(model, trail=trail):
        BY_KEY[name](model, 1)

    before[0]["version"] = 5
    assert everything(model) == before
    assert trail.lines() == [(UPDATE, "1", "written", None)]
    assert trail.records[0][0].action_attributes["changed"] == ("version",)


@both
def test_what_a_statement_makes_of_the_object_of_the_block_can_be_refused(model: Any) -> None:
    trail, before = Trail(), everything(model)

    for change, policy in (({"tenant": "globex"}, "tenant"), ({"owner": 8}, "owner")):
        with pytest.raises(PermissionDenied), block(model, trail=trail):
            assert model.objects.filter(pk=1).update(**change) == 1
        assert trail.lines()[-1] == (UPDATE, "1", "written", policy)

    assert everything(model) == before


@both
@pytest.mark.parametrize("name", [*BY_KEY])
def test_a_statement_about_another_object_is_refused(
    model: Any, name: str, caplog: pytest.LogCaptureFixture
) -> None:
    trail, before = Trail(), everything(model)

    for action, key in ((UPDATE, 1), (CREATE, None)):
        caplog.clear()
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(model, action, key, trail=trail),
        ):
            if key is not None:
                model.objects.filter(pk=1).update(version=2)
            BY_KEY[name](model, 2)
        assert everything(model) == before
        assert trail.lines()[-1] == (action, "2", "written", UNDECIDED)
        [record] = [record for record in caplog.records if record.name == LOGGER]
        done = "removed" if name == "delete" else "changed"
        assert f"The write {action!r} has {done} the {model.__name__} object 2" in caplog.text
        assert f"It was at {__file__}:" in record.getMessage()
    assert len(trail.records) == 2


@both
def test_one_of_several_objects_is_not_decided(model: Any) -> None:
    before = everything(model)
    statements: list[Callable[[], object]] = [
        lambda: model.objects.filter(pk__in=[1, 2]).update(version=5),
        lambda: bulk_update(model, 1, 2),
        lambda: send(
            f"UPDATE {table(model, 'owner')} SET version = 5 WHERE {key_of(model)} = %s",
            [(1,), (2,)],
            many=True,
        ),
    ]
    for statement in statements:
        trail = Trail()
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(model, trail=trail, deletes=True),
        ):
            statement()
        assert everything(model) == before
        assert trail.lines() == [(UPDATE, "2", "written", UNDECIDED)]


@both
def test_a_new_object_is_the_one_of_the_block(model: Any) -> None:
    trail = Trail()

    with block(model, CREATE, None, trail):
        new = model.objects.create(tenant="globex", owner=8)
        for name in ("filter", "bulk_update", "text"):
            BY_KEY[name](model, new.pk)
        model.objects.filter(pk=new.pk).update(tenant="acme")
    with pytest.raises(PermissionDenied), block(model, CREATE, None, trail):
        new = model.objects.create(tenant="acme", owner=7)
        model.objects.filter(pk=new.pk).update(tenant="globex")

    assert [line[2:] for line in trail.lines()] == [("written", None), ("written", "tenant")]
    assert model.objects.filter(version=5, owner=7).count() == 1 and model.objects.count() == 4


# -- Statements that do not say it ---------------------------------------------------------------

BULK: dict[str, Callable[[Any], object]] = {
    "update": lambda model: model.objects.update(version=5),
    "filter and update": lambda model: model.objects.filter(owner=7).update(version=5),
    "not this one": lambda model: model.objects.exclude(pk=1).update(version=5),
    "one or the other": lambda model: model.objects.filter(
        models.Q(pk=1) | models.Q(owner=8)
    ).update(version=5),
    "another key": lambda model: model.objects.filter(pk=1).update(**{model._meta.pk.name: 9}),
    "create one": lambda model: insert(model, 9),
    "create some": lambda model: insert(model, 8, 9),
    "text": lambda model: send(f"UPDATE {table(model, 'owner')} SET version = 5"),
    "text with a key in it": lambda model: send(
        f"UPDATE {table(model, 'owner')} SET version = 5 WHERE {key_of(model)} = 1"
    ),
    "text with names": lambda model: send(
        f"UPDATE {table(model, 'owner')} SET version = 5 WHERE {key_of(model)} = %(key)s",
        {"key": 1},
    ),
    "a value too many": lambda model: send(
        f"UPDATE {table(model, 'owner')} SET version = 5 WHERE {key_of(model)} = %s", [1, 2]
    ),
    "texts": lambda model: send(
        f"UPDATE {table(model, 'owner')} SET version = 5 WHERE owner = %s", [(7,), (8,)], many=True
    ),
    "two statements": lambda model: send(
        f"SELECT 1; UPDATE {table(model, 'owner')} SET version = 5"
    ),
    "raw": lambda model: list(
        model.objects.raw(f"DELETE FROM {table(model, 'owner')} RETURNING *")
    ),
    "replace": lambda model: send(
        f"REPLACE INTO {table(model, 'owner')} ({key_of(model)}, version) VALUES (%s, %s)", [1, 5]
    ),
}


@both
def test_an_object_can_lose_what_it_refers_to(model: Any) -> None:
    """Django says of which rows it takes a deleted shelf, by the key of the shelf."""

    trail, before = Trail(), everything(model)
    model.objects.filter(pk=3).update(shelf=Shelf.objects.create(id=2))

    for action, key, shelf, there in ((CREATE, None, 1, "1"), (UPDATE, 1, 2, "3")):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(model, action, key, trail=trail),
        ):
            Shelf.objects.get(pk=shelf).delete()
        assert trail.lines()[-1] == (action, there, "written", UNDECIDED)
    assert Shelf.objects.count() == 2
    with block(model, trail=trail):
        Shelf.objects.get(pk=1).delete()
    assert trail.lines()[2:] == [(UPDATE, "1", "written", None)]
    assert trail.records[-1][0].action_attributes["changed"] == ("shelf",)
    before[0]["shelf_id"], before[2]["shelf_id"] = None, 2
    assert everything(model) == before


def insert(model: Any, *keys: int) -> None:
    """What bulk_create() sends, which Django does not have for models with a parent class."""

    if model is Slip:
        new = [Slip(id=key, tenant="acme", owner=7) for key in keys]
        assert Slip.objects.bulk_create(new) == new
    else:
        names = "work_ptr_id, owner, version"
        places = ", ".join(["(%s, 7, 1)"] * len(keys))
        send(f"INSERT INTO filtering_tests_book ({names}) VALUES {places}", keys)


@both
@pytest.mark.parametrize("name", [*BULK])
def test_a_statement_that_does_not_say_which_rows_it_changes_is_not_sent(
    model: Any, name: str
) -> None:
    trail, before = Trail(), everything(model)

    for action, key in ((UPDATE, 1), (CREATE, None)):
        with (
            pytest.raises(RuntimeError, match=r"writes to 'filtering_tests_(slip|book)'"),
            block(model, action, key, trail=trail),
        ):
            BULK[name](model)
        assert everything(model) == before and trail.lines() == []

    # If the application goes on, there is nothing of it to decide.
    with block(model, trail=trail):
        with (
            noting(model) as sent,
            pytest.raises(RuntimeError, match=r"allow_bulk=True\. .* give writing\(\) a queryset"),
            transaction.atomic(),
        ):
            BULK[name](model)
        assert sent == []
        model.objects.filter(pk=1).update(title="new")
    before[0]["title"] = "new"
    assert everything(model) == before and trail.lines() == [(UPDATE, "1", "written", None)]


# What a database refuses, or does not know, or makes a change of the key.
REFUSED = {"raw", "two statements", "another key", "a value too many", "replace"}


@both
@pytest.mark.parametrize("name", [name for name in BULK if name not in REFUSED])
def test_a_statement_that_nobody_has_to_decide(model: Any, name: str) -> None:
    if name.startswith("create") and model is Book:
        for key in (8, 9):
            Work(id=key, tenant="acme").save()
    trail, before = Trail(), everything(model)

    with block(model, trail=trail, allow_bulk=True):
        BULK[name](model)

    assert everything(model) != before
    assert trail.lines() == [(UPDATE, "1", "written", None)]


@both
def test_objects_that_are_saved_are_decided_all_the_same(model: Any) -> None:
    before = everything(model)
    two, changes = model.objects.get(pk=2), {"tenant": "acme", "owner": 7}

    for action, key, change in (
        (UPDATE, 1, two.save),
        (UPDATE, 1, lambda: model.objects.create(**changes)),
        (CREATE, None, two.save),
        (CREATE, None, lambda: model.objects.create(tenant="acme", owner=8)),
        (CREATE, None, lambda: model.objects.filter(owner=7).update(version=5)),
    ):
        with (
            pytest.raises((PermissionDenied, RuntimeError)),
            block(model, action, key, allow_bulk=True),
        ):
            change()
        assert everything(model) == before
    # And so is whatever a statement does to the object that is named.
    with pytest.raises(PermissionDenied), block(model, allow_bulk=True):
        model.objects.update(tenant="globex")
    assert everything(model) == before


@both
def test_what_is_sent_for_other_tables_passes(model: Any) -> None:
    trail = Trail()

    with block(model, trail=trail):
        Stamp.objects.bulk_create([Stamp(name=name) for name in ("red", "blue", "green")])
        Stamp.objects.update(name=Concat("name", Value("!")))
        Stamp.objects.create(name="black")
        Stamp.objects.filter(name="red!").delete()
        send("DELETE FROM filtering_tests_stamp WHERE name = 'blue!'")

    assert {stamp.name for stamp in Stamp.objects.all()} == {"green!", "black"}
    assert trail.lines() == [(UPDATE, "1", "written", None)]


# -- Deletes ------------------------------------------------------------------------------------


@both
@pytest.mark.parametrize("name", ["object", "filter", "text"])
def test_the_object_of_the_block_can_be_deleted(model: Any, name: str) -> None:
    model.objects.update(after=None)
    trail, one, before = Trail(), model.objects.get(pk=1), everything(model)
    deletes: dict[str, Callable[[], object]] = {
        "object": one.delete,
        "filter": lambda: model.objects.filter(pk=1).delete(),
        "text": lambda: send(
            f"DELETE FROM {table(model, 'owner')} WHERE {key_of(model)} = %s", [1]
        ),
    }

    # It has to be said.
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        block(model, trail=trail),
    ):
        deletes[name]()
    assert everything(model) == before
    one = model.objects.get(pk=1)
    deletes["object"] = one.delete
    with block(model, DELETE, trail=trail, deletes=True):
        deletes[name]()

    assert everything(model) == before[1:]
    # It is decided on what it was, and that is recorded once.
    assert trail.lines() == [
        (UPDATE, "1", "written", UNDECIDED),
        (DELETE, "1", "stored", None),
    ]


@both
def test_a_block_that_may_delete_its_object(model: Any) -> None:
    model.objects.update(after=None)
    trail, before = Trail(), everything(model)

    # Not one that the subject may not.
    with pytest.raises(PermissionDenied), block(model, DELETE, 2, trail, deletes=True):
        pytest.fail("the block ran")
    # Nor any other.
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        block(model, DELETE, trail=trail, deletes=True),
    ):
        model.objects.get(pk=2).delete()
    assert everything(model) == before
    # It need not do so, and a change is decided as ever.
    with block(model, DELETE, trail=trail, deletes=True):
        model.objects.filter(pk=1).update(title="new")
    # Nor does an object that is stored under the same key pass for no object.
    with pytest.raises(PermissionDenied), block(model, DELETE, trail=trail, deletes=True):
        model.objects.get(pk=1).delete()
        model(id=1, tenant="globex", owner=7).save()
    assert trail.lines() == [
        (DELETE, "2", "stored", "owner"),
        (DELETE, "2", "written", UNDECIDED),
        (DELETE, "1", "written", None),
        (DELETE, "1", "written", "tenant"),
    ]
    before[0]["title"] = "new"
    assert everything(model) == before
    with (
        pytest.raises(TypeError, match="name the object that the block may delete"),
        block(model, DELETE, None, deletes=True),
    ):
        pytest.fail("the block ran")


def test_a_delete_that_cannot_be_recorded_is_undone() -> None:
    class Broken:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            raise OSError("the disk is full")

    trail: Any = Broken()
    # Or that would go with it, which is refused before anything is recorded.
    Slip.objects.update(after=None)
    with (
        pytest.raises(PermissionDenied, match="could not be audited"),
        block(Slip, DELETE, trail=trail, deletes=True),
    ):
        done = Slip.objects.filter(pk=1).delete()
    assert done[0] == 1 and Slip.objects.count() == 3


# -- Statements that end the transaction -------------------------------------------------------


def ending() -> list[str]:
    return ENDING + (STORING if connection.vendor == "mysql" else ENDING_THERE)


def test_a_savepoint_from_before_the_block() -> None:
    """With it that of the block is gone, and the database says so when the block ends."""

    before = everything(Slip)
    for end in (transaction.savepoint_commit, transaction.savepoint_rollback):
        with pytest.raises(DatabaseError), transaction.atomic():
            earlier = savepoint()
            with block(Slip):
                Slip.objects.filter(pk=1).update(version=5)
                end(earlier)
                Slip.objects.filter(pk=1).update(version=6)
        assert everything(Slip) == before


@pytest.mark.parametrize("allow_bulk", [False, True])
def test_a_statement_that_ends_the_transaction_is_not_sent(allow_bulk: bool) -> None:
    before = everything(Slip)

    for statement in ending():
        with (
            pytest.raises(RuntimeError, match="ends the transaction of the block"),
            block(Slip, allow_bulk=allow_bulk),
        ):
            Slip.objects.filter(pk=1).update(tenant="globex")
            send(statement)
        assert everything(Slip) == before
    # That of another database is its own affair.
    with block(Slip), connections["other"].cursor() as cursor:
        cursor.execute("BEGIN")
        cursor.execute("COMMIT")


# -- What is undone in the block ---------------------------------------------------------------


class Undone(Exception):
    pass


@contextmanager
def undone() -> Iterator[None]:
    """A part of a block of which nothing remains, although the block goes on."""

    with pytest.raises(Undone), transaction.atomic():
        yield
        raise Undone


@both
def test_what_is_undone_in_the_block_was_never_stored(model: Any) -> None:
    trail, before = Trail(), everything(model)

    with block(model, trail=trail):
        with undone():
            model.objects.filter(pk=2).update(version=5)
        with undone():
            model.objects.get(pk=3).delete()
        with undone():
            model.objects.create(tenant="globex", owner=9)
        with undone(), transaction.atomic():
            model.objects.get(pk=2).save()
        name = savepoint()
        for _ in range(2):
            model.objects.filter(pk=2).update(version=5)
            transaction.savepoint_rollback(name)
        transaction.savepoint_commit(name)
        model.objects.filter(pk=1).update(version=2)
        with undone():
            model.objects.filter(pk=1).update(version=3)
    with block(model, CREATE, None, trail):
        with undone():
            model.objects.create(tenant="globex", owner=9)
        new = model.objects.create(tenant="acme", owner=7)

    before[0]["version"] = 2
    assert everything(model)[:3] == before and model.objects.count() == 4
    assert trail.lines() == [
        (UPDATE, "1", "written", None),
        (CREATE, str(new.pk), "written", None),
    ]
    with (
        pytest.raises(RuntimeError, match="has saved no new"),
        block(model, CREATE, None, trail),
        undone(),
    ):
        model.objects.create(tenant="acme", owner=7)


@both
def test_what_is_not_undone_remains_to_be_decided(model: Any) -> None:
    before = everything(model)

    def after() -> None:
        with undone():
            model.objects.filter(pk=1).update(version=5)
        model.objects.filter(pk=2).update(version=5)

    def around() -> None:
        with transaction.atomic():
            model.objects.filter(pk=2).update(version=5)
            with undone():
                model.objects.filter(pk=3).update(version=5)

    def again() -> None:
        name = savepoint()
        for _ in range(2):
            model.objects.filter(pk=2).update(version=5)
            transaction.savepoint_rollback(name)
        model.objects.filter(pk=2).update(version=5)
        transaction.savepoint_commit(name)

    def before_it() -> None:
        model.objects.filter(pk=2).update(version=5)
        first, second = savepoint(), savepoint()
        transaction.savepoint_rollback(first)
        assert first != second

    def of_the_other_name() -> None:
        first = savepoint()
        model.objects.filter(pk=2).update(version=5)
        second = savepoint()
        transaction.savepoint_rollback(second)
        transaction.savepoint_commit(second)
        transaction.savepoint_commit(first)

    for change in (after, around, again, before_it, of_the_other_name):
        with pytest.raises(PermissionDenied, match="nobody decided"), block(model):
            change()
        assert everything(model) == before, change


@both
def test_the_key_of_an_object_that_is_undone_is_free_again(model: Any) -> None:
    trail, before = Trail(), everything(model)

    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        block(model, CREATE, None, trail),
    ):
        with undone():
            model(id=77, tenant="acme", owner=7).save()
        # Now somebody else has it.
        if model is Book:
            send_unheard(
                "INSERT INTO filtering_tests_work (id, tenant, title) VALUES (77, 'x', '')"
            )
            send_unheard(
                "INSERT INTO filtering_tests_book (work_ptr_id, owner, version) VALUES (77, 9, 1)"
            )
        else:
            send_unheard(
                "INSERT INTO filtering_tests_slip (id, tenant, title, owner, version) "
                "VALUES (77, 'x', '', 9, 1)"
            )
        model.objects.filter(pk=77).update(owner=7)
    assert everything(model) == before
    assert trail.lines() == [(CREATE, "77", "written", UNDECIDED)]


def insert_text(key: int) -> None:
    send(
        "INSERT INTO filtering_tests_slip (id, tenant, title, version) VALUES (%s, %s, %s, %s)",
        [key, "globex", "", 1],
    )


def test_a_save_that_failed_is_not_that_of_a_later_statement() -> None:
    before = everything(Slip)

    with (
        pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"),
        block(Slip, CREATE, None),
    ):
        Slip.objects.create(tenant="acme", owner=7)
        with pytest.raises(IntegrityError), transaction.atomic():
            Slip(id=77, tenant="acme", owner=7, code="taken").save()
        insert_text(77)
    assert everything(Slip) == before


def test_a_new_object_of_which_only_the_first_row_could_be_stored() -> None:
    trail = Trail()

    with block(Book, CREATE, None, trail):
        for code in ("taken", "free"):
            try:
                book, is_new = Book.objects.get_or_create(
                    code=code, tenant="acme", defaults={"owner": 7}
                )
            except IntegrityError:
                continue
        assert is_new

    assert trail.lines() == [(CREATE, str(book.pk), "written", None)]
    assert Work.objects.count() == Book.objects.count() == 4


# -- The receivers of an application -----------------------------------------------------------


@both
def test_a_receiver_goes_on_with_a_new_object(model: Any) -> None:
    def number(sender: Any, instance: Any, created: bool, **_: Any) -> None:
        if created:
            sender.objects.filter(pk=instance.pk).update(code=f"no. {instance.pk}")
            instance.version = 2
            instance.save(update_fields=["version"])

    for first in (True, False):
        trail = Trail()
        with receiving(post_save, number, first=first), block(model, CREATE, None, trail):
            new = model.objects.create(tenant="acme", owner=7)
        assert trail.lines() == [(CREATE, str(new.pk), "written", None)]
        assert model.objects.values_list("code", "version").get(pk=new.pk) == (f"no. {new.pk}", 2)


@both
def test_a_receiver_that_fails_to_store_another_object(model: Any) -> None:
    """The save of that begins inside of the one of the object, and is over without a row."""

    def another(sender: Any, instance: Any, **_: Any) -> None:
        if instance.owner == 9:
            raise ZeroDivisionError
        with pytest.raises(ZeroDivisionError):
            model(tenant="globex", owner=9).save()

    trail = Trail()
    with receiving(pre_save, another):
        with block(model, CREATE, None, trail):
            model(pk=77, tenant="acme", owner=7).save()
        with block(model, trail=trail):
            model.objects.get(pk=1).save()
        # Which of the two a row without a key belongs to, the statement does not say.
        with pytest.raises(RuntimeError, match="made the key of the new"), block(model, CREATE):
            model(tenant="acme", owner=7).save()
    assert trail.lines() == [(CREATE, "77", "written", None), (UPDATE, "1", "written", None)]
    assert model.objects.count() == 4


@both
def test_a_receiver_that_changes_a_stranger_once_more(model: Any) -> None:
    def touch(sender: Any, instance: Any, **_: Any) -> None:
        sender.objects.filter(pk=instance.pk).update(version=9)

    before = everything(model)
    for first in (True, False):
        with (
            receiving(post_save, touch, first=first),
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(model),
        ):
            model.objects.get(pk=2).save()
    assert everything(model) == before


@both
def test_an_object_whose_key_cannot_be_sent(model: Any) -> None:
    """Django says so once it is about to do that, and not the block to a receiver before."""

    def number(sender: Any, instance: Any, **_: Any) -> None:
        sent.append(sender.objects.filter(pk__in=[1, 2]).update(version=5))

    trail, sent, before = Trail(), list[int](), everything(model)
    with receiving(pre_save, number), block(model, trail=trail):
        with pytest.raises(ValueError, match="'no number'"), transaction.atomic():
            model(pk="no number", tenant="acme").save()
    assert sent == [2] and everything(model) == before
    assert trail.lines() == [(UPDATE, "1", "written", None)]


@both
def test_a_receiver_that_changes_another_object(model: Any) -> None:
    def renumber(sender: Any, instance: Any, **_: Any) -> None:
        if instance.pk != 2:
            sender.objects.filter(pk=2).update(version=9)

    before = everything(model)
    for signal in (pre_save, post_save):
        for first in (True, False):
            for action, key in ((UPDATE, 1), (CREATE, None)):
                one = model(tenant="acme", owner=7) if key is None else model.objects.get(pk=1)
                with (
                    receiving(signal, renumber, first=first),
                    pytest.raises(PermissionDenied, match="nobody decided"),
                    block(model, action, key),
                ):
                    one.save()
                assert everything(model) == before


@both
@pytest.mark.parametrize("first", [True, False])
def test_a_receiver_that_gives_the_object_its_key(model: Any, first: bool) -> None:
    keys = iter([2, 77])

    def give(sender: Any, instance: Any, **_: Any) -> None:
        if instance.pk is None:
            instance.pk = next(keys)

    trail, before = Trail(), everything(model)
    with receiving(pre_save, give, first=first):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(model, CREATE, None, trail),
        ):
            # The key of another object.
            model(tenant="acme", owner=7).save()
        with block(model, CREATE, None, trail):
            model(tenant="acme", owner=7).save()

    assert everything(model)[:3] == before and model.objects.get(pk=77).owner == 7
    assert trail.lines() == [
        (CREATE, "2", "written", UNDECIDED),
        (CREATE, "77", "written", None),
    ]


@both
def test_a_receiver_that_makes_two_of_one(model: Any) -> None:
    """The second has the keys of the object, so nothing tells of the first any more."""

    def copy(sender: Any, instance: Any, created: bool, **_: Any) -> None:
        if created and instance.version == 1:
            instance.version, instance.pk, instance.tenant = 2, None, "acme"
            if model is Book:
                instance.id = None
            instance.save()

    before = everything(model)
    with receiving(post_save, copy, first=True):
        with (
            pytest.raises(RuntimeError, match=f"The new {model.__name__} has another key now"),
            block(model, CREATE, None),
        ):
            model(tenant="globex", owner=7).save()
        # It is refused, too, if the application goes on after the error.
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(model, CREATE, None),
            pytest.raises(RuntimeError, match="has another key now"),
        ):
            model(tenant="globex", owner=7).save()
        # With a key that is not that of the database it is the same.
        with pytest.raises(RuntimeError, match="has another key now"), block(model, CREATE, None):
            model(pk=77, tenant="globex", owner=7).save()
    assert everything(model) == before


@both
def test_a_receiver_that_fails_after_the_object_is_stored(model: Any) -> None:
    def fail(sender: Any, instance: Any, **_: Any) -> None:
        raise ZeroDivisionError

    trail, before = Trail(), everything(model)
    with receiving(post_save, fail, first=True):
        # The block of the application goes on, and the object is there.
        for tenant, refused in (
            ("acme", nullcontext()),
            ("globex", pytest.raises(PermissionDenied)),
        ):
            with refused, block(model, CREATE, None, trail):
                with pytest.raises(ZeroDivisionError):
                    model(tenant=tenant, owner=7).save()
        for action, key in ((UPDATE, 1), (CREATE, None)):
            with pytest.raises(PermissionDenied, match="nobody decided"), block(model, action, key):
                with pytest.raises(ZeroDivisionError):
                    model.objects.get(pk=2).save()
    assert [line[3] for line in trail.lines()] == [None, "tenant"]
    assert everything(model)[:3] == before and model.objects.count() == 4


@both
def test_a_receiver_that_keeps_the_object_from_being_stored(model: Any) -> None:
    def fail(sender: Any, instance: Any, **_: Any) -> None:
        if instance.owner == 9:
            raise ZeroDivisionError

    trail = Trail()
    with receiving(pre_save, fail), block(model, CREATE, None, trail):
        for one in (model(tenant="globex"), model.objects.get(pk=2)):
            one.owner = 9
            for _ in range(2):
                with pytest.raises(ZeroDivisionError):
                    one.save()
        new = model(tenant="globex", owner=9)
        with pytest.raises(ZeroDivisionError):
            new.save()
        # The same object, once it may be stored.
        new.owner, new.tenant = 7, "acme"
        new.save()
    assert trail.lines() == [(CREATE, str(new.pk), "written", None)]
    assert model.objects.count() == 4


def test_a_save_that_did_not_get_far_is_over_when_its_block_is() -> None:
    def fail(sender: Any, instance: Any, **_: Any) -> None:
        if instance.owner == 9:
            raise ZeroDivisionError

    before = everything(Slip)
    with (
        receiving(pre_save, fail),
        pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"),
        block(Slip, CREATE, None),
    ):
        Slip.objects.create(tenant="acme", owner=7)
        with block(Slip, CREATE, None):
            Slip.objects.create(tenant="acme", owner=7)
            with pytest.raises(ZeroDivisionError):
                Slip(id=77, tenant="acme", owner=9).save()
        # To the block around, this is a statement like any other.
        insert_text(77)
    assert everything(Slip) == before


@both
def test_a_receiver_with_a_block_of_its_own(model: Any) -> None:
    """The one of the object goes on after it, with what it was about to store."""

    def tell(sender: Any, instance: Any, **_: Any) -> None:
        if instance.title != "told":
            with block(model, CREATE, None, trail):
                model.objects.create(tenant="acme", owner=7, title="told")
            with block(model, key=2, trail=trail, using="default"):
                model.objects.filter(pk=2).update(owner=7)

    for signal in (pre_save, post_save):
        for first in (True, False):
            model.objects.filter(pk=2).update(owner=7)
            trail = Trail()
            with receiving(signal, tell, first=first):
                with block(model, CREATE, None, trail):
                    new = model.objects.create(tenant="acme", owner=7, title="new")
                with block(model, trail=trail):
                    model.objects.get(pk=1).save()
            told = [str(one.pk) for one in model.objects.filter(title="told").order_by("pk")]
            assert trail.lines() == [
                (CREATE, told[-2], "written", None),
                (UPDATE, "2", "written", None),
                (CREATE, str(new.pk), "written", None),
                (CREATE, told[-1], "written", None),
                (UPDATE, "2", "written", None),
                (UPDATE, "1", "written", None),
            ]


def test_a_receiver_that_takes_back_the_row_that_it_has_added() -> None:
    """It has the key of the object, whose own row is still to come."""

    def attempt(sender: Any, instance: Any, **_: Any) -> None:
        with undone():
            insert_text(instance.pk)

    trail = Trail()
    with receiving(pre_save, attempt), block(Slip, CREATE, None, trail):
        Slip(id=77, tenant="acme", owner=7).save()
    assert trail.lines() == [(CREATE, "77", "written", None)]
    assert Slip.objects.get(pk=77).tenant == "acme"


def test_a_receiver_that_adds_a_row_in_place_of_the_object() -> None:
    """The statement looks like that for the object, which gets the key of another one then."""

    def instead(sender: Any, instance: Any, **_: Any) -> None:
        Slip.objects.bulk_create([Slip(tenant="globex", owner=9)])
        instance.pk = 2

    before = everything(Slip)
    with (
        receiving(pre_save, instead),
        pytest.raises(PermissionDenied, match="nobody decided"),
        block(Slip, CREATE, None),
    ):
        Slip(tenant="acme", owner=7).save()
    assert everything(Slip) == before


def test_signals_that_an_application_sends() -> None:
    """As packages do it that save objects in bulk and tell of each."""

    trail = Trail()
    with block(Slip, CREATE, None, trail, allow_bulk=True):
        for new in Slip.objects.bulk_create([Slip(id=8, owner=7), Slip(id=9, owner=7)]):
            new.tenant = "acme"
            Slip.objects.filter(pk=new.pk).update(tenant="acme")
            post_save.send(Slip, instance=new, created=True, using="default", raw=False)
        two = Slip.objects.get(pk=2)
        Slip.objects.bulk_update([two], ["title"])
        post_save.send(Slip, instance=two, created=False, using="default", raw=False)
    assert trail.lines() == [(CREATE, "8", "written", None), (CREATE, "9", "written", None)]

    with pytest.raises(PermissionDenied), block(Slip, CREATE, None, trail, allow_bulk=True):
        [new] = Slip.objects.bulk_create([Slip(id=10, tenant="globex", owner=7)])
        post_save.send(Slip, instance=new, created=True, using="default", raw=False)
    # Without the word a signal is all that tells of a statement which went another way.
    with pytest.raises(PermissionDenied, match="nobody decided"), block(Slip, trail=trail):
        post_save.send(Slip, instance=two, created=False, using="default", raw=False)
    assert Slip.objects.count() == 5


# -- Several tables ---------------------------------------------------------------------------


def test_the_tables_of_parent_and_child_classes_are_those_of_the_objects() -> None:
    Novel(id=40, tenant="acme", owner=7, genre="crime").save()
    before = everything(Novel), everything(Book), everything(Work)
    refused: dict[str, Callable[[], object]] = {
        "Work object 2": lambda: Work.objects.filter(pk=2).update(title="new"),
        "Work object None": lambda: Work.objects.get(pk=2).save(),
        "Work object None ": lambda: Work.objects.create(tenant="acme"),
        "Chart object None": lambda: Chart.objects.create(tenant="acme"),
        "Novel object 40": lambda: Novel.objects.filter(pk=40).update(genre="new"),
        "Novel object 40 ": lambda: Novel.objects.get(pk=40).save(),
    }
    trail = Trail()

    for what, change in refused.items():
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(Book, trail=trail),
        ):
            change()
        assert (everything(Novel), everything(Book), everything(Work)) == before, what
    for model in (Work, Novel):
        with pytest.raises(RuntimeError, match="writes to"), block(Book, trail=trail):
            model.objects.update(**({"title": "new"} if model is Work else {"genre": "new"}))
    assert (everything(Novel), everything(Book), everything(Work)) == before

    # What is about the object of the block passes, whatever class it is saved as.
    with block(Book, trail=trail):
        Work.objects.filter(pk=1).update(title="new")
        work = Work.objects.get(pk=1)
        work.title += "er"
        work.save()
    assert trail.lines()[-1] == (UPDATE, "1", "written", None)
    assert Book.objects.get(pk=1).title == "newer"
    with pytest.raises(PermissionDenied), block(Book, trail=trail):
        Work.objects.filter(pk=1).update(tenant="globex")
    assert trail.lines()[-1] == (UPDATE, "1", "written", "tenant")


def test_an_object_of_another_class_with_the_row_of_the_one_of_the_block() -> None:
    trail = Trail()

    with block(Book, trail=trail):
        # The same work, which is a chart as well by now.
        Chart(work_ptr_id=1, tenant="acme", title="both", scale=2).save()
        Chart.objects.filter(pk=1).update(scale=3)
    assert trail.lines() == [(UPDATE, "1", "written", None)]
    assert Book.objects.get(pk=1).title == "both" and Chart.objects.get(pk=1).scale == 3
    with pytest.raises(PermissionDenied, match="nobody decided"), block(Book, trail=trail):
        Chart(work_ptr_id=2, tenant="acme").save()
    assert Book.objects.get(pk=2).title == "two"


WORKS = model_schema(Work, kind="slip", attributes={"tenant_id": "tenant"})


def shared(trail: Trail, action: str, instance: Work | None, **options: Any) -> Any:
    """A block about works, of which anybody of the tenant may change anything."""

    authorizer = DjangoAuthorizer(
        AuthorizationEngine(
            [AttributePolicy(ResourceAttribute("tenant_id").equals("acme"), name="tenant")],
            audit_sink=trail,
        ),
        subject_resolver=lambda request: ANN,
    )
    request = RequestFactory().post("/")
    return authorizer.writing(request, action, WORKS, instance, **options)


@pytest.mark.parametrize("name", [name for name in BY_KEY if name != "delete"])
def test_what_a_subclass_adds_is_part_of_the_object_that_is_named(name: str) -> None:
    trail = Trail()

    # The view may not know that the work is a book.
    for named in (Work, Book):
        with shared(trail, UPDATE, named.objects.get(pk=1)):
            BY_KEY[name](Book, 1)
        assert trail.lines()[-1] == (UPDATE, "1", "written", None)
        changed = () if name == "save" else ("version",)
        assert trail.records[-1][0].action_attributes["changed"] == changed
        Book.objects.update(version=1)
        with pytest.raises(PermissionDenied), shared(trail, UPDATE, named.objects.get(pk=1)):
            BY_KEY[name](Book, 2)
        assert trail.lines()[-1] == (UPDATE, "2", "written", UNDECIDED)


def test_all_that_subclasses_add_is_part_of_the_object() -> None:
    Novel(id=4, tenant="acme", owner=7, version=1, genre="crime").save()
    trail = Trail()

    with shared(trail, UPDATE, Work.objects.get(pk=4)):
        Novel.objects.filter(pk=4).update(genre="new")
        with undone():
            Book.objects.filter(pk=4).update(owner=8)
        # It is a chart as well from now on, and that is new.
        Chart(work_ptr_id=4, tenant="acme", title="both").save()
    changed = trail.records[-1][0].action_attributes["changed"]
    assert changed == ("genre", "scale", "title", "work_ptr")
    with shared(trail, UPDATE, Work.objects.get(pk=4)):
        with undone():
            Novel.objects.filter(pk=4).update(genre="older")
        book = Book.objects.get(pk=4)
        book.version, book.title = 2, "new"
        book.save()
        Chart.objects.filter(pk=4).update(scale=1)
    assert trail.records[-1][0].action_attributes["changed"] == ("title", "version")
    with shared(trail, UPDATE, Work.objects.get(pk=4)), undone():
        Novel.objects.filter(pk=4).update(genre="older")
    assert trail.records[-1][0].action_attributes["changed"] == ()
    assert len(trail.records) == 3 and Novel.objects.get(pk=4).genre == "new"


@pytest.mark.parametrize("raw", [False, True])
def test_a_work_that_becomes_a_book(raw: bool) -> None:
    trail, work = Trail(), Work.objects.create(id=9, tenant="acme", title="nine")
    book = Book(work_ptr=work, tenant="acme", title="nine", owner=7)

    def store() -> None:
        book._state.adding = True
        book.save_base(raw=True) if raw else book.save()

    with shared(trail, UPDATE, work):
        store()
        # This makes no difference, neither to the book nor to what was new about it.
        Book.objects.filter(pk=9).update(version=1)
    # All that a book has besides.
    changed = {"work_ptr", "owner", "version", "code", "shelf", "after"}
    assert set(trail.records[-1][0].action_attributes["changed"]) == changed
    Book.objects.filter(pk=9).delete()
    # The block inside decides the book, and the one around it the work that is one now.
    Work.objects.create(id=9, tenant="acme", title="nine")
    with shared(trail, UPDATE, Work.objects.get(pk=9)), block(Book, CREATE, None, trail):
        store()
    assert trail.lines()[1:] == [(CREATE, "9", "written", None), (UPDATE, "9", "written", None)]
    assert set(trail.records[-1][0].action_attributes["changed"]) == changed
    # One that the block has made itself is all new.
    with shared(trail, CREATE, None):
        work = Work.objects.create(tenant="acme")
        book = Book(work_ptr=work, tenant="acme", owner=9)
        store()
        Book.objects.filter(pk=work.pk).update(version=5)
    assert trail.lines()[3:] == [(CREATE, str(work.pk), "written", None)]


def test_a_block_around_is_told_what_changes_of_a_book() -> None:
    """It names the object as a work, and the block inside as the book that it is."""

    trail = Trail()
    Book.objects.update(after=None)

    def changed() -> list[tuple[str, set[str]]]:
        return [(asked.action, {*asked.action_attributes["changed"]}) for asked, _ in trail.records]

    work, book = Work.objects.get(pk=1), Book.objects.get(pk=1)
    with shared(trail, UPDATE, work), block(Book, UPDATE, trail=trail):
        book.version, book.title = 5, "new"
        book.save()
    assert changed() == [(UPDATE, {"title", "version"})] * 2
    trail.records.clear()
    with shared(trail, UPDATE, work), block(Book, DELETE, trail=trail, deletes=True):
        book.delete(keep_parents=True)
    everything_of_it = {"work_ptr", "owner", "version", "code", "shelf", "after"}
    assert changed() == [(DELETE, set()), (UPDATE, everything_of_it)]


def test_a_bulk_statement_about_what_a_subclass_adds() -> None:
    """What it does to the object of the block is told, whatever class that is named as."""

    Work.objects.create(id=9, tenant="acme", title="nine")
    Book.objects.update(after=None)
    everything_of_it = {"work_ptr", "owner", "version", "code", "shelf", "after"}
    trail = Trail()

    def told(key: int, *changes: Callable[[], object], named: Any = Work) -> list[set[str]]:
        trail.records.clear()
        work = named.objects.get(pk=key)
        with undone():
            with shared(trail, UPDATE, work), shared(trail, UPDATE, work, allow_bulk=True):
                for change in changes:
                    change()
            assert [line[:3] for line in trail.lines()] == [(UPDATE, str(key), "written")] * 2
        # The block inside allows it, and the one around is told of it as well.
        inside, around = (request.action_attributes["changed"] for request, _ in trail.records)
        assert inside == around
        return [{*inside}]

    def version(value: int) -> Callable[[], object]:
        return lambda: Book.objects.update(version=value)

    def by_key(value: int) -> Callable[[], object]:
        return lambda: Book.objects.filter(pk=1).update(version=value)

    def going_back(change: Callable[[], object]) -> Callable[[], None]:
        def attempt() -> None:
            with undone():
                change()

        return attempt

    for named in (Work, Book):
        assert told(1, version(5), named=named) == [{"version"}]
        # It has the same as before, whatever has changed it in between.
        assert told(1, version(5), version(1), named=named) == [set()]
        assert told(1, version(5), by_key(1), named=named) == [set()]
        assert told(1, by_key(5), version(1), named=named) == [set()]
        assert told(1, going_back(version(5)), named=named) == [set()]
        assert told(1, going_back(by_key(5)), version(5), named=named) == [{"version"}]
        assert told(1, lambda: Book.objects.exclude(pk=1).update(version=5), named=named) == [set()]
    assert told(1, lambda: send("DELETE FROM filtering_tests_book")) == [everything_of_it]
    assert told(9, lambda: insert(Book, 9)) == [everything_of_it]
    assert told(9, lambda: insert(Book, 9), by_key(5)) == [everything_of_it]
    assert told(9, version(5)) == [set()]


def test_a_receiver_that_changes_what_is_new_before_the_block_hears_of_it() -> None:
    trail = Trail()

    def change(sender: Any, instance: Any, created: bool, **_: Any) -> None:
        if created:
            Book.objects.filter(pk=instance.pk).update(version=2)

    Work.objects.create(id=9, tenant="acme", title="nine")
    with (
        receiving(post_save, change, first=True),
        shared(trail, UPDATE, Work.objects.get(pk=9)),
        shared(trail, UPDATE, Work.objects.get(pk=9)),
    ):
        Book(work_ptr_id=9, tenant="acme", title="nine", owner=7).save()
    for request, _ in trail.records:
        changed = {"work_ptr", "owner", "version", "code", "shelf", "after"}
        assert set(request.action_attributes["changed"]) == changed
    assert len(trail.records) == 2 and Book.objects.get(pk=9).version == 2


def test_an_object_of_a_block_around_becomes_a_book_in_a_block_about_another() -> None:
    def promote(key: int) -> None:
        work = Work.objects.get(pk=key)
        Book(work_ptr=work, tenant=work.tenant, title="new", owner=7).save()

    trail = Trail()
    Work.objects.create(id=9, tenant="acme", title="nine")
    one, nine = (Work.objects.get(pk=key) for key in (1, 9))

    # To a block about works it was there before, and the one around decides what it is now.
    with shared(trail, UPDATE, nine), shared(trail, UPDATE, one):
        promote(9)
        Book.objects.filter(pk=9).update(version=2)
    assert trail.lines() == [(UPDATE, "1", "written", None), (UPDATE, "9", "written", None)]
    changes = [set(request.action_attributes["changed"]) for request, _ in trail.records]
    of_a_book = {"work_ptr", "owner", "version", "code", "shelf", "after"}
    assert changes == [set(), {"title", *of_a_book}]
    # The same with one that the block around has made, for whatever comes after that.
    with shared(trail, CREATE, None):
        Work.objects.create(id=10, tenant="acme")
        with shared(trail, UPDATE, one):
            promote(10)
        with shared(trail, UPDATE, one):
            Book.objects.filter(pk=10).update(version=2)
            Book.objects.get(pk=10).save()
    assert trail.lines()[-1] == (CREATE, "10", "written", None)
    assert Book.objects.get(pk=10).version == 2
    # To a block about books it is a new one.
    Work.objects.create(id=11, tenant="acme")
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        shared(trail, UPDATE, Work.objects.get(pk=11)),
        block(Book, trail=trail),
    ):
        promote(11)
    assert not Book.objects.filter(pk=11).exists()
    # And one that has something new to decide has nothing.
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        shared(trail, UPDATE, one),
        shared(trail, CREATE, None),
    ):
        promote(11)


def test_a_raw_save_of_a_novel_that_was_a_book_already() -> None:
    trail = Trail()

    # As when fixtures are loaded: Django leaves the rows of the parent classes alone.
    with shared(trail, UPDATE, Work.objects.get(pk=1)):
        Novel(book_ptr_id=1, genre="new").save_base(raw=True)
    assert trail.records[0][0].action_attributes["changed"] == ("book_ptr", "genre")
    assert Novel.objects.get(pk=1).title == "one"
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        shared(trail, UPDATE, Work.objects.get(pk=1)),
    ):
        Novel(book_ptr_id=2, genre="new").save_base(raw=True)
    assert Novel.objects.count() == 1


def test_a_new_book_that_is_a_chart_as_well() -> None:
    trail = Trail()

    with block(Book, CREATE, None, trail):
        book = Book.objects.create(tenant="acme", owner=7)
        chart = Chart(work_ptr_id=book.pk, tenant="acme", title="both")
        for chart.scale in (2, 3):
            chart.save()
        with shared(trail, UPDATE, Work.objects.get(pk=1)):
            Chart.objects.filter(pk=book.pk).update(scale=F("scale") + 1)
    assert trail.lines()[-1] == (CREATE, str(book.pk), "written", None)
    assert Chart.objects.get(pk=book.pk).scale == 4


def test_a_delete_takes_what_a_subclass_adds_with_it() -> None:
    Book.objects.update(after=None)
    before = everything(Book)

    for delete in (
        lambda: Work.objects.get(pk=1).delete(),
        lambda: Work.objects.filter(pk=1).delete(),
        lambda: Book.objects.get(pk=1).delete(),
    ):
        trail = Trail()
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            shared(trail, UPDATE, Work.objects.get(pk=1)),
        ):
            delete()
        assert everything(Book) == before
        with undone():
            with shared(trail, DELETE, Work.objects.get(pk=1), deletes=True):
                delete()
            assert not Book.objects.filter(pk=1).exists()
        assert [line[2:] for line in trail.lines()] == [("written", UNDECIDED), ("stored", None)]


@pytest.mark.parametrize("deletes", [False, True])
def test_a_book_that_becomes_a_mere_work(deletes: bool) -> None:
    Book.objects.update(after=None)
    trail, before = Trail(), everything(Work)

    with shared(trail, UPDATE, Work.objects.get(pk=1), deletes=deletes):
        Book.objects.get(pk=1).delete(keep_parents=True)

    assert everything(Work) == before and not Book.objects.filter(pk=1).exists()
    assert trail.lines() == [(UPDATE, "1", "written", None)]
    changed = trail.records[0][0].action_attributes["changed"]
    assert set(changed) == {"work_ptr", "owner", "version", "code", "shelf", "after"}


def test_what_a_delete_leaves_is_decided() -> None:
    trail, before = Trail(), (everything(Book), everything(Work))
    Book.objects.update(after=None)

    def keep(book: Book, **change: Any) -> None:
        Work.objects.filter(pk=book.pk).update(**change)
        book.delete(keep_parents=True)

    # The work is as it was, so all that was done is what was decided.
    with undone(), block(Book, DELETE, trail=trail, deletes=True):
        keep(Book.objects.get(pk=1), title="one")
    assert trail.lines() == [(DELETE, "1", "stored", None)]
    for block_about in (
        block(Book, DELETE, trail=trail, deletes=True),
        shared(trail, DELETE, Book.objects.get(pk=1), deletes=True),
    ):
        with pytest.raises(PermissionDenied, match="nobody decided"), block_about:
            keep(Book.objects.get(pk=1), tenant="globex")
    # What is left of a new object is new.
    with pytest.raises(PermissionDenied, match="nobody decided"), block(Book, CREATE, None, trail):
        keep(Book.objects.create(tenant="acme", owner=7), title="left")
    # It is so, too, if that is no object of the kind that the block is about.
    with pytest.raises(PermissionDenied, match="nobody decided"), block(Book, CREATE, None, trail):
        Book.objects.create(tenant="acme", owner=7).delete(keep_parents=True)
    for tenant, refused in (("acme", nullcontext()), ("globex", pytest.raises(PermissionDenied))):
        with refused, shared(trail, CREATE, None):
            keep(Book.objects.create(tenant="acme", owner=7), tenant=tenant)
    with pytest.raises(RuntimeError, match="has saved no new Work"), shared(trail, CREATE, None):
        Book.objects.create(tenant="acme", owner=7).delete()

    assert [line[2:] for line in trail.lines()[1:]] == [
        *[("written", UNDECIDED)] * 4,
        ("written", None),
        ("written", "tenant"),
    ]
    assert [one["id"] for one in everything(Work)][:3] == [1, 2, 3]
    assert everything(Work)[:3] == before[1] and Work.objects.count() == 4
    assert [one["id"] for one in everything(Book)] == [one["id"] for one in before[0]]


def test_a_delete_that_leaves_an_object_of_another_class() -> None:
    """A book can have become a chart by then, of which the policies were not told."""

    trail = Trail()
    Book.objects.update(after=None)
    title = Work.objects.get(pk=1).title

    def drawn(scale: int) -> Callable[[], None]:
        return lambda: Chart(work_ptr_id=1, tenant="acme", title=title, scale=scale).save()

    def erase() -> None:
        Chart.objects.get(pk=1).delete(keep_parents=True)

    def delete(*changes: Callable[[], object]) -> None:
        book = Book.objects.get(pk=1)
        with shared(trail, DELETE, book, deletes=True):
            for change in changes:
                change()
            book.delete(keep_parents=True)

    def refused(*changes: Callable[[], object]) -> None:
        with pytest.raises(PermissionDenied, match="nobody decided"):
            delete(*changes)
        assert Book.objects.filter(pk=1).exists()
        assert trail.lines()[-1] == (DELETE, "1", "written", UNDECIDED)

    refused(drawn(5))
    assert not Chart.objects.exists()
    # One that has gone again is none.
    with undone():
        delete(drawn(5), erase)
    drawn(5)()
    refused(drawn(6))
    assert Chart.objects.get().scale == 5
    for changes in ([drawn(5)], [drawn(6), erase], []):
        with undone():
            delete(*changes)
            assert not Book.objects.filter(pk=1).exists()
        assert trail.lines()[-1] == (DELETE, "1", "stored", None)


def test_a_table_is_not_emptied() -> None:
    before = everything(Slip)
    # TRUNCATE where there is one, which MySQL and MariaDB do not even undo.
    [statement] = [
        one
        for one in connection.ops.sql_flush(no_style(), [Slip._meta.db_table])
        if Slip._meta.db_table in one
    ]

    with pytest.raises(RuntimeError), block(Slip):
        send(statement)
    assert everything(Slip) == before


def test_another_model_of_the_same_table() -> None:
    before = everything(Slip)

    for change, there in (
        (lambda: SlipRow.objects.filter(pk=2).update(title="new"), "2"),
        (lambda: SlipRow(id=2, title="new").save(), None),
        (lambda: SlipRow.objects.filter(pk=2).delete(), "2"),
    ):
        trail = Trail()
        with pytest.raises(PermissionDenied, match="nobody decided"), block(Slip, trail=trail):
            change()
        assert everything(Slip) == before
        assert trail.lines() == [(UPDATE, there, "written", UNDECIDED)]
    with block(Slip):
        SlipRow(id=1, title="new").save()
    assert Slip.objects.get(pk=1).title == "new"


def test_an_object_that_is_saved_without_its_parent_class() -> None:
    """As loaddata does it."""

    trail = Trail()
    with block(Book, trail=trail):
        Book(work_ptr_id=1, owner=7, version=4).save_base(raw=True)
    assert Book.objects.values_list("title", "version").get(pk=1) == ("one", 4)
    Work(id=50, tenant="globex", title="theirs").save()
    for key in (50, 2):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            block(Book, CREATE, None, trail),
        ):
            Book(work_ptr_id=key, owner=7).save_base(raw=True)
    assert Book.objects.count() == 3
    assert [line[1:] for line in trail.lines()] == [
        ("1", "written", None),
        ("50", "written", UNDECIDED),
        ("2", "written", UNDECIDED),
    ]


# -- Blocks in blocks ----------------------------------------------------------------------------


@both
def test_the_innermost_block_about_a_table_says_who_decides(model: Any) -> None:
    trail, before = Trail(), everything(model)

    def change() -> None:
        model.objects.update(version=5)

    with block(model, trail=trail, allow_bulk=True):
        with pytest.raises(RuntimeError, match="writes to"), block(model):
            change()
        change()
    with (
        pytest.raises(RuntimeError, match="writes to"),
        block(model),
        block(model, allow_bulk=True),
    ):
        change()
        send(f"UPDATE {table(model, 'title')} SET title = 'new'")
        raise RuntimeError("writes to")
    for one in before:
        one["version"] = 5
    assert everything(model) == before
    # The block inside is about something else: it leaves this to the one around it.
    other: Any = Book if model is Slip else Slip
    with (
        pytest.raises(RuntimeError, match="writes to"),
        block(model),
        block(other, allow_bulk=True),
    ):
        change()
    with block(model, allow_bulk=True), block(other):
        change()


@both
def test_what_a_block_inside_has_decided_is_its_own(model: Any) -> None:
    trail, before = Trail(), everything(model)
    model.objects.filter(pk=2).update(owner=7)

    with block(model, trail=trail):
        with block(model, key=2, trail=trail):
            # It may change what the one around it decides.
            model.objects.filter(pk__in=[1, 2]).update(version=5)
    assert [line[1:] for line in trail.lines()] == [("2", "written", None), ("1", "written", None)]
    with pytest.raises(PermissionDenied, match="nobody decided"), block(model, trail=trail):
        with block(model, key=2, trail=trail):
            pass
        # But when it is over, nobody decides on its object any more.
        model.objects.filter(pk=2).update(version=6)
    assert model.objects.get(pk=2).version == 5
    with block(model, trail=trail):
        # What one that is refused has stored is undone, with all that was noted of it.
        with pytest.raises(PermissionDenied), block(model, CREATE, None, trail):
            model.objects.create(tenant="globex", owner=7)
        with pytest.raises(PermissionDenied), block(model, key=2, trail=trail):
            model.objects.filter(pk=3).update(version=6)
    assert len(before) == model.objects.count()


# -- Other connections, and other threads ------------------------------------------------------


def test_statements_to_another_database() -> None:
    there = Slip.objects.using("other")
    Slip(id=1, tenant="acme", owner=7).save(using="other")
    changes: list[Callable[[], object]] = [
        lambda: there.filter(pk=1).update(version=5),
        lambda: there.update(version=5),
        lambda: there.filter(pk=1).delete(),
    ]

    for change in changes:
        # It is not in the transaction of the block.
        with pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"), block(Slip):
            change()
    assert there.get().version == 1
    with block(Slip, allow_bulk=True):
        changes[0]()
    assert there.get().version == 5
    # Each block has its own transaction.
    with block(Slip), block(Slip, using="other"):
        there.filter(pk=1).update(version=6)
        Slip.objects.filter(pk=1).update(version=6)
    assert there.get().version == Slip.objects.get(pk=1).version == 6
    # An object is told from its row: allow_bulk is not about that.
    with (
        pytest.raises(RuntimeError, match="'other', but the transaction of the write is on 'def"),
        block(Slip, allow_bulk=True),
    ):
        there.get().save()


@pytest.fixture
def third() -> Iterator[str]:
    """A database to which there is no connection yet."""

    connections.settings["third"] = dict(connections.settings["other"])
    try:
        yield "third"
    finally:
        assert wrappers(connections["third"]) == []
        connections["third"].connection.close()
        del connections["third"], connections.settings["third"]


@pytest.mark.parametrize("is_there", [False, True])
def test_a_connection_that_is_made_in_the_block(third: str, is_there: bool) -> None:
    def note(execute: Any, *what: Any) -> Any:
        return execute(*what)

    if is_there:
        assert connections[third].connection is None
    with block(Slip):
        # What another tool adds for a statement goes with it, and not the ears of the block.
        with connections[third].execute_wrapper(note), connections[third].cursor() as cursor:
            cursor.execute("CREATE TABLE filtering_tests_slip (id integer, version integer)")
            assert len(wrappers(connections[third])) == 2
        with connections[third].cursor() as cursor:
            for _ in range(2):
                with pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"):
                    cursor.execute("UPDATE filtering_tests_slip SET version = 5")
    with connections[third].cursor() as cursor:
        cursor.execute("UPDATE filtering_tests_slip SET version = 5")


def test_another_thread_that_goes_on_with_the_block() -> None:
    def save() -> object:
        try:
            Slip(id=1, tenant="acme", owner=7).save()
            return "saved"
        except Exception as error:
            return error
        finally:
            here = connections["default"]
            if here.vendor == "sqlite" and here.connection is not None:
                # Django leaves a database in memory open.
                here.connection.close()
            connections.close_all()

    with ThreadPoolExecutor(1) as pool:
        with block(Slip):
            context = copy_context()
            error = pool.submit(context.run, save).result()
            assert isinstance(error, RuntimeError)
            assert "is saved in another thread" in str(error)
        # What was started in a block can go on when that is over.
        assert "another thread" not in str(pool.submit(context.run, save).result())
    assert context.run(_django_writes._open) == ()


def test_a_block_in_another_thread() -> None:
    """It has a transaction of its own, over the connection of the thread."""

    def create() -> object:
        try:
            with block(Slip, CREATE, None):
                assert len(wrappers(connections["default"])) == 1
            return "stored"
        except Exception as error:
            return error
        finally:
            here = connections["default"]
            if here.vendor == "sqlite":
                here.connection.close()
            connections.close_all()

    with ThreadPoolExecutor(1) as pool, block(Slip):
        error = pool.submit(copy_context().run, create).result()
    assert "has saved no new Slip" in str(error)


def test_another_thread_with_the_same_connection() -> None:
    """As a server for tests has it, and only that: a block does not answer for its requests."""

    def change() -> int:
        connections["default"] = shared_one
        return Slip.objects.filter(pk=2).update(version=5)

    shared_one: Any = connection._connections["default"]  # type: ignore[attr-defined]
    shared_one.inc_thread_sharing()
    try:
        with ThreadPoolExecutor(1) as pool, block(Slip):
            assert pool.submit(change).result() == 1
    finally:
        shared_one.dec_thread_sharing()
    assert Slip.objects.get(pk=2).version == 5


# -- What is between Django and the database ------------------------------------------------------


def test_what_another_tool_makes_of_a_statement() -> None:
    def rewrite(execute: Any, sql: str, *what: Any) -> Any:
        return execute(sql.replace("stamp", "slip"), *what)

    before = everything(Slip)
    with (
        connection.execute_wrapper(rewrite),
        pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"),
        block(Slip),
    ):
        send("DELETE FROM filtering_tests_stamp")
    # One that begins in the block and ends after it takes nothing away.
    tool = connection.execute_wrapper(lambda execute, *what: execute(*what))
    with block(Slip):
        tool.__enter__()
        with pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"):
            send("DELETE FROM filtering_tests_slip")
    assert len(wrappers(connection)) == 1
    tool.__exit__(None, None, None)
    assert everything(Slip) == before


def test_the_log_names_the_line_of_the_application(caplog: pytest.LogCaptureFixture) -> None:
    """And not one of a package that is there for every statement, as a tracer is."""

    tracer: dict[str, Any] = {"__name__": "tracer.django"}
    code = "def trace(execute, *what):\n    return execute(*what)"
    exec(compile(code, "/venv/lib/python3/site-packages/tracer/django.py", "exec"), tracer)

    with (
        connection.execute_wrapper(tracer["trace"]),
        pytest.raises(PermissionDenied, match="nobody decided"),
        block(Slip),
    ):
        Slip.objects.filter(pk=2).update(version=5)
    assert f"It was at {__file__}:" in caplog.text and "tracer" not in caplog.text


@pytest.mark.parametrize(("action", "key"), [(UPDATE, 1), (CREATE, None)])
def test_a_block_that_hears_nothing_is_an_error(action: str, key: int | None) -> None:
    before = everything(Slip)

    with (
        pytest.raises(RuntimeError, match="does not hear the statements .* connection 'default'"),
        block(Slip, action, key),
    ):
        # As if a tool had left before the block did.
        connection.execute_wrappers.pop()
        Slip.objects.filter(pk=2).update(version=5)
        if key is None:
            Slip.objects.create(tenant="acme", owner=7)
    assert everything(Slip) == before


@both
def test_what_waits_for_the_commit_is_outside_of_the_block(model: Any) -> None:
    def afterwards() -> None:
        heard.append(wrappers(connection))
        model.objects.filter(pk=2).update(version=5)
        model.objects.update(title="new")
        model(id=9, tenant="acme").save(using="other")

    heard: list[object] = []
    for transaction_around in (nullcontext(), transaction.atomic()):
        with transaction_around, block(model):
            transaction.on_commit(afterwards)
            model.objects.filter(pk=1).update(version=5)
    assert heard == [[], []]
    assert [(one["title"], one["version"]) for one in everything(model)[:2]] == [("new", 5)] * 2


def test_the_answer_of_the_driver_is_passed_on() -> None:
    update = "UPDATE filtering_tests_slip SET version = %s WHERE id = %s"

    with connection.cursor() as cursor:
        outside = cursor.execute(update, [5, 1]), cursor.executemany(update, [(5, 1)])
        with block(Slip):
            inside = cursor.execute(update, [5, 1]), cursor.executemany(update, [(5, 1)])
    assert [type(one) for one in inside] == [type(one) for one in outside]
    assert inside[0] is not None


def test_statements_that_are_no_texts() -> None:
    class Text(str):
        """As some tools make them, to tell where a statement is from."""

    before, statement = everything(Slip), "UPDATE filtering_tests_slip SET version = 5"

    for sent in (Text(statement), statement.encode(), bytearray(statement, "ascii")):
        with pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"), block(Slip):
            send(sent)
    with pytest.raises(RuntimeError, match="a statement of the type object does"), block(Slip):
        send(object())
    if connection.vendor == "postgresql" and connection.Database.__name__ == "psycopg":
        from psycopg import sql

        name = sql.Identifier("filtering_tests_slip")
        with pytest.raises(RuntimeError, match="writes to 'filtering_tests_slip'"), block(Slip):
            send(sql.SQL("UPDATE {} SET version = 5").format(name))
        with block(Slip):
            send(sql.SQL("UPDATE {} SET version = 5 WHERE id = %s").format(name), [1])
        before[0]["version"] = 5
    assert everything(Slip) == before


@both
def test_a_block_sends_nothing_that_it_does_not_need(model: Any) -> None:
    sent: list[str] = []

    def note(execute: Any, sql: str, *what: Any) -> Any:
        sent.append(sql.split()[0])
        return execute(sql, *what)

    def save(key: int | None, around: Any) -> list[str]:
        one = model(tenant="acme", owner=7) if key is None else model.objects.get(pk=key)
        sent.clear()
        with transaction.atomic(), connection.execute_wrapper(note), around:
            one.save()
        return list(sent)

    # The block has a savepoint, reads what it is about, and what became of it.
    assert save(1, block(model)) == [
        "SAVEPOINT",
        "SELECT",
        *save(1, nullcontext()),
        "SELECT",
        "RELEASE",
    ]
    assert save(None, block(model, CREATE, None)) == [
        "SAVEPOINT",
        *save(None, nullcontext()),
        "SELECT",
        "RELEASE",
    ]

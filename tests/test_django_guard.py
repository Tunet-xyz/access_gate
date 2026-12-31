"""WriteGuard: nothing is stored in some tables without a block of writing() that decides it."""

from __future__ import annotations

import logging
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from contextvars import copy_context
from enum import Enum
from typing import Any

import pytest

pytest.importorskip("django")

from asgiref.sync import async_to_sync, iscoroutinefunction, sync_to_async  # noqa: E402
from django.core.exceptions import PermissionDenied  # noqa: E402
from django.core.management.color import no_style  # noqa: E402
from django.db import connection, connections, models, transaction  # noqa: E402
from django.db.backends.signals import connection_created  # noqa: E402
from django.http import HttpRequest, HttpResponse, StreamingHttpResponse  # noqa: E402
from django.test import AsyncClient, Client, RequestFactory, override_settings  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.decorators import method_decorator  # noqa: E402
from django.views import View  # noqa: E402

from access_gate import (  # noqa: E402
    AuthorizationEngine,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.adapters import _django_guard  # noqa: E402
from access_gate.adapters._django_guard import WriteGuard  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.django_orm import model_schema, related  # noqa: E402

LOGGER = "access_gate.adapters.django"
LABEL = "filtering_tests"


class Safe(models.Model):
    name = models.CharField(max_length=20, default="")

    class Meta:
        app_label = LABEL


class Keeper(models.Model):
    name = models.CharField(max_length=20, default="")

    class Meta:
        app_label = LABEL


class Holding(models.Model):
    tenant = models.CharField(max_length=20, default="acme")
    name = models.CharField(max_length=20, default="")
    safe = models.ForeignKey(Safe, models.CASCADE, null=True, related_name="holdings")
    spare = models.ForeignKey(Safe, models.SET_NULL, null=True, related_name="+")
    keepers = models.ManyToManyField(Keeper, related_name="holdings")
    auditors = models.ManyToManyField(Keeper, through="Audit", related_name="+")

    class Meta:
        app_label = LABEL


class Ledger(Holding):
    pages = models.IntegerField(default=0)
    clerks = models.ManyToManyField(Keeper, related_name="+")

    class Meta:
        app_label = LABEL


class Sheet(Holding):
    lines = models.IntegerField(default=0)

    class Meta:
        app_label = LABEL


class Gilded(Holding):
    class Meta:
        app_label = LABEL
        proxy = True


class Audit(models.Model):
    holding = models.ForeignKey(Holding, models.CASCADE)
    keeper = models.ForeignKey(Keeper, models.CASCADE)

    class Meta:
        app_label = LABEL


class Lending(models.Model):
    """Says who else may see a holding, and one that is over does not."""

    holding = models.ForeignKey(Holding, models.CASCADE, related_name="lendings")
    to = models.CharField(max_length=20)
    is_over = models.BooleanField(default=False)

    class Meta:
        app_label = LABEL


class Valuation(models.Model):
    """What a holding is worth, if anybody has said so."""

    holding = models.OneToOneField(Holding, models.CASCADE, related_name="valuation")
    amount = models.IntegerField(default=0)

    class Meta:
        app_label = LABEL


class Clause(models.Model):
    """Belongs to a safe, and so to no holding alone."""

    safe = models.ForeignKey(Safe, models.CASCADE, related_name="clauses")
    text = models.CharField(max_length=20, default="")

    class Meta:
        app_label = LABEL


MODELS: list[Any] = [
    *(Safe, Keeper, Holding, Ledger, Sheet),
    *(Audit, Lending, Valuation, Clause),
]

if hasattr(models, "DB_CASCADE"):

    class Purse(models.Model):
        safe = models.ForeignKey(Safe, models.DB_CASCADE, null=True, related_name="+")

        class Meta:
            app_label = LABEL

    class Coin(models.Model):
        """The database deletes it with its purse, and that with its safe."""

        tenant = models.CharField(max_length=20, default="acme")
        purse = models.ForeignKey(Purse, models.DB_CASCADE, null=True, related_name="+")

        class Meta:
            app_label = LABEL

    MODELS += [Purse, Coin]
    COINS = model_schema(Coin, kind="coin", attributes={"tenant_id": "tenant"})

by_the_database = pytest.mark.skipif(
    not hasattr(models, "DB_CASCADE"), reason="Django has no such rules before 6.1"
)

HOLDINGS = model_schema(
    Holding,
    kind="holding",
    attributes={
        "tenant_id": "tenant",
        "lent_to": related("lendings__to", models.Q(is_over=False)),
        "clauses": "safe__clauses__text",
        "worth": "valuation__amount",
    },
)
LEDGERS = model_schema(Ledger, kind="ledger", attributes={"tenant_id": "tenant"})
LENDINGS = model_schema(Lending, kind="lending", attributes={"tenant_id": "holding__tenant"})
SAFES = model_schema(Safe, kind="safe", attributes={"tenant_id": "name"})
KEEPERS = model_schema(Keeper, kind="keeper", attributes={"tenant_id": "name"})

ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})
GUARD = WriteGuard(HOLDINGS)
# Of the same tables, for those who take it off for a request.
LOGGED = WriteGuard(HOLDINGS, report_only=True)
AUTHORIZER = DjangoAuthorizer(
    AuthorizationEngine([TenantBoundaryPolicy(name="tenant"), RolePolicy({"editor"})]),
    subject_resolver=lambda request: ANN,
)


def writing(schema: Any, target: Any = None, **options: Any) -> Any:
    request = RequestFactory().post("/")
    return AUTHORIZER.writing(request, "write", schema, target, **options)


@pytest.fixture(scope="module", autouse=True)
def tables(request: pytest.FixtureRequest) -> Iterator[None]:
    blocked = request.config.pluginmanager.hasplugin("django")
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        for name in ("default", "other"):
            with connections[name].schema_editor() as editor:
                for model in MODELS:
                    editor.create_model(model)
        yield
        for name in ("default", "other"):
            with connections[name].schema_editor() as editor:
                for model in reversed(MODELS):
                    editor.delete_model(model)
            # The other test modules look for wrappers that a block has left behind.
            wrappers = connections[name].execute_wrappers
            wrappers[:] = [one for one in wrappers if one is not _django_guard._hear]
    connection_created.disconnect(dispatch_uid="access_gate.guard")


@pytest.fixture(autouse=True)
def rows() -> Iterator[None]:
    Safe(id=1, name="acme").save()
    for number in (1, 2):
        Keeper(id=number, name="acme").save()
        Holding(id=number, name="first", safe_id=1, spare_id=1).save()
    Ledger(id=3).save()
    Sheet(id=4).save()
    with connection.cursor() as cursor:
        # PostgreSQL would give these keys to the next rows, too.
        for statement in connection.ops.sequence_reset_sql(no_style(), MODELS):
            cursor.execute(statement)
    yield
    assert _django_guard._MARKS.get() == ()
    for name in ("default", "other"):
        for model in reversed(MODELS):
            model.objects.using(name).all().delete()


def everything(alias: str = "default") -> dict[str, list[Any]]:
    """All that the tables have."""

    through = (Holding.keepers.through, Ledger.clerks.through)
    return {
        model._meta.db_table: [*models.QuerySet(model).using(alias).order_by("pk").values()]
        for model in (*MODELS, *through)
    }


def send(statement: str, *values: Any, many: bool = False) -> None:
    with connection.cursor() as cursor:
        (cursor.executemany if many else cursor.execute)(statement, values)


def holding(number: int = 1, model: Any = Holding) -> Any:
    return model.objects.get(pk=number)


HOLDING, LEDGER, LENDING = (one._meta.db_table for one in (Holding, Ledger, Lending))

# What a guard of holdings refuses, and what it has to do with them.
REFUSED: dict[str, tuple[str, Callable[[], Any]]] = {
    "a new one": ("Holding", lambda: Holding.objects.create()),
    "a change": ("Holding", lambda: holding().save()),
    "a change of some fields": ("Holding", lambda: holding().save(update_fields=["name"])),
    # What refers to it goes first, if there is any.
    "a delete": ("", lambda: Holding.objects.filter(pk=2).delete()),
    "a proxy": ("Holding", lambda: Gilded.objects.create()),
    "several new ones": ("Holding", lambda: Holding.objects.bulk_create([Holding()])),
    "several changes": ("Holding", lambda: Holding.objects.update(name="x")),
    "bulk_update": ("Holding", lambda: Holding.objects.bulk_update([Holding(id=1)], ["name"])),
    "get_or_create": ("Holding", lambda: Holding.objects.get_or_create(name="new")),
    "one of a subclass": ("Holding", lambda: Ledger.objects.create()),
    "what a subclass adds": ("Ledger", lambda: Ledger.objects.update(pages=2)),
    "a row of a subclass": (
        "Ledger",
        lambda: Ledger(holding_ptr_id=1, tenant="acme").save_base(raw=True),
    ),
    "a text": ("Holding", lambda: send(f"UPDATE {HOLDING} SET name = 'x' WHERE id = 1")),
    "a text with a comment": (
        "Holding",
        lambda: send(f"/* an import */ DELETE FROM {HOLDING} WHERE id = %s", 2),
    ),
    "a text in quotes": (
        "Ledger",
        lambda: send(f"UPDATE {connection.ops.quote_name(LEDGER)} SET pages = 1"),
    ),
    "a text for many rows": (
        "Holding",
        lambda: send(f"UPDATE {HOLDING} SET name = %s", ("x",), ("y",), many=True),
    ),
    "a link": ("Holding.keepers", lambda: holding().keepers.add(1)),
    "a link that is removed": ("Holding.keepers", lambda: holding().keepers.clear()),
    "a link from the other side": (
        "Holding.keepers",
        lambda: Keeper.objects.get(pk=1).holdings.add(1),
    ),
    "a row that links": (
        "Holding.keepers",
        lambda: Holding.keepers.through.objects.create(holding_id=1, keeper_id=1),
    ),
    "a link of a class of its own": (
        "Holding.auditors",
        lambda: Audit.objects.create(holding_id=1, keeper_id=1),
    ),
    "a link of a subclass": ("Ledger.clerks", lambda: holding(3, Ledger).clerks.add(1)),
    "what a list is read from": (
        "Holding.lendings",
        lambda: Lending.objects.create(holding_id=1, to="eve"),
    ),
    "a change of that": ("Holding.lendings", lambda: Lending.objects.update(is_over=True)),
    "one row that belongs to it": (
        "Holding.valuation",
        lambda: Valuation.objects.create(holding_id=1),
    ),
    "what goes with another object": ("", lambda: Safe.objects.get(pk=1).delete()),
}


@pytest.mark.parametrize("what", REFUSED)
def test_a_statement_that_nobody_decides_is_not_sent(what: str) -> None:
    Lending(holding_id=1, to="bob").save()
    before = everything()
    named, send_it = REFUSED[what]
    with GUARD, pytest.raises(RuntimeError, match="Nobody decides") as refused:
        send_it()
    assert everything() == before
    if named:
        assert f" ({named}), so it is not sent: " in str(refused.value)
        assert f"with a schema for {named.partition('.')[0]}, or" in str(refused.value)


@pytest.mark.parametrize("what", REFUSED)
def test_without_a_guard_it_is_sent(what: str) -> None:
    Lending(holding_id=1, to="bob").save()
    before = everything()
    REFUSED[what][1]()
    if what not in {"a change", "a change of some fields", "a link that is removed"}:
        assert everything() != before


# What it has nothing to do with.
PASSED: dict[str, Callable[[], Any]] = {
    "reading": lambda: list(Holding.objects.select_for_update().filter(name="first")),
    "reading by a text": lambda: send(f"SELECT id FROM {HOLDING}"),
    "reading for something else": lambda: send(
        f"INSERT INTO {Safe._meta.db_table} (id, name) SELECT id + 10, name FROM {HOLDING}"
    ),
    "a safe": lambda: Safe.objects.create(name="south"),
    "a change of a safe": lambda: Safe.objects.update(name="south"),
    "what a safe has a list of": lambda: Clause.objects.create(safe_id=1, text="none"),
    "a keeper": lambda: Keeper.objects.create(),
}


@pytest.mark.parametrize("what", PASSED)
def test_what_is_not_guarded_is_sent(what: str) -> None:
    with GUARD, transaction.atomic(), transaction.atomic():
        PASSED[what]()


# -- What a block decides ----------------------------------------------------------------------


def lend(number: int = 1) -> None:
    Lending.objects.create(holding_id=number, to="eve")


# Each is something that is stored in a block of writing(), with what that is about.
DECIDED: dict[str, tuple[Callable[[], Any], Callable[[], Any]]] = {
    "a new one": (lambda: writing(HOLDINGS), lambda: Holding.objects.create()),
    "a new one with its links": (
        lambda: writing(HOLDINGS),
        lambda: Holding.objects.create().keepers.add(1, 2),
    ),
    "a change": (lambda: writing(HOLDINGS, holding()), lambda: holding().save()),
    "a link": (lambda: writing(HOLDINGS, holding()), lambda: holding().keepers.add(1)),
    "a link of a class of its own": (
        lambda: writing(HOLDINGS, holding()),
        lambda: Audit.objects.create(holding_id=1, keeper_id=1),
    ),
    "what a list is read from": (lambda: writing(HOLDINGS, holding()), lend),
    "that by itself": (lambda: writing(LENDINGS), lend),
    "one row that belongs to it": (
        lambda: writing(HOLDINGS, holding()),
        lambda: Valuation.objects.create(holding_id=1),
    ),
    "one of a subclass": (
        lambda: writing(LEDGERS, holding(3, Ledger)),
        lambda: Ledger.objects.filter(pk=3).update(pages=2, name="x"),
    ),
    "a link of a subclass": (
        lambda: writing(LEDGERS, holding(3, Ledger)),
        lambda: holding(3, Ledger).clerks.add(1),
    ),
    "a link that a subclass has of its parent": (
        lambda: writing(LEDGERS, holding(3, Ledger)),
        lambda: holding(3, Ledger).keepers.add(1),
    ),
    "a link of a subclass, as one of its parent": (
        lambda: writing(HOLDINGS, holding(3)),
        lambda: holding(3, Ledger).clerks.add(1),
    ),
    "a delete": (
        lambda: writing(HOLDINGS, holding(), deletes=True),
        lambda: holding().delete(),
    ),
    "several": (
        lambda: writing(HOLDINGS, Holding.objects.filter(pk__in=[1, 2])),
        lambda: Holding.objects.filter(pk__in=[1, 2]).update(name="x"),
    ),
    "any": (
        lambda: writing(HOLDINGS, holding(), allow_bulk=True),
        lambda: Holding.objects.update(name="x"),
    ),
}


@pytest.mark.parametrize("what", DECIDED)
def test_a_block_that_decides_it_is_let_through(what: str) -> None:
    before = everything()
    block, store = DECIDED[what]
    with GUARD, block():
        store()
    if what != "a change":
        assert everything() != before
    # And not because the guard is no longer closed.
    with GUARD, pytest.raises(RuntimeError, match="Nobody decides"):
        Holding.objects.create()


# What a block is about, and what it does not decide.
UNDECIDED: dict[str, tuple[Callable[[], Any], Callable[[], Any]]] = {
    "one of another class": (
        lambda: writing(SAFES, Safe.objects.get(pk=1)),
        lambda: Holding.objects.create(),
    ),
    "what goes with one": (
        lambda: writing(SAFES, Safe.objects.get(pk=1), deletes=True),
        lambda: Safe.objects.get(pk=1).delete(),
    ),
    "a link from the other side": (
        lambda: writing(KEEPERS, Keeper.objects.get(pk=1)),
        lambda: Keeper.objects.get(pk=1).holdings.add(1),
    ),
    "a link of another subclass": (
        lambda: writing(
            model_schema(Sheet, kind="sheet", attributes={"tenant_id": "tenant"}), holding(4, Sheet)
        ),
        lambda: holding(3, Ledger).clerks.add(1),
    ),
    "a holding by who may see it": (lambda: writing(LENDINGS), lambda: holding().save()),
}


@pytest.mark.parametrize("what", UNDECIDED)
def test_a_block_about_something_else_is_not_enough(what: str) -> None:
    before = everything()
    block, store = UNDECIDED[what]
    with GUARD, pytest.raises(RuntimeError, match="Nobody decides"), block():
        store()
    assert everything() == before


def test_a_block_refuses_what_it_is_not_about() -> None:
    """Which row it is, the guard leaves to the block."""

    before = everything()
    with GUARD, pytest.raises(PermissionDenied), writing(HOLDINGS, holding()):
        Holding.objects.filter(pk=2).update(name="x")
    with GUARD, pytest.raises(RuntimeError, match="cannot tell"), writing(HOLDINGS, holding()):
        Holding.objects.update(name="x")
    assert everything() == before


def test_a_block_that_is_over_decides_nothing_more() -> None:
    with GUARD:
        with writing(HOLDINGS, holding()):
            holding().save()
        with pytest.raises(RuntimeError, match="Nobody decides"):
            holding().save()


def test_a_block_with_its_transaction_on_another_database() -> None:
    with GUARD, writing(HOLDINGS, using="other"):
        Holding.objects.using("other").create()
        for store in (
            lambda: Holding.objects.update(name="x"),
            # Of these the block hears nothing.
            lambda: holding().keepers.add(1),
        ):
            with pytest.raises(RuntimeError, match="Nobody decides"):
                store()
    assert Holding.objects.using("other").count() == 1
    assert not Holding.objects.filter(name="x").exists()


@by_the_database
def test_what_the_database_deletes_with_something_else() -> None:
    purse = Purse.objects.create(safe=Safe.objects.create(name="south"))
    coin = Coin.objects.create(purse=purse)
    guard = WriteGuard(Coin)
    for delete in (purse.delete, purse.safe.delete, Safe.objects.filter(pk=purse.safe_id).delete):
        with guard, pytest.raises(RuntimeError, match="with the rows that this statement deletes"):
            delete()
    assert Coin.objects.count() == 1
    with guard:
        # That deletes nothing.
        Safe.objects.update(name="south")
        purse.save()
        with writing(COINS, coin, deletes=True):
            Safe.objects.filter(pk=purse.safe_id).delete()
    assert not Coin.objects.exists()


# -- What it is for ----------------------------------------------------------------------------


def test_the_other_databases_are_guarded_too() -> None:
    with GUARD, pytest.raises(RuntimeError, match="Nobody decides"):
        Holding.objects.using("other").create()


def refused(store: Callable[[], Any]) -> str | None:
    """Of what a guard says that nobody decides it, if it does."""

    try:
        with transaction.atomic():
            store()
            transaction.set_rollback(True)
    except RuntimeError as error:
        assert "Nobody decides" in str(error)
        return str(error).partition(" (")[2].partition(")")[0]
    return None


STORES: dict[str, Callable[[], Any]] = {
    "holding": lambda: Holding.objects.create(),
    "ledger": lambda: Ledger.objects.update(pages=2),
    "keepers": lambda: holding().keepers.add(1),
    "auditors": lambda: Audit.objects.create(holding_id=1, keeper_id=1),
    "lendings": lend,
    "valuation": lambda: Valuation.objects.create(holding_id=1),
    "clause": lambda: Clause.objects.create(safe_id=1),
    "safe": lambda: Safe.objects.create(),
}


class Name(str, Enum):
    SAFE = f"{LABEL}.Safe"


SOME: dict[str, tuple[Callable[[], WriteGuard], set[str]]] = {
    "a schema": (
        lambda: WriteGuard(HOLDINGS),
        {"holding", "ledger", "keepers", "auditors", "lendings", "valuation"},
    ),
    "a model": (lambda: WriteGuard(Holding), {"holding", "ledger", "keepers", "auditors"}),
    "a proxy": (lambda: WriteGuard(Gilded), {"holding", "ledger", "keepers", "auditors"}),
    "a subclass": (lambda: WriteGuard(Ledger), {"holding", "ledger", "keepers", "auditors"}),
    "a name": (lambda: WriteGuard(f"{LABEL}.Safe"), {"safe"}),
    "a name of another type": (lambda: WriteGuard(Name.SAFE), {"safe"}),
    "several": (lambda: WriteGuard(Safe, LENDINGS), {"safe", "lendings"}),
    "an app": (lambda: WriteGuard(LABEL), {*STORES}),
    "all": (lambda: WriteGuard.for_all_models(), {*STORES}),
    "all but some": (
        lambda: WriteGuard.for_all_models(except_for=[Safe, f"{LABEL}.Clause", LENDINGS]),
        {"holding", "ledger", "keepers", "auditors", "valuation"},
    ),
    # Its many-to-many fields are something else.
    "all but the table of a class": (
        lambda: WriteGuard.for_all_models(except_for=[Holding]),
        {*STORES} - {"holding"},
    ),
    "all but a link": (
        lambda: WriteGuard(LABEL, except_for=[Holding.keepers.through]),
        {*STORES} - {"keepers"},
    ),
    "nothing of an app": (lambda: WriteGuard(LABEL, "auth", except_for=[LABEL]), set()),
}


@pytest.mark.parametrize("what", SOME)
def test_what_it_can_be_given(what: str) -> None:
    make, guarded = SOME[what]
    with make():
        assert {name for name, store in STORES.items() if refused(store) is not None} == guarded


@pytest.mark.parametrize("given", [None, "", 5, Holding(), [Holding], HttpRequest, AUTHORIZER])
def test_what_it_cannot_be_given(given: Any) -> None:
    with pytest.raises(TypeError, match="A guard takes models"):
        WriteGuard(given)
    with pytest.raises(TypeError, match="A guard takes models"):
        WriteGuard(Holding, except_for=[given])


def test_a_guard_of_nothing() -> None:
    with pytest.raises(TypeError, match="for_all_models"):
        WriteGuard()
    for given in ("library", HOLDINGS):
        with pytest.raises(TypeError, match="takes a list"):
            WriteGuard(Holding, except_for=given)


@pytest.mark.parametrize("name", ["library", "library.Holding", f"{LABEL}.Holdign"])
def test_a_name_that_does_not_exist(name: str) -> None:
    """It is told at once, and not with the first write."""

    with pytest.raises(LookupError):
        WriteGuard(name)
    with pytest.raises(LookupError):
        WriteGuard(Holding, except_for=[name])


class Foreign:
    """A relation of another package: it has the links of objects of any class in one table."""

    def __init__(self, field: Any) -> None:
        self._field = field

    def __getattr__(self, name: str) -> Any:
        return getattr(self._field, name)


def test_the_links_of_another_package(monkeypatch: pytest.MonkeyPatch) -> None:
    links = [Foreign(Holding.keepers.field), Holding.auditors.field]
    monkeypatch.setattr(Holding._meta, "local_many_to_many", links)
    with WriteGuard(Holding):
        assert refused(STORES["keepers"]) is None
        assert refused(STORES["auditors"]) == "Holding.auditors"


def test_a_model_that_is_defined_later() -> None:
    guard = WriteGuard(Holding, Keeper)
    with guard:
        assert refused(STORES["safe"]) is None
    kept = guard._tables_of(connection)
    assert guard._tables_of(connection) is kept
    with pytest.MonkeyPatch.context() as patch:
        # As the registry does it when it has another model.
        patch.setattr(_django_guard.apps, "get_models", lambda **_: [Holding])
        assert guard._tables_of(connection) is not kept
        assert guard._tables_of(connection) == kept


def test_a_guard_that_is_made_before_the_models_are_there(monkeypatch: Any) -> None:
    monkeypatch.setattr(_django_guard.apps, "models_ready", False)
    guard = WriteGuard("library")
    kept = guard(store)
    monkeypatch.undo()
    with pytest.raises(LookupError):
        kept()
    # As the first request would come too late to tell it.
    with pytest.raises(LookupError):
        guard(store)


# -- When it is closed ------------------------------------------------------------------------


def store() -> str | None:
    return refused(STORES["holding"])


def test_it_is_open_before_and_after() -> None:
    assert store() is None
    with GUARD:
        assert store() == "Holding"
        with GUARD:
            assert store() == "Holding"
        assert store() == "Holding"
    assert store() is None
    with pytest.raises(ZeroDivisionError), GUARD:
        _ = 1 / 0
    assert store() is None


def test_an_exemption() -> None:
    """The innermost says what counts, each for its own guard."""

    other = WriteGuard(Safe)
    with GUARD.exempt("Nothing is guarded yet."):
        assert store() is None
        with GUARD, other:
            assert (store(), refused(STORES["safe"])) == ("Holding", "Safe")
            with GUARD.exempt("The import checks each row."):
                assert (store(), refused(STORES["safe"])) == (None, "Safe")
                with GUARD:
                    assert (store(), refused(STORES["safe"])) == ("Holding", "Safe")
                assert (store(), refused(STORES["safe"])) == (None, "Safe")
            assert (store(), refused(STORES["safe"])) == ("Holding", "Safe")
        assert store() is None
    assert store() is None


@pytest.mark.parametrize("reason", ["", "  ", None, 5])
def test_an_exemption_needs_a_reason(reason: Any) -> None:
    with pytest.raises(TypeError, match="needs the reason"):
        GUARD.exempt(reason)
    assert GUARD.exempt(" It is checked before. ").reason == "It is checked before."


def test_a_function_that_is_guarded() -> None:
    @GUARD
    def kept(one: str, *, other: str = "b") -> tuple[str, str, str | None]:
        """What it does."""

        return one, other, store()

    @GUARD
    @GUARD.exempt("It is checked before.")
    def lifted() -> str | None:
        return store()

    assert kept("a", other="c") == ("a", "c", "Holding")
    assert (kept.__name__, kept.__doc__) == ("kept", "What it does.")
    assert lifted() is None
    assert store() is None


def test_what_cannot_be_guarded() -> None:
    def rows() -> Iterator[int]:
        yield 1

    async def more() -> Any:
        yield 1

    for function in (rows, more):
        with pytest.raises(TypeError, match="generator"):
            GUARD(function)
    for other in (View, 5, "function"):
        with pytest.raises(TypeError, match="as_view"):
            GUARD(other)  # type: ignore[arg-type]


def test_a_function_that_is_awaited() -> None:
    @GUARD
    async def kept(one: str) -> tuple[str, str | None]:
        return one, await sync_to_async(store)()

    @GUARD.exempt("It is checked before.")
    async def lifted() -> str | None:
        return await sync_to_async(store)()

    async def all_of_it() -> list[Any]:
        found: list[Any] = [await kept("a"), await sync_to_async(store)()]
        async with GUARD:
            found += [await sync_to_async(store)(), await lifted(), await sync_to_async(store)()]
        return [*found, await sync_to_async(store)()]

    assert iscoroutinefunction(kept)
    assert async_to_sync(all_of_it)() == [
        ("a", "Holding"),
        None,
        "Holding",
        None,
        "Holding",
        None,
    ]


def test_on_an_event_loop_it_is_opened_with_async_with() -> None:
    async def wrong() -> None:
        with GUARD:
            pass

    with pytest.raises(RuntimeError, match="async with"):
        async_to_sync(wrong)()


def test_a_connection_that_no_guard_knows_yet() -> None:
    """One that was there before the first guard, or that somebody has cleaned."""

    async def on_a_loop() -> str | None:
        async with GUARD:
            return await sync_to_async(store)()

    for ask in (GUARD(store), async_to_sync(on_a_loop)):
        connection.execute_wrappers.clear()
        assert ask() == "Holding"
        assert connection.execute_wrappers == [_django_guard._hear]


def test_a_connection_that_is_made_meanwhile() -> None:
    """Also in another thread, if that has the context."""

    def ask() -> None:
        try:
            Holding.objects.create()
        except Exception as error:
            told.append(str(error).partition(" ")[0])
        finally:
            connections.close_all()

    told: list[str] = []
    with GUARD:
        copied = threading.Thread(target=copy_context().run, args=(ask,))
        copied.start()
        copied.join()
    assert told == ["Nobody"]


def test_who_adds_a_wrapper_for_a_while_gets_it_back() -> None:
    def other(execute: Any, *given: Any) -> Any:
        return execute(*given)

    connection.execute_wrappers.clear()
    with connection.execute_wrapper(other):
        with GUARD:
            assert store() == "Holding"
        assert connection.execute_wrappers == [_django_guard._hear, other]
    assert connection.execute_wrappers == [_django_guard._hear]


def test_a_block_that_ends_in_another_context() -> None:
    """As with a fixture that is a coroutine: what is not open there is not ended."""

    copy_context().run(GUARD.__enter__)
    with WriteGuard(Safe):
        GUARD.__exit__()
        assert (store(), refused(STORES["safe"])) == (None, "Safe")


def test_a_statement_that_cannot_be_read() -> None:
    class Composed:
        """As if a driver had put it together."""

    with pytest.raises(RuntimeError, match="Send it as a text"), GUARD:
        send(Composed())  # type: ignore[arg-type]


# -- What it would refuse -----------------------------------------------------------------------


def test_a_guard_that_only_reports(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger=LOGGER), LOGGED:
        Holding.objects.create(name="kept")
        line = sys._getframe().f_lineno - 1
        with LOGGED.exempt("It is checked before."):
            Holding.objects.create()
        with writing(HOLDINGS):
            Holding.objects.create()
        Safe.objects.create()
    [told] = [record.getMessage() for record in caplog.records]
    assert told.startswith(
        f"A guard would refuse this, sent by {__file__}:{line}: Nobody decides what this "
        f"statement stores in {HOLDING!r} (Holding), so it is not sent: "
    )
    assert Holding.objects.filter(name="kept").exists()


def test_one_that_reports_and_one_that_refuses(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger=LOGGER), LOGGED, WriteGuard(Safe):
        assert (store(), refused(STORES["safe"])) == (None, "Safe")
    assert len(caplog.records) == 1


# -- Requests ----------------------------------------------------------------------------------


def create(request: HttpRequest) -> HttpResponse:
    return HttpResponse(store() or "stored")


async def acreate(request: HttpRequest) -> HttpResponse:
    return HttpResponse(await sync_to_async(store)() or "stored")


@GUARD.exempt("It is checked before.")
def bring(request: HttpRequest) -> HttpResponse:
    return create(request)


def decided(request: HttpRequest) -> HttpResponse:
    with AUTHORIZER.writing(request, "write", HOLDINGS):
        Holding.objects.create(tenant=request.GET.get("tenant", "acme"))
    return HttpResponse("stored")


def careless(request: HttpRequest) -> HttpResponse:
    Holding.objects.create()
    return HttpResponse("stored")


@method_decorator(GUARD, name="dispatch")
class Kept(View):
    def get(self, request: HttpRequest) -> HttpResponse:
        return create(request)


def plain(get_response: Any) -> Any:
    """A middleware that knows only requests of one kind."""

    return lambda request: get_response(request)


urlpatterns = [
    path("create", create),
    path("acreate", acreate),
    path("bring", bring),
    path("decided", decided),
    path("careless", careless),
    path("kept", Kept.as_view()),
]
HERE = f"{__name__}.GUARD"
MIDDLEWARE = {
    "alone": [HERE],
    "before another": [HERE, f"{__name__}.plain"],
    "after another": [f"{__name__}.plain", HERE],
    "with Django's": ["django.middleware.common.CommonMiddleware", HERE],
}
ANSWERS = {
    "create": (200, b"Holding"),
    "acreate": (200, b"Holding"),
    "bring": (200, b"stored"),
    "decided": (200, b"stored"),
    "decided?tenant=globex": (403, None),
    "kept": (200, b"Holding"),
}


def answer(client: Any, address: str) -> tuple[int, bytes | None]:
    found = client.get(f"/{address}")
    return found.status_code, found.content if found.status_code == 200 else None


@pytest.mark.parametrize("order", MIDDLEWARE)
@pytest.mark.parametrize("is_async", [False, True])
def test_as_middleware_it_guards_each_request(order: str, is_async: bool) -> None:
    async def ask(address: str) -> tuple[int, bytes | None]:
        found = await AsyncClient().get(f"/{address}")
        return found.status_code, found.content if found.status_code == 200 else None

    with override_settings(ROOT_URLCONF=__name__, MIDDLEWARE=MIDDLEWARE[order]):
        for address, expected in ANSWERS.items():
            if is_async:
                assert async_to_sync(ask)(address) == expected, address
            else:
                assert answer(Client(), address) == expected, address
    # What comes before a request and after it is not in it.
    assert store() is None


def test_without_the_middleware_a_view_can_be_guarded() -> None:
    with override_settings(ROOT_URLCONF=__name__, MIDDLEWARE=[]):
        assert answer(Client(), "create") == (200, b"stored")
        assert answer(Client(), "kept") == (200, b"Holding")


def test_the_body_of_a_response_can_be_made_after_the_request() -> None:
    """The middleware does not see that. What the body calls can be guarded by itself."""

    def read_out(ask: Callable[[], str | None]) -> Callable[..., Any]:
        return lambda request: StreamingHttpResponse(ask() or "stored" for _ in "1")

    class Addresses:
        urlpatterns = [path("free", read_out(store)), path("kept", read_out(GUARD(store)))]

    with override_settings(ROOT_URLCONF=Addresses, MIDDLEWARE=[HERE]):
        assert b"".join(Client().get("/free")) == b"stored"
        assert b"".join(Client().get("/kept")) == b"Holding"


def test_what_nobody_decides_is_an_error_of_the_view() -> None:
    with (
        override_settings(
            ROOT_URLCONF=__name__, MIDDLEWARE=[HERE], DEBUG_PROPAGATE_EXCEPTIONS=True
        ),
        pytest.raises(RuntimeError, match="Nobody decides"),
    ):
        Client().get("/careless")
    assert not Holding.objects.filter(pk__gt=4).exists()

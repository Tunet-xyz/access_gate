"""Django models with unusual keys: of several columns, of several parent classes, or made
by the database. Each write must find the rows that Django finds, and no others."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any

import pytest

django = pytest.importorskip("django")

from django.core.exceptions import PermissionDenied  # noqa: E402
from django.db import connection, models, transaction  # noqa: E402
from django.db.models import Func, Value  # noqa: E402
from django.db.models.signals import pre_save  # noqa: E402
from django.test import RequestFactory  # noqa: E402
from django.test.utils import CaptureQueriesContext  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AttributeRef,
    AttributeSource,
    AuthenticatedPolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    FilterNotSupported,
    Policy,
    Subject,
    TenantBoundaryPolicy,
)
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.django_orm import (  # noqa: E402
    filter_queryset,
    model_resource,
    model_schema,
)

HAS_COMPOSITE_KEYS = hasattr(models, "CompositePrimaryKey")
HAS_DATABASE_DEFAULTS = hasattr(models.expressions, "DatabaseDefault")


class Page(models.Model):
    page_id = models.AutoField(primary_key=True)
    path = models.CharField(max_length=20)
    leads_to = models.ManyToManyField("self", symmetrical=False, related_name="reached_from")

    class Meta:
        app_label = "filtering_tests"


class Asset(models.Model):
    code = models.CharField(primary_key=True, max_length=20)
    tenant = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Poster(Page, Asset):
    """Two parent classes: a row in each table, of which only the first gives it its key."""

    size = models.CharField(max_length=20, default="A0")

    class Meta:
        app_label = "filtering_tests"


class Offer(Page):
    """A key of its own beside the pointer to the row of the parent class."""

    number = models.CharField(primary_key=True, max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Auction(Offer):
    class Meta:
        app_label = "filtering_tests"


class Bid(Page):
    """Its keys are of the same type as those of pages, and are no keys of pages."""

    serial = models.IntegerField(primary_key=True)
    amount = models.IntegerField(default=1)
    lots = models.ManyToManyField(Asset, related_name="bids")

    class Meta:
        app_label = "filtering_tests"


def keyed(name: str, key: models.Field[Any, Any]) -> Any:
    """A model whose keys are of that type."""

    class Meta:
        app_label = "filtering_tests"

    fields = {
        "key": key,
        "name": models.CharField(max_length=20),
        "tenant": models.CharField(max_length=20),
        "title": models.CharField(max_length=20, default=""),
    }
    return type(f"By{name}", (models.Model,), {"__module__": __name__, "Meta": Meta, **fields})


# With three keys: of our object, of theirs, and of a new one.
KEYED: dict[str, tuple[Any, list[Any]]] = {
    "text": (
        keyed("Text", models.CharField(primary_key=True, max_length=20)),
        ["a '%s' \u00e4 \\", "their", ";--"],
    ),
    "uuid": (keyed("Uuid", models.UUIDField(primary_key=True)), [uuid.uuid4() for _ in range(3)]),
    "large": (keyed("Large", models.BigIntegerField(primary_key=True)), [2**62, -(2**62), 7]),
    # A resource cannot be known by those that follow, so each has a name for that.
    "decimal": (
        keyed("Decimal", models.DecimalField(primary_key=True, max_digits=8, decimal_places=3)),
        [Decimal("1.500"), Decimal("2"), Decimal("-0.001")],
    ),
    "date": (
        keyed("Date", models.DateField(primary_key=True)),
        [date(2026, 12, day) for day in (1, 2, 3)],
    ),
    "time": (
        keyed("Time", models.DateTimeField(primary_key=True)),
        [datetime(2026, 12, 30, 23, 59, 59, us, tzinfo=timezone.utc) for us in (0, 1, 2)],
    ),
}
if connection.vendor != "mysql":
    # Which has no keys of that type.
    KEYED["bytes"] = (
        keyed("Bytes", models.BinaryField(primary_key=True)),
        [b"\x00\xff", b"\x00", b"%s"],
    )

MODELS: list[type[models.Model]] = [Page, Asset, Poster, Offer, Auction, Bid]
MODELS += [model for model, _ in KEYED.values()]

if HAS_COMPOSITE_KEYS:

    class Invoice(models.Model):
        pk = models.CompositePrimaryKey("tenant", "number")
        tenant = models.CharField(max_length=20)
        number = models.IntegerField()
        title = models.CharField(max_length=20)

        class Meta:
            app_label = "filtering_tests"

    MODELS.append(Invoice)
    INVOICES = model_schema(Invoice, kind="invoice", attributes={"tenant_id": "tenant"})

if HAS_DATABASE_DEFAULTS:

    class RandomText(Func):
        """What stands for a UUID() of the database."""

        template = "(uuid())"
        output_field = models.CharField()

        def as_sqlite(self, *_: object, **__: object) -> tuple[str, tuple[()]]:
            return "(lower(hex(randomblob(16))))", ()

        def as_postgresql(self, *_: object, **__: object) -> tuple[str, tuple[()]]:
            return "(gen_random_uuid()::text)", ()

    class Ticket(models.Model):
        code = models.CharField(primary_key=True, max_length=36, db_default=RandomText())
        tenant = models.CharField(max_length=20)

        class Meta:
            app_label = "filtering_tests"

    class Voucher(Ticket):
        """The database makes the key of the row that the parent class has of it."""

        class Meta:
            app_label = "filtering_tests"

    MODELS += [Ticket, Voucher]

if HAS_COMPOSITE_KEYS:

    class Line(Page):
        """The pointer to the row of the parent class is a part of its key."""

        pk = models.CompositePrimaryKey("page_ptr", "number")
        page_ptr = models.OneToOneField(Page, models.CASCADE, parent_link=True)
        number = models.IntegerField()

        class Meta:
            app_label = "filtering_tests"

    MODELS.append(Line)

    class Coupon(models.Model):
        """A key of several columns, one of which the database makes."""

        pk = models.CompositePrimaryKey("tenant", "code")
        tenant = models.CharField(max_length=20)
        code = models.CharField(max_length=36, db_default=RandomText())

        class Meta:
            app_label = "filtering_tests"

    MODELS.append(Coupon)

PAGES = model_schema(Page, kind="page", attributes=["path"])
ASSETS = model_schema(Asset, kind="asset", attributes={"tenant_id": "tenant"})
POSTERS = model_schema(Poster, kind="asset", attributes={"tenant_id": "tenant"})
ANN = Subject("7", attributes={"tenant_id": "acme"})


class Trail:
    def __init__(self) -> None:
        self.lines: list[tuple[str | None, bool, object]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        assert request.resource is not None
        changed = request.action_attributes.get("changed")
        self.lines.append((request.resource.identifier, decision.allowed, changed))


@pytest.fixture(autouse=True)
def tables(request: pytest.FixtureRequest) -> Iterator[None]:
    blocked = request.config.pluginmanager.hasplugin("django")
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        with connection.schema_editor() as editor:
            for model in MODELS:
                editor.create_model(model)
        Poster.objects.create(path="/ours", code="ours", tenant="acme")
        Asset.objects.create(code="theirs", tenant="globex")
        yield
        with connection.schema_editor() as editor:
            for model in reversed(MODELS):
                editor.delete_model(model)


def gate(trail: Trail | None = None, *policies: Policy) -> DjangoAuthorizer:
    rules = policies or (TenantBoundaryPolicy(), AuthenticatedPolicy())
    return DjangoAuthorizer(
        AuthorizationEngine(rules, audit_sink=trail), subject_resolver=lambda request: ANN
    )


def asked() -> Any:
    return RequestFactory().post("/")


def assets() -> dict[str, str]:
    return dict(Asset.objects.values_list("code", "tenant"))


# -- Several parent classes ------------------------------------------------------------


@pytest.mark.parametrize("schema", [POSTERS, ASSETS], ids=["posters", "assets"])
@pytest.mark.parametrize(
    "key",
    [
        {"code": "theirs"},
        {"code": None, "asset_ptr_id": "theirs"},
        {"code": "theirs", "asset_ptr_id": "ours"},
    ],
    ids=["key", "pointer", "both"],
)
def test_a_new_object_does_not_take_over_the_row_of_a_parent_class(
    key: dict[str, Any], schema: Any, caplog: pytest.LogCaptureFixture
) -> None:
    trail = Trail()

    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        gate(trail).writing(asked(), "asset:create", schema),
    ):
        # Django makes a page and a poster of it, and says that it is new.
        Poster.objects.create(path="/", tenant="acme", **key)

    assert assets() == {"ours": "acme", "theirs": "globex"} and Poster.objects.count() == 1
    assert [allowed for _, allowed, _ in trail.lines] == [False]
    assert "'asset:create' has overwritten the Poster object" in caplog.text
    # Nor is a key that the database works out a way to it.
    with pytest.raises((PermissionDenied, RuntimeError)):  # noqa: SIM117
        with gate().writing(asked(), "asset:create", schema):
            Poster(path="/", tenant="acme", code=Value("theirs")).save()
    assert assets() == {"ours": "acme", "theirs": "globex"}


def test_a_new_object_with_free_keys_is_decided() -> None:
    trail = Trail()

    for schema, tenant in ((POSTERS, "acme"), (ASSETS, "acme"), (POSTERS, "globex")):
        with (
            pytest.raises(PermissionDenied, match="Cross-tenant")
            if tenant == "globex"
            else nullcontext(),
            gate(trail).writing(asked(), "asset:create", schema),
        ):
            poster = Poster(path="/", tenant=tenant, code=f"{schema.model.__name__} of {tenant}")
            poster.save()
            # And once more: these rows are its own by now.
            poster.size = "A1"
            poster.save()

    assert [allowed for _, allowed, _ in trail.lines] == [True, True, False]
    assert set(assets()) == {"ours", "theirs", "Poster of acme", "Asset of acme"}


def test_an_object_does_not_move_to_the_row_of_another_one() -> None:
    trail = Trail()
    authorizer, poster = gate(trail), Poster.objects.get()

    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        authorizer.writing(asked(), "asset:update", POSTERS, poster),
    ):
        # A form with the code of the asset in it: Django gives it the row of that code.
        poster.code = "theirs"
        poster.save()
    assert assets() == {"ours": "acme", "theirs": "globex"}
    poster = Poster.objects.get()
    assert poster.asset_ptr_id == "ours"
    with authorizer.writing(asked(), "asset:update", POSTERS, poster):
        poster.path = "/new"
        poster.save()
    assert [line[1:] for line in trail.lines] == [(False, None), (True, ("path",))]


def test_a_receiver_that_takes_back_what_it_did_to_another_object() -> None:
    """The object had the key of that one for a while."""

    def attempt(sender: Any, instance: Any, **_: Any) -> None:
        instance.code = instance.asset_ptr_id = "theirs"
        with pytest.raises(ZeroDivisionError), _savepoint():
            assert Asset.objects.filter(pk="theirs").update(tenant="acme") == 1
            raise ZeroDivisionError
        instance.code = instance.asset_ptr_id = "ours"

    trail, page, poster = Trail(), Page.objects.get(), Poster.objects.get()
    pre_save.connect(attempt, sender=Poster, dispatch_uid="a test")
    try:
        with gate(trail, AuthenticatedPolicy()).writing(asked(), "page:update", PAGES, poster):
            poster.path = "/new"
            poster.save()
    finally:
        pre_save.disconnect(sender=Poster, dispatch_uid="a test")
    assert trail.lines == [(str(page.pk), True, ("path",))]
    assert assets() == {"ours": "acme", "theirs": "globex"}


def test_an_object_brings_its_other_rows_along() -> None:
    trail, page, poster = Trail(), Page.objects.get(), Poster.objects.get()
    authorizer = gate(trail, AuthenticatedPolicy())

    # Named as the poster that it is, and stored as the page that it is, too.
    with authorizer.writing(asked(), "page:update", PAGES, poster):
        page.path = "/page"
        page.save()
        poster = Poster.objects.get()
        poster.path, poster.size = "/new", "A2"
        poster.save()
    assert trail.lines == [(str(page.pk), True, ("path", "size"))]
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        authorizer.writing(asked(), "page:update", PAGES, poster),
    ):
        poster.code = "theirs"
        poster.save()
    assert assets() == {"ours": "acme", "theirs": "globex"}
    # As the page alone it does not tell that it has the key of an asset.
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        authorizer.writing(asked(), "page:update", PAGES, page),
    ):
        Poster.objects.get().save()


def test_a_key_of_its_own_beside_the_pointer() -> None:
    first, second = (Page.objects.create(path=path) for path in ("/1", "/2"))
    Offer(number="2", page_ptr=second, path="/2").save()
    authorizer = gate(None, AuthenticatedPolicy())

    def offers() -> dict[str, int]:
        return dict(Offer.objects.values_list("number", "page_ptr_id"))

    # The page is named, and the number is that of the offer for another page.
    for model in (Offer, Auction):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            authorizer.writing(asked(), "page:update", PAGES, first),
        ):
            model(number="2", page_ptr=first, path="/1").save()
        assert offers() == {"2": second.pk} and Auction.objects.count() == 0
    # An offer of its own is one that the page can have, and so is an auction of that, if it
    # is named as the offer that it is by then.
    for model, named in ((Offer, Page), (Auction, Offer)):
        page = named.objects.get(path=("/1", "/Offer")[model is Auction])
        with authorizer.writing(asked(), "page:update", PAGES, page):
            model(number="1", page_ptr=first, path=f"/{model.__name__}").save()
        assert offers() == {"1": first.pk, "2": second.pk}
        assert Page.objects.get(pk=first.pk).path == f"/{model.__name__}"
        # It is the same page, whatever it is read as.
        for page in (Page.objects.get(pk=first.pk), model.objects.get(pk="1")):
            assert model_resource(page, PAGES).identifier == str(first.pk)


def test_the_same_number_as_the_key_of_two_objects() -> None:
    ours = Page.objects.get()
    theirs = Page.objects.create(path="/theirs")
    # The bid for their page has the number of our page.
    Bid(serial=ours.pk, page_ptr=theirs, path="/theirs").save()

    for change in (
        lambda: Bid.objects.filter(pk=ours.pk).update(amount=2),
        lambda: Bid.objects.get().save(),
        lambda: Bid.objects.get().delete(keep_parents=True),
    ):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            gate(None, AuthenticatedPolicy()).writing(asked(), "page:update", PAGES, ours),
        ):
            change()
    assert Bid.objects.get().amount == 1


def test_a_block_around_is_told_of_an_object_with_a_key_of_its_own() -> None:
    """It knows the page alone, and the statement has the number of the bid."""

    trail, page = Trail(), Page.objects.get()
    Bid(serial=50, page_ptr=page, path=page.path).save()
    authorizer = gate(trail, AuthenticatedPolicy())

    def writing(named: Any) -> Any:
        return authorizer.writing(asked(), "page:update", PAGES, named)

    with writing(page), writing(Bid.objects.get()), writing(Page.objects.get()):
        Bid.objects.filter(pk=50).update(amount=2)
    assert trail.lines == [(str(page.pk), True, ("amount",))] * 3


def test_a_number_that_the_block_does_not_know() -> None:
    """Nobody has to decide on another bid there, but on what it is of the page that is named."""

    trail, page = Trail(), Page.objects.get()
    other = Page.objects.create(path="/other")
    Bid(serial=50, page_ptr=page, path=page.path).save()
    Bid(serial=page.pk, page_ptr=other, path=other.path).save()
    authorizer = gate(trail, AuthenticatedPolicy())
    changes: list[tuple[Callable[[], object], tuple[str, ...]]] = [
        (lambda: Bid.objects.filter(pk=page.pk).update(amount=2), ()),
        (lambda: Bid.objects.filter(pk__in=[page.pk, 50]).update(amount=3), ("amount",)),
        (
            lambda: Bid.objects.get(pk=50).delete(keep_parents=True),
            ("amount", "page_ptr", "serial"),
        ),
    ]

    for change, names in changes:
        with authorizer.writing(asked(), "page:update", PAGES, page, allow_bulk=True):
            change()
        assert trail.lines[-1] == (str(page.pk), True, names)
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            authorizer.writing(asked(), "page:update", PAGES, page),
        ):
            Bid.objects.filter(pk=page.pk).update(amount=4)
    assert [bid.amount for bid in Bid.objects.all()] == [3]


def test_a_key_that_a_row_of_another_table_has_too() -> None:
    other = Page.objects.create(path="/other")
    authorizer = gate(Trail(), AuthenticatedPolicy())

    for is_new in (False, True):
        refused = pytest.raises(PermissionDenied, match="nobody decided")
        with (
            nullcontext() if is_new else refused,
            authorizer.writing(asked(), "page:create", PAGES),
        ):
            # A bid for a new page, with the number that the other page has.
            bid = Bid(serial=other.pk, path="/new")
            bid.save()
            page = bid.page_ptr if is_new else other
            # Which leaves out the row of the page: that is there already.
            Offer(number="x", page_ptr=page, path=page.path).save_base(raw=True)
        assert Offer.objects.exists() is Bid.objects.exists() is is_new


def test_what_is_undone_is_read_again() -> None:
    """Its lock is gone, so somebody else can have changed it since it was read."""

    trail, page = Trail(), Page.objects.get()
    other = Page.objects.create(path="/other")
    authorizer = gate(trail, AuthenticatedPolicy())
    links = Page.leads_to.through._meta.db_table
    changes: list[tuple[Callable[[], object], str, Callable[[], object], str]] = [
        (
            lambda: Poster.objects.filter(pk=page.pk).update(size="A1"),
            f"UPDATE {Poster._meta.db_table} SET size = 'A2'",
            lambda: Poster.objects.filter(pk=page.pk).update(size="A0"),
            "size",
        ),
        (
            lambda: page.leads_to.add(other),
            f"INSERT INTO {links} (from_page_id, to_page_id) VALUES ({page.pk}, {other.pk})",
            lambda: page.leads_to.clear(),
            "leads_to",
        ),
    ]

    for change, of_somebody_else, change_back, name in changes:
        with authorizer.writing(asked(), "page:update", PAGES, page):
            with transaction.atomic():
                change()
                transaction.set_rollback(True)
            _send_unheard(of_somebody_else)
            change_back()
        assert trail.lines[-1] == (str(page.pk), True, (name,))


def test_links_of_an_object_with_a_key_of_its_own() -> None:
    page, other = (Page.objects.create(path=path) for path in ("/page", "/other"))
    ours, theirs = Asset.objects.get(pk="ours"), Asset.objects.get(pk="theirs")
    bid = Bid.objects.create(serial=other.pk, page_ptr=page, path=page.path)
    # The bid for the other page has the number of this one.
    Bid.objects.create(serial=page.pk, page_ptr=other, path=other.path)
    trail = Trail()
    authorizer = gate(trail, AuthenticatedPolicy())
    changes: list[Callable[[], object]] = [
        lambda: bid.lots.add(ours),
        lambda: theirs.bids.add(bid),
        lambda: ours.bids.remove(bid),
        lambda: bid.lots.clear(),
        lambda: ours.bids.set([bid]),
    ]

    for change in changes:
        with authorizer.writing(asked(), "page:update", PAGES, page):
            change()
        assert trail.lines[-1] == (str(page.pk), True, ("lots",))
    for change in (lambda: Bid.objects.get(pk=page.pk).lots.add(ours), changes[0]):
        # The one is that of the other page, and the other is linked already.
        with authorizer.writing(asked(), "page:update", PAGES, page):
            change()
        assert trail.lines[-1] == (str(page.pk), True, ())
    # The page of a poster is an asset, too, which gets a bid here and has none itself.
    poster = Page.objects.get(path="/ours")
    ours.bids.clear()
    with authorizer.writing(asked(), "page:update", PAGES, poster):
        bid.lots.add(ours)
    assert trail.lines[-1] == (str(poster.pk), True, ("bids",))


def test_links_that_an_object_has_as_one_of_another_parent_class() -> None:
    trail, poster = Trail(), Poster.objects.get()
    other = Page.objects.create(path="/other")
    Poster.objects.create(path="/", code="mine", tenant="acme")

    for named in (poster, Asset.objects.get(pk="ours")):
        for change in (poster.leads_to.add, poster.leads_to.remove):
            with gate(trail).writing(asked(), "asset:update", ASSETS, named):
                change(other)
            assert trail.lines[-1] == ("ours", True, ("leads_to",))
        with gate(trail).writing(asked(), "asset:update", ASSETS, named):
            poster.reached_from.add(other)
        assert trail.lines[-1] == ("ours", True, ("reached_from",))
        poster.reached_from.clear()
        with gate(trail).writing(asked(), "asset:update", ASSETS, named):
            other.leads_to.set([Poster.objects.get(pk=Page.objects.get(path="/").pk)])
        assert trail.lines[-1] == ("ours", True, ())
        other.leads_to.clear()


def test_a_page_that_is_an_offer_with_another_number_for_a_while() -> None:
    trail, page = Trail(), Page.objects.get()
    authorizer = gate(trail, AuthenticatedPolicy())

    def offer(number: str) -> None:
        Offer(number=number, page_ptr=page, path=page.path).save()

    with authorizer.writing(asked(), "page:update", PAGES, page):
        with pytest.raises(ZeroDivisionError), _savepoint():
            for number in ("1", "2"):
                offer(number)
                Offer.objects.get().delete(keep_parents=True)
            offer("3")
            raise ZeroDivisionError
    with authorizer.writing(asked(), "page:update", PAGES, page):
        for number in ("1", "2"):
            offer(number)
            Offer.objects.get().delete(keep_parents=True)
    with authorizer.writing(asked(), "page:update", PAGES, page):
        offer("1")
        Offer.objects.get().delete(keep_parents=True)
        offer("2")
    changes: list[tuple[str, ...]] = [(), (), ("number", "page_ptr")]
    assert trail.lines == [(str(page.pk), True, names) for names in changes]


def test_an_object_that_becomes_one_of_a_class_with_a_key_of_its_own() -> None:
    trail, poster = Trail(), Poster.objects.get()

    def offer() -> None:
        Offer(number="1", page_ptr=poster.page_ptr, path="/ours").save()
        Offer.objects.filter(pk="1").update(path="/new")

    # A poster is found by its page, and an offer is not. It is none of a block about posters.
    with gate(trail).writing(asked(), "asset:update", POSTERS, poster):
        offer()
    assert trail.lines == [(str(poster.pk), True, ("path",))]
    assert Offer.objects.get().page_ptr_id == poster.pk
    Offer.objects.get().delete(keep_parents=True)
    for page in (Page.objects.get(), poster):
        Page.objects.update(path="/")
        with gate(trail, AuthenticatedPolicy()).writing(asked(), "page:update", PAGES, page):
            offer()
            Auction(number="1", page_ptr=poster.page_ptr, path="/new").save()
            Auction.objects.get().delete(keep_parents=True)
            offer()
        assert trail.lines[-1] == (str(poster.pk), True, ("number", "page_ptr", "path"))
        Offer.objects.get().delete(keep_parents=True)


def test_a_row_that_is_undone_belongs_to_nothing() -> None:
    page = Page.objects.get()

    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        gate(None, AuthenticatedPolicy()).writing(asked(), "page:update", PAGES, page),
    ):
        with pytest.raises(ZeroDivisionError), _savepoint():
            Offer(number="1", page_ptr=page, path="/ours").save()
            raise ZeroDivisionError
        # It has the number of that offer, and a page of its own, which is new.
        Offer.objects.create(number="1", path="/new")
    assert Page.objects.count() == 1


def test_a_part_that_is_undone_can_be_that_of_another_object() -> None:
    """Somebody else can have used its number since."""

    page, other = Page.objects.get(), Page.objects.create(path="/other")

    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        gate(None, AuthenticatedPolicy()).writing(asked(), "page:update", PAGES, page),
    ):
        with pytest.raises(ZeroDivisionError), _savepoint():
            Bid(serial=50, page_ptr=page, path=page.path).save()
            raise ZeroDivisionError
        _send_unheard(
            f"INSERT INTO {Bid._meta.db_table} (serial, page_ptr_id, amount) "
            f"VALUES (50, {other.pk}, 1)"
        )
        Bid.objects.filter(pk=50).update(amount=2)


def test_a_statement_about_what_a_class_adds_to_one_with_a_key_of_its_own() -> None:
    """The block knows the page alone, and learns the number of its offer from a block inside."""

    trail, page = Trail(), Page.objects.get()
    Auction(number="1", page_ptr=page, path=page.path).save()
    authorizer = gate(trail, AuthenticatedPolicy())

    with authorizer.writing(asked(), "page:update", PAGES, page):
        with authorizer.writing(asked(), "page:update", PAGES, Offer.objects.get()):
            Offer.objects.filter(pk="1").update(page_ptr=page)
        Auction.objects.get().delete(keep_parents=True)
    assert [changed for *_, changed in trail.lines] == [(), ("offer_ptr",)]


def test_every_part_is_compared_whatever_became_of_the_others() -> None:
    trail, page = Trail(), Page.objects.get()
    authorizer = gate(trail, AuthenticatedPolicy())
    Bid(serial=50, page_ptr=page, path=page.path).save()

    def bulk(**options: Any) -> Any:
        return authorizer.writing(
            asked(), "page:update", PAGES, Page.objects.get(), allow_bulk=True, **options
        )

    with bulk():
        # It has no such row, before or after that.
        Offer.objects.update(number="2")
        Bid.objects.update(amount=2)
    assert trail.lines[-1] == (str(page.pk), True, ("amount",))

    for amount in (2, 3):
        named = Poster.objects.get()
        refused = pytest.raises(PermissionDenied, match="nobody decided")
        with (
            nullcontext() if amount == 2 else refused,
            _undone(),
            authorizer.writing(asked(), "page:delete", PAGES, named, allow_bulk=True, deletes=True),
        ):
            Offer.objects.update(number="2")
            Bid.objects.update(amount=amount)
            named.delete(keep_parents=True)
        # Which leaves the bid, and only as it was.
        assert Poster.objects.exists() and Bid.objects.get().amount == 2


# A time without a time zone would be looked for in that of the settings.
@pytest.mark.filterwarnings("error::RuntimeWarning")
@pytest.mark.parametrize("name", list(KEYED))
def test_statements_by_keys_of_a_type(name: str) -> None:
    model, (ours, theirs, new) = KEYED[name]
    if name == "decimal" and django.VERSION < (5,):
        pytest.skip("this Django sends the key of a new object as a text, and looks for a number")
    identifier = "key" if name in {"text", "uuid", "large"} else "name"
    schema = model_schema(
        model, kind="thing", attributes={"tenant_id": "tenant"}, identifier=identifier
    )
    for key, tenant in ((ours, "acme"), (theirs, "globex")):
        model.objects.create(pk=key, name=tenant, tenant=tenant)
    trail = Trail()

    def update(key: Any) -> None:
        assert model.objects.filter(pk=key).update(title="new") == 1

    def among(key: Any) -> None:
        assert model.objects.filter(pk__in=[key]).update(title="new") == 1

    def save(key: Any) -> None:
        thing = model.objects.get(pk=key)
        thing.title = "new"
        thing.save()

    def delete(key: Any) -> None:
        model.objects.get(pk=key).delete()

    def writing(action: str, thing: Any = None, **options: Any) -> Any:
        return gate(trail).writing(asked(), action, schema, thing, **options)

    for change in (update, among, save):
        thing = model.objects.get(pk=ours)
        with writing("thing:update", thing):
            change(ours)
        assert model.objects.get(pk=ours).title == "new"
        model.objects.update(title="")
    for change in (update, among, save, delete):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            writing("thing:update", model.objects.get(pk=ours)),
        ):
            change(theirs)
        assert model.objects.get(pk=theirs).title == ""
    with writing("thing:create"):
        model.objects.create(pk=new, name="new", tenant="acme")
        for change in (update, among, save):
            change(new)
    with writing("thing:delete", model.objects.get(pk=ours), deletes=True):
        delete(ours)
    names = [str(ours), str(new)] if identifier == "key" else ["acme", "new"]
    assert [(name, allowed) for name, allowed, _ in trail.lines[:3]] == [(names[0], True)] * 3
    # What is refused is known, too, but not of one that is gone.
    known = str(theirs) if identifier == "key" else "globex"
    assert [line[:2] for line in trail.lines[3:7]] == [(known, False)] * 3 + [(None, False)]
    assert [line[:2] for line in trail.lines[7:]] == [(names[1], True), (names[0], True)]
    assert {thing.pk: thing.title for thing in model.objects.all()} == {theirs: "", new: "new"}


@pytest.mark.usefixtures("invoices")
def test_statements_by_a_key_of_several_columns(caplog: pytest.LogCaptureFixture) -> None:
    trail, before = Trail(), rows()
    invoice = Invoice.objects.get(tenant="acme")
    ours, theirs = ("acme", 1), ("globex", 1)

    def by_columns(key: tuple[str, int]) -> None:
        Invoice.objects.filter(tenant=key[0], number=key[1]).update(title="new")

    changes: list[Callable[[tuple[str, int]], object]] = [
        lambda key: Invoice.objects.filter(pk=key).update(title="new"),
        lambda key: Invoice.objects.filter(pk__in=[key]).update(title="new"),
        lambda key: Invoice(tenant=key[0], number=key[1], title="new").save(),
        by_columns,
    ]
    for change in changes:
        with gate(trail).writing(asked(), "invoice:update", INVOICES, invoice):
            change(ours)
        assert trail.lines[-1] == ('["acme", "1"]', True, ("title",))
        Invoice.objects.update(title=models.F("tenant"))
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            gate(trail).writing(asked(), "invoice:update", INVOICES, invoice),
        ):
            change(theirs)
        assert trail.lines[-1][1] is False and rows() == before
    # A part of the key says nothing, and one that makes it another object is no change of it.
    for change_all in (
        lambda: Invoice.objects.filter(tenant="acme").update(title="new"),
        lambda: Invoice.objects.filter(number=1).delete(),
        lambda: Invoice.objects.filter(tenant="acme", number=1).update(tenant="globex", number=2),
    ):
        with (
            pytest.raises(RuntimeError, match="writes to 'filtering_tests_invoice'"),
            gate(trail).writing(asked(), "invoice:update", INVOICES, invoice),
        ):
            change_all()
    assert rows() == before
    with gate(trail).writing(asked(), "invoice:delete", INVOICES, invoice, deletes=True):
        invoice.delete()
    assert rows() == before[1:] and trail.lines[-1] == ('["acme", "1"]', True, ())


def test_the_pointer_to_the_parent_class_in_a_key_of_several_columns() -> None:
    if not HAS_COMPOSITE_KEYS:
        pytest.skip("this Django has no such keys")
    trail, first = Trail(), Page.objects.create(path="/1")
    authorizer = gate(trail, AuthenticatedPolicy())

    with authorizer.writing(asked(), "page:create", PAGES):
        line = Line(number=1, path="/line")
        line.save()
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        authorizer.writing(asked(), "page:create", PAGES),
    ):
        Line(number=1, page_ptr=first, path="/taken").save()
    assert Page.objects.get(pk=first.pk).path == "/1"
    with authorizer.writing(asked(), "page:update", PAGES, first):
        Line(number=1, page_ptr=first, path="/lined").save()
    assert Page.objects.get(pk=first.pk).path == "/lined"
    # They are pages to the policies, with the keys that pages have.
    assert [identifier for identifier, _, _ in trail.lines] == [
        str(line.page_id),
        str(first.pk),
        str(first.pk),
    ]


def test_a_save_that_failed_is_not_held_against_the_next_one() -> None:
    trail = Trail()

    with gate(trail).writing(asked(), "asset:create", POSTERS):
        poster = Poster(path="/", tenant="acme", code="theirs", size=None)
        with pytest.raises(Exception, match=r"(?i)null"), _savepoint():
            poster.save()
        # The page that it was given is gone again.
        poster = Poster(path="/", tenant="acme", code="free")
        poster.save()
    assert assets() == {"ours": "acme", "theirs": "globex", "free": "acme"}
    with gate(trail).writing(asked(), "asset:create", POSTERS):
        poster = Poster(path="/", tenant="acme", code="theirs", size=None)
        with pytest.raises(Exception, match=r"(?i)null"), _savepoint():
            poster.save()
        # The same object, with another code.
        poster.page_id = poster.page_ptr_id = None
        poster.code = poster.asset_ptr_id = "other"
        poster.size = "A1"
        poster.save()
    assert assets()["other"] == "acme" and assets()["theirs"] == "globex"
    assert [allowed for _, allowed, _ in trail.lines] == [True, True]


def _savepoint() -> Any:
    return transaction.atomic()


@contextmanager
def _undone() -> Iterator[None]:
    with transaction.atomic():
        yield
        transaction.set_rollback(True)


def _send_unheard(statement: str) -> None:
    """Over the connection of the driver, as another transaction would."""

    cursor = connection.connection.cursor()
    cursor.execute(statement)
    cursor.close()


# -- Keys that the database makes ----------------------------------------------------------


def made_by_the_database(name: str) -> tuple[Any, Any]:
    if not (HAS_DATABASE_DEFAULTS if name == "ticket" else HAS_COMPOSITE_KEYS):
        pytest.skip("this Django has no such keys")
    if name == "line":
        return Line, PAGES
    model: Any = Coupon if name == "coupon" else Ticket
    return model, model_schema(model, kind="ticket", attributes={"tenant_id": "tenant"})


@pytest.mark.parametrize("name", ["ticket", "coupon"])
def test_a_key_that_the_database_makes(name: str) -> None:
    model, schema = made_by_the_database(name)
    if not connection.features.can_return_columns_from_insert:
        pytest.skip("this database does not say which key it made")
    trail = Trail()

    with gate(trail).writing(asked(), "ticket:create", schema):
        made = [model.objects.create(tenant="acme") for _ in range(2)]
    with (
        pytest.raises(PermissionDenied, match="Cross-tenant"),
        gate(trail).writing(asked(), "ticket:create", schema),
    ):
        model.objects.create(tenant="globex")

    assert trail.lines[:2] == [
        (model_resource(ticket, schema).identifier, True, None) for ticket in made
    ]
    assert trail.lines[2][1] is False and model.objects.count() == 2


@pytest.mark.parametrize("name", ["ticket", "voucher", "line"])
def test_a_key_that_is_still_to_come_is_not_looked_for(name: str) -> None:
    """Asking for it would have the database make one, of a sequence for instance."""

    model, schema = made_by_the_database("ticket" if name == "voucher" else name)
    if not connection.features.can_return_columns_from_insert and name != "line":
        pytest.skip("this database does not say which key it made")
    if name == "voucher":
        model = Voucher

    with (
        CaptureQueriesContext(connection) as queries,
        gate(None, AuthenticatedPolicy()).writing(asked(), "ticket:create", schema),
    ):
        model(**({"number": 1, "path": "/"} if name == "line" else {"tenant": "acme"})).save()
    # What is stored is read once, to be decided.
    assert sum(query["sql"].startswith("SELECT") for query in queries) == 1


@pytest.mark.parametrize("name", ["ticket", "coupon"])
def test_a_key_that_the_database_does_not_tell(
    name: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    model, schema = made_by_the_database(name)
    # As MySQL is: without its key, what is stored cannot be found again.
    monkeypatch.setattr(connection.features, "can_return_columns_from_insert", False)
    trail = Trail()

    def careless() -> None:
        try:
            model.objects.create(tenant="globex")
        except RuntimeError:
            logging.getLogger(__name__).warning("careless")

    with (
        pytest.raises(RuntimeError, match=f"has made the key of the new {model.__name__}"),
        gate(trail).writing(asked(), "ticket:create", schema),
    ):
        model.objects.create(code="known", tenant="acme")
        model.objects.create(tenant="globex")
    assert model.objects.count() == 0 and trail.lines == []
    # It is refused, too, if the block goes on as if nothing had happened.
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        gate(trail).writing(asked(), "ticket:create", schema),
    ):
        model.objects.create(code="known", tenant="acme")
        careless()
    assert "careless" in caplog.text
    assert model.objects.count() == 0 and [line[1] for line in trail.lines] == [False]


# -- Keys of several columns, one of them the tenant -------------------------------------------


@pytest.fixture
def invoices() -> None:
    if not HAS_COMPOSITE_KEYS:
        pytest.skip("this Django has no such keys")
    for tenant in ("acme", "globex"):
        Invoice.objects.create(tenant=tenant, number=1, title=tenant)


def rows() -> list[tuple[str, int, str]]:
    return sorted(Invoice.objects.values_list("tenant", "number", "title"))


@pytest.mark.usefixtures("invoices")
def test_a_list_and_a_single_object() -> None:
    authorizer, request = gate(), asked()
    listed = filter_queryset(
        Invoice.objects.all(), authorizer.resource_filter(request, "invoice:read", INVOICES)
    )

    assert [invoice.pk for invoice in listed] == [("acme", 1)]
    for invoice in Invoice.objects.all():
        resource = model_resource(invoice, INVOICES)
        assert resource.identifier == f'["{invoice.tenant}", "1"]'
        decision = authorizer.check(request, "invoice:read", resource=resource)
        assert decision.allowed is (invoice.tenant == "acme")
    # One that is not stored yet has no key, even if a part of it is known.
    for new in (Invoice(), Invoice(tenant="acme")):
        assert model_resource(new, INVOICES).identifier is None


@pytest.mark.usefixtures("invoices")
def test_no_filter_can_ask_for_the_identifier() -> None:
    by_name = AttributePolicy(AttributeRef(AttributeSource.RESOURCE, "id").equals("1"))
    with pytest.raises(FilterNotSupported, match="declares no identifier"):
        AuthorizationEngine([by_name]).resource_filter(ANN, "invoice:read", INVOICES)
    with pytest.raises(ValueError, match="Invoice.pk is not a column"):
        model_schema(Invoice, kind="invoice", attributes=["title"], identifier="pk")


@pytest.mark.usefixtures("invoices")
def test_writes_of_objects_whose_key_has_several_columns() -> None:
    trail = Trail()
    authorizer = gate(trail)
    invoice = Invoice.objects.get(tenant="acme")

    with authorizer.writing(asked(), "invoice:update", INVOICES, invoice):
        invoice.title = "new"
        invoice.save()
    with authorizer.writing(asked(), "invoice:create", INVOICES):
        Invoice.objects.create(tenant="acme", number=2, title="two")
        # A number that came with the request may be a text, and is the same.
        Invoice(tenant="acme", number="3", title="three").save()
        Invoice.objects.get(tenant="acme", number=3).save()
    stored = [("acme", 1, "new"), ("acme", 2, "two"), ("acme", 3, "three")]
    stored += [("globex", 1, "globex")]
    assert rows() == stored
    assert trail.lines == [
        ('["acme", "1"]', True, ("title",)),
        ('["acme", "2"]', True, None),
        ('["acme", "3"]', True, None),
    ]

    # With another key it is another object, new or not.
    for tenant, number in (("globex", 1), ("globex", 7), ("acme", 2)):
        invoice = Invoice.objects.get(tenant="acme", number=1)
        with (
            pytest.raises(PermissionDenied),
            authorizer.writing(asked(), "invoice:update", INVOICES, invoice),
        ):
            invoice.tenant, invoice.number = tenant, number
            invoice.save()
    for made in (
        Invoice(tenant="globex", number=2, title="there"),
        Invoice(tenant="globex", number=1, title="taken"),
        Invoice(tenant="acme", number=1, title="taken"),
    ):
        with (
            pytest.raises(PermissionDenied),
            authorizer.writing(asked(), "invoice:create", INVOICES),
        ):
            made.save()
    assert rows() == stored

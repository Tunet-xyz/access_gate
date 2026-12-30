"""Django models with unusual keys: of several columns, of several parent classes, or made
by the database. Each write must find the rows that Django finds, and no others."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import nullcontext
from typing import Any

import pytest

pytest.importorskip("django")

from django.core.exceptions import PermissionDenied  # noqa: E402
from django.db import connection, models  # noqa: E402
from django.db.models import Func, Value  # noqa: E402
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


MODELS: list[type[models.Model]] = [Page, Asset, Poster, Offer, Auction]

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


def test_an_object_brings_its_other_rows_along() -> None:
    trail, page = Trail(), Page.objects.get()
    authorizer = gate(trail, AuthenticatedPolicy())

    # Named as the page that it is, and stored as the poster that it is, too.
    with authorizer.writing(asked(), "page:update", PAGES, page):
        poster = Poster.objects.get(pk=page.pk)
        poster.path = "/new"
        poster.save()
    assert trail.lines == [(str(page.pk), True, ("path",))]
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        authorizer.writing(asked(), "page:update", PAGES, page),
    ):
        poster.code = "theirs"
        poster.save()
    assert assets() == {"ours": "acme", "theirs": "globex"}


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
    # An offer of its own is one that the page can have, and so is an auction of that.
    for model in (Offer, Auction):
        with authorizer.writing(asked(), "page:update", PAGES, first):
            model(number="1", page_ptr=first, path=f"/{model.__name__}").save()
        assert offers() == {"1": first.pk, "2": second.pk}
        assert Page.objects.get(pk=first.pk).path == f"/{model.__name__}"
        # It is the same page, whatever it is read as.
        for page in (Page.objects.get(pk=first.pk), model.objects.get(pk="1")):
            assert model_resource(page, PAGES).identifier == str(first.pk)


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
    from django.db import transaction

    return transaction.atomic()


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

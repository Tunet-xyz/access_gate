"""Changes in Django REST framework, decided on what the view makes of the object, too."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import nullcontext, suppress
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("django")
rest_framework = pytest.importorskip("rest_framework")

from django.core.exceptions import PermissionDenied  # noqa: E402
from django.core.management.color import no_style  # noqa: E402
from django.db import connection, connections, models, transaction  # noqa: E402
from django.http import Http404  # noqa: E402
from django.test import Client, override_settings  # noqa: E402
from django.test.utils import CaptureQueriesContext  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.functional import SimpleLazyObject  # noqa: E402
from rest_framework import exceptions, serializers  # noqa: E402
from rest_framework.authentication import BaseAuthentication  # noqa: E402
from rest_framework.permissions import AllowAny  # noqa: E402
from rest_framework.renderers import BrowsableAPIRenderer, JSONRenderer  # noqa: E402
from rest_framework.response import Response  # noqa: E402
from rest_framework.test import APIRequestFactory  # noqa: E402
from rest_framework.views import APIView  # noqa: E402
from rest_framework.viewsets import GenericViewSet, ModelViewSet  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    ErrorMode,
    MissEffect,
    OwnerPolicy,
    Resource,
    ResourceAttribute,
    ResourceSchema,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.adapters import _django_writes  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.django_orm import ModelSchema, model_resource, model_schema  # noqa: E402
from access_gate.adapters.drf import (  # noqa: E402
    AccessGatePermission,
    AccessGateViewMixin,
    WriteAction,
    object_action,
    write_action,
)
from access_gate.routes import RouteStatus, django_routes  # noqa: E402

READ, CREATE = "dossier:read", "dossier:create"
UPDATE, DELETE = "dossier:update", "dossier:delete"
DENIED = {"detail": "You do not have permission to perform this action."}
MISSING = {"detail": "Not found."}
ANONYMOUS = {"detail": "Authentication credentials were not provided."}
LOGGER, WRITES_LOGGER = "access_gate.adapters.drf", "access_gate.adapters.django"


class Cabinet(models.Model):
    tenant = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Dossier(models.Model):
    tenant = models.CharField(max_length=20)
    owner = models.IntegerField()
    title = models.CharField(max_length=20, default="")
    cabinet = models.ForeignKey(Cabinet, models.CASCADE, null=True)

    class Meta:
        app_label = "filtering_tests"
        ordering = ["id"]


class Sealed(Dossier):
    """A dossier with a table of its own for the rest."""

    seal = models.CharField(max_length=20, default="")

    class Meta:
        app_label = "filtering_tests"


class Described(Dossier):
    """A dossier that says itself what the policies are to know of it."""

    class Meta:
        app_label = "filtering_tests"
        proxy = True

    def described(self) -> Resource:
        return Resource(
            "dossier", str(self.pk), {"tenant_id": self.tenant, "owner_id": str(self.owner)}
        )


MODELS = (Cabinet, Dossier, Sealed)
DOSSIERS = model_schema(
    Dossier,
    kind="dossier",
    attributes={"tenant_id": "tenant", "owner_id": "owner"},
    text={"owner_id"},
)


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


@pytest.fixture(autouse=True)
def rows() -> Iterator[None]:
    """One of 7 and one of 8 in acme, and one of 7 in globex."""

    Dossier(id=1, tenant="acme", owner=7, title="one").save()
    Dossier(id=2, tenant="acme", owner=8, title="two").save()
    Dossier(id=3, tenant="globex", owner=7, title="three").save()
    with connection.cursor() as cursor:
        # PostgreSQL would give these keys to the next rows, too.
        for statement in connection.ops.sequence_reset_sql(no_style(), MODELS):
            cursor.execute(statement)
    yield
    assert _django_writes._WRITES.get() == ()
    for model in reversed(MODELS):
        model.objects.all().delete()
        model.objects.using("other").delete()


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []
        self.inside: list[bool] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))
        self.inside.append(connection.in_atomic_block)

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


class Named(BaseAuthentication):  # type: ignore[misc]
    def authenticate(self, request: Any) -> tuple[Any, None] | None:
        name = request.META.get("HTTP_X_USER")
        return None if name is None else (SimpleNamespace(pk=name, is_authenticated=True), None)

    def authenticate_header(self, request: Any) -> str:
        return "Test"


def who(request: Any) -> Subject:
    if request.user is None or not request.user.is_authenticated:
        return Subject("", authenticated=False)
    return Subject(request.user.pk, attributes={"tenant_id": "acme"})


# Whoever is in the tenant can read, and only the owner can write.
POLICIES = (
    AuthenticatedPolicy(name="user", actions={"nothing"}),
    TenantBoundaryPolicy(name="tenant"),
    OwnerPolicy(name="owner", actions={UPDATE, CREATE, DELETE}),
    AttributePolicy(
        ResourceAttribute("tenant_id").equals(SubjectAttribute("tenant_id")),
        name="readers",
        actions={READ},
        on_no_match=MissEffect.ABSTAIN,
    ),
)


def authorizer(trail: Trail | None = None, **options: Any) -> DjangoAuthorizer:
    return DjangoAuthorizer(
        AuthorizationEngine(POLICIES, audit_sink=trail), subject_resolver=who, **options
    )


class DossierSerializer(serializers.ModelSerializer):  # type: ignore[misc]
    """Takes whatever a client sends, as many of them do."""

    id = serializers.IntegerField(required=False)

    class Meta:
        model = Dossier
        fields = ["id", "title", "tenant", "owner", "cabinet"]


class Dossiers(AccessGateViewMixin, ModelViewSet):  # type: ignore[misc]
    queryset = Dossier.objects.all()
    serializer_class = DossierSerializer
    authentication_classes = [Named]
    permission_classes = [AccessGatePermission]
    renderer_classes = [JSONRenderer]
    access_gate_authorizer = authorizer()
    access_gate_schema = DOSSIERS
    access_gate_actions: Any = {
        "create": write_action(CREATE),
        "update": write_action(UPDATE),
        "partial_update": write_action(UPDATE),
        "destroy": object_action(DELETE),
        "retrieve": object_action(READ),
        "extra": write_action(UPDATE),
    }

    def extra(self, request: Any, pk: str | None = None) -> Response:
        raise NotImplementedError


COLLECTION = {"post": "create"}
ONE = {
    "get": "retrieve",
    "put": "update",
    "patch": "partial_update",
    "delete": "destroy",
    "post": "extra",
}


def ask(
    method: str,
    view: Any,
    pk: object = None,
    *,
    user: str | None = "7",
    accept: str = "application/json",
    **data: Any,
) -> Any:
    headers = {"HTTP_ACCEPT": accept, **({} if user is None else {"HTTP_X_USER": user})}
    if method != "get":
        headers["format"] = "json"
    request = getattr(APIRequestFactory(), method)("/dossiers", data or None, **headers)
    if isinstance(view, type):
        routes = COLLECTION if pk is None else ONE
        made: Any = view
        view = made.as_view(routes) if issubclass(view, GenericViewSet) else made.as_view()
    return view(request, **({} if pk is None else {"pk": str(pk)})).render()


def traced(view: type = Dossiers, **changes: Any) -> tuple[Any, Trail]:
    trail = Trail()
    options = changes.pop("options", {})
    changes.setdefault("access_gate_authorizer", authorizer(trail, **options))
    made: Any = type(view.__name__, (view,), changes)
    return made, trail


def stored(key: int = 1) -> tuple[str, int, str]:
    return Dossier.objects.values_list("tenant", "owner", "title").get(pk=key)


# -- Changing an object ---------------------------------------------------------


@pytest.mark.parametrize("method", ["put", "patch"])
def test_a_change_of_ones_own_object_is_stored_and_audited_once(method: str) -> None:
    view, trail = traced()

    response = ask(method, view, 1, title="new", tenant="acme", owner=7)

    assert response.status_code == 200, response.data
    assert response.data["title"] == "new" and stored() == ("acme", 7, "new")
    assert trail.lines() == [(UPDATE, "1", "written", None)]
    assert trail.records[0][0].action_attributes["changed"] == ("title",)
    assert dict(trail.records[0][0].context) == {"method": method.upper(), "path": "/dossiers"}


@pytest.mark.parametrize(
    ("change", "policy"), [({"tenant": "globex"}, "tenant"), ({"owner": 8}, "owner")]
)
def test_a_client_that_sends_another_tenant_or_owner_is_refused(
    change: dict[str, Any], policy: str
) -> None:
    view, trail = traced()

    response = ask("patch", view, 1, title="new", **change)

    # The answer is that of any other denial: why is for the audit trail.
    assert (response.status_code, response.data) == (403, DENIED)
    assert response.data["detail"].code == "permission_denied"
    assert stored() == ("acme", 7, "one")
    assert trail.lines() == [(UPDATE, "1", "written", policy)]
    assert trail.inside == [False]


@pytest.mark.parametrize(("key", "policy"), [(2, "owner"), (3, "tenant")])
def test_an_object_of_someone_else_is_refused_as_it_is(key: int, policy: str) -> None:
    before = stored(key)
    view, trail = traced(
        perform_update=lambda *_: pytest.fail("the view went on"),
    )

    response = ask("patch", view, key, tenant="acme", owner=7)

    assert (response.status_code, response.data) == (403, DENIED)
    assert stored(key) == before
    assert trail.lines() == [(UPDATE, str(key), "stored", policy)]
    # Once the transaction is over, or a sink in the same database would lose it.
    assert trail.inside == [False]


def test_whoever_may_not_read_an_object_is_told_that_there_is_none() -> None:
    view, trail = traced(access_gate_hidden_without=READ)

    answers = [ask("patch", view, key, title="new") for key in (3, 4)]
    readable = ask("patch", view, 2, title="new")
    taken = ask("patch", view, 1, owner=8)

    assert [(answer.status_code, answer.data) for answer in answers] == [(404, MISSING)] * 2
    assert [(answer.status_code, answer.data) for answer in (readable, taken)] == [
        (403, DENIED)
    ] * 2
    assert trail.lines() == [
        (UPDATE, "3", "stored", "tenant"),
        (UPDATE, "2", "stored", "owner"),
        (UPDATE, "1", "written", "owner"),
    ]


@pytest.mark.parametrize(("method", "key"), [("patch", 1), ("patch", 99), ("post", None)])
def test_whoever_is_not_signed_in_is_refused_before_anything_is_read(
    method: str, key: int | None
) -> None:
    engine = AuthorizationEngine(
        [AuthenticatedPolicy(name="signed in"), *POLICIES], audit_sink=(trail := Trail())
    )
    view = type(
        "Closed",
        (Dossiers,),
        {
            "access_gate_authorizer": DjangoAuthorizer(engine, subject_resolver=who),
            "create": lambda *_, **__: pytest.fail("the view ran"),
            "partial_update": lambda *_, **__: pytest.fail("the view ran"),
        },
    )

    with CaptureQueriesContext(connection) as queries:
        response = ask(method, view, key, user=None, tenant="acme", owner=7)

    assert (response.status_code, response.data) == (401, ANONYMOUS)
    assert response["WWW-Authenticate"] == "Test" and len(queries) == 0
    action = CREATE if key is None else UPDATE
    assert trail.lines() == [(action, None, None, "signed in")]


def test_data_that_is_not_valid_stores_nothing_and_decides_nothing() -> None:
    view, trail = traced()

    for method, key in (("patch", 1), ("post", None)):
        response = ask(method, view, key, title="x" * 21, tenant="acme", owner=7)
        assert response.status_code == 400 and set(response.data) == {"title"}

    assert stored() == ("acme", 7, "one") and trail.records == []


def test_an_object_that_is_deleted_in_the_meantime() -> None:
    class Late(Dossiers):
        def filter_queryset(self, queryset: Any) -> Any:
            found = list(super().filter_queryset(queryset).filter(pk=1))
            Dossier.objects.filter(pk=1).delete()
            queryset = Dossier.objects.all()
            queryset._result_cache = found
            queryset.get = lambda **_: found[0]
            return queryset

    view, trail = traced(Late)

    response = ask("patch", view, 1, title="new")

    assert response.status_code == 404 and trail.records == []


# -- Creating one ----------------------------------------------------------------


def test_a_new_object_is_decided_as_it_is_stored() -> None:
    view, trail = traced()

    created = ask("post", view, tenant="acme", owner=7, title="new")
    assert created.status_code == 201, created.data
    key = created.data["id"]
    assert stored(key) == ("acme", 7, "new")
    for given in ({"tenant": "globex", "owner": 7}, {"tenant": "acme", "owner": 8}):
        response = ask("post", view, **given)
        assert (response.status_code, response.data) == (403, DENIED)

    assert Dossier.objects.count() == 4
    assert [line[2:] for line in trail.lines()] == [
        ("written", None),
        ("written", "tenant"),
        ("written", "owner"),
    ]


def test_the_key_of_an_object_that_exists_does_not_overwrite_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # objects.create(), as DRF's own serializers have it, would fail for a key that is taken.
    view, trail = traced(
        perform_create=lambda self, serializer: Dossier(**serializer.validated_data).save()
    )

    with caplog.at_level(logging.ERROR, WRITES_LOGGER):
        response = ask("post", view, id=2, tenant="acme", owner=7, title="mine")

    assert (response.status_code, response.data) == (403, DENIED)
    assert stored(2) == ("acme", 8, "two")
    assert trail.lines() == [(CREATE, "2", "written", "access_gate.write")]
    assert "'dossier:create' has changed the Dossier object 2" in caplog.text


# -- Handlers of one's own ----------------------------------------------------------


def handler(code: Any) -> dict[str, Any]:
    """A view whose action runs this."""

    def extra(self: Any, request: Any, pk: str | None = None) -> Response:
        answer = code(self, request)
        return answer if isinstance(answer, Response) else Response({"done": True})

    return {"extra": extra}


def test_an_action_of_ones_own() -> None:
    def rename(self: Any, request: Any) -> None:
        dossier = self.get_object()
        dossier.title, dossier.owner = request.data["title"], request.data["owner"]
        dossier.save()

    view, trail = traced(**handler(rename))

    assert ask("post", view, 1, title="new", owner=7).data == {"done": True}
    assert ask("post", view, 1, title="gone", owner=8).status_code == 403
    assert ask("post", view, 2, title="gone", owner=7).status_code == 403

    assert stored() == ("acme", 7, "new") and stored(2) == ("acme", 8, "two")
    assert trail.lines() == [
        (UPDATE, "1", "written", None),
        (UPDATE, "1", "written", "owner"),
        (UPDATE, "2", "stored", "owner"),
    ]


def saved(**values: Any) -> Any:
    return lambda self, request: Dossier(**values).save()


@pytest.mark.parametrize(
    ("code", "logger", "message"),
    [
        (lambda self, request: None, LOGGER, "without storing an object"),
        # Not named by get_object(), although it is one's own.
        (saved(id=1, tenant="acme", owner=7, title="new"), WRITES_LOGGER, "has changed the"),
        (
            lambda self, request: Dossier.objects.filter(pk=1).update(title="new"),
            WRITES_LOGGER,
            "has changed the",
        ),
        (
            lambda self, request: Dossier.objects.get(pk=1).delete(),
            WRITES_LOGGER,
            "has removed the",
        ),
        (lambda self, request: self.get_object().delete(), WRITES_LOGGER, "has removed the"),
        (
            lambda self, request: (self.get_object(), saved(tenant="acme", owner=7)(self, request)),
            WRITES_LOGGER,
            "has created the",
        ),
    ],
)
def test_what_nobody_decided_is_undone_and_refused_and_logged(
    code: Any, logger: str, message: str, caplog: pytest.LogCaptureFixture
) -> None:
    before = list(Dossier.objects.values())
    view, trail = traced(**handler(code))

    with caplog.at_level(logging.ERROR, "access_gate"):
        response = ask("post", view, 1)

    assert (response.status_code, response.data) == (403, DENIED)
    assert list(Dossier.objects.values()) == before
    [record] = caplog.records
    assert record.name == logger and message in record.getMessage()
    if logger is LOGGER:
        assert "handled 'extra'" in record.getMessage() and trail.records == []
    else:
        assert [line[2:] for line in trail.lines()] == [("written", "access_gate.write")]


def test_a_handler_that_answers_with_an_error_has_answered(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def closed(self: Any, request: Any) -> Response:
        Cabinet.objects.create(tenant="acme")
        return Response({"error": "closed on Sundays"}, status=409)

    view, trail = traced(**handler(closed))

    response = ask("post", view, 1)

    assert (response.status_code, response.data) == (409, {"error": "closed on Sundays"})
    # What it stored besides is as in any other view.
    assert Cabinet.objects.count() == 1
    assert trail.records == [] and caplog.records == []

    def half(self: Any, request: Any) -> Response:
        Dossier.objects.create(tenant="globex", owner=7)
        return closed(self, request)

    view, trail = traced(**handler(half))
    # But no object stays that nobody may store.
    assert ask("post", view, 1).status_code == 403
    assert Dossier.objects.count() == 3 and Cabinet.objects.count() == 1
    assert [line[2:] for line in trail.lines()] == [("written", "tenant")]


def test_a_handler_that_goes_on_after_a_refusal_has_nothing_that_was_decided(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def stubborn(self: Any, request: Any) -> None:
        try:
            self.get_object()
        except exceptions.PermissionDenied:
            Dossier.objects.filter(pk=2).update(title="mine")

    view, trail = traced(**handler(stubborn))

    response = ask("post", view, 2)

    assert (response.status_code, response.data) == (403, DENIED)
    assert stored(2) == ("acme", 8, "two")
    assert trail.lines() == [
        (UPDATE, "2", "written", "access_gate.write"),
        (UPDATE, "2", "stored", "owner"),
    ]
    assert "has changed the Dossier object 2" in caplog.text


def test_an_object_that_was_found_in_what_is_undone_has_to_be_found_again() -> None:
    def twice(self: Any, request: Any) -> None:
        with suppress(ZeroDivisionError), transaction.atomic():
            dossier = self.get_object()
            raise ZeroDivisionError
        if request.data["again"]:
            dossier = self.get_object()
        dossier.title = "new"
        dossier.save()

    view, trail = traced(**handler(twice))

    # Its row is not locked any more, and somebody else can have changed it.
    assert ask("post", view, 1, again=False).status_code == 403 and stored() == ("acme", 7, "one")
    assert ask("post", view, 1, again=True).status_code == 200 and stored() == ("acme", 7, "new")
    assert [line[2:] for line in trail.lines()] == [
        ("written", "access_gate.write"),
        ("written", None),
    ]


@pytest.mark.parametrize("deletes", [True, False])
def test_a_view_deletes_the_object_that_it_has_found(
    deletes: bool, caplog: pytest.LogCaptureFixture
) -> None:
    actions = {"destroy": write_action(DELETE, deletes=deletes)}
    view, trail = traced(access_gate_actions=actions, access_gate_hidden_without=READ)

    assert [ask("delete", view, key).status_code for key in (2, 3, 99)] == [403, 404, 404]
    assert ask("delete", view, 1).status_code == (204 if deletes else 403)

    assert Dossier.objects.filter(pk=1).exists() is not deletes and Dossier.objects.count() > 1
    assert trail.lines() == [
        (DELETE, "2", "stored", "owner"),
        (DELETE, "3", "stored", "tenant"),
        (DELETE, "1", "stored", None)
        if deletes
        else (DELETE, None, "written", "access_gate.write"),
    ]
    assert ("has removed the Dossier object 1" in caplog.text) is not deletes


def test_a_handler_that_sends_bulk_statements(caplog: pytest.LogCaptureFixture) -> None:
    def several(self: Any, request: Any) -> None:
        if request.data["named"]:
            self.get_object()
        Dossier.objects.bulk_create([Dossier(tenant="globex", owner=9) for _ in range(2)])
        Dossier.objects.filter(owner=8).update(title="bulk")

    for allow_bulk, named, refused in (
        (False, True, True),
        (True, False, True),
        (True, True, False),
    ):
        caplog.clear()
        actions = {"extra": write_action(UPDATE, allow_bulk=allow_bulk)}
        view, trail = traced(**handler(several), access_gate_actions=actions)
        if allow_bulk:
            assert ask("post", view, 1, named=named).status_code == (403 if refused else 200)
        else:
            with pytest.raises(RuntimeError, match="writes to 'filtering_tests_dossier'"):
                ask("post", view, 1, named=named)
        assert Dossier.objects.count() == (3 if refused else 5)
        assert stored(2)[2] == ("two" if refused else "bulk")
        assert trail.lines() == ([] if refused else [(UPDATE, "1", "written", None)])
        nothing = "without storing an object that 'dossier:update' could be decided on"
        assert (nothing in caplog.text) is (allow_bulk and refused)


def test_an_object_that_is_named_again_as_the_class_that_it_has() -> None:
    def seal(self: Any, request: Any) -> None:
        sealed = Sealed.objects.get(pk=self.get_object().pk)
        self.check_object_permissions(request, sealed)
        sealed.seal = "red"
        sealed.save()

    def seal_by_the_database(self: Any, request: Any) -> None:
        self.check_object_permissions(request, Sealed.objects.get(pk=self.get_object().pk))
        # Over the connection of the driver, so that only the row tells of it, as with a trigger.
        cursor = connection.connection.cursor()
        cursor.execute("UPDATE filtering_tests_sealed SET seal = 'blue' WHERE dossier_ptr_id = 9")
        cursor.close()

    Sealed(id=9, tenant="acme", owner=7).save()
    for code, color in ((seal, "red"), (seal_by_the_database, "blue")):
        view, trail = traced(**handler(code))
        assert ask("post", view, 9).status_code == 200 and Sealed.objects.get().seal == color
        assert trail.lines() == [(UPDATE, "9", "written", None)]
        assert trail.records[0][0].action_attributes["changed"] == ("seal",)


def test_a_view_that_changes_several_objects() -> None:
    """Each is decided on its own, and nothing remains if one of them may not be stored."""

    def share_out(self: Any, request: Any) -> None:
        for key, owner in request.data["owners"].items():
            dossier = Dossier.objects.get(pk=key)
            self.check_object_permissions(request, dossier)
            if owner is None:
                dossier.delete()
            else:
                Dossier.objects.filter(pk=key).update(owner=owner, title="new")

    before = [*Dossier.objects.values(), {"id": 4, "tenant": "acme", "owner": 7}]
    actions = {"extra": write_action(UPDATE, deletes=True)}
    for owners, refused in (
        ({1: 8, 4: 7}, "1"),
        ({1: 7, 4: 8}, "4"),
        ({1: None, 4: 8}, "4"),
        ({1: 8, 4: None}, "1"),
        ({1: 7, 4: 7}, None),
        ({1: None, 4: None}, None),
    ):
        Dossier.objects.all().delete()
        Dossier.objects.bulk_create([Dossier(**values) for values in before])
        view, trail = traced(**handler(share_out), access_gate_actions=actions)

        assert ask("post", view, 1, owners=owners).status_code == (403 if refused else 200)

        denied = [(UPDATE, refused, "written", "owner")]
        allowed = [
            (UPDATE, str(key), "stored" if owner is None else "written", None)
            for key, owner in owners.items()
        ]
        assert trail.lines() == (denied if refused else allowed), owners
        titles = dict(Dossier.objects.values_list("pk", "title"))
        if refused:
            assert titles == {1: "one", 2: "two", 3: "three", 4: ""}
        else:
            left = {key: "new" for key, owner in owners.items() if owner is not None}
            assert titles == {2: "two", 3: "three", **left}


def test_the_resource_is_made_of_the_class_that_the_schema_describes() -> None:
    def add(self: Any, request: Any) -> None:
        # What a delete leaves of it is a dossier, and a new one.
        Sealed.objects.create(tenant="acme", owner=request.data["owner"]).delete(keep_parents=True)

    def touch(self: Any, request: Any) -> None:
        Dossier.objects.filter(pk=2).update(title="new")

    describing = {
        "queryset": Described.objects.all(),
        "access_gate_schema": model_schema(
            Described, kind="dossier", attributes={"tenant_id": "tenant", "owner_id": "owner"}
        ),
        "get_access_gate_resource": lambda self, obj: obj.described(),
    }
    view, trail = traced(**describing)
    assert ask("patch", view, 1, title="new").status_code == 200
    # The serializer makes a Dossier of it.
    assert ask("post", view, tenant="acme", owner=7).status_code == 201
    for code, data, status, policy in (
        (add, {"owner": 7}, 200, None),
        (add, {"owner": 8}, 403, "owner"),
        (touch, {}, 403, "access_gate.write"),
    ):
        view, trail = traced(**describing, **handler(code))
        assert ask("post", view, 1, **data).status_code == status
        [(_, _, _, denied_by)] = trail.lines()
        assert denied_by == policy
    assert trail.lines()[0][1] == "2"


@pytest.mark.parametrize("nested", [False, True])
def test_the_resource_is_made_of_what_a_new_object_has_become(nested: bool) -> None:
    def seal(self: Any, request: Any) -> None:
        dossier = Dossier.objects.create(tenant="acme", owner=7)
        writing = self.access_gate_authorizer.writing(request, UPDATE, DOSSIERS, dossier)
        with writing if nested else nullcontext():
            Sealed(dossier_ptr=dossier, tenant="acme", owner=7, seal="red").save()

    def resource(self: Any, obj: Any) -> Resource:
        made_of.append((type(obj), getattr(obj, "seal", None)))
        return model_resource(obj, DOSSIERS)

    made_of: list[tuple[type, str | None]] = []
    view, trail = traced(**handler(seal), get_access_gate_resource=resource)

    assert ask("post", view, 1).status_code == 200
    assert made_of == [(Sealed, "red")]
    assert [line[2:] for line in trail.lines()] == [("written", None)] * (1 + nested)


def test_an_audit_sink_that_changes_the_object_after_the_decision() -> None:
    """In the transaction of the view, whose block decides what is stored in the end."""

    class Changing(Trail):
        def __init__(self, **values: Any) -> None:
            super().__init__()
            self.values = values

        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            super().record(request, decision)
            if decision.allowed:
                Dossier.objects.filter(pk=1).update(**self.values)

    written = (UPDATE, "1", "written", None)
    cabinet = Cabinet.objects.create(tenant="acme")
    for values, changed in (
        # Of the title the policies know that it changes, and have allowed that.
        ({"title": "late"}, [("title",)]),
        ({"cabinet": cabinet}, [("title",), ("cabinet", "title")]),
    ):
        trail = Changing(**values)
        view, _ = traced(access_gate_authorizer=authorizer(trail))
        assert ask("patch", view, 1, title="new").status_code == 200
        assert [request.action_attributes["changed"] for request, _ in trail.records] == changed
        assert trail.lines() == [written] * len(changed) and all(trail.inside)
        assert Dossier.objects.filter(pk=1, **values).exists()
        Dossier.objects.filter(pk=1).update(title="late", cabinet=None)

    trail = Changing(tenant="globex")
    view, _ = traced(access_gate_authorizer=authorizer(trail))
    response = ask("patch", view, 1, title="new")
    assert response.status_code == 403 and response.data == DENIED
    assert stored() == ("acme", 7, "late")
    assert trail.lines() == [written, (UPDATE, "1", "written", "tenant")]


def test_an_error_in_the_handler_undoes_it() -> None:
    def broken(self: Any, request: Any) -> None:
        dossier = self.get_object()
        dossier.title = "new"
        dossier.save()
        raise ZeroDivisionError

    view, trail = traced(**handler(broken))

    with pytest.raises(ZeroDivisionError):
        ask("post", view, 1)
    assert stored() == ("acme", 7, "one") and trail.records == []


def test_an_object_of_another_model_is_decided_and_does_not_settle_the_write(
    caplog: pytest.LogCaptureFixture,
) -> None:
    mine = Cabinet.objects.create(tenant="acme")
    theirs = Cabinet.objects.create(tenant="globex")

    class Filed(Dossiers):
        """A new dossier goes to a cabinet of one's own tenant."""

        def get_access_gate_resource(self, obj: Any) -> Resource:
            if isinstance(obj, Dossier):
                return model_resource(obj, DOSSIERS)
            owner = self.request.user.pk
            return Resource("cabinet", str(obj.pk), {"tenant_id": obj.tenant, "owner_id": owner})

        def perform_create(self, serializer: Any) -> None:
            self.check_object_permissions(self.request, serializer.validated_data["cabinet"])
            if self.request.data["title"] != "none":
                serializer.save()

    view, trail = traced(Filed)

    for cabinet, title, status in (
        (mine, "new", 201),
        (theirs, "new", 403),
        (mine, "none", 403),
    ):
        data = {"tenant": "acme", "owner": 7, "cabinet": cabinet.pk, "title": title}
        caplog.clear()
        assert ask("post", view, **data).status_code == status
        assert ("without storing an object" in caplog.text) is (title == "none")
    assert Dossier.objects.count() == 4
    kinds = [request.resource and request.resource.kind for request, _ in trail.records]
    assert kinds == ["cabinet", "dossier", "cabinet", "cabinet"]
    assert [line[2:] for line in trail.lines()] == [
        (None, None),
        ("written", None),
        (None, "tenant"),
        (None, None),
    ]


def test_the_resource_that_the_view_makes_is_what_both_states_are_decided_on() -> None:
    class Upper(Dossiers):
        def get_access_gate_resource(self, obj: Any) -> Resource:
            return Resource(
                "dossier", f"no. {obj.pk}", {"tenant_id": obj.tenant.lower(), "owner_id": "7"}
            )

    view, trail = traced(Upper)

    assert ask("patch", view, 2, tenant="ACME").status_code == 200
    assert ask("patch", view, 2, tenant="GLOBEX").status_code == 403
    assert ask("post", view, tenant="ACME", owner=8).status_code == 201
    assert [line[1:] for line in trail.lines()[:2]] == [
        ("no. 2", "written", None),
        ("no. 2", "written", "tenant"),
    ]


@pytest.mark.parametrize("mode", [ErrorMode.RAISE, ErrorMode.DENY])
@pytest.mark.parametrize(("answer", "status"), [(Http404, 404), (PermissionDenied, 403)])
def test_a_view_that_answers_instead_of_returning_a_resource(
    answer: type[Exception], status: int, mode: ErrorMode
) -> None:
    def resource(self: Any, obj: Any) -> Resource:
        if obj.title == "hidden":
            raise answer()
        return model_resource(obj, DOSSIERS)

    options = {"resolver_error_mode": mode}
    view, trail = traced(get_access_gate_resource=resource, options=options)
    Dossier(id=5, tenant="acme", owner=7, title="hidden").save()

    # As it is stored, and as it would be.
    assert ask("patch", view, 5, title="seen").status_code == status
    assert ask("patch", view, 1, title="hidden").status_code == status
    assert stored(5) == ("acme", 7, "hidden") and stored() == ("acme", 7, "one")
    assert trail.records == []


@pytest.mark.parametrize("answer", [None, {"tenant_id": "acme"}])
def test_a_view_that_returns_no_resource(answer: object) -> None:
    changes = {"get_access_gate_resource": lambda self, obj: answer}
    view, _ = traced(**changes)
    for method, key in (("patch", 1), ("post", None)):
        with pytest.raises(TypeError, match="must be a Resource"):
            ask(method, view, key, tenant="acme", owner=7)
    view, trail = traced(**changes, options={"resolver_error_mode": ErrorMode.DENY})
    for method, key in (("patch", 1), ("post", None)):
        response = ask(method, view, key, tenant="acme", owner=7)
        assert (response.status_code, response.data) == (403, DENIED)

    assert Dossier.objects.count() == 3 and stored() == ("acme", 7, "one")
    assert [decision.policy for _, decision in trail.records] == ["access_gate.resolver"] * 2


# -- Other ways to ask ---------------------------------------------------------------


def test_an_object_in_a_wrapper_such_as_the_user_of_a_request() -> None:
    class Mine(Dossiers):
        def get_object(self) -> Any:
            mine: Any = SimpleLazyObject(lambda: Dossier.objects.get(pk=self.kwargs["pk"]))
            self.check_object_permissions(self.request, mine)
            return mine

    view, trail = traced(Mine)

    assert ask("patch", view, 1, title="new").status_code == 200
    assert ask("patch", view, 1, owner=8).status_code == 403
    assert ask("patch", view, 2, owner=7).status_code == 403
    assert stored() == ("acme", 7, "new") and stored(2) == ("acme", 8, "two")
    assert [line[2:] for line in trail.lines()] == [
        ("written", None),
        ("written", "owner"),
        ("stored", "owner"),
    ]


def test_a_plain_view() -> None:
    class Titles(AccessGateViewMixin, APIView):  # type: ignore[misc]
        authentication_classes = [Named]
        permission_classes = [AccessGatePermission]
        renderer_classes = [JSONRenderer]
        access_gate_authorizer = authorizer()
        access_gate_schema = DOSSIERS
        access_gate_actions: Any = {"patch": write_action(UPDATE), "post": write_action(CREATE)}

        def patch(self, request: Any, pk: str) -> Response:
            dossier = Dossier.objects.get(pk=pk)
            self.check_object_permissions(request, dossier)
            for name, value in request.data.items():
                setattr(dossier, name, value)
            dossier.save()
            return Response({"title": dossier.title})

        def post(self, request: Any) -> Response:
            return Response({"id": Dossier.objects.create(**request.data).pk})

    view, trail = traced(Titles)

    assert ask("patch", view, 1, title="new").data == {"title": "new"}
    assert ask("patch", view, 1, owner=8).status_code == 403
    assert ask("patch", view, 2, owner=7).status_code == 403
    assert ask("post", view, tenant="acme", owner=7).status_code == 200
    assert ask("post", view, tenant="acme", owner=8).status_code == 403
    assert ask("put", view, 1, title="new").status_code == 403
    assert stored() == ("acme", 7, "new") and Dossier.objects.count() == 4
    assert [line[3] for line in trail.lines()] == [None, "owner", "owner", None, "owner"]


def browsable() -> Any:
    """The settings that the pages of the browsable API need."""

    templates = {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [Path(rest_framework.__file__).parent / "templates"],
        "OPTIONS": {"libraries": {"rest_framework": "rest_framework.templatetags.rest_framework"}},
    }
    return override_settings(TEMPLATES=[templates], STATIC_URL="/static/", ROOT_URLCONF=__name__)


def test_the_forms_of_the_browsable_api_are_for_what_may_be_changed() -> None:
    view, trail = traced(renderer_classes=[JSONRenderer, BrowsableAPIRenderer])

    with browsable(), CaptureQueriesContext(connection) as queries:
        pages = {key: ask("get", view, key, accept="text/html") for key in (1, 2)}
        assert not any("FOR UPDATE" in query["sql"] for query in queries)
        asked = {line for line in trail.lines() if line[0] == UPDATE}
        # A change answers with a page, too, whose forms are asked for when it is over.
        changed = ask("patch", view, 1, accept="text/html", title="renamed")
        refused = ask("patch", view, 1, accept="text/html", title="taken", owner=8)

    assert [page.status_code for page in pages.values()] == [200, 200]
    assert {key: b"</textarea>" in page.content for key, page in pages.items()} == {
        1: True,
        2: False,
    }
    assert asked == {(UPDATE, "1", "stored", None), (UPDATE, "2", "stored", "owner")}
    assert (changed.status_code, refused.status_code) == (200, 403)
    assert b"renamed" in changed.content and b"taken" not in refused.content
    assert stored() == ("acme", 7, "renamed")


def test_there_is_no_form_for_an_object_that_cannot_be_decided() -> None:
    def resource(self: Any, obj: Any) -> Any:
        return model_resource(obj, DOSSIERS) if self.action == "retrieve" else None

    view, trail = traced(
        renderer_classes=[JSONRenderer, BrowsableAPIRenderer],
        get_access_gate_resource=resource,
        options={"resolver_error_mode": ErrorMode.DENY},
    )

    with browsable():
        page = ask("get", view, 1, accept="text/html")
    assert page.status_code == 200 and b"</textarea>" not in page.content
    denied = {line for line in trail.lines() if line[0] == UPDATE}
    assert denied == {(UPDATE, None, None, "access_gate.resolver")}


def test_an_object_that_is_asked_about_when_the_write_is_over() -> None:
    class Linked(Dossiers):
        """Says for each object whether it can be changed, as a page with links does."""

        def finalize_response(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            response = super().finalize_response(request, *args, **kwargs)
            allowed = AccessGatePermission().has_object_permission
            response.data = {
                found.pk: allowed(self.request, self, found) for found in Dossier.objects.all()
            }
            return response

    view, trail = traced(Linked)

    assert ask("patch", view, 1, title="new").data == {1: True, 2: False, 3: False}
    assert trail.lines() == [
        (UPDATE, "1", "written", None),
        (UPDATE, "1", "stored", None),
        (UPDATE, "2", "stored", "owner"),
        (UPDATE, "3", "stored", "tenant"),
    ]


def test_an_object_that_is_asked_about_without_a_request_for_a_write() -> None:
    """As a consumer of a channel or a command does it that has a view and no answer to give."""

    trail = Trail()
    made: Any = traced(access_gate_authorizer=authorizer(trail))[0]
    answers = []
    for user in ("7", None):
        view = made()
        headers = {} if user is None else {"HTTP_X_USER": user}
        view.setup(APIRequestFactory().patch("/dossiers", **headers))
        view.action_map, view.action = {"patch": "partial_update"}, "partial_update"
        request = view.initialize_request(view.request)
        answers += [
            AccessGatePermission().has_object_permission(request, view, dossier)
            for dossier in Dossier.objects.all()
        ]
    assert answers == [True, False, False, False, False, False]
    # Whoever is refused whatever there is has not been asked about for one of them.
    assert trail.lines()[:3] == [
        (UPDATE, "1", "stored", None),
        (UPDATE, "2", "stored", "owner"),
        (UPDATE, "3", "stored", "tenant"),
    ]
    assert {line[1:3] for line in trail.lines()[3:]} == {(None, None)}


def test_an_object_that_the_view_asks_about_again() -> None:
    def there_and_back(self: Any, request: Any) -> None:
        dossier = self.get_object()
        for owner in (8, 7):
            dossier.owner, dossier.title = owner, "new"
            dossier.save()
            # It was decided as it was before the write, and will be as it is then.
            self.get_object()

    def created(self: Any, request: Any) -> None:
        dossier = Dossier.objects.create(tenant="acme", owner=request.data["owner"])
        self.check_object_permissions(request, dossier)

    view, trail = traced(**handler(there_and_back))
    assert ask("post", view, 1).status_code == 200 and stored() == ("acme", 7, "new")
    assert trail.lines() == [(UPDATE, "1", "written", None)]
    assert trail.records[0][0].action_attributes["changed"] == ("title",)

    view, trail = traced(**handler(created))
    assert ask("post", view, 1, owner=7).status_code == 200
    assert ask("post", view, 1, owner=8).status_code == 403
    assert Dossier.objects.count() == 4
    assert [line[2:] for line in trail.lines()] == [("written", None), ("written", "owner")]


def test_a_write_inside_of_a_view_is_refused_like_any_other() -> None:
    class Copies(Dossiers):
        access_gate_actions: Any = {"extra": object_action(READ)}

        def extra(self, request: Any, pk: str | None = None) -> Response:
            found = self.get_object()
            with self.access_gate_authorizer.writing(request, CREATE, DOSSIERS):
                copy = Dossier.objects.create(
                    tenant=found.tenant, owner=request.data["owner"], title=found.title
                )
            return Response({"id": copy.pk})

    view, trail = traced(Copies)

    assert ask("post", view, 2, owner=7).status_code == 200
    response = ask("post", view, 2, owner=8)
    assert (response.status_code, response.data) == (403, DENIED)
    assert Dossier.objects.count() == 4
    assert [line[2:] for line in trail.lines()] == [
        (None, None),
        ("written", None),
        (None, None),
        ("written", "owner"),
    ]


class Refusing(AccessGateViewMixin, APIView):  # type: ignore[misc]
    authentication_classes = [Named]
    permission_classes = [AllowAny]
    renderer_classes = [JSONRenderer]

    def get(self, request: Any) -> Response:
        raise AuthorizationDenied(Decision.deny("The dossier is secret.", policy="secrecy"))


def test_an_application_that_enforces_a_decision_itself() -> None:
    class Quiet(Refusing):
        def permission_denied(self, *args: Any, **options: Any) -> None:
            """Leaves it to the caller."""

    signed_in = ask("get", Refusing)
    assert (signed_in.status_code, signed_in.data) == (403, DENIED)
    nobody = ask("get", Refusing, user=None)
    assert (nobody.status_code, nobody.data) == (401, ANONYMOUS)
    # The reason of the policy does not get out this way, either.
    quiet = ask("get", Quiet)
    assert (quiet.status_code, quiet.data) == (403, DENIED)


# -- Several databases and transactions --------------------------------------------------


def test_the_database_that_the_view_names() -> None:
    other = connections["other"]

    class Elsewhere(Dossiers):
        queryset = Dossier.objects.using("other")
        access_gate_actions: Any = {
            "create": write_action(CREATE, using="other"),
            "partial_update": write_action(UPDATE, using="other"),
        }

        def perform_create(self, serializer: Any) -> None:
            assert other.in_atomic_block and not connection.in_atomic_block
            Dossier.objects.using("other").create(**serializer.validated_data)

    Dossier(id=9, tenant="acme", owner=7).save(using="other")
    view, trail = traced(Elsewhere)

    assert ask("patch", view, 9, title="new").status_code == 200
    assert ask("patch", view, 9, owner=8).status_code == 403
    assert ask("post", view, tenant="globex", owner=7).status_code == 403
    found = Dossier.objects.using("other").values_list("id", "owner", "title")
    assert list(found) == [(9, 7, "new")]
    assert [line[3] for line in trail.lines()] == [None, "owner", "tenant"]


def test_a_view_that_does_not_name_the_database_of_its_objects() -> None:
    class Elsewhere(Dossiers):
        queryset = Dossier.objects.using("other")

    Dossier(id=1, tenant="acme", owner=7, title="there").save(using="other")

    with pytest.raises(ValueError, match="to the database 'other'.*is on 'default'.*using="):
        ask("patch", Elsewhere, 1, title="new")
    assert stored() == ("acme", 7, "one")
    assert Dossier.objects.using("other").get(pk=1).title == "there"


def test_a_request_that_is_a_transaction_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(connection.settings_dict, "ATOMIC_REQUESTS", True)
    view, trail = traced()

    with transaction.atomic():
        Cabinet.objects.create(tenant="acme")
        assert ask("patch", view, 1, owner=8).status_code == 403
        # As for any other error, DRF has the request undone as a whole.
        assert transaction.get_rollback()

    assert Cabinet.objects.count() == 0 and stored() == ("acme", 7, "one")
    with transaction.atomic():
        assert ask("patch", view, 1, title="new").status_code == 200
        assert not transaction.get_rollback()
    assert stored() == ("acme", 7, "new")
    assert [line[3] for line in trail.lines()] == ["owner", None]


# -- Mistakes ---------------------------------------------------------------------------


@pytest.mark.parametrize("schema", [None, ResourceSchema("dossier", {}), ModelSchema("x", {})])
def test_a_write_action_needs_the_schema_of_a_model(
    schema: object, caplog: pytest.LogCaptureFixture
) -> None:
    view, trail = traced(access_gate_schema=schema)

    response = ask("post", view, tenant="acme", owner=7)

    assert (response.status_code, response.data) == (403, DENIED)
    assert caplog.messages == [
        "Dossiers has a write action but no access_gate_schema, as model_schema() returns one; "
        "the request is denied."
    ]
    assert trail.records == [] and Dossier.objects.count() == 3


def test_a_write_action_needs_the_mixin(caplog: pytest.LogCaptureFixture) -> None:
    class Bare(ModelViewSet):  # type: ignore[misc]
        queryset = Dossier.objects.all()
        serializer_class = DossierSerializer
        authentication_classes = [Named]
        permission_classes = [AccessGatePermission]
        renderer_classes = [JSONRenderer]
        access_gate_authorizer = authorizer()
        access_gate_schema = DOSSIERS
        access_gate_actions = {"create": write_action(CREATE)}

    assert ask("post", Bare, tenant="acme", owner=7).status_code == 403
    assert Dossier.objects.count() == 3
    assert caplog.messages == [
        "Bare has a write action but does not use AccessGateViewMixin; the request is denied."
    ]


def test_a_view_that_forgets_the_permission(caplog: pytest.LogCaptureFixture) -> None:
    view, _ = traced(permission_classes=[AllowAny])

    assert ask("post", view, tenant="acme", owner=7).status_code == 403
    assert Dossier.objects.count() == 3
    assert "AccessGatePermission did not decide it" in caplog.text


@pytest.mark.parametrize("wrong", ["", None, 5, write_action("x")])
def test_an_action_that_is_none(wrong: Any) -> None:
    with pytest.raises(TypeError, match="write_action requires a non-empty action string"):
        write_action(wrong)
    assert write_action("x") == WriteAction("x", None, False, False) == WriteAction("x")
    assert write_action("x", deletes=True, allow_bulk=True) == WriteAction("x", None, True, True)


# -- The route audit ----------------------------------------------------------------------


class Audited(Dossiers):
    """For the URL configuration below."""


class Importing(Dossiers):
    access_gate_actions = {"partial_update": write_action(UPDATE, allow_bulk=True)}


class SealedSerializer(DossierSerializer):
    class Meta:
        model = Sealed
        fields = ["id", "title", "tenant", "owner", "seal"]


class AllSealed(Dossiers):
    queryset = Sealed.objects.all()
    serializer_class = SealedSerializer


# As a package has it that brings views of its own.
PACKAGE: dict[str, Any] = {"__name__": "package.views"}
exec(
    compile(
        "def perform_create(self, serializer):\n    serializer.save()",
        "/venv/lib/python3/site-packages/package/views.py",
        "exec",
    ),
    PACKAGE,
)


class AllSealedOfPackage(AllSealed):
    perform_create = PACKAGE["perform_create"]


urlpatterns = [
    path("dossiers/<pk>", Audited.as_view({"patch": "partial_update"})),
    path("imports/<pk>", Importing.as_view({"patch": "partial_update"})),
    path("sealed", AllSealed.as_view({"post": "create"})),
    path("package", AllSealedOfPackage.as_view({"post": "create"})),
]


@override_settings(ROOT_URLCONF=__name__)
@pytest.mark.parametrize(
    ("url", "place"),
    [("/sealed", ""), ("/package", "/venv/lib/python3/site-packages/package/views.py:2")],
)
def test_a_client_that_gives_a_new_object_the_key_of_another(
    url: str, place: str, caplog: pytest.LogCaptureFixture
) -> None:
    """No line of the application has handled it, so the log cannot name one."""

    def send(key: int) -> Any:
        data = {"id": key, "tenant": "acme", "owner": 7, "title": "mine", "seal": "red"}
        return Client(headers={"X-User": "7"}).post(url, data, content_type="application/json")

    theirs = stored(3)
    refused = send(3)

    assert (refused.status_code, refused.json()) == (403, DENIED)
    assert stored(3) == theirs and not Sealed.objects.exists()
    [told] = [record.getMessage() for record in caplog.records if record.name == WRITES_LOGGER]
    assert "'dossier:create' has overwritten the Sealed object 3" in told
    assert told.partition("It was at ")[2] == (place and f"{place}.")
    assert send(9).status_code == 201 and Sealed.objects.get().pk == 9


def test_the_route_audit_says_what_a_write_action_is() -> None:
    routes = [found for found in django_routes(__name__).routes if "PATCH" in found.methods]

    assert [(route.status, route.actions) for route in routes] == [
        (RouteStatus.GUARDED, (UPDATE,))
    ] * 2
    assert {route.path: route.note for route in routes} == {
        "/dossiers/<pk>": "decided on what it stores, too",
        "/imports/<pk>": (
            "decided on what it stores, too, but nobody decides what its bulk statements change"
        ),
    }

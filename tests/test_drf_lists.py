"""Lists in Django REST framework, and objects that a caller may not know of."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from contextlib import nullcontext
from enum import Enum
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("django")
rest_framework = pytest.importorskip("rest_framework")

from django.db import connection, models  # noqa: E402
from django.http import Http404  # noqa: E402
from django.shortcuts import get_object_or_404  # noqa: E402
from django.test import override_settings  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.decorators import method_decorator  # noqa: E402
from django.views.decorators.cache import cache_page  # noqa: E402
from rest_framework import exceptions, mixins, serializers  # noqa: E402
from rest_framework.authentication import BaseAuthentication  # noqa: E402
from rest_framework.filters import BaseFilterBackend  # noqa: E402
from rest_framework.pagination import PageNumberPagination  # noqa: E402
from rest_framework.permissions import AllowAny  # noqa: E402
from rest_framework.renderers import BrowsableAPIRenderer, JSONRenderer  # noqa: E402
from rest_framework.response import Response  # noqa: E402
from rest_framework.test import APIRequestFactory  # noqa: E402
from rest_framework.views import APIView  # noqa: E402
from rest_framework.viewsets import GenericViewSet, ModelViewSet  # noqa: E402

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    ErrorMode,
    FilterNotSupported,
    FunctionPolicy,
    MissEffect,
    OwnerPolicy,
    Resource,
    ResourceAttribute,
    ResourceSchema,
    RolePolicy,
    Subject,
    SubjectAttribute,
)
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.django_orm import model_schema  # noqa: E402
from access_gate.adapters.drf import (  # noqa: E402
    AccessGatePermission,
    AccessGateViewMixin,
    FilteredAction,
    filtered_action,
    object_action,
)
from access_gate.routes import RouteStatus, django_routes  # noqa: E402

READ, WRITE, DELETE = "note:read", "note:write", "note:delete"
DENIED = {"detail": "You do not have permission to perform this action."}
MISSING = {"detail": "Not found."}
ADAPTER_LOGGER = "access_gate.adapters.drf"


class Jotting(models.Model):
    title = models.CharField(max_length=20)
    author = models.IntegerField()
    team = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"
        ordering = ["id"]


NOTES = model_schema(
    Jotting,
    kind="note",
    attributes={"owner_id": "author", "team": "team", "title": "title"},
    text={"owner_id"},
)


@pytest.fixture(scope="module", autouse=True)
def notes(request: pytest.FixtureRequest) -> Iterator[None]:
    blocked = request.config.pluginmanager.hasplugin("django")
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        with connection.schema_editor() as editor:
            editor.create_model(Jotting)
        Jotting.objects.bulk_create(
            [
                Jotting(id=1, title="mine", author=7, team="red"),
                Jotting(id=2, title="of my team", author=8, team="blue"),
                Jotting(id=3, title="of others", author=8, team="green"),
                Jotting(id=4, title="mine too", author=7, team="blue"),
            ]
        )
        yield
        with connection.schema_editor() as editor:
            editor.delete_model(Jotting)


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))

    def of(self) -> list[tuple[str, str | None, str | None]]:
        """Each audited decision: the action, the resource's identifier and the policy."""

        return [
            (
                request.action,
                request.resource and request.resource.identifier,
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


PEOPLE = {
    # The author of two notes, in the team of two; the second is in both.
    "7": Subject("7", roles=frozenset({"member"}), attributes={"team": "blue"}),
    # In a team that has no notes.
    "9": Subject("9", roles=frozenset({"member"}), attributes={"team": "pink"}),
    # Of no team.
    "5": Subject("5", roles=frozenset({"member"})),
}


def who(request: Any) -> Subject:
    return PEOPLE.get(request.user.pk, Subject("", authenticated=False))


READERS = AttributePolicy(
    ResourceAttribute("team").equals(SubjectAttribute("team")),
    name="team",
    actions={READ},
    on_no_match=MissEffect.ABSTAIN,
)
AUTHORS = OwnerPolicy(actions={READ, WRITE, DELETE}, on_miss=MissEffect.ABSTAIN, name="author")
MEMBERS = RolePolicy({"member"}, actions={"note:create", "note:archive"}, name="member")


def authorizer(trail: Trail | None = None, *extra: Any, **options: Any) -> DjangoAuthorizer:
    return DjangoAuthorizer(
        AuthorizationEngine([READERS, AUTHORS, MEMBERS, *extra], audit_sink=trail),
        subject_resolver=who,
        **options,
    )


class NoteSerializer(serializers.ModelSerializer):  # type: ignore[misc]
    class Meta:
        model = Jotting
        fields = ["id", "title"]


class Pages(PageNumberPagination):  # type: ignore[misc]
    page_size = 2


class Notes(AccessGateViewMixin, ModelViewSet):  # type: ignore[misc]
    queryset = Jotting.objects.all()
    serializer_class = NoteSerializer
    authentication_classes = [Named]
    permission_classes = [AccessGatePermission]
    renderer_classes = [JSONRenderer]
    access_gate_authorizer = authorizer()
    access_gate_schema = NOTES
    access_gate_actions = {
        "list": filtered_action(READ),
        "retrieve": object_action(READ),
        "update": object_action(WRITE),
        "destroy": object_action(DELETE),
        "archive": "note:archive",
    }

    def archive(self, request: Any, pk: str) -> Response:
        return Response({"archived": self.get_object().pk})


ROUTES = {
    "get": "retrieve",
    "put": "update",
    "delete": "destroy",
    "post": "archive",
}


def ask(
    method: str,
    view: Any,
    pk: object = None,
    *,
    user: str | None = "7",
    accept: str = "application/json",
    **given: Any,
) -> Any:
    headers = {"HTTP_ACCEPT": accept, **({} if user is None else {"HTTP_X_USER": user})}
    request = getattr(APIRequestFactory(), method)("/notes", given or None, **headers)
    if isinstance(view, type) and issubclass(view, GenericViewSet):
        view = view.as_view({"get": "list"} if pk is None else ROUTES)
    return view(request, **({} if pk is None else {"pk": str(pk)})).render()


def titles(response: Any) -> list[str]:
    assert response.status_code == 200, response.data
    return [note["title"] for note in response.data]


def with_trail(view: type, *extra: Any, **options: Any) -> tuple[type, Trail]:
    trail = Trail()
    return (
        type(
            view.__name__,
            (view,),
            {"access_gate_authorizer": authorizer(trail, *extra, **options)},
        ),
        trail,
    )


# == lists ===================================================================


def test_a_list_has_the_rows_that_the_policies_allow() -> None:
    view, trail = with_trail(Notes)

    assert titles(ask("get", view)) == ["mine", "of my team", "mine too"]

    [(request, decision)] = trail.records
    assert (request.subject, request.action) == (PEOPLE["7"], READ)
    assert request.resource == Resource("note")
    assert dict(request.context) == {"method": "GET", "path": "/notes"}
    assert (decision.policy, dict(decision.metadata)) == (
        "access_gate.filter",
        {"rows": "some"},
    )


def test_a_member_of_a_team_without_notes_gets_an_empty_list() -> None:
    assert titles(ask("get", Notes, user="9")) == []


def test_whoever_is_not_signed_in_is_refused_and_not_told_why() -> None:
    view, trail = with_trail(Notes)

    response = ask("get", view, user=None)

    assert response.status_code == 401
    assert response["WWW-Authenticate"] == "Test"
    assert response.data["detail"].code == "not_authenticated"
    assert trail.of() == [(READ, None, "team")]


def test_a_refused_list_never_runs_the_handler() -> None:
    suspended = AttributePolicy(
        SubjectAttribute("team").equals("blue"),
        name="suspended",
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
        on_indeterminate=MissEffect.ABSTAIN,
    )
    view, trail = with_trail(Notes, suspended)
    view.list = lambda *args, **kwargs: pytest.fail("the view ran")  # type: ignore[attr-defined]

    response = ask("get", view)

    assert (response.status_code, response.data) == (403, DENIED)
    assert trail.of() == [(READ, None, "suspended")]


def test_pages_and_their_count_are_of_the_allowed_rows() -> None:
    class Paged(Notes):
        pagination_class = Pages

    response = ask("get", Paged, page="2")

    assert response.status_code == 200
    assert response.data["count"] == 3
    assert [note["title"] for note in response.data["results"]] == ["mine too"]
    # There are four rows, and no trace of the fourth.
    beyond = ask("get", Paged, page="3")
    assert (beyond.status_code, beyond.data) == (404, {"detail": "Invalid page."})


def test_the_views_own_filters_get_what_is_left() -> None:
    seen: list[int] = []

    class Titled(BaseFilterBackend):  # type: ignore[misc]
        def filter_queryset(self, request: Any, queryset: Any, view: Any) -> Any:
            seen.append(queryset.count())
            return queryset.filter(title__contains=request.query_params["title"])

    class Searched(Notes):
        filter_backends = [Titled]

    assert titles(ask("get", Searched, title="mine")) == ["mine", "mine too"]
    assert seen == [3]


def test_head_is_the_list() -> None:
    view, trail = with_trail(Notes)

    assert titles(ask("head", view)) == ["mine", "of my team", "mine too"]
    assert trail.of() == [(READ, None, None)]


def test_a_plain_view_filters_through_the_mixin() -> None:
    class Titles(AccessGateViewMixin, APIView):  # type: ignore[misc]
        authentication_classes = [Named]
        permission_classes = [AccessGatePermission]
        renderer_classes = [JSONRenderer]
        access_gate_authorizer = authorizer()
        access_gate_schema = NOTES
        access_gate_actions = {"get": filtered_action(READ)}

        def get(self, request: Any) -> Response:
            notes = self.filter_queryset(Jotting.objects.all())
            return Response(NoteSerializer(notes, many=True).data)

    assert titles(ask("get", Titles.as_view())) == ["mine", "of my team", "mine too"]
    assert ask("get", Titles.as_view(), user=None).status_code == 401


def test_a_list_of_another_model_is_no_list_of_this_schema() -> None:
    from django.contrib.contenttypes.models import ContentType

    class Wrong(Notes):
        queryset = ContentType.objects.all()

    with pytest.raises(TypeError, match="Jotting"):
        ask("get", Wrong)


def test_one_row_of_a_filtered_action_is_found_among_the_allowed_ones() -> None:
    class Peek(Notes):
        access_gate_actions = {"retrieve": filtered_action(READ)}

    view, trail = with_trail(Peek)

    assert ask("get", view, 2).data == {"id": 2, "title": "of my team"}
    assert trail.of() == [(READ, None, None), (READ, "2", None)]
    assert ask("get", view, 3).status_code == 404


def test_the_options_of_a_filtered_action_reach_the_engine() -> None:
    def hours(request: AuthorizationRequest) -> Decision | None:
        late = request.subject.identifier == "9"
        return Decision.deny("Closed.", policy="hours") if late else None

    office = FunctionPolicy("hours", hours)

    class Hours(Notes):
        access_gate_actions = {"list": filtered_action(READ, resource_independent={"hours"})}

    view, trail = with_trail(Hours, office)
    assert len(titles(ask("get", view))) == 3
    assert ask("get", view, user="9").status_code == 403
    assert trail.of() == [(READ, None, None), (READ, None, "hours")]

    # Without naming the policy, or with fewer values than the list needs.
    unnamed, trail = with_trail(Notes, office)
    with pytest.raises(FilterNotSupported, match="hours"):
        ask("get", unnamed)
    listed = AttributePolicy(
        ResourceAttribute("title").is_in(["a", "b", "c"]),
        name="listed",
        on_no_match=MissEffect.ABSTAIN,
    )

    class Few(Notes):
        access_gate_actions = {"list": filtered_action(READ, max_in_values=2)}

    few, trail = with_trail(Few, listed)
    with pytest.raises(FilterNotSupported, match="listed"):
        ask("get", few)
    assert trail.records == []


def test_filtered_action_checks_its_arguments() -> None:
    entry = filtered_action(READ, resource_independent={"hours"}, max_in_values=5)

    assert entry == FilteredAction(READ, {"hours"}, 5)
    for wrong in ("", None, 5):
        with pytest.raises(TypeError, match="non-empty action string"):
            filtered_action(wrong)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="collection of policy names"):
        filtered_action(READ, resource_independent="hours")
    with pytest.raises(ValueError, match="max_in_values"):
        filtered_action(READ, max_in_values=0)


@pytest.mark.parametrize("mode", [ErrorMode.DENY, ErrorMode.RAISE])
def test_a_failing_resolver_follows_the_error_mode_of_the_authorizer(mode: ErrorMode) -> None:
    def broken(request: Any) -> dict[str, object]:
        raise ConnectionError("no answer")

    view, trail = with_trail(Notes, context_resolver=broken, resolver_error_mode=mode)

    if mode is ErrorMode.RAISE:
        with pytest.raises(ConnectionError):
            ask("get", view)
        assert trail.records == []
        return
    assert ask("get", view).status_code == 403
    [(request, decision)] = trail.records
    assert (request.action, request.resource) == (READ, Resource("note"))
    assert not decision.allowed


# == mistakes ================================================================


def test_an_answer_without_the_filter_is_refused(caplog: pytest.LogCaptureFixture) -> None:
    class Leaky(Notes):
        def list(self, request: Any) -> Response:
            return Response(NoteSerializer(self.get_queryset(), many=True).data)

    with caplog.at_level(logging.ERROR, logger=ADAPTER_LOGGER):
        response = ask("get", Leaky)

    assert (response.status_code, response.data) == (403, DENIED)
    [message] = caplog.messages
    assert message == (
        "Leaky handled 'list' without the filter for 'note:read', so the response was replaced "
        "with 403. Answer with what filter_queryset() returns."
    )


def test_a_filter_of_ones_own_that_replaces_the_mixins_is_noticed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Replaced(Notes):
        def filter_queryset(self, queryset: Any) -> Any:
            return queryset.filter(title__contains="i")

    assert ask("get", Replaced).status_code == 403
    assert "without the filter for 'note:read'" in caplog.text


def test_a_cached_list_is_not_given_to_the_next_caller(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Nor to the same one: nothing says for whom it was made."""

    from django.core.cache import cache

    class Cached(Notes):
        @method_decorator(cache_page(60))
        def list(self, request: Any) -> Response:
            return super().list(request)

    cache.clear()
    assert titles(ask("get", Cached)) == ["mine", "of my team", "mine too"]
    assert caplog.messages == []

    for user in ("8", "7"):
        assert ask("get", Cached, user=user).status_code == 403
    assert "Cached handled 'list' without the filter for 'note:read'" in caplog.messages[0]
    cache.clear()


@pytest.mark.parametrize("status", [400, 418, 503])
def test_an_error_of_the_view_stays_the_answer(
    status: int, caplog: pytest.LogCaptureFixture
) -> None:
    class Teapot(Notes):
        def list(self, request: Any) -> Response:
            return Response({"detail": "short and stout"}, status=status)

    assert ask("get", Teapot).status_code == status
    assert caplog.messages == []


@pytest.mark.parametrize("status", [200, 204, 304, 399])
def test_any_other_answer_needs_the_filter(status: int) -> None:
    class Leaky(Notes):
        def list(self, request: Any) -> Response:
            return Response(status=status)

    assert ask("get", Leaky).status_code == 403


NOT_DECIDED = (
    "Open has 'list' in access_gate_actions, but AccessGatePermission did not decide it; the "
    "request is denied. It belongs in permission_classes, and a subclass has to call its "
    "has_permission()."
)


def test_a_list_without_the_permission_class_is_refused(caplog: pytest.LogCaptureFixture) -> None:
    class Open(Notes):
        permission_classes = [AllowAny]

        def list(self, request: Any) -> Response:
            return pytest.fail("the view ran")

    response = ask("get", Open)

    assert (response.status_code, response.data) == (403, DENIED)
    assert caplog.messages == [NOT_DECIDED]


@pytest.mark.parametrize("asks", [True, False])
def test_a_list_whose_permissions_nobody_checked_is_refused(
    asks: bool, caplog: pytest.LogCaptureFixture
) -> None:
    class Open(Notes):
        def check_permissions(self, request: Any) -> None:
            """Checks nothing."""

        def list(self, request: Any) -> Response:
            notes = self.get_queryset()
            return Response(
                NoteSerializer(self.filter_queryset(notes) if asks else notes, many=True).data
            )

    response = ask("get", Open)

    assert (response.status_code, response.data) == (403, DENIED)
    no_filter = (
        "Open has a filtered action for which AccessGatePermission did not run, so there is no "
        "filter; the request is denied."
    )
    assert caplog.messages == [no_filter if asks else NOT_DECIDED]


def test_another_permission_does_not_give_the_whole_list(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Either(Notes):
        permission_classes = [AccessGatePermission | AllowAny]

    assert ask("get", Either, user=None).status_code == 403
    assert "that AccessGatePermission denied" in caplog.text
    # Whoever is allowed gets their rows and no more.
    assert titles(ask("get", Either)) == ["mine", "of my team", "mine too"]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (
            {"access_gate_schema": None},
            "Wrong has a filtered action but no access_gate_schema, as model_schema() returns "
            "one; the request is denied.",
        ),
        (
            {"access_gate_schema": NOTES.attributes},
            "Wrong has a filtered action but no access_gate_schema, as model_schema() returns "
            "one; the request is denied.",
        ),
        (
            {"access_gate_actions": {"list": ("note:read",)}},
            "Wrong.access_gate_actions['list'] is not an action string, object_action(), "
            "filtered_action() or write_action(); the request is denied.",
        ),
        (
            {"access_gate_hidden_without": object_action(READ)},
            "Wrong.access_gate_hidden_without is not an action string; the request is denied.",
        ),
        (
            {"access_gate_hidden_without": ""},
            "Wrong.access_gate_hidden_without is not an action string; the request is denied.",
        ),
    ],
)
def test_a_mistake_in_the_view_is_denied_and_logged(
    changes: dict[str, Any], message: str, caplog: pytest.LogCaptureFixture
) -> None:
    view, trail = with_trail(type("Wrong", (Notes,), changes))
    view.__name__ = "Wrong"
    view.list = lambda *args, **kwargs: pytest.fail("the view ran")  # type: ignore[attr-defined]

    response = ask("get", view)

    assert (response.status_code, response.data) == (403, DENIED)
    assert caplog.messages == [message]
    assert trail.records == []


@pytest.mark.parametrize(
    ("changes", "what"),
    [
        ({}, "a filtered action"),
        (
            {
                "access_gate_actions": {"list": READ},
                "access_gate_hidden_without": READ,
            },
            "access_gate_hidden_without",
        ),
    ],
)
def test_a_view_without_the_mixin_is_denied(
    changes: dict[str, Any], what: str, caplog: pytest.LogCaptureFixture
) -> None:
    class Bare(mixins.ListModelMixin, GenericViewSet):  # type: ignore[misc]
        queryset = Jotting.objects.all()
        serializer_class = NoteSerializer
        authentication_classes = [Named]
        permission_classes = [AccessGatePermission]
        renderer_classes = [JSONRenderer]
        access_gate_authorizer = authorizer()
        access_gate_schema = NOTES
        access_gate_actions = {"list": filtered_action(READ)}

    for name, value in changes.items():
        setattr(Bare, name, value)

    assert ask("get", Bare).status_code == 403
    assert caplog.messages == [
        f"Bare has {what} but does not use AccessGateViewMixin; the request is denied."
    ]


# == the resource of an object ===============================================


def test_an_object_takes_its_resource_from_the_schema() -> None:
    view, trail = with_trail(Notes)

    assert ask("get", view, 1).data == {"id": 1, "title": "mine"}
    [(request, _)] = trail.records
    assert request.resource == Resource(
        "note", "1", {"owner_id": "7", "team": "red", "title": "mine"}
    )
    assert ask("get", view, 3).status_code == 403


def test_the_views_own_method_comes_before_the_schema() -> None:
    class Own(Notes):
        def get_access_gate_resource(self, note: Jotting) -> Resource:
            return Resource("note", str(note.pk), {"owner_id": "7", "team": None})

    assert ask("get", Own, 3).data == {"id": 3, "title": "of others"}


def test_a_schema_of_no_model_filters_and_makes_no_resource() -> None:
    class Columns(Notes):
        access_gate_schema = ResourceSchema(
            kind="note", attributes=NOTES.attributes, identifier=NOTES.identifier
        )
        access_gate_actions = {"list": filtered_action(READ), "retrieve": filtered_action(READ)}

    assert titles(ask("get", Columns)) == ["mine", "of my team", "mine too"]
    with pytest.raises(TypeError, match="does not say what the resource of an object is"):
        ask("get", Columns, 1)


# == objects a caller may not know of ========================================


class Hidden(Notes):
    access_gate_hidden_without = READ


urlpatterns = [
    path("notes", Notes.as_view({"get": "list"}), name="notes"),
    path("notes/<pk>", Notes.as_view(ROUTES), name="note"),
]


def answer(response: Any) -> tuple[int, bytes, dict[str, str]]:
    return response.status_code, response.content, dict(response.items())


@pytest.mark.parametrize("method", ["get", "put", "delete", "post"])
def test_a_hidden_object_is_answered_like_one_that_does_not_exist(method: str) -> None:
    view, trail = with_trail(Hidden)

    hidden = ask(method, view, 3)
    assert (hidden.status_code, hidden.data) == (404, MISSING)
    assert Jotting.objects.filter(pk=3, title="of others").exists()
    # The attempt is audited as what it was, and that somebody looked is not.
    action, _, policy = trail.of()[-1]
    assert (action, policy) == (
        {"get": READ, "put": WRITE, "delete": DELETE, "post": READ}[method],
        "access_gate.default_deny",
    )
    assert len(trail.records) == (2 if method == "post" else 1)

    assert answer(ask(method, view, 99)) == answer(hidden)


def test_without_the_attribute_the_two_can_be_told_apart() -> None:
    assert ask("get", Notes, 3).status_code == 403
    missing = ask("get", Notes, 99)
    assert missing.status_code == 404
    assert missing.data != MISSING or missing.data == {"detail": "Not found."}


@pytest.mark.parametrize("method", ["put", "delete"])
def test_an_object_that_the_caller_may_see_is_refused_as_before(method: str) -> None:
    view, trail = with_trail(Hidden)

    response = ask(method, view, 2)

    assert (response.status_code, response.data) == (403, DENIED)
    assert trail.of() == [
        ({"put": WRITE, "delete": DELETE}[method], "2", "access_gate.default_deny")
    ]


def test_whoever_is_not_signed_in_cannot_tell_either() -> None:
    hidden, missing = (ask("get", Hidden, pk, user=None) for pk in (3, 99))

    assert hidden.status_code == 404
    assert answer(hidden) == answer(missing)


def test_a_plain_action_shows_no_hidden_object() -> None:
    """The action was allowed before the object was loaded."""

    view, trail = with_trail(Hidden)

    assert ask("post", view, 2).data == {"archived": 2}
    assert trail.of() == [("note:archive", None, None), (READ, "2", None)]
    assert ask("post", Notes, 3).data == {"archived": 3}


def test_what_the_view_says_of_a_missing_object_is_the_same_for_a_hidden_one() -> None:
    class Telling(Hidden):
        def get_object(self) -> Jotting:
            try:
                note: Jotting = get_object_or_404(Jotting, pk=self.kwargs["pk"])
            except Http404:
                raise exceptions.NotFound("There is no such note.") from None
            self.check_object_permissions(self.request, note)
            return note

    assert ask("get", Telling, 99).data == ask("get", Telling, 3).data == MISSING


def test_other_errors_keep_their_words() -> None:
    class Busy(Hidden):
        def get_object(self) -> Jotting:
            raise exceptions.APIException("Busy.", code="busy")

    response = ask("get", Busy, 1)

    assert (response.status_code, response.data) == (500, {"detail": "Busy."})


def test_an_object_that_cannot_be_looked_at_is_hidden() -> None:
    calls: list[str] = []

    class Failing(Hidden):
        def get_access_gate_resource(self, note: Jotting) -> Resource:
            calls.append("resource")
            if len(calls) > 1:
                raise ConnectionError("no answer")
            return Resource("note", str(note.pk), {"owner_id": "8", "team": "blue"})

    view, trail = with_trail(Failing, resolver_error_mode=ErrorMode.DENY)

    response = ask("delete", view, 2)

    assert (response.status_code, response.data) == (404, MISSING)
    assert calls == ["resource", "resource"]
    assert [action for action, *_ in trail.of()] == [DELETE, READ]


def test_hidden_needs_to_know_what_the_resource_is(caplog: pytest.LogCaptureFixture) -> None:
    class Unknown(Hidden):
        access_gate_schema = None

    assert ask("post", Unknown, 1).status_code == 403
    assert caplog.messages == [
        "Unknown has access_gate_hidden_without but no get_access_gate_resource(obj) method and "
        "no access_gate_schema of a model; the request is denied."
    ]


def test_the_browsable_api_shows_hidden_and_missing_alike() -> None:
    class Browsable(Hidden):
        renderer_classes = [BrowsableAPIRenderer, JSONRenderer]

    templates = {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [Path(rest_framework.__file__).parent / "templates"],
        "OPTIONS": {"libraries": {"rest_framework": "rest_framework.templatetags.rest_framework"}},
    }
    with override_settings(TEMPLATES=[templates], STATIC_URL="/static/", ROOT_URLCONF=__name__):
        hidden, missing = (ask("get", Browsable, pk, accept="text/html") for pk in (3, 99))
        seen, own = (ask("get", Browsable, pk, accept="text/html") for pk in (2, 1))

    assert (hidden.status_code, missing.status_code) == (404, 404)
    # A page has a new CSRF token each time.
    texts = [re.sub(rb"[A-Za-z0-9]{64}", b"", page.content) for page in (hidden, missing)]
    assert texts[0] == texts[1]
    # The page of an object that there is has the forms for what is allowed.
    assert (seen.status_code, own.status_code) == (200, 200)
    assert b"of my team" in seen.content
    assert b"button-form" in own.content
    assert b"button-form" not in seen.content


def test_options_of_a_hidden_object_say_nothing_of_it() -> None:
    class Described(Hidden):
        access_gate_actions = {**Notes.access_gate_actions, "metadata": "note:archive"}

    texts = []
    for pk in (3, 99):
        response = ask("options", Described, pk)
        assert response.status_code == 200
        texts.append(response.content)

    assert texts[0] == texts[1]


# == the route audit =========================================================


def test_actions_may_be_texts_of_an_enum() -> None:
    class Action(str, Enum):
        READ = "note:read"
        WRITE = "note:write"
        ARCHIVE = "note:archive"

    class Enumerated(Notes):
        access_gate_hidden_without = Action.READ
        access_gate_actions = {
            "list": filtered_action(Action.READ),
            "retrieve": object_action(Action.READ),
            "update": object_action(Action.WRITE),
            "archive": Action.ARCHIVE,
        }

    view, trail = with_trail(Enumerated)

    assert titles(ask("get", view)) == ["mine", "of my team", "mine too"]
    assert ask("get", view, 1).data["title"] == "mine"
    assert ask("post", view, 1).data == {"archived": 1}
    assert ask("put", view, 2, title="changed").status_code == 403
    for method in ("get", "put", "post"):
        assert ask(method, view, 3).status_code == 404
    assert [action for action, _, _ in trail.of()] == [
        *(READ, READ, "note:archive", READ, WRITE),
        # Of the hidden note, each in the words of what was asked for.
        *(READ, WRITE, "note:archive", READ),
    ]

    class Plain(APIView):
        authentication_classes = [Named]
        permission_classes = [AccessGatePermission]
        access_gate_authorizer = authorizer()
        access_gate_actions = {"post": Action.ARCHIVE}

        def post(self, request: Any) -> Response:
            return Response("archived")

    assert ask("post", Plain.as_view()).data == "archived"


def test_the_route_audit_says_what_decides() -> None:
    rows = {
        (row.path, method): (row.status, row.actions, row.note)
        for row in django_routes(__name__).routes
        for method in row.methods
    }

    guarded, per_object = RouteStatus.GUARDED, "decided for each object"
    assert rows["/notes", "GET"] == (
        guarded,
        (READ,),
        "only the rows that the policies allow",
    )
    assert rows["/notes/<pk>", "GET"] == (guarded, (READ,), per_object)
    assert rows["/notes/<pk>", "DELETE"] == (guarded, (DELETE,), per_object)
    assert rows["/notes/<pk>", "POST"] == (guarded, ("note:archive",), "")

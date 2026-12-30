"""Lists in plain Django views: require_filter() and resource_filter()."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Callable
from enum import Enum
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("django")

from asgiref.sync import iscoroutinefunction  # noqa: E402
from django.core.exceptions import PermissionDenied  # noqa: E402
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse  # noqa: E402
from django.test import RequestFactory  # noqa: E402
from django.urls import path  # noqa: E402
from django.utils.decorators import method_decorator  # noqa: E402
from django.views.decorators.cache import cache_page, never_cache  # noqa: E402
from django.views.decorators.vary import vary_on_cookie  # noqa: E402
from django.views.generic import View  # noqa: E402

from access_gate import (  # noqa: E402
    ActionAttribute,
    AllOf,
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    ContextAttribute,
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
)
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.routes import RouteStatus, django_routes  # noqa: E402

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


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []
        self.threads: list[int] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))
        self.threads.append(threading.get_ident())


def authorizer(trail: Trail | None = None, *extra: Any, **options: Any) -> DjangoAuthorizer:
    policies = [OwnerPolicy(on_miss=MissEffect.ABSTAIN), *extra]
    return DjangoAuthorizer(AuthorizationEngine(policies, audit_sink=trail), **options)


def ask(user: str | None = "7", path: str = "/documents", **attributes: Any) -> HttpRequest:
    request = RequestFactory().get(path)
    request.user = SimpleNamespace(pk=user, is_authenticated=user is not None, **attributes)
    return request


def shown(rows: ResourceFilter) -> list[str | None]:
    return [resource.identifier for resource in STORED if rows.matches(resource)]


def both(plain: Callable[..., Any], concurrent: Callable[..., Any], *given: Any) -> list[Any]:
    """What a view and its asynchronous twin answer."""

    return [plain(*given), asyncio.run(concurrent(*given))]


def views(guard: DjangoAuthorizer, **options: Any) -> tuple[Any, Any]:
    @guard.require_filter(READ, DOCUMENTS, **options)
    def plain(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        rows = kwargs.pop(options.get("argument", "rows"))
        return JsonResponse({"documents": shown(rows), "given": [*args, kwargs]})

    @guard.require_filter(READ, DOCUMENTS, **options)
    async def concurrent(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        rows = kwargs.pop(options.get("argument", "rows"))
        return JsonResponse({"documents": shown(rows), "given": [*args, kwargs]})

    return plain, concurrent


# == require_filter() ========================================================


def test_the_view_gets_the_filter_and_its_own_arguments() -> None:
    trail = Trail()
    plain, concurrent = views(authorizer(trail))

    assert not iscoroutinefunction(plain) and iscoroutinefunction(concurrent)
    assert (plain.__name__, concurrent.__name__) == ("plain", "concurrent")
    for answer in both(
        lambda request: plain(request, 5, year=2026),
        lambda request: concurrent(request, 5, year=2026),
        ask(),
    ):
        assert json.loads(answer.content) == {
            "documents": ["1", "3"],
            "given": [5, {"year": 2026}],
        }

    assert len(trail.records) == 2
    for request, decision in trail.records:
        assert (request.subject.identifier, request.action) == ("7", READ)
        assert request.resource == Resource("document")
        assert dict(request.context) == {"method": "GET", "path": "/documents"}
        assert decision.policy == "access_gate.filter"
        assert dict(decision.metadata) == {"rows": "some"}


def test_the_argument_can_have_another_name() -> None:
    for answer in both(*views(authorizer(), argument="visible"), ask("8")):
        assert json.loads(answer.content)["documents"] == ["2"]


def test_the_action_may_be_a_text_of_an_enum() -> None:
    class Action(str, Enum):
        READ = "document:read"

    trail = Trail()

    @authorizer(trail).require_filter(Action.READ, DOCUMENTS)
    def plain(request: HttpRequest, rows: ResourceFilter) -> list[str | None]:
        return shown(rows)

    assert plain(ask()) == ["1", "3"]
    assert [request.action for request, _ in trail.records] == [READ]


def test_an_argument_that_the_address_has_too_is_no_filter() -> None:
    """Whichever of the two the view got, it could not tell."""

    plain, concurrent = views(authorizer())

    with pytest.raises(TypeError, match="multiple values for keyword argument 'rows'"):
        plain(ask(), rows="all")
    with pytest.raises(TypeError, match="multiple values for keyword argument 'rows'"):
        asyncio.run(concurrent(ask(), rows="all"))


def test_a_refused_list_never_reaches_the_view() -> None:
    trail = Trail()
    guard = authorizer(trail, RolePolicy({"auditor"}))

    @guard.require_filter(READ, DOCUMENTS)
    def plain(request: HttpRequest, rows: ResourceFilter) -> HttpResponse:
        return pytest.fail("the view ran")

    @guard.require_filter(READ, DOCUMENTS)
    async def concurrent(request: HttpRequest, rows: ResourceFilter) -> HttpResponse:
        return pytest.fail("the view ran")

    with pytest.raises(PermissionDenied):
        plain(ask())
    with pytest.raises(PermissionDenied):
        asyncio.run(concurrent(ask()))
    assert [decision.policy for _, decision in trail.records] == ["role", "role"]


def test_the_denial_handler_answers_a_refused_list() -> None:
    def answer(request: HttpRequest, decision: Decision) -> HttpResponse:
        return JsonResponse({"policy": decision.policy}, status=404)

    async def answer_later(request: HttpRequest, decision: Decision) -> HttpResponse:
        return answer(request, decision)

    plain, _ = views(authorizer(None, RolePolicy({"auditor"}), denial_handler=answer))
    _, concurrent = views(authorizer(None, RolePolicy({"auditor"}), denial_handler=answer_later))

    for answered in both(plain, concurrent, ask()):
        assert answered.status_code == 404
        assert json.loads(answered.content) == {"policy": "role"}


def test_whoever_is_not_signed_in_gets_no_empty_list() -> None:
    plain, concurrent = views(authorizer())

    with pytest.raises(PermissionDenied):
        plain(ask(None))
    with pytest.raises(PermissionDenied):
        asyncio.run(concurrent(ask(None)))


def test_the_resolvers_of_the_authorizer_say_what_is_asked() -> None:
    office = AttributePolicy(
        AllOf(ContextAttribute("office").equals(True), ActionAttribute("export").equals(False)),
        name="office",
    )
    guard = DjangoAuthorizer(
        AuthorizationEngine([office]),
        context_resolver=lambda request: {"office": request.path == "/office"},
        action_attributes_resolver=lambda request, action: {"export": action != READ},
    )

    for answer in both(*views(guard), ask(path="/office")):
        assert json.loads(answer.content)["documents"] == ["1", "2", "3"]
    with pytest.raises(PermissionDenied):
        views(guard)[0](ask(path="/home"))


def test_the_options_reach_the_engine() -> None:
    asked = FunctionPolicy("asked", lambda request: Decision.deny("No.", policy="asked"))
    trail = Trail()
    guard = authorizer(trail, asked)

    for view in views(guard):
        with pytest.raises(FilterNotSupported, match="asked"):
            result = view(ask())
            if iscoroutinefunction(view):
                asyncio.run(result)
    assert trail.records == []
    with pytest.raises(PermissionDenied):
        views(guard, resource_independent={"asked"})[0](ask())
    assert [decision.policy for _, decision in trail.records] == ["asked"]


@pytest.mark.parametrize(
    ("given", "options", "error"),
    [
        (("", DOCUMENTS), {}, TypeError),
        ((None, DOCUMENTS), {}, TypeError),
        ((READ, "document"), {}, TypeError),
        ((READ, DOCUMENTS), {"resource_independent": "asked"}, TypeError),
        ((READ, DOCUMENTS), {"max_in_values": 0}, ValueError),
        ((READ, DOCUMENTS), {"max_in_values": True}, ValueError),
    ],
)
def test_a_wrong_argument_is_found_when_the_view_is_decorated(
    given: Any, options: Any, error: type[Exception]
) -> None:
    with pytest.raises(error):
        authorizer().require_filter(*given, **options)
    with pytest.raises(error):
        authorizer().resource_filter(ask(), *given, **options)


# == resolvers that fail =====================================================


def broken(*args: object, **kwargs: object) -> Any:
    raise ConnectionError("no answer")


@pytest.mark.parametrize(
    "resolver", ["subject_resolver", "context_resolver", "action_attributes_resolver"]
)
def test_a_failing_resolver_refuses_the_list_in_deny_mode(resolver: str) -> None:
    trail = Trail()
    guard = authorizer(trail, resolver_error_mode=ErrorMode.DENY, **{resolver: broken})
    plain, concurrent = views(guard)

    with pytest.raises(PermissionDenied):
        plain(ask())
    with pytest.raises(PermissionDenied):
        asyncio.run(concurrent(ask()))
    assert guard.resource_filter(ask(), READ, DOCUMENTS).is_never
    assert asyncio.run(guard.aresource_filter(ask(), READ, DOCUMENTS)).is_never

    assert len(trail.records) == 4
    for request, decision in trail.records:
        assert request.resource == Resource("document")
        assert decision.policy == "access_gate.resolver"
        assert dict(decision.metadata) == {
            "resolver": resolver,
            "error_type": "ConnectionError",
        }


def test_a_failing_resolver_raises_by_default() -> None:
    trail = Trail()
    guard = authorizer(trail, context_resolver=broken)
    plain, concurrent = views(guard)

    with pytest.raises(ConnectionError):
        plain(ask())
    with pytest.raises(ConnectionError):
        asyncio.run(concurrent(ask()))
    with pytest.raises(ConnectionError):
        guard.resource_filter(ask(), READ, DOCUMENTS)
    with pytest.raises(ConnectionError):
        asyncio.run(guard.aresource_filter(ask(), READ, DOCUMENTS))
    assert trail.records == []


@pytest.mark.parametrize("answer", [Http404("gone"), PermissionDenied("no")])
def test_what_a_resolver_answers_stays_the_answer(answer: Exception) -> None:
    def decided(request: HttpRequest) -> Any:
        raise answer

    guard = authorizer(resolver_error_mode=ErrorMode.DENY, subject_resolver=decided)

    with pytest.raises(type(answer)):
        views(guard)[0](ask())
    with pytest.raises(type(answer)):
        guard.resource_filter(ask(), READ, DOCUMENTS)


# == resource_filter() =======================================================


def test_a_filter_inside_a_view_refuses_nobody_and_is_not_audited() -> None:
    trail = Trail()
    guard = authorizer(trail, RolePolicy({"auditor"}))
    auditor = ask(access_gate_roles=("auditor",))

    for request, documents in ((auditor, ["1", "2", "3"]), (ask(), []), (ask(None), [])):
        rows = guard.resource_filter(request, READ, DOCUMENTS)
        assert shown(rows) == documents
        assert rows == asyncio.run(guard.aresource_filter(request, READ, DOCUMENTS))
    assert trail.records == []


def test_the_options_reach_the_unaudited_filter() -> None:
    asked = FunctionPolicy("asked", lambda request: None)
    guard = authorizer(None, asked)

    with pytest.raises(FilterNotSupported, match="asked"):
        guard.resource_filter(ask(), READ, DOCUMENTS)
    for rows in (
        guard.resource_filter(ask(), READ, DOCUMENTS, resource_independent={"asked"}),
        asyncio.run(guard.aresource_filter(ask(), READ, DOCUMENTS, resource_independent={"asked"})),
    ):
        assert shown(rows) == ["1", "3"]


@pytest.mark.parametrize("in_thread", [True, False])
def test_an_asynchronous_view_asks_the_engine_beside_the_event_loop(in_thread: bool) -> None:
    trail = Trail()
    threads: list[int] = []

    def policy(request: AuthorizationRequest) -> None:
        threads.append(threading.get_ident())

    guard = authorizer(trail, FunctionPolicy("where", policy), async_engine_in_thread=in_thread)
    options = {"resource_independent": {"where"}}
    _, concurrent = views(guard, **options)

    async def main() -> int:
        await concurrent(ask())
        await guard.aresource_filter(ask(), READ, DOCUMENTS, **options)  # type: ignore[arg-type]
        return threading.get_ident()

    loop = asyncio.run(main())

    assert len(threads) == 2 and len(trail.threads) == 1
    for thread in (*threads, *trail.threads):
        assert (thread != loop) is in_thread


# == class-based views and the route audit ===================================


class DocumentList(View):
    def get(self, request: HttpRequest, **kwargs: Any) -> HttpResponse:
        return JsonResponse({"documents": shown(self.kwargs["rows"])})


GUARD = authorizer()
listed, listed_later = views(GUARD)


@GUARD.require_filter(READ, DOCUMENTS)
@cache_page(60)
def cached_below(request: HttpRequest, rows: ResourceFilter) -> HttpResponse:
    return JsonResponse({"documents": shown(rows)})


@cache_page(60)
@GUARD.require_filter(READ, DOCUMENTS)
def cached_above(request: HttpRequest, rows: ResourceFilter) -> HttpResponse:
    return JsonResponse({"documents": shown(rows)})


@GUARD.require_filter(READ, DOCUMENTS)
@cache_page(60)
@vary_on_cookie
def cached_per_user(request: HttpRequest, rows: ResourceFilter) -> HttpResponse:
    CACHED.append(request.user.pk)
    return JsonResponse({"documents": shown(rows)})


CACHED: list[str] = []


@GUARD.require_filter(READ, DOCUMENTS)
@never_cache
@vary_on_cookie
def not_cached(request: HttpRequest, rows: ResourceFilter) -> HttpResponse:
    return JsonResponse({"documents": shown(rows)})


@method_decorator(GUARD.require_filter(READ, DOCUMENTS), name="dispatch")
class CachedList(View):
    @method_decorator(cache_page(60))
    def get(self, request: HttpRequest, rows: ResourceFilter) -> HttpResponse:
        return JsonResponse({"documents": shown(rows)})


urlpatterns = [
    path("function", listed),
    path("later", listed_later),
    path("class", GUARD.require_filter(READ, DOCUMENTS)(DocumentList.as_view())),
    path("open", DocumentList.as_view()),
    path("cached-below", cached_below),
    path("cached-above", cached_above),
    path("cached-method", CachedList.as_view()),
    path("not-cached", not_cached),
]


def test_a_class_based_view_finds_the_filter_among_its_arguments() -> None:
    [pattern] = [pattern for pattern in urlpatterns if str(pattern.pattern) == "class"]

    answer = pattern.callback(ask())

    assert json.loads(answer.content) == {"documents": ["1", "3"]}
    with pytest.raises(PermissionDenied):
        pattern.callback(ask(None))


def test_a_cache_of_pages_gives_the_rows_of_whoever_came_first() -> None:
    """What the guide warns of, and why the audit looks for it."""

    from django.core.cache import cache

    cache.clear()
    for path_, view in (("/below", cached_below), ("/above", cached_above)):
        for user in ("7", "8"):
            assert json.loads(view(ask(user, path_)).content) == {"documents": ["1", "3"]}
    for user, theirs in (("7", ["1", "3"]), ("8", ["2"]), ("7", ["1", "3"])):
        assert json.loads(not_cached(ask(user, "/not")).content) == {"documents": theirs}
        request = ask(user, "/per-user")
        request.META["HTTP_COOKIE"] = f"sessionid={user}"
        assert json.loads(cached_per_user(request).content) == {"documents": theirs}
    assert CACHED == ["7", "8"]
    cache.clear()


def test_the_route_audit_knows_a_filtered_view() -> None:
    applied = "a list: the handler applies the filter it is given"
    guarded = (RouteStatus.GUARDED, (READ,), applied)
    below = "a cache below the filter can answer with the rows of another caller"

    assert {
        row.path: (row.status, row.actions, row.note) for row in django_routes(__name__).routes
    } == {
        "/function": guarded,
        "/later": guarded,
        "/class": guarded,
        "/not-cached": guarded,
        "/open": (RouteStatus.UNGUARDED, (), ""),
        "/cached-below": (RouteStatus.DECLARED, (READ,), below),
        "/cached-method": (RouteStatus.DECLARED, (READ,), below),
        "/cached-above": (
            RouteStatus.DECLARED,
            (READ,),
            "a caching decorator outside the guard can answer without it",
        ),
    }

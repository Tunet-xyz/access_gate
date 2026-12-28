"""Find the routes of an application that no AccessGate decision guards.

A policy protects only the routes that ask it. This module lists every route
of a Django, Flask, FastAPI or Starlette application and says, for each one,
whether a decision is made before its handler runs::

    from access_gate.routes import assert_routes_guarded, flask_routes

    def test_every_route_is_guarded():
        assert_routes_guarded(flask_routes(app))

A route is **guarded** when the framework itself will run an AccessGate
decision first: a view decorated with an authorizer's ``require()``, a FastAPI
route that depends on one, a DRF view with ``AccessGatePermission``. A route
is **declared** when its handler says it asks inside (:func:`checks_inside`),
which this module cannot verify. A route is **exempt** when it is public on
purpose and says why (:func:`exempt`, or the ``exempt=`` patterns). Anything
else is **unguarded**, including a route this module cannot read.

The audit reads marks. It does not run a request, so it shows that a decision
is asked for, not that the policy behind it is right: test the policy with
:mod:`access_gate.testing`.
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import json
import os
import sys
import types
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from fnmatch import fnmatchcase
from functools import partial
from typing import Any, TextIO, TypeVar

__all__ = [
    "RouteAudit",
    "RouteReport",
    "RouteStatus",
    "assert_routes_guarded",
    "checks_inside",
    "django_routes",
    "exempt",
    "fastapi_routes",
    "flask_routes",
    "main",
    "passes_through",
    "starlette_routes",
]

_MARKS = "__access_gate_route__"
_MAX_DEPTH = 32
_ANY_METHOD = "*"

Target = TypeVar("Target")


class RouteStatus(str, Enum):
    """What stands between a request and a route's handler."""

    GUARDED = "guarded"
    DECLARED = "declared"
    EXEMPT = "exempt"
    UNGUARDED = "unguarded"


@dataclass(frozen=True)
class _Mark:
    status: RouteStatus
    actions: tuple[str, ...] = ()
    note: str = ""
    # The code of the function a guard's mark was put on. functools.wraps
    # copies the mark onto whatever is wrapped around the guard, and this
    # tells the guard from those.
    code: object = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class RouteReport:
    """One route, or the methods of one route that share an answer."""

    path: str
    methods: tuple[str, ...]
    view: str
    status: RouteStatus
    actions: tuple[str, ...] = ()
    note: str = ""
    name: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "methods": list(self.methods),
            "view": self.view,
            "status": self.status.value,
            "actions": list(self.actions),
            "note": self.note,
            "name": self.name,
        }


@dataclass(frozen=True)
class RouteAudit:
    """Every route of an application, and the exemptions that matched nothing."""

    routes: tuple[RouteReport, ...]
    unused_exemptions: tuple[str, ...] = ()

    def having(self, status: RouteStatus) -> tuple[RouteReport, ...]:
        return tuple(route for route in self.routes if route.status is status)

    @property
    def unguarded(self) -> tuple[RouteReport, ...]:
        return self.having(RouteStatus.UNGUARDED)

    @property
    def declared(self) -> tuple[RouteReport, ...]:
        return self.having(RouteStatus.DECLARED)

    def ok(self, *, strict: bool = False) -> bool:
        """True when no route is unguarded.

        ``strict`` also refuses a route that only declares its check, an
        exemption pattern that matched no route, and an audit that found no
        route at all.
        """

        if self.unguarded:
            return False
        # No routes at all is the wrong application or URLconf, not a clean one.
        return not (strict and (self.declared or self.unused_exemptions or not self.routes))

    def describe(self) -> str:
        """A table of the routes and a line of totals, for a terminal."""

        rows = [
            (
                route.status.value,
                ",".join(route.methods),
                route.path,
                route.view,
                _detail(route),
            )
            for route in self.routes
        ]
        widths = [max((len(row[column]) for row in rows), default=0) for column in range(4)]
        lines = [
            "  ".join(
                [*(cell.ljust(width) for cell, width in zip(row[:4], widths, strict=True)), row[4]]
            ).rstrip()
            for row in rows
        ]
        counts = ", ".join(
            f"{len(self.having(status))} {status.value}"
            for status in RouteStatus
            if self.having(status)
        )
        lines.append(f"{len(self.routes)} route(s): {counts or 'none'}")
        lines.extend(
            f"The exemption {pattern!r} matched no route." for pattern in self.unused_exemptions
        )
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "routes": [route.to_dict() for route in self.routes],
            "unused_exemptions": list(self.unused_exemptions),
            "counts": {status.value: len(self.having(status)) for status in RouteStatus},
        }


def _detail(route: RouteReport) -> str:
    actions = ", ".join(route.actions)
    if actions and route.note:
        return f"{actions} ({route.note})"
    return actions or route.note


def assert_routes_guarded(audit: RouteAudit, *, strict: bool = False) -> None:
    """Fail a test when a route has no decision in front of it.

    ``strict`` also fails for a route that only declares its check with
    :func:`checks_inside`, and for an exemption pattern that matched no route.
    """

    if not isinstance(audit, RouteAudit):
        raise TypeError("assert_routes_guarded() takes the result of a *_routes() function.")
    if audit.ok(strict=strict):
        return
    failing = list(audit.unguarded)
    if strict:
        failing.extend(audit.declared)
    lines = [f"{len(failing)} route(s) without an AccessGate decision:"]
    if strict and not audit.routes:
        lines = ["No route was found: is this the right application or URLconf?"]
    lines.extend(
        f"  {route.status.value}  {','.join(route.methods)} {route.path}  ({route.view})"
        + (f"  {_detail(route)}" if _detail(route) else "")
        for route in failing
    )
    if strict:
        lines.extend(
            f"  the exemption {pattern!r} matched no route" for pattern in audit.unused_exemptions
        )
    raise AssertionError("\n".join(lines))


# --- marks -------------------------------------------------------------------------------------


def _mark(target: Target, mark: _Mark) -> Target:
    try:
        setattr(target, _MARKS, (*_own_marks(target), mark))
    except (AttributeError, TypeError):
        # Something that takes no attributes cannot be marked, and stays unguarded.
        pass
    return target


def _guard(target: Target, action: str) -> Target:
    """Mark what an adapter's ``require()`` returns. For the adapters."""

    code = getattr(target, "__code__", None)
    return _mark(target, _Mark(RouteStatus.GUARDED, (action,), code=code))


def exempt(reason: str) -> Callable[[Target], Target]:
    """Mark a view as public on purpose, with the reason.

    The audit reports it as ``exempt`` with the reason and does not fail for
    it. It changes nothing about the view. On a class-based view it covers
    the class it decorates, not its subclasses.
    """

    if not isinstance(reason, str) or not reason.strip():
        raise TypeError("exempt() needs the reason the route is public.")
    return partial(_mark, mark=_Mark(RouteStatus.EXEMPT, note=reason.strip()))


def checks_inside(*actions: str) -> Callable[[Target], Target]:
    """Mark a view whose handler asks for the decision itself.

    Use it where the handler calls the authorizer's ``check()``, because the
    decision needs something the handler loads first. The audit reports the
    route as ``declared``: it takes your word, and cannot see the call. It
    changes nothing about the view.
    """

    if not actions or not all(isinstance(action, str) and action for action in actions):
        raise TypeError("checks_inside() needs the action(s) the handler decides.")
    return partial(_mark, mark=_Mark(RouteStatus.DECLARED, tuple(actions)))


def _own_marks(target: object) -> tuple[_Mark, ...]:
    try:
        found = vars(target).get(_MARKS, ())
    except TypeError:
        found = getattr(target, _MARKS, ())
    return tuple(mark for mark in found if isinstance(mark, _Mark)) if found else ()


_CACHED_NOTE = "a caching decorator outside the guard can answer without it"
_PASSES = "__access_gate_passes_through__"

# Modules whose wrappers call what they wrap or refuse the request: they
# never answer it with content the guard has not allowed. A wrapper is known
# by the module its code was written in, which functools.wraps leaves alone.
_CALLS_THROUGH = frozenset(
    {
        "django.contrib.auth.decorators",
        "django.views.decorators.cache",  # cache_control, never_cache; not cache_page
        "django.views.decorators.clickjacking",
        "django.views.decorators.common",
        "django.views.decorators.csrf",
        "django.views.decorators.debug",
        "django.views.decorators.vary",
        "django.views.generic.base",
        "flask.views",
        "flask_login.utils",
        "rest_framework.views",
        "rest_framework.viewsets",
        "starlette.authentication",
        "starlette.endpoints",
    }
)


def passes_through(wrapper: Target) -> Target:
    """Vouch for a wrapper of your own that always calls what it wraps.

    The audit calls a route guarded only when everything that runs before
    the guard is known to call it, and it knows the frameworks' own
    decorators, not yours. For a decorator of yours that goes above
    ``require()``, vouch for the function it returns::

        def timed(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                with timer(view.__name__):
                    return view(*args, **kwargs)
            return passes_through(wrapper)

    The wrapper may refuse the request. It must not answer it with anything
    that came from the view, as a cache does. This is your word, as
    :func:`checks_inside` is; it changes nothing about the wrapper.
    """

    code = getattr(wrapper, "__code__", None)
    if code is None:
        raise TypeError("passes_through() takes the function a decorator returns.")
    setattr(wrapper, _PASSES, code)
    return wrapper


def _inner(target: object) -> object:
    """What a wrapper wraps, or None."""

    return (
        getattr(target, "__wrapped__", None)
        or getattr(target, "__func__", None)
        or (target.func if isinstance(target, partial) else None)
    )


def _walk(target: object) -> list[object]:
    """A callable and what it wraps, outermost first."""

    links: list[object] = []
    seen: set[int] = set()
    for _ in range(_MAX_DEPTH):
        if target is None or id(target) in seen:
            break
        seen.add(id(target))
        links.append(target)
        target = _inner(target)
    return links


def _caches(target: object, helper: bool = False) -> bool:
    """Whether a wrapper answers from a cache, as far as can be told.

    ``functools.lru_cache`` and ``cache``, and a wrapper that holds a cache
    object in its closure or in the closure of a helper it calls (Django's
    ``cache_page``, Flask-Caching's ``cached``). It only chooses the note:
    a wrapper that is not known to call through is not verified either way.
    """

    if "cache" in type(target).__name__.lower():
        return True
    wrapped = _inner(target)
    for cell in getattr(target, "__closure__", None) or ():
        try:
            held = cell.cell_contents
        except ValueError:
            continue
        if held is wrapped:
            continue
        if "cache" in type(held).__name__.lower():
            return True
        if not helper and getattr(held, "__closure__", None) and _caches(held, True):
            return True
    return False


@dataclass(frozen=True)
class _Stop:
    """A link that is known not to be verified, with the note that says why."""

    note: str
    link: object = None


def _cells(function: object) -> dict[str, object]:
    """The variables a function closes over, by name."""

    code = getattr(function, "__code__", None)
    held: dict[str, object] = {}
    for name, cell in zip(
        getattr(code, "co_freevars", ()), getattr(function, "__closure__", None) or (), strict=False
    ):
        try:
            held[name] = cell.cell_contents
        except ValueError:  # an empty cell
            continue
    return held


def _unknown(link: object) -> str:
    code = getattr(link, "__code__", None)
    module = (
        (getattr(link, "__globals__", None) or {}).get("__name__")
        if code is not None
        else type(link).__module__
    )
    name = (
        getattr(code, "co_qualname", None)
        or getattr(code, "co_name", None)
        or type(link).__qualname__
    )
    return f"{module}.{name} runs before the guard and is not known to call it"


def _applied(decorator: object, depth: int) -> str:
    """What a decorator not yet applied would put before the guard: a note, or ''.

    It is applied to a function that does nothing, as Django's
    ``method_decorator`` itself applies it when the class is made.
    """

    def placeholder(*args: object, **kwargs: object) -> None:
        return None

    try:
        made = decorator(placeholder)  # type: ignore[operator]
    except Exception:
        return _unknown(decorator)
    links = _walk(made)
    if not links or links[-1] is not placeholder:
        # It does not say what it wraps, so what it does cannot be read.
        return _unknown(made)
    return next((note for link in links[:-1] if (note := _stops(link, depth + 1))), "")


def _method_decorators(link: object) -> list[object] | None:
    """The decorators of a Django ``method_decorator`` wrapper, innermost first."""

    if (getattr(link, "__globals__", None) or {}).get("__name__") != "django.utils.decorators":
        return None
    held = _cells(link)
    decorators = held.get("decorators")
    if "method" not in held or not isinstance(decorators, list | tuple):
        return None
    return list(decorators)


def _middleware_stops(link: object) -> str:
    """A wrapper Django made from a middleware: does the middleware answer first?

    It can only when it has ``process_request`` or ``process_view``. The CSRF
    middleware has one and refuses with it; it never answers with content.
    """

    held = _cells(link)
    for value in tuple(held.values()):
        if isinstance(value, types.FunctionType):
            held = {**_cells(value), **held}
    found = [
        value
        for value in held.values()
        if not isinstance(value, types.FunctionType | type)
        and any(
            hasattr(value, name)
            for name in ("process_request", "process_view", "process_response")
        )
    ]
    if not found:
        return _unknown(link)
    for middleware in found:
        if type(middleware).__module__ == "django.middleware.csrf":
            continue
        if hasattr(middleware, "process_request") or hasattr(middleware, "process_view"):
            return _CACHED_NOTE if _caches(link) else _unknown(link)
    return ""


def _stops(link: object, depth: int = 0) -> str:
    """Why a link may answer without calling what it wraps: a note, or ''.

    Empty only for what is known to call through or refuse: a wrapper the
    application vouched for, AccessGate's own, a binding (a bound method, a
    ``partial``), and the frameworks' decorators that are known. Anything
    else is not verified, so that a decorator this module has never seen is
    never taken for harmless.
    """

    if isinstance(link, _Stop):
        return link.note
    if depth > 4:
        return _unknown(link)
    if isinstance(link, types.MethodType | partial | staticmethod | classmethod):
        return ""
    code = getattr(link, "__code__", None)
    if code is None:
        return _CACHED_NOTE if _caches(link) else _unknown(link)
    try:
        if vars(link).get(_PASSES) is code:
            return ""
    except TypeError:
        pass
    module = (getattr(link, "__globals__", None) or {}).get("__name__")
    if not isinstance(module, str):
        return _unknown(link)
    if module in _CALLS_THROUGH or module == "access_gate" or module.startswith("access_gate."):
        return ""
    if module == "django.views.decorators.http":
        # require_http_methods and its kin refuse; condition() can answer 304.
        return "" if "request_method_list" in code.co_freevars else _unknown(link)
    if module == "django.utils.decorators":
        decorators = _method_decorators(link)
        if decorators is None:
            return _middleware_stops(link)
        return next((note for each in decorators if (note := _applied(each, depth))), "")
    return _CACHED_NOTE if _caches(link) else _unknown(link)


def _within(link: object, mark: _Mark) -> str:
    """Whether the innermost link that carries a guard's mark is the guard: a note, or ''.

    It is when its code is the code the mark was put on. A Django
    ``method_decorator`` wrapper carries the mark of a guard among its
    decorators: then what is listed before the guard runs before it
    (``method_decorator([cache_page(60), require(...)])``). Anything else
    that carries the mark copied it, and does not say what it wraps.
    """

    if isinstance(link, _Stop):
        link = link.link
    decorators = _method_decorators(link)
    if decorators is None:
        known = mark.code is None or getattr(link, "__code__", None) is mark.code
        return "" if known else _unknown(link)

    def placeholder(*args: object, **kwargs: object) -> None:
        return None

    def holds_the_guard(decorator: object) -> bool:
        try:
            made = decorator(placeholder)  # type: ignore[operator]
        except Exception:
            # One that cannot be applied is not read as the guard.
            return False
        return any(
            found.status is RouteStatus.GUARDED and found.actions == mark.actions
            for found in _read(_walk(made))
        )

    guard = next((index for index, each in enumerate(decorators) if holds_the_guard(each)), None)
    if guard is None:
        return _unknown(link)
    return next((note for each in decorators[guard + 1 :] if (note := _applied(each, 0))), "")


def _read(links: Sequence[object]) -> tuple[_Mark, ...]:
    """The marks along a chain of wrappers, outermost first.

    A mark says that the guard is there, not that it runs. ``functools.wraps``
    copies a guard's mark onto every wrapper put around it, so the guard is
    the innermost link that carries the mark, and everything outside it runs
    first. Unless all of that is known to call through, the guard is not
    verified: it counts as a declared check, with a note that names what is
    in the way.
    """

    carried = [_own_marks(link.link if isinstance(link, _Stop) else link) for link in links]
    owner: dict[int, int] = {}
    for index, marks in enumerate(carried):
        for mark in marks:
            owner[id(mark)] = index
    before: list[str] = []  # what stops a request before it reaches each link
    stopped = ""
    for link in links:
        before.append(stopped)
        stopped = stopped or _stops(link)
    found: list[_Mark] = []
    for marks in carried:
        # Only what the object itself carries: a function found on a class
        # through inheritance has its marks in its own __dict__, and a
        # subclass of an exempt view is not exempt.
        for mark in marks:
            if mark.status is RouteStatus.GUARDED:
                held_by = owner[id(mark)]
                note = before[held_by] or _within(links[held_by], mark)
                if note:
                    mark = _Mark(RouteStatus.DECLARED, mark.actions, note)
            if mark not in found:
                found.append(mark)
    return tuple(found)


def _marks(target: object) -> tuple[_Mark, ...]:
    """The marks on a callable and on what it wraps."""

    return _read(_walk(target))


def _unverified(marks: Iterable[_Mark], note: str) -> tuple[_Mark, ...]:
    """Guards that something outside them may never reach count as declared."""

    if not note:
        return tuple(marks)
    return tuple(
        _Mark(RouteStatus.DECLARED, mark.actions, note)
        if mark.status is RouteStatus.GUARDED
        else mark
        for mark in marks
    )


_FRAMEWORKS = frozenset({"django", "rest_framework", "flask", "starlette", "fastapi"})


def _replaced(view_class: type, name: str) -> bool:
    """Whether a class's ``name`` is the application's own code.

    False when the class has none, or has the framework's, decorated or not
    (``method_decorator(..., name="dispatch")`` wraps the framework's).
    """

    target: object = getattr(view_class, name, None)
    seen: set[int] = set()
    for _ in range(_MAX_DEPTH):
        inner = _inner(target)
        if inner is None or id(inner) in seen:
            break
        seen.add(id(inner))
        target = inner
    if target is None:
        return False
    module = getattr(target, "__module__", None)
    return not (isinstance(module, str) and module.split(".", 1)[0] in _FRAMEWORKS)


def _answer(marks: Iterable[_Mark]) -> tuple[RouteStatus, tuple[str, ...], str]:
    """One status for a set of marks: a guard counts before a word, a word before none."""

    marks = tuple(marks)
    for status in (RouteStatus.GUARDED, RouteStatus.DECLARED, RouteStatus.EXEMPT):
        chosen = [mark for mark in marks if mark.status is status]
        if chosen:
            actions = tuple(dict.fromkeys(action for mark in chosen for action in mark.actions))
            notes = tuple(dict.fromkeys(mark.note for mark in chosen if mark.note))
            return status, actions, "; ".join(notes)
    return RouteStatus.UNGUARDED, (), ""


def _name(view: object) -> str:
    view = getattr(view, "view_class", None) or getattr(view, "cls", None) or view
    module = getattr(view, "__module__", None)
    qualified = getattr(view, "__qualname__", None) or type(view).__qualname__
    return f"{module}.{qualified}" if isinstance(module, str) and module else str(qualified)


@dataclass(frozen=True)
class _Row:
    path: str
    method: str
    view: str
    marks: tuple[_Mark, ...]
    name: str = ""
    note: str = ""


def _audit(rows: Iterable[_Row], exemptions: Mapping[str, str] | None) -> RouteAudit:
    patterns = _exemptions(exemptions)
    used: set[str] = set()
    grouped: dict[tuple[object, ...], list[str]] = {}
    for row in rows:
        status, actions, note = _answer(row.marks)
        note = "; ".join(part for part in (note, row.note) if part)
        if status is RouteStatus.UNGUARDED:
            for pattern, reason in patterns.items():
                if fnmatchcase(row.path, pattern):
                    used.add(pattern)
                    status, note = RouteStatus.EXEMPT, reason
                    break
        methods = grouped.setdefault((row.path, row.view, row.name, status, actions, note), [])
        if row.method not in methods:
            methods.append(row.method)
    routes = tuple(
        RouteReport(
            path=str(path),
            methods=tuple(sorted(methods, key=_method_order)),
            view=str(view),
            status=RouteStatus(status),
            actions=tuple(actions),  # type: ignore[arg-type]
            note=str(note),
            name=str(name),
        )
        for (path, view, name, status, actions, note), methods in grouped.items()
    )
    return RouteAudit(routes, tuple(pattern for pattern in patterns if pattern not in used))


_METHOD_ORDER = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")


def _method_order(method: str) -> tuple[int, str]:
    position = _METHOD_ORDER.index(method) if method in _METHOD_ORDER else len(_METHOD_ORDER)
    return position, method


def _exemptions(exemptions: Mapping[str, str] | None) -> dict[str, str]:
    if exemptions is None:
        return {}
    if not isinstance(exemptions, Mapping):
        raise TypeError("exempt must map a path pattern to the reason the route is public.")
    for pattern, reason in exemptions.items():
        if not isinstance(pattern, str) or not pattern:
            raise TypeError("An exemption's pattern must be a non-empty string.")
        if not isinstance(reason, str) or not reason.strip():
            raise TypeError(f"The exemption {pattern!r} needs the reason the route is public.")
    return {pattern: reason.strip() for pattern, reason in exemptions.items()}


def _view_links(callback: object, view_class: type, dispatcher: str) -> list[object]:
    """What a request passes before a class's handler, outermost first.

    The wrappers around the view function the framework made, that function,
    then the class's dispatcher and its wrappers. A class that replaces the
    framework's dispatcher may never call its handlers, so nothing under it
    is verified.
    """

    links: list[object] = []
    for link in _walk(callback):
        links.append(link)
        # Django's as_view() copies the attributes of dispatch(), __wrapped__
        # among them, onto the view function: what that leads to is read
        # below, from the class.
        try:
            inner = vars(_inner(link))
        except TypeError:
            break
        if "view_class" not in inner and "cls" not in inner:
            break
    dispatch = _walk(getattr(view_class, dispatcher, None))
    if dispatch and _replaced(view_class, dispatcher):
        note = f"{dispatcher}() is replaced, so the handler's guard is not verified"
        dispatch[-1] = _Stop(note, dispatch[-1])
    return [*links, *dispatch]


def _class_rows(
    path: str,
    name: str,
    callback: object,
    view_class: type,
    methods: Iterable[str],
    dispatcher: str = "dispatch",
) -> Iterator[_Row]:
    """A class-based view: what covers every method, then each method's own."""

    before = _view_links(callback, view_class, dispatcher)
    for method in methods:
        handler = getattr(view_class, method.lower(), None)
        marks = (*_read([*before, *_walk(handler)]), *_own_marks(view_class))
        yield _Row(path, method.upper(), _name(view_class), marks, name)


# --- Django and Django REST framework ----------------------------------------------------------


def django_routes(
    urlconf: str | None = None, *, exempt: Mapping[str, str] | None = None
) -> RouteAudit:
    """Audit every URL pattern of a Django project.

    ``urlconf`` is a URLconf module's name; the default is ``ROOT_URLCONF``.
    Django must be set up. ``exempt`` maps a path pattern (``"/admin/*"``,
    matched like a shell glob against the whole path) to the reason those
    routes need no AccessGate decision.

    A function view is guarded by ``DjangoAuthorizer.require()``. A
    class-based view is guarded for the methods whose handler, or whose
    ``dispatch``, has it (``method_decorator``). A DRF view is guarded by
    ``AccessGatePermission`` in its ``permission_classes``, alone or combined
    with ``&``; combined with ``|`` it is not, because the other permission
    can allow the request. A DRF view that overrides ``dispatch()``,
    ``initial()``, ``check_permissions()`` or ``get_permissions()`` is
    reported as declared, because the permission may not be what runs. A
    method of a DRF view with no entry in ``access_gate_actions`` is
    guarded: the permission denies it.
    """

    from django.urls import get_resolver

    return _audit(_django_rows(get_resolver(urlconf).url_patterns, "/", ""), exempt)


def _django_rows(patterns: Iterable[Any], prefix: str, namespace: str) -> Iterator[_Row]:
    for pattern in patterns:
        nested = getattr(pattern, "url_patterns", None)
        route = prefix + _django_part(pattern.pattern, leaf=nested is None)
        if nested is not None:
            inner = getattr(pattern, "namespace", None)
            yield from _django_rows(
                nested,
                route,
                f"{namespace}{inner}:" if isinstance(inner, str) and inner else namespace,
            )
            continue
        callback = getattr(pattern, "callback", None)
        name = getattr(pattern, "name", None)
        name = f"{namespace}{name}" if isinstance(name, str) and name else ""
        if _drf_view(callback) is not None:
            yield from _drf_rows(route, name, callback)
        elif isinstance(view_class := getattr(callback, "view_class", None), type):
            yield from _class_rows(route, name, callback, view_class, _handled(view_class))
        else:
            yield _Row(route, _ANY_METHOD, _name(callback), _marks(callback), name)


def _django_part(pattern: object, *, leaf: bool) -> str:
    """A pattern as text. A regular expression loses the anchors that join parts."""

    text = str(pattern)
    if type(pattern).__name__ == "RegexPattern":
        text = text.removeprefix("^")
        if leaf and text.endswith("$") and not text.endswith("\\$"):
            text = text[:-1]
    return text


def _drf_view(callback: object) -> type | None:
    """The class behind a Django REST framework view, or None for any other."""

    cls = getattr(callback, "cls", None)
    if not isinstance(cls, type) or "rest_framework" not in sys.modules:
        return None
    from rest_framework.views import APIView  # type: ignore[import-untyped]

    return cls if issubclass(cls, APIView) else None


def _handled(view_class: type) -> tuple[str, ...]:
    """The HTTP methods a class-based view has a handler for.

    ``OPTIONS`` is left out where the framework answers it, and ``HEAD``
    where it goes to the ``get`` handler. A class's own ``options`` or
    ``head`` handler is a handler like any other.
    """

    names = getattr(view_class, "http_method_names", ())
    methods = [
        name
        for name in names
        if hasattr(view_class, name)
        and (name not in ("options", "head") or _replaced(view_class, name))
    ]
    return tuple(methods) or (_ANY_METHOD,)


def _drf_rows(route: str, name: str, callback: Any) -> Iterator[_Row]:
    cls = callback.cls
    initkwargs = getattr(callback, "initkwargs", None) or {}
    permissions = initkwargs.get("permission_classes", getattr(cls, "permission_classes", ()))
    actions = getattr(callback, "actions", None)
    # A ViewSet maps each method to an action; a plain view is keyed by method.
    # DRF sends HEAD to the action of GET unless the routes map it elsewhere.
    keyed = (
        [
            (method, action)
            for method, action in actions.items()
            if not (method == "head" and action == actions.get("get"))
        ]
        if isinstance(actions, Mapping)
        else [(method, method) for method in _handled(cls)]
    )
    gated = _gated(permissions)
    note = ""
    # A dispatch() that is the framework's under decorators is not replaced:
    # what those decorators do is read below.
    replaced = [
        name
        for name in _PERMISSION_METHODS
        if _overrides(cls, name) and (name != "dispatch" or _replaced(cls, name))
    ]
    before = _view_links(callback, cls, "dispatch")
    # What answers before dispatch() runs answers before the permission does.
    outside = next((found for link in before if (found := _stops(link))), "")
    if gated and replaced:
        gated, note = False, f"{replaced[0]}() is overridden, so the permission is not verified"
    elif gated and outside:
        gated, note = False, outside
    elif not gated and _mentions_gate(permissions):
        note = "AccessGatePermission is combined with | or ~, so another permission can allow"
    mapping = initkwargs.get("access_gate_actions", getattr(cls, "access_gate_actions", None))
    for method, key in keyed:
        row_note = note
        handler = getattr(cls, key, None)
        marks: tuple[_Mark, ...] = (
            *_read([*before, *_walk(handler)]),
            *_own_marks(cls),
            *_unverified(_closure_marks(handler), outside),
        )
        if gated:
            entry = mapping.get(key) if isinstance(mapping, Mapping) else None
            action = entry if isinstance(entry, str) else getattr(entry, "action", None)
            if isinstance(action, str) and action:
                per_object = "" if isinstance(entry, str) else "decided for each object"
                marks = (*marks, _Mark(RouteStatus.GUARDED, (action,), per_object))
            else:
                marks = (
                    *marks,
                    _Mark(RouteStatus.GUARDED, note="no action is mapped, so it is always denied"),
                )
        elif (replaced or outside) and _mentions_gate(permissions):
            marks = (*marks, _Mark(RouteStatus.DECLARED, _listed_actions(mapping, key)))
        yield _Row(route, method.upper(), _name(cls), marks, name, row_note)


def _listed_actions(mapping: object, key: str) -> tuple[str, ...]:
    entry = mapping.get(key) if isinstance(mapping, Mapping) else None
    action = entry if isinstance(entry, str) else getattr(entry, "action", None)
    return (action,) if isinstance(action, str) and action else ()


# What DRF calls, in this order, to reach has_permission(). A view that
# replaces one may not reach it.
_PERMISSION_METHODS = ("dispatch", "initial", "check_permissions", "get_permissions")


def _overrides(cls: type, method: str) -> bool:
    from rest_framework.views import APIView

    return getattr(cls, method, None) is not getattr(APIView, method, None)


def _is_gate(permission: object) -> bool:
    from .adapters.drf import AccessGatePermission

    return isinstance(permission, type) and issubclass(permission, AccessGatePermission)


def _operands(permission: object) -> tuple[str, tuple[object, ...]]:
    operator = getattr(getattr(permission, "operator_class", None), "__name__", "")
    operands = tuple(
        getattr(permission, name)
        for name in ("op1_class", "op2_class")
        if hasattr(permission, name)
    )
    return operator, operands


def _gated(permissions: object, depth: int = 0) -> bool:
    """Whether AccessGatePermission must allow for the request to pass."""

    if not isinstance(permissions, list | tuple) or depth > _MAX_DEPTH:
        return False
    for permission in permissions:
        if _is_gate(permission):
            return True
        operator, operands = _operands(permission)
        if operator == "AND" and any(_gated((operand,), depth + 1) for operand in operands):
            return True
    return False


def _mentions_gate(permissions: object, depth: int = 0) -> bool:
    if not isinstance(permissions, list | tuple) or depth > _MAX_DEPTH:
        return False
    return any(
        _is_gate(permission) or _mentions_gate(_operands(permission)[1], depth + 1)
        for permission in permissions
    )


def _closure_marks(handler: object) -> tuple[_Mark, ...]:
    """The marks of a function that a framework's own wrapper closes over.

    DRF's ``@api_view`` puts the decorated function behind a handler of its
    own, so a ``require()`` under ``@api_view`` is found here.
    """

    cells = getattr(getattr(handler, "__func__", handler), "__closure__", None) or ()
    found: list[_Mark] = []
    for cell in cells:
        try:
            held = cell.cell_contents
        except ValueError:  # an empty cell
            continue
        if callable(held):
            found.extend(_marks(held))
    return tuple(found)


# --- Flask -------------------------------------------------------------------------------------


def flask_routes(app: Any, *, exempt: Mapping[str, str] | None = None) -> RouteAudit:
    """Audit every URL rule of a Flask application, blueprints included.

    A view is guarded by ``FlaskAuthorizer.require()``; a ``MethodView`` is
    guarded for the methods whose handler has it, or for all of them when it
    is in the class's ``decorators``. Flask's own static-file routes are
    reported as exempt. A check made in a ``before_request`` function is not
    visible here: list those routes in ``exempt`` with the reason.
    """

    if not hasattr(app, "url_map") or not hasattr(app, "view_functions"):
        raise TypeError("flask_routes() takes a Flask application.")
    return _audit(_flask_rows(app), exempt)


def _flask_rows(app: Any) -> Iterator[_Row]:
    for rule in app.url_map.iter_rules():
        view = app.view_functions.get(rule.endpoint)
        methods = sorted(set(rule.methods or ()) - {"HEAD", "OPTIONS"}) or [_ANY_METHOD]
        endpoint = str(rule.endpoint)
        if view is None:
            for method in methods:
                yield _Row(rule.rule, method, endpoint, (), endpoint, "no view function")
            continue
        if endpoint.rpartition(".")[2] == "static" and getattr(view, "__name__", "") in (
            "<lambda>",
            "send_static_file",
        ):
            static = _Mark(RouteStatus.EXEMPT, note="static files, served by Flask")
            for method in methods:
                yield _Row(rule.rule, method, endpoint, (static,), endpoint)
            continue
        view_class = getattr(view, "view_class", None)
        if isinstance(view_class, type):
            handled = [method for method in methods if hasattr(view_class, method.lower())]
            # The class's own HEAD or OPTIONS handler is a handler like any other.
            handled += [
                method
                for method in ("HEAD", "OPTIONS")
                if method in (rule.methods or ()) and _replaced(view_class, method.lower())
            ]
            yield from _class_rows(
                rule.rule, endpoint, view, view_class, handled or methods, "dispatch_request"
            )
            continue
        for method in methods:
            yield _Row(rule.rule, method, _name(view), _marks(view), endpoint)


# --- FastAPI and Starlette ---------------------------------------------------------------------


def fastapi_routes(app: Any, *, exempt: Mapping[str, str] | None = None) -> RouteAudit:
    """Audit every route of a FastAPI or Starlette application.

    A FastAPI route is guarded when it depends on ``FastAPIAuthorizer.require()``:
    in its own parameters or ``dependencies=[...]``, in those of a router that
    includes it, in the application's, or inside another dependency. A plain
    Starlette endpoint awaits the dependency itself, so mark it with
    :func:`checks_inside`. Mounted applications are followed; a mounted
    application with no routes to read (static files, another framework) is
    one unguarded row. FastAPI's documentation routes (``/docs``,
    ``/openapi.json``) are routes like any other: exempt them or turn them
    off. Middleware is not visible here.
    """

    if not hasattr(app, "routes"):
        raise TypeError("fastapi_routes() takes a FastAPI or Starlette application.")
    return _audit(_asgi_rows(app.routes, "", 0), exempt)


starlette_routes = fastapi_routes


def _asgi_rows(routes: Iterable[Any], prefix: str, depth: int) -> Iterator[_Row]:
    for route in routes:
        flattened = getattr(route, "effective_route_contexts", None)
        if callable(flattened):
            # FastAPI keeps an included router as one entry, and flattens it itself.
            for included in flattened():
                yield from _asgi_route(included, prefix)
            continue
        path = prefix + str(getattr(route, "path", "") or "")
        if getattr(route, "endpoint", None) is not None:
            yield from _asgi_route(route, prefix)
            continue
        nested = getattr(route, "routes", None)
        mounted = getattr(route, "app", None)
        if nested and depth < _MAX_DEPTH:
            yield from _asgi_rows(nested, path, depth + 1)
        elif mounted is not None:
            yield _Row(
                f"{path}/*",
                _ANY_METHOD,
                _name(mounted),
                _marks(mounted),
                str(getattr(route, "name", "") or ""),
                "a mounted application whose routes cannot be read",
            )
        else:
            yield _Row(
                path or "?", _ANY_METHOD, _name(route), (), "", "a route that cannot be read"
            )


def _asgi_route(route: Any, prefix: str) -> Iterator[_Row]:
    endpoint = route.endpoint
    path = prefix + str(getattr(route, "path", "") or "")
    name = str(getattr(route, "name", "") or "")
    marks = (*_marks(endpoint), *_dependency_marks(getattr(route, "dependant", None)))
    methods = getattr(route, "methods", None)
    if methods:
        listed = sorted(set(methods) - {"HEAD"}) or sorted(methods)
    elif "websocket" in type(getattr(route, "original_route", route)).__name__.lower():
        listed = ["WEBSOCKET"]
    elif isinstance(endpoint, type):
        # A Starlette HTTPEndpoint: a class with a handler for each method.
        yield from _class_rows(
            path, name, None, endpoint, _endpoint_methods(endpoint) or [_ANY_METHOD]
        )
        return
    else:
        listed = [_ANY_METHOD]
    for method in listed:
        yield _Row(path, method, _name(endpoint), marks, name)


_ENDPOINT_METHODS = ("get", "head", "post", "put", "patch", "delete", "options", "query")


def _endpoint_methods(endpoint: type) -> list[str]:
    """The handlers a Starlette ``HTTPEndpoint`` will send a request to.

    Starlette looks the handler up by the request's method in lower case.
    Where its ``dispatch()`` keeps a list of the methods it allows, those are
    the handlers. An older one sends any method to the attribute of that
    name, so every method the application wrote with a lower-case name that
    takes a request is a handler, whatever it was meant to be.
    """

    handled = [method for method in _ENDPOINT_METHODS if hasattr(endpoint, method)]
    dispatch = getattr(endpoint, "dispatch", None)
    names = getattr(getattr(dispatch, "__code__", None), "co_names", ())
    if "_allowed_methods" in names or _replaced(endpoint, "dispatch"):
        return handled
    for owner in endpoint.__mro__:
        if owner.__module__.split(".", 1)[0] in _FRAMEWORKS or owner is object:
            continue
        for name, value in vars(owner).items():
            if name in handled or name != name.lower() or name.startswith("__"):
                continue
            if isinstance(value, types.FunctionType) and _takes_a_request(value):
                handled.append(name)
    return handled


def _takes_a_request(function: Callable[..., object]) -> bool:
    try:
        inspect.signature(function).bind(None, None)
    except (TypeError, ValueError):
        return False
    return True


def _dependency_marks(dependant: object) -> tuple[_Mark, ...]:
    """The marks of every dependency under a FastAPI route, however deep."""

    found: list[_Mark] = []
    pending = [dependant]
    seen: set[int] = set()
    while pending and len(seen) < 4096:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        found.extend(_marks(getattr(current, "call", None)))
        children = getattr(current, "dependencies", None)
        if isinstance(children, list | tuple):
            pending.extend(children)
    return tuple(found)


# --- python -m access_gate.routes --------------------------------------------------------------


def _load(target: str) -> object:
    module_name, _, attribute = target.partition(":")
    if not module_name or not attribute:
        raise ValueError("name the application as MODULE:ATTRIBUTE, such as myproject.app:app")
    found: object = importlib.import_module(module_name)
    for part in attribute.split("."):
        found = getattr(found, part)
    if not hasattr(found, "routes") and not hasattr(found, "url_map") and callable(found):
        found = found()  # an application factory
    return found


def _pattern(value: str) -> tuple[str, str]:
    pattern, separator, reason = value.partition("=")
    if not separator or not pattern or not reason.strip():
        raise argparse.ArgumentTypeError("write an exemption as PATTERN=REASON")
    return pattern, reason


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """``python -m access_gate.routes``: list an application's routes and their guards.

    It imports the application, which runs its code, as starting it would.
    Exit status 0 when no route is unguarded, 1 when one is (with
    ``--strict``, also when no route was found at all), 2 when the
    application could not be loaded.
    """

    out = sys.stdout if stdout is None else stdout
    parser = argparse.ArgumentParser(
        prog="python -m access_gate.routes",
        description="List an application's routes and whether an AccessGate decision guards each.",
    )
    parser.add_argument("framework", choices=("django", "flask", "fastapi", "starlette"))
    parser.add_argument(
        "target",
        nargs="?",
        help="MODULE:ATTRIBUTE of the application or of its factory; for django, the settings "
        "module (default: DJANGO_SETTINGS_MODULE)",
    )
    parser.add_argument("--urlconf", help="django: audit this URLconf instead of ROOT_URLCONF")
    parser.add_argument(
        "--exempt",
        action="append",
        default=[],
        type=_pattern,
        metavar="PATTERN=REASON",
        help="routes whose path matches the glob PATTERN need no decision, for REASON",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="also fail for a route that only declares its check, for an unused exemption, "
        "and when no route is found",
    )
    parser.add_argument("--json", action="store_true", help="print the audit as JSON")
    args = parser.parse_args(argv)
    if os.getcwd() not in sys.path:
        sys.path.insert(0, os.getcwd())
    exemptions = dict(args.exempt)
    try:
        if args.framework == "django":
            if args.target:
                os.environ["DJANGO_SETTINGS_MODULE"] = args.target
            import django

            django.setup()
            audit = django_routes(args.urlconf, exempt=exemptions)
        elif args.target is None:
            parser.error(f"{args.framework} needs MODULE:ATTRIBUTE")
        elif args.framework == "flask":
            audit = flask_routes(_load(args.target), exempt=exemptions)
        else:
            audit = fastapi_routes(_load(args.target), exempt=exemptions)
    except Exception as error:
        print(
            f"The application could not be loaded: {type(error).__name__}: {error}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        json.dump(audit.to_dict(), out, indent=2)
        out.write("\n")
    else:
        out.write(audit.describe() + "\n")
    if args.strict and not audit.routes:
        print(
            "No route was found: is this the right application or URLconf?", file=sys.stderr
        )
    return 0 if audit.ok(strict=args.strict) else 1


if __name__ == "__main__":  # pragma: no cover
    # Run the imported module, not this copy of it: the adapters mark views
    # with access_gate.routes' own classes, which a second copy of the module
    # under the name __main__ would not recognise.
    from access_gate.routes import main as _main

    raise SystemExit(_main())

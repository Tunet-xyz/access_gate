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
from dataclasses import dataclass, field, replace
from enum import Enum
from fnmatch import fnmatchcase
from functools import partial, partialmethod, update_wrapper
from typing import Any, NoReturn, TextIO, TypeVar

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
    # What a guard's mark was put on. functools.wraps copies the mark onto
    # whatever is wrapped around the guard, and this tells the guard from those.
    owner: object = field(default=None, compare=False, repr=False)
    # What the guard hands over, which the handler has to use: "filter" or "write".
    gives: str = ""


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

    def __bool__(self) -> NoReturn:
        raise TypeError(
            "A RouteAudit is no yes or no; test audit.ok, or call assert_routes_guarded(audit)."
        )

    def having(self, status: RouteStatus) -> tuple[RouteReport, ...]:
        return tuple(route for route in self.routes if route.status is status)

    @property
    def unguarded(self) -> tuple[RouteReport, ...]:
        return self.having(RouteStatus.UNGUARDED)

    @property
    def declared(self) -> tuple[RouteReport, ...]:
        return self.having(RouteStatus.DECLARED)

    @property
    def ok(self) -> bool:
        """Whether no route is unguarded."""

        return not self.unguarded

    @property
    def strictly_ok(self) -> bool:
        """Whether nothing at all is left to look at.

        No route is unguarded, none only declares its check, every exemption
        pattern matched a route, and there are routes: an audit that found
        none has looked at the wrong application or URLconf.
        """

        return bool(self.routes and not (self.unguarded or self.declared or self.unused_exemptions))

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
    if audit.strictly_ok if strict else audit.ok:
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


_NOTES = {
    "": "",
    "filter": "a list: the handler applies the filter it is given",
    "write": "a write: the handler stores in a block of the write it is given",
}
# With allow_bulk=True, in every framework.
_BULK_NOTE = "nobody decides what its bulk statements change"


def _guard(target: Target, action: str, *, gives: str = "", allow_bulk: bool = False) -> Target:
    """Mark what an adapter's ``require()`` returns. For the adapters.

    ``gives`` is "filter" for ``require_filter()``, and "write" for
    ``require_write()``, which has ``allow_bulk``.
    """

    note = f"{_NOTES[gives]}, and {_BULK_NOTE}" if allow_bulk else _NOTES[gives]
    return _mark(target, _Mark(RouteStatus.GUARDED, (action,), note, owner=target, gives=gives))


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
_CACHED_ROWS_NOTE = "a cache below the filter can answer with the rows of another caller"
_PASSES = "__access_gate_passes_through__"

# Modules whose wrappers call what they wrap or refuse the request: they
# never answer it with content the guard has not allowed. A wrapper is known
# by the module its code was written in, which functools.wraps leaves alone.
_CALLS_THROUGH = frozenset(
    {
        "contextlib",  # a context manager as a decorator: django.db.transaction.atomic
        "django.contrib.auth.decorators",
        "django.contrib.auth.mixins",
        "django.views.decorators.cache",  # cache_control, never_cache; not cache_page
        "django.views.decorators.clickjacking",
        "django.views.decorators.common",
        "django.views.decorators.csp",
        "django.views.decorators.csrf",
        "django.views.decorators.debug",
        "django.views.decorators.vary",
        "django.views.generic.base",
        "flask.views",
        "flask_login.utils",
        "rest_framework.decorators",
        "rest_framework.views",
        "rest_framework.viewsets",
        "starlette.authentication",
        "starlette.endpoints",
    }
)
# Classes whose dispatch() goes on with super().dispatch(), so that the next
# one in the class's order runs as well.
_COOPERATES = frozenset({"django.contrib.auth.mixins"})
# Where the function that as_view() returns is written.
_MAKES_VIEWS = frozenset({"django.views.generic.base", "flask.views", "rest_framework.viewsets"})
# Middleware that refuses a request and never answers it with content.
_REFUSING_MIDDLEWARE = frozenset({"django.middleware.csrf", "django.views.decorators.csrf"})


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
    :func:`checks_inside` is; it changes nothing about the wrapper. It covers
    this one function, not another that the same decorator returns.
    """

    if type(wrapper) is not types.FunctionType:
        raise TypeError("passes_through() takes the function a decorator returns.")
    setattr(wrapper, _PASSES, wrapper)
    return wrapper


@dataclass(frozen=True)
class _Stop:
    """A place where a request may be answered, with the note that says why.

    ``link`` is the callable that stands there, for the marks it carries.
    """

    note: str
    link: object = None


def _written_in(link: object) -> str:
    """The module a plain function was written in, or ''.

    The function's own globals say it, and they have to be that module's:
    ``__module__`` is copied by ``functools.wraps``, and a transparent proxy
    (``wrapt``) answers with the attributes of what it wraps.
    """

    if type(link) is not types.FunctionType:
        return ""
    name = link.__globals__.get("__name__")
    module = sys.modules.get(name) if isinstance(name, str) else None
    return str(name) if module is not None and vars(module) is link.__globals__ else ""


def _cells(function: object) -> dict[str, object]:
    """The variables a plain function closes over, by name."""

    held: dict[str, object] = {}
    if type(function) is not types.FunctionType:
        return held
    for name, cell in zip(function.__code__.co_freevars, function.__closure__ or (), strict=False):
        try:
            held[name] = cell.cell_contents
        except ValueError:  # an empty cell
            continue
    return held


def _inner(target: object) -> tuple[object, ...]:
    """What a callable calls, as far as it says, in the order to read it."""

    if isinstance(target, types.MethodType | staticmethod | classmethod):
        # These answer with the attributes of their function, __wrapped__
        # among them: the function itself runs first.
        return (target.__func__,)
    if isinstance(target, partial):
        # What runs is the function. That it says what it wraps is its own
        # claim, reached only through that function.
        return (target.func, getattr(target, "__wrapped__", None))
    if _written_in(target) == "rest_framework.decorators":
        # @api_view puts the function behind a handler that does not say so.
        return (_cells(target).get("func"),)
    return (getattr(target, "__wrapped__", None),)


def _walk(target: object, until: object = None, depth: int = 0) -> list[object]:
    """A callable and all it says it runs, in the order a request meets them.

    A Django ``method_decorator`` wrapper is followed by the wrappers its
    decorators make. The reading ends at ``until``.
    """

    links: list[object] = []
    seen: set[int] = set()
    pending = [target]
    while pending:
        link = pending.pop()
        if link is None or id(link) in seen:
            continue
        if len(links) >= _MAX_DEPTH:
            links.append(_Stop("there are too many wrappers to read"))
            break
        seen.add(id(link))
        links.append(link)
        if link is until:
            break
        links.extend(_decorated(link, depth))
        pending.extend(reversed(_inner(link)))
    return links


def _method_decorators(link: object) -> list[object] | None:
    """The decorators of a Django ``method_decorator`` wrapper, innermost first."""

    if _written_in(link) != "django.utils.decorators":
        return None
    held = _cells(link)
    decorators = held.get("decorators")
    if "method" not in held or not isinstance(decorators, list | tuple):
        return None
    return list(decorators)


def _decorated(link: object, depth: int) -> list[object]:
    """What a ``method_decorator`` puts around its method, outermost first.

    Django applies the decorators anew for every request, to a ``partial``
    that carries the method's name and attributes. They are applied here in
    the same way, to one that does nothing: what a decorator does to a view
    cannot be read before it has one.
    """

    decorators = _method_decorators(link)
    if decorators is None:
        return []
    if depth > 4:
        return [_Stop(_unknown(link))]
    method: Any = _cells(link)["method"]

    async def does_nothing_async(*args: object, **kwargs: object) -> None:
        return None

    def does_nothing(*args: object, **kwargs: object) -> None:
        return None

    asynchronous = inspect.iscoroutinefunction(method)
    placeholder = partial(does_nothing_async if asynchronous else does_nothing)
    update_wrapper(placeholder, method)
    made: object = placeholder
    for decorator in decorators:
        try:
            made = decorator(made)  # type: ignore[operator]
        except Exception:
            return [_Stop(_unknown(decorator))]
    links = _walk(made, placeholder, depth + 1)
    if not links or links[-1] is not placeholder:
        # It does not say what it wraps, so what it does cannot be read.
        links.append(_Stop(_unknown(links[-1] if links else made)))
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
    for held in _cells(target).values():
        if any(held is each for each in wrapped):
            continue
        if "cache" in type(held).__name__.lower():
            return True
        if not helper and _caches(held, True):
            return True
    return False


def _unknown(link: object) -> str:
    if type(link) is types.FunctionType:
        code = link.__code__
        module = link.__globals__.get("__name__")
        name = getattr(code, "co_qualname", None) or code.co_name
    else:
        module, name = type(link).__module__, type(link).__qualname__
    return f"{module}.{name} runs before the guard and is not known to call it"


def _middleware_stops(link: object) -> str:
    """A wrapper Django made from a middleware class: may the middleware answer?

    It may with ``process_request`` or ``process_view``, before the view, and
    with ``process_exception``, which is given the guard's refusal and can
    return a response in its place. The CSRF middleware refuses with them and
    never answers with content. A middleware that is not Django's own is not
    known.
    """

    helpers = [value for value in _cells(link).values() if _written_in(value) == _written_in(link)]
    found = [
        held["middleware"]
        for held in (_cells(link), *(_cells(helper) for helper in helpers))
        if "middleware" in held
    ]
    if not found:
        return _unknown(link)
    for middleware in found:
        kind = type(middleware)
        module = kind.__module__
        own = vars(sys.modules[module]).get(kind.__name__) if module in sys.modules else None
        if own is kind and module in _REFUSING_MIDDLEWARE:
            continue
        if (
            own is not kind
            or not module.startswith("django.")
            or any(
                hasattr(middleware, name)
                for name in ("process_request", "process_view", "process_exception")
            )
        ):
            return _CACHED_NOTE if _caches(link) else _unknown(middleware)
    return ""


def _stops(link: object) -> str:
    """Why a link may answer without calling what it wraps: a note, or ''.

    Empty only for what is known to call through or refuse: a wrapper the
    application vouched for, AccessGate's own, a binding (a bound method, a
    ``partial``) whose function is read next, and the frameworks' decorators
    that are known. Anything else is not verified, so that a decorator this
    module has never seen is never taken for harmless.
    """

    if isinstance(link, _Stop):
        return link.note
    if type(link) in (types.MethodType, partial, staticmethod, classmethod):
        return ""
    if type(link) is not types.FunctionType:
        return _CACHED_NOTE if _caches(link) else _unknown(link)
    if vars(link).get(_PASSES) is link:
        return ""
    module = _written_in(link)
    if module in _CALLS_THROUGH or module == "access_gate" or module.startswith("access_gate."):
        return ""
    if module == "django.views.decorators.http":
        # require_http_methods and its kin refuse; condition() can answer 304.
        return "" if "request_method_list" in link.__code__.co_freevars else _unknown(link)
    if module == "django.utils.decorators":
        # What the decorators of a method_decorator() make is read after it.
        return "" if _method_decorators(link) is not None else _middleware_stops(link)
    return _CACHED_NOTE if _caches(link) else _unknown(link)


def _first_stop(links: Iterable[object]) -> str:
    return next((note for link in links if (note := _stops(link))), "")


def _read(links: Sequence[object]) -> tuple[_Mark, ...]:
    """The marks along a chain of wrappers, outermost first.

    A mark says that the guard is there, not that it runs. ``functools.wraps``
    copies a guard's mark onto every wrapper put around it, so the guard is
    the one object the mark was put on, and everything outside it runs first.
    Unless all of that is known to call through, the guard is not verified:
    it counts as a declared check, with a note that names what is in the way.
    So does one that hands over a filter to a cache: the guard has decided for
    this caller, and the rows are those of another.
    """

    links = list(links)
    objects = [link.link if isinstance(link, _Stop) else link for link in links]
    carried = [_own_marks(each) for each in objects]
    before: list[str] = []  # what may stop a request before it reaches each link
    stopped = ""
    for link in links:
        before.append(stopped)
        stopped = stopped or _stops(link)

    def place(mark: _Mark) -> int | None:
        """Where the guard itself is, or None when only copies of its mark are."""

        return next((index for index, each in enumerate(objects) if each is mark.owner), None)

    guards = {
        mark.actions
        for marks in carried
        for mark in marks
        if mark.status is RouteStatus.GUARDED and place(mark) is not None
    }
    found: list[_Mark] = []
    for each, marks in zip(objects, carried, strict=True):
        # Only what the object itself carries: a function found on a class
        # through inheritance has its marks in its own __dict__, and a
        # subclass of an exempt view is not exempt.
        for mark in marks:
            if mark.status is RouteStatus.GUARDED:
                index = place(mark)
                if index is None:
                    if mark.actions in guards:
                        continue  # That guard is in the chain itself.
                    # Something that carries the mark and does not say what it wraps.
                    mark = replace(mark, status=RouteStatus.DECLARED, note=_unknown(each))
                elif before[index]:
                    mark = replace(mark, status=RouteStatus.DECLARED, note=before[index])
                elif mark.gives == "filter" and any(
                    _stops(link) == _CACHED_NOTE for link in links[index + 1 : -1]
                ):
                    mark = replace(mark, status=RouteStatus.DECLARED, note=_CACHED_ROWS_NOTE)
            if mark not in found:
                found.append(mark)
    return tuple(found)


def _marks(target: object) -> tuple[_Mark, ...]:
    """The marks on a callable and on what it wraps."""

    return _read(_walk(target))


_FRAMEWORKS = frozenset({"django", "rest_framework", "flask", "starlette", "fastapi"})


def _is_frameworks(link: object) -> bool:
    return _written_in(link).split(".", 1)[0] in _FRAMEWORKS


def _replaced(view_class: type, name: str) -> bool:
    """Whether a class's ``name`` is the application's own code.

    False when the class has none, or has the framework's, decorated or not
    (``method_decorator(..., name="dispatch")`` wraps the framework's).
    """

    links = _walk(getattr(view_class, name, None))
    return bool(links) and not _is_frameworks(links[-1])


def _answers_for(view_class: type, name: str) -> bool:
    """Whether the application can answer in place of the framework's ``name``.

    With a method of its own, or with a decorator around the framework's that
    is not known to call it.
    """

    links = _walk(getattr(view_class, name, None))
    return _replaced(view_class, name) or bool(_first_stop(links))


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
    while type(view) is partial:
        view = view.func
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


# What a class-based view is read for. as_view() can be given another one,
# which it puts on the instance in place of the class's.
_READ_FROM_THE_CLASS = (
    "dispatch",
    "handle_no_permission",
    "http_method_not_allowed",
    "initial",
    "check_permissions",
    "get_permissions",
    "permission_denied",
)


def _view_function(callback: object) -> object:
    """The function that ``as_view()`` made, under whatever is around it, or None."""

    for link in _walk(callback):
        if (
            isinstance(link, types.FunctionType)
            and _written_in(link) in _MAKES_VIEWS
            and link.__code__.co_name == "view"
        ):
            return link
    return None


def _given(callback: object) -> Mapping[str, object]:
    """The keyword arguments a view's ``as_view()`` was given.

    Django and Django REST framework set each on the instance, so that one
    comes before the class's attribute of that name.
    """

    given = _cells(_view_function(callback)).get("initkwargs")
    return given if isinstance(given, Mapping) else {}


def _view_links(callback: object, view_class: type, dispatchers: Sequence[str]) -> list[object]:
    """What a request passes before a class's handler, outermost first.

    The wrappers around the view function that ``as_view()`` made, that
    function, then the class's dispatcher and its wrappers.
    """

    links: list[object] = []
    if callback is not None:
        function = _view_function(callback)
        # Django's as_view() copies the attributes of dispatch(), __wrapped__
        # among them, onto the view function: what that leads to is read
        # below, from the class.
        links = _walk(callback, function)
        if function is None:
            links.append(
                _Stop("the view function that as_view() makes was not found under its wrappers")
            )
        links.extend(
            _Stop(f"{name}() is given to as_view(), so the guard is not verified")
            for name in _READ_FROM_THE_CLASS
            if name in _given(callback)
        )
    for dispatcher in dispatchers:
        links.extend(_dispatch_links(view_class, dispatcher))
    return links


def _dispatch_links(view_class: type, dispatcher: str) -> list[object]:
    """A class's dispatcher, as a request goes through it.

    A class that replaces the framework's dispatcher may never call its
    handlers, so nothing after it is verified. A dispatcher that is known to
    go on to the next one in the class's order (Django's
    ``LoginRequiredMixin``) is followed by that one.
    """

    links: list[object] = []
    for owner in view_class.__mro__:
        if dispatcher not in vars(owner):
            continue
        found = _walk(vars(owner)[dispatcher])
        if not found or not _is_frameworks(found[-1]):
            break
        links.extend(found)
        if _written_in(found[-1]) not in _COOPERATES:
            return links
        # What it answers a refused request with, which a class can replace.
        links.extend(_walk(getattr(view_class, "handle_no_permission", None)))
    else:
        found = []
    note = f"{dispatcher}() is replaced, so the handler's guard is not verified"
    return [*links, *found[:-1], _Stop(note, found[-1] if found else None)]


def _class_rows(
    path: str,
    name: str,
    callback: object,
    view_class: type,
    methods: Iterable[str],
    dispatchers: Sequence[str] = ("dispatch",),
    fallback: str = "",
    allowed: frozenset[str] | None = None,
) -> Iterator[_Row]:
    """A class-based view: what covers every method, then each method's own.

    ``fallback`` is the class's method that answers a method it has no
    handler for. ``allowed`` holds the methods the route lets through, when
    the route limits them.
    """

    before = _view_links(callback, view_class, dispatchers)
    own = _own_marks(view_class)
    seen: dict[str, tuple[_Mark, ...]] = {}
    for method in methods:
        marks = _read([*before, *_walk(getattr(view_class, method.lower(), None))])
        seen[method.upper()] = marks
        yield _Row(path, method.upper(), _name(view_class), (*marks, *own), name)
    yield from _other_methods(path, name, view_class, before, seen, fallback, allowed)


def _other_methods(
    path: str,
    name: str,
    view_class: type,
    before: Sequence[object],
    seen: Mapping[str, tuple[_Mark, ...]],
    fallback: str,
    allowed: frozenset[str] | None,
) -> Iterator[_Row]:
    """The methods a class has no handler for, when more than the framework answers them.

    The framework answers them with 405. Something before the handlers that
    is not known to call them can answer any method, and so can a class that
    has a ``fallback`` of its own.
    """

    others = [_ANY_METHOD] if allowed is None else sorted(allowed - set(seen) - {"HEAD"})
    if _ANY_METHOD in seen or not others:
        return
    if any(mark.status is RouteStatus.GUARDED for mark in _read(before)):
        return  # The guard is in front of every method.
    note = _first_stop(before)
    if note:
        # No better than a word, however well the handlers are guarded.
        marks: tuple[_Mark, ...] = tuple(
            _Mark(RouteStatus.DECLARED, mark.actions, note)
            for found in seen.values()
            for mark in found
            if mark.status in (RouteStatus.GUARDED, RouteStatus.DECLARED)
        )
    elif fallback and _answers_for(view_class, fallback):
        marks = _read([*before, *_walk(getattr(view_class, fallback))])
        note = f"{fallback}() is replaced, and answers every method without a handler"
    else:
        return
    marks = (*marks, *_own_marks(view_class))
    if not any(seen.values()) or any(mark.note for mark in marks):
        # Nothing here is guarded, which one row says; or a mark says why itself.
        note = ""
    for method in others:
        yield _Row(path, method, _name(view_class), marks, name, note)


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
    ``initial()``, ``check_permissions()``, ``get_permissions()`` or
    ``permission_denied()`` is reported as declared, because the permission
    may not be what decides; so is one whose subclass of the permission
    decides in its own code. A method of a DRF view with no entry in
    ``access_gate_actions`` is guarded: the permission denies it.

    The decorators of a ``method_decorator`` are applied once more, to a
    function that does nothing, as Django applies them for every request.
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
        made = _made_from_a_class(callback)
        if _drf_view(made) is not None:
            yield from _drf_rows(route, name, callback)
        elif isinstance(view_class := getattr(made, "view_class", None), type):
            yield from _class_rows(
                route,
                name,
                callback,
                view_class,
                _handled(view_class, _given(callback)),
                fallback="http_method_not_allowed",
            )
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


def _made_from_a_class(callback: object) -> Any:
    """The outermost part of a view that says which class it comes from.

    A wrapper made with ``functools.wraps`` says so itself; a plain
    ``partial`` does not. The view, when nothing says so.
    """

    for link in _walk(callback):
        if isinstance(getattr(link, "view_class", None), type) or _drf_view(link) is not None:
            return link
    return callback


def _drf_view(callback: object) -> type | None:
    """The class behind a Django REST framework view, or None for any other."""

    cls = getattr(callback, "cls", None)
    if not isinstance(cls, type) or "rest_framework" not in sys.modules:
        return None
    from rest_framework.views import APIView  # type: ignore[import-untyped]

    return cls if issubclass(cls, APIView) else None


def _handled(view_class: type, given: Mapping[str, object]) -> tuple[str, ...]:
    """The HTTP methods a class-based view has a handler for.

    ``OPTIONS`` is left out where the framework answers it, and ``HEAD``
    where it goes to the ``get`` handler. A class's own ``options`` or
    ``head`` handler is a handler like any other.
    """

    names: Any = given.get("http_method_names", getattr(view_class, "http_method_names", ()))
    methods = [
        name
        for name in names
        if hasattr(view_class, name)
        and (name not in ("options", "head") or _answers_for(view_class, name))
    ]
    return tuple(methods) or (_ANY_METHOD,)


def _drf_rows(route: str, name: str, callback: Any) -> Iterator[_Row]:
    made = _made_from_a_class(callback)
    cls = made.cls
    given = _given(callback)
    permissions = given.get("permission_classes", getattr(cls, "permission_classes", ()))
    actions = getattr(made, "actions", None)
    handled = [method for method in _handled(cls, given) if method != _ANY_METHOD]
    # Each method, the attribute that handles it and its key in access_gate_actions.
    keyed: list[tuple[str, str, str]]
    if isinstance(actions, Mapping):
        # A ViewSet maps each method to an action. DRF sends HEAD to the
        # action of GET unless the routes map it elsewhere.
        keyed = [
            (method, action, action)
            for method, action in actions.items()
            if not (method == "head" and action == actions.get("get"))
        ]
        # A handler with a method's own name answers that method, mapped or
        # not. DRF has no action for it, so no entry can allow it.
        keyed += [
            (method, method, "")
            for method in handled
            if method not in actions and not (method == "head" and "get" in actions)
        ]
    else:
        keyed = [(method, method, method) for method in handled or [_ANY_METHOD]]
    gated = _gated(permissions)
    note = ""
    # A dispatch() that is the framework's under decorators is not replaced:
    # what those decorators do is read below.
    replaced = [
        name
        for name in _PERMISSION_METHODS
        if _overrides(cls, name) and (name != "dispatch" or _replaced(cls, name))
    ]
    before = _view_links(callback, cls, ("dispatch",))
    # What answers before dispatch() runs answers before the permission does.
    outside = _first_stop(before)
    if gated and replaced:
        gated, note = False, f"{replaced[0]}() is overridden, so the permission is not verified"
    elif gated and outside:
        gated, note = False, outside
    elif not gated and (own := _own_gates(permissions)):
        note = f"{own[0]} decides in its own code, so its decision is not verified"
    elif not gated and _mentions_gate(permissions):
        note = "AccessGatePermission is combined with | or ~, so another permission can allow"
    # A permission that may not be what decides counts as a word, not a guard.
    declared = _mentions_gate(permissions) and bool(replaced or outside or _own_gates(permissions))
    mapping = given.get("access_gate_actions", getattr(cls, "access_gate_actions", None))
    seen: dict[str, tuple[_Mark, ...]] = {}
    for method, handler, key in keyed:
        marks = _read([*before, *_walk(getattr(cls, handler, None))])
        if gated:
            entry = mapping.get(key) if isinstance(mapping, Mapping) else None
            action = entry if isinstance(entry, str) else getattr(entry, "action", None)
            if isinstance(action, str) and action:
                marks = (
                    *marks,
                    _Mark(RouteStatus.GUARDED, (action,), str(getattr(entry, "note", ""))),
                )
            else:
                marks = (
                    *marks,
                    _Mark(RouteStatus.GUARDED, note="no action is mapped, so it is always denied"),
                )
        elif declared:
            marks = (*marks, _Mark(RouteStatus.DECLARED, _listed_actions(mapping, key)))
        seen[method.upper()] = marks
        yield _Row(route, method.upper(), _name(cls), (*marks, *_own_marks(cls)), name, note)
    if not gated:
        # The permission is asked before a handler is looked for, whatever the method.
        yield from _other_methods(
            route, name, cls, before, seen, "http_method_not_allowed", allowed=None
        )


def _listed_actions(mapping: object, key: str) -> tuple[str, ...]:
    entry = mapping.get(key) if isinstance(mapping, Mapping) else None
    action = entry if isinstance(entry, str) else getattr(entry, "action", None)
    return (action,) if isinstance(action, str) and action else ()


# What DRF calls, in this order, to reach has_permission() and to refuse when
# it says no. A view that replaces one may do neither.
_PERMISSION_METHODS = (
    "dispatch",
    "initial",
    "check_permissions",
    "get_permissions",
    "permission_denied",
)


def _overrides(cls: type, method: str) -> bool:
    """Whether a view has a method of its own in place of the framework's.

    AccessGate's mixin calls the next one, so it is that one which counts.
    """

    from rest_framework.views import APIView

    from .adapters.drf import AccessGateViewMixin

    classes = (each for each in cls.__mro__ if each is not AccessGateViewMixin)
    found = next(vars(each)[method] for each in classes if method in vars(each))
    return found is not getattr(APIView, method)


def _is_gate(permission: object) -> bool:
    from .adapters.drf import AccessGatePermission

    return isinstance(permission, type) and issubclass(permission, AccessGatePermission)


def _decides_itself(permission: object) -> bool:
    """Whether a subclass of AccessGatePermission replaces what makes the decision."""

    from .adapters.drf import AccessGatePermission

    return any(
        getattr(permission, name, None) is not getattr(AccessGatePermission, name)
        for name in ("has_permission", "has_object_permission")
    )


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
        if _is_gate(permission) and not _decides_itself(permission):
            return True
        operator, operands = _operands(permission)
        if operator == "AND" and any(_gated((operand,), depth + 1) for operand in operands):
            return True
    return False


def _gates(permissions: object, depth: int = 0) -> Iterator[type]:
    """Every AccessGatePermission among the permissions, however combined."""

    if not isinstance(permissions, list | tuple) or depth > _MAX_DEPTH:
        return
    for permission in permissions:
        if _is_gate(permission):
            yield permission
        else:
            yield from _gates(_operands(permission)[1], depth + 1)


def _mentions_gate(permissions: object) -> bool:
    return any(True for _ in _gates(permissions))


def _own_gates(permissions: object) -> list[str]:
    """The names of the gates that replace what makes the decision."""

    return [_name(gate) for gate in _gates(permissions) if _decides_itself(gate)]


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
        view_class = getattr(_made_from_a_class(view), "view_class", None)
        if isinstance(view_class, type):
            handled = [method for method in methods if hasattr(view_class, method.lower())]
            # The class's own HEAD or OPTIONS handler is a handler like any other.
            handled += [
                method
                for method in ("HEAD", "OPTIONS")
                if method in (rule.methods or ()) and _answers_for(view_class, method.lower())
            ]
            yield from _class_rows(
                rule.rule,
                endpoint,
                view,
                view_class,
                handled or methods,
                ("dispatch_request",),
                allowed=frozenset(methods),
            )
            continue
        for method in methods:
            yield _Row(rule.rule, method, _name(view), _marks(view), endpoint)


# --- FastAPI and Starlette ---------------------------------------------------------------------


def fastapi_routes(app: Any, *, exempt: Mapping[str, str] | None = None) -> RouteAudit:
    """Audit every route of a FastAPI or Starlette application.

    A FastAPI route is guarded when it depends on ``FastAPIAuthorizer.require()``:
    in its own parameters or ``dependencies=[...]``, in those of a router that
    includes it, in the application's, or inside another dependency. One that
    ``dependency_overrides`` replaces at the time guards nothing, and neither
    does a ``require_filter()`` in ``dependencies=[...]``: no parameter takes
    the filter there, so nothing applies it. A plain Starlette endpoint awaits
    the dependency itself, so mark it with :func:`checks_inside`. Mounted
    applications are followed; a mounted application with no routes to read
    (static files, another framework) is one unguarded row. FastAPI's
    documentation routes (``/docs``, ``/openapi.json``) are routes like any
    other: exempt them or turn them off. Middleware is not visible here.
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
    provider = getattr(route, "dependency_overrides_provider", None)
    asked, note = _dependency_marks(
        getattr(route, "dependant", None), getattr(provider, "dependency_overrides", None)
    )
    marks = (*_marks(endpoint), *asked)
    methods = getattr(route, "methods", None)
    if "websocket" in type(getattr(route, "original_route", route)).__name__.lower():
        listed = ["WEBSOCKET"]
    elif isinstance(endpoint, type):
        # A Starlette HTTPEndpoint: a class with a handler for each method.
        allowed = frozenset(str(method).upper() for method in methods) if methods else None
        handled = [method.upper() for method in _endpoint_methods(endpoint)]
        if allowed is not None:
            handled = [method for method in handled if method in allowed]
        yield from _class_rows(
            path,
            name,
            None,
            endpoint,
            handled or sorted((allowed or frozenset()) - {"HEAD"}) or [_ANY_METHOD],
            ("__await__", "dispatch"),
            "method_not_allowed",
            allowed,
        )
        return
    elif methods:
        listed = sorted(set(methods) - {"HEAD"}) or sorted(methods)
    else:
        listed = [_ANY_METHOD]
    for method in listed:
        yield _Row(path, method, _name(endpoint), marks, name, note)


_ENDPOINT_METHODS = ("get", "head", "post", "put", "patch", "delete", "options", "query")


def _endpoint_methods(endpoint: type) -> list[str]:
    """The handlers a Starlette ``HTTPEndpoint`` will send a request to.

    Starlette looks the handler up by the request's method in lower case.
    Where its ``dispatch()`` keeps a list of the methods it allows, as it does
    since Starlette 1.1, those are the handlers. An older one sends any method
    to the attribute of that name, so everything the application put on the
    class under a lower-case name and that a request can be passed to is a
    handler, whatever it was meant to be.
    """

    handled = [method for method in _ENDPOINT_METHODS if hasattr(endpoint, method)]
    dispatch = getattr(endpoint, "dispatch", None)
    names = getattr(getattr(dispatch, "__code__", None), "co_names", ())
    if "_allowed_methods" in names or _replaced(endpoint, "dispatch"):
        return handled
    seen = set(handled)
    for owner in endpoint.__mro__:
        ours = owner is object or str(owner.__module__).split(".", 1)[0] in _FRAMEWORKS
        for name, value in vars(owner).items():
            if name in seen or name != name.lower():
                continue
            seen.add(name)  # what a base class has by that name is hidden
            if ours or (name.startswith("__") and name != "__call__"):
                continue
            if _takes_a_request(value):
                handled.append(name)
    return handled


def _takes_a_request(value: object) -> bool:
    """Whether what a class body holds can be called with a request.

    What cannot be told is taken to be a handler. A property is not: what it
    gives is known only on an instance.
    """

    given: tuple[int, ...] = (1,)
    if isinstance(value, staticmethod):
        value = value.__func__
    elif isinstance(value, classmethod):
        given, value = (2,), value.__func__
    elif isinstance(value, partialmethod):
        given, value = (2,), partial(value.func, *value.args, **value.keywords)
    elif isinstance(value, types.FunctionType):
        given = (2,)
    elif isinstance(value, type):
        # What it makes is called as the response. Starlette awaits the class
        # itself where that call is a coroutine function, and that fails.
        calls = [vars(owner)["__call__"] for owner in value.__mro__ if "__call__" in vars(owner)]
        if not calls or inspect.iscoroutinefunction(calls[0]):
            return False
    elif hasattr(type(value), "__get__"):
        given = (1, 2)  # a wrapper, which may be bound as a function is
    if not callable(value):
        return False
    try:
        signature = inspect.signature(value)
    except (TypeError, ValueError):
        return True
    for count in given:
        try:
            signature.bind(*(None,) * count)
        except TypeError:
            continue
        return True
    return False


def _dependency_marks(dependant: object, overrides: object) -> tuple[tuple[_Mark, ...], str]:
    """The marks of every dependency of a FastAPI route, however deep, and a note.

    ``overrides`` is the application's ``dependency_overrides``: FastAPI calls
    the replacement, with the replacement's own dependencies, and never what
    it replaces or what that one depends on.

    A filter that no parameter takes, as in ``dependencies=[...]``, is applied
    by nobody, and nothing is stored with such a write, so their guards do not
    count.
    """

    found: list[_Mark] = []
    replaced: list[_Mark] = []
    dropped: list[_Mark] = []
    pending = list(getattr(dependant, "dependencies", None) or ())
    seen: set[int] = set()
    kept: list[object] = []  # so that no id() in seen is used again
    while pending and len(seen) < 4096:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        kept.append(current)
        call = getattr(current, "call", None)
        taken = getattr(current, "name", None) is not None
        if isinstance(overrides, Mapping) and call is not None and call in overrides:
            replaced.extend(_all_marks(current))
            current = _replacement(overrides[call])
            call = overrides[call]
        for mark in _marks(call):
            (found if taken or not mark.gives else dropped).append(mark)
        pending.extend(getattr(current, "dependencies", None) or ())
    guards = {mark.actions for mark in found if mark.status is RouteStatus.GUARDED}
    lost = [
        mark
        for mark in replaced
        if mark.status is RouteStatus.GUARDED and mark.actions not in guards
    ]
    notes = ["dependency_overrides replaces the guard"] if lost else []
    notes += dict.fromkeys(
        f"no parameter takes the {mark.gives} for {', '.join(mark.actions)}" for mark in dropped
    )
    return tuple(found), "; ".join(notes)


def _all_marks(dependant: object) -> tuple[_Mark, ...]:
    """The marks of one dependency and of all it depends on, as if nothing replaced them."""

    below, _ = _dependency_marks(dependant, None)
    return (*_marks(getattr(dependant, "call", None)), *below)


def _replacement(call: object) -> object:
    """What FastAPI makes of a replacement: its dependencies, or None if it cannot."""

    try:
        from fastapi.dependencies.utils import get_dependant

        return get_dependant(path="/", call=call)  # type: ignore[arg-type]
    except Exception:
        return None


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
        print("No route was found: is this the right application or URLconf?", file=sys.stderr)
    return 0 if (audit.strictly_ok if args.strict else audit.ok) else 1


if __name__ == "__main__":  # pragma: no cover
    # Run the imported module, not this copy of it: the adapters mark views
    # with access_gate.routes' own classes, which a second copy of the module
    # under the name __main__ would not recognise.
    from access_gate.routes import main as _main

    raise SystemExit(_main())

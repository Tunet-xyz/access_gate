"""What the guards of the adapters share: blocks, and functions, about which one says something.

Private to the adapters for Django and SQLAlchemy.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Collection
from contextvars import ContextVar
from functools import wraps
from inspect import isasyncgenfunction, isclass, isgeneratorfunction
from types import FrameType
from typing import Any, Final, Generic, ParamSpec, TypeVar, cast

if sys.version_info >= (3, 12):
    from inspect import iscoroutinefunction
else:
    from asyncio import iscoroutinefunction

_Parameters = ParamSpec("_Parameters")
_Result = TypeVar("_Result")
_Mark = TypeVar("_Mark")
_INSTALLED: Final = ("site-packages", "dist-packages")


class Marks(Generic[_Mark]):
    """What is said of the code that is running, by the blocks around it, the innermost last."""

    def __init__(self, name: str) -> None:
        self._held: ContextVar[tuple[_Mark, ...]] = ContextVar(name, default=())

    def get(self) -> tuple[_Mark, ...]:
        return self._held.get()

    def add(self, mark: _Mark) -> None:
        self._held.set((*self._held.get(), mark))

    def remove(self, mark: _Mark) -> None:
        """Take back the last one like this, if it was added here and not in another context."""

        marks = [*self._held.get()]
        for at in reversed(range(len(marks))):
            if marks[at] == mark:
                del marks[at]
                break
        self._held.set(tuple(marks))


class Scope:
    """What is a block for ``with`` and ``async with``, and a decorator for functions."""

    def _begin(self) -> None:
        raise NotImplementedError

    async def _begin_async(self) -> None:
        self._begin()

    def _end(self) -> None:
        raise NotImplementedError

    def __enter__(self) -> None:
        self._begin()

    def __exit__(self, *_: object) -> None:
        self._end()

    async def __aenter__(self) -> None:
        await self._begin_async()

    async def __aexit__(self, *_: object) -> None:
        self._end()

    def __call__(self, function: Callable[_Parameters, _Result]) -> Callable[_Parameters, _Result]:
        """The function, run in a block of it."""

        if isclass(function) or not callable(function):
            raise TypeError(
                "A guard is for a function. Of a class-based view, give it what as_view() returns."
            )
        if isgeneratorfunction(function) or isasyncgenfunction(function):
            raise TypeError(
                "A guard would be open for whoever uses this generator as well. Open it in the "
                "function that does that."
            )
        if iscoroutinefunction(function):

            @wraps(function)
            async def awaited(*args: _Parameters.args, **kwargs: _Parameters.kwargs) -> Any:
                async with self:
                    return await cast("Any", function(*args, **kwargs))

            return cast("Callable[_Parameters, _Result]", awaited)

        @wraps(function)
        def called(*args: _Parameters.args, **kwargs: _Parameters.kwargs) -> _Result:
            with self:
                return function(*args, **kwargs)

        return called


def reason_of(reason: object) -> str:
    """The reason of an exemption. It is for whoever reads the code."""

    if not isinstance(reason, str) or not reason.strip():
        raise TypeError("exempt() needs the reason why nobody decides these writes.")
    return reason.strip()


def place(libraries: Collection[str], frame: FrameType | None = None) -> str:
    """Where the application has sent a statement, or nothing if only libraries did that."""

    frame, installed = frame or sys._getframe(1), ""
    while frame is not None:
        if str(frame.f_globals.get("__name__")).partition(".")[0] not in libraries:
            found = f"{frame.f_code.co_filename}:{frame.f_lineno}"
            if not any(folder in found for folder in _INSTALLED):
                return found
            # Another package: one that stores something, or that only traces statements.
            installed = installed or found
        frame = frame.f_back
    return installed

"""What the guards of the adapters share. It needs no framework."""

from __future__ import annotations

import threading
from collections.abc import Callable
from enum import Enum
from functools import partial
from itertools import starmap
from typing import Any

import pytest

from access_gate.adapters._guards import place, reason_of


def code(name: str, path: str) -> Callable[..., Any]:
    """A function of a module that calls what it is given, in line 2 of its file."""

    module: dict[str, Any] = {"__name__": name}
    exec(compile("def ask(then):\n    return then()\n", path, "exec"), module)
    return module["ask"]


def test_whose_code_has_sent_a_statement() -> None:
    engine = code("sqlalchemy.engine", "/usr/lib/python3/dist-packages/sqlalchemy/engine.py")
    tracer = code("tracer.hooks", "/usr/lib/python3/dist-packages/tracer/hooks.py")
    queue = code("queue_of_jobs", "/venv/lib/python3.13/site-packages/queue_of_jobs.py")
    application = code("library.jobs", "/srv/library/jobs.py")

    def sent(*functions: Callable[..., Any]) -> str:
        """By one that calls the next. This module would be code of the application, too."""

        ask: Callable[..., Any] = partial(place, {"sqlalchemy", "threading"})
        for function in reversed(functions):
            ask = partial(function, ask)
        found: list[str] = []
        thread = threading.Thread(target=found.extend, args=[starmap(ask, [()])])
        thread.start()
        thread.join()
        return found[0]

    assert sent(application, engine) == "/srv/library/jobs.py:2"
    assert sent(application, tracer, engine) == "/srv/library/jobs.py:2"
    assert sent(application, engine, tracer, engine) == "/srv/library/jobs.py:2"
    # A package can store something by itself.
    assert sent(queue, engine) == "/venv/lib/python3.13/site-packages/queue_of_jobs.py:2"
    assert sent(queue, tracer, engine) == "/usr/lib/python3/dist-packages/tracer/hooks.py:2"
    assert sent(engine) == ""


def test_a_reason() -> None:
    class Reason(str, Enum):
        IMPORT = " The import checks each row. "

    assert reason_of(Reason.IMPORT) == reason_of("The import checks each row.")
    for given in (None, "", " \n", 5, b"why", ["why"]):
        with pytest.raises(TypeError, match="needs the reason"):
            reason_of(given)

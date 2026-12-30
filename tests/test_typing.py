from __future__ import annotations

import ast
import importlib
import inspect
import os
from pathlib import Path

import pytest

mypy_api = pytest.importorskip("mypy.api")
pytest.importorskip("sqlalchemy")

ROOT = Path(__file__).resolve().parents[1]


def test_built_in_policies_type_check_as_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MYPYPATH", str(ROOT / "src"))
    stdout, stderr, status = mypy_api.run(
        [
            "--config-file",
            str(ROOT / "pyproject.toml"),
            "--no-incremental",
            "--cache-dir",
            os.devnull,
            str(ROOT / "tests" / "typecheck" / "arguments.py"),
            str(ROOT / "tests" / "typecheck" / "policy_protocol.py"),
            str(ROOT / "tools" / "authorization_benchmark.py"),
        ]
    )
    assert status == 0, stdout + stderr


def _for_type_checkers() -> dict[str, tuple[ast.FunctionDef, type]]:
    """Every ``__init__`` that only a type checker sees, with its class."""

    found = {}
    package = ROOT / "src" / "access_gate"
    for path in sorted(package.rglob("*.py")):
        for cls in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(cls, ast.ClassDef):
                continue
            for part in cls.body:
                if isinstance(part, ast.If) and ast.unparse(part.test) == "TYPE_CHECKING":
                    [init] = part.body
                    assert isinstance(init, ast.FunctionDef) and init.name == "__init__"
                    module = ".".join(path.relative_to(package.parent).with_suffix("").parts)
                    found[cls.name] = init, getattr(importlib.import_module(module), cls.name)
    return found


def test_what_a_type_checker_sees_of_a_constructor_is_what_there_is() -> None:
    """A field that is added to the dataclass and not here could not be given."""

    for needed in ("django", "fastapi", "flask"):
        pytest.importorskip(needed)
    declared = _for_type_checkers()

    assert sorted(declared) == [
        "DjangoAuthorizer",
        "FastAPIAuthorizer",
        "FlaskAuthorizer",
        "ResourceSchema",
        "Subject",
    ]
    for init, cls in declared.values():
        arguments = init.args
        optional = len(arguments.args) - len(arguments.defaults)
        shown = [
            (each.arg, inspect.Parameter.POSITIONAL_OR_KEYWORD, index >= optional)
            for index, each in enumerate(arguments.args)
        ] + [
            (each.arg, inspect.Parameter.KEYWORD_ONLY, default is not None)
            for each, default in zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True)
        ]
        assert arguments.vararg is None and arguments.kwarg is None
        assert shown[1:] == [
            (each.name, each.kind, each.default is not inspect.Parameter.empty)
            for each in inspect.signature(cls).parameters.values()
        ]

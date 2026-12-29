"""Small independent model used only for differential security tests."""

from __future__ import annotations

from collections.abc import Iterable, Sequence


def deny_overrides(effects: Sequence[str]) -> str:
    """Reference truth table independent of AccessGate strategy code."""

    if "deny" in effects:
        return "deny"
    if "allow" in effects:
        return "allow"
    return "deny"


def exact_equal(left: object, right: object) -> bool:
    """Reference equality: booleans are not numbers; numeric types interoperate.

    JSON arrays and objects compare member by member under the same rules.
    """

    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, int | float) and isinstance(right, int | float):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(exact_equal, left, right))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(exact_equal(left[k], right[k]) for k in left)
    return type(left) is type(right) and left == right


def _same(left: object, right: object) -> bool | None:
    """Whether two attributes, or an item of each, are the same. None: not known."""

    return None if left is None and right is None else exact_equal(left, right)


def _any(answers: Iterable[bool | None]) -> bool | None:
    found = set(answers)
    return True if True in found else None if None in found else False


def _all(answers: Iterable[bool | None]) -> bool | None:
    found = set(answers)
    return False if False in found else None if None in found else True


def list_operator(operator: str, left: object, right: object) -> bool | None:
    """A list operator between two attributes by its definition, in three-valued logic."""

    if operator in {"not_in", "not_contains"}:
        answer = list_operator(operator.removeprefix("not_"), left, right)
        return None if answer is None else not answer
    if operator in {"in", "superset_of"}:
        return list_operator("contains" if operator == "in" else "subset_of", right, left)
    assert isinstance(left, list)
    if operator == "contains":
        return _any(_same(item, right) for item in left)
    assert isinstance(right, list)
    each = [_any(_same(item, other) for other in right) for item in left]
    return _any(each) if operator == "intersects" else _all(each)

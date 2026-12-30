"""What the adapters for document stores and vector databases share.

None of them imports a client: a filter is plain data in the store's own form,
which every client and the store's own API take.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar, Final

from ..filtering import (
    _COMPLEMENT,
    AllTests,
    Constant,
    FieldTest,
    FieldType,
    FilterNotSupported,
    Predicate,
    ResourceFilter,
)

Json = dict[str, Any]

# True of a value that is not there, unless a null says otherwise.
NEGATED: Final = frozenset({"ne", "not_in", "disjoint", "within"})


def refused(test: FieldTest, why: str) -> FilterNotSupported:
    name = "id" if test.attribute is None else f"attributes.{test.attribute}"
    return FilterNotSupported(f"resource.{name}: {why}")


class Translator(ABC):
    """From the tree of a filter to the filter of one store."""

    store: ClassVar[str]
    column_types: ClassVar[frozenset[FieldType]] = frozenset(
        {FieldType.STRING, FieldType.INTEGER, FieldType.BOOLEAN, FieldType.INTEGER_TEXT}
    )
    # Whether an empty list and a missing one are the same to the store.
    empty_is_missing: ClassVar[bool] = True

    @abstractmethod
    def constant(self, value: bool) -> Json:
        """Every document, or none."""

    @abstractmethod
    def every(self, parts: list[Json]) -> Json: ...

    @abstractmethod
    def some(self, parts: list[Json]) -> Json: ...

    @abstractmethod
    def test(self, test: FieldTest) -> Json: ...

    def of(self, rows: ResourceFilter) -> Json:
        if not isinstance(rows, ResourceFilter):
            raise TypeError("rows must be a ResourceFilter.")
        return self._of(rows.predicate)

    def _of(self, predicate: Predicate) -> Json:
        if isinstance(predicate, Constant):
            return self.constant(predicate.value)
        if isinstance(predicate, FieldTest):
            self._check(predicate)
            return self.test(predicate)
        everything = isinstance(predicate, AllTests)
        if not predicate.parts:
            return self.constant(everything)
        parts = [self._of(part) for part in predicate.parts]
        return self.every(parts) if everything else self.some(parts)

    def _check(self, test: FieldTest) -> None:
        column = test.field
        if test.operator not in _COMPLEMENT:
            raise refused(test, f"{self.store} has no operator {test.operator!r}.")
        if column.type not in self.column_types:
            raise refused(
                test,
                f"{self.store} stores no {column.type.value}. "
                "Declare the field as what the documents have, such as FieldType.STRING.",
            )
        if not column.many:
            return
        if column.type is FieldType.BOOLEAN:
            raise refused(test, f"a list of booleans cannot be filtered in {self.store}.")
        if (
            self.empty_is_missing
            and column.nullable
            and (
                test.operator in {"any", "none"}
                or test.matches_null is not (test.operator in NEGATED)
            )
        ):
            raise refused(
                test,
                f"an empty list and none at all are the same to {self.store}. "
                "Declare the field nullable=False; a document without it then has an empty list.",
            )

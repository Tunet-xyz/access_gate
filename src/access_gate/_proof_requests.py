"""The requests that stand for every request there can be.

Internal to :mod:`access_gate.proofs`.

:mod:`access_gate._proof_questions` says what the policies ask of a request.
Which outcomes the answers can have is worked out here, with a request for each:

1. For every attribute there are values to try: each value that a question can
   tell from the others, and enough of those that none can. What makes no
   difference to any question is left out, so these are few.
2. The attributes are given their values one after the other, and the lists
   their items. As soon as all is known that a question reads, it is answered.
3. After each step many cases are the same for what is still to come: nothing
   that is open can tell them apart any more. One of them is kept. Once a
   policy denies, for example, it no longer matters what the others would say.

What is left is a request for every outcome there is, for the engine to decide.
"""

from __future__ import annotations

import math
from bisect import bisect_left
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from itertools import chain, combinations, count, islice, product
from typing import Final, NamedTuple, cast
from uuid import UUID

from ._proof_questions import (
    _AUTHENTICATED,
    _FIXED,
    _INDETERMINATE,
    _ROLES,
    _SUBJECT_ID,
    _Decisions,
    _Evidence,
    _Follower,
    _Group,
    _is_number,
    _key,
    _label,
    _Question,
    _Ref,
    _World,
)
from .abac import MAX_COLLECTION_ITEMS, MAX_FALLBACK_COMPARISONS, MISSING, AttributeSource
from .request_schema import (
    _ANYTHING,
    _ARRAY,
    _IMPOSSIBLE,
    _NO_SCHEMA,
    _NOT_DESCRIBED,
    _OBJECT,
    _Absent,
    _Attributes,
    _Check,
    _Declared,
    _Scope,
)
from .types import AuthorizationRequest, Effect, Resource, Subject

_Chosen = dict[_Ref, object]

_CONTAINERS: Final = frozenset({_ARRAY, _OBJECT})
# Types of which a caller cannot choose many different values that have one hash.
_SAFE_ITEMS: Final = frozenset({"string", "boolean", "null"})
_MAX_LINKED_LISTS: Final = 4

PLAIN_VALUES_ASSUMED: Final = (
    "Attributes that are compared with each other, and the items of lists among them, "
    "are text, numbers, booleans or null."
)
SMALL_LISTS_ASSUMED: Final = (
    "Lists hold text, numbers, booleans or null, and take no more than "
    f"{MAX_FALLBACK_COMPARISONS:,} comparisons to compare with one another."
)
PLAIN_TEXT_ASSUMED: Final = (
    "Text is plain text, and not a member of a text enum or of another subclass of str."
)

#: Among the values to try for an attribute: a list, whose items are chosen later.
_LIST: Final = object()


class _Held(tuple[object, ...]):
    """The items of such a list, as far as they are chosen."""

    __slots__ = ()


# -- the values there are to try -------------------------------------------------------------------


def _holds(declared: _Declared, value: object) -> bool:
    if value is _IMPOSSIBLE:
        return False
    check = _Check(suggest=False)
    declared.check(value, "", check)
    return not check.found


def _python_values() -> list[Callable[[], object]]:
    """Makers of values that an application can pass and that no policy document can hold."""

    number = count(1)
    start = datetime(2000, 1, 1, tzinfo=timezone.utc)
    return [
        lambda: UUID(int=next(number)),
        lambda: Decimal(next(number)),
        lambda: start.date() + timedelta(days=next(number)),
        lambda: start + timedelta(days=next(number)),
    ]


def _fresh(taken: set[str]) -> str:
    index = len(taken)
    while True:
        index += 1
        name = f"other-{index}"
        if name not in taken:
            taken.add(name)
            return name


def _infinite(number: float) -> bool:
    # An integer can be too large to ask math.isinf about.
    return isinstance(number, float) and math.isinf(number)


def _whole_numbers(low: float | None, high: float | None, wanted: int) -> list[int]:
    """Up to ``wanted`` whole numbers between two bounds, those nearest to zero if possible."""

    if low == math.inf or high == -math.inf:
        return []
    least = None if low is None or _infinite(low) else math.floor(low) + 1
    most = None if high is None or _infinite(high) else math.ceil(high) - 1
    first = max(least or 0, 0) if most is None or most >= 0 else most
    found = list(range(first, first + wanted if most is None else min(first + wanted, most + 1)))
    below = first - 1
    while len(found) < wanted and (least is None or below >= least):
        found.append(below)
        below -= 1
    return sorted(found)


def _floats_between(low: float, high: float, wanted: int) -> list[float]:
    """Up to ``wanted`` floats between two numbers, of which neither is infinite."""

    try:
        step = (high - low) / (wanted + 1)
        found = [float(low + step * index) for index in range(1, wanted + 1)]
        if all(a < b for a, b in zip([low, *found], [*found, high], strict=True)):
            return found
        at = math.nextafter(float(low), -math.inf)
    except OverflowError:  # An integer beyond every float.
        return []
    found = []
    while len(found) < wanted and at < high:
        if at > low:
            found.append(at)
        at = math.nextafter(at, math.inf)
    return found


def _between(low: float | None, high: float | None, wanted: int) -> list[float]:
    """Numbers between two bounds, for ``wanted`` attributes in any order there can be.

    With as many whole numbers as attributes, every order can be had. Where
    there are fewer, all of them are taken, and as many other numbers before,
    between and after them.
    """

    whole = _whole_numbers(low, high, wanted)
    if len(whole) == wanted or low is None or high is None or _infinite(low) or _infinite(high):
        return [*whole]
    edges: list[float] = [low, *whole, high]
    return [
        *whole,
        *(
            number
            for after, before in zip(edges, edges[1:], strict=False)
            for number in _floats_between(after, before, wanted)
        ),
    ]


def _gaps(bounds: Sequence[float], wanted: int = 1) -> list[float]:
    """Numbers below, between each neighbouring pair of, and above ``bounds``."""

    edges: list[float | None] = [None, *bounds, None]
    return [
        number
        for low, high in zip(edges, edges[1:], strict=False)
        for number in _between(low, high, wanted)
    ]


class _Linked:
    """Lists that are compared with each other, and what is looked for in them."""

    __slots__ = ("items", "lists", "questions", "singles")

    def __init__(self, lists: tuple[_Ref, ...], questions: Sequence[_Question]) -> None:
        self.lists = lists
        self.questions = [question for question in questions if question.lists & {*lists}]
        #: The attributes that one of the questions looks for in them.
        self.singles = {
            ref for question in self.questions for ref in question.refs if ref not in question.lists
        }
        #: The items to try, by their keys.
        self.items: dict[object, object] = {}


def _linked(group: _Group, lists_there_are: Collection[_Ref]) -> list[_Linked]:
    """The lists of ``group``, those together that a question compares."""

    asking = [
        question
        for question in group.questions
        if question.lists and all(ref in lists_there_are for ref in question.lists)
    ]
    together: list[frozenset[_Ref]] = []
    for question in asking:
        joined = [lists for lists in together if not lists.isdisjoint(question.lists)]
        apart = [lists for lists in together if lists.isdisjoint(question.lists)]
        together = [*apart, question.lists.union(*joined)]
    return [_Linked(tuple(ref for ref in group.refs if ref in lists), asking) for lists in together]


#: The attributes that can hold a value, and the lists that can have it as an item.
_Holders = tuple[frozenset[_Ref], frozenset[_Ref]]


class _Values:
    """Values for the attributes of one group, and for the items of its lists.

    Which values they are makes no difference, only which of them are equal,
    which of them a question names, of what sort they are and, for numbers in
    order, between which bounds they lie. So of values that differ in nothing
    else there are as many as the group can need at once, or as there are.
    """

    def __init__(
        self,
        group: _Group,
        can: Mapping[_Ref, _Declared],
        items: Mapping[_Ref, _Declared],
        linked: Sequence[_Linked],
        taken: set[str],
        every_constant: bool,
    ) -> None:
        self._can, self._items, self._linked = can, items, linked
        self._textual = group.textual
        self._able: dict[tuple[_Ref, object], bool] = {}
        #: Values that a question names.
        self.named: list[object] = []
        #: Other values of a kind of which there is no end, in lists of values
        #: that differ in nothing.
        self.alike: list[list[object]] = []
        #: The rest: numbers between bounds, and other values the schema lists.
        self.others: list[object] = []
        self._endless: list[tuple[_Holders, object]] = []

        listed = {
            _key(value): value
            for declared in (*can.values(), *items.values())
            for value in (*(declared.values or ()), True, False)
            if value is not None and _key(value) not in group.constants
        }
        bounds: list[float] = []
        numeric = 0
        if group.ordered:
            numeric = self._wanted(
                (
                    frozenset(ref for ref, declared in can.items() if declared.can_be_number()),
                    frozenset(ref for ref, declared in items.items() if declared.can_be_number()),
                )
            )
            known = [*group.constants.values(), *(listed.values() if numeric > 1 else ())]
            bounds = sorted({cast(float, value) for value in known if _is_number(value)})

        self._add_endless(group, listed.keys(), taken)
        counted: dict[object, int] = {}
        for named, values in ((True, group.constants), (False, listed)):
            for key, value in values.items():
                who = self.holders(value)
                if not any(who):
                    continue
                number = group.ordered and _is_number(value)
                reading = [question for question in group.questions if key in question.constants]
                asking = tuple(question.index for question in reading)
                if (number and (named or numeric > 1)) or (
                    named and (every_constant or any(question.distinct for question in reading))
                ):
                    pass  # Each of them differs from every other one.
                elif not named and not number and self._covered(value, who):
                    continue
                else:
                    place = bisect_left(bounds, cast(float, value)) if number else None
                    alike = (place, who, asking, self._sort(value))
                    if counted.get(alike, 0) >= self._wanted(who):
                        continue
                    counted[alike] = counted.get(alike, 0) + 1
                (self.named if named else self.others).append(value)
        if numeric:
            self.others += [
                number for number in _gaps(bounds, numeric) if any(self.holders(number))
            ]
        self._add_containers()
        for lists in linked:
            lists.items = self._items_of(lists)

    def _wanted(self, who: _Holders) -> int:
        """How many different values these can need at once.

        One for each attribute, and for lists that are compared with each
        other one for each choice of which of them have it.
        """

        most = max((len(who[1].intersection(each.lists)) for each in self._linked), default=0)
        return len(who[0]) + (1 << min(most, _MAX_LINKED_LISTS)) - 1

    def _items_of(self, linked: _Linked) -> dict[object, object]:
        """The items to try in these lists."""

        found: dict[object, object] = {}
        for question in linked.questions:
            found.update(question.constants)
        counted: dict[object, int] = {}
        for value in (*self.named, *chain.from_iterable(self.alike), *self.others, None):
            key = _key(value)
            able = frozenset(ref for ref in linked.lists if self.can_have(ref, value))
            if key in found or not able:
                continue
            if not linked.singles:
                # Nothing is looked for in them, so only which of the lists
                # have it matters. A null is another matter to two lists.
                alike = (able, value is None)
                counted[alike] = counted.get(alike, 0) + 1
                if counted[alike] >= 1 << len(able):
                    continue
            found[key] = value
        return found

    def holders(self, value: object) -> _Holders:
        return (
            frozenset(ref for ref, declared in self._can.items() if _holds(declared, value)),
            frozenset(ref for ref in self._items if self.can_have(ref, value)),
        )

    def can_have(self, ref: _Ref, item: object) -> bool:
        """Whether the list ``ref`` can have ``item``."""

        key = (ref, _key(item))
        able = self._able.get(key)
        if able is None:
            able = self._able[key] = _holds(self._items[ref], item) and (
                ref != _ROLES or item != ""
            )
        return able

    def _sort(self, value: object) -> object:
        """What can be told of ``value`` besides what it is equal to.

        A null is no match for another null, and an empty text is nobody's
        name. And to a policy about an owner or a tenant only text is one.
        """

        if value is None or value == "":
            return _key(value)
        return self._textual and type(value) is str

    def _covered(self, value: object, who: _Holders) -> bool:
        """Whether those ``who`` can hold ``value`` can hold others like it, without end."""

        sort = self._sort(value)
        return any(
            sort == other and who[0] <= more[0] and who[1] <= more[1]
            for more, other in self._endless
        )

    def _add_endless(self, group: _Group, listed: Collection[object], taken: set[str]) -> None:
        integers = (
            number
            for number in count(1)
            if _key(number) not in group.constants and _key(number) not in listed
        )
        makers: list[Callable[[], object]] = [lambda: _fresh(taken), *_python_values()]
        if not group.ordered:
            makers.insert(1, lambda: next(integers))
        for make in makers:
            value = make()
            who = self.holders(value)
            if any(who) and not self._covered(value, who):
                self._endless.append((who, self._sort(value)))
                self.alike.append([value, *(make() for _ in range(self._wanted(who) - 1))])

    def _add_containers(self) -> None:
        """A list and an object, for what can hold nothing else."""

        for ref, declared in chain(self._can.items(), self._items.items()):
            for kind in sorted(_CONTAINERS & (declared.types or frozenset())):
                if kind == _ARRAY and ref in self._items and declared is self._can.get(ref):
                    continue  # Its items are chosen one by one.
                value = _Declared(
                    frozenset({kind}), items=declared.items, attributes=declared.attributes
                ).sample({})
                who = self.holders(value) if value is not _IMPOSSIBLE else (frozenset(),) * 2
                if any(who) and not self._covered(value, who):
                    self.others.append(value)


class _Choices:
    """The values to try for one attribute, the usual ones first."""

    __slots__ = ("after", "alike", "before")

    def __init__(
        self,
        before: Iterable[object] = (),
        alike: Iterable[list[object]] = (),
        after: Iterable[object] = (),
    ) -> None:
        self.before = [*before]
        #: Of each of these lists, only the values in use and one more.
        self.alike = [*alike]
        self.after = [*after]

    def all(self) -> list[object]:
        return [*self.before, *chain.from_iterable(self.alike), *self.after]

    def beside(
        self, in_use: Collection[object], key: Callable[[object], object]
    ) -> Iterator[object]:
        """The values that make a difference when others have those ``in_use``."""

        yield from self.before
        for alike in self.alike:
            # Of those that nothing has yet, one is like the other.
            unused = True
            for value in alike:
                if key(value) in in_use:
                    yield value
                elif unused:
                    unused = False
                    yield value
        yield from self.after


def _not_a_list(declared: _Declared) -> object:
    """A value that no operator takes for a list, or ``_IMPOSSIBLE``."""

    if declared.types is None:
        return "text"
    others = declared.types - _CONTAINERS
    if others:
        return _Declared(others, values=declared.values).sample({})
    # A list that has a NaN in it, or that is too long.
    found = declared.with_nan()
    if found is _IMPOSSIBLE and _ARRAY in declared.types:
        item = (declared.items or _ANYTHING).sample({})
        if item is not _IMPOSSIBLE:
            found = (item,) * (MAX_COLLECTION_ITEMS + 1)
    return found


# -- one attribute after the other ----------------------------------------------------------------


class _Item(NamedTuple):
    """The step that decides which of some lists have an item."""

    linked: int
    key: object


_Step = _Ref | _Item


class _Case(NamedTuple):
    """What the attributes hold as far as they are chosen, and what follows from it."""

    #: What the policies make of it.
    state: int
    #: The questions about lists that wait for more items, and what is known.
    followed: tuple[tuple[int, object], ...]
    chosen: _Chosen


class _Walk:
    """Chooses what the attributes hold, and keeps one case of those that are alike.

    It stops when it has looked at as many cases as it may, and can go on from
    there later.
    """

    def __init__(self, requests: _Requests, present: bool) -> None:
        self._requests = requests
        self._present = present
        self._decisions = requests.decisions
        self._questions = requests.world.questions
        self._linked = requests.linked
        #: How many cases were looked at, and how many may be.
        self.spent = self._allowed = 0
        #: One of those that are alike, with all attributes chosen until some step.
        self.cases = [_Case(self._decisions.start, (), {})]
        self._at = 0
        self._looking = self._look()
        self._choices = {
            ref: choices
            for ref, choices in requests.choices.items()
            if present or ref[0] is not AttributeSource.RESOURCE
        }
        self._keys: dict[int, tuple[object, object]] = {}
        self._answers: dict[tuple[object, ...], object] = {}
        self._followers: dict[tuple[object, ...], tuple[_Follower, int]] = {}
        self._possible: dict[tuple[object, ...], bool] = {}
        self._ruled: dict[tuple[object, ...], frozenset[tuple[_Ref, int]]] = {}
        self._needing: dict[tuple[int, int], list[_Ref]] = {}

        self._group = {
            question.index: number
            for number, linked in enumerate(self._linked)
            for question in linked.questions
        }
        self._steps = self._order()
        self._place = {step: number for number, step in enumerate(self._steps)}
        self._tied = [ref for ref in requests.tied if ref in self._place]
        #: By step, the questions that all attributes are chosen for with it.
        self._complete: dict[int, list[_Question]] = {}
        #: By attribute, the questions that its value makes a difference to.
        self._reading: dict[_Ref, set[int]] = {
            step: set() for step in self._steps if not isinstance(step, _Item)
        }
        for question in self._questions:
            if question.index in self._decisions.open[self._decisions.start]:
                read = {ref for ref in question.refs if ref in self._choices}
                places = [self._place[ref] for ref in read]
                self._complete.setdefault(max(places, default=-1), []).append(question)
                if _AUTHENTICATED in self._choices and not read.isdisjoint(requests.signed_in):
                    read.add(_AUTHENTICATED)
                for ref in read:
                    self._reading[ref].add(question.index)

    # -- the order -------------------------------------------------------------------------------

    def _needs(self, question: _Question) -> set[_Step]:
        """The steps that ``question`` depends on, and those that have to come before them."""

        found: set[_Step] = {ref for ref in question.refs if ref in self._choices}
        if question.index in self._group and question.lists <= self._choices.keys():
            number = self._group[question.index]
            linked = self._linked[number]
            # What is looked for in a list can be any item.
            alone = question.follow is not None and not linked.singles.intersection(question.refs)
            follower = question.follow({}) if question.follow and alone else None
            found |= {
                _Item(number, key)
                for key in linked.items
                if follower is None or follower.matters(key)
            }
            found |= {ref for ref in (*linked.lists, *linked.singles) if ref in self._choices}
        if _AUTHENTICATED in self._choices and not found.isdisjoint(self._requests.signed_in):
            found.add(_AUTHENTICATED)
        return found

    def _order(self) -> list[_Step]:
        """The steps in an order in which few policies are half decided at a time.

        What the invariant applies to comes first: nothing else matters where
        it does not. Then one policy after the other, always the one that
        takes the least to decide.
        """

        needs = {
            index: self._needs(self._questions[index])
            for index in sorted(self._decisions.open[self._decisions.start])
        }
        uses: dict[_Step, int] = {}
        for steps in needs.values():
            for step in steps:
                uses[step] = uses.get(step, 0) + 1
        lists = {ref for linked in self._linked for ref in linked.lists}
        listed = {
            _Item(number, key): index
            for number, linked in enumerate(self._linked)
            for index, key in enumerate(linked.items)
        }
        refs = {ref: index for index, ref in enumerate(self._choices)}

        def rank(step: _Step) -> tuple[int, int, int]:
            if isinstance(step, _Item):
                return 3, step.linked, listed[step]
            return (
                0 if step == _AUTHENTICATED else 2 if step in lists else 1,
                -uses[step],
                refs[step],
            )

        weight = {ref: math.log2(1 + len(each.all())) for ref, each in self._choices.items()}
        done: dict[_Step, None] = {}
        first, *engines = self._decisions.reads
        for policies in (first, chain.from_iterable(engines)):
            waiting = [
                *dict.fromkeys(
                    frozenset[_Step]().union(*(needs[index] for index in questions))
                    for questions in policies
                    if questions <= needs.keys()
                )
            ]
            while waiting:
                nearest = min(
                    waiting,
                    key=lambda steps: sum(
                        1 if isinstance(step, _Item) else weight[step]
                        for step in steps
                        if step not in done
                    ),
                )
                left = [step for step in nearest if step not in done]
                done.update(dict.fromkeys(sorted(left, key=rank)))
                waiting = [steps for steps in waiting if not steps <= done.keys()]
        return [*done]

    # -- the cases -------------------------------------------------------------------------------

    def go_on(self, most: int) -> bool:
        """Look at up to ``most`` more cases, and say whether there are no others."""

        self._allowed = self.spent + most
        return next(self._looking, True)

    def _one_more(self) -> Iterator[bool]:
        """Count a case, once it may be looked at."""

        while self.spent == self._allowed:
            yield False
        self.spent += 1

    def _look(self) -> Iterator[bool]:
        """Take one step after the other, and stop where no more cases may be looked at."""

        if not self._steps:
            yield from self._one_more()  # Nothing is read, and there is one case.
        begin = self._decisions.start
        for question in self._complete.get(-1, ()):
            # None of the attributes it reads can be there.
            begin = self._decisions.after(begin, question.index, self._answer(question, {}))
        self.cases = [_Case(begin, (), {})]
        for place, step in enumerate(self._steps):
            self._at = place
            found: dict[object, _Case] = {}
            for case in self.cases:
                following = (
                    self._with_item(case, step, place)
                    if isinstance(step, _Item)
                    else self._with_value(case, step, place)
                )
                for after in following:
                    yield from self._one_more()
                    found.setdefault(self._difference(after, place), after)
            self.cases = [*found.values()]

    def mattering(self) -> list[_Ref]:
        """The attributes whose values tell the cases apart."""

        states = {case.state for case in self.cases}
        return sorted({ref for state in states for ref in self._needed(state, self._at)})

    def _key(self, value: object) -> object:
        if type(value) is _Held:
            return _LIST  # What its items are is known to the questions about them.
        known = self._keys.get(id(value))
        if known is None or known[0] is not value:
            known = self._keys[id(value)] = (value, _key(value))
        return known[1]

    def _needed(self, state: int, place: int) -> list[_Ref]:
        """The attributes chosen until ``place`` that an open question reads."""

        key = (state, place)
        found = self._needing.get(key)
        if found is None:
            reads = (self._questions[index].refs for index in sorted(self._decisions.open[state]))
            found = self._needing[key] = [
                ref
                for ref in dict.fromkeys(chain.from_iterable(reads))
                if self._place.get(ref, len(self._steps)) <= place
            ]
        return found

    def _difference(self, case: _Case, place: int) -> object:
        """All of ``case`` that can make a difference to what comes after ``place``."""

        chosen = case.chosen
        return (
            case.state,
            case.followed,
            tuple(self._key(chosen[ref]) for ref in self._needed(case.state, place)),
            self._ruled_out(chosen, place),
        )

    def _case(self, state: int, followed: Iterable[tuple[int, object]], chosen: _Chosen) -> _Case:
        waiting = self._decisions.open[state]
        return _Case(state, tuple(sorted(each for each in followed if each[0] in waiting)), chosen)

    def _can_be(self, ref: _Ref, chosen: _Chosen) -> bool:
        """Whether a request can hold what was chosen for ``ref``, beside the rest."""

        tied = self._requests.tied
        beside = [other for other in self._tied if other in chosen] if ref in tied else [ref]
        said = ((other, tied[other].index(chosen[other])) for other in beside if other != ref)
        key = (ref, self._key(chosen[ref]), *said)
        found = self._possible.get(key)
        if found is None:
            among = {other: chosen[other] for other in beside}
            found = self._possible[key] = self._requests.build(among, self._present) is not None
        return found

    def _ruled_out(self, chosen: _Chosen, place: int) -> frozenset[tuple[_Ref, int]]:
        """What those that come after ``place`` cannot hold because of what is ``chosen``.

        Each rule that ties attributes to each other is about two of them: this
        one is there, so that one is. So whether several can hold something
        together depends on no more than this.
        """

        later = [ref for ref in self._tied if self._place[ref] > place]
        if not later:
            return frozenset()
        tied = self._requests.tied
        beside = {ref: chosen[ref] for ref in self._tied if ref in chosen}
        key = (place, *((ref, tied[ref].index(value)) for ref, value in beside.items()))
        found = self._ruled.get(key)
        if found is None:
            found = self._ruled[key] = frozenset(
                (ref, number)
                for ref in later
                for number, value in enumerate(tied[ref].examples)
                if self._requests.build({**beside, ref: value}, self._present) is None
            )
        return found

    def _answer(self, question: _Question, chosen: _Chosen, known: object = None) -> object:
        """The answer of ``question``, of whose lists all is ``known`` that matters to it."""

        key = (
            question.index,
            known,
            *(self._key(chosen[ref]) if ref in chosen else None for ref in question.refs),
        )
        if key not in self._answers:
            request = self._requests.build(chosen, self._present)
            if request is None:
                self._requests.world.limit("A request that there should be cannot be made.")
            self._answers[key] = _INDETERMINATE if request is None else question.ask(request)
        return self._answers[key]

    def _follower(self, question: _Question, chosen: _Chosen) -> tuple[_Follower, int]:
        """How the answer to ``question`` comes about, and the last step that matters to it."""

        singles = (ref for ref in question.refs if ref not in question.lists)
        key = (
            question.index,
            *(self._key(chosen[ref]) if ref in chosen else None for ref in singles),
        )
        found = self._followers.get(key)
        if found is None:
            follow = cast("Callable[[Mapping[_Ref, object]], _Follower]", question.follow)
            follower, number = follow(chosen), self._group[question.index]
            places = (
                self._place.get(_Item(number, item), -1)
                for item in self._linked[number].items
                if follower.matters(item)
            )
            found = self._followers[key] = (follower, max(places, default=-1))
        return found

    def _with_value(self, case: _Case, ref: _Ref, place: int) -> Iterator[_Case]:
        """``case`` with each value of ``ref`` that can make a difference."""

        if self._reading[ref].isdisjoint(self._decisions.open[case.state]):
            yield case  # It makes none any more.
            return
        in_use = {self._key(case.chosen[other]) for other in self._needed(case.state, place - 1)}
        for value in self._choices[ref].beside(in_use, self._key):
            chosen = {**case.chosen, ref: _Held() if value is _LIST else value}
            if not self._can_be(ref, chosen):
                continue
            state, followed = case.state, [*case.followed]
            for question in self._complete.get(place, ()):
                if question.index not in self._decisions.open[state]:
                    continue
                known = None
                if question.lists and all(
                    type(chosen.get(other)) is _Held for other in question.lists
                ):
                    follower, last = self._follower(question, chosen)
                    known = follower.start
                    if last > place:
                        followed.append((question.index, known))
                        continue
                answer = self._answer(question, chosen, known)
                state = self._decisions.after(state, question.index, answer)
            yield self._case(state, followed, chosen)

    def _with_item(self, case: _Case, step: _Item, place: int) -> Iterator[_Case]:
        """``case`` with the item in each selection of the lists that can make a difference."""

        following: dict[int, tuple[_Follower, int]] = {}
        for index, _ in case.followed:
            if self._group[index] == step.linked:
                follower, last = self._follower(self._questions[index], case.chosen)
                if follower.matters(step.key):
                    following[index] = follower, last
        if not following:
            yield case
            return
        linked = self._linked[step.linked]
        item = linked.items[step.key]
        asked = frozenset[_Ref]().union(*(self._questions[index].lists for index in following))
        able = [ref for ref in linked.lists if ref in asked and self._requests.can_have(ref, item)]
        for held in chain.from_iterable(combinations(able, size) for size in range(len(able) + 1)):
            chosen = {
                **case.chosen,
                **{ref: _Held((*cast(_Held, case.chosen[ref]), item)) for ref in held},
            }
            state = case.state
            followed: list[tuple[int, object]] = []
            for index, known in case.followed:
                if index in following:
                    follower, last = following[index]
                    known = follower.step(known, step.key, held)
                    if last == place or known == follower.final:
                        answer = self._answer(self._questions[index], chosen, known)
                        state = self._decisions.after(state, index, answer)
                        continue
                followed.append((index, known))
            yield self._case(state, followed, chosen)


# -- the requests ---------------------------------------------------------------------------------


def _nest(target: dict[str, object], path: Sequence[str], value: object) -> None:
    for segment in path[:-1]:
        inner = target.get(segment)
        # A copy, because an object that is there can be the value of others too.
        inner = {**inner} if isinstance(inner, dict) else {}
        target[segment] = inner
        target = inner
    target[path[-1]] = value


def _always_absent(ref: _Ref) -> bool:
    source, path = ref
    if source is AttributeSource.CONTEXT:
        return False
    first, *rest = path.split(".")
    if first == "attributes":
        return not rest
    return first not in _FIXED[source] or bool(rest)


class _Tied:
    """What the value of an attribute says about those of others: one of two things.

    Whether the subject is signed in, whether it has a name, and else whether
    the attribute is there at all.
    """

    __slots__ = ("_first", "examples")

    def __init__(self, ref: _Ref, values: Iterable[object]) -> None:
        self._first = True if ref == _AUTHENTICATED else "" if ref == _SUBJECT_ID else MISSING
        others = (_Held() if value is _LIST else value for value in values)
        #: A value for each.
        self.examples = [self._first, *islice((v for v in others if self.index(v)), 1)]

    def index(self, value: object) -> int:
        """Which of the ``examples`` says the same as ``value``."""

        same = value is self._first or (type(value) is str and value == self._first)
        return 0 if same else 1


#: A request, and what each engine should decide.
_Outcome = tuple[AuthorizationRequest, "tuple[Effect, ...] | None"]


class _Requests:
    """The requests that stand for every request of one scope."""

    def __init__(self, world: _World, scope: _Scope, taken: set[str]) -> None:
        taken = set(taken)
        self.world = world
        self.schema = world.schema
        self.action = cast(str, world.action)
        self.subject_id = _fresh(taken)
        self.kind = _fresh(taken)
        self._paths = {ref: ref[1].split(".") for ref in (*world.refs, _AUTHENTICATED)}
        #: The values to try for each attribute that can be there.
        self.choices: dict[_Ref, _Choices] = {}
        self.linked: list[_Linked] = []
        self._values: dict[_Ref, _Values] = {}
        for group in world.groups():
            self._choose(group, scope, taken)
        self.decisions = _Decisions(world.applies, world.engines)

        with_resource = any(ref[0] is AttributeSource.RESOURCE for ref in world.refs)
        presence = [False, True] if with_resource else [False]
        if scope.kinds is not None:
            (kind,) = scope.kinds
            presence = [kind is not None]
            self.kind = kind or self.kind
        #: Whether the requests have a resource: some, all or none of them.
        self._presence = [present for present in presence if self.build({}, present) is not None]
        self._tie()
        self._walks = [_Walk(self, present) for present in self._presence]

    # -- what to try -----------------------------------------------------------------------------

    def _choose(self, group: _Group, scope: _Scope, taken: set[str]) -> None:
        can: dict[_Ref, _Declared] = {}
        for ref in group.refs:
            described = scope.find(*ref).declared
            if described and not _always_absent(ref):
                (can[ref],) = described  # One action and one kind: one description.
        items = {
            ref: can[ref].items or _ANYTHING
            for ref in group.refs
            if (ref in group.lists or ref == _ROLES)
            and ref in can
            and (can[ref].types is None or _ARRAY in cast(frozenset[str], can[ref].types))
        }
        self._note(group, can, items)
        as_it_is = {
            ref
            for question in group.questions
            for ref in question.refs
            if ref not in question.lists
        }
        if not group.questions:
            as_it_is = set(group.refs)
        scalars = {ref: can[ref] for ref in can if ref in as_it_is and ref != _ROLES}
        linked = _linked(group, items.keys())
        if any(len(each.lists) > _MAX_LINKED_LISTS for each in linked):
            self.world.limit(f"More than {_MAX_LINKED_LISTS} lists are compared with each other.")
        values = _Values(group, scalars, items, linked, taken, bool(self.world.limits))
        self.linked += linked
        self._values.update(dict.fromkeys(items, values))
        evidence = self.world.evidence()
        for ref, declared in can.items():
            if ref == _AUTHENTICATED:
                self.choices[ref] = _Choices([True, False])
                continue
            if ref == _ROLES:
                self.choices[ref] = _Choices([_LIST])
                continue
            # What is absent comes first: of the cases that are alike the first
            # is kept, and a request that is shown should hold no more than it has to.
            before = [
                *([MISSING] if scope.find(*ref).missing else []),
                *([_LIST] if ref in items else []),
            ]
            if ref in as_it_is:
                candidates = evidence.get(ref, [])
                sessions = [each for each in candidates if _holds(declared, each.of("anyone"))]
                if len(sessions) < len(candidates):
                    self.world.limit(
                        f"The request schema declares {_label(ref)} as something that a "
                        "session's evidence is not."
                    )
                unusual = [None, declared.with_nan()]
                if ref in items:
                    unusual.append(_not_a_list(declared))
                self.choices[ref] = _Choices(
                    [*before, *sessions, *(v for v in values.named if _holds(declared, v))],
                    (alike for alike in values.alike if _holds(declared, alike[0])),
                    [v for v in (*values.others, *unusual) if _holds(declared, v)],
                )
            else:
                # All that is not a list is the same: no operator evaluates it.
                other = _not_a_list(declared)
                self.choices[ref] = _Choices(
                    before, after=[other] if _holds(declared, other) else []
                )
            if not self.choices[ref].all():
                self.world.limit(f"No value was found that {_label(ref)} can have.")

    def can_have(self, ref: _Ref, item: object) -> bool:
        """Whether the list ``ref`` can have ``item``."""

        return self._values[ref].can_have(ref, item)

    def _note(
        self, group: _Group, can: Mapping[_Ref, _Declared], items: Mapping[_Ref, _Declared]
    ) -> None:
        """Note what is taken for granted about the values of ``group``, or not analysed."""

        world, questions = self.world, group.questions
        for ref in group.lists & can.keys():
            if _OBJECT in (can[ref].types or ()):
                world.limit(f"{_label(ref)} is read as a list, and can be an object.")
        for question in questions:
            if world.evidence().keys() & (question.lists | {*(question.compared or ())}):
                world.limit("A condition compares the evidence of a session with something.")
            if question.compared is None:
                continue
            sides = [
                (items if ref in question.lists else can).get(ref) for ref in question.compared
            ]
            types = [side.types for side in sides if side is not None]
            if len(types) < 2 or not all(kinds is None or kinds & _CONTAINERS for kinds in types):
                continue  # One of them is never there, or can only be a single value.
            whole = [ref for ref in question.compared if ref not in question.lists]
            if types != [None, None]:
                world.limit("Two attributes that can hold lists or objects are compared.")
            elif any(ref in group.lists for ref in whole):
                world.limit(
                    "An attribute that is read as a list is also compared as one value with "
                    "another attribute."
                )
            elif whole:
                world.assumptions.setdefault(PLAIN_VALUES_ASSUMED)
        for ref, item in items.items():
            reading = [question for question in questions if ref in question.lists]
            safe = item.values is not None or (item.types is not None and item.types <= _SAFE_ITEMS)
            if len(reading) > 1 and not safe and any(question.bulk for question in reading):
                world.assumptions.setdefault(SMALL_LISTS_ASSUMED)
        for ref, declared in can.items():
            reading = [question for question in questions if ref in question.refs]
            if (
                ref != _AUTHENTICATED
                and (self.schema is _NO_SCHEMA or declared.types is None)
                and any(question.loose for question in reading)
                and not all(question.loose for question in reading)
            ):
                world.assumptions.setdefault(PLAIN_TEXT_ASSUMED)

    def _tie(self) -> None:
        """Find the attributes that cannot hold their values whatever the others are.

        Only a subject that is not signed in can have no name, or lack an
        attribute that the schema requires. And what an object requires can
        only be absent together with the rest of it.
        """

        #: Those that say something about whether the subject is signed in.
        names = self.choices.get(_SUBJECT_ID)
        self.signed_in = frozenset({_SUBJECT_ID} if names and "" in names.all() else ())
        among: set[_Ref] = set()
        if self.schema is not _NO_SCHEMA and self._presence:
            inside: dict[object, list[_Ref]] = {}
            for ref in self.choices:
                top = 1 if ref[0] is AttributeSource.CONTEXT else 2
                path = self._paths[ref]
                if len(path) > top:
                    inside.setdefault((ref[0], *path[:top]), []).append(ref)
            among.update(*(held for held in inside.values() if len(held) > 1))
            self.signed_in |= {
                ref
                for ref in self.choices
                if ref[0] is AttributeSource.SUBJECT
                and self.build({_AUTHENTICATED: True, ref: MISSING}, self._presence[0]) is None
            }
        among |= {_AUTHENTICATED, *self.signed_in}
        #: These attributes, each with what it can say about the others.
        self.tied: dict[_Ref, _Tied] = {
            ref: _Tied(ref, choices.all()) for ref, choices in self.choices.items() if ref in among
        }

    # -- one request for each outcome ------------------------------------------------------------

    @property
    def spent(self) -> int:
        """How many cases were looked at."""

        return sum(walk.spent for walk in self._walks)

    def go_on(self, most: int) -> bool:
        """Look at up to ``most`` more cases, and say whether there are no others."""

        allowed = self.spent + most
        return all(walk.go_on(allowed - self.spent) for walk in self._walks)

    def outcomes(self) -> list[_Outcome]:
        """When there are no more cases: a request for each outcome there is.

        With each comes the effect that every engine should come to, or
        ``None`` when the invariant should not apply to it.
        """

        found: list[_Outcome] = []
        for walk, present in zip(self._walks, self._presence, strict=True):
            for case in walk.cases:
                request = self.build(case.chosen, present)
                if request is None:
                    self.world.limit("A request that there should be cannot be made.")
                else:
                    found.append((request, self.decisions.effects(case.state)))
        return found

    def give_up(self, max_requests: int) -> None:
        """Note that there are more cases than may be looked at."""

        refs = dict.fromkeys(ref for walk in self._walks for ref in walk.mattering())
        names = ", ".join(map(_label, refs))
        self.world.limit(
            f"There are more cases to look at than max_requests allows, which is {max_requests}"
            + (f": too many values of {names} make a difference." if names else ".")
        )

    # -- more requests, for what is not analysed -------------------------------------------------

    def others(self) -> Iterator[AuthorizationRequest | None]:
        """More requests than :meth:`outcomes` has, and ``None`` for some that there cannot be.

        What is not analysed can tell apart what the questions cannot. So these
        are the cases again, as far as they were looked at, first with another
        value for one attribute, then for two at once, and so on.
        """

        bases = [
            (case.chosen, present)
            for walk, present in zip(self._walks, self._presence, strict=True)
            for case in walk.cases
        ]
        for changes in range(len(self.choices) + 1):
            for chosen, present in bases:
                refs = [
                    ref for ref in self.choices if present or ref[0] is not AttributeSource.RESOURCE
                ]
                for among in combinations(refs, changes):
                    for held in product(*map(self._spelled_out, among)):
                        changed = dict(zip(among, held, strict=True))
                        yield self.build({**chosen, **changed}, present)

    def _spelled_out(self, ref: _Ref) -> Iterator[object]:
        """The values to try for ``ref``, with every list there is of the usual items."""

        for value in self.choices[ref].all():
            if value is not _LIST:
                yield value
                continue
            values = self._values[ref]
            items = [item for item in values.named if values.can_have(ref, item)]
            items += islice(
                (
                    item
                    for item in (*chain.from_iterable(values.alike), *values.others)
                    if values.can_have(ref, item)
                ),
                1,
            )
            sizes = (combinations(items, size) for size in range(len(items) + 1))
            yield from islice(chain.from_iterable(sizes), 1_024)

    # -- a request -----------------------------------------------------------------------------

    def build(self, chosen: Mapping[_Ref, object], present: bool) -> AuthorizationRequest | None:
        """The request that holds what was ``chosen``, or ``None`` if there can be none."""

        # For each part of the request, what is at which path, and which have nothing.
        trees: dict[AttributeSource, dict[str, object]] = {part: {} for part in AttributeSource}
        absent: dict[AttributeSource, dict[str, object]] = {part: {} for part in AttributeSource}
        evidence: list[tuple[list[str], _Evidence]] = []
        for ref, value in chosen.items():
            path = self._paths[ref]
            if value is MISSING:
                _nest(absent[ref[0]], path, None)
            elif type(value) is _Evidence:
                evidence.append((path, value))
            else:
                _nest(trees[ref[0]], path, tuple(value) if type(value) is _Held else value)

        def attributes(
            described: _Attributes, source: AttributeSource, required: bool = True
        ) -> dict[str, object]:
            """What was chosen, and beside it what the schema requires."""

            given, lacking = trees[source], absent[source]
            if source is not AttributeSource.CONTEXT:
                given = cast("dict[str, object]", given.get("attributes", {}))
                lacking = cast("dict[str, object]", lacking.get("attributes", {}))
            whole = described.complete(given, cast(_Absent, lacking), required=required)
            if whole is None:
                raise ValueError("an attribute is to be absent that the schema requires.")
            return whole

        schema, held = self.schema, trees[AttributeSource.RESOURCE]
        kind = cast(str, held.get("kind", self.kind))
        try:
            subject = self._subject(trees[AttributeSource.SUBJECT], attributes)
            for path, session in evidence:
                _nest(trees[AttributeSource.CONTEXT], path, session.of(subject.identifier))
            return AuthorizationRequest(
                subject=subject,
                action=self.action,
                resource=Resource(
                    kind,
                    cast("str | None", held.get("id")),
                    attributes(
                        _NOT_DESCRIBED if schema._kinds is None else schema._kinds[kind],
                        AttributeSource.RESOURCE,
                    ),
                )
                if present
                else None,
                context=attributes(schema._context, AttributeSource.CONTEXT),
                action_attributes=attributes(
                    _NOT_DESCRIBED
                    if schema._actions is None
                    else schema._actions[self.action].attributes,
                    AttributeSource.ACTION,
                ),
            )
        except (TypeError, ValueError):
            # Not a request there can be: an authenticated subject with no
            # identifier, a value a request refuses to carry, a required
            # attribute that is absent.
            return None

    def _subject(
        self,
        chosen: Mapping[str, object],
        attributes: Callable[[_Attributes, AttributeSource, bool], dict[str, object]],
    ) -> Subject:
        described = self.schema._subject
        authenticated = cast("bool | None", chosen.get("authenticated"))
        if authenticated is None:
            # No policy asks. Only a subject that is not authenticated can lack
            # an attribute that the schema requires.
            try:
                attributes(described, AttributeSource.SUBJECT, True)
                authenticated = True
            except ValueError:
                authenticated = False
        return Subject(
            cast(str, chosen.get("id", self.subject_id)),
            authenticated=authenticated,
            roles=frozenset(cast("tuple[str, ...]", chosen.get("roles", ()))),
            attributes=attributes(described, AttributeSource.SUBJECT, authenticated),
        )

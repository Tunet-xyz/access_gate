"""Statements at random that change the rows of two tables in SQLite.

``things`` has a key of one column, and ``pairs`` one of two.
"""

from __future__ import annotations

import random
import sqlite3

KEYS = {"things": ["id"], "pairs": ["x", "y"]}
# In which a row could have the keys of others.
OTHERS = {"things": ["a", "b", "set"], "pairs": ["a"]}


def new_database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.executescript(
        """
        create table things (id integer primary key, a integer, b integer, "set" integer);
        create table pairs (x integer, y integer, a integer, primary key (x, y));
        create table others (id integer primary key, a integer, thing integer);
        """
    )
    for number in range(1, 13):
        row = (number, number % 3, number % 4, number % 2)
        connection.execute("insert into things values (?, ?, ?, ?)", row)
        connection.execute("insert into others values (?, ?, ?)", (number, number % 5, 13 - number))
    for x in range(1, 4):
        for y in range(1, 5):
            connection.execute("insert into pairs values (?, ?, ?)", (x, y, (x + y) % 3))
    return connection


def rows(connection: sqlite3.Connection, table: str) -> dict[object, object]:
    keys = KEYS[table]
    found = connection.execute(f"select {', '.join(keys)}, * from {table}")  # noqa: S608
    return {row[: len(keys)]: row for row in found}


class Statement:
    """The text of an UPDATE or a DELETE, and what is sent with it.

    It names its rows by their keys, or by those of others to which they refer.
    """

    def __init__(self, choose: random.Random, *, refers: bool = False) -> None:
        self.choose = choose
        self.table = choose.choice(["things", "things", "pairs"])
        self.values: list[int] = []
        self._named = self._of_others if refers else self._key
        self.text = self._text()

    def _value(self, low: int = 0, high: int = 13) -> str:
        self.values.append(self.choose.randint(low, high))
        return "%s"

    def _name(self, column: str) -> str:
        table = self.table
        own = f'"{column}"' if column == "set" else column
        return self.choose.choice(
            [
                *(f'"{table}"."{column}"', f"{table}.{own}", f'"{column}"', own),
                *(f"`{table}`.`{column}`", f"[{column}]"),
            ]
        )

    def _text(self) -> str:
        choose, table = self.choose, self.table
        target = choose.choice(
            [f'"{table}"', table, f"main.{table}", f'"main"."{table}"', f"`{table}`", f"[{table}]"]
        )
        if choose.random() < 0.3:
            text = f"{choose.choice(['DELETE FROM', 'delete  from'])} {target}"
        else:
            how = choose.choice(["UPDATE", "update", "UPDATE OR IGNORE"])
            sets = ", ".join(self._assignment() for _ in range(choose.randint(1, 2)))
            text = f"{how} {target} SET {sets}"
        if choose.random() < 0.97:
            text += f" WHERE {self._condition()}"
        if choose.random() < 0.2:
            text += " RETURNING " + choose.choice(["*", '"a"', "a, (a)"])
        return text

    def _assignment(self) -> str:
        choose = self.choose
        column = choose.choice(["a", '"a"', *(["b", '"set"'] if self.table == "things" else [])])
        key = choose.choice(KEYS[self.table])
        kind = choose.random()
        if kind < 0.4:
            return f"{column} = {self._value(50, 99)}"
        if kind < 0.6:
            return f"{column} = coalesce({column}, 0) + {self._value(50, 99)}"
        if kind < 0.75:
            return f"{column} = (SELECT max(id) + 50 FROM others WHERE id = {self._value()} OR 1)"
        if kind < 0.9:
            case = f"CASE WHEN ({self._name(key)} = {self._value()}) THEN {self._value(50, 60)}"
            return f"{column} = {case} ELSE 77 END"
        return f"{self._name(key).split('.')[-1]} = {self._value(50, 99)} + a"

    def _condition(self, depth: int = 0) -> str:
        kind = self.choose.random()
        if kind < 0.3 or depth > 3:
            return self._named()
        if kind < 0.45:
            return self._other(depth)
        joined = self.choose.choices([" AND ", " and ", " OR ", "\nAND\n"], [6, 1, 2, 1])[0]
        parts = [
            self.choose.choice(
                [self._named, lambda: self._other(depth), lambda: self._condition(depth + 1)]
            )()
            for _ in range(self.choose.randint(2, 3))
        ]
        text = joined.join(parts)
        return f"({text})" if self.choose.random() < 0.6 else text

    def _key(self) -> str:
        """What names a row, or some, in one way or another."""

        choose, value = self.choose, self._value
        if self.table == "things":
            name, kind = self._name("id"), choose.random()
            if kind < 0.5:
                return f"{name} = {value()}"
            if kind < 0.85:
                return f"{name} IN ({', '.join(value() for _ in range(choose.randint(1, 3)))})"
            form = choose.choice(["{}={}", "({} = {})", "{} = ({})", "{} in({})", "({} IN ({}))"])
            return form.format(name, value())
        x, y, kind = self._name("x"), self._name("y"), choose.random()
        if kind < 0.3:
            return f"{x} = {value(0, 4)} AND {y} = {value(0, 5)}"
        if kind < 0.5:
            return f"({x} = {value(0, 4)} AND {y} = {value(0, 5)})"
        if kind < 0.75:
            return f"({x}, {y}) = ({value(0, 4)}, {value(0, 5)})"
        if kind < 0.9:
            return f"({y}, {x}) = ({value(0, 5)}, {value(0, 4)})"
        return f"{x} = {value(0, 4)}"

    def _of_others(self) -> str:
        """What names the rows that have the keys of some others."""

        choose, name = self.choose, self._name(self.choose.choice(OTHERS[self.table]))
        if choose.random() < 0.3:
            return f"{name} = {self._value(0, 3)}"
        values = ", ".join(self._value(0, 3) for _ in range(choose.randint(1, 3)))
        return choose.choice(["{} IN ({})", "{} in ({})", "({} IN ({}))"]).format(name, values)

    def _other(self, depth: int) -> str:
        """What names no row, and is one more condition or takes another one back."""

        choose = self.choose
        name = self._name(choose.choice(["a", "b", "set"] if self.table == "things" else ["a"]))

        def value() -> str:
            return self._value(0, 3)

        kinds = [
            lambda: f"{name} = {value()}",
            lambda: f"{name} IS NOT NULL",
            lambda: f"NOT {name} = {value()}",
            lambda: f"NOT ({self._condition(depth + 1)})",
            lambda: f"{name} BETWEEN {value()} AND {value()}",
            lambda: f"{name} BETWEEN {value()} AND {self._key()}",
            lambda: f"CASE WHEN {name} = {value()} THEN 1 ELSE 0 END",
            lambda: (
                f"CASE WHEN {name} > {value()} AND {self._condition(depth + 1)} "
                f"AND {name} IS NOT NULL THEN {choose.choice(['1', '0 ELSE 1'])} END"
            ),
            lambda: f"EXISTS (SELECT 1 FROM others WHERE thing = {name} AND id = {self._value()})",
            lambda: f"{name} IN (SELECT a FROM others WHERE (id = {self._value()}))",
            lambda: f"({name} || '' = 'x AND id = %%s')",
            lambda: f"/* id = 1 */ {name} >= {value()} -- AND id = 5\n",
            lambda: f"({name}, {value()}) = ({value()}, {name})",
        ]
        return choose.choice(kinds)()

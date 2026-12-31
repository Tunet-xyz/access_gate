"""What a statement in SQL does, as far as the block of a write has to know.

Private to the adapters for Django and SQLAlchemy. The texts are those that an
application and its libraries send, not those of a client. Which tables one of
them writes to is told by its words, and a doubt counts as a yes. Which rows it
changes is told only for what Django sends, and a doubt counts as a no.

A name is compared as a word here: ``_`` and the name in small letters, with
``_`` for whatever is no letter, digit or ``_``. In a text that :func:`bare`
has gone over, one in quotes is no other word of SQL, not even if it is the
name ``set``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Final

_MYSQL: Final = frozenset({"mysql", "mariadb"})


def _silent(*comments_and_values: str) -> re.Pattern[str]:
    names = r'"[^"]*(?:""[^"]*)*"|`[^`]*(?:``[^`]*)*`|\[[A-Za-z_][^\]%]*\]'
    return re.compile("|".join([*comments_and_values, names, "%%"]), re.DOTALL)


# Comments, values in quotes, the texts that PostgreSQL has between two dollar signs, and
# an escaped percent sign.
_SILENT: Final = _silent(
    r"--[^\n]*",
    r"/\*.*?\*/",
    r"(?<![\w$])[eE]'[^'\\]*(?:(?:''|\\.)[^'\\]*)*'",
    r"'[^']*(?:''[^']*)*'",
    r"(?<![\w$])\$(\w*)\$.*?\$\1\$",
)
# MySQL and MariaDB escape a quote with a backslash, too, have comments of their own, and
# run what is in one that begins with an exclamation mark.
_SILENT_TO_MYSQL: Final = _silent(
    r"--(?=\s|$)[^\n]*",
    r"\#[^\n]*",
    r"/\*(?!M?!).*?\*/",
    r"/\*M?!\d*",
    r"\*/",
    r"'[^'\\]*(?:(?:''|\\.)[^'\\]*)*'",
    r'"[^"\\]*(?:(?:""|\\.)[^"\\]*)*"',
)
_NAME: Final = re.compile(r'"(\w+)"|([\w$]+)')

# What a statement writes to is named between these words. MySQL and MariaDB can change
# several tables with an UPDATE.
_WRITING: Final = re.compile(
    r"\b(insert|replace|merge|copy)\b([^(]*?)"
    r"(?=\b(?:values|select|using|set|from|to|as|with|on|table|default)\b|\(|$)"
    r"|\b(into table)\b([^(]*)"
    r"|(?<!\bon )\b(update)\b((?:(?!\bupdate\b).)*?)\bset\b"
    r"|(?<!\bon )\b(delete)\b(.*?)(?=\b(?:using|where|returning)\b|$)"
    r"|\b(truncate)\b(?! ?\()(.*)",
    re.IGNORECASE,
)
_FROM: Final = re.compile(r"\bfrom\b", re.IGNORECASE)
_AFTER_SET: Final = re.compile(r"[()]|\b(?:from|where)\b", re.IGNORECASE)
_WITH_DELETE: Final = frozenset({"_low_priority", "_quick", "_ignore"})


def _ending(*words: str, back_to: str = "") -> re.Pattern[str]:
    """What ends a transaction, at the beginning of a statement."""

    going_on = rf"(?:work |transaction )?to\b{back_to}"
    ending = "|".join(["commit", rf"rollback(?! (?:{going_on}))", *words])
    return re.compile(rf"(?:^|;) ?(?:{ending})\b", re.IGNORECASE)


# MySQL and MariaDB store it before they do any of that, but for a temporary table.
_STORED_BEFORE: Final = _ending(
    *("alter", r"analyze (?:\w+ )?table", "begin", "cache", "change", "check", "flush", "grant"),
    *(r"create(?! (?:or replace )?temporary)", r"drop(?! temporary)", "install", "load index"),
    *("lock", "optimize", "rename", "repair", "reset", "revoke", r"set [^;]*\bautocommit"),
    *("set password", "shutdown", "start", "stop", "truncate", "uninstall", "unlock"),
)
# There ROLLBACK TRANSACTION goes back to a savepoint if it has the name of one.
_OF_SQL_SERVER: Final = _ending(back_to=r"|tran(?:saction)? [\w\"@]")
_ENDING: Final = {
    "mysql": _STORED_BEFORE,
    "mariadb": _STORED_BEFORE,
    # Before a change of tables and privileges. BEGIN and END enclose a list of statements.
    "oracle": _ending(
        *("alter", "analyze", "audit", "comment", "create", "drop", "flashback", "grant"),
        *("noaudit", "purge", "rename", "revoke", "truncate"),
    ),
    # To SQLAlchemy, and to Django.
    "mssql": _OF_SQL_SERVER,
    "microsoft": _OF_SQL_SERVER,
}
# PostgreSQL's words, and those of what is like it.
_ENDING_OTHERWISE: Final = _ending("end", "abort", "prepare transaction")
_SAVEPOINT: Final = re.compile(
    r"\s*(?:(savepoint|save tran(?:saction)?)|(release savepoint)"
    r"|rollback (?:to savepoint|to|tran(?:saction)?)) ([^\s;]+)\s*",
    re.IGNORECASE,
)


# -- Words ------------------------------------------------------------------------------------


def may_change(text: str) -> bool:
    """Whether a text can store anything, or end a transaction: not if it is one SELECT."""

    return text[:7].upper() != "SELECT " or ";" in text


def bare(text: str, database: str) -> str:
    """A text without what only looks like a part of a statement."""

    silent = _SILENT_TO_MYSQL if database in _MYSQL else _SILENT
    return " ".join(silent.sub(_named, text).split())


def _named(found: re.Match[str]) -> str:
    text = found[0]
    return f'"{word_of(text[1:-1])}"' if text[0] in '"`[' else " "


def word_of(name: str) -> str:
    return "_" + re.sub(r"\W+", "_", name).lower()


def words_in(text: str) -> tuple[str, ...]:
    """The names in a part of a bare text, and the words of SQL that are there."""

    return tuple(quoted or word_of(name) for quoted, name in _NAME.findall(text))


def shown(text: str) -> str:
    """The beginning of a bare text, for a message."""

    return text[:60].replace('"_', '"')


# -- Statements -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Writing:
    """A part of a text that writes to a table."""

    # The word that says so, such as "update".
    how: str
    # The tables are among these words.
    names: tuple[str, ...]
    # The statement from that word on, and how many values are sent for what is before it.
    text: str
    values_before: int

    @property
    def may_remove(self) -> bool:
        """Whether it can delete rows, as REPLACE and MERGE do, too."""

        if self.how == "insert":
            return "_replace" in self.names
        return self.how not in {"update", "copy", "into table"}


@dataclass(frozen=True, slots=True)
class Statement:
    """What a text does."""

    text: str
    # Whether it ends the transaction that it is in, by itself.
    is_ending: bool
    writings: tuple[Writing, ...]
    # How many values are sent with it.
    values: int


def read(text: str, database: str) -> Statement:
    # An application sends the same texts all the time, and long ones hardly ever.
    return _read(text, database) if len(text) > 4_000 else _read_again(text, database)


def _read(text: str, database: str) -> Statement:
    text = bare(text, database)
    is_ending = bool(_ENDING.get(database, _ENDING_OTHERWISE).search(text))
    return Statement(text, is_ending, tuple(_writings(text)), text.count("%s"))


_read_again = lru_cache(maxsize=512)(_read)


@lru_cache(maxsize=512)
def words_read(text: str, database: str) -> frozenset[str]:
    """The words of a statement, which are those for the tables that it reads, and more."""

    return frozenset(words_in(bare(text, database)))


def _writings(text: str) -> Iterator[Writing]:
    before = 0
    for part in text.split(";"):
        for found in _WRITING.finditer(part):
            last = found.lastindex or 0
            how, names = found[last - 1].lower(), found[last]
            begin = found.start(last - 1)
            words = words_in(names)
            if how == "delete":
                # MySQL, MariaDB and SQL Server name them before FROM if there are others.
                named, *others = _FROM.split(names, maxsplit=1)
                targets = tuple(word for word in words_in(named) if word not in _WITH_DELETE)
                if targets and others:
                    words = targets if _are_tables(targets, others[0]) else words
            elif how == "update":
                others = [
                    text
                    for mark, _, text in _cut(part[found.end() :], _AFTER_SET)
                    if mark == "from"
                ]
                if others and not _are_tables(words, others[0]):
                    words += words_in(others[0])
            if any(_is_defined(word, part[:begin]) for word in words):
                words += words_in(part[:begin])
            yield Writing(how, words, part[begin:], before + part.count("%s", 0, begin))
        before += part.count("%s")


def _spelled(word: str) -> str:
    """How a name is found again in a bare text."""

    return rf'(?:"{word}"|{word[1:]}(?![\w$]))'


def _are_tables(words: Sequence[str], others: str) -> bool:
    """Whether what is changed is not only what one of the other tables is called there."""

    mentioned = words_in(others)
    return all(
        word not in mentioned
        or re.search(rf"(?:^ ?|\bjoin |, ?|\( ?|\. ?){_spelled(word)}", others, re.IGNORECASE)
        for word in words
    )


def _is_defined(word: str, before: str) -> bool:
    """Whether a name is that of a query in WITH. SQL Server can change its rows by that."""

    query = rf"\b(?:with|recursive) {_spelled(word)}|, ?{_spelled(word)}"
    return bool(re.search(rf"(?:{query}) ?(?:\([^()]*\) ?)?as ?\(", before, re.IGNORECASE))


def savepoint_in(text: str) -> tuple[str, str] | None:
    """What a text does to a savepoint, and its name: "set", "kept" or "undone"."""

    found = _SAVEPOINT.fullmatch(text)
    if found is None:
        return None
    return "set" if found[1] else "kept" if found[2] else "undone", found[3]


# -- Rows that are named by their keys ----------------------------------------------------------

_A_NAME: Final = r'(?:"\w+"|[\w$]+)'
# What a statement writes to, and what follows that.
_TARGET: Final = re.compile(
    rf"(?:update|delete from|insert into) ((?:{_A_NAME} ?\. ?)*{_A_NAME})(.*)", re.IGNORECASE
)
# SQL Server says OUTPUT where others say RETURNING, and says it before VALUES.
_CLAUSES: Final = re.compile(
    r"[()]|\b(?:set|where|output|values|select|returning)\b", re.IGNORECASE
)
# What tells of the rows that a statement has written.
_TELLING: Final = frozenset({"output", "returning"})
_COMMAS: Final = re.compile(r"[(),]")
_ASSIGNMENTS: Final = re.compile(r"[(),]|\bfrom\b", re.IGNORECASE)
_UNION: Final = re.compile(r"\bunion\b", re.IGNORECASE)
# In so many parentheses a condition is not looked for.
_DEEPEST: Final = 50
_JOINED: Final = re.compile(r"[()]|\b(?:and|or|xor|between|case)\b|\|\|", re.IGNORECASE)
# MySQL is told so of the bytes that it is sent, and Oracle of what else is no text.
_ONE_VALUE: Final = re.compile(r"(?:_binary )?%s|to_\w+\(%s\)", re.IGNORECASE)
# How Django adds a row in Oracle if it does not ask for the key.
_ONE_ROW: Final = re.compile(r"\* from \(select (.*?)(?: from dual)?\)", re.IGNORECASE)
_ALIAS: Final = re.compile(r" col_\d+$", re.IGNORECASE)


def _cut(text: str, marks: re.Pattern[str]) -> list[tuple[str, int, str]]:
    """The parts of a text between marks that are in no parentheses.

    Each with the mark before it, in small letters, and where it begins. The
    last one ends where a parenthesis is closed that was opened before the text.
    """

    parts, mark, begin, end, depth = [], "", 0, len(text), 0
    for found in marks.finditer(text):
        sign = found[0]
        if sign == "(":
            depth += 1
        elif sign == ")":
            depth -= 1
            if depth < 0:
                end = found.start()
                break
        elif not depth:
            parts.append((mark, begin, text[begin : found.start()]))
            mark, begin = sign.lower(), found.end()
    parts.append((mark, begin, text[begin:end]))
    return parts


def _inside(text: str) -> str | None:
    """What is in the parentheses around a text, or ``None`` if they are not around all of it."""

    text = text.strip()
    if text[:1] != "(":
        return None
    inside = _cut(text[1:], _COMMAS)[-1]
    end = 1 + inside[1] + len(inside[2])
    return text[1:end] if end == len(text) - 1 else None


def columns_set(writing: Writing) -> frozenset[str] | None:
    """The words of the columns that an UPDATE sets, or ``None`` if it does not say so plainly."""

    given = next((part for mark, _, part in _cut(writing.text, _CLAUSES) if mark == "set"), "")
    named = set()
    for mark, _, assignment in _cut(given, _ASSIGNMENTS):
        if mark == "from":
            break
        assigned = words_in(assignment.partition("=")[0])
        if not assigned or assignment.strip()[0] == "(":
            return None
        named.add(assigned[-1])
    return frozenset(named)


def _condition(writing: Writing, columns: Sequence[str]) -> tuple[str, int, str] | None:
    """What is true of all rows that an UPDATE or a DELETE is for.

    How a column of the table is named there, as a pattern, then the place of
    the first value, and the condition itself. ``None`` if the statement says it
    in another way than Django does, or gives a row another key: ``columns`` are
    the words of what the key consists of.
    """

    clauses = _cut(writing.text, _CLAUSES)
    if clauses[-1][0] == "returning":
        clauses.pop()
    expected = ["", "set", "where"] if writing.how == "update" else ["", "where"]
    target = _TARGET.fullmatch(clauses[0][2].strip())
    if [mark for mark, _, _ in clauses] != expected or target is None or target[2]:
        return None
    if writing.how == "update":
        named, joined = columns_set(writing), len(_cut(clauses[1][2], _AFTER_SET)) > 1
        if named is None or joined or not named.isdisjoint(columns):
            return None
    own = rf"(?:(?:{_A_NAME}\.)*{_spelled(words_in(target[1])[-1])}\.)?"
    _, begin, condition = clauses[-1]
    return own, writing.values_before + writing.text.count("%s", 0, begin), condition


def _opened(condition: str, depth: int) -> tuple[str, int]:
    """A condition without the parentheses around it, and in how many it is with these."""

    while depth < _DEEPEST and (inside := _inside(condition)) is not None:
        condition, depth = inside, depth + 1
    return condition, depth


def _joined_by(
    mark: str, place: int, condition: str, depth: int = 0
) -> Iterator[tuple[int, str, int]]:
    """The conditions that are joined by "and", or by "or", with whatever else is one of them.

    Each with the place of its first value, and in how many parentheses it is.
    """

    condition, depth = _opened(condition, depth)
    parts = _cut(condition, _JOINED)
    if len(parts) == 1 or depth >= _DEEPEST or any(one not in ("", mark) for one, _, _ in parts):
        yield place, condition, depth
        return
    for _, _, part in parts:
        yield from _joined_by(mark, place, part, depth)
        place += part.count("%s")


def _is_one_of(column: str, condition: str) -> bool:
    """Whether a condition is that a column has one of the values that are sent for it."""

    return bool(re.fullmatch(rf"{column}(?:=%s| in\(%s(?:,%s)*\))", condition, re.IGNORECASE))


def _closed_up(condition: str) -> str:
    return re.sub(r" ?([=(),.]) ?", r"\1", condition.strip())


def keys_in(writing: Writing, columns: Sequence[str]) -> list[tuple[int, ...]] | None:
    """Which values are the keys, if an UPDATE or a DELETE is only for the rows that have them.

    ``columns`` are the words of what the key consists of. Each key is given by
    the places of its parts among the values. ``None`` if the statement says it
    in another way than Django does, or gives a row another key.
    """

    about = _condition(writing, columns)
    if about is None:
        return None
    own, place, condition = about
    parts = [own + _spelled(column) for column in columns]
    found: dict[int, range] = {}
    # Whatever else is among them, it is one more thing that has to be true.
    for begin, one_of_all, _ in _joined_by("and", place, condition):
        places = range(begin, begin + one_of_all.count("%s"))
        condition = _closed_up(one_of_all)
        if len(parts) == 1:
            if _is_one_of(parts[0], condition):
                return [(at,) for at in places]
            continue
        for at, part in enumerate(parts):
            if re.fullmatch(rf"{part}=%s", condition, re.IGNORECASE):
                found[at] = places
        one = rf"\({','.join(['%s'] * len(parts))}\)"
        many = rf"\({','.join(parts)}\)(?:={one}|in\({one}(?:,{one})*\))"
        if re.fullmatch(many, condition, re.IGNORECASE):
            return [tuple(places[at : at + len(parts)]) for at in range(0, len(places), len(parts))]
    if len(found) < len(parts):
        return None
    return [tuple(found[at][0] for at in range(len(parts)))]


def referring_in(
    writing: Writing, columns: Sequence[str], others: Sequence[str]
) -> list[list[tuple[str, range]]] | None:
    """Which values some other columns have, if an UPDATE or a DELETE is for all such rows.

    That is how Django tells of the objects that refer to others: the rows that
    have one of the values in this column, or in that one, or in each of two if
    one of them says to what kind of object. Each way in which a row can be one
    of them is given by its columns, with the places of their values. ``None``
    if anything else is said of the rows.
    """

    about = _condition(writing, columns)
    if about is None:
        return None
    own, place, condition = about
    found = []
    for begin, way, depth in _joined_by("or", place, condition):
        having = []
        for at, one_of_all, _ in _joined_by("and", begin, way, depth):
            closed = _closed_up(one_of_all)
            named = next((one for one in others if _is_one_of(own + _spelled(one), closed)), None)
            if named is None:
                return None
            having.append((named, range(at, at + closed.count("%s"))))
        found.append(having)
    return found


def key_inserted(writing: Writing, columns: Sequence[str]) -> tuple[int | None, ...] | None:
    """Where the key is among the values of an INSERT, if that adds one row.

    By the place of each part of it, and ``None`` for one that is no such value,
    but is made by the database. ``None`` alone for any other statement.
    """

    clauses = [clause for clause in _cut(writing.text, _CLAUSES) if clause[0] not in _TELLING]
    target = _TARGET.fullmatch(clauses[0][2].strip())
    if writing.how != "insert" or len(clauses) != 2 or target is None:
        return None
    mark, begin, given = clauses[1]
    listed, given = target[2].strip(), given.strip()
    values: str | None = None
    if mark == "values":
        if listed.lower() == "default" and not given:
            return (None,) * len(columns)
        values = _inside(given)
    elif mark == "select" and (row := _ONE_ROW.fullmatch(given)) is not None:
        values = row[1]
    named = _inside(listed)
    if named is None or values is None or _UNION.search(values):
        return None
    names = [words_in(part)[-1:] for _, _, part in _cut(named, _COMMAS)]
    parts = [_ALIAS.sub("", part.strip()) for _, _, part in _cut(values, _COMMAS)]
    if len(names) != len(parts) or () in names:
        return None
    place = writing.values_before + writing.text.count("%s", 0, begin)
    places: dict[str, int | None] = {}
    for (name,), part in zip(names, parts, strict=True):
        places[name] = place if _ONE_VALUE.fullmatch(part) else None
        place += part.count("%s")
    return tuple(places.get(column) for column in columns)


# -- What is wrong -------------------------------------------------------------------------------

BULK: Final = (
    "A statement writes to {!r}, and the block that is open cannot tell that it changes only "
    "what the block decides. Change the objects one by one instead, or run the statement outside "
    "of the block. If nobody has to decide what it does to other rows, say so with "
    "allow_bulk=True."
)
ENDS: Final = (
    "This statement ends the transaction of the block, with what nobody has decided: {!r}. Run it "
    "before the block or after it."
)

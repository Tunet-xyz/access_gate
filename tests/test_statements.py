"""What the blocks of a write read in a statement: which tables, which rows, which transaction."""

from __future__ import annotations

import random
import sqlite3
import time
from collections import Counter
from collections.abc import Iterator

import pytest
from random_statements import KEYS, OTHERS, Statement, new_database, rows
from sql_texts import ENDING, ENDING_THERE, GOING_ON, READING, STORING, TEXTS

from access_gate.adapters._statements import (
    Writing,
    bare,
    columns_set,
    key_inserted,
    keys_in,
    may_change,
    read,
    referring_in,
    savepoint_in,
    shown,
    word_of,
)

EVERYWHERE = ("postgresql", "cockroachdb", "sqlite", "mysql", "mariadb", "oracle", "microsoft")


def writing(sql: str, database: str = "postgresql") -> Writing:
    (found,) = read(sql, database).writings
    return found


# -- Which tables -------------------------------------------------------------------


def writes(sql: str, database: str, table: str = "write_memo") -> bool:
    return any(word_of(table) in found.names for found in read(sql, database).writings)


@pytest.mark.parametrize("database", EVERYWHERE)
def test_which_texts_write_to_a_table(database: str) -> None:
    assert [sql for sql in TEXTS if not writes(sql, database)] == []
    assert [sql for sql in READING if writes(sql, database)] == []


@pytest.mark.parametrize(
    ("sql", "databases"),
    [
        # What a comment or a value in quotes hides, and what only looks like one.
        ("INSERT INTO notes VALUES (E'it\\'s; DELETE FROM memo')", ()),
        ("INSERT INTO notes VALUES ('x\\'); DELETE FROM memo; --')", ("others",)),
        ("INSERT INTO notes VALUES ('x\\'), ('; DELETE FROM memo --')", ("mysql", "mariadb")),
        ('INSERT INTO notes VALUES ("; DELETE FROM memo; ")', ()),
        ("SELECT 1 # ; DELETE FROM memo", ("others",)),
        ("SELECT 1 --; DELETE FROM memo", ("mysql", "mariadb")),
        ("SELECT 1 /*! ; DELETE FROM memo */", ("mysql", "mariadb")),
        ("SELECT 1 /*!50110 ; DELETE FROM memo */", ("mysql", "mariadb")),
        ("SELECT 1 /*M!100100 ; DELETE FROM memo */", ("mysql", "mariadb")),
        ("SELECT $a$ ; $b$ DELETE FROM memo; $a$", ("mysql", "mariadb")),
        # Words of SQL that are names.
        ('UPDATE "memo" SET a = 1', EVERYWHERE),
        ('UPDATE "set" SET memo = 1', ()),
        ('UPDATE "update" SET a = 1 FROM memo', ()),
        ('DELETE FROM "where" WHERE memo = 1', ()),
        ('INSERT INTO "values" SELECT * FROM memo', ()),
        # How a name can be written.
        ('UPDATE "public"."Memo" SET a = 1', EVERYWHERE),
        ("UPDATE [dbo].[memo] SET a = 1", EVERYWHERE),
        ("UPDATE memo$1 SET a = 1", ()),
        ("UPDATE memos, my_memo SET a = 1", ()),
        # By what it is called in the statement, as people write it for SQL Server.
        ("UPDATE m SET a = 1 FROM memo AS m JOIN crew AS c ON c.id = m.crew", EVERYWHERE),
        ("UPDATE m SET a = 1 FROM [dbo].[memo] m WHERE m.id = %s", EVERYWHERE),
        ("UPDATE c SET a = (SELECT 1 FROM x) FROM crew c, memo WHERE 1 = 1", EVERYWHERE),
        ("UPDATE m$ SET a = 1 FROM memo AS m$", EVERYWHERE),
        ("UPDATE [the memo] SET a = 1 FROM memo AS [the memo]", EVERYWHERE),
        ("UPDATE crew SET a = m.a FROM memo m JOIN crew ON crew.id = m.crew", ()),
        ("UPDATE crew SET a = (SELECT a FROM memo m WHERE m.id = crew.id)", ()),
        ("DELETE m FROM memo m JOIN crew c ON c.id = m.crew", EVERYWHERE),
        ("WITH m AS (SELECT * FROM memo) DELETE FROM m", EVERYWHERE),
        ("WITH x AS (SELECT 1), m (a) AS (SELECT a FROM memo) UPDATE m SET a = 1", EVERYWHERE),
        ("WITH m AS (SELECT * FROM memo) UPDATE crew SET a = m.a FROM m", ()),
    ],
)
def test_texts_that_look_like_something_else(sql: str, databases: tuple[str, ...]) -> None:
    ours = ("mysql", "mariadb")
    if databases == ("others",):
        databases = tuple(name for name in EVERYWHERE if name not in ours)
    assert [name for name in EVERYWHERE if writes(sql, name, "memo")] == [
        name for name in EVERYWHERE if name in databases
    ]


@pytest.mark.parametrize(
    ("sql", "deleted"),
    [
        ("DELETE a FROM a JOIN b ON 1 = 1", {"a"}),
        ("DELETE FROM a USING a JOIN b ON 1 = 1", {"a"}),
        ("DELETE LOW_PRIORITY a, b FROM a JOIN b JOIN c", {"a", "b"}),
        ("DELETE `x`.`a` FROM `x`.`a`, `x`.`b`", {"a"}),
        # What x stands for is known only to who reads all of it: any of them, then.
        ("DELETE x FROM a AS x JOIN b ON 1 = 1", {"a", "b"}),
        ("DELETE x, b FROM a AS x JOIN b ON 1 = 1", {"a", "b"}),
        ("DELETE x FROM (SELECT 1 FROM b) AS y JOIN a AS x ON 1 = 1", {"a", "b"}),
    ],
)
def test_a_delete_from_one_of_several_tables(sql: str, deleted: set[str]) -> None:
    assert {name for name in "abc" if writes(sql, "mysql", name)} == deleted


def test_a_name_is_a_word() -> None:
    assert word_of("Write Memo") == word_of("write_memo") == word_of("write-memo") == "_write_memo"
    # A driver has the percent sign of a name twice.
    assert word_of("50% off") == word_of("50%% off")
    assert writes('UPDATE "50%% off" SET a = %s', "postgresql", "50% off")
    assert writes("UPDATE größe SET a = 1", "postgresql", "Größe")


def test_what_cannot_change_anything_is_not_read() -> None:
    assert not may_change("SELECT * FROM memo") and not may_change("select 1")
    for sql in ("SELECT 1; DELETE FROM memo", "WITH x AS (DELETE FROM a) SELECT 1", "COMMIT"):
        assert may_change(sql)


# -- Which transaction ----------------------------------------------------------------


def test_which_statements_end_a_transaction() -> None:
    def ending(database: str) -> list[str]:
        every = [*ENDING, *ENDING_THERE, *STORING, *GOING_ON, *blocks]
        return [sql for sql in every if read(sql, database).is_ending]

    # A list of statements of SQL Server and Oracle, of which the last one commits.
    blocks = ["IF 1 = 1 BEGIN SELECT 1; END", "BEGIN run(); END;", "BEGIN run(); COMMIT; END;"]
    for database in ("postgresql", "cockroachdb", "sqlite"):
        assert ending(database) == [*ENDING, *ENDING_THERE, *blocks]
    for database in ("mysql", "mariadb"):
        # There is no text between dollar signs.
        dollars = [sql for sql in GOING_ON if "$$" in sql]
        assert ending(database) == [*ENDING, *STORING, *dollars, *blocks[1:]]
    for database in ("mssql", "microsoft"):
        assert ending(database) == [*ENDING, blocks[-1]]
    found = ending("oracle")
    assert {*ENDING, "CREATE TABLE x (id int)", "TRUNCATE x", blocks[-1]} <= {*found}
    assert {"BEGIN", "END", "LOCK TABLES x WRITE", *blocks[:-1]}.isdisjoint(found)


def test_going_back_to_a_savepoint_ends_nothing() -> None:
    for sql in ("ROLLBACK TRAN x1", "ROLLBACK TRANSACTION s14_x1", 'rollback transaction "x"'):
        assert not read(sql, "microsoft").is_ending
        assert savepoint_in(bare(sql, "microsoft"))
    for sql in ("ROLLBACK TRAN", "ROLLBACK TRANSACTION", "ROLLBACK TRANSACTION; SELECT 1"):
        assert read(sql, "microsoft").is_ending
    # Elsewhere these words are followed by TO, or go back to the beginning.
    assert read("ROLLBACK TRANSACTION AND CHAIN", "postgresql").is_ending


@pytest.mark.parametrize(
    ("sql", "found"),
    [
        ('SAVEPOINT "s1_x1"', ("set", '"_s1_x1"')),
        ("savepoint x", ("set", "x")),
        ("SAVE TRANSACTION s1_x1", ("set", "s1_x1")),
        ('RELEASE SAVEPOINT "s1_x1"', ("kept", '"_s1_x1"')),
        ('ROLLBACK TO SAVEPOINT "s1_x1"', ("undone", '"_s1_x1"')),
        ("ROLLBACK TO x", ("undone", "x")),
        ("ROLLBACK TRANSACTION s1_x1", ("undone", "s1_x1")),
        ("ROLLBACK", None),
        ("ROLLBACK TO x; DELETE FROM y", None),
        ("SELECT savepoint x", None),
    ],
)
def test_what_a_statement_does_to_a_savepoint(sql: str, found: tuple[str, str] | None) -> None:
    assert savepoint_in(bare(sql, "postgresql")) == found


# -- Which rows -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("database", "sql", "places"),
    [
        # As Django writes them. A save, and an update by key:
        (
            "postgresql",
            'UPDATE "paper" SET "title" = %s, "tenant" = %s WHERE "paper"."id" = %s',
            [(2,)],
        ),
        (
            "postgresql",
            'UPDATE "paper" SET "title" = %s WHERE "paper"."id" = %s RETURNING "paper"."loud"',
            [(1,)],
        ),
        ("sqlite", 'UPDATE "paper" SET "n" = ("paper"."n" + %s) WHERE "paper"."id" = %s', [(1,)]),
        ("mysql", "UPDATE `paper` SET `title` = %s WHERE `paper`.`id` IN (%s)", [(1,)]),
        (
            "microsoft",
            "SET NOCOUNT OFF; UPDATE [paper] SET [title] = %s WHERE [paper].[id] = %s",
            [(1,)],
        ),
        # Of a model whose base manager leaves some out:
        (
            "postgresql",
            'UPDATE "paper" SET "title" = %s, "gone" = %s WHERE (NOT "paper"."gone" AND '
            '"paper"."id" = %s)',
            [(2,)],
        ),
        # bulk_update(), and delete():
        (
            "postgresql",
            'UPDATE "paper" SET "title" = (CASE WHEN ("paper"."id" = %s) THEN %s WHEN '
            '("paper"."id" = %s) THEN %s ELSE NULL END)::varchar(20) '
            'WHERE "paper"."id" IN (%s, %s)',
            [(4,), (5,)],
        ),
        ("sqlite", 'DELETE FROM "paper" WHERE "paper"."id" IN (%s)', [(0,)]),
        # Other forms that say the same, and more conditions.
        ("postgresql", "update paper set a = %s where id=%s", [(1,)]),
        ("postgresql", "UPDATE x.paper SET a = %s WHERE (((x.paper.id = %s)))", [(1,)]),
        ("postgresql", "UPDATE paper SET a = 1 WHERE a = %s AND id = %s AND b = %s", [(1,)]),
        ("postgresql", "UPDATE paper SET a = 1 WHERE a = %s AND (b > %s AND id = %s)", [(2,)]),
        ("postgresql", "UPDATE paper SET a = 1 WHERE (b = %s OR c = %s) AND id = %s", [(2,)]),
        ("postgresql", "UPDATE paper SET a = 1 WHERE id = %s AND id = %s", [(0,)]),
        ("postgresql", "SELECT %s; UPDATE paper SET a = %s WHERE id = %s", [(2,)]),
        ("postgresql", "UPDATE paper SET a = '%s' WHERE id = %s", [(0,)]),
        ("postgresql", "UPDATE paper SET a = '%%s' WHERE id = %s", [(0,)]),
        ("postgresql", 'UPDATE paper SET "id of" = 1 WHERE id = %s', [(0,)]),
        # Rows of other keys, or it takes more than this to tell.
        ("postgresql", "UPDATE paper SET a = 1", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE a = %s", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE id = %s OR a = %s", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE id = %s OR (id = %s)", None),
        ("mysql", "UPDATE paper SET a = 1 WHERE id = %s || 1 = 1", None),
        ("mysql", "UPDATE paper SET a = 1 WHERE a = 1 XOR id = %s", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE a BETWEEN %s AND id = %s", None),
        ("postgresql", "DELETE FROM paper WHERE CASE WHEN a AND id = %s AND b THEN c END", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE NOT id = %s", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE NOT (id = %s)", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE id = ANY(%s)", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE id = %s + 1", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE id > %s", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE id = 5", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE crew.id = %s", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE a = 1 /* AND id = %s */", None),
        ("postgresql", "UPDATE paper SET a = 1 WHERE CURRENT OF c", None),
        ("postgresql", "UPDATE paper SET a = 1 FROM crew WHERE id = %s", None),
        ("microsoft", "UPDATE paper SET a = 1 FROM crew AS paper WHERE paper.id = %s", None),
        ("mysql", "UPDATE paper, crew SET a = 1 WHERE id = %s", None),
        ("mysql", "UPDATE paper SET a = 1 WHERE id = %s LIMIT 1", None),
        ("postgresql", 'DELETE FROM "paper" WHERE "paper"."tenant" = %s', None),
        ("postgresql", 'DELETE FROM "paper"', None),
        ("mysql", "DELETE paper FROM paper WHERE id = %s", None),
        ("postgresql", "TRUNCATE paper", None),
        # The row gets another key.
        ("postgresql", 'UPDATE "paper" SET "id" = %s WHERE "paper"."id" = %s', None),
        ("postgresql", "UPDATE paper SET a = 1, id = 7 WHERE id = %s", None),
        ("postgresql", "UPDATE paper SET (a, id) = (1, 7) WHERE id = %s", None),
        ("postgresql", "UPDATE paper SET (id, a) = (7, 1) WHERE id = %s", None),
        ("mysql", "UPDATE paper SET paper.id = 7 WHERE id = %s", None),
        # Nobody writes so.
        ("postgresql", f"DELETE FROM paper WHERE {'(' * 50}id = %s{')' * 50}", [(0,)]),
        ("postgresql", f"DELETE FROM paper WHERE {'(' * 51}id = %s{')' * 51}", None),
        ("postgresql", f"DELETE FROM paper WHERE {'(a AND ' * 50}id = %s{')' * 50}", None),
    ],
)
def test_the_rows_that_a_statement_names(
    database: str, sql: str, places: list[tuple[int, ...]] | None
) -> None:
    assert keys_in(writing(sql, database), ["_id"]) == places


@pytest.mark.parametrize(
    ("sql", "places"),
    [
        # As Django writes them.
        ('UPDATE "pair" SET "t" = %s WHERE ("pair"."a", "pair"."b") = (%s, %s)', [(1, 2)]),
        ('UPDATE "pair" SET "t" = %s WHERE ("pair"."a" = %s AND "pair"."b" = %s)', [(1, 2)]),
        ('DELETE FROM "pair" WHERE ("pair"."a", "pair"."b") IN ((%s, %s))', [(0, 1)]),
        (
            'DELETE FROM "pair" WHERE ("pair"."a", "pair"."b") IN ((%s, %s), (%s, %s))',
            [(0, 1), (2, 3)],
        ),
        ("UPDATE pair SET t = %s WHERE b = %s AND a = %s", [(2, 1)]),
        ("UPDATE pair SET t = %s WHERE t = %s AND (a, b) = (%s, %s)", [(2, 3)]),
        # One part of it is not enough, nor is another order.
        ("UPDATE pair SET t = %s WHERE a = %s", None),
        ("UPDATE pair SET t = %s WHERE a = %s OR b = %s", None),
        ("UPDATE pair SET t = %s WHERE (b, a) = (%s, %s)", None),
        ("UPDATE pair SET b = %s WHERE (a, b) = (%s, %s)", None),
        (
            'DELETE FROM "pair" WHERE (("a" = %s AND "b" = %s) OR ("a" = %s AND "b" = %s))',
            None,
        ),
    ],
)
def test_the_rows_with_a_key_of_two_columns(sql: str, places: list[tuple[int, ...]] | None) -> None:
    assert keys_in(writing(sql), ["_a", "_b"]) == places


def changes(
    seed: int, counted: Counter[str], *, refers: bool = False
) -> Iterator[tuple[Statement, dict[object, object], set[object], Writing]]:
    """Statements at random, the rows before each, those that SQLite says it changes, as read."""

    choose, there = random.Random(seed), new_database()
    for _ in range(3_000):
        statement = Statement(choose, refers=refers)
        table, before = statement.table, rows(there, statement.table)
        there.execute("begin")
        try:
            sent = statement.text.replace("%%", "%").replace("%s", "?")
            there.execute(sent, statement.values).fetchall()
            after = rows(there, table)
        except sqlite3.Error:
            counted["wrong"] += 1
            continue
        finally:
            there.execute("rollback")
        changed = {key for key in before | after if before.get(key) != after.get(key)}
        found = read(statement.text, "sqlite")
        assert found.values == len(statement.values)
        (part,) = [part for part in found.writings if word_of(table) in part.names]
        yield statement, before, changed, part
    there.close()


def test_no_row_with_another_key_is_changed() -> None:
    seed, counted = random.randrange(2**32), Counter[str]()
    for statement, _, changed, part in changes(seed, counted):
        places = keys_in(part, [word_of(column) for column in KEYS[statement.table]])
        counted[f"{'nobody knows' if places is None else 'named'}, {bool(changed)}"] += 1
        if places is not None:
            named = {tuple(statement.values[place] for place in key) for key in places}
            assert changed <= named, (seed, statement.text, statement.values)
    # It is about something: some of each kind.
    assert counted.pop("wrong", 0) < 600 and len(counted) == 4 and min(counted.values()) > 100


# -- The rows that refer to others -----------------------------------------------------------


@pytest.mark.parametrize(
    ("database", "sql", "ways"),
    [
        # As Django writes them.
        (
            "sqlite",
            'DELETE FROM "paper" WHERE "paper"."shelf_id" IN (%s, %s, %s)',
            [[("shelf_id", (0, 1, 2))]],
        ),
        (
            "postgresql",
            'UPDATE "paper" SET "a" = %s, "b" = NULL WHERE ("paper"."shelf_id" IN (%s, %s) OR '
            '"paper"."after_id" IN (%s) OR "paper"."shelf_id" = %s)',
            [[("shelf_id", (1, 2))], [("after_id", (3,))], [("shelf_id", (4,))]],
        ),
        (
            "mysql",
            "DELETE FROM `paper` WHERE (`paper`.`kind_id` = %s AND "
            "`paper`.`object_id` IN (%s, %s))",
            [[("kind_id", (0,)), ("object_id", (1, 2))]],
        ),
        (
            "microsoft",
            "UPDATE [paper] SET [a] = NULL WHERE ([paper].[after_id] IN (%s) OR "
            "([paper].[kind_id] = %s AND [paper].[object_id] IN (%s)));",
            [[("after_id", (0,))], [("kind_id", (1,)), ("object_id", (2,))]],
        ),
        ("oracle", 'DELETE FROM "PAPER" WHERE "PAPER"."SHELF_ID" = %s', [[("shelf_id", (0,))]]),
        # As others do.
        ("postgresql", "DELETE FROM paper WHERE after_id = %s", [[("after_id", (0,))]]),
        (
            "postgresql",
            "DELETE FROM paper WHERE ((paper.after_id = %s) AND (shelf_id in (%s,%s)))",
            [[("after_id", (0,)), ("shelf_id", (1, 2))]],
        ),
        (
            "postgresql",
            "DELETE FROM paper WHERE after_id = %s OR (shelf_id = %s OR shelf_id = %s)",
            [[("after_id", (0,))], [("shelf_id", (1,))], [("shelf_id", (2,))]],
        ),
        # It is about other rows, too, or it cannot be told about which.
        ("postgresql", "DELETE FROM paper", None),
        ("postgresql", "DELETE FROM paper WHERE after_id = %s OR id = %s", None),
        ("postgresql", "DELETE FROM paper WHERE after_id = %s OR title = %s", None),
        ("postgresql", "DELETE FROM paper WHERE after_id = %s AND title = %s", None),
        ("postgresql", "DELETE FROM paper WHERE after_id <> %s", None),
        ("postgresql", "DELETE FROM paper WHERE after_id >= %s", None),
        ("postgresql", "DELETE FROM paper WHERE NOT after_id = %s", None),
        ("postgresql", "DELETE FROM paper WHERE NOT (after_id = %s OR shelf_id = %s)", None),
        ("postgresql", "DELETE FROM paper WHERE after_id NOT IN (%s, %s)", None),
        ("postgresql", "DELETE FROM paper WHERE after_id IS NULL", None),
        ("postgresql", "DELETE FROM paper WHERE after_id = 7", None),
        ("postgresql", "DELETE FROM paper WHERE after_id IN (%s, 7)", None),
        ("postgresql", "DELETE FROM paper WHERE after_id = %s + 1", None),
        ("postgresql", "DELETE FROM paper WHERE after_id = ANY(%s)", None),
        ("postgresql", "DELETE FROM paper WHERE after_id IN (SELECT id FROM crew)", None),
        # "and" comes first, whatever it looks like.
        (
            "postgresql",
            "DELETE FROM paper WHERE after_id = %s OR shelf_id = %s AND title = %s",
            None,
        ),
        ("postgresql", "DELETE FROM paper USING crew WHERE after_id = %s", None),
        ("postgresql", "DELETE FROM paper WHERE crew.after_id = %s", None),
        ("postgresql", "DELETE FROM paper AS p WHERE p.after_id = %s", None),
        ("postgresql", "INSERT INTO paper (after_id) VALUES (%s)", None),
    ],
)
def test_the_rows_that_refer_to_others(
    database: str, sql: str, ways: list[list[tuple[str, tuple[int, ...]]]] | None
) -> None:
    others = [word_of(column) for column in ("shelf_id", "after_id", "kind_id", "object_id")]
    found = referring_in(writing(sql, database), ["_id"], others)
    told = found and [[(column, tuple(places)) for column, places in way] for way in found]
    expected = ways and [[(word_of(column), places) for column, places in way] for way in ways]
    assert told == expected


def test_no_row_that_refers_to_no_such_other_is_changed() -> None:
    seed, counted = random.randrange(2**32), Counter[str]()
    for statement, before, changed, part in changes(seed, counted, refers=True):
        keys, others = KEYS[statement.table], OTHERS[statement.table]
        ways = referring_in(part, [*map(word_of, keys)], [*map(word_of, others)])
        counted[f"{'nobody knows' if ways is None else 'told'}, {bool(changed)}"] += 1
        # The key comes first in each of these, and then all columns.
        at = {word_of(column): place for place, column in enumerate(keys + keys + others)}
        for key in changed if ways is not None else ():
            row = before[key]
            assert isinstance(row, tuple) and any(
                all(
                    row[at[column]] in [statement.values[at_] for at_ in those]
                    for column, those in way
                )
                for way in ways or ()
            ), (seed, statement.text, statement.values, row)
    assert counted.pop("wrong", 0) < 600 and len(counted) == 4 and min(counted.values()) > 100


@pytest.mark.parametrize(
    ("sql", "removes"),
    [
        ("DELETE FROM paper WHERE id = 1", True),
        ("TRUNCATE paper", True),
        ("REPLACE INTO paper VALUES (1)", True),
        ("INSERT OR REPLACE INTO paper VALUES (1)", True),
        ("MERGE INTO paper USING crew ON paper.id = crew.id WHEN MATCHED THEN DELETE", True),
        ("INSERT INTO paper VALUES (1)", False),
        ("INSERT INTO paper VALUES (1) ON CONFLICT DO NOTHING", False),
        ("UPDATE paper SET a = 1", False),
        ("COPY paper FROM STDIN", False),
        ("SELECT * INTO paper FROM crew", False),
    ],
)
def test_which_statements_can_remove_rows(sql: str, removes: bool) -> None:
    for database in ("sqlite", "postgresql", "mysql"):
        for found in read(sql, database).writings:
            assert "_paper" not in found.names or found.may_remove is removes


# -- New rows ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("database", "sql", "place"),
    [
        # As Django writes them, for a key that the database makes:
        (
            "postgresql",
            'INSERT INTO "paper" ("title", "tenant") VALUES (%s, %s) RETURNING "paper"."id"',
            (None,),
        ),
        ("sqlite", 'INSERT INTO "paper" ("id") VALUES (NULL)', (None,)),
        ("mysql", "INSERT INTO `paper` (`id`) VALUES (DEFAULT) RETURNING `paper`.`id`", (None,)),
        ("sqlite", 'INSERT INTO "paper" DEFAULT VALUES', (None,)),
        (
            "microsoft",
            "SET NOCOUNT ON INSERT INTO [paper] ([title]) VALUES (%s); SELECT "
            "CAST(SCOPE_IDENTITY() AS bigint)",
            (None,),
        ),
        ("microsoft", "SET NOCOUNT ON INSERT INTO [paper] DEFAULT VALUES; SELECT 1", (None,)),
        (
            "oracle",
            'INSERT INTO "PAPER" ("TITLE") VALUES (%s) RETURNING "PAPER"."ID" INTO %s',
            (None,),
        ),
        # For one that it is given:
        ("postgresql", 'INSERT INTO "paper" ("id", "title") VALUES (%s, %s)', (0,)),
        ("mysql", "INSERT INTO `paper` (`title`, `id`) VALUES (%s, %s)", (1,)),
        ("mysql", "INSERT INTO `paper` (`id`, `title`) VALUES (_binary %s, %s)", (0,)),
        ("postgresql", 'INSERT INTO "paper" ("a", "id") VALUES (UPPER(%s || %s), %s)', (2,)),
        ("mysql", "INSERT INTO paper (paper.a, paper.id) VALUES (%s, %s)", (1,)),
        (
            "microsoft",
            "SET IDENTITY_INSERT [paper] ON; SET NOCOUNT ON INSERT INTO [paper] ([id], [title]) "
            "VALUES (%s, %s); SELECT CAST(SCOPE_IDENTITY() AS bigint); SET IDENTITY_INSERT [paper] "
            "OFF",
            (0,),
        ),
        (
            "microsoft",
            "SET NOCOUNT ON; INSERT INTO [paper] ([title], [id]) OUTPUT INSERTED.[id], "
            "INSERTED.[loud] INTO #made VALUES (%s, %s); SELECT [id], [loud] FROM #made",
            (1,),
        ),
        (
            "oracle",
            'INSERT INTO "PAPER" ("TITLE", "ID") SELECT * FROM (SELECT TO_NCLOB(%s) col_0, '
            "TO_NUMBER(%s) col_1 FROM DUAL)",
            (1,),
        ),
        ("oracle", 'INSERT INTO "PAPER" ("ID") SELECT * FROM (SELECT %s col_0)', (0,)),
        # The key is an expression.
        ("postgresql", 'INSERT INTO "paper" ("id", "a") VALUES (LOWER(%s), %s)', (None,)),
        # More than one row, or nobody knows how many.
        ("postgresql", 'INSERT INTO "paper" ("id") VALUES (%s), (%s)', None),
        ("postgresql", 'INSERT INTO "paper" ("id") VALUES (DEFAULT), (DEFAULT)', None),
        (
            "postgresql",
            'INSERT INTO "paper" ("id", "title") SELECT * FROM UNNEST((%s)::int[], (%s)::text[])',
            None,
        ),
        (
            "oracle",
            'INSERT INTO "PAPER" ("ID") SELECT * FROM (SELECT %s col_0 UNION ALL SELECT %s)',
            None,
        ),
        ("postgresql", "INSERT INTO paper (id) SELECT id FROM crew", None),
        ("postgresql", "INSERT INTO paper TABLE crew", None),
        ("postgresql", "INSERT INTO paper (id) VALUES (%s) ON CONFLICT DO NOTHING", None),
        (
            "mysql",
            "INSERT INTO `paper` (`id`) VALUES (%s) ON DUPLICATE KEY UPDATE `title` = 'x'",
            None,
        ),
        ("mysql", "INSERT IGNORE INTO paper (id) VALUES (%s)", None),
        ("sqlite", "INSERT OR REPLACE INTO paper (id) VALUES (%s)", None),
        ("sqlite", "REPLACE INTO paper (id) VALUES (%s)", None),
        ("postgresql", "INSERT INTO paper VALUES (%s, %s)", None),
        ("postgresql", "INSERT INTO paper (id, a) VALUES (%s)", None),
        ("mysql", "INSERT INTO paper SET id = %s", None),
        ("postgresql", "COPY paper (id) FROM STDIN", None),
    ],
)
def test_where_the_key_of_a_new_row_is(
    database: str, sql: str, place: tuple[int | None, ...] | None
) -> None:
    assert key_inserted(writing(sql, database), ["_id"]) == place


def test_where_a_key_of_two_columns_is() -> None:
    sql = 'INSERT INTO "pair" ("b", "t", "a") VALUES (%s, %s, %s)'
    assert key_inserted(writing(sql), ["_a", "_b"]) == (2, 0)
    sql = 'INSERT INTO "pair" ("a", "t") VALUES (%s, %s)'
    assert key_inserted(writing(sql), ["_a", "_b"]) == (0, None)
    assert key_inserted(writing('INSERT INTO "pair" DEFAULT VALUES'), ["_a", "_b"]) == (None, None)


# -- What it takes --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "columns"),
    [
        ("UPDATE paper SET a = 1, b = b + 1 WHERE c = 2", {"a", "b"}),
        ("UPDATE paper SET a = 1 FROM crew, other WHERE paper.b = crew.b", {"a"}),
        ("UPDATE paper SET a = (SELECT x FROM crew WHERE y = 2), b = 3", {"a", "b"}),
        ("UPDATE paper SET a = extract(year FROM b), c = 'x, d = 1'", {"a", "c"}),
        ('UPDATE paper AS p SET "A" = 1, p.b = 2, "say ""no""" = 3', {'say "no"', "a", "b"}),
        ("UPDATE paper SET a = 1 RETURNING b", {"a"}),
        # Several at once can be any.
        ("UPDATE paper SET (a, b) = (1, 2)", None),
        ("UPDATE paper SET c = 3, (a, b) = (SELECT 1, 2) WHERE d = 4", None),
        # It does not say what it sets.
        ("UPDATE paper SET", None),
    ],
)
def test_which_columns_an_update_sets(sql: str, columns: set[str] | None) -> None:
    expected = None if columns is None else {word_of(column) for column in columns}
    assert columns_set(writing(sql)) == expected


def test_a_message_shows_no_value() -> None:
    text = read("UPDATE \"memo\" SET a = 'secret', b = 1 WHERE id = 2 /* why */; COMMIT", "sqlite")
    assert shown(text.text) == 'UPDATE "memo" SET a = , b = 1 WHERE id = 2 ; COMMIT'
    assert len(shown("x" * 1_000)) == 60


@pytest.mark.parametrize(
    "sql",
    [
        pytest.param("INSERT INTO memo (id, a) VALUES " + "(%s, 'it''s'), " * 40_000, id="rows"),
        pytest.param("UPDATE memo SET a = " + "(CASE WHEN id = %s THEN %s " * 20_000, id="cases"),
        pytest.param("DELETE FROM memo WHERE id IN (" + "%s, " * 200_000 + "%s)", id="keys"),
        pytest.param("DELETE FROM memo WHERE " + "(id = %s) AND " * 40_000 + "a = 1", id="and"),
        pytest.param("DELETE FROM memo WHERE " + "(" * 50_000 + "id = %s" + ")" * 50_000, id="(("),
        pytest.param("DELETE FROM memo WHERE " + "(a AND " * 40_000 + "id = %s", id="(and("),
        pytest.param("UPDATE memo; " * 40_000, id="statements"),
        pytest.param("update " * 60_000, id="updates"),
        pytest.param("INSERT INTO memo VALUES (" + "'it''s \\\\ x', " * 60_000 + "1)", id="quotes"),
        pytest.param("DELETE /* from */ /* 'x' */ " * 30_000 + "FROM memo", id="comments"),
        pytest.param(" ".join(f"$a{n}$ ; $a{n}$" for n in range(30_000)), id="dollars"),
    ],
)
@pytest.mark.parametrize("database", ["postgresql", "mysql"])
def test_a_long_text_is_read_in_little_time(sql: str, database: str) -> None:
    begun = time.perf_counter()
    for part in read(sql, database).writings:
        keys_in(part, ["_id"])
        key_inserted(part, ["_id"])
    assert time.perf_counter() - begun < 5

# Refusing writes that nobody decides

In AccessGate 1.3 or later.

A block of [`writing()`](writes.md#django) in Django, or of a
[`GuardedWrite`](writes.md#sqlalchemy) with SQLAlchemy, decides what the code in it
stores. It cannot help where someone forgot it: in a new view, in a signal handler, in a
job that runs at night. A `WriteGuard` can. It reads each statement before that is sent.
If one writes to a table of the guard, and no block decides the rows of this table, it
raises `RuntimeError`, and nothing is stored. That takes a few microseconds for a
statement, and the guard sends none of its own.

The [route audit](route-audit.md) finds routes that ask no policy, in a test, by what is
around their handlers. A guard works while the application runs, and wherever the code is
that stores something. Use both.

## Django

A guard is about the [schemas](writes.md#django) that your blocks have, and about models:

```python
from access_gate.adapters.django import WriteGuard

guard = WriteGuard(DOCUMENTS, Share)
```

As middleware it guards every request. Put it first, as it does not see what the
middleware before it stores:

```python
MIDDLEWARE = [
    "library.security.guard",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
]
```

A view that saves a document without a block now fails, and the document stays as it was:

```text
RuntimeError: Nobody decides what this statement stores in 'library_document'
(Document), so it is not sent: 'UPDATE "library_document" SET "title" = %s WHERE ...'.
Put the code that sends it into a block of writing() with a schema for Document, or, if
nobody has to decide it, into a block of the guard's exempt() with the reason.
```

What no request runs needs the guard as a decorator, or in a `with` block, which is an
`async with` in asynchronous code:

```python
@guard
def archive_old_documents():
    ...


def nightly():
    with guard:
        archive_old_documents()
```

| Give it | It guards |
| --- | --- |
| a model, or its name, such as `"library.Document"` | the objects, with what they have in the tables of parent classes and subclasses, and their many-to-many rows |
| a schema of `model_schema()` | the same, and the rows of other models that refer to an object if the schema has an attribute from them, such as `reader_ids` from the shares |
| the label of an app, such as `"library"` | all models of the app |

`WriteGuard.for_all_models()` guards all models that are installed. Django stores some
things for a request by itself, such as the session, the time of the last login and the
log of the admin. Leave out what nobody has to decide:
`except_for=["sessions", "admin", User]`.

## SQLAlchemy

A guard is about an engine. Make it after the classes:

```python
from sqlalchemy import create_engine

from access_gate.adapters.sqlalchemy import WriteGuard

database = create_engine("postgresql+psycopg://localhost/library")
guard = WriteGuard(database, DOCUMENTS, Share)
```

It is on from here, for every session and every connection of this engine, whether a
request uses it, a job or a shell. It takes an `AsyncEngine` as well.

| Give it | It guards |
| --- | --- |
| a mapped class | the objects, with what they have in the tables of parent classes and subclasses, and the rows that refer to them in the tables between them and others (`secondary`) |
| a schema of `columns_schema()` | the same, and the rows of other tables that refer to an object if the schema has an attribute from them, such as `reader_ids` from the shares. If `related()` has a condition, these are the rows that it compares with the object |
| a class that is not mapped, such as a mixin | the objects of all mapped classes that inherit from it |
| a `Table` | its rows |
| your base class, or its `MetaData` | all of its tables, those that you add later included |

`except_for=[AuditEvent]` leaves out the table of a class. A guard for all tables needs
that for the one that your audit sink writes to.

## Start with a report

If your application exists already, see first what a guard would refuse:

```python
guard = WriteGuard(database, DOCUMENTS, Share, report_only=True)
```

It lets everything through. For each statement that nobody decides it logs a warning,
with the line of your code that sent it, on the logger `access_gate.adapters.sqlalchemy`
or `access_gate.adapters.django`:

```text
A guard would refuse this, sent by /srv/library/jobs.py:31: Nobody decides what ...
```

## What nobody has to decide

An import, a clean-up, the data of a test: say so where that is stored, and say why.

```python
def nightly_import():
    with guard.exempt("The import checks each row against the source."):
        import_documents()
```

This holds for the code in the block, and not for a request that runs at the same time.
`exempt()` can also be a decorator, or stand in an `async with`. The reason is for people:
a search for `exempt(` finds every place that stores something without a decision.

A dependency of FastAPI that is a plain `def` runs in a context of its own. If it opens an
exemption, that does not hold for the endpoint. Open it in the endpoint, or in a
dependency that is an `async def`.

## Which block decides what

- **The rows of a document** are decided by a block with a schema for its class, or for a
  parent class or a subclass of that.
- **Its many-to-many rows** are decided by any such block.
- **The rows that refer to it**, such as its shares, are decided by a block for documents if
  the schema of this block has an attribute from them. Without one its policies would not
  learn what happens to the shares. So give the same schema to the guard and to the blocks.
  If a policy has to know more of a share than the attribute says, such as a comment, use a
  block with a schema for the shares: that decides them, too.
- **What a delete takes along** has to be decided as well. If you delete a project, and
  its documents go with it, a block for the project is not enough. Put one for the
  documents around it: in [Django](writes.md#deletes) it names them, with
  [SQLAlchemy](writes.md#deletes-with-sqlalchemy) it decides each that is deleted.

The guard asks only whether there is such a block, over the same connection. Whether its
code may store this document, and stores no other, is up to
[the block](writes.md#what-a-block-refuses). There is one thing that a block for one
document does not notice: a share that its code gives to another. So take the document of
a new share from the block, and never from the request.

## What a guard does not see

- **What the database does by itself**, in a trigger, a rule, a function or a procedure.
  It does know what the foreign keys of your classes take along.
- **What goes past the framework.** In Django that is `cursor.callproc()`, psycopg's
  `cursor.copy()` and the `executescript()` of SQLite. With SQLAlchemy it is everything
  that you do with the connection of the driver.
- **Changes of the tables themselves**, such as `CREATE TABLE` and `ALTER TABLE`, and so
  most of what a migration does.
- **In Django, what runs beside the request or after it:** a thread that your code starts,
  and the body of a `StreamingHttpResponse`. Put the guard on the function that stores
  something there.
- **With SQLAlchemy, other engines**, also those for the same database. Each needs a guard
  of its own.

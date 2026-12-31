"""Blocks of writing() that name several objects, and what goes with those that they delete."""

from __future__ import annotations

import random
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from typing import Any

import pytest

pytest.importorskip("django")

from django.apps import apps  # noqa: E402
from django.contrib.contenttypes.fields import (  # noqa: E402
    GenericForeignKey,
    GenericRelation,
)
from django.contrib.contenttypes.models import ContentType  # noqa: E402
from django.core.exceptions import PermissionDenied  # noqa: E402
from django.core.management.color import no_style  # noqa: E402
from django.db import (  # noqa: E402
    DatabaseError,
    connection,
    connections,
    models,
    transaction,
)
from django.db.models.deletion import CASCADE, ProtectedError  # noqa: E402
from django.db.models.signals import pre_save  # noqa: E402
from django.http import Http404  # noqa: E402
from django.test import RequestFactory, override_settings  # noqa: E402
from django.test.utils import CaptureQueriesContext  # noqa: E402

from access_gate import (  # noqa: E402
    ActionAttribute,
    AttributePolicy,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    ErrorMode,
    MissEffect,
    Policy,
    Resource,
    RolePolicy,
    Subject,
    TenantBoundaryPolicy,
    filtering,
)
from access_gate.adapters import (  # noqa: E402
    _django_guard,
    _django_rows,
    _django_writes,
    django_orm,
)
from access_gate.adapters._django_deletes import rules_of, ways_back  # noqa: E402
from access_gate.adapters._statements import words_read  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer, WriteGuard  # noqa: E402
from access_gate.adapters.django_orm import (  # noqa: E402
    model_resource,
    model_schema,
    related,
)

UPDATE, CREATE, DELETE = "topic:update", "topic:create", "topic:delete"
UNDECIDED = "access_gate.write"


class Section(models.Model):
    code = models.CharField(max_length=20, unique=True)
    note = models.CharField(max_length=20, default="")

    class Meta:
        app_label = "filtering_tests"


class Board(models.Model):
    section = models.ForeignKey(Section, CASCADE, to_field="code", null=True)

    class Meta:
        app_label = "filtering_tests"


class Member(models.Model):
    class Meta:
        app_label = "filtering_tests"


class Mark(models.Model):
    """Is on something of any kind."""

    content_type = models.ForeignKey(ContentType, CASCADE)
    object_id = models.CharField(max_length=20)
    on = GenericForeignKey()
    marks = GenericRelation("self")

    class Meta:
        app_label = "filtering_tests"


ASKED: list[str] = []


class Taking:
    """A rule of an application, whose code is only for Django to run."""

    def __call__(self, collector: Any, field: Any, objects: Any, using: str) -> None:
        ASKED.append(field.name)
        CASCADE(collector, field, objects, using)

    def deconstruct(self) -> tuple[str, tuple[()], dict[str, object]]:
        """For the migrations."""

        return f"{__name__}.Taking", (), {}


def nobody() -> None:
    ASKED.append("nobody")


def key(to: Any, rule: Any = CASCADE, **more: Any) -> Any:
    return models.ForeignKey(to, rule, null=True, **{"related_name": "+", **more})


# To MySQL and MariaDB "a" and "A" are the same text, unless they are told otherwise.
LOOSE = "NOCASE" if connection.vendor == "sqlite" else None


class Topic(models.Model):
    tenant = models.CharField(max_length=20, default="acme")
    title = models.CharField(max_length=20, default="")
    slug = models.CharField(max_length=20, unique=True, null=True, db_collation=LOOSE)
    # By each of these it goes when another object does.
    parent = key("self", related_name="replies")
    twin = key("self", to_field="slug")
    board = key(Board)
    mark = key(Mark)
    guide = key("self", Taking())
    # And by these it stays.
    source = key("self", models.SET_NULL)
    editor = key("self", models.SET(nobody))
    keeper = key("self", models.PROTECT)
    loose = key("self", models.DO_NOTHING, db_constraint=False)
    readers = models.ManyToManyField(Member, related_name="+")
    marks = GenericRelation(Mark)

    class Meta:
        app_label = "filtering_tests"


class Poll(Topic):
    """The rest of it is in a table of its own."""

    votes = models.IntegerField(default=0)
    panel = key(Board)
    after = key("self")

    class Meta:
        app_label = "filtering_tests"


class Pinned(Topic):
    # What is on a topic as one of these.
    pins = GenericRelation(Mark, for_concrete_model=False)

    class Meta:
        app_label = "filtering_tests"
        proxy = True


class Folio(models.Model):
    """To some databases the key "a" is also "A"."""

    code = models.CharField(max_length=20, primary_key=True, db_collation=LOOSE)
    tenant = models.CharField(max_length=20, default="acme")
    title = models.CharField(max_length=20, default="")
    parent = key("self")

    class Meta:
        app_label = "filtering_tests"


class Volume(Folio):
    pages = models.IntegerField(default=0)

    class Meta:
        app_label = "filtering_tests"


class Quarto(Volume):
    """Has rows in three tables, and only the last says with what it goes."""

    copy_of = key("self")

    class Meta:
        app_label = "filtering_tests"


class Leaf(models.Model):
    """Is on another one of the same tree, by two columns."""

    tree = models.CharField(max_length=20)
    number = models.IntegerField(null=True)
    above = models.IntegerField(null=True)
    # On some databases Django empties one that may be empty, and it cannot do so for two columns.
    stem: Any = models.ForeignObject(
        "self",
        CASCADE,
        from_fields=["tree", "above"],
        to_fields=["tree", "number"],
        related_name="+",
    )

    class Meta:
        app_label = "filtering_tests"
        unique_together = [("tree", "number")]


MODELS: list[Any] = [Section, Board, Member, Mark, Topic, Poll, Folio, Volume, Quarto, Leaf]
ATTRIBUTES = {
    "tenant_id": "tenant",
    "title": "title",
    "above": "parent__title",
    "note": "board__section__note",
    "reader_ids": "readers",
}
TOPICS, PINNED, POLLS = (
    model_schema(model, kind="topic", attributes=ATTRIBUTES) for model in (Topic, Pinned, Poll)
)
FOLIOS = model_schema(Folio, kind="folio", attributes={"tenant_id": "tenant", "title": "title"})
# It reads nothing of what a topic has to do with.
OWN = model_schema(Topic, kind="topic", attributes={"tenant_id": "tenant", "title": "title"})

if hasattr(models, "DB_CASCADE"):

    class Channel(models.Model):
        class Meta:
            app_label = "filtering_tests"

    class Stream(models.Model):
        """The database deletes and changes these by itself."""

        tenant = models.CharField(max_length=20, default="acme")
        title = models.CharField(max_length=20, default="")
        parent = key("self", models.DB_CASCADE)
        channel = key(Channel, models.DB_CASCADE)
        source = key("self", models.DB_SET_NULL)

        class Meta:
            app_label = "filtering_tests"

    class Clip(models.Model):
        """Has a key of two columns, of which one says what it goes with."""

        pk = models.CompositePrimaryKey("stream_id", "number")
        stream = models.ForeignKey(Stream, models.DB_CASCADE, related_name="+")
        number = models.IntegerField()
        tenant = models.CharField(max_length=20, default="acme")

        class Meta:
            app_label = "filtering_tests"

    class Live(Stream):
        """The checks of Django refuse such a class, unless a project has silenced them."""

        stage = key(Channel, models.DB_SET_NULL)

        class Meta:
            app_label = "filtering_tests"

    class Relay(models.Model):
        """Goes with the one channel, and only forgets the other."""

        spare = key(Channel, models.DB_SET_NULL)
        channel = key(Channel, models.DB_CASCADE)

        class Meta:
            app_label = "filtering_tests"

    class Feed(models.Model):
        tenant = models.CharField(max_length=20, default="acme")
        relay = key(Relay, models.DB_CASCADE)

        class Meta:
            app_label = "filtering_tests"

    MODELS += [Channel, Stream, Clip, Live, Relay, Feed]
    STREAMS = model_schema(
        Stream,
        kind="stream",
        attributes={"tenant_id": "tenant", "title": "title", "above": "parent__title"},
    )

by_the_database = pytest.mark.skipif(
    not hasattr(models, "DB_CASCADE"), reason="Django has no such rules before 6.1"
)


def threads_by(rule: Any, name: str) -> Any:
    """Threads with posts that answer each other, and with members who have invited each other."""

    def made(what: str, **columns: Any) -> Any:
        meta = type("Meta", (), {"app_label": "filtering_tests"})
        found = type(
            name + what, (models.Model,), {"__module__": __name__, "Meta": meta, **columns}
        )
        MODELS.append(found)
        return found

    through = f"filtering_tests.{name}Invitation"
    thread = made(
        "Thread",
        tenant=models.CharField(max_length=20, default="acme"),
        parent=key("self", rule),
        readers=models.ManyToManyField(Member, through=through, related_name="+"),
    )
    word = models.CharField(max_length=20)
    post = made(
        "Post", thread=key(thread, rule, related_name="posts"), to=key("self", rule), word=word
    )
    invited = made(
        "Invitation", thread=key(thread, rule), member=key(Member, rule), by=key("self", rule)
    )
    return thread, post, invited


THREADS = {"by Django": threads_by(CASCADE, "")}
if hasattr(models, "DB_CASCADE"):
    THREADS["by the database"] = threads_by(models.DB_CASCADE, "Kept")
ANN = Subject("7", roles={"editor"}, attributes={"tenant_id": "acme"})


@pytest.fixture(scope="module", autouse=True)
def tables(request: pytest.FixtureRequest) -> Iterator[None]:
    blocked = request.config.pluginmanager.hasplugin("django")
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        made = {}
        for name in ("default", "other"):
            there = connections[name].introspection.table_names()
            others = [] if "django_content_type" in there else [ContentType]
            made[name] = [*others, *MODELS]
            with connections[name].schema_editor() as editor:
                for model in made[name]:
                    editor.create_model(model)
        ContentType.objects.clear_cache()
        yield
        for name, those in made.items():
            with connections[name].schema_editor() as editor:
                for model in reversed(those):
                    editor.delete_model(model)
        ContentType.objects.clear_cache()


def wrappers(database: Any) -> list[Any]:
    """What a connection calls for a statement, but for the guard of another test module."""

    return [one for one in database.execute_wrappers if one is not _django_guard._hear]


@pytest.fixture(autouse=True)
def rows() -> Iterator[None]:
    """The topic 2 is in 1, and 3 in that. The others have to do with 1 only if a test says so."""

    Section(id=1, code="a", note="cold").save()
    Board(id=1, section_id="a").save()
    for number in (8, 9):
        Member(id=number).save()
    for number in range(1, 7):
        Topic(id=number, title=f"title {number}", slug=f"s{number}").save()
    change(2, parent_id=1, board_id=1)
    change(3, parent_id=2)
    change(6, tenant="globex")
    Topic(id=2).readers.add(8)
    with connection.cursor() as cursor:
        # PostgreSQL would give these keys to the next rows, too.
        for statement in connection.ops.sequence_reset_sql(no_style(), MODELS):
            cursor.execute(statement)
    ASKED.clear()
    yield
    assert _django_writes._WRITES.get() == ()
    for name in ("default", "other"):
        assert wrappers(connections[name]) == []
        Topic.objects.using(name).update(keeper=None)
        for model in (Topic, Folio, Leaf, Mark, Board, Section, Member):
            model.objects.using(name).all().delete()  # type: ignore[attr-defined]


def change(number: int, **values: Any) -> None:
    models.QuerySet(Topic).filter(pk=number).update(**values)


def stored(model: Any = Topic) -> dict[int, dict[str, Any]]:
    """The rows, and who reads them."""

    found = {
        row["pk"]: row
        for row in models.QuerySet(model)
        .order_by("pk")
        .values("pk", *[column.attname for column in model._meta.concrete_fields])
    }
    for one, member in models.QuerySet(Topic.readers.through).values_list("topic", "member"):
        if one in found and issubclass(model, Topic):
            found[one].setdefault("readers", []).append(member)
    return found


def as_they_are(schema: Any = TOPICS) -> dict[str, dict[str, Any]]:
    """What each topic is to the policies."""

    found = models.QuerySet(schema.model).order_by("pk")
    return {str(one.pk): dict(model_resource(one, schema).attributes) for one in found}


class Trail:
    def __init__(self) -> None:
        self.told: list[tuple[Any, ...]] = []
        self.known: dict[Any, dict[str, Any]] = {}
        self.changed: dict[Any, Any] = {}

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        assert request.resource is not None
        name = request.resource.identifier
        state, policy = decision.metadata.get("resource_state"), decision.policy
        self.told.append((name, state, None if decision.allowed else policy))
        self.known[name] = dict(request.resource.attributes)
        self.changed[name] = request.action_attributes.get("changed")

    def deleted(self, *numbers: object) -> bool:
        """Whether just these were decided, each once, as they were stored."""

        return sorted(self.told) == sorted((str(number), "stored", None) for number in numbers)


def writing(
    target: Any,
    trail: Trail | None = None,
    *more: Policy,
    action: str = UPDATE,
    schema: Any = TOPICS,
    **options: Any,
) -> Any:
    rules = (TenantBoundaryPolicy(name="tenant"), RolePolicy({"editor"}), *more)
    authorizer = DjangoAuthorizer(
        AuthorizationEngine(rules, audit_sink=trail), subject_resolver=lambda request: ANN
    )
    return authorizer.writing(RequestFactory().post("/"), action, schema, target, **options)


def deleting(target: Any, trail: Trail | None = None, *more: Policy, **options: Any) -> Any:
    return writing(target, trail, *more, action=DELETE, deletes=True, **options)


def topic(number: object, model: Any = Topic) -> Any:
    return model.objects.get(pk=number)


def topics(*numbers: int) -> Any:
    return Topic.objects.filter(pk__in=numbers)


def send(statement: str, *values: object) -> None:
    with connection.cursor() as cursor:
        cursor.execute(statement, values)


def mark(on: models.Model) -> Any:
    kind = ContentType.objects.get_for_model(on)
    return Mark.objects.create(content_type=kind, object_id=str(on.pk)).pk


@contextmanager
def savepoint_undone() -> Iterator[None]:
    """What is in it does not happen."""

    with transaction.atomic():
        yield
        transaction.set_rollback(True)


# -- What goes with an object ---------------------------------------------------------------------


def by_texts(one: Any) -> None:
    for number in (3, 2, 1):
        send("DELETE FROM filtering_tests_topic_readers WHERE topic_id = %s", number)
        send("DELETE FROM filtering_tests_topic WHERE id = %s", number)


DELETES: dict[str, Callable[[Any], object]] = {
    "the object": lambda one: one.delete(),
    "a queryset": lambda one: topics(one.pk).delete(),
    "one after the other": lambda one: [topic(number).delete() for number in (3, 2, 1)],
    "some at once": lambda one: topics(1, 2).delete(),
    "texts": by_texts,
}


@pytest.mark.parametrize("name", DELETES)
def test_each_object_that_goes_along_is_decided(name: str) -> None:
    trail, one, known, before = Trail(), topic(1), as_they_are(), stored()

    with deleting(one, trail):
        DELETES[name](one)

    assert stored() == {number: before[number] for number in (4, 5, 6)}
    assert trail.deleted(1, 2, 3)
    assert trail.known == {name: known[name] for name in ("1", "2", "3")}
    assert known["2"]["reader_ids"] == (8,) and known["2"]["note"] == "cold"
    assert known["3"]["above"] == "title 2"


@pytest.mark.parametrize("name", DELETES)
def test_one_that_may_not_go_keeps_them_all(name: str) -> None:
    change(3, tenant="globex")
    trail, one, before = Trail(), topic(1), stored()

    with pytest.raises(PermissionDenied) as refused, deleting(one, trail):
        DELETES[name](one)

    # That is the decision of the policy, and not one which says that nobody was asked.
    assert refused.value.decision.policy == "tenant"  # type: ignore[attr-defined]
    assert stored() == before and trail.told == [("3", "stored", "tenant")]


def test_it_has_to_be_said_that_a_block_deletes(caplog: pytest.LogCaptureFixture) -> None:
    trail, before = Trail(), stored()

    with pytest.raises(PermissionDenied, match="nobody decided"), writing(topic(1), trail):
        topic(1).delete()

    assert stored() == before and "only with deletes=True" in caplog.text
    [told] = trail.told
    assert told[0] in {"2", "3"} and told[1:] == ("written", UNDECIDED)


RELATED: dict[str, Callable[[], object]] = {
    "by another column than the key": lambda: change(5, twin_id="s3"),
    "by a rule of the application": lambda: change(5, guide_id=3),
    "by what is on it": lambda: change(5, mark_id=mark(topic(3))),
    "by what is on that": lambda: change(5, mark_id=mark(topic(mark(topic(3)), Mark))),
    "by one that goes in another way": lambda: (
        change(4, twin_id="s3"),
        change(5, guide_id=4),
        change(4, board_id=1),
    ),
}


@pytest.mark.parametrize("name", RELATED)
def test_what_goes_in_other_ways(name: str) -> None:
    RELATED[name]()
    known, there = as_they_are(), {4, 6} if name != "by one that goes in another way" else {6}

    trail = Trail()
    with deleting(topic(1), trail):
        topic(1).delete()

    assert stored().keys() == there and trail.deleted(*{1, 2, 3, 4, 5} - there)
    assert trail.known == {name: known[name] for name in trail.known}
    assert not Mark.objects.exists()


def test_what_is_on_a_proxy_goes_with_that() -> None:
    kind = ContentType.objects.get_for_model(Pinned, for_concrete_model=False)
    pin = Mark.objects.create(content_type=kind, object_id="3").pk
    change(5, mark_id=pin)

    for model, going in ((Topic, [3]), (Pinned, [3, 5])):
        trail = Trail()
        with savepoint_undone(), deleting(topic(3, model), trail):
            topic(3, model).delete()
            assert Mark.objects.filter(pk=pin).exists() is (model is Topic)
        assert trail.deleted(*going)


def test_what_goes_by_two_columns() -> None:
    schema = model_schema(Leaf, kind="leaf", attributes={"tenant_id": "tree"})
    for tree, number, above in (
        *(("acme", 1, None), ("acme", 2, 1), ("acme", 3, 2), ("acme", 4, None)),
        *(("globex", 1, None), ("globex", 2, 1)),
    ):
        Leaf(tree=tree, number=number, above=above).save()
    keys = {(leaf.tree, leaf.number): leaf.pk for leaf in Leaf.objects.all()}

    trail, one = Trail(), Leaf.objects.get(tree="acme", number=1)
    with deleting(one, trail, schema=schema):
        one.delete()
    assert trail.deleted(*(keys["acme", number] for number in (1, 2, 3)))
    assert Leaf.objects.count() == 3
    # One without a number has nothing on it, and not what is on none.
    lone = Leaf.objects.create(tree="acme")
    with pytest.raises(PermissionDenied, match="nobody decided"), deleting(lone, schema=schema):
        Leaf.objects.get(tree="acme", number=4).delete()


def test_topics_that_are_in_each_other() -> None:
    for number, parent in ((1, 3), (4, 4)):
        change(number, parent_id=parent)
    trail = Trail()

    with deleting(topic(2), trail):
        topic(2).delete()
    with deleting(topic(4), trail):
        topic(4).delete()

    assert stored().keys() == {5, 6} and trail.deleted(1, 2, 3, 4)


def test_only_django_asks_the_rules_of_an_application() -> None:
    """What they answer can be another thing each time, and they can do anything."""

    change(5, guide_id=3)
    with savepoint_undone():
        topic(1).delete()
    asked = [*ASKED]
    ASKED.clear()

    with deleting(topic(1)):
        topic(1).delete()

    assert ASKED == asked and "guide" in asked and stored().keys() == {4, 6}


# -- What an application has changed by then ------------------------------------------------------

BEFORE: dict[str, Callable[[], object]] = {
    "its readers": lambda: topic(2).readers.clear(),
    "a link": lambda: Topic.readers.through.objects.filter(topic_id=2).delete(),
    "links by a text": lambda: send("DELETE FROM filtering_tests_topic_readers"),
    "a link that it gets": lambda: topic(3).readers.add(9),
    "a note": lambda: Section.objects.update(note="new"),
    "the section of a board": lambda: Board.objects.update(section=None),
    "one that goes": lambda: change(2, title="new"),
    "what is below it": lambda: topics(3).delete(),
    "the one that is named": lambda: change(1, title="new"),
    "a new one in it": lambda: Topic.objects.create(id=9, parent_id=3).delete(),
}


@pytest.mark.parametrize("schema", [TOPICS, OWN], ids=["with others", "by itself"])
@pytest.mark.parametrize("name", BEFORE)
def test_each_is_decided_as_it_was_before_the_block(name: str, schema: Any) -> None:
    trail, one, known = Trail(), topic(1), as_they_are(schema)

    with deleting(one, trail, schema=schema):
        BEFORE[name]()
        one.delete()

    assert stored().keys() == {4, 5, 6} and trail.deleted(1, 2, 3)
    assert trail.known == {name: known[name] for name in ("1", "2", "3")}


def test_what_goes_along_may_be_changed_only_to_go(caplog: pytest.LogCaptureFixture) -> None:
    trail, before = Trail(), stored()

    for act in (
        lambda: change(3, title="new"),
        lambda: change(3, parent_id=None),
        lambda: (change(3, parent_id=None), topic(1).delete()),
    ):
        caplog.clear()
        with pytest.raises(PermissionDenied) as refused, deleting(topic(1), trail):
            act()
        assert refused.value.decision.policy == UNDECIDED  # type: ignore[attr-defined]
        assert "has changed the Topic object 3" in caplog.text and stored() == before
    # What it takes back is no change, and a link is a row of another table.
    with deleting(topic(1)):
        change(3, title="new")
        change(3, title="title 3")
        with savepoint_undone():
            change(3, parent_id=None)
        topic(3).readers.add(9)
        # It is no poll, and is none after that.
        assert Poll.objects.filter(pk=3).update(votes=1) == 0
    assert stored() == {**before, 3: {**before[3], "readers": [9]}}


def test_what_a_savepoint_undoes_did_not_happen() -> None:
    before = stored()

    for act in (
        lambda: topic(1).delete(),
        lambda: (topic(2).readers.clear(), topic(2).delete()),
        lambda: topic(5).delete(),
    ):
        trail = Trail()
        with deleting(topic(1), trail), savepoint_undone():
            act()
        assert stored() == before and trail.told == [("1", "written", None)]
        assert trail.changed == {"1": ()}
    # After it, everything is as it was, and can go.
    trail = Trail()
    with deleting(topic(1), trail):
        with savepoint_undone():
            change(5, parent_id=1)
            topic(2).readers.clear()
            topic(1).delete()
        topic(1).delete()
    assert stored().keys() == {4, 5, 6} and trail.deleted(1, 2, 3)
    assert trail.known["2"]["reader_ids"] == (8,)


# -- What stays -----------------------------------------------------------------------------------


def test_one_that_loses_its_reference(caplog: pytest.LogCaptureFixture) -> None:
    """That is a change of it, which nobody decides unless it is named, too."""

    change(5, source_id=3)
    trail, before = Trail(), stored()

    with pytest.raises(PermissionDenied) as refused, deleting(topic(1), trail):
        topic(1).delete()
    assert refused.value.decision.policy == UNDECIDED  # type: ignore[attr-defined]
    assert "has changed the Topic object 5" in caplog.text and "SET_NULL" in caplog.text
    assert stored() == before and trail.told == [("5", "written", UNDECIDED)]

    trail = Trail()
    with deleting([topic(1), topic(5)], trail) as named:
        named.filter(pk=1).delete()
    assert stored() == {4: before[4], 5: {**before[5], "source_id": None}, 6: before[6]}
    assert sorted(trail.told) == [
        *((name, "stored", None) for name in ("1", "2", "3")),
        ("5", "written", None),
    ]
    assert trail.changed["5"] == ("source",)


def test_one_that_goes_and_would_lose_a_reference() -> None:
    change(2, source_id=3)
    change(3, editor_id=2)
    trail = Trail()

    with deleting(topic(1), trail):
        topic(1).delete()

    assert stored().keys() == {4, 5, 6} and trail.deleted(1, 2, 3)


def test_rules_that_keep_an_object() -> None:
    change(5, keeper_id=3)
    trail, before = Trail(), stored()

    with pytest.raises(ProtectedError), deleting(topic(1), trail):
        topic(1).delete()

    assert stored() == before and trail.told == []


def test_one_that_django_does_nothing_about() -> None:
    """It is for the application to say what becomes of it."""

    change(5, loose_id=3)
    before, trail = stored(), Trail()
    with savepoint_undone(), deleting(topic(1), trail):
        topic(5).delete()
        topic(1).delete()
    assert trail.deleted(1, 2, 3, 5)
    with pytest.raises(PermissionDenied, match="nobody decided"), deleting(topic(1)):
        change(5, loose_id=None)
        topic(1).delete()
    trail = Trail()

    with deleting(topic(1), trail):
        topic(1).delete()

    assert stored() == {number: before[number] for number in (4, 5, 6)}
    assert trail.deleted(1, 2, 3)


@pytest.fixture
def loosened() -> Iterator[None]:
    """The database itself takes ``loose`` back with the topic that it leads to."""

    table, name = "filtering_tests_topic", "filtering_tests_loosened"
    if connection.vendor == "sqlite":
        change = f"UPDATE {table} SET loose_id = NULL WHERE loose_id = OLD.id"
        send(f"CREATE TRIGGER {name} AFTER DELETE ON {table} BEGIN {change}; END")
        undo = f"DROP TRIGGER {name}"
    else:
        rule = f"FOREIGN KEY (loose_id) REFERENCES {table} (id) ON DELETE SET NULL"
        send(f"ALTER TABLE {table} ADD CONSTRAINT {name} {rule}")
        kind = "FOREIGN KEY" if connection.vendor == "mysql" else "CONSTRAINT"
        undo = f"ALTER TABLE {table} DROP {kind} {name}"
    yield
    send(undo)


def test_a_rule_that_only_the_database_has(
    loosened: None, caplog: pytest.LogCaptureFixture
) -> None:
    """To Django there is nothing to do, so the block looks what has become of these."""

    change(5, loose_id=3)
    trail, before = Trail(), stored()

    with pytest.raises(PermissionDenied, match="nobody decided"), deleting(topic(1), trail):
        topic(1).delete()
    assert stored() == before and trail.told == [("5", "written", UNDECIDED)]
    assert "has changed the Topic object 5" in caplog.text
    trail = Trail()
    with savepoint_undone(), deleting(topic(1), trail, allow_bulk=True):
        topic(1).delete()
        assert stored()[5]["loose_id"] is None
    assert trail.deleted(1, 2, 3)
    # It would go with 2, but that stays.
    change(5, parent_id=2)
    trail, before = Trail(), stored()
    with pytest.raises(PermissionDenied, match="nobody decided"), deleting(topic(1), trail):
        topic(3).delete()
    assert stored() == before and trail.told == [("5", "written", UNDECIDED)]
    trail = Trail()
    with deleting(topic(1), trail):
        topic(1).delete()
    assert trail.deleted(1, 2, 3, 5)


def test_a_receiver_that_deletes_what_is_about_to_be_saved() -> None:
    """Django creates it anew then. It has been another object before that."""

    def remove(instance: Any, **_: object) -> None:
        models.QuerySet(Topic).filter(pk=instance.pk).delete()

    before = stored()
    pre_save.connect(remove, sender=Topic)
    try:
        for target, options in ((None, {}), (topic(4), {}), (topic(4), {"deletes": True})):
            with (
                pytest.raises(PermissionDenied, match="nobody decided"),
                writing(target, **options),
            ):
                Topic(id=5, title="mine").save()
            assert stored() == before
    finally:
        pre_save.disconnect(remove, sender=Topic)


OTHERS: dict[str, Callable[[], object]] = {
    "one": lambda: topic(5).delete(),
    "one and the named": lambda: topics(1, 5).delete(),
    "whatever a board has": lambda: Board.objects.all().delete(),
    "by a text": lambda: send("DELETE FROM filtering_tests_topic WHERE id = %s", 5),
}


@pytest.mark.parametrize("name", OTHERS)
def test_one_that_does_not_go_along(name: str, caplog: pytest.LogCaptureFixture) -> None:
    change(5, board_id=1)
    if name != "by a text":
        # What it changes with that is not the mistake.
        change(4, source_id=5)
    trail, before = Trail(), stored()

    with pytest.raises(PermissionDenied) as refused, deleting(topic(1), trail):
        OTHERS[name]()

    assert refused.value.decision.policy == UNDECIDED  # type: ignore[attr-defined]
    assert "has removed the Topic object 5" in caplog.text
    assert stored() == before and trail.told == [("5", "written", UNDECIDED)]
    assert trail.known["5"]["title"] == "title 5"


# -- Blocks in blocks, and those that decide less -------------------------------------------------


def test_a_block_in_a_block() -> None:
    outer, inner = Trail(), Trail()
    with savepoint_undone(), deleting(topic(1), outer):
        with deleting(topic(2), inner):
            topic(2).delete()
        topic(1).delete()
    # Each is decided by one of them.
    assert inner.deleted(2, 3) and outer.deleted(1)

    outer, inner = Trail(), Trail()
    with savepoint_undone(), deleting(topic(1), outer):
        with writing(topic(2), inner):
            change(2, title="new")
        assert inner.told == [("2", "written", None)] and inner.changed["2"] == ("title",)
        topic(1).delete()
    assert outer.deleted(1, 2, 3) and outer.known["2"]["title"] == "title 2"

    # One that names another topic has nothing to do with what goes.
    outer, inner = Trail(), Trail()
    with savepoint_undone(), deleting(topic(1), outer), writing(topic(5), inner):
        change(5, title="new")
        topic(1).delete()
    assert outer.deleted(1, 2, 3) and inner.told == [("5", "written", None)]


def test_what_a_block_leaves_is_for_the_one_around_it() -> None:
    before = stored()

    # The inner one has decided the change of 2, and 1 stays.
    outer, inner = Trail(), Trail()
    with deleting(topic(1), outer):
        change(1, title="title 1")
        with savepoint_undone():
            change(2, title="undone")
        with writing(topic(2), inner):
            change(2, title="new")

    assert stored() == {**before, 2: {**before[2], "title": "new"}}
    assert inner.told == [("2", "written", None)] and outer.told == [("1", "written", None)]


def test_a_block_that_allows_bulk_statements() -> None:
    change(5, source_id=3)
    trail = Trail()
    with savepoint_undone(), deleting(topic(1), trail, allow_bulk=True):
        Topic.objects.filter(title__startswith="title").update(tenant="other")
        topic(4).delete()
        topic(1).delete()
        # Nobody decides these, as it was said.
        assert stored().keys() == {5, 6} and topic(5).source_id is None
    # But what goes along is, as it was.
    assert trail.deleted(1, 2, 3) and {one["tenant_id"] for one in trail.known.values()} == {"acme"}

    change(3, tenant="globex")
    before = stored()
    with pytest.raises(PermissionDenied) as refused, deleting(topic(1), allow_bulk=True):
        topic(1).delete()
    assert refused.value.decision.policy == "tenant"  # type: ignore[attr-defined]
    assert stored() == before


def test_a_statement_about_many_before_they_go() -> None:
    """The objects that go along are read before it changes them, whatever they are decided on."""

    trail, known = Trail(), as_they_are(OWN)

    with deleting(topic(1), trail, schema=OWN, allow_bulk=True):
        Topic.objects.filter(title__startswith="title").update(tenant="other", title="new")
        topic(1).delete()
    assert trail.deleted(1, 2, 3)
    assert trail.known == {name: known[name] for name in ("1", "2", "3")}


def test_one_that_goes_along_and_cannot_be_told(monkeypatch: pytest.MonkeyPatch) -> None:
    Topic(id=3).readers.add(8, 9)
    before = stored()
    for module in (django_orm, filtering):
        monkeypatch.setattr(module, "MAX_COLLECTION_ITEMS", 1)

    def block(mode: ErrorMode) -> Any:
        authorizer = DjangoAuthorizer(
            AuthorizationEngine([RolePolicy({"editor"})]),
            subject_resolver=lambda request: ANN,
            resolver_error_mode=mode,
        )
        request = RequestFactory().post("/")
        return authorizer.writing(request, DELETE, TOPICS, topic(1), deletes=True)

    with pytest.raises(PermissionDenied) as refused, block(ErrorMode.DENY):
        topic(1).delete()
    assert refused.value.decision.policy == "access_gate.resolver"  # type: ignore[attr-defined]
    assert stored() == before
    with pytest.raises(ValueError, match="'reader_ids' has more than 1"), block(ErrorMode.RAISE):
        topic(1).delete()
    assert stored() == before
    # That does not matter as long as it stays.
    with block(ErrorMode.DENY):
        change(1, title="new")
    assert stored() == {**before, 1: {**before[1], "title": "new"}}


def test_resources_that_an_application_makes() -> None:
    """Its code may store something itself, such as how often somebody has asked."""

    trail = Trail()
    authorizer = DjangoAuthorizer(
        AuthorizationEngine([RolePolicy({"editor"})], audit_sink=trail),
        subject_resolver=lambda request: ANN,
    )

    def counted(one: Any) -> Resource:
        Member.objects.create()
        return Resource("topic", str(one.pk), {"length": len(one.title)})

    write = _django_writes.Write(
        authorizer,
        RequestFactory().post("/"),
        DELETE,
        TOPICS,
        resource_of=counted,
        deletes=True,
        allow_bulk=False,
        using=None,
    )
    with write.happening():
        assert write.name(topic(1)) is None
        topic(1).delete()
        assert write.settle()
    assert trail.deleted(1, 2, 3) and stored().keys() == {4, 5, 6}
    assert trail.known == {name: {"length": 7} for name in ("1", "2", "3")}


def test_an_application_is_given_each_object_as_what_it_is() -> None:
    given = list[tuple[type, int]]()

    def told(one: Any) -> Resource:
        given.append((type(one), one.pk))
        return Resource("topic", str(one.pk))

    write = _django_writes.Write(
        DjangoAuthorizer(
            AuthorizationEngine([RolePolicy({"editor"})]), subject_resolver=lambda request: ANN
        ),
        RequestFactory().post("/"),
        CREATE,
        TOPICS,
        resource_of=told,
        deletes=False,
        allow_bulk=False,
        using=None,
    )
    with write.happening():
        for number, model in ((7, Poll), (8, Topic), (9, Pinned), (10, Poll)):
            model(id=number).save()
        assert write.settle()
    assert sorted(given, key=lambda one: one[1]) == [(Poll, 7), (Topic, 8), (Pinned, 9), (Poll, 10)]


def test_more_objects_than_a_block_decides(monkeypatch: pytest.MonkeyPatch) -> None:
    before = stored()
    monkeypatch.setattr(_django_writes, "_MOST_ROWS", 1)

    with (
        pytest.raises(RuntimeError, match="More than 1 objects go along"),
        CaptureQueriesContext(connection) as sent,
        deleting(topic(1)),
    ):
        topic(1).delete()
    assert stored() == before
    # However many there are, it reads one more than it takes.
    ordered = [f"{one['sql']} " for one in sent if "ORDER BY" in one["sql"]]
    assert any(" LIMIT 2 " in one for one in ordered)
    # That matters only if they go.
    trail = Trail()
    with deleting(topic(1), trail):
        change(1, title="new")
        Member.objects.filter(pk=9).delete()
    assert trail.told == [("1", "written", None)]
    monkeypatch.setattr(_django_writes, "_MOST_ROWS", 2)
    trail = Trail()
    with savepoint_undone(), deleting(topic(1), trail):
        topic(1).delete()
    assert trail.deleted(1, 2, 3)


def test_a_write_that_names_one_object_after_the_other(polls: None) -> None:
    """As a view does that asks for each of them, before or after it has done something."""

    trail = Trail()
    authorizer = DjangoAuthorizer(
        AuthorizationEngine(
            [TenantBoundaryPolicy(name="tenant"), RolePolicy({"editor"})], audit_sink=trail
        ),
        subject_resolver=lambda request: ANN,
    )

    def write() -> Any:
        trail.told.clear()
        request = RequestFactory().post("/")
        options: dict[str, Any] = {"deletes": True, "allow_bulk": False, "using": None}
        return _django_writes.Write(authorizer, request, DELETE, TOPICS, **options)

    # The second goes along with the first until it is named.
    one = write()
    with savepoint_undone(), one.happening():
        one.name(topic(1))
        for title in ("new", "title 2"):
            change(2, title=title)
        one.name(topic(2))
        change(2, title="new")
        assert one.settle()
    assert sorted(trail.told) == [("1", "written", None), ("2", "written", None)]
    assert trail.changed["2"] == ("title",)
    # So with what is in another table of it.
    one, those = write(), models.QuerySet(Poll).filter(pk=7)
    with savepoint_undone(), one.happening():
        one.name(topic(1))
        for votes in (4, 3):
            those.update(votes=votes)
        one.name(topic(7))
        those.update(votes=4)
        assert one.settle()
    assert sorted(trail.told) == [("1", "written", None), ("7", "written", None)]
    assert trail.changed["7"] == ("votes",)
    one = write()
    with savepoint_undone(), one.happening():
        one.name(topic(1))
        change(2, title="title 2")
        with savepoint_undone():
            those.update(votes=4)
        one.name(topic(7))
        assert one.settle()
    assert trail.changed["7"] == ()
    one = write()
    with savepoint_undone(), one.happening():
        one.name(topic(1))
        change(1, title="new")
        one.name(topic(2))
        topic(1).delete()
        assert one.settle()
    assert trail.deleted(1, 2, 3, 7, 8)
    # And again if a savepoint undoes that.
    one = write()
    with savepoint_undone(), one.happening():
        one.name(topic(1))
        change(1, title="new")
        with savepoint_undone():
            one.name(topic(2))
        topic(1).delete()
        assert one.settle()
    assert trail.deleted(1, 2, 3, 7, 8)
    one, before = write(), stored()
    with pytest.raises(PermissionDenied, match="nobody decided"), one.happening():
        one.name(topic(1))
        change(1, title="new")
        with savepoint_undone():
            one.name(topic(2))
        change(2, title="new")
        one.settle()
    assert stored() == before
    # What was done to it before is undecided.
    one = write()
    with pytest.raises(PermissionDenied, match="nobody decided"), one.happening():
        one.name(topic(1))
        change(2, title="new")
        one.name(topic(2))
        one.settle()
    assert stored() == before


@pytest.mark.parametrize("most", [1, 2])
def test_a_database_that_locks_all_rows_or_none(monkeypatch: pytest.MonkeyPatch, most: int) -> None:
    """So the rows that Oracle locks have to be counted here."""

    monkeypatch.setattr(connection.features, "supports_select_for_update_with_limit", False)
    monkeypatch.setattr(_django_writes, "_MOST_ROWS", most)
    trail, before = Trail(), stored()

    with (
        pytest.raises(RuntimeError, match="More than 1 objects go along")
        if most == 1
        else nullcontext(),
        deleting(topic(1), trail),
    ):
        topic(1).delete()
    assert stored() == before if most == 1 else trail.deleted(1, 2, 3)


def test_too_many_objects_that_a_savepoint_undoes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_django_writes, "_MOST_ROWS", 2)

    def too_many() -> None:
        with savepoint_undone():
            # With an INSERT alone: before an UPDATE of an unknown one the block looks, too.
            Topic.objects.create(id=9, parent_id=3)
            with pytest.raises(RuntimeError, match="More than 2 objects go along"):
                topic(1).delete()

    trail = Trail()
    with savepoint_undone(), deleting(topic(1), trail, schema=OWN):
        too_many()
        topic(1).delete()
    assert trail.deleted(1, 2, 3)
    # Nor does it matter any more for what the block refuses.
    trail = Trail()
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        deleting(topic(1), trail, schema=OWN),
    ):
        too_many()
        change(5, title="new")
    assert trail.told == [("5", "written", UNDECIDED)]


def test_many_objects_take_as_many_queries_as_a_few() -> None:
    counts, there = [], [1, 2, 3]
    # Django asks for the kinds of what has marks only once.
    ContentType.objects.get_for_models(Topic, Poll, Mark)
    ContentType.objects.get_for_model(Pinned, for_concrete_model=False)
    for these in (range(100, 103), range(103, 170)):
        for number in these:
            # Many of them have to do with one row of another table, and with one reader.
            Topic.objects.create(id=number, parent_id=3, board_id=1).readers.add(8)
        there += these
        trail = Trail()
        with (
            savepoint_undone(),
            CaptureQueriesContext(connection) as sent,
            deleting(topic(1), trail),
        ):
            topic(1).delete()
        assert trail.deleted(*there)
        with (
            savepoint_undone(),
            CaptureQueriesContext(connection) as others,
            writing(topics(*there)) as named,
        ):
            named.filter(pk__in=[1, 2]).update(title="new")
        counts.append((len(sent), len(others)))
    assert counts[0] == counts[1]


def test_what_goes_along_is_looked_for_once() -> None:
    counts = []
    with deleting(topic(1)):
        for _ in range(3):
            with CaptureQueriesContext(connection) as sent:
                send("DELETE FROM filtering_tests_board WHERE id = %s", 99)
            counts.append(len(sent))
    assert counts[0] > 1 and counts[1:] == [1, 1]


# -- Classes --------------------------------------------------------------------------------------


@pytest.fixture
def polls() -> None:
    """The poll 7 is in the topic 1, and 8 comes after it."""

    Poll(id=7, title="title 7", parent_id=1, votes=3).save()
    Poll(id=8, title="title 8", after_id=7).save()


@pytest.mark.parametrize("schema", [TOPICS, PINNED], ids=["the class", "a proxy of it"])
def test_objects_of_a_subclass_go_along(polls: None, schema: Any) -> None:
    trail, known = Trail(), as_they_are()

    with deleting(topic(1), trail, schema=schema):
        topic(1).delete()

    assert stored().keys() == {4, 5, 6} and not Poll.objects.exists()
    assert trail.deleted(1, 2, 3, 7, 8)
    assert trail.known == {name: known[name] for name in trail.known}


def test_an_object_of_a_subclass_that_is_named_as_one_of_its_parent_class(polls: None) -> None:
    for one in (topic(7), topic(7, Poll), topic(7, Pinned)):
        trail = Trail()
        with savepoint_undone(), deleting(one, trail):
            one.delete()
            assert stored().keys() == {1, 2, 3, 4, 5, 6}
        assert trail.deleted(7, 8)


def test_classes_that_are_there_only_later() -> None:
    """What has been found out about the others does not hold any more, then."""

    def made(name: str, of: Any = models.Model, **columns: Any) -> Any:
        meta = type("Meta", (), {"app_label": "filtering_tests"})
        return type(name, (of,), {"__module__": __name__, "Meta": meta, **columns})

    try:
        first = made("LateFirst")
        assert ways_back(first) == {}
        last = made("LateLast", first, after=key(first))
        assert {way.model for ways in ways_back(first).values() for way in ways} == {first, last}
        if hasattr(models, "DB_CASCADE"):
            assert "_filtering_tests_latefirst" not in rules_of(connection)
            made("LateOther", after=key(first, models.DB_CASCADE))
            assert "_filtering_tests_latefirst" in rules_of(connection)
    finally:
        for name in ("latefirst", "latelast", "lateother"):
            apps.all_models["filtering_tests"].pop(name, None)
        apps.clear_cache()
    assert "_filtering_tests_latefirst" not in rules_of(connection)


def test_a_schema_that_is_about_the_subclass(polls: None, caplog: pytest.LogCaptureFixture) -> None:
    trail = Trail()
    with savepoint_undone(), deleting(topic(7, Poll), trail, schema=POLLS):
        topic(7, Poll).delete()
    assert trail.deleted(7, 8)

    # A topic that is no poll is nothing that it could decide.
    change(5, parent_id=8)
    before = stored(), stored(Poll)
    with pytest.raises(PermissionDenied) as refused, deleting(topic(7, Poll), schema=POLLS):
        topic(7, Poll).delete()
    assert refused.value.decision.policy == UNDECIDED  # type: ignore[attr-defined]
    assert (stored(), stored(Poll)) == before and "Topic object 5" in caplog.text


def test_objects_with_rows_in_three_tables() -> None:
    Folio(code="a").save()
    for code, of in (("b", None), ("c", "b"), ("d", None)):
        Quarto(code=code, parent_id="a" if code == "b" else None, copy_of_id=of).save()

    for one, going in (
        (topic("a", Folio), "abc"),
        (topic("b", Folio), "bc"),
        (topic("b", Volume), "bc"),
        (topic("b", Quarto), "bc"),
    ):
        trail = Trail()
        with savepoint_undone(), deleting(one, trail, schema=FOLIOS):
            one.delete()
            assert {*stored(Folio)} == {*"abcd"} - {*going}
        assert trail.deleted(*going)


def test_what_a_delete_leaves_of_an_object(polls: None) -> None:
    """It is no poll any more, but still a topic: that is a change of one that goes along."""

    before = stored(), stored(Poll)

    with pytest.raises(PermissionDenied, match="nobody decided"), deleting(topic(1)):
        topic(8, Poll).delete(keep_parents=True)
        topic(7, Poll).delete(keep_parents=True)
    assert (stored(), stored(Poll)) == before
    trail = Trail()
    with deleting([topic(7), topic(8)], trail):
        topic(7, Poll).delete(keep_parents=True)
    assert stored().keys() == {1, 2, 3, 4, 5, 6, 7} and not Poll.objects.exists()
    assert sorted(trail.told) == [("7", "written", None), ("8", "stored", None)]
    assert trail.changed["7"] == ("after", "panel", "topic_ptr", "votes")


# -- Rules that the database follows by itself ----------------------------------------------------


@pytest.fixture
def streams() -> Iterator[None]:
    """As the topics: 2 is in 1, and 3 in that."""

    for number in range(1, 7):
        Stream(id=number, title=f"title {number}").save()
    models.QuerySet(Stream).filter(pk=2).update(parent=1)
    models.QuerySet(Stream).filter(pk=3).update(parent=2)
    yield
    models.QuerySet(Stream).delete()
    models.QuerySet(Channel).delete()


@by_the_database
@pytest.mark.parametrize(
    "act",
    [
        lambda: topic(1, Stream).delete(),
        lambda: Stream.objects.filter(pk=1).delete(),
        lambda: Stream.objects.filter(pk__in=[1, 3]).delete(),
        lambda: send("DELETE FROM filtering_tests_stream WHERE id = %s", 1),
        lambda: (topic(2, Stream).delete(), topic(1, Stream).delete()),
    ],
    ids=["the object", "a queryset", "two of them", "a text", "one after the other"],
)
def test_what_the_database_deletes_by_itself(streams: None, act: Callable[[], object]) -> None:
    trail, known, before = Trail(), as_they_are(STREAMS), stored(Stream)

    with deleting(topic(1, Stream), trail, schema=STREAMS):
        act()
    assert stored(Stream) == {number: before[number] for number in (4, 5, 6)}
    assert trail.deleted(1, 2, 3)
    assert trail.known == {name: known[name] for name in ("1", "2", "3")}


@by_the_database
def test_what_the_database_may_not_do(streams: None, caplog: pytest.LogCaptureFixture) -> None:
    them, one = models.QuerySet(Stream), Channel.objects.create(id=1)
    them.filter(pk=5).update(channel=one, source=3)
    before = stored(Stream)

    # It changes another one.
    trail = Trail()
    with (
        pytest.raises(PermissionDenied) as refused,
        deleting(topic(1, Stream), trail, schema=STREAMS),
    ):
        topic(1, Stream).delete()
    assert refused.value.decision.policy == UNDECIDED  # type: ignore[attr-defined]
    assert trail.told == [("5", "written", UNDECIDED)] and stored(Stream) == before
    assert "has changed the Stream object 5" in caplog.text
    trail = Trail()
    with savepoint_undone(), deleting(them.filter(pk__in=[1, 5]), trail, schema=STREAMS):
        topic(1, Stream).delete()
    assert sorted(trail.told)[-1] == ("5", "written", None) and len(trail.told) == 4
    assert trail.changed["5"] == ("source",)

    # It deletes one that has nothing to do with the named one.
    for act in (one.delete, lambda: send("DELETE FROM filtering_tests_channel WHERE id = %s", 1)):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            deleting(topic(1, Stream), schema=STREAMS),
        ):
            act()
        assert stored(Stream) == before
        one = Channel.objects.get(pk=1)
    with (
        pytest.raises(RuntimeError, match="writes to 'filtering_tests_channel'"),
        deleting(topic(1, Stream), schema=STREAMS),
    ):
        send("DELETE FROM filtering_tests_channel WHERE id > 0")
    assert stored(Stream) == before
    trail = Trail()
    with deleting(them.filter(channel=1), trail, schema=STREAMS):
        one.delete()
    assert trail.deleted(5) and stored(Stream).keys() == {1, 2, 3, 4, 6}

    # One that goes along may not go.
    them.filter(pk=3).update(tenant="globex")
    before, trail = stored(Stream), Trail()
    with (
        pytest.raises(PermissionDenied) as refused,
        deleting(topic(1, Stream), trail, schema=STREAMS),
    ):
        topic(1, Stream).delete()
    assert refused.value.decision.policy == "tenant"  # type: ignore[attr-defined]
    assert stored(Stream) == before and trail.told == [("3", "stored", "tenant")]


@by_the_database
def test_what_the_database_deletes_over_several_tables(
    streams: None, caplog: pytest.LogCaptureFixture
) -> None:
    """With a channel goes a stream, and with that a clip."""

    one = Channel.objects.create(id=1)
    models.QuerySet(Stream).filter(pk=3).update(channel=one)
    for stream, number in ((3, 1), (3, 2), (5, 1)):
        Clip(stream_id=stream, number=number).save()
    schema = model_schema(Clip, kind="clip", attributes={"tenant_id": "tenant"})
    clips = models.QuerySet(Clip).order_by("pk")
    acts: tuple[Callable[[], object], ...] = (
        lambda: Channel.objects.get(pk=1).delete(),
        lambda: topic(1, Stream).delete(),
        lambda: send("DELETE FROM filtering_tests_stream WHERE id = %s", 3),
    )

    for act in acts:
        caplog.clear()
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            deleting(clips.get(stream=5), schema=schema),
        ):
            act()
        assert "has removed the Clip object (3, " in caplog.text and clips.count() == 3
        trail = Trail()
        with savepoint_undone(), deleting(clips.filter(stream=3), trail, schema=schema):
            act()
            assert [clip.pk for clip in clips.all()] == [(5, 1)]
        assert trail.deleted('["3", "1"]', '["3", "2"]')


@by_the_database
def test_what_the_database_deletes_that_a_block_is_not_about(streams: None) -> None:
    """The block is about streams, and hears of these only over its own connection."""

    models.QuerySet(Stream).filter(pk=5).update(channel=Channel.objects.create(id=1))
    there = models.QuerySet(Stream).using("other")
    there.create(id=1)
    before = stored(Stream)

    with (
        pytest.raises(RuntimeError, match="writes to 'filtering_tests_channel'"),
        writing(there.filter(pk=1), schema=STREAMS),
    ):
        Channel.objects.filter(pk=1).delete()
    assert stored(Stream) == before
    with writing(there.filter(pk=1), schema=STREAMS, allow_bulk=True):
        Channel.objects.filter(pk=1).delete()
    assert stored(Stream).keys() == before.keys() - {5}
    there.all().delete()


@by_the_database
def test_more_streams_than_a_block_decides(streams: None, monkeypatch: pytest.MonkeyPatch) -> None:
    before = stored(Stream)

    for most in (1, 2):
        monkeypatch.setattr(_django_writes, "_MOST_ROWS", most)
        trail = Trail()
        with (
            pytest.raises(RuntimeError, match="More than 1 objects go along")
            if most == 1
            else nullcontext(),
            deleting(topic(1, Stream), trail, schema=STREAMS),
        ):
            assert stored(Stream) == before
            topic(1, Stream).delete()
    assert trail.deleted(1, 2, 3)
    trail = Trail()
    with deleting(Stream.objects.filter(pk__in=[4, 5]), trail, schema=STREAMS) as named:
        # It is one statement that deletes two.
        named.delete()
    assert trail.deleted(4, 5)


@by_the_database
def test_more_rows_than_a_block_looks_for(streams: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """It names none of those that go, and has to find that out."""

    for number in (1, 2, 3):
        Channel.objects.create(id=number)
    models.QuerySet(Stream).filter(pk__in=[4, 5]).update(channel=1)
    before = stored(Stream)

    monkeypatch.setattr(_django_writes, "_MOST_ROWS", 1)
    # Two streams are on the first, and two channels are too many even if nothing is on them.
    for going in ([1], [2, 3]):
        with (
            pytest.raises(RuntimeError, match="More than 1 objects go along"),
            writing(topic(6, Stream), schema=STREAMS),
        ):
            Channel.objects.filter(pk__in=going).delete()
        assert stored(Stream) == before and Channel.objects.count() == 3
    with writing(topic(6, Stream), schema=STREAMS):
        Channel.objects.filter(pk=2).delete()
    assert stored(Stream) == before and Channel.objects.count() == 2


@by_the_database
@pytest.mark.parametrize("allow_bulk", [False, True])
def test_what_the_database_changes_of_a_subclass(streams: None, allow_bulk: bool) -> None:
    Live(id=7, stage=Channel.objects.create(id=1)).save()

    trail = Trail()
    with writing(topic(7, Stream), trail, schema=STREAMS, allow_bulk=allow_bulk):
        Channel.objects.filter(pk=1).delete()
    assert trail.told == [("7", "written", None)] and trail.changed == {"7": ("stage",)}
    assert topic(7, Live).stage_id is None


@by_the_database
def test_a_rule_that_leads_on_after_one_that_does_not(
    streams: None, caplog: pytest.LogCaptureFixture
) -> None:
    feeds = model_schema(Feed, kind="feed", attributes={"tenant_id": "tenant"})
    relay = Relay.objects.create(channel=Channel.objects.create(id=1))
    for number in (1, 2):
        Feed.objects.create(id=number, relay=relay if number == 2 else None)

    with pytest.raises(PermissionDenied), writing(topic(1, Feed), schema=feeds):
        Channel.objects.filter(pk=1).delete()
    assert "has removed the Feed object 2" in caplog.text
    with pytest.raises(RuntimeError, match="Nobody decides"), WriteGuard(feeds):
        Channel.objects.filter(pk=1).delete()
    assert Feed.objects.count() == 2
    trail = Trail()
    with WriteGuard(feeds), deleting(topic(2, Feed), trail, schema=feeds):
        Channel.objects.filter(pk=1).delete()
    assert trail.deleted(2) and Feed.objects.get().pk == 1


# -- Rows that go with those of another object ----------------------------------------------------


@pytest.fixture(params=["by Django", pytest.param("by the database", marks=by_the_database)])
def threads(request: pytest.FixtureRequest) -> Iterator[Any]:
    """The thread 3 is in 2. What is linked to these two goes with what is linked to 1."""

    thread, post, invited = THREADS[request.param]
    for number, above, first in ((1, None, None), (2, None, 1), (3, 2, 1)):
        thread(id=number, parent_id=above).save()
        post(id=number, thread_id=number, to_id=first, word=f"word {number}").save()
        invited(id=number, thread_id=number, member_id=8, by_id=first).save()
    yield thread
    models.QuerySet(thread).delete()


def test_rows_of_an_object_that_go_with_those_of_another(threads: Any) -> None:
    names, trail = {"tenant_id": "tenant", "words": "posts__word"}, Trail()
    schema = model_schema(threads, kind="thread", attributes=names)

    with deleting(threads.objects.filter(pk__in=[1, 2]), trail, schema=schema) as those:
        for one in those.order_by("pk"):
            one.delete()
            assert not one.posts.model.objects.exists()
    assert trail.deleted(1, 2, 3)
    assert [trail.known[name]["words"] for name in "123"] == [("word 1",), ("word 2",), ("word 3",)]


@pytest.mark.parametrize("is_inner", [True, False])
def test_an_object_that_loses_a_row_with_those_of_another(threads: Any, is_inner: bool) -> None:
    schema, trail = (
        model_schema(threads, kind="thread", attributes={"tenant_id": "tenant"}),
        Trail(),
    )
    first, second = (threads.objects.get(pk=number) for number in (1, 2))
    remove, change = deleting(first, schema=schema), writing(second, trail, schema=schema)

    with remove if is_inner else change, change if is_inner else remove:
        first.delete()
    assert trail.told == [("2", "written", None)] and trail.changed == {"2": ("readers",)}


# -- Blocks for several objects -------------------------------------------------------------------


def of_acme() -> Any:
    return Topic.objects.filter(tenant="acme")


TARGETS: dict[str, Callable[[], Any]] = {
    "a queryset": of_acme,
    "one that was read": lambda: _read(of_acme()),
    "a part of one": lambda: of_acme().order_by("-pk")[:5],
    "in some order": lambda: of_acme().order_by("title"),
    "by what it changes": lambda: of_acme().filter(title__startswith="title"),
    "with others at once": lambda: of_acme().select_related("board").prefetch_related("readers"),
    "with some columns": lambda: of_acme().only("title"),
    "with more columns": lambda: of_acme().annotate(count=models.Count("readers")),
    "distinct": lambda: of_acme().distinct(),
    "of two": lambda: of_acme().filter(pk__lt=3) | of_acme().filter(pk__gt=2),
    "a union": lambda: of_acme().filter(pk__lt=3).union(of_acme().filter(pk__gt=2)),
    "of a proxy": lambda: Pinned.objects.filter(tenant="acme"),
    "a list": lambda: [*of_acme()],
    "a tuple": lambda: tuple(of_acme()),
    "a generator": lambda: (one for one in of_acme()),
}


def _read(rows: Any) -> Any:
    assert len(rows) == 5
    return rows


@pytest.mark.parametrize("name", TARGETS)
def test_a_block_that_names_several_objects(name: str) -> None:
    trail, before = Trail(), stored()

    with writing(TARGETS[name](), trail) as named:
        assert isinstance(named, models.QuerySet)
        assert named.update(title="new") == 5
        assert sorted(named.values_list("pk", flat=True)) == [1, 2, 3, 4, 5]

    assert stored() == {
        number: row if number == 6 else {**row, "title": "new"} for number, row in before.items()
    }
    assert sorted(trail.told) == [(name, "written", None) for name in "12345"]
    assert {*trail.changed.values()} == {("title",), ("above", "title")}


def test_each_of_several_objects_is_decided_before_and_after() -> None:
    before, frozen = (
        stored(),
        AttributePolicy(
            ActionAttribute("changed").intersects(["slug"]),
            name="frozen",
            match_effect=Effect.DENY,
            on_no_match=MissEffect.ABSTAIN,
        ),
    )

    # One of another tenant.
    trail = Trail()
    with pytest.raises(PermissionDenied), writing(Topic.objects.all(), trail):
        pytest.fail("the block ran")
    assert trail.told == [("6", "stored", "tenant")]
    # One is not to be changed like that, and none is.
    trail = Trail()
    with pytest.raises(PermissionDenied), writing(topics(1, 2, 4), trail, frozen) as named:
        named.update(title="new")
        named.filter(pk=2).update(slug="new")
    assert trail.told == [("2", "written", "frozen")] and stored() == before
    # Nor is one given away.
    trail = Trail()
    with pytest.raises(PermissionDenied), writing(topics(1, 2, 4), trail) as named:
        named.filter(pk=4).update(tenant="globex")
    assert trail.told == [("4", "written", "tenant")] and stored() == before
    # Those that stay as they are are recorded, too: somebody has asked for them.
    trail = Trail()
    with writing(topics(1, 2, 4), trail) as named:
        named.filter(pk=4).update(title="new")
    assert sorted(trail.told) == [(name, "written", None) for name in "124"]
    assert trail.changed == {"1": (), "2": (), "4": ("title",)}


def test_objects_that_are_not_named(caplog: pytest.LogCaptureFixture) -> None:
    before = stored()

    for act, done in (
        (lambda named: change(4, title="new"), "changed the Topic object 4"),
        (lambda named: Topic(id=9).save(), "created the Topic object 9"),
        (lambda named: topic(5).delete(), "removed the Topic object 5"),
    ):
        caplog.clear()
        with pytest.raises(PermissionDenied) as refused, writing(topics(1, 2)) as named:
            named.update(title="new")
            act(named)
        assert refused.value.decision.policy == UNDECIDED  # type: ignore[attr-defined]
        assert done in caplog.text and stored() == before
    with (
        pytest.raises(RuntimeError, match="writes to 'filtering_tests_topic'"),
        writing(topics(1, 2)),
    ):
        # Not even if it finds just those.
        Topic.objects.filter(title__in=["title 1", "title 2"]).update(title="new")
    assert stored() == before


def test_several_objects_are_deleted() -> None:
    trail, before = Trail(), stored()

    with deleting(topics(1, 4), trail) as named:
        assert named.delete()[0] > 3
    assert stored() == {number: before[number] for number in (5, 6)}
    assert trail.deleted(1, 2, 3, 4)


def test_what_a_queryset_has_read_is_what_it_names() -> None:
    asked, was_read = of_acme(), _read(of_acme())
    Topic(id=9).save()

    trail = Trail()
    with writing(was_read, trail) as named:
        assert named.update(title="new") == 5
    assert sorted(trail.known) == ["1", "2", "3", "4", "5"]
    trail = Trail()
    with writing(asked, trail) as named:
        assert named.count() == 6
    assert sorted(trail.known) == ["1", "2", "3", "4", "5", "9"]
    # The view may still ask it for more.
    assert asked._result_cache is None


def test_one_of_several_goes_with_another() -> None:
    trail = Trail()
    with savepoint_undone(), deleting(topics(3, 2, 1), trail) as named:
        named.delete()
    assert trail.deleted(1, 2, 3)

    trail = Trail()
    with savepoint_undone(), deleting(topics(3, 1), trail) as named:
        named.get(pk=1).delete()
    assert trail.deleted(1, 2, 3)


def test_no_objects_at_all() -> None:
    """A form can be sent with nothing chosen. That is no mistake of the view."""

    for nothing in (Topic.objects.none(), topics(99), [], topics()):
        trail, before = Trail(), stored()
        with deleting(nothing, trail) as named:
            assert not named.exists() and named.delete()[0] == 0 and named.update(title="x") == 0
        assert trail.told == [] and stored() == before
    # But what is stored then is not what was asked for.
    with pytest.raises(PermissionDenied, match="nobody decided"), writing([]):
        Topic(id=9).save()
    assert stored() == before


def test_who_may_not_do_it_to_anything_learns_nothing() -> None:
    authorizer = DjangoAuthorizer(
        AuthorizationEngine([RolePolicy({"admin"}, name="admins")]),
        subject_resolver=lambda request: ANN,
    )
    request = RequestFactory().post("/")

    for target in (topics(1), topics(99), [], [topic(1)]):
        with (
            CaptureQueriesContext(connection) as sent,
            pytest.raises(PermissionDenied),
            authorizer.writing(request, UPDATE, TOPICS, target),
        ):
            pytest.fail("the block ran")
        assert len(sent) == 0


def test_objects_that_are_gone_by_then() -> None:
    those, listed = topics(4, 5), [topic(4), topic(5)]
    assert len(those) == 2
    topic(5).delete()

    trail = Trail()
    with writing(those, trail) as named:
        assert [one.pk for one in named] == [4]
    assert trail.told == [("4", "written", None)]
    with pytest.raises(Http404, match="No Topic matches"), writing(listed):
        pytest.fail("the block ran")


def test_the_locks_that_a_queryset_asks_for() -> None:
    change(5, board_id=1)
    on_it = Topic.objects.filter(board__section="a").select_related("board")
    ways: list[dict[str, Any]] = [{}]
    if connection.features.has_select_for_update_of:
        ways += [{"of": ("self",)}, {"of": ("self", "board")}]
    for how in ways:
        trail = Trail()
        with writing(on_it.select_for_update(**how), trail) as chosen:
            assert sorted(one.pk for one in chosen) == [2, 5]
            chosen.update(title="new")
        assert sorted(trail.told) == [("2", "written", None), ("5", "written", None)]
    if not connection.features.has_select_for_update_skip_locked:
        return
    other = connections.create_connection("default")
    try:
        other.set_autocommit(False)
        with other.cursor() as cursor:
            cursor.execute("SELECT id FROM filtering_tests_topic WHERE id = 4 FOR UPDATE")
        trail = Trail()
        with writing(topics(3, 4, 5).select_for_update(skip_locked=True), trail) as chosen:
            chosen.update(title="newer")
        assert sorted(trail.changed.items()) == [("3", ("title",)), ("5", ("title",))]
        with (
            pytest.raises(DatabaseError),
            writing(topics(3, 4, 5).select_for_update(nowait=True)),
        ):
            pytest.fail("Another transaction has locked one of them")
    finally:
        other.rollback()
        other.close()


def test_what_a_queryset_of_an_application_can_do() -> None:
    class Topics(models.QuerySet[Topic]):
        def retitle(self) -> int:
            return self.update(title="new")

    trail = Trail()
    with writing(Topics(Topic).filter(pk__in=[1, 4]), trail) as named:
        assert named.retitle() == 2 and named.model is Topic
    with writing(Pinned.objects.filter(pk=5), trail) as pinned:
        assert [type(one) for one in pinned] == [Pinned]
    assert sorted(trail.told) == [(name, "written", None) for name in "145"]


def test_objects_of_several_classes(polls: None) -> None:
    trail = Trail()
    with writing([topic(7, Poll), topic(4), topic(5, Pinned), topic(8)], trail) as named:
        assert named.model is Topic and named.update(title="new") == 4
        Poll.objects.filter(pk=7).update(votes=4)
    assert sorted(trail.told) == [(name, "written", None) for name in "4578"]
    assert trail.changed == {
        "4": ("title",),
        "5": ("title",),
        "7": ("title", "votes"),
        "8": ("title",),
    }

    for target in (Poll.objects.all(), [topic(7, Poll), topic(8, Poll)]):
        trail = Trail()
        with savepoint_undone(), writing(target, trail) as named:
            assert named.model is Poll and named.update(votes=5, title="more") == 2
        assert trail.changed == {"7": ("title", "votes"), "8": ("title", "votes")}
    trail = Trail()
    with deleting(Poll.objects.filter(pk__in=[7, 8]), trail) as named:
        named.delete()
    assert trail.deleted(7, 8) and stored().keys() == {1, 2, 3, 4, 5, 6}


def test_more_objects_than_a_block_takes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_django_writes, "_MOST_ROWS", 2)

    for many in (topics(1, 4, 5), _read(of_acme()), [topic(1), topic(4), topic(5)]):
        with (
            CaptureQueriesContext(connection) as sent,
            pytest.raises(ValueError, match="takes at most 2 objects"),
            writing(many),
        ):
            pytest.fail("the block ran")
        assert not any("UPDATE" in query["sql"] for query in sent.captured_queries)
    with writing(topics(1, 4)) as named:
        assert named.count() == 2


def test_links_of_several_objects(monkeypatch: pytest.MonkeyPatch) -> None:
    """The rows behind them are read together, unless one of them has too many."""

    Topic(id=1).readers.add(8, 9)
    for most, known in ((3, ()), (1, ("readers",))):
        monkeypatch.setattr(_django_writes, "_MOST_LINKS", most)
        trail = Trail()
        with savepoint_undone(), writing(topics(1, 2, 4), trail, schema=OWN):
            Topic(id=4).readers.add(8)
        assert trail.changed == {"1": known, "2": (), "4": ("readers",)}


def test_what_is_no_object_and_no_queryset_of_them() -> None:
    unsaved = Topic(id=9)
    for target, error, message in (
        (Topic.objects, TypeError, r"not a manager: give it \.all\(\)"),
        (Topic, TypeError, "an object, a queryset or a list of objects, not a ModelBase"),
        (1, TypeError, "an object, a queryset or a list of objects, not a int"),
        (Topic.objects.values(), TypeError, r"not one of values\(\)"),
        (Topic.objects.values_list("pk"), TypeError, r"not one of values\(\)"),
        (Board.objects.all(), TypeError, "Topic objects, not those of a queryset of Board"),
        ([topic(1), Board()], TypeError, "describes Topic objects, not a Board"),
        ([1, 2], TypeError, "describes Topic objects, not a int"),
        ("12", TypeError, "describes Topic objects, not a str"),
        ([topic(1), unsaved], ValueError, "is not stored yet"),
        (topics(1).using("other"), None, None),
    ):
        if error is None:
            # The database is that of the queryset.
            with writing(target) as named:
                assert named.db == "other" and not named.exists()
            continue
        with pytest.raises(error, match=message), writing(target):
            pytest.fail("the block ran")


def test_objects_in_another_database() -> None:
    other = Topic.objects.using("other")
    for number, parent in ((1, None), (2, 1)):
        other.create(id=number, parent_id=parent, title="there")
    before, trail = stored(), Trail()

    with writing(other.filter(pk=1), trail) as named:
        assert named.db == "other" and named.update(title="new") == 1
    assert stored() == before and trail.told == [("1", "written", None)]
    with writing(topics(1), using="other") as named:
        assert [one.title for one in named] == ["new"]
    trail = Trail()
    with deleting([*other.all()], trail) as named:
        assert named.db == "other" and named.filter(pk=1).delete()
    assert trail.deleted(1, 2) and stored() == before and not other.exists()
    # They are not in the transaction of the block.
    mixed = [topic(1), other.create(id=7)]
    with pytest.raises(ValueError, match="is saved to the database 'other'"), writing(mixed):
        pytest.fail("the block ran")


class Replicas:
    """Reads go to a replica that is late, and writes to the primary."""

    def db_for_read(self, model: type[models.Model], **hints: object) -> str:
        return "other"

    def db_for_write(self, model: type[models.Model], **hints: object) -> str:
        return "default"

    def allow_relation(self, one: object, other: object, **hints: object) -> bool:
        return True


def test_a_replica_does_not_say_what_several_objects_are() -> None:
    beyond = model_schema(
        Topic, kind="topic", attributes={**ATTRIBUTES, "boards": "board__section__board__id"}
    )
    known = as_they_are(beyond)
    assert (known["2"]["above"], known["2"]["boards"]) == ("title 1", (1,))
    with override_settings(DATABASE_ROUTERS=[Replicas()]):
        # Two of them have a parent, which only one has read together with others.
        for numbers in ((1, 2, 3), (1, 2), (2,)):
            trail, them = Trail(), Topic.objects.using("default").filter(pk__in=numbers)
            with writing([*them], trail, schema=beyond):
                pass
            assert trail.known == {str(number): known[str(number)] for number in numbers}
        # That is for writes. Whoever only reads gets it from where the application reads.
        assert model_resource(them.get(), beyond).attributes["above"] is None


# -- What is read of several objects at once ------------------------------------------------------

SCHEMAS: dict[str, dict[str, Any]] = {
    "its own columns": {"tenant_id": "tenant", "above_id": "parent_id"},
    "of another object": {
        "above": "parent__title",
        "twin": "twin__title",
        "source": "source__slug",
    },
    "of one beyond it": {"note": "board__section__note", "top": "parent__parent__title"},
    "of what a subclass adds": {"votes": "poll__votes"},
    "linked to it": {"reader_ids": "readers"},
    "linked to another": {"reader_ids": "parent__readers"},
    "of what refers to it": {"below": "replies__title"},
    "beyond what refers to it": {"below": "replies__board__section__code"},
    "of some that refer to it": {"below": related("replies__slug", models.Q(tenant="acme"))},
    "of some that another row chooses": {
        "below": related("replies__slug", models.Q(board__section__note="cold"))
    },
    "linked to it, and some do not count": {"readers": related("readers", ~models.Q(pk=9))},
    "that nothing can have": {"below": related("replies__slug", models.Q(pk__in=[]))},
    "all of that": {**ATTRIBUTES, "votes": "poll__votes", "below": "replies__title"},
}


@pytest.fixture
def some_of_each() -> None:
    choose = random.Random(7)
    Section(id=2, code="b", note="warm").save()
    Board(id=2, section_id="b").save()
    Board(id=3).save()
    for number in range(10, 30):
        kind: Any = choose.choice((Topic, Topic, Poll))
        one = kind(id=number, title=f"title {number}", slug=f"s{number}")
        one.tenant = choose.choice(("acme", "globex"))
        one.board_id = choose.choice((None, 1, 1, 2, 3))
        for name in ("parent", "source"):
            setattr(one, f"{name}_id", choose.choice((None, 1, *range(10, number))))
        one.twin_id = choose.choice((None, "s1", "s2"))
        if kind is Poll:
            one.votes = number
        one.save()
        one.readers.set(choose.choice(([], [8], [9], [8, 9])))


@pytest.mark.parametrize("size", [500, 2])
@pytest.mark.parametrize("name", SCHEMAS)
def test_what_is_read_of_several_objects_is_that_of_each(
    some_of_each: None, name: str, size: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(django_orm._parts, "__defaults__", (size,))
    schema, them = (
        model_schema(Topic, kind="topic", attributes=SCHEMAS[name]),
        models.QuerySet(Topic).order_by("pk"),
    )

    each = [django_orm._resource(one, schema, primary=True) for one in them]
    with CaptureQueriesContext(connection) as sent:
        assert django_orm._resources([*them], schema, "default") == each
    if size == 500:
        assert len(sent) <= 8
    assert django_orm._resources([them[3]], schema, "default") == [each[3]]
    assert django_orm._resources([], schema, "default") == []


def test_what_is_read_beyond_a_list_of_others(some_of_each: None) -> None:
    schema = model_schema(Section, kind="section", attributes={"notes": "board__section__note"})
    them = [*Section.objects.order_by("pk")]

    each = [django_orm._resource(one, schema, primary=True) for one in them]
    assert [one.attributes["notes"] for one in each] == [("cold",), ("warm",)]
    assert django_orm._resources(them, schema, "default") == each


@pytest.mark.parametrize("name", SCHEMAS)
def test_where_a_resource_is_read_from(some_of_each: None, name: str) -> None:
    """A write reads the resources anew if anything has changed there."""

    schema = model_schema(Topic, kind="topic", attributes=SCHEMAS[name])
    them = [*models.QuerySet(Topic)]
    with CaptureQueriesContext(connection) as sent:
        for one in them:
            django_orm._resource(one, schema, primary=True)
    tables = {
        _django_rows.table_of(model, connection).word for model in (*MODELS, Topic.readers.through)
    }
    read = {
        word
        for query in sent.captured_queries
        for word in words_read(query["sql"], connection.vendor) & tables
    }
    assert read <= _django_rows.tables_read(schema, connection)
    assert bool(read) is (name not in {"its own columns", "that nothing can have"})


def test_lists_that_are_too_long(some_of_each: None, monkeypatch: pytest.MonkeyPatch) -> None:
    schema = model_schema(Topic, kind="topic", attributes={"below": "replies__title"})
    them = [*models.QuerySet(Topic).order_by("pk")]
    each = [model_resource(one, schema) for one in them]
    longest = max(len(one.attributes["below"]) for one in each)  # type: ignore[arg-type]
    assert longest > 2

    def at_most(items: int) -> None:
        for module in (django_orm, filtering):
            monkeypatch.setattr(module, "MAX_COLLECTION_ITEMS", items)

    # Together they have more, but none by itself.
    at_most(longest)
    assert django_orm._resources(them, schema, "default") == each
    at_most(longest - 1)
    for read in (
        lambda: django_orm._resources(them, schema, "default"),
        lambda: [model_resource(one, schema) for one in them],
    ):
        with pytest.raises(ValueError, match=f"more than {longest - 1}"):
            read()


@pytest.fixture
def twins() -> None:
    """The topics 4 and 5 are twins of 1, which is in one of them with another form of its key."""

    if not models.QuerySet(Topic).filter(slug="S1").exists():
        pytest.skip("This database tells them apart")
    change(4, twin_id="S1")
    change(5, twin_id="s1")


def test_texts_that_are_one_only_to_the_database(some_of_each: None, twins: None) -> None:
    Topic(id=1).readers.add(9)
    for attributes, held in (
        ({"twin": "twin__title"}, {"twin": "title 1"}),
        ({"twins": "twin__readers"}, {"twins": (9,)}),
    ):
        schema = model_schema(Topic, kind="topic", attributes=attributes)
        for numbers in ([4, 5], [3, 4], range(1, 30)):
            them = models.QuerySet(Topic).filter(pk__in=numbers).order_by("pk")
            each = {one.pk: django_orm._resource(one, schema, primary=True) for one in them.all()}
            assert django_orm._resources([*them.all()], schema, "default") == [*each.values()]
            assert each[4].attributes == held


def test_what_goes_along_however_its_key_is_written(twins: None) -> None:
    trail, known = Trail(), as_they_are()

    with deleting(topic(1), trail):
        topic(1).delete()
    assert stored().keys() == {6} and trail.deleted(1, 2, 3, 4, 5)
    assert trail.known == {name: known[name] for name in trail.known}


@pytest.fixture
def folios() -> None:
    """The folio "b" is in "a"."""

    for code, parent in (("a", None), ("b", "a"), ("c", None), ("d", None)):
        Folio(code=code, parent_id=parent, title=f"title {code}").save()
    if not Folio.objects.filter(code="A").exists():
        pytest.skip("This database tells them apart")


def test_a_statement_with_another_form_of_a_key(
    folios: None, caplog: pytest.LogCaptureFixture
) -> None:
    renaming = "UPDATE filtering_tests_folio SET title = %s WHERE code = %s"
    removing = "DELETE FROM filtering_tests_folio WHERE code = %s"

    # The one that is named, and one that goes along with it.
    trail = Trail()
    with writing(topic("a", Folio), trail, schema=FOLIOS):
        send(renaming, "new", "A")
    assert trail.told == [("a", "written", None)] and trail.changed == {"a": ("title",)}
    trail = Trail()
    with savepoint_undone(), deleting(topic("a", Folio), trail, schema=FOLIOS):
        send(removing, "B")
        topic("a", Folio).delete()
    assert trail.deleted("a", "b") and trail.known["a"]["title"] == "new"
    # Another one, and one that stays although it would go along.
    before = stored(Folio)
    for done, code, statement, *values in (
        ("changed", "c", renaming, "x", "C"),
        ("removed", "c", removing, "C"),
        ("changed", "b", renaming, "x", "B"),
    ):
        caplog.clear()
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            deleting(topic("a", Folio), schema=FOLIOS),
        ):
            send(statement, *values)
        assert f"has {done} the Folio object {code!r}" in caplog.text and stored(Folio) == before


@pytest.mark.parametrize("deletes", [False, True])
def test_keys_that_get_another_form(folios: None, deletes: bool) -> None:
    """The database still finds these objects by the keys that they had."""

    trail, them = Trail(), Folio.objects.filter(code__in=["c", "d"])

    with writing(them, trail, schema=FOLIOS, deletes=deletes, allow_bulk=True):
        send("UPDATE filtering_tests_folio SET code = %s WHERE code = %s", "C", "c")
    assert sorted(trail.told) == [("C", "written", None), ("d", "written", None)]
    assert trail.changed == {"C": ("id",), "d": ()}


# -- Other transactions ---------------------------------------------------------------------------


def test_one_that_another_transaction_adds_meanwhile() -> None:
    if connection.vendor == "sqlite":
        pytest.skip("SQLite has one transaction that writes at a time")
    failed = list[Exception]()

    def add() -> None:
        try:
            Topic(id=9, parent_id=3, tenant="globex").save()
        except DatabaseError as error:
            # There is no such parent any more, or for MariaDB it is a deadlock.
            failed.append(error)
        finally:
            connection.close()

    thread = threading.Thread(target=add)
    with deleting(topic(1)):
        topic(1).delete()
        thread.start()
        thread.join(0.5)
        # It waits for the topic that it is to be in.
        assert thread.is_alive()
    thread.join(20)
    assert len(failed) == 1 and stored().keys() == {4, 5, 6}


@by_the_database
def test_one_that_another_transaction_adds_before_the_database_deletes(
    streams: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if connection.vendor == "sqlite":
        pytest.skip("SQLite has one transaction that writes at a time")
    models.QuerySet(Stream).filter(pk=5).update(channel=Channel.objects.create(id=1))
    failed, look = list[Exception](), _django_writes.follow

    def add() -> None:
        try:
            Stream(id=9, channel_id=1, tenant="globex").save()
        except DatabaseError as error:
            # There is no such channel any more.
            failed.append(error)
        finally:
            connection.close()

    thread = threading.Thread(target=add)

    def follow(ways: Any, start: Any, read: Any) -> None:
        look(ways, start, read)
        if Channel in start:
            # The block knows what goes with the channel. Now it is deleted.
            thread.start()
            thread.join(0.5)

    monkeypatch.setattr(_django_writes, "follow", follow)
    trail = Trail()
    with deleting(topic(5, Stream), trail, schema=STREAMS):
        Channel.objects.filter(pk=1).delete()
    thread.join(20)
    assert trail.deleted(5) and len(failed) == 1
    assert stored(Stream).keys() == {1, 2, 3, 4, 6}


# -- Any program ----------------------------------------------------------------------------------


class Program:
    """What an application could do in a block, chosen at random."""

    def __init__(self, choose: random.Random) -> None:
        self.steps: list[tuple[Any, ...]] = []
        for _ in range(choose.choice((1, 1, 2, 2, 3))):
            number, other = choose.randint(1, 9), choose.choice((None, *range(1, 9)))
            self.steps.append(
                choose.choice(
                    (
                        ("delete the named",),
                        ("delete the named",),
                        ("delete", number),
                        ("delete by query", {"parent": number}),
                        ("delete by query", {"board": 1}),
                        ("delete a board",),
                        ("move", number, other),
                        ("retitle", number),
                        ("readers", number),
                        ("note",),
                        ("create", 10 + number, other),
                        ("undone", number),
                    )
                )
            )

    def __call__(self, named: list[int]) -> None:
        them = models.QuerySet(Topic)
        for what, *of in self.steps:
            one = them.filter(pk=of[0]).first() if of and isinstance(of[0], int) else None
            if what == "delete the named":
                them.filter(pk__in=named).delete()
            elif what == "delete" and one is not None:
                one.delete()
            elif what == "delete by query":
                them.filter(**of[0]).delete()
            elif what == "delete a board":
                Board.objects.all().delete()
            elif what == "move":
                them.filter(pk=of[0]).update(parent=them.filter(pk=of[1] or 0).first())
            elif what == "retitle" and one is not None:
                one.title = "new"
                one.save()
            elif what == "readers" and one is not None:
                one.readers.set([9])
            elif what == "note":
                Section.objects.update(note="new")
            elif what == "create":
                Topic(id=of[0], parent=them.filter(pk=of[1] or 0).first()).save()
            elif what == "undone":
                with savepoint_undone():
                    them.filter(pk=of[0]).delete()
                    Section.objects.update(note="undone")


@pytest.mark.parametrize("seed", range(4))
def test_whatever_goes_is_decided_as_it_was(seed: int) -> None:
    """What a program stores without a block says whether a block may keep it."""

    choose, kept = random.Random(seed), 0
    for _ in range(60):
        with transaction.atomic():
            Topic.objects.all().delete()
            Board(id=1, section_id="a").save()
            Section.objects.update(note="cold")
            for number in range(1, 9):
                above = [None, *range(1, number)]
                made = Topic(id=number, slug=f"s{number}", title=f"title {number}")
                made.tenant = choose.choice(("acme",) * 12 + ("globex",))
                made.parent_id, made.guide_id = choose.choice(above), choose.choice([None, *above])
                made.board_id = choose.choice((None, None, None, 1))
                made.source_id = choose.choice([None] * 12 + above)
                made.save()
                made.readers.set(choose.choice(([], [8], [8, 9])))
        named = sorted(choose.sample(range(1, 9), choose.choice((1, 1, 2))))
        program, before, known = Program(choose), stored(), as_they_are()
        error: Exception | None = None
        with savepoint_undone():
            program(named)
            after = stored()
        gone, new = before.keys() - after.keys(), after.keys() - before.keys()
        # Who reads one that nobody has named is a row of another table.
        others = {
            number
            for number in before.keys() & after.keys()
            if {**after[number], "readers": 0} != {**before[number], "readers": 0}
        }
        going, waiting = {*named}, [*named]
        while waiting:
            above_it = waiting.pop()
            for number, row in before.items():
                if above_it in (row["parent_id"], row["guide_id"]) and number not in going:
                    going.add(number)
                    waiting.append(number)
        may = not new and gone <= going and others <= {*named}
        may = may and all(before[number]["tenant"] == "acme" for number in {*named} | gone)
        trail = Trail()
        try:
            with deleting(topics(*named), trail):
                program(named)
        except PermissionDenied as refused:
            error = refused
        told = f"{named} {program.steps} {before} {after} {error}"
        assert (error is None) == may, told
        assert stored() == (after if may else before), told
        if may:
            kept += 1
            states = {str(number): "stored" for number in gone}
            states |= {str(number): "written" for number in {*named} - gone}
            assert sorted(trail.told) == sorted((*one, None) for one in states.items()), told
            for number in gone:
                assert trail.known[str(number)] == known[str(number)], told
    assert kept >= 10

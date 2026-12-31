"""writing(): a change of Django objects that is kept only if what it stores is allowed."""

from __future__ import annotations

import logging
import math
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import nullcontext, suppress
from functools import partial
from itertools import count
from typing import Any

import pytest

django = pytest.importorskip("django")

from django import forms  # noqa: E402
from django.core.exceptions import FieldError, PermissionDenied  # noqa: E402
from django.core.management.color import no_style  # noqa: E402
from django.db import (  # noqa: E402
    IntegrityError,
    connection,
    connections,
    models,
    transaction,
)
from django.db.models.signals import m2m_changed, post_save, pre_save  # noqa: E402
from django.http import Http404, HttpRequest, HttpResponse  # noqa: E402
from django.test import RequestFactory, override_settings  # noqa: E402
from django.test.utils import CaptureQueriesContext  # noqa: E402
from django.utils.functional import SimpleLazyObject  # noqa: E402
from django.views.generic import CreateView, UpdateView  # noqa: E402

from access_gate import (  # noqa: E402
    ActionAttribute,
    AllOf,
    AnyOf,
    AttributePolicy,
    AuthenticatedPolicy,
    AuthorizationDenied,
    AuthorizationEngine,
    AuthorizationRequest,
    Decision,
    Effect,
    ErrorMode,
    FunctionPolicy,
    MissEffect,
    Not,
    Resource,
    ResourceAttribute,
    ResourceSchema,
    RolePolicy,
    SessionAssurancePolicy,
    ShadowAuthorizationEngine,
    Subject,
    SubjectAttribute,
    TenantBoundaryPolicy,
)
from access_gate.adapters import _django_rows, _django_writes  # noqa: E402
from access_gate.adapters.django import DjangoAuthorizer  # noqa: E402
from access_gate.adapters.django_orm import (  # noqa: E402
    ModelSchema,
    model_resource,
    model_schema,
    related,
)

UPDATE, CREATE = "essay:update", "essay:create"
WRITES = {UPDATE, CREATE}
DEFAULT_DENY = "access_gate.default_deny"
LOGGER = "access_gate.adapters.django"


class Crew(models.Model):
    name = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Reader(models.Model):
    name = models.CharField(max_length=20)
    active = models.BooleanField(default=True)

    class Meta:
        app_label = "filtering_tests"


class Essay(models.Model):
    tenant = models.CharField(max_length=20)
    owner = models.IntegerField(null=True)
    status = models.CharField(max_length=20, default="draft")
    title = models.CharField(max_length=20, default="")
    labels = models.JSONField(default=dict)
    score = models.FloatField(null=True)
    crew = models.ForeignKey(Crew, models.SET_NULL, null=True)
    readers = models.ManyToManyField(Reader, related_name="essays")
    see_also = models.ManyToManyField("self")
    cites = models.ManyToManyField("self", symmetrical=False, related_name="cited_by")
    judges = models.ManyToManyField(Reader, through="Review", related_name="judged")
    repliers = models.ManyToManyField(Reader, through="Reply", related_name="replied")
    stored_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "filtering_tests"


class Review(models.Model):
    """Links an essay to a reader, and has something to say about that."""

    essay = models.ForeignKey(Essay, models.CASCADE)
    reader = models.ForeignKey(Reader, models.CASCADE)
    grade = models.IntegerField(default=1)
    seen_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "filtering_tests"


class Remark(models.Model):
    text = models.CharField(max_length=20)

    class Meta:
        app_label = "filtering_tests"


class Reply(Remark):
    """Links them, too, with what it says in another table."""

    essay = models.ForeignKey(Essay, models.CASCADE)
    reader = models.ForeignKey(Reader, models.CASCADE)

    class Meta:
        app_label = "filtering_tests"


class Thesis(Essay):
    """A row of its own table, and one of Essay's."""

    university = models.CharField(max_length=20, default="")
    examiners = models.ManyToManyField(Reader, related_name="examined")
    graded_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "filtering_tests"


class Dissertation(Thesis):
    class Meta:
        app_label = "filtering_tests"


class Draft(Essay):
    class Meta:
        app_label = "filtering_tests"
        proxy = True


class Event(models.Model):
    """What a sink writes to the database of the application."""

    action = models.CharField(max_length=40)
    allowed = models.BooleanField()

    class Meta:
        app_label = "filtering_tests"


MODELS = (Crew, Reader, Essay, Review, Remark, Reply, Thesis, Dissertation, Event)
ESSAYS = model_schema(
    Essay,
    kind="essay",
    attributes={"tenant_id": "tenant", "owner_id": "owner", "status": "status"},
    text={"owner_id"},
)


@pytest.fixture(scope="module", autouse=True)
def tables(request: pytest.FixtureRequest) -> Iterator[None]:
    blocked = request.config.pluginmanager.hasplugin("django")
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        for database in (connection, connections["other"]):
            with database.schema_editor() as editor:
                for model in MODELS:
                    editor.create_model(model)
        yield
        for database in (connection, connections["other"]):
            with database.schema_editor() as editor:
                for model in reversed(MODELS):
                    editor.delete_model(model)


@pytest.fixture(autouse=True)
def rows() -> Iterator[None]:
    """Essays 1 and 2 of acme, of owners 7 and 8, and essay 3 of globex."""

    Essay(id=1, tenant="acme", owner=7, title="one").save()
    Essay(id=2, tenant="acme", owner=8, title="two").save()
    Essay(id=3, tenant="globex", owner=7, title="three").save()
    Reader.objects.bulk_create([Reader(id=1, name="ann"), Reader(id=2, name="bob")])
    Crew.objects.bulk_create([Crew(id=1, name="red"), Crew(id=2, name="blue")])
    with connection.cursor() as cursor:
        # PostgreSQL would give these keys to the next rows, too.
        for statement in connection.ops.sequence_reset_sql(no_style(), MODELS):
            cursor.execute(statement)
    yield
    assert _django_writes._WRITES.get() == ()
    for model in (Essay, Reader, Crew, Event):
        model.objects.all().delete()
        model.objects.using("other").delete()


class Trail:
    def __init__(self) -> None:
        self.records: list[tuple[AuthorizationRequest, Decision]] = []
        # Whether a transaction was open each time.
        self.inside: list[bool] = []

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        self.records.append((request, decision))
        self.inside.append(connection.in_atomic_block)

    def lines(self) -> list[tuple[str, str | None, object, str | None]]:
        """Each decision: action, resource, state, and the policy if it denies."""

        return [
            (
                request.action,
                request.resource and request.resource.identifier,
                decision.metadata.get("resource_state"),
                None if decision.allowed else decision.policy,
            )
            for request, decision in self.records
        ]

    def changed(self) -> object:
        """What the last decision was told of the write."""

        return self.records[-1][0].action_attributes.get("changed", "nothing said")


TENANT = TenantBoundaryPolicy(name="tenant")
OWNER = AttributePolicy(
    ResourceAttribute("owner_id").equals(SubjectAttribute("staff_id")),
    name="owner",
    actions=WRITES,
)
ANYTHING = FunctionPolicy("anything", lambda request: Decision.allow("Fine."))
ANN = Subject("7", attributes={"tenant_id": "acme", "staff_id": "7"})


def gate(
    *policies: Any, trail: Trail | None = None, subject: Subject = ANN, **options: Any
) -> DjangoAuthorizer:
    engine = AuthorizationEngine(policies or (TENANT, OWNER), audit_sink=trail)
    return DjangoAuthorizer(engine, subject_resolver=lambda request: subject, **options)


def ask() -> HttpRequest:
    return RequestFactory().post("/essays/")


def stored(key: int = 1) -> dict[str, object]:
    return Essay.objects.filter(pk=key).values("tenant", "owner", "status", "title").get()


# -- A change of an object that exists -----------------------------------------


def test_a_change_that_is_allowed_is_stored_and_recorded_once() -> None:
    trail = Trail()
    essay = Essay.objects.get(pk=1)
    essay.title, essay.status = "new", "final"

    with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
        essay.save()

    assert stored() == {"tenant": "acme", "owner": 7, "status": "final", "title": "new"}
    assert trail.lines() == [(UPDATE, "1", "written", None)]
    assert trail.changed() == ("status", "title")
    # Before the transaction ends: what cannot be audited is not stored.
    assert trail.inside == [True]
    assert trail.records[0][0].action_attributes["previous"] == {
        "tenant_id": "acme",
        "owner_id": "7",
        "status": "draft",
    }


@pytest.mark.parametrize(
    ("change", "policy"), [({"tenant": "globex"}, "tenant"), ({"owner": 8}, "owner")]
)
def test_a_change_may_not_make_of_an_object_what_the_subject_may_not_change(
    change: dict[str, Any], policy: str
) -> None:
    trail = Trail()
    essay = Essay.objects.get(pk=1)
    before = stored()

    with (
        pytest.raises(PermissionDenied) as refused,
        gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        for name, value in change.items():
            setattr(essay, name, value)
        essay.save()

    assert stored() == before
    assert trail.lines() == [(UPDATE, "1", "written", policy)]
    # After the transaction, or a sink in the same database would lose it.
    assert trail.inside == [False]
    assert isinstance(refused.value, AuthorizationDenied)
    assert refused.value.decision == trail.records[0][1]
    assert str(refused.value) == trail.records[0][1].reason


@pytest.mark.parametrize("key", [2, 3])
def test_an_object_that_may_not_be_changed_as_it_is_never_reaches_the_block(key: int) -> None:
    trail = Trail()
    essay = Essay.objects.get(pk=key)
    # What a form makes of its object when it is validated.
    essay.tenant, essay.owner = "acme", 7

    with (
        pytest.raises(PermissionDenied),
        gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        pytest.fail("the block ran")

    assert trail.lines() == [(UPDATE, str(key), "stored", "owner" if key == 2 else "tenant")]
    assert trail.inside == [False]


def test_a_form_that_has_already_changed_its_object() -> None:
    class EssayForm(forms.ModelForm):  # type: ignore[type-arg]
        class Meta:
            model = Essay
            fields = ["title", "owner"]

    trail, essay = Trail(), Essay.objects.get(pk=2)
    form = EssayForm({"title": "mine now", "owner": 7}, instance=essay)
    assert form.is_valid() and essay.owner == 7

    with (
        pytest.raises(PermissionDenied),
        gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        form.save()

    assert stored(2)["owner"] == 8 and trail.lines() == [(UPDATE, "2", "stored", "owner")]


def test_what_counts_is_the_row_and_not_the_object_that_was_loaded() -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)
    Essay.objects.filter(pk=1).update(tenant="globex")

    with (
        pytest.raises(PermissionDenied),
        gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        essay.save()

    assert stored()["tenant"] == "globex"


def test_a_change_that_undoes_that_of_someone_else_is_one() -> None:
    # The object was loaded before the owner became 8, and all of it is saved.
    trail, essay = Trail(), Essay.objects.get(pk=1)
    Essay.objects.filter(pk=1).update(status="final")

    with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
        essay.save()

    assert stored()["status"] == "draft" and trail.changed() == ("status",)


def test_a_block_that_stores_nothing_changes_nothing() -> None:
    trail = Trail()

    with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=1)):
        pass

    assert trail.lines() == [(UPDATE, "1", "written", None)] and trail.changed() == ()


def test_changes_that_send_no_signal_are_seen_in_the_row_that_is_named() -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)

    with (
        pytest.raises(PermissionDenied),
        gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        Essay.objects.filter(pk=1).update(tenant="globex")

    assert stored()["tenant"] == "acme" and trail.changed() == ("tenant_id",)


def test_an_error_in_the_block_undoes_it_and_nothing_is_recorded() -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)

    with (
        pytest.raises(ZeroDivisionError),
        gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        essay.title = "new"
        essay.save()
        raise ZeroDivisionError

    assert stored()["title"] == "one" and trail.records == []


# -- What a write has changed -----------------------------------------------------


def changes(
    change: Callable[[Essay], object], schema: ModelSchema = ESSAYS, key: int = 1
) -> object:
    """What the policies are told that this has changed."""

    trail, essay = Trail(), Essay.objects.get(pk=key)
    with gate(ANYTHING, trail=trail).writing(ask(), UPDATE, schema, essay):
        change(essay)
    return trail.changed()


def saving(**values: Any) -> Callable[[Essay], None]:
    def change(essay: Essay) -> None:
        for name, value in values.items():
            setattr(essay, name, value)
        essay.save()

    return change


@pytest.mark.parametrize(
    ("values", "names"),
    [
        ({}, ()),
        ({"title": "one"}, ()),
        ({"title": "One"}, ("title",)),
        # An attribute has the name that the schema gives it.
        ({"tenant": "globex"}, ("tenant_id",)),
        ({"owner": 8, "title": "new"}, ("owner_id", "title")),
        ({"owner": None}, ("owner_id",)),
        ({"crew_id": 1}, ("crew",)),
        ({"score": 1.5}, ("score",)),
        ({"labels": {"a": 1}}, ("labels",)),
        ({"labels": {}}, ()),
    ],
)
def test_the_policies_are_told_what_a_write_changes(
    values: dict[str, Any], names: tuple[str, ...]
) -> None:
    assert changes(saving(**values)) == names


@pytest.mark.parametrize(
    ("before", "after", "same"),
    [
        # Python has these for equal, and JSON does not.
        ({"a": 1}, {"a": True}, False),
        ([1, 0], [1, False], False),
        ({"a": [{"b": 1}]}, {"a": [{"b": 1.0}]}, False),
        ({"a": 1, "b": 2}, {"b": 2, "a": 1}, True),
        ([1, 2], [2, 1], False),
        ([1], [1, 2], False),
        ({"a": None}, {}, False),
        ("1", 1, False),
        ({"a": [{"b": [1.5, "x", None, True]}]}, {"a": [{"b": [1.5, "x", None, True]}]}, True),
    ],
)
def test_documents_in_a_column_are_compared_as_json(
    before: object, after: object, same: bool
) -> None:
    Essay.objects.filter(pk=1).update(labels=before)

    assert changes(saving(labels=after)) == (() if same else ("labels",))


class Point:
    """A value without a comparison."""

    def __init__(self, x: int) -> None:
        self.x = x


class Vector:
    """One whose comparison has no single answer, as that of an array of NumPy."""

    def __init__(self, *numbers: float) -> None:
        self.numbers = numbers

    def __eq__(self, other: object) -> Any:
        raise ValueError("The truth value of an array is ambiguous.")

    def __str__(self) -> str:
        return str(self.numbers)


class PreparedField(models.Field):
    def get_prep_value(self, value: Any) -> Any:
        return value.x if isinstance(value, Point) else str(value)


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        (math.nan, float("nan"), True),
        (1.5, math.nan, False),
        (math.nan, 1.5, False),
        (Point(1), Point(1), True),
        (Point(1), Point(2), False),
        (Vector(1.0, 2.0), Vector(1.0, 2.0), True),
        (Vector(1.0, 2.0), Vector(1.0, 2.5), False),
        (None, None, True),
        (None, Point(1), False),
    ],
)
def test_values_that_have_no_plain_comparison_are_compared_as_they_are_stored(
    one: object, other: object, same: bool
) -> None:
    class Row:
        def __init__(self, held: object) -> None:
            self.held = held

    column = PreparedField()
    column.set_attributes_from_name("held")
    rows: Any = (Row(one), Row(other))

    assert _django_rows.is_same(column, *rows) is same


def test_what_cannot_be_compared_at_all_has_changed() -> None:
    class Broken(models.Field):
        def get_prep_value(self, value: Any) -> Any:
            raise TypeError("no")

    column = Broken()
    column.set_attributes_from_name("held")

    class Row:
        held = Vector(1.0)

    row: Any = Row()
    assert not _django_rows.is_same(column, row, row)


READS = {
    "added": lambda essay: essay.readers.add(1),
    "added from there": lambda essay: Reader.objects.get(pk=1).essays.add(essay),
    "set": lambda essay: essay.readers.set([1]),
    "set from there": lambda essay: Reader.objects.get(pk=1).essays.set([essay]),
    "created": lambda essay: essay.readers.create(name="eve"),
}
UNREADS = {
    "removed": lambda essay: essay.readers.remove(2),
    "removed from there": lambda essay: Reader.objects.get(pk=2).essays.remove(essay),
    "cleared": lambda essay: essay.readers.clear(),
    "cleared from there": lambda essay: Reader.objects.get(pk=2).essays.clear(),
    "set to nobody": lambda essay: essay.readers.set([]),
    "exchanged": lambda essay: essay.readers.set([1]),
}
LINKING: Any = Essay.readers.through
# Without the relation, of which Django tells nobody.
ROWS = {
    "a row": lambda essay: LINKING.objects.create(essay=essay, reader_id=1),
    "rows": lambda essay: LINKING.objects.bulk_create(
        [LINKING(essay_id=key, reader_id=1) for key in (2, essay.pk)]
    ),
    "a row removed": lambda essay: LINKING.objects.filter(reader_id=2).delete(),
    "a row for another essay": lambda essay: LINKING.objects.update(essay=2),
    "a row for another reader": lambda essay: LINKING.objects.update(reader=1),
    "a reader deleted": lambda essay: Reader.objects.get(pk=2).delete(),
    "readers deleted": lambda essay: Reader.objects.all().delete(),
    "a text": lambda essay: send(f"DELETE FROM {LINKING._meta.db_table}"),
}


def send(statement: str) -> None:
    with connection.cursor() as cursor:
        cursor.execute(statement)


@pytest.mark.parametrize("name", [*READS, *UNREADS, *ROWS])
def test_a_link_to_many_rows_is_a_change_from_either_side(name: str) -> None:
    Essay.objects.get(pk=1).readers.add(2)

    assert changes({**READS, **UNREADS, **ROWS}[name]) == ("readers",)


def test_the_rows_of_a_model_that_links() -> None:
    """What such a model is for: its rows are created by themselves, and have more to say."""

    def judge(essay: int, reader: int) -> Callable[[Essay], object]:
        return lambda _: Review.objects.create(essay_id=essay, reader_id=reader, grade=2)

    def judged(**values: int) -> tuple[str, ...]:
        return changes(lambda essay: Review.objects.filter(essay=essay).update(**values))

    assert changes(judge(1, 1)) == changes(judge(1, 1)) == ("judges",)
    # Twice the same judge, of whom one goes.
    assert changes(lambda _: Review.objects.earliest("pk").delete()) == ("judges",)
    assert changes(lambda essay: essay.judges.add(1)) == ()
    assert changes(judge(2, 1)) == ()
    # What else is said about it, as the role of a member may be.
    assert judged(grade=3) == ("judges",)
    assert judged(grade=3) == judged(id=99) == ()
    assert changes(lambda essay: Review.objects.get(essay=essay).save()) == ()
    assert changes(lambda _: Review.objects.filter(essay=2).update(grade=3)) == ()
    assert judged(reader=2) == judged(essay=2) == ("judges",)
    assert changes(lambda _: Reader.objects.get(pk=1).delete()) == ()
    assert changes(judge(1, 2)) == ("judges",)
    assert changes(lambda _: Reader.objects.get(pk=2).delete()) == ("judges",)


def test_the_rows_of_a_model_that_links_and_has_a_parent_class() -> None:
    def reply(text: str) -> Callable[[Essay], object]:
        return lambda essay: Reply.objects.create(essay=essay, reader_id=1, text=text)

    def again(essay: Essay) -> None:
        Reply.objects.all().delete()
        reply("no")(essay)

    assert changes(reply("yes")) == ("repliers",)
    assert changes(lambda _: Reply.objects.update(text="no")) == ("repliers",)
    assert changes(lambda _: Remark.objects.update(text="no")) == ()
    # The same as before, but for a key that nobody else has.
    assert changes(again) == ()
    assert changes(lambda _: Remark.objects.update(text="yes")) == ("repliers",)


def test_links_that_hold_more_than_the_keys_that_are_an_attribute() -> None:
    judged = model_schema(Essay, attributes={"judge_ids": "judges"}, kind="essay")
    read = model_schema(Essay, attributes={"reader_ids": "readers"}, kind="essay")

    def judge(reader: int) -> Callable[[Essay], object]:
        return lambda essay: Review.objects.create(essay=essay, reader_id=reader)

    assert changes(judge(1), judged) == ("judge_ids", "judges")
    assert changes(lambda _: Review.objects.update(grade=3), judged) == ("judges",)
    assert changes(lambda _: Review.objects.update(grade=3), judged) == ()
    # Of a reader there is nothing else to know.
    assert changes(lambda essay: essay.readers.add(1), read) == ("reader_ids",)


def test_a_relation_that_cannot_be_asked_for_its_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    """As a field of another package may be: it counts as changed by whatever is sent about it."""

    def refuse(*_: object) -> None:
        raise FieldError("Field 'readers' cannot be used for reverse querying.")

    monkeypatch.setattr(_django_writes, "rows_behind", refuse)

    assert changes(lambda essay: essay.readers.remove(1)) == ("readers",)
    assert changes(lambda _: Essay.objects.filter(pk=1).update(title="new")) == ("title",)


class Foreign:
    """A relation of another package, which is no ManyToManyField but can be asked for its rows."""

    def __init__(self, field: Any) -> None:
        self._field = field

    def __getattr__(self, name: str) -> Any:
        return getattr(self._field, name)


def test_a_relation_of_another_package(monkeypatch: pytest.MonkeyPatch) -> None:
    links = [(Foreign(Essay._meta.get_field("readers")), Essay)]
    monkeypatch.setattr(_django_writes, "links_beside", lambda *_: links)

    assert changes(lambda essay: essay.readers.set([1, 2])) == ("readers",)
    assert changes(lambda essay: essay.readers.set([2, 1])) == ()
    assert changes(lambda _: LINKING.objects.filter(essay=1).delete()) == ("readers",)

    def replace(essay: Essay) -> None:
        essay.readers.clear()
        essay.readers.set([1, 2])

    # The links are the same as before.
    assert changes(replace) == ("readers",)
    assert changes(replace) == ()
    # Those of several objects are asked for one by one.
    trail = Trail()
    with gate(ANYTHING, trail=trail).writing(ask(), UPDATE, ESSAYS, Essay.objects.all()) as those:
        those.get(pk=2).readers.set([1])
    told = {
        request.resource.identifier: request.action_attributes["changed"]
        for request, _ in trail.records
        if request.resource is not None
    }
    assert told == {"1": (), "2": ("readers",), "3": ()}


def test_a_block_that_changes_no_link_does_not_read_them() -> None:
    essay = Essay.objects.get(pk=1)
    essay.readers.add(2)

    def linking(essay: Essay) -> list[str]:
        with CaptureQueriesContext(connection) as queries:
            changes(lambda _: Essay.objects.filter(pk=1).update(title="new"))
            essay.readers.add(1)
        return [query["sql"] for query in queries if LINKING._meta.db_table in query["sql"]]

    # Nor does Django do more for a relation than it did before.
    assert len(linking(essay)) == 1
    assert not m2m_changed.has_listeners(LINKING)


def test_more_links_than_are_compared(monkeypatch: pytest.MonkeyPatch) -> None:
    essay = Essay.objects.get(pk=1)
    readers = Reader.objects.bulk_create([Reader(id=key, name="r") for key in (3, 4, 5)])
    monkeypatch.setattr(_django_writes, "_MOST_LINKS", 3)

    def add_nobody(essay: Essay) -> None:
        LINKING.objects.filter(essay=essay, reader=99).delete()
        essay.readers.add(3)
        LINKING.objects.filter(essay=essay, reader=99)._raw_delete("default")

    essay.readers.set(readers)
    assert changes(add_nobody) == ()
    # Whatever is sent about the rows may have changed something.
    essay.readers.add(1)
    assert changes(add_nobody) == ("readers",)
    assert changes(lambda _: None) == ()
    essay.readers.remove(1)
    assert changes(lambda essay: essay.readers.add(1)) == ("readers",)


def test_links_that_a_block_inside_changes_and_those_in_another_database() -> None:
    trail, authorizer = Trail(), gate(ANYTHING)
    one = Essay.objects.get(pk=1)
    Essay(id=1, tenant="acme", owner=7).save(using="other")
    Reader(id=1, name="ann").save(using="other")

    with gate(ANYTHING, trail=trail).writing(ask(), UPDATE, ESSAYS, one):
        with authorizer.writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=2)):
            Essay.objects.using("other").get(pk=1).readers.add(1)
    assert trail.changed() == ()
    with gate(ANYTHING, trail=trail).writing(ask(), UPDATE, ESSAYS, one):
        with authorizer.writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=2)):
            one.readers.add(1)
    assert trail.changed() == ("readers",)


def test_a_link_that_is_undone_is_no_change() -> None:
    def add(essay: Essay, *readers: int) -> None:
        with pytest.raises(ZeroDivisionError), transaction.atomic():
            essay.readers.add(*readers)
            raise ZeroDivisionError

    def add_to_one(essay: Essay) -> None:
        essay.readers.add(1)
        add(essay, 2)

    assert changes(lambda essay: add(essay, 1)) == ()
    assert changes(add_to_one) == ("readers",)


@pytest.mark.parametrize(
    "nothing",
    [
        lambda essay: essay.readers.add(2),
        lambda essay: essay.readers.set([2]),
        lambda essay: essay.readers.set([2], clear=True),
        lambda essay: Reader.objects.get(pk=2).essays.add(essay),
        # Django sends a statement for that, and a signal.
        lambda essay: essay.readers.remove(1),
        lambda essay: (essay.readers.add(1), essay.readers.remove(1)),
        lambda essay: Reader.objects.get(pk=1).delete(),
        # Another essay: one with the key of a reader that is linked, too.
        lambda essay: Essay.objects.get(pk=2).readers.add(1),
        lambda essay: Reader.objects.get(pk=1).essays.add(2),
        lambda essay: Essay.objects.get(pk=2).readers.clear(),
    ],
)
def test_links_that_stay_as_they_are_or_are_those_of_others_are_no_change(
    nothing: Callable[[Essay], object],
) -> None:
    Essay.objects.get(pk=1).readers.add(2)
    Essay.objects.get(pk=2).readers.add(2)

    assert changes(nothing) == ()


@pytest.mark.parametrize(
    ("change", "names"),
    [
        (lambda essay: essay.see_also.add(2), ("see_also",)),
        (lambda essay: Essay.objects.get(pk=2).see_also.add(essay), ("see_also",)),
        (lambda essay: Essay.objects.get(pk=2).see_also.add(3), ()),
        (lambda essay: essay.cites.add(2), ("cites",)),
        (lambda essay: Essay.objects.get(pk=2).cites.add(essay), ("cited_by",)),
        (lambda essay: essay.cited_by.add(2), ("cited_by",)),
        (lambda essay: Essay.objects.get(pk=2).cited_by.add(essay), ("cites",)),
        (lambda essay: Essay.objects.get(pk=2).cites.add(3), ()),
        (lambda essay: essay.cites.add(essay), ("cited_by", "cites")),
    ],
)
def test_links_between_objects_of_the_model(
    change: Callable[[Essay], object], names: tuple[str, ...]
) -> None:
    assert changes(change) == names


def test_links_that_a_subclass_adds_are_those_of_the_object() -> None:
    """The view may not know that the essay is a thesis."""

    for number, model in ((4, Thesis), (5, Thesis), (6, Dissertation)):
        model(id=number, tenant="acme", owner=7).save()
    ann, bob = Reader.objects.order_by("pk")
    other = Thesis.objects.get(pk=5)

    for thesis in (Thesis.objects.get(pk=4), Dissertation.objects.get(pk=6)):
        for change in (
            lambda _, one=thesis: one.examiners.add(ann),
            lambda _, one=thesis: bob.examined.add(one.pk),
            lambda _, one=thesis: ann.examined.remove(one),
            lambda _, one=thesis: one.examiners.clear(),
            lambda _, one=thesis: ann.examined.set([one]),
            lambda _: ann.examined.clear(),
        ):
            assert changes(change, key=thesis.pk) == ("examiners",)
        # Neither those of another, nor what is linked already, nor one of an essay that is none.
        thesis.examiners.set([ann])
        assert changes(lambda _: other.examiners.add(ann, bob), key=thesis.pk) == ()
        assert changes(lambda _, one=thesis: one.examiners.add(ann), key=thesis.pk) == ()
        assert changes(lambda _: ann.examined.clear()) == ()
        both = lambda essay, one=thesis: (essay.readers.add(ann), one.examiners.add(bob))  # noqa: E731
        assert changes(both, key=thesis.pk) == ("examiners", "readers")
        essay = Essay.objects.get(pk=thesis.pk)
        with gate(ANYTHING, trail=(trail := Trail())).writing(ask(), UPDATE, ESSAYS, essay):
            with pytest.raises(ZeroDivisionError), transaction.atomic():
                thesis.examiners.clear()
                raise ZeroDivisionError
        assert trail.changed() == ()


def test_links_that_are_an_attribute_have_changed_if_the_attribute_has() -> None:
    def schema(readers: Any) -> ModelSchema:
        return model_schema(
            Essay, kind="essay", attributes={"status": "status", "reader_ids": readers}
        )

    Essay.objects.get(pk=1).readers.add(2)
    everyone = schema("readers")

    assert changes(lambda essay: essay.readers.set([2], clear=True), everyone) == ()
    assert changes(lambda essay: essay.readers.add(1), everyone) == ("reader_ids",)
    # An attribute that is only some of them does not speak for the others.
    active = schema(related("readers", models.Q(active=True)))
    Reader.objects.filter(pk=1).update(active=False)
    assert changes(lambda essay: essay.readers.remove(1), active) == ("readers",)
    assert changes(lambda essay: essay.readers.remove(2), active) == ("reader_ids", "readers")
    # And one that is something else of them says nothing of who they are.
    names = schema("readers__name")
    assert changes(lambda essay: essay.readers.add(2), names) == ("reader_ids", "readers")


def test_the_links_of_several_objects_are_those_of_each() -> None:
    first, second, third = Essay.objects.order_by("pk")
    first.readers.set([2, 1])
    second.readers.set([2])
    first.see_also.add(second)
    first.cites.add(third, second)
    second.cites.add(first)
    for essay, reader, grade in ((first, 1, 3), (first, 1, 2), (third, 2, 1)):
        Review(essay=essay, reader_id=reader, grade=grade).save()
        Reply(essay=essay, reader_id=reader, text=f"text {grade}").save()
    links, them = _django_rows.links_beside(ESSAYS, Essay, []), models.QuerySet(Essay)

    assert {"see_also", "cites", "judges", "repliers", "cited_by"} <= {one.name for one, _ in links}
    for link, _ in links:
        for name, keys in (("id", [3, 1, 99, 2]), ("title", ["two", "one"]), ("id", [])):
            each = {
                key: [*_django_rows.rows_behind(link, them.filter(**{name: key}))] for key in keys
            }
            assert _django_rows.rows_behind_each(link, them, name, keys, 9) == each, link.name
            most = sum(map(len, each.values()))
            found = _django_rows.rows_behind_each(link, them, name, keys, most)
            assert found == each and (most > 1 or not keys or name != "id"), link.name
            if most:
                # Then they are asked for by themselves, which tells which has too many.
                assert _django_rows.rows_behind_each(link, them, name, keys, most - 1) is None


def test_the_same_links_in_another_order_are_the_same() -> None:
    schema = model_schema(
        Essay, kind="essay", attributes={"status": "status", "readers": "readers__name"}
    )
    first = Reader.objects.create(id=9, name="aaa")
    Essay.objects.get(pk=1).readers.add(1, 2, first)
    trail = Trail()
    with gate(ANYTHING, trail=trail).writing(ask(), UPDATE, schema, Essay.objects.get(pk=1)):
        pass

    assert trail.changed() == ()
    assert trail.records[0][0].resource is not None
    assert trail.records[0][0].resource.attributes["readers"] == ("aaa", "ann", "bob")


def test_an_attribute_of_a_related_row_and_the_field_that_leads_there() -> None:
    schema = model_schema(
        Essay, kind="essay", attributes={"status": "status", "crew": "crew__name"}
    )
    Essay.objects.filter(pk=1).update(crew=1)

    assert changes(saving(crew_id=2), schema) == ("crew",)
    # The name of the crew is an attribute of the essay, whoever changes it.
    assert changes(lambda _: Crew.objects.filter(pk=2).update(name="green"), schema) == ("crew",)


@pytest.mark.parametrize(
    ("attributes", "name"),
    [
        ({"title": "status"}, "Essay.title"),
        ({"readers": "crew__name"}, "Essay.readers"),
        ({"cited_by": "status"}, "Essay.cited_by"),
    ],
)
def test_a_name_that_would_mean_two_things_is_refused(
    attributes: dict[str, str], name: str
) -> None:
    schema = model_schema(Essay, kind="essay", attributes=attributes)

    with pytest.raises(ValueError, match=f"{name} is not what .* is of the resource"):
        changes(lambda essay: None, schema)


def test_a_name_that_means_two_things_only_for_a_subclass() -> None:
    """It is refused when it would be told, and not to all the other essays."""

    schema = model_schema(
        Essay,
        kind="essay",
        attributes={"tenant_id": "tenant", "examiners": "status", "university": "title"},
    )
    Thesis(id=4, tenant="acme", owner=7, title="four").save()
    thesis = Thesis.objects.get(pk=4)

    def study(essay: Essay) -> None:
        Thesis.objects.filter(pk=essay.pk).update(university="Leeds")

    for key in (1, 4):
        assert changes(saving(score=key), schema, key) == ("score",)
        assert changes(saving(title="new", status="final"), schema, key) == (
            *("examiners", "university"),
        )
        assert changes(lambda essay: essay.readers.add(1), schema, key) == ("readers",)
    assert changes(study, schema) == ()
    for change, name in ((lambda _: thesis.examiners.add(1), "examiners"), (study, "university")):
        with pytest.raises(ValueError, match=f"Thesis.{name} is not what '{name}' is of the res"):
            changes(change, schema, 4)
    assert not thesis.examiners.exists() and Thesis.objects.get().university == ""


def test_an_identifier_that_changes_is_named_as_that() -> None:
    schema = model_schema(Essay, kind="essay", attributes={"status": "status"}, identifier="title")

    assert changes(saving(title="uno"), schema) == ("id",)
    assert changes(saving(status="final"), schema) == ("status",)


# -- What a policy can say of a change --------------------------------------------


def test_a_role_that_may_change_only_some_fields() -> None:
    proofreader = Subject("9", roles={"proofreader"}, attributes={"tenant_id": "acme"})
    only_text = AttributePolicy(
        ActionAttribute("changed").subset_of(["title", "labels"]), name="text", actions={UPDATE}
    )
    trail = Trail()
    authorizer = gate(TENANT, only_text, trail=trail, subject=proofreader)

    for values in ({"title": "new"}, {"title": "newer", "labels": {"a": 1}}):
        essay = Essay.objects.get(pk=1)
        with authorizer.writing(ask(), UPDATE, ESSAYS, essay):
            saving(**values)(essay)
    assert stored()["title"] == "newer"
    for refused in (
        saving(title="newest", status="final"),
        saving(score=1.0),
        lambda essay: essay.readers.add(1),
    ):
        essay = Essay.objects.get(pk=1)
        with (
            pytest.raises(PermissionDenied),
            authorizer.writing(ask(), UPDATE, ESSAYS, essay),
        ):
            refused(essay)
    assert stored() == {"tenant": "acme", "owner": 7, "status": "draft", "title": "newer"}
    assert not Essay.objects.get(pk=1).readers.exists()
    assert [line[3] for line in trail.lines()] == [None, None, "text", "text", "text"]


def test_a_rule_about_the_steps_that_a_status_may_take() -> None:
    previous, status = ActionAttribute("previous.status"), ResourceAttribute("status")
    steps = AnyOf(
        AllOf(previous.equals("draft"), status.equals("final")),
        AllOf(previous.equals("final"), status.equals("public")),
    )
    only_steps = AttributePolicy(
        AllOf(ActionAttribute("changed").contains("status"), Not(steps)),
        name="steps",
        actions={UPDATE},
        match_effect=Effect.DENY,
        on_no_match=MissEffect.ABSTAIN,
    )
    authorizer = gate(TENANT, OWNER, only_steps)

    def go(status: str) -> None:
        essay = Essay.objects.get(pk=1)
        with authorizer.writing(ask(), UPDATE, ESSAYS, essay):
            saving(status=status)(essay)

    with pytest.raises(PermissionDenied):
        go("public")
    go("final")
    go("final")
    go("public")
    with pytest.raises(PermissionDenied):
        go("draft")
    assert stored()["status"] == "public"


# -- New objects --------------------------------------------------------------------


def test_a_new_object_is_decided_as_it_is_stored() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)

    with authorizer.writing(ask(), CREATE, ESSAYS):
        essay = Essay.objects.create(tenant="acme", owner=7)

    assert trail.lines() == [(CREATE, str(essay.pk), "written", None)]
    assert trail.changed() == "nothing said"
    assert "previous" not in trail.records[0][0].action_attributes
    for tenant, owner, policy in (("globex", 7, "tenant"), ("acme", 8, "owner")):
        with pytest.raises(PermissionDenied), authorizer.writing(ask(), CREATE, ESSAYS):
            Essay.objects.create(tenant=tenant, owner=owner)
        assert trail.lines()[-1][2:] == ("written", policy) and trail.inside[-1] is False
    assert Essay.objects.count() == 4


def test_what_the_block_does_with_its_new_object_counts() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)

    # Saved again, with what only its key could tell.
    with authorizer.writing(ask(), CREATE, ESSAYS):
        essay = Essay(tenant="acme", owner=7)
        essay.save()
        essay.title = f"no. {essay.pk}"
        essay.save()
        essay.readers.add(1)
    assert stored(essay.pk)["title"] == f"no. {essay.pk}"
    # And given away after that.
    with pytest.raises(PermissionDenied), authorizer.writing(ask(), CREATE, ESSAYS):
        essay = Essay.objects.create(tenant="acme", owner=7)
        Essay.objects.filter(pk=essay.pk).update(tenant="globex")
    assert [line[2:] for line in trail.lines()] == [("written", None), ("written", "tenant")]


def test_every_new_object_is_decided_and_one_refusal_undoes_them_all() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)

    with authorizer.writing(ask(), CREATE, ESSAYS):
        for _ in range(3):
            Essay.objects.create(tenant="acme", owner=7)
    assert Essay.objects.count() == 6 and len(trail.records) == 3
    trail.records.clear()

    with pytest.raises(PermissionDenied), authorizer.writing(ask(), CREATE, ESSAYS):
        for owner in (7, 8, 7):
            Essay.objects.create(tenant="acme", owner=owner)

    assert Essay.objects.count() == 6
    assert [line[2:] for line in trail.lines()] == [("written", "owner")]


def test_the_key_of_an_object_that_exists_is_no_way_to_overwrite_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    trail = Trail()

    with (
        caplog.at_level(logging.ERROR, LOGGER),
        pytest.raises(PermissionDenied, match="nobody decided"),
        gate(trail=trail).writing(ask(), CREATE, ESSAYS),
    ):
        # The key came with the request, and all of the rest is allowed.
        Essay(id=2, tenant="acme", owner=7, title="mine").save()

    assert stored(2) == {"tenant": "acme", "owner": 8, "status": "draft", "title": "two"}
    assert trail.lines() == [(CREATE, "2", "written", "access_gate.write")]
    assert trail.inside == [False]
    assert "'essay:create' has changed the Essay object 2" in caplog.text


@pytest.mark.parametrize("how", ["save", "create"])
@pytest.mark.parametrize(
    ("model", "key"),
    [
        (Thesis, {"pk": 3}),
        (Thesis, {"id": 3}),
        (Thesis, {"id": "3"}),
        (Thesis, {"essay_ptr_id": 3}),
        (Thesis, {"id": 3, "essay_ptr_id": 1}),
        (Dissertation, {"pk": 3}),
        (Dissertation, {"id": 3}),
        (Dissertation, {"essay_ptr_id": 3}),
        (Dissertation, {"thesis_ptr_id": 3}),
    ],
)
def test_a_new_object_of_a_subclass_does_not_take_over_what_a_parent_class_has(
    model: type[Essay], key: dict[str, Any], how: str
) -> None:
    trail = Trail()
    new = {"tenant": "acme", "owner": 7, "title": "mine", **key}

    # Django changes the row of the essay, adds one of the subclass, and says
    # that the object is new.
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        gate(trail=trail).writing(ask(), CREATE, ESSAYS),
    ):
        model(**new).save() if how == "save" else model.objects.create(**new)

    assert stored(3) == {"tenant": "globex", "owner": 7, "status": "draft", "title": "three"}
    assert trail.lines() == [(CREATE, "3", "written", "access_gate.write")]


@pytest.mark.skipif(django.VERSION < (5, 0), reason="this Django can force no such insert")
def test_the_database_refuses_a_key_that_is_taken_in_the_same_moment() -> None:
    def somebody_else(sender: object, **_: object) -> None:
        # Another transaction, right before Django stores the essay. The block hears nothing
        # of what is sent over the connection of the driver, either.
        cursor = connection.connection.cursor()
        cursor.execute(
            "INSERT INTO filtering_tests_essay (id, tenant, owner, status, title, labels, "
            "stored_at) VALUES (50, 'globex', 9, 'draft', '', '{}', '2026-01-01 00:00:00')"
        )
        cursor.close()

    pre_save.connect(somebody_else, sender=Thesis)
    try:
        with (
            pytest.raises(IntegrityError),
            gate(trail=Trail()).writing(ask(), CREATE, ESSAYS),
        ):
            Thesis(id=50, tenant="acme", owner=7).save(force_insert=(Essay,))
    finally:
        pre_save.disconnect(somebody_else, sender=Thesis)

    assert Essay.objects.count() == 3 and Thesis.objects.count() == 0


def test_an_object_that_the_block_knows_can_become_one_of_a_subclass() -> None:
    trail = Trail()
    authorizer, essay = gate(trail=trail), Essay.objects.get(pk=1)
    values = {"tenant": "acme", "owner": 7, "university": "A"}

    with authorizer.writing(ask(), UPDATE, ESSAYS, essay):
        Thesis(essay_ptr=essay, title="one", **values).save()
    # What a thesis has besides was not there before.
    assert trail.lines() == [(UPDATE, "1", "written", None)]
    assert trail.changed() == ("essay_ptr", "university")
    with authorizer.writing(ask(), CREATE, ESSAYS):
        essay = Essay.objects.create(tenant="acme", owner=7)
        Thesis.objects.create(essay_ptr=essay, **values)
        # A key that no essay has is one for a new object.
        Dissertation(id=99, **values).save()
    assert [line[1:] for line in trail.lines()[1:]] == [
        (str(essay.pk), "written", None),
        ("99", "written", None),
    ]
    assert Thesis.objects.count() == 3


def test_an_object_that_becomes_one_of_a_class_that_adds_no_field() -> None:
    """As a manager may be a person of whom nothing more is stored."""

    values = {"tenant": "acme", "owner": 7, "title": "one"}
    only_title = AttributePolicy(ActionAttribute("changed").subset_of(["title"]), name="title")

    def study(essay: Essay) -> None:
        Thesis(essay_ptr_id=essay.pk, **values).save()

    def pass_it(essay: Essay) -> None:
        Dissertation(thesis_ptr_id=essay.pk, **values).save()

    def fail(essay: Essay) -> None:
        Dissertation.objects.get(pk=essay.pk).delete(keep_parents=True)

    def give_up(essay: Essay) -> None:
        Thesis.objects.get(pk=essay.pk).delete(keep_parents=True)

    assert changes(study) == ("essay_ptr", "university")
    for change in (pass_it, fail):
        # Not something that a policy which lists what may change would miss.
        with (
            pytest.raises(PermissionDenied),
            gate(only_title).writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=1)),
        ):
            change(Essay.objects.get(pk=1))
        assert changes(change) == ("thesis_ptr",)
    Thesis.objects.get().examiners.add(1)
    # Its examiners go with it, and they are no longer those of the essay.
    assert changes(give_up) == ("essay_ptr", "examiners", "university")
    assert not Thesis.examiners.through.objects.exists()
    assert Essay.objects.get(pk=1).title == "one"


def test_a_delete_that_leaves_an_essay_with_other_readers() -> None:
    """Nobody has decided on those: the delete was decided on what is there before it."""

    authorizer, deleting = gate(ANYTHING), {"deletes": True}
    thesis = Thesis.objects.create(tenant="acme", owner=7)
    thesis.readers.add(1)
    thesis.examiners.add(1)
    essay = Essay.objects.get(pk=thesis.pk)

    def give_up(change: Callable[[], object]) -> None:
        with transaction.atomic():
            with authorizer.writing(ask(), "essay:delete", ESSAYS, thesis, **deleting):
                change()
                Thesis.objects.get(pk=thesis.pk).delete(keep_parents=True)
            assert not Thesis.objects.exists() and essay.readers.count() == 1
            transaction.set_rollback(True)

    for change in (
        lambda: essay.readers.add(2),
        lambda: essay.readers.set([2]),
        lambda: LINKING.objects.all().delete(),
    ):
        with pytest.raises(PermissionDenied, match="nobody decided"):
            give_up(change)
        assert [reader.pk for reader in essay.readers.all()] == [1]
    # Those that only a thesis has are gone with it.
    give_up(lambda: thesis.examiners.add(2))
    give_up(lambda: (essay.readers.add(2), essay.readers.remove(2)))
    give_up(lambda: None)
    assert Thesis.objects.get().examiners.count() == 1


def test_a_receiver_that_saves_a_new_object_again() -> None:
    def name(sender: object, instance: Essay, created: bool, **_: object) -> None:
        if created:
            again = Essay.objects.get(pk=instance.pk)
            again.title = f"no. {instance.pk}"
            again.save(update_fields=["title"])

    trail = Trail()
    # The receivers of an application are connected first, and called first.
    receiver = {"dispatch_uid": _django_writes._RECEIVER}
    post_save.disconnect(**receiver)
    post_save.connect(name, sender=Essay, dispatch_uid="name")
    post_save.connect(_django_writes._saved, **receiver)
    try:
        with gate(trail=trail).writing(ask(), CREATE, ESSAYS):
            essay = Essay.objects.create(tenant="acme", owner=7)
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            gate(trail=trail).writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=1)),
        ):
            Essay.objects.create(tenant="acme", owner=7)
    finally:
        post_save.disconnect(dispatch_uid="name", sender=Essay)

    assert stored(essay.pk)["title"] == f"no. {essay.pk}" and Essay.objects.count() == 4
    assert [line[2:] for line in trail.lines()] == [
        ("written", None),
        ("written", "access_gate.write"),
    ]


@pytest.mark.parametrize(
    "block",
    [
        lambda: None,
        lambda: Essay.objects.get_or_create(id=1),
        lambda: Essay.objects.create(tenant="acme", owner=7).delete(),
        lambda: Crew.objects.create(name="green"),
    ],
)
def test_a_block_in_which_nothing_new_is_seen_is_an_error_and_undone(
    block: Callable[[], object],
) -> None:
    trail = Trail()

    with (
        pytest.raises(RuntimeError, match="has saved no new Essay"),
        gate(trail=trail).writing(ask(), CREATE, ESSAYS),
    ):
        block()

    assert (Essay.objects.count(), Crew.objects.count()) == (3, 2)
    assert stored(2)["tenant"] == "acme" and trail.records == []


# -- Objects that a write did not name ------------------------------------------------


def test_a_block_that_stores_another_object_is_refused(caplog: pytest.LogCaptureFixture) -> None:
    trail = Trail()
    authorizer = gate(trail=trail)

    def another(essay: Essay) -> None:
        saving(title="new")(essay)
        # Allowed, had it been decided.
        Essay.objects.create(tenant="acme", owner=7)

    def copied(essay: Essay) -> None:
        essay.pk = None
        essay._state.adding = True
        essay.save()

    def moved(essay: Essay) -> None:
        essay.pk = 2
        essay.save()

    with caplog.at_level(logging.ERROR, LOGGER):
        for block, resource, what in (
            (another, None, "created"),
            (copied, None, "created"),
            (moved, "2", "changed"),
            (lambda essay: essay.delete(), None, "removed"),
        ):
            caplog.clear()
            essay = Essay.objects.get(pk=1)
            with (
                pytest.raises(PermissionDenied, match="nobody decided"),
                authorizer.writing(ask(), UPDATE, ESSAYS, essay),
            ):
                block(essay)
            action, identifier, state, policy = trail.lines()[-1]
            assert (action, state, policy) == (UPDATE, "written", "access_gate.write")
            if resource is not None:
                assert identifier == resource
            assert f"has {what} the Essay object" in caplog.text
            # A delete of the one that is named is only wrong at the end of the block.
            assert (f"It was at {__file__}:" in caplog.text) is (what != "removed")

    assert Essay.objects.count() == 3
    assert (stored(1)["title"], stored(2)["title"]) == ("one", "two")


def test_a_block_of_its_own_decides_another_object() -> None:
    trail = Trail()
    authorizer, first = gate(trail=trail), Essay.objects.get(pk=1)

    with authorizer.writing(ask(), UPDATE, ESSAYS, first):
        with authorizer.writing(ask(), CREATE, ESSAYS):
            copy = Essay.objects.create(tenant="acme", owner=7, title=first.title)
            # The outer block has named this one.
            first.title = f"copied to {copy.pk}"
            first.save()
        # And the inner one has created this one: it is stored, and decided.
        first.status = "final"
        first.save()

    assert Essay.objects.count() == 4 and stored()["status"] == "final"
    assert [line[:3] for line in trail.lines()] == [
        (CREATE, str(copy.pk), "written"),
        (UPDATE, "1", "written"),
    ]
    # A refusal inside is one of its own: whoever catches it can go on.
    with authorizer.writing(ask(), UPDATE, ESSAYS, first):
        saving(title="kept")(first)
        with pytest.raises(PermissionDenied), authorizer.writing(ask(), CREATE, ESSAYS):
            Essay.objects.create(tenant="globex", owner=7)
    assert Essay.objects.count() == 4 and stored()["title"] == "kept"


def test_objects_of_other_models_are_not_its_business() -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)

    with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
        Crew.objects.create(name="green")
        Reader(id=1, name="ANN").save()

    assert len(trail.records) == 1 and trail.changed() == ()


# -- Subclasses and proxies ----------------------------------------------------------


def test_an_object_of_a_subclass_has_columns_of_its_own() -> None:
    thesis = Thesis.objects.create(tenant="acme", owner=7, university="A")

    for schema in (ESSAYS, model_schema(Thesis, kind="essay", attributes=["status"])):
        trail = Trail()
        for university in ("B", "A"):
            thesis.university = university
            with gate(ANYTHING, trail=trail).writing(ask(), UPDATE, schema, thesis):
                thesis.save()
            assert trail.changed() == ("university",)
        assert trail.lines()[0][1] == str(thesis.pk)


def test_an_object_in_a_wrapper_such_as_the_user_of_a_request() -> None:
    """``request.user`` is no user, but an object that stands for one."""

    trail = Trail()
    Thesis.objects.create(id=9, tenant="acme", owner=7)

    for model, key, column in ((Essay, 1, "title"), (Thesis, 9, "university")):
        mine: Any = SimpleLazyObject(partial(model.objects.get, pk=key))
        with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, mine):
            setattr(mine, column, "new")
            mine.save()
            mine.readers.add(1)
        assert trail.changed() == ("readers", column)
        assert model_resource(mine, ESSAYS).identifier == str(key)
        with pytest.raises(PermissionDenied), gate().writing(ask(), UPDATE, ESSAYS, mine):
            mine.owner = 8
            mine.save()
        assert stored(key)["owner"] == 7
    unsaved: Any = SimpleLazyObject(Essay)
    with (
        pytest.raises(ValueError, match="This Essay is not stored yet"),
        gate().writing(ask(), UPDATE, ESSAYS, unsaved),
    ):
        pytest.fail("the block ran")
    other: Any = SimpleLazyObject(Crew)
    with (
        pytest.raises(TypeError, match="Essay objects, not a Crew"),
        gate().writing(ask(), UPDATE, ESSAYS, other),
    ):
        pytest.fail("the block ran")


def test_new_objects_of_subclasses_and_proxies_are_decided() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)
    drafts = model_schema(
        Draft,
        kind="essay",
        attributes={"tenant_id": "tenant", "owner_id": "owner", "status": "status"},
        text={"owner_id"},
    )

    for schema in (ESSAYS, drafts):
        for model in (Essay, Thesis, Draft):
            with authorizer.writing(ask(), CREATE, schema):
                model.objects.create(tenant="acme", owner=7)
            with pytest.raises(PermissionDenied), authorizer.writing(ask(), CREATE, schema):
                model.objects.create(tenant="globex", owner=7)
    assert [line[3] for line in trail.lines()] == [None, "tenant"] * 6
    # An essay is no thesis. The schema of theses does not describe it, but its table.
    theses, there = model_schema(Thesis, kind="essay", attributes=["status"]), Essay.objects.count()
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        gate(ANYTHING, trail=trail).writing(ask(), CREATE, theses),
    ):
        Essay.objects.create(tenant="acme", owner=7)
    assert trail.lines()[-1] == (CREATE, None, "written", "access_gate.write")
    assert Essay.objects.count() == there


def test_the_object_that_is_named_can_be_saved_as_another_class() -> None:
    thesis = Thesis.objects.create(tenant="acme", owner=7, university="A")
    trail = Trail()

    with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, thesis):
        for model in (Essay, Draft):
            essay = model.objects.get(pk=thesis.pk)
            essay.title = model.__name__
            essay.save()

    assert trail.changed() == ("title",) and stored(thesis.pk)["title"] == "Draft"


def test_an_object_that_is_named_by_a_parent_class_can_be_saved_as_what_it_is() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)
    ours, theirs = (
        Dissertation.objects.create(tenant=tenant, owner=7) for tenant in ("acme", "globex")
    )

    # As an application does that loads an essay, and then the class that it really has.
    with authorizer.writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=ours.pk)):
        for model in (Dissertation, Thesis, Essay):
            found = model.objects.get(pk=ours.pk)
            found.title = model.__name__
            found.save()
    assert trail.changed() == ("title",) and stored(ours.pk)["title"] == "Essay"
    for model in (Dissertation, Thesis, Essay):
        with (
            pytest.raises(PermissionDenied, match="nobody decided"),
            authorizer.writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=ours.pk)),
        ):
            model.objects.get(pk=theirs.pk).save()
    assert len(trail.records) == 4


def test_an_object_becomes_one_of_a_subclass_in_a_block_inside() -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)
    authorizer = gate(trail=trail)
    theses = model_schema(
        Thesis,
        kind="essay",
        attributes={"tenant_id": "tenant", "owner_id": "owner", "status": "status"},
        text={"owner_id"},
    )
    values = {"tenant": "acme", "owner": 7, "university": "A"}

    # The one names the essay, and the other decides the new thesis.
    with (
        authorizer.writing(ask(), UPDATE, ESSAYS, essay),
        authorizer.writing(ask(), CREATE, theses),
    ):
        Thesis(essay_ptr=essay, title="one", **values).save()
    assert trail.lines() == [(CREATE, "1", "written", None), (UPDATE, "1", "written", None)]
    # Without the first nobody has decided that the essay may change.
    with (
        pytest.raises(PermissionDenied, match="nobody decided"),
        authorizer.writing(ask(), CREATE, theses),
    ):
        Thesis(essay_ptr=Essay.objects.get(pk=2), title="two", **values).save()
    assert stored(2)["owner"] == 8 and Thesis.objects.count() == 1


# -- Whoever may create nothing at all ------------------------------------------------


@pytest.mark.parametrize(
    ("subject", "policies", "policy"),
    [
        (Subject("7", attributes={"staff_id": "7"}), (TENANT, OWNER), "tenant"),
        (Subject("", authenticated=False), (AuthenticatedPolicy(name="user"),), "user"),
        (ANN, (RolePolicy({"editor"}, name="role"),), "role"),
        (ANN, (OWNER, SessionAssurancePolicy(name="session")), "session"),
        # No policy speaks for the action.
        (ANN, (AttributePolicy(OWNER.condition, name="o", actions={UPDATE}),), DEFAULT_DENY),
        # Nobody has that department, whatever the essay is and whatever it was.
        (
            ANN,
            (
                AttributePolicy(
                    AllOf(
                        SubjectAttribute("tenant_id").equals("initech"),
                        ActionAttribute("changed").subset_of(["title"]),
                    ),
                    name="rule",
                ),
            ),
            "rule",
        ),
        # Its own rule is known not to hold; what the other would say is not.
        (Subject("7", attributes={"staff_id": "7"}), (ANYTHING, TENANT), "tenant"),
    ],
)
def test_someone_who_may_create_nothing_is_refused_before_the_block(
    subject: Subject, policies: tuple[Any, ...], policy: str
) -> None:
    trail = Trail()

    with (
        CaptureQueriesContext(connection) as queries,
        pytest.raises(PermissionDenied) as refused,
        gate(*policies, trail=trail, subject=subject).writing(ask(), CREATE, ESSAYS),
    ):
        pytest.fail("the block ran")

    ((request, decision),) = trail.records
    assert refused.value.decision is decision and decision.policy == policy  # type: ignore[attr-defined]
    assert request.resource == Resource("essay") and request.subject is subject
    assert len(queries) == 0


@pytest.mark.parametrize(
    ("policies", "policy"),
    [
        ((AttributePolicy(ResourceAttribute("status").equals("open"), name="open"),), "open"),
        ((FunctionPolicy("own", lambda request: Decision.deny("No.", policy="own")),), "own"),
        # Such a rule can only be about an object that exists.
        ((AttributePolicy(ActionAttribute("previous.status").exists(), name="old"),), "old"),
        ((AttributePolicy(ActionAttribute("changed").contains("title"), name="new"),), "new"),
        ((AttributePolicy(ActionAttribute("previous").exists(), name="all"),), "all"),
    ],
)
def test_what_depends_on_the_object_is_decided_once_there_is_one(
    policies: tuple[Any, ...], policy: str
) -> None:
    trail, ran = Trail(), []

    with (
        pytest.raises(PermissionDenied),
        gate(*policies, trail=trail).writing(ask(), CREATE, ESSAYS),
    ):
        ran.append(Essay.objects.create(tenant="acme", owner=7))

    assert ran and [line[2:] for line in trail.lines()] == [("written", policy)]


def test_someone_who_has_not_signed_in_can_create_what_anyone_may() -> None:
    open_essays = AttributePolicy(
        ResourceAttribute("status").equals("open"), name="open", actions={CREATE}
    )
    authorizer = gate(open_essays, subject=Subject("", authenticated=False))

    with authorizer.writing(ask(), CREATE, ESSAYS):
        Essay.objects.create(tenant="acme", status="open")
    with pytest.raises(PermissionDenied), authorizer.writing(ask(), CREATE, ESSAYS):
        Essay.objects.create(tenant="acme", status="draft")

    assert Essay.objects.count() == 4


def test_a_strategy_of_ones_own_is_asked_about_what_is_stored() -> None:
    class AnyAllow:
        def combine(self, request: AuthorizationRequest, decisions: Any) -> Decision:
            allowed = [decision for decision in decisions if decision.allowed]
            return allowed[0] if allowed else Decision.deny("Nobody allows it.", policy="any")

    engine = AuthorizationEngine([RolePolicy({"x"}, name="role"), OWNER], strategy=AnyAllow())
    authorizer = DjangoAuthorizer(engine, subject_resolver=lambda request: ANN)

    with authorizer.writing(ask(), CREATE, ESSAYS):
        Essay.objects.create(tenant="acme", owner=7)

    assert Essay.objects.count() == 4


def test_a_policy_that_fails_is_ignored_early_only_if_it_is_later() -> None:
    trail = Trail()
    session = SessionAssurancePolicy(name="session")
    with pytest.MonkeyPatch.context() as patched:

        def fail(self: object, request: AuthorizationRequest) -> Decision:
            raise RuntimeError("broken")

        patched.setattr(SessionAssurancePolicy, "evaluate", fail)
        for mode, fine in ((ErrorMode.DENY, False), (ErrorMode.IGNORE, True)):
            engine = AuthorizationEngine([session, OWNER], audit_sink=trail, policy_error_mode=mode)
            authorizer = DjangoAuthorizer(engine, subject_resolver=lambda request: ANN)
            with (
                nullcontext() if fine else pytest.raises(PermissionDenied),
                authorizer.writing(ask(), CREATE, ESSAYS),
            ):
                Essay.objects.create(tenant="acme", owner=7)

    denied, allowed = (decision for _, decision in trail.records)
    assert denied.metadata["error_type"] == "RuntimeError"
    assert allowed.metadata["ignored_policy_errors"] == ("session",)


# -- What can go wrong ---------------------------------------------------------------


def test_a_request_whose_subject_cannot_be_resolved() -> None:
    trail = Trail()

    def broken(request: HttpRequest) -> Subject:
        raise LookupError("no directory")

    engine = AuthorizationEngine([TENANT, OWNER], audit_sink=trail)
    for instance in (None, Essay.objects.get(pk=1)):
        strict = DjangoAuthorizer(engine, subject_resolver=broken)
        with pytest.raises(LookupError), strict.writing(ask(), UPDATE, ESSAYS, instance):
            pytest.fail("the block ran")
        assert trail.records == []
        closed = DjangoAuthorizer(
            engine, subject_resolver=broken, resolver_error_mode=ErrorMode.DENY
        )
        with (
            pytest.raises(PermissionDenied) as refused,
            closed.writing(ask(), UPDATE, ESSAYS, instance),
        ):
            pytest.fail("the block ran")
        ((request, decision),) = trail.records
        assert decision.policy == "access_gate.resolver" and request.resource is None
        assert refused.value.decision is decision  # type: ignore[attr-defined]
        trail.records.clear()


def test_a_resource_that_cannot_be_made_of_an_object(monkeypatch: pytest.MonkeyPatch) -> None:
    schema = model_schema(
        Essay, kind="essay", attributes={"status": "status", "readers": "readers"}
    )
    Reader.objects.bulk_create([Reader(name=str(number)) for number in range(4)])
    monkeypatch.setattr("access_gate.adapters.django_orm.MAX_COLLECTION_ITEMS", 3)
    monkeypatch.setattr("access_gate.filtering.MAX_COLLECTION_ITEMS", 3)
    trail, essay = Trail(), Essay.objects.get(pk=1)

    def share(essay: Essay) -> None:
        essay.readers.set(Reader.objects.all())

    with pytest.raises(ValueError), gate(ANYTHING).writing(ask(), UPDATE, schema, essay):
        share(essay)
    closed = gate(ANYTHING, trail=trail, resolver_error_mode=ErrorMode.DENY)
    with pytest.raises(PermissionDenied), closed.writing(ask(), UPDATE, schema, essay):
        share(essay)
    assert not essay.readers.exists()
    share(essay)
    with pytest.raises(PermissionDenied), closed.writing(ask(), UPDATE, schema, essay):
        pytest.fail("the block ran")

    for request, decision in trail.records:
        assert (request.action, request.subject) == (UPDATE, ANN)
        assert decision.policy == "access_gate.resolver"
        assert decision.metadata["resolver"] == "resource_resolver"
    assert len(trail.records) == 2 and trail.inside == [False, False]


@pytest.mark.parametrize("mode", [ErrorMode.RAISE, ErrorMode.DENY, ErrorMode.IGNORE])
def test_a_write_that_cannot_be_audited(mode: ErrorMode) -> None:
    class Full:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            raise OSError("disk full")

    engine = AuthorizationEngine([TENANT, OWNER], audit_sink=Full(), audit_error_mode=mode)
    authorizer = DjangoAuthorizer(engine, subject_resolver=lambda request: ANN)
    essay, kept = Essay.objects.get(pk=1), mode is ErrorMode.IGNORE

    for instance in (essay, None):
        with (
            nullcontext()
            if kept
            else pytest.raises(OSError if mode is ErrorMode.RAISE else PermissionDenied) as failed,
            authorizer.writing(ask(), UPDATE, ESSAYS, instance),
        ):
            if instance is None:
                Essay.objects.create(tenant="acme", owner=7)
            else:
                saving(title="new")(essay)
        if mode is ErrorMode.DENY:
            assert failed.value.decision.policy == "access_gate.audit"

    assert stored()["title"] == ("new" if kept else "one")
    assert Essay.objects.count() == (4 if kept else 3)


def test_a_sink_that_writes_to_the_same_database() -> None:
    class Table:
        def record(self, request: AuthorizationRequest, decision: Decision) -> None:
            Event.objects.create(action=request.action, allowed=decision.allowed)

    engine = AuthorizationEngine([TENANT, OWNER], audit_sink=Table())
    authorizer = DjangoAuthorizer(engine, subject_resolver=lambda request: ANN)

    def events() -> list[tuple[str, bool]]:
        found = list(Event.objects.order_by("pk").values_list("action", "allowed"))
        Event.objects.all().delete()
        return found

    essay = Essay.objects.get(pk=1)
    with authorizer.writing(ask(), UPDATE, ESSAYS, essay):
        saving(title="new")(essay)
    assert events() == [(UPDATE, True)]
    # The refused change is undone, and that it was refused is not.
    with pytest.raises(PermissionDenied), authorizer.writing(ask(), UPDATE, ESSAYS, essay):
        saving(tenant="globex")(essay)
    assert events() == [(UPDATE, False)] and stored()["tenant"] == "acme"
    with (
        pytest.raises(PermissionDenied),
        authorizer.writing(ask(), UPDATE, ESSAYS, Essay.objects.get(pk=2)),
    ):
        pytest.fail("the block ran")
    assert events() == [(UPDATE, False)]


class Auditing(Trail):
    """A sink that does something in the transaction for each write that is allowed."""

    def __init__(self, act: Callable[[], object], times: int = 1) -> None:
        super().__init__()
        self.act, self.left = act, times

    def record(self, request: AuthorizationRequest, decision: Decision) -> None:
        super().record(request, decision)
        if decision.allowed and self.left:
            self.left -= 1
            self.act()


def undo() -> None:
    with suppress(LookupError), transaction.atomic():
        Essay.objects.filter(pk=1).update(tenant="globex")
        raise LookupError


# What a sink does to essay 1, whose status is changed, or to others: the names that a second
# decision is told, if it takes one, and the policy that refuses it.
AUDITS: dict[str, tuple[Callable[[], object], tuple[str, ...] | None, str | None]] = {
    "stores its event": (
        lambda: Event.objects.create(action="x", allowed=True),
        None,
        None,
    ),
    "changes nothing": (lambda: Essay.objects.filter(pk=1).update(owner=7), None, None),
    "undoes it": (undo, None, None),
    "sets a field": (
        lambda: Essay.objects.filter(pk=1).update(title="late"),
        ("status", "title"),
        None,
    ),
    "adds a link": (
        lambda: Essay.objects.get(pk=1).readers.add(2),
        ("readers", "status"),
        None,
    ),
    "adds a row that links": (
        lambda: Review.objects.create(essay_id=1, reader_id=2),
        ("judges", "status"),
        None,
    ),
    "moves it": (
        lambda: Essay.objects.filter(pk=1).update(tenant="globex"),
        ("status", "tenant_id"),
        "tenant",
    ),
    "saves it for someone else": (
        lambda: saving(owner=8)(Essay.objects.get(pk=1)),
        ("owner_id", "status"),
        "owner",
    ),
    "changes another": (
        lambda: Essay.objects.filter(pk=2).update(title="late"),
        None,
        "access_gate.write",
    ),
    "changes what a subclass adds to another": (
        lambda: Thesis.objects.filter(pk=9).update(university="late"),
        None,
        "access_gate.write",
    ),
    "creates another": (
        lambda: Essay.objects.create(tenant="acme", owner=7),
        None,
        "access_gate.write",
    ),
    "deletes it": (lambda: Essay.objects.get(pk=1).delete(), None, "access_gate.write"),
}


@pytest.mark.parametrize(("act", "changed", "policy"), AUDITS.values(), ids=AUDITS)
def test_what_a_sink_stores_after_the_decision_is_decided_too(
    act: Callable[[], object], changed: tuple[str, ...] | None, policy: str | None
) -> None:
    Thesis(id=9, tenant="acme", owner=7).save()
    trail, essay = Auditing(act), Essay.objects.get(pk=1)

    with (
        nullcontext() if policy is None else pytest.raises(PermissionDenied) as refused,
        gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        saving(status="final")(essay)

    # The first decision allowed the write, and was on another one.
    assert trail.records[0][1].allowed and trail.inside[0]
    assert trail.records[0][0].action_attributes["changed"] == ("status",)
    if changed is not None:
        assert len(trail.records) == 2 and trail.changed() == changed
    if policy is None:
        assert len(trail.records) == (1 if changed is None else 2)
        assert stored()["status"] == "final"
    else:
        assert len(trail.records) == 2 and trail.inside[1] is False
        assert refused.value.decision == trail.records[1][1]
        assert refused.value.decision.policy == policy
        assert stored() == {"tenant": "acme", "owner": 7, "status": "draft", "title": "one"}
        assert Essay.objects.count() == 4 and not Essay.objects.filter(title="late").exists()
        assert Thesis.objects.get(pk=9).university == ""


def test_what_a_sink_stores_after_the_decision_on_a_new_object() -> None:
    schema = model_schema(
        Essay, kind="essay", attributes={"tenant_id": "tenant", "reader_ids": "readers"}
    )

    def write(act: Callable[[Essay], object]) -> Trail:
        trail = Auditing(lambda: act(Essay.objects.get(title="new")))
        with gate(TENANT, ANYTHING, trail=trail).writing(ask(), CREATE, schema):
            Essay.objects.create(tenant="acme", title="new")
        return trail

    assert len(write(lambda essay: Event.objects.create(action="x", allowed=True)).records) == 1
    Essay.objects.filter(title="new").delete()
    # It is no attribute, so there is nothing that the policies could tell apart.
    assert len(write(lambda essay: Essay.objects.filter(pk=essay.pk).update(owner=8)).records) == 1
    Essay.objects.filter(title="new").delete()
    # The rows of another table, which the resource is read from.
    trail = write(lambda essay: essay.readers.add(1))
    assert [request.resource.attributes["reader_ids"] for request, _ in trail.records] == [(), (1,)]
    Essay.objects.filter(title="new").delete()
    # One that it creates is decided as well.
    trail = write(lambda essay: Essay.objects.create(tenant="acme"))
    assert len({request.resource.identifier for request, _ in trail.records}) == 2
    Essay.objects.filter(title="new").delete()
    for act in (
        lambda essay: Essay.objects.filter(pk=essay.pk).update(tenant="globex"),
        lambda essay: Essay.objects.create(tenant="globex"),
    ):
        before = Essay.objects.count()
        with pytest.raises(PermissionDenied) as refused:
            write(act)
        assert refused.value.decision.policy == "tenant" and Essay.objects.count() == before


def test_what_a_sink_leaves_of_an_object_that_is_deleted() -> None:
    def write(act: Callable[[], object]) -> Trail:
        trail, essay = Auditing(act), Essay.objects.get(pk=1)
        with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay, deletes=True):
            essay.delete()
        return trail

    # It stores it again, for someone else.
    with pytest.raises(PermissionDenied) as refused:
        write(lambda: Essay(id=1, tenant="acme", owner=8).save(force_insert=True))
    assert refused.value.decision.policy == "owner" and stored()["owner"] == 7
    trail = write(lambda: Essay(id=1, tenant="acme", owner=7, title="again").save())
    assert [one.action_attributes.get("changed") for one, _ in trail.records] == [(), ("title",)]
    assert stored()["title"] == "again"
    trail = write(lambda: Event.objects.create(action="x", allowed=True))
    assert len(trail.records) == 1 and not Essay.objects.filter(pk=1).exists()


def test_what_a_policy_stores_while_it_decides() -> None:
    def notes(request: AuthorizationRequest) -> Decision:
        if request.action_attributes["changed"]:
            Essay.objects.filter(pk=1).update(title="seen")
        return Decision.allow("Fine.")

    trail, essay = Trail(), Essay.objects.get(pk=1)
    with gate(FunctionPolicy("notes", notes), trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
        saving(status="final")(essay)

    told = [request.action_attributes["changed"] for request, _ in trail.records]
    assert told == [("status",), ("status", "title")] and stored()["title"] == "seen"


def test_a_sink_that_changes_the_object_with_each_decision() -> None:
    owners, essay = count(100), Essay.objects.get(pk=1)
    trail = Auditing(lambda: Essay.objects.filter(pk=1).update(owner=next(owners)), 1_000)

    with (
        pytest.raises(RuntimeError, match="changes with each decision on it"),
        gate(ANYTHING, trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
    ):
        saving(title="new")(essay)

    assert len(trail.records) == 20
    assert stored() == {"tenant": "acme", "owner": 7, "status": "draft", "title": "one"}


def test_what_a_sink_does_to_the_object_of_a_block_around_it() -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)
    inside = Auditing(lambda: Essay.objects.filter(pk=1).update(title="late"))
    readers = model_schema(Reader, kind="reader", attributes={"name": "name"})

    with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
        reader = Reader.objects.get(pk=1)
        with gate(ANYTHING, trail=inside).writing(ask(), UPDATE, readers, reader):
            reader.name = "new"
            reader.save()

    # It has nothing to do with the object that is decided there.
    assert len(inside.records) == 1
    assert trail.changed() == ("title",) and len(trail.records) == 1


def test_a_sink_that_stores_its_events_costs_the_block_nothing_more() -> None:
    def statements(trail: Trail) -> list[str]:
        essay = Essay.objects.get(pk=1)
        with CaptureQueriesContext(connection) as sent:
            with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
                saving(title="new")(essay)
        return [query["sql"] for query in sent if "event" not in query["sql"]]

    stores = Auditing(lambda: Event.objects.create(action="x", allowed=True))
    assert len(statements(stores)) == len(statements(Trail())) and Event.objects.count() == 1


def test_what_waits_for_the_commit_happens_only_if_the_write_is_allowed() -> None:
    authorizer, sent = gate(), []

    for tenant in ("acme", "globex"):
        with (
            pytest.raises(PermissionDenied) if tenant == "globex" else nullcontext(),
            authorizer.writing(ask(), CREATE, ESSAYS),
        ):
            Essay.objects.create(tenant=tenant, owner=7)
            transaction.on_commit(lambda tenant=tenant: sent.append(tenant))

    assert sent == ["acme"]


def test_a_refusal_undoes_only_the_block_in_a_transaction_that_goes_on() -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)

    with transaction.atomic():
        Crew.objects.create(name="green")
        with (
            pytest.raises(PermissionDenied),
            gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay),
        ):
            saving(owner=8)(essay)
        Crew.objects.create(name="grey")

    assert Crew.objects.count() == 4 and stored()["owner"] == 7
    assert trail.inside == [True]


def test_an_object_that_is_gone_or_was_never_stored() -> None:
    authorizer, gone = gate(), Essay.objects.get(pk=1)
    Essay.objects.filter(pk=1).delete()

    with (
        pytest.raises(Http404, match="No Essay matches the given query"),
        authorizer.writing(ask(), UPDATE, ESSAYS, gone),
    ):
        pytest.fail("the block ran")
    gone.delete()
    for unsaved in (Essay(tenant="acme", owner=7), Essay(id=5, tenant="acme"), gone):
        with (
            pytest.raises(ValueError, match="Essay is not stored yet. Name no object"),
            authorizer.writing(ask(), UPDATE, ESSAYS, unsaved),
        ):
            pytest.fail("the block ran")


def test_arguments_that_cannot_be_right() -> None:
    authorizer, essay = gate(), Essay.objects.get(pk=1)
    neutral: Any = ResourceSchema("essay", {})
    unknown: Any = ModelSchema("essay", {})

    for schema in (neutral, unknown, None):
        with (
            pytest.raises(TypeError, match="requires a schema that model_schema"),
            authorizer.writing(ask(), UPDATE, schema, essay),
        ):
            pytest.fail("the block ran")
    crew = Crew.objects.get(pk=1)
    for other in (crew, "1", 1):
        with (
            pytest.raises(TypeError, match=f"objects, not a {type(other).__name__}"),
            authorizer.writing(ask(), UPDATE, ESSAYS, other),  # type: ignore[call-overload]
        ):
            pytest.fail("the block ran")
    for reserved in ("changed", "previous"):
        own = gate(action_attributes_resolver=lambda request, action, name=reserved: {name: 1})
        for instance in (essay, None):
            with (
                pytest.raises(ValueError, match=f"action_attributes has '{reserved}'"),
                own.writing(ask(), UPDATE, ESSAYS, instance),
            ):
                pytest.fail("the block ran")


# -- One release of the policies --------------------------------------------------------


def test_the_release_that_was_serving_decides_all_of_a_write() -> None:
    asked: list[tuple[int, object]] = []

    class Reloading:
        """What a managed policy set is to an adapter: each decision may be a new release."""

        def __init__(self) -> None:
            self.release = 0

        def _deciding(self) -> tuple[AuthorizationEngine, Decision | None]:
            self.release += 1
            number = self.release

            def note(request: AuthorizationRequest) -> Decision:
                asked.append((number, request.action_attributes.get("changed")))
                return Decision.allow("Fine.")

            return AuthorizationEngine([FunctionPolicy("note", note)]), None

    engine: Any = Reloading()
    authorizer = DjangoAuthorizer(engine, subject_resolver=lambda request: ANN)
    essay = Essay.objects.get(pk=1)

    for title in ("new", "newer"):
        with authorizer.writing(ask(), UPDATE, ESSAYS, essay):
            saving(title=title)(essay)
    with authorizer.writing(ask(), CREATE, ESSAYS):
        for _ in range(2):
            Essay.objects.create(tenant="acme")

    assert asked == [
        (1, ()),
        (1, ("title",)),
        (2, ()),
        (2, ("title",)),
        (3, None),
        (3, None),
    ]


def test_a_policy_set_that_may_not_be_served_denies_before_the_block() -> None:
    trail = Trail()
    engine = AuthorizationEngine([ANYTHING], audit_sink=trail, policy_set_id="set-1")

    class Expired:
        def _deciding(self) -> tuple[AuthorizationEngine, Decision | None]:
            return engine, Decision.deny("The policy set has expired.", policy="source")

    expired: Any = Expired()
    authorizer = DjangoAuthorizer(expired, subject_resolver=lambda request: ANN)
    for instance in (Essay.objects.get(pk=1), None):
        with (
            pytest.raises(PermissionDenied, match="expired"),
            authorizer.writing(ask(), UPDATE, ESSAYS, instance),
        ):
            pytest.fail("the block ran")

    for request, decision in trail.records:
        assert request.resource == Resource("essay") and decision.policy == "source"
        assert decision.metadata["policy_set_id"] == "set-1"
    assert len(trail.records) == 2


def test_a_shadow_engine_sees_each_state_once() -> None:
    candidate = AuthorizationEngine([TENANT])
    engine = ShadowAuthorizationEngine([ANYTHING], candidate=candidate)
    authorizer = DjangoAuthorizer(engine, subject_resolver=lambda request: ANN)
    essay = Essay.objects.get(pk=1)

    with authorizer.writing(ask(), UPDATE, ESSAYS, essay):
        saving(title="new")(essay)
    with authorizer.writing(ask(), CREATE, ESSAYS):
        Essay.objects.create(tenant="acme")

    assert engine.summary()["decided"] == 3


# -- Several databases --------------------------------------------------------------------


def test_the_database_that_the_object_is_in() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)
    Essay(id=1, tenant="acme", owner=7, title="elsewhere").save(using="other")
    there = Essay.objects.using("other").get(pk=1)

    with authorizer.writing(ask(), UPDATE, ESSAYS, there):
        saving(title="new")(there)
        assert connections["other"].in_atomic_block and not connection.in_atomic_block
    with pytest.raises(PermissionDenied), authorizer.writing(ask(), UPDATE, ESSAYS, there):
        saving(owner=8)(there)
    assert (stored()["title"], Essay.objects.using("other").get(pk=1).title) == ("one", "new")
    assert Essay.objects.using("other").get(pk=1).owner == 7

    # Named for an object that the routers would put elsewhere, or for a new one.
    here = Essay.objects.get(pk=1)
    with authorizer.writing(ask(), UPDATE, ESSAYS, here, using="other"):
        here.title = "copied"
        here.save(using="other")
    with authorizer.writing(ask(), CREATE, ESSAYS, using="other"):
        Essay.objects.using("other").create(tenant="acme", owner=7)
    assert Essay.objects.using("other").count() == 2 and Essay.objects.count() == 3
    assert stored()["title"] == "one"


def test_nothing_is_stored_in_a_database_without_the_transaction() -> None:
    authorizer, essay = gate(), Essay.objects.get(pk=1)

    for instance in (essay, None):
        with (
            pytest.raises(RuntimeError, match="saved to the database 'other'.*is on 'default'"),
            authorizer.writing(ask(), UPDATE, ESSAYS, instance),
        ):
            Essay(tenant="globex", owner=8).save(using="other")
    # An object of another model is not what the write is about.
    with authorizer.writing(ask(), UPDATE, ESSAYS, essay):
        Crew(name="green").save(using="other")
    assert Crew.objects.using("other").count() == 1
    # One for each of them, then.
    with (
        authorizer.writing(ask(), CREATE, ESSAYS),
        authorizer.writing(ask(), CREATE, ESSAYS, using="other"),
    ):
        for database in ("default", "other"):
            Essay(tenant="acme", owner=7).save(using=database)

    assert Essay.objects.using("other").count() == 1 and Essay.objects.count() == 4


def test_what_a_block_knows_is_of_its_own_database() -> None:
    """The object with the same key in another database is another one."""

    authorizer = gate()
    Essay(id=3, tenant="acme", owner=7).save(using="other")
    there = Essay.objects.using("other").get(pk=3)

    with (
        pytest.raises(PermissionDenied),
        authorizer.writing(ask(), UPDATE, ESSAYS, there),
        authorizer.writing(ask(), CREATE, ESSAYS, using="default"),
    ):
        Essay.objects.create(tenant="acme", owner=7)
        Essay(id=3, tenant="acme", owner=7, title="mine").save()
    # The block inside is about another database, so that around it looks.
    with (
        pytest.raises(PermissionDenied),
        authorizer.writing(ask(), CREATE, ESSAYS),
        authorizer.writing(ask(), CREATE, ESSAYS, using="other"),
    ):
        Essay.objects.using("other").create(tenant="acme", owner=7)
        Thesis(essay_ptr_id=3, tenant="acme", owner=7).save(using="default")

    assert stored(3) == {"tenant": "globex", "owner": 7, "status": "draft", "title": "three"}
    assert Essay.objects.count() == 3 and Essay.objects.using("other").count() == 2


class Replicas:
    """Reads go to a replica that is late, and writes to the primary."""

    def db_for_read(self, model: type[models.Model], **hints: object) -> str:
        return "other"

    def db_for_write(self, model: type[models.Model], **hints: object) -> str:
        return "default"

    def allow_relation(self, one: object, other: object, **hints: object) -> bool:
        return True


def test_a_replica_does_not_say_what_was_just_stored() -> None:
    schema = model_schema(
        Essay,
        kind="essay",
        attributes={"tenant_id": "tenant", "crew": "crew__name", "readers": "readers__name"},
    )
    trail = Trail()
    red = AttributePolicy(ResourceAttribute("crew").equals("red"), name="red")
    authorizer = gate(red, trail=trail)
    Essay.objects.filter(pk=1).update(crew=1)
    Essay(id=1, tenant="acme", owner=7, title="late").save(using="other")

    with override_settings(DATABASE_ROUTERS=[Replicas()]):
        essay = Essay.objects.get(pk=1)
        assert (essay.title, essay._state.db) == ("late", "other")
        with authorizer.writing(ask(), UPDATE, schema, essay):
            essay.crew = Crew.objects.using("default").create(name="red")
            essay.save()
            essay.readers.add(1)
        with pytest.raises(PermissionDenied), authorizer.writing(ask(), UPDATE, schema, essay):
            essay.crew = Crew.objects.using("default").create(name="blue")
            essay.save()

    assert [line[3] for line in trail.lines()] == [None, "red"]
    resources = [request.resource for request, _ in trail.records]
    assert [resource and resource.attributes for resource in resources] == [
        {"tenant_id": "acme", "crew": "red", "readers": ("ann",)},
        {"tenant_id": "acme", "crew": "blue", "readers": ("ann",)},
    ]


# -- What it costs, and where it goes ---------------------------------------------------


@pytest.mark.parametrize("deletes", [False, True])
def test_the_row_is_locked_before_it_is_decided(deletes: bool) -> None:
    essay = Essay.objects.get(pk=1)

    with (
        CaptureQueriesContext(connection) as queries,
        gate().writing(ask(), UPDATE, ESSAYS, essay, deletes=deletes),
    ):
        saving(title="new")(essay)

    statements = [query["sql"] for query in queries]
    reads = [sql for sql in statements if sql.startswith("SELECT")]
    # One query for each state, and nothing for the attributes of the row itself.
    assert len(reads) == 2
    if connection.features.has_select_for_update:
        # PostgreSQL has a lock that lets others store what refers to the row.
        lighter = connection.features.has_select_for_no_key_update and not deletes
        lock = "FOR NO KEY UPDATE" if lighter else "FOR UPDATE"
        assert all(lock in sql for sql in reads)
    assert sum(sql.startswith("UPDATE") for sql in statements) == 1


def test_whose_a_row_is_that_the_block_knows_is_not_asked_again() -> None:
    thesis = Thesis.objects.create(tenant="acme", owner=7)

    with (
        CaptureQueriesContext(connection) as queries,
        gate().writing(ask(), UPDATE, ESSAYS, thesis),
    ):
        saving(title="new")(thesis)

    assert sum(query["sql"].startswith("SELECT") for query in queries) == 2


@pytest.fixture
def someone_else() -> Iterator[Callable[[Callable[[], object]], Future[object]]]:
    """Runs something at the same time, over a connection of its own."""

    if not connection.features.has_select_for_update:
        pytest.skip("this database locks no rows")

    def run(work: Callable[[], object]) -> object:
        try:
            return work()
        finally:
            connection.close()

    with ThreadPoolExecutor(1) as pool:
        yield lambda work: pool.submit(run, work)


def waits(future: Future[object]) -> bool:
    return bool(wait([future], timeout=0.7).not_done)


def test_a_write_waits_for_that_of_someone_else_and_is_decided_on_what_it_left(
    someone_else: Any,
) -> None:
    trail = Trail()

    def write() -> None:
        essay = Essay.objects.get(pk=1)
        assert essay.owner == 7
        with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
            saving(title="mine")(essay)

    with transaction.atomic():
        Essay.objects.filter(pk=1).update(owner=8)
        # To everyone else it is still the essay of 7.
        future = someone_else(write)
        assert waits(future)

    assert isinstance(future.exception(timeout=10), PermissionDenied)
    assert stored() == {"tenant": "acme", "owner": 8, "status": "draft", "title": "one"}
    assert trail.lines() == [(UPDATE, "1", "stored", "owner")]


def test_nobody_changes_the_object_between_the_decision_and_the_commit(
    someone_else: Any,
) -> None:
    trail, essay = Trail(), Essay.objects.get(pk=1)

    with gate(trail=trail).writing(ask(), UPDATE, ESSAYS, essay):
        future = someone_else(lambda: Essay.objects.filter(pk=1).update(tenant="globex"))
        assert waits(future)
        saving(title="new")(essay)

    assert future.result(timeout=10) == 1
    assert (stored()["tenant"], stored()["title"]) == ("globex", "new")
    assert trail.lines() == [(UPDATE, "1", "written", None)]


def test_saving_outside_of_a_block_is_nobodys_business() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)

    essay = Essay.objects.create(tenant="globex", owner=8)
    essay.readers.add(1)
    with authorizer.writing(ask(), CREATE, ESSAYS):
        Essay.objects.create(tenant="acme", owner=7)
    essay.save()
    essay.readers.clear()

    assert len(trail.records) == 1


def test_the_generic_views_of_django() -> None:
    authorizer = gate()

    class Change(UpdateView):  # type: ignore[type-arg]
        model, fields, success_url = Essay, ["title", "tenant"], "/done/"

        def form_valid(self, form: Any) -> HttpResponse:
            with authorizer.writing(self.request, UPDATE, ESSAYS, self.object):
                return super().form_valid(form)

    class New(CreateView):  # type: ignore[type-arg]
        model, fields, success_url = Essay, ["title", "tenant"], "/done/"

        def form_valid(self, form: Any) -> HttpResponse:
            form.instance.owner = 7
            with authorizer.writing(self.request, CREATE, ESSAYS):
                return super().form_valid(form)

    def post(view: Any, **data: str) -> int:
        key = {"pk": 1} if view is Change else {}
        return int(view.as_view()(RequestFactory().post("/", data), **key).status_code)

    assert post(Change, title="new", tenant="acme") == 302 and stored()["title"] == "new"
    assert post(New, title="four", tenant="acme") == 302 and Essay.objects.count() == 4
    for view in (Change, New):
        with pytest.raises(PermissionDenied):
            post(view, title="moved", tenant="globex")
    assert stored()["title"] == "new" and Essay.objects.count() == 4


# -- check_write() ----------------------------------------------------------------------


def test_both_states_that_a_view_has_itself() -> None:
    trail = Trail()
    authorizer = gate(trail=trail)
    mine = Resource("essay", "1", {"tenant_id": "acme", "owner_id": "7"})
    given = Resource("essay", "1", {"tenant_id": "acme", "owner_id": "8"})
    foreign = Resource("essay", "3", {"tenant_id": "globex", "owner_id": "7"})

    assert authorizer.check_write(ask(), UPDATE, before=mine, after=mine, changed=["title"]).allowed
    assert trail.changed() == ("title",)
    assert not authorizer.check_write(ask(), UPDATE, before=mine, after=given).allowed
    assert trail.changed() == ("owner_id",)
    assert not authorizer.check_write(ask(), UPDATE, before=foreign, after=mine).allowed
    assert authorizer.check_write(ask(), CREATE, before=None, after=mine).allowed
    assert not authorizer.check_write(ask(), CREATE, before=None, after=foreign).allowed

    assert trail.lines() == [
        (UPDATE, "1", "written", None),
        (UPDATE, "1", "written", "owner"),
        (UPDATE, "3", "stored", "tenant"),
        (CREATE, "1", "written", None),
        (CREATE, "3", "written", "tenant"),
    ]
    with pytest.raises(TypeError, match="after must be the Resource"):
        authorizer.check_write(ask(), UPDATE, before=mine, after=None)  # type: ignore[arg-type]


def test_a_write_whose_subject_cannot_be_resolved_is_denied_on_the_first_state() -> None:
    trail = Trail()

    def broken(request: HttpRequest) -> Subject:
        raise LookupError("no directory")

    authorizer = DjangoAuthorizer(
        AuthorizationEngine([ANYTHING], audit_sink=trail),
        subject_resolver=broken,
        resolver_error_mode=ErrorMode.DENY,
    )
    one, two = Resource("essay", "1"), Resource("essay", "2")

    assert not authorizer.check_write(ask(), UPDATE, before=one, after=two).allowed
    assert not authorizer.check_write(ask(), CREATE, before=None, after=two).allowed

    assert [request.resource for request, _ in trail.records] == [one, two]
    assert {decision.policy for _, decision in trail.records} == {"access_gate.resolver"}

"""Attributes that are in other rows: paths in Django, related() in SQLAlchemy."""

from __future__ import annotations

import importlib.util
import re
import uuid
from collections.abc import Iterator
from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest

pytest.importorskip("django")
sa = pytest.importorskip("sqlalchemy")

from django.apps import apps  # noqa: E402
from django.core.exceptions import FieldError  # noqa: E402
from django.db import connection, connections, models, transaction  # noqa: E402
from django.db.models import Count, F, Q, Value  # noqa: E402
from django.db.models.functions import Now  # noqa: E402
from django.utils import timezone  # noqa: E402
from sqlalchemy.dialects import postgresql  # noqa: E402
from sqlalchemy.orm import (  # noqa: E402
    Session,
    aliased,
    column_property,
    declarative_base,
    joinedload,
    relationship,
)

from access_gate import (  # noqa: E402
    AttributePolicy,
    AuthorizationEngine,
    FieldType,
    FilterNotSupported,
    Not,
    Resource,
    ResourceAttribute,
    ResourceField,
    ResourceFilter,
    ResourceSchema,
    Subject,
)
from access_gate.adapters import sqlalchemy as sqlalchemy_adapter  # noqa: E402
from access_gate.adapters.django_orm import (  # noqa: E402
    ModelSchema,
    filter_queryset,
    model_resource,
    model_schema,
    related,
    to_q,
)
from access_gate.adapters.sqlalchemy import (  # noqa: E402
    columns_schema,
    filter_select,
    where_clause,
)
from access_gate.filtering import FieldTest  # noqa: E402

READ = "document:read"
R = ResourceAttribute
ANN = Subject("1")


def engine_for(*conditions: Any) -> AuthorizationEngine:
    return AuthorizationEngine(
        [
            AttributePolicy(condition, name=f"rule-{number}")
            for number, condition in enumerate(conditions)
        ]
    )


# == Django ==================================================================


class Published(models.Manager["Paper"]):
    """A default manager that hides rows, as many projects have."""

    def get_queryset(self) -> models.QuerySet[Paper]:
        return super().get_queryset().filter(hidden=False)


class Person(models.Model):
    code = models.CharField(max_length=20, unique=True)
    friends = models.ManyToManyField("self")

    class Meta:
        app_label = "filtering_tests"


class Folder(models.Model):
    tenant = models.CharField(max_length=20, null=True)
    parent = models.ForeignKey("self", null=True, on_delete=models.CASCADE, related_name="children")
    members = models.ManyToManyField(Person, related_name="folders")

    class Meta:
        app_label = "filtering_tests"


class Paper(models.Model):
    title = models.CharField(max_length=20)
    hidden = models.BooleanField(default=False)
    folder = models.ForeignKey(Folder, null=True, on_delete=models.CASCADE)
    # A foreign key to another column than the primary key.
    author = models.ForeignKey(
        Person, null=True, to_field="code", on_delete=models.CASCADE, related_name="papers"
    )
    readers = models.ManyToManyField(Person, related_name="readable", through="Grant")
    cited = models.ManyToManyField("self", symmetrical=False, related_name="cited_by")

    objects = Published()

    class Meta:
        app_label = "filtering_tests"
        ordering = ["-title"]


class Grant(models.Model):
    paper = models.ForeignKey(Paper, on_delete=models.CASCADE, related_name="grants")
    person = models.ForeignKey(Person, on_delete=models.CASCADE)
    given_by = models.ForeignKey(Person, null=True, on_delete=models.CASCADE, related_name="+")
    note = models.CharField(max_length=20, null=True)
    until = models.DateTimeField(null=True)

    objects = Published()  # would fail on every query: it has no such column

    class Meta:
        app_label = "filtering_tests"


Paper._meta.get_field("readers").remote_field.through_fields = ("paper", "person")


class Receipt(models.Model):
    paper = models.OneToOneField(Paper, on_delete=models.CASCADE, related_name="receipt")
    number = models.UUIDField(null=True)

    class Meta:
        app_label = "filtering_tests"


class Report(Paper):
    year = models.IntegerField()

    class Meta:
        app_label = "filtering_tests"


class SignedReport(Report):
    class Meta:
        app_label = "filtering_tests"
        proxy = True


class Archive(models.Model):
    """What its base manager hides is there all the same."""

    tenant = models.CharField(max_length=20)
    hidden = models.BooleanField(default=False)

    objects = Published()

    class Meta:
        app_label = "filtering_tests"
        base_manager_name = "objects"


class Box(models.Model):
    archive = models.ForeignKey(Archive, null=True, on_delete=models.CASCADE)

    class Meta:
        app_label = "filtering_tests"


class Seal(models.Model):
    box = models.OneToOneField(Box, on_delete=models.CASCADE, related_name="seal")
    code = models.CharField(max_length=20)
    hidden = models.BooleanField(default=False)

    objects = Published()

    class Meta:
        app_label = "filtering_tests"
        base_manager_name = "objects"


MODELS = (Person, Folder, Paper, Grant, Receipt, Report, Archive, Box, Seal)
PAPERS = model_schema(
    Paper,
    kind="paper",
    attributes={
        "title": "title",
        "author": "author",
        "author_id": "author__pk",
        "tenant": "folder__tenant",
        "parent_tenant": "folder__parent__tenant",
        "receipt": "receipt__number",
        "receipt_id": "receipt",
        "readers": "readers",
        "reader_codes": "readers__code",
        "friends_of_readers": "readers__friends__code",
        "notes": "grants__note",
        "given_by": "grants__given_by",
        "members": "folder__members",
        "sibling_titles": "folder__paper__title",
        "folders_below": "folder__children",
        "authors_other_papers": "author__papers__title",
        "cited": "cited__title",
        "cited_by": "cited_by__title",
    },
    identifier="pk",
    text=["author_id", "receipt", "receipt_id", "readers", "given_by", "members", "folders_below"],
)


@pytest.fixture(scope="module")
def papers(request: pytest.FixtureRequest) -> Iterator[None]:
    blocked = request.config.pluginmanager.hasplugin("django")
    with request.getfixturevalue("django_db_blocker").unblock() if blocked else nullcontext():
        with connection.schema_editor() as editor:
            for model in MODELS:
                editor.create_model(model)
        fill()
        yield
        with connection.schema_editor() as editor:
            for model in reversed(MODELS):
                editor.delete_model(model)


def fill() -> None:
    ann, bob, cat = (Person.objects.create(code=code) for code in ("ann", "bob", "cat"))
    ann.friends.add(bob)
    top = Folder.objects.create(tenant="acme")
    top.members.add(ann, bob)
    below = Folder.objects.create(tenant=None, parent=top)
    empty = Folder.objects.create(tenant="other")

    def paper(title: str, readers: Any = (), model: Any = Paper, **fields: Any) -> Any:
        made = model(title=title, **fields)
        made.save()
        for person, note, *until in readers:
            Grant(
                paper=made, person=person, given_by=ann, note=note, until=(until or [None])[0]
            ).save()
        return made

    now = timezone.now()
    past, future = now - timedelta(hours=1), now + timedelta(hours=1)
    one = paper("one", [(ann, "x", future), (bob, None, past)], author=ann, folder=top)
    two = paper("two", [(cat, None)], author=ann, folder=below)
    three = paper("three", author=bob, folder=empty)
    paper("four")
    five = paper("five", [(ann, "y")], hidden=True, folder=top, author=cat)
    six = paper("six", [(bob, "x"), (cat, "z")], model=Report, year=2026, folder=top)
    Receipt.objects.create(paper=one, number=uuid.UUID(int=1))
    Receipt.objects.create(paper=two)
    one.cited.add(two, three)
    three.cited.add(five, six)


NOW = Q(until__isnull=True) | Q(until__gt=Now())
SOME = model_schema(
    Paper,
    kind="paper",
    attributes={
        # About the rows of the first relation to many: the grants, the people.
        "readers": related("grants__person", NOW),
        "friends": related("grants__person__friends__code", NOW & Q(note="x")),
        "anns": related("readers__code", Q(code="ann") | Q(friends__code="ann")),
        "co_members": related("folder__members__code", ~Q(code="ann")),
        "cited_by": related("cited_by", Q(hidden=False, folder__tenant="acme")),
        "all_readers": related("readers", Q()),
    },
    text=["readers", "cited_by", "all_readers"],
)


def visible(condition: Any, schema: ModelSchema = PAPERS, queryset: Any = None) -> set[str]:
    """The titles a rule selects, after a check of each object against the engine."""

    engine = engine_for(condition)
    rows = engine.resource_filter(ANN, READ, schema)
    everything = Paper._base_manager.all() if queryset is None else queryset
    found = {paper.title for paper in filter_queryset(everything, rows)}
    for paper in everything:
        resource = model_resource(paper, schema)
        assert engine.authorize(ANN, READ, resource).allowed is (paper.title in found)
        assert rows.matches(resource) is (paper.title in found)
    return found


def test_the_schema_of_paths() -> None:
    text, key = FieldType.STRING, FieldType.INTEGER_TEXT
    assert isinstance(PAPERS, ResourceSchema) and PAPERS.model is Paper
    assert dict(PAPERS.attributes) == {
        "title": ResourceField("title", text, nullable=False),
        # By the column of the foreign key, here the text of another column.
        "author": ResourceField("author_id", text),
        "author_id": ResourceField("author__id", key),
        "tenant": ResourceField("folder__tenant", text),
        "parent_tenant": ResourceField("folder__parent__tenant", text),
        "receipt": ResourceField("receipt__number", FieldType.UUID_TEXT),
        "receipt_id": ResourceField("receipt__pk", key),
        "readers": ResourceField("readers__pk", key, nullable=False, many=True),
        "reader_codes": ResourceField("readers__code", text, nullable=False, many=True),
        "friends_of_readers": ResourceField(
            "readers__friends__code", text, nullable=False, many=True
        ),
        "notes": ResourceField("grants__note", text, nullable=False, many=True),
        "given_by": ResourceField("grants__given_by_id", key, nullable=False, many=True),
        "members": ResourceField("folder__members__pk", key, nullable=False, many=True),
        "sibling_titles": ResourceField("folder__paper__title", text, nullable=False, many=True),
        "folders_below": ResourceField("folder__children__pk", key, nullable=False, many=True),
        "authors_other_papers": ResourceField(
            "author__papers__title", text, nullable=False, many=True
        ),
        "cited": ResourceField("cited__title", text, nullable=False, many=True),
        "cited_by": ResourceField("cited_by__title", text, nullable=False, many=True),
    }


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        (R("author").equals("ann"), "one two"),
        (R("author_id").equals("2"), "three"),
        (R("tenant").equals("acme"), "one five six"),
        (R("tenant").not_equals("acme"), "two three four"),
        (R("tenant").equals(None), "two four"),
        (R("parent_tenant").equals("acme"), "two"),
        (Not(R("parent_tenant").equals("acme")), "one three four five six"),
        (R("receipt").equals(str(uuid.UUID(int=1))), "one"),
        (R("receipt").equals(None), "two three four five six"),
        (R("receipt_id").is_in(["1", "2"]), "one two"),
        (R("readers").contains("1"), "one five"),
        (R("readers").does_not_contain("1"), "two three four six"),
        (R("readers").subset_of(["1", "2"]), "one three four five"),
        (R("readers").superset_of(["2", "3"]), "six"),
        (R("reader_codes").intersects(["cat", "ann"]), "one two five six"),
        (R("reader_codes").subset_of([]), "three four"),
        (R("friends_of_readers").contains("ann"), "one six"),
        (R("friends_of_readers").subset_of([]), "two three four"),
        # A null adds nothing: not a note, and nothing that a note could be.
        (R("notes").contains("x"), "one six"),
        (R("notes").subset_of(["x"]), "one two three four"),
        (R("given_by").contains("1"), "one two five six"),
        (R("members").contains("2"), "one five six"),
        (R("members").subset_of([]), "two three four"),
        (R("folders_below").contains("2"), "one five six"),
        # Its default manager would hide "five", which is a paper all the same.
        (R("sibling_titles").contains("five"), "one five six"),
        (R("sibling_titles").subset_of(["one", "six", "two", "three"]), "two three four"),
        (R("authors_other_papers").contains("two"), "one two"),
        (R("cited").contains("five"), "three"),
        (R("cited").subset_of(["two", "three"]), "one two four five six"),
        (R("cited_by").contains("three"), "five six"),
    ],
)
def test_a_path_in_the_list_and_for_one_object(papers: None, condition: Any, expected: str) -> None:
    assert visible(condition) == set(expected.split())


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        # Bob's is over on "one", and Ann's is not.
        (R("readers").contains("1"), "one five"),
        (R("readers").contains("2"), "six"),
        (R("all_readers").contains("2"), "one six"),
        (R("readers").subset_of(["1"]), "one three four five"),
        (R("friends").contains("bob"), "one"),
        (R("friends").contains("ann"), "six"),
        (R("friends").subset_of([]), "two three four five"),
        (R("anns").contains("bob"), "one six"),
        (R("anns").contains("cat"), ""),
        (R("anns").subset_of(["ann"]), "two three four five"),
        (R("co_members").contains("bob"), "one five six"),
        (R("co_members").contains("ann"), ""),
        (R("cited_by").contains("1"), "two three"),
        # "three" cites two others, but is in a folder of another tenant.
        (R("cited_by").subset_of(["1"]), "one two three four five six"),
    ],
)
def test_only_the_related_rows_that_count(papers: None, condition: Any, expected: str) -> None:
    assert visible(condition, SOME) == set(expected.split())


def test_related_checks_what_it_is_given() -> None:
    with pytest.raises(TypeError, match="a path and a Q object"):
        related("grants__person", {"note": "x"})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="a path and a Q object"):
        related(Q(note="x"), "grants")  # type: ignore[arg-type]
    for path in ("folder__tenant", "title"):
        with pytest.raises(ValueError, match=f"Paper.{path} does not lead to many rows"):
            model_schema(Paper, kind="paper", attributes={"x": related(path, Q())})
    # On the people, who have no note: an error at once, not in the first request.
    with pytest.raises(FieldError, match="note"):
        model_schema(Paper, kind="paper", attributes={"x": related("readers__code", Q(note="x"))})


def test_a_condition_stays_with_its_attribute(papers: None) -> None:
    """Also in a schema made from the attributes of this one."""

    titled = ResourceSchema("paper", {**SOME.attributes, "title": PAPERS.attributes["title"]})
    rows = engine_for(R("readers").contains("2")).resource_filter(ANN, READ, titled)

    assert [paper.title for paper in filter_queryset(Paper._base_manager.all(), rows)] == ["six"]


HIDING = {
    "title": lambda: Paper.objects.values("id").annotate(title=Value("one")),
    "author_id": lambda: Paper.objects.values("title").alias(author_id=Value("ann")),
    "folder__tenant": lambda: Paper.objects.annotate(folder__tenant=Value("acme")),
    "folder": lambda: Paper.objects.values("id").annotate(folder=F("title")),
    # The keys to which related rows refer, and one on the way to them.
    "id": lambda: Paper.objects.values("title").annotate(id=Value(1)),
    "author__pk": lambda: Paper.objects.annotate(author__id=Value(1)),
}


@pytest.mark.parametrize("name", HIDING)
def test_an_annotation_must_not_take_the_place_of_a_column(papers: None, name: str) -> None:
    # Django would compare what was annotated: with "one", for every row.
    selected = HIDING[name]()
    for condition in (R("title").equals("two"), R("title").exists(), Not(R("title").exists())):
        rows = engine_for(condition).resource_filter(ANN, READ, PAPERS)
        with pytest.raises(ValueError, match="which hides the column of that name"):
            filter_queryset(selected, rows)


def test_the_key_that_related_rows_refer_to_is_a_column_of_the_filter(papers: None) -> None:
    schema = model_schema(Paper, kind="paper", attributes=["readers"], text=["readers"])
    rows = engine_for(R("readers").contains("1")).resource_filter(ANN, READ, schema)

    # Not named in the schema, and compared all the same: "one" is Ann's to read.
    with pytest.raises(ValueError, match="an annotation 'id'"):
        filter_queryset(Paper.objects.values("title").annotate(id=Value(1)), rows)


def test_what_else_is_annotated_does_not_matter(papers: None) -> None:
    rows = engine_for(R("title").equals("two")).resource_filter(ANN, READ, PAPERS)

    counted = Paper.objects.annotate(cites=Count("cited"), tenant=F("folder__tenant"))
    assert [paper.title for paper in filter_queryset(counted, rows)] == ["two"]
    renamed = filter_queryset(Paper.objects.all(), rows).values("id").annotate(title=Value("x"))
    assert [row["title"] for row in renamed] == ["x"]
    rows = engine_for(R("title").exists()).resource_filter(ANN, READ, PAPERS)
    assert filter_queryset(counted, rows) is counted


def test_only_a_queryset_can_be_filtered(papers: None) -> None:
    for condition in (R("title").equals("two"), R("title").exists(), Not(R("title").exists())):
        rows = engine_for(condition).resource_filter(ANN, READ, PAPERS)
        for wrong in (Paper, Paper.objects, []):
            with pytest.raises(TypeError, match="requires a queryset, as Document.objects.all"):
                filter_queryset(wrong, rows)  # type: ignore[type-var]


def test_a_row_that_a_base_manager_hides(papers: None) -> None:
    boxes = model_schema(
        Box, kind="box", attributes={"tenant": "archive__tenant", "seal": "seal__code"}
    )
    Box.objects.create()  # so that no seal has the key of its box
    for hidden in (False, True):
        archive = Archive(tenant="acme", hidden=hidden)
        archive.save()
        box = Box.objects.create(archive=archive)
        Seal(box=box, code="wax", hidden=hidden).save()

    for condition in (R("tenant").equals("acme"), R("seal").equals("wax")):
        engine = engine_for(condition)
        rows = engine.resource_filter(ANN, READ, boxes)
        found = set(filter_queryset(Box.objects.all(), rows))
        assert len(found) == 2
        for box in Box.objects.all():
            resource = model_resource(box, boxes)
            assert engine.authorize(ANN, READ, resource).allowed is (box in found)


def test_a_schema_in_a_module_of_models_says_what_is_wrong(monkeypatch: Any) -> None:
    monkeypatch.setattr(apps, "models_ready", False)
    with pytest.raises(ValueError, match="no field 'nope'. Django is still loading the models"):
        model_schema(Paper, kind="paper", attributes={"x": "nope"})


def test_the_resource_of_one_object(papers: None) -> None:
    one = Paper.objects.get(title="one")

    resource = model_resource(one, PAPERS)

    assert (resource.kind, resource.identifier) == ("paper", str(one.pk))
    assert {name: resource.attributes[name] for name in ("tenant", "receipt", "notes")} == {
        "tenant": "acme",
        "receipt": str(uuid.UUID(int=1)),
        "notes": ("x",),
    }
    assert set(resource.attributes["cited"]) == {"two", "three"}  # type: ignore[call-overload]
    # What the object has now counts, whether it is stored or not.
    one.folder = None
    moved = model_resource(one, PAPERS).attributes
    assert (moved["tenant"], moved["members"]) == (None, ())
    # One that is not stored at all has no rows that refer to it.
    fresh = model_resource(Paper(title="new", folder=Folder.objects.get(tenant="acme")), PAPERS)
    assert fresh.identifier is None and fresh.attributes["readers"] == ()


def test_related_rows_are_read_where_the_object_is_from(papers: None) -> None:
    with connections["other"].schema_editor() as editor:
        for model in MODELS:
            editor.create_model(model)
    eve = Person.objects.using("other").create(code="eve")
    folder = Folder.objects.using("other").create(tenant="far")
    folder.members.add(eve)
    paper = Paper(title="away", folder_id=folder.pk)
    paper.save(using="other")
    Archive(pk=1, tenant="far", hidden=True).save(using="other")
    Box.objects.using("other").create(archive_id=1)

    resource = model_resource(Paper.objects.using("other").get(), PAPERS)
    assert (resource.attributes["tenant"], resource.attributes["members"]) == ("far", ("1",))
    boxes = model_schema(Box, kind="box", attributes={"tenant": "archive__tenant"})
    resource = model_resource(Box.objects.using("other").get(), boxes)
    assert resource.attributes["tenant"] == "far"


def test_a_value_is_what_its_column_would_store(papers: None) -> None:
    """An object made from a form, or from a command line, keeps the text."""

    schema = model_schema(
        Report,
        kind="report",
        attributes={"year": "year", "hidden": "hidden", "folder": "folder", "title": "title"},
        text=["folder"],
    )
    report = Report(title=5, year="2026", hidden="True", folder_id="1")

    assert model_resource(report, schema).attributes == {
        "title": "5",
        "year": 2026,
        "hidden": True,
        "folder": "1",
    }
    for name, value in {"year": "soon", "hidden": "perhaps", "folder_id": []}.items():
        wrong = Report(**{"title": "a", "year": 1, "hidden": True, name: value})
        with pytest.raises(
            ValueError, match=r"Report\.\w+ has a value that its column cannot store"
        ):
            model_resource(wrong, schema)


def test_a_list_that_is_too_long_for_a_policy(papers: None) -> None:
    top = Folder.objects.get(tenant="acme")
    rows = engine_for(R("folders_below").contains("2")).resource_filter(ANN, READ, PAPERS)
    with transaction.atomic():
        # One folder is below it. Values that repeat count once.
        Folder.objects.bulk_create([Folder(parent=top) for _ in range(9_999)])
        one, two = Paper.objects.get(title="one"), Paper.objects.get(title="two")
        Grant._base_manager.bulk_create(
            [Grant(paper=two, person_id=1, note=str(number % 2)) for number in range(10_001)]
        )
        assert len(model_resource(one, PAPERS).attributes["folders_below"]) == 10_000  # type: ignore[arg-type]
        assert sorted(model_resource(two, PAPERS).attributes["notes"]) == ["0", "1"]  # type: ignore[arg-type]
        Folder.objects.create(parent=top)
        with pytest.raises(ValueError, match="'folders_below' has more than 10,000 items"):
            model_resource(one, PAPERS)
        assert one in filter_queryset(Paper.objects.all(), rows)
        transaction.set_rollback(True)


def test_the_key_identifies_an_object_unless_the_schema_says_otherwise(papers: None) -> None:
    one = Paper.objects.get(title="one")
    plain = model_schema(Paper, kind="paper", attributes=["title"])
    by_title = model_schema(Paper, kind="paper", attributes=[], identifier="title")

    assert model_resource(one, plain) == Resource("paper", str(one.pk), {"title": "one"})
    assert model_resource(one, by_title) == Resource("paper", "one")


def test_a_model_that_inherits_from_another(papers: None) -> None:
    reports = model_schema(
        Report,
        kind="report",
        attributes={"year": "year", "codes": "readers__code", "tenant": "folder__tenant"},
    )
    condition = R("codes").contains("cat")

    assert visible(condition, reports, Report._base_manager.all()) == {"six"}
    assert visible(R("tenant").equals("acme"), reports, Report._base_manager.all()) == {"six"}
    # The schema of a model serves what inherits from it, and its proxies.
    assert visible(R("reader_codes").contains("cat"), PAPERS, Report.objects.all()) == {"six"}
    rows = engine_for(condition).resource_filter(ANN, READ, reports)
    assert [report.year for report in filter_queryset(SignedReport.objects.all(), rows)] == [2026]
    signed = model_schema(SignedReport, kind="report", attributes=["year"])
    rows = engine_for(R("year").equals(2026)).resource_filter(ANN, READ, signed)
    assert filter_queryset(Report.objects.all(), rows).count() == 1


def test_a_filter_is_for_the_rows_of_its_model(papers: None) -> None:
    rows = engine_for(R("readers").contains("1")).resource_filter(ANN, READ, PAPERS)
    with pytest.raises(TypeError, match="for rows of Paper, not of Folder"):
        filter_queryset(Folder.objects.all(), rows)
    reports = model_schema(Report, kind="report", attributes=["year"])
    with pytest.raises(TypeError, match="for rows of Report, not of Paper"):
        filter_queryset(
            Paper.objects.all(), engine_for(R("year").equals(1)).resource_filter(ANN, READ, reports)
        )
    # A schema written by hand does not say; the queryset, or the caller, does.
    by_hand = ResourceSchema(
        "paper", {"readers": ResourceField("readers__pk", FieldType.INTEGER_TEXT, False, True)}
    )
    rows = engine_for(R("readers").contains("1")).resource_filter(ANN, READ, by_hand)
    assert {paper.title for paper in filter_queryset(Paper._base_manager.all(), rows)} == {
        "one",
        "five",
    }
    assert Paper.objects.filter(to_q(rows, Paper)).count() == 1
    with pytest.raises(TypeError, match="to_q needs the model"):
        to_q(rows)


def test_related_rows_are_a_list_whatever_a_schema_says(papers: None) -> None:
    # nullable is the default of a field. Nobody's readers are a null, though.
    readers = ResourceField("readers__pk", FieldType.INTEGER_TEXT, many=True)
    by_hand = ResourceSchema("paper", {"readers": readers})
    everybody = Paper._base_manager.all()
    for operator, count in (("any", 6), ("none", 0)):
        test = FieldTest("readers", readers, operator, None, operator == "none")
        rows = ResourceFilter(by_hand, READ, test)
        assert filter_queryset(everybody, rows).count() == count
    unknown = ResourceFilter(by_hand, READ, FieldTest("readers", readers, "eq", 1, False))
    with pytest.raises(FilterNotSupported, match="unknown filter operator 'eq' for a list"):
        filter_queryset(everybody, unknown)


def test_a_resource_is_of_an_object_of_the_model(papers: None) -> None:
    with pytest.raises(TypeError, match="requires a Paper object"):
        model_resource(Folder.objects.all()[0], PAPERS)
    with pytest.raises(TypeError, match="that model_schema"):
        model_resource(Paper(title="x"), ResourceSchema("paper", {}))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("title__length", "'title' is not a relation"),
        ("readers__nope", "Person has no field 'nope'"),
        ("", "has no field ''"),
        ("folder__", "has no field ''"),
        ("receipt__number", "name its attribute in text="),
    ],
)
def test_a_path_that_leads_nowhere(path: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        model_schema(Paper, kind="paper", attributes={"x": path})


def test_the_queries_of_related_rows(papers: None) -> None:
    """A list view reads the linking table alone, in one query."""

    rows = engine_for(R("readers").contains("1")).resource_filter(ANN, READ, PAPERS)
    sql = str(filter_queryset(Paper._base_manager.all(), rows).query).lower()

    assert "exists" in sql and "filtering_tests_grant" in sql
    assert "filtering_tests_person" not in sql and "join" not in sql


# -- arrays: what needs no server --------------------------------------------


def test_an_array_is_a_list() -> None:
    pytest.importorskip("psycopg")
    from django.contrib.postgres.fields import ArrayField

    class Tagged(models.Model):
        labels = ArrayField(models.CharField(max_length=5))
        levels = ArrayField(models.SmallIntegerField(), null=True)
        grid = ArrayField(ArrayField(models.IntegerField()))
        paper = models.ForeignKey(Paper, on_delete=models.CASCADE, related_name="tagged")

        class Meta:
            app_label = "filtering_tests"
            managed = False

    schema = model_schema(Tagged, kind="tagged", attributes=["labels", "levels"])
    assert schema.attributes["labels"] == ResourceField("labels", FieldType.STRING, False, True)
    levels = ResourceField("levels", FieldType.INTEGER, True, True)
    assert schema.attributes["levels"] == levels
    # PostgreSQL fails to compare the array with an item that none of its type is.
    wide = ResourceFilter(
        schema, READ, FieldTest("levels", levels, "within", (-(2**15) - 1, -(2**15), 7), False)
    )
    assert f"Value({-(2**15)}), Value(7)" in str(to_q(wide))
    assert f"Value({-(2**15) - 1})" not in str(to_q(wide))
    # A resource has the array as it is, or not at all: a null in it is no value.
    made = Tagged(labels=["b", "a", "b"], levels=None)
    assert dict(model_resource(made, schema).attributes) == {
        "labels": ("b", "a", "b"),
        "levels": None,
    }
    with pytest.raises(ValueError, match="'levels'"):
        model_resource(Tagged(labels=[], levels=[1, None]), schema)
    for path, model in (("grid", Tagged), ("tagged__labels", Paper)):
        with pytest.raises(ValueError, match="is a list of lists"):
            model_schema(model, kind="x", attributes={"x": path})


# == SQLAlchemy ===============================================================

of_other_rows = sqlalchemy_adapter.related

Base: Any = declarative_base()
members = sa.Table(
    "members",
    Base.metadata,
    sa.Column("project_id", sa.ForeignKey("projects.id")),
    sa.Column("user_id", sa.Integer),
)
follows = sa.Table(
    "follows",
    Base.metadata,
    sa.Column("document_id", sa.ForeignKey("documents.id")),
    sa.Column("other_id", sa.ForeignKey("documents.id")),
)


class Project(Base):
    __tablename__ = "projects"
    id = sa.Column(sa.Integer, primary_key=True)
    tenant = sa.Column(sa.String(20))
    archived = sa.Column(sa.Boolean, nullable=False)


class Share(Base):
    __tablename__ = "shares"
    id = sa.Column(sa.Integer, primary_key=True)
    document_id = sa.Column(sa.ForeignKey("documents.id"), nullable=False)
    project_id = sa.Column(sa.ForeignKey("projects.id"))
    user_id = sa.Column(sa.Integer)
    revoked = sa.Column(sa.Boolean, nullable=False)


class Document(Base):
    __tablename__ = "documents"
    id = sa.Column(sa.Integer, primary_key=True)
    title = sa.Column(sa.String(20), nullable=False)
    kind = sa.Column(sa.String(20), nullable=False)
    parent_id = sa.Column(sa.ForeignKey("documents.id"))
    project_id = sa.Column(sa.ForeignKey("projects.id"))
    project = relationship(Project)
    shares = relationship(Share)
    children = relationship("Document", back_populates="parent")
    parent = relationship("Document", back_populates="children", remote_side=[id])
    followed = relationship(
        "Document",
        secondary=follows,
        primaryjoin=id == follows.c.document_id,
        secondaryjoin=id == follows.c.other_id,
    )
    share_count = column_property(
        sa.select(sa.func.count(Share.id))
        .where(Share.document_id == id)
        .correlate_except(Share)
        .scalar_subquery()
    )
    __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "document"}


class Memo(Document):
    __tablename__ = "memos"
    id = sa.Column(sa.ForeignKey("documents.id"), primary_key=True)
    year = sa.Column(sa.Integer, nullable=False)
    __mapper_args__ = {"polymorphic_identity": "memo"}


@pytest.fixture(scope="module")
def session(sqlalchemy_url: str) -> Iterator[Session]:
    engine = sa.create_engine(sqlalchemy_url)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all(
            [
                Project(id=1, tenant="acme", archived=False),
                Project(id=2, tenant=None, archived=False),
                Project(id=3, tenant="other", archived=True),
            ]
        )
        session.flush()
        session.execute(
            members.insert(),
            [{"project_id": 1, "user_id": 5}, {"project_id": 3, "user_id": None}],
        )
        one = Document(id=1, title="one", project_id=1)
        two = Document(id=2, title="two", project_id=2, parent=one)
        three = Document(id=3, title="three", project_id=3, parent=one)
        four = Memo(id=4, title="four", year=2026, parent=two)
        session.add_all([one, two, three, four])
        session.flush()
        one.followed.extend([two, three])
        session.add_all(
            [
                Share(document_id=1, user_id=5, revoked=False, project_id=3),
                Share(document_id=1, user_id=6, revoked=True, project_id=1),
                Share(document_id=2, user_id=5, revoked=True),
                Share(document_id=3, user_id=None, revoked=False),
                Share(document_id=4, user_id=6, revoked=False, project_id=1),
            ]
        )
        session.commit()
        yield session
    Base.metadata.drop_all(engine)
    engine.dispose()


COLUMNS = {
    "title": Document.title,
    "tenant": of_other_rows(Document.project, Project.tenant),
    "live_tenant": of_other_rows(Document.project, Project.tenant, Project.archived.is_(False)),
    "project": of_other_rows(Document.project),
    "parent_title": of_other_rows(Document.parent, Document.title),
    "readers": of_other_rows(Document.shares, Share.user_id, Share.revoked.is_(False)),
    "shares": of_other_rows(Document.shares),
    "child_titles": of_other_rows(Document.children, Document.title),
    "followed": of_other_rows(Document.followed, Document.title),
    "members": of_other_rows(
        Document, members.c.user_id, members.c.project_id == Document.project_id
    ),
    "through_projects": of_other_rows(
        Document,
        Share.user_id,
        Share.document_id == Document.id,
        Project.id == Share.project_id,
        Project.archived.is_(False),
    ),
}
KEYS = {"project", "readers", "shares", "members", "through_projects"}
DOCUMENTS = columns_schema(COLUMNS, kind="document", text=KEYS)


def selected(
    session: Session, condition: Any, statement: Any = None, columns: Any = COLUMNS
) -> set[str]:
    schema = columns_schema(columns, kind="document", text=KEYS & columns.keys())
    rows = engine_for(condition).resource_filter(ANN, READ, schema)
    statement = sa.select(Document) if statement is None else statement
    found = session.scalars(filter_select(statement, rows))
    return {document.title for document in found.unique()}


def test_the_schema_of_related_rows() -> None:
    text, key = FieldType.STRING, FieldType.INTEGER_TEXT
    assert dict(DOCUMENTS.attributes) == {
        "title": ResourceField("title", text, nullable=False),
        "tenant": ResourceField("Document.project.tenant", text),
        "live_tenant": ResourceField("Document.project.tenant", text),
        "project": ResourceField("Document.project.id", key),
        "parent_title": ResourceField("Document.parent.title", text),
        "readers": ResourceField("Document.shares.user_id", key, nullable=False, many=True),
        "shares": ResourceField("Document.shares.id", key, nullable=False, many=True),
        "child_titles": ResourceField("Document.children.title", text, nullable=False, many=True),
        "followed": ResourceField("Document.followed.title", text, nullable=False, many=True),
        "members": ResourceField("members.user_id", key, nullable=False, many=True),
        "through_projects": ResourceField("Share.user_id", key, nullable=False, many=True),
    }


CASES = [
    (R("tenant").equals("acme"), "one"),
    (R("tenant").not_equals("acme"), "two three four"),
    (R("tenant").equals(None), "two four"),
    (Not(R("tenant").equals(None)), "one three"),
    (R("tenant").is_in(["acme", "other"]), "one three"),
    (R("live_tenant").equals("other"), ""),
    (R("live_tenant").equals(None), "two three four"),
    (R("project").equals("2"), "two"),
    (R("parent_title").equals("one"), "two three"),
    (R("parent_title").not_equals("one"), "one four"),
    # Only who still has a share, and a null is nobody.
    (R("readers").contains("5"), "one"),
    (R("readers").contains("6"), "four"),
    (R("readers").subset_of([]), "two three"),
    (R("shares").intersects(["1", "3"]), "one two"),
    (R("child_titles").contains("three"), "one"),
    (R("child_titles").superset_of(["two", "three"]), "one"),
    (R("child_titles").subset_of([]), "three four"),
    (R("followed").contains("two"), "one"),
    (R("members").contains("5"), "one"),
    (R("members").subset_of([]), "two three four"),
    # The share with a project that is archived does not count.
    (R("through_projects").subset_of(["6"]), "one two three four"),
    (R("through_projects").subset_of([]), "two three"),
]


@pytest.mark.parametrize(("condition", "expected"), CASES)
def test_related_rows(session: Session, condition: Any, expected: str) -> None:
    rows = engine_for(condition).resource_filter(ANN, READ, DOCUMENTS)
    everything = {"one", "two", "three", "four"}

    found = session.scalars(filter_select(sa.select(Document), rows))
    others = session.scalars(sa.select(Document).where(sa.not_(where_clause(rows))))

    assert {document.title for document in found} == set(expected.split())
    assert {document.title for document in others} == everything - set(expected.split())


@pytest.mark.parametrize(("condition", "expected"), CASES)
@pytest.mark.parametrize(
    "statement",
    [
        # Each of these selects from a table that the conditions are about too,
        # and which row it has there says nothing of the list.
        sa.select(Document).outerjoin(Document.project),
        sa.select(Document).outerjoin(Document.shares),
        sa.select(Document).outerjoin(members, members.c.project_id == Document.project_id),
        sa.select(Document).options(joinedload(Document.shares)).order_by(Document.id).limit(9),
        sa.select(Document).options(joinedload(Document.shares)).distinct(),
        sa.select(Document).where(Document.id > 0).group_by(Document),
    ],
    ids=["project", "shares", "members", "eager", "distinct", "grouped"],
)
def test_the_statement_around_does_not_change_the_list(
    session: Session, statement: Any, condition: Any, expected: str
) -> None:
    assert selected(session, condition, statement) == set(expected.split())


def test_counting_and_columns_alone(session: Session) -> None:
    rows = engine_for(R("readers").contains("5")).resource_filter(ANN, READ, DOCUMENTS)

    count = filter_select(sa.select(sa.func.count()).select_from(Document), rows)
    titles = filter_select(sa.select(Document.title), rows)
    with_project = sa.select(Project.tenant, Document.title).join(Document.project)

    assert session.scalar(count) == 1
    assert session.scalars(titles).all() == ["one"]
    assert session.execute(filter_select(with_project, rows)).all() == [("acme", "one")]


def test_a_statement_about_other_rows_is_refused(session: Session) -> None:
    """The columns of Document say nothing of the rows of an alias, and a
    subquery about "a document" would be true of all of them."""

    rows = engine_for(R("readers").contains("5")).resource_filter(ANN, READ, DOCUMENTS)
    other = aliased(Document)
    for statement in (
        sa.select(other),
        sa.select(Project),
        sa.select(sa.literal(1)),
        sa.select(sa.select(Document).subquery()),
        sa.select(other.title).join(Share, Share.document_id == other.id),
    ):
        with pytest.raises(ValueError, match="'documents', which has .* is not a table"):
            filter_select(statement, rows)
        # No list is known to be right, so none is made even where all rows are.
        always = ResourceFilter(DOCUMENTS, READ, engine_filter_of_all())
        with pytest.raises(ValueError, match="'documents', which has .* is not a table"):
            filter_select(statement, always)

    columns = {
        "readers": of_other_rows(other.shares, Share.user_id, Share.revoked.is_(False)),
        "members": of_other_rows(
            other, members.c.user_id, members.c.project_id == other.project_id
        ),
    }
    assert selected(session, R("readers").contains("5"), sa.select(other), columns) == {"one"}
    assert selected(session, R("members").contains("5"), sa.select(other), columns) == {"one"}
    with pytest.raises(ValueError, match="is not a table of the statement"):
        selected(session, R("readers").contains("5"), sa.select(Document), columns)


def engine_filter_of_all() -> Any:
    rows = engine_for(R("title").exists()).resource_filter(ANN, READ, DOCUMENTS)
    assert rows.is_always
    return rows.predicate


def test_a_clause_alone_names_the_table_it_is_about() -> None:
    # Without filter_select() the subquery must at least not be about any row.
    for condition in (
        R("readers").contains("5"),
        R("members").subset_of([]),
        R("tenant").equals("x"),
    ):
        rows = engine_for(condition).resource_filter(ANN, READ, DOCUMENTS)
        froms = sa.select(sa.literal(1)).where(where_clause(rows)).get_final_froms()
        assert froms == [Document.__table__]


def test_a_column_of_a_joined_table(session: Session) -> None:
    columns = {"title": Document.title, "tenant": Project.tenant}
    joined = sa.select(Document).join(Document.project)

    assert selected(session, R("tenant").equals("acme"), joined, columns) == {"one"}
    with pytest.raises(ValueError, match="'projects', which has the column of 'tenant'"):
        selected(session, R("tenant").equals("acme"), sa.select(Document), columns)


def test_joined_table_inheritance(session: Session) -> None:
    columns = {
        "year": Memo.year,
        "readers": of_other_rows(Memo.shares, Share.user_id),
        "parent": of_other_rows(Memo.parent, Document.title),
    }

    for condition in (
        R("readers").contains("6"),
        R("parent").equals("two"),
        R("year").equals(2026),
    ):
        assert selected(session, condition, sa.select(Memo), columns) == {"four"}
        with pytest.raises(ValueError, match="'memos', which has .* is not a table"):
            selected(session, condition, sa.select(Document), columns)


@pytest.mark.parametrize(
    ("make", "error", "message"),
    [
        (lambda: of_other_rows("shares"), TypeError, "a relationship, a mapped class or a table"),
        (
            lambda: of_other_rows(Document.title),
            TypeError,
            "a relationship, a mapped class or a table",
        ),
        (lambda: of_other_rows(Document), TypeError, "a column of the related rows"),
        (
            lambda: of_other_rows(Document.shares, "user_id"),
            TypeError,
            "a column of the related rows",
        ),
        (
            lambda: of_other_rows(Document.shares, Project.tenant),
            ValueError,
            "Project.tenant is not a column of the rows that Document.shares leads to",
        ),
        (lambda: of_other_rows(Document.shares, sa.literal(1).label("x")), ValueError, "leads to"),
        # any() would leave the second condition out without a word.
        (
            lambda: of_other_rows(Document.shares.and_(Share.revoked.is_(False)), Share.user_id),
            ValueError,
            "the relationship 'shares' itself",
        ),
        (
            lambda: of_other_rows(Document.shares.of_type(aliased(Share)), Share.user_id),
            ValueError,
            "the relationship 'shares' itself",
        ),
        # What a further table means would depend on the statement around it.
        (
            lambda: of_other_rows(Document.shares, Share.user_id, Project.id == Share.project_id),
            ValueError,
            "not only about the rows that Document.shares leads to",
        ),
        (
            lambda: of_other_rows(Document.shares, Share.user_id, Document.title == "one"),
            ValueError,
            "not only about the rows",
        ),
        (lambda: of_other_rows(Document, Share.user_id), ValueError, "the condition that relates"),
        (
            lambda: of_other_rows(Document, Share.user_id, Share.revoked.is_(False)),
            ValueError,
            "the condition that relates the rows to documents",
        ),
        (
            lambda: of_other_rows(Document, Document.title, Document.id == 1),
            ValueError,
            "is not a column of rows related to documents",
        ),
        (lambda: of_other_rows(members, Share.id, Share.id == 1), ValueError, "the condition"),
        (
            lambda: of_other_rows(members, Share.id, Share.id == members.c.user_id),
            ValueError,
            "members has no primary key",
        ),
    ],
)
def test_what_is_not_related(make: Any, error: type[Exception], message: str) -> None:
    with pytest.raises(error, match=message):
        make()


def test_a_value_that_is_not_in_a_table_of_the_statement_is_refused() -> None:
    subquery = (
        sa.select(Project.tenant)
        .where(Project.id == Document.project_id)
        .scalar_subquery()
        .label("tenant")
    )
    for column in (subquery, Document.share_count, sa.literal("x").label("x")):
        with pytest.raises(ValueError, match=r"not a column of a table. .* as related\(...\)"):
            columns_schema({"x": column}, kind="document")
    with pytest.raises(TypeError, match=r"not a SQLAlchemy column or related\(...\)"):
        columns_schema({"x": Document.shares}, kind="document")


def test_a_relationship_to_rows_with_a_key_of_two_columns() -> None:
    other: Any = declarative_base()

    class Line(other):
        __tablename__ = "line"
        order_id = sa.Column(sa.ForeignKey("orders.id"), primary_key=True)
        number = sa.Column(sa.Integer, primary_key=True)

    class Order(other):
        __tablename__ = "orders"
        id = sa.Column(sa.Integer, primary_key=True)
        lines = relationship(Line)

    with pytest.raises(TypeError, match="requires a column"):
        of_other_rows(Order.lines)
    assert of_other_rows(Order.lines, Line.number).key == "Order.lines.number"


def test_a_related_list_is_no_null_whatever_a_schema_says(session: Session) -> None:
    readers = replace(DOCUMENTS.attributes["readers"], nullable=True)
    by_hand = ResourceSchema("document", {"readers": readers})
    columns = {"readers": COLUMNS["readers"]}
    for operator, count in (("any", 4), ("none", 0)):
        rows = ResourceFilter(
            by_hand, READ, FieldTest("readers", readers, operator, None, operator == "none")
        )
        found = session.scalars(filter_select(sa.select(Document), rows, columns)).all()
        assert len(found) == count


def test_a_version_that_cuts_text_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    spec = importlib.util.find_spec("access_gate.adapters.sqlalchemy")
    assert spec is not None and spec.loader is not None
    for version in ("2.0.7", "2.0.0rc1", "1.4.54"):
        monkeypatch.setattr(sa, "__version__", version)
        with pytest.raises(ImportError, match=r"requires SQLAlchemy 2\.0\.8 or later"):
            spec.loader.exec_module(importlib.util.module_from_spec(spec))


def test_filter_select_checks_its_arguments() -> None:
    rows = engine_for(R("title").equals("x")).resource_filter(ANN, READ, DOCUMENTS)

    with pytest.raises(TypeError, match="requires a select"):
        filter_select(sa.select(Document).subquery(), rows)  # type: ignore[type-var]
    with pytest.raises(TypeError, match="A ResourceFilter is required"):
        filter_select(sa.select(Document), rows.predicate, COLUMNS)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="no column for 'title'"):
        filter_select(sa.select(Document), rows, {})
    unknown = FieldTest("tenant", DOCUMENTS.attributes["tenant"], "like", "x", False)
    with pytest.raises(FilterNotSupported, match="unknown filter operator"):
        where_clause(ResourceFilter(DOCUMENTS, READ, unknown), COLUMNS)


# -- arrays: what needs no server --------------------------------------------

ITEMS = sa.Table(
    "items",
    sa.MetaData(),
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("labels", postgresql.ARRAY(sa.String(5))),
    sa.Column("notes", postgresql.ARRAY(sa.Text), nullable=False),
    sa.Column("levels", sa.ARRAY(sa.SmallInteger), nullable=False),
    sa.Column("owners", postgresql.ARRAY(sa.Uuid, dimensions=1)),
    sa.Column("grid", postgresql.ARRAY(sa.Integer, dimensions=2)),
)
ARRAYS = {name: ITEMS.c[name] for name in ("labels", "notes", "levels", "owners")}


@pytest.mark.parametrize(
    ("condition", "sql", "values"),
    [
        # Without the length of the column, to which PostgreSQL would cut them.
        (
            R("labels").contains("abcdefgh"),
            "[labels] AND items.labels && %(param_1)s::VARCHAR[] "
            "AND <labels && %(param_2)s::TEXT[]> AND items.labels IS NOT NULL",
            [["abcdefgh"]] * 2,
        ),
        (
            R("labels").subset_of(["b", "a"]),
            "[labels] AND (items.labels <@ %(param_1)s::VARCHAR[]) "
            "AND <labels <@ %(param_2)s::TEXT[]> AND items.labels IS NOT NULL",
            [["a", "b"]] * 2,
        ),
        (R("labels").equals(None), "items.labels IS NULL", []),
        (R("labels").not_equals(None), "[labels] AND items.labels IS NOT NULL", []),
        (
            R("notes").contains("a"),
            "[notes] AND items.notes && %(param_1)s::TEXT[] AND <notes && %(param_2)s::TEXT[]>",
            [["a"]] * 2,
        ),
        (
            R("levels").contains(2**15 - 1),
            "[levels] AND items.levels && %(param_1)s::SMALLINT[]",
            [[2**15 - 1]],
        ),
        # PostgreSQL fails to compare an array with what none of its items can be.
        (R("levels").contains(2**15), "[levels] AND items.levels && %(param_1)s::SMALLINT[]", [[]]),
        (
            R("levels").does_not_contain(-(2**15) - 1),
            "[levels] AND NOT (items.levels && %(param_1)s::SMALLINT[])",
            [[]],
        ),
    ],
)
def test_arrays_in_sql(condition: Any, sql: str, values: list[object]) -> None:
    schema = columns_schema(ARRAYS, kind="item", text=["owners"])
    rows = engine_for(condition).resource_filter(ANN, READ, schema)

    compiled = where_clause(rows).compile(dialect=postgresql.psycopg.dialect())

    # [labels] is: the array is a list of values, with no null and no array in it.
    is_list = (
        r"CASE WHEN (array_ndims(items.\1) > 1) THEN false "
        r"ELSE array_position(items.\1, NULL) IS NULL END"
    )
    expected = re.sub(r"\[(labels|notes|levels)\]", is_list, sql)
    # And <labels && x> is: that is so by the characters of the texts, too.
    confirms = (
        r'CASE WHEN NOT (CAST(items.\1 AS TEXT[]) COLLATE "C" \2) THEN NULL ELSE 1 END IS NOT NULL'
    )
    expected = re.sub(r"<(labels|notes) (.*?)>", confirms, expected)
    # Where more parentheses than needed are depends on the version of SQLAlchemy.
    assert re.split(r"[()\s]+", str(compiled).strip("()")) == re.split(
        r"[()\s]+", expected.strip("()")
    )
    assert list(compiled.params.values()) == values


def test_the_schema_of_arrays() -> None:
    schema = columns_schema(ARRAYS, kind="item", text=["owners"])

    assert dict(schema.attributes) == {
        "labels": ResourceField("labels", FieldType.STRING, True, True),
        "notes": ResourceField("notes", FieldType.STRING, False, True),
        "levels": ResourceField("levels", FieldType.INTEGER, False, True),
        "owners": ResourceField("owners", FieldType.UUID_TEXT, True, True),
    }
    of_items = of_other_rows(Document, ITEMS.c.labels, ITEMS.c.id == Document.id)
    for column in (ITEMS.c.grid, of_items):
        with pytest.raises(ValueError, match="is a list of lists"):
            columns_schema({"x": column}, kind="item")

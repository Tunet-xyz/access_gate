"""Shared test set-up.

Django's settings can be configured once for a process, so they are configured
here, before any test module asks for them: the adapter tests need none, and
the resource-filter tests need a database.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator

import pytest

try:
    import django
    from django.conf import settings
except ImportError:  # pragma: no cover - Django is an optional dependency
    pass
else:
    if not settings.configured:
        settings.configure(
            DATABASES={
                "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
            },
            # The host a test request names. pytest-django would allow it, but
            # the suite does not need that to be installed.
            ALLOWED_HOSTS=["testserver"],
            # django.contrib.auth for its view mixins, which the route audit reads.
            INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.auth"],
            DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
            USE_TZ=True,
        )
    django.setup()


class _Kept(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture(autouse=True)
def every_logged_decision_is_translated() -> Iterator[None]:
    """Whatever any test makes the library write to its audit logger must also
    become a valid OCSF and a valid ECS event."""

    from siem_schemas import ecs_problems, ocsf_problems

    from access_gate.siem import ECSFormatter, OCSFFormatter

    audit, kept = logging.getLogger("access_gate.audit"), _Kept()
    audit.addHandler(kept)
    try:
        yield
    finally:
        audit.removeHandler(kept)
    for record in kept.records:
        event = json.loads(OCSFFormatter(service="tests").format(record))
        document = json.loads(ECSFormatter(service="tests").format(record))
        problems = [*ocsf_problems(event), *ecs_problems(document)]
        assert not problems, (record.getMessage(), problems)
        if record.getMessage().startswith("AUTHZ"):
            assert event["class_name"] == "API Activity", record.getMessage()

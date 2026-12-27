"""Shared test set-up.

Django's settings can be configured once for a process, so they are configured
here, before any test module asks for them: the adapter tests need none, and
the resource-filter tests need a database.
"""

from __future__ import annotations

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
            INSTALLED_APPS=["django.contrib.contenttypes"],
            DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
            USE_TZ=True,
        )
    django.setup()

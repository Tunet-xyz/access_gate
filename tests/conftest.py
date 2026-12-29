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
            # The host a test request names. pytest-django would allow it, but
            # the suite does not need that to be installed.
            ALLOWED_HOSTS=["testserver"],
            # django.contrib.auth for its view mixins, which the route audit reads.
            INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.auth"],
            DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
            USE_TZ=True,
        )
    django.setup()

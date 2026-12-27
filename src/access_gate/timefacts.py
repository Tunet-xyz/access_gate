"""Facts about the current time, for policies that depend on it.

Policies are pure: they read the request and never a clock, so the same
request always gets the same decision and a signed policy set means the same
thing everywhere. A rule about time (office hours, a grant that ends, a
maintenance window) therefore compares facts the application puts in the
request's context, and :func:`time_facts` builds them from the server's clock.

Every fact that is ordered is a number, because the ordering operators
(``gt``, ``gte``, ``lt``, ``lte``) compare numbers only.
"""

from __future__ import annotations

import math
import time
from datetime import datetime, tzinfo
from datetime import timezone as _timezone

__all__ = ["time_facts"]


def _zone(timezone: object) -> tuple[tzinfo, str]:
    if isinstance(timezone, tzinfo):
        name = getattr(timezone, "key", None) or timezone.tzname(None) or "custom"
        return timezone, str(name)
    if not isinstance(timezone, str) or not timezone:
        raise TypeError("timezone must be an IANA time zone name or a tzinfo object.")
    if timezone == "UTC":
        # Needs no time zone database.
        return _timezone.utc, "UTC"
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(timezone), timezone
    except Exception:
        raise ValueError(
            "Unknown time zone. Use an IANA name such as 'Europe/London'; where the "
            "system has no time zone database, install the tzdata package."
        ) from None


def time_facts(
    now: datetime | float | None = None, *, timezone: str | tzinfo = "UTC"
) -> dict[str, int | str]:
    """Return the current time as facts a policy can compare.

    Put the result in the request's context, by convention under ``"time"``::

        context = {**default_context, "time": time_facts(timezone="Europe/London")}

    ``epoch``
        Seconds since 1970-01-01 UTC, as an integer. Compare it with a stored
        time: ``ContextAttribute("time.epoch").less_than(ResourceAttribute("expires_at"))``.
    ``date``
        The local date as the integer ``YYYYMMDD`` (``20270314``), which orders
        like the dates do.
    ``weekday``
        The local ISO weekday: 1 for Monday to 7 for Sunday.
    ``hour``
        The local hour, 0 to 23.
    ``minute_of_day``
        Minutes since local midnight, 0 to 1439. Half past five in the
        afternoon is 1050.
    ``timezone``
        The name of the zone the local facts are in.

    ``now`` is the moment to describe: by default the server's clock, otherwise
    a number of seconds since the epoch or a datetime that has a time zone. A
    datetime without one is refused, because it does not say which moment it
    means. Take the time from the server, never from the request.

    A policy that reads a fact the context does not hold cannot grant: the
    condition is indeterminate, as for any missing attribute.
    """

    zone, name = _zone(timezone)
    if now is None:
        moment = time.time()
    elif isinstance(now, datetime):
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must have a time zone; a naive datetime names no moment.")
        moment = now.timestamp()
    elif isinstance(now, bool) or not isinstance(now, int | float):
        raise TypeError("now must be a datetime with a time zone, epoch seconds, or None.")
    else:
        moment = float(now)
    if not math.isfinite(moment):
        raise ValueError("now must be a finite time.")
    try:
        local = datetime.fromtimestamp(moment, zone)
    except (OverflowError, OSError, ValueError):
        raise ValueError("now is outside the range of representable times.") from None
    return {
        "epoch": math.floor(moment),
        "date": local.year * 10_000 + local.month * 100 + local.day,
        "weekday": local.isoweekday(),
        "hour": local.hour,
        "minute_of_day": local.hour * 60 + local.minute,
        "timezone": name,
    }

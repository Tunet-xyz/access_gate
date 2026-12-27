"""Time as facts in the request context: policies stay pure, time rules stay possible."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from access_gate import (
    AllOf,
    AttributePolicy,
    AuthorizationEngine,
    ContextAttribute,
    Resource,
    ResourceAttribute,
    Subject,
    dumps_policy,
    loads_policy,
    time_facts,
)

# Sunday 14 March 2027, 17:30:45 UTC.
MOMENT = datetime(2027, 3, 14, 17, 30, 45, tzinfo=timezone.utc)


def test_the_facts_describe_the_moment_in_utc_by_default() -> None:
    assert time_facts(MOMENT) == {
        "epoch": int(MOMENT.timestamp()),
        "date": 20270314,
        "weekday": 7,
        "hour": 17,
        "minute_of_day": 1050,
        "timezone": "UTC",
    }
    assert time_facts(MOMENT.timestamp()) == time_facts(MOMENT)
    assert time_facts(int(MOMENT.timestamp())) == time_facts(MOMENT)


def test_local_facts_follow_the_zone_and_the_epoch_does_not() -> None:
    tokyo = time_facts(MOMENT, timezone="Asia/Tokyo")
    new_york = time_facts(MOMENT, timezone=ZoneInfo("America/New_York"))

    # 02:30 on Monday in Tokyo; 13:30 on Sunday in New York (daylight time began that day).
    assert (tokyo["date"], tokyo["weekday"], tokyo["hour"], tokyo["minute_of_day"]) == (
        20270315,
        1,
        2,
        150,
    )
    assert (new_york["date"], new_york["weekday"], new_york["minute_of_day"]) == (
        20270314,
        7,
        13 * 60 + 30,
    )
    assert tokyo["epoch"] == new_york["epoch"] == int(MOMENT.timestamp())
    assert (tokyo["timezone"], new_york["timezone"]) == ("Asia/Tokyo", "America/New_York")
    fixed = time_facts(MOMENT, timezone=timezone(timedelta(hours=-3)))
    assert fixed["hour"] == 14 and fixed["timezone"] == "UTC-03:00"


def test_the_same_moment_gives_the_same_facts_however_it_is_written() -> None:
    elsewhere = MOMENT.astimezone(ZoneInfo("Australia/Sydney"))

    assert time_facts(elsewhere, timezone="Europe/London") == time_facts(
        MOMENT, timezone="Europe/London"
    )


def test_without_an_argument_it_reads_the_servers_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("access_gate.timefacts.time.time", lambda: MOMENT.timestamp())

    assert time_facts() == time_facts(MOMENT)


def test_times_before_the_epoch_round_down() -> None:
    assert time_facts(-0.5)["epoch"] == -1
    assert time_facts(-0.5)["date"] == 19691231


@pytest.mark.parametrize("now", [datetime(2027, 3, 14, 17, 30), float("nan"), float("inf"), 1e30])
def test_a_time_that_names_no_moment_is_refused(now: object) -> None:
    with pytest.raises(ValueError):
        time_facts(now)  # type: ignore[arg-type]


@pytest.mark.parametrize("now", ["2027-03-14T17:30:00Z", True, b"1", [1]])
def test_other_types_are_refused(now: object) -> None:
    with pytest.raises(TypeError, match="now must be"):
        time_facts(now)  # type: ignore[arg-type]


@pytest.mark.parametrize("zone", ["Mars/Olympus", "../etc/passwd", "utc+25"])
def test_an_unknown_zone_is_refused(zone: str) -> None:
    with pytest.raises(ValueError, match="Unknown time zone"):
        time_facts(MOMENT, timezone=zone)


@pytest.mark.parametrize("zone", ["", None, 1, b"UTC"])
def test_a_zone_must_be_a_name_or_a_tzinfo(zone: object) -> None:
    with pytest.raises(TypeError, match="timezone must be"):
        time_facts(MOMENT, timezone=zone)  # type: ignore[arg-type]


# --- in policies -----------------------------------------------------------------------------

OFFICE_HOURS = AttributePolicy(
    AllOf(
        ContextAttribute("time.weekday").less_than_or_equal(5),
        ContextAttribute("time.minute_of_day").greater_than_or_equal(9 * 60),
        ContextAttribute("time.minute_of_day").less_than(17 * 60 + 30),
    ),
    actions={"payout.approve"},
    name="office_hours",
)
UNTIL_IT_EXPIRES = AttributePolicy(
    ContextAttribute("time.epoch").less_than(ResourceAttribute("expires_at")),
    actions={"link.open"},
    name="unexpired_link",
)
ALICE = Subject("7")


def at(*moment: int, zone: str = "Europe/London") -> dict[str, object]:
    return {"time": time_facts(datetime(*moment, tzinfo=ZoneInfo(zone)), timezone=zone)}


def test_an_office_hours_rule_reads_the_facts_and_survives_serialization() -> None:
    for policy in (OFFICE_HOURS, loads_policy(dumps_policy(OFFICE_HOURS))):
        engine = AuthorizationEngine([policy])

        def allowed(context: dict[str, object], engine: AuthorizationEngine = engine) -> bool:
            return engine.authorize(ALICE, "payout.approve", context=context).allowed

        assert allowed(at(2027, 3, 15, 9, 0))  # Monday 09:00
        assert allowed(at(2027, 3, 19, 17, 29))  # Friday 17:29
        assert not allowed(at(2027, 3, 19, 17, 30))  # Friday 17:30
        assert not allowed(at(2027, 3, 15, 8, 59))
        assert not allowed(at(2027, 3, 13, 12, 0))  # Saturday
        # Nine in the morning in London is not office hours measured in Tokyo's facts.
        london_nine = datetime(2027, 3, 15, 9, 0, tzinfo=ZoneInfo("Europe/London"))
        assert not allowed({"time": time_facts(london_nine, timezone="Asia/Tokyo")})


def test_a_rule_without_the_facts_grants_nothing() -> None:
    engine = AuthorizationEngine([OFFICE_HOURS, UNTIL_IT_EXPIRES])

    assert not engine.authorize(ALICE, "payout.approve").allowed
    assert not engine.authorize(ALICE, "payout.approve", context={"time": {}}).allowed
    # A client-style string is not a number: the comparison cannot hold.
    assert not engine.authorize(
        ALICE, "payout.approve", context={"time": {"weekday": "1", "minute_of_day": "600"}}
    ).allowed


def test_a_grant_that_ends_compares_the_epoch_with_a_stored_time() -> None:
    engine = AuthorizationEngine([UNTIL_IT_EXPIRES])
    expires = int(MOMENT.timestamp())
    link = Resource("link", "1", {"expires_at": expires})

    def opens(moment: float) -> bool:
        return engine.authorize(
            ALICE, "link.open", link, context={"time": time_facts(moment)}
        ).allowed

    assert opens(expires - 1) and opens(expires - 0.25)
    assert not opens(expires) and not opens(expires + 1)
    assert not engine.authorize(
        ALICE, "link.open", Resource("link", "2"), context={"time": time_facts(expires - 1)}
    ).allowed

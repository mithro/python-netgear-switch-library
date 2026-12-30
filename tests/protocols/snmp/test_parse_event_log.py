"""The vendor event-log table, parsed from two real captures.

``tests/fixtures/snmp/gsm7252ps_event_log.txt`` and ``gsm7228ps_event_log.txt``
are the whole 256-entry table of a GSM7252PS (vendor base 4526.10) and an S3300
(4526.11), read over SNMP on 12 December 2026 about 14:03:30 in UTC+10:30, with
``sysUpTime``, the total (``.1.0``) and the unviewed count (``.3.0``) beside
them. The index column is dropped: it equals the row instance in every row of
both captures, and the reader does not read it.

What the captures show, and what these tests pin:

* the newest event sits at index ``(total - 1) % 256`` -- 104 of 256 on the
  GSM7252PS (total 12137), 188 on the S3300 (total 3773) -- and the times only
  ever go forward from the next index round to that one;
* the GSM7252PS has no clock set: its times count from 1 January 1970 at its
  start ("MAY 23 03:59:34 1970" against a sysUpTime of 142 days 3:59:35);
* the S3300 has a clock set. Its newest text is "Dec 12 02:25:46 2026" against
  a read at 14:03:30 local (03:33:30 UTC): it is either 1 h 07 m 44 s before
  the read, if the text is UTC, or 11 h 37 m 44 s before it, if the text is
  local. The capture cannot tell which, so the library keeps the text as it
  stands and gives no age.
"""

from __future__ import annotations

import datetime
import itertools
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from netgear_switch.protocols.snmp import oids, parse
from netgear_switch.protocols.snmp.client import SnmpError, SnmpRow
from netgear_switch.registry import get_model
from netgear_switch.transport.sync.snmp_netsnmp_cli import parse_netsnmp_lines

if TYPE_CHECKING:
    from netgear_switch.models import EventLog

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "snmp"


def _capture(key: str) -> list[SnmpRow]:
    text = (FIXTURES / f"{key}_event_log.txt").read_text()
    return parse_netsnmp_lines("".join(f".{line}\n" for line in text.splitlines()))


def _parse(key: str, **override: list[SnmpRow]) -> EventLog:
    vo = oids.vendor_oids(get_model(key))
    rows = _capture(key)

    def under(base: str) -> list[SnmpRow]:
        return [r for r in rows if r.oid.startswith(base + ".")]

    def scalar(oid: str) -> list[SnmpRow]:
        return [r for r in rows if r.oid == oid]

    args = {
        "total": scalar(vo.event_log_total),
        "up_time": scalar(oids.SYS_UP_TIME),
        "times": under(vo.event_log_time),
        "messages": under(vo.event_log_message),
        "total_after": scalar(vo.event_log_total),
        "up_time_after": scalar(oids.SYS_UP_TIME),
    }
    args.update(override)
    return parse.parse_event_log(
        args["total"],
        args["up_time"],
        args["times"],
        args["messages"],
        args["total_after"],
        args["up_time_after"],
        time_base=vo.event_log_time,
        message_base=vo.event_log_message,
    )


def _clock(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text.title(), "%b %d %H:%M:%S %Y")


@pytest.mark.parametrize("key", ["gsm7252ps", "gsm7228ps"])
def test_every_row_of_the_table_comes_back_newest_first(key: str) -> None:
    log = _parse(key)
    assert len(log.events) == 256
    stamps = [_clock(e.time_text) for e in log.events]
    # Newest first: never later than the one before it. Equal is allowed -- two
    # events can share a second.
    assert all(a >= b for a, b in itertools.pairwise(stamps))
    # ... and the wrap really is crossed: the table's own index order is NOT
    # time order (the oldest row is not index 0).
    time_base = oids.vendor_oids(get_model(key)).event_log_time + "."
    raw = [_clock(str(r.value)) for r in _capture(key) if r.oid.startswith(time_base)]
    assert raw != sorted(raw)


def test_gsm7252ps_has_no_clock_so_its_events_have_an_age() -> None:
    log = _parse("gsm7252ps")
    assert log.total == 12137
    newest, oldest = log.events[0], log.events[-1]
    # Table index 104 of 256: sysUpTime is 142 days 3:59:35, the event 3:59:34.
    assert (newest.time_text, newest.message) == (
        "MAY 23 03:59:34 1970",
        "Link Down: 1/0/16",
    )
    assert newest.age_seconds == 1
    # Table index 105: 142 days 3:30:44 after the start.
    assert oldest.time_text == "MAY 23 03:30:44 1970"
    assert oldest.age_seconds == (142 * 86400 + 3 * 3600 + 59 * 60 + 35) - (
        142 * 86400 + 3 * 3600 + 30 * 60 + 44
    )
    assert all(e.age_seconds is not None and e.age_seconds >= 0 for e in log.events)


def test_events_in_one_second_keep_the_tables_order() -> None:
    log = _parse("gsm7252ps")
    messages = [(e.time_text, e.message) for e in log.events]
    # Table indices 11 and 12 share 03:48:33; 12 is the later row, so it is the
    # newer event and comes first.
    first = messages.index(("MAY 23 03:48:33 1970", "Link Down: 1/0/12"))
    assert messages[first + 1] == ("MAY 23 03:48:33 1970", "Link Up: 1/0/16")


def test_s3300_has_a_clock_so_the_text_stays_as_it_stands_and_has_no_age() -> None:
    log = _parse("gsm7228ps")
    assert log.total == 3773
    assert log.events[0].time_text == "Dec 12 02:25:46 2026"
    assert log.events[0].message == "Link Down: 1/g14"
    assert log.events[-1].time_text == "Dec 10 13:40:32 2026"
    assert all(e.age_seconds is None for e in log.events)
    # The firmware's own padding is kept, not tidied.
    assert any(e.message.endswith("1/xg51   ") for e in log.events)
    assert "PoE: 1/g14     power down" in {e.message for e in log.events}


def test_the_s3300_names_a_port_as_1_g_n_and_its_uplinks_1_xg_n() -> None:
    names = {e.message for e in _parse("gsm7228ps").events}
    assert "Link Up: 1/g14" in names
    assert any("1/xg51" in m for m in names)


def _synthetic(
    rows: list[tuple[str, str]],
    total: int | None = None,
    up: int = 100_000,
    n_after: int | None = None,
    up_after: int | None = None,
) -> EventLog:
    vo = oids.vendor_oids(get_model("gsm7252ps"))
    n = len(rows) if total is None else total
    return parse.parse_event_log(
        [SnmpRow(vo.event_log_total, n, "INTEGER")],
        [SnmpRow(oids.SYS_UP_TIME, up, "Timeticks")],
        [
            SnmpRow(f"{vo.event_log_time}.{i}", t, "STRING")
            for i, (t, _m) in enumerate(rows)
        ],
        [
            SnmpRow(f"{vo.event_log_message}.{i}", m, "STRING")
            for i, (_t, m) in enumerate(rows)
        ],
        [SnmpRow(vo.event_log_total, n_after or n, "INTEGER")],
        [
            SnmpRow(
                oids.SYS_UP_TIME, up_after if up_after is not None else up, "Timeticks"
            )
        ],
        time_base=vo.event_log_time,
        message_base=vo.event_log_message,
    )


def test_a_table_that_has_not_filled_yet_is_read_from_index_zero() -> None:
    log = _synthetic(
        [
            ("Jan 01 00:00:01 1970", "a"),
            ("Jan 01 00:00:02 1970", "b"),
            ("Jan 01 00:00:03 1970", "c"),
        ]
    )
    assert [e.message for e in log.events] == ["c", "b", "a"]
    assert [e.age_seconds for e in log.events] == [997, 998, 999]


def test_an_empty_log_is_an_empty_log() -> None:
    log = _synthetic([])
    assert (log.total, log.events) == (0, ())


def test_a_single_digit_day_may_be_padded_with_a_space() -> None:
    log = _synthetic([("Jan  1 00:00:01 1970", "a")])
    assert log.events[0].age_seconds == 999


def _rows(key: str) -> dict[str, list[SnmpRow]]:
    vo = oids.vendor_oids(get_model(key))
    rows = _capture(key)
    return {
        "times": [r for r in rows if r.oid.startswith(vo.event_log_time + ".")],
        "messages": [r for r in rows if r.oid.startswith(vo.event_log_message + ".")],
    }


def test_a_missing_row_raises() -> None:
    parts = _rows("gsm7252ps")
    with pytest.raises(SnmpError, match="does not match its total"):
        _parse("gsm7252ps", times=parts["times"][1:])


def test_a_message_missing_for_a_time_raises() -> None:
    parts = _rows("gsm7252ps")
    with pytest.raises(SnmpError, match="does not match its total"):
        _parse("gsm7252ps", messages=parts["messages"][:-1])


def test_a_total_that_does_not_fit_the_table_raises() -> None:
    vo = oids.vendor_oids(get_model("gsm7252ps"))
    # A total below one lap with a full table cannot be ordered: it was never
    # captured, so it is refused rather than guessed at.
    short = [SnmpRow(vo.event_log_total, 10, "INTEGER")]
    with pytest.raises(SnmpError, match="does not match its total"):
        _parse("gsm7252ps", total=short, total_after=short)


def test_events_logged_during_the_walk_drop_only_the_rows_they_overwrote() -> None:
    """Total 12137 -> 12140: events 12137..12139 wrote rows 105, 106, 107, which
    held events 11881..11883 when the walk began. Those three go; the other 253
    rows held still, so the 253 events numbered below 12137 come back, newest
    first, with total as read BEFORE the walk."""
    vo = oids.vendor_oids(get_model("gsm7252ps"))
    full = _parse("gsm7252ps")
    later = [SnmpRow(vo.event_log_total, 12140, "INTEGER")]
    log = _parse("gsm7252ps", total_after=later)
    assert log.total == 12137
    assert len(log.events) == 253 == 256 - 3
    assert log.events == full.events[:253]  # the three oldest are the ones lost


def test_a_read_the_log_lapped_raises() -> None:
    vo = oids.vendor_oids(get_model("gsm7252ps"))
    for n in (12137 + 256, 12137 + 1000):
        later = [SnmpRow(vo.event_log_total, n, "INTEGER")]
        with pytest.raises(SnmpError, match="replaced every row"):
            _parse("gsm7252ps", total_after=later)
    just_under = [SnmpRow(vo.event_log_total, 12137 + 255, "INTEGER")]
    assert len(_parse("gsm7252ps", total_after=just_under).events) == 1


def test_a_total_that_went_down_means_a_restart_and_raises() -> None:
    vo = oids.vendor_oids(get_model("gsm7252ps"))
    earlier = [SnmpRow(vo.event_log_total, 5, "INTEGER")]
    with pytest.raises(SnmpError, match="restarted"):
        _parse("gsm7252ps", total_after=earlier)


def test_an_uptime_that_went_down_is_a_wrap_not_a_restart() -> None:
    """Only the total going down proves a restart; sysUpTime also wraps."""
    log = _parse("gsm7252ps", up_time=[SnmpRow(oids.SYS_UP_TIME, 5, "Timeticks")])
    # sysUpTime 0.05 s but the newest stamp is 142 days in: one wrap has passed,
    # so the switch has been up 2**32 + 5 ticks.
    stamp = 142 * 86400 + 3 * 3600 + 59 * 60 + 34
    assert log.events[0].age_seconds == (_WRAP + 5) // 100 - stamp


def test_rows_that_appeared_during_a_walk_of_an_unfilled_table_are_left_out() -> None:
    rows = [("Jan 01 00:00:01 1970", "a"), ("Jan 01 00:00:02 1970", "b")]
    rows += [("Jan 01 00:00:03 1970", "new")]  # row 2, logged during the walk
    log = _synthetic(rows, total=2, n_after=3)
    assert [e.message for e in log.events] == ["b", "a"]
    assert log.total == 2


def test_an_unfilled_table_that_wrapped_during_the_walk_drops_the_overwritten() -> None:
    # 255 events at the start, 258 after: events 255, 256, 257 went to rows
    # 255, 0, 1, so rows 0 and 1 (events 0 and 1) were overwritten.
    rows = [(f"Jan 01 00:{i // 60:02d}:{i % 60:02d} 1970", f"e{i}") for i in range(256)]
    log = _synthetic(rows, total=255, up=100_000, n_after=258)
    assert [e.message for e in log.events][:2] == ["e254", "e253"]
    assert len(log.events) == 253
    assert log.events[-1].message == "e2"


def test_an_unexpected_extra_row_raises() -> None:
    with pytest.raises(SnmpError, match="should not exist"):
        _synthetic(
            [("Jan 01 00:00:01 1970", "a"), ("Jan 01 00:00:02 1970", "b")], total=1
        )


def test_a_total_that_is_not_a_number_raises() -> None:
    vo = oids.vendor_oids(get_model("gsm7252ps"))
    bad = [SnmpRow(vo.event_log_total, "many", "STRING")]
    with pytest.raises(SnmpError, match="not a count"):
        _parse("gsm7252ps", total=bad, total_after=bad)


def test_a_missing_uptime_raises() -> None:
    with pytest.raises(SnmpError, match="sysUpTime"):
        _parse("gsm7252ps", up_time=[])


@pytest.mark.parametrize(
    "text",
    [
        "garbage",
        "2026-12-10 18:38:17",
        "Foo 10 18:38:17 2026",
        "Dec 10 18:38 2026",
        "Feb 30 18:38:17 2026",
        "Dec 10 25:38:17 2026",
    ],
)
def test_a_time_text_of_another_form_raises(text: str) -> None:
    with pytest.raises(SnmpError, match="event time"):
        _synthetic([(text, "a")])


def test_a_gap_in_the_indices_raises() -> None:
    vo = oids.vendor_oids(get_model("gsm7252ps"))
    with pytest.raises(SnmpError, match="does not match its total"):
        parse.parse_event_log(
            [SnmpRow(vo.event_log_total, 2, "INTEGER")],
            [SnmpRow(oids.SYS_UP_TIME, 1, "Timeticks")],
            [
                SnmpRow(f"{vo.event_log_time}.0", "Jan 01 00:00:00 1970", "STRING"),
                SnmpRow(f"{vo.event_log_time}.5", "Jan 01 00:00:00 1970", "STRING"),
            ],
            [
                SnmpRow(f"{vo.event_log_message}.0", "a", "STRING"),
                SnmpRow(f"{vo.event_log_message}.5", "b", "STRING"),
            ],
            [SnmpRow(vo.event_log_total, 2, "INTEGER")],
            [SnmpRow(oids.SYS_UP_TIME, 1, "Timeticks")],
            time_base=vo.event_log_time,
            message_base=vo.event_log_message,
        )


def _stamp(seconds: int) -> str:
    """The text a switch with no clock writes for ``seconds`` of uptime."""
    when = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=seconds)
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun"]
    months += ["Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    return f"{months[when.month - 1]} {when.day:02d} {when:%H:%M:%S} {when.year}"


_DAY = 86400
_WRAP = 2**32  # ticks


def _aged(uptime_seconds: int, *stamp_seconds: int) -> list[int | None]:
    """Ages of events stamped at ``stamp_seconds`` of uptime (oldest first in
    the ring), when the switch has been up ``uptime_seconds`` and sysUpTime
    shows that modulo its 32-bit wrap."""
    rows = [(_stamp(t), f"e{t}") for t in stamp_seconds]
    log = _synthetic(rows, up=(uptime_seconds * 100) % _WRAP)
    return [e.age_seconds for e in log.events]


@pytest.mark.parametrize("day", [364, 366, 496, 498, 600])
def test_the_age_survives_the_year_and_the_uptime_wrap(day: int) -> None:
    """An old row (day 50) is left in the ring beside a recent one. On day 366
    the stamps read 1971; on day 498 sysUpTime has wrapped; on day 600 an event
    of day 50 is 550 days old, not 52.9."""
    up = day * _DAY + 7
    recent = up - 30
    assert _aged(up, 50 * _DAY, recent) == [30, (day - 50) * _DAY + 7]
    if day == 366:
        assert _stamp(recent).endswith("1971")


def test_a_stamp_a_little_ahead_of_sysuptime_is_age_zero_not_a_wrap() -> None:
    up = 100 * _DAY
    assert _aged(up, up - 10, up + 59) == [0, 10]
    # ... and 61 s ahead is a wrap: the switch has been up one wrap longer.
    ages = _aged(up, up + 61)
    assert ages == [(_WRAP // 100) - 61]


def test_an_age_is_none_from_the_year_2000_on_and_never_an_error() -> None:
    log = _synthetic([("Dec 10 18:38:17 2026", "a"), ("Jan  1 00:00:00 1999", "b")])
    ages = [e.age_seconds for e in log.events]
    assert ages[0] is not None  # 1999: still an uptime stamp
    assert ages[1] is None  # 2026: a clock is set
    assert _synthetic([("Dec 10 18:38:17 2026", "a")]).events[0].age_seconds is None


def test_with_nothing_logged_since_a_wrap_the_age_is_too_small_by_whole_wraps() -> None:
    """The one case that cannot be seen: up 498 days (sysUpTime reads 0.9 days)
    and the only stamp is half a day in -- before the wrap, so it looks like
    0.4 days ago instead of 497.5."""
    up = 498 * _DAY
    (age,) = _aged(up, _DAY // 2)
    true_age = up - _DAY // 2
    assert abs((true_age - age) - _WRAP // 100) <= 1


def test_the_tolerance_edge_is_sixty_seconds() -> None:
    """A stamp 60 s ahead of sysUpTime is age 0; 61 s is a wrap. A tolerance
    of 59 would make the first a wrap, so this pins the constant."""
    up = 100 * _DAY
    assert _aged(up, up + 60) == [0]
    assert _aged(up, up + 61) == [_WRAP // 100 - 61]
    assert _aged(up, up + 59) == [0]


def test_a_lower_uptime_at_the_end_with_the_total_unchanged_is_a_restart() -> None:
    rows = [("Jan 01 00:00:01 1970", "a")]
    with pytest.raises(SnmpError, match="restarted during the read"):
        _synthetic(rows, up=500_000, up_after=1_000)


def test_a_lower_uptime_after_a_wrap_is_not_a_restart() -> None:
    """The read began 5 s before the 32-bit wrap and ended after it."""
    rows = [("Jan 01 00:00:01 1970", "a")]
    log = _synthetic(rows, up=_WRAP - 500, up_after=300)
    assert [e.message for e in log.events] == ["a"]


def test_a_start_just_outside_the_wrap_window_is_a_restart() -> None:
    rows = [("Jan 01 00:00:01 1970", "a")]
    with pytest.raises(SnmpError, match="restarted during the read"):
        _synthetic(rows, up=_WRAP - 60_001, up_after=300)

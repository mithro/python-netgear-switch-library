"""``ngsw events``: the switch's own event log, newest first."""

from __future__ import annotations

import io
import json

import pytest

from netgear_switch.cli import context
from netgear_switch.cli.main import main
from netgear_switch.errors import ConfigError
from netgear_switch.models import Event, EventLog
from netgear_switch.registry import Backend, get_model

# Shaped like the S3300 capture of 12 Dec 2026: padded messages, no age.
_EVENTS = (
    Event("Link Down: 1/g14", "Dec 12 02:25:46 2026", None),
    Event("Link Up: 1/g14", "Dec 12 02:25:37 2026", None),
    Event("PoE: 1/g14     power up", "Dec 12 02:25:30 2026", None),
    Event("Link Up: 1/g142", "Dec 12 02:25:20 2026", None),
    Event("Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ", "x", None),
)


class _Switch:
    def __init__(self, events: tuple[Event, ...] = _EVENTS) -> None:
        self.model = get_model("gsm7228ps")
        self.host = "192.0.2.1"
        self._events = events
        self.calls: list[str] = []
        self.closed = 0

    def close(self) -> None:
        self.closed += 1

    def resolve_backend(self, backend=None):
        return Backend.SNMP

    def _event_log_port_name(self, port: int, backend=None) -> str:
        self.calls.append("port_name")
        if port != 14:
            raise ConfigError(f"port {port} is not a port of this switch")
        return "1/g14"

    def get_event_log(self) -> EventLog:
        self.calls.append("get_event_log")
        return EventLog(total=3773, events=self._events)


def _run(argv: list[str], switch: object) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, switch_factory=lambda a, c: switch, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def test_prints_the_total_and_the_events_newest_first() -> None:
    code, out, _ = _run(["events"], _Switch())
    assert code == context.EXIT_OK
    lines = out.splitlines()
    assert lines[0] == "events logged since the switch started: 3773"
    assert "Link Down: 1/g14" in lines[2]
    assert "Dec 12 02:25:46 2026" in lines[2]
    assert lines[2].index("-") < lines[2].index("Dec")  # no age: shown as "-"


def test_an_age_is_printed_when_there_is_one() -> None:
    code, out, _ = _run(["events"], _Switch((Event("a", "MAY 23 03:59:34 1970", 7),)))
    assert code == context.EXIT_OK
    assert "7" in out.splitlines()[2].split("  ")[0]


def test_limit_keeps_the_newest() -> None:
    _, out, _ = _run(["events", "--limit", "2"], _Switch())
    assert "1/g14" in out
    assert "power up" not in out


def test_the_default_limit_is_fifty() -> None:
    many = tuple(Event(f"m{i}", "t", None) for i in range(80))
    _, out, _ = _run(["events"], _Switch(many))
    assert out.count("\n") == 2 + 50  # header, column heads, 50 events


def test_port_names_the_port_by_the_switchs_own_name() -> None:
    switch = _Switch()
    code, out, _ = _run(["events", "--port", "14"], switch)
    assert code == context.EXIT_OK
    assert "Link Down: 1/g14" in out
    assert "power up" in out
    # A whole-word match: 1/g142 is another port, 1/xg51 is not this one.
    assert "1/g142" not in out
    assert "xg51" not in out
    # The slow table read comes after the quick port lookup.
    assert switch.calls == ["port_name", "get_event_log"]


def test_a_port_the_switch_lacks_fails_before_the_slow_read() -> None:
    switch = _Switch()
    code, _, err = _run(["events", "--port", "99"], switch)
    assert code != context.EXIT_OK
    assert "port 99" in err
    assert switch.calls == ["port_name"]


def test_json_carries_every_field() -> None:
    code, out, _ = _run(["--json", "events", "--limit", "1"], _Switch())
    assert code == context.EXIT_OK
    assert json.loads(out) == {
        "total": 3773,
        "events": [
            {
                "message": "Link Down: 1/g14",
                "time_text": "Dec 12 02:25:46 2026",
                "age_seconds": None,
            }
        ],
    }


def test_no_events_says_so() -> None:
    _, out, _ = _run(["events", "--port", "14"], _Switch(()))
    assert out.splitlines() == [
        "events logged since the switch started: 3773",
        "no events",
    ]


def test_a_limit_below_one_is_a_usage_error(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        _run(["events", "--limit", "0"], _Switch())
    assert exc.value.code == 2
    assert "at least 1" in capsys.readouterr().err


def test_the_port_is_chosen_before_the_limit_is_applied() -> None:
    """The newest two events are for other ports; ``--port 14 --limit 1`` must
    still give port 14's newest, not an empty list."""
    events = (
        Event("Link Up: 1/g3", "t3", None),
        Event("Link Down: 1/g3", "t2", None),
        Event("Link Up: 1/g14", "t1", None),
        Event("Link Down: 1/g14", "t0", None),
    )
    _, out, _ = _run(["events", "--port", "14", "--limit", "1"], _Switch(events))
    assert "Link Up: 1/g14" in out
    assert "Link Down: 1/g14" not in out
    assert "no events" not in out


def test_a_backend_that_cannot_serve_it_is_refused_before_the_port_is_looked_up() -> (
    None
):
    """HTTP would ask for a password when the port is looked up; the refusal comes
    first and says so, with the port given."""
    from netgear_switch.sync_api import SyncSwitch

    switch = SyncSwitch(get_model("gsm7252ps"), host="192.0.2.1", backend=Backend.HTTP)
    code, _, err = _run(["events", "--port", "14"], switch)
    assert code != context.EXIT_OK
    assert "cannot serve get_event_log" in err
    assert "password" not in err


@pytest.mark.parametrize("extra", [[], ["--port", "99"]])
def test_the_switch_is_closed_whether_or_not_the_read_worked(extra: list[str]) -> None:
    switch = _Switch()
    code, _, _ = _run(["events", *extra], switch)
    assert (code == context.EXIT_OK) is (not extra)
    assert switch.closed == 1

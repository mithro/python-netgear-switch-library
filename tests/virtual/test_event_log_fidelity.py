# tests/virtual/test_event_log_fidelity.py
"""The fake must serve the event log as the two captured switches did.

The expectations come from the committed capture text
(``tests/fixtures/snmp/*_event_log.txt``, parsed by the pure parser), while the
mock is seeded from ``virtual/event_logs.py`` -- a separate transcription -- and
answers over a real SNMP socket. So a reader that agrees with the capture is
agreeing with the wire, not with a value both sides computed.

Observed 12 December 2026: GSM7252PS, vendor base 4526.10, sysUpTime
142 days 3:59:35, total 12137; S3300-52X, vendor base 4526.11, sysUpTime
21 days 20:01:01, total 3773.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from netgear_switch import SyncSwitch
from netgear_switch.errors import UnsupportedCapabilityError
from netgear_switch.protocols.snmp import oids, parse
from netgear_switch.protocols.snmp.client import SnmpError
from netgear_switch.registry import Backend, get_model
from netgear_switch.snmp_read import AsyncSnmpReader, SnmpReader
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import (
    NetsnmpCliClient,
    parse_netsnmp_lines,
)
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from netgear_switch.protocols.snmp.client import SnmpRow

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "snmp"
MEASURED = ("gsm7252ps", "gsm7228ps")


def _from_capture(key: str):
    vo = oids.vendor_oids(get_model(key))
    text = (FIXTURES / f"{key}_event_log.txt").read_text()
    rows = parse_netsnmp_lines("".join(f".{line}\n" for line in text.splitlines()))

    def scalar(oid: str) -> list[SnmpRow]:
        return [r for r in rows if r.oid == oid]

    return parse.parse_event_log(
        scalar(vo.event_log_total),
        scalar(oids.SYS_UP_TIME),
        [r for r in rows if r.oid.startswith(vo.event_log_time + ".")],
        [r for r in rows if r.oid.startswith(vo.event_log_message + ".")],
        scalar(vo.event_log_total),
        scalar(oids.SYS_UP_TIME),
        time_base=vo.event_log_time,
        message_base=vo.event_log_message,
    )


@pytest.mark.parametrize("key", MEASURED)
def test_the_fake_answers_what_the_capture_holds(key: str) -> None:
    with VirtualSwitch(model=key) as mock:
        client = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        log = SnmpReader(client, get_model(key)).get_event_log()
    assert log == _from_capture(key)


@pytest.mark.parametrize("key", MEASURED)
def test_the_async_reader_answers_the_same(key: str) -> None:
    with VirtualSwitch(model=key) as mock:
        client = PysnmpClient(mock.host, mock.community, port=mock.port)
        log = asyncio.run(AsyncSnmpReader(client, get_model(key)).get_event_log())
    assert log == _from_capture(key)


@pytest.mark.parametrize("key", MEASURED)
def test_the_facade_serves_it_over_snmp(key: str) -> None:
    with VirtualSwitch(model=key) as mock:
        snmp = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        switch = SyncSwitch(get_model(key), host=mock.host, snmp_client=snmp)
        assert switch.get_event_log(backend=Backend.SNMP) == _from_capture(key)


def test_a_model_with_no_capture_serves_no_event_log() -> None:
    """The M4300s share the 4526.10 family but were never captured: the mock
    publishes nothing there, and the reader names the missing proof."""
    with VirtualSwitch(model="m4300-24x") as mock:
        client = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        with pytest.raises(UnsupportedCapabilityError, match="UNVERIFIED"):
            SnmpReader(client, get_model("m4300-24x")).get_event_log()


def test_a_model_with_no_vendor_subtree_refuses_rather_than_answering_empty() -> None:
    with VirtualSwitch(model="gs728tpp") as mock:
        client = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        with pytest.raises(UnsupportedCapabilityError, match="vendor"):
            SnmpReader(client, get_model("gs728tpp")).get_event_log()


def test_the_other_backends_refuse_by_name() -> None:
    """No CLI command or web page for the event log has been captured, so each
    of these refuses rather than answering empty."""
    from netgear_switch.cli_read import CliReader
    from netgear_switch.http_read import AsyncHttpReader, HttpReader
    from netgear_switch.nsdp_read import AsyncNsdpReader, NsdpReader

    plus, fastpath = get_model("gs110emx"), get_model("gsm7252ps")
    readers = [
        NsdpReader(None, plus),  # type: ignore[arg-type]
        HttpReader(None, fastpath),  # type: ignore[arg-type]
        CliReader(None, fastpath),  # type: ignore[arg-type]
    ]
    for reader in readers:
        with pytest.raises(UnsupportedCapabilityError, match="event log"):
            reader.get_event_log()
    async_readers = [
        AsyncNsdpReader(None, plus),  # type: ignore[arg-type]
        AsyncHttpReader(None, fastpath),  # type: ignore[arg-type]
    ]
    for async_reader in async_readers:
        with pytest.raises(UnsupportedCapabilityError, match="event log"):
            asyncio.run(async_reader.get_event_log())


class _BusySwitchClient:
    """A real SNMP client that logs an event on the switch after each column
    walk, as a busy switch does during the ten-second read."""

    def __init__(
        self, mock: VirtualSwitch, key: str, *, after: tuple[str, ...], burst: int = 1
    ):
        self._inner = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        self._mock = mock
        vo = oids.vendor_oids(get_model(key))
        self._after = {
            {"time": vo.event_log_time, "message": vo.event_log_message}[c]: c
            for c in after
        }
        self.logged = 0
        self._burst = burst

    def get(self, oid_list):
        return self._inner.get(oid_list)

    def walk(self, base, *, max_repetitions=None):
        rows = self._inner.walk(base, max_repetitions=max_repetitions)
        if base in self._after:
            for _ in range(self._burst):
                self.logged += 1
                self._mock.log_event("MAY 23 03:59:35 1970", f"BUSY {self.logged}")
        return rows


@pytest.mark.parametrize(
    ("after", "lost"),
    [(("time",), 1), (("message",), 1), (("time", "message"), 2)],
)
def test_events_logged_mid_walk_never_make_a_mixed_row(after, lost) -> None:
    """GSM7252PS, total 12137: the next events overwrite rows 105, 106 ... the
    oldest ones. Logging one BETWEEN the time-column walk and the message-column
    walk leaves row 105 with an old time and a new message in what the walk
    returned. No event with that mixed pair may come out; the 255 (or 254) rows
    that held still come back, the total is the one read before the walk."""
    key = "gsm7252ps"
    expected = _from_capture(key)
    with VirtualSwitch(model=key) as mock:
        client = _BusySwitchClient(mock, key, after=after)
        log = SnmpReader(client, get_model(key)).get_event_log()
        assert client.logged == len(after)
        # the switch really did overwrite the rows the walk returned
        assert mock.state.event_log.rows[105][1] == "BUSY 1"
    assert log.total == 12137
    assert log.events == expected.events[: 256 - lost]
    assert not any("BUSY" in e.message for e in log.events)
    # every pair is one the capture holds, and its age is not negative
    pairs = {(e.time_text, e.message) for e in expected.events}
    assert all((e.time_text, e.message) in pairs for e in log.events)
    assert all(e.age_seconds is not None and e.age_seconds >= 0 for e in log.events)


def test_a_busy_s3300_loses_only_the_overwritten_row() -> None:
    key = "gsm7228ps"
    expected = _from_capture(key)
    with VirtualSwitch(model=key) as mock:
        client = _BusySwitchClient(mock, key, after=("time",))
        log = SnmpReader(client, get_model(key)).get_event_log()
    assert log.events == expected.events[:255]
    assert log.total == 3773


def test_a_walk_the_log_lapped_raises() -> None:
    key = "gsm7252ps"
    with VirtualSwitch(model=key) as mock:
        client = _BusySwitchClient(mock, key, after=("time",), burst=256)
        with pytest.raises(SnmpError, match="replaced every row"):
            SnmpReader(client, get_model(key)).get_event_log()


def test_port_selection_on_the_captured_logs() -> None:
    """The port is matched by the switch's own name as a whole word.

    * GSM7252PS: port 1 is ``1/0/1`` and must not match ``1/0/12`` or
      ``1/0/16`` (the capture holds both, and no event for port 1).
    * S3300: port 14 is ``1/g14``; it must match 14 and neither ``1/g4`` nor
      ``1/g142``-style names.
    * An uplink is named ``1/xg51``, and "events for that port" means every
      message that names it -- link, PoE and the 218 spanning-tree topology
      changes *received on* it.
    """
    fast = _from_capture("gsm7252ps")
    assert fast.for_port("1/0/1").events == ()
    assert fast.for_port("1/0/12").events
    assert all("1/0/12" in e.message for e in fast.for_port("1/0/12").events)
    assert not any("1/0/16" in e.message for e in fast.for_port("1/0/12").events)

    s3300 = _from_capture("gsm7228ps")
    port14 = s3300.for_port("1/g14").events
    assert port14
    assert all("1/g14" in e.message for e in port14)
    assert s3300.for_port("1/g4").events == ()
    assert {e.message for e in s3300.events if "1/g14" in e.message} == {
        e.message for e in port14
    }

    uplink = s3300.for_port("1/xg51").events
    assert len(uplink) == 218
    assert all(e.message.startswith("Spanning Tree Topology Change") for e in uplink)
    assert s3300.for_port("1/xg5").events == ()


class _AsyncBusyClient:
    """The async twin: a real pysnmp client, logging events after the time walk."""

    def __init__(self, mock: VirtualSwitch, key: str, burst: int = 1) -> None:
        self._inner = PysnmpClient(mock.host, mock.community, port=mock.port)
        self._mock = mock
        self._time = oids.vendor_oids(get_model(key)).event_log_time
        self._burst = burst
        self.logged = 0

    async def get(self, oid_list):
        return await self._inner.get(oid_list)

    async def walk(self, base, *, max_repetitions=None):
        rows = await self._inner.walk(base, max_repetitions=max_repetitions)
        if base == self._time:
            for _ in range(self._burst):
                self.logged += 1
                self._mock.log_event("MAY 23 03:59:35 1970", f"BUSY {self.logged}")
        return rows


@pytest.mark.parametrize("key", MEASURED)
def test_the_async_reader_on_a_busy_switch_returns_only_rows_that_held_still(
    key: str,
) -> None:
    expected = _from_capture(key)
    with VirtualSwitch(model=key) as mock:
        client = _AsyncBusyClient(mock, key, burst=2)
        log = asyncio.run(AsyncSnmpReader(client, get_model(key)).get_event_log())
        assert client.logged == 2
    assert log.total == expected.total
    assert log.events == expected.events[:254]
    assert not any("BUSY" in e.message for e in log.events)


def test_the_async_reader_raises_when_the_log_lapped() -> None:
    key = "gsm7252ps"
    with VirtualSwitch(model=key) as mock:
        client = _AsyncBusyClient(mock, key, burst=256)
        with pytest.raises(SnmpError, match="replaced every row"):
            asyncio.run(AsyncSnmpReader(client, get_model(key)).get_event_log())


def test_a_backend_that_cannot_serve_it_says_so_before_asking_for_a_password() -> None:
    from netgear_switch import AsyncSwitch

    model = get_model("gsm7252ps")
    for call in (
        lambda: SyncSwitch(model, host="192.0.2.1").get_event_log(backend=Backend.HTTP),
        lambda: asyncio.run(
            AsyncSwitch(model, host="192.0.2.1").get_event_log(backend=Backend.HTTP)
        ),
    ):
        with pytest.raises(UnsupportedCapabilityError) as exc:
            call()
        text = str(exc.value)
        assert "cannot serve the event log" in text
        assert "HTTP" in text
        assert "password" not in text


@pytest.mark.parametrize(
    ("key", "port", "name"),
    [
        ("gsm7252ps", 12, "1/0/12"),
        ("gsm7252ps", 1, "1/0/1"),
        ("gsm7228ps", 14, "1/g14"),
        ("gsm7228ps", 51, "1/xg51"),
    ],
)
def test_a_port_number_becomes_the_switchs_name_with_two_narrow_walks(
    key: str, port: int, name: str
) -> None:
    """Not get_ports: only the ifName and ifType columns are walked."""
    from netgear_switch.errors import ConfigError

    with VirtualSwitch(model=key) as mock:
        inner = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        walked: list[str] = []

        class Counting:
            def get(self, o):
                return inner.get(o)

            def walk(self, base, *, max_repetitions=None):
                walked.append(base)
                return inner.walk(base, max_repetitions=max_repetitions)

        reader = SnmpReader(Counting(), get_model(key))
        assert reader.get_port_name(port) == name
        assert walked == [oids.IF_NAME, oids.IF_TYPE]
        with pytest.raises(ConfigError, match="port 999 is not a port"):
            reader.get_port_name(999)
        aio = PysnmpClient(mock.host, mock.community, port=mock.port)
        assert (
            asyncio.run(AsyncSnmpReader(aio, get_model(key)).get_port_name(port))
            == name
        )
        with pytest.raises(ConfigError, match="not a port"):
            asyncio.run(AsyncSnmpReader(aio, get_model(key)).get_port_name(999))


def test_the_facades_name_a_port_over_snmp_only() -> None:
    from netgear_switch import AsyncSwitch

    key = "gsm7228ps"
    with VirtualSwitch(model=key) as mock:
        snmp = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        sync = SyncSwitch(get_model(key), host=mock.host, snmp_client=snmp)
        assert sync._event_log_port_name(51) == "1/xg51"
        aio = PysnmpClient(mock.host, mock.community, port=mock.port)
        switch = AsyncSwitch(get_model(key), host=mock.host, snmp_client=aio)
        assert asyncio.run(switch._event_log_port_name(14)) == "1/g14"


class _Recording:
    """Wraps a client; notes each walk's base and max_repetitions."""

    def __init__(self, inner, *, keep=None):
        self._inner, self._keep = inner, keep
        self.walks: list[tuple[str, int | None]] = []

    def get(self, oid_list):
        return self._inner.get(oid_list)

    def walk(self, base, *, max_repetitions=None):
        self.walks.append((base, max_repetitions))
        rows = self._inner.walk(base, max_repetitions=max_repetitions)
        return rows if self._keep is None else rows[: self._keep]


class _AsyncRecording:
    def __init__(self, inner):
        self._inner = inner
        self.walks: list[tuple[str, int | None]] = []

    async def get(self, oid_list):
        return await self._inner.get(oid_list)

    async def walk(self, base, *, max_repetitions=None):
        self.walks.append((base, max_repetitions))
        return await self._inner.walk(base, max_repetitions=max_repetitions)


@pytest.mark.parametrize("key", MEASURED)
def test_only_the_event_log_column_walks_ask_for_50_rows(key: str) -> None:
    model = get_model(key)
    vo = oids.vendor_oids(model)
    with VirtualSwitch(model=key) as mock:
        sync = _Recording(NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community))
        SnmpReader(sync, model).get_event_log()
        assert sync.walks == [
            (vo.event_log_time, 50),
            (vo.event_log_message, 50),
        ]
        sync.walks.clear()
        SnmpReader(sync, model).get_port_name(1)
        assert sync.walks
        assert all(n is None for _base, n in sync.walks)
        aio = _AsyncRecording(PysnmpClient(mock.host, mock.community, port=mock.port))
        asyncio.run(AsyncSnmpReader(aio, model).get_event_log())
        assert aio.walks == [
            (vo.event_log_time, 50),
            (vo.event_log_message, 50),
        ]


@pytest.mark.parametrize("key", MEASURED)
def test_an_event_log_truncated_to_50_rows_raises(key: str) -> None:
    """A device that stops a column walk at 50 rows must not pass as a log."""
    with VirtualSwitch(model=key) as mock:
        inner = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        reader = SnmpReader(_Recording(inner, keep=50), get_model(key))
        with pytest.raises(SnmpError, match="does not match its total"):
            reader.get_event_log()

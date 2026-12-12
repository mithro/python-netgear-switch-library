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

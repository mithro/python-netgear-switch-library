"""Per-port PoE configuration, compared backend against backend.

Each backend is driven directly. ``CONFIG`` says which fields each one's answer
carries, so a parser that stops filling one, or starts guessing one, fails here.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from http_specs import reads_verified
from netgear_switch.aio_api import AsyncSwitch
from netgear_switch.cli import format as fmt
from netgear_switch.cli_read import CliReader
from netgear_switch.cli_write import CliWriter
from netgear_switch.errors import CliCommandError, HttpUnexpectedPageError
from netgear_switch.http_read import AsyncHttpReader, HttpReader
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.mcp import server as mcp_server
from netgear_switch.models import (
    PoEClass,
    PoELimitType,
    PoEPowerMode,
    PoEPriority,
    PoEStatus,
)
from netgear_switch.protocols.cli import parse as cli_parse
from netgear_switch.protocols.http import parse as http_parse
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp import parse as snmp_parse
from netgear_switch.protocols.snmp.client import SnmpError, SnmpRow
from netgear_switch.registry import Backend, get_model
from netgear_switch.snmp_read import AsyncSnmpReader, SnmpReader
from netgear_switch.snmp_write import AsyncSnmpWriter, SnmpWriter
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Iterable

    from netgear_switch.protocols.snmp.write import SetVarbind

_FIX = Path(__file__).parent / "fixtures"

_ALL = {
    "power_mode",
    "priority",
    "limit_type",
    "power_limit_mw",
    "max_power_mw",
    "detection_type",
    "pd_class",
}
_FASTPATH = {
    "http": _ALL,
    "cli": {"max_power_mw", "pd_class"},
    "snmp": {"priority", "pd_class"},
}
#: model -> backend -> the configuration fields a capture proves it carries.
CONFIG: dict[str, dict[str, set[str]]] = {
    "gsm7252ps": _FASTPATH,
    "gsm7228ps": _FASTPATH,
    "m4300-16x": _FASTPATH,
    "gs728tpp": {
        "http": {"priority", "power_limit_mw", "pd_class"},
        "snmp": {"priority", "pd_class"},
    },
    "gs305ep": {"http": set()},
}
_PAGES = {
    "gsm7252ps": "gsm7252ps_poeInterfaceConfiguration.html",
    "gsm7228ps": "gsm7228ps_poeInterfaceConfiguration.html",
    "m4300-16x": "m4300_16x_poeInterfaceConfiguration.html",
    "gs728tpp": "gs728tpp_poe.xml",
}
_CLI = {
    "gsm7252ps": "gsm7252ps_show_poe_port_info_all.txt",
    "gsm7228ps": "gsm7228ps_poe.txt",
    "m4300-16x": "m4300_16x_show_poe_port_info_all.txt",
}


_SNMP = {
    "gsm7252ps": "gsm7252ps_poe.txt",
    "gsm7228ps": "gsm7228ps_poe.txt",
    "m4300-16x": "m4300_16x_poe.txt",
    "gs728tpp": "gs728tpp_poe.txt",
}


def _by_port(entries: Iterable[PoEStatus]) -> dict[int, PoEStatus]:
    return {p.port: p for p in entries}


def _captured_http(key: str) -> dict[int, PoEStatus]:
    text = (_FIX / "http" / _PAGES[key]).read_text()
    if key == "gs728tpp":
        return _by_port(http_parse.parse_goahead_poe(text))
    spec = http_spec(get_model(key))
    return _by_port(http_parse.parse_xe_poe(text, spec.poe_headers, spec.poe_labels))


def _captured_snmp(key: str, column: int) -> dict[int, int]:
    """port -> value of one pethPsePortTable column, from the 2026-12-30 walk."""
    text = (_FIX / "snmp" / _SNMP[key]).read_text()
    prefix = re.escape(f".{oids.PETH_PSE_PORT_TABLE}.{column}.1.")
    row = rf"^{prefix}(\d+) = INTEGER: (\d+)$"
    return {int(p): int(v) for p, v in re.findall(row, text, re.MULTILINE)}


def _captured_cli(key: str) -> dict[int, PoEStatus]:
    return _by_port(cli_parse.parse_poe((_FIX / "cli" / _CLI[key]).read_text()))


def _read(sw: VirtualSwitch, backend: str) -> dict[int, PoEStatus]:
    model = get_model(sw.state.model_key)
    if backend == "cli":
        return _by_port(CliReader(sw.cli_session(), model).get_poe())
    if backend == "snmp":
        client = NetsnmpCliClient(f"{sw.host}:{sw.port}", "public")
        return _by_port(SnmpReader(client, model).get_poe())
    http = HttpClient(f"127.0.0.1:{sw.http_port}", "password", http_spec(model))
    try:
        http.login()
        return _by_port(HttpReader(http, model).get_poe())
    finally:
        http.close()


async def _read_http_async(sw: VirtualSwitch) -> dict[int, PoEStatus]:
    model = get_model(sw.state.model_key)
    http = AsyncHttpClient(f"127.0.0.1:{sw.http_port}", "password", http_spec(model))
    try:
        await http.login()
        return _by_port(await AsyncHttpReader(http, model).get_poe())
    finally:
        await http.aclose()


async def _read_snmp_async(sw: VirtualSwitch) -> dict[int, PoEStatus]:
    client = PysnmpClient(sw.host, "public", port=sw.port)
    reader = AsyncSnmpReader(client, get_model(sw.state.model_key))
    return _by_port(await reader.get_poe())


def _carried(entries: dict[int, PoEStatus]) -> set[str]:
    """The configuration fields filled in, which must be the same on every port."""
    sets = [{f for f in _ALL if getattr(p, f) is not None} for p in entries.values()]
    assert sets
    assert all(s == sets[0] for s in sets)
    return sets[0]


@pytest.mark.parametrize("key", CONFIG)
def test_every_backend_of_the_fake_agrees(key: str) -> None:
    with reads_verified(key):
        sw = VirtualSwitch(model=key)
        sw.start()
        try:
            answers = {b: _read(sw, b) for b in CONFIG[key]}
            assert asyncio.run(_read_http_async(sw)) == answers["http"]
            if "snmp" in answers:
                assert asyncio.run(_read_snmp_async(sw)) == answers["snmp"]
        finally:
            sw.stop()
    assert len(answers["http"]) == get_model(key).poe_port_count
    for backend, fields in CONFIG[key].items():
        assert _carried(answers[backend]) == fields, backend
        assert set(answers[backend]) == set(answers["http"]), backend
        for port, entry in answers[backend].items():
            for field in fields & CONFIG[key]["http"]:
                assert getattr(entry, field) == getattr(answers["http"][port], field), (
                    f"{backend} port {port} {field}"
                )


@pytest.mark.parametrize("key", _PAGES)
def test_the_fake_is_configured_as_the_captured_switch(key: str) -> None:
    """Configuration read from the fake equals configuration read from the real
    page. Class is left out: it follows what was plugged in at the time."""
    captured = _captured_http(key)
    assert _carried(captured) == CONFIG[key]["http"]
    with reads_verified(key):
        sw = VirtualSwitch(model=key)
        sw.start()
        try:
            fake = _read(sw, "http")
        finally:
            sw.stop()
    assert set(fake) == set(captured)
    for port, entry in captured.items():
        for field in _ALL - {"pd_class"}:
            assert getattr(fake[port], field) == getattr(entry, field), (port, field)


@pytest.mark.parametrize("key", _CLI)
def test_captured_cli_and_web_page_agree(key: str) -> None:
    """Two real answers of one switch. They were captured at different times, so
    class is compared on the ports delivering power in both."""
    cli, http = _captured_cli(key), _captured_http(key)
    assert _carried(cli) == CONFIG[key]["cli"]
    both = 0
    for port, entry in cli.items():
        assert entry.max_power_mw == http[port].max_power_mw, port
        if entry.delivering and http[port].delivering:
            both += 1
            assert entry.pd_class is http[port].pd_class, port
        if not entry.delivering:
            assert entry.pd_class is PoEClass.UNKNOWN, port
    assert both


def test_gs728tpp_capture() -> None:
    poe = _captured_http("gs728tpp")
    assert {p.priority for p in poe.values()} == {PoEPriority.LOW}  # code 3
    assert {p.power_limit_mw for p in poe.values()} == {30000}
    # Idle, yet class 0: this unit has no "unknown".
    assert {p.pd_class for p in poe.values()} == {PoEClass.CLASS0}
    assert not any(p.delivering for p in poe.values())


def test_gs728tpp_codes_match_the_page_own_list() -> None:
    page = (_FIX / "http" / _PAGES["gs728tpp"]).read_text()

    def nodes(tag: str) -> dict[str, str]:
        block = page.split("<ENUM>")[1].split(f"<{tag}>")[1].split(f"</{tag}>")[0]
        return {
            line.split('"')[1]: line.split(">")[1].split("<")[0].lower()
            for line in block.strip().splitlines()
        }

    assert nodes("powerPriority") == {
        code: p.value for code, p in http_parse._GOAHEAD_POE_PRIORITY.items()
    }
    assert nodes("powerClassification") == {
        code: c.value for code, c in http_parse._GOAHEAD_POE_CLASS.items()
    }


def test_gs728tpp_unlisted_code_raises() -> None:
    page = (_FIX / "http" / _PAGES["gs728tpp"]).read_text()
    broken = page.replace(
        "<powerPriority>3</powerPriority>", "<powerPriority>9</powerPriority>", 1
    )
    with pytest.raises(HttpUnexpectedPageError, match="g1 has powerPriority '9'"):
        http_parse.parse_goahead_poe(broken)


def test_the_class_follows_the_power() -> None:
    """Turning a port off takes its class away on both backends."""
    sw = VirtualSwitch(model="gsm7252ps")
    sw.start()
    try:
        assert _read(sw, "http")[1].pd_class is PoEClass.CLASS4
        sw.state.apply_poe_admin(1, on=False)
        for backend in ("http", "cli"):
            assert _read(sw, backend)[1].pd_class is PoEClass.UNKNOWN, backend
    finally:
        sw.stop()


def test_json_and_table_and_mcp_output() -> None:
    poe = _captured_http("m4300-16x")[12]
    expected = {
        "port": 12,
        "admin_enabled": True,
        "detect": "delivering",
        "power_mw": 4500,
        "power_mode": "802.3at",
        "priority": "low",
        "limit_type": "class",
        "power_limit_mw": 30000,
        "max_power_mw": 30000,
        "detection_type": "802.3af 4point only",
        "pd_class": "4",
    }
    assert json.loads(fmt.to_json([poe])) == [expected]
    assert mcp_server._read("get_poe", lambda: [poe]) == [expected]
    assert fmt.poe_table([poe]).splitlines()[1].split() == [
        *("12", "enabled", "delivering", "4500", "4", "low", "802.3at", "class"),
        *("30000", "30000", "802.3af", "4point", "only"),
    ]
    # A word no capture explains is printed as the switch spells it.
    raw = _captured_http("gsm7252ps")[1]
    assert json.loads(fmt.to_json(raw))["power_mode"] == "Disable"


@pytest.mark.parametrize("key", _SNMP)
def test_the_fake_agent_answers_as_the_captured_one(key: str) -> None:
    rows = VirtualSwitch(model=key).state.oid_map()

    def column(number: int) -> dict[int, int]:
        prefix = f"{oids.PETH_PSE_PORT_TABLE}.{number}.1."
        return {
            int(oid.removeprefix(prefix)): int(value)
            for oid, (_type, value) in rows.items()
            if oid.startswith(prefix)
        }

    assert column(7) == _captured_snmp(key, 7)
    if key == "gs728tpp":
        assert column(10) == _captured_snmp(key, 10)  # a row for every idle port
    else:
        # Rows for some ports only: those delivering power to a known device.
        assert 0 < len(_captured_snmp(key, 10)) < len(column(7))
        assert set(column(10)) <= {p for p, d in column(6).items() if d == 3}


@pytest.mark.parametrize("key", _SNMP)
def test_captured_snmp_priority_is_the_web_page_low(key: str) -> None:
    """The web pages are from July 2026, the walks from 30 December."""
    code = 3 if key == "gs728tpp" else 4
    assert set(_captured_snmp(key, 7).values()) == {code}
    http = _captured_http(key)
    assert set(_captured_snmp(key, 7)) == set(http)
    assert {p.priority for p in http.values()} == {PoEPriority.LOW}


@pytest.mark.parametrize(
    ("key", "compared", "changed"),
    [("gsm7252ps", 25, {7, 22}), ("gsm7228ps", 2, {42}), ("m4300-16x", 1, set())],
)
def test_captured_snmp_class_against_the_older_web_page(
    key: str, compared: int, changed: set[int]
) -> None:
    """The captures are months apart, so a few ports hold another device now."""
    codes = _captured_snmp(key, 10)
    web = {p: e.pd_class for p, e in _captured_http(key).items() if e.delivering}
    both = set(codes) & set(web)
    assert len(both) == compared
    assert {
        p for p in both if snmp_parse.POE_CLASS_MAP[codes[p]] is not web[p]
    } == changed


def _status(port: int, **columns: int) -> list[SnmpRow]:
    table = oids.PETH_PSE_PORT_TABLE
    numbers = {"admin": 3, "detect": 6, "priority": 7, "pd_class": 10}
    return [
        SnmpRow(f"{table}.{numbers[name]}.1.{port}", value, "INTEGER")
        for name, value in columns.items()
    ]


def test_snmp_priority_without_a_proven_name_stays_a_number() -> None:
    def read(code: int, codes: object) -> object:
        rows = _status(1, admin=1, detect=2, priority=code)
        return snmp_parse.parse_poe(rows, None, priority_codes=codes)[0].priority  # type: ignore[arg-type]

    assert read(4, snmp_parse.FASTPATH_POE_PRIORITY) is PoEPriority.LOW
    assert read(3, snmp_parse.FASTPATH_POE_PRIORITY) == "3"
    assert read(3, snmp_parse.STANDARD_POE_PRIORITY) is PoEPriority.LOW
    assert read(1, snmp_parse.STANDARD_POE_PRIORITY) == "1"


def test_snmp_class_rows() -> None:
    codes = snmp_parse.FASTPATH_POE_PRIORITY
    rows = _status(1, admin=1, detect=3, priority=4, pd_class=5)
    rows += _status(2, admin=1, detect=2, priority=4)
    one, two = snmp_parse.parse_poe(rows, None, priority_codes=codes)
    assert one.pd_class is PoEClass.CLASS4
    assert two.pd_class is PoEClass.UNKNOWN  # idle: a FASTPATH agent has no row
    with pytest.raises(SnmpError, match="port 1 has class code 6"):
        snmp_parse.parse_poe(
            _status(1, admin=1, detect=3, priority=4, pd_class=6),
            None,
            priority_codes=codes,
        )


def _captured_rows(key: str) -> dict[str, list[SnmpRow]]:
    """The four PoE columns of a real switch, by column OID.

    Columns 7 and 10 are the 2026-12-30 walk. That walk has no status columns, so
    a port with a class row stands as delivering on a FASTPATH switch, which is
    what the live reading found, and every other port as searching.
    """
    priority, classes = _captured_snmp(key, 7), _captured_snmp(key, 10)
    delivering = set() if key == "gs728tpp" else set(classes)
    columns = {
        oids.PETH_PSE_PORT_ADMIN: dict.fromkeys(priority, 1),
        oids.PETH_PSE_PORT_DETECT: {p: 3 if p in delivering else 2 for p in priority},
        oids.PETH_PSE_PORT_PRIORITY: priority,
        oids.PETH_PSE_PORT_CLASS: classes,
    }
    model = get_model(key)
    if oids.has_vendor_oids(model):
        # Every port had a row in the live reads of 2026-12-30; the values are made up.
        columns[oids.vendor_oids(model).poe_power_mw] = {
            p: 4000 if p in delivering else 0 for p in priority
        }
    return {
        oid: [SnmpRow(f"{oid}.1.{p}", v, "INTEGER") for p, v in values.items()]
        for oid, values in columns.items()
    }


class _Agent:
    """Answers walks from tables; ``cut`` loses the last row of a column's walk
    the first ``times`` times it is asked for."""

    def __init__(
        self, tables: dict[str, list[SnmpRow]], cut: str = "", times: int = 99
    ) -> None:
        self.tables, self.cut, self.times = tables, cut, times
        self.walked: list[str] = []

    def get(self, oid_list: list[str]) -> list[SnmpRow]:
        raise AssertionError(oid_list)

    def walk(
        self, base_oid: str, *, max_repetitions: int | None = None
    ) -> list[SnmpRow]:
        self.walked.append(base_oid)
        rows = list(self.tables.get(base_oid, []))
        if base_oid == self.cut and self.walked.count(base_oid) <= self.times:
            rows.pop()
        return rows

    def set(self, vb: SetVarbind) -> None:
        self.set_many([vb])

    def set_many(self, vbs: list[SetVarbind]) -> None:
        for vb in vbs:
            column = next(c for c in self.tables if vb.oid.startswith(c + "."))
            self.tables[column] = [
                SnmpRow(r.oid, int(vb.value), "INTEGER") if r.oid == vb.oid else r
                for r in self.tables[column]
            ]


class _AsyncAgent:
    def __init__(self, agent: _Agent) -> None:
        self.agent = agent

    async def get(self, oid_list: list[str]) -> list[SnmpRow]:
        return self.agent.get(oid_list)

    async def walk(
        self, base_oid: str, *, max_repetitions: int | None = None
    ) -> list[SnmpRow]:
        return self.agent.walk(base_oid, max_repetitions=max_repetitions)

    async def set(self, vb: SetVarbind) -> None:
        self.agent.set(vb)

    async def set_many(self, vbs: list[SetVarbind]) -> None:
        self.agent.set_many(vbs)


def _get_poe(
    agent: _Agent, key: str, *, use_async: bool, config: bool = True
) -> list[PoEStatus]:
    """``get_poe``, or without ``config`` the read-back of a write."""
    if use_async:
        aio = AsyncSnmpReader(_AsyncAgent(agent), get_model(key))
        return asyncio.run(aio.get_poe() if config else aio.get_poe_state())
    reader = SnmpReader(agent, get_model(key))
    return reader.get_poe() if config else reader.get_poe_state()


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("key", sorted(_SNMP))
def test_a_short_priority_or_class_walk_raises(key: str, use_async: bool) -> None:
    tables = _captured_rows(key)
    whole = _get_poe(_Agent(tables), key, use_async=use_async)
    assert len(whole) == get_model(key).poe_port_count
    for column, message in (
        (oids.PETH_PSE_PORT_PRIORITY, "missing priority"),
        (oids.PETH_PSE_PORT_CLASS, r"missing class|no class row"),
    ):
        with pytest.raises(SnmpError, match=message):
            _get_poe(_Agent(tables, cut=column), key, use_async=use_async)


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("key", sorted(_SNMP))
def test_a_poe_table_without_every_port_raises(key: str, use_async: bool) -> None:
    """Cut at the same port in every column, the rows that are left agree."""
    count = get_model(key).poe_port_count

    def refused(tables: dict[str, list[SnmpRow]], missing: list[int]) -> None:
        for config in (True, False):
            with pytest.raises(SnmpError, match=re.escape(f"missing {missing}")):
                _get_poe(_Agent(tables), key, use_async=use_async, config=config)

    cut = {
        oid: [r for r in rows if int(r.oid.rsplit(".", 1)[1]) <= count - 2]
        for oid, rows in _captured_rows(key).items()
    }
    refused(cut, [count - 1, count])
    refused({}, list(range(1, count + 1)))


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("config", [False, True])
@pytest.mark.parametrize("key", ["gsm7228ps", "gsm7252ps", "m4300-16x"])
def test_a_short_or_unreadable_vendor_power_walk_raises(
    key: str, config: bool, use_async: bool
) -> None:
    model = get_model(key)
    column = oids.vendor_oids(model).poe_power_mw
    tables = _captured_rows(key)

    def refused(rows: list[SnmpRow], message: str) -> None:
        agent = _Agent(tables | {column: rows})
        with pytest.raises(SnmpError, match=re.escape(message)):
            _get_poe(agent, key, use_async=use_async, config=config)

    every = list(range(1, model.poe_port_count + 1))
    refused(tables[column][:2], f"PoE ports {every[2:]} have no vendor power row")
    refused([], f"PoE ports {every} have no vendor power row")
    bad = SnmpRow(f"{column}.1.1", "n/a", "STRING")
    refused([bad, *tables[column][1:]], f"power 'n/a' at {bad.oid}")


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("keeps_row", [False, True])
@pytest.mark.parametrize("key", ["gsm7228ps", "gsm7252ps", "m4300-16x"])
def test_set_poe_off_whether_or_not_the_power_row_stays(
    key: str, keeps_row: bool, use_async: bool
) -> None:
    """The gsm7252ps keeps the row, with 0; the others are not measured."""
    model = get_model(key)
    column = oids.vendor_oids(model).poe_power_mw

    class Agent(_Agent):
        def set_many(self, vbs: list[SetVarbind]) -> None:
            super().set_many(vbs)
            row = SnmpRow(f"{column}.1.1", 0, "Gauge32")
            self.tables[column] = [row] * keeps_row + self.tables[column][1:]

    agent = Agent(_captured_rows(key))
    if use_async:
        writer = AsyncSnmpWriter(_AsyncAgent(agent), model)
        asyncio.run(writer.set_poe(1, on=False, force=True))
    else:
        SnmpWriter(agent, model).set_poe(1, on=False, force=True)
    port = _get_poe(agent, key, use_async=use_async)[0]
    assert (port.port, port.admin_enabled) == (1, False)
    assert port.power_mw == (0 if keeps_row else None)
    # The same row missing from an enabled port is a walk that lost something.
    agent.tables[column] = [
        r for r in agent.tables[column] if not r.oid.endswith(".1.2")
    ]
    with pytest.raises(SnmpError, match=r"PoE ports \[2\] have no vendor power row"):
        _get_poe(agent, key, use_async=use_async)


@pytest.mark.parametrize("back_on", [False, True])
@pytest.mark.parametrize("key", ["gsm7228ps", "gsm7252ps", "m4300-16x"])
def test_the_fake_reports_no_power_on_a_port_turned_off(
    key: str, back_on: bool
) -> None:
    sw = VirtualSwitch(model=key)
    port, draw = next((p, s.power_mw) for p, s in sw.state.poe.items() if s.power_mw)
    sw.state.apply_poe_admin(port, on=False)
    if back_on:
        sw.state.apply_poe_admin(port, on=True)
    sw.start()  # the SNMP face answers from the state as it is here
    try:
        for backend in ("snmp", "http", "cli"):
            power = _read(sw, backend)[port].power_mw
            assert power == (draw if back_on else 0), backend
    finally:
        sw.stop()


@pytest.mark.parametrize("use_async", [False, True])
def test_a_stack_whose_second_unit_hides_a_gap_raises(use_async: bool) -> None:
    """5 ports of unit 1 and all 48 of unit 2: every number occurs, 5 of them twice."""
    tables = {
        column: [r for r in rows if int(r.oid.rsplit(".", 1)[1]) <= 5]
        + [
            SnmpRow(f"{column}.2.{r.oid.rsplit('.', 1)[1]}", r.value, r.snmp_type)
            for r in rows
        ]
        for column, rows in _captured_rows("gsm7252ps").items()
    }
    with pytest.raises(SnmpError, match=r"PoE ports \[1, 2, 3, 4, 5\] more than once"):
        _get_poe(_Agent(tables), "gsm7252ps", use_async=use_async)


@pytest.mark.parametrize("backend", ["cli", "http"])
def test_a_repeated_port_raises_over_cli_and_web(backend: str) -> None:
    model = get_model("m4300-16x")
    message = r"PoE ports \[1\] more than once"
    if backend == "http":
        page = (_FIX / "http" / _PAGES["m4300-16x"]).read_text()
        rows = [m.start() for m in re.finditer(r"NAME=\S*\.v_1_2_1 ", page)]
        first = page[rows[0] : rows[1]].replace("NAME=1.0.16.", "NAME=1.99.16.")
        assert "NAME=1.99.16.v_1_2_1 " in first
        session: Any = _Page(page + first)
        with pytest.raises(HttpUnexpectedPageError, match=message):
            HttpReader(session, model).get_poe()
        return
    text = (_FIX / "cli" / _CLI["m4300-16x"]).read_text()
    line = next(x for x in text.splitlines(keepends=True) if x.startswith("1/0/1 "))

    class Session:
        def run(self, command: str) -> str:
            return text.replace(line, line + line.replace("1/0/1 ", "2/0/1 "))

    session = Session()
    with pytest.raises(CliCommandError, match=message):
        CliReader(session, model).get_poe()


def test_the_fake_has_a_power_row_for_every_poe_port() -> None:
    """Idle ports too, as on the three switches that have the column."""
    for key in ("gsm7228ps", "gsm7252ps", "m4300-16x"):
        model = get_model(key)
        column = oids.vendor_oids(model).poe_power_mw + ".1."
        rows = VirtualSwitch(model=key).state.oid_map()
        ports = {int(o.removeprefix(column)) for o in rows if o.startswith(column)}
        assert ports == set(range(1, model.poe_port_count + 1)), key


class _Page:
    """A web session that serves one page, whatever is asked for."""

    def __init__(self, text: str) -> None:
        self.text = text

    def get_page(self, path: str) -> str:
        return self.text


class _AsyncPage(_Page):
    async def get_page(self, path: str) -> str:  # type: ignore[override]
        return self.text


def _short_page(key: str) -> tuple[str, int]:
    """A captured page without its last ports, and how many ports are left."""
    if key == "gs305ep":
        page = (_FIX / "http" / "gs305ep_poestatus.html").read_text()
        starts = [m.start() for m in re.finditer(r'<tr class="portID"', page)]
        return page[: starts[-1]], len(starts) - 1
    page = (_FIX / "http" / _PAGES[key]).read_text()
    if key == "gs728tpp":
        head, *ports = re.split(r"(?=<Interface>\s*<interfaceName>)", page)
        tail = ports[-1].split("</Interface>", 1)[1]
        return head + "".join(ports[:9]) + tail, 9
    rows = [m.start() for m in re.finditer(r"NAME=\S*\.v_1_2_1 ", page)]
    return page[: rows[5]], 5


@pytest.mark.parametrize(
    "key", ["gs305ep", "gs728tpp", "gsm7228ps", "gsm7252ps", "m4300-16x"]
)
def test_a_web_poe_page_without_every_port_raises(key: str) -> None:
    page, left = _short_page(key)
    model = get_model(key)
    missing = list(range(left + 1, model.poe_port_count + 1))
    message = re.escape(f"answered {left}: missing {missing}")
    session: Any = _Page(page)
    aio: Any = _AsyncPage(page)
    sync_writer, async_writer = HttpWriter(session, model), AsyncHttpWriter(aio, model)
    for read in (
        HttpReader(session, model).get_poe,
        lambda: sync_writer._poe_status(1),
        lambda: sync_writer._poe_admin(1),
        lambda: asyncio.run(AsyncHttpReader(aio, model).get_poe()),
        lambda: asyncio.run(async_writer._poe_status(1)),
        lambda: asyncio.run(async_writer._poe_admin(1)),
    ):
        with pytest.raises(HttpUnexpectedPageError, match=message):
            read()


@pytest.mark.parametrize("key", sorted(_CLI))
def test_a_cli_poe_table_without_every_port_raises(key: str) -> None:
    lines = (_FIX / "cli" / _CLI[key]).read_text().splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith("1/"))
    text = "\n".join(lines[: first + 5])
    model = get_model(key)
    missing = list(range(6, model.poe_port_count + 1))

    class Session:
        def run(self, command: str) -> str:
            return text

    session: Any = Session()
    message = re.escape(f"answered 5: missing {missing}")
    with pytest.raises(CliCommandError, match=message):
        CliReader(session, model).get_poe()
    with pytest.raises(CliCommandError, match=message):  # a write's read-back
        CliWriter(session, model)._poe_status(1)


@pytest.mark.parametrize("use_async", [False, True])
def test_a_port_that_stops_delivering_between_two_walks_is_read_again(
    use_async: bool,
) -> None:
    agent = _Agent(_captured_rows("m4300-16x"), cut=oids.PETH_PSE_PORT_CLASS, times=1)
    poe = _by_port(_get_poe(agent, "m4300-16x", use_async=use_async))
    assert poe[12].pd_class is PoEClass.CLASS4
    assert agent.walked.count(oids.PETH_PSE_PORT_DETECT) == 2


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("key", sorted(_SNMP))
def test_set_poe_does_not_walk_the_configuration_columns(
    key: str, use_async: bool
) -> None:
    """Its read-back polls, and each column costs the GS728TPP some 12 seconds."""
    agent = _Agent(_captured_rows(key))
    if use_async:
        writer = AsyncSnmpWriter(_AsyncAgent(agent), get_model(key))
        asyncio.run(writer.set_poe(1, on=False, force=True))
    else:
        SnmpWriter(agent, get_model(key)).set_poe(1, on=False, force=True)
    assert agent.tables[oids.PETH_PSE_PORT_ADMIN][0].value == 2
    poe = [oid for oid in agent.walked if oid.startswith(oids.PETH_PSE_PORT_TABLE)]
    assert set(poe) == {oids.PETH_PSE_PORT_ADMIN, oids.PETH_PSE_PORT_DETECT}


def test_async_poe_requests_fit_the_gs728tpp(monkeypatch: pytest.MonkeyPatch) -> None:
    """0.35 s a row: one answer must arrive well within the client's timeout."""
    asked: list[tuple[float, int | None]] = []
    agent = _Agent(_captured_rows("gs728tpp"))

    async def walk(
        self: PysnmpClient, base_oid: str, *, max_repetitions: int | None = None
    ) -> list[SnmpRow]:
        asked.append((self.timeout, max_repetitions))
        return agent.walk(base_oid)

    async def set_many(self: PysnmpClient, vbs: list[SetVarbind]) -> None:
        agent.set_many(vbs)

    monkeypatch.setattr(PysnmpClient, "walk", walk)
    monkeypatch.setattr(PysnmpClient, "set_many", set_many)
    switch = AsyncSwitch(
        get_model("gs728tpp"),
        "sw.example",
        snmp_community="read",
        snmp_write_community="write",
    )

    async def run() -> None:
        assert len(await switch.get_poe(backend=Backend.SNMP)) == 24
        assert len(asked) == 4
        await switch.set_poe(1, on=False, force=True, backend=Backend.SNMP)

    asyncio.run(run())
    assert len(asked) > 4
    for timeout, rows in asked:
        assert rows is not None
        assert rows * 0.35 * 2 < timeout


def test_every_delivering_port_of_the_fake_has_a_class_row() -> None:
    """As on hardware, also for a port whose device's class is not known."""
    for key in _SNMP:
        state = VirtualSwitch(model=key).state
        rows = state.oid_map()
        for port, sim in state.poe.items():
            if sim.detect == 3:
                assert f"{oids.PETH_PSE_PORT_CLASS}.1.{port}" in rows, (key, port)


@pytest.mark.parametrize("key", sorted(_CLI))
@pytest.mark.parametrize("word", ["Intf", "Class", "Status", "Max ", "(mW)"])
def test_cli_poe_table_without_a_column_raises(key: str, word: str) -> None:
    text = (_FIX / "cli" / _CLI[key]).read_text()
    head, ruler, body = text.partition("------")
    broken = head.replace(word, " " * len(word)) + ruler + body
    assert broken != text
    with pytest.raises(CliCommandError, match="no column"):
        cli_parse.parse_poe(broken)


def test_cli_poe_answer_without_a_table_raises() -> None:
    text = (_FIX / "cli" / _CLI["gsm7252ps"]).read_text()
    with pytest.raises(CliCommandError, match="no table in 'Something else'"):
        cli_parse.parse_poe("Something else")
    empty = "\n".join(line for line in text.splitlines() if "1/0/" not in line)
    with pytest.raises(CliCommandError, match="no port rows"):
        cli_parse.parse_poe(empty)


_XE_KEYS = ["gsm7228ps", "gsm7252ps", "m4300-16x"]


@pytest.mark.parametrize("key", _XE_KEYS)
@pytest.mark.parametrize("column", http_parse._XE_POE_READ)
def test_web_poe_page_with_another_heading_or_without_a_cell_raises(
    key: str, column: str
) -> None:
    page = (_FIX / "http" / _PAGES[key]).read_text()
    spec = http_spec(get_model(key))
    heading = re.escape(spec.poe_headers[column])

    def refused(broken: str, message: str) -> None:
        assert broken != page
        with pytest.raises(HttpUnexpectedPageError, match=message):
            http_parse.parse_xe_poe(broken, spec.poe_headers, spec.poe_labels)

    cell = re.compile(rf'(<TD class="def_TH[^"]*" id={column}>).*?(</T[DH]>)', re.S)
    refused(cell.sub(r"\1Other\2", page), f"'Other', expected '{heading}'")
    refused(cell.sub("", page), f"None, expected '{heading}'")
    if column != http_parse._XE_POE_IFACE:  # that cell is what makes it a port row
        row = re.compile(rf"(NAME=\S*\.v)_{column}(?= )")
        refused(row.sub(r"\1_9_9_9", page, count=1), rf"no cell for {column} \(")


def test_every_poe_page_read_by_column_has_its_headings_registered() -> None:
    for key in _XE_KEYS:
        headers = http_spec(get_model(key)).poe_headers
        assert set(headers) == set(http_parse._XE_POE_READ), key


@pytest.mark.parametrize("tag", http_parse._GOAHEAD_POE_READ)
def test_gs728tpp_poe_page_without_a_tag_raises(tag: str) -> None:
    page = (_FIX / "http" / _PAGES["gs728tpp"]).read_text()
    broken = re.sub(rf"<{tag}>[^<]*</{tag}>", "", page, count=1)
    assert broken != page
    with pytest.raises(HttpUnexpectedPageError, match=f"port 1 has no {tag}"):
        http_parse.parse_goahead_poe(broken)


@pytest.mark.parametrize("key", ["gsm7252ps", "gsm7228ps"])
def test_poe_labels_are_the_ones_in_the_page_script(key: str) -> None:
    script = (_FIX / "http" / f"{key}_xe_poeInterfaceConfiguration.js").read_text()
    found = {
        (column, word): label
        for column, word, label in http_parse._XE_RELABEL_RE.findall(script)
        if column in ("1_2_6", "1_2_7")
    }
    assert http_spec(get_model(key)).poe_labels == found


def test_power_mode_of_the_gsm72xx_captures() -> None:
    s3300 = _captured_http("gsm7228ps")
    assert s3300[47].power_mode is PoEPowerMode.DOT3AF
    assert s3300[1].power_mode is PoEPowerMode.DOT3AT
    assert s3300[1].limit_type is PoELimitType.USER
    # This switch's script has no label for "Disable".
    assert {p.power_mode for p in _captured_http("gsm7252ps").values()} == {"Disable"}

"""Per-port PoE configuration, compared backend against backend.

Each backend is driven directly. ``CONFIG`` says which fields each one's answer
carries, so a parser that stops filling one, or starts guessing one, fails here.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from http_specs import reads_verified
from netgear_switch.cli import format as fmt
from netgear_switch.cli_read import CliReader
from netgear_switch.errors import HttpUnexpectedPageError
from netgear_switch.http_read import AsyncHttpReader, HttpReader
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
from netgear_switch.registry import get_model
from netgear_switch.snmp_read import AsyncSnmpReader, SnmpReader
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Iterable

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
    labels = http_spec(get_model(key)).poe_labels
    return _by_port(http_parse.parse_xe_poe(text, labels))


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
        return snmp_parse.parse_poe(rows, [], priority_codes=codes)[0].priority  # type: ignore[arg-type]

    assert read(4, snmp_parse.FASTPATH_POE_PRIORITY) is PoEPriority.LOW
    assert read(3, snmp_parse.FASTPATH_POE_PRIORITY) == "3"
    assert read(3, snmp_parse.STANDARD_POE_PRIORITY) is PoEPriority.LOW
    assert read(1, snmp_parse.STANDARD_POE_PRIORITY) == "1"


def test_snmp_class_rows() -> None:
    codes = snmp_parse.FASTPATH_POE_PRIORITY
    rows = _status(1, admin=1, detect=3, pd_class=5) + _status(2, admin=1, detect=2)
    one, two = snmp_parse.parse_poe(rows, [], priority_codes=codes)
    assert one.pd_class is PoEClass.CLASS4
    assert two.pd_class is PoEClass.UNKNOWN
    assert two.priority is None  # no row at all: not carried
    with pytest.raises(SnmpError, match="port 1 has class code 6"):
        snmp_parse.parse_poe(
            _status(1, admin=1, detect=3, pd_class=6), [], priority_codes=codes
        )


def test_a_write_does_not_walk_the_configuration_columns() -> None:
    """Its read-back polls, and each column costs the GS728TPP some 12 seconds."""
    walked: list[str] = []

    class Client:
        def get(self, oid_list: list[str]) -> list[SnmpRow]:
            raise AssertionError(oid_list)

        def walk(
            self, base_oid: str, *, max_repetitions: int | None = None
        ) -> list[SnmpRow]:
            walked.append(base_oid)
            rows = _status(1, admin=1, detect=2, priority=3, pd_class=1)
            return [r for r in rows if r.oid.startswith(base_oid + ".")]

    reader = SnmpReader(Client(), get_model("gs728tpp"))
    state = reader.get_poe_state()[0]
    assert walked == [oids.PETH_PSE_PORT_ADMIN, oids.PETH_PSE_PORT_DETECT]
    assert (state.priority, state.pd_class) == (None, None)
    full = reader.get_poe()[0]
    assert (full.priority, full.pd_class) == (PoEPriority.LOW, PoEClass.CLASS0)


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

"""``get_poe_budget``: the PoE power a switch can supply and is supplying.

The expected values are the switches' own answers of 2026-12-30, held in
``fixtures``. They are written out here in milliwatts, not converted with the code's
units, so a wrong unit fails.
"""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
import io
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from netgear_switch import AsyncSwitch, SyncSwitch, UnsupportedCapabilityError
from netgear_switch.capabilities import Support, backends_for, support
from netgear_switch.cli import context
from netgear_switch.cli.main import main
from netgear_switch.cli_read import CliReader
from netgear_switch.errors import CliCommandError, HttpUnexpectedPageError
from netgear_switch.http_read import AsyncHttpReader, HttpReader
from netgear_switch.models import PoEBudget, PoESupplyStatus
from netgear_switch.nsdp_read import AsyncNsdpReader, NsdpReader
from netgear_switch.protocols.cli.commands import CLI_BACKENDS
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.http.parse import parse_xe_rows
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.client import SnmpError, SnmpRow
from netgear_switch.registry import MODELS, Backend, get_model
from netgear_switch.snmp_read import AsyncSnmpReader, SnmpReader
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from netgear_switch.registry import SwitchModel

_FIX = Path(__file__).parent / "fixtures"
_ON = PoESupplyStatus.ON

#: capture -> model, and what that switch answered, in milliwatts.
_CAPTURES = {
    "gsm7252ps_poe.txt": ("gsm7252ps", PoEBudget(1, 384_000, 150_700, _ON, 90)),
    "gsm7252ps_s2_main_pse.txt": (
        "gsm7252ps",
        PoEBudget(1, 384_000, 37_600, _ON, 90),
    ),
    "gsm7228ps_poe.txt": ("gsm7228ps", PoEBudget(1, None, 128_300, _ON, 95)),
    "m4300_16x_poe.txt": ("m4300-16x", PoEBudget(1, 199_000, 14_000, _ON, 90)),
    "gs728tpp_poe.txt": (
        "gs728tpp",
        PoEBudget(1, 384_000, 10_000, _ON, 95, power_unit_confirmed=False),
    ),
}
#: The capture each emulated switch answers with.
_SEEDED = {
    "gsm7252ps": "gsm7252ps_s2_main_pse.txt",
    "gsm7228ps": "gsm7228ps_poe.txt",
    "m4300-16x": "m4300_16x_poe.txt",
    "gs728tpp": "gs728tpp_poe.txt",
}
_POWER, _STATUS, _CONSUMPTION, _THRESHOLD = (
    oids.PETH_MAIN_PSE_POWER,
    oids.PETH_MAIN_PSE_OPER_STATUS,
    oids.PETH_MAIN_PSE_CONSUMPTION,
    oids.PETH_MAIN_PSE_THRESHOLD,
)


def _captured(name: str) -> list[SnmpRow]:
    prefix = re.escape(f".{oids.PETH_MAIN_PSE_TABLE}.")
    line = rf'^({prefix}\d+\.\d+) = (\w+): "?(.*?)"?$'
    rows = re.findall(line, (_FIX / "snmp" / name).read_text(), re.MULTILINE)
    assert rows
    return [
        SnmpRow(oid[1:], value if kind == "STRING" else int(value), kind)
        for oid, kind, value in rows
    ]


class _Agent:
    """Answers one walk, of the main PSE table, with ``rows``."""

    def __init__(self, rows: list[SnmpRow]) -> None:
        self.rows = rows
        self.repetitions: list[int | None] = []

    def get(self, oid_list: list[str]) -> list[SnmpRow]:
        raise AssertionError(oid_list)

    def walk(
        self, base_oid: str, *, max_repetitions: int | None = None
    ) -> list[SnmpRow]:
        assert base_oid == oids.PETH_MAIN_PSE_TABLE
        self.repetitions.append(max_repetitions)
        return self.rows


class _AsyncAgent:
    def __init__(self, agent: _Agent) -> None:
        self.agent = agent

    async def get(self, oid_list: list[str]) -> list[SnmpRow]:
        return self.agent.get(oid_list)

    async def walk(
        self, base_oid: str, *, max_repetitions: int | None = None
    ) -> list[SnmpRow]:
        return self.agent.walk(base_oid, max_repetitions=max_repetitions)


def _read(agent: _Agent, model: SwitchModel, *, use_async: bool) -> list[PoEBudget]:
    if use_async:
        reader = AsyncSnmpReader(_AsyncAgent(agent), model)
        return asyncio.run(reader.get_poe_budget())
    return SnmpReader(agent, model).get_poe_budget()


def _budget(rows: list[SnmpRow], key: str, *, use_async: bool) -> list[PoEBudget]:
    return _read(_Agent(rows), get_model(key), use_async=use_async)


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("name", sorted(_CAPTURES))
def test_what_each_switch_answered(name: str, use_async: bool) -> None:
    """The m4300-16x's threshold rows of groups 2 to 8 are not groups."""
    key, expected = _CAPTURES[name]
    assert _budget(_captured(name), key, use_async=use_async) == [expected]


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize(
    ("column", "missing"),
    [
        (_POWER, "nominal power"),
        (_STATUS, "operating status"),
        (_CONSUMPTION, "consumption"),
        (_THRESHOLD, "usage threshold"),
    ],
)
@pytest.mark.parametrize("name", sorted(_CAPTURES))
def test_a_missing_row_raises(
    name: str, column: str, missing: str, use_async: bool
) -> None:
    rows = [r for r in _captured(name) if r.oid != f"{column}.1"]
    message = re.escape(f"PSE group 1 has no {missing} row ({column}.1)")
    with pytest.raises(SnmpError, match=message):
        _budget(rows, _CAPTURES[name][0], use_async=use_async)


@pytest.mark.parametrize("use_async", [False, True])
def test_a_table_without_a_group_raises(use_async: bool) -> None:
    ghosts = [r for r in _captured("m4300_16x_poe.txt") if not r.oid.endswith(".1")]
    assert ghosts
    for rows in ([], ghosts):
        with pytest.raises(SnmpError, match="no PSE group"):
            _budget(rows, "m4300-16x", use_async=use_async)


def _with(rows: list[SnmpRow], oid: str, value: int | str) -> list[SnmpRow]:
    assert any(r.oid == oid for r in rows)
    return [dataclasses.replace(r, value=value) if r.oid == oid else r for r in rows]


def test_a_nominal_power_of_0_is_unknown_only_on_the_s3300() -> None:
    for name, (key, expected) in _CAPTURES.items():
        rows = _with(_captured(name), f"{_POWER}.1", 0)
        nominal = None if key == "gsm7228ps" else 0
        assert _budget(rows, key, use_async=False) == [
            dataclasses.replace(expected, nominal_mw=nominal)
        ]


def test_a_group_with_only_a_threshold_raises_except_on_the_m4300_16x() -> None:
    for name, (key, expected) in _CAPTURES.items():
        rows = [*_captured(name), SnmpRow(f"{_THRESHOLD}.9", 90, "INTEGER")]
        if key == "m4300-16x":
            assert _budget(rows, key, use_async=False) == [expected]
        else:
            with pytest.raises(SnmpError, match="group 9 has no nominal power row"):
                _budget(rows, key, use_async=False)


def test_numbers_that_cannot_be_raise() -> None:
    rows = _captured("gsm7252ps_poe.txt")
    for column, value, message in (
        (_POWER, -1, "negative nominal power"),
        (_CONSUMPTION, -1, "negative consumption"),
        (_THRESHOLD, 0, "threshold of 0, outside 1 to 99"),
        (_THRESHOLD, 100, "threshold of 100, outside 1 to 99"),
    ):
        with pytest.raises(SnmpError, match=message):
            _budget(_with(rows, f"{column}.1", value), "gsm7252ps", use_async=False)
    for value in (1, 99):
        changed = _with(rows, f"{_THRESHOLD}.1", value)
        (budget,) = _budget(changed, "gsm7252ps", use_async=False)
        assert budget.threshold_percent == value


def test_the_supply_status() -> None:
    rows = _captured("gsm7252ps_poe.txt")
    for number, status in ((2, PoESupplyStatus.OFF), (3, PoESupplyStatus.FAULTY)):
        changed = _with(rows, f"{_STATUS}.1", number)
        (budget,) = _budget(changed, "gsm7252ps", use_async=False)
        assert budget.oper_status is status
    with pytest.raises(SnmpError, match="operating status 4, outside 1-3"):
        _budget(_with(rows, f"{_STATUS}.1", 4), "gsm7252ps", use_async=False)


@pytest.mark.parametrize("column", [_POWER, _STATUS, _CONSUMPTION, _THRESHOLD])
def test_a_value_that_is_not_a_number_raises(column: str) -> None:
    rows = _with(_captured("gsm7252ps_poe.txt"), f"{column}.1", "n/a")
    with pytest.raises(SnmpError, match="non-integer value 'n/a'"):
        _budget(rows, "gsm7252ps", use_async=False)


def test_each_group_is_reported_and_no_consumption_is_zero() -> None:
    """No stack has been read; two rows made from one stand in for it."""
    rows = _captured("gsm7252ps_poe.txt")
    second = [
        dataclasses.replace(r, oid=r.oid.removesuffix(".1") + ".2")
        for r in _with(rows, f"{_CONSUMPTION}.1", 0)
    ]
    first = _CAPTURES["gsm7252ps_poe.txt"][1]
    assert _budget([*second, *rows], "gsm7252ps", use_async=False) == [
        first,
        dataclasses.replace(first, group=2, consumed_mw=0),
    ]


def test_the_async_walk_asks_for_few_rows_at_a_time() -> None:
    """25 rows, that client's default, are too many for a GS728TPP's PoE tables."""
    agent = _Agent(_captured("gs728tpp_poe.txt"))
    reader = AsyncSnmpReader(_AsyncAgent(agent), get_model("gs728tpp"))
    asyncio.run(reader.get_poe_budget())
    assert agent.repetitions == [10]


# --- against the emulator ---------------------------------------------------


@pytest.mark.parametrize("key", sorted(_SEEDED))
def test_the_emulator_answers_what_the_switch_did(key: str) -> None:
    name, model = _SEEDED[key], get_model(key)
    with VirtualSwitch(key) as sw:
        client = NetsnmpCliClient(f"{sw.host}:{sw.port}", "public")
        walked = client.walk(oids.PETH_MAIN_PSE_TABLE)
        assert {r.oid: r.value for r in walked} == {
            r.oid: r.value for r in _captured(name)
        }
        expected = [_CAPTURES[name][1]]
        sync = SyncSwitch(model, sw.host, snmp_client=client)
        assert sync.get_poe_budget() == expected
        assert sync.get_poe_budget(backend=Backend.SNMP) == expected

        async def read() -> list[PoEBudget]:
            aio = AsyncSwitch(
                model,
                sw.host,
                snmp_client=PysnmpClient(sw.host, "public", port=sw.port),
            )
            return await aio.get_poe_budget()

        assert asyncio.run(read()) == expected


def test_the_emulator_has_no_budget_without_poe() -> None:
    with VirtualSwitch("m4300-24x") as sw:
        client = NetsnmpCliClient(f"{sw.host}:{sw.port}", "public")
        assert client.walk(oids.PETH_MAIN_PSE_TABLE) == []


def test_turning_a_port_off_leaves_the_emulated_budget() -> None:
    """A choice, not a measurement: see ``MainPseSim``."""
    sw = VirtualSwitch("gsm7252ps")
    before = dict(sw.state.oid_map())
    sw.state.apply_poe_admin(1, on=False)
    after = sw.state.oid_map()
    assert before != after
    budget = [oid for oid in before if oid.startswith(oids.PETH_MAIN_PSE_TABLE)]
    assert budget
    assert all(before[oid] == after[oid] for oid in budget)


# --- the CLI and the web page -----------------------------------------------

#: What ``show poe`` and poeConfiguration.html said on 10.1.5.23 and 10.1.5.11.
_WORDS = {
    ("gsm7252ps", "cli"): PoEBudget(1, 384_000, 37_700, _ON, 90),
    ("gsm7252ps", "http"): PoEBudget(1, 384_000, 37_700, _ON, 90),
    ("gsm7228ps", "cli"): PoEBudget(1, 390_000, 128_200, _ON, 95),
    ("gsm7228ps", "http"): PoEBudget(1, 390_000, 126_200, _ON, 95),
}


def _text(key: str, face: str) -> str:
    name = f"{key}_show_poe.txt" if face == "cli" else f"{key}_poeConfiguration.html"
    return (_FIX / face / name).read_text()


class _Says:
    """A CLI or web session that gives ``text`` for the budget."""

    def __init__(self, text: str, ports: str = "") -> None:
        self.text = text
        self.ports = ports

    def run(self, command: str) -> str:
        if command == "show poe port info all":
            return self.ports
        assert command == "show poe"
        return self.text

    def get_page(self, path: str) -> str:
        assert path == "/poeConfiguration.html"
        return self.text


class _SaysAsync(_Says):
    async def get_page(self, path: str) -> str:  # type: ignore[override]
        return super().get_page(path)


def _ports(key: str) -> str:
    """What ``show poe port info all`` printed on the same model."""
    names = {
        "gsm7252ps": "gsm7252ps_show_poe_port_info_all.txt",
        "gsm7228ps": "gsm7228ps_poe.txt",
    }
    return (_FIX / "cli" / names[key]).read_text()


def _from_words(key: str, face: str, text: str) -> list[PoEBudget]:
    """Through the reader; the web page through both, which must agree."""
    model = get_model(key)
    if face == "cli":
        says = _Says(text, _ports(key))
        return CliReader(says, model).get_poe_budget()  # type: ignore[arg-type]
    http = AsyncHttpReader(_SaysAsync(text), model)  # type: ignore[arg-type]
    budgets = asyncio.run(http.get_poe_budget())
    sync = HttpReader(_Says(text), model)  # type: ignore[arg-type]
    assert sync.get_poe_budget() == budgets
    return budgets


@pytest.mark.parametrize(("key", "face"), sorted(_WORDS))
def test_what_the_cli_and_the_web_page_said(key: str, face: str) -> None:
    assert _from_words(key, face, _text(key, face)) == [_WORDS[key, face]]


def _error(face: str) -> type[Exception]:
    return CliCommandError if face == "cli" else HttpUnexpectedPageError


#: (model, face, what the capture holds, what is put there, the error)
_BROKEN = [
    # An unknown unit, and none.
    ("gsm7252ps", "cli", "384 W", "384 kW", "'384 kW', not a power"),
    ("gsm7252ps", "cli", "37700 mW", "37700", "'37700', not a power"),
    ("gsm7228ps", "cli", "390.0 Watts", "390.0 VA", "'390.0 VA', not a power"),
    ("gsm7252ps", "http", '2_4_3 = "Watt"', '2_4_3 = "kW"', "'384 kW', not a power"),
    ("gsm7252ps", "http", 'arghelp_2_6_4 = "mW"', "", "'37700', not a power"),
    ("gsm7228ps", "http", "(Main AC)<br>Watts", "(Main AC)<br>kW", "'390.0 kW', not"),
    ("gsm7228ps", "http", "Consumed Power<br>Watts", "Consumed Power", "'126.2', not"),
    # A label that is not there.
    ("gsm7252ps", "cli", "Total Power Consumed", "Used", "no 'Total Power Consumed'"),
    ("gsm7252ps", "http", ">Consumed Power<", ">Used<", "no 'Consumed Power'"),
    ("gsm7228ps", "http", ">Power Status<", ">State<", "no 'Power Status'"),
    # A status, a source or a number that is not known.
    ("gsm7252ps", "cli", ". ON", ". WARM", "'WARM', not a known status"),
    ("gsm7228ps", "http", 'v_1_2_6 VALUE="On"', 'v_1_2_6 VALUE="?"', "'?', not a kn"),
    ("gsm7252ps", "cli", ". Main AC", ". RPS", "power source is 'RPS'"),
    ("gsm7252ps", "http", 'VALUE="Main AC"', 'VALUE="RPS"', "power source is 'RPS'"),
    ("gsm7252ps", "cli", ". 90", ". high", "'high', not a whole number"),
    ("gsm7252ps", "cli", ". 90", ". 900", "900, outside 1 to 99"),
    ("gsm7252ps", "cli", "37700 mW", "-1 mW", "negative consumption"),
    # Text that is not laid out as captured.
    ("gsm7252ps", "cli", "Firmware Version..", "Traps..", "'Traps' twice in unit 1"),
    ("gsm7252ps", "cli", "Unit....", "Box....", "'Box' comes before any 'Unit'"),
    ("gsm7252ps", "http", ">Traps<", ">Power Status<", "'Power Status' twice"),
    # A stack, of which the page shows one unit.
    ("gsm7252ps", "http", '1_values = [ "1" ]', '1_values = [ "1", "2" ]', "lists"),
    ("gsm7228ps", "http", '1_values = [ "1" ]', '1_values = [ "1", "2" ]', "lists"),
]


@pytest.mark.parametrize(("key", "face", "old", "new", "message"), _BROKEN)
def test_words_that_are_not_understood_raise(
    key: str, face: str, old: str, new: str, message: str
) -> None:
    text = _text(key, face)
    assert old in text
    with pytest.raises(_error(face), match=re.escape(message)):
        _from_words(key, face, text.replace(old, new))


@pytest.mark.parametrize(("key", "face"), sorted(_WORDS))
def test_another_text_raises(key: str, face: str) -> None:
    for text in ("", "<html><body>Login</body></html>"):
        with pytest.raises(_error(face)):
            _from_words(key, face, text)


def test_two_units_over_the_cli() -> None:
    """No stack has been read; one capture twice stands in for it."""
    text = _text("gsm7252ps", "cli")
    second = text.replace(". 1\n", ". 2\n", 1)
    first = _WORDS["gsm7252ps", "cli"]
    assert _from_words("gsm7252ps", "cli", f"{text}\n{second}") == [
        first,
        dataclasses.replace(first, group=2),
    ]


def test_the_same_unit_twice_over_the_cli_raises() -> None:
    text = _text("gsm7252ps", "cli")
    with pytest.raises(CliCommandError, match="unit 1 twice"):
        _from_words("gsm7252ps", "cli", f"{text}\n{text}")


@pytest.mark.parametrize(
    ("key", "old", "new"),
    [("gsm7252ps", "1/0/2 ", "2/0/2 "), ("gsm7228ps", "1/g2 ", "2/g2 ")],
)
def test_a_unit_with_ports_and_no_budget_raises(key: str, old: str, new: str) -> None:
    """No stack has been read; one port moved to unit 2 stands in for it."""
    ports = _ports(key)
    assert old in ports
    for listed, message in (
        (ports.replace(old, new), r"'show poe' has no budget for units \[2\]"),
        ("", "show poe port info all: the table has no port rows"),
    ):
        says = _Says(_text(key, "cli"), listed)
        reader = CliReader(says, get_model(key))  # type: ignore[arg-type]
        with pytest.raises(CliCommandError, match=message):
            reader.get_poe_budget()


@pytest.mark.parametrize("key", ["gsm7228ps", "gsm7252ps"])
def test_the_emulator_says_what_the_switch_did(key: str) -> None:
    model = get_model(key)
    with VirtualSwitch(key) as sw:
        cli = sw.cli_session()
        assert cli.run("show poe") == _text(key, "cli")
        address, spec = f"{sw.host}:{sw.http_port}", http_spec(model)
        web = HttpClient(address, sw.http_password, spec)
        page, captured = web.get_page("/poeConfiguration.html"), _text(key, "http")
        assert parse_xe_rows(page) == parse_xe_rows(captured)
        for pattern in (
            r'NAME=v_(\w+) VALUE="([^"]*)"',
            r'xeData\.arghelp_(\w+) = "([^"]*)"',
            r'"def_TH alt0[^>]*id=(\w+)>(.*?)</TD>',
        ):
            # The capture has the buttons and hidden cells too.
            assert set(re.findall(pattern, page)) <= set(re.findall(pattern, captured))
        sync = SyncSwitch(model, sw.host, http_client=web, cli_client=cli)
        cli_backend = next(b for b in backends_for(key) if b in CLI_BACKENDS)
        expected = [_WORDS[key, "cli"]], [_WORDS[key, "http"]]
        assert sync.get_poe_budget(backend=cli_backend) == expected[0]
        assert sync.get_poe_budget(backend=Backend.HTTP) == expected[1]

        async def read() -> list[PoEBudget]:
            http = AsyncHttpClient(address, sw.http_password, spec)
            aio = AsyncSwitch(model, sw.host, http_client=http)
            return await aio.get_poe_budget(backend=Backend.HTTP)

        assert asyncio.run(read()) == expected[1]


# --- the backends that cannot read it yet -----------------------------------

_POE = sorted(key for key, model in MODELS.items() if model.poe_port_count)
_READ_BY_ALL = {"gsm7252ps", "gsm7228ps"}
_NEEDED = {
    Backend.SSH: "'show poe'",
    Backend.TELNET: "'show poe'",
    Backend.NSDP: "tag sweep",
    ("m4300-16x", Backend.HTTP): "not confirmed here",
    ("gs728tpp", Backend.HTTP): "wcd query",
    ("gs305ep", Backend.HTTP): "a real getPoePortStatus.cgi",
}


def _refused(key: str, backend: Backend) -> list[str]:
    """What both facades say, given no client and no credential."""
    model = get_model(key)
    with pytest.raises(UnsupportedCapabilityError) as sync:
        SyncSwitch(model, "192.0.2.1").get_poe_budget(backend=backend)
    aio = AsyncSwitch(model, "192.0.2.1")
    with pytest.raises(UnsupportedCapabilityError) as asyn:
        asyncio.run(aio.get_poe_budget(backend=backend))
    return [str(sync.value), str(asyn.value)]


@pytest.mark.parametrize("key", _POE)
def test_a_backend_without_a_capture_names_what_is_needed(key: str) -> None:
    for backend in backends_for(key):
        verdict = support(key, backend, "get_poe_budget")
        if backend is Backend.SNMP or (key in _READ_BY_ALL):
            assert verdict.supported
            inferred = key == "gs728tpp"
            assert ("inferred, not measured" in verdict.caveat) is inferred
            continue
        assert verdict.support is Support.UNVERIFIED
        needed = _NEEDED.get(backend) or _NEEDED[key, backend]
        assert needed in verdict.reason
        for said in _refused(key, backend):
            assert verdict.reason in said


@pytest.mark.parametrize("key", sorted(set(MODELS) - set(_POE)))
def test_a_switch_without_poe_refuses_on_every_backend(key: str) -> None:
    for backend in backends_for(key):
        verdict = support(key, backend, "get_poe_budget")
        assert verdict.support is Support.UNSUPPORTED
        assert "no PSE ports" in verdict.reason
        for said in _refused(key, backend):
            assert "no PSE ports" in said


def test_the_readers_themselves_refuse() -> None:
    """``session`` and ``client`` are None: nothing is asked of the switch."""
    nothing: object = None
    for key, reader in (
        ("m4300-16x", CliReader),
        ("m4300-16x", HttpReader),
        ("m4300-16x", AsyncHttpReader),
        ("gs305ep", NsdpReader),
        ("gs305ep", AsyncNsdpReader),
        ("m4300-24x", SnmpReader),
        ("m4300-24x", AsyncSnmpReader),
        ("m4300-24x", CliReader),
        ("m4300-24x", HttpReader),
        ("gs110emx", NsdpReader),
    ):
        model = get_model(key)
        why = "needed: " if model.poe_port_count else "no PSE ports"
        read = reader(nothing, model).get_poe_budget  # type: ignore[arg-type]
        if inspect.iscoroutinefunction(read):
            with pytest.raises(UnsupportedCapabilityError, match=why):
                asyncio.run(read())
        else:
            with pytest.raises(UnsupportedCapabilityError, match=why):
                read()


@pytest.mark.parametrize("use_async", [False, True])
def test_a_model_whose_unit_is_not_measured_refuses(use_async: bool) -> None:
    model = dataclasses.replace(get_model("gsm7252ps"), snmp_poe_budget=None)
    verdict = support(model, Backend.SNMP, "get_poe_budget")
    assert verdict.support is Support.UNVERIFIED
    agent = _Agent(_captured("gsm7252ps_poe.txt"))
    with pytest.raises(UnsupportedCapabilityError, match="is not measured"):
        _read(agent, model, use_async=use_async)
    assert agent.repetitions == []


# --- the command and the MCP tool -------------------------------------------


def _switch(key: str = "gsm7228ps") -> SyncSwitch:
    agent = _Agent(_captured(_SEEDED[key]))
    return SyncSwitch(get_model(key), "192.0.2.1", snmp_client=agent)


def _ngsw(*argv: str, key: str = "gsm7228ps") -> str:
    out, err = io.StringIO(), io.StringIO()
    code = main(
        list(argv), switch_factory=lambda a, c: _switch(key), stdout=out, stderr=err
    )
    assert code == context.EXIT_OK, err.getvalue()
    return out.getvalue()


def test_the_command() -> None:
    head, *body = _ngsw("poe-budget").splitlines()
    assert head.split() == [
        "Group",
        "Status",
        "Nominal(mW)",
        "Consumed(mW)",
        "Threshold(%)",
    ]
    assert body[-1].split() == ["1", "on", "-", "128300", "95"]


_JSON = {
    "group": 1,
    "nominal_mw": None,
    "consumed_mw": 128300,
    "oper_status": "on",
    "threshold_percent": 95,
    "power_unit_confirmed": True,
}


def test_the_command_says_that_a_unit_is_inferred() -> None:
    *_, row, note = _ngsw("poe-budget", key="gs728tpp").splitlines()
    assert row.split() == ["1", "on", "384000", "10000", "95"]
    assert note.startswith("UNCONFIRMED UNIT")
    (entry,) = json.loads(_ngsw("poe-budget", "--json", key="gs728tpp"))
    assert entry["power_unit_confirmed"] is False


def test_the_command_as_json() -> None:
    assert json.loads(_ngsw("poe-budget", "--json")) == [_JSON]


def test_the_mcp_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("mcp", reason="the [mcp] extra is required")
    from netgear_switch.mcp import server as mod

    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: _switch()
    )
    select = {"host": "192.0.2.1", "model": "gsm7228ps"}
    result = asyncio.run(mod.build_server(env={}).call_tool("get_poe_budget", select))
    content = result[0] if isinstance(result, tuple) else result
    content = getattr(content, "content", content)
    (text,) = [c.text for c in content if getattr(c, "type", None) == "text"]
    answer = json.loads(text)
    assert answer in (_JSON, [_JSON])  # one entry of a list, or the list, by SDK

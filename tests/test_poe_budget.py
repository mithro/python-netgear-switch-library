"""``get_poe_budget``: the PoE power a switch can supply and is supplying.

The expected values are the switches' own answers of 2026-12-30, held in
``fixtures/snmp``. They are written out here in milliwatts, not converted with the
registry's unit, so a wrong unit fails.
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
from netgear_switch.http_read import AsyncHttpReader, HttpReader
from netgear_switch.models import PoEBudget, PoESupplyStatus
from netgear_switch.nsdp_read import AsyncNsdpReader, NsdpReader
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.client import SnmpError, SnmpRow
from netgear_switch.registry import MODELS, Backend, get_model
from netgear_switch.snmp_read import AsyncSnmpReader, SnmpReader
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from netgear_switch.registry import SwitchModel

_FIX = Path(__file__).parent / "fixtures" / "snmp"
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
    "gs728tpp_poe.txt": ("gs728tpp", PoEBudget(1, 384_000, 10_000, _ON, 95)),
}
#: The capture each emulated switch answers with.
_SEEDED = {
    key: name for name, (key, _) in _CAPTURES.items() if name.endswith("_poe.txt")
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
    rows = re.findall(line, (_FIX / name).read_text(), re.MULTILINE)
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


# --- the backends that cannot read it yet -----------------------------------

_POE = sorted(key for key, model in MODELS.items() if model.poe_port_count)
_NEEDED = {
    Backend.SSH: "'show poe'",
    Backend.TELNET: "'show poe'",
    Backend.NSDP: "tag sweep",
    ("gsm7252ps", Backend.HTTP): "poeConfiguration.html",
    ("gsm7228ps", Backend.HTTP): "poeConfiguration.html",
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
        if backend is Backend.SNMP:
            assert verdict.supported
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
        ("gsm7252ps", CliReader),
        ("gsm7252ps", HttpReader),
        ("gsm7252ps", AsyncHttpReader),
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
    model = dataclasses.replace(get_model("gsm7252ps"), snmp_poe_budget_unit_mw=None)
    verdict = support(model, Backend.SNMP, "get_poe_budget")
    assert verdict.support is Support.UNVERIFIED
    agent = _Agent(_captured("gsm7252ps_poe.txt"))
    with pytest.raises(UnsupportedCapabilityError, match="is not measured"):
        _read(agent, model, use_async=use_async)
    assert agent.repetitions == []


# --- the command and the MCP tool -------------------------------------------


def _s3300() -> SyncSwitch:
    agent = _Agent(_captured("gsm7228ps_poe.txt"))
    return SyncSwitch(get_model("gsm7228ps"), "192.0.2.1", snmp_client=agent)


def _ngsw(*argv: str) -> str:
    out, err = io.StringIO(), io.StringIO()
    code = main(
        list(argv), switch_factory=lambda a, c: _s3300(), stdout=out, stderr=err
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
}


def test_the_command_as_json() -> None:
    assert json.loads(_ngsw("poe-budget", "--json")) == [_JSON]


def test_the_mcp_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("mcp", reason="the [mcp] extra is required")
    from netgear_switch.mcp import server as mod

    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: _s3300()
    )
    select = {"host": "192.0.2.1", "model": "gsm7228ps"}
    result = asyncio.run(mod.build_server(env={}).call_tool("get_poe_budget", select))
    content = result[0] if isinstance(result, tuple) else result
    content = getattr(content, "content", content)
    (text,) = [c.text for c in content if getattr(c, "type", None) == "text"]
    answer = json.loads(text)
    assert answer in (_JSON, [_JSON])  # one entry of a list, or the list, by SDK

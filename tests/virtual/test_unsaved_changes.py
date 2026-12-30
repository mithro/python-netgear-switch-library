# tests/virtual/test_unsaved_changes.py
"""Whether the mock's running configuration differs from its saved one.

Only a change counts, whichever face made it: not a request the switch refused,
ignored, or that wrote what was there already.
"""

from __future__ import annotations

import asyncio
import copy

import pytest

from netgear_switch.cli_write import CliWriter
from netgear_switch.http_write import HttpWriter
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.client import SnmpError
from netgear_switch.protocols.snmp.write import SetVarbind
from netgear_switch.registry import MODELS, get_model
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.http.client import HttpClient
from netgear_switch.virtual.server import VirtualSwitch

CLI_MODELS = ["m4300-24x", "m4300-16x", "gsm7252ps", "gsm7228ps"]
OTHER_MODELS = sorted(set(MODELS) - set(CLI_MODELS))
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"


def _snmp_set(sw: VirtualSwitch, oid: str, value: int) -> None:
    client = PysnmpClient(sw.host, "public", port=sw.port)
    asyncio.run(client.set(SetVarbind(oid, value, "i")))


@pytest.mark.parametrize("key", CLI_MODELS)
def test_a_cli_write_is_unsaved_until_write_memory(key: str) -> None:
    sw = VirtualSwitch(key)
    session = sw.cli_session()
    assert not sw.state.unsaved_changes
    session.run("show version")
    assert "not found" in session.run("hostname x")  # not in configuration mode
    assert not sw.state.unsaved_changes
    CliWriter(session, get_model(key)).set_hostname("changed")
    assert sw.state.unsaved_changes
    session.run_write_memory(prestuff=True)
    assert not sw.state.unsaved_changes
    CliWriter(session, get_model(key)).set_hostname("again")
    assert sw.state.unsaved_changes


@pytest.mark.parametrize("key", CLI_MODELS)
def test_an_snmp_write_counts_only_if_it_changes_something(key: str) -> None:
    with VirtualSwitch(key, ssh=False) as sw:
        port = next(iter(sw.state.ports))
        admin = 1 if sw.state.ports[port].admin else 2
        with pytest.raises(SnmpError):
            _snmp_set(sw, f"{IF_DESCR}.{port}", 1)
        _snmp_set(sw, f"{oids.IF_ADMIN_STATUS}.{port}", admin)
        assert not sw.state.unsaved_changes
        _snmp_set(sw, f"{oids.IF_ADMIN_STATUS}.{port}", 3 - admin)
        assert sw.state.unsaved_changes


@pytest.mark.parametrize("key", CLI_MODELS)
def test_a_web_write_counts_only_if_it_changes_something(key: str) -> None:
    with VirtualSwitch(key, ssh=False) as sw:
        client = HttpClient(
            f"{sw.host}:{sw.http_port}", "password", http_spec(get_model(key))
        )
        path = http_spec(get_model(key)).port_config_path
        assert path is not None
        client.get_page(path)
        client.post_form(path, {"submit_flag": "0"})
        assert not sw.state.unsaved_changes
        port = next(iter(sw.state.ports))
        HttpWriter(client, get_model(key)).set_port_enabled(
            port, not sw.state.ports[port].admin
        )
        assert sw.state.unsaved_changes


def test_reading_status_and_equality_are_no_change() -> None:
    sw = VirtualSwitch("m4300-16x")
    before = copy.deepcopy(sw.state)
    sw.state._access_mode_ports  # noqa: B018 -- a read that fills in defaults
    assert not sw.state.unsaved_changes
    sw.state.ports[1].link = not sw.state.ports[1].link
    assert not sw.state.unsaved_changes
    sw = VirtualSwitch("m4300-16x")
    sw.state.saved_config = None
    assert sw.state == before


@pytest.mark.parametrize("key", OTHER_MODELS)
def test_a_model_without_a_cli_has_nothing_unsaved(key: str) -> None:
    sw = VirtualSwitch(key)
    sw.state.hostname = "changed"
    assert not sw.state.unsaved_changes


def test_an_nsdp_model_keeps_a_change_at_once() -> None:
    with VirtualSwitch("gs305ep") as sw:
        client = HttpClient(
            f"{sw.host}:{sw.http_port}", "password", http_spec(get_model("gs305ep"))
        )
        writer = HttpWriter(client, get_model("gs305ep"))
        writer.create_vlan(4001, "")
        assert 4001 in sw.state.vlans
        assert not sw.state.unsaved_changes

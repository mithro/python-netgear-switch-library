# tests/virtual/test_write_outcomes.py
"""Writes must CHANGE STATE, not merely reach a backend.

``tests/test_capabilities.py`` deliberately asserts something weaker: that the
facade dispatches an operation to the backend the table names. Its ``_refused``
counts only ``UnsupportedCapabilityError``/``NotImplementedError`` as a refusal,
so any other exception means "the backend accepted the op and tried" -- which is
exactly what ``Support.SUPPORTED`` claims there.

That is a reasonable contract, and it is why a write which reaches the right
backend and then FAILS there is invisible to it. HTTP ``create_vlan`` did that
on four FASTPATH models for as long as the operation has existed: the writer
scrapes an ``<input name="hash">`` CSRF token those pages do not carry, and the
mock hid it by emitting one anyway. 27 green capability tests coexisted with a
write that had never worked on real hardware.

This module closes that gap. Every write that the table calls supported, or built but
not run on a switch yet, is run on every seeded model and backend, sync and async, and
has to change the switch's state. So is every read of the PoE power budget: it has to
give what the switch's state holds.
The VLAN lifecycle is also checked through the library's own reads.
"""

from __future__ import annotations

import asyncio
import dataclasses
import functools
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from netgear_switch.aio_api import AsyncSwitch
from netgear_switch.capabilities import (
    WRITE_OPERATIONS,
    Support,
    backends_for,
    operation,
    support,
)
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import PortSpeed, VlanMode
from netgear_switch.protocols.cli.commands import CLI_BACKENDS
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import Backend, get_model
from netgear_switch.snmp_write import PoeCycleTimeouts
from netgear_switch.sync_api import SyncSwitch
from netgear_switch.transport.aio.nsdp_udp import AsyncUdpNsdpClient
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch
from netgear_switch.virtual.state import SyslogCollectorSim

if TYPE_CHECKING:
    from collections.abc import Callable

    from netgear_switch.registry import SwitchModel
    from netgear_switch.virtual.state import VirtualSwitchState

SEEDED_MODELS = (
    "gsm7252ps",
    "gsm7228ps",
    "m4300-24x",
    "m4300-16x",
    "gs110emx",
    "gs305ep",
    "gs105pe",
    "gs728tpp",
)

#: A throwaway id from the range this project reserves for testing (4001-4008).
TEST_VLAN = 4007


def _facade(mock: VirtualSwitch, model: SwitchModel) -> SyncSwitch:
    """A facade wired to every face this mock bound, so no op reaches a network."""
    kwargs: dict[str, Any] = {}
    if Backend.SNMP in model.backends:
        snmp = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        kwargs["snmp_client"] = snmp
        kwargs["snmp_write_client"] = snmp
    if Backend.NSDP in model.backends:
        nsdp = UdpNsdpClient(
            mock.host, client_port=0, server_port=mock.port, timeout=2.0
        )
        kwargs["nsdp_client"] = nsdp
        kwargs["nsdp_write_client"] = nsdp
        kwargs["nsdp_password"] = mock.nsdp_password
    if Backend.HTTP in model.backends:
        kwargs["http_client"] = HttpClient(
            f"{mock.host}:{mock.http_port}", mock.http_password, http_spec(model)
        )
    if CLI_BACKENDS & model.backends:
        kwargs["cli_client"] = mock.cli_session()
    return SyncSwitch(model, host=mock.host, **kwargs)


@pytest.mark.parametrize("key", SEEDED_MODELS)
def test_claimed_vlan_writes_actually_change_state(key: str) -> None:
    model = get_model(key)
    create, delete = operation("create_vlan"), operation("delete_vlan")
    with VirtualSwitch(model=key) as mock:
        switch = _facade(mock, model)
        for backend in backends_for(model):
            if not support(model, backend, create).supported:
                continue

            def vlans(b: Backend = backend) -> set[int]:
                return {v.vlan_id for v in switch.get_vlans(backend=b)}

            before = vlans()
            assert TEST_VLAN not in before, f"{key}/{backend.name}: seed uses the id"

            switch.create_vlan(TEST_VLAN, "outcome", backend=backend)
            assert TEST_VLAN in vlans(), (
                f"{key}/{backend.name}: capabilities says create_vlan is "
                "supported, and the call returned, but the VLAN is not there"
            )

            if support(model, backend, delete).supported:
                # force=True: NSDP force-gates delete_vlan because it drops every
                # member port. The gate is a deliberate safety feature, not the
                # thing under test here.
                switch.delete_vlan(TEST_VLAN, force=True, backend=backend)
                assert TEST_VLAN not in vlans(), (
                    f"{key}/{backend.name}: delete_vlan returned but the VLAN "
                    "is still present"
                )
                assert vlans() == before, (
                    f"{key}/{backend.name}: VLAN set not restored after the "
                    "create/delete round trip"
                )


@dataclass
class _Outcome:
    """One write: how to call it, and whether the switch's state shows it."""

    args: tuple[Any, ...]
    done: Callable[[], bool]
    kwargs: dict[str, Any] = dataclasses.field(default_factory=dict)


_CERT = "-----BEGIN CERTIFICATE-----\nnone\n-----END CERTIFICATE-----\n"


@functools.cache
def _key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


_QUICK = {"timeouts": PoeCycleTimeouts(off_timeout=1, on_timeout=1, poll_interval=0.01)}
_ADDRESS = ("10.99.0.2", "255.255.255.0", "10.99.0.1")


def _port_enabled(s: VirtualSwitchState) -> _Outcome:
    was = s.ports[2].admin
    return _Outcome((2, not was), lambda: s.ports[2].admin is not was)


def _description(s: VirtualSwitchState) -> _Outcome:
    return _Outcome((2, "outcome"), lambda: s.ports[2].description == "outcome")


def _speed(s: VirtualSwitchState) -> _Outcome:
    def forced() -> bool:
        port = s.ports[2]
        return port.autoneg_admin == "2" or port.physical_mode != before

    before = s.ports[2].physical_mode
    return _Outcome((2, PortSpeed(False, 100, True)), forced)


def _flow_control(s: VirtualSwitchState) -> _Outcome:
    was = s.ports[2].flow_control
    return _Outcome((2, not was), lambda: s.ports[2].flow_control is not was)


def _poe(s: VirtualSwitchState) -> _Outcome:
    was = s.poe[2].admin
    return _Outcome((2, not was), lambda: s.poe[2].admin is not was)


def _poe_cycle(s: VirtualSwitchState) -> _Outcome:
    # One that powers something if there is one: a cycle waits for that to return.
    port = next((p for p, poe in sorted(s.poe.items()) if poe.power_mw), 2)
    assigned: list[str] = []
    sim = s.poe[port]

    class Watched(type(sim)):  # type: ignore[misc]
        def __setattr__(self, name: str, value: object) -> None:
            assigned.append(name)
            super().__setattr__(name, value)

    s.poe[port] = Watched(**vars(sim))
    assigned.clear()
    return _Outcome((port,), lambda: bool(assigned) and s.poe[port].admin, _QUICK)


def _physical(s: VirtualSwitchState) -> range:
    return range(1, get_model(s.model_key).port_count + 1)


def _pvid(s: VirtualSwitchState) -> _Outcome:
    # A VLAN that the port is in: a GS110EMX refuses any other.
    port, vlan = next(
        (p, v)
        for p in _physical(s)
        for v, sim in sorted(s.vlans.items())
        if p in sim.member and s.pvids[p] != v
    )
    return _Outcome((port, vlan), lambda: s.pvids[port] == vlan)


def _membership(s: VirtualSwitchState) -> _Outcome:
    # A port in access mode refuses this over HTTP, see ``web_fastpath_vlan.refusal``.
    s.vlan_membership_locked_ports = frozenset()
    port, vlan = next(
        (p, v)
        for v in sorted(s.vlans, reverse=True)
        for p in _physical(s)
        if p in s.ports and p not in s.vlans[v].member
    )
    return _Outcome(
        (vlan, port, VlanMode.TAGGED),
        lambda: port in s.vlans[vlan].member and port not in s.vlans[vlan].untagged,
    )


def _create(s: VirtualSwitchState) -> _Outcome:
    return _Outcome((TEST_VLAN, "outcome"), lambda: TEST_VLAN in s.vlans)


def _delete(s: VirtualSwitchState) -> _Outcome:
    vlan = max(v for v in s.vlans if v != 4089)  # the S3300's own, not to delete
    return _Outcome((vlan,), lambda: vlan not in s.vlans)


def _mgmt_ip(s: VirtualSwitchState) -> _Outcome:
    return _Outcome(
        _ADDRESS,
        lambda: (s.mgmt.address, s.mgmt.netmask, s.mgmt.gateway) == _ADDRESS,
    )


def _hostname(s: VirtualSwitchState) -> _Outcome:
    return _Outcome(("outcome",), lambda: s.hostname == "outcome")


def _syslog_enabled(s: VirtualSwitchState) -> _Outcome:
    was = s.syslog.admin_mode
    return _Outcome((was != 1,), lambda: s.syslog.admin_mode != was)


def _add_collector(s: VirtualSwitchState) -> _Outcome:
    return _Outcome(
        ("192.0.2.1",), lambda: "192.0.2.1" in {c.host for c in s.syslog.collectors}
    )


def _remove_collector(s: VirtualSwitchState) -> _Outcome:
    if not s.syslog.collectors:
        s.syslog.collectors.append(SyslogCollectorSim("192.0.2.1", 514, 6))
    host = s.syslog.collectors[0].host
    return _Outcome((host,), lambda: host not in {c.host for c in s.syslog.collectors})


def _certificate(s: VirtualSwitchState) -> _Outcome:
    return _Outcome((_CERT, _key()), lambda: _CERT.strip() in (s.uploaded_cert or ""))


def _certificate_scp(s: VirtualSwitchState) -> _Outcome:
    return _Outcome(
        (),
        lambda: s.scp_cert_deploy is not None and bool(s.scp_cert_deploy.copies),
        {
            "scp_source": "user@192.0.2.1",
            "scp_password": "none",
            "remote_dir": "certs",
        },
    )


_OUTCOMES: dict[str, Callable[[VirtualSwitchState], _Outcome]] = {
    "set_port_enabled": _port_enabled,
    "set_port_description": _description,
    "set_port_speed": _speed,
    "set_flow_control": _flow_control,
    "set_poe": _poe,
    "cycle_poe": _poe_cycle,
    "clear_poe_fault": _poe_cycle,
    "set_pvid": _pvid,
    "set_vlan_membership": _membership,
    "create_vlan": _create,
    "delete_vlan": _delete,
    "set_mgmt_ip": _mgmt_ip,
    "set_hostname": _hostname,
    "set_syslog_enabled": _syslog_enabled,
    "add_syslog_collector": _add_collector,
    "remove_syslog_collector": _remove_collector,
    "upload_certificate": _certificate,
    "upload_certificate_scp": _certificate_scp,
}
#: These take no ``backend``: only one can serve them.
_ONE_BACKEND = {"upload_certificate", "upload_certificate_scp"}


def _one_backend(
    mock: VirtualSwitch, model: SwitchModel, backend: Backend, use_async: bool
) -> tuple[Any, Any]:
    """A facade with a client for ``backend`` alone, so no other can answer."""
    client: Any
    if backend is Backend.SNMP:
        client = (
            PysnmpClient(mock.host, mock.community, port=mock.port)
            if use_async
            else NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
        )
        kwargs = {"snmp_client": client, "snmp_write_client": client}
    elif backend is Backend.NSDP:
        nsdp = AsyncUdpNsdpClient if use_async else UdpNsdpClient
        client = nsdp(mock.host, client_port=0, server_port=mock.port)
        kwargs = {
            "nsdp_client": client,
            "nsdp_write_client": client,
            "nsdp_password": mock.nsdp_password,
        }
    elif backend is Backend.HTTP:
        http = AsyncHttpClient if use_async else HttpClient
        client = http(
            f"{mock.host}:{mock.http_port}", mock.http_password, http_spec(model)
        )
        kwargs = {"http_client": client}
    else:
        client = mock.cli_session()
        kwargs = {"cli_client": client}
    facade = AsyncSwitch if use_async else SyncSwitch
    return facade(model, host=mock.host, **kwargs), client


@pytest.mark.parametrize(
    ("key", "backend", "op", "use_async"),
    [
        pytest.param(
            key,
            backend,
            op.name,
            use_async,
            id=f"{key}-{backend.name}-{op.name}{'-async' * use_async}",
        )
        for key in SEEDED_MODELS
        for backend in backends_for(get_model(key))
        for op in WRITE_OPERATIONS
        if support(get_model(key), backend, op).support is not Support.UNSUPPORTED
        # The CLI transports are synchronous; see ``AsyncSwitch``.
        for use_async in ((False,) if backend in CLI_BACKENDS else (False, True))
    ],
)
def test_every_write_that_is_built_changes_the_switch(
    key: str, backend: Backend, op: str, use_async: bool
) -> None:
    model = get_model(key)
    mock = VirtualSwitch(model=key, ssh=False)
    outcome = _OUTCOMES[op](mock.state)
    kwargs = dict(outcome.kwargs)
    if op != "upload_certificate_scp":
        kwargs["force"] = True
    gated = support(model, backend, operation(op)).support is Support.UNVERIFIED
    if op not in _ONE_BACKEND and not gated:
        kwargs["backend"] = backend
    assert not outcome.done(), "the switch is already as the write would make it"
    with mock:
        switch, client = _one_backend(mock, model, backend, use_async)
        if gated:
            # The facades refuse it until it has run on a switch; the writer does not.
            assert backend is Backend.HTTP
            switch = (AsyncHttpWriter if use_async else HttpWriter)(client, model)
        if use_async:

            async def run() -> None:
                try:
                    await getattr(switch, op)(*outcome.args, **kwargs)
                finally:
                    if backend is Backend.HTTP:
                        await client.aclose()

            asyncio.run(run())
        else:
            try:
                getattr(switch, op)(*outcome.args, **kwargs)
            finally:
                if backend is Backend.HTTP:
                    client.close()
        assert outcome.done(), f"{op} returned, but the switch did not change"


def test_every_write_operation_has_an_outcome() -> None:
    assert set(_OUTCOMES) == {op.name for op in WRITE_OPERATIONS}


#: ``{model: {backend: (nominal, consumed) in mW}}``, as the seeds' captures say it.
_BUDGETS: dict[str, dict[Backend, tuple[int | None, int]]] = {
    "gsm7252ps": {
        Backend.SNMP: (384_000, 37_600),
        Backend.HTTP: (384_000, 37_700),
        Backend.SSH: (384_000, 37_700),
        Backend.TELNET: (384_000, 37_700),
    },
    "gsm7228ps": {
        Backend.SNMP: (None, 128_300),
        Backend.HTTP: (390_000, 126_200),
        Backend.TELNET: (390_000, 128_200),
    },
    "m4300-16x": {Backend.SNMP: (199_000, 14_000)},
    "gs728tpp": {Backend.SNMP: (384_000, 10_000)},
}


def test_every_budget_that_the_table_claims_is_listed() -> None:
    claimed = {
        (key, backend)
        for key in SEEDED_MODELS
        for backend in backends_for(get_model(key))
        if support(get_model(key), backend, operation("get_poe_budget")).supported
    }
    assert claimed == {(key, b) for key, by in _BUDGETS.items() for b in by}


@pytest.mark.parametrize(
    ("key", "backend", "use_async"),
    [
        pytest.param(key, b, use_async, id=f"{key}-{b.name}{'-async' * use_async}")
        for key, by in _BUDGETS.items()
        for b in by
        for use_async in ((False,) if b in CLI_BACKENDS else (False, True))
    ],
)
def test_every_budget_the_table_claims_is_read(
    key: str, backend: Backend, use_async: bool
) -> None:
    model = get_model(key)
    with VirtualSwitch(model=key, ssh=False) as mock:
        switch, client = _one_backend(mock, model, backend, use_async)
        if use_async:

            async def run() -> Any:
                try:
                    return await switch.get_poe_budget(backend=backend)
                finally:
                    if backend is Backend.HTTP:
                        await client.aclose()

            [budget] = asyncio.run(run())
        else:
            [budget] = switch.get_poe_budget(backend=backend)
            if backend is Backend.HTTP:
                client.close()
    assert (budget.nominal_mw, budget.consumed_mw) == _BUDGETS[key][backend]

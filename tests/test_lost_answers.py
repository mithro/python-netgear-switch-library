"""Lost answers through the real clients, sync and async.

``test_read_back_failures`` cuts a link above the client. Here the answer is lost
below it: the client's own resending, time limits and errors take part.
"""

from __future__ import annotations

import asyncio
import inspect
import os
import signal
import socket
import threading
import time
import types
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from netgear_switch import _poe_cycle
from netgear_switch.cli_read import CliReader
from netgear_switch.errors import HttpError, WriteVerificationError
from netgear_switch.http_read import AsyncHttpReader, HttpReader
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import PoEDetect
from netgear_switch.nsdp_write import AsyncNsdpWriter, NsdpWriter
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.snmp.client import SnmpError
from netgear_switch.registry import get_model
from netgear_switch.snmp_read import AsyncSnmpReader, SnmpReader
from netgear_switch.snmp_write import AsyncSnmpWriter, PoeCycleTimeouts, SnmpWriter
from netgear_switch.transport.aio.nsdp_udp import AsyncUdpNsdpClient
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.cli.session import CliTimeoutError
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync import snmp_netsnmp_cli
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch
from netgear_switch.virtual.state import SyslogCollectorSim

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

_QUICK = PoeCycleTimeouts(off_timeout=1, on_timeout=1, poll_interval=0.01)
_both = pytest.mark.parametrize("use_async", [False, True])


def _run(call: Callable[[], Any]) -> None:
    async def settle() -> None:
        result = call()
        if inspect.isawaitable(result):
            await result

    asyncio.run(settle())


def _is_snmp_set(data: bytes) -> bool:
    return data[data.index(b"public") + len(b"public")] == 0xA3


def _is_nsdp_write(data: bytes) -> bool:
    return data[1] == 3


class _Relay:
    """Passes datagrams to a switch and back, but drops the first ``lose`` answers
    to a write. ``writes`` counts the requests, repeats included."""

    def __init__(self, port: int, is_write: Callable[[bytes], bool], lose: int) -> None:
        self._target, self._is_write, self.lose = ("127.0.0.1", port), is_write, lose
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.settimeout(0.1)
        self.port = self._socket.getsockname()[1]
        self.writes = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve)

    def _serve(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out:
            out.settimeout(10)
            while not self._stop.is_set():
                try:
                    data, client = self._socket.recvfrom(65535)
                except TimeoutError:
                    continue
                out.sendto(data, self._target)
                answer = out.recv(65535)
                if self._is_write(data):
                    self.writes += 1
                    if self.writes <= self.lose:
                        continue
                self._socket.sendto(answer, client)

    def __enter__(self) -> _Relay:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join()
        self._socket.close()


def _snmp_writer(port: int, key: str, use_async: bool) -> Any:
    model = get_model(key)
    if use_async:
        client = PysnmpClient("127.0.0.1", "public", port=port, timeout=0.5)
        return AsyncSnmpWriter(client, model)
    return SnmpWriter(NetsnmpCliClient(f"127.0.0.1:{port}", "public", timeout=1), model)


# --- SNMP -------------------------------------------------------------------


@_both
@pytest.mark.parametrize("op", ["create_vlan", "delete_vlan", "remove_syslog"])
def test_a_row_is_not_created_or_destroyed_twice(op: str, use_async: bool) -> None:
    """A second createAndGo is refused, as if the VLAN had not been created."""
    switch = VirtualSwitch(model="m4300-24x", community="public", ssh=False)
    state = switch.state
    state.syslog.collectors.append(SyslogCollectorSim("192.0.2.9", 514, 6, index=7))
    vlan = max(state.vlans)
    with switch, _Relay(switch.port, _is_snmp_set, lose=9) as relay:
        writer = _snmp_writer(relay.port, "m4300-24x", use_async)
        calls: dict[str, Callable[[], Any]] = {
            "create_vlan": lambda: writer.create_vlan(4008, "label"),
            "delete_vlan": lambda: writer.delete_vlan(vlan, force=True),
            "remove_syslog": lambda: writer.remove_syslog_collector("192.0.2.9"),
        }
        with pytest.raises(WriteVerificationError, match=r"was sent.*is unknown"):
            _run(calls[op])
    assert relay.writes == 1
    assert (4008 in state.vlans) is (op == "create_vlan")
    assert (vlan in state.vlans) is (op != "delete_vlan")
    left = [c.host for c in state.syslog.collectors]
    assert ("192.0.2.9" in left) is (op != "remove_syslog")


@_both
def test_other_snmp_writes_are_sent_again(use_async: bool) -> None:
    """They set a value: a second one changes nothing, and saves the write."""
    with (
        VirtualSwitch(model="m4300-24x", community="public", ssh=False) as switch,
        _Relay(switch.port, _is_snmp_set, lose=1) as relay,
    ):
        writer = _snmp_writer(relay.port, "m4300-24x", use_async)
        _run(lambda: writer.set_port_description(2, "label"))
    assert relay.writes == 2
    assert switch.state.ports[2].description == "label"


@_both
def test_creating_a_vlan_that_exists_is_refused(use_async: bool) -> None:
    """ASSUMED from RFC 2579, not measured on a switch: see virtual/state.py."""
    with VirtualSwitch(model="m4300-24x", community="public", ssh=False) as switch:
        vlan = max(switch.state.vlans)
        name = switch.state.vlans[vlan].name
        writer = _snmp_writer(switch.port, "m4300-24x", use_async)
        with pytest.raises(SnmpError, match="inconsistentValue"):
            _run(lambda: writer.create_vlan(vlan, "other"))
    assert switch.state.vlans[vlan].name == name


@_both
def test_an_snmp_write_with_no_answer_is_unknown(use_async: bool) -> None:
    with (
        VirtualSwitch(model="m4300-24x", community="public", ssh=False) as switch,
        _Relay(switch.port, _is_snmp_set, lose=9) as relay,
    ):
        writer = _snmp_writer(relay.port, "m4300-24x", use_async)
        with pytest.raises(WriteVerificationError, match=r"was sent.*is unknown"):
            _run(lambda: writer.set_port_description(2, "label"))
    assert switch.state.ports[2].description == "label"


@pytest.mark.parametrize(
    ("end", "sent"),
    [
        ("echo 'MIB file not found' >&2", True),
        ("kill -KILL $$", True),
        ("exit 1", True),
        ("printf 'STRING: \\351'", None),
        ("echo 'Reason: commitFailed' >&2; exit 2", False),
    ],
)
def test_how_snmpset_ends(
    end: str, sent: bool | None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``sent`` is None for a success: an echo that is no UTF-8 is no failure."""
    real = snmp_netsnmp_cli._which

    def which(binary: str) -> str:
        if binary != "snmpset":
            return real(binary)
        script = tmp_path / "snmpset"
        script.write_text(f'#!/bin/sh\n{real(binary)} "$@" >/dev/null 2>&1\n{end}\n')
        script.chmod(0o755)
        return str(script)

    monkeypatch.setattr(snmp_netsnmp_cli, "_which", which)
    with VirtualSwitch(model="m4300-24x", community="public", ssh=False) as switch:
        writer = _snmp_writer(switch.port, "m4300-24x", False)
        if sent is None:
            writer.set_port_description(2, "label")
            return
        expected = WriteVerificationError if sent else SnmpError
        with pytest.raises(expected) as caught:
            writer.set_port_description(2, "label")
    assert ("so whether it took effect is unknown" in str(caught.value)) is sent
    assert switch.state.ports[2].description == "label"


# --- NSDP -------------------------------------------------------------------


@_both
def test_an_nsdp_write_with_no_answer_is_unknown(use_async: bool) -> None:
    with (
        VirtualSwitch(model="gs110emx", ssh=False) as switch,
        _Relay(switch.port, _is_nsdp_write, lose=9) as relay,
    ):
        make = AsyncUdpNsdpClient if use_async else UdpNsdpClient
        client: Any = make("127.0.0.1", client_port=0, server_port=relay.port)
        kind: Any = AsyncNsdpWriter if use_async else NsdpWriter
        writer = kind(client, get_model("gs110emx"), password=switch.nsdp_password)
        with pytest.raises(WriteVerificationError, match=r"was sent.*is unknown"):
            _run(lambda: writer.set_pvid(2, 1, force=True))
    assert relay.writes >= 1


# --- HTTP -------------------------------------------------------------------


class _Web(httpx.HTTPTransport, httpx.AsyncHTTPTransport):
    """Passes requests on. After each one, ``then`` may raise or act."""

    def __init__(self, then: Callable[[httpx.Request], Any]) -> None:
        self._real, self._then = httpx.HTTPTransport(), then

    def _pass_on(self, request: httpx.Request) -> httpx.Response:
        response = self._real.handle_request(request)
        body = response.read()
        response.close()
        skip = b"transfer-encoding"
        headers = [h for h in response.headers.raw if h[0].lower() != skip]
        return httpx.Response(response.status_code, headers=headers, content=body)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self._pass_on(request)
        self._then(request)
        return response

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = self._pass_on(request)
        done = self._then(request)
        if inspect.isawaitable(done):
            await done
        return response

    def close(self) -> None:
        self._real.close()

    async def aclose(self) -> None:
        self._real.close()


def _is_poe_write(request: httpx.Request) -> bool:
    return request.method == "POST" and b"adminEnable" in request.content


def _web_writer(
    switch: VirtualSwitch, use_async: bool, then: Callable[[httpx.Request], Any]
) -> tuple[Any, Any]:
    model = get_model(switch.model)
    host = f"127.0.0.1:{switch.http_port}"
    transport: Any = _Web(then)
    kind: Any = AsyncHttpClient if use_async else HttpClient
    client = kind(host, "password", http_spec(model), transport=transport)
    return client, (AsyncHttpWriter if use_async else HttpWriter)(client, model)


@_both
def test_a_web_write_with_no_answer_is_unknown(use_async: bool) -> None:
    def lose(request: httpx.Request) -> None:
        if _is_poe_write(request):
            raise httpx.ReadTimeout("", request=request)

    with VirtualSwitch(model="gs728tpp") as switch:
        client, writer = _web_writer(switch, use_async, lose)
        with pytest.raises(WriteVerificationError, match=r"was sent.*is unknown"):
            _run(lambda: writer.set_poe(1, False, force=True))
        assert not switch.state.poe[1].admin
        _run(client.aclose if use_async else client.close)


@_both
def test_a_client_closed_during_a_power_cycle_warns(use_async: bool) -> None:
    """A closed client sends nothing more, so the port cannot be restored."""
    closing: list[Any] = []

    def close(request: httpx.Request) -> Any:
        if _is_poe_write(request) and not closing:
            closing.append(client)
            return client.aclose() if use_async else client.close()
        return None

    with VirtualSwitch(model="gs728tpp") as switch:
        client, writer = _web_writer(switch, use_async, close)
        with pytest.raises(WriteVerificationError) as caught:
            _run(lambda: writer.cycle_poe(1, force=True, timeouts=_QUICK))
        assert not switch.state.poe[1].admin
    assert "PoE on port 1 MAY NOT BE ON, as it was before" in str(caught.value)
    assert "has been closed; nothing was sent" in str(caught.value)


# --- a read is not a write --------------------------------------------------


@_both
def test_a_lost_poe_budget_over_the_web_is_a_transport_error(use_async: bool) -> None:
    model = get_model("gsm7252ps")
    spec = http_spec(model)
    assert spec.poe_budget_path is not None

    def lose(request: httpx.Request) -> None:
        if request.url.path == spec.poe_budget_path:
            raise httpx.ReadTimeout("", request=request)

    with VirtualSwitch(model="gsm7252ps", ssh=False) as switch:
        client, _ = _web_writer(switch, use_async, lose)
        reader = (AsyncHttpReader if use_async else HttpReader)(client, model)
        with pytest.raises(
            HttpError, match=r"transport error: ReadTimeout\("
        ) as caught:
            _run(reader.get_poe_budget)
        _run(client.aclose if use_async else client.close)
    assert "was sent" not in str(caught.value)
    assert not caught.value.outcome_unknown


@_both
def test_a_lost_poe_budget_over_snmp_is_a_transport_error(use_async: bool) -> None:
    with (
        VirtualSwitch(model="gsm7252ps", community="public", ssh=False) as switch,
        _Relay(switch.port, lambda _data: True, lose=99) as relay,
    ):
        client = _snmp_writer(relay.port, "gsm7252ps", use_async).client
        reader = (AsyncSnmpReader if use_async else SnmpReader)(
            client, get_model("gsm7252ps")
        )
        with pytest.raises(SnmpError, match=r"(?i)timeout|no .*response") as caught:
            _run(reader.get_poe_budget)
    assert not caught.value.outcome_unknown


def test_a_lost_poe_budget_over_the_cli_is_a_transport_error() -> None:
    class Session:
        def run(self, command: str) -> str:
            raise CliTimeoutError(f"no complete answer to {command!r}")

    reader = CliReader(Session(), get_model("gsm7252ps"))  # type: ignore[arg-type]
    with pytest.raises(CliTimeoutError, match="no complete answer to 'show poe'"):
        reader.get_poe_budget()


# --- a real interruption ----------------------------------------------------


def test_a_cancelled_power_cycle_restores_the_port() -> None:
    async def run(switch: VirtualSwitch) -> None:
        writer = _snmp_writer(switch.port, "gsm7252ps", True)
        waiting = asyncio.Event()

        async def sleep(_seconds: float) -> None:
            waiting.set()
            await asyncio.sleep(60)

        writer._port_up = _stays_up
        task = asyncio.create_task(writer.cycle_poe(2, force=True, sleep=sleep))
        await waiting.wait()
        assert not switch.state.poe[2].admin
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    with VirtualSwitch(model="gsm7252ps", community="public", ssh=False) as switch:
        asyncio.run(run(switch))
        assert switch.state.poe[2].admin


async def _stays_up(_port: int) -> bool:
    return True


@pytest.mark.parametrize("cancels", [1, 2])
def test_a_cancelled_restore_is_logged(
    cancels: int, caplog: pytest.LogCaptureFixture
) -> None:
    """The second cancel comes while the first is restoring the port."""

    async def run(switch: VirtualSwitch, relay: _Relay) -> None:
        writer = _snmp_writer(relay.port, "gsm7252ps", True)
        writer._port_up = _stays_up
        waiting = asyncio.Event()

        async def sleep(_seconds: float) -> None:
            relay.lose = 9
            waiting.set()
            await asyncio.sleep(60)

        task = asyncio.create_task(writer.cycle_poe(2, force=True, sleep=sleep))
        await waiting.wait()
        task.cancel()
        if cancels == 2:
            while relay.writes < 2:
                await asyncio.sleep(0.01)
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    with (
        VirtualSwitch(model="gsm7252ps", community="public", ssh=False) as switch,
        _Relay(switch.port, _is_snmp_set, lose=0) as relay,
        pytest.MonkeyPatch.context() as patch,
    ):
        patch.setattr(_poe_cycle, "RESTORE_LIMIT", 60 if cancels == 2 else 0.5)
        asyncio.run(run(switch, relay))
    assert "gsm7252ps: PoE on port 2 MAY NOT BE ON, as it was before" in caplog.text


@_both
def test_nothing_is_sent_after_a_restore_has_given_up(
    use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A late repeat would switch PoE on after the caller had switched it off."""
    monkeypatch.setattr(_poe_cycle, "RESTORE_LIMIT", 0.5)
    with (
        VirtualSwitch(model="gsm7252ps", community="public", ssh=False) as switch,
        _Relay(switch.port, _is_snmp_set, lose=0) as relay,
    ):
        writer = _snmp_writer(relay.port, "gsm7252ps", use_async)
        interruption: Any = asyncio.CancelledError if use_async else KeyboardInterrupt
        started: list[float] = []

        def sleep(_seconds: float) -> None:
            relay.lose = 9
            started.append(time.monotonic())
            raise interruption

        writer._port_up = _stays_up if use_async else lambda _port: True
        with pytest.raises(interruption):
            _run(lambda: writer.cycle_poe(2, force=True, sleep=sleep))
        took = time.monotonic() - started[0]
        time.sleep(1.5)  # longer than the client waits before it sends again
        assert relay.writes == 2  # "off", and "on" once
    assert took < 5


def test_a_web_restore_has_its_time_limit() -> None:
    limits: list[float] = []

    def then(request: httpx.Request) -> None:
        if _is_poe_write(request):
            limits.append(max(request.extensions["timeout"].values()))
            if len(limits) == 1:
                raise httpx.ReadTimeout("", request=request)

    with VirtualSwitch(model="gs728tpp") as switch:
        client, writer = _web_writer(switch, False, then)
        with pytest.raises(WriteVerificationError, match="switched on again"):
            writer.cycle_poe(1, force=True, timeouts=_QUICK)
        writer.set_poe(1, True)
        client.close()
    off, on, later = limits
    assert on <= _poe_cycle.RESTORE_LIMIT < off == later


def test_a_web_write_gives_up_on_a_silent_switch() -> None:
    """The login counts too, and so does another thread's."""
    with socket.create_server(("127.0.0.1", 0)) as silent:
        host = f"127.0.0.1:{silent.getsockname()[1]}"
        client = HttpClient(host, "password", http_spec(get_model("gs728tpp")))
        start = time.monotonic()
        with pytest.raises(HttpError, match="login transport error"):
            client.post_xml("wcd", "<a/>", within=0.3)
        with client._lock, pytest.raises(HttpError, match="nothing was sent"):
            client.post_xml("wcd", "<a/>", within=0.3)
        with pytest.raises(HttpError, match="no time left to send it"):
            client.post_xml("wcd", "<a/>", within=0)
        assert time.monotonic() - start < 10
        client.close()


@pytest.mark.parametrize("key", ["gsm7252ps", "gs728tpp"])
def test_a_closed_coroutine_logs_that_the_port_stays_off(
    key: str, caplog: pytest.LogCaptureFixture
) -> None:
    """E.g. at the end of the program: its loop is gone, so nothing can be sent."""

    @types.coroutine
    def suspend(*_args: Any, **_kwargs: Any) -> Any:
        yield

    async def nothing(*_args: Any, **_kwargs: Any) -> None:
        return None

    writer = object.__new__(AsyncSnmpWriter if key == "gsm7252ps" else AsyncHttpWriter)
    writer.model = get_model(key)
    writer.protected_ports = frozenset()
    writer._spec = http_spec(writer.model)
    writer._poe_status = nothing  # type: ignore[method-assign]
    writer._goahead_poe_admin = suspend
    writer.client = SimpleNamespace(set=suspend)
    running = writer.cycle_poe(2, force=True)
    running.send(None)
    running.close()
    assert f"{key}: PoE on port 2 MAY NOT BE ON, as it was before" in caplog.text
    assert "its coroutine was closed, so nothing was sent" in caplog.text


def test_ctrl_c_during_a_power_cycle_restores_the_port() -> None:
    def sleep(_seconds: float) -> None:
        assert not switch.state.poe[2].admin
        os.kill(os.getpid(), signal.SIGINT)
        threading.Event().wait(10)

    with VirtualSwitch(model="gsm7252ps", community="public", ssh=False) as switch:
        writer = _snmp_writer(switch.port, "gsm7252ps", False)
        writer._port_up = lambda _port: True
        with pytest.raises(KeyboardInterrupt):
            writer.cycle_poe(2, force=True, sleep=sleep)
        assert switch.state.poe[2].admin
        assert switch.state.poe[2].detect != PoEDetect.DISABLED

"""A CLI connection whose login fails is closed, not left open on the switch.

``connect()`` must know its connection before the login, or the close that follows
a failed login has nothing to close. ``close()`` of the facade comes on top of that
one, and must neither close twice nor find anything left to report.
"""

from __future__ import annotations

import logging
import socket
import time
from typing import Any

import pytest

from netgear_switch.protocols.cli.commands import cli_spec
from netgear_switch.registry import Backend, get_model
from netgear_switch.sync_api import SyncSwitch
from netgear_switch.transport.cli.console import ConsoleCliTransport
from netgear_switch.transport.cli.session import CliConnectError, ShellTransport
from netgear_switch.transport.cli.ssh import SshCliTransport
from netgear_switch.transport.cli.telnet import TelnetCliTransport
from netgear_switch.virtual.server import VirtualSwitch

MODEL = get_model("m4300-16x")
_KINDS = pytest.mark.parametrize("kind", [SshCliTransport, TelnetCliTransport])


def _remember_connections(monkeypatch: pytest.MonkeyPatch) -> list[socket.socket]:
    opened: list[socket.socket] = []
    connect = socket.create_connection

    def remember(*args: Any, **kwargs: Any) -> socket.socket:
        opened.append(connect(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr(socket, "create_connection", remember)
    return opened


def _session(kind: Any, mock: VirtualSwitch, password: str) -> ShellTransport:
    port = mock.ssh_port if kind is SshCliTransport else mock.telnet_port
    session: ShellTransport = kind(
        mock.host, "admin", password, cli_spec(MODEL), port=port, timeout=5.0
    )
    return session


def _all_closed(sockets: list[socket.socket]) -> bool:
    """paramiko closes its socket from a thread of its own, a moment later."""
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if all(sock.fileno() == -1 for sock in sockets):
            return True
        time.sleep(0.02)
    return False


@_KINDS
def test_a_refused_login_closes_the_connection(
    kind: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    with VirtualSwitch(MODEL.key) as mock:
        opened = _remember_connections(monkeypatch)
        # Kept, so that the garbage collector does not do the closing.
        session = _session(kind, mock, "wrong")
        with pytest.raises(CliConnectError, match="failed"):
            session.connect()
        assert len(opened) == 1
        assert _all_closed(opened)
        assert session._driver is None


def test_a_telnet_peer_that_asks_for_no_login_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refused password is seen only after the login; this fails within it."""
    with socket.create_server(("127.0.0.1", 0)) as silent:
        opened = _remember_connections(monkeypatch)
        session = TelnetCliTransport(
            "127.0.0.1",
            "admin",
            "x",
            cli_spec(MODEL),
            port=silent.getsockname()[1],
            timeout=0.3,
        )
        with pytest.raises(CliConnectError, match="telnet connect/login failed"):
            session.connect()
        assert [sock.fileno() for sock in opened] == [-1]


def test_a_console_that_drops_during_the_login_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    serial = pytest.importorskip("serial")
    ports: list[Any] = []

    class _Port:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            self.closes = 0
            ports.append(self)

        def write(self, _data: bytes) -> None:
            raise OSError("dropped")

        def close(self) -> None:
            self.closes += 1

    monkeypatch.setattr(serial, "Serial", _Port)
    session = ConsoleCliTransport("/dev/none", "admin", "x", cli_spec(MODEL))
    with pytest.raises(CliConnectError, match="dropped"):
        session.connect()
    assert [port.closes for port in ports] == [1]
    session.close()
    assert [port.closes for port in ports] == [1]


@_KINDS
@pytest.mark.parametrize("password", ["password", "wrong"])
def test_the_facade_closes_a_real_transport_once_and_quietly(
    kind: Any,
    password: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """After a failed login the transport has closed its connection already. The
    error that the caller sees is the login's."""
    caplog.set_level(logging.WARNING, logger="netgear_switch")
    with VirtualSwitch(MODEL.key) as mock:
        opened = _remember_connections(monkeypatch)
        monkeypatch.setattr(
            "netgear_switch.sync_api.build_sync_cli_client",
            lambda *_args: _session(kind, mock, password),
        )
        sw = SyncSwitch(MODEL, mock.host, http_password=password)

        def read() -> None:
            with sw:
                sw._read(lambda reader: reader.session.run("show hosts"), Backend.SSH)

        if password == "wrong":
            with pytest.raises(CliConnectError, match="failed"):
                read()
        else:
            read()
        sw.close()
        assert len(opened) == 1  # and no close opened another one
        assert _all_closed(opened)
    assert [r for r in caplog.records if r.name.startswith("netgear_switch")] == []

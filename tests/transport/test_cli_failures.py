# tests/transport/test_cli_failures.py
"""A CLI command that fails leaves nothing behind for the next one to read.

The answer to a command is recognised only by the prompt after it, so when a
command times out and its answer arrives later, the next command must not take
that answer for its own. SSH and telnet are driven against the virtual switch,
the console against a pty.
"""

from __future__ import annotations

import contextlib
import os
import socket
import threading
import time
import tty
from typing import TYPE_CHECKING

import pytest

from netgear_switch.cli_write import CliWriter
from netgear_switch.protocols.cli.commands import cli_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.cli.session import (
    CliConnectError,
    CliTimeoutError,
    CliTransportError,
    ShellDriver,
    ShellTransport,
)
from netgear_switch.transport.cli.ssh import SshCliTransport
from netgear_switch.transport.cli.telnet import TelnetCliTransport
from netgear_switch.virtual.faces.cli import VirtualCliFace
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

MODEL = get_model("m4300-16x")


@pytest.fixture
def mock() -> Iterator[VirtualSwitch]:
    with VirtualSwitch(MODEL.key) as sw:
        yield sw


def _transport(kind: str, sw: VirtualSwitch, timeout: float) -> ShellTransport:
    cls, port = {
        "ssh": (SshCliTransport, sw.ssh_port),
        "telnet": (TelnetCliTransport, sw.telnet_port),
    }[kind]
    return cls(
        sw.host, "admin", "password", cli_spec(MODEL), port=port, timeout=timeout
    )


def _slow_down(monkeypatch: pytest.MonkeyPatch, command: str) -> threading.Event:
    """``command`` is answered only once the returned event is set."""
    release = threading.Event()
    real = VirtualCliFace.run

    def run(self: VirtualCliFace, line: str) -> str:
        if line == command:
            release.wait(20)
        return real(self, line)

    monkeypatch.setattr(VirtualCliFace, "run", run)
    return release


@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_a_late_answer_is_not_given_to_the_next_command(
    kind: str, mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = _slow_down(monkeypatch, "show hosts")
    session = _transport(kind, mock, 2.0)
    session.connect()
    with pytest.raises(CliTransportError, match="show hosts"):
        session.run("show hosts")
    assert session._driver is None
    release.set()
    time.sleep(0.2)
    answer = session.run("show version")
    session.close()
    assert "Host name" not in answer
    assert "Machine Model" in answer


@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_a_failed_setup_leaves_nothing_open(
    kind: str, mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(_self: ShellDriver) -> None:
        raise TimeoutError("timed out")

    session = _transport(kind, mock, 5.0)
    opened = []
    real_open = session._open

    def remember() -> ShellDriver:
        driver = real_open()
        opened.append(getattr(session, "_conn" if kind == "telnet" else "_transport"))
        return driver

    monkeypatch.setattr(session, "_open", remember)
    with monkeypatch.context() as patch:
        patch.setattr(ShellDriver, "setup", fail)
        with pytest.raises(CliTransportError, match="timed out"):
            session.connect()
    assert session._driver is None
    if kind == "telnet":
        assert opened[0].fileno() == -1
    else:
        assert not opened[0].is_active()
    assert "Host name" in session.run("show hosts")
    session.close()


def test_a_write_that_fails_in_a_mode_is_not_followed_by_exits(
    mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mode ended with the session, so ``exit`` would open another one."""
    session = _transport("telnet", mock, 1.0)
    session.connect()
    release = _slow_down(monkeypatch, "hostname late")
    with pytest.raises(CliTransportError, match="hostname late"):
        CliWriter(session, MODEL).set_hostname("late")
    assert session._driver is None
    release.set()


def test_a_reboot_without_a_dropped_session_is_not_a_success(
    mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dropped session is ``reboot``'s only sign of success."""
    release = threading.Event()

    def never(_self: VirtualCliFace, _command: str, *, prestuff: bool) -> str:
        release.wait(20)
        return ""

    monkeypatch.setattr(VirtualCliFace, "run_write_memory", never)
    session = _transport("telnet", mock, 1.0)
    session.connect()
    with pytest.raises(CliTimeoutError, match="reload"):
        CliWriter(session, MODEL).reboot(force=True)
    release.set()
    mock.stop()
    with pytest.raises(CliConnectError):
        CliWriter(session, MODEL).reboot(force=True)


def test_the_console_refuses_commands_after_a_late_answer() -> None:
    """Closing a serial line ends nothing at the switch, so a new session on it
    could still be given the late answer."""
    pytest.importorskip("serial")
    from netgear_switch.transport.cli.console import ConsoleCliTransport

    master, slave = os.openpty()
    tty.setraw(slave)

    def answer() -> None:
        buf = b""
        with contextlib.suppress(OSError):
            while data := os.read(master, 4096):
                buf += data
                while b"\n" in buf:
                    line, _, buf = buf.partition(b"\n")
                    line = line.strip()
                    if line == b"show A":
                        time.sleep(1.0)
                    os.write(master, line + b"\r\nanswer to " + line + b"\r\n(SW) #")

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    session = ConsoleCliTransport(
        os.ttyname(slave), "admin", "password", cli_spec(MODEL), timeout=0.4
    )
    try:
        session.connect()
        with pytest.raises(CliTransportError, match="show A"):
            session.run("show A")
        time.sleep(1.0)
        with pytest.raises(CliTransportError, match=r"'show B' not sent.*connect"):
            session.run("show B")
    finally:
        session.close()
        for fd in (master, slave):
            os.close(fd)


# --- the timeout is for the whole login -------------------------------------


@contextlib.contextmanager
def _peer(talk: Callable[[socket.socket], None]) -> Iterator[int]:
    with socket.create_server(("127.0.0.1", 0)) as server:

        def serve() -> None:
            conn, _ = server.accept()
            with conn, contextlib.suppress(OSError):
                talk(conn)

        thread = threading.Thread(target=serve)
        thread.start()
        yield server.getsockname()[1]
        thread.join(20)
        assert not thread.is_alive()


@pytest.mark.parametrize("trickle", [b"\xff\xf1", b"."], ids=["nop", "text"])
def test_a_trickling_telnet_peer_cannot_stretch_the_login(trickle: bytes) -> None:
    def talk(conn: socket.socket) -> None:
        for _ in range(40):
            conn.sendall(trickle)
            time.sleep(0.2)

    with _peer(talk) as port:
        session = TelnetCliTransport(
            "127.0.0.1", "admin", "x", cli_spec(MODEL), port=port, timeout=1.0
        )
        began = time.monotonic()
        with pytest.raises(CliTransportError, match="telnet connect/login failed"):
            session.connect()
        assert time.monotonic() - began < 4


def test_telnet_commands_do_not_stretch_the_wait_for_an_answer() -> None:
    def talk(conn: socket.socket) -> None:
        for prompt in (b"User:", b"Password:", b"(SW) >", b"(SW) #", b"(SW) #"):
            conn.sendall(prompt)
            conn.recv(4096)
        for _ in range(40):
            conn.sendall(b"\xff\xf1")
            time.sleep(0.2)

    with _peer(talk) as port:
        session = TelnetCliTransport(
            "127.0.0.1", "admin", "x", cli_spec(MODEL), port=port, timeout=1.0
        )
        session.connect()
        began = time.monotonic()
        with pytest.raises(CliTransportError, match="show hosts"):
            session.run("show hosts")
        assert time.monotonic() - began < 4


def test_an_ssh_peer_that_never_grants_the_terminal_is_given_up() -> None:
    paramiko = pytest.importorskip("paramiko")
    done = threading.Event()

    class Server(paramiko.ServerInterface):  # type: ignore[misc]
        def check_auth_password(self, _username: str, _password: str) -> int:
            return int(paramiko.AUTH_SUCCESSFUL)

        def check_channel_request(self, _kind: str, _chanid: int) -> int:
            return int(paramiko.OPEN_SUCCEEDED)

        def check_channel_pty_request(self, *_args: object) -> bool:
            done.wait(15)
            return False

    def talk(conn: socket.socket) -> None:
        transport = paramiko.Transport(conn)
        transport.add_server_key(paramiko.RSAKey.generate(2048))
        transport.start_server(event=threading.Event(), server=Server())
        done.wait(20)
        transport.close()

    with _peer(talk) as port:
        session = SshCliTransport(
            "127.0.0.1", "admin", "x", cli_spec(MODEL), port=port, timeout=3.0
        )
        began = time.monotonic()
        try:
            with pytest.raises(CliTransportError, match="SSH connect/auth failed"):
                session.connect()
            assert time.monotonic() - began < 9
        finally:
            done.set()

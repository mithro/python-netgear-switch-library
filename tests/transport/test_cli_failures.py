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
from netgear_switch.errors import CliCommandError
from netgear_switch.protocols.cli.commands import cli_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.cli.session import (
    CliConnectError,
    CliSession,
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


# --- reboot: only a switch that hangs up after the confirm has rebooted ------


def _count_reloads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every ``reload`` a transport sends, whatever comes of it."""
    sent: list[str] = []
    real = ShellDriver.run_reload

    def run_reload(self: ShellDriver, command: str = "reload") -> None:
        sent.append(command)
        real(self, command)

    monkeypatch.setattr(ShellDriver, "run_reload", run_reload)
    return sent


@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_a_session_that_had_dropped_is_not_taken_for_a_reboot(
    kind: str, mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _transport(kind, mock, 5.0)
    session.connect()
    face = mock._ssh_face if kind == "ssh" else mock._telnet_face
    assert face is not None
    reloads = _count_reloads(monkeypatch)
    face.stop()  # ends the session, as an idle logout does
    with pytest.raises(CliConnectError):
        CliWriter(session, MODEL).reboot(force=True)
    assert reloads == []
    face.start()
    session.connect()
    face.stop()
    face.start()
    CliWriter(session, MODEL).reboot(force=True)  # logs in again
    assert mock.state.reboots == 1
    assert reloads == ["reload"]


@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_a_refused_reload_is_an_error_with_the_answer(
    kind: str, mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuses(_self: VirtualCliFace, command: str) -> str | None:
        return "% Invalid input" if command == "reload" else None

    monkeypatch.setattr(VirtualCliFace, "refuses", refuses)
    session = _transport(kind, mock, 5.0)
    with pytest.raises(CliCommandError, match=r"did not reboot.*% Invalid input"):
        CliWriter(session, MODEL).reboot(force=True)
    assert mock.state.reboots == 0
    # The "y" was read as a command: its answer must not reach the next one.
    assert "Host name" in session.run("show hosts")
    session.close()


@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_silence_after_reload_is_an_unknown_outcome(
    kind: str, mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = threading.Event()
    monkeypatch.setattr(
        VirtualCliFace, "run_reload", lambda *_args: release.wait(20) and None
    )
    session = _transport(kind, mock, 2.0)
    with pytest.raises(CliTimeoutError, match="'reload' was sent, outcome unknown"):
        CliWriter(session, MODEL).reboot(force=True)
    release.set()


class _Script:
    """A driver whose reads are given: bytes, or an exception to raise."""

    def __init__(self, *reads: bytes | Exception) -> None:
        self.reads = list(reads)
        self.sent: list[bytes] = []
        self.driver = ShellDriver(self.sent.append, self._recv)

    def _recv(self, _n: int) -> bytes:
        read = self.reads.pop(0)
        if isinstance(read, Exception):
            raise read
        return read


@pytest.mark.parametrize("end", [b"", ConnectionResetError("reset")])
def test_only_a_hang_up_after_the_question_is_a_reboot(end: bytes | Exception) -> None:
    asked = _Script(b"reload\r\n", b"Reload the switch? (y/", b"n) ", b"y\r\n", end)
    asked.driver.run_reload()
    assert asked.sent == [b"reload\r", b"y"]
    unasked = _Script(b"reload\r\n", end)
    with pytest.raises(CliTransportError, match="was sent, outcome unknown"):
        unasked.driver.run_reload()
    assert unasked.sent == [b"reload\r"]


def test_a_prompt_after_the_confirm_is_not_a_reboot() -> None:
    script = _Script(b"Reload? (y/n) ", b"y\r\nNot now.\r\n\r\n(SW) #")
    with pytest.raises(CliCommandError, match="Not now"):
        script.driver.run_reload()


@pytest.mark.parametrize(
    "question",
    [
        b"The system has unsaved changes.\r\nWould you like to save them now? (y/n) ",
        b"Configuration changes are not SAVED. Reload the switch? (y/n) ",
        b"Saving is needed before a reset. Go on? (Y/N) (y/n)",
    ],
)
def test_a_question_that_mentions_saving_is_answered_no(question: bytes) -> None:
    script = _Script(b"reload\r\n" + question, b"n\r\nReset the unit? (y/n) ", b"")
    script.driver.run_reload()
    assert script.sent == [b"reload\r", b"n", b"y"]


@pytest.mark.parametrize(
    "question",
    [
        b"Are you sure? (y/n) ",  # the echoed "reload" does not count
        b"Erase the startup configuration? (y/n) ",
        b"Do you want to reload? (yes/no) ",  # not answered by one key
        b"Save the configuration? [Y/N] ",
        b"Write the configuration to flash before the reload? (y/n) ",
        b"Reset to factory defaults? (y/n) ",
    ],
)
def test_an_unknown_question_is_quoted_and_not_answered(question: bytes) -> None:
    script = _Script(b"reload\r\n" + question)
    with pytest.raises(CliCommandError, match="did not answer") as asked:
        script.driver.run_reload()
    assert question.decode().strip() in str(asked.value)
    assert script.sent == [b"reload\r"]


@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_reboot_never_saves_the_configuration(kind: str, mock: VirtualSwitch) -> None:
    session = _transport(kind, mock, 10.0)
    writer = CliWriter(session, MODEL)
    writer.set_hostname("unsaved")
    assert mock.state.unsaved_changes
    writer.reboot(force=True)
    assert mock.state.reboots == 1
    assert mock.state.unsaved_changes
    assert mock.state.scp_cert_deploy is None  # where a "write memory" shows


def test_the_mock_saves_if_told_to_before_a_reload(mock: VirtualSwitch) -> None:
    """What the client must not do has to be possible, or its test shows nothing."""
    mock.state.unsaved_changes = True
    session = _transport("telnet", mock, 10.0)
    session.connect()
    assert session._driver is not None
    session._driver._send(b"reload\ry")
    seen = ""
    while "want to reload" not in seen:
        seen += session._driver._recv(4096).decode()
    session.close()
    assert "unsaved changes" in seen
    assert not mock.state.unsaved_changes
    assert mock.state.scp_cert_deploy is not None
    assert mock.state.scp_cert_deploy.saved
    assert mock.state.reboots == 0


def test_a_session_class_without_a_method_does_not_pretend() -> None:
    class Bare(CliSession):
        pass

    bare = Bare()  # type: ignore[abstract]
    calls: list[Callable[[], object]] = [
        lambda: bare.run("show version"),
        lambda: bare.run_scp_copy("copy scp://x y", "secret"),
        lambda: bare.run_write_memory(prestuff=True),
        lambda: bare.run_reload(),
    ]
    for call in calls:
        with pytest.raises(NotImplementedError, match="Bare has no run"):
            call()


@contextlib.contextmanager
def _console(answers: dict[bytes, bytes], timeout: float) -> Iterator[ShellTransport]:
    """A console transport on a pty. A line without an entry is answered with a
    prompt, ``b""`` is silence."""
    pytest.importorskip("serial")
    from netgear_switch.transport.cli.console import ConsoleCliTransport

    master, slave = os.openpty()
    tty.setraw(slave)

    def answer() -> None:
        buf = b""
        with contextlib.suppress(OSError):
            while data := os.read(master, 4096):
                buf += data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                while b"\n" in buf:
                    line, _, buf = buf.partition(b"\n")
                    if line:
                        os.write(master, answers.get(line, line + b"\r\n(SW) #"))

    threading.Thread(target=answer, daemon=True).start()
    session = ConsoleCliTransport(
        os.ttyname(slave), "admin", "password", cli_spec(MODEL), timeout=timeout
    )
    try:
        yield session
    finally:
        session.close()
        for fd in (master, slave):
            os.close(fd)


def test_a_console_reload_has_an_unknown_outcome() -> None:
    """No connection drops there, and no capture shows what a reboot prints."""
    answers = {b"reload": b"reload\r\nReload the switch? (y/n) "}
    with (
        _console(answers, 0.6) as session,
        pytest.raises(CliTimeoutError, match="'reload' was sent, outcome unknown"),
    ):
        CliWriter(session, MODEL).reboot(force=True)


def test_a_refused_console_reload_is_an_error_with_the_answer() -> None:
    answers = {b"reload": b"reload\r\n% Invalid input\r\n(SW) #"}
    with (
        _console(answers, 0.6) as session,
        pytest.raises(CliCommandError, match=r"did not reboot.*% Invalid input"),
    ):
        CliWriter(session, MODEL).reboot(force=True)


def test_a_silent_console_is_not_sent_a_reload() -> None:
    with _console({b"show version": b""}, 0.6) as session:
        session.connect()
        with pytest.raises(CliConnectError, match=r"not sent.*connect\(\)"):
            CliWriter(session, MODEL).reboot(force=True)


def test_console_silence_is_a_timeout() -> None:
    with _console({b"show A": b""}, 0.6) as session:
        session.connect()
        with pytest.raises(CliTimeoutError, match="nothing received within"):
            session.run("show A")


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
                        time.sleep(1.5)
                    os.write(master, line + b"\r\nanswer to " + line + b"\r\n(SW) #")

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    session = ConsoleCliTransport(
        os.ttyname(slave), "admin", "password", cli_spec(MODEL), timeout=0.6
    )
    try:
        session.connect()
        with pytest.raises(CliTransportError, match="show A"):
            session.run("show A")
        time.sleep(1.5)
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

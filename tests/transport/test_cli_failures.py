# tests/transport/test_cli_failures.py
"""A CLI command that fails leaves nothing behind for the next one to read.

The answer to a command is recognised only by the prompt after it, so when a
command times out and its answer arrives later, the next command must not take
that answer for its own. SSH and telnet are driven against the virtual switch,
the console against a pty.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import socket
import threading
import time
import tty
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch.cli_write import CliWriter
from netgear_switch.errors import CliCommandError, WriteVerificationError
from netgear_switch.protocols.cli.commands import cli_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.cli.session import (
    CliConnectError,
    CliSession,
    CliTimeoutError,
    CliTransportError,
    CliUnansweredError,
    ShellDriver,
    ShellTransport,
)
from netgear_switch.transport.cli.ssh import SshCliTransport
from netgear_switch.transport.cli.telnet import TelnetCliTransport
from netgear_switch.virtual.faces import cli_shell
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
    with pytest.raises(WriteVerificationError, match=r"hostname late.*unknown"):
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
    asked = _Script(
        b"reload\r\n",
        b"Are you sure you want to reload the stack? (y/",
        b"n) ",
        b"y\r\n",
        end,
    )
    asked.driver.run_reload()
    assert asked.sent == [b"reload\r", b"y"]
    unasked = _Script(b"reload\r\n", end)
    with pytest.raises(CliTransportError, match="was sent, outcome unknown"):
        unasked.driver.run_reload()
    assert unasked.sent == [b"reload\r"]


def test_a_prompt_after_the_confirm_is_not_a_reboot() -> None:
    script = _Script(
        b"Are you sure you want to reload the stack? (y/n) ",
        b"y\r\nNot now.\r\n\r\n(SW) #",
    )
    with pytest.raises(CliCommandError, match="Not now"):
        script.driver.run_reload()


STACK = "Are you sure you want to reload the stack? (y/n) "
SYSTEM = "Are you sure you would like to reset the system? (y/n) "
SAVE = "The system has unsaved changes.\r\nWould you like to save them now? (y/n) "

UNANSWERED = [
    "Reset to factory settings? (y/n) ",
    "Reset all settings? (y/n) ",
    "Reload and wipe the switch? (y/n) ",
    "<189> Jan 1 00:00:00 trapmgr: link reset on 1/0/3\r\nAre you sure? (y/n) ",
    "\x07Are you sure? (y/n) ",
    "Are you sure? (y/n) ",
    f"Erase everything. {STACK}",
    "Do you want to reload? (yes/no) ",
    "Continue? [Y/N] ",
    "Reset to factory settings?",  # it never says how to answer
]
ANSWERED = [
    STACK,
    SYSTEM,
    "ARE YOU SURE  you want to\x07 reload the stack?(Y/N)",
    f"<189> Jan 1 00:00:00 trapmgr: link reset on 1/0/3\r\n{STACK}",
]
SAVING = [
    SAVE,
    "The system has unsaved changes. Would you like to save them now? (y/n) ",
    "Save the configuration? (y/n)",
]


@pytest.mark.parametrize("question", UNANSWERED)
@pytest.mark.parametrize("echo", ["reload\r\n", "\x07reload\r\n"])
def test_an_unknown_question_is_quoted_and_not_answered(
    question: str, echo: str
) -> None:
    script = _Script((echo + question).encode(), TimeoutError("timed out"))
    with pytest.raises(CliUnansweredError, match="did not answer") as asked:
        script.driver.run_reload()
    quoted = question.rpartition("\n")[2].replace("\x07", "").strip()
    assert repr(quoted) in str(asked.value)
    assert script.sent == [b"reload\r"]


@pytest.mark.parametrize("question", ANSWERED)
def test_a_known_reload_question_is_answered_wherever_it_is_cut(question: str) -> None:
    raw = f"reload\r\n{question}".encode()
    for cut in range(1, len(raw)):
        script = _Script(raw[:cut], raw[cut:], b"y\r\n", b"")
        script.driver.run_reload()
        assert script.sent == [b"reload\r", b"y"], cut


@pytest.mark.parametrize("question", SAVING)
def test_an_offer_to_save_is_declined(question: str) -> None:
    """The status line that follows mentions saving too, and asks nothing."""
    script = _Script(
        f"reload\r\n{question}".encode(),
        f"n\r\nConfiguration Not Saved!\r\n{STACK}".encode(),
        b"y\r\n",
        b"",
    )
    script.driver.run_reload()
    assert script.sent == [b"reload\r", b"n", b"y"]


@pytest.mark.parametrize(("question", "key"), [(SAVE, b"n"), (STACK, b"y")])
def test_a_question_asked_again_is_not_answered_again(
    question: str, key: bytes
) -> None:
    script = _Script(*[question.encode()] * 9)
    with pytest.raises(CliUnansweredError, match="asked again"):
        script.driver.run_reload()
    assert script.sent == [b"reload\r", key]


@pytest.mark.parametrize("question", UNANSWERED)
@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_an_unknown_question_reboots_nothing(
    kind: str, question: str, mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_shell, "_RELOAD_QUESTION", f"\n{question}")
    with pytest.raises(CliUnansweredError):
        CliWriter(_transport(kind, mock, 2.0), MODEL).reboot(force=True)
    assert mock.state.reboots == 0


@pytest.mark.parametrize("question", ANSWERED)
@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_a_status_line_after_the_refused_save_is_no_question(
    kind: str, question: str, mock: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock.state.hostname = "unsaved"
    monkeypatch.setattr(
        cli_shell, "_RELOAD_QUESTION", f"\nConfiguration Not Saved!\n{question}"
    )
    CliWriter(_transport(kind, mock, 10.0), MODEL).reboot(force=True)
    assert mock.state.reboots == 1
    assert mock.state.unsaved_changes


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
    mock.state.hostname = "unsaved"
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
def _console(
    answers: dict[bytes, bytes], timeout: float, typed: list[bytes] | None = None
) -> Iterator[ShellTransport]:
    """A console transport on a pty that is logged in already.

    A line without an entry in ``answers`` is answered with a prompt, ``b""`` is
    silence. After an answer that ends in ``) `` the next key is a line of its own.
    ``typed`` collects what the transport sent."""
    pytest.importorskip("serial")
    from netgear_switch.transport.cli.console import ConsoleCliTransport

    master, slave = os.openpty()
    tty.setraw(slave)
    typed = [] if typed is None else typed

    def answer() -> None:
        line, one_key = b"", False
        with contextlib.suppress(OSError):
            while data := os.read(master, 4096):
                typed.append(data)
                for byte in data.replace(b"\n", b""):
                    if byte != 0x0D:
                        line += bytes((byte,))
                    if byte == 0x0D or one_key:
                        reply = answers.get(line, line + b"\r\n(SW) #")
                        os.write(master, reply)
                        line, one_key = b"", reply.endswith(b") ")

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
    answers = {b"reload": b"reload\r\n" + STACK.encode(), b"y": b"y\r\n"}
    with (
        _console(answers, 0.6) as session,
        pytest.raises(CliTimeoutError, match="'reload' was sent, outcome unknown"),
    ):
        CliWriter(session, MODEL).reboot(force=True)


@pytest.mark.parametrize("question", ANSWERED)
def test_a_console_reload_answers_known_questions(question: str) -> None:
    typed: list[bytes] = []
    status = f"n\r\nConfiguration Not Saved!\r\n{question.strip()} "
    answers = {
        b"reload": b"reload\r\n" + SAVE.encode(),
        b"n": status.encode(),
        b"y": b"y\r\n",
    }
    with (
        _console(answers, 0.6, typed) as session,
        pytest.raises(CliTimeoutError, match="'reload' was sent, outcome unknown"),
    ):
        CliWriter(session, MODEL).reboot(force=True)
    assert b"".join(typed).endswith(b"reload\rny")


@pytest.mark.parametrize("question", UNANSWERED)
def test_a_console_is_left_alone_with_a_question_it_does_not_know(
    question: str,
) -> None:
    typed: list[bytes] = []
    answers = {b"reload": b"reload\r\n" + question.encode()}
    with _console(answers, 0.6, typed) as session:
        with pytest.raises(CliUnansweredError):
            CliWriter(session, MODEL).reboot(force=True)
        for _ in range(2):
            with pytest.raises(CliConnectError, match="still waiting for an answer"):
                session.connect()
    assert b"".join(typed).endswith(b"reload\r")


@pytest.mark.parametrize(
    ("screen", "says"),
    [
        (b"\r\nReset all settings? (y/n) ", "Reset all settings"),
        (b"\r\nReset all settings?", "Reset all settings"),
        (b"\r\n" + STACK.encode(), "reload the stack"),
        (b"\r\nPress a key to stop the boot", "Press a key"),
        (b"", "shows ''"),
    ],
)
def test_no_credential_is_typed_into_a_strange_console(
    screen: bytes, says: str
) -> None:
    """A question left by somebody else: a "y" in a password would answer it."""
    typed: list[bytes] = []
    with (
        _console({b"": screen}, 0.6, typed) as session,
        pytest.raises(CliConnectError, match=re.escape(says)),
    ):
        session.connect()
    assert b"".join(typed) == b"\r"


def test_the_console_login_types_what_it_is_asked_for() -> None:
    typed: list[bytes] = []
    answers = {
        b"": b"\r\nUser:",
        b"admin": b"admin\r\nPassword:",
        b"password": b"********\r\n(SW) >",
    }
    with _console(answers, 0.6, typed) as session:
        session.connect()
    assert b"".join(typed).startswith(b"\radmin\r\npassword\r\nenable\r")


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
                buf += data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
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


# --- an error while closing -------------------------------------------------


class _Broken:
    """A connection that works, but whose ``close()`` raises after closing."""

    def __init__(self, real: Any, error: Exception) -> None:
        self._real = real
        self._error = error

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def close(self) -> None:
        self._real.close()
        raise self._error


def _with_a_broken_close(
    session: ShellTransport, attribute: str, error: Exception | None = None
) -> None:
    session.connect()
    error = error or OSError("the link is gone")
    setattr(session, attribute, _Broken(getattr(session, attribute), error))


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("kind", ["ssh", "telnet", "console"])
def test_an_error_while_closing_is_logged_and_hides_nothing(
    kind: str, fails: bool, mock: VirtualSwitch, caplog: pytest.LogCaptureFixture
) -> None:
    """``fails``: the close that follows a command that got no answer."""
    attribute = {"ssh": "_transport", "telnet": "_conn", "console": "_serial"}[kind]
    with contextlib.ExitStack() as stack:
        if kind == "console":
            session = stack.enter_context(_console({b"show A": b""}, 0.6))
            where = f"{session._device} ({MODEL.key})"  # type: ignore[attr-defined]
        else:
            session = _transport(kind, mock, 5.0)
            stack.callback(session.close)
            where = f"{mock.host} ({MODEL.key})"
        _with_a_broken_close(session, attribute)
        if fails:

            def no_answer(_driver: ShellDriver) -> None:
                raise TimeoutError("no answer")

            with pytest.raises(CliTimeoutError, match="'show A': no answer"):
                session._do("show A", no_answer)
        else:
            session.run("show version")
            session.close()
        assert getattr(session, attribute) is None
        [record] = [r for r in caplog.records if r.name.startswith("netgear_switch")]
        assert record.getMessage().startswith(f"{where}: closing the ")
        assert "the link is gone" in caplog.text


@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_a_reboot_that_worked_does_not_fail_in_closing(
    kind: str, mock: VirtualSwitch, caplog: pytest.LogCaptureFixture
) -> None:
    session = _transport(kind, mock, 5.0)
    _with_a_broken_close(session, "_transport" if kind == "ssh" else "_conn")
    CliWriter(session, MODEL).reboot(force=True)
    assert "the link is gone" in caplog.text


@pytest.mark.parametrize("error", [EOFError(), ConnectionResetError("reset by peer")])
@pytest.mark.parametrize("kind", ["ssh", "telnet"])
def test_a_switch_that_hung_up_first_is_no_warning(
    kind: str,
    error: Exception,
    mock: VirtualSwitch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """It does so on every reload, so a good reboot often logged a traceback."""
    caplog.set_level(logging.DEBUG, logger="netgear_switch")
    session = _transport(kind, mock, 5.0)
    _with_a_broken_close(session, "_transport" if kind == "ssh" else "_conn", error)
    CliWriter(session, MODEL).reboot(force=True)
    records = [r for r in caplog.records if r.name.startswith("netgear_switch")]
    assert [r for r in records if r.levelno >= logging.WARNING] == []
    assert repr(error) in caplog.text

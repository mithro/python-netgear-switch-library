"""What the telnet and SSH faces share: a shell on bytes, and a TCP listener.

``VirtualCliFace`` interprets commands. This module puts it on a wire:

* ``run_shell`` is one session: it prints the prompt for the current mode, echoes
  what is typed, sends the answer, and asks the questions ``copy scp://``,
  ``write memory`` and ``reload`` ask before they act.
* ``CliListener`` accepts TCP connections and gives each one its own thread and
  its own ``VirtualCliFace`` over the ONE shared state, so every session has its
  own mode while a write is visible to all of them.

What is recorded from real switches and what is not
---------------------------------------------------
Recorded: the ``User:`` / ``Password:`` login, the prompt shapes named in
``VirtualCliFace.prompt``, that an admin's ``enable`` asks for no password
(gsm7252ps), and that a confirmation takes a single ``y`` with no newline.

NOT recorded, and so kept minimal here: what a switch says after a wrong telnet
password (this one closes the connection), the wording of the confirmations, how
a CLI session is ended by a command, which telnet options a switch negotiates
(none here), line editing beyond a backspace, and the pager. No capture shows a
paused page, so this shell never pauses: ``terminal length 0`` is accepted, and a
client that forgets it is NOT caught here, although a real switch would stop after
one screen.

Turning a service off
---------------------
A listener's ``stop()`` and ``start()`` may be called while the rest of the
switch runs, and ``start()`` binds the port it had before. That is the hook for
making the ``services`` state take effect: compare
``state.services["telnet"].enabled`` with the listener after each write.
"""

from __future__ import annotations

import contextlib
import re
import select
import socket
import threading
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from .cli import VirtualCliFace

if TYPE_CHECKING:
    from collections.abc import Callable

    from ...protocols.cli.commands import CliModelSpec
    from ..state import VirtualSwitchState

_CR, _LF = 0x0D, 0x0A
_ERASE = (0x08, 0x7F)

# No reload dialogue has been captured. The first is ASSUMED, both its wording and
# that it is asked, and only while something is unsaved. The second is REPORTED for
# an M4300 (transport/cli/session.py, _RELOAD_QUESTIONS) and assumed for the others.
_SAVE_QUESTION = (
    "\nThe system has unsaved changes.\nWould you like to save them now? (y/n) "
)
_RELOAD_QUESTION = "\nAre you sure you want to reload the stack? (y/n) "
_JOIN_TIMEOUT = 10.0

_COPY_SCP_RE = re.compile(r"^copy\s+scp://\S+\s+\S+$")
# Commands that change only the session, never the switch.
_SESSION_ONLY_RE = re.compile(
    r"^(show|enable|disable|terminal|config(ure)?|vlan database|interface|exit|end)\b"
)


class ByteReader:
    """Lines and single keys out of a ``recv`` callable that returns b"" at EOF.

    A line ends at CR, LF or CR LF. The byte after a CR is looked at only when it
    arrives, so a CR alone completes a line at once --
    ``run_write_memory(prestuff=True)`` sends ``write memory\\ry\\r``.
    """

    def __init__(self, recv: Callable[[], bytes]) -> None:
        self._recv = recv
        self._buf = b""
        self._after_cr = False
        self._after_key = False

    def _byte(self) -> int | None:
        while True:
            if not self._buf:
                self._buf = self._recv()
                if not self._buf:
                    return None
            byte, self._buf = self._buf[0], self._buf[1:]
            if self._after_cr:
                self._after_cr = False
                if byte == _LF:
                    continue
            if self._after_key:
                # The Enter somebody typed after a single-key answer belongs to
                # that answer; it is not an empty command.
                self._after_key = False
                if byte in (_CR, _LF):
                    self._after_cr = byte == _CR
                    continue
            return byte

    def key(self) -> str | None:
        """The next single key, or None at the end of the stream."""
        byte = self._byte()
        if byte is None:
            return None
        self._after_key = True
        return chr(byte)

    def line(self, echo: Callable[[str], object] = lambda _text: None) -> str | None:
        """The next whole line, or None at the end of the stream. A line the
        client never finished is dropped, not run.

        ``echo`` is given what a terminal should show, as it is typed. Backspace
        and DEL erase the last character."""
        out = bytearray()
        shown = ""
        while True:
            if shown and not self._buf:
                echo(shown)
                shown = ""
            byte = self._byte()
            if byte is None:
                return None
            if byte in (_CR, _LF):
                self._after_cr = byte == _CR
                echo(f"{shown}\n")
                return out.decode("latin-1")
            if byte in _ERASE:
                if out:
                    del out[-1]
                    shown += "\b \b"
                continue
            out.append(byte)
            shown += chr(byte)


def run_shell(
    face: VirtualCliFace,
    reader: ByteReader,
    send: Callable[[bytes], object],
    *,
    lock: threading.Lock,
    on_change: Callable[[], None],
) -> None:
    """Serve one logged-in session until the client leaves or reloads the switch.

    ``lock`` is held while a command runs, because sessions share one state;
    ``on_change`` is called, still under it, after an accepted command that may
    have changed that state.
    """

    def write(text: str) -> None:
        send(text.replace("\n", "\r\n").encode("latin-1", errors="replace"))

    write(f"\n{face.prompt}")
    while True:
        line = reader.line(echo=write)
        if line is None:
            return
        command = line.strip()
        refusal = face.refuses(command)
        if refusal is not None:
            answer = refusal
        elif _COPY_SCP_RE.match(command):
            write(
                "The authenticity of the remote host can't be established.\n"
                "Are you sure you want to continue connecting (yes/no)? "
            )
            if (reply := reader.line(echo=write)) is None:
                return
            if reply.strip() != "yes":
                answer = "Transfer failed!"
            else:
                write("Remote Password:")
                if (password := reader.line()) is None:
                    return
                write("\nWarning: file exists. Overwrite (y/n)? ")
                if (key := reader.key()) is None:
                    return
                write(f"{key}\n")
                if key == "y":
                    with lock:
                        answer = face.run_scp_copy(command, password)
                else:
                    answer = "Transfer failed!"
        elif command in ("write memory", "reload"):
            with lock:  # it copies the state, which another face may be changing
                unsaved = command == "reload" and face.state.unsaved_changes
            if unsaved:
                write(_SAVE_QUESTION)
                if (key := reader.key()) is None:
                    return
                write(f"{key}\n")
                if key == "y":
                    with lock:
                        face.run_write_memory(prestuff=False)
            write(_RELOAD_QUESTION if command == "reload" else "Are you sure? (y/n) ")
            if (key := reader.key()) is None:
                return
            write(f"{key}\n")
            answer = ""
            if key == "y":
                with lock:
                    if command == "reload":
                        face.run_reload(command)
                        return  # a switch that restarts drops the session
                    answer = face.run_write_memory(command, prestuff=False)
        elif not command:
            answer = ""
        else:
            with lock:
                answer = face.run(command)
                if not answer and not _SESSION_ONLY_RE.match(command):
                    on_change()
        write(f"{answer}\n{face.prompt}" if answer else f"\n{face.prompt}")


class CliListener(ABC):
    """A TCP listener that serves one CLI session per connection.

    ``start()`` binds and returns the port; ``stop()`` closes the listener and
    every open session, and returns only when their threads have ended.
    """

    #: Used in thread names and error texts.
    protocol: str

    def __init__(
        self,
        state: VirtualSwitchState,
        spec: CliModelSpec,
        *,
        username: str,
        password: str,
        host: str = "127.0.0.1",
        port: int = 0,
        lock: threading.Lock | None = None,
        on_change: Callable[[], None] = lambda: None,
    ) -> None:
        self.state = state
        self.spec = spec
        self._username = username
        self._password = password
        self._host = host
        self._port = port
        self._command_lock = lock if lock is not None else threading.Lock()
        self._on_change = on_change
        # Guards _connections, which is None while the listener is stopped.
        self._guard = threading.Lock()
        self._connections: dict[socket.socket, threading.Thread] | None = None
        self._sock: socket.socket | None = None
        self._wake: socket.socket | None = None
        self._thread: threading.Thread | None = None

    @abstractmethod
    def serve(self, conn: socket.socket) -> None:
        """Log one client in and run its shell. The caller closes ``conn``."""

    def accepts(self, username: str, password: str) -> bool:
        return (username, password) == (self._username, self._password)

    def shell(self, reader: ByteReader, send: Callable[[bytes], object]) -> None:
        """Run the shell for one logged-in client, starting unprivileged."""
        run_shell(
            VirtualCliFace(self.state, self.spec, privileged=False),
            reader,
            send,
            lock=self._command_lock,
            on_change=self._on_change,
        )

    def start(self) -> int:
        if self._thread is not None:
            raise RuntimeError(f"{self.protocol} listener is already started")
        sock = socket.create_server((self._host, self._port))
        self._port = int(sock.getsockname()[1])
        # Closing a socket does not wake a thread blocked in accept(); a byte on
        # this pair does.
        self._wake, wake = socket.socketpair()
        self._sock = sock
        self._connections = {}
        self._thread = threading.Thread(
            target=self._accept,
            args=(sock, wake),
            name=f"virtual-{self.protocol}-face",
            daemon=True,
        )
        self._thread.start()
        return self._port

    def _accept(self, sock: socket.socket, wake: socket.socket) -> None:
        with wake:
            while True:
                ready, _, _ = select.select([sock, wake], [], [])
                if wake in ready:
                    return
                try:
                    conn, _ = sock.accept()
                except OSError:
                    continue  # the client gave up before it was accepted
                # An echo and its answer are separate small writes; without this the
                # second waits about 40 ms for the client's delayed ACK.
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                thread = threading.Thread(
                    target=self._run_connection,
                    args=(conn,),
                    name=f"virtual-{self.protocol}-session",
                    daemon=True,
                )
                with self._guard:
                    if self._connections is None:
                        conn.close()
                        return
                    self._connections[conn] = thread
                    # Inside the guard, so stop() never joins an unstarted thread.
                    thread.start()

    def _run_connection(self, conn: socket.socket) -> None:
        try:
            # A client may leave at any moment; that ends its session.
            with contextlib.suppress(OSError, EOFError):
                self.serve(conn)
        finally:
            with self._guard:
                if self._connections is not None:
                    self._connections.pop(conn, None)
                conn.close()

    def stop(self) -> None:
        """Close everything. Safe to call twice, or before ``start()``."""
        if self._thread is None or self._wake is None or self._sock is None:
            return
        with self._guard:
            connections = self._connections or {}
            self._connections = None
            for conn in connections:
                # Ends the session's blocked read or write; its own thread
                # closes the socket. Already disconnected is fine.
                with contextlib.suppress(OSError):
                    conn.shutdown(socket.SHUT_RDWR)
        self._wake.send(b"x")
        threads = [self._thread, *connections.values()]
        for thread in threads:
            thread.join(_JOIN_TIMEOUT)
        self._wake.close()
        self._sock.close()
        self._thread = self._wake = self._sock = None
        stuck = [thread.name for thread in threads if thread.is_alive()]
        if stuck:
            raise RuntimeError(f"{self.protocol} listener left threads: {stuck}")

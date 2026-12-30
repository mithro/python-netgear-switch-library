"""Thin telnet CLI transport (implements ``CliSession``), transport-only.

Reuses the SAME ``ShellDriver`` (and therefore the same parsers) as the SSH
transport -- it differs only in carrying bytes over a telnet connection instead
of a paramiko channel. ``TelnetStream`` is that connection's byte layer, written
here because the standard library's ``telnetlib`` was removed in Python 3.13. It
keeps ``telnetlib``'s behaviour, which is what the live runs against the S3300
used: refuse every option, and drop NUL and XON.

Telnet on a management switch is plaintext and best avoided where SSH exists.
"""

from __future__ import annotations

import contextlib
import socket
from typing import TYPE_CHECKING

from .session import CliSession, CliTransportError, ShellDriver

if TYPE_CHECKING:
    from ...protocols.cli.commands import CliModelSpec

_DEFAULT_TIMEOUT = 20.0

# RFC 854 command bytes.
_IAC, _DONT, _DO, _WONT, _WILL = 255, 254, 253, 252, 251
_SB, _SE = 250, 240
_IGNORED = (0x00, 0x11)  # NUL, XON


class TelnetStream:
    """The data bytes of a telnet connection, with its commands taken out.

    Works for either end. Every option the other end asks for or offers is
    refused (DO -> WONT, WILL -> DONT), so both stay at the protocol's defaults.
    """

    def __init__(self, conn: socket.socket) -> None:
        self._conn = conn
        # An unfinished command, kept until the bytes that complete it arrive.
        self._pending = b""

    def recv(self, _n: int = 4096) -> bytes:
        """Some data bytes, or b"" at the end of the stream."""
        while True:
            chunk = self._conn.recv(4096)
            if not chunk:
                return b""
            data = self._strip(self._pending + chunk)
            if data:
                return data

    def _strip(self, raw: bytes) -> bytes:
        out = bytearray()
        self._pending = b""
        i = 0
        while i < len(raw):
            if raw[i] != _IAC:
                if raw[i] not in _IGNORED:
                    out.append(raw[i])
                i += 1
                continue
            command = raw[i + 1] if i + 1 < len(raw) else None
            if command == _IAC:  # an escaped data byte
                out.append(_IAC)
                i += 2
            elif command in (_DO, _DONT, _WILL, _WONT) and i + 2 < len(raw):
                if command in (_DO, _WILL):
                    refusal = _WONT if command == _DO else _DONT
                    self._conn.sendall(bytes((_IAC, refusal, raw[i + 2])))
                i += 3
            elif command == _SB and (end := raw.find(bytes((_IAC, _SE)), i + 2)) > 0:
                i = end + 2
            elif command in (None, _DO, _DONT, _WILL, _WONT, _SB):
                self._pending = raw[i:]
                break
            else:
                i += 2
        return bytes(out)

    def send(self, data: bytes) -> None:
        self._conn.sendall(data.replace(b"\xff", b"\xff\xff"))


class TelnetCliTransport(CliSession):
    """A telnet interactive-shell CLI session."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        spec: CliModelSpec,
        *,
        port: int = 23,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        self._host = host
        self._username = username
        self._password = password
        self._spec = spec
        self._port = port
        self._timeout = timeout
        self._conn: socket.socket | None = None
        self._driver: ShellDriver | None = None

    @staticmethod
    def _wait_for(stream: TelnetStream, prompt: bytes) -> None:
        seen = b""
        while prompt not in seen:
            data = stream.recv()
            if not data:
                raise CliTransportError(
                    f"connection closed before {prompt!r}; received {seen!r}"
                )
            seen += data

    def _login(self, stream: TelnetStream) -> None:
        # FASTPATH telnet prompts "User:" then "Password:" before the shell.
        self._wait_for(stream, b"User:")
        stream.send(self._username.encode("latin-1") + b"\r\n")
        self._wait_for(stream, b"Password:")
        stream.send(self._password.encode("latin-1") + b"\r\n")

    def connect(self) -> None:
        try:
            self._conn = socket.create_connection(
                (self._host, self._port), timeout=self._timeout
            )
            stream = TelnetStream(self._conn)
            self._login(stream)
        except Exception as exc:
            self.close()
            raise CliTransportError(f"telnet connect/login failed: {exc}") from exc
        self._driver = ShellDriver(
            stream.send,
            stream.recv,
            enable_cmd=self._spec.enable_cmd,
            paging_off_cmd=self._spec.paging_off_cmd,
            enable_password=self._password,
        )
        self._driver.setup()

    def run(self, command: str) -> str:
        if self._driver is None:
            self.connect()
        assert self._driver is not None
        return self._driver.run(command)

    def run_scp_copy(self, command: str, scp_password: str) -> str:
        if self._driver is None:
            self.connect()
        assert self._driver is not None
        return self._driver.run_scp_copy(command, scp_password)

    def run_write_memory(self, command: str = "write memory", *, prestuff: bool) -> str:
        if self._driver is None:
            self.connect()
        assert self._driver is not None
        return self._driver.run_write_memory(command, prestuff=prestuff)

    def close(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(OSError):  # teardown must not raise
                self._conn.close()
            self._conn = None
        self._driver = None

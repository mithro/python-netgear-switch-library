"""Thin serial-console CLI transport (implements ``CliSession``), transport-only.

Reuses the SAME ``ShellDriver``/parsers as the SSH transport, carrying bytes over
a local serial line (``pyserial``, the ``[ssh]`` extra) instead of a network
socket. Used to reach a switch's physical console port. Cannot be exercised from
CI (no serial hardware); transport-only, parser-shared.

pyserial is imported lazily so ``import netgear_switch`` never depends on it.
"""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, Any

from .session import CliTransportError, ShellDriver, ShellTransport

if TYPE_CHECKING:
    from ...protocols.cli.commands import CliModelSpec

# NETGEAR console ports default to 115200 8N1.
_DEFAULT_BAUD = 115200
_DEFAULT_TIMEOUT = 20.0


class ConsoleCliTransport(ShellTransport):
    """A serial-console interactive-shell CLI session over ``pyserial``.

    A serial line is not a connection: closing it ends nothing at the switch, whose
    late answer would reach the next session. So after a failed command this
    transport refuses further ones, until ``connect()`` is called on purpose.

    For the same reason ``run_reload`` never returns here. No console output of a
    reboot has been captured, so nothing is known that would prove one, and it
    raises ``CliTimeoutError``: sent, outcome unknown.
    """

    _connect_text = "console open/login failed"
    # Each read takes the whole timeout unless 4096 bytes come first, and login and
    # setup make four or five of them.
    _connect_windows = 6
    _reopens = False

    def __init__(
        self,
        device: str,
        username: str,
        password: str,
        spec: CliModelSpec,
        *,
        baudrate: int = _DEFAULT_BAUD,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__(timeout)
        self._device = device
        self._username = username
        self._password = password
        self._spec = spec
        self._baudrate = baudrate
        self._serial: Any = None

    def _login(self, ser: Any) -> None:
        # Prod the console (it may already be at a prompt) then answer the
        # User:/Password: login the shared driver's setup() does not cover.
        ser.write(b"\r\n")
        ser.write(self._username.encode("latin-1") + b"\r\n")
        ser.write(self._password.encode("latin-1") + b"\r\n")

    def _open(self) -> ShellDriver:
        try:
            import serial
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise CliTransportError(
                "console CLI transport requires pyserial (install the '[ssh]' extra)"
            ) from exc
        self._serial = ser = serial.Serial(
            self._device, baudrate=self._baudrate, timeout=self._timeout
        )
        self._login(ser)
        return ShellDriver(
            ser.write,
            self._recv,
            enable_cmd=self._spec.enable_cmd,
            paging_off_cmd=self._spec.paging_off_cmd,
            enable_password=self._password,
        )

    def _recv(self, n: int) -> bytes:
        self._time_left()  # raises once connect() has taken too long in all
        data: bytes = self._serial.read(n)
        if not data:
            # pyserial's way to say that its timeout ran out. A serial line has
            # no end of stream, which b"" would mean to the driver.
            raise TimeoutError(f"nothing received within {self._timeout} s")
        return data

    def _close_connection(self) -> None:
        if self._serial is not None:
            with contextlib.suppress(Exception):  # teardown must not raise
                self._serial.close()
            self._serial = None

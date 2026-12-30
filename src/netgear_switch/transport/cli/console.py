"""Thin serial-console CLI transport (implements ``CliSession``), transport-only.

Reuses the SAME ``ShellDriver``/parsers as the SSH transport, carrying bytes over
a local serial line (``pyserial``, the ``[ssh]`` extra) instead of a network
socket. Used to reach a switch's physical console port. Cannot be exercised from
CI (no serial hardware); transport-only, parser-shared.

pyserial is imported lazily so ``import netgear_switch`` never depends on it.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from .session import (
    _PASSWORD_RE,
    _PROMPT_RE,
    CliTransportError,
    ShellDriver,
    ShellTransport,
    is_question,
    pending_line,
)

if TYPE_CHECKING:
    from ...protocols.cli.commands import CliModelSpec

# NETGEAR console ports default to 115200 8N1.
# "User:" is recorded over telnet; that the console asks the same is assumed.
_USER_RE = re.compile(r"^(?:user(?:\s*name)?|login)\s*:$", re.IGNORECASE)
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

    _connection_text = "serial port"
    _connect_text = "console open/login failed"
    # Each read takes the whole timeout unless 4096 bytes come first, and login and
    # setup make about six of them.
    _connect_windows = 10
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

    def _wait_for(self, *wanted: re.Pattern[str]) -> re.Pattern[str]:
        """Read until the switch waits on a line that one of ``wanted`` matches."""
        screen = ""
        while True:
            try:
                screen += self._recv(4096).decode("latin-1")
            except TimeoutError as exc:
                raise CliTransportError(
                    f"no login or command prompt on the console; it shows {screen!r}"
                ) from exc
            line = pending_line(screen)
            for pattern in wanted:
                if pattern.search(line):
                    return pattern
            if is_question(line):
                raise CliTransportError(
                    f"the console is waiting for an answer to {line!r}; nothing was "
                    "typed into it but Enter. Answer it at the console first"
                )

    def _login(self, ser: Any) -> None:
        """Log in, typing each credential only where it is asked for.

        The line may be in any state, a ``(y/n)`` question included, and a user name
        or password typed into that would answer it. Enter alone makes the switch
        show where it is, and a silent line shows nothing without it. So that one
        Enter cannot be avoided: it runs a command somebody left half typed, and
        accepts the default of a question that has one.
        """
        ser.write(b"\r")
        found = self._wait_for(_PROMPT_RE, _USER_RE)
        if found is _PROMPT_RE:
            ser.write(b"\r")  # logged in already: a prompt for setup() to read
            return
        ser.write(self._username.encode("latin-1") + b"\r\n")
        self._wait_for(_PASSWORD_RE)
        ser.write(self._password.encode("latin-1") + b"\r\n")

    def _open(self) -> ShellDriver:
        if self._unanswered is not None:
            raise CliTransportError(
                f"the console is still waiting for an answer to {self._unanswered!r}, "
                "so nothing was typed. Answer it at the console, then use a new "
                "transport"
            )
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
            self._close_quietly(
                f"{self._device} ({self._spec.model_key})", self._serial
            )
            self._serial = None

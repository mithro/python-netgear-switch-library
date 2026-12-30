"""Transport-agnostic CLI session seam + a shared interactive-shell driver.

``CliSession`` is the single seam ``cli_read.CliReader`` depends on -- the CLI
analogue of ``protocols.http.session.HttpSession``. The real SSH/telnet/console
transports implement it, and so does the in-process mock face
(``virtual.faces.cli.VirtualCliFace``), so ONE reader codebase runs against both
real hardware and the virtual switch.

``ShellDriver`` holds the byte-level interactive-shell logic (send a command,
read back until the FASTPATH prompt reappears, strip the command echo and the
trailing prompt) so all three real transports share it -- they differ only in
how a channel's ``send``/``recv`` bytes are wired. The parsers
(``protocols.cli.parse``) are shared too: the transports carry bytes, the driver
frames them into per-command text, and the parsers turn that text into models.
"""

from __future__ import annotations

import logging
import re
import time
from abc import abstractmethod
from typing import TYPE_CHECKING, Any, Protocol, TypeVar

from ...errors import CliCommandError

if TYPE_CHECKING:
    from collections.abc import Callable

_T = TypeVar("_T")

_log = logging.getLogger(__name__)

# FASTPATH prompts look like "(GSM7252PS) #" (privileged) or "(GSM7252PS) >"
# (unprivileged); some pages also show "(GSM7252PS) (Config)#". Match a ")"
# followed by an optional word and a #/> at end of the buffered output.
_PROMPT_RE = re.compile(r"\)\s*(?:\([^)]*\)\s*)?[#>]\s*$")
_PASSWORD_RE = re.compile(r"[Pp]assword:\s*$")
# A hard cap so a transport that never sees a prompt (wrong device, hung link)
# fails instead of looping forever.
_MAX_READS = 10_000

# Prompts the interactive ``copy scp://...`` command emits mid-flight, and the
# success/failure markers that close it. GROUNDED in the working certbot-hook
# ``FastpathScpUpdater._send_copy`` regexes -- see that prior art. Not anchored to
# end-of-buffer (unlike ``_PROMPT_RE``): these appear inline as the switch's SCP
# client runs, so they are matched anywhere in the accumulated read buffer.
_SCP_TOFU_RE = re.compile(r"host key|continue connecting|\(yes\s*/\s*no", re.IGNORECASE)
_SCP_PASSWORD_RE = re.compile(r"[Pp]assword:")
_SCP_CONFIRM_RE = re.compile(r"\(y\s*/\s*n\)")
# The questions ``reload`` is known to ask before it reboots, and nothing else. They
# are compared as whole lines, without case and spacing (see ``_squeeze``).
_RELOAD_QUESTIONS = (
    # M4300. REPORTED, not captured by this project: a NETGEAR community thread
    # (business-managed-switches, 1950818), quoted by a web search on 2026-12-30.
    "Are you sure you want to reload the stack? (y/n)",
    # ASSUMED: from memory, no source.
    "Are you sure you would like to reset the system? (y/n)",
)
# A line that asks to save. ASSUMED wording: "The system has unsaved changes. Would
# you like to save them now? (y/n)".
_SAVE_QUESTION_RE = re.compile(
    r"(?:.*[.!]\s*)?(?:(?:would you like|do you want|do you wish) to )?"
    r"save\b[^.?!]*\?\s*\(\s*y\s*/\s*n\s*\)",
    re.IGNORECASE,
)
# The end of a line that waits for a yes or no.
_QUESTION_END_RE = re.compile(
    r"(?:\?|[(\[]\s*y(?:es)?\s*/\s*n(?:o)?\s*[)\]])\s*[:?]?$", re.IGNORECASE
)
_CONTROL_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x9f]")
_SCP_SUCCESS_RE = re.compile(
    r"bytes transferred|completed successfully|operation completed", re.IGNORECASE
)
_SCP_FAILURE_RE = re.compile(
    r"transfer failed|failed!|%\s*error|error during", re.IGNORECASE
)


def _squeeze(text: str) -> str:
    return "".join(text.split()).casefold()


_RELOAD_QUESTION_KEYS = frozenset(map(_squeeze, _RELOAD_QUESTIONS))


def pending_line(text: str) -> str:
    """The line the switch has not ended yet, i.e. where its cursor waits."""
    last = re.split(r"\r*\n\r*", text)[-1]
    return " ".join(_CONTROL_RE.sub("", last).split())


def is_question(line: str) -> bool:
    return bool(_QUESTION_END_RE.search(line))


class CliSession(Protocol):
    """A ready-to-use authenticated CLI session for one switch.

    ``run`` issues one command and returns its output text with the echoed
    command line and the trailing prompt removed. Setup (enable + disable
    paging) is the transport's responsibility, done before the first ``run``.
    """

    # A class that inherits from this one and lacks a method would get the body
    # given here, and an empty body would report a command as done that was never
    # sent. Only ``close`` may do nothing: a session may have nothing to close.

    def run(self, command: str) -> str:
        raise NotImplementedError(f"{type(self).__name__} has no run()")

    def run_scp_copy(self, command: str, scp_password: str) -> str:
        """Issue an interactive ``copy scp://...`` and drive its mid-command
        prompts (host-key TOFU, remote password, ``(y/n)`` overwrite), returning
        the transcript on success. Raises ``CliCommandError`` if the switch
        reports a failed transfer, ``CliTransportError`` if no answer came.
        Only the FASTPATH cert-deploy path (``cli_write``) uses this; a session
        used purely for reads never calls it."""
        raise NotImplementedError(f"{type(self).__name__} has no run_scp_copy()")

    def run_write_memory(self, command: str = "write memory", *, prestuff: bool) -> str:
        """Issue ``write memory`` and answer its ``(y/n)`` save-config confirm."""
        raise NotImplementedError(f"{type(self).__name__} has no run_write_memory()")

    def run_reload(self, command: str = "reload") -> None:
        """Reboot the switch, without saving its configuration.

        Returns only if the switch asked whether to reboot, was told yes, and then
        closed the connection. Raises ``CliCommandError`` if it gave a prompt
        instead or asked something else, and ``CliTransportError`` if the outcome
        is unknown. The command is sent once at most."""
        raise NotImplementedError(f"{type(self).__name__} has no run_reload()")

    def close(self) -> None:
        """End the session. Does nothing unless overridden."""


class CliTransportError(Exception):
    """A CLI transport failed to connect, authenticate, or read a prompt."""

    #: See ``NetgearSwitchError``: the command may have been sent.
    outcome_unknown = True


class CliConnectError(CliTransportError):
    """No session could be opened, so the command was not sent."""

    outcome_unknown = False


class CliTimeoutError(CliTransportError):
    """The command was sent, but its answer did not come in time. Whether the
    command took effect is not known."""


class CliUnansweredError(CliCommandError):
    """The switch asked something this library does not know, and got no answer."""

    def __init__(self, command: str, question: str) -> None:
        super().__init__(
            f"{command!r} was stopped: the switch asked {question!r}, which this "
            "library does not know, or was asked again, and did not answer"
        )
        self.question = question


class ShellDriver:
    """Frames an interactive shell (send/recv bytes) into per-command text.

    ``send`` writes bytes to the channel; ``recv`` returns up to ``n`` bytes
    (blocking, may return a partial chunk). This is deliberately transport-free
    so SSH, telnet and console reuse it unchanged. It cannot be exercised against
    real hardware from CI (no network), so it is transport-only and covered by a
    fake-channel unit test rather than a live session.
    """

    def __init__(
        self,
        send: Callable[[bytes], None],
        recv: Callable[[int], bytes],
        *,
        enable_cmd: str = "enable",
        paging_off_cmd: str = "terminal length 0",
        enable_password: str | None = None,
        newline: str = "\r\n",
    ) -> None:
        self._send = send
        self._recv = recv
        self._enable_cmd = enable_cmd
        self._paging_off_cmd = paging_off_cmd
        self._enable_password = enable_password
        self._newline = newline

    def _read_until(self, *, allow_password: bool) -> str:
        buf = ""
        for _ in range(_MAX_READS):
            chunk = self._recv(4096)
            if chunk:
                buf += chunk.decode("latin-1", errors="replace")
            if _PROMPT_RE.search(buf):
                return buf
            if allow_password and _PASSWORD_RE.search(buf):
                return buf
            if not chunk:
                # Channel closed with no prompt seen.
                break
        raise CliTransportError("no CLI prompt seen before end of stream")

    def _write_line(self, text: str) -> None:
        self._send((text + self._newline).encode("latin-1"))

    def setup(self) -> None:
        """Consume the initial banner/prompt, ``enable``, then disable paging."""
        self._read_until(allow_password=False)  # initial prompt
        self._write_line(self._enable_cmd)
        out = self._read_until(allow_password=True)
        if _PASSWORD_RE.search(out):
            # enable asked for a password; reuse the login password by default.
            self._write_line(self._enable_password or "")
            self._read_until(allow_password=False)
        self._write_line(self._paging_off_cmd)
        self._read_until(allow_password=False)

    def run(self, command: str) -> str:
        self._write_line(command)
        raw = self._read_until(allow_password=False)
        return self._clean(raw, command)

    def run_scp_copy(self, command: str, scp_password: str) -> str:
        """Drive a ``copy scp://<src> <dest>`` transfer to completion.

        The genuinely-new interactive transport bit: unlike a plain EXEC command
        (``run``), ``copy scp://`` prompts the operator mid-flight. This sends the
        command then loops over ``_recv`` chunks, answering each prompt with the
        same ``_send``/``_write_line`` primitives ``run`` uses -- no new transport,
        no ``pexpect``:

        * host-key TOFU (``... continue connecting (yes/no)?``) -> ``yes``
        * remote ``Password:`` -> ``scp_password``
        * ``(y/n)`` overwrite confirm -> a bare ``y`` (no newline, matching the
          real FASTPATH prompt)

        It returns when the shell prompt reappears after the switch reports the
        transfer. Raises ``CliCommandError`` if the switch reports a failed transfer,
        and ``CliTransportError`` if the stream ends without a prompt. GROUNDED in the
        working certbot-hook ``FastpathScpUpdater._send_copy``; MOCK-TESTED, not
        live-verified (a real SCP upload is a production write needing a staging SCP
        server), so it cannot be exercised from CI -- covered by a byte-level fake-shell
        test, like the rest of ShellDriver.
        """
        self._write_line(command)
        transcript = ""
        buf = ""
        succeeded = False
        for _ in range(_MAX_READS):
            chunk = self._recv(4096)
            if chunk:
                text = chunk.decode("latin-1", errors="replace")
                transcript += text
                buf += text
            if _SCP_FAILURE_RE.search(buf):
                raise CliCommandError(
                    f"SCP copy reported a failed transfer: {command!r}"
                )
            if _SCP_TOFU_RE.search(buf):
                self._write_line("yes")
                buf = ""
                continue
            if _SCP_PASSWORD_RE.search(buf):
                self._write_line(scp_password)
                buf = ""
                continue
            if _SCP_CONFIRM_RE.search(buf):
                # FASTPATH's (y/n) overwrite confirm takes a single keystroke.
                self._send(b"y")
                buf = ""
                continue
            if _SCP_SUCCESS_RE.search(buf):
                succeeded = True
            if _PROMPT_RE.search(buf):
                return transcript
            if not chunk:
                break
        if succeeded:
            return transcript
        raise CliTransportError(f"SCP copy did not complete: {command!r}")

    def run_write_memory(self, command: str = "write memory", *, prestuff: bool) -> str:
        """Persist the running config, answering the ``(y/n)`` save confirm.

        ``prestuff=True`` (GSM7252PS) pre-stuffs the ``y`` in the SAME write as the
        command, because that image's confirm has a tiny timeout that a
        read-then-answer round trip races -- exactly the certbot-hook
        ``writemem_stuff`` behaviour. ``prestuff=False`` (M4300) waits for the
        ``(y/n)`` prompt then answers ``y``. GROUNDED in prior art, mock-tested.
        """
        if prestuff:
            self._send((command + "\ry\r").encode("latin-1"))
        else:
            self._write_line(command)
        transcript = ""
        buf = ""
        for _ in range(_MAX_READS):
            chunk = self._recv(4096)
            if chunk:
                text = chunk.decode("latin-1", errors="replace")
                transcript += text
                buf += text
            if not prestuff and _SCP_CONFIRM_RE.search(buf):
                self._send(b"y")
                buf = ""
                continue
            if _PROMPT_RE.search(buf):
                return transcript
            if not chunk:
                break
        raise CliTransportError("write memory did not complete")

    def run_reload(self, command: str = "reload") -> None:
        """Reboot the switch. See ``CliSession.run_reload``.

        Only the line the switch is waiting on is judged. ``y`` is the answer to the
        whole lines in ``_RELOAD_QUESTIONS`` and to nothing else, ``n`` to a line
        that asks to save. Anything else gets no answer, and neither does either
        question when it is asked again.
        """
        transcript = ""
        text = ""  # what came since the last answer
        confirmed = declined = False

        def unknown(why: object) -> str:
            return f"{command!r} was sent, outcome unknown: {why}; got {transcript!r}"

        try:
            # A lone CR, because a LF after it could answer the first question.
            self._send((command + "\r").encode("latin-1"))
            for _ in range(_MAX_READS):
                try:
                    chunk = self._recv(4096)
                except ConnectionResetError:
                    chunk = b""  # closed all the same, only less politely
                if not chunk:
                    if confirmed:
                        return
                    raise CliTransportError(
                        unknown("connection closed before the switch was told to")
                    )
                new = chunk.decode("latin-1", errors="replace")
                transcript += new
                text += new
                if _PROMPT_RE.search(text):
                    answer = self._clean(transcript, command).strip()
                    raise CliCommandError(
                        f"the switch did not reboot, it answered {command!r} with "
                        f"{answer!r} and a new prompt"
                    )
                line = pending_line(text)
                if _squeeze(line) in _RELOAD_QUESTION_KEYS and not confirmed:
                    self._send(b"y")
                    confirmed = True
                elif _SAVE_QUESTION_RE.fullmatch(line) and not declined:
                    self._send(b"n")
                    declined = True
                elif is_question(line) and not line.endswith("?"):
                    raise CliUnansweredError(command, line)
                else:
                    continue  # more may come, such as the "(y/n)" after a "?"
                text = ""
        except OSError as exc:
            line = pending_line(text)
            if isinstance(exc, TimeoutError) and is_question(line):
                raise CliUnansweredError(command, line) from exc
            kind = TimeoutError if isinstance(exc, TimeoutError) else CliTransportError
            raise kind(unknown(exc or repr(exc))) from exc
        raise CliTransportError(unknown("the switch kept sending"))

    @staticmethod
    def _clean(raw: str, command: str) -> str:
        """Drop the echoed command line and the trailing prompt line."""
        lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        # Remove the first line if it echoes the command we sent.
        if lines and command.strip() and command.strip() in lines[0]:
            lines = lines[1:]
        # Remove the trailing prompt line(s).
        while lines and _PROMPT_RE.search(lines[-1]):
            lines = lines[:-1]
        return "\n".join(lines).strip("\n")


class ShellTransport(CliSession):
    """What the SSH, telnet and console transports share: one ``ShellDriver`` on
    one connection, opened by the first command.

    An answer is recognised only by the prompt after it, so once a command has
    failed part way -- a timeout above all -- its answer may still arrive, and the
    next command would read it as its own. Any failure therefore closes the
    connection and is raised as ``CliTransportError``. The next command opens a
    new one, which starts in EXEC mode.

    ``timeout`` limits ``connect()`` as a whole. For a command it limits each wait
    for more of the answer, because a long answer or a file copy may rightly take
    longer in all.
    """

    #: What the connection is called when closing it fails.
    _connection_text: str
    #: Leads the message of a failed ``connect()``.
    _connect_text: str
    #: ``connect()``, login and setup included, may take this many times
    #: ``timeout`` in all, however often the switch sends something.
    _connect_windows = 1
    #: Whether a command after a failure may open a new connection.
    _reopens = True

    def __init__(self, timeout: float) -> None:
        self._timeout = timeout
        self._driver: ShellDriver | None = None
        self._connect_deadline: float | None = None
        self._failure: str | None = None
        #: What the switch asked when a command was stopped without an answer.
        self._unanswered: str | None = None

    @abstractmethod
    def _open(self) -> ShellDriver:
        """Connect, log in, and return a driver whose shell is not set up yet."""

    @abstractmethod
    def _close_connection(self) -> None:
        """Close whatever ``_open`` opened, even if it failed part way."""

    def _time_left(self) -> float:
        """Seconds the next wait for the switch may take."""
        left = self._timeout
        if self._connect_deadline is not None:
            left = min(left, self._connect_deadline - time.monotonic())
        if left <= 0:
            raise TimeoutError(f"not logged in within {self._timeout} s")
        return left

    def connect(self) -> None:
        self.close()
        self._connect_deadline = (
            time.monotonic() + self._timeout * self._connect_windows
        )
        try:
            driver = self._open()
            driver.setup()
        except BaseException as exc:
            self.close()
            self._failure = self._connect_text
            if not isinstance(exc, Exception):
                raise
            raise CliConnectError(f"{self._connect_text}: {exc or repr(exc)}") from exc
        finally:
            self._connect_deadline = None
        self._driver = driver
        self._failure = None

    def _do(self, command: str, action: Callable[[ShellDriver], _T]) -> _T:
        if self._driver is None:
            if self._failure is not None and not self._reopens:
                raise CliConnectError(
                    f"{command!r} not sent: {self._failure}, and what is still "
                    "arriving on this line cannot be told from a new answer; "
                    "call connect() to start over"
                )
            self.connect()
        assert self._driver is not None
        try:
            return action(self._driver)
        except BaseException as exc:
            self.close()
            self._failure = f"{command!r} failed earlier"
            if isinstance(exc, CliUnansweredError):
                self._unanswered = exc.question
            if isinstance(exc, CliCommandError) or not isinstance(exc, Exception):
                raise
            kind = (
                CliTimeoutError if isinstance(exc, TimeoutError) else CliTransportError
            )
            raise kind(
                f"no complete answer to {command!r}: {exc or repr(exc)}"
            ) from exc

    def run(self, command: str) -> str:
        return self._do(command, lambda driver: driver.run(command))

    def run_scp_copy(self, command: str, scp_password: str) -> str:
        return self._do(
            command, lambda driver: driver.run_scp_copy(command, scp_password)
        )

    def run_write_memory(self, command: str = "write memory", *, prestuff: bool) -> str:
        return self._do(
            command, lambda driver: driver.run_write_memory(command, prestuff=prestuff)
        )

    def run_reload(self, command: str = "reload") -> None:
        self._do(command, lambda driver: driver.run_reload(command))
        self.close()

    def close(self) -> None:
        self._driver = None
        self._close_connection()

    def _close_quietly(self, where: str, connection: Any) -> None:
        """Close ``connection``; log a failure instead of raising it.

        Closing follows every failed command and a finished ``reload``. Raising
        would hide what failed, or fail a command that worked. A switch that hung
        up first is no failure: a reload always ends that way, and a command it
        interrupted has its own error."""
        try:
            connection.close()
        except (EOFError, ConnectionError) as exc:
            _log.debug(
                "%s: the %s was already closed: %r", where, self._connection_text, exc
            )
        except Exception:
            _log.warning(
                "%s: closing the %s failed", where, self._connection_text, exc_info=True
            )

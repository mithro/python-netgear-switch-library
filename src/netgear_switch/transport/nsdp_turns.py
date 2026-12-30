"""One NSDP exchange at a time where two would spoil each other.

Two things are held in turn, by every thread and event loop of the process:

* **The client port, 63321.** A switch answers to the port the request came from,
  so only one socket can sensibly own it. (An ephemeral port, ``client_port=0``
  for the virtual switch, needs no turns.)
* **A v2 write to one switch.** Each read of the salt replaces it, so another
  write's salt read between this write's two exchanges gets this one refused.

Turns are never handed over. Whoever wants one looks every few milliseconds whether
it is free, and takes it if everyone who came earlier is unable to: a task whose
event loop is closed, stopped or blocked is passed over. So one that was cancelled
or abandoned cannot be given a turn that never ends. Waiting never blocks an event
loop. A turn held by a task whose loop was closed is taken over, and a child process
made by ``fork`` starts with no turns held.

Other processes are kept off the port by binding it without ``SO_REUSEADDR``. With
it, Linux gives every reply to one of the sockets, not always the one that asked.
Without it the second bind fails, so it is retried for ``PORT_WAIT`` seconds and
then raises, with nothing sent. They are NOT kept from a v2 write.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import threading
import time
from typing import TYPE_CHECKING

from ..protocols.nsdp.client import NsdpError

if TYPE_CHECKING:
    import socket
    from collections.abc import AsyncIterator, Callable, Hashable, Iterator

#: How long to wait for another program to let go of the port, in seconds.
PORT_WAIT = 10.0
_BIND_RETRY = 0.02
_LOOK_AGAIN = 0.005
# How long the loop of a turn's holder may stand still before waiting is given up.
_STOPPED = 5.0
# How long a synchronous caller may stop its own event loop to wait for a turn.
_BLOCKING = 60.0


class Turn:
    """One turn, held or waited for."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop | None = None,
        blocks: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self.loop = loop  # that runs it, if one does
        self.blocks = blocks  # that waiting for it stops, if any
        self.sock: socket.socket | None = None

    def open(self, factory: Callable[[], socket.socket]) -> socket.socket:
        """Make this turn's socket, known to the turn before any fork can copy it."""
        with _mutex:
            self.sock = factory()
        return self.sock

    def close_socket(self) -> None:
        """For a holder that can no longer do it."""
        if self.sock is not None:
            self.sock.close()


_held: dict[Hashable, Turn] = {}
_lines: dict[Hashable, list[Turn]] = {}  # those waiting, first come first
# Reentrant: the garbage collector may end an abandoned task's turn at any point.
_mutex = threading.RLock()


def _forget_all_in_child() -> None:
    """The holders are the parent's threads. Their sockets came along, and would
    keep the port bound after the parent closed its own."""
    try:
        for turn in _held.values():
            turn.close_socket()
    finally:
        _held.clear()
        _lines.clear()
        _mutex.release()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=_mutex.acquire,
        after_in_parent=_mutex.release,
        after_in_child=_forget_all_in_child,
    )


class _Wait:
    """One caller's wait for the turn at ``key``."""

    def __init__(self, key: Hashable, what: str, turn: Turn) -> None:
        self._key = key
        self._what = what
        self._turn = turn
        self._since = time.monotonic()
        self._stopped: tuple[Turn, float] | None = None
        with _mutex:
            _lines.setdefault(key, []).append(turn)

    def over(self) -> bool:
        """Take the turn if it is free. Raise if it cannot become free."""
        with _mutex:
            holder = _held.get(self._key)
            if holder is not None and holder.loop and holder.loop.is_closed():
                holder.close_socket()
                del _held[self._key]
                holder = None
            if holder is None:
                if not self._is_next():
                    return self._not_yet()
                self._leave_line()
                _held[self._key] = self._turn
                return True
        if holder.loop is not None:
            if holder.loop is self._turn.blocks:
                raise self._stuck()
            if holder.loop.is_running():
                self._stopped = None
            elif self._stopped is None or self._stopped[0] is not holder:
                self._stopped = (holder, time.monotonic())
            elif time.monotonic() - self._stopped[1] > _STOPPED:
                raise self._stuck()
        return self._not_yet()

    def _is_next(self) -> bool:
        line = _lines[self._key]
        blocked = [turn.blocks for turn in line if turn.blocks is not None]
        for turn in line:
            if turn is self._turn:
                return True
            if turn.loop is None or (
                turn.loop.is_running() and turn.loop not in blocked
            ):
                return False
        return True  # a forked child: the line was cleared

    def _not_yet(self) -> bool:
        waited = time.monotonic() - self._since
        if self._turn.blocks is not None and waited > _BLOCKING:
            raise NsdpError(
                f"{self._what} was still in use by other NSDP exchanges in this "
                f"process after {_BLOCKING:g} s, so nothing was sent. This was a "
                "synchronous client called from a coroutine, which stops the event "
                "loop: use the asynchronous client there"
            )
        return False

    def _stuck(self) -> NsdpError:
        return NsdpError(
            f"{self._what} is held by another NSDP exchange in this process that "
            "cannot finish while its event loop stands still, so nothing was sent. "
            "In a coroutine, use the asynchronous client: a synchronous one stops "
            "the loop"
        )

    def _leave_line(self) -> None:
        line = _lines.get(self._key, [])
        if self._turn in line:
            line.remove(self._turn)
        if not line:
            _lines.pop(self._key, None)

    def end(self) -> None:
        with _mutex:
            self._leave_line()
            # Not if it was taken over, or this is a forked child.
            if _held.get(self._key) is self._turn:
                del _held[self._key]


@contextlib.contextmanager
def take_turn(key: Hashable, what: str) -> Iterator[Turn]:
    """Hold the turn at ``key``; ``what`` names it in an error."""
    try:
        blocks = asyncio.get_running_loop()
    except RuntimeError:
        blocks = None
    turn = Turn(blocks=blocks)
    wait = _Wait(key, what, turn)
    try:
        while not wait.over():
            time.sleep(_LOOK_AGAIN)
        yield turn
    finally:
        wait.end()


@contextlib.asynccontextmanager
async def async_take_turn(key: Hashable, what: str) -> AsyncIterator[Turn]:
    """Async twin of ``take_turn``; both take the same turns."""
    turn = Turn(loop=asyncio.get_running_loop())
    wait = _Wait(key, what, turn)
    try:
        while not wait.over():
            await asyncio.sleep(_LOOK_AGAIN)
        yield turn
    finally:
        wait.end()


@contextlib.contextmanager
def port_turn(port: int) -> Iterator[Turn]:
    """Hold client ``port`` for one exchange."""
    if port == 0:
        yield Turn()
        return
    with take_turn(("port", port), f"UDP port {port}") as turn:
        yield turn


@contextlib.asynccontextmanager
async def async_port_turn(port: int) -> AsyncIterator[Turn]:
    """Async twin of ``port_turn``."""
    if port == 0:
        yield Turn()
        return
    async with async_take_turn(("port", port), f"UDP port {port}") as turn:
        yield turn


def _try_bind(sock: socket.socket, port: int, deadline: float) -> bool:
    """Bind ``sock``; False if the port is taken and it is worth trying again."""
    try:
        sock.bind(("", port))
    except OSError as exc:
        if exc.errno != errno.EADDRINUSE or port == 0:
            raise
        if time.monotonic() < deadline:
            return False
        raise NsdpError(
            f"UDP port {port} is in use by another program, and still was after "
            f"{PORT_WAIT:g} s, so nothing was sent: an NSDP switch answers to that "
            "port, and the answer could go to the other program"
        ) from exc
    return True


def bind_port(sock: socket.socket, port: int) -> None:
    """Bind ``sock`` to ``port`` alone, waiting for another program to finish."""
    deadline = time.monotonic() + PORT_WAIT
    while not _try_bind(sock, port, deadline):
        time.sleep(_BIND_RETRY)


async def async_bind_port(sock: socket.socket, port: int) -> None:
    """Async twin of ``bind_port``."""
    deadline = time.monotonic() + PORT_WAIT
    while not _try_bind(sock, port, deadline):
        await asyncio.sleep(_BIND_RETRY)

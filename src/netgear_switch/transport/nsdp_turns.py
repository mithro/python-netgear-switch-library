"""One NSDP exchange at a time where two would spoil each other.

Two things are held in turn, by every thread and event loop of the process:

* **The client port, 63321.** A switch answers to the port the request came from,
  so only one socket can sensibly own it. (An ephemeral port, ``client_port=0``
  for the virtual switch, needs no turns.)
* **A v2 write to one switch.** Each read of the salt replaces it, so another
  write's salt read between this write's two exchanges gets this one refused.

A v2 write takes both in one turn, so nobody holds one while waiting for the other.

Turns are never handed over. Whoever wants one looks every few milliseconds, and
takes it if it is free and nobody who came earlier wants it. Only those who looked
lately count: within the last second, or, for one on a slow event loop, within twice
the longest time it has taken to look again, up to ``_GONE_MAX``. A task that was
cancelled, or whose event loop is closed, stopped or blocked, does not look, so it
holds nobody up for longer than that.

Every turn has a time limit. When the holder is past it, those waiting raise, having
sent nothing. So a wait ends, however long the line: each turn ahead ends or raises.
(Not promised to one whose event loop is blocked for more than about 1.6 s at a
time, again and again. It takes some three passes of the loop to look again, so it
is away for longer than ``_GONE_MAX``, and others may take every turn meanwhile.)
The limit does not free the turn: while a blocked event loop has it, every other
exchange that needs it raises, because its request may still be answered. Only a
turn whose event loop was closed is taken over. A child process made by ``fork``
starts with no turns held.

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
    from collections.abc import AsyncIterator, Callable, Iterator

#: How long to wait for another program to let go of the port, in seconds.
PORT_WAIT = 10.0
_BIND_RETRY = 0.02
_LOOK_AGAIN = 0.005  # for the first in line; those behind look less often,
_LOOK_AGAIN_MAX = 0.2  # but this often
_GONE = 1.0  # one who has not looked for this long does not count,
_GONE_MAX = 5.0  # or for up to this long, if it was slow before and came back
_OVERDUE = 5.0  # added to what a turn's exchanges can take


class Turn:
    """One turn, held or waited for, at everything the exchange needs alone."""

    def __init__(
        self,
        what: str,
        *,
        port: int,
        timeout: float,
        v2_write_to: tuple[str, int] | None = None,
    ) -> None:
        self.what = what
        self.needs = set() if port == 0 else {f"UDP port {port}"}
        self.limit = PORT_WAIT + timeout
        if v2_write_to is not None:
            self.needs.add("v2 writes to {}:{}".format(*v2_write_to))
            self.limit *= 2  # the salt read, and the write
        self.loop: asyncio.AbstractEventLoop | None = None  # that runs it
        self.blocks: asyncio.AbstractEventLoop | None = None  # that waiting stops
        self.looked = 0.0
        self.patience = _GONE  # how long after looking it still counts
        self.started = 0.0
        self._sock: socket.socket | None = None

    def open(self, factory: Callable[[], socket.socket]) -> socket.socket:
        """Make this turn's socket, known to the turn before any fork can copy it."""
        with _mutex:
            self._sock = factory()
        return self._sock

    def close_socket(self) -> None:
        """For a holder that can no longer do it."""
        if self._sock is not None:
            self._sock.close()

    def look(self) -> float:
        """Take the turn if possible: 0, or in how many seconds to look again."""
        with _mutex:
            now = time.monotonic()
            if self in _line:
                slow = min(2 * (now - self.looked), _GONE_MAX)
                self.patience = max(self.patience, slow)
            else:
                _line.append(self)
            self.looked = now
            # Copies: the garbage collector may call end() during these loops.
            for holder in [held for held in tuple(_held) if held.needs & self.needs]:
                if holder.loop is not None and holder.loop.is_closed():
                    holder.close_socket()
                    holder.end()
                elif now - holder.started > holder.limit + _OVERDUE or (
                    holder.loop is not None and holder.loop is self.blocks
                ):
                    raise self._stuck_behind(holder, now)
                else:
                    return self._later()
            for other in tuple(_line):
                if other is self:
                    break
                if other.needs & self.needs and now - other.looked < other.patience:
                    return self._later()
            _line.remove(self)
            self.started = now
            _held.append(self)
            return 0.0

    def _later(self) -> float:
        return min(_LOOK_AGAIN * (1 + _line.index(self)), _LOOK_AGAIN_MAX)

    def _stuck_behind(self, holder: Turn, now: float) -> NsdpError:
        return NsdpError(
            f"Nothing was sent for {self.what}: {holder.what} in this process has "
            f"had {' and '.join(sorted(holder.needs & self.needs))} for "
            f"{now - holder.started:.1f} s and cannot finish. Its event loop is "
            "probably blocked. In a coroutine, use the asynchronous client, and do "
            "not wait for a thread without await"
        )

    def end(self) -> None:
        with _mutex:
            # In neither, if it was taken over or this is a forked child.
            for turns in (_line, _held):
                if self in turns:
                    turns.remove(self)


_held: list[Turn] = []
_line: list[Turn] = []  # those waiting, first come first
# Reentrant: the garbage collector may end an abandoned task's turn at any point.
_mutex = threading.RLock()


def _forget_all_in_child() -> None:
    """The holders are the parent's threads. Their sockets came along, and would
    keep the port bound after the parent closed its own."""
    try:
        for turn in _held:
            turn.close_socket()
    finally:
        _held.clear()
        _line.clear()
        _mutex.release()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=_mutex.acquire,
        after_in_parent=_mutex.release,
        after_in_child=_forget_all_in_child,
    )


@contextlib.contextmanager
def take_turn(turn: Turn) -> Iterator[Turn]:
    """Wait for ``turn`` and hold it."""
    with contextlib.suppress(RuntimeError):
        turn.blocks = asyncio.get_running_loop()
    try:
        while pause := turn.look():
            time.sleep(pause)
        yield turn
    finally:
        turn.end()


@contextlib.asynccontextmanager
async def async_take_turn(turn: Turn) -> AsyncIterator[Turn]:
    """Async twin of ``take_turn``; both wait in the same line."""
    turn.loop = asyncio.get_running_loop()
    try:
        while pause := turn.look():
            await asyncio.sleep(pause)
        yield turn
    finally:
        turn.end()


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

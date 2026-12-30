"""Turns at the fixed NSDP client port, 63321.

A switch answers to the port the request came from, and NSDP clients use 63321.
Only one socket can sensibly own it, so exchanges take turns:

* **Within a process** through a first-come queue that threads and event loops
  share. Waiting never blocks an event loop, and a cancelled waiter gives up its
  place, or passes on a turn it was just given.
* **Between processes** by binding the port without ``SO_REUSEADDR``. With it,
  Linux gives every reply to one of the sockets, not always the one that asked.
  Without it the second bind fails, so it is retried for ``PORT_WAIT`` seconds and
  then raises, with nothing sent.

An ephemeral port (``client_port=0``, for the virtual switch) needs no turns.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import threading
import time
from collections import deque
from concurrent.futures import Future
from typing import TYPE_CHECKING, NamedTuple

from ..protocols.nsdp.client import NsdpError

if TYPE_CHECKING:
    import socket
    from collections.abc import AsyncIterator, Iterator

#: How long to wait for another program to let go of the port, in seconds.
PORT_WAIT = 10.0
_RETRY = 0.02
# How far past its time limit a turn may run before those waiting give up.
_OVERDUE = 5.0


class _Turn(NamedTuple):
    started: Future[None]
    limit: float
    loop: asyncio.AbstractEventLoop | None  # that runs it, if one does


class _Turns:
    """A first-come queue for one port, shared by threads and event loops."""

    def __init__(self, port: int) -> None:
        self._port = port
        self._mutex = threading.Lock()
        self._waiting: deque[_Turn] = deque()
        self._current: _Turn | None = None
        self._overdue = 0.0  # when the current turn should long have ended

    def ask(
        self,
        limit: float,
        *,
        loop: asyncio.AbstractEventLoop | None = None,
        blocks: asyncio.AbstractEventLoop | None = None,
    ) -> Future[None]:
        """Queue for a turn of at most ``limit`` seconds; done when it starts.

        ``blocks`` is the event loop that waiting would stop. If a turn before
        this one needs that loop, neither could ever end, so that raises."""
        turn = _Turn(Future(), limit, loop)
        with self._mutex:
            if self._current is None:
                self._start(turn)
            elif blocks is not None and any(
                before.loop is blocks for before in (self._current, *self._waiting)
            ):
                raise self._stuck()
            else:
                self._waiting.append(turn)
        return turn.started

    def _start(self, turn: _Turn) -> bool:
        if not turn.started.set_running_or_notify_cancel():
            return False
        self._current = turn
        self._overdue = time.monotonic() + turn.limit + _OVERDUE
        turn.started.set_result(None)
        return True

    def end(self) -> None:
        """End the current turn and start the next."""
        with self._mutex:
            self._current = None
            while self._waiting and not self._start(self._waiting.popleft()):
                pass

    def give_up(self, turn: Future[None]) -> None:
        """Leave the queue, or end the turn if it has already started."""
        if not turn.cancel():
            self.end()

    def check(self) -> None:
        """Raise if the current turn is long overdue, rather than wait for ever."""
        with self._mutex:
            if self._current is not None and time.monotonic() > self._overdue:
                raise self._stuck()

    def _stuck(self) -> NsdpError:
        return NsdpError(
            f"UDP port {self._port} is held by another NSDP exchange in this "
            "process that cannot finish, so nothing was sent. A synchronous client "
            "called from a coroutine blocks the event loop that the other exchange "
            "needs: use the asynchronous client there"
        )


_turns: dict[int, _Turns] = {}
_turns_lock = threading.Lock()


def _reset_after_fork() -> None:
    """A turn taken by another thread of the parent never ends in the child."""
    global _turns_lock
    _turns_lock = threading.Lock()
    _turns.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def _turns_for(port: int) -> _Turns:
    with _turns_lock:
        return _turns.setdefault(port, _Turns(port))


@contextlib.contextmanager
def port_turn(port: int, timeout: float) -> Iterator[None]:
    """Hold ``port`` for one exchange of at most ``timeout`` seconds."""
    if port == 0:
        yield
        return
    turns = _turns_for(port)
    try:
        blocks = asyncio.get_running_loop()
    except RuntimeError:
        blocks = None
    turn = turns.ask(PORT_WAIT + timeout, blocks=blocks)
    try:
        while True:
            try:
                turn.result(timeout=1.0)
                break
            except TimeoutError:
                turns.check()
    except BaseException:
        turns.give_up(turn)
        raise
    try:
        yield
    finally:
        turns.end()


@contextlib.asynccontextmanager
async def async_port_turn(port: int, timeout: float) -> AsyncIterator[None]:
    """Async twin of ``port_turn``; both take turns in the same queue."""
    if port == 0:
        yield
        return
    turns = _turns_for(port)
    turn = turns.ask(PORT_WAIT + timeout, loop=asyncio.get_running_loop())
    try:
        started = asyncio.wrap_future(turn)
        while not (await asyncio.wait([started], timeout=1.0))[0]:
            turns.check()
    except BaseException:
        turns.give_up(turn)
        raise
    try:
        yield
    finally:
        turns.end()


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
        time.sleep(_RETRY)


async def async_bind_port(sock: socket.socket, port: int) -> None:
    """Async twin of ``bind_port``."""
    deadline = time.monotonic() + PORT_WAIT
    while not _try_bind(sock, port, deadline):
        await asyncio.sleep(_RETRY)

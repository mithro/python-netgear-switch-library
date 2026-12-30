"""What becomes of a port whose power cycle fails, or is interrupted, part way.

A power cycle of two writes, "off" and "on", must not leave a device without power
because of what went wrong in between. The SNMP and the GS728TPP writers share this;
every other power cycle is one command, with nothing in between.

Whatever ends the cycle, the port is restored by one write, sent once. Nothing is
sent any more when the call returns. The write has ``RESTORE_LIMIT`` seconds in all,
except for the sync web client: there each wait for the switch has that limit, so a
switch that answers slowly, bit by bit, can take longer.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import TYPE_CHECKING

from .errors import WriteVerificationError, reason

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Iterator

    from ._read_back import SentWrite
    from .models import PoEStatus

_log = logging.getLogger(__name__)

#: Seconds that restoring the port may take.
RESTORE_LIMIT = 5.0


class PoeCycle:
    """One power cycle: how the port was before it, and how far it got.

    ``write`` has the steps "PoE off" and "PoE on". The writer sets ``on_sent`` just
    before the second."""

    def __init__(
        self, model_key: str, port: int, before: PoEStatus | None, write: SentWrite
    ) -> None:
        self._model_key, self._port, self._write = model_key, port, write
        #: A port that was not listed is taken for one that was on.
        self._was_on = before is None or before.admin_enabled
        self.on_sent = False

    def to_restore(self, exc: BaseException) -> bool | None:
        """What to write after ``exc``, or None if the port needs no write."""
        refused = isinstance(exc, Exception) and not isinstance(
            exc, WriteVerificationError
        )
        if refused and not self._write.steps:
            return None  # "off" changed nothing
        if self._was_on:
            return None if "PoE on" in self._write.steps else True
        return False if self.on_sent else None

    def outcome(
        self, exc: BaseException, wrote: bool | None, failed: BaseException | None
    ) -> BaseException:
        """What to raise after ``exc``, once ``wrote`` was sent or ``failed``.

        A failure is always logged: an interruption has no room for it."""
        port = f"PoE on port {self._port}"
        if wrote is None:
            if self._was_on or not isinstance(exc, WriteVerificationError):
                return exc
            then = f"{port} was off before, and was left off"
        elif failed is None:
            then = (
                f"{port} was then switched {_name(wrote)} again, as it was before; "
                "that was accepted, but not read back"
            )
        else:
            then = (
                f"{port} MAY NOT BE {_name(wrote).upper()}, as it was before: "
                f"switching it {_name(wrote)} again failed: {reason(failed)}"
            )
            _log.warning("%s: %s", self._model_key, then)
            if not isinstance(failed, Exception):
                return failed
        if not isinstance(exc, WriteVerificationError):
            return exc
        return WriteVerificationError(
            f"{exc}. {then}", before=exc.before, after=exc.after
        )


def _name(on: bool) -> str:
    return "on" if on else "off"


@contextlib.contextmanager
def restoring(cycle: PoeCycle, restore: Callable[[bool], None]) -> Iterator[None]:
    """Around both writes and their waits: restore the port if they do not finish.

    ``restore(on)`` sends the bare write once, within ``RESTORE_LIMIT``. It must not
    read first, as reading may be what failed."""
    try:
        yield
    except BaseException as exc:
        failed: BaseException | None = None
        if (on := cycle.to_restore(exc)) is not None:
            try:
                restore(on)
            except BaseException as again:
                failed = again
        error = cycle.outcome(exc, on, failed)
        if error is exc:
            raise
        raise error from exc.__cause__ or exc


@contextlib.asynccontextmanager
async def async_restoring(
    cycle: PoeCycle, restore: Callable[[bool], Awaitable[None]]
) -> AsyncIterator[None]:
    """Async twin of ``restoring``, which sets the limit itself."""
    try:
        yield
    except BaseException as exc:
        failed: BaseException | None = None
        if (on := cycle.to_restore(exc)) is not None:
            try:
                if isinstance(exc, GeneratorExit):
                    raise RuntimeError("its coroutine was closed, so nothing was sent")
                async with asyncio.timeout(RESTORE_LIMIT):
                    await restore(on)
            except BaseException as again:
                failed = again
        error = cycle.outcome(exc, on, failed)
        if error is exc:
            raise
        raise error from exc.__cause__ or exc

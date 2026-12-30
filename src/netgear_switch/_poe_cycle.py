"""What becomes of a port whose power cycle fails, or is interrupted, part way.

A power cycle of two writes, "off" and "on", must not leave a device without power
because of what went wrong in between. The SNMP and the GS728TPP writers share this.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
from typing import TYPE_CHECKING

from .errors import WriteVerificationError, reason

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Iterator

    from .models import PoEStatus

_log = logging.getLogger(__name__)

#: Seconds that an interrupted power cycle may take to restore the port.
RESTORE_LIMIT = 5.0

#: Ctrl-C, ``sys.exit()`` in a signal handler, and a cancelled task.
_INTERRUPTIONS = (KeyboardInterrupt, SystemExit, asyncio.CancelledError)


class PoeCycle:
    """One power cycle: how the port was before it, and how far it got.

    The writer sets ``on_sent`` before it sends "on", and ``on_accepted`` after."""

    def __init__(self, model_key: str, port: int, before: PoEStatus | None) -> None:
        self.name = f"{model_key}: PoE on port {port}"
        self.port = port
        #: A port that was not listed is taken for one that was on.
        self.was_on = before is None or before.admin_enabled
        self.on_sent = False
        self.on_accepted = False

    def target(self) -> bool | None:
        """What to write to restore the port, or None if it needs no write."""
        if self.was_on:
            return None if self.on_accepted else True
        # "off" was the first write, and that is how this port was.
        return False if self.on_sent else None

    def after_failure(
        self, exc: WriteVerificationError, again: Exception | None
    ) -> WriteVerificationError:
        """``exc``, and what was done about the port. ``again`` is why that failed."""
        port = f"PoE on port {self.port}"
        accepted = "that was accepted, but not read back"
        if self.was_on and self.on_accepted:
            return exc
        if self.was_on and again:
            then = (
                f"{port} was switched off and MAY STILL BE OFF: switching it on again "
                f"failed too: {reason(again)}"
            )
        elif self.was_on:
            then = (
                f"{port} was then switched on again, because the port was off or may "
                f"have been; {accepted}"
            )
        elif again:
            then = (
                f"{port} was off before, and MAY NOW BE ON: switching it off again "
                f"failed too: {reason(again)}"
            )
        elif self.on_sent:
            then = f"{port} was off before, and was then switched off again; {accepted}"
        else:
            then = f"{port} was off before, and was left off"
        return WriteVerificationError(
            f"{exc}. {then}", before=exc.before, after=exc.after
        )

    def interrupted(self, again: Exception | None) -> None:
        """Log what became of the port: the interruption itself has no room for it."""
        want = "on" if self.was_on else "off"
        if again is None:
            _log.info("%s: power cycle interrupted; switched %s again", self.name, want)
            return
        _log.warning(
            "%s MAY NOT BE %s, as it was before: the power cycle was interrupted, and "
            "switching it %s again failed: %s",
            self.name,
            want.upper(),
            want,
            reason(again),
        )


def _run_briefly(call: Callable[[], None]) -> None:
    """``call()``, but give up waiting after ``RESTORE_LIMIT``.

    The sync clients have no time limit per call, hence the thread."""
    errors: list[BaseException] = []

    def run() -> None:
        try:
            call()
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=run, name="poe-restore", daemon=True)
    thread.start()
    thread.join(RESTORE_LIMIT)
    if thread.is_alive():
        raise TimeoutError(f"no answer within {RESTORE_LIMIT} s")
    if errors:
        raise errors[0]


@contextlib.contextmanager
def restoring(cycle: PoeCycle, switch: Callable[[bool], None]) -> Iterator[None]:
    """Around both writes and their waits: restore the port if they fail.

    ``switch(on)`` sends the bare write. It must not read first, as reading may be
    what failed. An "off" that was refused changed nothing and is raised as it is."""
    try:
        yield
    except WriteVerificationError as exc:
        again = None
        if (target := cycle.target()) is not None:
            try:
                switch(target)
            except Exception as failed:
                again = failed
        error = cycle.after_failure(exc, again)
        if error is exc:
            raise
        raise error from exc.__cause__ or exc
    except _INTERRUPTIONS:
        if (target := cycle.target()) is not None:
            try:
                _run_briefly(lambda: switch(target))
            except Exception as failed:
                cycle.interrupted(failed)
            else:
                cycle.interrupted(None)
        raise


@contextlib.asynccontextmanager
async def async_restoring(
    cycle: PoeCycle, switch: Callable[[bool], Awaitable[None]]
) -> AsyncIterator[None]:
    """Async twin of ``restoring``."""
    try:
        yield
    except WriteVerificationError as exc:
        again = None
        if (target := cycle.target()) is not None:
            try:
                await switch(target)
            except Exception as failed:
                again = failed
        error = cycle.after_failure(exc, again)
        if error is exc:
            raise
        raise error from exc.__cause__ or exc
    except _INTERRUPTIONS:
        if (target := cycle.target()) is not None:
            try:
                async with asyncio.timeout(RESTORE_LIMIT):
                    await switch(target)
            except Exception as failed:
                cycle.interrupted(failed)
            else:
                cycle.interrupted(None)
        raise

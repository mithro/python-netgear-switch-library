"""What a write says when it was sent, but not seen to work."""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

from .errors import WriteVerificationError

if TYPE_CHECKING:
    from collections.abc import Iterator


@contextlib.contextmanager
def read_back(what: str, before: object) -> Iterator[None]:
    """Around reading a setting again after ``what`` was sent.

    However the read fails -- a lost session, a timeout, a page or table that is
    not understood -- the caller must hear that the write went out: the read's own
    error looks as if nothing had been done.
    """
    try:
        yield
    except WriteVerificationError:
        raise
    except Exception as exc:
        raise WriteVerificationError(
            f"{what} was sent, but could not be read back, so whether it took "
            f"effect is unknown: {exc}",
            before=before,
            after=None,
        ) from exc


@contextlib.contextmanager
def port_may_stay_off(port: int, before: object) -> Iterator[None]:
    """Around turning a port's PoE on again, the second half of a power cycle."""
    try:
        yield
    except Exception as exc:
        raise WriteVerificationError(
            f"PoE port {port} was turned off for a power cycle and may still be "
            f"off, because turning it on again failed: {exc}",
            before=before,
            after=None,
        ) from exc

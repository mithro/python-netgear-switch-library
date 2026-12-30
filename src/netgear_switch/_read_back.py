"""What a write says when it was sent, but not seen to work."""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

from .errors import WriteVerificationError, reason

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .models import VlanMode


class SentWrite:
    """One write: what it sets, what it has sent so far, and its errors.

    Once anything was sent, or may have been, the caller must hear so: the error
    of a lost connection or of a read looks as if nothing had been done. So
    ``step()`` goes around each request that changes something, together with the
    check of its answer, and ``read_back()`` around everything after the last one.
    Both turn an error into a ``WriteVerificationError`` that names the write, with
    the original error as its cause. A first step that was refused, or never sent,
    raises its own error unchanged.

    ``hint`` ends each of those messages.
    """

    def __init__(self, what: str, before: object = None, *, hint: str = "") -> None:
        self.what = what
        self.before = before
        self.hint = hint
        self.steps: list[str] = []

    @contextlib.contextmanager
    def step(self, name: str = "") -> Iterator[None]:
        """Around sending one request. ``name`` is needed if there are several."""
        try:
            yield
        except WriteVerificationError:
            raise
        except Exception as exc:
            if getattr(exc, "outcome_unknown", False):
                which = f" ({name!r})" if name else ""
                raise self._error(
                    f"was sent{which}, but no usable answer came, so whether it took "
                    f"effect is unknown{self._sent('sent before that')}: {reason(exc)}"
                ) from exc
            if self.steps:
                raise self._error(
                    f"was sent only in part{self._sent('sent, and not undone')}, "
                    f"then {name!r} failed: {reason(exc)}"
                ) from exc
            raise
        self.steps.append(name)

    @contextlib.contextmanager
    def read_back(self) -> Iterator[None]:
        """Around reading the setting again, and whatever that needs."""
        try:
            yield
        except WriteVerificationError:
            raise
        except Exception as exc:
            sent = self._sent("sent") if len(self.steps) > 1 else ""
            raise self._error(
                "was sent, but could not be read back, so whether it took effect is "
                f"unknown{sent}: {reason(exc)}"
            ) from exc

    def _sent(self, label: str) -> str:
        """The steps that went out, in brackets, or nothing."""
        steps = ", ".join(repr(step) for step in self.steps)
        return f" ({label}: {steps})" if steps else ""

    def _error(self, text: str) -> WriteVerificationError:
        return WriteVerificationError(
            f"{self.what} {text}{self.hint}", before=self.before, after=None
        )


def membership_write(vlan: int, port: int, mode: VlanMode, before: object) -> SentWrite:
    return SentWrite(f"VLAN {vlan} membership of port {port} -> {mode.value}", before)


def description_write(port: int, description: str, before: str | None) -> SentWrite:
    return SentWrite(f"description of port {port} -> {description!r}", before)


def mgmt_ip_write(
    address: str, netmask: str, gateway: str, before: object
) -> SentWrite:
    """A management address write. Its answer and its read-back come over the
    address that it changes, so losing them is no sign that it failed."""
    return SentWrite(
        f"management IP -> {address}/{netmask} via {gateway}",
        before,
        hint=(
            f". The switch may have moved to {address}: it was asked again only at "
            "the address that this connection uses"
        ),
    )


def poe_on_again(port: int, exc: WriteVerificationError) -> WriteVerificationError:
    """A power cycle that failed in its first half, then switched PoE on again."""
    return WriteVerificationError(
        f"{exc}. PoE on port {port} was then switched on again, because the port was "
        "off or may have been; that was accepted, but not read back",
        before=exc.before,
        after=exc.after,
    )


def poe_left_off(
    port: int, exc: WriteVerificationError, again: Exception | None = None
) -> WriteVerificationError:
    """A power cycle that could not switch PoE on again."""
    why = f": switching it on again failed too: {reason(again)}" if again else ""
    return WriteVerificationError(
        f"{exc}. PoE on port {port} was switched off and MAY STILL BE OFF{why}",
        before=exc.before,
        after=exc.after,
    )

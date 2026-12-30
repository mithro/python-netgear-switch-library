"""Which datagram answers which NSDP request. Pure: no sockets, no clock.

A reply is accepted only if all of these hold; anything else is ignored, and
named in the error if no answer comes:

* it comes from the switch's own IP address;
* it carries the request's sequence number;
* it is the response to that operation;
* it names the device the request named, if it named one.

What this rests on:

* **Sender address.** Measured on a GS110EMX (firmware 1.0.2.8, 2026-07-20,
  commit c300bfd): a client that dropped every reply not from the switch's own IP
  read it successfully, by directed broadcast. The sender's PORT is not checked:
  the original GS105PE firmware 1.6.0.17 answers from 63322 (run in a simulator),
  but no GS110EMX note records it, and a wrong guess would drop good replies.
* **Sequence number.** The original GS105PE firmware, in that simulator, echoes
  it. Four independent clients accept nothing else: ngadmin (all 32 bits),
  libnsdp, hdecarne-github/go-nsdp and, by looking up the request by it,
  CursedHardware/go-nsdp. That the GS110EMX echoes it is ASSUMED from those: no
  note in this repository records the bytes. No source reports a switch that
  answers zero, so zero gets no exception.
* **Device MAC.** This library's requests name no device (all zeros), which both
  models answer with their own MAC; the check is for a request that does.
"""

from __future__ import annotations

import itertools
import os
import secrets
import threading

from .client import NsdpError
from .protocol import NSDPPacket, Op

_ANSWER = {
    Op.READ_REQUEST: Op.READ_RESPONSE,
    Op.WRITE_REQUEST: Op.WRITE_RESPONSE,
}
_NO_DEVICE = b"\x00" * 6
_REASONS_KEPT = 3

# One sequence for every client in the process, from a random start. A client
# object often lives for one call, so counting from 1 in each would give a late
# reply to the last one the number of the next one's request. 1 to 0xFFFF only:
# larger numbers were never tried on a real switch by this library.
_sequence = itertools.count(secrets.randbelow(0xFFFF))
_sequence_lock = threading.Lock()


def _restart_in_child() -> None:
    """Children of ``fork`` would all count on from the parent's number."""
    global _sequence, _sequence_lock
    _sequence = itertools.count(secrets.randbelow(0xFFFF))
    _sequence_lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_restart_in_child)


def next_sequence() -> int:
    """A sequence number no other recent request of this process has."""
    with _sequence_lock:
        return next(_sequence) % 0xFFFF + 1


class ReplyMatcher:
    """Finds the answer to ``request`` among the datagrams that arrive."""

    def __init__(self, request: NSDPPacket, host: str, address: str) -> None:
        self._request = request
        self._host = host
        self._address = address
        self._ignored = 0
        self._reasons: list[str] = []

    def __call__(self, data: bytes, sender: str) -> NSDPPacket | None:
        """The decoded answer, or None for a datagram that is not it."""
        try:
            reply = NSDPPacket.decode(data)
        except ValueError as exc:
            self._ignore(f"a malformed one from {sender}: {exc}")
            return None
        want = self._request
        if sender != self._address:
            self._ignore(f"one from {sender}, another address")
        elif reply.sequence != want.sequence:
            self._ignore(
                f"one with sequence number {reply.sequence}, not {want.sequence}"
            )
        elif reply.op != _ANSWER[want.op]:
            self._ignore(f"a {reply.op.name}, expected {_ANSWER[want.op].name}")
        elif want.server_mac not in (_NO_DEVICE, reply.server_mac):
            self._ignore(
                f"one from device {reply.server_mac.hex(':')}, "
                f"not {want.server_mac.hex(':')}"
            )
        else:
            return reply
        return None

    def _ignore(self, reason: str) -> None:
        self._ignored += 1
        if len(self._reasons) < _REASONS_KEPT and reason not in self._reasons:
            self._reasons.append(reason)

    def timed_out(self) -> NsdpError:
        """The error for a request that nothing answered in time."""
        text = f"NSDP request to {self._host} timed out"
        if self._request.op == Op.WRITE_REQUEST:
            text += "; the write was sent, so whether it took effect is unknown"
        if self._ignored:
            text += (
                f"; {self._ignored} datagram(s) arrived that do not answer it: "
                + "; ".join(self._reasons)
            )
        else:
            text += (
                "; nothing came back at all. NSDP usually works only from the "
                "switch's own network, not through a router or VPN"
            )
        return NsdpError(text)

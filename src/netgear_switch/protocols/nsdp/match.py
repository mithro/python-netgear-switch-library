"""Which datagram answers which NSDP request. Pure: no sockets, no clock.

A reply is accepted only if all of these hold; anything else is ignored, and
named in the error if no answer comes:

* it comes from the switch's own IP address;
* it carries the request's sequence number;
* it is the response to that operation;
* it names the device the request named, if it named one.

What this rests on:

* **GS110EMX: measured** on 2026-12-30 on three units (10.1.5.25, .26 and .27;
  firmware not read in that run), each sent two unicast reads of the host name from
  port 63321 on the same network, with sequence numbers 0x1234 and 0xBEEF. Every
  reply came from the switch's own address and port 63322, with the same sequence
  number and client MAC, and the switch's own device MAC although the request named
  none. The number's upper two bytes were sent as zero and not looked at. Recorded
  in ``tests/fixtures/nsdp/gs110emx_reply_headers.json``.
* **GS105PE and GS305EP: NOT measured on hardware.** The original GS105PE firmware
  1.6.0.17, run in a simulator, does the same, and four independent clients take no
  other sequence number: ngadmin (all 32 bits), libnsdp, hdecarne-github/go-nsdp
  and, by looking up the request by it, CursedHardware/go-nsdp. No source reports a
  switch that answers zero, so zero gets no exception.

The sender's PORT is not checked, because of the two unmeasured models: it would add
nothing to the checks above, and a wrong guess would drop good replies.
"""

from __future__ import annotations

import itertools
import os
import secrets
import threading

from .client import NsdpError, NsdpNoReplyError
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
        if self._request.op == Op.WRITE_REQUEST:
            return NsdpNoReplyError(text)
        return NsdpError(text)

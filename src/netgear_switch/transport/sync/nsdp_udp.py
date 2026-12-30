"""Synchronous NSDP UDP transport (stdlib sockets only).

Binds a UDP client port and exchanges one request/response datagram with the
switch over unicast (the ``query_ip`` pattern — preferred over broadcast
discovery for a known host). ``client_port`` defaults to the real NSDP client
port 63321, but the virtual face lets tests pass ``client_port=0`` to bind an
unprivileged ephemeral port on loopback (so no root/CAP_NET_BIND_SERVICE and no
SO_BINDTODEVICE are needed under test). Datagrams that do not answer the request
(``protocols.nsdp.match``) are ignored until the timeout, and exchanges on the
fixed port take turns (``transport.nsdp_turns``). Errors (timeout / port in use /
bad password) surface as ``NsdpError``, never silently.
"""

from __future__ import annotations

import contextlib
import socket
import time
from typing import TYPE_CHECKING, Any

from ...protocols.nsdp.auth import auth_v2_password, encpass_is_v2
from ...protocols.nsdp.client import (
    NsdpError,
    check_result,
    first_tlv_value,
    read_interface_mac,
)
from ...protocols.nsdp.match import ReplyMatcher, next_sequence
from ...protocols.nsdp.protocol import NSDPPacket, Tag
from ...protocols.nsdp.write import (
    build_read_request,
    build_write_request,
    build_write_request_v2,
)
from ..nsdp_turns import Turn, bind_port, take_turn

if TYPE_CHECKING:
    from collections.abc import Callable

    from ...protocols.nsdp.protocol import TLVEntry

_DUMMY_MAC = b"\x00\x00\x00\x00\x00\x01"
_BROADCAST_MAC = b"\x00" * 6


class UdpNsdpClient:
    """Sync NSDP read+write client over UDP for a single switch."""

    def __init__(
        self,
        host: str,
        *,
        interface: str | None = None,
        client_mac: bytes | None = None,
        client_port: int = 63321,
        server_port: int = 63322,
        timeout: float = 2.0,
        auth_scheme: str = "auto",
        sock_factory: Callable[..., Any] = socket.socket,
    ) -> None:
        self.host = host
        self._interface = interface
        self._client_port = client_port
        self._server_port = server_port
        self._timeout = timeout
        # "auto" (detect via AUTH_V2_ENCPASS on first write), "v1", or "v2".
        self._auth_scheme = auth_scheme
        self._sock_factory = sock_factory
        if client_mac is not None:
            self._client_mac = client_mac
        elif interface is not None:
            self._client_mac = read_interface_mac(interface)
        else:
            self._client_mac = _DUMMY_MAC

    def _exchange(self, request: NSDPPacket) -> NSDPPacket:
        # Resolved first: a reply is matched by address, and a slow name lookup
        # should not hold the port.
        address = socket.gethostbyname(self.host)
        turn = Turn(
            f"an NSDP {request.op.name} to {self.host}",
            port=self._client_port,
            timeout=self._timeout,
        )
        with take_turn(turn):
            return self._ask(request, address, turn)

    def _ask(self, request: NSDPPacket, address: str, turn: Turn) -> NSDPPacket:
        match = ReplyMatcher(request, self.host, address)
        with contextlib.closing(
            turn.open(lambda: self._sock_factory(socket.AF_INET, socket.SOCK_DGRAM))
        ) as sock:
            if self._interface is not None:
                # Bind the query to the switch's interface so it egresses that
                # segment (and its unicast reply is captured here) even on a
                # multi-homed host. This is what makes a UNICAST NSDP query to a
                # known switch reliable -- verified against real hardware and
                # matching the reference implementation. SO_BINDTODEVICE needs
                # CAP_NET_RAW/root, so it is BEST-EFFORT: an unprivileged caller
                # still attempts the query (and succeeds on a directly-attached
                # segment), never crashing on the missing privilege.
                with contextlib.suppress(OSError):
                    sock.setsockopt(
                        socket.SOL_SOCKET,
                        socket.SO_BINDTODEVICE,
                        self._interface.encode() + b"\0",
                    )
            bind_port(sock, self._client_port)
            deadline = time.monotonic() + self._timeout
            sock.sendto(request.encode(), (address, self._server_port))
            while (left := deadline - time.monotonic()) > 0:
                sock.settimeout(left)
                try:
                    data, sender = sock.recvfrom(4096)
                except TimeoutError:
                    break
                if (reply := match(data, sender[0])) is not None:
                    return reply
        raise match.timed_out()

    def read(self, tags: list[Tag]) -> NSDPPacket:
        req = build_read_request(
            self._client_mac, _BROADCAST_MAC, next_sequence(), tags
        )
        return self._exchange(req)

    def _resolve_scheme(self) -> str:
        """Determine (and cache) the write-auth scheme via AUTH_V2_ENCPASS."""
        if self._auth_scheme in ("v1", "v2"):
            return self._auth_scheme
        enc = first_tlv_value(self.read([Tag.AUTH_V2_ENCPASS]), Tag.AUTH_V2_ENCPASS)
        self._auth_scheme = "v2" if encpass_is_v2(enc or b"") else "v1"
        return self._auth_scheme

    def write(self, tlvs: list[TLVEntry], *, password: str) -> NSDPPacket:
        """Send one authenticated write. It is never repeated."""
        if self._resolve_scheme() == "v2":
            resp = self._write_v2(tlvs, password)
        else:
            resp = self._exchange(
                build_write_request(
                    self._client_mac, _BROADCAST_MAC, next_sequence(), password, tlvs
                )
            )
        check_result(resp)
        return resp

    def _write_v2(self, tlvs: list[TLVEntry], password: str) -> NSDPPacket:
        address = socket.gethostbyname(self.host)
        turn = Turn(
            f"an NSDP v2 write to {self.host}",
            port=self._client_port,
            timeout=self._timeout,
            v2_write_to=(address, self._server_port),
        )
        with take_turn(turn):
            # Fresh challenge: read the rotating salt (its response header also
            # carries the switch MAC the token folds in), then LEAD the packet
            # with the 8-byte AUTH_V2_PASSWORD token, config TLVs after it.
            ask = build_read_request(
                self._client_mac, _BROADCAST_MAC, next_sequence(), [Tag.AUTH_V2_SALT]
            )
            salt_resp = self._ask(ask, address, turn)
            salt = first_tlv_value(salt_resp, Tag.AUTH_V2_SALT)
            if salt is None:
                raise NsdpError(
                    f"{self.host} advertised v2 auth but returned no "
                    "AUTH_V2_SALT (0x0017)"
                )
            token = auth_v2_password(password, salt_resp.server_mac, salt)
            request = build_write_request_v2(
                self._client_mac, _BROADCAST_MAC, next_sequence(), tlvs, token
            )
            return self._ask(request, address, turn)

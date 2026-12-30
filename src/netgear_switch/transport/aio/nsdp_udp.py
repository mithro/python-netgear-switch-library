"""Asynchronous NSDP UDP transport (stdlib asyncio datagram endpoint).

Mirrors the sync ``UdpNsdpClient`` but over ``loop.create_datagram_endpoint``.
The datagram exchange is factored into an injectable ``transceive`` coroutine so
read/write are unit-testable with a fake exchange (no real UDP), the async
analogue of the sync client's ``sock_factory`` seam. As with the sync client,
``client_port=0`` binds an unprivileged ephemeral port for the virtual face.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING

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
from ..nsdp_turns import Turn, async_bind_port, async_take_turn

if TYPE_CHECKING:
    from ...protocols.nsdp.protocol import TLVEntry

Match = Callable[[bytes, str], "NSDPPacket | None"]
Transceive = Callable[..., Awaitable[NSDPPacket]]

_DUMMY_MAC = b"\x00\x00\x00\x00\x00\x01"
_BROADCAST_MAC = b"\x00" * 6


class _ReplyProtocol(asyncio.DatagramProtocol):
    """Resolves a future with the first datagram that ``match`` accepts."""

    def __init__(self, future: asyncio.Future[NSDPPacket], match: Match) -> None:
        self._future = future
        self._match = match
        self.closed = future.get_loop().create_future()

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._future.done():
            return
        reply = self._match(data, addr[0])
        if reply is not None:
            self._future.set_result(reply)

    def error_received(self, exc: Exception) -> None:
        if not self._future.done():
            self._future.set_exception(exc)

    def connection_lost(self, _exc: Exception | None) -> None:
        if not self.closed.done():
            self.closed.set_result(None)


async def _udp_transceive(
    payload: bytes,
    addr: tuple[str, int],
    *,
    client_port: int,
    interface: str | None,
    timeout: float,
    match: Match,
    turn: Turn,
) -> NSDPPacket:
    """Send ``payload`` and return the reply that ``match`` accepts.

    Raises ``TimeoutError`` if none came within ``timeout`` of sending it."""
    loop = asyncio.get_running_loop()
    sock = turn.open(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    try:
        if interface is not None:
            # Bind the query to the switch's interface so it egresses that
            # segment and its unicast reply is captured here (multi-homed
            # host). This is what makes a unicast NSDP query reliable.
            # SO_BINDTODEVICE needs CAP_NET_RAW/root, so it is BEST-EFFORT --
            # an unprivileged caller still attempts the query rather than
            # crashing. Mirrors the sync UdpNsdpClient._exchange.
            with contextlib.suppress(OSError):
                sock.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_BINDTODEVICE,
                    interface.encode() + b"\0",
                )
        await async_bind_port(sock, client_port)
        future: asyncio.Future[NSDPPacket] = loop.create_future()
        transport, proto = await loop.create_datagram_endpoint(
            lambda: _ReplyProtocol(future, match), sock=sock
        )
    except BaseException:
        # setsockopt/bind (or the endpoint handoff itself) failed before
        # create_datagram_endpoint took ownership of the socket on success --
        # nothing else will ever close it, so close it here to avoid an fd
        # leak. Once the try above succeeds, only the transport (below) owns
        # the socket and closes it.
        sock.close()
        raise
    try:
        transport.sendto(payload, addr)
        return await asyncio.wait_for(future, timeout)
    finally:
        transport.close()
        # The socket closes in a later step of the loop. Wait for it, or the
        # next turn finds the port bound and has to try again.
        await proto.closed


class AsyncUdpNsdpClient:
    """Async NSDP read+write client over UDP for a single switch."""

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
        transceive: Transceive = _udp_transceive,
    ) -> None:
        self.host = host
        self._interface = interface
        self._client_port = client_port
        self._server_port = server_port
        self._timeout = timeout
        # "auto" (detect via AUTH_V2_ENCPASS on first write), "v1", or "v2".
        self._auth_scheme = auth_scheme
        self._transceive = transceive
        if client_mac is not None:
            self._client_mac = client_mac
        elif interface is not None:
            self._client_mac = read_interface_mac(interface)
        else:
            self._client_mac = _DUMMY_MAC

    async def _exchange(self, request: NSDPPacket) -> NSDPPacket:
        # Resolved first: a reply is matched by address, and a slow name lookup
        # should not hold the port.
        address = await self._address()
        turn = Turn(
            f"an NSDP {request.op.name} to {self.host}",
            port=self._client_port,
            timeout=self._timeout,
        )
        async with async_take_turn(turn):
            return await self._ask(request, address, turn)

    async def _ask(self, request: NSDPPacket, address: str, turn: Turn) -> NSDPPacket:
        match = ReplyMatcher(request, self.host, address)
        try:
            return await self._transceive(
                request.encode(),
                (address, self._server_port),
                client_port=self._client_port,
                interface=self._interface,
                timeout=self._timeout,
                match=match,
                turn=turn,
            )
        except TimeoutError as exc:
            raise match.timed_out() from exc

    async def _address(self) -> str:
        """The switch's IPv4 address: a reply is matched by it."""
        with contextlib.suppress(ValueError):
            return str(ipaddress.IPv4Address(self.host))
        found = await asyncio.get_running_loop().getaddrinfo(
            self.host, None, family=socket.AF_INET, type=socket.SOCK_DGRAM
        )
        return str(found[0][4][0])

    async def read(self, tags: list[Tag]) -> NSDPPacket:
        req = build_read_request(
            self._client_mac, _BROADCAST_MAC, next_sequence(), tags
        )
        return await self._exchange(req)

    async def _resolve_scheme(self) -> str:
        """Determine (and cache) the write-auth scheme via AUTH_V2_ENCPASS."""
        if self._auth_scheme in ("v1", "v2"):
            return self._auth_scheme
        resp = await self.read([Tag.AUTH_V2_ENCPASS])
        enc = first_tlv_value(resp, Tag.AUTH_V2_ENCPASS)
        self._auth_scheme = "v2" if encpass_is_v2(enc or b"") else "v1"
        return self._auth_scheme

    async def write(self, tlvs: list[TLVEntry], *, password: str) -> NSDPPacket:
        """Send one authenticated write. It is never repeated."""
        if await self._resolve_scheme() == "v2":
            resp = await self._write_v2(tlvs, password)
        else:
            resp = await self._exchange(
                build_write_request(
                    self._client_mac, _BROADCAST_MAC, next_sequence(), password, tlvs
                )
            )
        check_result(resp)
        return resp

    async def _write_v2(self, tlvs: list[TLVEntry], password: str) -> NSDPPacket:
        address = await self._address()
        turn = Turn(
            f"an NSDP v2 write to {self.host}",
            port=self._client_port,
            timeout=self._timeout,
            v2_write_to=(address, self._server_port),
        )
        async with async_take_turn(turn):
            # Fresh challenge: read the rotating salt (its response header also
            # carries the switch MAC the token folds in), then LEAD the packet
            # with the 8-byte AUTH_V2_PASSWORD token, config TLVs after it.
            ask = build_read_request(
                self._client_mac, _BROADCAST_MAC, next_sequence(), [Tag.AUTH_V2_SALT]
            )
            salt_resp = await self._ask(ask, address, turn)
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
            return await self._ask(request, address, turn)

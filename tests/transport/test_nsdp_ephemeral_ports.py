"""An ephemeral NSDP port must belong to one socket only.

Linux hands out a port that is IN USE when both sockets set SO_REUSEADDR. The
clients and the virtual switch all did, so now and then a client got the port of
a virtual switch, whose socket then took the reply: a 2 s timeout, in whichever
test was unlucky. Here a second socket asks for the port outright, which Linux
grants under the same rule, so the test does not depend on luck.
"""

from __future__ import annotations

import asyncio
import errno
import socket
import threading

import pytest

from netgear_switch.protocols.nsdp.client import NsdpError
from netgear_switch.protocols.nsdp.protocol import Tag
from netgear_switch.transport.aio.nsdp_udp import AsyncUdpNsdpClient
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
from netgear_switch.virtual.server import VirtualSwitch


def _can_share(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            other.bind(("127.0.0.1", port))
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
            return False
        return True


def test_the_virtual_switch_does_not_share_its_port() -> None:
    with VirtualSwitch(model="gs110emx") as switch:
        assert not _can_share(switch.port)


@pytest.mark.parametrize("kind", [UdpNsdpClient, AsyncUdpNsdpClient])
def test_a_client_does_not_share_its_ephemeral_port(
    kind: type[UdpNsdpClient] | type[AsyncUdpNsdpClient],
) -> None:
    shared: list[bool] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)

        def answer() -> None:
            _data, (_host, port) = server.recvfrom(4096)
            shared.append(_can_share(port))  # while the client waits for a reply
            server.sendto(b"not NSDP", ("127.0.0.1", port))

        thread = threading.Thread(target=answer)
        thread.start()
        client = kind(
            "127.0.0.1", client_port=0, server_port=server.getsockname()[1], timeout=5
        )

        def read() -> None:
            if isinstance(client, AsyncUdpNsdpClient):
                asyncio.run(client.read([Tag.MODEL]))
            else:
                client.read([Tag.MODEL])

        with pytest.raises(NsdpError, match="malformed"):
            read()
        thread.join()
    assert shared == [False]

"""The mock switch's telnet CLI: a real TCP listener (see ``faces.cli_shell``).

The telnet byte layer is the client transport's own ``TelnetStream``. So that the
two cannot simply agree on a mistake, the tests also drive this listener with
Python's ``telnetlib`` where that still exists, and with raw bytes.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ...transport.cli.telnet import TelnetStream
from .cli_shell import ByteReader, CliListener

if TYPE_CHECKING:
    import socket


class VirtualTelnetFace(CliListener):
    """Serves the FASTPATH CLI over telnet, behind a user/password login."""

    protocol = "telnet"

    def serve(self, conn: socket.socket) -> None:
        stream = TelnetStream(conn)
        reader = ByteReader(stream.recv)
        stream.send(b"\r\nUser:")
        username = reader.line()
        if username is None:
            return
        stream.send(b"\r\nPassword:")
        password = reader.line()
        if password is None or not self.accepts(username, password):
            return
        self.shell(reader, stream.send)

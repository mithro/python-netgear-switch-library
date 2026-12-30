"""The mock switch's SSH CLI: a real SSH server (see ``faces.cli_shell``).

Uses paramiko's server side. paramiko is the optional ``[ssh]`` extra and is
imported only by ``start()``, which raises ``MissingDependencyError`` without it;
``VirtualSwitch`` decides whether that is fatal.
The host key is made at each ``start()`` and lives only in memory.
"""

from __future__ import annotations

import socket
import threading
from typing import Any

from ...errors import MissingDependencyError
from .cli_shell import ByteReader, CliListener

_CHANNEL_POLL = 0.2
_JOIN_TIMEOUT = 5.0

# The gsm7252ps offers ONLY this key exchange and host-key signature
# (transport/cli/ssh.py), so a client that cannot speak them must fail here as it
# fails on the switch. The M4300s are not limited: the project's notes disagree
# (docs/protocols/cli.rst groups them with the gsm7252ps, the certificate profile
# records "modern" for them) and no capture settles it, so they offer paramiko's
# defaults, which include both of these.
_LEGACY_ONLY_MODELS = frozenset({"gsm7252ps"})
_LEGACY_KEX = ("diffie-hellman-group14-sha1",)
_LEGACY_HOST_KEYS = ("ssh-rsa",)


def _paramiko() -> Any:
    try:
        import paramiko
    except ImportError as exc:
        raise MissingDependencyError(
            f"the mock switch's SSH listener needs paramiko ({exc}): install the "
            "'[ssh]' or '[testing]' extra"
        ) from exc
    return paramiko


class VirtualSshFace(CliListener):
    """Serves the FASTPATH CLI over SSH, with password authentication."""

    protocol = "ssh"
    _host_key: Any = None

    def start(self) -> int:
        paramiko = _paramiko()
        if self.state.model_key in _LEGACY_ONLY_MODELS:
            unused, parked = socket.socketpair()
            with unused, parked:
                options = paramiko.Transport(unused).get_security_options()
                missing = {*_LEGACY_KEX, *_LEGACY_HOST_KEYS}.difference(
                    options.kex, options.key_types
                )
            if missing:
                raise MissingDependencyError(
                    f"the {self.state.model_key} mock's SSH listener offers only "
                    f"{', '.join(sorted(missing))}, which paramiko "
                    f"{paramiko.__version__} no longer has: install 'paramiko<5'"
                )
        self._host_key = paramiko.RSAKey.generate(2048)
        return super().start()

    def _server(self, shell_requested: threading.Event) -> Any:
        """The answers paramiko asks for: password logins, one shell each."""
        paramiko = _paramiko()
        accepts = self.accepts

        base: Any = paramiko.ServerInterface

        class Server(base):  # type: ignore[misc]
            _opened = False

            def get_allowed_auths(self, username: str) -> str:
                return "password"

            def check_auth_password(self, username: str, password: str) -> Any:
                if accepts(username, password):
                    return paramiko.AUTH_SUCCESSFUL
                return paramiko.AUTH_FAILED

            def check_channel_request(self, kind: str, chanid: int) -> Any:
                if kind != "session" or self._opened:
                    return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
                self._opened = True
                return paramiko.OPEN_SUCCEEDED

            def check_channel_pty_request(self, *_args: object) -> bool:
                return True

            def check_channel_shell_request(self, channel: object) -> bool:
                shell_requested.set()
                return True

        return Server()

    def serve(self, conn: socket.socket) -> None:
        paramiko = _paramiko()
        transport = paramiko.Transport(conn)
        try:
            if self.state.model_key in _LEGACY_ONLY_MODELS:
                options = transport.get_security_options()
                options.kex = _LEGACY_KEX
                options.key_types = _LEGACY_HOST_KEYS
            transport.add_server_key(self._host_key)
            shell_requested = threading.Event()
            try:
                transport.start_server(server=self._server(shell_requested))
            except paramiko.SSHException:
                return  # not an SSH client, or no algorithm in common
            channel = None
            while channel is None:
                if not transport.is_active():
                    return  # it left, or never got its password right
                channel = transport.accept(_CHANNEL_POLL)
            while not shell_requested.wait(_CHANNEL_POLL):
                if channel.closed or not transport.is_active():
                    return
            self.shell(ByteReader(lambda: bytes(channel.recv(4096))), channel.sendall)
            channel.close()
        finally:
            transport.close()
            transport.join(_JOIN_TIMEOUT)

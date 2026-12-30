"""A CLI connection whose login fails is closed, not left open on the switch.

The connection used to be recorded only after the login, so the close that
follows a failed login had nothing to close.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from netgear_switch.protocols.cli.commands import cli_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.cli.console import ConsoleCliTransport
from netgear_switch.transport.cli.session import CliTransportError
from netgear_switch.transport.cli.ssh import SshCliTransport
from netgear_switch.transport.cli.telnet import TelnetCliTransport


class _Link:
    """A connection that opens, then drops as soon as the login starts."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        self.closed = False
        _opened.append(self)

    def _drop(self, *args: object, **kwargs: object) -> None:
        raise OSError("dropped")

    get_security_options = read_until = write = _drop

    def close(self) -> None:
        self.closed = True


_opened: list[_Link] = []


@pytest.mark.parametrize(
    ("transport", "module", "attribute"),
    [
        (SshCliTransport, "paramiko", "Transport"),
        (TelnetCliTransport, "telnetlib", "Telnet"),
        (ConsoleCliTransport, "serial", "Serial"),
    ],
)
def test_a_failed_login_closes_the_connection(
    monkeypatch: pytest.MonkeyPatch, transport, module: str, attribute: str
) -> None:
    _opened.clear()
    monkeypatch.setitem(sys.modules, module, SimpleNamespace(**{attribute: _Link}))
    session = transport("sw.example", "admin", "x", cli_spec(get_model("gsm7252ps")))
    with pytest.raises(CliTransportError, match="dropped"):
        session.connect()
    assert [link.closed for link in _opened] == [True]

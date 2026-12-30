# tests/cli/test_serve.py
"""``ngsw serve`` argument wiring and usage-error handling.

The happy-path serving loop (bind, print, SNMP-read, clean stop) is covered by
``tests/virtual/test_serve_daemon.py`` against ``serve_forever`` directly --
the same primitive ``_cmd_serve`` hands off to. ``_cmd_serve`` itself installs
SIGINT/SIGTERM handlers (only legal from the main thread), so its blocking path
can't run under a background test thread; here we pin down the parser and the
validation branches that return *before* any signal handler or socket bind.
"""

from __future__ import annotations

import io
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch.cli.context import EXIT_USAGE
from netgear_switch.cli.main import build_parser, main
from netgear_switch.virtual import server

if TYPE_CHECKING:
    from netgear_switch.virtual.server import VirtualSwitch


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def test_serve_requires_a_model() -> None:
    code, _out, err = _run(["serve"])
    assert code == EXIT_USAGE
    assert "one or more --model" in err


def test_serve_rejects_port_pin_with_multiple_models() -> None:
    code, _out, err = _run(
        ["serve", "--model", "gsm7252ps", "--model", "gsm7228ps", "--port", "16161"]
    )
    assert code == EXIT_USAGE
    assert "cannot be shared across multiple served models" in err


def test_serve_rejects_unknown_model() -> None:
    code, _out, err = _run(["serve", "--model", "no-such-switch"])
    assert code == EXIT_USAGE
    assert "no-such-switch" in err


def test_serve_parser_collects_repeated_models_and_all() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["serve", "--model", "gsm7252ps", "--model", "gs305ep", "--all"]
    )
    assert args.models == ["gsm7252ps", "gs305ep"]
    assert args.all is True
    assert args.serve_host == "127.0.0.1"
    assert args.serve_community == "public"
    assert args.http_password == "password"
    assert args.port == 0
    assert args.http_port == 0
    assert (args.ssh_port, args.telnet_port) == (0, 0)
    assert (args.cli_username, args.cli_password) == ("admin", None)
    assert args.serve_ssh is None
    assert parser.parse_args(["serve", "--all", "--ssh"]).serve_ssh is True
    assert parser.parse_args(["serve", "--all", "--no-ssh"]).serve_ssh is False
    assert args.func.__name__ == "_cmd_serve"


@pytest.mark.parametrize("option", ["--ssh-port", "--telnet-port"])
def test_serve_rejects_cli_port_pins_with_multiple_models(option: str) -> None:
    code, _out, err = _run(["serve", "--all", option, "16022"])
    assert code == EXIT_USAGE
    assert option in err


def _served(monkeypatch: pytest.MonkeyPatch, *argv: str) -> VirtualSwitch:
    """The one switch ``ngsw serve`` would have run."""
    given: list[VirtualSwitch] = []

    def record(switches: list[VirtualSwitch], **_kwargs: Any) -> int:
        given.extend(switches)
        return len(switches)

    monkeypatch.setattr(server, "serve_forever", record)
    code, _out, err = _run(["serve", "--model", "m4300-16x", *argv])
    assert (code, err) == (0, "")
    (sw,) = given
    return sw


def test_serve_passes_its_options_on(monkeypatch: pytest.MonkeyPatch) -> None:
    sw = _served(
        monkeypatch,
        *("--port", "16161", "--http-port", "18080"),
        *("--ssh-port", "16022", "--telnet-port", "16023"),
        *("--cli-username", "someone", "--cli-password", "secret"),
        *("--http-password", "web", "--community", "lab", "--host", "127.0.0.2"),
    )
    assert (sw.port, sw.http_port, sw.ssh_port, sw.telnet_port) == (
        *(16161, 18080),
        *(16022, 16023),
    )
    assert (sw.cli_username, sw.cli_password) == ("someone", "secret")
    assert (sw.http_password, sw.community, sw.host) == ("web", "lab", "127.0.0.2")


def test_serve_ssh_is_optional_unless_asked_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _served(monkeypatch)._ssh_wanted is None
    assert _served(monkeypatch, "--ssh")._ssh_wanted is True
    assert _served(monkeypatch, "--no-ssh")._ssh_wanted is False
    assert _served(monkeypatch, "--ssh-port", "16022")._ssh_wanted is True


def test_serve_rejects_an_ssh_port_without_ssh() -> None:
    code, _out, err = _run(
        ["serve", "--model", "m4300-16x", "--ssh-port", "16022", "--no-ssh"]
    )
    assert code == EXIT_USAGE
    assert "--no-ssh" in err

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

pytest.importorskip("mcp", reason="the [mcp] extra is required for the MCP server")

from netgear_switch.errors import (
    ConfigError,
    HttpError,
    UnsupportedCapabilityError,
)
from netgear_switch.mcp import server as mod
from netgear_switch.models import IpMode, MgmtIpConfig, VLANInfo
from netgear_switch.protocols.nsdp.protocol import (
    NSDPPacket,
    Op,
    Tag,
)
from netgear_switch.registry import Backend, get_model
from netgear_switch.sync_api import SyncSwitch

_READ_TOOLS = {
    "get_ports",
    "get_stats",
    "get_vlans",
    "get_pvids",
    "get_macs",
    "get_lldp",
    "get_sensors",
    "get_poe",
    "get_poe_budget",
    "get_mgmt_ip",
    "identify",
    "list_switches",
    "snapshot",
    "get_device",
}
_WRITE_TOOLS = {
    "set_pvid",
    "set_port_enabled",
    "set_poe",
    "set_vlan_membership",
    "create_vlan",
    "delete_vlan",
    "cycle_poe",
    "clear_poe_fault",
    "set_mgmt_ip",
}


def _tool_names(env: dict[str, str]) -> set[str]:
    srv = mod.build_server(env=env)
    return {t.name for t in asyncio.run(srv.list_tools())}


def test_writes_are_gated_off_by_default() -> None:
    names = _tool_names({})
    assert _READ_TOOLS.issubset(names)
    assert names.isdisjoint(_WRITE_TOOLS)  # no write tool registered


def test_writes_registered_when_opted_in() -> None:
    names = _tool_names({"NGSW_MCP_ALLOW_WRITES": "1"})
    assert _READ_TOOLS.issubset(names)
    assert _WRITE_TOOLS.issubset(names)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1", True),
        ("true", True),
        ("YES", True),
        ("on", True),
        ("0", False),
        ("", False),
        ("off", False),
        ("maybe", False),
    ],
)
def test_writes_enabled_parsing(value: str, expected: bool) -> None:
    assert mod.writes_enabled({"NGSW_MCP_ALLOW_WRITES": value}) is expected


def test_jsonable_serializes_models_tree() -> None:
    vlan = VLANInfo(
        vlan_id=90,
        name="iot",
        member_ports=frozenset({2, 1, 3}),
        tagged_ports=frozenset({1}),
        untagged_ports=frozenset({2, 3}),
    )
    out = mod._jsonable([vlan])
    assert out == [
        {
            "vlan_id": 90,
            "name": "iot",
            "member_ports": [1, 2, 3],  # frozenset -> sorted list
            "tagged_ports": [1],
            "untagged_ports": [2, 3],
        }
    ]
    mgmt = MgmtIpConfig(
        mode=IpMode.STATIC,
        address="10.1.5.25",
        netmask="255.255.255.0",
        gateway="10.1.5.1",
        base_mac="AA:BB:CC:DD:EE:FF",
    )
    assert mod._jsonable(mgmt)["mode"] == "static"  # enum -> value


def test_read_wraps_unsupported_capability() -> None:
    def boom():
        raise UnsupportedCapabilityError("no MAC table on a Plus switch")

    res = mod._read("get_macs", boom)
    assert res == {
        "unsupported": True,
        "op": "get_macs",
        "detail": "no MAC table on a Plus switch",
    }


def test_read_wraps_library_error() -> None:
    from netgear_switch.protocols.nsdp.client import NsdpError

    def boom():
        raise NsdpError("timed out")

    assert mod._read("get_ports", boom) == {"error": "timed out", "op": "get_ports"}


def test_resolve_requires_a_selector() -> None:
    with pytest.raises(ConfigError, match="either"):
        mod._resolve(
            switch=None,
            host=None,
            model=None,
            config=None,
            community=None,
            http_password=None,
            nsdp_interface=None,
            env={},
        )


def test_list_inventory_switches(tmp_path) -> None:
    inv = tmp_path / "inv.toml"
    inv.write_text(
        '[switches.core]\nmodel = "gsm7252ps"\nhost = "10.1.5.20"\n'
        '[switches.plus]\nmodel = "gs110emx"\nhost = "10.1.5.25"\n'
    )
    got = mod.list_inventory_switches(str(inv), {})
    assert {s["name"] for s in got} == {"core", "plus"}
    assert {"name": "plus", "model": "gs110emx", "host": "10.1.5.25"} in got


def test_list_inventory_requires_a_path() -> None:
    with pytest.raises(ConfigError, match="NGSW_INVENTORY"):
        mod.list_inventory_switches(None, {})


class _CannedNsdp:
    """Returns one canned READ_RESPONSE for a gs110emx (includes MODEL, which
    every per-op read requests -- see nsdp_read._with_model)."""

    def read(self, tags):
        pkt = NSDPPacket(
            op=Op.READ_RESPONSE,
            client_mac=b"\x00" * 6,
            server_mac=b"\xbc\xa5\x11\xb8\xec\xf1",
        )
        pkt.add_tlv(Tag.MODEL, b"GS110EMX")
        pkt.add_tlv(Tag.PORT_COUNT, b"\x0a")
        pkt.add_tlv(Tag.PORT_STATUS, b"\x01\x05\x01")  # port 1 gigabit
        pkt.add_tlv(Tag.PORT_STATUS, b"\x02\x00\x01")  # port 2 down
        pkt.add_tlv(Tag.IP_ADDRESS, b"\x0a\x01\x05\x19")  # 10.1.5.25
        pkt.add_tlv(Tag.NETMASK, b"\xff\xff\xff\x00")
        pkt.add_tlv(Tag.GATEWAY, b"\x0a\x01\x05\x01")
        pkt.add_tlv(Tag.DHCP_MODE, b"\x00")
        return pkt


def _call(srv, name, args) -> list:
    result = asyncio.run(srv.call_tool(name, args))
    # Newer FastMCP returns a (content, structured) tuple for typed-return
    # tools and a bare content list otherwise; normalise to the content list.
    # SDK 2 returns a CallToolResult.
    content = result[0] if isinstance(result, tuple) else result
    content = getattr(content, "content", content)
    texts = [c.text for c in content if getattr(c, "type", None) == "text"]
    return [json.loads(t) for t in texts]


def test_get_ports_end_to_end_against_a_mock(monkeypatch) -> None:
    """A read tool, driven through the real FastMCP machinery, returns the
    reader's data as JSON -- proving the server wraps the library faithfully."""

    def fake_resolve(_ns, *, env=None, prompt=None):
        return SyncSwitch(get_model("gs110emx"), "10.1.5.25", nsdp_client=_CannedNsdp())

    monkeypatch.setattr(mod, "resolve_switch", fake_resolve)
    srv = mod.build_server(env={})
    ports = _call(srv, "get_ports", {"host": "10.1.5.25", "model": "gs110emx"})
    by_port = {p["port"]: p for p in ports}
    assert by_port[1]["link_up"] is True
    assert by_port[1]["speed_mbps"] == 1000
    assert by_port[2]["link_up"] is False

    mgmt = _call(srv, "get_mgmt_ip", {"host": "10.1.5.25", "model": "gs110emx"})[0]
    assert mgmt["address"] == "10.1.5.25"
    assert mgmt["base_mac"] == "BC:A5:11:B8:EC:F1"


def test_unsupported_op_returns_structured_result(monkeypatch) -> None:
    """gs110emx has no MAC table over any backend -> the tool reports it
    honestly rather than fabricating an empty list."""

    def fake_resolve(_ns, *, env=None, prompt=None):
        return SyncSwitch(get_model("gs110emx"), "10.1.5.25", nsdp_client=_CannedNsdp())

    monkeypatch.setattr(mod, "resolve_switch", fake_resolve)
    srv = mod.build_server(env={})
    res = _call(srv, "get_macs", {"host": "10.1.5.25", "model": "gs110emx"})[0]
    assert res["unsupported"] is True
    assert res["op"] == "get_macs"


def test_write_tool_reaches_the_switch_when_enabled(monkeypatch) -> None:
    """With writes enabled, set_pvid drives the library write path; a Plus
    model with no reachable write backend surfaces that honestly, not silently."""
    calls: list[tuple] = []

    closed: list[bool] = []

    class _RecordingSwitch:
        def close(self) -> None:
            closed.append(True)

        # `backend` is RECORDED, not merely tolerated: the tool must thread the
        # caller's protocol choice through to the library. Dropping it would
        # silently run the op over the model's default backend, which is exactly
        # the quiet protocol substitution CLAUDE.md principle 1 forbids.
        def set_pvid(self, port, vlan, *, force, backend=None):
            calls.append((port, vlan, force, backend))

    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: _RecordingSwitch()
    )
    srv = mod.build_server(env={"NGSW_MCP_ALLOW_WRITES": "1"})
    res = _call(
        srv,
        "set_pvid",
        {
            "host": "10.1.5.25",
            "model": "gs110emx",
            "port": 3,
            "vlan": 90,
            "force": True,
        },
    )[0]
    assert res == {"ok": True, "op": "set_pvid"}
    # No backend named -> None, i.e. "use the model's documented default".
    assert calls == [(3, 90, True, None)]
    # The switch built for the call is closed when the call ends -- that is what
    # logs an HTTP-backed session out instead of leaving it on the switch.
    assert closed == [True]

    # An explicitly named backend must arrive as the Backend enum member.
    calls.clear()
    res = _call(
        srv,
        "set_pvid",
        {
            "host": "10.1.5.25",
            "model": "gs110emx",
            "port": 3,
            "vlan": 90,
            "force": True,
            "backend": "http",
        },
    )[0]
    assert res == {"ok": True, "op": "set_pvid"}
    assert calls == [(3, 90, True, Backend.HTTP)]

    # An unknown backend fails LOUDLY -- it propagates as a tool error naming the
    # bad value and the valid ones, rather than being ignored and quietly running
    # the op over the default backend.
    calls.clear()
    with pytest.raises(Exception, match="carrier-pigeon") as exc:
        _call(
            srv,
            "set_pvid",
            {
                "host": "10.1.5.25",
                "model": "gs110emx",
                "port": 3,
                "vlan": 90,
                "force": True,
                "backend": "carrier-pigeon",
            },
        )
    assert "snmp" in str(exc.value)  # lists what IS valid
    assert calls == []  # and the write never reached the switch


# Public SyncSwitch methods that deliberately get NO MCP tool: connection
# lifecycle and raw HTTP primitives, none of which are switch operations.
_NOT_MCP_EXPOSED = {
    "login",
    "get_page",
    "post_form",
    "close",
    "from_config",
    # Introspection, not an operation: "which backend would an op with this
    # argument run on?". Every real op instead takes an optional `backend`
    # argument (exposing THAT over MCP is a separate, open follow-up).
    "resolve_backend",
}
# SyncSwitch method -> MCP tool name, where the two differ.
_RENAMED = {"nsdp_device": "get_device"}


def test_every_switch_operation_has_an_mcp_tool() -> None:
    """Coverage guard: every read/write op on SyncSwitch must be reachable over
    MCP. Without this, adding an API method silently leaves MCP behind."""
    import inspect

    from netgear_switch.sync_api import SyncSwitch

    ops = {
        name
        for name, member in inspect.getmembers(SyncSwitch)
        if not name.startswith("_")
        and callable(member)
        and name not in _NOT_MCP_EXPOSED
    }
    tools = _tool_names({"NGSW_MCP_ALLOW_WRITES": "1"})
    missing = {op for op in ops if _RENAMED.get(op, op) not in tools}
    assert not missing, f"SyncSwitch ops with no MCP tool: {sorted(missing)}"


def test_new_write_tools_reach_the_switch(monkeypatch) -> None:
    """cycle_poe / clear_poe_fault / set_mgmt_ip drive the library write path."""
    calls: list[tuple] = []

    class _Recording:
        def close(self) -> None:
            pass

        # Each accepts `backend` because every write tool now threads the
        # caller's protocol choice through (see the set_pvid test for the
        # assertions on its value).
        def cycle_poe(self, port, *, force, backend=None):
            calls.append(("cycle_poe", port, force))

        def clear_poe_fault(self, port, *, force, backend=None):
            calls.append(("clear_poe_fault", port, force))

        def set_mgmt_ip(self, address, netmask, gateway, *, force, backend=None):
            calls.append(("set_mgmt_ip", address, netmask, gateway, force))

    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: _Recording()
    )
    srv = mod.build_server(env={"NGSW_MCP_ALLOW_WRITES": "1"})
    sel = {"host": "h", "model": "gs110emx", "force": True}
    assert _call(srv, "cycle_poe", {**sel, "port": 4})[0] == {
        "ok": True,
        "op": "cycle_poe",
    }
    assert _call(srv, "clear_poe_fault", {**sel, "port": 5})[0]["ok"] is True
    assert (
        _call(
            srv,
            "set_mgmt_ip",
            {
                **sel,
                "address": "10.1.5.9",
                "netmask": "255.255.255.0",
                "gateway": "10.1.5.1",
            },
        )[0]["ok"]
        is True
    )
    assert calls == [
        ("cycle_poe", 4, True),
        ("clear_poe_fault", 5, True),
        ("set_mgmt_ip", "10.1.5.9", "255.255.255.0", "10.1.5.1", True),
    ]


def test_upload_certificate_tool_reaches_the_switch(monkeypatch) -> None:
    """upload_certificate drives the library write path with the PEMs + force."""
    calls: list[tuple] = []

    class _Recording:
        def close(self) -> None:
            pass

        def upload_certificate(self, cert_pem, key_pem, *, force):
            calls.append((cert_pem, key_pem, force))

    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: _Recording()
    )
    srv = mod.build_server(env={"NGSW_MCP_ALLOW_WRITES": "1"})
    res = _call(
        srv,
        "upload_certificate",
        {
            "host": "h",
            "model": "gsm7228ps",
            "cert_pem": "CERT",
            "key_pem": "KEY",
            "force": True,
        },
    )[0]
    assert res == {"ok": True, "op": "upload_certificate"}
    assert calls == [("CERT", "KEY", True)]


def test_upload_certificate_tool_reports_not_implemented(monkeypatch) -> None:
    """A known-but-unimplemented mechanism (m4300 SCP) surfaces as
    ``not_implemented`` -- never ``unsupported`` (the hardware CAN do it) and
    never an uncaught stack trace."""

    class _M4300Like:
        def close(self) -> None:
            pass

        def upload_certificate(self, cert_pem, key_pem, *, force):
            raise NotImplementedError("uses SCP file-copy to the switch")

    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: _M4300Like()
    )
    srv = mod.build_server(env={"NGSW_MCP_ALLOW_WRITES": "1"})
    res = _call(
        srv,
        "upload_certificate",
        {
            "host": "h",
            "model": "m4300-24x",
            "cert_pem": "C",
            "key_pem": "K",
            "force": True,
        },
    )[0]
    assert res["not_implemented"] is True
    assert res["op"] == "upload_certificate"
    assert "unsupported" not in res


def test_set_vlan_membership_rejects_bad_mode(monkeypatch) -> None:
    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: object()
    )
    srv = mod.build_server(env={"NGSW_MCP_ALLOW_WRITES": "1"})
    res = _call(
        srv,
        "set_vlan_membership",
        {"host": "h", "model": "gs110emx", "vlan": 90, "port": 1, "mode": "bogus"},
    )[0]
    assert "invalid mode" in res["error"]


# ---------------------------------------------------------------------------
# Entry point: transport selection (ngsw-mcp --transport / $NGSW_MCP_TRANSPORT)
# ---------------------------------------------------------------------------
# A shared, socket-activated ngsw-mcp (systemd --user on ten64, 2026-08-22) needs
# the server on a local TCP port; a per-client stdio server stays the default.


class _FakeServer:
    def __init__(self, calls: dict[str, object]) -> None:
        self._calls = calls

    def run(self, transport: str = "stdio") -> None:
        self._calls["transport"] = transport


def _fake_build(calls: dict[str, object]):  # type: ignore[no-untyped-def]
    def build(env=None, *, host=None, port=None):  # type: ignore[no-untyped-def]
        calls["host"] = host
        calls["port"] = port
        return _FakeServer(calls)

    return build


def test_main_defaults_to_stdio(monkeypatch) -> None:
    calls: dict[str, object] = {}
    monkeypatch.setattr(mod, "build_server", _fake_build(calls))
    mod.main([], env={})
    assert calls == {"host": None, "port": None, "transport": "stdio"}


def test_main_streamable_http_flags_reach_the_server(monkeypatch) -> None:
    calls: dict[str, object] = {}
    monkeypatch.setattr(mod, "build_server", _fake_build(calls))
    mod.main(
        ["--transport", "streamable-http", "--host", "127.0.0.1", "--port", "8766"],
        env={},
    )
    assert calls == {
        "host": "127.0.0.1",
        "port": 8766,
        "transport": "streamable-http",
    }


def test_main_env_supplies_defaults_and_flags_win(monkeypatch) -> None:
    env = {
        "NGSW_MCP_TRANSPORT": "streamable-http",
        "NGSW_MCP_HOST": "127.0.0.1",
        "NGSW_MCP_PORT": "9000",
    }
    calls: dict[str, object] = {}
    monkeypatch.setattr(mod, "build_server", _fake_build(calls))
    mod.main([], env=env)
    assert calls == {"host": "127.0.0.1", "port": 9000, "transport": "streamable-http"}

    calls.clear()
    mod.main(["--port", "9001"], env=env)
    assert calls["port"] == 9001
    assert calls["transport"] == "streamable-http"


@pytest.mark.parametrize(
    ("argv", "env"),
    [
        (["--transport", "sse"], {}),
        ([], {"NGSW_MCP_TRANSPORT": "carrier-pigeon"}),
        (["--port", "not-a-port"], {}),
        ([], {"NGSW_MCP_PORT": "8765x"}),
    ],
)
def test_main_rejects_bad_transport_or_port(monkeypatch, argv, env) -> None:
    monkeypatch.setattr(mod, "build_server", _fake_build({}))
    with pytest.raises(SystemExit) as exc:
        mod.main(argv, env=env)
    assert exc.value.code != 0


_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
_START = [sys.executable, "-m", "netgear_switch.mcp.server"]


def test_the_real_process_answers_over_stdio() -> None:
    """The whole entry point, not the parts: an SDK the server cannot import
    ends here, whatever the in-process tests say."""
    got = subprocess.run(
        _START,
        input=json.dumps(_INITIALIZE) + "\n",
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    answer = json.loads(got.stdout.splitlines()[0])
    assert answer["result"]["serverInfo"]["name"] == "netgear-switch"


def test_the_real_process_listens_on_host_and_port() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {**os.environ, "NGSW_MCP_TRANSPORT": "streamable-http"}
    server = subprocess.Popen(
        [*_START, "--host", "127.0.0.1", "--port", str(port)], env=env
    )
    try:
        deadline = time.monotonic() + 60
        while True:
            assert server.poll() is None, "the server exited"
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            assert time.monotonic() < deadline, "nothing listens on the port"
            time.sleep(0.1)
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=json.dumps(_INITIALIZE).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
        )
        with urllib.request.urlopen(request, timeout=10) as answer:
            assert b'"netgear-switch"' in answer.read()
    finally:
        server.terminate()
        server.wait(timeout=30)


def _client_text(srv, name, args) -> str:  # type: ignore[no-untyped-def]
    """The text of a failed call, as a client reads it."""
    with pytest.raises(Exception) as exc:  # noqa: PT011 - ToolError, SDK-specific
        asyncio.run(srv.call_tool(name, args))
    assert type(exc.value).__name__ == "ToolError"
    return str(exc.value)


def test_the_client_is_told_which_switch_is_unknown(tmp_path) -> None:
    """SDK 2 hides the text of any exception but its own ToolError."""
    inv = tmp_path / "inv.toml"
    inv.write_text('[switches.core]\nmodel = "gsm7252ps"\nhost = "10.1.5.20"\n')
    srv = mod.build_server(env={"NGSW_INVENTORY": str(inv)})
    assert "nosuch" in _client_text(srv, "get_ports", {"switch": "nosuch"})
    assert "carrier-pigeon" in _client_text(
        srv, "get_ports", {"switch": "core", "backend": "carrier-pigeon"}
    )


def test_the_client_is_told_why_the_inventory_cannot_be_read(tmp_path) -> None:
    srv = mod.build_server(env={})
    args = {"switch": "core", "config": str(tmp_path / "none.toml")}
    assert "none.toml" in _client_text(srv, "get_ports", args)
    broken = tmp_path / "broken.toml"
    broken.write_text('[switches.core.snmp]\ncommunity = "SECRETCOMM\n')
    text = _client_text(srv, "get_ports", {"switch": "core", "config": str(broken)})
    assert "not valid TOML" in text
    assert "SECRETCOMM" not in text


def test_an_error_text_never_holds_a_credential(tmp_path) -> None:
    inv = tmp_path / "inv.toml"
    inv.write_text(
        '[switches.core]\nmodel = "nosuchmodel"\nhost = "10.1.5.20"\n'
        '[switches.core.snmp]\ncommunity = "SECRETCOMM"\n'
        'write_community = "SECRETWRITE"\n'
        '[switches.plus]\nmodel = "gs110emx"\nhost = "10.1.5.25"\n'
        '[switches.plus.snmp]\ncommunity = "SECRETCOMM"\n'
    )
    srv = mod.build_server(env={"NGSW_INVENTORY": str(inv)})
    texts = [
        _client_text(srv, "get_ports", {"switch": "core"}),
        _client_text(srv, "get_ports", {"switch": "plus", "backend": "x"}),
    ]
    assert "nosuchmodel" in texts[0]
    assert not [t for t in texts if "SECRET" in t]


def test_get_device_returns_the_nsdp_record(monkeypatch) -> None:
    def fake_resolve(_ns, *, env=None, prompt=None):  # type: ignore[no-untyped-def]
        return SyncSwitch(get_model("gs110emx"), "10.1.5.25", nsdp_client=_CannedNsdp())

    monkeypatch.setattr(mod, "resolve_switch", fake_resolve)
    srv = mod.build_server(env={})
    record = _call(srv, "get_device", {"switch": "plus"})[0]
    assert record["model"] == "GS110EMX"
    assert record["port_count"] == 10


def test_get_device_is_unsupported_without_nsdp(tmp_path) -> None:
    inv = tmp_path / "inv.toml"
    inv.write_text('[switches.core]\nmodel = "gsm7252ps"\nhost = "10.1.5.20"\n')
    srv = mod.build_server(env={"NGSW_INVENTORY": str(inv)})
    res = _call(srv, "get_device", {"switch": "core"})[0]
    assert res["unsupported"] is True
    assert res["op"] == "get_device"


def test_identify_takes_an_inventory_name(monkeypatch) -> None:
    asked: list[str | None] = []

    class _Switch:
        def identify(self):  # type: ignore[no-untyped-def]
            return {"key": "gsm7252ps"}

        def close(self) -> None:
            """The server closes every switch it built."""

    def fake_resolve(ns, *, env=None, prompt=None):  # type: ignore[no-untyped-def]
        asked.append(ns.switch)
        return _Switch()

    monkeypatch.setattr(mod, "resolve_switch", fake_resolve)
    srv = mod.build_server(env={})
    assert _call(srv, "identify", {"switch": "core"})[0] == {"key": "gsm7252ps"}
    assert asked == ["core"]


def test_each_tool_call_closes_the_switch_it_built(monkeypatch) -> None:
    """Every tool call resolves a fresh switch. Left unclosed, an HTTP-backed
    one stays logged in on the device; a GS110EMX refuses further logins with
    "Maximum number of sessions reached... Try After Some Time" once a few have
    piled up (measured 2026-10-14 on 10.1.5.25, firmware 1.0.2.8) -- which is
    how this long-lived server locked the web UI out for everyone."""
    events: list[str] = []

    class _Switch:
        def __init__(self, tag: str) -> None:
            self.tag = tag

        def get_ports(self, *, backend=None):
            events.append(f"read {self.tag}")
            return []

        def get_vlans(self, *, backend=None):
            events.append(f"read {self.tag}")
            raise UnsupportedCapabilityError("nope")

        def get_pvids(self, *, backend=None):
            events.append(f"read {self.tag}")
            raise HttpError("the switch said no")

        def close(self) -> None:
            events.append(f"close {self.tag}")

    built = iter("abc")
    monkeypatch.setattr(
        mod,
        "resolve_switch",
        lambda _ns, *, env=None, prompt=None: _Switch(next(built)),
    )
    srv = mod.build_server(env={})
    args = {"host": "10.1.5.25", "model": "gs110emx"}
    _call(srv, "get_ports", args)
    assert _call(srv, "get_vlans", args)[0]["unsupported"] is True
    assert _call(srv, "get_pvids", args)[0]["error"] == "the switch said no"
    # Closed after a success, after an unsupported op, and after an error.
    assert events == [
        "read a",
        "close a",
        "read b",
        "close b",
        "read c",
        "close c",
    ]


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("get_ports", {}),
        ("get_event_log", {}),
        ("set_pvid", {"port": 3, "vlan": 90, "force": True}),
    ],
)
def test_a_bad_backend_still_closes_the_switch(monkeypatch, tool, args) -> None:
    """The switch is built before ``backend`` is checked, so the check failing
    must not skip the close."""
    closed: list[bool] = []

    class _Switch:
        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: _Switch()
    )
    srv = mod.build_server(env={"NGSW_MCP_ALLOW_WRITES": "1"})
    args = {"host": "h", "model": "gsm7252ps", "backend": "carrier-pigeon", **args}
    with pytest.raises(Exception, match="unknown backend 'carrier-pigeon'"):
        _call(srv, tool, args)
    assert closed == [True]

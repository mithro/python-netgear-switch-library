"""MCP server over the python-netgear-switch-library read/write API.

Every tool resolves its target switch through the SAME path the ``ngsw`` CLI
uses (``cli.resolve.resolve_switch``): either a named switch in a TOML
inventory (``switch=`` + ``config=``/``$NGSW_INVENTORY``) or an ad-hoc
``host=`` + ``model=`` pair, with credentials layered from args/env/inventory.
Results are the library's own ``models`` dataclasses, serialized to plain JSON.

Honesty carries through unchanged: an op a given model's backends genuinely do
not expose returns a structured ``{"unsupported": true, ...}`` result (from the
reader's ``UnsupportedCapabilityError``), never fabricated data.

Writes are gated: the write tools are only registered when
``NGSW_MCP_ALLOW_WRITES`` is truthy, because an MCP tool call is
model-initiated and reconfiguring a live switch is destructive. Even then each
disruptive op requires the caller to pass ``force=true`` (the same rail the CLI
and library enforce).
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import functools
import os
import threading
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..capabilities import require_supported
from ..cli.resolve import resolve_switch
from ..errors import (
    ConfigError,
    NetgearSwitchError,
    UnsupportedCapabilityError,
)
from ..models import PortSpeed, VlanMode
from ..registry import Backend

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ..sync_api import SyncSwitch

_WRITE_ENV = "NGSW_MCP_ALLOW_WRITES"
_INVENTORY_ENV = "NGSW_INVENTORY"

# Appended to every tool description so a caller can see the choice exists.
_BACKEND_DOC = (
    " Optional 'backend' pins the protocol used: snmp|nsdp|http|ssh|telnet|"
    "console. Omit it to use the model's default backend. The chosen backend "
    "either serves the operation or the call fails -- it is NEVER quietly run "
    "over a different protocol."
)


def _as_backend(name: str | None) -> Backend | None:
    """A tool's ``backend`` string -> ``Backend``, or None for the default.

    Rejects an unknown name loudly rather than silently ignoring it and running
    the op over whatever the default happens to be (principle 1: never let a
    caller believe they pinned a protocol when they did not).
    """
    if name is None:
        return None
    try:
        return Backend[name.upper()]
    except KeyError:
        valid = ", ".join(b.value for b in Backend)
        msg = f"unknown backend {name!r}; expected one of: {valid}"
        raise ConfigError(msg) from None


def writes_enabled(env: dict[str, str] | None = None) -> bool:
    """True iff writes are opted in via ``$NGSW_MCP_ALLOW_WRITES``."""
    env = env if env is not None else dict(os.environ)
    return env.get(_WRITE_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _jsonable(obj: Any) -> Any:
    """Recursively convert a models dataclass tree into plain JSON types."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {
            f.name: _jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)
        }
    if isinstance(obj, enum.Enum):
        return obj.value
    if isinstance(obj, (set, frozenset)):
        return sorted(_jsonable(v) for v in obj)
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, bytes):
        return obj.hex()
    return obj


def _no_prompt(_text: str) -> str:
    """Credential prompt for a non-interactive server: never blocks.

    Returns an empty string, which ``resolve_switch`` treats as "unresolved" --
    so a switch genuinely missing a required credential raises the library's
    lazy ``CredentialError`` at read time (surfaced as a tool error) rather
    than hanging the server on stdin.
    """
    return ""


def _resolve(
    *,
    switch: str | None,
    host: str | None,
    model: str | None,
    config: str | None,
    community: str | None,
    http_password: str | None,
    nsdp_interface: str | None,
    env: dict[str, str],
) -> SyncSwitch:
    """Build a ``SyncSwitch`` from a tool's selector args (inventory or ad-hoc)."""
    if switch is None and (host is None or model is None):
        raise ConfigError(
            "specify either `switch` (an inventory name, with `config` or "
            "$NGSW_INVENTORY) or both `host` and `model`"
        )
    ns = argparse.Namespace(
        config=config or env.get(_INVENTORY_ENV),
        switch=switch,
        host=host,
        model=model,
        community=community,
        write_community=None,
        nsdp_interface=nsdp_interface,
        http_password=http_password,
    )
    return resolve_switch(ns, env=env, prompt=_no_prompt)


# Switches built for the tool call running on this thread. Every tool resolves
# a FRESH ``SyncSwitch``; the wrapper around every tool (see ``_sdk_server``)
# closes it when the call ends, however it ends -- a bad ``backend`` raises
# before the op even starts. Unclosed, each HTTP-backed call left a logged-in
# web session (and each CLI-backed one an SSH or telnet login) behind on the
# switch -- and a GS110EMX answers "Maximum number of sessions reached... Try
# After Some Time" once a handful have piled up (measured 2026-10-14, 10.1.5.25,
# firmware 1.0.2.8), locking out this long-lived server and the web UI alike.
_OPEN = threading.local()


def _track(sw: SyncSwitch) -> SyncSwitch:
    """Remember ``sw`` so the tool call that built it closes it when done."""
    opened: list[SyncSwitch] = getattr(_OPEN, "switches", [])
    opened.append(sw)
    _OPEN.switches = opened
    return sw


def _close_tracked() -> None:
    """Close every switch this thread's tool call built, ending the web-UI and
    CLI sessions it opened. ``SyncSwitch.close`` logs a failure and never
    raises."""
    opened: list[SyncSwitch] = getattr(_OPEN, "switches", [])
    _OPEN.switches = []
    for sw in opened:
        sw.close()


def _read(op_name: str, run):  # type: ignore[no-untyped-def]
    """Run a read op, converting library errors into a structured result.

    UnsupportedCapabilityError -> ``{"unsupported": true, ...}`` (an honest
    "this model's backends don't expose that", not an empty fabricated result);
    other library errors -> ``{"error": ...}`` so the MCP client sees a clean
    message instead of a stack trace.
    """
    try:
        return _jsonable(run())
    except UnsupportedCapabilityError as exc:
        return {"unsupported": True, "op": op_name, "detail": str(exc)}
    except NetgearSwitchError as exc:
        return {"error": str(exc), "op": op_name}


def list_inventory_switches(
    config: str | None, env: dict[str, str]
) -> list[dict[str, Any]]:
    """The named switches in the TOML inventory (``[switches.<name>]``)."""
    path_str = config or env.get(_INVENTORY_ENV)
    if not path_str:
        raise ConfigError("no inventory: pass `config` or set $NGSW_INVENTORY")
    path = Path(path_str)
    if not path.is_file():
        raise ConfigError(f"inventory file not found: {path}")
    data = tomllib.loads(path.read_text())
    switches = data.get("switches", {})
    return [
        {"name": name, "model": spec.get("model"), "host": spec.get("host")}
        for name, spec in switches.items()
    ]


def _sdk_server(  # type: ignore[no-untyped-def]
    name: str, host: str | None, port: int | None
):
    """The MCP SDK's server object, on either major version of the SDK.

    SDK 2 renamed ``FastMCP`` to ``MCPServer`` and takes the bind address in
    ``run()``; SDK 1 takes it in the constructor. Both are in use: PyPI and
    Debian sid serve 2, existing installs have 1.

    On both, an error the caller can correct (a library error such as an unknown
    switch or a bad ``backend``; an inventory that cannot be read or parsed) is
    re-raised as the SDK's ``ToolError``: SDK 2 shows the client only the text of
    a ``ToolError`` and replaces any other exception's text with "Error executing
    tool <name>", which would hide what to correct.
    """
    bind: dict[str, Any] = {}
    if host is not None:
        bind["host"] = host
    if port is not None:
        bind["port"] = port
    try:
        from mcp.server.mcpserver import MCPServer as SdkServer
        from mcp.server.mcpserver.exceptions import ToolError

        in_constructor: dict[str, Any] = {}
        in_run = bind
    except ModuleNotFoundError:
        from mcp.server.fastmcp import FastMCP as SdkServer
        from mcp.server.fastmcp.exceptions import ToolError

        in_constructor = bind
        in_run = {}

    class Server(SdkServer):  # type: ignore[misc]
        def tool(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            register = super().tool(*args, **kwargs)

            def decorate(fn):  # type: ignore[no-untyped-def]
                @functools.wraps(fn)
                def call(*a, **kw):  # type: ignore[no-untyped-def]
                    try:
                        return fn(*a, **kw)
                    except (NetgearSwitchError, OSError) as exc:
                        raise ToolError(str(exc)) from exc
                    except tomllib.TOMLDecodeError as exc:
                        raise ToolError(
                            f"the inventory is not valid TOML: {exc}"
                        ) from exc
                    finally:
                        _close_tracked()

                register(call)
                return fn

            return decorate

        def run(self, transport: str = "stdio") -> None:
            options = in_run if transport == "streamable-http" else {}
            super().run(transport, **options)

    return Server(name, **in_constructor)


def build_server(  # type: ignore[no-untyped-def]
    env: dict[str, str] | None = None,
    *,
    host: str | None = None,
    port: int | None = None,
):
    """Construct the MCP server. Write tools are registered only when
    ``$NGSW_MCP_ALLOW_WRITES`` is set (see module docstring).

    ``host``/``port`` are the bind address for the HTTP transport (see
    :func:`main`); they are passed to the SDK only when given, so the stdio
    default is untouched.
    """
    env = env if env is not None else dict(os.environ)
    mcp = _sdk_server("netgear-switch", host, port)

    def resolver(
        switch: str | None,
        host: str | None,
        model: str | None,
        config: str | None,
        community: str | None,
        http_password: str | None,
        nsdp_interface: str | None,
    ) -> SyncSwitch:
        return _track(
            _resolve(
                switch=switch,
                host=host,
                model=model,
                config=config,
                community=community,
                http_password=http_password,
                nsdp_interface=nsdp_interface,
                env=env,
            )
        )

    @mcp.tool()
    def list_switches(config: str | None = None) -> list[dict[str, Any]]:
        """List the named switches in the TOML inventory."""
        return list_inventory_switches(config, env)

    @mcp.tool()
    def identify(
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        switch: str | None = None,
    ) -> dict[str, Any]:
        """Detect a switch's model over SNMP (sysDescr matching)."""
        sw = resolver(switch, host, model, config, community, None, None)
        return _read("identify", sw.identify)

    # --- read tools: one per op --------------------------------------------
    def _register_read(name: str, method: str, doc: str) -> None:
        @mcp.tool(name=name, description=doc + _BACKEND_DOC)
        def _tool(  # type: ignore[no-untyped-def]
            switch: str | None = None,
            host: str | None = None,
            model: str | None = None,
            config: str | None = None,
            community: str | None = None,
            http_password: str | None = None,
            nsdp_interface: str | None = None,
            backend: str | None = None,
        ):
            sw = resolver(
                switch,
                host,
                model,
                config,
                community,
                http_password,
                nsdp_interface,
            )
            chosen = _as_backend(backend)
            return _read(name, lambda: getattr(sw, method)(backend=chosen))

    _register_read("get_ports", "get_ports", "Per-port link status and speed.")
    _register_read("get_stats", "get_stats", "Per-port byte/packet counters.")
    _register_read("get_vlans", "get_vlans", "VLANs with member/tagged/untagged ports.")
    _register_read("get_pvids", "get_pvids", "Per-port PVID (native VLAN).")
    _register_read("get_macs", "get_macs", "The MAC/FDB table (SNMP models).")
    _register_read("get_lldp", "get_lldp", "LLDP neighbours (SNMP models).")
    _register_read("get_sensors", "get_sensors", "Fan/temperature/PSU sensors.")
    _register_read(
        "get_poe",
        "get_poe",
        "Per-port PoE status, delivered power, and configuration (mode, priority, "
        "limit, detection, class) where this backend carries it.",
    )
    _register_read(
        "get_poe_budget",
        "get_poe_budget",
        "How much PoE power the switch can supply (nominal_mw) and is supplying "
        "(consumed_mw), its power supply status and its alarm threshold in percent, "
        "per PSE group. Where a backend cannot read it yet, the answer says what is "
        "missing. nominal_mw is null where the switch does not say. When "
        "power_unit_confirmed is false (the GS728TPP), the unit of both powers is "
        "inferred, not measured: say so when you report them.",
    )
    _register_read("get_mgmt_ip", "get_mgmt_ip", "Management IP config and base MAC.")
    _register_read("get_hostname", "get_hostname", "The switch's configured host name.")
    _register_read(
        "get_users",
        "get_users",
        "Local login accounts and their access level. The access mode is the "
        "firmware's own wording, which differs between images, with a "
        "normalised 'privileged' flag beside it.",
    )
    _register_read(
        "get_services",
        "get_services",
        "Which management services (http/https/telnet/ssh) are enabled, and on "
        "which port where the firmware reports one.",
    )
    _register_read(
        "get_syslog",
        "get_syslog",
        "Remote-logging configuration: whether it is on, the local source port, "
        "and the configured collectors.",
    )
    _register_read(
        "snapshot",
        "snapshot",
        "Every read op at once (ports, stats, VLANs, PVIDs, mgmt-IP, PoE, LLDP, "
        "sensors), each routed to the first backend that serves it. Fields no "
        "backend can serve come back empty rather than failing the whole call.",
    )

    # By hand, not _register_read: the tool selects (``port``) and trims
    # (``limit``) what the library returns, and says which port by NUMBER while
    # the switch's messages name it by interface name.
    @mcp.tool(
        name="get_event_log",
        description=(
            "The switch's own event log: link up/down, PoE power and "
            "spanning-tree events from the last 256 it keeps, newest first "
            "(same-second events too). Served over SNMP for the GSM7252PS and "
            "S3300 only; other models say so. Not the remote-logging "
            "configuration (see get_syslog). 'port' (a port number) keeps only "
            "events whose message names that port; 'limit' (default 50) then "
            "keeps the newest that many of those. 'total' counts every event "
            "the switch has logged since it started, read before the table, "
            "NOT the selection returned. Events the switch logged during the "
            "read overwrite rows, and those are left out rather than guessed. "
            "Each event has the message, the switch's own time text (its zone "
            "is not stated) and age_seconds, which is null unless the switch "
            "has no clock set. The read takes about 5 s, with port up to 20 s."
            + _BACKEND_DOC
        ),
    )
    def get_event_log(
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
        port: int | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)

        def run():  # type: ignore[no-untyped-def]
            if limit < 1:
                raise ConfigError(f"limit must be at least 1, not {limit}")
            # A backend that cannot serve the log is refused before the port is
            # looked up, which would ask that backend for a credential.
            require_supported(sw.model, sw.resolve_backend(chosen), "get_event_log")
            # Name the port first, so a port the switch lacks fails before the
            # slow event-table walk. Same backend as the read itself.
            name = (
                None if port is None else sw._event_log_port_name(port, backend=chosen)
            )
            log = sw.get_event_log(backend=chosen)
            if name is not None:
                log = log.for_port(name)
            return log.newest(limit)

        return _read("get_event_log", run)

    # By hand, not _register_read: NSDP is the only backend that can serve it, so
    # nsdp_device() takes no `backend` and the tool offers none.
    @mcp.tool()
    def get_device(
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
    ) -> dict[str, Any]:
        """The complete raw NSDP device record (model, MAC, firmware, DHCP mode,
        serial, per-port status/statistics, VLAN membership, PVIDs, QoS,
        mirroring, IGMP snooping). NSDP-capable models only."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        return _read("get_device", sw.nsdp_device)

    if writes_enabled(env):
        _register_write_tools(mcp, resolver)

    return mcp


def _write(op_name: str, run):  # type: ignore[no-untyped-def]
    try:
        run()
        return {"ok": True, "op": op_name}
    except UnsupportedCapabilityError as exc:
        return {"unsupported": True, "op": op_name, "detail": str(exc)}
    except NotImplementedError as exc:
        # A mechanism the hardware HAS but this library hasn't wired yet (e.g.
        # upload_certificate on m4300/gs728tpp). Reported distinctly from
        # "unsupported" so a client is not told the switch cannot do it.
        return {"not_implemented": True, "op": op_name, "detail": str(exc)}
    except NetgearSwitchError as exc:
        return {"error": str(exc), "op": op_name}


def _register_write_tools(mcp, resolver) -> None:  # type: ignore[no-untyped-def]
    """Register the WRITE tools (only reached when writes are enabled).

    Each disruptive op still requires ``force=true`` -- the same guard rail the
    library enforces -- so a model cannot, say, change a PVID on a
    member-guarded port without explicitly asking.
    """

    @mcp.tool()
    def set_pvid(
        port: int,
        vlan: int,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Set a port's PVID (native VLAN). Disruptive: needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_pvid",
            lambda: sw.set_pvid(port, vlan, force=force, backend=chosen),
        )

    @mcp.tool()
    def set_port_description(
        port: int,
        description: str,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Set a port's description. Pass an empty string to clear it."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_port_description",
            lambda: sw.set_port_description(
                port, description, force=force, backend=chosen
            ),
        )

    @mcp.tool()
    def set_port_speed(
        port: int,
        rate: str,
        duplex: str = "full",
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Force a port's speed/duplex, or restore auto-negotiation.

        ``rate`` is "auto", or a forced rate spelled as the switch spells it
        ("100", "10G"). 1000 cannot be FORCED -- 1000BASE-T requires
        auto-negotiation and the firmware's grammar omits it. Disruptive:
        applying either setting bounces the link.
        """
        if rate.strip().lower() == "auto":
            speed = PortSpeed.auto()
        else:
            token = rate.strip().upper()
            try:
                mbps = int(token[:-1]) * 1000 if token.endswith("G") else int(token)
            except ValueError:
                return {
                    "ok": False,
                    "error": f"not a port rate: {rate!r} (try 'auto', '100', '10G')",
                }
            speed = PortSpeed.forced(mbps, full_duplex=duplex == "full")
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_port_speed",
            lambda: sw.set_port_speed(port, speed, force=force, backend=chosen),
        )

    @mcp.tool()
    def add_syslog_collector(
        host_address: str,
        port: int = 514,
        severity: int = 6,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Add a remote syslog collector (FASTPATH CLI only).

        ``host_address`` is where logs are SENT; ``host`` stays the switch
        selector. ``severity`` is the standard syslog number, 0 emergency to
        7 debug, and the switch forwards messages at or above it.
        """
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "add_syslog_collector",
            lambda: sw.add_syslog_collector(
                host_address,
                port=port,
                severity=severity,
                force=force,
                backend=chosen,
            ),
        )

    @mcp.tool()
    def remove_syslog_collector(
        host_address: str,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Remove a remote syslog collector (FASTPATH CLI only)."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "remove_syslog_collector",
            lambda: sw.remove_syslog_collector(
                host_address, force=force, backend=chosen
            ),
        )

    @mcp.tool()
    def set_flow_control(
        port: int,
        enabled: bool,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Turn IEEE 802.3x flow control on or off for a port.

        Served over the FASTPATH CLI only. Disruptive: pause frames change how
        the link behaves under congestion.
        """
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_flow_control",
            lambda: sw.set_flow_control(port, enabled, force=force, backend=chosen),
        )

    @mcp.tool()
    def set_hostname(
        name: str,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Set the switch's host name. Reversible by writing the old name back."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_hostname", lambda: sw.set_hostname(name, force=force, backend=chosen)
        )

    @mcp.tool()
    def set_syslog_enabled(
        enabled: bool,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Turn remote logging on or off. Does not change the collector list."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_syslog_enabled",
            lambda: sw.set_syslog_enabled(enabled, force=force, backend=chosen),
        )

    @mcp.tool()
    def set_port_enabled(
        port: int,
        enabled: bool,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Administratively enable/disable a port. Disruptive: needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_port_enabled",
            lambda: sw.set_port_enabled(port, enabled, force=force, backend=chosen),
        )

    @mcp.tool()
    def set_poe(
        port: int,
        on: bool,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Turn a port's PoE on/off. Disruptive: needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_poe",
            lambda: sw.set_poe(port, on, force=force, backend=chosen),
        )

    @mcp.tool()
    def set_vlan_membership(
        vlan: int,
        port: int,
        mode: str,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Set a port's membership in a VLAN (mode: tagged|untagged|excluded).
        Disruptive: needs force=true."""
        try:
            vlan_mode = VlanMode(mode)
        except ValueError:
            return {
                "error": f"invalid mode {mode!r}: use tagged|untagged|excluded",
                "op": "set_vlan_membership",
            }
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_vlan_membership",
            lambda: sw.set_vlan_membership(
                vlan, port, vlan_mode, force=force, backend=chosen
            ),
        )

    @mcp.tool()
    def create_vlan(
        vlan: int,
        name: str,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Create a VLAN. Disruptive: needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "create_vlan",
            lambda: sw.create_vlan(vlan, name, force=force, backend=chosen),
        )

    @mcp.tool()
    def delete_vlan(
        vlan: int,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Delete a VLAN. Disruptive: needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "delete_vlan",
            lambda: sw.delete_vlan(vlan, force=force, backend=chosen),
        )

    @mcp.tool()
    def cycle_poe(
        port: int,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Power-cycle a port's PoE (off, wait, on) -- reboots the attached
        powered device. Disruptive: needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "cycle_poe",
            lambda: sw.cycle_poe(port, force=force, backend=chosen),
        )

    @mcp.tool()
    def clear_poe_fault(
        port: int,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Clear a port's latched PoE fault by cycling its power.
        Disruptive: needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "clear_poe_fault",
            lambda: sw.clear_poe_fault(port, force=force, backend=chosen),
        )

    @mcp.tool()
    def set_mgmt_ip(
        address: str,
        netmask: str,
        gateway: str,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
        backend: str | None = None,
    ) -> dict[str, Any]:
        """Set the switch's static management IP, netmask and gateway.
        HIGHLY disruptive -- changing this can make the switch unreachable at
        its current address. Needs force=true."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        chosen = _as_backend(backend)
        return _write(
            "set_mgmt_ip",
            lambda: sw.set_mgmt_ip(
                address, netmask, gateway, force=force, backend=chosen
            ),
        )

    @mcp.tool()
    def upload_certificate(
        cert_pem: str,
        key_pem: str,
        force: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
    ) -> dict[str, Any]:
        """Upload an HTTPS SSL server certificate + private key (both PEM text)
        to the switch. Implemented for gsm7228ps/S3300; a model whose mechanism
        is known but not yet implemented reports that honestly. HIGHLY
        disruptive -- replaces the running certificate. Needs force=true.

        Deliberately takes NO 'backend' parameter: this op is the web UI's
        certificate upload specifically, and upload_certificate_scp is the
        separate CLI/SCP mechanism. Offering a backend knob here would be a knob
        that does nothing, which is exactly the kind of quiet lie principle 1
        forbids -- the two mechanisms are two named tools instead."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        return _write(
            "upload_certificate",
            lambda: sw.upload_certificate(cert_pem, key_pem, force=force),
        )

    @mcp.tool()
    def upload_certificate_scp(
        scp_source: str,
        scp_password: str,
        remote_dir: str,
        chain: bool = False,
        switch: str | None = None,
        host: str | None = None,
        model: str | None = None,
        config: str | None = None,
        community: str | None = None,
        http_password: str | None = None,
        nsdp_interface: str | None = None,
    ) -> dict[str, Any]:
        """Deploy an HTTPS SSL certificate over SCP to a FASTPATH switch
        (M4300/GSM7252PS): the switch pulls the PEM the CALLER has already staged
        on ``scp_source`` (``user@host[:port]``) under ``remote_dir``. Only these
        FASTPATH models; every other model reports unsupported. HIGHLY disruptive
        -- replaces the running certificate (toggles the secure web server).

        Takes NO 'backend' parameter: this IS the CLI/SCP mechanism, the sibling
        of the web UI's upload_certificate. See that tool's note."""
        sw = resolver(
            switch, host, model, config, community, http_password, nsdp_interface
        )
        return _write(
            "upload_certificate_scp",
            lambda: sw.upload_certificate_scp(
                scp_source=scp_source,
                scp_password=scp_password,
                remote_dir=remote_dir,
                chain=chain,
            ),
        )


_TRANSPORTS = ("stdio", "streamable-http")
_TRANSPORT_ENV = "NGSW_MCP_TRANSPORT"
_HOST_ENV = "NGSW_MCP_HOST"
_PORT_ENV = "NGSW_MCP_PORT"


def _parse_args(
    argv: Sequence[str] | None, env: Mapping[str, str]
) -> argparse.Namespace:
    """``ngsw-mcp`` options. Flag > ``$NGSW_MCP_*`` environment > default.

    The environment tier exists for service managers: a systemd unit sets
    ``Environment=NGSW_MCP_TRANSPORT=streamable-http`` once and the ExecStart
    stays a bare ``ngsw-mcp``. Defaults are strings so argparse applies the
    same ``choices``/``type`` validation to an env value as to a flag -- a
    bad ``$NGSW_MCP_PORT`` is rejected up front, not at bind time.
    """
    ap = argparse.ArgumentParser(
        prog="ngsw-mcp",
        description=(
            "MCP server over the python-netgear-switch-library read/write API. "
            "stdio (default) serves one client on stdin/stdout; streamable-http "
            "listens on --host:--port for any number of clients."
        ),
    )
    ap.add_argument(
        "--transport",
        choices=_TRANSPORTS,
        default=env.get(_TRANSPORT_ENV, "stdio"),
        help=f"MCP transport (default: ${_TRANSPORT_ENV} or stdio)",
    )
    ap.add_argument(
        "--host",
        default=env.get(_HOST_ENV),
        help=f"bind address for streamable-http (default: ${_HOST_ENV}, "
        "else 127.0.0.1)",
    )
    ap.add_argument(
        "--port",
        type=int,
        default=env.get(_PORT_ENV),
        help=f"TCP port for streamable-http (default: ${_PORT_ENV}, else 8000)",
    )
    args = ap.parse_args(argv)
    # argparse validates `choices` only for values given on the command line,
    # not for a default -- so an env-supplied transport is checked by hand.
    if args.transport not in _TRANSPORTS:
        ap.error(
            f"argument --transport (from ${_TRANSPORT_ENV}): invalid choice: "
            f"{args.transport!r} (choose from {', '.join(_TRANSPORTS)})"
        )
    return args


def main(
    argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None
) -> None:
    """Entry point (``ngsw-mcp``): build the server and run it over the chosen
    transport -- stdio by default, or streamable-http on ``--host``/``--port``
    for a shared, long-lived server (e.g. systemd socket activation)."""
    env = env if env is not None else dict(os.environ)
    args = _parse_args(argv, env)
    server = build_server(dict(env), host=args.host, port=args.port)
    server.run(transport=args.transport)


if __name__ == "__main__":
    main()

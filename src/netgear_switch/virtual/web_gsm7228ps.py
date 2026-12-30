"""S3300-52X-PoE+ (gsm7228ps) "XE FASTPATH" page renderers from state.

The S3300 Smart-Managed-Pro web UI shares the sibling gsm7252ps Cheetah XE
cell grid for ports/stats/VLANs/PoE/LLDP, so those pages are rendered by
the exact gsm7252ps renderers (see ``web_gsm7252ps``) -- the reader keys off
the ifindex/port columns, which are identical. Only these pages differ and are
rendered here, matching the real captures in
``tests/fixtures/http/gsm7228ps_*.html`` and the S3300-specific parsers:

- ``basicAddressTable.html`` -- the MAC/FDB columns are SHIFTED (VLAN in
  v_1_2_2, not v_1_2_1) and the port ifName is HTML-entity-escaped in the
  Smart firmware's ``1/gN``/``1/xgN`` form (``&#x2F;`` = ``/``); the switch's
  own base MAC is learned on the CPU interface, rendered ``c1`` / status
  "Management", which ``parse_s3300_macs`` skips as non-physical (SNMP reports
  that same base MAC on the CPU ifIndex).
- ``portPvidConfiguration.html`` -- has the port's VLAN lists, which the gsm7252ps
  page has not, and no Current PVID.
- ``sysInfo.html`` -- exposes only the ``Base MAC Address`` (no IPv4 mgmt
  address on the statically-reachable page), which is all
  ``parse_s3300_mgmt`` reads.
- ``poeConfiguration.html`` -- a grid, where the gsm7252ps has a form.

Sensors are NOT served as a live table: the S3300 sysInfo has no fan/temp
readings, so ``get_sensors`` over HTTP is unsupported (SNMP only) -- see
``HtmlDialect.S3300`` and ``http_read._supports_sensors``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import web_fastpath_xui as xui
from . import web_gsm7252ps as _xe

if TYPE_CHECKING:
    from .state import PoeBudgetPageSim, VirtualSwitchState

# The gsm7252ps XE renderers whose page shape the S3300 shares byte-for-byte
# (the reader keys off the ifindex/port-number columns, not the port ifName).
render_port_statistics = _xe.render_port_statistics
render_lldp = _xe.render_lldp

# The S3300's per-row selection checkboxes, from the LIVE 10.1.5.11 pages: they
# are NOT the gsm7252ps spellings even though the grid is otherwise identical.
#   portsConfiguration        -> 1.<row>.52.gecb10
#   poeInterfaceConfiguration -> 1.<row>.48.gecb164
#   portPvidConfiguration     -> 1.<row>.52.gecb243
_PORTS_CHECKBOX = "gecb10"
_POE_CHECKBOX = "gecb164"
_PVID_CHECKBOX = "gecb243"


def _s3300_iface(port: int) -> str:
    """S3300 ifName for a port number: ``1/gN`` (1-48), ``1/xgN`` (49-52), and
    ``c1`` for the CPU/management interface (any other ifIndex, e.g. the 313
    the switch's own base MAC is learned on)."""
    if 1 <= port <= 48:
        return f"1/g{port}"
    if 49 <= port <= 52:
        return f"1/xg{port}"
    return "c1"


def render_ports(state: VirtualSwitchState, *, err_msg: str = "") -> str:
    """``/portsConfiguration.html`` in the Smart firmware's spelling.

    Same XE grid as gsm7252ps, but the Port cell is ``1/g12``/``1/xg49``, not
    ``1/0/12`` -- live-confirmed on 10.1.5.11. It used to be aliased straight to
    the gsm7252ps renderer, which made the mock print ``1/0/N`` here and hid the
    fact that a writer locating its row by ifName has to handle BOTH spellings.
    """
    return _xe.render_ports(
        state, err_msg=err_msg, iface=_s3300_iface, checkbox=_PORTS_CHECKBOX
    )


def apply_ports(state: VirtualSwitchState, form: dict[str, str]) -> str:
    return _xe.apply_ports(state, form, checkbox=_PORTS_CHECKBOX)


def _pvid_ports(state: VirtualSwitchState) -> list[int]:
    return [p for p in range(1, 53) if p in state.pvids]


def _pvid_cells(state: VirtualSwitchState, port: int) -> list[tuple[str, str]]:
    """One PVID row, from gsm7228ps_portPvidConfiguration.html (10.1.5.11, firmware
    6.6.4.26). Every row there shows the constants."""
    member = {v for v, sim in state.vlans.items() if port in sim.member}
    untagged = {v for v in member if port in state.vlans[v].untagged}
    tagged = xui.vlan_ranges(member - untagged)
    return [
        ("1_2_1", _s3300_iface(port).replace("/", "&#x2F;")),
        ("1_2_4", str(state.pvids[port])),
        ("1_2_41", xui.vlan_ranges(member)),
        ("1_2_42", tagged),
        ("1_2_40", "0"),
        ("1_2_5", "Admit All"),
        ("1_2_6", "Disable"),
        ("1_2_10", "Disable"),
        ("1_2_11", xui.vlan_ranges(untagged)),
        ("1_2_12", tagged),
        ("1_2_13", "None"),
        ("1_2_14", "None"),
        ("1_2_8", "0"),
    ]


def render_pvids(state: VirtualSwitchState, *, err_msg: str = "") -> str:
    """``/portPvidConfiguration.html`` -- per-port PVID and VLAN lists.

    What it answers to an APPLY is ASSUMED to be the page again, as on the gsm7252ps.
    """
    return _xe.pvid_page(
        {"1_2_1": "Interface", "1_2_4": "PVID"},
        {port: _pvid_cells(state, port) for port in _pvid_ports(state)},
        checkbox=_PVID_CHECKBOX,
        global_checkbox="gecb242",
        header_box="glblCbs240",
        applet={
            "applet_unit": "",
            "dbgopt": "0",
            "m_76": "1",
            "m_77": "^Physical$",
            "m_78": "1",
            "m_79": "^Physical$",
        },
        err_msg=err_msg,
    )


def apply_pvids(state: VirtualSwitchState, form: dict[str, str]) -> str:
    """Apply a portPvidConfiguration POST; returns the firmware ``err_msg``.

    ASSUMED: a port in access mode ignores its PVID here as it does over the CLI.
    """
    err, chosen = xui.pvids_in(
        form, _PVID_CHECKBOX, _pvid_ports(state), lambda port: _pvid_cells(state, port)
    )
    for port, vlan in chosen.items():
        if state.ports[port].switchport_mode != "access":
            state.pvids[port] = vlan
    return err


def render_poe(state: VirtualSwitchState, *, err_msg: str = "") -> str:
    """``/poeInterfaceConfiguration.html`` in the Smart firmware's spelling."""
    return _xe.render_poe(
        state,
        err_msg=err_msg,
        iface=_s3300_iface,
        checkbox=_POE_CHECKBOX,
        headings=_xe.poe_headings_one_line("mW"),
    )


def apply_poe(state: VirtualSwitchState, form: dict[str, str]) -> str:
    # unit_required=False: this firmware's PoE rows carry their own hidden
    # ``v_1_2_21`` "Unit" key (``xk_1_2_21 = 1`` in its
    # _xe_poeInterfaceConfiguration.js), so the row is self-identifying and the
    # apply lands with no page-level unit field -- live-proven on 10.1.5.11
    # 2026-07-30, which is exactly why the sibling gsm7252ps's refusal looked
    # like a device fault instead of the missing field it was.
    return _xe.apply_poe(state, form, checkbox=_POE_CHECKBOX, unit_required=False)


def render_vlans(state: VirtualSwitchState) -> str:
    """``/vlanStatus.html`` -- VLANs with their egress port list (S3300 ifNames).

    The egress cell uses the Smart firmware's ``1/gN``/``1/xgN`` names (which
    ``parse_s3300_vlans`` reads, unlike the ``1/0/N``-only XE expander), with
    LAG ifIndexes rendered ``lag N`` -- not expanded into physical ports."""
    from ..registry import get_model

    port_count = get_model(state.model_key).port_count
    body = _xe._header(
        {
            "1_1_1": "VLAN <br/> ID",
            "1_1_2": "VLAN Name",
            "1_1_3": "VLAN Type",
            "1_1_4": "Member Ports",
        }
    )
    vlans = sorted(state.vlans.items())
    for row, (vid, vsim) in enumerate(vlans):
        inst = f"1.{row}.{len(vlans)}"
        physical = [p for p in sorted(vsim.member) if p <= port_count]
        lags = [p for p in sorted(vsim.member) if p > port_count]
        parts = [_s3300_iface(p) for p in physical]
        parts += [f"lag {i}" for i, _ in enumerate(lags, start=1)]
        body += _xe._cell(inst, "1_1_1", str(vid))
        body += _xe._cell(inst, "1_1_2", vsim.name or "")
        body += _xe._cell(inst, "1_1_3", "Default" if vid == 1 else "Static")
        body += _xe._cell(inst, "1_1_4", ", ".join(parts))
    return _xe._page(body)


def _escape_slash(text: str) -> str:
    """Render ``/`` as the ``&#x2F;`` entity the real S3300 page emits in the
    MAC-table port cell -- ``parse_xe_rows`` html-unescapes it back."""
    return text.replace("/", "&#x2F;")


def render_mac_table(state: VirtualSwitchState) -> str:
    """``/basicAddressTable.html`` -- the learned MAC/FDB table (S3300 columns).

    VLAN in v_1_2_2, MAC in v_1_2_3, escaped port ifName in v_1_2_4, status in
    v_1_2_5 -- the shifted layout ``parse_s3300_macs`` reads. The "Total MAC
    Addresses" scalar (v_1_1_1) carries the true row count so the reader's
    anti-truncation guard sees a legitimately complete page.
    """
    body = (
        "<TR id=1_1 class=deftestme>\n"
        "<TD class=defleft id=1_1_1>Total MAC Addresses</TD>\n"
        f"<TD class=defright id=1_1_1><INPUT xid=1_1_1 TYPE=hidden "
        f'NAME=v_1_1_1 VALUE="{len(state.macs)}"></TD>\n</TR>\n'
    )
    body += _xe._header(
        {
            "1_2_2": "VLAN ID",
            "1_2_3": "MAC Address",
            "1_2_4": "Port",
            "1_2_5": "status",
        }
    )
    for row, entry in enumerate(state.macs):
        inst = f"1.{row}.{len(state.macs)}"
        mac = ":".join(f"{b:02X}" for b in entry.mac_bytes)
        port = state.bridge_ports.get(entry.bridge_port, entry.bridge_port)
        iface = _escape_slash(_s3300_iface(port))
        status = "Management" if _s3300_iface(port) == "c1" else "Learned"
        body += _xe._cell(inst, "1_2_2", str(entry.vlan))
        body += _xe._cell(inst, "1_2_3", mac)
        body += _xe._cell(inst, "1_2_4", iface)
        body += _xe._cell(inst, "1_2_5", status)
    return _xe._page(body)


def render_sysinfo(state: VirtualSwitchState) -> str:
    """``/base/system/management/sysInfo.html`` -- Base MAC Address only.

    The S3300 Smart UI's statically-reachable sysInfo exposes the switch's base
    MAC (labelled cell, ``aid="1_16_1_right"``) but NOT the IPv4 management
    address (that page is behind a JS-only menu), and carries no live fan/temp
    sensor table. ``parse_s3300_mgmt`` reads back the base MAC; ``get_sensors``
    is unsupported over HTTP for this model.
    """
    mac = ":".join(f"{b:02X}" for b in state.nsdp_mac)
    return (
        "<html><body><form>\n<table>\n"
        '<tr><td class="defaultFontBold" aid="1_1_1_left">Product Name</td>'
        f'<td class="defaultFont" aid="1_1_1_right">{state.model_name}</td></tr>\n'
        '<tr><td class="defaultFontBold" aid="1_16_1_left">Base MAC Address</td>'
        f'<td class="defaultFont" aid="1_16_1_right">{mac}</td></tr>\n'
        '<tr><td class="defaultFontBold">Temperature traps range</td>'
        '<td class="defaultFont"> 0 to 90 degrees (Celsius)</td></tr>\n'
        "</table></form></body></html>\n"
    )


# The column headings of poeConfiguration.html on 10.1.5.11, 2026-12-30.
_POE_BUDGET_HEADINGS = {
    "1_2_21": "Unit",
    "1_2_5": "Firmware Version",
    "1_2_6": "Power Status",
    "1_2_7": "Total Power (Main AC)<br>Watts",
    "1_2_10": "Power Source",
    "1_2_12": "Threshold Power<br>Watts",
    "1_2_13": "Consumed Power<br>Watts",
    "1_2_14": "System Usage Threshold<br>(1% to 99%)",
    "1_2_15": "Power Management Mode",
    "1_2_17": "Traps",
}


def render_poe_budget(page: PoeBudgetPageSim) -> str:
    """``/poeConfiguration.html``: a grid, unlike the gsm7252ps's form."""
    cells = "".join(
        _xe._cell("1.0.1", xid, value.replace("/", "&#x2F;"))
        for xid, value in page.web.items()
    )
    units = f'allWebEnums.e_v_1_1_1_values = [ "{page.web["1_2_21"]}" ];\n'
    body = f"<TR>{_xe._header(_POE_BUDGET_HEADINGS)}</TR>\n<TR>{cells}</TR>\n"
    return _xe._page(body) + f"<script>\n{units}</script>\n"

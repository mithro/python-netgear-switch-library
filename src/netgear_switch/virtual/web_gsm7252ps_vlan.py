"""The GSM7252PS ``/vlanConfiguration.html`` page: create and delete VLANs.

The page is transcribed from
``tests/fixtures/http/gsm7252ps_vlan_configuration_live.html`` (10.1.5.22,
captured 2026-08-02), and the fields each button submits from
``gsm7252ps_vlan_submitted_forms.json``, what that page sent when its buttons were
pressed in a browser. Nothing here comes from the library's form builders, so the
two can disagree.

What a real switch answers was measured on 2026-12-30, on 10.1.5.23 (firmware
10.0.0.53): a create and a delete, each accepted, and answered with this same
page as the change left it. ``gsm7252ps_vlan_live_write.json`` holds them. The
rows and the VLAN a create makes follow that run.

No refusal has been measured. There this page is strict: a form that is not
exactly what the page's own buttons submit changes nothing. Real firmware may be
more lenient. The refusal texts for a bad id or name are the page's own messages;
the others are marked below.
"""

from __future__ import annotations

import re
from html import escape
from typing import TYPE_CHECKING

from .web_fastpath_xui import SUBMIT_APPLY, page

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .state import VirtualSwitchState

#: The whole answer the real switch gave on 2026-08-02 to a hand-made ADD that
#: carried the reset field and no new VLAN: 12 bytes, and nothing was created.
#: Given here to every form the page itself could not have submitted.
NOT_THIS_PAGE = "/index.html "

#: ``dot1qVlanStaticUntaggedPorts`` of the VLAN the live run created: the 52 ports
#: and lag 1..lag 64 all set, although the VLAN had no member port.
_UNTAGGED_WHEN_CREATED = frozenset((*range(1, 53), *range(418, 482)))

# Fields every button submits: the redirection block, the settings table, and the
# APPLY input, which the page enables as it loads (xa_1_1_1, "Disable").
_ALWAYS = {
    "submit_flag",
    "submit_target",
    "err_flag",
    "err_msg",
    "clazz_information",
    "v_4_1_1",
    "v_4_2_1",
    "v_6_1_4",
}
_ADD_FIELDS = _ALWAYS | {"v_g_2_1_1", "v_g_2_1_2", "v_g_2_1_4", "v_6_1_1"}
_ROW_FIELD = re.compile(r"1\.(\d+)\.(\d+)\.(gecb302|v_2_1_[1234])")


def _kind(vid: int) -> str:
    return "Default" if vid == 1 else "Static"


def _input(xid: str, name: str, value: str, *, disabled: bool = False) -> str:
    off = " DISABLED" if disabled else ""
    return (
        f"<INPUT xid={xid} TYPE=hidden NAME={name}{off} "
        f'VALUE="{escape(value, quote=True)}">'
    )


def _row(index: int, count: int, vid: int, name: str) -> str:
    """One table row, character for character as the switch writes it."""
    prefix = f"1.{index}.{count}"
    p = f'p="{prefix}0"'
    css = f"def alt{index % 2}"
    kind = _kind(vid)
    html = (
        f"<TR {p} id=2_1>\n<!-- gecb.VTableRow start -->\n"
        f'<td id="2_1_null" {p} class="{css} geRight">\n'
        f'<INPUT id="2_1_null" type="checkbox" name="{prefix}.gecb302" xgc ></td>\n'
        "<!-- gecb.VTableRow end -->\n"
    )
    for xid, value, first, disabled in (
        ("2_1_1", str(vid), " firstCol", False),
        ("2_1_2", name, "", False),
        ("2_1_3", kind, "", False),
        ("2_1_6", "Disable", "", True),
    ):
        cell = _input(xid, f"{prefix}.v_{xid}", value, disabled=disabled)
        html += f'<TD class="{css}{first}" {p} id={xid}>{cell}{escape(value)}</TD>\n'
    for xid, value, disabled in (("2_1_5", kind, True), ("2_1_4", "Add", False)):
        cell = _input(xid, f"{prefix}.v_{xid}", value, disabled=disabled)
        html += f'<TD style="display:none" class="{css}" {p} id={xid}>{cell}</TD>\n'
    return html + "</TR>\n\n\n\n"


def _setting(xid: str, label: str, value: str) -> str:
    return (
        f"<TR id={xid[:3]} class=deftestme>\n<TD class=defleft id={xid}>{label}</TD>\n"
        f"<TD class=defright id={xid}>{_input(xid, 'v_' + xid, value)}</TD>\n</TR>\n"
    )


def render(state: VirtualSwitchState, path: str, *, err_msg: str = "") -> str:
    """The page, listing ``state.vlans``."""
    body = (
        _setting("1_1_1", "Reset Configuration", "Disable")
        + _setting("4_1_1", "Internal VLAN Allocation Base", "4093")
        + _setting("4_2_1", "Internal VLAN Allocation Policy", "Descending")
        + "<TR id=2_1>\n<TD id=2_1_1>VLAN ID</TD>\n<TD id=2_1_2>VLAN Name</TD>\n"
        "<TD id=2_1_3>VLAN Type</TD>\n<TD id=2_1_6>Make Static</TD>\n</TR>\n"
        "<TR id=g_2_1 >\n"
        '<td><INPUT id="2_1_null" type="checkbox" name="gecb301" xgc ></td>\n'
    )
    for xid, value, disabled in (
        ("2_1_1", "", False),
        ("2_1_2", "", False),
        ("2_1_3", "", False),
        ("2_1_6", "Disable", True),
        ("2_1_5", "", True),
        ("2_1_4", "Add", False),
    ):
        cell = _input("g_" + xid, "v_g_" + xid, value, disabled=disabled)
        body += f"<TD id=g_{xid}>{cell}</TD>\n"
    body += "</TR>\n"
    count = len(state.vlans)
    # In order of id. ASSUMED for a new VLAN whose id is not the highest: the one
    # the live run created was, so it does not tell sorting from appending.
    for index, (vid, vlan) in enumerate(sorted(state.vlans.items())):
        body += _row(index, count, vid, vlan.name)
    return page(
        path,
        body,
        buttons={
            "6_1_1": "ADD",
            "6_1_2": "DELETE",
            "6_1_3": "CANCEL",
            "6_1_5": "APPLY",
            "6_1_4": "APPLY",
        },
        title="NetGear - VLAN Configuration",
        err_msg=err_msg,
    )


def respond(state: VirtualSwitchState, path: str, form: Mapping[str, str]) -> str:
    """The answer to a GET (an empty ``form``) or to a submitted form."""
    # The click position, which a browser adds for the page's image buttons.
    form = {name: value for name, value in form.items() if name not in ("x", "y")}
    if not form:
        return render(state, path)
    if form.get("v_1_1_1") == "Enable":
        # "Are you sure you want to reset all the VLAN Configuration": the worst
        # thing this page can do, so a writer that sends it loses every VLAN.
        for vid in [v for v in state.vlans if v != 1]:
            del state.vlans[vid]
        return render(state, path)
    if form.get("submit_flag") != SUBMIT_APPLY or form.get("v_6_1_4") != "APPLY":
        return NOT_THIS_PAGE
    if form.get("v_6_1_1") == "ADD":
        return _add(state, path, form)
    if form.get("v_6_1_2") == "DELETE":
        return _delete(state, path, form)
    return NOT_THIS_PAGE


def _add(state: VirtualSwitchState, path: str, form: Mapping[str, str]) -> str:
    from .state import VlanSim

    if set(form) != _ADD_FIELDS or form["v_g_2_1_4"] != "Add":
        return NOT_THIS_PAGE
    vid, name = form["v_g_2_1_1"], form["v_g_2_1_2"]
    if not vid.isdecimal() or not 1 <= int(vid) <= 4093:
        return render(
            state,
            path,
            err_msg=f"Error! Value {vid} is out of range for VLAN ID. "
            "The valid range is 1 to 4093.",
        )
    if len(name) > 32 or re.search(r"[^A-Za-z0-9 _-]", name):
        return render(
            state,
            path,
            err_msg="Error! VLAN Name: Invalid Name string. Name string may "
            "include alphabetic, numeric, dash, blank-space or underscore "
            "characters only. Size of the name string must be less than or "
            "equal to 32 characters.",
        )
    if int(vid) in state.vlans:
        # ASSUMED: refusing is not measured; the wording is the one other pages
        # of this switch use for a cell it will not set.
        return render(
            state, path, err_msg=f"Error! Failed to Set 'VLAN ID' with '{vid}'"
        )
    state.vlans[int(vid)] = VlanSim(name=name, untagged=set(_UNTAGGED_WHEN_CREATED))
    return render(state, path)


def _delete(state: VirtualSwitchState, path: str, form: Mapping[str, str]) -> str:
    rows: dict[int, dict[str, str]] = {}
    for name, value in form.items():
        if name in _ALWAYS or name == "v_6_1_2":
            continue
        match = _ROW_FIELD.fullmatch(name)
        if match is None or int(match[2]) != len(state.vlans):
            return NOT_THIS_PAGE
        rows.setdefault(int(match[1]), {})[match[3]] = value
    if not form.keys() >= _ALWAYS or not rows:
        return NOT_THIS_PAGE
    vids = sorted(state.vlans)
    doomed = []
    for index, cells in rows.items():
        if index >= len(vids):
            return NOT_THIS_PAGE
        vid = vids[index]
        # Every cell of a selected row is what the page showed, except the
        # status, which the button sets. The Default VLAN's name is not sent.
        shown = {
            "gecb302": "on",
            "v_2_1_1": str(vid),
            "v_2_1_2": state.vlans[vid].name,
            "v_2_1_3": _kind(vid),
            "v_2_1_4": "Delete",
        }
        if vid == 1:
            del shown["v_2_1_2"]
        if cells != shown:
            return NOT_THIS_PAGE
        if vid == 1:
            # ASSUMED: that it is refused, and the wording, as above.
            return render(
                state, path, err_msg="Error! Failed to Set 'VLAN ID' with '1'"
            )
        doomed.append(vid)
    # ASSUMED for a VLAN with member ports: the one the live run deleted had none.
    for vid in doomed:
        del state.vlans[vid]
    return render(state, path)

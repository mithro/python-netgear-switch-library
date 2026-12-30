"""The S3300-52X ``/vlanConfiguration.html`` page: create and delete VLANs.

The page is transcribed from
``tests/fixtures/http/gsm7228ps_vlan_configuration_live.html`` (10.1.5.11,
captured 2026-12-30), and the fields each button submits from
``gsm7228ps_vlan_submitted_forms.json``, what that page sent when its buttons were
pressed in a browser. Nothing here comes from the library's form builders, so the
two can disagree.

NO form has been sent to a real S3300, so what the switch answers is ASSUMED: the
page as the change left it, which is what a GSM7252PS answered. A form that is not
exactly what the page's own buttons submit changes nothing here. Real firmware may
be more lenient. The refusal texts for a bad id or name are the page's own
messages.
"""

from __future__ import annotations

import re
from html import escape
from typing import TYPE_CHECKING

from .web_fastpath_xui import SUBMIT_APPLY, page

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .state import VirtualSwitchState

#: The answer to a form the page could not have submitted. ASSUMED to be
#: the same as on the GSM7252PS.
NOT_THIS_PAGE = "/index.html "

# Fields every button submits: the redirection block, and the APPLY input, which
# the page enables as it loads (xa_1_1_1, "Disable").
_ALWAYS = {
    "submit_flag",
    "submit_target",
    "err_flag",
    "err_msg",
    "clazz_information",
    "v_6_1_4",
}
_ADD_FIELDS = _ALWAYS | {
    "v_1_1_1",
    "v_g_2_1_1",
    "v_g_2_1_2",
    "v_g_2_1_4",
    "v_g_2_1_6",
    "v_6_1_1",
}
_ROW_FIELD = re.compile(r"1\.(\d+)\.(\d+)\.(gecb238|v_2_1_[1234])")
# Every other VLAN on the captured page is "Static".
_KINDS = {1: "Default", 4089: "Auto-Video"}


def _kind(vid: int) -> str:
    return _KINDS.get(vid, "Static")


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
    html = (
        f"<TR {p} id=2_1>\n<!-- gecb.VTableRow start -->\n"
        f'<td id="2_1_null" {p} class="{css} geRight">\n'
        f'<INPUT id="2_1_null" type="checkbox" name="{prefix}.gecb238" xgc ></td>\n'
        "<!-- gecb.VTableRow end -->\n"
    )
    for xid, value, first in (
        ("2_1_1", str(vid), " firstCol"),
        ("2_1_2", name, ""),
        ("2_1_3", _kind(vid), ""),
    ):
        cell = _input(xid, f"{prefix}.v_{xid}", value)
        html += f'<TD class="{css}{first}" {p} id={xid}>{cell}{escape(value)}</TD>\n'
    for xid, value, disabled in (
        ("2_1_6", "Disable", False),
        ("2_1_5", "Static", True),
        ("2_1_4", "Add", False),
    ):
        cell = _input(xid, f"{prefix}.v_{xid}", value, disabled=disabled)
        html += f'<TD style="display:none" class="{css}" {p} id={xid}>{cell}</TD>\n'
    return html + "</TR>\n\n\n\n"


def render(state: VirtualSwitchState, path: str, *, err_msg: str = "") -> str:
    """The page, listing ``state.vlans``."""
    body = (
        "<TR id=2_1>\n<TD id=2_1_1>VLAN ID</TD>\n<TD id=2_1_2>VLAN Name</TD>\n"
        "<TD id=2_1_3>VLAN Type</TD>\n</TR>\n<TR id=g_2_1 >\n"
        '<td><INPUT id="2_1_null" type="checkbox" hidden="true" name="gecb237" xgc >'
        "</td>\n"
    )
    for xid, value, disabled in (
        ("2_1_1", "", False),
        ("2_1_2", "", False),
        ("2_1_3", "", False),
        ("2_1_6", "Disable", False),
        ("2_1_5", "Static", True),
        ("2_1_4", "Add", False),
    ):
        cell = _input("g_" + xid, "v_g_" + xid, value, disabled=disabled)
        body += f"<TD id=g_{xid}>{cell}</TD>\n"
    body += "</TR>\n"
    # In order of id, as captured. ASSUMED for a new VLAN.
    vlans = sorted(state.vlans.items())
    for index, (vid, vlan) in enumerate(vlans):
        body += _row(index, len(vlans), vid, vlan.name)
    last = _input("2_2_1", "v_2_2_1", "0", disabled=True)
    reset = _input("1_1_1", "v_1_1_1", "Disable")
    body += (
        f"<TR id=2_2 class=deftestme>\n<TD id=2_2_1>{last}</TD>\n</TR>\n"
        "<TR id=1_1 class=deftestme>\n<TD class=defleft id=1_1_1>"
        f"Reset Configuration</TD>\n<TD class=defright id=1_1_1>{reset}</TD>\n</TR>\n"
    )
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
    # The click position, sent only when the page is opened outside its frame.
    form = {name: value for name, value in form.items() if name not in ("x", "y")}
    if not form:
        return render(state, path)
    if form.get("v_1_1_1", "Disable") != "Disable" or "v_6_1_5" in form:
        # "Are you sure you want to reset all the VLAN Configuration": the worst
        # thing this page can do. Whatever could mean it is taken to mean it here,
        # so a writer that comes near it loses every VLAN.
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

    if (
        set(form) != _ADD_FIELDS
        or form["v_g_2_1_4"] != "Add"
        or form["v_g_2_1_6"] != "Disable"
        # The page's script never leaves the name blank.
        or not form["v_g_2_1_2"]
    ):
        return NOT_THIS_PAGE
    vid, name = form["v_g_2_1_1"], form["v_g_2_1_2"]
    err = None
    if not vid.isdecimal() or not 1 <= int(vid) <= 4093:
        err = (
            f"Error! Value {vid} is out of range for VLAN ID. "
            "The valid range is 1 to 4093."
        )
    elif len(name) > 32 or re.search(r"[^A-Za-z0-9 _-]", name):
        err = (
            "Error! VLAN Name: Invalid Name string. Name string may include "
            "alphabetic, numeric, dash, blank-space or underscore characters only. "
            "Size of the name string must be less than or equal to 32 characters."
        )
    elif int(vid) in state.vlans:
        # ASSUMED, as on the GSM7252PS page: that it is refused, and the wording.
        err = f"Error! Failed to Set 'VLAN ID' with '{vid}'"
    if err is not None:
        return render(state, path, err_msg=err)
    # ASSUMED: no member port, which is what a GSM7252PS did.
    state.vlans[int(vid)] = VlanSim(name=name)
    return render(state, path)


def _delete(state: VirtualSwitchState, path: str, form: Mapping[str, str]) -> str:
    rows: dict[int, dict[str, str]] = {}
    for name, value in form.items():
        if name in _ALWAYS or name in ("v_6_1_2", "v_2_2_1"):
            continue
        match = _ROW_FIELD.fullmatch(name)
        if match is None or int(match[2]) != len(state.vlans):
            return NOT_THIS_PAGE
        rows.setdefault(int(match[1]), {})[match[3]] = value
    # One row only: with several ticked the page sends other fields.
    if not form.keys() >= _ALWAYS or len(rows) != 1:
        return NOT_THIS_PAGE
    ((index, cells),) = rows.items()
    vids = sorted(state.vlans)
    if index >= len(vids):
        return NOT_THIS_PAGE
    vid = vids[index]
    # Every cell is what the page showed, except the status, which the button sets.
    # The name of a VLAN that is not Static is not sent.
    shown = {
        "gecb238": "on",
        "v_2_1_1": str(vid),
        "v_2_1_2": state.vlans[vid].name,
        "v_2_1_3": _kind(vid),
        "v_2_1_4": "Delete",
    }
    if _kind(vid) != "Static":
        del shown["v_2_1_2"]
    if cells != shown or form.get("v_2_2_1") != str(vid):
        return NOT_THIS_PAGE
    if _kind(vid) != "Static":
        # ASSUMED: that it is refused, and the wording.
        return render(
            state, path, err_msg=f"Error! Failed to Set 'VLAN ID' with '{vid}'"
        )
    del state.vlans[vid]
    return render(state, path)

"""The GS110EMX's VLAN list and PVID table are read whole or not at all.

A row that is skipped or misread hides a VLAN, or a port's PVID, from every read and
from the checks before a write. The edited pages here are invented; the emulator's
unedited ones equal the captures. Every test runs the sync and the async API.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from netgear_switch.errors import HttpUnexpectedPageError
from netgear_switch.http_read import AsyncHttpReader, HttpReader
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import VlanMode
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.virtual import web_gs110emx
from netgear_switch.virtual.faces.http import VirtualHttpFace
from netgear_switch.virtual.seed import seed_gs110emx_fw1028

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

_FIX = Path(__file__).parent / "fixtures" / "http"
_MODEL = get_model("gs110emx")
_SPEC = http_spec(_MODEL)

_BOTH_APIS = pytest.mark.parametrize("use_async", [False, True])
_SET_PVID = ("set_pvid", (2, 90))
_USES_PVID_TABLE = pytest.mark.parametrize(
    ("op", "args"), [("get_pvids", ()), _SET_PVID]
)
_USES_VLAN_LIST = pytest.mark.parametrize(
    ("op", "args"),
    [
        ("get_vlans", ()),
        _SET_PVID,
        ("set_vlan_membership", (90, 2, VlanMode.EXCLUDED)),
    ],
)


class _Emx:
    def __init__(self) -> None:
        self.state = seed_gs110emx_fw1028()
        self.face = VirtualHttpFace(self.state, _SPEC, password="password")
        self.host = f"127.0.0.1:{self.face.start()}"

    def run(self, op: str, *args: object, use_async: bool) -> object:
        read = op.startswith("get_")
        if not use_async:
            client = HttpClient(self.host, "password", _SPEC)
            api = HttpReader if read else HttpWriter
            try:
                return getattr(api(client, _MODEL), op)(*args)
            finally:
                client.close()

        async def go() -> object:
            client = AsyncHttpClient(self.host, "password", _SPEC)
            api = AsyncHttpReader if read else AsyncHttpWriter
            try:
                return await getattr(api(client, _MODEL), op)(*args)
            finally:
                await client.aclose()

        return asyncio.run(go())

    def everything(self) -> object:
        return (
            {
                vid: (set(vlan.member), set(vlan.untagged))
                for vid, vlan in self.state.vlans.items()
            },
            dict(self.state.pvids),
        )


@pytest.fixture
def emx() -> Iterator[_Emx]:
    switch = _Emx()
    try:
        yield switch
    finally:
        switch.face.stop()


def _edit(
    monkeypatch: pytest.MonkeyPatch, page: str, edit: Callable[[str], str]
) -> None:
    render = getattr(web_gs110emx, page)

    def edited(*args: object) -> str:
        html = render(*args)
        assert edit(html) != html
        return edit(html)

    monkeypatch.setattr(web_gs110emx, page, edited)


def _refused(
    emx: _Emx, op: str, args: tuple[object, ...], use_async: bool, message: str
) -> None:
    before = emx.everything()
    with pytest.raises(HttpUnexpectedPageError, match=message):
        emx.run(op, *args, use_async=use_async)
    assert emx.everything() == before


def test_the_emulated_vlan_list_is_the_captured_page() -> None:
    page = web_gs110emx.render_cf8021q(seed_gs110emx_fw1028(), "GAMBITTOKEN")
    assert page == (_FIX / "gs110emx_cf8021q.html").read_text()


_PVID_TR = '<tr class="portID">'


@_BOTH_APIS
@_USES_PVID_TABLE
@pytest.mark.parametrize(
    ("row", "message"),
    [
        (f"{_PVID_TR}<td></td><td>6</td><td>1</td>", "port 6 is shown twice"),
        (f"{_PVID_TR}<td></td><td>LAG6</td><td>1</td>", "could not parse port/PVID"),
        (f"{_PVID_TR}<td></td><td>LAG 1</td><td>121</td>", "could not parse port"),
        (f"{_PVID_TR}<td></td><td>11</td><td>VLAN 4</td>", "could not parse port"),
        ('<tr class="lagID"><td></td><td>1</td><td>4</td>', "not understood"),
    ],
)
def test_a_pvid_row_that_is_not_one_port_raises(
    emx: _Emx,
    row: str,
    message: str,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read loosely, the first two replace port 6's PVID, 4."""
    end = "\t\t     </table>"
    _edit(monkeypatch, "render_pvid", lambda html: html.replace(end, row + end))
    _refused(emx, op, args, use_async, message)


_VLAN_TR = '<tr class="vlanID tableTr">'
_ROW_121 = '<td class="def">121</td>'
# Put before the end of the VLAN table: one more row.
_END = "\t\t     </table>\n\t\t   </td>\n\t\t </tr>\n      </table>"
_CELLS = '<td><input name="checkbox"></td><td>4007</td><td></td></tr>'


@_BOTH_APIS
@_USES_VLAN_LIST
@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (_END, "<tr>" + _CELLS + _END, "not understood"),
        (_END, '<tr class="vlanID">' + _CELLS + _END, "not understood"),
        (_END, "<TR class='vlanID tableTr'>" + _CELLS + _END, "not understood"),
        ("</form>", _VLAN_TR + _CELLS + "</form>", "rows on the page"),
        ('id="tbl1"', 'id="tbl2"', "one table 'tbl1'"),
        (_ROW_121, '<td class="def">99</td>', "not a checkbox, a new VLAN id"),
        (_ROW_121, '<td class="def">all</td>', "not a checkbox, a new VLAN id"),
        (_ROW_121, "", "not a checkbox, a new VLAN id"),
    ],
)
def test_a_vlan_list_that_is_not_understood_raises(
    emx: _Emx,
    old: str,
    new: str,
    message: str,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _edit(monkeypatch, "render_cf8021q", lambda html: html.replace(old, new))
    _refused(emx, op, args, use_async, message)


@_BOTH_APIS
@_USES_VLAN_LIST
def test_no_vlan_rows_with_8021q_vlans_off_says_they_are_off(
    emx: _Emx,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """How the real page looks then is not known."""

    def turned_off(html: str) -> str:
        html = html.replace('data-select-value="Enable"', 'data-select-value="Disable"')
        return re.sub(rf"{_VLAN_TR}.*?</tr>", "", html, flags=re.S)

    _edit(monkeypatch, "render_cf8021q", turned_off)
    _refused(emx, op, args, use_async, r"found none.*are 'Disable'")

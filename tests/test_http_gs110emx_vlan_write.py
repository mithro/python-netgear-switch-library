"""HTTP create_vlan/delete_vlan on the GS110EMX, against the EMULATOR ONLY.

No live write has been run, so the facades refuse both operations; these tests
drive ``HttpWriter``/``AsyncHttpWriter`` directly. Every test that concerns a
safeguard runs both.
"""

from __future__ import annotations

import asyncio
import dataclasses
import re
import time
from typing import TYPE_CHECKING

import httpx
import pytest

from netgear_switch import http_write
from netgear_switch.aio_api import AsyncSwitch
from netgear_switch.capabilities import Support, support
from netgear_switch.errors import (
    HttpError,
    HttpUnexpectedPageError,
    ProtectedPortError,
    UnsupportedCapabilityError,
    WriteVerificationError,
)
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import VlanMode
from netgear_switch.protocols.http import endpoints, forms, parse
from netgear_switch.registry import Backend, get_model
from netgear_switch.sync_api import SyncSwitch
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
from netgear_switch.virtual import web_gs110emx
from netgear_switch.virtual.faces.http import VirtualHttpFace
from netgear_switch.virtual.faces.nsdp import VirtualNsdpFace
from netgear_switch.virtual.seed import seed_gs110emx_fw1028

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from netgear_switch.virtual.state import VirtualSwitchState

    Handler = Callable[[VirtualSwitchState, str, dict[str, str]], str]

KEY = "gs110emx"
PATH = "/iss/specific/Cf8021q.html"
PVID_PATH = "/iss/specific/vlan_pvidsetting.html"
VLAN = 4007

_BOTH_APIS = pytest.mark.parametrize("use_async", [False, True])
_WRITES = pytest.mark.parametrize(
    ("op", "args"), [("create_vlan", (VLAN, "x")), ("delete_vlan", (121,))]
)


class _Live:
    def __init__(self) -> None:
        self.model = get_model(KEY)
        self.state = seed_gs110emx_fw1028()
        self.spec = endpoints.http_spec(self.model)
        self.face = VirtualHttpFace(self.state, self.spec, password="password")
        self.host = f"127.0.0.1:{self.face.start()}"
        self.client = HttpClient(self.host, "password", self.spec)

    def run(self, op: str, *args: object, use_async: bool = False) -> None:
        if not use_async:
            getattr(HttpWriter(self.client, self.model), op)(*args)
            return

        async def go() -> None:
            client = AsyncHttpClient(self.host, "password", self.spec)
            try:
                await getattr(AsyncHttpWriter(client, self.model), op)(*args)
            finally:
                await client.aclose()

        asyncio.run(go())

    def everything(self) -> object:
        return (
            self.state.advanced_dot1q,
            {
                vid: (vlan.name, set(vlan.member), set(vlan.untagged))
                for vid, vlan in self.state.vlans.items()
            },
            dict(self.state.pvids),
        )


@pytest.fixture
def live() -> Iterator[_Live]:
    switch = _Live()
    try:
        yield switch
    finally:
        switch.client.close()
        switch.face.stop()


def _wrap(
    monkeypatch: pytest.MonkeyPatch, wrapper: Callable[[Handler], Handler]
) -> None:
    monkeypatch.setattr(
        web_gs110emx, "handle_cf8021q", wrapper(web_gs110emx.handle_cf8021q)
    )


def _record(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Every request for the VLAN page: ``{}`` for a GET."""
    log: list[dict[str, str]] = []

    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            log.append(dict(form))
            return real(state, token, form)

        return handle

    _wrap(monkeypatch, wrapper)
    return log


def _edit_pages(
    monkeypatch: pytest.MonkeyPatch, old: str, new: str, *, after_write: bool
) -> list[str]:
    """Replace ``old`` in each VLAN page served; returns the log of requests."""
    log: list[str] = []

    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            log.append("POST" if form else "GET")
            html = real(state, token, form)
            if form or (after_write and "POST" not in log):
                return html
            assert html.count(old) == 1
            return html.replace(old, new)

        return handle

    _wrap(monkeypatch, wrapper)
    return log


@_BOTH_APIS
def test_round_trip_changes_only_that_vlan(live: _Live, use_async: bool) -> None:
    before = live.everything()
    live.run("create_vlan", VLAN, "a name the switch cannot store", use_async=use_async)
    assert live.state.vlans[VLAN].name == ""  # as over NSDP: ignored, no error
    assert live.state.vlans[VLAN].member == set()
    live.run("delete_vlan", VLAN, use_async=use_async)
    assert live.everything() == before


@_BOTH_APIS
def test_what_goes_on_the_wire(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The browser's forms, and the radio button only ever as it already was."""
    log = _record(monkeypatch)
    live.run("create_vlan", VLAN, "x", use_async=use_async)
    live.run("delete_vlan", VLAN, use_async=use_async)
    # Each login gets a token of its own, and the async run logs in twice.
    tokens = [form.pop("Gambit") for form in log if form]
    assert len(tokens) == 2
    assert all(tokens)
    assert log == [
        {},
        {
            "status": "Enable",
            "ADD_VLANID": "4007",
            "selectedVLANs": "",
            "ACTION": "Add",
        },
        {},
        {},
        {
            "status": "Enable",
            "ADD_VLANID": "",
            "checkbox": "",
            "selectedVLANs": "4007;",
            "ACTION": "Delete",
        },
        {},
    ]


@_BOTH_APIS
@_WRITES
def test_nothing_is_sent_to_a_switch_with_8021q_vlans_off(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``status=Enable`` would turn them on there, which erases everything."""
    live.state.advanced_dot1q = False
    before = live.everything()
    log = _record(monkeypatch)
    with pytest.raises(HttpUnexpectedPageError, match="'Disable', not 'Enable'"):
        live.run(op, *args, use_async=use_async)
    assert log == [{}]
    assert live.everything() == before


@_BOTH_APIS
@_WRITES
def test_no_vlan_rows_with_8021q_vlans_off_says_they_are_off(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whether the real page still has rows then is not known; both must be clear."""
    live.state.advanced_dot1q = False
    rows = re.compile(r'<tr class="vlanID tableTr">.*?</tr>', re.S)

    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            return rows.sub("", real(state, token, form))

        return handle

    _wrap(monkeypatch, wrapper)
    log = _record(monkeypatch)
    with pytest.raises(HttpUnexpectedPageError, match=r"found none.*are 'Disable'"):
        live.run(op, *args, use_async=use_async)
    assert log == [{}]


def test_the_live_run_recovery_restores_everything_after_an_erase(live: _Live) -> None:
    """The recovery steps of the live-run plan, in their order, on the EMULATOR.

    What the real switch looks like after an erase is assumed.
    """
    live.state.vlans[1].member.discard(3)  # a port outside VLAN 1, PVID elsewhere
    live.state.vlans[1].untagged.discard(3)
    live.state.vlans[99].untagged.add(3)
    live.state.pvids[3] = 99
    before = live.everything()
    face = VirtualNsdpFace(live.state)
    nsdp = UdpNsdpClient(
        "127.0.0.1",
        client_mac=b"\x02\x00\x00\x00\x00\x01",
        client_port=0,
        server_port=face.start(),
    )
    switch = SyncSwitch(
        live.model,
        "127.0.0.1",
        nsdp_client=nsdp,
        nsdp_write_client=nsdp,
        nsdp_password="password",
        http_client=live.client,
    )
    try:
        vlans = switch.get_vlans(backend=Backend.HTTP)
        pvids = switch.get_pvids(backend=Backend.HTTP)
        for status in ("Disable", "Enable"):  # erased, and 802.1Q on again
            web_gs110emx.handle_cf8021q(live.state, "t", {"status": status})
        assert set(live.state.vlans) == {1}

        for v in vlans:
            if v.vlan_id != 1:
                switch.create_vlan(v.vlan_id, "", backend=Backend.NSDP)
        for v in vlans:
            for port in sorted(v.member_ports):
                mode = VlanMode.TAGGED if port in v.tagged_ports else VlanMode.UNTAGGED
                switch.set_vlan_membership(
                    v.vlan_id, port, mode, force=True, backend=Backend.HTTP
                )
        for port, vid in pvids:
            switch.set_pvid(port, vid, force=True, backend=Backend.HTTP)
        for v in vlans:
            for port in set(range(1, 11)) - v.member_ports:
                switch.set_vlan_membership(
                    v.vlan_id,
                    port,
                    VlanMode.EXCLUDED,
                    force=True,
                    backend=Backend.HTTP,
                )
    finally:
        face.stop()
    assert live.everything() == before


@_BOTH_APIS
@_WRITES
def test_vlans_turned_off_between_the_read_and_the_write_are_reported(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The race that cannot be closed: it must at least not look like success."""

    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            if form:
                state.advanced_dot1q = False
            return real(state, token, form)

        return handle

    _wrap(monkeypatch, wrapper)
    with pytest.raises(WriteVerificationError, match="did not read back"):
        live.run(op, *args, use_async=use_async)


def test_the_last_check_refuses_any_other_form() -> None:
    page = parse.parse_gs110emx_vlan_page(
        web_gs110emx.render_cf8021q(seed_gs110emx_fw1028(), "t")
    )
    fields = ("status", "ACTION")
    good = {"status": "Enable", "ACTION": "Add"}
    assert forms._checked_gs110emx_vlan_form(page, good, fields) == good
    for bad in (
        {**good, "status": "Disable"},
        {**good, "checkALL": "checkALL"},
        {"status": "Enable"},
    ):
        with pytest.raises(HttpUnexpectedPageError, match="refusing to send"):
            forms._checked_gs110emx_vlan_form(page, bad, fields)


class _NoTraffic:
    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"the refusal must come before any request, got {name}")


@pytest.mark.parametrize("op", ["create_vlan", "delete_vlan"])
@pytest.mark.parametrize("vlan", [-1, 0, 1, 4095])
def test_impossible_ids_are_refused_before_any_request(op: str, vlan: int) -> None:
    args = (vlan, "x") if op == "create_vlan" else (vlan,)
    session, model = _NoTraffic(), get_model(KEY)
    with pytest.raises(ValueError, match=f"VLAN {vlan} is"):
        getattr(HttpWriter(session, model), op)(*args)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=f"VLAN {vlan} is"):
        asyncio.run(getattr(AsyncHttpWriter(session, model), op)(*args))  # type: ignore[arg-type]


@_BOTH_APIS
@pytest.mark.parametrize(
    ("op", "args", "message"),
    [
        ("create_vlan", (121, "x"), "VLAN 121 already exists"),
        ("delete_vlan", (VLAN,), f"VLAN {VLAN} not present"),
        ("delete_vlan", (4,), r"VLAN 4 is still the PVID of port\(s\) 6"),
    ],
)
def test_the_switch_is_not_asked_for_what_it_cannot_do(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    message: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = live.everything()
    log = _record(monkeypatch)
    with pytest.raises(HttpError, match=message):
        live.run(op, *args, use_async=use_async)
    assert [form for form in log if form] == []
    assert live.everything() == before


@_BOTH_APIS
def test_a_pvid_page_missing_a_port_does_not_allow_a_delete(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    del live.state.pvids[6]
    log = _record(monkeypatch)
    with pytest.raises(HttpUnexpectedPageError, match="cannot tell whether VLAN 4"):
        live.run("delete_vlan", 4, use_async=use_async)
    assert log == []


_PVID_TR = '<tr class="portID">'


@_BOTH_APIS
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
def test_a_pvid_row_that_is_not_one_port_stops_a_delete(
    live: _Live,
    row: str,
    message: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read loosely, the first two replace port 6's PVID, 4, and hide that it is
    in use."""
    before = live.everything()
    render = web_gs110emx.render_pvid
    end = "\t\t     </table>"

    def with_row(*args: str) -> str:
        html = render(*args)  # type: ignore[arg-type]
        assert html.count(end) == 1
        return html.replace(end, row + end)

    monkeypatch.setattr(web_gs110emx, "render_pvid", with_row)
    with pytest.raises(HttpUnexpectedPageError, match=message):
        live.run("delete_vlan", 4, use_async=use_async)
    assert live.everything() == before


_ROW_121 = '<td class="def">121</td>'
_ERRMSG = '<input type="hidden" name="errMsg"'
_VLAN_TR = '<tr class="vlanID tableTr">'
# Put before the end of the VLAN table: one more row, for the VLAN to create.
_NEW_ROW = "\t\t     </table>\n\t\t   </td>\n\t\t </tr>\n      </table>"
_NEW_CELLS = f'<td><input name="checkbox"></td><td>{VLAN}</td><td></td></tr>' + _NEW_ROW


@_BOTH_APIS
@_WRITES
@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        (_ERRMSG, f'<input type="hidden" name="reset" value="1">{_ERRMSG}', "reset"),
        (_ERRMSG, f"<select name=mode></select>{_ERRMSG}", "mode"),
        (_ERRMSG, f'<button value="1">x</button>{_ERRMSG}', "controls"),
        (_ERRMSG, '<input type="hidden" ', "controls"),
        ('name="ACTION"', 'name="ACT"', "ACT"),
        (_ROW_121, '<td class="def">99</td>', "not a checkbox, a new VLAN id"),
        (_ROW_121, '<td class="def">all</td>', "not a checkbox, a new VLAN id"),
        (_ROW_121, "", "not a checkbox, a new VLAN id"),
        (' data-select-value="Enable"', "", "one 802.1Q VLAN status"),
        (_NEW_ROW, '<tr class="vlanID">' + _NEW_CELLS, "not understood"),
        (_NEW_ROW, "<TR class='vlanID tableTr'>" + _NEW_CELLS, "not understood"),
        (_NEW_ROW, "<tr>" + _NEW_CELLS, "not understood"),
        ("</form>", _VLAN_TR + _NEW_CELLS + "</form>", "rows on the page"),
        ('id="tbl1"', 'id="tbl2"', "one table 'tbl1'"),
    ],
)
def test_nothing_is_sent_from_an_unexpected_page(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    old: str,
    new: str,
    message: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = _edit_pages(monkeypatch, old, new, after_write=False)
    with pytest.raises(HttpUnexpectedPageError, match=message):
        live.run(op, *args, use_async=use_async)
    assert log == ["GET"]


@_BOTH_APIS
@_WRITES
def test_the_switch_refusal_is_reported_in_its_words(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            if form:
                return web_gs110emx.render_cf8021q(state, token, "No more room!")
            return real(state, token, form)

        return handle

    _wrap(monkeypatch, wrapper)
    log = _record(monkeypatch)
    with pytest.raises(HttpError, match=r"switch refused to .* 'No more room!'"):
        live.run(op, *args, use_async=use_async)
    assert [bool(form) for form in log] == [False, True, False]  # read back too


@_BOTH_APIS
@_WRITES
@pytest.mark.parametrize("readable", [True, False])
def test_a_refusal_that_still_changed_something_reports_both(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    readable: bool,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The race: VLANs were turned off, so the form's status erases them all, and
    the switch then refuses the VLAN itself."""
    sent: list[bool] = []

    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            if form:
                sent.append(True)
                state.advanced_dot1q = False
                real(state, token, form)
                return web_gs110emx.render_cf8021q(state, token, "No more room!")
            if sent and not readable:
                return "<html>busy</html>"
            return real(state, token, form)

        return handle

    _wrap(monkeypatch, wrapper)
    with pytest.raises(WriteVerificationError, match="'No more room!'") as error:
        live.run(op, *args, use_async=use_async)
    if readable:
        assert "VLAN 99: '1 2 3 4 5 6 7 8 9 10' -> 'absent'" in str(error.value)
        assert set(error.value.after[1]) == {1}  # type: ignore[index]
    else:
        assert "could not be read back" in str(error.value)


@_BOTH_APIS
@pytest.mark.parametrize(
    ("guard", "bypass", "op", "args", "message"),
    [
        (
            "_gs110emx_vlan_add_body",
            lambda page, vlan: forms.gs110emx_vlan_add_form(page, vlan=vlan),
            "create_vlan",
            (VLAN, ""),
            "already exists",
        ),
        (
            "_gs110emx_vlan_delete_body",
            lambda page, vlan: forms.gs110emx_vlan_delete_form(page, vlan=vlan),
            "delete_vlan",
            (4008,),
            "does not exist",
        ),
        (
            "_require_no_gs110emx_pvid",
            lambda *args: None,
            "delete_vlan",
            (VLAN,),
            "Change the PVID of port 2 first",
        ),
    ],
    ids=["exists", "missing", "pvid"],
)
def test_the_refusal_probes_planned_for_the_live_run(
    live: _Live,
    guard: str,
    bypass: Callable[..., object],
    op: str,
    args: tuple[object, ...],
    message: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Step 3 of the live-run plan: one guard bypassed, all the others in place."""
    live.run("create_vlan", VLAN, "")
    if guard == "_require_no_gs110emx_pvid":
        live.state.vlans[VLAN].member = live.state.vlans[VLAN].untagged = {2}
        live.state.pvids[2] = VLAN
    before = live.everything()
    monkeypatch.setattr(http_write, guard, bypass)
    with pytest.raises(HttpError, match=f"switch refused to .*{message}"):
        live.run(op, *args, use_async=use_async)
    assert live.everything() == before
    live.state.advanced_dot1q = False  # the guard that must hold for every probe
    log = _record(monkeypatch)
    with pytest.raises(HttpUnexpectedPageError, match="'Disable', not 'Enable'"):
        live.run(op, *args, use_async=use_async)
    assert log == [{}]


@_BOTH_APIS
@_WRITES
def test_a_write_the_switch_ignores_is_reported(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            return "" if form else real(state, token, form)

        return handle

    _wrap(monkeypatch, wrapper)
    with pytest.raises(WriteVerificationError, match=r"did not read .*empty body"):
        live.run(op, *args, use_async=use_async)


@_BOTH_APIS
@_WRITES
@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            '<td class="def">99</td>\n\t\t         <td class="def">1 2 3 ',
            '<td class="def">99</td>\n\t\t         <td class="def">1 2 ',
        ),
        ('<td class="def">99</td>', '<td class="def">98</td>'),
        ('data-select-value="Enable"', 'data-select-value="Disable"'),
    ],
    ids=["ports", "id", "status"],
)
def test_changing_anything_else_is_not_a_success(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    old: str,
    new: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = _edit_pages(monkeypatch, old, new, after_write=True)
    with pytest.raises(WriteVerificationError, match="did not read back"):
        live.run(op, *args, use_async=use_async)
    assert log == ["GET", "POST", "GET"]


@_BOTH_APIS
def test_a_new_vlan_that_already_has_ports_is_reported(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not known to happen; if it does, the caller's ports have been touched."""

    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            reply = real(state, token, form)
            if form:
                state.vlans[VLAN].member = {1, 2}
            return reply

        return handle

    _wrap(monkeypatch, wrapper)
    with pytest.raises(WriteVerificationError, match="did not read back") as error:
        live.run("create_vlan", VLAN, "x", use_async=use_async)
    assert error.value.after[1][VLAN] == "1 2"  # type: ignore[index]


@_BOTH_APIS
@_WRITES
def test_an_unreadable_read_back_says_the_write_was_sent(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[bool] = []

    def wrapper(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            if form:
                sent.append(True)
            elif sent:
                return "<html>busy</html>"
            return real(state, token, form)

        return handle

    _wrap(monkeypatch, wrapper)
    with pytest.raises(WriteVerificationError, match="was sent, but the VLAN table"):
        live.run(op, *args, use_async=use_async)
    assert sent == [True]


@_BOTH_APIS
@pytest.mark.parametrize(
    ("op", "args", "first"),
    [("create_vlan", (VLAN, "x"), []), ("delete_vlan", (121,), [PVID_PATH])],
)
def test_the_page_is_read_immediately_before_the_write(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    first: list[str],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests: list[tuple[str, str]] = []
    for client in (HttpClient, AsyncHttpClient):
        for method in ("get_page", "post_form"):
            real = getattr(client, method)

            def spy(
                self: object,
                path: str,
                *a: object,
                _real: Callable[..., object] = real,
                _name: str = method,
            ) -> object:
                requests.append((_name, path))
                return _real(self, path, *a)

            monkeypatch.setattr(client, method, spy)
    live.run(op, *args, use_async=use_async)
    assert requests == [
        *(("get_page", path) for path in first),
        ("get_page", PATH),
        ("post_form", PATH),
        ("get_page", PATH),
    ]


@pytest.mark.parametrize("op", ["create_vlan", "delete_vlan"])
def test_facades_refuse_until_a_live_run(op: str) -> None:
    verdict = support(KEY, Backend.HTTP, op)
    assert verdict.support is Support.UNVERIFIED
    assert "no live write has been run" in verdict.reason
    args = (VLAN, "x") if op == "create_vlan" else (VLAN,)
    client = _NoTraffic()
    sync = SyncSwitch(get_model(KEY), host="192.0.2.1", http_client=client)  # type: ignore[arg-type]
    aio = AsyncSwitch(get_model(KEY), host="192.0.2.1", http_client=client)  # type: ignore[arg-type]
    with pytest.raises(UnsupportedCapabilityError, match="no live write has been run"):
        getattr(sync, op)(*args, backend=Backend.HTTP)
    with pytest.raises(UnsupportedCapabilityError, match="no live write has been run"):
        asyncio.run(getattr(aio, op)(*args, backend=Backend.HTTP))


def test_facade_dispatches_once_verified(
    live: _Live, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(
        endpoints._SPECS,
        KEY,
        dataclasses.replace(live.spec, vlan_rows_verified=True),
    )
    assert support(KEY, Backend.HTTP, "create_vlan").supported
    switch = SyncSwitch(
        get_model(KEY),
        host="192.0.2.1",
        http_client=live.client,
        protected_ports=frozenset({10}),
    )
    switch.create_vlan(VLAN, "x", backend=Backend.HTTP)
    assert VLAN in live.state.vlans
    switch.delete_vlan(VLAN, backend=Backend.HTTP)
    assert VLAN not in live.state.vlans
    with pytest.raises(ProtectedPortError):  # VLAN 121 holds every port
        switch.delete_vlan(121, backend=Backend.HTTP)
    assert 121 in live.state.vlans


def _count_posts(monkeypatch: pytest.MonkeyPatch, page: str) -> list[str]:
    """Every POST to ``page`` that a client sends, as it is sent. The emulator sees
    one only after it has finished the one before."""
    posts: list[str] = []
    for client in (httpx.Client, httpx.AsyncClient):
        real = client.send

        def send(self, request, *args, real=real, **kw):  # type: ignore[no-untyped-def]
            if request.method == "POST" and request.url.path == page:
                posts.append(page)
            return real(self, request, *args, **kw)

        monkeypatch.setattr(client, "send", send)
    return posts


@_BOTH_APIS
@_WRITES
def test_a_write_that_times_out_was_sent_with_an_unknown_outcome(
    live: _Live,
    monkeypatch: pytest.MonkeyPatch,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
) -> None:
    """The switch has done it, but its answer comes too late to be seen."""

    def late(real: Handler) -> Handler:
        def handle(state: VirtualSwitchState, token: str, form: dict[str, str]) -> str:
            answer = real(state, token, form)
            if form:
                time.sleep(1.5)
            return answer

        return handle

    _wrap(monkeypatch, late)
    posts = _count_posts(monkeypatch, PATH)
    monkeypatch.setattr(
        "netgear_switch.transport.http.client._VLAN_ROWS_TIMEOUT",
        httpx.Timeout(15.0, read=0.5),
    )
    before = set(live.state.vlans)
    with pytest.raises(HttpError, match=f"POST {PATH} was sent, outcome unknown"):
        live.run(op, *args, use_async=use_async)
    assert len(posts) == 1  # never sent twice
    assert set(live.state.vlans) == before ^ {args[0]}

"""HTTP writes on the Plus models (GS105PE, GS305EP), one backend driven directly.

The membership page rewrites a VLAN's WHOLE port list, so editing it from another
VLAN's page replaces one VLAN's membership with another's. On the GS105PE that
page comes back whenever ``VLAN_ID`` is posted without the page's ``hash`` (live,
10.1.5.30, 2026-07-21). These tests therefore compare the complete switch state
before and after, not only the port that was written.
"""

from __future__ import annotations

import asyncio
import copy
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch.errors import (
    HttpAuthError,
    HttpError,
    HttpUnexpectedPageError,
    WriteVerificationError,
)
from netgear_switch.http_read import HttpReader
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import VlanMode
from netgear_switch.protocols.http import forms, parse
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Sequence

_FIX = Path(__file__).parent / "fixtures" / "http"
_MODELS = ("gs105pe", "gs305ep")
_MEMBERSHIP = "/8021qMembe.cgi"


def _write(switch: VirtualSwitch, key: str, flavour: str, op: str, *args: Any) -> None:
    """Run one writer method over real HTTP against the virtual switch."""
    model = get_model(key)
    host = f"{switch.host}:{switch.http_port}"
    if flavour == "sync":
        with HttpClient(host, switch.http_password, http_spec(model)) as client:
            getattr(HttpWriter(client, model), op)(*args)
        return

    async def run() -> None:
        async with AsyncHttpClient(
            host, switch.http_password, http_spec(model)
        ) as client:
            await getattr(AsyncHttpWriter(client, model), op)(*args)

    asyncio.run(run())


both = pytest.mark.parametrize("flavour", ["sync", "async"])
models = pytest.mark.parametrize("key", _MODELS)


@both
@models
@pytest.mark.parametrize("mode", list(VlanMode))
@pytest.mark.parametrize("vlan", [1, 90])
def test_membership_write_changes_one_port_of_one_vlan(
    key: str, flavour: str, vlan: int, mode: VlanMode
) -> None:
    """VLAN 1 is the one a GET already shows; VLAN 90 has to be selected."""
    with VirtualSwitch(model=key) as switch:
        for port in range(1, 6):
            want = copy.deepcopy(switch.state)
            sim = want.vlans[vlan]
            sim.member.discard(port)
            sim.untagged.discard(port)
            if mode is not VlanMode.EXCLUDED:
                sim.member.add(port)
            if mode is VlanMode.UNTAGGED:
                sim.untagged.add(port)
            _write(switch, key, flavour, "set_vlan_membership", vlan, port, mode)
            assert switch.state == want


@both
@models
def test_vlan_create_and_delete_leave_everything_else_alone(
    key: str, flavour: str
) -> None:
    with VirtualSwitch(model=key) as switch:
        seeded = copy.deepcopy(switch.state)
        _write(switch, key, flavour, "create_vlan", 4001, "ignored")
        assert switch.state.vlans.keys() == seeded.vlans.keys() | {4001}
        created = switch.state.vlans[4001]
        assert not created.member
        rest = copy.deepcopy(switch.state)
        del rest.vlans[4001]
        assert rest == seeded
        _write(switch, key, flavour, "delete_vlan", 4001)
        assert switch.state == seeded


@both
@models
def test_pvid_write_changes_one_port(key: str, flavour: str) -> None:
    with VirtualSwitch(model=key) as switch:
        want = copy.deepcopy(switch.state)
        assert want.pvids[4] != 90
        want.pvids[4] = 90
        _write(switch, key, flavour, "set_pvid", 4, 90)
        assert switch.state == want


@both
def test_gs305ep_poe_writes_change_one_port(flavour: str) -> None:
    """``set_poe`` and ``clear_poe_fault``. The GS105PE has no PoE output."""
    with VirtualSwitch(model="gs305ep") as switch:
        want = copy.deepcopy(switch.state)
        want.poe[1].admin = False
        want.poe[1].detect = 1
        _write(switch, "gs305ep", flavour, "set_poe", 1, False)
        assert switch.state == want

        want.poe[2].detect = 3
        switch.state.poe[2].detect = 4
        _write(switch, "gs305ep", flavour, "clear_poe_fault", 2)
        assert switch.state == want


@both
@models
def test_membership_write_to_a_vlan_the_switch_lacks_changes_nothing(
    key: str, flavour: str
) -> None:
    with VirtualSwitch(model=key) as switch:
        want = copy.deepcopy(switch.state)
        with pytest.raises(HttpUnexpectedPageError):
            _write(
                switch,
                key,
                flavour,
                "set_vlan_membership",
                4001,
                2,
                VlanMode.TAGGED,
            )
        assert switch.state == want


# --- a switch that answers with some other VLAN's page --------------------------


def _captured_page(vlan: int | None, codes: str) -> str:
    """The captured GS105PE membership page, showing ``vlan`` with ``codes``."""
    html = (_FIX / "gs105pe_membership.html").read_text()
    assert '<option value="1" selected>' in html
    html = html.replace('<option value="1" selected>', '<option value="1">')
    if vlan is not None:
        shown = f'<option value="{vlan}">'
        assert shown in html
        html = html.replace(shown, f'<option value="{vlan}" selected>')
    assert 'value="33331"' in html
    return html.replace('value="33331"', f'value="{codes}"')


class _Scripted:
    """Answers each request with the next page; records what was posted."""

    def __init__(self, *pages: str | HttpError) -> None:
        self._pages = list(pages)
        self.posts: list[dict[str, str]] = []
        self.error: Exception | None = None

    @property
    def applied(self) -> list[dict[str, str]]:
        return [form for form in self.posts if "hiddenMem" in form]

    def _next(self) -> str:
        page = self._pages.pop(0)
        if isinstance(page, HttpError):
            raise page
        return page

    def login(self) -> None:
        pass

    def get_page(self, path: str) -> str:
        assert path == _MEMBERSHIP
        return self._next()

    def post_form(self, path: str, data: dict[str, str]) -> str:
        assert path == _MEMBERSHIP
        self.posts.append(dict(data))
        return "" if "hiddenMem" in data else self._next()


class _AsyncScripted(_Scripted):
    async def login(self) -> None:  # type: ignore[override]
        pass

    async def get_page(self, path: str) -> str:  # type: ignore[override]
        return _Scripted.get_page(self, path)

    async def post_form(self, path: str, data: dict[str, str]) -> str:  # type: ignore[override]
        return _Scripted.post_form(self, path, data)


def _tag_port_4_in_vlan_90(
    key: str, flavour: str, pages: Sequence[str | HttpError]
) -> _Scripted:
    """Run the write against ``pages``; return the session, error attached."""
    model = get_model(key)
    session = _Scripted(*pages) if flavour == "sync" else _AsyncScripted(*pages)
    try:
        if flavour == "sync":
            HttpWriter(session, model).set_vlan_membership(90, 4, VlanMode.TAGGED)
        else:
            asyncio.run(
                AsyncHttpWriter(session, model).set_vlan_membership(  # type: ignore[arg-type]
                    90, 4, VlanMode.TAGGED
                )
            )
    except (HttpError, WriteVerificationError) as exc:
        session.error = exc
    return session


#: What precedes the page the VLAN-select POST answers with.
_FIRST = {"gs105pe": [_captured_page(1, "33331")], "gs305ep": []}


@both
@models
@pytest.mark.parametrize("shown", [1, 41, None])
def test_nothing_is_written_when_another_vlans_page_comes_back(
    key: str, flavour: str, shown: int | None
) -> None:
    """``None``: a page that does not say which VLAN it shows is no better."""
    session = _tag_port_4_in_vlan_90(
        key, flavour, [*_FIRST[key], _captured_page(shown, "11321")]
    )
    assert isinstance(session.error, HttpUnexpectedPageError)
    assert "VLAN 90" in str(session.error)
    assert session.applied == []


@both
@models
def test_verify_does_not_accept_another_vlans_page(key: str, flavour: str) -> None:
    """The other VLAN's page has port 4 tagged, as asked: still not a success."""
    session = _tag_port_4_in_vlan_90(
        key,
        flavour,
        [
            *_FIRST[key],
            _captured_page(90, "33132"),
            *_FIRST[key],
            _captured_page(41, "11321"),
        ],
    )
    assert session.applied == [{"VLAN_ID": "90", "hiddenMem": "33122", "hash": "18007"}]
    assert isinstance(session.error, WriteVerificationError)
    assert "was sent as tagged" in str(session.error)
    assert "shows VLAN 41" in str(session.error)
    assert session.error.before is VlanMode.EXCLUDED
    assert session.error.after is None


_FAILED_READ_BACKS = {
    "no membership on the page": _captured_page(90, "33122").replace(
        "hiddenMem", "other"
    ),
    "connection dropped": HttpError("connection dropped"),
    "session lost": HttpAuthError("session lost"),
}


@both
@models
@pytest.mark.parametrize("why", _FAILED_READ_BACKS)
def test_any_failed_read_back_says_the_write_was_sent(
    key: str, flavour: str, why: str
) -> None:
    session = _tag_port_4_in_vlan_90(
        key,
        flavour,
        [
            *_FIRST[key],
            _captured_page(90, "33132"),
            *_FIRST[key],
            _FAILED_READ_BACKS[why],
        ],
    )
    assert len(session.applied) == 1
    assert isinstance(session.error, WriteVerificationError)
    assert "was sent as tagged" in str(session.error)
    assert isinstance(session.error.__cause__, HttpError)


@pytest.mark.parametrize(
    "option",
    [
        '<option value="90" selected>',
        "<option value='90' selected>",
        "<OPTION SELECTED VALUE=90>",
        '<option selected="selected" value="90">',
        '<option data-selected="false" value="41"><option value="90" selected>',
    ],
)
def test_the_selected_vlan_is_read_however_the_tag_is_written(option: str) -> None:
    page = f'<select><option value="1">1</option>{option}90</option></select>'
    assert parse.parse_selected_vlan(page) == 90


def test_a_page_with_no_selection_is_quoted_in_the_error() -> None:
    session = _tag_port_4_in_vlan_90("gs305ep", "sync", [_captured_page(None, "11321")])
    assert "<option" in str(session.error)


@both
def test_gs105pe_page_without_a_hash_is_refused_before_selecting(flavour: str) -> None:
    page = _captured_page(1, "33331").replace("name='hash'", "name='other'")
    session = _tag_port_4_in_vlan_90("gs105pe", flavour, [page])
    assert isinstance(session.error, HttpUnexpectedPageError)
    assert session.posts == []


@both
@models
def test_failed_verify_reports_the_modes_before_and_after(
    key: str, flavour: str
) -> None:
    unchanged = [*_FIRST[key], _captured_page(90, "33132")]
    session = _tag_port_4_in_vlan_90(key, flavour, unchanged * 2)
    error = session.error
    assert isinstance(error, WriteVerificationError)
    assert (error.before, error.after) == (VlanMode.EXCLUDED, VlanMode.EXCLUDED)


# --- the virtual GS105PE behaves as the captures and live notes say -------------


@pytest.fixture
def gs105pe() -> Any:
    model = get_model("gs105pe")
    with (
        VirtualSwitch(model="gs105pe") as switch,
        HttpClient(
            f"{switch.host}:{switch.http_port}", switch.http_password, http_spec(model)
        ) as client,
    ):
        yield switch, client


def test_virtual_gs105pe_ignores_vlan_id_without_the_hash(gs105pe: Any) -> None:
    """Live, 10.1.5.30, 2026-07-21: every VLAN reported VLAN 1's ports."""
    _switch, client = gs105pe
    page = client.post_form(_MEMBERSHIP, {"VLAN_ID": "41"})
    assert '<option value="1" selected>' in page
    assert 'value="33331"' in page


def test_virtual_gs105pe_does_not_answer_a_select_of_the_shown_vlan(
    gs105pe: Any,
) -> None:
    """Live, 2026-07-21: the switch closes the connection instead."""
    _switch, client = gs105pe
    with pytest.raises(HttpError, match="transport error"):
        client.post_form(_MEMBERSHIP, {"VLAN_ID": "1", "hash": "18007"})


@pytest.mark.parametrize(
    ("path", "form"),
    [
        (
            _MEMBERSHIP,
            forms.membership_form(vlan=41, hidden_mem="33333", csrf_hash="0"),
        ),
        ("/portPVID.cgi", forms.pvid_form(port=1, vlan=90, csrf_hash="0")),
        ("/8021qCf.cgi", forms.vlan_add_form(vlan=4001, csrf_hash="0")),
        (
            "/8021qCf.cgi",
            forms.vlan_delete_form(vlan=41, checkbox_index=1, csrf_hash="0"),
        ),
    ],
)
def test_virtual_gs105pe_ignores_a_write_with_the_wrong_hash(
    gs105pe: Any, path: str, form: dict[str, str]
) -> None:
    switch, client = gs105pe
    want = copy.deepcopy(switch.state)
    client.post_form(path, form)
    assert switch.state == want


@pytest.mark.parametrize(
    ("path", "fixture"),
    [
        (_MEMBERSHIP, "gs105pe_membership.html"),
        ("/portPVID.cgi", "gs105pe_pvid.html"),
        ("/8021qCf.cgi", "gs105pe_vlancfg.html"),
    ],
)
def test_write_forms_only_use_controls_the_captured_page_has(
    gs105pe: Any, path: str, fixture: str
) -> None:
    """Both the capture and the virtual page offer every field a writer posts,
    under the same names -- this is what a missing PVID ``hash`` broke."""
    posted = {
        _MEMBERSHIP: forms.membership_form(vlan=41, hidden_mem="33333", csrf_hash="h"),
        "/portPVID.cgi": forms.pvid_form(port=5, vlan=90, csrf_hash="h"),
        "/8021qCf.cgi": forms.vlan_delete_form(
            vlan=90, checkbox_index=2, csrf_hash="h"
        ),
    }[path]
    names = set(posted)
    if path == "/8021qCf.cgi":
        names |= set(forms.vlan_add_form(vlan=90, csrf_hash="h"))
    captured = (_FIX / fixture).read_text()
    rendered = gs105pe[1].get_page(path)
    for name in names:
        control = re.compile(rf"""name=["']{name}["']""")
        assert control.search(captured), name
        assert control.search(rendered), name


def test_gs305ep_reader_refuses_another_vlans_page() -> None:
    """The reader's own check has to cover both models that serve this page."""
    pages = {
        "/8021qCf.cgi": (_FIX / "gs305ep_vlancfg.html").read_text(),
        _MEMBERSHIP: (_FIX / "gs305ep_membership.html").read_text(),  # VLAN 90
    }

    class Session:
        def login(self) -> None:
            pass

        def get_page(self, path: str) -> str:
            return pages[path]

        def post_form(self, path: str, data: dict[str, str]) -> str:
            return pages[path]

    with pytest.raises(HttpUnexpectedPageError, match="asked for VLAN 1 "):
        HttpReader(Session(), get_model("gs305ep")).get_vlans()  # type: ignore[arg-type]

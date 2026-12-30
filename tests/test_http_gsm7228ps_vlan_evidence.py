"""HTTP create_vlan/delete_vlan on the S3300-52X: the evidence, and the EMULATOR.

NO form here has been sent to a real switch, so the facades refuse both operations.
``gsm7228ps_vlan_submitted_forms.json`` holds the POSTs a local web server received
when the page's buttons were pressed in a browser
(``tests/browser_vlan_forms_gsm7228ps.py``, run on 2026-12-30). The page was
captured from 10.1.5.11 the same day, when the switch had 53 VLANs.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
import pytest

from netgear_switch.aio_api import AsyncSwitch
from netgear_switch.capabilities import Support, support
from netgear_switch.errors import (
    HttpError,
    HttpUnexpectedPageError,
    UnsupportedCapabilityError,
    WriteVerificationError,
)
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.protocols.http import endpoints, forms, parse
from netgear_switch.registry import Backend, get_model
from netgear_switch.sync_api import SyncSwitch
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.virtual import web_gsm7228ps_vlan
from netgear_switch.virtual.faces.http import VirtualHttpFace
from netgear_switch.virtual.seed import seed_gsm7228ps
from netgear_switch.virtual.state import VlanSim

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from netgear_switch.virtual.state import VirtualSwitchState

KEY = "gsm7228ps"
PATH = "/vlanConfiguration.html"
VLAN = 4007
_FIX = Path(__file__).parent / "fixtures" / "http"
_PAGE = (_FIX / "gsm7228ps_vlan_configuration_live.html").read_text()
_RUNS = json.loads((_FIX / "gsm7228ps_vlan_submitted_forms.json").read_text())["runs"]
_ADDS = ("add", "add_inner_button", "add_text_button")
_DELETES = ("delete", "delete_inner_button", "delete_text_button")
_RESETS = ("add_reset_ticked", "delete_reset_ticked")
_MODEL = get_model(KEY)
_SPEC = endpoints.http_spec(_MODEL)
_LAYOUT = _SPEC.vlan_rows_layout
_ROW = re.compile(r"<TR p=.*?</TR>\s*", re.S)
_BOTH_APIS = pytest.mark.parametrize("use_async", [False, True])
_WRITES = pytest.mark.parametrize(
    ("op", "args"), [("create_vlan", (VLAN, "x")), ("delete_vlan", (2203,))]
)


def _sent(run: str) -> dict[str, str]:
    """The form ``run`` sent, without the click position.

    A field sent twice has the same value both times, so a dict loses nothing.
    """
    assert _RUNS[run]["problems"] == []
    (post,) = _RUNS[run]["sent"]
    assert post["action"] == f"{PATH}/a1"
    pairs = {(k, v) for k, v in post["fields"] if k not in ("x", "y")}
    assert len(dict(pairs)) == len(pairs)
    return dict(pairs)


def _captured_state() -> VirtualSwitchState:
    """The emulator with the 53 VLANs 10.1.5.11 had when it was captured."""
    state = seed_gsm7228ps()
    state.vlans = {
        int(row.field("v_2_1_1") or ""): VlanSim(name=row.field("v_2_1_2") or "")
        for row in parse.parse_xui_list_page(_PAGE).rows
    }
    assert len(state.vlans) == 53
    return state


# --- what the page sends -----------------------------------------------------


def test_writer_builds_the_forms_the_page_sent() -> None:
    page = parse.parse_xui_list_page(_PAGE)
    body = forms.xui_vlan_add_form(page, layout=_LAYOUT, vlan=VLAN, name="throwaway")
    assert body["v_g_2_1_6"] == body["v_1_1_1"] == "Disable"
    for run in _ADDS:
        assert _sent(run) == body
    row = page.row_for("v_2_1_1", "2203")
    assert row is not None
    body = forms.xui_vlan_delete_form(page, row, layout=_LAYOUT)
    assert body["v_2_2_1"] == "2203"
    for run in _DELETES:
        assert _sent(run) == body


def test_the_page_names_a_vlan_whose_name_is_left_blank() -> None:
    assert _sent("add_blank_name") == {**_sent("add"), "v_g_2_1_2": "VLAN4007"}
    assert _sent("add_blank_name_short_id")["v_g_2_1_2"] == "VLAN0007"


def test_the_id_field_of_a_delete_is_the_last_ticked_row() -> None:
    assert _RUNS["delete_two"]["run"]["rows"] == ["5", "2203"]
    assert _sent("delete_two")["v_2_2_1"] == "2203"


def test_what_a_reset_looks_like() -> None:
    """Ticking the box changes ``v_1_1_1`` to "Enable" and the APPLY that is sent.

    So "Disable" with ``v_6_1_4``, as every other run sent, is the "no".
    """
    fields = [tuple(f) for f in _RUNS["add_reset_ticked"]["sent"][0]["fields"]]
    assert [v for k, v in fields if k == "v_1_1_1"] == ["Enable", "on"]
    for run in _RESETS:
        names = {k for k, _ in _RUNS[run]["sent"][0]["fields"]}
        assert "v_6_1_5" in names
        assert "v_6_1_4" not in names
    for run in set(_RUNS) - set(_RESETS):
        sent = _sent(run)
        assert sent["v_6_1_4"] == "APPLY"
        assert "v_6_1_5" not in sent
        assert sent.get("v_1_1_1", "Disable") == "Disable"


# --- the emulator ------------------------------------------------------------


def test_emulated_page_matches_the_capture() -> None:
    page = web_gsm7228ps_vlan.render(_captured_state(), PATH)
    assert _ROW.findall(page) == _ROW.findall(_PAGE)
    assert parse.parse_xui_list_page(page) == parse.parse_xui_list_page(_PAGE)


@pytest.mark.parametrize(
    ("run", "added", "removed"),
    [
        *((run, {VLAN: "throwaway"}, set()) for run in _ADDS),
        ("add_blank_name", {VLAN: "VLAN4007"}, set()),
        ("add_blank_name_short_id", {7: "VLAN0007"}, set()),
        *((run, {}, {2203}) for run in _DELETES),
        ("delete_default", {}, set()),
    ],
)
def test_emulator_accepts_what_the_page_sent(
    run: str, added: dict[int, str], removed: set[int]
) -> None:
    state = _captured_state()
    before = {vid: vlan.name for vid, vlan in state.vlans.items()}
    form = dict(_RUNS[run]["sent"][0]["fields"])
    answer = web_gsm7228ps_vlan.respond(state, PATH, form)
    refused = parse.parse_fastpath_err(answer) is not None
    assert refused == (run == "delete_default")
    expected = {v: n for v, n in before.items() if v not in removed} | added
    assert {vid: vlan.name for vid, vlan in state.vlans.items()} == expected


@pytest.mark.parametrize("run", _RESETS)
def test_emulator_erases_everything_on_a_reset(run: str) -> None:
    state = _captured_state()
    web_gsm7228ps_vlan.respond(state, PATH, dict(_RUNS[run]["sent"][0]["fields"]))
    assert set(state.vlans) == {1}


@pytest.mark.parametrize("run", ["add", "delete"])
def test_emulator_ignores_a_form_with_any_field_missing(run: str) -> None:
    form = _sent(run)
    for name in form:
        state = _captured_state()
        rest = {k: v for k, v in form.items() if k != name}
        assert web_gsm7228ps_vlan.respond(state, PATH, rest) == "/index.html "
        assert len(state.vlans) == 53, name


# --- the writers, against the emulator ---------------------------------------


class _Live:
    def __init__(self) -> None:
        self.state = _captured_state()
        self.face = VirtualHttpFace(self.state, _SPEC, password="password")
        self.host = f"127.0.0.1:{self.face.start()}"

    def run(self, op: str, *args: object, use_async: bool) -> None:
        if not use_async:
            client = HttpClient(self.host, "password", _SPEC)
            try:
                getattr(HttpWriter(client, _MODEL), op)(*args)
            finally:
                client.close()
            return

        async def go() -> None:
            client = AsyncHttpClient(self.host, "password", _SPEC)
            try:
                await getattr(AsyncHttpWriter(client, _MODEL), op)(*args)
            finally:
                await client.aclose()

        asyncio.run(go())

    def names(self) -> dict[int, str]:
        return {vid: vlan.name for vid, vlan in self.state.vlans.items()}


@pytest.fixture
def live() -> Iterator[_Live]:
    switch = _Live()
    try:
        yield switch
    finally:
        switch.face.stop()


def _serve(
    monkeypatch: pytest.MonkeyPatch, old: str = "", new: str = "", *, after: bool
) -> list[dict[str, str]]:
    """Replace ``old`` in the pages served before or after a POST; log the POSTs."""
    respond = web_gsm7228ps_vlan.respond
    sent: list[dict[str, str]] = []

    def edited(state: VirtualSwitchState, path: str, form: dict[str, str]) -> str:
        if form:
            sent.append(dict(form))
        html = respond(state, path, form)
        if not old or form or bool(sent) != after:
            return html
        assert html.count(old) == 1
        return html.replace(old, new)

    monkeypatch.setattr(web_gsm7228ps_vlan, "respond", edited)
    return sent


@_BOTH_APIS
def test_round_trip_changes_only_that_vlan(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _serve(monkeypatch, after=False)
    before = live.names()
    live.run("create_vlan", VLAN, "throwaway", use_async=use_async)
    assert live.names() == {**before, VLAN: "throwaway"}
    live.run("delete_vlan", VLAN, use_async=use_async)
    assert live.names() == before
    add, delete = sent
    assert add == _sent("add")
    assert add["v_1_1_1"] == "Disable"
    assert "v_1_1_1" not in delete
    assert all("v_6_1_5" not in form for form in sent)


@_BOTH_APIS
@_WRITES
@pytest.mark.parametrize("how", ["lost before", "lost after", "late"])
def test_a_write_without_a_clear_answer_was_sent_and_is_unknown(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    how: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
    count_posts: Callable[..., list[str]],
) -> None:
    """The session ends just before the POST or before the read-back, or the reply
    comes too late to be seen. Only in the first case has nothing changed."""
    respond = web_gsm7228ps_vlan.respond

    def edited(state: VirtualSwitchState, path: str, form: dict[str, str]) -> str:
        html = respond(state, path, form)
        if form and how == "lost after":
            live.face._sessions.clear()
        if form and how == "late":
            time.sleep(1.5)
        return html

    monkeypatch.setattr(web_gsm7228ps_vlan, "respond", edited)
    if how == "late":
        monkeypatch.setattr(
            "netgear_switch.transport.http.client._VLAN_ROWS_TIMEOUT",
            httpx.Timeout(15.0, read=0.5),
        )
    posts = count_posts(
        f"{PATH}/a1", live.face._sessions.clear if how == "lost before" else None
    )
    before = set(live.state.vlans)
    with pytest.raises((HttpError, WriteVerificationError)) as caught:
        live.run(op, *args, use_async=use_async)
    assert "was sent" in str(caught.value)
    assert "unknown" in str(caught.value)
    assert len(posts) == 1  # never sent twice
    changed = set() if how == "lost before" else {args[0]}
    assert set(live.state.vlans) == before ^ changed


_RESET = 'NAME=v_1_1_1 VALUE="Disable"'


@_BOTH_APIS
@_WRITES
@pytest.mark.parametrize(
    ("old", "new"),
    [
        (_RESET, 'NAME=v_1_1_1 VALUE="Enable"'),
        (_RESET, 'NAME=v_1_1_1 VALUE="disable"'),
        (_RESET, 'NAME=v_1_1_1 VALUE=""'),
        (_RESET, 'NAME=v_1_1_1 VALUE="on"'),
        (_RESET, 'NAME=v_1_1_1 DISABLED VALUE="Disable"'),
        (_RESET, 'NAME=v_1_1_2 VALUE="Disable"'),
        (_RESET, _RESET + '><INPUT TYPE=hidden NAME=v_3_1_1 VALUE="Enable"'),
        ('NAME=v_2_2_1 DISABLED VALUE="0"', 'NAME=v_2_2_2 DISABLED VALUE="0"'),
        ('v_6_1_4 VALUE="APPLY"', 'v_6_1_4 VALUE="RESET"'),
        ('NAME="clazz_information"', ""),
    ],
)
def test_nothing_is_sent_from_a_page_that_could_reset(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    old: str,
    new: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _serve(monkeypatch, old, new, after=False)
    with pytest.raises(HttpUnexpectedPageError, match="refusing to"):
        live.run(op, *args, use_async=use_async)
    assert sent == []


@_BOTH_APIS
@pytest.mark.parametrize("value", ["Enable", ""])
def test_make_static_must_be_off(
    live: _Live, value: str, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = 'NAME=v_g_2_1_6 VALUE="Disable"'
    sent = _serve(monkeypatch, old, f'NAME=v_g_2_1_6 VALUE="{value}"', after=False)
    with pytest.raises(HttpUnexpectedPageError, match="must be 'Disable'"):
        live.run("create_vlan", VLAN, "x", use_async=use_async)
    assert sent == []


def test_the_final_check_alone_stops_a_reset() -> None:
    """Without the checks on the page: no body with a reset leaves the builder."""
    page = parse.parse_xui_list_page(_PAGE)
    good = forms.xui_vlan_add_form(page, layout=_LAYOUT, vlan=VLAN, name="x")
    own = {"v_g_2_1_1", "v_g_2_1_2", "v_g_2_1_4", "v_6_1_1"}
    off = {"v_1_1_1", "v_g_2_1_6"}

    def check(body: dict[str, str], fields: set[str], off: set[str]) -> None:
        forms._checked_vlan_form(page, body, fields, layout=_LAYOUT, off=off)

    check(good, own, off)
    for bad, fields, no in (
        ({**good, "v_1_1_1": "Enable"}, own, off),
        ({**good, "v_1_1_1": ""}, own, off),
        ({**good, "v_6_1_5": "APPLY"}, own, off),
        ({**good, "v_6_1_5": "APPLY"}, own | {"v_6_1_5"}, off),
        (good, own | {"v_1_1_1"}, off - {"v_1_1_1"}),
    ):
        with pytest.raises(KeyError, match="refusing to send"):
            check(bad, fields, no)


@_BOTH_APIS
@_WRITES
@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('VALUE="t-fpgas"', 'VALUE="renamed"'),
        ('v_2_1_3 VALUE="Auto-Video"', 'v_2_1_3 VALUE="Static"'),
        (_RESET, 'NAME=v_1_1_1 VALUE="Enable"'),
    ],
)
def test_any_other_change_is_not_a_success(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    old: str,
    new: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _serve(monkeypatch, old, new, after=True)
    with pytest.raises(WriteVerificationError, match="did not read back"):
        live.run(op, *args, use_async=use_async)
    assert len(sent) == 1


@_BOTH_APIS
def test_bad_requests_are_refused_before_posting(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _serve(monkeypatch, after=False)
    for op, args, error, message in (
        ("create_vlan", (VLAN, ""), ValueError, "VLAN4007"),
        ("create_vlan", (7, ""), ValueError, "VLAN0007"),
        ("create_vlan", (4094, "x"), ValueError, "out of range"),
        ("create_vlan", (121, "x"), HttpUnexpectedPageError, "already exists"),
        ("delete_vlan", (VLAN,), HttpUnexpectedPageError, "not present"),
        ("delete_vlan", (1,), UnsupportedCapabilityError, "Default"),
        ("delete_vlan", (4089,), UnsupportedCapabilityError, "Auto-Video"),
    ):
        with pytest.raises(error, match=message):
            live.run(op, *args, use_async=use_async)
    assert sent == []


# --- the gate ----------------------------------------------------------------


class _NoTraffic:
    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"the gate must act before any request, got {name}")


@_WRITES
def test_facades_refuse_until_a_live_run(op: str, args: tuple[object, ...]) -> None:
    assert _SPEC.vlan_rows_verified is False
    verdict = support(KEY, Backend.HTTP, op)
    assert verdict.support is Support.UNVERIFIED
    client = _NoTraffic()
    sync = SyncSwitch(_MODEL, host="192.0.2.1", http_client=client)  # type: ignore[arg-type]
    aio = AsyncSwitch(_MODEL, host="192.0.2.1", http_client=client)  # type: ignore[arg-type]
    with pytest.raises(UnsupportedCapabilityError, match="no live write has been run"):
        getattr(sync, op)(*args, backend=Backend.HTTP)
    with pytest.raises(UnsupportedCapabilityError, match="no live write has been run"):
        asyncio.run(getattr(aio, op)(*args, backend=Backend.HTTP))


def test_a_model_without_a_recorded_layout_sends_nothing(
    live: _Live, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _serve(monkeypatch, after=False)
    client = HttpClient(live.host, "password", _SPEC)
    writer = HttpWriter(client, _MODEL)
    writer._spec = dataclasses.replace(_SPEC, vlan_rows_layout=None)
    try:
        with pytest.raises(UnsupportedCapabilityError, match="not recorded"):
            writer.create_vlan(VLAN, "x")
    finally:
        client.close()
    assert sent == []

"""HTTP create_vlan/delete_vlan on gsm7252ps, against the EMULATOR ONLY.

No live write has been run, so the facades refuse both operations; these tests
drive ``HttpWriter``/``AsyncHttpWriter`` directly.
"""

from __future__ import annotations

import asyncio
import dataclasses
from pathlib import Path
from typing import TYPE_CHECKING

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
from netgear_switch.virtual import web_gsm7252ps_vlan
from netgear_switch.virtual.faces.http import VirtualHttpFace
from netgear_switch.virtual.seed import seed_gsm7252ps

if TYPE_CHECKING:
    from collections.abc import Iterator

    from netgear_switch.protocols.http.types import XuiListPage

KEY = "gsm7252ps"
PATH = "/vlanConfiguration.html"
VLAN = 4007
_FIX = Path(__file__).parent / "fixtures" / "http"


class _Live:
    def __init__(self) -> None:
        self.model = get_model(KEY)
        self.state = seed_gsm7252ps()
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

    def page(self) -> XuiListPage:
        return parse.parse_xui_list_page(self.client.get_page(PATH))

    def names(self) -> dict[int, str]:
        return {vid: vlan.name for vid, vlan in self.state.vlans.items()}


@pytest.fixture
def live() -> Iterator[_Live]:
    switch = _Live()
    try:
        yield switch
    finally:
        switch.client.close()
        switch.face.stop()


def test_emulated_page_matches_the_capture(live: _Live) -> None:
    html = (_FIX / "gsm7252ps_vlan_configuration_live.html").read_text()
    assert live.page() == parse.parse_xui_list_page(html)


@pytest.mark.parametrize("use_async", [False, True])
def test_round_trip_changes_only_that_vlan(live: _Live, use_async: bool) -> None:
    before = live.names()
    live.run("create_vlan", VLAN, "throw away", use_async=use_async)
    assert live.names() == {**before, VLAN: "throw away"}
    live.run("delete_vlan", VLAN, use_async=use_async)
    assert live.names() == before


@pytest.mark.parametrize("use_async", [False, True])
def test_no_request_carries_the_reset_field(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[dict[str, str]] = []
    respond = web_gsm7252ps_vlan.respond

    def record(state: object, path: str, form: dict[str, str]) -> str:
        if form:
            sent.append(dict(form))
        return respond(state, path, form)  # type: ignore[arg-type]

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", record)
    live.run("create_vlan", VLAN, "x", use_async=use_async)
    live.run("delete_vlan", VLAN, use_async=use_async)
    assert len(sent) == 2
    assert all("v_1_1_1" not in form for form in sent)


def test_emulator_punishes_a_form_with_the_reset_field(live: _Live) -> None:
    body = forms.xui_vlan_add_form(live.page(), vlan=VLAN, name="x")
    before = live.names()
    answer = live.client.post_form(f"{PATH}/a1", {**body, "v_1_1_1": "Disable"})
    assert answer == "/index.html "
    assert live.names() == before
    live.client.post_form(f"{PATH}/a1", {**body, "v_1_1_1": "Enable"})
    assert set(live.names()) == {1}


@pytest.mark.parametrize(
    "change",
    [
        {"v_g_2_1_4": "Active"},
        {"v_g_2_1_3": ""},
        {"submit_flag": "0"},
        {"v_6_1_4": "ADD"},
        {"1.0.14.gecb302": "on"},
    ],
)
def test_emulator_ignores_a_create_the_page_would_not_send(
    live: _Live, change: dict[str, str]
) -> None:
    body = forms.xui_vlan_add_form(live.page(), vlan=VLAN, name="x")
    before = live.names()
    live.client.post_form(f"{PATH}/a1", {**body, **change})
    assert live.names() == before


@pytest.mark.parametrize(
    "missing", ["1.1.14.gecb302", "1.1.14.v_2_1_1", "v_4_1_1", "v_6_1_4"]
)
def test_emulator_ignores_an_incomplete_delete(live: _Live, missing: str) -> None:
    page = live.page()
    body = forms.xui_vlan_delete_form(page, page.rows[1])
    del body[missing]
    before = live.names()
    live.client.post_form(f"{PATH}/a1", body)
    assert live.names() == before


def test_the_switch_refusal_is_reported(live: _Live) -> None:
    """The page's own message reaches the caller through ``err_msg``."""
    body = forms.xui_vlan_add_form(live.page(), vlan=5000, name="x")
    answer = live.client.post_form(f"{PATH}/a1", body)
    assert parse.parse_fastpath_err(answer) == (
        "Error! Value 5000 is out of range for VLAN ID. The valid range is 1 to 4093."
    )


@pytest.mark.parametrize("use_async", [False, True])
def test_err_flag_and_silent_failure_both_raise(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    render = web_gsm7252ps_vlan.render

    def answer_with(reply: str) -> None:
        monkeypatch.setattr(
            web_gsm7252ps_vlan,
            "respond",
            lambda state, path, form: reply if form else render(state, path),
        )

    for op, args in (("create_vlan", (VLAN, "x")), ("delete_vlan", (141,))):
        answer_with(render(live.state, PATH, err_msg="Error! no"))
        with pytest.raises(HttpError, match="Error! no"):
            live.run(op, *args, use_async=use_async)
        answer_with("/index.html ")
        with pytest.raises(WriteVerificationError, match=r"answered '/index\.html '"):
            live.run(op, *args, use_async=use_async)


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize(
    ("op", "args"), [("create_vlan", (VLAN, "x")), ("delete_vlan", (141,))]
)
def test_an_unreadable_read_back_says_the_write_was_sent(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    respond = web_gsm7252ps_vlan.respond
    sent: list[bool] = []

    def lost_after_the_write(state: object, path: str, form: dict[str, str]) -> str:
        if form:
            sent.append(True)
        elif sent:
            return "<html>busy</html>"
        return respond(state, path, form)  # type: ignore[arg-type]

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", lost_after_the_write)
    with pytest.raises(WriteVerificationError, match="was sent, but the VLAN table"):
        live.run(op, *args, use_async=use_async)
    assert sent == [True]


def test_losing_another_vlan_is_not_a_success(
    live: _Live, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = web_gsm7252ps_vlan.respond

    def lossy(state: object, path: str, form: dict[str, str]) -> str:
        answer = respond(state, path, form)  # type: ignore[arg-type]
        if form:
            live.state.vlans.pop(141, None)
        return answer

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", lossy)
    with pytest.raises(WriteVerificationError):
        live.run("create_vlan", VLAN, "x")


@pytest.mark.parametrize("use_async", [False, True])
def test_bad_requests_are_refused_before_posting(live: _Live, use_async: bool) -> None:
    before = live.names()
    for op, args, error in (
        ("create_vlan", (0, "x"), ValueError),
        ("create_vlan", (4094, "x"), ValueError),
        ("create_vlan", (VLAN, "a" * 33), ValueError),
        ("create_vlan", (VLAN, "no/slash"), ValueError),
        ("create_vlan", (141, "x"), HttpUnexpectedPageError),
        ("delete_vlan", (VLAN,), HttpUnexpectedPageError),
        ("delete_vlan", (1,), UnsupportedCapabilityError),
    ):
        with pytest.raises(error):
            live.run(op, *args, use_async=use_async)
    assert live.names() == before


class _NoTraffic:
    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"the gate must act before any request, got {name}")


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
    switch = SyncSwitch(get_model(KEY), host="192.0.2.1", http_client=live.client)
    switch.create_vlan(VLAN, "x", backend=Backend.HTTP)
    assert VLAN in live.state.vlans
    switch.delete_vlan(VLAN, backend=Backend.HTTP)
    assert VLAN not in live.state.vlans

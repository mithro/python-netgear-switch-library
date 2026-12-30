"""HTTP ``set_pvid`` on the FASTPATH models: what is built, and what is refused.

Only the m4300-24x has a request, taken from its own page and scripts; it has never
run on a switch. The others name the capture that is missing.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch import AsyncSwitch, SyncSwitch
from netgear_switch.capabilities import Support, support
from netgear_switch.errors import (
    HttpError,
    UnsupportedCapabilityError,
    WriteVerificationError,
)
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import Backend, get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.virtual import web_m4300
from netgear_switch.virtual.seed import seed_m4300_24x
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Callable

_FIXTURES = Path(__file__).parent / "fixtures" / "http"
_PATH = "/v1/portPvidConfiguration.html"
_ACCESS, _GENERAL = 1, 3
_both = pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])


def _browser_form(run: str = "apply") -> dict[str, str]:
    recorded = json.loads(
        (_FIXTURES / "m4300_24x_pvid_submitted_form.json").read_text()
    )["runs"][run]
    assert recorded["problems"] == []
    sent = recorded["sent"][0]
    assert sent["action"] == f"{_PATH}/a1"
    fields = dict(sent["fields"])
    assert len(fields) == len(sent["fields"])
    return fields


class _Page:
    """A session that serves the captured page and keeps what is posted."""

    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, str]]] = []

    def get_page(self, path: str) -> str:
        if path == _PATH:
            return (_FIXTURES / "m4300_pvid.html").read_text("latin-1")
        return (_FIXTURES / "m4300_vlanstatus.html").read_text("latin-1")

    def post_form(self, path: str, form: dict[str, str]) -> str:
        self.posts.append((path, form))
        return self.get_page(_PATH)


def test_the_writer_sends_what_the_page_sends() -> None:
    page = _Page()
    with pytest.raises(WriteVerificationError):  # the capture does not change
        HttpWriter(page, get_model("m4300-24x")).set_pvid(5, 90)
    [(path, form)] = page.posts
    browser = _browser_form()
    assert path == f"{_PATH}/a1"
    assert form.pop("1.4.24.v_1_2_4") == "90"
    assert browser.pop("1.4.24.v_1_2_4") == "4007"
    # Left out, as in the port page's request, which has run on this switch.
    for name in (
        "v_1_1_1_extn",
        "v_1_3_1_extn",
        "inputBox_interface_1_1_2",
        "inputBox_interface_1_3_2",
    ):
        del browser[name]
    assert form == browser


def test_the_kind_of_button_does_not_matter() -> None:
    assert _browser_form("apply_text_button") == _browser_form()


def _cells(page: str) -> dict[tuple[str, str], str]:
    return {
        (m[1], m[2]): html.unescape(m[3])
        for m in re.finditer(r'NAME=(1\.\d+\.\d+)\.v_(\w+) VALUE="([^"]*)"', page)
    }


def test_the_fake_shows_the_captured_rows() -> None:
    """m4300_pvid.html, 10.1.5.13, firmware 12.0.13.8.

    Two columns differ, because the state does not hold them: a trunk's Tagged VLANs
    lists every VLAN it would allow, and some ports have a forbidden VLAN.
    """
    real = _cells((_FIXTURES / "m4300_pvid.html").read_text("latin-1"))
    fake = _cells(web_m4300.render_pvids(seed_m4300_24x()))
    assert real.keys() == fake.keys()
    differ = {cell for cell in real if real[cell] != fake[cell]}
    assert {column for _row, column in differ} == {"1_2_12", "1_2_13"}


def _set_pvid(mock: VirtualSwitch, port: int, vlan: int, use_async: bool) -> None:
    model = get_model(mock.state.model_key)
    host = f"127.0.0.1:{mock.http_port}"
    if not use_async:
        with HttpClient(host, mock.http_password, http_spec(model)) as session:
            HttpWriter(session, model).set_pvid(port, vlan)
        return

    async def run() -> None:
        client = AsyncHttpClient(host, mock.http_password, http_spec(model))
        async with client as session:
            await AsyncHttpWriter(session, model).set_pvid(port, vlan)

    asyncio.run(run())


@_both
def test_a_pvid_is_set_on_the_emulator(use_async: bool) -> None:
    with VirtualSwitch(model="m4300-24x", ssh=False) as mock:
        mock.state.switchport_mode[16] = _GENERAL
        before = dict(mock.state.pvids)
        _set_pvid(mock, 16, 90, use_async)
        assert mock.state.pvids == {**before, 16: 90}


@_both
def test_a_pvid_that_does_nothing_is_reported(use_async: bool) -> None:
    """In access mode the CLI's ``vlan pvid`` is accepted and does nothing."""
    with VirtualSwitch(model="m4300-24x", ssh=False) as mock:
        assert mock.state.switchport_mode[16] == _ACCESS
        with pytest.raises(WriteVerificationError, match=r"port 16.*90"):
            _set_pvid(mock, 16, 90, use_async)


@_both
def test_a_refusal_is_reported_in_the_switchs_words(
    use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(web_m4300, "apply_pvids", lambda *_: "Error! Failed to Set")
    with (
        VirtualSwitch(model="m4300-24x", ssh=False) as mock,
        pytest.raises(HttpError, match="Failed to Set"),
    ):
        _set_pvid(mock, 16, 90, use_async)


def _drop(name: str) -> Callable[[dict[str, str]], object]:
    return lambda form: form.pop(name)


def _put(name: str, value: str) -> Callable[[dict[str, str]], object]:
    return lambda form: form.update({name: value})


@pytest.mark.parametrize(
    ("change", "refused"),
    [
        (_drop("submit_flag"), False),
        (_drop("v_3_1_2"), False),
        (_drop("1.4.24.gecb_1_2"), False),
        (_drop("1.4.24.v_1_2_41"), True),
        (_put("1.4.24.v_1_2_42", "90"), True),
        (_put("1.4.24.v_1_2_40", ""), True),
        (_put("1.4.24.v_1_2_4", "4094"), True),
    ],
)
def test_the_fake_takes_only_the_form_the_page_sends(
    change: Callable[[dict[str, str]], object], refused: bool
) -> None:
    state = seed_m4300_24x()
    state.switchport_mode[5] = _GENERAL
    before = dict(state.pvids)
    form = _browser_form()
    change(form)
    assert bool(web_m4300.apply_pvids(state, form)) is refused
    assert state.pvids == before
    assert web_m4300.apply_pvids(state, _browser_form()) == ""
    assert state.pvids == {**before, 5: 4007}


class _NoTraffic:
    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"{name} was used")


@pytest.mark.parametrize(
    ("key", "needs"),
    [
        ("gsm7252ps", "_xe_portPvidConfiguration.js"),
        ("gsm7228ps", "_xe_portPvidConfiguration.js"),
        ("m4300-16x", "served HTML of its /v1/portPvidConfiguration.html"),
    ],
)
def test_the_others_say_what_is_missing(key: str, needs: str) -> None:
    model = get_model(key)
    said = support(model, Backend.HTTP, "set_pvid")
    assert said.support is Support.UNSUPPORTED
    assert "not implemented" in said.reason
    assert needs in said.reason
    with pytest.raises(UnsupportedCapabilityError) as sync:
        HttpWriter(_NoTraffic(), model).set_pvid(5, 90)
    with pytest.raises(UnsupportedCapabilityError) as aio:
        asyncio.run(AsyncHttpWriter(_NoTraffic(), model).set_pvid(5, 90))
    assert str(sync.value) == str(aio.value) == said.reason
    with VirtualSwitch(model=key, ssh=False) as mock:
        client = HttpClient(
            f"127.0.0.1:{mock.http_port}", mock.http_password, http_spec(model)
        )
        with client as session, pytest.raises(HttpError):
            session.post_form(f"{http_spec(model).pvid_path}/a1", {"submit_flag": "8"})


def test_both_facades_refuse_what_has_not_run_on_a_switch() -> None:
    model = get_model("m4300-24x")
    said = support(model, Backend.HTTP, "set_pvid")
    assert said.support is Support.UNVERIFIED
    sync = SyncSwitch(model, "192.0.2.1", http_client=_NoTraffic())
    with pytest.raises(UnsupportedCapabilityError, match="UNVERIFIED"):
        sync.set_pvid(5, 90, backend=Backend.HTTP)
    aio = AsyncSwitch(model, "192.0.2.1", http_client=_NoTraffic())
    with pytest.raises(UnsupportedCapabilityError, match="UNVERIFIED"):
        asyncio.run(aio.set_pvid(5, 90, backend=Backend.HTTP))

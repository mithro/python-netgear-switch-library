"""HTTP create_vlan/delete_vlan on gsm7252ps, against the emulator.

Both were also run on 10.1.5.23 on 2026-12-30;
``test_http_fastpath_vlan_evidence.py`` compares the emulator with that run. How a
switch refuses, a blank name, deleting a VLAN with member ports and two changes at
once were not part of it: what is tested about those here is the emulator's answer.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import time
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
import pytest

from netgear_switch.aio_api import AsyncSwitch
from netgear_switch.capabilities import Support, support
from netgear_switch.cli.main import main
from netgear_switch.errors import (
    HttpError,
    HttpUnexpectedPageError,
    ProtectedPortError,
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
from netgear_switch.virtual.state import VlanSim

if TYPE_CHECKING:
    from collections.abc import Iterator

    from netgear_switch.protocols.http.types import XuiListPage

KEY = "gsm7252ps"
PATH = "/vlanConfiguration.html"
VLAN = 4007
PROTECTED = 7
_LAYOUT = endpoints.http_spec(get_model(KEY)).vlan_rows_layout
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
    body = forms.xui_vlan_add_form(live.page(), layout=_LAYOUT, vlan=VLAN, name="x")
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
    body = forms.xui_vlan_add_form(live.page(), layout=_LAYOUT, vlan=VLAN, name="x")
    before = live.names()
    live.client.post_form(f"{PATH}/a1", {**body, **change})
    assert live.names() == before


@pytest.mark.parametrize(
    "missing", ["1.1.14.gecb302", "1.1.14.v_2_1_1", "v_4_1_1", "v_6_1_4"]
)
def test_emulator_ignores_an_incomplete_delete(live: _Live, missing: str) -> None:
    page = live.page()
    body = forms.xui_vlan_delete_form(page, page.rows[1], layout=_LAYOUT)
    del body[missing]
    before = live.names()
    live.client.post_form(f"{PATH}/a1", body)
    assert live.names() == before


def test_the_switch_refusal_is_reported(live: _Live) -> None:
    """The page's own message reaches the caller through ``err_msg``."""
    body = forms.xui_vlan_add_form(live.page(), layout=_LAYOUT, vlan=5000, name="x")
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


_WRITES = pytest.mark.parametrize(
    ("op", "args"), [("create_vlan", (VLAN, "x")), ("delete_vlan", (141,))]
)
_BOTH_APIS = pytest.mark.parametrize("use_async", [False, True])


def _edit_pages(
    monkeypatch: pytest.MonkeyPatch, old: str, new: str, *, after_write: bool
) -> list[str]:
    """Replace ``old`` in each page served; returns the log of requests."""
    respond = web_gsm7252ps_vlan.respond
    log: list[str] = []

    def edited(state: object, path: str, form: dict[str, str]) -> str:
        log.append("POST" if form else "GET")
        html = respond(state, path, form)  # type: ignore[arg-type]
        if form or (after_write and "POST" not in log):
            return html
        assert html.count(old) == 1
        return html.replace(old, new)

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", edited)
    return log


@_BOTH_APIS
@_WRITES
@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('VALUE="wifi"', 'VALUE="renamed"'),
        ('v_2_1_3 VALUE="Default"', 'v_2_1_3 VALUE="Static"'),
        ('NAME=v_4_1_1 VALUE="4093"', 'NAME=v_4_1_1 VALUE="1"'),
        ('VALUE="Descending"', 'VALUE="Ascending"'),
    ],
    ids=["name", "type", "allocation-base", "allocation-policy"],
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
def test_losing_another_vlan_is_not_a_success(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    respond = web_gsm7252ps_vlan.respond

    def lossy(state: object, path: str, form: dict[str, str]) -> str:
        answer = respond(state, path, form)  # type: ignore[arg-type]
        if form:
            live.state.vlans.pop(141, None)
        return answer

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", lossy)
    with pytest.raises(WriteVerificationError):
        live.run("create_vlan", VLAN, "x", use_async=use_async)


@_BOTH_APIS
def test_a_delete_that_hit_the_wrong_row_is_reported(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The race: the table changes after the read, and the index is obeyed."""
    respond = web_gsm7252ps_vlan.respond
    victim: list[int] = []

    def obeys_the_index(state: object, path: str, form: dict[str, str]) -> str:
        if not form:
            return respond(state, path, form)  # type: ignore[arg-type]
        index = next(int(k.split(".")[1]) for k in form if k.endswith("gecb302"))
        live.state.vlans[2] = dataclasses.replace(live.state.vlans[141], name="new")
        victim.append(sorted(live.state.vlans)[index])
        del live.state.vlans[victim[0]]
        return web_gsm7252ps_vlan.render(live.state, path)

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", obeys_the_index)
    with pytest.raises(WriteVerificationError) as error:
        live.run("delete_vlan", 141, use_async=use_async)
    assert victim != [141]
    assert str(victim[0]) not in error.value.after.vlans  # type: ignore[attr-defined]


@_BOTH_APIS
@_WRITES
def test_the_page_is_read_immediately_before_the_write(
    live: _Live,
    op: str,
    args: tuple[object, ...],
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    live.client.login()
    requests: list[str] = []
    for client in (HttpClient, AsyncHttpClient):
        for method in ("get_page", "post_form"):
            real = getattr(client, method)

            def spy(
                self: object,
                *a: object,
                _real: object = real,
                _name: str = method,
                **kw: object,
            ) -> object:
                requests.append(_name)
                return _real(self, *a, **kw)  # type: ignore[operator]

            monkeypatch.setattr(client, method, spy)
    live.run(op, *args, use_async=use_async)
    assert requests == ["get_page", "post_form", "get_page"]


_CELL = 'NAME=1.13.14.v_2_1_1 VALUE="141">'
_BOX = 'name="1.13.14.gecb302" xgc >'
_NO_BOX = "cannot be selected"
_LABELS = "labels its buttons"
_FIELDS = "unexpected fields"


@_BOTH_APIS
@pytest.mark.parametrize(
    ("op", "old", "new", "message"),
    [
        ("delete_vlan", _BOX, 'name="1.13.14.gecb302" xgc DISABLED>', _NO_BOX),
        ("delete_vlan", _BOX, ">", _NO_BOX),
        ("create_vlan", 'VALUE="ADD"', 'VALUE="DELETE"', _LABELS),
        ("delete_vlan", 'VALUE="DELETE"', 'VALUE="ADD"', _LABELS),
        ("create_vlan", 'v_6_1_4 VALUE="APPLY"', 'v_6_1_4 VALUE="CANCEL"', _LABELS),
        (
            "delete_vlan",
            _CELL,
            _CELL + '<INPUT TYPE=hidden NAME=v_1_1_1 VALUE="Enable">',
            _FIELDS,
        ),
        (
            "delete_vlan",
            _CELL,
            _CELL + '<INPUT TYPE=hidden NAME=1.0.14.v_2_1_4 VALUE="Delete">',
            _FIELDS,
        ),
        ("create_vlan", 'NAME="clazz_information"', "", _FIELDS),
        ("delete_vlan", 'NAME="clazz_information"', "", _FIELDS),
        ("delete_vlan", 'v_2_1_1 VALUE="4"', 'v_2_1_1 VALUE="141"', "shown twice"),
    ],
)
def test_nothing_is_sent_from_a_malformed_page(
    live: _Live,
    op: str,
    old: str,
    new: str,
    message: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = _edit_pages(monkeypatch, old, new, after_write=False)
    args = (VLAN, "x") if op == "create_vlan" else (141,)
    with pytest.raises(HttpUnexpectedPageError, match=message):
        live.run(op, *args, use_async=use_async)
    assert log == ["GET"]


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
def test_the_facades_still_gate_an_unverified_page(
    op: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mechanism, for the next model whose write has not been run live."""
    spec = dataclasses.replace(endpoints._SPECS[KEY], vlan_rows_verified=False)
    monkeypatch.setitem(endpoints._SPECS, KEY, spec)
    verdict = support(KEY, Backend.HTTP, op)
    assert verdict.support is Support.UNVERIFIED
    args = (VLAN, "x") if op == "create_vlan" else (VLAN,)
    client = _NoTraffic()
    sync = SyncSwitch(get_model(KEY), host="192.0.2.1", http_client=client)  # type: ignore[arg-type]
    aio = AsyncSwitch(get_model(KEY), host="192.0.2.1", http_client=client)  # type: ignore[arg-type]
    with pytest.raises(UnsupportedCapabilityError, match="no live write has been run"):
        getattr(sync, op)(*args, backend=Backend.HTTP)
    with pytest.raises(UnsupportedCapabilityError, match="no live write has been run"):
        asyncio.run(getattr(aio, op)(*args, backend=Backend.HTTP))


def _facade(
    live: _Live, op: str, *args: object, use_async: bool, **kwargs: object
) -> None:
    """One call through the public API, over HTTP only."""
    options = {
        "http_password": "password",
        "protected_ports": frozenset({PROTECTED}),
        "backend": Backend.HTTP,
    }
    if not use_async:
        switch = SyncSwitch(live.model, live.host, **options)  # type: ignore[arg-type]
        getattr(switch, op)(*args, **kwargs)
        return
    aio = AsyncSwitch(live.model, live.host, **options)  # type: ignore[arg-type]
    asyncio.run(getattr(aio, op)(*args, **kwargs))


def _posts(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """The forms sent to the VLAN Configuration page from now on."""
    respond = web_gsm7252ps_vlan.respond
    sent: list[dict[str, str]] = []

    def record(state: object, path: str, form: dict[str, str]) -> str:
        if form:
            sent.append(dict(form))
        return respond(state, path, form)  # type: ignore[arg-type]

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", record)
    return sent


@_BOTH_APIS
def test_the_facades_create_and_delete(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    for op in ("create_vlan", "delete_vlan"):
        assert support(KEY, Backend.HTTP, op).supported
    sent = _posts(monkeypatch)
    before = live.names()
    _facade(live, "create_vlan", VLAN, "x", use_async=use_async)
    assert live.names() == {**before, VLAN: "x"}
    _facade(live, "delete_vlan", VLAN, use_async=use_async)
    assert live.names() == before
    assert len(sent) == 2


@_BOTH_APIS
def test_the_protected_port_guard_runs_before_a_delete(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = _posts(monkeypatch)
    live.state.vlans[VLAN] = VlanSim(name="x", member={PROTECTED})
    with pytest.raises(ProtectedPortError, match=rf"\[{PROTECTED}\]"):
        _facade(live, "delete_vlan", VLAN, use_async=use_async)
    assert sent == []
    assert VLAN in live.state.vlans
    _facade(live, "delete_vlan", VLAN, use_async=use_async, force=True)
    assert len(sent) == 1
    assert VLAN not in live.state.vlans


@pytest.fixture
def inventory(live: _Live, tmp_path: Path) -> str:
    path = tmp_path / "switches.toml"
    path.write_text(
        f'[switches.sw]\nhost = "{live.host}"\nmodel = "{KEY}"\n'
        f"protected_ports = [{PROTECTED}]\n"
        'snmp.community = "public"\nhttp.password = "password"\n'
    )
    path.chmod(0o600)  # required, as it holds a password
    return str(path)


def test_the_command_line_creates_and_deletes(
    live: _Live, inventory: str, capsys: pytest.CaptureFixture[str]
) -> None:
    def ngsw(*args: str) -> tuple[int, str]:
        where = ["--config", inventory, "--switch", "sw", "--backend", "http"]
        code = main([*where, "vlan", *args, "--yes"])
        shown = capsys.readouterr()
        return code, shown.out + shown.err

    before = live.names()
    code, output = ngsw("create", str(VLAN), "x")
    assert (code, live.names()) == (0, {**before, VLAN: "x"}), output
    live.state.vlans[VLAN].member.add(PROTECTED)
    code, output = ngsw("delete", str(VLAN))
    assert code != 0
    assert "protected port" in output
    assert VLAN in live.state.vlans
    code, output = ngsw("delete", str(VLAN), "--force")
    assert (code, live.names()) == (0, before), output


def test_the_mcp_tools_create_and_delete(live: _Live, inventory: str) -> None:
    server = pytest.importorskip("netgear_switch.mcp.server")
    pytest.importorskip("mcp")
    srv = server.build_server(env={"NGSW_MCP_ALLOW_WRITES": "1"})

    def call(tool: str, **args: object) -> dict[str, object]:
        where = {"switch": "sw", "config": inventory, "backend": "http"}
        result = asyncio.run(srv.call_tool(tool, {**where, **args}))
        content = result[0] if isinstance(result, tuple) else result
        content = getattr(content, "content", content)
        answer = json.loads(content[0].text)
        assert isinstance(answer, dict)
        return answer

    before = live.names()
    assert call("create_vlan", vlan=VLAN, name="x")["ok"] is True
    assert live.names() == {**before, VLAN: "x"}
    live.state.vlans[VLAN].member.add(PROTECTED)
    assert "protected port" in str(call("delete_vlan", vlan=VLAN)["error"])
    assert VLAN in live.state.vlans
    assert call("delete_vlan", vlan=VLAN, force=True)["ok"] is True
    assert live.names() == before


@_BOTH_APIS
def test_the_vlan_page_may_take_longer_than_other_pages(
    live: _Live, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The live run took up to 17.3 s for the three requests of one write."""
    waits: list[tuple[str, float]] = []
    for client in (httpx.Client, httpx.AsyncClient):
        real = client.send

        def spy(
            self: object, request: httpx.Request, _real: object = real, **kw: object
        ) -> object:
            waits.append((request.url.path, request.extensions["timeout"]["read"]))
            return _real(self, request, **kw)  # type: ignore[operator]

        monkeypatch.setattr(client, "send", spy)
    _facade(live, "create_vlan", VLAN, "x", use_async=use_async)
    login = [(path, wait) for path, wait in waits if not path.startswith(PATH)]
    assert login
    assert {wait for _, wait in login} == {15.0}
    assert waits[len(login) :] == [(PATH, 60.0), (f"{PATH}/a1", 60.0), (PATH, 60.0)]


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


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("op", ["create_vlan", "delete_vlan"])
def test_a_write_that_times_out_was_sent_with_an_unknown_outcome(
    live: _Live, op: str, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The switch has done it, but its answer comes too late to be seen."""
    if op == "delete_vlan":
        live.run("create_vlan", VLAN, "x")
    respond = web_gsm7252ps_vlan.respond

    def late(state: object, path: str, form: dict[str, str]) -> str:
        answer = respond(state, path, form)  # type: ignore[arg-type]
        if form:
            time.sleep(1.5)
        return answer

    monkeypatch.setattr(web_gsm7252ps_vlan, "respond", late)
    posts = _count_posts(monkeypatch, f"{PATH}/a1")
    monkeypatch.setattr(
        "netgear_switch.transport.http.client._VLAN_ROWS_TIMEOUT",
        httpx.Timeout(15.0, read=0.5),
    )
    args = (VLAN, "x") if op == "create_vlan" else (VLAN,)
    with pytest.raises(HttpError, match=f"POST {PATH}/a1 was sent, outcome unknown"):
        live.run(op, *args, use_async=use_async)
    assert len(posts) == 1  # never sent twice
    assert (VLAN in live.names()) is (op == "create_vlan")

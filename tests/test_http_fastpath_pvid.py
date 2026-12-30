"""HTTP ``set_pvid`` on the FASTPATH models: what is built, and what is refused.

Three models have a request, each taken from its own page and scripts. The gsm7252ps's
has run on a switch. The m4300-16x names the capture that is missing.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
from dataclasses import dataclass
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
from netgear_switch.protocols.http import parse
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import Backend, get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.virtual import web_gsm7228ps, web_gsm7252ps, web_m4300
from netgear_switch.virtual.seed import (
    seed_gsm7228ps,
    seed_gsm7252ps,
    seed_m4300_24x,
)
from netgear_switch.virtual.server import VirtualSwitch
from netgear_switch.virtual.state import VlanSim

if TYPE_CHECKING:
    from netgear_switch.virtual.state import VirtualSwitchState

_FIXTURES = Path(__file__).parent / "fixtures" / "http"
_ACCESS, _GENERAL = 1, 3
_both = pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])


@dataclass(frozen=True)
class _Case:
    """A model, its captured pages, and the port the browser run changed."""

    key: str
    fake: Any  # the emulator's module
    pvid_page: str
    vlan_page: str
    row: str
    port: int
    vlan: int  # another one that the switch has

    @property
    def path(self) -> str:
        path = http_spec(get_model(self.key)).pvid_path
        assert path is not None
        return path

    def captured(self) -> str:
        return (_FIXTURES / self.pvid_page).read_text("latin-1")

    def ifname(self, port: int) -> str:
        """The switch's own name for ``port``, from the captured page."""
        unit, _, count = self.row.split(".")
        return _cells(self.captured())[f"{unit}.{port - 1}.{count}", "1_2_1"]

    def let_the_pvid_count(self, state: VirtualSwitchState) -> None:
        if self.key == "m4300-24x":  # seeded in access mode; the others are not
            state.switchport_mode[self.port] = _GENERAL

    def switch(self) -> VirtualSwitch:
        mock = VirtualSwitch(model=self.key, ssh=False)
        self.let_the_pvid_count(mock.state)
        return mock


_SEEDS = {
    "gsm7252ps": seed_gsm7252ps,
    "gsm7228ps": seed_gsm7228ps,
    "m4300-24x": seed_m4300_24x,
}
_CASES = [
    _Case(
        "gsm7252ps",
        web_gsm7252ps,
        "gsm7252ps_portPvidConfiguration.html",
        "gsm7252ps_vlanStatus.html",
        "1.5.52",
        6,
        5,
    ),
    _Case(
        "gsm7228ps",
        web_gsm7228ps,
        "gsm7228ps_portPvidConfiguration.html",
        "gsm7228ps_vlanStatus.html",
        "1.48.52",
        49,
        5,
    ),
    _Case(
        "m4300-24x",
        web_m4300,
        "m4300_pvid.html",
        "m4300_vlanstatus.html",
        "1.4.24",
        5,
        90,
    ),
]
_built = pytest.mark.parametrize("case", _CASES, ids=lambda c: c.key)
_with_lists = pytest.mark.parametrize("case", _CASES[1:], ids=lambda c: c.key)


def _browser_form(case: _Case, run: str = "apply") -> dict[str, str]:
    recorded = json.loads(
        (_FIXTURES / "fastpath_pvid_submitted_forms.json").read_text()
    )[case.key]["runs"][run]
    assert recorded["problems"] == []
    sent = recorded["sent"][0]
    assert sent["action"] == f"{case.path}/a1"
    fields = dict(sent["fields"])
    assert len(fields) == len(sent["fields"])
    return fields


class _Page:
    """A session that serves the captured pages and keeps what is posted."""

    def __init__(self, case: _Case, pvid_page: str | None = None) -> None:
        self.case = case
        self.pvid_page = case.captured() if pvid_page is None else pvid_page
        self.posts: list[tuple[str, dict[str, str]]] = []

    def get_page(self, path: str) -> str:
        if path == self.case.path:
            return self.pvid_page
        return (_FIXTURES / self.case.vlan_page).read_text("latin-1")

    def post_form(self, path: str, form: dict[str, str]) -> str:
        self.posts.append((path, form))
        return self.pvid_page


def _assert_sent_like_the_page(page: _Page, run: str) -> None:
    case = page.case
    with pytest.raises(WriteVerificationError):  # the capture does not change
        HttpWriter(page, get_model(case.key)).set_pvid(case.port, case.vlan)
    [(path, form)] = page.posts
    browser = _browser_form(case, run)
    assert path == f"{case.path}/a1"
    assert form.pop(f"{case.row}.v_1_2_4") == str(case.vlan)
    assert browser.pop(f"{case.row}.v_1_2_4") == "4007"
    # Left out, as in the port page's request, which has run on these switches, and in
    # the PVID requests that ran on 10.1.5.23.
    for name in (
        "v_1_1_1_extn",
        "v_1_3_1_extn",
        "inputBox_interface_1_1_2",
        "inputBox_interface_1_3_2",
    ):
        del browser[name]
    assert form == browser


@_built
def test_the_writer_sends_what_the_page_sends(case: _Case) -> None:
    _assert_sent_like_the_page(_Page(case), "apply")


@_with_lists
def test_a_vlan_list_too_long_to_show_is_not_sent(case: _Case) -> None:
    shown = f'NAME={case.row}.v_1_2_41 VALUE="'
    before, found, after = case.captured().partition(shown)
    assert found
    after = after[after.index('"') :]
    page = _Page(case, f"{before}{found}Exceeded data limit to display{after}")
    _assert_sent_like_the_page(page, "apply_list_too_long")


@_built
def test_the_kind_of_button_does_not_matter(case: _Case) -> None:
    assert _browser_form(case, "apply_text_button") == _browser_form(case)


def _cells(page: str) -> dict[tuple[str, str], str]:
    return {
        (m[1], m[2]): html.unescape(m[3])
        for m in re.finditer(r'NAME=(1\.\d+\.\d+)\.v_(\w+) VALUE="([^"]*)"', page)
    }


def _names(page: str) -> set[str]:
    return set(re.findall(r'name="(1\.\d+\.\d+\.gecb\w+)"', page))


@_built
def test_the_fake_shows_the_captured_rows(case: _Case) -> None:
    """10.1.5.22; 10.1.5.11, firmware 6.6.4.26; 10.1.5.13, firmware 12.0.13.8.

    What differs is not in the state. gsm7252ps: Current PVID is 0 on two ports of a
    LAG. m4300-24x: a trunk's Tagged VLANs lists every VLAN it would allow, and some
    ports have a forbidden VLAN.
    """
    captured, rendered = case.captured(), case.fake.render_pvids(_SEEDS[case.key]())
    real, fake = _cells(captured), _cells(rendered)
    assert real.keys() == fake.keys()
    assert _names(captured) == _names(rendered)
    differ = {cell for cell in real if real[cell] != fake[cell]}
    if case.key == "m4300-24x":
        assert {column for _row, column in differ} == {"1_2_12", "1_2_13"}
    elif case.key == "gsm7252ps":
        assert differ == {("1.49.52", "1_2_9"), ("1.50.52", "1_2_9")}
    else:
        assert differ == set()


def _inputs(page: str) -> dict[str, str]:
    """Name and value of every input but the ports' rows."""
    found = {}
    for tag in re.findall(r"(?i)<input[^>]*>", page):
        if name := re.search(r'(?i)\bname="?([^"\s>]+)', tag):
            value = re.search(r'(?i)\bvalue="([^"]*)"', tag)
            found[name[1]] = html.unescape(value[1]) if value else ""
    return {k: v for k, v in found.items() if not re.match(r"1\.\d+\.", k)}


@_built
def test_the_fake_page_has_every_input_of_the_captured_one(case: _Case) -> None:
    assert _inputs(case.fake.render_pvids(_SEEDS[case.key]())) == _inputs(
        case.captured()
    )


@_both
def test_the_fake_answers_an_apply_as_the_gsm7252ps_did(
    use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """10.1.5.23, firmware 10.0.0.53, 2026-12-30: PVID 1 -> 4001 -> 1 on 1/0/45."""
    measured = json.loads((_FIXTURES / "gsm7252ps_pvid_apply_replies.json").read_text())
    writer = "AsyncHttpWriter" if use_async else "HttpWriter"
    posts = [p for p in measured["posts"] if p["writer"] == writer]
    assert [p["form"]["1.44.52.v_1_2_4"] for p in posts] == ["4001", "1"]
    forms: list[dict[str, str]] = []
    replies: list[str] = []
    apply_pvids, render_pvids = web_gsm7252ps.apply_pvids, web_gsm7252ps.render_pvids

    def apply(state: VirtualSwitchState, form: dict[str, str]) -> str:
        forms.append(form)
        return apply_pvids(state, form)

    def render(state: VirtualSwitchState, *, err_msg: str | None = None) -> str:
        page = render_pvids(state, err_msg=err_msg)
        if len(replies) < len(forms):  # the first one after a POST is its answer
            replies.append(page)
        return page

    monkeypatch.setattr(web_gsm7252ps, "apply_pvids", apply)
    monkeypatch.setattr(web_gsm7252ps, "render_pvids", render)
    mock = _CASES[0].switch()
    mock.state.pvids[45] = 1
    mock.state.vlans[4001] = VlanSim(name="ngsw-test")
    with mock:
        _set_pvid(mock, 45, 4001, use_async)
        _set_pvid(mock, 45, 1, use_async)
    assert len(replies) == len(posts)
    for post, form, reply in zip(posts, forms, replies, strict=True):
        assert {k: v for k, v in form.items() if v or k in post["form"]} == post["form"]
        real, page = post["reply"], parse.parse_xui_list_page(reply)
        assert page.action == real["action"]
        assert dict(page.hidden) == real["hidden"]
        assert dict(page.nav) == real["nav"]
        assert dict(page.buttons) == real["buttons"]
        assert len(page.rows) == real["rows"]
        assert dict(page.rows[44].fields) == real["row"]
        inputs = _inputs(reply)
        assert {k: inputs[k] for k in real["match"]} == real["match"]
    was, now = _cells(replies[0]), _cells(replies[1])
    changed = [
        f"{row}.v_{column}"
        for (row, column) in was
        if was[row, column] != now[row, column]
    ]
    assert sorted(changed) == posts[1]["reply"]["changed_since_the_last_reply"]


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


@_built
@_both
def test_a_pvid_is_set_on_the_emulator(case: _Case, use_async: bool) -> None:
    with case.switch() as mock:
        before = dict(mock.state.pvids)
        assert before[case.port] != case.vlan
        _set_pvid(mock, case.port, case.vlan, use_async)
        assert mock.state.pvids == {**before, case.port: case.vlan}


@_with_lists
@_both
def test_a_pvid_that_does_nothing_is_reported(case: _Case, use_async: bool) -> None:
    """In access mode the CLI's ``vlan pvid`` is accepted and does nothing."""
    mock = case.switch()
    if case.key == "m4300-24x":
        mock.state.switchport_mode[case.port] = _ACCESS
    else:
        mock.state.ports[case.port].switchport_mode = "access"
    with (
        mock,
        pytest.raises(WriteVerificationError, match=rf"port {case.port}.*{case.vlan}"),
    ):
        _set_pvid(mock, case.port, case.vlan, use_async)


def _also(
    monkeypatch: pytest.MonkeyPatch, case: _Case, cells: dict[tuple[int, str], str]
) -> None:
    """Once a PVID is applied, the page shows ``cells`` as well: port, column, text."""
    apply_pvids, pvid_cells = case.fake.apply_pvids, case.fake._pvid_cells
    applied = []

    def apply(state: VirtualSwitchState, form: dict[str, str]) -> str:
        err: str = apply_pvids(state, form)
        applied.append(form)
        return err

    def shown(state: VirtualSwitchState, port: int) -> list[tuple[str, ...]]:
        row = pvid_cells(state, port)
        assert all(c in {cell[0] for cell in row} for p, c in cells if p == port)
        if not applied:
            return list(row)
        return [(c[0], cells.get((port, c[0]), c[1]), *c[2:]) for c in row]

    monkeypatch.setattr(case.fake, "apply_pvids", apply)
    monkeypatch.setattr(case.fake, "_pvid_cells", shown)


@_built
@_both
def test_another_ports_pvid_must_not_change(
    case: _Case, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    apply_pvids, pvids = case.fake.apply_pvids, _SEEDS[case.key]().pvids
    other = next(p for p in pvids if p != case.port and pvids[p] != case.vlan)

    def apply(state: VirtualSwitchState, form: dict[str, str]) -> str:
        err: str = apply_pvids(state, form)
        state.pvids[other] = case.vlan
        return err

    monkeypatch.setattr(case.fake, "apply_pvids", apply)
    with case.switch() as mock:
        name = case.ifname(other)
        with pytest.raises(WriteVerificationError, match=f"{name} PVID went from"):
            _set_pvid(mock, case.port, case.vlan, use_async)


@_with_lists
@_both
@pytest.mark.parametrize("off", [0, 1], ids=["this port", "another port"])
def test_vlan_membership_must_not_change(
    case: _Case, use_async: bool, off: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    apply_pvids, port = case.fake.apply_pvids, case.port + off

    def apply(state: VirtualSwitchState, form: dict[str, str]) -> str:
        err: str = apply_pvids(state, form)
        vlan = next(v for v in state.vlans.values() if port not in v.member)
        vlan.member.add(port)
        return err

    monkeypatch.setattr(case.fake, "apply_pvids", apply)
    with case.switch() as mock:
        name = case.ifname(port)
        with pytest.raises(WriteVerificationError) as raised:
            _set_pvid(mock, case.port, case.vlan, use_async)
    assert f"PVID for port {case.port} is {case.vlan}, but" in str(raised.value)
    for label in ("VLAN Member", "VLAN Tag", "Tagged VLANs"):
        assert f"{name} {label} went from" in str(raised.value)


@_built
@_both
@pytest.mark.parametrize(
    ("column", "text", "label"),
    [
        ("1_2_5", "VLAN Only", "Acceptable Frame Types"),
        ("1_2_6", "Other", "Ingress Filtering"),
        ("1_2_8", "7", "Port Priority"),
    ],
)
def test_a_ports_other_settings_must_not_change(
    case: _Case,
    use_async: bool,
    column: str,
    text: str,
    label: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _also(monkeypatch, case, {(case.port, column): text})
    with (
        case.switch() as mock,
        pytest.raises(WriteVerificationError, match=f"{label} went .* to '{text}'"),
    ):
        _set_pvid(mock, case.port, case.vlan, use_async)


@_built
@_both
def test_a_row_must_not_disappear(
    case: _Case, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    apply_pvids = case.fake.apply_pvids

    def apply(state: VirtualSwitchState, form: dict[str, str]) -> str:
        err: str = apply_pvids(state, form)
        del state.pvids[case.port + 1]
        return err

    monkeypatch.setattr(case.fake, "apply_pvids", apply)
    with (
        case.switch() as mock,
        pytest.raises(WriteVerificationError, match="'shown' to None"),
    ):
        _set_pvid(mock, case.port, case.vlan, use_async)


@_built
@_both
def test_what_changes_by_itself_does_not_fail_a_good_write(
    case: _Case, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ASSUMED to: a link or LAG that comes up, and VLANs that GVRP adds."""
    here, other = case.port, case.port + 1
    cells = {(other, "1_2_10"): "Other", (here, "1_2_10"): "Other"}
    if case.key == "gsm7252ps":
        cells |= {(other, "1_2_9"): "0", (here, "1_2_9"): "0"}
    else:
        vlans = _SEEDS[case.key]().vlans
        members = [str(v) for v in sorted(vlans) if other in vlans[v].member]
        cells[other, "1_2_41"] = ",".join([*members, "4000"])
        cells[other, "1_2_14"] = "4000"
    _also(monkeypatch, case, cells)
    with case.switch() as mock:
        _set_pvid(mock, case.port, case.vlan, use_async)
        assert mock.state.pvids[case.port] == case.vlan


@_both
def test_a_current_pvid_that_is_neither_fails(
    use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _CASES[0]
    _also(monkeypatch, case, {(case.port + 1, "1_2_9"): "4000"})
    with (
        case.switch() as mock,
        pytest.raises(WriteVerificationError, match="Current PVID went"),
    ):
        _set_pvid(mock, case.port, case.vlan, use_async)


@_both
def test_a_lag_ports_pvid_passes_though_it_is_not_in_effect(
    use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ports 50 and 51 of 10.1.5.22 (gsm7252ps, 10.0.0.53) show Current PVID 0."""
    case, port = _CASES[0], 50
    pvid_cells = case.fake._pvid_cells

    def shown(state: VirtualSwitchState, of: int) -> list[tuple[str, str]]:
        return [
            (c, "0" if of == port and c == "1_2_9" else text)
            for c, text in pvid_cells(state, of)
        ]

    monkeypatch.setattr(case.fake, "_pvid_cells", shown)
    with case.switch() as mock:
        _set_pvid(mock, port, case.vlan, use_async)
        assert mock.state.pvids[port] == case.vlan


@_built
@_both
def test_a_refusal_is_reported_in_the_switchs_words(
    case: _Case, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(case.fake, "apply_pvids", lambda *_: "Error! Failed to Set")
    with (
        case.switch() as mock,
        pytest.raises(HttpError, match="Failed to Set"),
    ):
        _set_pvid(mock, case.port, case.vlan, use_async)


@_built
def test_the_fake_takes_only_the_form_the_page_sends(case: _Case) -> None:
    state = _SEEDS[case.key]()
    case.let_the_pvid_count(state)
    before = dict(state.pvids)
    good = _browser_form(case)
    checkbox = next(name for name in good if ".gecb" in name)
    for ignored in ("submit_flag", "v_3_1_2", checkbox):
        form = {k: v for k, v in good.items() if k != ignored}
        assert case.fake.apply_pvids(state, form) == ""
        assert state.pvids == before
    cells = [name for name in good if f"{case.row}.v_" in name]
    assert len(cells) == len({c for r, c in _cells(case.captured()) if r == case.row})
    for name in cells:
        for form in (
            {k: v for k, v in good.items() if k != name},
            {**good, name: "4094"},
        ):
            assert "Failed to Set" in case.fake.apply_pvids(state, form)
            assert state.pvids == before
    assert case.fake.apply_pvids(state, good) == ""
    assert state.pvids == {**before, case.port: 4007}


class _NoTraffic:
    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"{name} was used")


def test_the_m4300_16x_says_what_is_missing() -> None:
    key, needs = "m4300-16x", "served HTML of its /v1/portPvidConfiguration.html"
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


@_both
def test_both_facades_set_a_pvid_on_the_gsm7252ps(use_async: bool) -> None:
    case = _CASES[0]
    model = get_model(case.key)
    assert support(model, Backend.HTTP, "set_pvid").support is Support.SUPPORTED
    with case.switch() as mock:
        host = f"127.0.0.1:{mock.http_port}"

        async def run() -> None:
            client = AsyncHttpClient(host, mock.http_password, http_spec(model))
            async with client as session:
                switch = AsyncSwitch(model, "192.0.2.1", http_client=session)
                await switch.set_pvid(case.port, case.vlan, backend=Backend.HTTP)

        if use_async:
            asyncio.run(run())
        else:
            with HttpClient(host, mock.http_password, http_spec(model)) as session:
                switch = SyncSwitch(model, "192.0.2.1", http_client=session)
                switch.set_pvid(case.port, case.vlan, backend=Backend.HTTP)
        assert mock.state.pvids[case.port] == case.vlan


@_with_lists
def test_both_facades_refuse_what_has_not_run_on_a_switch(case: _Case) -> None:
    model = get_model(case.key)
    said = support(model, Backend.HTTP, "set_pvid")
    assert said.support is Support.UNVERIFIED
    sync = SyncSwitch(model, "192.0.2.1", http_client=_NoTraffic())
    with pytest.raises(UnsupportedCapabilityError, match="UNVERIFIED"):
        sync.set_pvid(5, 90, backend=Backend.HTTP)
    aio = AsyncSwitch(model, "192.0.2.1", http_client=_NoTraffic())
    with pytest.raises(UnsupportedCapabilityError, match="UNVERIFIED"):
        asyncio.run(aio.set_pvid(5, 90, backend=Backend.HTTP))

"""What the captures prove about the GS110EMX VLAN writes.

``gs110emx_vlan_submitted_forms.json`` is what the GS110EMX page sent when its
buttons were pressed in a browser (``tests/browser_gs110emx_vlan_forms.py``, run on
2026-12-30). The writer and the emulator are each compared with it. The scripts
came from 10.1.5.25, .26 and .27. No form here has been sent to a switch.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from netgear_switch.protocols.http import forms, parse
from netgear_switch.virtual import web_gs110emx
from netgear_switch.virtual.seed import seed_gs110emx_fw1028

_FIX = Path(__file__).parent / "fixtures" / "http"
_HTML = (_FIX / "gs110emx_cf8021q.html").read_text()
_RUNS = json.loads((_FIX / "gs110emx_vlan_submitted_forms.json").read_text())["runs"]
_TOKEN = "GAMBITTOKEN"


def _sent(run: str) -> dict[str, str]:
    """The one form ``run`` sent. A field sent twice has the same value each time."""
    assert _RUNS[run]["problems"] == []
    (sent,) = _RUNS[run]["sent"]
    assert (sent["method"], sent["action"]) == ("post", "/iss/specific/Cf8021q.html")
    pairs = {(name, value) for name, value in sent["fields"]}
    assert len(dict(pairs)) == len(pairs)
    return dict(pairs)


def test_the_three_switches_serve_the_same_scripts() -> None:
    scripts = json.loads((_FIX / "gs110emx_vlan_scripts.json").read_text())["scripts"]
    assert {s["host"] for s in scripts} == {"10.1.5.25", "10.1.5.26", "10.1.5.27"}
    assert len(scripts) == 6
    assert len({(s["path"], s["bytes"], s["sha256"]) for s in scripts}) == 2


def test_writer_builds_the_add_form_the_page_sent() -> None:
    page = parse.parse_gs110emx_vlan_page(_HTML)
    body = forms.gs110emx_vlan_add_form(page, vlan=4007)
    assert {"Gambit": _TOKEN, **body} == _sent("add")


def test_writer_builds_the_delete_form_the_page_sent() -> None:
    page = parse.parse_gs110emx_vlan_page(_HTML)
    body = forms.gs110emx_vlan_delete_form(page, vlan=121)
    assert {"Gambit": _TOKEN, **body} == _sent("delete")


def test_a_delete_not_confirmed_sends_nothing() -> None:
    assert _RUNS["delete_not_confirmed"]["problems"] == []
    assert _RUNS["delete_not_confirmed"]["sent"] == []


def test_the_browser_sends_the_radio_button_with_every_form() -> None:
    """So the writer sends it too, and must never send another value."""
    status = {run: _sent(run)["status"] for run in _RUNS if _RUNS[run]["sent"]}
    assert status.pop("turn_off") == "Disable"
    assert set(status.values()) == {"Enable"}
    for run in ("turn_off", "turn_on"):
        assert "will erase all current VLAN settings" in _RUNS[run]["said"][0]
        assert _sent(run)["ACTION"] == ""


def test_emulated_page_is_the_real_one_byte_for_byte() -> None:
    page = web_gs110emx.render_cf8021q(seed_gs110emx_fw1028(), _TOKEN)
    assert page == _HTML


@pytest.mark.parametrize(
    ("run", "added", "removed"),
    [
        ("add", {4007}, set()),
        ("delete", set(), {121}),
        ("delete_two", set(), {99, 121}),
    ],
)
def test_emulator_accepts_exactly_what_the_page_sent(
    run: str, added: set[int], removed: set[int]
) -> None:
    state = seed_gs110emx_fw1028()
    before, pvids = dict(state.vlans), dict(state.pvids)
    answer = web_gs110emx.handle_cf8021q(state, _TOKEN, _sent(run))
    assert parse.parse_gs110emx_err_msg(answer) == ""
    assert set(state.vlans) == set(before) - removed | added
    assert all(state.vlans[vid] == before[vid] for vid in set(before) - removed)
    assert all(state.vlans[vid].member == set() for vid in added)
    assert state.pvids == pvids


def test_emulator_refuses_to_delete_the_default_vlan() -> None:
    state = seed_gs110emx_fw1028()
    before = set(state.vlans)
    answer = web_gs110emx.handle_cf8021q(state, _TOKEN, _sent("delete_default"))
    assert parse.parse_gs110emx_err_msg(answer)
    assert set(state.vlans) == before


def test_emulator_erases_every_vlan_when_the_mode_changes_either_way() -> None:
    state = seed_gs110emx_fw1028()
    web_gs110emx.handle_cf8021q(state, _TOKEN, _sent("turn_off"))
    assert not state.advanced_dot1q
    assert set(state.vlans) == set(state.pvids.values()) == {1}

    state = seed_gs110emx_fw1028()
    state.advanced_dot1q = False
    web_gs110emx.handle_cf8021q(state, _TOKEN, _sent("turn_on"))
    assert state.advanced_dot1q
    assert set(state.vlans) == {1}
    # The writer's own form would do the same to a switch with them off.
    state = seed_gs110emx_fw1028()
    state.advanced_dot1q = False
    web_gs110emx.handle_cf8021q(state, _TOKEN, _sent("add"))
    assert set(state.vlans) == {1}


@pytest.mark.parametrize("run", ["add", "delete"])
@pytest.mark.parametrize(
    "change",
    [
        {"status": None},
        {"status": "on"},
        {"selectedVLANs": None},
        {"ADD_VLANID": None},
        {"Gambit": None},
        {"ACTION": "Remove"},
        {"ACTION": ""},
        {"checkALL": "checkALL"},
        {"ADD_VLANID": "x", "selectedVLANs": "x"},
    ],
)
def test_emulator_ignores_a_form_the_page_would_not_send(
    run: str, change: dict[str, str | None]
) -> None:
    form = {**_sent(run), **change}
    state = seed_gs110emx_fw1028()
    before = set(state.vlans)
    body = {name: value for name, value in form.items() if value is not None}
    assert web_gs110emx.handle_cf8021q(state, _TOKEN, body) == ""
    assert set(state.vlans) == before


@pytest.mark.parametrize(
    ("run", "change", "message"),
    [
        ("add", {"ADD_VLANID": "4095"}, "VLAN 4095 is out of range."),
        ("add", {"ADD_VLANID": "121"}, "VLAN 121 already exists."),
        ("delete", {"selectedVLANs": "4007;"}, "VLAN 4007 does not exist."),
        (
            "delete",
            {"selectedVLANs": "121;4;"},
            "You can not remove VLAN 4. Change the PVID of port 6 first!",
        ),
    ],
)
def test_emulator_refusals_change_nothing(
    run: str, change: dict[str, str], message: str
) -> None:
    state = seed_gs110emx_fw1028()
    before = set(state.vlans)
    answer = web_gs110emx.handle_cf8021q(state, _TOKEN, {**_sent(run), **change})
    assert parse.parse_gs110emx_err_msg(answer) == message
    assert set(state.vlans) == before

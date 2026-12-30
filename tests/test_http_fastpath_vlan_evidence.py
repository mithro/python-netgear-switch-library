"""What the captures prove about the FASTPATH VLAN writes.

``gsm7252ps_vlan_submitted_forms.json`` is what the GSM7252PS page sent when its
buttons were pressed in a browser (``tests/browser_vlan_forms.py``, run on
2026-12-30). The writer and the emulator are each compared with it. The page is a
capture from 10.1.5.22 of 2026-08-02. No form here has been sent to a switch.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from netgear_switch.capabilities import Support, operation, support
from netgear_switch.errors import UnsupportedCapabilityError
from netgear_switch.http_write import (
    FASTPATH_VLAN_WRITE_MISSING,
    AsyncHttpWriter,
    HttpWriter,
)
from netgear_switch.protocols.http import forms, parse
from netgear_switch.registry import Backend, get_model
from netgear_switch.virtual import web_gsm7252ps_vlan
from netgear_switch.virtual.seed import seed_gsm7252ps

_FIX = Path(__file__).parent / "fixtures" / "http"


def _read(name: str) -> str:
    return (_FIX / name).read_text()


_PAGE = _read("gsm7252ps_vlan_configuration_live.html")
_RUNS = json.loads(_read("gsm7252ps_vlan_submitted_forms.json"))["runs"]
# Runs that differ only in how the button was drawn.
_ADDS = ("add", "add_text_button")
_DELETES = ("delete", "delete_text_button")


def _sent(run: str) -> list[dict[str, str]]:
    """Each form ``run`` sent, without the click position.

    A field sent twice has the same value both times, so a dict loses nothing.
    """
    assert _RUNS[run]["problems"] == []
    forms_sent = []
    for sent in _RUNS[run]["sent"]:
        assert sent["action"] == "/vlanConfiguration.html/a1"
        pairs = {(k, v) for k, v in sent["fields"] if k not in ("x", "y")}
        assert len(dict(pairs)) == len(pairs)
        forms_sent.append(dict(pairs))
    assert forms_sent
    return forms_sent


def test_new_vlan_goes_in_a_template_row_not_a_numbered_one() -> None:
    page = parse.parse_xui_list_page(_PAGE)
    assert page.action == "/vlanConfiguration.html/a1"
    assert page.template == {
        "v_g_2_1_1": "",
        "v_g_2_1_2": "",
        "v_g_2_1_3": "",
        "v_g_2_1_4": "Add",
    }


def test_writer_builds_the_add_form_the_page_sent() -> None:
    page = parse.parse_xui_list_page(_PAGE)
    body = forms.xui_vlan_add_form(page, vlan=4007, name="throwaway")
    assert body["v_6_1_1"] == "ADD"
    for run in _ADDS:
        assert all(sent == body for sent in _sent(run))
    blank = forms.xui_vlan_add_form(page, vlan=4007, name="")
    assert blank["v_g_2_1_2"] == ""
    assert all(sent == blank for sent in _sent("add_blank_name"))


def test_writer_builds_the_delete_form_the_page_sent() -> None:
    page = parse.parse_xui_list_page(_PAGE)
    row = page.row_for("v_2_1_1", "141")
    assert row is not None
    body = forms.xui_vlan_delete_form(page, row)
    assert body["v_6_1_2"] == "DELETE"
    for run in _DELETES:
        assert all(sent == body for sent in _sent(run))


def test_the_page_never_sends_the_reset_field() -> None:
    assert forms.XUI_VLAN_RESET_FIELD in parse.parse_xui_list_page(_PAGE).nav
    for run in _RUNS:
        assert all(forms.XUI_VLAN_RESET_FIELD not in sent for sent in _sent(run))


def test_both_buttons_send_the_apply_input() -> None:
    for run in _RUNS:
        assert all(sent["v_6_1_4"] == "APPLY" for sent in _sent(run))


def test_the_default_vlan_would_need_another_delete_form() -> None:
    """The page leaves its name out, so the writer refuses that row type."""
    page = parse.parse_xui_list_page(_PAGE)
    row = page.row_for("v_2_1_1", "1")
    assert row is not None
    body = forms.xui_vlan_delete_form(page, row)
    for sent in _sent("delete_default"):
        assert body.items() - sent.items() == {("1.0.14.v_2_1_2", "default")}


@pytest.mark.parametrize(
    ("run", "added", "removed"),
    [
        *((run, {4007: "throwaway"}, set()) for run in _ADDS),
        ("add_blank_name", {4007: ""}, set()),
        *((run, {}, {141}) for run in _DELETES),
    ],
)
def test_emulator_accepts_exactly_what_the_page_sent(
    run: str, added: dict[int, str], removed: set[int]
) -> None:
    for sent in _RUNS[run]["sent"]:
        state = seed_gsm7252ps()
        before = {vid: vlan.name for vid, vlan in state.vlans.items()}
        answer = web_gsm7252ps_vlan.respond(
            state, "/vlanConfiguration.html", dict(sent["fields"])
        )
        assert parse.parse_fastpath_err(answer) is None
        expected = {v: n for v, n in before.items() if v not in removed} | added
        assert {vid: vlan.name for vid, vlan in state.vlans.items()} == expected


def test_emulator_refuses_to_delete_the_default_vlan() -> None:
    for sent in _RUNS["delete_default"]["sent"]:
        state = seed_gsm7252ps()
        before = set(state.vlans)
        answer = web_gsm7252ps_vlan.respond(
            state, "/vlanConfiguration.html", dict(sent["fields"])
        )
        assert parse.parse_fastpath_err(answer)
        assert set(state.vlans) == before


@pytest.mark.parametrize("value", ["Disable", "Enable"])
def test_no_form_ever_carries_the_reset_field(value: str) -> None:
    """Even from a page that already shows the reset control enabled."""
    html = _PAGE.replace(
        'NAME=v_1_1_1 VALUE="Disable"', f'NAME=v_1_1_1 VALUE="{value}"'
    )
    page = parse.parse_xui_list_page(html)
    assert page.nav["v_1_1_1"] == value
    bodies = [forms.xui_vlan_add_form(page, vlan=4007, name="x")]
    bodies += [forms.xui_vlan_delete_form(page, row) for row in page.rows]
    assert len(bodies) == 15
    for body in bodies:
        assert "v_1_1_1" not in body
        assert "Enable" not in body.values()


def test_unknown_page_level_field_is_refused() -> None:
    page = parse.parse_xui_list_page(_PAGE.replace("NAME=v_4_1_1", "NAME=v_7_1_1"))
    with pytest.raises(KeyError, match="v_7_1_1"):
        forms.xui_vlan_add_form(page, vlan=4007, name="x")


@pytest.mark.parametrize(
    "name",
    ["gsm7252ps_vlanStatus.html", "gsm7228ps_vlanStatus.html", "m4300_vlanstatus.html"],
)
def test_status_pages_cannot_write(name: str) -> None:
    page = parse.parse_xui_list_page(_read(name))
    assert [label.upper() for label in page.buttons.values()] == ["REFRESH"]
    assert page.template == {}


class _NoTraffic:
    """A session that fails the test if the refusal comes after any request."""

    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"refusal must come before any request, got {name}")


@pytest.mark.parametrize("key", sorted(FASTPATH_VLAN_WRITE_MISSING))
def test_writers_and_table_give_the_same_refusal(key: str) -> None:
    model = get_model(key)
    session = _NoTraffic()
    sync = HttpWriter(session, model)  # type: ignore[arg-type]
    aio = AsyncHttpWriter(session, model)  # type: ignore[arg-type]
    for op in ("create_vlan", "delete_vlan"):
        verdict = support(model, Backend.HTTP, operation(op))
        assert verdict.support is Support.UNSUPPORTED
        assert "not implemented" in verdict.reason
        assert FASTPATH_VLAN_WRITE_MISSING[key] in verdict.reason
        args = (4007, "x") if op == "create_vlan" else (4007,)
        with pytest.raises(UnsupportedCapabilityError) as sync_error:
            getattr(sync, op)(*args)
        with pytest.raises(UnsupportedCapabilityError) as aio_error:
            asyncio.run(getattr(aio, op)(*args))
        assert str(sync_error.value) == str(aio_error.value) == verdict.reason

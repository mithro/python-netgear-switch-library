"""HttpWriter.set_vlan_membership on the GS110EMX, against the faithful mock.

The apply shape, its single-VLAN scope and its refusal were MEASURED on
gs110emx1 (10.1.5.25, firmware 1.0.2.8) on 2026-10-14 against throwaway VLAN
4001 and link-down port 2 -- see ``web_gs110emx.handle_vlan_membership``.
Before this, the GS110EMX fell through to the gs305ep/gs105pe flow, which
selects with ``VLAN_ID`` alone and needs a CSRF ``hash`` this page does not have.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch.errors import (
    HttpError,
    HttpUnexpectedPageError,
    ProtectedPortError,
    WriteVerificationError,
)
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import VlanMode
from netgear_switch.protocols.http import parse
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.virtual import web_gs110emx
from netgear_switch.virtual.seed import seed_gs110emx_fw1028
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.filterwarnings(
    "error::ResourceWarning", "error::pytest.PytestUnraisableExceptionWarning"
)

_MODEL = get_model("gs110emx")
_SPEC = http_spec(_MODEL)
_PAGE = "/iss/specific/vlanMembership.html"


class _Recording:
    """Wraps a real session and records every POST body it carries."""

    def __init__(self, inner: HttpClient) -> None:
        self._inner = inner
        self.posts: list[tuple[str, dict[str, str]]] = []

    def login(self) -> None:
        self._inner.login()

    def get_page(self, path: str) -> str:
        return self._inner.get_page(path)

    def post_form(self, path: str, data: dict[str, str]) -> str:
        self.posts.append((path, dict(data)))
        return self._inner.post_form(path, data)


@pytest.fixture
def emx() -> Iterator[tuple[VirtualSwitch, _Recording]]:
    sw = VirtualSwitch(model="gs110emx")
    sw.state = seed_gs110emx_fw1028()
    # The web UI's reading of VLAN 4 port 6; the seed holds NSDP's, which differs
    # on the real unit. Unexplained, tracked in issue #20.
    sw.state.vlans[4].untagged = {6}
    sw.start()
    client = HttpClient(f"127.0.0.1:{sw.http_port}", "password", _SPEC)
    client.login()
    try:
        yield sw, _Recording(client)
    finally:
        client.close()
        sw.stop()


def _snapshot(sw: VirtualSwitch) -> dict[int, tuple[frozenset[int], frozenset[int]]]:
    return {
        vid: (frozenset(v.member), frozenset(v.untagged))
        for vid, v in sw.state.vlans.items()
    }


def test_sets_one_port_through_all_three_modes(
    emx: tuple[VirtualSwitch, _Recording],
) -> None:
    sw, session = emx
    writer = HttpWriter(session, _MODEL)
    before, pvids = _snapshot(sw), dict(sw.state.pvids)

    writer.set_vlan_membership(90, 2, VlanMode.EXCLUDED)
    assert sw.state.vlans[90].member == set(range(1, 11)) - {2}
    writer.set_vlan_membership(90, 2, VlanMode.UNTAGGED)
    assert sw.state.vlans[90].member == set(range(1, 11))
    assert sw.state.vlans[90].untagged == {2}
    writer.set_vlan_membership(90, 2, VlanMode.TAGGED)

    # Back where it started, and nothing else ever moved.
    assert _snapshot(sw) == before
    assert sw.state.pvids == pvids


def test_wire_shape_is_the_browsers(emx: tuple[VirtualSwitch, _Recording]) -> None:
    """Select from the shown VLAN, then the Apply: ``vlanIdSel == VLAN_ID`` with
    the device's own ``hiddenMem`` changed in ONE position and ``ACTION`` empty
    (the page's ``submitForm()`` never sets it)."""
    _, session = emx
    HttpWriter(session, _MODEL).set_vlan_membership(90, 2, VlanMode.EXCLUDED)
    select = {"VLAN_ID": "90", "vlanIdSel": "1"}
    assert session.posts == [
        (_PAGE, select),
        (
            _PAGE,
            {
                "VLAN_ID": "90",
                "vlanIdSel": "90",
                "hiddenMem": "2322222222",
                "ACTION": "",
            },
        ),
        (_PAGE, select),
    ]


def test_first_vlan_is_read_with_the_get_not_a_select(
    emx: tuple[VirtualSwitch, _Recording],
) -> None:
    """VLAN 1 is what the GET already shows; "selecting" it from itself would be
    the Apply shape. Only the apply itself may be posted."""
    sw, session = emx
    HttpWriter(session, _MODEL).set_vlan_membership(1, 2, VlanMode.TAGGED)
    assert [data for _, data in session.posts] == [
        {"VLAN_ID": "1", "vlanIdSel": "1", "hiddenMem": "1211121122", "ACTION": ""}
    ]
    assert 2 not in sw.state.vlans[1].untagged


def test_device_refusal_is_raised_with_the_firmwares_own_words(
    emx: tuple[VirtualSwitch, _Recording],
) -> None:
    """Excluding a port from the VLAN its PVID names is refused by the switch;
    the caller must be told why, not handed a bare read-back mismatch."""
    sw, session = emx
    before = _snapshot(sw)
    with pytest.raises(HttpError) as exc:
        HttpWriter(session, _MODEL).set_vlan_membership(4, 6, VlanMode.EXCLUDED)
    message = str(exc.value)
    assert "You can not remove port 6 from this VLAN. Change its PVID first!" in message
    assert "vlanMembership.html" in message
    assert "VLAN 4" in message
    assert _snapshot(sw) == before


def test_unknown_vlan_is_refused_before_anything_is_posted(
    emx: tuple[VirtualSwitch, _Recording],
) -> None:
    """The page renders a VLAN the switch lacks as all-excluded, so only the
    VLAN list can say it does not exist."""
    sw, session = emx
    before = _snapshot(sw)
    with pytest.raises(HttpUnexpectedPageError, match="VLAN 4094 does not exist"):
        HttpWriter(session, _MODEL).set_vlan_membership(4094, 2, VlanMode.TAGGED)
    assert session.posts == []
    assert _snapshot(sw) == before


def test_port_outside_the_switch_is_refused_before_anything_is_posted(
    emx: tuple[VirtualSwitch, _Recording],
) -> None:
    _, session = emx
    with pytest.raises(ValueError, match="port 11"):
        HttpWriter(session, _MODEL).set_vlan_membership(90, 11, VlanMode.TAGGED)
    assert [d for _, d in session.posts if "hiddenMem" in d] == []


def test_protected_port_needs_force(emx: tuple[VirtualSwitch, _Recording]) -> None:
    _, session = emx
    writer = HttpWriter(session, _MODEL, protected_ports=frozenset({10}))
    with pytest.raises(ProtectedPortError):
        writer.set_vlan_membership(90, 10, VlanMode.EXCLUDED)
    assert session.posts == []


def test_async_writer_matches_sync() -> None:
    async def go() -> None:
        sw = VirtualSwitch(model="gs110emx")
        sw.state = seed_gs110emx_fw1028()
        sw.state.vlans[4].untagged = {6}  # web UI's reading, see issue #20
        sw.start()
        client = AsyncHttpClient(f"127.0.0.1:{sw.http_port}", "password", _SPEC)
        try:
            await client.login()
            writer = AsyncHttpWriter(client, _MODEL)
            await writer.set_vlan_membership(90, 2, VlanMode.EXCLUDED)
            assert sw.state.vlans[90].member == set(range(1, 11)) - {2}
            await writer.set_vlan_membership(90, 2, VlanMode.UNTAGGED)
            assert sw.state.vlans[90].untagged == {2}
            with pytest.raises(HttpError, match="Change its PVID first"):
                await writer.set_vlan_membership(4, 6, VlanMode.EXCLUDED)
            with pytest.raises(HttpUnexpectedPageError, match="does not exist"):
                await writer.set_vlan_membership(4094, 2, VlanMode.TAGGED)
        finally:
            await client.aclose()
            sw.stop()

    asyncio.run(go())


def _without_the_apply(data: dict[str, str]) -> dict[str, str]:
    """``data``, with a membership Apply turned into a select of the same VLAN.

    The reply is then what a switch that took the Apply and did nothing would
    send: HTTP 200, the VLAN's own page unchanged, ``errMsg`` empty. This is a
    fault injected to exercise the read-back; no real GS110EMX was seen doing it.
    """
    if "hiddenMem" not in data:
        return data
    assert data["VLAN_ID"] != "1"  # selecting VLAN 1 from itself is an Apply
    return {"VLAN_ID": data["VLAN_ID"], "vlanIdSel": "1"}


def test_apply_the_switch_ignores_fails_verification(
    emx: tuple[VirtualSwitch, _Recording], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing but the read-back can notice an Apply that changed nothing."""
    sw, session = emx
    before = _snapshot(sw)
    real_post = session.post_form
    replies: list[str] = []

    def ignore_apply(path: str, data: dict[str, str]) -> str:
        reply = real_post(path, _without_the_apply(data))
        if "hiddenMem" in data:
            replies.append(reply)
        return reply

    monkeypatch.setattr(session, "post_form", ignore_apply)
    with pytest.raises(WriteVerificationError, match="did not read back") as exc:
        HttpWriter(session, _MODEL).set_vlan_membership(90, 2, VlanMode.EXCLUDED)
    assert (exc.value.before, exc.value.after) == (VlanMode.TAGGED, VlanMode.TAGGED)
    assert len(replies) == 1
    assert parse.parse_gs110emx_err_msg(replies[0]) == ""
    assert _snapshot(sw) == before


def test_async_apply_the_switch_ignores_fails_verification(
    emx: tuple[VirtualSwitch, _Recording], monkeypatch: pytest.MonkeyPatch
) -> None:
    sw, _ = emx
    before = _snapshot(sw)

    async def go() -> None:
        client = AsyncHttpClient(f"127.0.0.1:{sw.http_port}", "password", _SPEC)
        try:
            await client.login()
            real_post = client.post_form
            replies: list[str] = []

            async def ignore_apply(path: str, data: dict[str, str]) -> str:
                reply = await real_post(path, _without_the_apply(data))
                if "hiddenMem" in data:
                    replies.append(reply)
                return reply

            monkeypatch.setattr(client, "post_form", ignore_apply)
            with pytest.raises(
                WriteVerificationError, match="did not read back"
            ) as exc:
                await AsyncHttpWriter(client, _MODEL).set_vlan_membership(
                    90, 2, VlanMode.EXCLUDED
                )
            assert (exc.value.before, exc.value.after) == (
                VlanMode.TAGGED,
                VlanMode.TAGGED,
            )
            assert len(replies) == 1
            assert parse.parse_gs110emx_err_msg(replies[0]) == ""
        finally:
            await client.aclose()

    asyncio.run(go())
    assert _snapshot(sw) == before


def test_failed_read_back_says_the_apply_was_sent(
    emx: tuple[VirtualSwitch, _Recording], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Apply works but the page cannot be read afterwards: the caller must
    hear that the write went out, not only that a read failed."""
    sw, session = emx
    real_get = session.get_page

    def get_page(path: str) -> str:
        if any("hiddenMem" in data for _, data in session.posts):
            raise HttpError("session lost")
        return real_get(path)

    monkeypatch.setattr(session, "get_page", get_page)
    with pytest.raises(
        WriteVerificationError, match=r"was sent as.*session lost"
    ) as exc:
        HttpWriter(session, _MODEL).set_vlan_membership(90, 2, VlanMode.EXCLUDED)
    assert (exc.value.before, exc.value.after) == (VlanMode.TAGGED, None)
    assert 2 not in sw.state.vlans[90].member


def test_async_failed_read_back_says_the_apply_was_sent(
    emx: tuple[VirtualSwitch, _Recording], monkeypatch: pytest.MonkeyPatch
) -> None:
    sw, _ = emx

    async def go() -> None:
        client = AsyncHttpClient(f"127.0.0.1:{sw.http_port}", "password", _SPEC)
        try:
            await client.login()
            real_get = client.get_page

            async def get_page(path: str) -> str:
                if 2 not in sw.state.vlans[90].member:
                    raise HttpError("session lost")
                return await real_get(path)

            monkeypatch.setattr(client, "get_page", get_page)
            with pytest.raises(
                WriteVerificationError, match=r"was sent as.*session lost"
            ) as exc:
                await AsyncHttpWriter(client, _MODEL).set_vlan_membership(
                    90, 2, VlanMode.EXCLUDED
                )
            assert (exc.value.before, exc.value.after) == (VlanMode.TAGGED, None)
        finally:
            await client.aclose()

    asyncio.run(go())
    assert 2 not in sw.state.vlans[90].member


def _exclude_port_2_from_vlan_90(sw: VirtualSwitch, flavour: str) -> None:
    host = f"127.0.0.1:{sw.http_port}"
    if flavour == "sync":
        with contextlib.closing(HttpClient(host, "password", _SPEC)) as client:
            client.login()
            HttpWriter(client, _MODEL).set_vlan_membership(90, 2, VlanMode.EXCLUDED)
        return

    async def go() -> None:
        client = AsyncHttpClient(host, "password", _SPEC)
        try:
            await client.login()
            await AsyncHttpWriter(client, _MODEL).set_vlan_membership(
                90, 2, VlanMode.EXCLUDED
            )
        finally:
            await client.aclose()

    asyncio.run(go())


def _answer_the_apply_with_nothing(
    monkeypatch: pytest.MonkeyPatch, *, applies: bool, readable_after: bool = True
) -> None:
    """Make the virtual switch send a 0-byte reply to a membership Apply.

    An injected fault: a real GS110EMX was only seen sending empty replies to
    POSTs without ``hiddenMem``, so what one to an Apply means is not known.
    """
    real = web_gs110emx.handle_vlan_membership
    applied = False

    def handle(state: Any, token: str, form: dict[str, str]) -> str:
        nonlocal applied
        if "hiddenMem" in form:
            applied = True
            if applies:
                real(state, token, form)
            return ""
        if applied and not readable_after:
            return ""
        return real(state, token, form)

    monkeypatch.setattr(web_gs110emx, "handle_vlan_membership", handle)


@pytest.mark.parametrize("flavour", ["sync", "async"])
def test_empty_apply_reply_succeeds_when_the_change_reads_back(
    emx: tuple[VirtualSwitch, _Recording],
    monkeypatch: pytest.MonkeyPatch,
    flavour: str,
) -> None:
    sw, _ = emx
    _answer_the_apply_with_nothing(monkeypatch, applies=True)
    _exclude_port_2_from_vlan_90(sw, flavour)
    assert sw.state.vlans[90].member == set(range(1, 11)) - {2}


@pytest.mark.parametrize("flavour", ["sync", "async"])
def test_empty_apply_reply_is_quoted_when_nothing_changed(
    emx: tuple[VirtualSwitch, _Recording],
    monkeypatch: pytest.MonkeyPatch,
    flavour: str,
) -> None:
    sw, _ = emx
    before = _snapshot(sw)
    _answer_the_apply_with_nothing(monkeypatch, applies=False)
    with pytest.raises(
        WriteVerificationError, match=r"did not read back.*empty body \(0 bytes\)"
    ) as exc:
        _exclude_port_2_from_vlan_90(sw, flavour)
    assert (exc.value.before, exc.value.after) == (VlanMode.TAGGED, VlanMode.TAGGED)
    assert _snapshot(sw) == before


@pytest.mark.parametrize("flavour", ["sync", "async"])
def test_empty_apply_reply_and_failed_read_back_says_it_was_sent(
    emx: tuple[VirtualSwitch, _Recording],
    monkeypatch: pytest.MonkeyPatch,
    flavour: str,
) -> None:
    sw, _ = emx
    _answer_the_apply_with_nothing(monkeypatch, applies=True, readable_after=False)
    with pytest.raises(
        WriteVerificationError, match=r"was sent as.*effect is unknown"
    ) as exc:
        _exclude_port_2_from_vlan_90(sw, flavour)
    assert (exc.value.before, exc.value.after) == (VlanMode.TAGGED, None)
    assert 2 not in sw.state.vlans[90].member

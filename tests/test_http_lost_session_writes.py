"""A write whose session the switch dropped must never be reported as done.

Most of these writes have nothing to read back, so the switch's reply is the only
evidence. A login page is HTTP 200, and the FASTPATH one even carries
``err_flag`` 0, which is how a write page says "accepted".
"""

from __future__ import annotations

import asyncio
import copy
import inspect

import pytest

from netgear_switch.errors import (
    HttpAuthError,
    HttpError,
    HttpUnexpectedPageError,
    WriteVerificationError,
)
from netgear_switch.http_read import AsyncHttpReader, HttpReader
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import VlanMode
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.virtual.seed import seed_gs110emx_fw1028
from netgear_switch.virtual.server import VirtualSwitch

_CASES = [
    *(
        (model, op, (1,))
        for model in ("gs305ep", "gsm7228ps", "gsm7252ps", "m4300-16x")
        for op in ("cycle_poe", "clear_poe_fault")
    ),
    ("gs305ep", "reboot", ()),
    ("gs105pe", "reboot", ()),
    ("gsm7228ps", "upload_certificate", ("CERT", "KEY")),
]


@pytest.mark.parametrize("make", [HttpClient, AsyncHttpClient])
@pytest.mark.parametrize(("model", "op", "args"), _CASES)
def test_a_write_the_switch_bounced_is_an_error(
    monkeypatch: pytest.MonkeyPatch, make, model: str, op: str, args: tuple
) -> None:
    with VirtualSwitch(model=model) as switch:
        face = switch._http_face
        assert face is not None
        drop = [False]
        for post in ("post_form", "post_multipart"):
            real = getattr(make, post)

            def dropping(self, *a, real=real):  # type: ignore[no-untyped-def]
                if drop[0]:
                    face._sessions.clear()  # idled out, just before the POST
                return real(self, *a)

            monkeypatch.setattr(make, post, dropping)

        async def settle(value):  # type: ignore[no-untyped-def]
            return await value if inspect.isawaitable(value) else value

        async def run() -> None:
            spec = get_model(model)
            is_async = make is AsyncHttpClient
            client = make(f"127.0.0.1:{switch.http_port}", "password", http_spec(spec))
            writer = (AsyncHttpWriter if is_async else HttpWriter)(client, spec)
            write = getattr(writer, op)
            try:
                await settle(client.login())
                drop[0] = True
                with pytest.raises(HttpAuthError, match="was sent, outcome unknown"):
                    await settle(write(*args, force=True))
                drop[0] = False
                if op == "reboot":  # logged in again; its reply is never trusted
                    with pytest.raises(HttpUnexpectedPageError, match="answered: '<"):
                        await settle(write(*args, force=True))
                else:
                    await settle(write(*args, force=True))
            finally:
                await settle(client.aclose() if is_async else client.close())

        asyncio.run(run())


#: GS110EMX writes that read themselves back: (operation, arguments, the
#: requests after the Apply that a lost session can catch).
_VERIFIED_CASES = [
    ("set_vlan_membership", (90, 2, VlanMode.EXCLUDED), 2),  # a GET, then a select
    ("set_pvid", (2, 90), 1),
    ("create_vlan", (4001, ""), 1),
    ("delete_vlan", (90,), 1),
]


@pytest.mark.parametrize("make", [HttpClient, AsyncHttpClient])
@pytest.mark.parametrize(
    ("op", "args", "lost_after"),
    [
        (op, args, lost_after)
        for op, args, reads in _VERIFIED_CASES
        for lost_after in range(reads + 1)
    ],
)
def test_a_gs110emx_write_that_loses_its_session_says_it_was_sent(
    make, op: str, args: tuple, lost_after: int
) -> None:
    """``lost_after`` 0 loses the session just before the Apply, which the switch
    then ignores; 1 and 2 lose it just before a read-back request."""
    switch = VirtualSwitch(model="gs110emx")
    switch.state = seed_gs110emx_fw1028()
    model = get_model("gs110emx")
    spec = http_spec(model)
    is_async = make is AsyncHttpClient
    applies = 0
    since = 0  # requests from the Apply on
    armed = True

    def on_request(apply: bool) -> None:
        nonlocal applies, since
        applies += apply
        if armed and applies:
            if since == lost_after:
                assert switch._http_face is not None
                switch._http_face._sessions.clear()
            since += 1

    async def settle(value):  # type: ignore[no-untyped-def]
        return await value if inspect.isawaitable(value) else value

    async def run() -> None:
        nonlocal armed
        client = make(f"127.0.0.1:{switch.http_port}", "password", spec)
        get_page, post_form = client.get_page, client.post_form

        def get(path: str):  # type: ignore[no-untyped-def]
            on_request(apply=False)
            return get_page(path)

        def post(path: str, data: dict[str, str]):  # type: ignore[no-untyped-def]
            pages = (spec.pvid_path, spec.vlan_rows_path)
            on_request(apply="hiddenMem" in data or path in pages)
            return post_form(path, data)

        client.get_page, client.post_form = get, post
        writer = (AsyncHttpWriter if is_async else HttpWriter)(client, model)
        write = getattr(writer, op)
        try:
            before = copy.deepcopy((switch.state.vlans, switch.state.pvids))
            with pytest.raises((HttpError, WriteVerificationError)) as caught:
                await settle(write(*args))
            changed = (switch.state.vlans, switch.state.pvids) != before
            assert applies == 1
            assert changed is (lost_after > 0)
            if lost_after:
                assert isinstance(caught.value, WriteVerificationError)
                assert "was sent" in str(caught.value)
                assert "took effect is unknown" in str(caught.value)
                assert isinstance(caught.value.__cause__, HttpAuthError)
            else:
                assert isinstance(caught.value, HttpAuthError)
                assert "was sent, outcome unknown" in str(caught.value)
            armed = False
            switch.state.vlans, switch.state.pvids = before
            await settle(write(*args))  # logs in again
        finally:
            await settle(client.aclose() if is_async else client.close())

    with switch:
        asyncio.run(run())


_MANAGED = ("gsm7228ps", "gsm7252ps", "m4300-16x", "m4300-24x")


def _run_losing_the_session(
    make: type,
    model: str,
    before_post: int,
    op: str,
    args: tuple,
) -> tuple[Exception, list[bool]]:
    """Run ``op`` on the last VLAN, ending the session just before that POST.

    Returns the error, and for each POST whether it changed the switch."""
    is_async = make is AsyncHttpClient
    changed: list[bool] = []

    async def settle(value):  # type: ignore[no-untyped-def]
        return await value if inspect.isawaitable(value) else value

    async def run(switch: VirtualSwitch) -> Exception:
        assert switch._http_face is not None
        spec = get_model(model)
        client = make(f"127.0.0.1:{switch.http_port}", "password", http_spec(spec))
        post_form = client.post_form

        def post(path: str, data: dict[str, str]):  # type: ignore[no-untyped-def]
            if len(changed) == before_post:
                switch._http_face._sessions.clear()
            changed.append(False)
            old = copy.deepcopy(switch.state.vlans)

            async def later() -> str:
                try:
                    return await post_form(path, data)  # type: ignore[no-any-return]
                finally:
                    changed[-1] = switch.state.vlans != old

            if is_async:
                return later()
            try:
                return post_form(path, data)
            finally:
                changed[-1] = switch.state.vlans != old

        client.post_form = post
        kinds = (
            (AsyncHttpReader, AsyncHttpWriter)
            if is_async
            else (
                HttpReader,
                HttpWriter,
            )
        )
        on = kinds[op.startswith("set_")](client, spec)
        vlan = () if op == "get_vlans" else (max(switch.state.vlans),)
        try:
            await settle(client.login())
            with pytest.raises((HttpError, WriteVerificationError)) as caught:
                await settle(getattr(on, op)(*vlan, *args))
            return caught.value
        finally:
            await settle(client.aclose() if is_async else client.close())

    with VirtualSwitch(model=model) as switch:
        return asyncio.run(run(switch)), changed


_SELECTS = [
    *(
        (model, op, args)
        for model in ("gs105pe", "gs110emx", *_MANAGED)
        for op, args in (
            ("get_vlans", ()),
            ("set_vlan_membership", (1, VlanMode.TAGGED)),
        )
    ),
    *((model, "read_fastpath_membership", ()) for model in _MANAGED),
]


@pytest.mark.parametrize("make", [HttpClient, AsyncHttpClient])
@pytest.mark.parametrize(("model", "op", "args"), _SELECTS)
def test_a_session_lost_at_a_vlan_select_says_nothing_was_changed(
    make, model: str, op: str, args: tuple
) -> None:
    """The select is a POST too, but only a write has an outcome to doubt."""
    error, changed = _run_losing_the_session(make, model, 0, op, args)
    assert isinstance(error, HttpAuthError)
    assert "so it changed nothing" in str(error)
    assert "unknown" not in str(error)
    assert changed == [False]


@pytest.mark.parametrize("make", [HttpClient, AsyncHttpClient])
@pytest.mark.parametrize(
    ("op", "args"),
    [("get_vlans", ()), ("set_vlan_membership", (1, VlanMode.TAGGED))],
)
def test_the_gs305ep_select_is_not_known_to_be_harmless(
    make, op: str, args: tuple
) -> None:
    """No real page of it was captured, so what the select does is assumed."""
    error, _changed = _run_losing_the_session(make, "gs305ep", 0, op, args)
    assert isinstance(error, HttpAuthError)
    assert "was sent, outcome unknown" in str(error)


@pytest.mark.parametrize("make", [HttpClient, AsyncHttpClient])
@pytest.mark.parametrize("model", ["gsm7228ps", "gsm7252ps", "m4300-16x"])
def test_a_managed_write_whose_read_back_is_lost_says_it_was_sent(
    make, model: str
) -> None:
    """The read-back's select changes nothing, but the Apply before it did."""
    error, changed = _run_losing_the_session(
        make, model, 2, "set_vlan_membership", (1, VlanMode.TAGGED)
    )
    assert changed == [False, True, False]
    assert isinstance(error, WriteVerificationError)
    assert "was sent as tagged" in str(error)
    assert "whether it took effect is unknown" in str(error)


@pytest.mark.parametrize("make", [HttpClient, AsyncHttpClient])
@pytest.mark.parametrize(
    ("model", "op"),
    [
        *(
            (model, "get_poe")
            for model in ("gs305ep", "gs728tpp", "gsm7228ps", "gsm7252ps", "m4300-16x")
        ),
        ("gsm7228ps", "get_poe_budget"),
        ("gsm7252ps", "get_poe_budget"),
    ],
)
def test_a_session_lost_before_a_poe_read_is_not_a_page_without_its_values(
    make, model: str, op: str
) -> None:
    """A page without every port or the budget raises too, and would name the wrong
    cause.

    The GS728TPP names its lost session, so its read logs in again by itself."""
    is_async = make is AsyncHttpClient

    async def settle(value):  # type: ignore[no-untyped-def]
        return await value if inspect.isawaitable(value) else value

    async def run(switch: VirtualSwitch) -> None:
        face = switch._http_face
        assert face is not None
        spec = get_model(model)
        client = make(f"127.0.0.1:{switch.http_port}", "password", http_spec(spec))
        reader = (AsyncHttpReader if is_async else HttpReader)(client, spec)
        read = getattr(reader, op)
        try:
            before = await settle(read())
            assert before
            face._sessions.clear()
            if model != "gs728tpp":
                with pytest.raises(HttpAuthError, match="session lost fetching"):
                    await settle(read())
            assert await settle(read()) == before
        finally:
            await settle(client.aclose() if is_async else client.close())

    with VirtualSwitch(model=model) as switch:
        asyncio.run(run(switch))

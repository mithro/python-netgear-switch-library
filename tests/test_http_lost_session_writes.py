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
            on_request(apply="hiddenMem" in data or path == spec.pvid_path)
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
                assert "was sent as" in str(caught.value)
                assert "whether it took effect is unknown" in str(caught.value)
                assert isinstance(caught.value.__cause__, HttpAuthError)
            else:
                assert isinstance(caught.value, HttpAuthError)
                assert "was sent, outcome unknown" in str(caught.value)
            armed = False
            await settle(write(*args))  # logs in again
        finally:
            await settle(client.aclose() if is_async else client.close())

    with switch:
        asyncio.run(run())

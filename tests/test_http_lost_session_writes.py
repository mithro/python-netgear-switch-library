"""A write whose session the switch dropped must never be reported as done.

These writes have nothing to read back, so the switch's reply is the only
evidence. A login page is HTTP 200, and the FASTPATH one even carries
``err_flag`` 0, which is how a write page says "accepted".
"""

from __future__ import annotations

import asyncio
import inspect

import pytest

from netgear_switch.errors import HttpAuthError, HttpUnexpectedPageError
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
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

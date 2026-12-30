"""One web-UI client shared by several threads or tasks holds ONE session.

A GS110EMX has few session slots. Without a lock each simultaneous first call
logged in for itself, and only the last of those sessions was ever logged out.
"""

from __future__ import annotations

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from netgear_switch.errors import HttpAuthError, HttpError
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import Backend, get_model
from netgear_switch.sync_api import SyncSwitch
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient

_SPEC = http_spec(get_model("gs110emx"))
_LOST = '<body onLoad="RedirectToLoginPage()">'
_WAIT = 10


class _Switch:
    """A GS110EMX web UI that counts logins and holds the open sessions.

    A request for ``held`` waits for ``release``; ``arrived`` says it came.
    """

    def __init__(self, held: str = "") -> None:
        self.open: set[str] = set()
        self.logins = 0
        self.held = held
        self.arrived = threading.Event()
        self.release = threading.Event()

    def reply(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == _SPEC.login_path:
            return httpx.Response(200, html='<input id="rand" value="1234">')
        if path == _SPEC.login_post_path:
            self.logins += 1
            token = f"token{self.logins}"
            self.open.add(token)
            return httpx.Response(200, html=f'<input name="Gambit" value="{token}">')
        token = request.url.params["Gambit"]
        if path == _SPEC.logout_path:
            self.open.discard(token)
            return httpx.Response(200, html=_LOST)
        return httpx.Response(200, html="served" if token in self.open else _LOST)

    def sync(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == self.held:
            self.arrived.set()
            assert self.release.wait(_WAIT)
        elif request.url.path == _SPEC.login_path:
            threading.Event().wait(0.05)  # let the other threads arrive
        return self.reply(request)

    async def aio(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == self.held:
            self.arrived.set()
            while not self.release.is_set():
                await asyncio.sleep(0.005)
        elif request.url.path == _SPEC.login_path:
            await asyncio.sleep(0.05)
        return self.reply(request)


def _sync_client(switch: _Switch) -> HttpClient:
    return HttpClient("sw", "pw", _SPEC, transport=httpx.MockTransport(switch.sync))


def _async_client(switch: _Switch) -> AsyncHttpClient:
    return AsyncHttpClient("sw", "pw", _SPEC, transport=httpx.MockTransport(switch.aio))


async def _arrival(switch: _Switch) -> None:
    async with asyncio.timeout(_WAIT):
        while not switch.arrived.is_set():
            await asyncio.sleep(0.005)


def test_threads_share_one_login() -> None:
    switch = _Switch()
    client = _sync_client(switch)
    with ThreadPoolExecutor(7) as pool:
        assert list(pool.map(client.get_page, ["/page"] * 7)) == ["served"] * 7
    assert switch.logins == 1
    client.close()
    assert switch.open == set()


def test_tasks_share_one_login() -> None:
    """The client is built outside any event loop, then used in two in turn."""
    switch = _Switch()
    client = _async_client(switch)

    async def reads() -> None:
        pages = await asyncio.gather(*(client.get_page("/page") for _ in range(7)))
        assert pages == ["served"] * 7

    async def drop_and_close() -> None:
        switch.open.clear()
        with pytest.raises(HttpAuthError):
            await client.get_page("/page")
        await reads()
        await client.aclose()

    asyncio.run(reads())
    assert switch.logins == 1
    asyncio.run(drop_and_close())
    assert switch.logins == 2
    assert switch.open == set()


def test_a_late_reply_to_an_old_session_does_not_end_the_new_one() -> None:
    """Also shows that a request the switch is slow to answer blocks no other."""
    switch = _Switch(held="/slow")
    client = _sync_client(switch)
    with ThreadPoolExecutor(1) as pool:
        slow = pool.submit(client.get_page, "/slow")
        assert switch.arrived.wait(_WAIT)
        switch.open.clear()
        with pytest.raises(HttpAuthError):
            client.get_page("/page")
        assert client.get_page("/page") == "served"
        switch.release.set()
        with pytest.raises(HttpAuthError):
            slow.result(_WAIT)
    assert client.get_page("/page") == "served"
    assert switch.logins == 2
    client.close()
    assert switch.open == set()


def test_async_late_reply_to_an_old_session_does_not_end_the_new_one() -> None:
    switch = _Switch(held="/slow")

    async def run() -> None:
        client = _async_client(switch)
        slow = asyncio.create_task(client.get_page("/slow"))
        await _arrival(switch)
        switch.open.clear()
        with pytest.raises(HttpAuthError):
            await client.get_page("/page")
        assert await client.get_page("/page") == "served"
        switch.release.set()
        with pytest.raises(HttpAuthError):
            await slow
        assert await client.get_page("/page") == "served"
        assert switch.logins == 2
        await client.aclose()

    asyncio.run(run())
    assert switch.open == set()


def test_close_during_a_login_ends_that_session() -> None:
    switch = _Switch(held=str(_SPEC.login_post_path))
    client = _sync_client(switch)
    with ThreadPoolExecutor(2) as pool:
        login = pool.submit(client.login)
        assert switch.arrived.wait(_WAIT)
        close = pool.submit(client.close)
        threading.Event().wait(0.1)  # let close() reach the lock
        switch.release.set()
        close.result(_WAIT)
        login.result(_WAIT)
    assert (switch.logins, switch.open) == (1, set())
    # Nothing logs in behind a finished close().
    with pytest.raises(HttpError, match="has been closed"):
        client.get_page("/page")
    assert switch.logins == 1


def test_aclose_during_a_login_ends_that_session() -> None:
    switch = _Switch(held=str(_SPEC.login_post_path))

    async def run() -> None:
        client = _async_client(switch)
        login = asyncio.create_task(client.login())
        await _arrival(switch)
        close = asyncio.create_task(client.aclose())
        await asyncio.sleep(0.05)
        switch.release.set()
        await close
        await login
        with pytest.raises(HttpError, match="has been closed"):
            await client.get_page("/page")

    asyncio.run(run())
    assert (switch.logins, switch.open) == (1, set())


def test_threads_sharing_a_switch_object_share_one_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: list[HttpClient] = []

    def build(host: str, password: str | None, model: object) -> HttpClient:
        threading.Event().wait(0.05)
        built.append(_sync_client(_Switch()))
        return built[-1]

    monkeypatch.setattr("netgear_switch.sync_api.build_sync_http_client", build)
    switch = SyncSwitch(get_model("gs110emx"), "sw", http_password="pw")
    with ThreadPoolExecutor(5) as pool:
        list(
            pool.map(
                lambda _: switch._read(
                    lambda r: r.session.get_page("/p"), Backend.HTTP
                ),
                range(5),
            )
        )
    switch.close()
    for client in built[1:]:
        client.close()
    assert len(built) == 1

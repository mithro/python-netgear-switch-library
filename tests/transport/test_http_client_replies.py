"""What the web-UI clients make of redirects, late replies and a close() between.

Neither client lets httpx follow redirects or keep cookies: a POST that arrived
must never be reported as unsent, and a cookie belongs to one session.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from netgear_switch.errors import HttpAuthError, HttpError
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient

_BOTH = pytest.mark.parametrize("cls", [HttpClient, AsyncHttpClient])
Answer = Callable[[httpx.Request], httpx.Response]


class _Switch:
    """A GS305EP web UI: a session is its ``SID`` cookie.

    ``pages`` answers its paths itself; any other page needs a live session.
    """

    def __init__(self, pages: dict[str, Answer] | None = None) -> None:
        self.spec = http_spec(get_model("gs305ep"))
        self.pages = pages or {}
        self.logins = 0
        self.open: set[str] = set()
        self.seen: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.seen.append((request.method, path))
        if path == self.spec.login_path and request.method == "GET":
            return httpx.Response(200, html='<input id="rand" value="1234">')
        if path == (self.spec.login_post_path or self.spec.login_path):
            self.logins += 1
            self.open.add(f"sid{self.logins}")
            return httpx.Response(
                200, headers={"set-cookie": f"SID=sid{self.logins}; path=/"}
            )
        if path in self.pages:
            return self.pages[path](request)
        sid = request.headers.get("cookie", "").removeprefix("SID=")
        if path == self.spec.logout_path:
            self.open.discard(sid)
            return httpx.Response(200)
        return httpx.Response(
            200, text="served" if sid in self.open else "Redirect to login"
        )


def _run(
    cls: type[HttpClient] | type[AsyncHttpClient],
    switch: _Switch,
    body: Callable[[Any, Callable[..., Awaitable[Any]]], Awaitable[None]],
) -> None:
    """Run ``body(client, call)``, then close the client."""

    async def run() -> None:
        client = cls("sw", "pw", switch.spec, transport=httpx.MockTransport(switch))

        async def call(method: str, *args: object) -> Any:
            if method == "close" and cls is AsyncHttpClient:
                method = "aclose"
            result = getattr(client, method)(*args)
            return await result if inspect.isawaitable(result) else result

        try:
            await body(client, call)
        finally:
            await call("close")

    asyncio.run(run())


def _refused(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("Connection refused")


def _to(location: str, status: int = 302) -> Answer:
    return lambda _request: httpx.Response(status, headers={"Location": location})


@_BOTH
@pytest.mark.parametrize(
    ("answer", "after", "error", "said"),
    [
        (_to("/after"), _refused, HttpError, "sent, outcome unknown.*refused"),
        (
            _to("/after"),
            lambda _request: httpx.Response(500),
            HttpError,
            "sent, outcome unknown.*/after, which returned HTTP 500",
        ),
        (_to("/login.cgi"), _refused, HttpAuthError, "sent, outcome unknown"),
        (_to("/after", 307), _refused, HttpError, "/after, and it was NOT re-sent"),
    ],
    ids=["refused", "error page", "login page", "asks for the POST again"],
)
def test_a_redirected_post_is_never_called_unsent(
    cls, answer: Answer, after: Answer, error: type[HttpError], said: str
) -> None:
    switch = _Switch({"/write": answer, "/after": after})

    async def body(_client: Any, call: Any) -> None:
        with pytest.raises(error, match=said) as caught:
            await call("post_form", "/write", {})
        assert "not sent" not in str(caught.value)

    _run(cls, switch, body)
    assert switch.seen.count(("POST", "/write")) == 1
    assert ("POST", "/after") not in switch.seen


@_BOTH
def test_a_redirected_post_returns_the_page_it_leads_to(cls) -> None:
    """Followed with this session's cookie, or the page would not be served."""
    switch = _Switch({"/write": _to("/after")})

    async def body(_client: Any, call: Any) -> None:
        assert await call("post_form", "/write", {}) == "served"

    _run(cls, switch, body)


@_BOTH
def test_a_redirect_loop_ends(cls) -> None:
    switch = _Switch({"/loop": _to("/loop")})

    async def body(_client: Any, call: Any) -> None:
        with pytest.raises(HttpError, match="too many redirects"):
            await call("get_page", "/loop")

    _run(cls, switch, body)


def _hold_send(client: Any, meanwhile: Callable[[], Awaitable[Any]], when: str) -> None:
    """Run ``meanwhile`` once, just before or after the next request is sent.

    Works the same for both clients: a sync one runs it in place, as another
    thread would."""
    send = client._client.send
    todo = [meanwhile]

    def step() -> Awaitable[Any] | None:
        return todo.pop()() if todo else None

    if inspect.iscoroutinefunction(send):

        async def aheld(request: httpx.Request, **kw: Any) -> httpx.Response:
            if when == "before" and (due := step()):
                await due
            resp: httpx.Response = await send(request, **kw)
            if when == "after" and (due := step()):
                await due
            return resp

        client._client.send = aheld
        return

    def drive(due: Awaitable[Any] | None) -> None:
        if due is not None:
            with pytest.raises(StopIteration):
                due.__await__().send(None)  # type: ignore[attr-defined]

    def held(request: httpx.Request, **kw: Any) -> httpx.Response:
        if when == "before":
            drive(step())
        resp: httpx.Response = send(request, **kw)
        if when == "after":
            drive(step())
        return resp

    client._client.send = held


@_BOTH
@pytest.mark.parametrize("ending", ["logout", "close"])
def test_a_good_read_survives_a_logout_meanwhile(cls, ending: str) -> None:
    """It used to log in again, for a session that nothing then ended."""
    switch = _Switch()

    async def body(client: Any, call: Any) -> None:
        await call("login")
        _hold_send(client, lambda: call(ending), "after")
        assert await call("get_page", "/page") == "served"
        assert (switch.logins, switch.open) == (1, set())

    _run(cls, switch, body)


@_BOTH
def test_a_late_cookie_for_an_old_session_does_not_reach_the_new_one(cls) -> None:
    switch = _Switch(
        {
            "/slow": lambda _request: httpx.Response(
                200, text="served", headers={"set-cookie": "SID=dead; path=/"}
            )
        }
    )

    async def body(client: Any, call: Any) -> None:
        async def new_session() -> None:
            await call("logout")
            await call("login")

        await call("login")
        _hold_send(client, new_session, "before")
        await call("get_page", "/slow")
        assert await call("get_page", "/page") == "served"
        assert switch.logins == 2

    _run(cls, switch, body)
    assert switch.open == set()


@_BOTH
@pytest.mark.parametrize(
    ("method", "args"), [("get_page", ("/page",)), ("post_form", ("/page", {}))]
)
def test_a_close_just_before_the_send_is_an_http_error(
    cls, method: str, args: tuple[object, ...]
) -> None:
    switch = _Switch()

    async def body(client: Any, call: Any) -> None:
        await call("login")
        _hold_send(client, lambda: call("close"), "before")
        with pytest.raises(HttpError, match="has been closed; nothing was sent"):
            await call(method, *args)

    _run(cls, switch, body)
    assert not [path for _method, path in switch.seen if path == "/page"]


@_BOTH
def test_a_close_after_a_redirected_post_does_not_call_it_unsent(cls) -> None:
    switch = _Switch({"/write": _to("/after")})

    async def body(client: Any, call: Any) -> None:
        await call("login")
        _hold_send(client, lambda: call("close"), "after")
        with pytest.raises(HttpError, match="sent, outcome unknown: the client was"):
            await call("post_form", "/write", {})

    _run(cls, switch, body)

"""No transport's error ends in "error: " with no reason.

Many errors have no text of their own, above all httpx's async timeouts. The message
then has to name their type.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import TYPE_CHECKING, Any

import httpx
import pytest

from netgear_switch.errors import HttpError
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.http.session import MultipartFile
from netgear_switch.protocols.snmp.client import SnmpError
from netgear_switch.protocols.snmp.write import SetVarbind
from netgear_switch.registry import MODELS, Backend, get_model
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.cli.session import (
    CliTransportError,
    ShellDriver,
    ShellTransport,
)
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Callable

_HTTP_MODELS = [key for key in MODELS if Backend.HTTP in get_model(key).backends]
_REQUESTS: dict[str, Callable[[Any, str], Any]] = {
    "login": lambda client, _path: client.login(),
    "get_page": lambda client, path: client.get_page(path),
    "post_form": lambda client, path: client.post_form(path, {"a": "b"}),
    "post_xml": lambda client, path: client.post_xml(path, "<a/>"),
    "post_multipart": lambda client, path: client.post_multipart(
        path, {"a": "b"}, MultipartFile("f", "f", b"x", "text/plain")
    ),
}


class _Failing(httpx.HTTPTransport, httpx.AsyncHTTPTransport):
    """Passes requests to the switch, but fails number ``failing`` without a text."""

    def __init__(self, failing: int, error: type[httpx.TransportError]) -> None:
        self._real = httpx.HTTPTransport()
        self._failing, self._error, self.requests = failing, error, 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        if self.requests == self._failing:
            raise self._error("", request=request)
        response = self._real.handle_request(request)
        body = response.read()
        response.close()
        headers = [
            (name, value)
            for name, value in response.headers.raw
            if name.lower() != b"transfer-encoding"
        ]
        return httpx.Response(response.status_code, headers=headers, content=body)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return self.handle_request(request)

    def close(self) -> None:
        self._real.close()

    async def aclose(self) -> None:
        self._real.close()


@pytest.mark.parametrize("make", [HttpClient, AsyncHttpClient])
@pytest.mark.parametrize("error", [httpx.ConnectTimeout, httpx.ReadTimeout])
@pytest.mark.parametrize("name", _REQUESTS)
@pytest.mark.parametrize("model", _HTTP_MODELS)
def test_every_web_error_has_a_reason(
    model: str, name: str, error: type[httpx.TransportError], make: type
) -> None:
    """Each request of the call fails in turn, those of the login among them."""
    spec = http_spec(get_model(model))
    path = spec.dashboard_path or spec.pvid_path or "/"

    async def run(failing: int) -> bool:
        """Whether the call got as far as the request that fails."""
        transport = _Failing(failing, error)
        client = make(
            f"127.0.0.1:{switch.http_port}", "password", spec, transport=transport
        )
        text = ""
        try:
            result = _REQUESTS[name](client, path)
            if inspect.isawaitable(result):
                await result
        except HttpError as exc:
            text = str(exc)
        reached = transport.requests >= failing
        closed = client.aclose() if make is AsyncHttpClient else client.close()
        if closed is not None:
            await closed
        if reached:
            assert f"transport error: {error.__name__}(" in text
        return reached

    with VirtualSwitch(model=model, ssh=False) as switch:
        failing = 1
        while asyncio.run(run(failing)):
            failing += 1
    assert failing > 1


@pytest.mark.parametrize("error", [TimeoutError(), EOFError(), OSError()])
@pytest.mark.parametrize("when", ["connect", "run", "run_reload"])
def test_every_cli_error_has_a_reason(when: str, error: Exception) -> None:
    class Transport(ShellTransport):
        _connect_text = "connect failed"

        _connection_text = "connection"

        def _open(self) -> ShellDriver:
            if when == "connect":
                raise error

            def recv(_size: int) -> bytes:
                raise error

            driver = ShellDriver(lambda _data: None, recv)
            driver.setup = lambda: None  # type: ignore[method-assign]
            return driver

        def _close_connection(self) -> None:
            return

    call = "run" if when == "connect" else when
    with pytest.raises(CliTransportError) as caught:
        getattr(Transport(1), call)("show version")
    assert repr(error) in str(caught.value)


@pytest.mark.parametrize("call", ["_do_get", "_do_walk", "_do_set"])
def test_every_async_snmp_error_has_a_reason(
    call: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def failing(*_args: Any) -> None:
        raise TimeoutError

    monkeypatch.setattr(PysnmpClient, call, failing)
    client = PysnmpClient("127.0.0.1", "public")
    todo = {
        "_do_get": lambda: client.get(["1.3"]),
        "_do_walk": lambda: client.walk("1.3"),
        "_do_set": lambda: client.set(SetVarbind("1.3", 1, "i")),
    }[call]
    with pytest.raises(SnmpError, match=r"failed: TimeoutError\(\)"):
        asyncio.run(todo())


def test_every_net_snmp_error_has_a_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    def runner(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError

    client = NetsnmpCliClient("127.0.0.1", "public", runner=runner)
    monkeypatch.setattr(client, "_base_args", lambda tool: [tool])
    with pytest.raises(SnmpError, match=r"OSError\(\)"):
        client.get(["1.3"])

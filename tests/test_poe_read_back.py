"""A PoE write that went out, but could not be read back, says so.

The read's own error -- a timeout, a lost session, a page that is not understood --
looks as if nothing had been sent. Each backend is driven directly against the
virtual switch, whose answers are cut off from a given write on.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch.cli_write import CliWriter
from netgear_switch.errors import (
    HttpAuthError,
    HttpError,
    NetgearSwitchError,
    WriteVerificationError,
)
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.snmp.client import SnmpError
from netgear_switch.registry import get_model
from netgear_switch.snmp_write import AsyncSnmpWriter, PoeCycleTimeouts, SnmpWriter
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.cli.session import CliTransportError
from netgear_switch.transport.http.client import AsyncHttpClient, HttpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Callable

_QUICK = PoeCycleTimeouts(off_timeout=1, on_timeout=1, poll_interval=0.01)
_PORT = 2
_WRITES = {"post_form", "post_xml", "set"}
_READS = {"get_page", "walk"}


class _CutOff:
    """A client that answers ``fault()`` to every read after ``writes`` writes.

    With ``refuse``, the write after those fails too."""

    def __init__(
        self, real: Any, writes: int, fault: Callable[[], Any], refuse: bool = False
    ) -> None:
        self._real, self._left, self._fault = real, writes, fault
        self._refuse = refuse

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._real, name)

        def call(*args: Any, **kwargs: Any) -> Any:
            if name in _WRITES:
                if self._left == 0 and self._refuse:
                    return self._fault()
                self._left -= 1
            elif name in _READS and self._left <= 0 and not self._refuse:
                answer = self._fault()
                if inspect.iscoroutinefunction(method):

                    async def later() -> Any:
                        return answer

                    return later()
                return answer
            return method(*args, **kwargs)

        return call


def _raising(error: Exception) -> Callable[[], Any]:
    def fault() -> Any:
        raise error

    return fault


async def _write(
    sw: VirtualSwitch,
    backend: str,
    use_async: bool,
    op: str,
    cut: Callable[[Any], _CutOff],
) -> None:
    model = get_model(sw.state.model_key)
    args = (_PORT, False) if op == "set_poe" else (_PORT,)
    timeouts = {} if op == "set_poe" else {"timeouts": _QUICK}
    writer: Any
    if backend == "snmp":
        if use_async:
            client = PysnmpClient(sw.host, sw.community, port=sw.port)
            writer = AsyncSnmpWriter(cut(client), model)  # type: ignore[arg-type]
        else:
            at = f"{sw.host}:{sw.port}"
            writer = SnmpWriter(
                cut(NetsnmpCliClient(at, sw.community)),  # type: ignore[arg-type]
                model,
            )
        done = getattr(writer, op)(*args, force=True, **timeouts)
        if use_async:
            await done
        return
    host = f"127.0.0.1:{sw.http_port}"
    if use_async:
        web = AsyncHttpClient(host, "password", http_spec(model))
        try:
            writer = AsyncHttpWriter(cut(web), model)  # type: ignore[arg-type]
            await getattr(writer, op)(*args, force=True, **timeouts)
        finally:
            await web.aclose()
        return
    session = HttpClient(host, "password", http_spec(model))
    try:
        writer = HttpWriter(cut(session), model)  # type: ignore[arg-type]
        getattr(writer, op)(*args, force=True, **timeouts)
    finally:
        session.close()


_FAULTS = {
    "timeout": _raising(HttpError("GET /poe transport error: timed out")),
    "lost session": _raising(HttpAuthError("session lost fetching /poe")),
    "page not understood": lambda: "<html><body>busy</body></html>",
}


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("fault", _FAULTS)
@pytest.mark.parametrize(
    "key", ["gs305ep", "gs728tpp", "gsm7228ps", "gsm7252ps", "m4300-16x"]
)
def test_set_poe_over_http(key: str, fault: str, use_async: bool) -> None:
    with VirtualSwitch(model=key) as sw:
        assert sw.state.poe[_PORT].admin
        with pytest.raises(WriteVerificationError) as caught:
            asyncio.run(
                _write(
                    sw,
                    "http",
                    use_async,
                    "set_poe",
                    lambda real: _CutOff(real, 1, _FAULTS[fault]),
                )
            )
        assert not sw.state.poe[_PORT].admin
    text = str(caught.value)
    assert "was sent, but could not be read back" in text
    assert "whether it took effect is unknown: " in text
    assert isinstance(caught.value.__cause__, HttpError)
    assert str(caught.value.__cause__) in text


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("key", ["gs728tpp", "gsm7228ps", "gsm7252ps", "m4300-16x"])
def test_set_poe_over_snmp(key: str, use_async: bool) -> None:
    with VirtualSwitch(model=key) as sw:
        with pytest.raises(WriteVerificationError, match=r"was sent.*unknown: gone"):
            asyncio.run(
                _write(
                    sw,
                    "snmp",
                    use_async,
                    "set_poe",
                    lambda real: _CutOff(real, 1, _raising(SnmpError("gone"))),
                )
            )
        assert not sw.state.poe[_PORT].admin


_CYCLES = pytest.mark.parametrize(
    ("backend", "key", "op"),
    [
        (backend, key, op)
        for backend, key in (("http", "gs728tpp"), ("snmp", "gsm7252ps"))
        for op in ("cycle_poe", "clear_poe_fault")
    ],
)


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("writes", [1, 2])
@_CYCLES
def test_a_power_cycle_that_cannot_be_followed(
    backend: str, key: str, op: str, writes: int, use_async: bool
) -> None:
    """After the first of its two writes the port is off, and stays off."""
    error: NetgearSwitchError = (HttpError if backend == "http" else SnmpError)("gone")
    with VirtualSwitch(model=key) as sw:
        with pytest.raises(WriteVerificationError, match=r"was sent.*unknown: gone"):
            asyncio.run(
                _write(
                    sw,
                    backend,
                    use_async,
                    op,
                    lambda real: _CutOff(real, writes, _raising(error)),
                )
            )
        assert sw.state.poe[_PORT].admin is (writes == 2)


@pytest.mark.parametrize("use_async", [False, True])
@_CYCLES
def test_a_power_cycle_that_cannot_turn_the_port_on_again(
    backend: str, key: str, op: str, use_async: bool
) -> None:
    error: NetgearSwitchError = (HttpError if backend == "http" else SnmpError)("gone")
    with VirtualSwitch(model=key) as sw:
        with pytest.raises(
            WriteVerificationError, match=r"turned off.*may still be off.*: gone"
        ):
            asyncio.run(
                _write(
                    sw,
                    backend,
                    use_async,
                    op,
                    lambda real: _CutOff(real, 1, _raising(error), refuse=True),
                )
            )
        assert not sw.state.poe[_PORT].admin


@pytest.mark.parametrize("op", ["set_poe", "cycle_poe", "clear_poe_fault"])
@pytest.mark.parametrize("key", ["gsm7228ps", "gsm7252ps", "m4300-16x"])
def test_over_the_command_line(key: str, op: str) -> None:
    sw = VirtualSwitch(model=key)
    real = sw.cli_session()
    sent: list[str] = []

    class Session:
        def run(self, command: str) -> str:
            if command.startswith("show poe") and any("poe" in c for c in sent):
                raise CliTransportError("gone")
            if not command.startswith("show"):
                sent.append(command)
            return real.run(command)

    writer = CliWriter(Session(), get_model(key))  # type: ignore[arg-type]
    args = (_PORT, False) if op == "set_poe" else (_PORT,)
    with pytest.raises(WriteVerificationError, match=r"was sent.*unknown: gone"):
        getattr(writer, op)(*args, force=True, timeouts=_QUICK)

"""The sync and the async classes offer the same operations.

The capability table has one answer for both, so a write that only one of them has is
a claim that fails for the other. Each method of each pair is called with a client
that notes the first request and stops there: both have to ask the switch the same
thing first, or refuse in the same words. What follows that request is covered by
``virtual/test_write_outcomes.py`` and ``test_read_back_failures.py``.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

import pytest

from netgear_switch.http_read import AsyncHttpReader, HttpReader
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import PortSpeed, VlanMode
from netgear_switch.nsdp_read import AsyncNsdpReader, NsdpReader
from netgear_switch.nsdp_write import AsyncNsdpWriter, NsdpWriter
from netgear_switch.registry import MODELS, Backend, get_model
from netgear_switch.snmp_read import AsyncSnmpReader, SnmpReader
from netgear_switch.snmp_write import AsyncSnmpWriter, SnmpWriter

_PAIRS: tuple[tuple[Backend, type, type], ...] = (
    (Backend.HTTP, HttpReader, AsyncHttpReader),
    (Backend.HTTP, HttpWriter, AsyncHttpWriter),
    (Backend.SNMP, SnmpReader, AsyncSnmpReader),
    (Backend.SNMP, SnmpWriter, AsyncSnmpWriter),
    (Backend.NSDP, NsdpReader, AsyncNsdpReader),
    (Backend.NSDP, NsdpWriter, AsyncNsdpWriter),
)

#: By parameter name; a method with any other required one fails with a KeyError.
_VALUES: dict[str, Any] = {
    "port": 2,
    "enabled": False,
    "on": False,
    "vlan": 4007,
    "mode": VlanMode.TAGGED,
    "name": "label",
    "description": "label",
    "speed": PortSpeed.auto(),
    "address": "10.99.0.2",
    "netmask": "255.255.255.0",
    "gateway": "10.99.0.1",
    "host": "192.0.2.1",
    "cert_pem": "none",
    "key_pem": "none",
}


class _AskedError(Exception):
    """The first request that reached the client."""


class _Client:
    def __init__(self, use_async: bool) -> None:
        self._async = use_async

    def __getattr__(self, name: str) -> Any:
        def ask(*args: Any, **kwargs: Any) -> None:
            # How many rows to fetch at a time is the transport's own affair.
            kwargs.pop("max_repetitions", None)
            raise _AskedError(name, args, kwargs)

        async def ask_async(*args: Any, **kwargs: Any) -> None:
            ask(*args, **kwargs)

        return ask_async if self._async else ask


def _public(cls: type) -> dict[str, Any]:
    return {
        name: method
        for name, method in inspect.getmembers(cls, inspect.isfunction)
        if not name.startswith("_")
    }


def _first(cls: type, key: str, name: str, use_async: bool) -> tuple[type, str]:
    """What the method raises: the first request it makes, or its refusal."""
    password = {"password": "none"} if cls in (NsdpWriter, AsyncNsdpWriter) else {}
    method = getattr(cls(_Client(use_async), get_model(key), **password), name)
    parameters = inspect.signature(method).parameters
    args = [_VALUES[p] for p, spec in parameters.items() if spec.default is spec.empty]
    kwargs = {"force": True} if "force" in parameters else {}
    try:
        result = method(*args, **kwargs)
        if use_async:

            async def wait() -> object:
                return await result

            result = asyncio.run(wait())
    except Exception as error:
        return type(error), str(error)
    return type(result), str(result)


@pytest.mark.parametrize(("backend", "sync", "aio"), _PAIRS)
def test_both_have_the_same_public_methods(
    backend: Backend, sync: type, aio: type
) -> None:
    ours, theirs = _public(sync), _public(aio)
    assert set(ours) == set(theirs)
    for name, method in ours.items():
        assert list(inspect.signature(method).parameters) == list(
            inspect.signature(theirs[name]).parameters
        ), name


@pytest.mark.parametrize(
    ("sync", "aio", "key"),
    [
        pytest.param(sync, aio, key, id=f"{key}-{sync.__name__}")
        for backend, sync, aio in _PAIRS
        for key in sorted(MODELS)
        if backend in get_model(key).backends
    ],
)
def test_what_one_offers_the_other_offers_too(sync: type, aio: type, key: str) -> None:
    differ = {
        name: (one, other)
        for name in _public(sync)
        if (one := _first(sync, key, name, False))
        != (other := _first(aio, key, name, True))
    }
    assert not differ

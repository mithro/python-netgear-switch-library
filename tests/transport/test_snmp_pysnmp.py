# tests/transport/test_snmp_pysnmp.py
from __future__ import annotations

import asyncio
import re
import sys
import types

import pytest

from netgear_switch.protocols.snmp.client import SnmpError, SnmpRow
from netgear_switch.protocols.snmp.write import SetVarbind
from netgear_switch.transport.aio.snmp_pysnmp import (
    PysnmpClient,
    _normalize_varbind,
    _octet_value,
)

_MODNAME = "pysnmp.hlapi.v3arch.asyncio"


class Integer32:
    """Stands in for pysnmp's Integer32/Gauge32/etc: int()-convertible.

    Named to match the real pysnmp class, since ``_normalize_varbind``
    dispatches on ``value.__class__.__name__``.
    """

    def __init__(self, value: int) -> None:
        self._value = value

    def __int__(self) -> int:
        return self._value


class OctetString:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def asOctets(self):  # noqa: N802 - mirrors pysnmp's camelCase method name
        return self._data


class Gauge32:
    """Stands in for pysnmp's Gauge32: int()-convertible, like Integer32."""

    def __init__(self, value: int) -> None:
        self._value = value

    def __int__(self) -> int:
        return self._value


class IpAddress:
    def __init__(self, text: str) -> None:
        self._text = text

    def prettyPrint(self):  # noqa: N802
        return self._text


class ObjectIdentifier:
    """Stands in for pysnmp's ObjectIdentifier/ObjectIdentity.

    Real pysnmp's ``str(value)`` always yields the plain numeric dotted OID,
    while ``prettyPrint()`` can render a well-known prefix symbolically (e.g.
    "SNMPv2-SMI::enterprises...") when hlapi's auto-resolution has attached a
    MIB view controller -- exactly the transport-parity bug ``_normalize_
    varbind`` fixes by using ``str(value)``, never ``prettyPrint()``, for
    this class. ``prettyPrint`` is deliberately given a DIFFERENT (wrong)
    value here so a regression back to ``prettyPrint()`` would be caught.
    """

    def __init__(self, text: str) -> None:
        self._text = text

    def __str__(self) -> str:
        return self._text

    def prettyPrint(self):  # noqa: N802
        return "SNMPv2-SMI::enterprises.wrong-if-this-is-used"


class _FakeTextual:
    def prettyPrint(self):  # noqa: N802
        return "textual-value"


class NoSuchInstance:
    pass


class NoSuchObject:
    pass


class EndOfMibView:
    pass


def _install_fake_pysnmp(
    monkeypatch, *, get_cmd=None, bulk_walk_cmd=None, set_cmd=None
):
    """Inject a fake pysnmp.hlapi.v3arch.asyncio module (no network, no import
    of the real async engine) so _do_get/_do_walk/_do_set can be exercised
    directly. ``ObjectType`` accepts either the read-side one-arg form
    (``ObjectType(ObjectIdentity(oid))``) or the write-side two-arg form
    (``ObjectType(ObjectIdentity(oid), value)``), returning ``oid`` or
    ``(oid, value)`` respectively so tests can inspect what was built.
    """
    calls: dict[str, object] = {"closed": False}

    class FakeEngine:
        def close_dispatcher(self) -> None:
            calls["closed"] = True

    class FakeUdpTransportTarget:
        @classmethod
        async def create(cls, addr, *, timeout, retries):
            return (addr, timeout, retries)

    fake = types.ModuleType(_MODNAME)
    fake.CommunityData = lambda community: community
    fake.ContextData = lambda: None
    fake.ObjectIdentity = lambda oid: oid
    fake.ObjectType = lambda oid, value=None: oid if value is None else (oid, value)
    fake.SnmpEngine = FakeEngine
    fake.UdpTransportTarget = FakeUdpTransportTarget
    fake.Integer32 = Integer32
    fake.Gauge32 = Gauge32
    fake.OctetString = OctetString
    fake.IpAddress = IpAddress
    if get_cmd is not None:
        fake.get_cmd = get_cmd
    if bulk_walk_cmd is not None:
        fake.bulk_walk_cmd = bulk_walk_cmd
    if set_cmd is not None:
        fake.set_cmd = set_cmd
    monkeypatch.setitem(sys.modules, _MODNAME, fake)
    return calls


def test_get_wraps_normalized_tuples_into_rows(monkeypatch):
    c = PysnmpClient("h", "public")

    async def fake_do_get(oids):
        # _do_get returns already-normalized (oid, value, token) triples.
        return [("1.3.6.1.2.1.2.2.1.8.1", 1, "INTEGER")]

    monkeypatch.setattr(c, "_do_get", fake_do_get)
    rows = asyncio.run(c.get(["1.3.6.1.2.1.2.2.1.8.1"]))
    assert rows == [SnmpRow("1.3.6.1.2.1.2.2.1.8.1", 1, "INTEGER")]


def test_get_raises_on_absent_oid(monkeypatch):
    """get() must raise SnmpError naming the OID for a requested varbind that
    comes back noSuchObject/noSuchInstance — matching the sync CLI client,
    which raises rather than silently returning nothing for that OID."""
    c = PysnmpClient("h", "public")

    async def fake_do_get(oids):
        return [("1.3.6.1.2.1.2.2.1.8.99", "", "NOSUCHOBJECT")]

    monkeypatch.setattr(c, "_do_get", fake_do_get)
    with pytest.raises(SnmpError, match=re.escape("1.3.6.1.2.1.2.2.1.8.99")):
        asyncio.run(c.get(["1.3.6.1.2.1.2.2.1.8.99"]))


def test_get_raises_on_no_such_instance(monkeypatch):
    c = PysnmpClient("h", "public")

    async def fake_do_get(oids):
        return [("1.3.6.1.2.1.2.2.1.8.99", "", "NOSUCHINSTANCE")]

    monkeypatch.setattr(c, "_do_get", fake_do_get)
    with pytest.raises(SnmpError, match=re.escape("1.3.6.1.2.1.2.2.1.8.99")):
        asyncio.run(c.get(["1.3.6.1.2.1.2.2.1.8.99"]))


def test_walk_filters_absent_and_wraps(monkeypatch):
    c = PysnmpClient("h", "public")

    async def fake_do_walk(base_oid, max_repetitions=None):
        return [
            ("1.3.6.1.2.1.2.2.1.8.1", 1, "INTEGER"),
            ("1.3.6.1.2.1.2.2.1.8.2", "", "ENDOFMIBVIEW"),
        ]

    monkeypatch.setattr(c, "_do_walk", fake_do_walk)
    rows = asyncio.run(c.walk("1.3.6.1.2.1.2.2.1.8"))
    assert rows == [SnmpRow("1.3.6.1.2.1.2.2.1.8.1", 1, "INTEGER")]


def test_get_error_wraps(monkeypatch):
    c = PysnmpClient("h", "public")

    async def boom(oids):
        raise RuntimeError("engine down")

    monkeypatch.setattr(c, "_do_get", boom)
    with pytest.raises(SnmpError):
        asyncio.run(c.get(["1.3.6.1.2.1.2.2.1.8.1"]))


def test_octet_value_parity_with_netsnmp_cli():
    # Parity: printable octets -> STRING/str; non-printable -> Hex-STRING/bytes,
    # exactly what the net-snmp CLI client (Task 10) renders.
    assert _octet_value(b"1/0/1") == ("1/0/1", "STRING")
    assert _octet_value(bytes([0xC0, 0x00])) == (bytes([0xC0, 0x00]), "Hex-STRING")


def test_get_returns_empty_without_calling_do_get():
    c = PysnmpClient("h", "public")
    assert asyncio.run(c.get([])) == []


def test_get_reraises_snmp_error_unwrapped(monkeypatch):
    c = PysnmpClient("h", "public")

    async def raises_snmp_error(oids):
        raise SnmpError("agent unreachable")

    monkeypatch.setattr(c, "_do_get", raises_snmp_error)
    with pytest.raises(SnmpError, match="agent unreachable"):
        asyncio.run(c.get(["1.3.6.1.2.1.2.2.1.8.1"]))


def test_walk_reraises_snmp_error_unwrapped(monkeypatch):
    c = PysnmpClient("h", "public")

    async def raises_snmp_error(base_oid, max_repetitions=None):
        raise SnmpError("agent unreachable")

    monkeypatch.setattr(c, "_do_walk", raises_snmp_error)
    with pytest.raises(SnmpError, match="agent unreachable"):
        asyncio.run(c.walk("1.3.6.1.2.1.2.2.1.8"))


def test_walk_error_wraps(monkeypatch):
    c = PysnmpClient("h", "public")

    async def boom(base_oid, max_repetitions=None):
        raise RuntimeError("engine down")

    monkeypatch.setattr(c, "_do_walk", boom)
    with pytest.raises(SnmpError):
        asyncio.run(c.walk("1.3.6.1.2.1.2.2.1.8"))


def test_normalize_varbind_absent_ip_oid_and_textual_fallback():
    assert _normalize_varbind("1.2.3", NoSuchInstance()) == (
        "1.2.3",
        "",
        "NOSUCHINSTANCE",
    )
    assert _normalize_varbind("1.2.3", OctetString(b"1/0/1")) == (
        "1.2.3",
        "1/0/1",
        "STRING",
    )
    assert _normalize_varbind(".1.2.3", IpAddress("10.1.5.20")) == (
        "1.2.3",
        "10.1.5.20",
        "IpAddress",
    )
    assert _normalize_varbind("1.2.3", ObjectIdentifier(".1.3.6.1.4.1")) == (
        "1.2.3",
        "1.3.6.1.4.1",
        "OID",
    )
    assert _normalize_varbind("1.2.3", _FakeTextual()) == (
        "1.2.3",
        "textual-value",
        "_FakeTextual",
    )


def test_do_get_normalizes_binds_via_fake_pysnmp(monkeypatch):
    c = PysnmpClient("h", "public")

    async def fake_get_cmd(engine, community, target, context, *varbinds):
        binds = [("1.3.6.1.2.1.2.2.1.8.1", Integer32(1))]
        return None, 0, 0, binds

    calls = _install_fake_pysnmp(monkeypatch, get_cmd=fake_get_cmd)
    rows = asyncio.run(c._do_get(["1.3.6.1.2.1.2.2.1.8.1"]))
    assert rows == [("1.3.6.1.2.1.2.2.1.8.1", 1, "INTEGER")]
    assert calls["closed"] is True


def test_do_get_raises_on_error_indication(monkeypatch):
    c = PysnmpClient("h", "public")

    async def fake_get_cmd(engine, community, target, context, *varbinds):
        return "timeout", 0, 0, []

    calls = _install_fake_pysnmp(monkeypatch, get_cmd=fake_get_cmd)
    with pytest.raises(SnmpError):
        asyncio.run(c._do_get(["1.3.6.1.2.1.2.2.1.8.1"]))
    assert calls["closed"] is True


def test_do_walk_raises_on_error_status(monkeypatch):
    """A nonzero errorStatus/errorIndication mid-walk must RAISE, never be
    silently swallowed — otherwise a timeout mid-walk looks identical to a
    completed walk and truncates results without any signal (Fix 2)."""
    c = PysnmpClient("h", "public")

    async def fake_bulk_walk_cmd(
        engine,
        community,
        target,
        context,
        non_rep,
        max_rep,
        obj,
        *,
        lexicographicMode,  # noqa: N803 - matches pysnmp's bulk_walk_cmd kwarg
    ):
        yield None, 0, 0, [("1.3.6.1.2.1.2.2.1.8.1", Integer32(1))]
        yield None, 1, 0, []  # errorStatus set mid-walk -> must raise

    calls = _install_fake_pysnmp(monkeypatch, bulk_walk_cmd=fake_bulk_walk_cmd)
    with pytest.raises(SnmpError):
        asyncio.run(c._do_walk("1.3.6.1.2.1.2.2.1.8"))
    assert calls["closed"] is True


def test_do_walk_raises_on_error_indication(monkeypatch):
    c = PysnmpClient("h", "public")

    async def fake_bulk_walk_cmd(
        engine,
        community,
        target,
        context,
        non_rep,
        max_rep,
        obj,
        *,
        lexicographicMode,  # noqa: N803
    ):
        yield "timeout", 0, 0, []

    calls = _install_fake_pysnmp(monkeypatch, bulk_walk_cmd=fake_bulk_walk_cmd)
    with pytest.raises(SnmpError):
        asyncio.run(c._do_walk("1.3.6.1.2.1.2.2.1.8"))
    assert calls["closed"] is True


def test_do_walk_empty_subtree_returns_rows_so_far(monkeypatch):
    """A noSuchObject/noSuchInstance varbind in a WALK is the normal response
    when the walked subtree has no entries (e.g. the PoE MIB on a non-PoE
    switch). Verified against live hardware. It is a benign terminator like
    endOfMibView: stop and return the rows collected so far ([] here), not
    raise. (GET still raises on absent -- see test_get_raises_on_absent_oid.)"""
    c = PysnmpClient("h", "public")

    async def fake_bulk_walk_cmd(
        engine,
        community,
        target,
        context,
        non_rep,
        max_rep,
        obj,
        *,
        lexicographicMode,  # noqa: N803
    ):
        yield None, 0, 0, [("1.3.6.1.2.1.105.1.1.1", NoSuchObject())]

    calls = _install_fake_pysnmp(monkeypatch, bulk_walk_cmd=fake_bulk_walk_cmd)
    rows = asyncio.run(c._do_walk("1.3.6.1.2.1.105.1.1.1"))
    assert rows == []
    assert calls["closed"] is True


def test_do_walk_absent_after_rows_stops_and_keeps_rows(monkeypatch):
    """An absent varbind after real rows also terminates the walk, keeping the
    rows already collected (an empty-subtree marker never discards data)."""
    c = PysnmpClient("h", "public")

    async def fake_bulk_walk_cmd(
        engine,
        community,
        target,
        context,
        non_rep,
        max_rep,
        obj,
        *,
        lexicographicMode,  # noqa: N803
    ):
        yield None, 0, 0, [("1.3.6.1.2.1.2.2.1.8.1", Integer32(1))]
        yield None, 0, 0, [("1.3.6.1.2.1.2.2.1.8.2", NoSuchInstance())]

    calls = _install_fake_pysnmp(monkeypatch, bulk_walk_cmd=fake_bulk_walk_cmd)
    rows = asyncio.run(c._do_walk("1.3.6.1.2.1.2.2.1.8"))
    assert rows == [("1.3.6.1.2.1.2.2.1.8.1", 1, "INTEGER")]
    assert calls["closed"] is True


def test_do_walk_stops_cleanly_on_end_of_mib_view(monkeypatch):
    """endOfMibView is the ONE benign terminator (mirrors the sync client's
    _END_OF_MIB_MARKERS): stop iterating and return rows collected so far,
    without emitting a row for the terminator itself and without raising."""
    c = PysnmpClient("h", "public")

    async def fake_bulk_walk_cmd(
        engine,
        community,
        target,
        context,
        non_rep,
        max_rep,
        obj,
        *,
        lexicographicMode,  # noqa: N803
    ):
        yield None, 0, 0, [("1.3.6.1.2.1.2.2.1.8.1", Integer32(1))]
        yield None, 0, 0, [("1.3.6.1.2.1.2.2.1.8.2", EndOfMibView())]

    calls = _install_fake_pysnmp(monkeypatch, bulk_walk_cmd=fake_bulk_walk_cmd)
    rows = asyncio.run(c._do_walk("1.3.6.1.2.1.2.2.1.8"))
    assert rows == [("1.3.6.1.2.1.2.2.1.8.1", 1, "INTEGER")]
    assert calls["closed"] is True


def test_do_set_builds_pdu_with_mapped_smi_objects(monkeypatch):
    """_do_set must build one ObjectType per varbind using _to_set_value's SMI
    mapping (symmetric with the sync client's type-letter handling) and call
    set_cmd exactly once (single atomic PDU)."""
    c = PysnmpClient("h", "public")
    captured: dict[str, object] = {}

    async def fake_set_cmd(engine, community, target, context, *varbinds):
        captured["varbinds"] = varbinds
        return None, 0, 0, varbinds

    calls = _install_fake_pysnmp(monkeypatch, set_cmd=fake_set_cmd)
    asyncio.run(
        c._do_set(
            [
                SetVarbind("1.3.6.1.2.1.2.2.1.7.5", 2, "i"),
                SetVarbind("1.3.6.1.2.1.17.7.1.4.3.1.2.90", bytes([0xC0, 0x00]), "x"),
            ]
        )
    )
    oid1, value1 = captured["varbinds"][0]
    oid2, value2 = captured["varbinds"][1]
    assert oid1 == "1.3.6.1.2.1.2.2.1.7.5"
    assert isinstance(value1, Integer32)
    assert int(value1) == 2
    assert oid2 == "1.3.6.1.2.1.17.7.1.4.3.1.2.90"
    assert isinstance(value2, OctetString)
    assert value2.asOctets() == bytes([0xC0, 0x00])
    assert calls["closed"] is True


def test_do_set_raises_on_error_indication(monkeypatch):
    c = PysnmpClient("h", "public")

    async def fake_set_cmd(engine, community, target, context, *varbinds):
        return "timeout", 0, 0, ()

    calls = _install_fake_pysnmp(monkeypatch, set_cmd=fake_set_cmd)
    with pytest.raises(SnmpError):
        asyncio.run(c._do_set([SetVarbind("1.3.6.1.2.1.2.2.1.7.5", 2, "i")]))
    assert calls["closed"] is True


def test_do_set_raises_on_error_status(monkeypatch):
    """A nonzero errorStatus (e.g. notWritable, commitFailed) must raise, not
    be silently ignored — a failed SET must never look like it succeeded."""
    c = PysnmpClient("h", "public")

    async def fake_set_cmd(engine, community, target, context, *varbinds):
        return None, 17, 0, ()  # 17 == notWritable

    calls = _install_fake_pysnmp(monkeypatch, set_cmd=fake_set_cmd)
    with pytest.raises(SnmpError, match=re.escape("1.3.6.1.2.1.2.2.1.7.5")):
        asyncio.run(c._do_set([SetVarbind("1.3.6.1.2.1.2.2.1.7.5", 2, "i")]))
    assert calls["closed"] is True


def test_set_many_returns_without_calling_do_set_when_empty():
    c = PysnmpClient("h", "public")
    asyncio.run(c.set_many([]))  # must not raise / must not touch pysnmp at all


def test_set_delegates_single_varbind_to_set_many(monkeypatch):
    c = PysnmpClient("h", "public")
    captured: list[list[SetVarbind]] = []

    async def fake_set_many(varbinds):
        captured.append(varbinds)

    monkeypatch.setattr(c, "set_many", fake_set_many)
    vb = SetVarbind("1.3.6.1.2.1.2.2.1.7.5", 2, "i")
    asyncio.run(c.set(vb))
    assert captured == [[vb]]


def test_set_reraises_snmp_error_unwrapped(monkeypatch):
    c = PysnmpClient("h", "public")

    async def raises_snmp_error(varbinds):
        raise SnmpError("agent unreachable")

    monkeypatch.setattr(c, "_do_set", raises_snmp_error)
    with pytest.raises(SnmpError, match="agent unreachable"):
        asyncio.run(c.set(SetVarbind("1.3.6.1.2.1.2.2.1.7.5", 2, "i")))


def test_set_many_wraps_unexpected_exception(monkeypatch):
    c = PysnmpClient("h", "public")

    async def boom(varbinds):
        raise RuntimeError("engine down")

    monkeypatch.setattr(c, "_do_set", boom)
    with pytest.raises(SnmpError):
        asyncio.run(c.set(SetVarbind("1.3.6.1.2.1.2.2.1.7.5", 2, "i")))


@pytest.mark.parametrize(("given", "asked"), [(None, 25), (50, 50)])
def test_walk_asks_for_25_rows_unless_told_otherwise(monkeypatch, given, asked):
    """Today's 25 stays the default; max_repetitions overrides it per walk."""
    c = PysnmpClient("h", "public")
    seen: list[int] = []

    async def fake_bulk_walk_cmd(
        engine,
        community,
        target,
        context,
        non_rep,
        max_rep,
        obj,
        *,
        lexicographicMode,  # noqa: N803
    ):
        seen.append(max_rep)
        return
        yield

    _install_fake_pysnmp(monkeypatch, bulk_walk_cmd=fake_bulk_walk_cmd)
    asyncio.run(c.walk("1.3.6.1.2.1.2.2.1.8", max_repetitions=given))
    assert seen == [asked]

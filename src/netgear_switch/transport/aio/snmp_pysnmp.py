"""Asynchronous SNMP v2c client on pysnmp v7. pysnmp is imported lazily.

Value parity: each pysnmp SMI value is normalized to the SAME plain Python type
the net-snmp CLI client (Task 10) produces — int for integer-family, str for
text/OID/IP, bytes for non-printable octet strings (Hex-STRING). Task 16's
sync/async equivalence test compares these values, so they must match.

pysnmp ships with no type stubs and is untyped under mypy --strict. Rather than
a blanket `ignore_missing_imports` for the whole package, `_pysnmp_asyncio()`
is the single lazy-import seam. It resolves the module dynamically via
`importlib.import_module` (a plain `str -> ModuleType` call mypy can't follow
into pysnmp's untyped internals), so no `type: ignore` is needed at all;
everything downstream of this one seam is deliberately treated as `Any`, and
the rest of the module is fully typed.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from ...errors import reason
from ...protocols.snmp.client import ABSENT_TYPES, SnmpError, SnmpNoReplyError, SnmpRow

if TYPE_CHECKING:
    from ...protocols.snmp.write import SetVarbind

Triple = tuple[str, int | str | bytes, str]


def _pysnmp_asyncio() -> Any:
    """Lazily import pysnmp's v3arch asyncio hlapi module."""
    return importlib.import_module("pysnmp.hlapi.v3arch.asyncio")


# pysnmp class name -> net-snmp-style type token (parity with the CLI client).
_TOKEN = {
    "Integer": "INTEGER",
    "Integer32": "INTEGER",
    "Gauge32": "Gauge32",
    "Unsigned32": "Gauge32",
    "Counter32": "Counter32",
    "Counter64": "Counter64",
    "TimeTicks": "Timeticks",
    "IpAddress": "IpAddress",
    "ObjectIdentifier": "OID",
    "ObjectIdentity": "OID",
}
_INT_CLASSES = frozenset(
    {
        "Integer",
        "Integer32",
        "Gauge32",
        "Unsigned32",
        "Counter32",
        "Counter64",
        "TimeTicks",
    }
)
_ABSENT_CLASSES = frozenset({"NoSuchObject", "NoSuchInstance", "EndOfMibView"})


def _octet_value(raw: bytes) -> tuple[str | bytes, str]:
    """Render an octet string as net-snmp does: printable -> STRING, else Hex."""
    if raw == b"" or all(0x20 <= b < 0x7F for b in raw):
        return raw.decode("ascii"), "STRING"
    return raw, "Hex-STRING"


def _normalize_varbind(name: Any, value: Any) -> Triple:
    """Convert a pysnmp (name, value) varbind into a normalized SnmpRow triple."""
    oid = str(name).lstrip(".")
    cls = value.__class__.__name__
    if cls in _ABSENT_CLASSES:
        return oid, "", cls.upper()  # e.g. "NOSUCHOBJECT" ∈ ABSENT_TYPES
    if cls in _INT_CLASSES:
        return oid, int(value), _TOKEN[cls]
    if cls == "OctetString":
        norm, token = _octet_value(bytes(value.asOctets()))
        return oid, norm, token
    if cls in ("ObjectIdentifier", "ObjectIdentity"):
        # NOT value.prettyPrint(): hlapi's get_cmd/bulk_walk_cmd auto-resolve
        # an OBJECT IDENTIFIER *value* against their attached MIB view
        # controller, so prettyPrint() can render a well-known prefix
        # symbolically (e.g. "SNMPv2-SMI::enterprises.4526.10.100.14")
        # instead of the plain numeric dotted OID str(value) always gives
        # (confirmed empirically: str(value) == "1.3.6.1.4.1.4526.10.100.14",
        # matching the net-snmp CLI client's numeric ("-On") output exactly).
        return oid, str(value).lstrip("."), "OID"
    if cls == "IpAddress":
        return oid, value.prettyPrint(), "IpAddress"
    return oid, value.prettyPrint(), cls  # textual fallback


def _to_set_value(hlapi: Any, vb: SetVarbind) -> Any:
    """Map a SetVarbind's type letter to the matching pysnmp SMI value object.

    ``s`` and ``x`` both become OctetString (bytes on the wire); ``s`` str
    values are latin-1 encoded (the inverse of the read normalizer). Kept as a
    plain function taking ``hlapi`` so it is unit-testable with a fake module,
    with no live pysnmp import.
    """
    if vb.type_letter == "i":
        return hlapi.Integer32(int(vb.value))
    if vb.type_letter == "u":
        return hlapi.Gauge32(int(vb.value))
    if vb.type_letter == "a":
        return hlapi.IpAddress(str(vb.value))
    if vb.type_letter in ("s", "x"):
        data = (
            vb.value if isinstance(vb.value, bytes) else str(vb.value).encode("latin-1")
        )
        return hlapi.OctetString(data)
    raise SnmpError(f"unsupported SET type letter {vb.type_letter!r}")


class PysnmpClient:
    """Async SNMP v2c read/write client for a single switch."""

    def __init__(
        self,
        host: str,
        community: str,
        *,
        port: int = 161,
        timeout: float = 2.0,
        retries: int = 1,
    ) -> None:
        self.host = host
        self.community = community
        self.port = port
        self.timeout = timeout
        self.retries = retries

    async def _do_get(self, oids: list[str]) -> list[Triple]:
        hlapi = _pysnmp_asyncio()
        engine = hlapi.SnmpEngine()
        try:
            target = await hlapi.UdpTransportTarget.create(
                (self.host, self.port), timeout=self.timeout, retries=self.retries
            )
            err_ind, err_stat, _idx, binds = await hlapi.get_cmd(
                engine,
                hlapi.CommunityData(self.community),
                target,
                hlapi.ContextData(),
                *[hlapi.ObjectType(hlapi.ObjectIdentity(o)) for o in oids],
            )
            if err_ind or err_stat:
                raise SnmpError(f"GET {oids} on {self.host}: {err_ind or err_stat}")
            return [_normalize_varbind(vb[0], vb[1]) for vb in binds]
        finally:
            engine.close_dispatcher()

    async def _do_walk(
        self, base_oid: str, max_repetitions: int | None = None
    ) -> list[Triple]:
        hlapi = _pysnmp_asyncio()
        engine = hlapi.SnmpEngine()
        rows: list[Triple] = []
        try:
            target = await hlapi.UdpTransportTarget.create(
                (self.host, self.port), timeout=self.timeout, retries=self.retries
            )
            async for err_ind, err_stat, _idx, binds in hlapi.bulk_walk_cmd(
                engine,
                hlapi.CommunityData(self.community),
                target,
                hlapi.ContextData(),
                0,
                25 if max_repetitions is None else max_repetitions,
                hlapi.ObjectType(hlapi.ObjectIdentity(base_oid)),
                lexicographicMode=False,
            ):
                if err_ind or err_stat:
                    raise SnmpError(
                        f"WALK {base_oid} on {self.host}: {err_ind or err_stat}"
                    )
                done = False
                for vb in binds:
                    oid, value, typ = _normalize_varbind(vb[0], vb[1])
                    if typ == "ENDOFMIBVIEW":
                        # Benign terminator (mirrors the sync client's
                        # _END_OF_MIB_MARKERS): stop, keep rows so far.
                        done = True
                        break
                    if typ.upper() in ABSENT_TYPES:
                        # Empty subtree: a real agent answers a walk of a base
                        # OID with no entries (e.g. PoE MIB on a non-PoE switch)
                        # with noSuchObject/noSuchInstance. Treat it like the
                        # benign endOfMibView terminator -- stop and return the
                        # rows collected so far ([] for a wholly empty subtree)
                        # rather than raising. Mirrors the sync CLI client's
                        # empty_subtree_ok walk handling; verified against live
                        # hardware. GET keeps raising on absent (see get()).
                        done = True
                        break
                    rows.append((oid, value, typ))
                if done:
                    break
            return rows
        finally:
            engine.close_dispatcher()

    async def get(self, oids: list[str]) -> list[SnmpRow]:
        if not oids:
            return []
        try:
            raw = await self._do_get(oids)
        except SnmpError:
            raise
        except Exception as exc:
            raise SnmpError(f"GET {oids} on {self.host} failed: {reason(exc)}") from exc
        rows: list[SnmpRow] = []
        for oid, value, typ in raw:
            if typ.upper() in ABSENT_TYPES:
                raise SnmpError(f"absent OID in pysnmp GET response: {oid}")
            rows.append(SnmpRow(oid, value, typ))
        return rows

    async def walk(
        self, base_oid: str, *, max_repetitions: int | None = None
    ) -> list[SnmpRow]:
        try:
            raw = await self._do_walk(base_oid, max_repetitions)
        except SnmpError:
            raise
        except Exception as exc:
            raise SnmpError(
                f"WALK {base_oid} on {self.host} failed: {reason(exc)}"
            ) from exc
        return [
            SnmpRow(oid, value, typ)
            for oid, value, typ in raw
            if typ.upper() not in ABSENT_TYPES
        ]

    async def _do_set(self, varbinds: list[SetVarbind]) -> None:
        hlapi = _pysnmp_asyncio()
        engine = hlapi.SnmpEngine()
        try:
            timeout, retries = self.timeout, self.retries
            if any(vb.once for vb in varbinds):
                timeout, retries = timeout * (retries + 1), 0
            target = await hlapi.UdpTransportTarget.create(
                (self.host, self.port), timeout=timeout, retries=retries
            )
            objects = [
                hlapi.ObjectType(hlapi.ObjectIdentity(vb.oid), _to_set_value(hlapi, vb))
                for vb in varbinds
            ]
            err_ind, err_stat, _idx, _binds = await hlapi.set_cmd(
                engine,
                hlapi.CommunityData(self.community),
                target,
                hlapi.ContextData(),
                *objects,
            )
            what = f"SET {[vb.oid for vb in varbinds]} on {self.host}"
            if err_ind:  # no reply, or none that could be read
                raise SnmpNoReplyError(f"{what}: {err_ind}")
            if err_stat:  # the agent's own refusal
                raise SnmpError(f"{what}: {err_stat}")
        finally:
            engine.close_dispatcher()

    async def set(self, varbind: SetVarbind) -> None:
        await self.set_many([varbind])

    async def set_many(self, varbinds: list[SetVarbind]) -> None:
        if not varbinds:
            return
        try:
            await self._do_set(varbinds)
        except SnmpError:
            raise
        except Exception as exc:
            raise SnmpError(
                f"SET {[vb.oid for vb in varbinds]} on {self.host} failed: "
                f"{reason(exc)}"
            ) from exc

# tests/snmp_fakes.py
"""Shared behaviour for the suite's canned SNMP clients.

Several test modules stand up their own fake SNMP client over a dict of canned
tables. They must all answer a walk the way a real agent does, and there is
exactly one subtlety worth centralising, because getting it wrong made four
tests fail in three different modules at once.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.client import SnmpRow
from netgear_switch.registry import get_model

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


def walk_by_prefix(
    tables: Mapping[str, Sequence[SnmpRow]], base_oid: str
) -> list[SnmpRow]:
    """Every canned row at or under ``base_oid``, as a real agent answers.

    PREFIX semantics, not exact-key lookup. A walk of a single COLUMN has to
    return that column's rows out of a table canned under its root, the way
    ``snmpbulkwalk 1.3.6.1.2.1.105.1.1.1.3`` does against hardware.

    This is not hypothetical tidiness. ``SnmpReader.get_poe`` walks the two PoE
    columns separately (that table answers at ~0.35s per varbind on real
    firmware, so fetching the whole thing cost 102s), and every exact-key fake
    then returned NOTHING for those walks -- making PoE writes "fail to read
    back" against a switch that was never asked.
    """
    return [
        row
        for rows in tables.values()
        for row in rows
        if row.oid == base_oid or row.oid.startswith(base_oid + ".")
    ]


def whole_poe_table(
    rows: Sequence[SnmpRow], power_mw: Mapping[int, int] = MappingProxyType({})
) -> list[SnmpRow]:
    """``rows`` of pethPsePortTable, plus the rest of what a gsm7252ps answers.

    A real switch has a row for every PoE port, there and in the vendor power
    column, and the reader refuses less. A port that ``rows`` leaves out is idle,
    and one that ``power_mw`` leaves out draws 0.
    """
    model = get_model("gsm7252ps")
    table = oids.PETH_PSE_PORT_TABLE
    present = {int(row.oid.rsplit(".", 1)[1]) for row in rows}
    ports = range(1, model.poe_port_count + 1)
    idle = {3: 1, 6: 2, 7: 4}  # admin on, searching, FASTPATH low priority
    power = oids.vendor_oids(model).poe_power_mw
    return [
        *rows,
        *(
            SnmpRow(f"{table}.{column}.1.{port}", value, "INTEGER")
            for port in ports
            if port not in present
            for column, value in idle.items()
        ),
        *(
            SnmpRow(f"{power}.1.{port}", power_mw.get(port, 0), "Gauge32")
            for port in ports
        ),
    ]

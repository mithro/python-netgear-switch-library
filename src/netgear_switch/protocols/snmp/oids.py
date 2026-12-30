"""SNMP OID constants and per-model vendor OID tables."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from ...errors import UnsupportedCapabilityError

if TYPE_CHECKING:
    from collections.abc import Mapping

    # Imported only for the vendor_oids() type annotation; keep it behind
    # TYPE_CHECKING so ruff's TC rules stay clean and the pure layer stays light.
    from ...registry import SwitchModel


# Standard-MIB OID constants
# MIB-II System group scalars (Task 2 model detection): both are full,
# instance-qualified (".0") leaf OIDs, fetched with a plain exact-OID GET
# (unlike the walk-based base-OIDs below) -- see snmp_read.read_system_info.
SYS_DESCR = "1.3.6.1.2.1.1.1.0"  # sysDescr: text incl. the model name
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"  # sysObjectID: read-only signal, unused
# for matching (no known OID->model table exists -- see parse.py's
# detect_model_from_sysdescr docstring).
# sysName: the switch's host name. A STANDARD MIB-II scalar, which is why it is
# the one hostname source that also works on gs728tpp -- that agent publishes no
# Netgear vendor subtree at all.
#
# WRITABLE on every SNMP model in this fleet. Measured 2026-08-02 by SETting the
# value the switch already had: a zero-impact writability probe, since the device
# state cannot change but a read-only column still answers notWritable. All five
# accepted -- gsm7228ps (10.1.5.11) on community `public`, which is the only one
# it has, and m4300-24x (.13), m4300-16x (.20), gsm7252ps (.22) and gs728tpp
# (10.2.5.10) on `private`.
#
# NOT the same value as the FASTPATH `hostname` running-config directive. On
# m4300-16x sysName is "sw-netgear-m4300-16x-poe-s2" while running-config holds
# "manage-sw-netgear-m4300-16x-poe-s2", and on gsm7252ps running-config carries
# no hostname at all. sysName tracks `show hosts`, which is therefore what the
# CLI reader parses so that the two backends cannot disagree.
SYS_NAME = "1.3.6.1.2.1.1.5.0"
# sysUpTime (TimeTicks, 1/100 s). Read by the event log: a switch with no clock
# stamps its events as a count from 1 January 1970 at its own start, so the age
# of an event is sysUpTime minus that count.
SYS_UP_TIME = "1.3.6.1.2.1.1.3.0"
IF_TYPE = "1.3.6.1.2.1.2.2.1.3"  # ifType (6=ethernetCsmacd=physical)
IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"  # ifAdminStatus (1=up,2=down)
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"  # ifOperStatus  (1=up,2=down)
IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
IF_HC_IN_UCAST = "1.3.6.1.2.1.31.1.1.1.7"
IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"
IF_HC_OUT_UCAST = "1.3.6.1.2.1.31.1.1.1.11"
IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"  # Mbps
IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
# EtherLike-MIB (RFC 3635) per-port duplex and pause (flow control). NOT served
# by every agent, and the difference is per-model, measured 2026-08-03:
#
#   gs728tpp 10.2.5.10 : dot3StatsTable has column 19, dot3PauseTable has
#                        columns 1 and 2 -- both readable for all 36 interfaces.
#   gsm7252ps 10.1.5.22: dot3StatsTable stops at column 16 (no 19) and
#                        dot3PauseTable serves only the COUNTERS (3-6), not
#                        AdminMode/OperMode. So duplex and flow control are
#                        genuinely unavailable over SNMP there, and stay None
#                        rather than being invented.
#
# dot3StatsDuplexStatus: 1 unknown, 2 halfDuplex, 3 fullDuplex.
# dot3PauseOperMode:     1 disabled, 2 enabledXmit, 3 enabledRcv,
#                        4 enabledXmitAndRcv.
DOT3_STATS_DUPLEX_STATUS = "1.3.6.1.2.1.10.7.2.1.19"
DOT3_PAUSE_ADMIN_MODE = "1.3.6.1.2.1.10.7.10.1.1"
DOT3_PAUSE_OPER_MODE = "1.3.6.1.2.1.10.7.10.1.2"
DOT1D_BASE_BRIDGE_ADDRESS = "1.3.6.1.2.1.17.1.1"  # scalar (.0); BRIDGE-MIB base MAC
DOT1D_BASE_PORT_IF_INDEX = "1.3.6.1.2.1.17.1.4.1.2"
DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"  # MAC table, port column ONLY
DOT1Q_VLAN_STATIC_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
DOT1Q_VLAN_STATIC_EGRESS = "1.3.6.1.2.1.17.7.1.4.3.1.2"
DOT1Q_VLAN_STATIC_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.3.1.4"
# dot1qVlanCurrentTable -- the OPERATIONAL VLAN table, indexed by
# <dot1qVlanTimeMark>.<dot1qVlanIndex> (the static table above is indexed by
# the VLAN id alone). Read alongside the static table because a VLAN can exist
# here and NOT there: on the GS728TPP (10.2.5.10, firmware 6.0.1.30) VLAN 1 has
# no dot1qVlanStaticTable row at all, only a current-table row with
# dot1qVlanStatus = 1 (other) -- see parse_vlans.
DOT1Q_VLAN_CURRENT_EGRESS = "1.3.6.1.2.1.17.7.1.4.2.1.4"
DOT1Q_VLAN_CURRENT_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.2.1.5"
DOT1Q_VLAN_STATUS = "1.3.6.1.2.1.17.7.1.4.2.1.6"  # 1 other, 2 permanent, 3 dynamicGvrp
DOT1Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
DOT1Q_VLAN_STATIC_ROW_STATUS = "1.3.6.1.2.1.17.7.1.4.3.1.5"  # dot1qVlanStaticRowStatus
ROW_STATUS_CREATE_AND_GO = 4  # RowStatus createAndGo
ROW_STATUS_DESTROY = 6  # RowStatus destroy
ROW_STATUS_ACTIVE = 1  # RowStatus active
ROW_STATUS_NOT_IN_SERVICE = 2  # RowStatus notInService

# --- Netgear FASTPATH vendor switchport table -----------------------------
#
# 1.3.6.1.4.1.4526.10.1.2.8.37.1.<column>.<ifIndex>. On FASTPATH 12.x the
# standard Q-BRIDGE dot1qVlanStaticEgress/UntaggedPorts PortLists above are
# READ-ONLY MIRRORS -- writing them returns commitFailed even for byte-identical
# values -- because per-port SWITCHPORT MODE owns VLAN membership. These columns
# are the writable control plane.
#
# Column meanings and writability were established EMPIRICALLY on a real
# M4300-24X (10.1.5.13, firmware 12.0.13.8): a full snmpwalk was captured, the
# VLAN membership was changed through the switch's own CLI, the tree was walked
# again, and the two walks were diffed -- so every column below is grounded in
# an observed change, not in a MIB guess (no Netgear MIB file was available).
FASTPATH_SWITCHPORT_MODE = "1.3.6.1.4.1.4526.10.1.2.8.37.1.2"  # writable
FASTPATH_SWITCHPORT_ACCESS_VLAN = "1.3.6.1.4.1.4526.10.1.2.8.37.1.3"  # writable
FASTPATH_SWITCHPORT_NATIVE_VLAN = "1.3.6.1.4.1.4526.10.1.2.8.37.1.4"
# 512-byte VLAN bitmaps (4096 VLANs, MSB-first, VLAN 1 = bit 7 of byte 0).
FASTPATH_SWITCHPORT_ALLOWED_VLANS = "1.3.6.1.4.1.4526.10.1.2.8.37.1.6"  # writable
FASTPATH_SWITCHPORT_UNTAGGED_VLANS = "1.3.6.1.4.1.4526.10.1.2.8.37.1.7"  # notWritable
FASTPATH_SWITCHPORT_TAGGED_VLANS = "1.3.6.1.4.1.4526.10.1.2.8.37.1.8"  # notWritable
# agentSwitchportMode enum, confirmed by CLI<->SNMP correlation: `switchport
# mode access` reads 1 and `switchport mode general` reads 3.
SWITCHPORT_MODE_ACCESS = 1
SWITCHPORT_MODE_TRUNK = 2
SWITCHPORT_MODE_GENERAL = 3
# VLAN bitmap width for the switchport VLAN-list columns: 4096 VLANs / 8.
SWITCHPORT_VLAN_BITMAP_BYTES = 512
# ENTITY-MIB entPhysicalTable columns (RFC 4133/2737). Some Netgear agents
# (verified: the GS728TPP, whose SNMP agent implements ZERO 4526 vendor OIDs)
# expose their fan/PSU sensor components ONLY as this standard physical
# inventory -- entPhysicalClass says what a row is, entPhysicalName/Descr name
# it -- with NO live status/value anywhere in SNMP. See parse_entity_sensors.
ENT_PHYSICAL_DESCR = "1.3.6.1.2.1.47.1.1.1.1.2"
ENT_PHYSICAL_CLASS = "1.3.6.1.2.1.47.1.1.1.1.5"  # int enum; 6=powerSupply,7=fan
ENT_PHYSICAL_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"
ENT_CLASS_POWER_SUPPLY = 6
ENT_CLASS_FAN = 7
# columns 5=chassis,7=portId,8=portDesc,9=sysName
LLDP_REM_TABLE = "1.0.8802.1.1.2.1.4.1"
# RFC3621; col3=admin, col6=detect
PETH_PSE_PORT_TABLE = "1.3.6.1.2.1.105.1.1.1"
# The only two columns parse_poe honours. Reading them as two column-scoped
# walks instead of one whole-table walk is not a micro-optimisation on real
# hardware: the GS728TPP's PoE MIB answers at roughly 0.35s per varbind (its
# ifTable manages 69 rows in 1.5s), so the 288-row table walk takes 102s while
# these two 24-row columns take ~23s together. That mattered enough to make a
# PoE WRITE -- which verifies by re-reading -- take over three minutes.
# Measured 2026-08-02 on 10.2.5.10, firmware 6.0.1.30. (Raising
# max-repetitions was tried and is WORSE than useless here: -Cr25 returned a
# TRUNCATED 50 rows in 44s, so the agent mishandles large GETBULKs on this
# table -- fetching fewer varbinds is the only safe speed-up.)
PETH_PSE_PORT_ADMIN = PETH_PSE_PORT_TABLE + ".3"  # pethPsePortAdminEnable
PETH_PSE_PORT_DETECT = PETH_PSE_PORT_TABLE + ".6"  # pethPsePortDetectionStatus
# ipAddrTable (snmp_common.py:36 base .4.20)
IP_ADENT_ADDR = "1.3.6.1.2.1.4.20.1.1"
IP_ADENT_IFINDEX = "1.3.6.1.2.1.4.20.1.2"
IP_ADENT_NETMASK = "1.3.6.1.2.1.4.20.1.3"
# RFC-4293 ipAddressTable: newer firmware (M4300) leaves the RFC-1213
# ipAddrTable EMPTY and publishes the management address here instead, encoded
# in the ROW INDEX: ipAddressIfIndex .<type>.<len>.<ip-bytes> (type 1=ipv4).
IP_ADDRESS_IFINDEX = "1.3.6.1.2.1.4.34.1.3"
IP_ROUTE_DEST = "1.3.6.1.2.1.4.21.1.1"  # ipRouteDest
# ipRouteNextHop (gateway where dest=0.0.0.0)
IP_ROUTE_NEXTHOP = "1.3.6.1.2.1.4.21.1.7"


# (kind, unit, column suffix under {base}.43.1)
BOX_SENSOR_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("fan", "RPM", "6.1.4"),
    ("power", "W", "8.1.5"),
    ("temperature", "C", "15.1.3"),
)

DHCP_MODE_OID_SUFFIX = "99.1"
"""UNVERIFIED — this Netgear private OID for DHCP-vs-static management-IP mode.

This is an unconfirmed guess used only so the mock and reader agree under
test; it MUST be confirmed against real hardware via the capture utility
(Slice 7) before it is trusted. Until then get_mgmt_ip returns IpMode.UNKNOWN
when this OID is absent.
"""


@dataclass(frozen=True)
class VendorOids:
    """Per-model Netgear vendor-specific OID table."""

    base: str
    poe_power_mw: str
    box_fan: str
    box_psu_power: str
    box_temp: str
    dhcp_mode_unverified: str
    """The ONE symbol every call site uses for the DHCP-mode OID. See
    DHCP_MODE_OID_SUFFIX above — UNVERIFIED, best-effort read only. No call site
    may hard-code a ``.99.1`` literal; they all reference this field."""
    syslog_admin_mode: str
    syslog_local_port: str
    syslog_host_addr: str
    syslog_host_port: str
    syslog_host_severity: str
    syslog_host_status: str
    """Remote-logging configuration, under ``<base>.14`` on BOTH vendor
    families -- 4526.10 (FASTPATH) and 4526.11 (S3300) share the column layout.

    Located 2026-08-02 by reading each switch's own ``show logging`` /
    ``show logging hosts`` and then searching a full walk for those values;
    every field of the CLI output is accounted for by a column and the two
    agree. On m4300-24x (10.1.5.13) the host row reads 10.1.5.1 / port 514 /
    severity 6 / status 1 against a CLI table of ``10.1.5.1  info  514
    Active`` -- so severity is the standard syslog scale (6 = info) and status
    1 = Active.

    ``<base>.17`` is NOT this: it looks like logging until you notice it holds
    port 123 and the string "NTP Bits". It is SNTP, and this fleet's NTP server
    and syslog server are the same host, which is what makes the confusion easy.

    The admin-mode enum is ``1 = enabled, 2 = disabled``, confirmed twice over
    on m4300-24x: syslog reads 1 while ``show logging`` says "Syslog Logging :
    enabled", and the console column reads 2 while it says "Console Logging :
    disabled". The console severity column independently reads 3 against a CLI
    "error", matching the same syslog scale."""
    event_log_total: str
    event_log_time: str
    event_log_message: str
    """The switch's own event log (link up/down, PoE power, spanning tree), at
    ``<base>.1.1.2`` on both vendor families: ``.1.0`` the events logged since
    the switch started, ``.4.1.<column>.<index>`` the table of the last 256 --
    column 1 the index, 2 the time text, 3 the message. The scalar ``.3.0``
    (events since the log was last viewed) is a different, stateful question and
    is not read.

    Read off two captures taken 12 December 2026 (committed as
    ``tests/fixtures/snmp/gsm7252ps_event_log.txt`` and
    ``gsm7228ps_event_log.txt``): a GSM7252PS under 4526.10 and an S3300 under
    4526.11. No other model has a capture, so ``SwitchModel.snmp_event_log``
    is set on those two alone."""
    mgmt_write_addr_unverified: str
    mgmt_write_netmask_unverified: str
    mgmt_write_gateway_unverified: str
    """UNVERIFIED writable management-IP OIDs — placeholders pending Slice 7
    hardware capture. They are NEVER trusted on real hardware (set_mgmt_ip is
    force-gated and documented UNVERIFIED); they exist so the mutable mock and
    the writer agree under test, mirroring the ``dhcp_mode_unverified``
    precedent above. No call site may hard-code these literals."""


@dataclass(frozen=True)
class SaveConfigOids:
    """The two OIDs ``save_config`` touches on one model, written out in full.

    NETGEAR-SWITCHING-MIB ``agentSystemGroup`` (``fastPathSwitching.3``):

    * ``save``   = ``agentSaveConfig.0`` (object 1), read-write INTEGER
      ``enable(1)``/``disable(2)``: "enable(1) will initiate an configuration
      save to nvram".
    * ``status`` = ``agentSaveConfigStatus.0`` (object 11), read-only INTEGER
      ``notInitiated(1)``/``savingInProcess(2)``/``savingComplete(3)``/
      ``savingFailed(4)``.

    DANGER, the reason these are literal strings and not ``f"{base}.3.{n}.0"``:
    the neighbours in the same group are destructive. ``agentClearConfig`` is
    ``.3.2.0`` (factory defaults) and ``agentStartupConfigErase`` is ``.3.12.0``
    (erases the SAVED configuration). A one-off error in a suffix would not save
    anything -- it would wipe it. So nothing derives these OIDs by arithmetic,
    and ``tests/test_save_config.py`` pins every character.

    WHAT HAS AND HAS NOT BEEN VERIFIED (2026-12-12):

    * both OIDs were READ on the real switches -- ``save`` answered 2 and
      ``status`` answered 3 on a GSM7252PS (4526.10) and on an S3300 (4526.11);
    * on 2026-12-12 a SET of ``save`` = enable(1) (net-snmp ``snmpset``, not
      this library) was accepted by both, and the status read 3, then 2 (about
      5.8 s on the GSM7252PS, 0.4 to 0.9 s (three reads) on the S3300), then 3;
    * not shown: this library's own ``save_config`` has not been run against a
      real switch, and nobody compared the startup configuration or restarted a
      switch to see that it came back with the change. So ``write_verified`` is
      False for both;
    * that the S3300 numbers its group like the GSM7252PS (4526.11 versus
      4526.10) is read off the two answers above, not off a MIB for that family.
    """

    save: str
    status: str
    #: Has a SET of ``save`` been checked against this model's hardware?
    write_verified: bool = False


#: ``agentSaveConfig`` value that starts a save (``enable(1)``). The only value
#: ``save_config`` ever writes.
SAVE_CONFIG_ENABLE = 1

#: Models whose agent is KNOWN to answer the two OIDs above, by registry key
#: (``get_model`` resolves the ``s3300`` alias to ``gsm7228ps`` first). An
#: allow-list on purpose: the M4300 shares the 4526.10 subtree with the
#: GSM7252PS, but nobody has read these objects there, and a model not listed
#: here must refuse rather than inherit its family's guess.
SAVE_CONFIG_OIDS: Mapping[str, SaveConfigOids] = MappingProxyType(
    {
        # GSM7252PS (fully managed, 4526.10): read 2026-12-12.
        "gsm7252ps": SaveConfigOids(
            save="1.3.6.1.4.1.4526.10.1.3.1.0",
            status="1.3.6.1.4.1.4526.10.1.3.11.0",
        ),
        # S3300 (registered as gsm7228ps, smart managed pro, 4526.11): read
        # 2026-12-12.
        "gsm7228ps": SaveConfigOids(
            save="1.3.6.1.4.1.4526.11.1.3.1.0",
            status="1.3.6.1.4.1.4526.11.1.3.11.0",
        ),
    }
)


def save_config_oids(model: SwitchModel) -> SaveConfigOids:
    """The save/status OIDs for ``model``.

    Raises:
        UnsupportedCapabilityError: ``model`` is not one of the models whose
            agent is known to answer them (see ``SAVE_CONFIG_OIDS``).
    """
    try:
        return SAVE_CONFIG_OIDS[model.key]
    except KeyError:
        known = ", ".join(sorted(SAVE_CONFIG_OIDS))
        raise UnsupportedCapabilityError(
            f"model {model.key!r}: saving the running configuration over SNMP "
            f"is only supported on {known} (the models whose agent was read "
            "answering the save objects); no other model's agent has been "
            "checked"
        ) from None


def has_vendor_oids(model: SwitchModel) -> bool:
    """True when this model's SNMP agent implements the Netgear vendor OID
    subtree (``snmp_vendor_base`` set), so ``vendor_oids`` is safe to call.

    False for a model whose agent serves EVERYTHING via standard MIBs and
    registers no 4526 vendor OIDs at all (verified: the GS728TPP -- a walk of
    ``1.3.6.1.4.1.4526`` answers ``noSuchObject``). Such a model's PoE, box
    sensors and DHCP-mode reads use the standard-MIB code paths in
    ``snmp_read`` instead of the vendor columns; see there.
    """
    return model.snmp_vendor_base is not None


def unimplemented_roots(model: SwitchModel) -> list[str]:
    """OID roots this model's real SNMP agent does NOT register at all.

    Real Netgear firmware only instantiates a MIB module when the underlying
    hardware capability actually exists: the RFC3621 PoE MIB
    (``PETH_PSE_PORT_TABLE``) -- and Netgear's own vendor PoE-power column --
    is entirely ABSENT, not merely empty, on a non-PoE model such as the
    M4300-24X. Verified live: a GETNEXT/bulkwalk of the PoE MIB root on that
    switch answers a single ``noSuchObject``, never silently falls through to
    whatever unrelated OID happens to sort next (see ``is_oid_implemented``
    and ``virtual/faces/mibview.py``). Every other MIB group this library
    reads (system/if/ifX/BRIDGE/Q-BRIDGE/IP/LLDP) is implemented by every
    currently-registered SNMP-backend model, so only the PoE-gated roots are
    tracked here; extend this list if a future model is found to lack some
    other subtree entirely.
    """
    if model.poe_port_count > 0:
        return []
    roots = [PETH_PSE_PORT_TABLE]
    if model.snmp_vendor_base is not None:
        roots.append(vendor_oids(model).poe_power_mw)
    return roots


def is_oid_implemented(model: SwitchModel, oid: str) -> bool:
    """False if ``oid`` falls under a subtree root ``unimplemented_roots``
    says this model's agent has no registration for at all; True otherwise.

    This is deliberately narrower than "does this OID have a value right
    now": a table that IS registered but simply has no rows yet (or an
    instance that's absent) is a completely different, honest case already
    handled by ``StateMibView``'s normal ``noSuchInstance``/``endOfMibView``
    responses. Only a whole MIB module the device never registers gets
    ``noSuchObject`` here.
    """
    dotted = oid.lstrip(".")
    for root in unimplemented_roots(model):
        if dotted == root or dotted.startswith(root + "."):
            return False
    return True


def vendor_oids(model: SwitchModel) -> VendorOids:
    """Resolve vendor OIDs for a switch model.

    Args:
        model: A SwitchModel instance with snmp_vendor_base set.

    Returns:
        VendorOids dataclass populated with vendor-specific OID strings.

    Raises:
        UnsupportedCapabilityError: If the model has no SNMP vendor base.
    """
    base = model.snmp_vendor_base
    if base is None:
        raise UnsupportedCapabilityError(
            f"model {model.key!r} has no SNMP vendor OID subtree"
        )
    return VendorOids(
        base=base,
        poe_power_mw=f"{base}.15.1.1.1.2",
        box_fan=f"{base}.43.1.6.1.4",
        box_psu_power=f"{base}.43.1.8.1.5",
        box_temp=f"{base}.43.1.15.1.3",
        dhcp_mode_unverified=f"{base}.{DHCP_MODE_OID_SUFFIX}",
        syslog_admin_mode=f"{base}.14.1.4.1.0",
        syslog_local_port=f"{base}.14.1.4.3.0",
        syslog_host_addr=f"{base}.14.1.4.5.1.3",
        syslog_host_port=f"{base}.14.1.4.5.1.4",
        syslog_host_severity=f"{base}.14.1.4.5.1.5",
        syslog_host_status=f"{base}.14.1.4.5.1.7",
        event_log_total=f"{base}.1.1.2.1.0",
        event_log_time=f"{base}.1.1.2.4.1.2",
        event_log_message=f"{base}.1.1.2.4.1.3",
        mgmt_write_addr_unverified=f"{base}.98.1",
        mgmt_write_netmask_unverified=f"{base}.98.2",
        mgmt_write_gateway_unverified=f"{base}.98.3",
    )

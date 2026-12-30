from __future__ import annotations

import contextlib

import pytest

from http_specs import GS305EP_POE_PAGE
from netgear_switch.config import SwitchConfig
from netgear_switch.errors import UnsupportedCapabilityError
from netgear_switch.models import VlanMode
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.client import SnmpRow
from netgear_switch.protocols.snmp.write import SetVarbind, encode_port_bitmap
from netgear_switch.registry import Backend, get_model
from netgear_switch.snmp_write import PoeCycleTimeouts
from netgear_switch.sync_api import SyncSwitch, detect_model
from snmp_fakes import walk_by_prefix, whole_poe_table


class FakeClient:
    """Serves canned SnmpRows by OID prefix (mirrors test_snmp_read)."""

    def __init__(self, tables: dict[str, list[SnmpRow]]) -> None:
        self._tables = tables

    def get(self, oids: list[str]) -> list[SnmpRow]:
        return [row for oid in oids for row in self.walk(oid)]

    def walk(self, base_oid: str, *, max_repetitions=None) -> list[SnmpRow]:
        return walk_by_prefix(self._tables, base_oid)


def _ports_tables() -> dict[str, list[SnmpRow]]:
    return {
        oids.IF_ADMIN_STATUS: [SnmpRow(f"{oids.IF_ADMIN_STATUS}.1", 1, "INTEGER")],
        oids.IF_OPER_STATUS: [SnmpRow(f"{oids.IF_OPER_STATUS}.1", 1, "INTEGER")],
        oids.IF_HIGH_SPEED: [SnmpRow(f"{oids.IF_HIGH_SPEED}.1", 1000, "Gauge32")],
        oids.IF_NAME: [SnmpRow(f"{oids.IF_NAME}.1", "1/0/1", "STRING")],
    }


def test_get_ports_delegates_to_injected_client() -> None:
    sw = SyncSwitch(
        get_model("gsm7252ps"), "host", snmp_client=FakeClient(_ports_tables())
    )
    ports = sw.get_ports()
    assert ports[0].port == 1
    assert ports[0].name == "1/0/1"
    assert ports[0].speed_mbps == 1000


def test_plus_model_read_routes_to_nsdp() -> None:
    # gs305ep has {NSDP, HTTP} only; now that NSDP is wired, get_ports() must
    # route to the injected NSDP client rather than raise (superseded the old
    # "backend not implemented" stub-era assertion now that Task 10 wires NSDP).
    from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag

    class FakeNsdp:
        def read(self, tags: object) -> NSDPPacket:
            pkt = NSDPPacket(
                op=Op.READ_RESPONSE, client_mac=b"\x00" * 6, server_mac=b"\xaa" * 6
            )
            pkt.add_tlv(Tag.MODEL, b"GS305EP")
            pkt.add_tlv(Tag.PORT_COUNT, b"\x05")
            pkt.add_tlv(Tag.PORT_STATUS, b"\x01\x05\x01")
            return pkt

    sw = SyncSwitch(get_model("gs305ep"), "host", nsdp_client=FakeNsdp())
    ports = sw.get_ports()
    assert ports[0].speed_mbps == 1000


def test_get_macs_on_plus_model_raises_no_mac_table() -> None:
    sw = SyncSwitch(get_model("gs305ep"), "host")
    with pytest.raises(UnsupportedCapabilityError) as exc:
        sw.get_macs()
    assert "MAC" in str(exc.value) or "mac" in str(exc.value)


def test_non_poe_m4300_get_poe_raises_unsupported_not_credential() -> None:
    """The M4300-24X has no PoE. Reading it with ONLY an SNMP community (no
    web/CLI password) must raise UnsupportedCapabilityError consistently: SNMP
    raises (poe==0), HTTP raises (no PoE page), and the SSH fall-through must
    ALSO raise Unsupported -- not CredentialError from eagerly building a CLI
    client that needs a password. Regression for the lazy-CLI-session fix; the
    op is genuinely unsupported, so no backend should demand a credential."""
    # get_poe short-circuits on every backend BEFORE any network I/O (SNMP:
    # poe==0 guard; HTTP: no poe_status_path; CLI: poe==0 guard via the LAZY
    # session, which never connects), so this needs no reachable host.
    sw = SyncSwitch(get_model("m4300-24x"), "10.9.9.9", snmp_community="public")
    with pytest.raises(UnsupportedCapabilityError):
        sw.get_poe()


def test_lazy_cli_session_defers_build_until_first_command() -> None:
    """_LazyCliSession must NOT build the real CLI transport (password check /
    SSH connect) until a command actually runs, then reuse it -- and close()
    before any command must be a no-op (nothing was built)."""
    from netgear_switch.sync_api import _LazyCliSession

    builds = {"n": 0}

    class _FakeSession:
        def __init__(self) -> None:
            self.closed = False

        def run(self, command: str) -> str:
            return f"ran:{command}"

        def run_scp_copy(self, command: str, scp_password: str) -> str:
            return f"scp:{command}"

        def run_write_memory(
            self, command: str = "write memory", *, prestuff: bool
        ) -> str:
            return f"wm:{command}:{prestuff}"

        def run_reload(self, command: str = "reload") -> None:
            self.reloaded = command

        def close(self) -> None:
            self.closed = True

    built: list[_FakeSession] = []

    def _resolve() -> _FakeSession:
        builds["n"] += 1
        s = _FakeSession()
        built.append(s)
        return s

    lazy = _LazyCliSession(_resolve)
    assert builds["n"] == 0  # construction builds nothing
    lazy.close()  # no-op before any command
    assert builds["n"] == 0

    assert lazy.run("show port all") == "ran:show port all"
    assert builds["n"] == 1  # built on first command
    assert lazy.run_scp_copy("copy scp://x", "pw") == "scp:copy scp://x"
    assert lazy.run_write_memory(prestuff=True) == "wm:write memory:True"
    lazy.run_reload("reload")
    assert built[0].reloaded == "reload"
    assert builds["n"] == 1  # reused, not rebuilt

    lazy.close()
    assert built[0].closed is True


def test_from_config_builds_facade_without_touching_network() -> None:
    cfg = SwitchConfig(
        name="core",
        model=get_model("gsm7252ps"),
        host="10.0.0.9",
        snmp_community="public",
        snmp_write_community_spec=None,
        http_password_spec=None,
        nsdp_interface=None,
        protected_ports=frozenset(),
    )
    sw = SyncSwitch.from_config(cfg)
    assert sw.host == "10.0.0.9"
    assert sw.model.key == "gsm7252ps"


def test_snapshot_on_plus_model_uses_nsdp_and_skips_unsupported_sections() -> None:
    # snapshot() describes ONE backend, and is tolerant of that backend's gaps:
    # every field NSDP cannot serve on gs305ep (macs/lldp/sensors -- and, since
    # the silent backend fallback was removed, poe too) aggregates as empty
    # rather than raising.
    #
    # POE IS THE POINT HERE: it used to be filled in from HTTP behind the
    # caller's back, so a "NSDP snapshot" was really a blend of two protocols.
    # Now a snapshot says what NSDP alone reports; a caller who wants the web
    # UI's PoE data asks for it explicitly (backend=Backend.HTTP, see
    # test_gs305ep_poe_needs_an_explicit_http_backend below).
    from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag

    class FakeNsdp:
        def read(self, tags: object) -> NSDPPacket:
            pkt = NSDPPacket(
                op=Op.READ_RESPONSE, client_mac=b"\x00" * 6, server_mac=b"\xaa" * 6
            )
            pkt.add_tlv(Tag.MODEL, b"GS305EP")
            pkt.add_tlv(Tag.PORT_COUNT, b"\x05")
            pkt.add_tlv(Tag.PORT_STATUS, b"\x01\x05\x01")
            return pkt

    class FakeHttp:
        def login(self) -> None: ...
        def get_page(self, path: str) -> str:
            if path == "/getPoePortStatus.cgi":
                return GS305EP_POE_PAGE
            return "<input name='hash' value='h'>"

        def post_form(self, path: str, data: dict[str, str]) -> str:
            return ""

    sw = SyncSwitch(
        get_model("gs305ep"), "host", nsdp_client=FakeNsdp(), http_client=FakeHttp()
    )
    data = sw.snapshot()
    assert len(data.ports) == 1
    assert data.macs == ()
    assert data.lldp == ()
    assert data.sensors == ()
    # NSDP has no PoE status at all -> empty, NOT quietly filled from HTTP.
    # (A caller who wants the web UI's PoE asks for it: see
    # test_gs305ep_poe_needs_an_explicit_http_backend, which uses this same
    # FakeHttp. A whole snapshot(backend=HTTP) is NOT asserted here because this
    # fake only serves the PoE page, and snapshot deliberately tolerates only
    # UnsupportedCapabilityError -- a malformed page still fails loudly.)
    assert data.poe == ()


def test_reader_builds_default_client_when_not_injected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When no client injected, _reader() calls builder; verify the default branch."""
    build_calls: list[tuple[str, str | None]] = []

    def fake_build(host: str, community: str | None) -> FakeClient:
        build_calls.append((host, community))
        return FakeClient(_ports_tables())

    monkeypatch.setattr("netgear_switch.sync_api.build_sync_snmp_client", fake_build)

    sw = SyncSwitch(get_model("gsm7252ps"), "10.0.0.5")
    ports = sw.get_ports()

    assert len(build_calls) == 1
    assert build_calls[0] == ("10.0.0.5", None)
    assert len(ports) > 0
    assert ports[0].port == 1


class RecordingWriteClient(FakeClient):
    def __init__(self, tables: dict[str, list[SnmpRow]]) -> None:
        super().__init__(tables)
        self.sets: list[SetVarbind] = []

    def set(self, vb: SetVarbind) -> None:
        self.set_many([vb])

    def set_many(self, vbs: list[SetVarbind]) -> None:
        self.sets.extend(vbs)
        for vb in vbs:  # apply ifAdminStatus so verify passes
            if vb.oid.startswith(oids.IF_ADMIN_STATUS):
                self._tables[oids.IF_ADMIN_STATUS] = [
                    SnmpRow(vb.oid, int(vb.value), "INTEGER")
                ]


def test_sync_switch_set_port_enabled_delegates_to_writer() -> None:
    tables = _ports_tables()
    client = RecordingWriteClient(tables)
    sw = SyncSwitch(get_model("gsm7252ps"), "host", snmp_write_client=client)
    sw.set_port_enabled(1, enabled=False, force=True)
    assert client.sets == [SetVarbind(f"{oids.IF_ADMIN_STATUS}.1", 2, "i")]


_WRITE_VLAN = 10  # pre-existing VLAN used by set_vlan_membership
_NEW_VLAN = 999  # created then deleted by create_vlan/delete_vlan


def _all_writes_tables() -> dict[str, list[SnmpRow]]:
    """Seed tables for every facade write method's happy path on port 1,
    coherent enough that each op's post-write verification passes."""
    tables = _ports_tables()
    tables.update(
        {
            oids.PETH_PSE_PORT_TABLE: whole_poe_table(
                [
                    SnmpRow(f"{oids.PETH_PSE_PORT_TABLE}.3.1.1", 1, "INTEGER"),
                    SnmpRow(f"{oids.PETH_PSE_PORT_TABLE}.6.1.1", 3, "INTEGER"),
                    SnmpRow(f"{oids.PETH_PSE_PORT_TABLE}.7.1.1", 4, "INTEGER"),
                    SnmpRow(f"{oids.PETH_PSE_PORT_TABLE}.10.1.1", 1, "INTEGER"),
                ]
            ),
            oids.DOT1Q_PVID: [SnmpRow(f"{oids.DOT1Q_PVID}.1", 1, "Gauge32")],
            oids.DOT1Q_VLAN_STATIC_NAME: [
                SnmpRow(
                    f"{oids.DOT1Q_VLAN_STATIC_NAME}.{_WRITE_VLAN}", "existing", "STRING"
                )
            ],
            oids.DOT1Q_VLAN_STATIC_EGRESS: [
                SnmpRow(
                    f"{oids.DOT1Q_VLAN_STATIC_EGRESS}.{_WRITE_VLAN}",
                    encode_port_bitmap((1,)),
                    "Hex-STRING",
                )
            ],
            oids.DOT1Q_VLAN_STATIC_UNTAGGED: [
                SnmpRow(
                    f"{oids.DOT1Q_VLAN_STATIC_UNTAGGED}.{_WRITE_VLAN}",
                    encode_port_bitmap((1,)),
                    "Hex-STRING",
                )
            ],
            oids.IP_ADENT_ADDR: [
                SnmpRow(f"{oids.IP_ADENT_ADDR}.10.1.5.20", "10.1.5.20", "IpAddress")
            ],
            oids.IP_ADENT_NETMASK: [
                SnmpRow(
                    f"{oids.IP_ADENT_NETMASK}.10.1.5.20", "255.255.255.0", "IpAddress"
                )
            ],
            oids.IP_ROUTE_DEST: [
                SnmpRow(f"{oids.IP_ROUTE_DEST}.0.0.0.0", "0.0.0.0", "IpAddress")
            ],
            oids.IP_ROUTE_NEXTHOP: [
                SnmpRow(f"{oids.IP_ROUTE_NEXTHOP}.0.0.0.0", "10.1.5.1", "IpAddress")
            ],
        }
    )
    return tables


class AllWritesRecordingClient(FakeClient):
    """Coherently applies every write op's SET(s) into the read tables, so
    each of the nine facade write methods' post-write verification passes
    without touching real network (Fix 1: full delegation coverage)."""

    def __init__(self, tables: dict[str, list[SnmpRow]]) -> None:
        super().__init__(tables)
        self.sets: list[SetVarbind] = []
        vo = oids.vendor_oids(get_model("gsm7252ps"))
        self._mgmt_addr_oid = vo.mgmt_write_addr_unverified
        self._mgmt_netmask_oid = vo.mgmt_write_netmask_unverified
        self._mgmt_gateway_oid = vo.mgmt_write_gateway_unverified
        self._mgmt_addr = "10.1.5.20"

    def set(self, vb: SetVarbind) -> None:
        self.set_many([vb])

    def set_many(self, vbs: list[SetVarbind]) -> None:
        self.sets.extend(vbs)
        for vb in vbs:
            self._apply(vb)

    def _apply(self, vb: SetVarbind) -> None:
        pse_admin_prefix = f"{oids.PETH_PSE_PORT_TABLE}.3.1."
        if vb.oid.startswith(pse_admin_prefix):
            port = int(vb.oid.rsplit(".", 1)[1])
            on = int(vb.value) == 1
            pse = oids.PETH_PSE_PORT_TABLE
            self._tables[pse] = whole_poe_table(
                [
                    SnmpRow(f"{pse}.3.1.{port}", 1 if on else 2, "INTEGER"),
                    SnmpRow(f"{pse}.6.1.{port}", 3 if on else 1, "INTEGER"),
                ]
            )
            self._tables[oids.IF_OPER_STATUS] = [
                SnmpRow(f"{oids.IF_OPER_STATUS}.{port}", 1 if on else 2, "INTEGER")
            ]
        elif vb.oid.startswith(oids.IF_ADMIN_STATUS):
            self._tables[oids.IF_ADMIN_STATUS] = [
                SnmpRow(vb.oid, int(vb.value), "INTEGER")
            ]
        elif vb.oid.startswith(oids.DOT1Q_PVID):
            self._tables[oids.DOT1Q_PVID] = [SnmpRow(vb.oid, int(vb.value), "Gauge32")]
        elif vb.oid.startswith(oids.DOT1Q_VLAN_STATIC_EGRESS):
            self._tables[oids.DOT1Q_VLAN_STATIC_EGRESS] = [
                SnmpRow(vb.oid, vb.value, "Hex-STRING")
            ]
        elif vb.oid.startswith(oids.DOT1Q_VLAN_STATIC_UNTAGGED):
            self._tables[oids.DOT1Q_VLAN_STATIC_UNTAGGED] = [
                SnmpRow(vb.oid, vb.value, "Hex-STRING")
            ]
        elif vb.oid.startswith(oids.DOT1Q_VLAN_STATIC_ROW_STATUS):
            vid = vb.oid.rsplit(".", 1)[1]
            if int(vb.value) == oids.ROW_STATUS_DESTROY:
                self._tables[oids.DOT1Q_VLAN_STATIC_NAME] = [
                    r
                    for r in self._tables.get(oids.DOT1Q_VLAN_STATIC_NAME, [])
                    if not r.oid.endswith(f".{vid}")
                ]
            # CREATE_AND_GO: the paired NAME SET in the same batch supplies
            # the actual row, so there is nothing to apply here.
        elif vb.oid.startswith(oids.DOT1Q_VLAN_STATIC_NAME):
            vid = vb.oid.rsplit(".", 1)[1]
            kept = [
                r
                for r in self._tables.get(oids.DOT1Q_VLAN_STATIC_NAME, [])
                if not r.oid.endswith(f".{vid}")
            ]
            self._tables[oids.DOT1Q_VLAN_STATIC_NAME] = [
                *kept,
                SnmpRow(vb.oid, vb.value, "STRING"),
            ]
        elif vb.oid == self._mgmt_addr_oid:
            self._mgmt_addr = str(vb.value)
            self._tables[oids.IP_ADENT_ADDR] = [
                SnmpRow(f"{oids.IP_ADENT_ADDR}.{vb.value}", vb.value, "IpAddress")
            ]
        elif vb.oid == self._mgmt_netmask_oid:
            self._tables[oids.IP_ADENT_NETMASK] = [
                SnmpRow(
                    f"{oids.IP_ADENT_NETMASK}.{self._mgmt_addr}", vb.value, "IpAddress"
                )
            ]
        elif vb.oid == self._mgmt_gateway_oid:
            self._tables[oids.IP_ROUTE_NEXTHOP] = [
                SnmpRow(f"{oids.IP_ROUTE_NEXTHOP}.0.0.0.0", vb.value, "IpAddress")
            ]


def test_sync_switch_write_methods_delegate_to_writer() -> None:
    """Every one of the nine facade write methods reaches the injected write
    client: a full round trip (SET issued, post-write verification passes)
    for set_poe, set_port_enabled, set_pvid, set_vlan_membership,
    create_vlan, delete_vlan, cycle_poe, clear_poe_fault, and set_mgmt_ip."""
    client = AllWritesRecordingClient(_all_writes_tables())
    sw = SyncSwitch(get_model("gsm7252ps"), "host", snmp_write_client=client)
    tiny = PoeCycleTimeouts(off_timeout=1, on_timeout=1, poll_interval=0)
    vo = oids.vendor_oids(get_model("gsm7252ps"))

    sw.set_poe(1, on=False, force=True)
    assert SetVarbind(f"{oids.PETH_PSE_PORT_TABLE}.3.1.1", 2, "i") in client.sets

    sw.set_port_enabled(1, enabled=False, force=True)
    assert SetVarbind(f"{oids.IF_ADMIN_STATUS}.1", 2, "i") in client.sets

    # _WRITE_VLAN, not an arbitrary id: set_pvid refuses a PVID pointing at a
    # VLAN the switch does not have, so the target must be one this seed lists.
    sw.set_pvid(1, _WRITE_VLAN, force=True)
    assert SetVarbind(f"{oids.DOT1Q_PVID}.1", _WRITE_VLAN, "u") in client.sets

    sw.set_vlan_membership(_WRITE_VLAN, 2, VlanMode.TAGGED, force=True)
    assert any(
        s.oid == f"{oids.DOT1Q_VLAN_STATIC_EGRESS}.{_WRITE_VLAN}" for s in client.sets
    )

    sw.create_vlan(_NEW_VLAN, "temp-vlan", force=True)
    assert (f"{oids.DOT1Q_VLAN_STATIC_NAME}.{_NEW_VLAN}", "s", "temp-vlan") in {
        (s.oid, s.type_letter, s.value) for s in client.sets
    }

    sw.delete_vlan(_NEW_VLAN, force=True)
    assert (
        SetVarbind(
            f"{oids.DOT1Q_VLAN_STATIC_ROW_STATUS}.{_NEW_VLAN}",
            oids.ROW_STATUS_DESTROY,
            "i",
        )
        in client.sets
    )

    sw.cycle_poe(1, force=True, timeouts=tiny)
    admin_sets = [
        s.value for s in client.sets if s.oid == f"{oids.PETH_PSE_PORT_TABLE}.3.1.1"
    ]
    assert admin_sets[-2:] == [2, 1]  # off then on

    sw.clear_poe_fault(1, force=True, timeouts=tiny)
    admin_sets = [
        s.value for s in client.sets if s.oid == f"{oids.PETH_PSE_PORT_TABLE}.3.1.1"
    ]
    assert admin_sets[-2:] == [2, 1]  # off then on

    sw.set_mgmt_ip("10.9.9.9", "255.255.255.0", "10.9.9.1", force=True)
    assert SetVarbind(vo.mgmt_write_addr_unverified, "10.9.9.9", "a") in client.sets
    assert (
        SetVarbind(vo.mgmt_write_netmask_unverified, "255.255.255.0", "a")
        in client.sets
    )
    assert SetVarbind(vo.mgmt_write_gateway_unverified, "10.9.9.1", "a") in client.sets


def test_plus_model_write_raises_unsupported_capability() -> None:
    # gs305ep's DEFAULT backend is NSDP, and NSDP cannot serve a per-port
    # admin-enable, so the NsdpWriter refuses -- without ever touching the
    # client (DummyNsdp asserts it is never called). There is no cross-backend
    # fallback any more, so that refusal is what the caller sees, and it must
    # carry the measurement rather than a bare claim: the tag sweep found two
    # candidate per-port config tags whose semantics could not be settled
    # because GS110EMX fw 1.0.2.8 rejects every NSDP write.
    class DummyNsdp:
        def read(self, tags: object) -> None:
            raise AssertionError("must not be called")

        def write(self, tlvs: object, *, password: str) -> None:
            raise AssertionError("must not be called")

    sw = SyncSwitch(
        get_model("gs305ep"),
        "host",  # {NSDP, HTTP} only
        nsdp_write_client=DummyNsdp(),
        nsdp_password="admin",
    )
    with pytest.raises(UnsupportedCapabilityError) as exc:
        sw.set_port_enabled(1, enabled=False, force=True)
    message = str(exc.value)
    assert "admin-enable over NSDP is UNPROVEN" in message
    assert "GS110EMX fw 1.0.2.8" in message  # names what was measured, and where
    assert "Use the HTTP backend" in message  # and where the capability does live


def test_from_config_write_community_resolves_lazily_not_at_construction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A read-only consumer with an unresolvable write-community spec must still
    construct and read; only the first write resolves it and raises (item 4)."""
    from netgear_switch.errors import CredentialError

    cfg = SwitchConfig(
        name="core",
        model=get_model("gsm7252ps"),
        host="10.0.0.9",
        snmp_community="public",
        snmp_write_community_spec="${NETGEAR_WRITE_UNSET}",  # unresolvable
        http_password_spec=None,
        nsdp_interface=None,
        protected_ports=frozenset(),
    )
    monkeypatch.delenv("NETGEAR_WRITE_UNSET", raising=False)
    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_snmp_client",
        lambda host, community: FakeClient(_ports_tables()),
    )

    # Construction resolves nothing -> no CredentialError here.
    sw = SyncSwitch.from_config(cfg)
    # Read ops still work.
    assert sw.get_ports()[0].port == 1
    # First write resolves the spec lazily -> now it raises.
    with pytest.raises(CredentialError):
        sw.set_port_enabled(1, enabled=False, force=True)


def test_from_config_write_community_resolves_and_writes_when_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A resolvable write-community spec flows through to the write-client
    builder lazily on first write."""
    monkeypatch.setenv("NETGEAR_WRITE_OK", "wcomm")
    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_snmp_client",
        lambda host, community: FakeClient(_ports_tables()),
    )
    build_calls: list[tuple[str, str | None]] = []

    def fake_build_write(host: str, community: str | None) -> RecordingWriteClient:
        build_calls.append((host, community))
        return RecordingWriteClient(_ports_tables())

    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_snmp_write_client", fake_build_write
    )

    cfg = SwitchConfig(
        name="core",
        model=get_model("gsm7252ps"),
        host="10.0.0.9",
        snmp_community="public",
        snmp_write_community_spec="${NETGEAR_WRITE_OK}",
        http_password_spec=None,
        nsdp_interface=None,
        protected_ports=frozenset(),
    )
    sw = SyncSwitch.from_config(cfg)
    assert build_calls == []  # not resolved at construction
    sw.set_port_enabled(1, enabled=False, force=True)
    assert build_calls == [("10.0.0.9", "wcomm")]


def test_write_community_resolver_invoked_at_most_once_across_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fix 2: the write-community resolver is resolved once on the first
    write, then cached -- a second write must NOT re-invoke the resolver
    (e.g. a ``!command`` write-community spec must not re-exec its
    subprocess on every single write)."""
    calls = 0

    def counting_resolver() -> str | None:
        nonlocal calls
        calls += 1
        return "wcomm"

    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_snmp_write_client",
        lambda host, community: RecordingWriteClient(_ports_tables()),
    )

    sw = SyncSwitch(
        get_model("gsm7252ps"),
        "host",
        snmp_write_community_resolver=counting_resolver,
    )
    sw.set_port_enabled(1, enabled=False, force=True)
    sw.set_port_enabled(1, enabled=True, force=True)
    assert calls == 1


def test_resolve_write_community_explicit_value_wins_over_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An explicit ``snmp_write_community`` is used as-is on the first write,
    without even consulting the resolver closure."""
    build_calls: list[tuple[str, str | None]] = []

    def fake_build_write(host: str, community: str | None) -> RecordingWriteClient:
        build_calls.append((host, community))
        return RecordingWriteClient(_ports_tables())

    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_snmp_write_client", fake_build_write
    )

    def unused_resolver() -> str | None:
        raise AssertionError("resolver must not run when an explicit value is set")

    sw = SyncSwitch(
        get_model("gsm7252ps"),
        "host",
        snmp_write_community="explicit-comm",
        snmp_write_community_resolver=unused_resolver,
    )
    sw.set_port_enabled(1, enabled=False, force=True)
    assert build_calls == [("host", "explicit-comm")]


def test_resolve_write_community_defaults_to_none_without_community_or_resolver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No explicit community and no resolver -> the write client is built
    with ``community=None`` (neither is configured)."""
    build_calls: list[tuple[str, str | None]] = []

    def fake_build_write(host: str, community: str | None) -> RecordingWriteClient:
        build_calls.append((host, community))
        return RecordingWriteClient(_ports_tables())

    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_snmp_write_client", fake_build_write
    )

    sw = SyncSwitch(get_model("gsm7252ps"), "host")
    sw.set_port_enabled(1, enabled=False, force=True)
    assert build_calls == [("host", None)]


def test_sync_switch_plus_model_reads_over_nsdp() -> None:
    from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag

    class FakeNsdp:
        def read(self, tags):
            pkt = NSDPPacket(
                op=Op.READ_RESPONSE, client_mac=b"\x00" * 6, server_mac=b"\xaa" * 6
            )
            pkt.add_tlv(Tag.MODEL, b"GS110EMX")
            pkt.add_tlv(Tag.PORT_COUNT, b"\x0a")
            pkt.add_tlv(Tag.PORT_STATUS, b"\x01\x05\x01")
            return pkt

        def write(self, tlvs, *, password):  # unused here
            return NSDPPacket(op=Op.WRITE_RESPONSE, client_mac=b"\x00" * 6)

    sw = SyncSwitch(get_model("gs110emx"), "10.1.5.20", nsdp_client=FakeNsdp())
    assert sw.get_ports()[0].speed_mbps == 1000
    # A Plus model has no MAC table: facade guard raises before the reader.
    with pytest.raises(UnsupportedCapabilityError):
        sw.get_macs()


def test_sync_switch_plus_set_pvid_over_nsdp() -> None:
    from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag

    class RecordingNsdp:
        def __init__(self) -> None:
            self.pvids = {1: 1}
            self.writes: list[str] = []

        def read(self, tags):
            import struct

            pkt = NSDPPacket(
                op=Op.READ_RESPONSE, client_mac=b"\x00" * 6, server_mac=b"\xaa" * 6
            )
            pkt.add_tlv(Tag.MODEL, b"GS110EMX")
            pkt.add_tlv(Tag.PORT_COUNT, b"\x0a")
            # VLAN 90 exists on this fake switch. set_pvid refuses a PVID
            # pointing at a VLAN the device does not have, so a fake with no
            # VLANs at all would be modelling a switch on which this write
            # genuinely cannot succeed. Members/tagged bitmaps: port 1 only.
            pkt.add_tlv(
                Tag.VLAN_MEMBERS, struct.pack(">H", 90) + b"\x80\x00" + b"\x00\x00"
            )
            for p, v in self.pvids.items():
                pkt.add_tlv(Tag.PORT_PVID, bytes([p]) + struct.pack(">H", v))
            return pkt

        def write(self, tlvs, *, password):
            import struct

            self.writes.append(password)
            for t in tlvs:
                if t.tag == Tag.PORT_PVID:
                    self.pvids[t.value[0]] = struct.unpack_from(">H", t.value, 1)[0]
            return NSDPPacket(op=Op.WRITE_RESPONSE, client_mac=b"\x00" * 6, result=0)

    client = RecordingNsdp()
    sw = SyncSwitch(
        get_model("gs110emx"),
        "10.1.5.20",
        nsdp_write_client=client,
        nsdp_client=client,
        nsdp_password="admin",
    )
    sw.set_pvid(1, 90)
    assert client.pvids[1] == 90
    assert client.writes == ["admin"]


# --- explicit backend selection: NO silent protocol substitution ------------


def test_gs305ep_poe_needs_an_explicit_http_backend() -> None:
    # THE CONTRACT (CLAUDE.md principle 1): PoE is a genuine NSDP gap on this
    # Plus switch, and NSDP is gs305ep's default backend. The facade must NOT
    # quietly answer from HTTP -- it must raise, naming the backend that could
    # not serve the op, and let the caller ASK for HTTP.
    from netgear_switch.errors import UnsupportedCapabilityError
    from netgear_switch.registry import Backend, get_model
    from netgear_switch.sync_api import SyncSwitch

    class _HttpSess:
        def login(self) -> None: ...
        def get_page(self, path: str) -> str:
            if path == "/getPoePortStatus.cgi":
                return GS305EP_POE_PAGE
            return "<input name='hash' value='h'>"

        def post_form(self, path: str, data: dict[str, str]) -> str:
            return ""

    # NsdpReader.get_poe() raises UnsupportedCapabilityError WITHOUT touching its
    # client, so a bare object() is a safe stand-in for the (unused) NSDP client.
    sw = SyncSwitch(
        get_model("gs305ep"),
        "sw.example",
        nsdp_client=object(),
        nsdp_password="x",
        http_client=_HttpSess(),
    )
    with pytest.raises(UnsupportedCapabilityError) as exc:
        sw.get_poe()
    text = str(exc.value)
    assert "NSDP" in text  # names the backend that failed...
    assert "HTTP" in text  # ...and the one the caller could ask for instead
    # Explicitly requesting HTTP really does run HTTP.
    poe = sw.get_poe(backend=Backend.HTTP)
    assert poe[0].port == 1
    assert poe[0].power_mw == 12800


def test_requested_backend_is_never_substituted() -> None:
    # Asking for a backend the model does not have must raise, not silently use
    # the one it does have. gs305ep is NSDP+HTTP: there is no SNMP agent to fall
    # back to, and equally no NSDP answer may be passed off as an SNMP one.
    from netgear_switch.errors import UnsupportedCapabilityError
    from netgear_switch.registry import Backend, get_model
    from netgear_switch.sync_api import SyncSwitch

    sw = SyncSwitch(get_model("gs305ep"), "sw.example", nsdp_client=object())
    with pytest.raises(UnsupportedCapabilityError) as exc:
        sw.get_ports(backend=Backend.SNMP)
    assert "no SNMP backend" in str(exc.value)


def test_facade_default_backend_pins_every_op() -> None:
    # A whole session can be pinned to one protocol at construction
    # (backend=...), which is what ngsw's --backend flag threads through. A
    # per-call backend still wins over it.
    from netgear_switch.registry import Backend, get_model
    from netgear_switch.sync_api import SyncSwitch

    sw = SyncSwitch(get_model("gsm7252ps"), "h", backend=Backend.HTTP)
    assert sw.resolve_backend() is Backend.HTTP  # not SNMP, this model's default
    assert sw.resolve_backend(Backend.SSH) is Backend.SSH  # per-call wins


def test_ngsw_backend_flag_pins_the_facade() -> None:
    # The CLI surface for the same choice: `ngsw --backend http ...`.
    import argparse

    from netgear_switch.cli.main import build_parser
    from netgear_switch.cli.resolve import resolve_switch
    from netgear_switch.registry import Backend

    args = build_parser().parse_args(
        ["--host", "h", "--model", "gsm7252ps", "--backend", "http", "vlans"]
    )
    assert isinstance(args, argparse.Namespace)
    switch = resolve_switch(args, env={"NGSW_COMMUNITY": "public"})
    assert switch.backend is Backend.HTTP
    # ...and an unknown backend name is rejected by the parser itself.
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--backend", "carrier-pigeon", "vlans"])


def test_default_backend_resolution_is_deterministic() -> None:
    # No-backend-specified resolves to the model's highest-preference declared
    # backend (SNMP > NSDP > HTTP > SSH > TELNET > CONSOLE) -- one backend, chosen
    # without probing any of them.
    from netgear_switch.registry import Backend, get_model
    from netgear_switch.sync_api import SyncSwitch

    assert (
        SyncSwitch(get_model("gs305ep"), "h").resolve_backend() is Backend.NSDP
    )  # NSDP+HTTP
    assert (
        SyncSwitch(get_model("gsm7252ps"), "h").resolve_backend() is Backend.SNMP
    )  # SNMP+HTTP+SSH
    assert (
        SyncSwitch(get_model("gs110emx"), "h").resolve_backend() is Backend.NSDP
    )  # NSDP+HTTP
    # A named backend resolves to itself when the model has it.
    sw = SyncSwitch(get_model("gsm7252ps"), "h")
    assert sw.resolve_backend(Backend.HTTP) is Backend.HTTP
    assert sw.resolve_backend(Backend.SSH) is Backend.SSH


def test_gsm7228ps_http_reads_grounded_and_join_dispatch() -> None:
    # gsm7228ps (the S3300-52X) HTTP reads were GROUNDED 2026-07-30 against real
    # hardware (10.1.5.11, live HTTP<->SNMP cross-verified), so its HTTP backend
    # now participates in read dispatch behind SNMP (like gsm7252ps/m4300):
    # _reader_for/_writer_for(Backend.HTTP) yield working objects rather than
    # refusing. SNMP remains the preferred backend (per _BACKEND_PREFERENCE).
    from netgear_switch.registry import Backend, get_model
    from netgear_switch.sync_api import SyncSwitch

    sw = SyncSwitch(get_model("gsm7228ps"), "h", http_password="x")
    assert sw._reader_for(Backend.HTTP) is not None
    assert sw._writer_for(Backend.HTTP) is not None


def test_http_password_resolved_lazily(monkeypatch: pytest.MonkeyPatch) -> None:
    from netgear_switch.config import SwitchConfig
    from netgear_switch.registry import get_model
    from netgear_switch.sync_api import SyncSwitch

    cfg = SwitchConfig(
        name="p",
        model=get_model("gs305ep"),
        host="h",
        snmp_community=None,
        snmp_write_community_spec=None,
        http_password_spec="${MISSING_HTTP_PW}",
        nsdp_interface=None,
        protected_ports=frozenset(),
    )
    # Construction must NOT raise even though the spec is unresolvable.
    sw = SyncSwitch.from_config(cfg, env={})
    assert sw.model.key == "gs305ep"


def test_http_client_closed_after_http_routed_op(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The facade must close any HttpClient IT builds, via context-manager exit.
    from netgear_switch.registry import get_model
    from netgear_switch.sync_api import SyncSwitch

    class _SpyHttpClient:
        def __init__(self) -> None:
            self.closed = False

        def login(self) -> None: ...

        def get_page(self, path: str) -> str:
            if path == "/getPoePortStatus.cgi":
                return GS305EP_POE_PAGE
            return "<input name='hash' value='h'>"

        def post_form(self, path: str, data: dict[str, str]) -> str:
            return ""

        def close(self) -> None:
            self.closed = True

    spy = _SpyHttpClient()
    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_http_client",
        lambda host, password, model: spy,
    )

    with SyncSwitch(
        get_model("gs305ep"),
        "sw.example",
        nsdp_client=object(),
        nsdp_password="x",
        http_password="secret",
    ) as sw:
        from netgear_switch.registry import Backend

        # Explicit HTTP backend: PoE over the web UI is a deliberate request now,
        # never a silent reroute from NSDP.
        poe = sw.get_poe(backend=Backend.HTTP)
        assert poe[0].port == 1
        assert spy.closed is False  # still in use inside the `with` block

    assert spy.closed is True  # torn down on context-manager exit


def test_injected_http_client_is_never_closed_by_facade() -> None:
    # An HttpSession the caller injected is the caller's to close, not ours;
    # `close()` must never touch it.
    from netgear_switch.registry import get_model
    from netgear_switch.sync_api import SyncSwitch

    class _HttpSess:
        def login(self) -> None: ...

        def get_page(self, path: str) -> str:
            if path == "/getPoePortStatus.cgi":
                return GS305EP_POE_PAGE
            return "<input name='hash' value='h'>"

        def post_form(self, path: str, data: dict[str, str]) -> str:
            return ""

        def close(self) -> None:
            raise AssertionError("facade must never close a caller-injected client")

    with SyncSwitch(
        get_model("gs305ep"),
        "sw.example",
        nsdp_client=object(),
        nsdp_password="x",
        http_client=_HttpSess(),
    ) as sw:
        from netgear_switch.registry import Backend

        sw.get_poe(backend=Backend.HTTP)
    # __exit__ ran close() above; no AssertionError means the injected
    # session's close() was correctly never invoked.


# --- close() ends every session the facade built ---------------------------


class _CliSpy:
    """A CLI session that records being closed, and can fail to close."""

    def __init__(self, *, fail: bool = False) -> None:
        self.closes = 0
        self._fail = fail

    def run(self, command: str) -> str:
        return ""

    def close(self) -> None:
        self.closes += 1
        if self._fail:
            raise OSError("the link is gone")


def _switch_with_built_cli(
    monkeypatch: pytest.MonkeyPatch, sessions: list[_CliSpy], key: str = "gsm7252ps"
) -> SyncSwitch:
    pending = iter(sessions)
    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_cli_client",
        lambda host, username, password, model: next(pending),
    )
    return SyncSwitch(get_model(key), "sw.example", http_password="x")


@pytest.mark.parametrize(
    ("key", "backend"),
    [("gsm7252ps", Backend.SSH), ("gsm7228ps", Backend.TELNET)],
)
def test_close_ends_the_cli_sessions_the_facade_built(
    monkeypatch: pytest.MonkeyPatch, key: str, backend: Backend
) -> None:
    """The reader and the writer each open one. Unclosed, the long-lived MCP
    server left an SSH or telnet login behind on the switch per call."""
    spies = [_CliSpy(), _CliSpy(), _CliSpy()]
    sw = _switch_with_built_cli(monkeypatch, spies, key)
    sw._read(lambda r: r.session.run("x"), backend)
    sw._write(lambda w: w.session.run("x"), backend)
    sw.close()
    sw.close()  # safe twice: nothing is closed again
    assert [s.closes for s in spies] == [1, 1, 0]
    # An op after close() opens a new session, which the next close() ends.
    sw._read(lambda r: r.session.run("x"), backend)
    sw.close()
    assert [s.closes for s in spies] == [1, 1, 1]


def test_an_injected_cli_session_is_never_closed_by_the_facade() -> None:
    spy = _CliSpy()
    with SyncSwitch(get_model("gsm7252ps"), "sw.example", cli_client=spy) as sw:
        sw._read(lambda r: r.session.run("x"), Backend.SSH)
    assert spy.closes == 0


def test_one_failing_close_neither_stops_the_others_nor_hides_the_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    spies = [_CliSpy(fail=True), _CliSpy()]
    http = _CliSpy()
    monkeypatch.setattr(
        "netgear_switch.sync_api.build_sync_http_client",
        lambda host, password, model: http,
    )
    sw = _switch_with_built_cli(monkeypatch, spies)
    sw._read(lambda r: r.session.run("x"), Backend.SSH)
    sw._write(lambda w: w.session.run("x"), Backend.SSH)
    sw._http_session()
    with pytest.raises(ValueError, match="the original error"), sw:
        raise ValueError("the original error")
    assert [s.closes for s in (*spies, http)] == [1, 1, 1]
    [record] = caplog.records
    assert "sw.example" in record.getMessage()
    assert "gsm7252ps" in record.getMessage()
    assert "the link is gone" in caplog.text


@pytest.mark.parametrize("fails", [False, True])
def test_a_close_during_a_certificate_upload_hides_nothing(
    monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    """As by another thread. The upload's own result is reported, and the session,
    which the upload may have reopened, is closed when it ends."""
    spy = _CliSpy()
    sw = _switch_with_built_cli(monkeypatch, [spy])

    def upload(session: _CliSpy, **_kw: object) -> None:
        assert session is spy
        sw.close()
        assert spy.closes == 1
        if fails:
            raise RuntimeError("the copy was refused")

    monkeypatch.setattr("netgear_switch.sync_api.deploy_certificate_scp", upload)
    with (
        pytest.raises(RuntimeError, match="the copy was refused")
        if fails
        else contextlib.nullcontext()
    ):
        sw.upload_certificate_scp(scp_source="s@h", scp_password="x", remote_dir="/s")
    assert spy.closes == 2
    assert sw._built_cli_sessions == []


# --- Task 2: model detection (detect_model / SyncSwitch.identify) ----------


def _system_info_tables(sys_descr: str) -> dict[str, list[SnmpRow]]:
    return {
        oids.SYS_DESCR: [SnmpRow(oids.SYS_DESCR, sys_descr, "STRING")],
        oids.SYS_OBJECT_ID: [
            SnmpRow(oids.SYS_OBJECT_ID, "1.3.6.1.4.1.4526.10.100.14", "OID")
        ],
    }


def test_detect_model_module_function_matches_registered_model() -> None:
    client = FakeClient(_system_info_tables("NETGEAR GSM7252PS"))
    detected = detect_model("10.0.0.9", client=client)
    assert detected.key == "gsm7252ps"
    assert detected.matched is True


def test_detect_model_module_function_unregistered_model_is_none() -> None:
    client = FakeClient(_system_info_tables("NETGEAR M7300-28G"))
    detected = detect_model("10.0.0.9", client=client)
    assert detected.key is None
    assert detected.matched is False
    # sysObjectID/sysDescr are still carried for the caller/logging even when
    # unmatched.
    assert detected.sys_descr == "NETGEAR M7300-28G"
    assert detected.sys_object_id == "1.3.6.1.4.1.4526.10.100.14"


def test_detect_model_builds_default_client_when_not_injected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    build_calls: list[tuple[str, str | None]] = []

    def fake_build(host: str, community: str | None) -> FakeClient:
        build_calls.append((host, community))
        return FakeClient(_system_info_tables("NETGEAR GSM7252PS"))

    monkeypatch.setattr("netgear_switch.sync_api.build_sync_snmp_client", fake_build)

    detected = detect_model("10.0.0.9", community="public")
    assert build_calls == [("10.0.0.9", "public")]
    assert detected.key == "gsm7252ps"


def test_sync_switch_identify_bypasses_model_snmp_gate() -> None:
    # identify() must work even for a facade constructed against a model with
    # NO SNMP backend at all (e.g. a placeholder used only to carry
    # host/credentials before the real model is known) -- unlike every other
    # read op, it never consults self.model.backends.
    client = FakeClient(_system_info_tables("NETGEAR GS110EMX"))
    sw = SyncSwitch(get_model("gs110emx"), "host", snmp_client=client)
    detected = sw.identify()
    assert detected.key == "gs110emx"


def test_sync_switch_identify_reflects_device_not_bound_model() -> None:
    # The facade is bound to gsm7252ps, but the device itself reports a
    # different sysDescr -- identify() must reflect what the DEVICE says, not
    # self.model, since that is precisely the "is this the model I think it
    # is" question identify() exists to answer.
    client = FakeClient(_system_info_tables("NETGEAR GS110EMX"))
    sw = SyncSwitch(get_model("gsm7252ps"), "host", snmp_client=client)
    detected = sw.identify()
    assert detected.key == "gs110emx"


def test_delete_vlan_guards_protected_member_before_http_fallback() -> None:
    # NsdpWriter.delete_vlan ALWAYS raises UnsupportedCapabilityError (NSDP has
    # no VLAN lifecycle ops), so on a {NSDP, HTTP} model delete_vlan always
    # falls through to HttpWriter -- which does NOT itself guard protected
    # member ports on delete (only per-port ops carry its internal `_guard`;
    # see HttpWriter.delete_vlan's docstring: "guarded per-member elsewhere").
    # The facade must supply that missing safety rail itself, BEFORE HTTP is
    # ever touched.
    import struct

    from netgear_switch.errors import ProtectedPortError
    from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag
    from netgear_switch.registry import get_model
    from netgear_switch.sync_api import SyncSwitch

    class FakeNsdp:
        def read(self, tags: object) -> NSDPPacket:
            pkt = NSDPPacket(
                op=Op.READ_RESPONSE, client_mac=b"\x00" * 6, server_mac=b"\xaa" * 6
            )
            pkt.add_tlv(Tag.MODEL, b"GS305EP")
            pkt.add_tlv(Tag.PORT_COUNT, b"\x05")
            pkt.add_tlv(
                Tag.VLAN_MEMBERS,
                struct.pack(">H", 90) + bytes([0b1000_0000, 0]) + bytes([0, 0]),
            )  # vlan 90 has protected port 1 as an untagged member
            return pkt

        def write(self, tlvs: object, *, password: str) -> None:
            raise AssertionError("NSDP has no VLAN lifecycle; must not be written")

    class _RaisingHttpSess:
        def login(self) -> None:
            raise AssertionError("guard must refuse before HTTP is ever touched")

        def get_page(self, path: str) -> str:
            raise AssertionError("guard must refuse before HTTP is ever touched")

        def post_form(self, path: str, data: dict[str, str]) -> str:
            raise AssertionError("guard must refuse before HTTP is ever touched")

    sw = SyncSwitch(
        get_model("gs305ep"),
        "sw.example",
        nsdp_client=FakeNsdp(),
        http_client=_RaisingHttpSess(),
        protected_ports=frozenset({1}),
    )
    with pytest.raises(ProtectedPortError):
        sw.delete_vlan(90)  # force=False: must refuse, never reach HTTP

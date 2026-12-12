import pytest

from netgear_switch.models import (
    LLDPNeighbor,
    MacEntry,
    PoEDetect,
    PoEStatus,
    PortStatus,
    Sensor,
    SwitchData,
    VLANInfo,
    VlanMode,
)


def test_frozen_and_equatable():
    a = PortStatus(
        port=1,
        name="eth1",
        admin_enabled=True,
        link_up=True,
        speed_mbps=1000,
    )
    b = PortStatus(
        port=1,
        name="eth1",
        admin_enabled=True,
        link_up=True,
        speed_mbps=1000,
    )
    assert a == b
    assert hash(a) == hash(b)
    import dataclasses

    import pytest

    with pytest.raises(dataclasses.FrozenInstanceError):
        a.port = 2  # type: ignore[misc]


def test_poe_delivering_property():
    on = PoEStatus(
        port=3,
        admin_enabled=True,
        detect=PoEDetect.DELIVERING,
        power_mw=6400,
    )
    off = PoEStatus(
        port=3,
        admin_enabled=True,
        detect=PoEDetect.SEARCHING,
        power_mw=0,
    )
    assert on.delivering is True
    assert off.delivering is False


def test_vlan_and_neighbor_and_sensor_and_mac():
    v = VLANInfo(
        vlan_id=10,
        name="int",
        member_ports=frozenset({1, 2}),
        tagged_ports=frozenset({2}),
        untagged_ports=frozenset({1}),
    )
    assert 1 in v.untagged_ports
    n = LLDPNeighbor(
        local_port=1,
        remote_sys_name="ap1",
        remote_port_desc="eth0",
        remote_chassis_id="aa:bb",
    )
    assert n.remote_sys_name == "ap1"
    # Backward-compat: existing positional/keyword construction (no
    # remote_port_id) still works and defaults it honestly to None.
    assert n.remote_port_id is None

    # remote_port_id (lldpRemPortId) is a distinct value from remote_port_desc
    # (lldpRemPortDesc) -- e.g. port_id "gi24" vs port_desc "gi24.uplink".
    n2 = LLDPNeighbor(
        local_port=1,
        remote_sys_name="ap1",
        remote_port_desc="gi24.uplink",
        remote_chassis_id="aa:bb",
        remote_port_id="gi24",
    )
    assert n2.remote_port_id == "gi24"
    assert n2.remote_port_id != n2.remote_port_desc
    s = Sensor(name="fan1", kind="fan", value=3200.0, unit="RPM")
    assert s.kind == "fan"
    m = MacEntry(mac="aa:bb:cc:dd:ee:ff", port=5, vlan_id=10)
    assert m.port == 5
    assert VlanMode.UNTAGGED.value == "untagged"


def test_switchdata_defaults_empty():
    sd = SwitchData(model="m4300-24x", host="10.1.5.19")
    assert sd.ports == ()
    assert sd.pvids == ()


def test_switchdata_is_hashable_and_equatable():
    a = SwitchData(model="m4300-24x", host="10.1.5.19", pvids=((1, 10), (2, 20)))
    b = SwitchData(model="m4300-24x", host="10.1.5.19", pvids=((1, 10), (2, 20)))
    assert a == b
    assert hash(a) == hash(b)  # SwitchData must be hashable
    assert hash(SwitchData(model="m", host="h")) is not None  # default too


def test_event_log_selection_by_port_name_matches_whole_words() -> None:
    from netgear_switch.models import Event, EventLog

    log = EventLog(
        total=9,
        events=(
            Event("Link Up: 1/0/12", "t", None),
            Event("Link Up: 1/0/123", "t", None),
            Event("Link Up: 1/0/1", "t", None),
            Event("Link Up: 11/0/12", "t", None),
            Event("PoE: 1/0/12     power down", "t", None),
        ),
    )
    assert [e.message for e in log.for_port("1/0/12").events] == [
        "Link Up: 1/0/12",
        "PoE: 1/0/12     power down",
    ]
    assert log.for_port("1/0/12").total == 9  # describes the switch, not the pick
    assert [e.message for e in log.for_port("1/0/1").events] == ["Link Up: 1/0/1"]


def test_event_log_newest_rejects_a_limit_below_one() -> None:
    from netgear_switch.models import EventLog

    with pytest.raises(ValueError, match="at least 1"):
        EventLog(total=0, events=()).newest(0)


def test_port_ifname_comes_from_the_switchs_own_names() -> None:
    from netgear_switch.errors import ConfigError
    from netgear_switch.models import PortStatus, port_ifname

    ports = [
        PortStatus(14, "1/g14", True, True, 1000),
        PortStatus(51, "1/xg51", True, True, 10000),
        PortStatus(7, None, True, True, 1000),
    ]
    assert port_ifname(ports, 14) == "1/g14"
    assert port_ifname(ports, 51) == "1/xg51"
    with pytest.raises(ConfigError, match="no interface name"):
        port_ifname(ports, 7)
    with pytest.raises(ConfigError, match="not a port"):
        port_ifname(ports, 99)

"""``save_config`` against the virtual switch, over the real SNMP face.

What the virtual switch knows about saving was observed on 2026-12-12: both
OIDs were READ on a real GSM7252PS and a real S3300 (``agentSaveConfig`` 2,
``agentSaveConfigStatus`` 3), and a SET by net-snmp was then accepted by both
and the status went 3, 2 (5.8 s on the first, about 0.44 s on the second), 3.
The mock reproduces that over time by default. What the switch does with the
configuration is the mock's own model, set through ``state.save_config``
(``SaveConfigSim``) so each test picks the behaviour it is checking: the
observed window, instant completion, a failed save, a save that never
finishes, a refused SET.

``SaveConfigSim`` also tracks saved-versus-running (``unsaved``), which is what
lets a test show that the SET reached the switch and did something, rather than
only that the library thought it did.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch import (
    AsyncSwitch,
    Backend,
    SaveConfigStatus,
    SyncSwitch,
    UnsupportedCapabilityError,
    WriteVerificationError,
    get_model,
)
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.client import SnmpError
from netgear_switch.protocols.snmp.write import SetVarbind
from netgear_switch.snmp_write import AsyncSnmpWriter, SaveConfigTimeouts, SnmpWriter
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual import seed
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Iterator

# Typed out in full, on purpose (see tests/test_save_config.py).
SAVE_OIDS = {
    "gsm7252ps": ("1.3.6.1.4.1.4526.10.1.3.1.0", "1.3.6.1.4.1.4526.10.1.3.11.0"),
    "gsm7228ps": ("1.3.6.1.4.1.4526.11.1.3.1.0", "1.3.6.1.4.1.4526.11.1.3.11.0"),
}

C = SaveConfigStatus.SAVING_COMPLETE
S = SaveConfigStatus.SAVING_IN_PROCESS
F = SaveConfigStatus.SAVING_FAILED
N = SaveConfigStatus.NOT_INITIATED

#: Real sleeps, so keep them tiny; settle=0 because the mock reads 3 on both
#: sides of an instant save and waiting would only cost time.
FAST = SaveConfigTimeouts(
    timeout=3.0, poll_interval=0.02, fast_interval=0.01, settle=0.6
)
NO_WAIT = SaveConfigTimeouts(
    timeout=3.0, poll_interval=0.02, fast_interval=0.01, settle=0.0
)

#: A short ``savingInProcess`` window for tests that do not check the real one.
#: A read through net-snmp costs about 0.2 s, so it must span a few reads.
SHORT = {"in_process_seconds": 1.0}

MODELS = pytest.mark.parametrize("model_key", sorted(SAVE_OIDS))


@pytest.fixture
def started() -> Iterator[Any]:
    """Start a mock for a model key; stops every one it started."""
    mocks: list[VirtualSwitch] = []

    def start(model_key: str, **save_sim: Any) -> VirtualSwitch:
        mock = VirtualSwitch(model=model_key)
        # Set BEFORE start(): the SNMP view is projected from the state once at
        # start and again after each accepted write.
        for name, value in save_sim.items():
            setattr(mock.state.save_config, name, value)
        mock.start()
        mocks.append(mock)
        return mock

    try:
        yield start
    finally:
        for mock in mocks:
            mock.stop()


def writer_for(mock: VirtualSwitch, model_key: str) -> SnmpWriter:
    client = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
    return SnmpWriter(client, get_model(model_key))


# --- the mock itself --------------------------------------------------------


@MODELS
def test_the_seed_reads_what_the_real_switch_read(model_key: str) -> None:
    state = getattr(seed, f"seed_{model_key}")()
    save, status = SAVE_OIDS[model_key]
    omap = state.oid_map()
    assert omap[save] == ("INTEGER", "2")
    assert omap[status] == ("INTEGER", "3")


@pytest.mark.parametrize(
    "seed_name",
    ["seed_m4300_24x", "seed_m4300_16x", "seed_gs728tpp"],
)
def test_models_nobody_read_do_not_project_the_save_objects(seed_name: str) -> None:
    omap = getattr(seed, seed_name)().oid_map()
    assert not [
        oid for oid in omap if oid.endswith((".1.3.1.0", ".1.3.11.0")) and "4526" in oid
    ]


@MODELS
def test_the_destructive_neighbours_are_not_writable_on_the_mock(
    started: Any, model_key: str
) -> None:
    """A SET of clear-config / startup-config-erase must go nowhere here.

    If the mock ever made those writable, a test could "pass" by writing the
    wrong OID.
    """
    mock = started(model_key)
    save, _ = SAVE_OIDS[model_key]
    base = save.removesuffix(".1.0")
    client = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
    for neighbour in (2, 4, 5, 9, 10, 12, 13, 14):
        with pytest.raises(SnmpError):
            client.set(SetVarbind(f"{base}.{neighbour}.0", 1, "i"))
    assert mock.state.save_config.requests == 0
    assert mock.state.save_config.running_generation == 0


# --- the real round trip -----------------------------------------------------


@MODELS
def test_save_round_trip_over_snmp(started: Any, model_key: str) -> None:
    mock = started(model_key, **SHORT)
    writer = writer_for(mock, model_key)
    sim = mock.state.save_config
    assert sim.unsaved is False

    result = writer.save_config(timeouts=FAST)

    assert sim.requests == 1  # the SET reached the agent, exactly once
    assert result.confirmed is True
    assert result.in_process_seen is True
    assert result.status_before is C
    assert result.status_after is C
    assert result.model_key == model_key
    assert sim.unsaved is False


@MODELS
def test_a_save_that_completes_at_once_is_not_confirmed(
    started: Any, model_key: str
) -> None:
    """The "status 3 proves nothing" case: 3 before and 3 straight after.

    The honest answer is "unconfirmed", not an error.
    """
    mock = started(model_key, in_process_seconds=0)
    result = writer_for(mock, model_key).save_config(timeouts=NO_WAIT)
    assert mock.state.save_config.requests == 1
    assert result.confirmed is False
    assert result.statuses_after == (C,)


@MODELS
def test_the_default_save_shows_the_observed_window_over_the_wire(
    started: Any, model_key: str
) -> None:
    """The real durations (0.44 s on the S3300, 5.8 s on the GSM7252PS), read
    with the default timeouts, by the real client, in real time."""
    mock = started(model_key)
    result = writer_for(mock, model_key).save_config()
    assert result.confirmed is True
    assert result.statuses_after[-2:] == (S, C)


@MODELS
def test_saved_versus_running(started: Any, model_key: str) -> None:
    """A change is unsaved until save_config, and a later change is unsaved again."""
    mock = started(model_key, **SHORT)
    writer = writer_for(mock, model_key)
    sim = mock.state.save_config
    assert sim.unsaved is False

    writer.set_syslog_enabled(True)  # any accepted configuration write
    assert sim.unsaved is True

    writer.save_config(timeouts=FAST)
    assert sim.unsaved is False
    assert sim.saved_generation == sim.running_generation

    writer.set_syslog_enabled(False)
    assert sim.unsaved is True  # running moved on; the saved copy did not


def test_a_save_that_the_mock_shows_in_process_is_confirmed(started: Any) -> None:
    """status_before = notInitiated is the way a status-3 end becomes proof."""
    mock = started("gsm7252ps", status=1, in_process_seconds=0)
    writer = writer_for(mock, "gsm7252ps")
    result = writer.save_config(timeouts=FAST)
    assert result.confirmed is True
    assert result.status_before is N
    assert result.statuses_after == (C,)


@MODELS
def test_save_round_trip_over_the_async_client(started: Any, model_key: str) -> None:
    mock = started(model_key, **SHORT)
    client = PysnmpClient(mock.host, mock.community, port=mock.port)
    writer = AsyncSnmpWriter(client, get_model(model_key))
    mock.state.apply_write(oids.vendor_oids(get_model(model_key)).syslog_admin_mode, 1)
    assert mock.state.save_config.unsaved is True

    result = asyncio.run(writer.save_config(timeouts=FAST))

    assert mock.state.save_config.unsaved is False
    assert mock.state.save_config.requests == 1
    assert result.status_after is C
    assert result.confirmed is True


# --- failures, over the wire -------------------------------------------------


def test_a_failed_save_raises(started: Any) -> None:
    mock = started("gsm7252ps")
    mock.state.save_config.status_on_save = 4
    writer = writer_for(mock, "gsm7252ps")
    mock.state.apply_write(
        oids.vendor_oids(get_model("gsm7252ps")).syslog_admin_mode, 1
    )
    with pytest.raises(WriteVerificationError, match="FAILED"):
        writer.save_config(timeouts=FAST)
    # The mock did not save: what is running is still unsaved.
    assert mock.state.save_config.unsaved is True


@pytest.mark.parametrize("stuck", [2, 1], ids=["inProcess", "notInitiated"])
def test_a_save_that_never_completes_times_out(started: Any, stuck: int) -> None:
    mock = started("gsm7228ps")
    mock.state.save_config.status_on_save = stuck
    writer = writer_for(mock, "gsm7228ps")
    with pytest.raises(WriteVerificationError, match="did not reach savingComplete"):
        writer.save_config(timeouts=FAST)
    assert mock.state.save_config.requests == 1  # it was asked, it did not finish


@MODELS
def test_a_refused_set_raises_and_nothing_is_saved(
    started: Any, model_key: str
) -> None:
    mock = started(model_key)
    mock.state.save_config.refuse = True
    mock.state.apply_write(oids.vendor_oids(get_model(model_key)).syslog_admin_mode, 1)
    writer = writer_for(mock, model_key)
    with pytest.raises(SnmpError) as exc:
        writer.save_config(timeouts=FAST)
    assert SAVE_OIDS[model_key][0] in str(exc.value)
    assert "NOT known to be saved" in str(exc.value)
    assert mock.state.save_config.requests == 0
    assert mock.state.save_config.unsaved is True


# --- models that must refuse -------------------------------------------------


@pytest.mark.parametrize("model_key", ["m4300-24x", "m4300-16x", "gs728tpp"])
def test_other_snmp_models_refuse_before_touching_the_mock(
    started: Any, model_key: str
) -> None:
    mock = started(model_key)
    with pytest.raises(UnsupportedCapabilityError, match=model_key):
        writer_for(mock, model_key).save_config(timeouts=FAST)
    assert mock.state.save_config.requests == 0
    assert mock.state.save_config.running_generation == 0


# --- through the facades -----------------------------------------------------


def sync_facade(mock: VirtualSwitch, model_key: str) -> SyncSwitch:
    client = NetsnmpCliClient(f"{mock.host}:{mock.port}", mock.community)
    return SyncSwitch(
        get_model(model_key),
        host=mock.host,
        snmp_client=client,
        snmp_write_client=client,
    )


@MODELS
def test_sync_facade_saves_over_snmp(started: Any, model_key: str) -> None:
    mock = started(model_key, **SHORT)
    switch = sync_facade(mock, model_key)
    result = switch.save_config(timeouts=FAST)
    assert mock.state.save_config.requests == 1
    assert result.model_key == model_key
    assert result.write_verified is False  # this library's save has not run on hardware


@MODELS
def test_async_facade_saves_over_snmp(started: Any, model_key: str) -> None:
    mock = started(model_key, **SHORT)
    client = PysnmpClient(mock.host, mock.community, port=mock.port)
    switch = AsyncSwitch(
        get_model(model_key),
        mock.host,
        snmp_client=client,
        snmp_write_client=client,
    )
    result = asyncio.run(switch.save_config(timeouts=FAST))
    assert mock.state.save_config.requests == 1
    assert result.model_key == model_key


@pytest.mark.parametrize("backend", [Backend.HTTP, Backend.SSH, Backend.TELNET])
def test_the_facade_refuses_other_backends_of_a_save_model(
    started: Any, backend: Backend
) -> None:
    """SNMP only: asking another backend of the same model raises, not reroutes."""
    mock = started("gsm7252ps")
    switch = sync_facade(mock, "gsm7252ps")
    with pytest.raises(UnsupportedCapabilityError) as exc:
        switch.save_config(timeouts=FAST, backend=backend)
    assert "SNMP only" in str(exc.value)
    assert mock.state.save_config.requests == 0


def test_a_plus_model_refuses_through_its_default_backend() -> None:
    # Injected so no socket is built; the NSDP writer refuses without using it.
    switch = SyncSwitch(
        get_model("gs110emx"),
        host="127.0.0.1",
        nsdp_write_client=object(),  # type: ignore[arg-type]
        nsdp_password="unused",
    )
    with pytest.raises(UnsupportedCapabilityError):
        switch.save_config(timeouts=FAST)


# --- the timeline, on a fake clock (no sleeping) ------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.parametrize(
    ("model_key", "window_end"), [("gsm7252ps", 0.13 + 5.8), ("gsm7228ps", 0.13 + 0.44)]
)
def test_the_status_goes_3_2_3_over_time_as_the_real_switches_did(
    model_key: str, window_end: float
) -> None:
    state = getattr(seed, f"seed_{model_key}")()
    sim = state.save_config
    clock = sim.clock = FakeClock()  # type: ignore[assignment]
    status_oid = oids.SAVE_CONFIG_OIDS[model_key].status
    save_oid = oids.SAVE_CONFIG_OIDS[model_key].save
    assert sim.status_now() == 3
    state.apply_write(oids.vendor_oids(get_model(model_key)).syslog_admin_mode, 1)
    assert sim.unsaved is True

    state.apply_write(save_oid, 1)
    assert sim.unsaved is True  # not saved until it finishes
    seen = []
    for t in (0.0, 0.1, 0.14, 0.4, window_end - 0.01, window_end + 0.01, 30.0):
        clock.now = 100.0 + t
        seen.append((t, sim.status_now()))
    assert [v for _, v in seen] == [3, 3, 2, 2, 2, 3, 3], seen
    assert state.oid_map()[status_oid] == ("INTEGER", "3")
    assert sim.unsaved is False


def test_a_write_during_the_window_is_not_part_of_the_save() -> None:
    state = seed.seed_gsm7228ps()
    sim = state.save_config
    clock = sim.clock = FakeClock()  # type: ignore[assignment]
    save_oid = oids.SAVE_CONFIG_OIDS["gsm7228ps"].save
    state.apply_write(save_oid, 1)
    clock.now += 0.2
    assert sim.status_now() == 2
    state.apply_write(oids.vendor_oids(get_model("gsm7228ps")).syslog_admin_mode, 1)
    clock.now += 5.0
    assert sim.status_now() == 3
    assert sim.unsaved is True  # the write came after the SET

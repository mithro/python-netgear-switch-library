"""``save_config``: save the running configuration over SNMP.

The two OIDs were READ on a real GSM7252PS and a real S3300 on 2026-12-12
(``agentSaveConfig`` = 2, ``agentSaveConfigStatus`` = 3 on both). A SET of the
save object was accepted by both on 2026-12-12 (sent by net-snmp, not by this
library) and the status went 3, 2, 3; the tests at the end replay those two
sequences with their times. The rest pin the design: what is sent, what the
observations are allowed to prove, and that every failure is loud.

The OIDs below are typed out in full, deliberately NOT derived from the code
under test. Their neighbours in the same MIB group erase the configuration
(``agentClearConfig`` .3.2.0, ``agentStartupConfigErase`` .3.12.0, ...), so a
test that computed the OID the way the code does would pass with a wrong one.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from netgear_switch import (
    Backend,
    SaveConfigStatus,
    UnsupportedCapabilityError,
    WriteVerificationError,
    get_model,
)
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.client import SnmpError, SnmpRow
from netgear_switch.protocols.snmp.parse import parse_save_config_status
from netgear_switch.protocols.snmp.write import SetVarbind
from netgear_switch.registry import MODELS
from netgear_switch.snmp_write import (
    AsyncSnmpWriter,
    SaveConfigTimeouts,
    SnmpWriter,
)

# Typed out in full -- see the module docstring.
GSM7252PS_SAVE = "1.3.6.1.4.1.4526.10.1.3.1.0"
GSM7252PS_STATUS = "1.3.6.1.4.1.4526.10.1.3.11.0"
S3300_SAVE = "1.3.6.1.4.1.4526.11.1.3.1.0"
S3300_STATUS = "1.3.6.1.4.1.4526.11.1.3.11.0"

SAVE_MODELS = {
    "gsm7252ps": (GSM7252PS_SAVE, GSM7252PS_STATUS),
    "gsm7228ps": (S3300_SAVE, S3300_STATUS),
}

C, S, F, N = (
    SaveConfigStatus.SAVING_COMPLETE,
    SaveConfigStatus.SAVING_IN_PROCESS,
    SaveConfigStatus.SAVING_FAILED,
    SaveConfigStatus.NOT_INITIATED,
)

#: Fast, deterministic deadlines: the clock below moves 0.5 s per reading.
T = SaveConfigTimeouts(timeout=5.0, poll_interval=0.1, settle=2.0)


class Clock:
    """Monotonic fake clock that moves a fixed step each time it is read."""

    def __init__(self, step: float = 0.5) -> None:
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


class Script:
    """What a scripted switch answers; shared by the sync and async clients.

    ``statuses`` are the values returned by successive reads of the status OID
    (the last one repeats forever); ``Exception`` entries are raised instead.
    """

    def __init__(self, statuses: list[Any], *, set_error: Exception | None = None):
        self.statuses = list(statuses)
        self.set_error = set_error
        self.sets: list[SetVarbind] = []
        self.get_log: list[list[str]] = []
        #: Reads of the status that happened before / after the SET.
        self.reads_before_set = 0
        self.reads_after_set = 0

    def answer_get(self, oids_: list[str]) -> list[SnmpRow]:
        self.get_log.append(list(oids_))
        if self.sets:
            self.reads_after_set += 1
        else:
            self.reads_before_set += 1
        item = self.statuses[0] if len(self.statuses) == 1 else self.statuses.pop(0)
        if isinstance(item, Exception):
            raise item
        if isinstance(item, SaveConfigStatus):
            item = item.value
        if isinstance(item, SnmpRow):
            return [item]
        return [SnmpRow(oids_[0], item, "INTEGER")]

    def record_set(self, vbs: list[SetVarbind]) -> None:
        self.sets.extend(vbs)
        if self.set_error is not None:
            raise self.set_error


class SyncClient:
    def __init__(self, script: Script) -> None:
        self.script = script

    def get(self, oids_: list[str]) -> list[SnmpRow]:
        return self.script.answer_get(oids_)

    def walk(self, base_oid: str) -> list[SnmpRow]:
        raise AssertionError(f"save_config must not walk anything: {base_oid}")

    def set(self, vb: SetVarbind) -> None:
        self.script.record_set([vb])

    def set_many(self, vbs: list[SetVarbind]) -> None:
        self.script.record_set(vbs)


class AsyncClient:
    def __init__(self, script: Script) -> None:
        self.script = script

    async def get(self, oids_: list[str]) -> list[SnmpRow]:
        return self.script.answer_get(oids_)

    async def walk(self, base_oid: str) -> list[SnmpRow]:
        raise AssertionError(f"save_config must not walk anything: {base_oid}")

    async def set(self, vb: SetVarbind) -> None:
        self.script.record_set([vb])

    async def set_many(self, vbs: list[SetVarbind]) -> None:
        self.script.record_set(vbs)


def drive_sync(script: Script, model_key: str = "gsm7252ps") -> Any:
    writer = SnmpWriter(SyncClient(script), get_model(model_key))
    return writer.save_config(timeouts=T, sleep=lambda _s: None, clock=Clock())


def drive_async(script: Script, model_key: str = "gsm7252ps") -> Any:
    writer = AsyncSnmpWriter(AsyncClient(script), get_model(model_key))

    async def _sleep(_s: float) -> None:
        return None

    return asyncio.run(writer.save_config(timeouts=T, sleep=_sleep, clock=Clock()))


def run_sync(
    model_key: str, statuses: list[Any], **script_kwargs: Any
) -> tuple[Script, Any]:
    script = Script(statuses, **script_kwargs)
    return script, drive_sync(script, model_key)


def run_async(
    model_key: str, statuses: list[Any], **script_kwargs: Any
) -> tuple[Script, Any]:
    script = Script(statuses, **script_kwargs)
    return script, drive_async(script, model_key)


#: Every scenario below runs against both writers: they share the decision
#: logic but not the I/O, and must not drift apart.
RUNNERS = pytest.mark.parametrize("run", [run_sync, run_async], ids=["sync", "async"])
DRIVERS = pytest.mark.parametrize(
    "drive", [drive_sync, drive_async], ids=["sync", "async"]
)
MODELS_UNDER_TEST = pytest.mark.parametrize("model_key", sorted(SAVE_MODELS))


# --- the OIDs ---------------------------------------------------------------


@MODELS_UNDER_TEST
def test_oids_are_the_full_literals(model_key: str) -> None:
    save, status = SAVE_MODELS[model_key]
    got = oids.save_config_oids(get_model(model_key))
    assert got.save == save
    assert got.status == status


def test_s3300_alias_resolves_to_the_same_oids() -> None:
    assert oids.save_config_oids(get_model("s3300")).save == S3300_SAVE


def test_the_save_object_is_never_one_of_its_destructive_neighbours() -> None:
    """agentSystemGroup is 1.3.6.1.4.1.4526.1x.1.3; the dangerous objects are
    the clear-config / erase / reset ones that sit one or two numbers away."""
    destructive_objects = (2, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14)
    for key, (save, status) in SAVE_MODELS.items():
        base = save.removesuffix(".1.0")
        assert base.endswith(".3"), key
        dangerous = {f"{base}.{n}.0" for n in destructive_objects}
        assert save not in dangerous
        assert status not in dangerous
        assert status == f"{base}.11.0"
        assert save.endswith(".3.1.0")


def test_only_the_two_read_models_have_oids() -> None:
    assert set(oids.SAVE_CONFIG_OIDS) == set(SAVE_MODELS)
    for key, entry in oids.SAVE_CONFIG_OIDS.items():
        # This library's save_config has never run on a real switch and nobody
        # compared the startup configuration. Flip this only with a recorded
        # live run that does both.
        assert entry.write_verified is False, key


# --- exactly one SET --------------------------------------------------------


@RUNNERS
@MODELS_UNDER_TEST
def test_sends_exactly_one_set_with_exactly_the_save_oid_and_value_one(
    run: Any, model_key: str
) -> None:
    save, status = SAVE_MODELS[model_key]
    script, result = run(model_key, [C, S, C])
    assert script.sets == [SetVarbind(save, 1, "i")]
    assert script.sets[0].oid == save
    assert script.sets[0].value == 1
    assert script.sets[0].type_letter == "i"
    # And it only ever asked about the status object.
    assert all(call == [status] for call in script.get_log)
    assert result.model_key == model_key


# --- what the observations prove -------------------------------------------


@RUNNERS
def test_in_process_then_complete_is_confirmed(run: Any) -> None:
    _, result = run("gsm7252ps", [C, S, S, C])
    assert result.confirmed is True
    assert result.in_process_seen is True
    assert result.status_before is C
    assert result.statuses_after == (S, C)
    assert result.status_after is C
    assert result.write_verified is False


@RUNNERS
@pytest.mark.parametrize("before", [N, F], ids=["notInitiated", "savingFailed"])
def test_complete_after_a_non_complete_status_is_confirmed(
    run: Any, before: SaveConfigStatus
) -> None:
    """The status moved to complete: it was not complete when we asked."""
    _, result = run("gsm7228ps", [before, C])
    assert result.confirmed is True
    assert result.in_process_seen is False
    assert result.status_before is before
    assert result.statuses_after == (C,)


@RUNNERS
def test_status_leaving_complete_after_the_request_is_confirmed(run: Any) -> None:
    _, result = run("gsm7252ps", [C, N, C])
    assert result.confirmed is True
    assert result.statuses_after == (N, C)


@RUNNERS
def test_complete_before_and_after_with_nothing_between_is_not_confirmed(
    run: Any,
) -> None:
    """The status-3-reads-3 problem: an idle switch says the same thing.

    Must come back as a result, not an error and not as proof.
    """
    script, result = run("gsm7252ps", [C])
    assert result.confirmed is False
    assert result.in_process_seen is False
    assert result.status_before is C
    assert result.statuses_after == (C,)
    # It kept watching for the settle window rather than trusting the first 3.
    assert script.reads_after_set >= 2


@RUNNERS
def test_a_late_in_process_inside_the_settle_window_is_caught(run: Any) -> None:
    _, result = run("gsm7252ps", [C, C, C, S, C])
    assert result.confirmed is True
    assert result.in_process_seen is True
    assert result.statuses_after == (C, S, C)


def test_settle_zero_stops_at_the_first_complete_but_still_says_unconfirmed() -> None:
    script = Script([C])
    writer = SnmpWriter(SyncClient(script), get_model("gsm7252ps"))
    result = writer.save_config(
        timeouts=SaveConfigTimeouts(settle=0.0),
        sleep=lambda _s: None,
        clock=Clock(),
    )
    assert result.confirmed is False
    assert script.reads_after_set == 1


# --- failures are loud ------------------------------------------------------


@DRIVERS
def test_saving_failed_raises_at_once(drive: Any) -> None:
    """savingFailed is its own error, raised on the read that shows it.

    Not left to the timeout: a switch that says the save FAILED must not be
    polled for a minute first, and the message must say failed, not "slow".
    """
    script = Script([C, F])
    with pytest.raises(WriteVerificationError) as exc:
        drive(script)
    message = str(exc.value)
    assert "reports the save FAILED" in message
    assert "did not reach" not in message
    assert "NOT known to be saved" in message
    assert exc.value.before is C
    assert exc.value.after == (F,)
    assert script.reads_after_set == 1


@DRIVERS
def test_saving_failed_after_in_process_raises_at_once(drive: Any) -> None:
    script = Script([C, S, F])
    with pytest.raises(WriteVerificationError) as exc:
        drive(script, "gsm7228ps")
    assert "reports the save FAILED" in str(exc.value)
    assert exc.value.after == (S, F)
    assert script.reads_after_set == 2


@RUNNERS
@pytest.mark.parametrize("stuck", [S, N], ids=["inProcess", "notInitiated"])
def test_a_status_that_never_completes_times_out(
    run: Any, stuck: SaveConfigStatus
) -> None:
    with pytest.raises(WriteVerificationError) as exc:
        run("gsm7252ps", [C, stuck])
    message = str(exc.value)
    assert "did not reach savingComplete within 5.0s" in message
    assert "NOT known to be saved" in message
    assert exc.value.after == (stuck,)


@RUNNERS
def test_a_refused_set_raises_and_names_the_oid_and_value(run: Any) -> None:
    refusal = SnmpError("SET failed: commitFailed")
    with pytest.raises(SnmpError) as exc:
        run("gsm7252ps", [C], set_error=refusal)
    message = str(exc.value)
    assert GSM7252PS_SAVE in message
    assert "gsm7252ps" in message
    assert "commitFailed" in message
    assert "NOT known to be saved" in message
    assert exc.value.__cause__ is refusal


@RUNNERS
def test_a_lost_answer_is_not_called_a_refusal(run: Any) -> None:
    """The switch may have carried the request out; only its answer was lost."""
    with pytest.raises(SnmpError) as exc:
        run("gsm7252ps", [C], set_error=SnmpError("Timeout: No Response"))
    message = str(exc.value)
    assert "Timeout: No Response" in message
    assert "was refused" not in message
    assert "may have been carried out" in message


@DRIVERS
def test_a_failure_that_was_there_before_is_named_as_such(drive: Any) -> None:
    with pytest.raises(WriteVerificationError) as exc:
        drive(Script([F, F]))
    assert "may be the earlier failure" in str(exc.value)
    with pytest.raises(WriteVerificationError) as exc:
        drive(Script([F, S, F]))  # it left "failed" first: this save's own
    assert "may be the earlier failure" not in str(exc.value)


@DRIVERS
def test_a_refused_set_is_not_followed_by_polling(drive: Any) -> None:
    script = Script([C], set_error=SnmpError("notWritable"))
    with pytest.raises(SnmpError):
        drive(script)
    assert script.reads_before_set == 1
    assert script.reads_after_set == 0


@DRIVERS
def test_a_save_already_in_process_is_refused_without_sending_anything(
    drive: Any,
) -> None:
    script = Script([S])
    with pytest.raises(WriteVerificationError) as exc:
        drive(script)
    assert "already in process" in str(exc.value)
    assert script.sets == []


@DRIVERS
def test_an_unreadable_status_before_the_request_sends_nothing(drive: Any) -> None:
    script = Script([SnmpError("timeout")])
    with pytest.raises(SnmpError):
        drive(script)
    assert script.sets == []


@RUNNERS
def test_an_unreadable_status_after_the_request_says_the_set_was_sent(
    run: Any,
) -> None:
    with pytest.raises(SnmpError) as exc:
        run("gsm7252ps", [C, SnmpError("timeout")])
    assert "WAS sent" in str(exc.value)
    assert "unknown" in str(exc.value)


@DRIVERS
@pytest.mark.parametrize(
    "bad",
    [
        7,
        0,
        SnmpRow(GSM7252PS_STATUS, "three", "OCTETSTR"),
        SnmpRow(GSM7252PS_STATUS, 0, "NOSUCHOBJECT"),
        SnmpRow(GSM7252PS_SAVE, 3, "INTEGER"),  # the save OID answered, not status
    ],
    ids=["seven", "zero", "text", "absent", "wrong-oid"],
)
def test_a_status_the_mib_does_not_define_raises_before_any_set(
    drive: Any, bad: Any
) -> None:
    script = Script([bad])
    with pytest.raises(SnmpError):
        drive(script)
    assert script.sets == []


@RUNNERS
def test_a_status_the_mib_does_not_define_after_the_request_raises(run: Any) -> None:
    with pytest.raises(SnmpError):
        run("gsm7252ps", [C, 9])


# --- unsupported models -----------------------------------------------------


UNSUPPORTED_SNMP = sorted(
    k for k, m in MODELS.items() if Backend.SNMP in m.backends and k not in SAVE_MODELS
)


def test_the_unsupported_set_is_what_we_think_it_is() -> None:
    # Guards the parametrisation below against silently going empty.
    assert {"m4300-24x", "m4300-16x", "gs728tpp", "m7300", "xs748t"} <= set(
        UNSUPPORTED_SNMP
    )


@pytest.mark.parametrize("model_key", UNSUPPORTED_SNMP)
def test_other_snmp_models_refuse_and_send_nothing_at_all(model_key: str) -> None:
    script = Script([C])
    writer = SnmpWriter(SyncClient(script), get_model(model_key))
    with pytest.raises(UnsupportedCapabilityError) as exc:
        writer.save_config(timeouts=T, sleep=lambda _s: None, clock=Clock())
    assert model_key in str(exc.value)
    # Not even a read: the refusal comes before the wire is touched.
    assert script.get_log == []
    assert script.sets == []


@pytest.mark.parametrize("model_key", UNSUPPORTED_SNMP)
def test_other_snmp_models_refuse_async_and_send_nothing(model_key: str) -> None:
    script = Script([C])
    writer = AsyncSnmpWriter(AsyncClient(script), get_model(model_key))
    with pytest.raises(UnsupportedCapabilityError):
        asyncio.run(writer.save_config(timeouts=T, clock=Clock()))
    assert script.get_log == []
    assert script.sets == []


def test_oids_refuse_a_model_not_on_the_list() -> None:
    with pytest.raises(UnsupportedCapabilityError) as exc:
        oids.save_config_oids(get_model("m4300-24x"))
    assert "gsm7252ps" in str(exc.value)  # names what IS supported


# --- the pure status parser -------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(1, N), (2, S), (3, C), (4, F)],
)
def test_parse_status_values_are_the_mib_enumeration(
    value: int, expected: SaveConfigStatus
) -> None:
    row = SnmpRow(GSM7252PS_STATUS, value, "INTEGER")
    assert parse_save_config_status([row], GSM7252PS_STATUS) is expected


def test_parse_status_requires_exactly_one_matching_row() -> None:
    with pytest.raises(SnmpError):
        parse_save_config_status([], GSM7252PS_STATUS)
    row = SnmpRow(GSM7252PS_STATUS, 3, "INTEGER")
    with pytest.raises(SnmpError):
        parse_save_config_status([row, row], GSM7252PS_STATUS)


# --- the capability table ---------------------------------------------------


def test_capability_table_says_snmp_on_two_models_and_nothing_else() -> None:
    from netgear_switch.capabilities import Support, matrix, operation

    op = operation("save_config")
    supported = {
        (c.model_key, c.backend)
        for c in matrix(operations=(op,))
        if c.support is Support.SUPPORTED
    }
    assert supported == {("gsm7252ps", Backend.SNMP), ("gsm7228ps", Backend.SNMP)}


def test_capability_refusals_state_a_reason() -> None:
    from netgear_switch.capabilities import matrix, operation

    for cap in matrix(operations=(operation("save_config"),)):
        if not cap.supported:
            assert cap.reason, (cap.model_key, cap.backend)


def test_a_non_snmp_backend_of_a_supported_model_says_snmp_only() -> None:
    from netgear_switch.capabilities import support

    cap = support("gsm7252ps", Backend.SSH, "save_config")
    assert not cap.supported
    assert "only over SNMP" in cap.reason


# --- the two real status sequences (12 December 2026) ------------------------
#
# The coordinator saved both switches by hand with net-snmp's snmpset and read
# the status about every 0.21 s from 2 s before the SET. Times below are seconds
# after the SET returned:
#
#   GSM7252PS  3, then 2 from +0.13 s for about 5.8 s, then 3
#   S3300      3, then 2 in THREE reads only (first +0.142, last +0.572; the
#              next read, +0.786, was 3), then 3
#
# The S3300 window is the hard case, so it is modelled at its SHORTEST that is
# consistent with those reads: 2 on [0.142, 0.58) -- 0.44 s long. A read costs
# 0.21 s (one net-snmp process, measured from the spacing of the log).

READ_COST = 0.21
REAL_WINDOWS = {"gsm7252ps": (0.13, 5.8), "gsm7228ps": (0.142, 0.58)}


class Trace:
    """A switch whose status follows a timeline on a fake clock.

    The clock moves only when something costs time: a read takes READ_COST, a
    SET a hundredth of a second, and ``sleep`` the time it is asked for. Nothing
    really sleeps. A read sees the status at the middle of the read.
    """

    def __init__(self, model_key: str) -> None:
        self.window = REAL_WINDOWS[model_key]
        self.now = 0.0
        self.set_at: float | None = None
        self.sets: list[SetVarbind] = []
        self.get_log: list[list[str]] = []
        self.set_error = None

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    async def asleep(self, seconds: float) -> None:
        self.sleep(seconds)

    def answer_get(self, oids_: list[str]) -> list[SnmpRow]:
        self.get_log.append(list(oids_))
        status = 3
        if self.set_at is not None:
            rel = self.now + READ_COST / 2 - self.set_at
            if self.window[0] <= rel < self.window[1]:
                status = 2
        self.now += READ_COST
        return [SnmpRow(oids_[0], status, "INTEGER")]

    def record_set(self, vbs: list[SetVarbind]) -> None:
        self.sets.extend(vbs)
        self.now += 0.01
        self.set_at = self.now


def run_trace(model_key: str, timeouts: SaveConfigTimeouts, *, is_async: bool) -> Any:
    trace = Trace(model_key)
    if is_async:
        writer = AsyncSnmpWriter(AsyncClient(trace), get_model(model_key))  # type: ignore[arg-type]
        return asyncio.run(
            writer.save_config(timeouts=timeouts, sleep=trace.asleep, clock=trace.clock)
        )
    writer = SnmpWriter(SyncClient(trace), get_model(model_key))  # type: ignore[arg-type]
    return writer.save_config(timeouts=timeouts, sleep=trace.sleep, clock=trace.clock)


#: The interval the first version shipped with: one read a second, always.
OLD_INTERVAL = SaveConfigTimeouts(poll_interval=1.0, fast_interval=1.0)


@pytest.mark.parametrize("is_async", [False, True], ids=["sync", "async"])
@MODELS_UNDER_TEST
def test_the_real_status_sequences_are_confirmed_with_default_timeouts(
    model_key: str, is_async: bool
) -> None:
    result = run_trace(model_key, SaveConfigTimeouts(), is_async=is_async)
    assert result.confirmed is True
    assert result.in_process_seen is True
    # the first read lands before the 2 starts: 3, 2, 3
    assert result.statuses_after == (C, S, C)


def test_the_old_interval_misses_the_s3300_and_calls_a_real_save_unconfirmed() -> None:
    """Why the interval had to change: the S3300's 2 lasts about half a second."""
    result = run_trace("gsm7228ps", OLD_INTERVAL, is_async=False)
    assert result.confirmed is False
    assert result.in_process_seen is False


def test_the_old_interval_was_enough_for_the_gsm7252ps() -> None:
    assert run_trace("gsm7252ps", OLD_INTERVAL, is_async=False).confirmed is True


def test_the_default_polls_fast_at_first_then_slowly() -> None:
    t = SaveConfigTimeouts()
    assert t.interval_after(0.0) == t.fast_interval
    assert t.interval_after(t.fast_window - 0.01) == t.fast_interval
    assert t.interval_after(t.fast_window) == t.poll_interval
    # One read costs about READ_COST; the whole period must be well under the
    # S3300's shortest 2 (0.44 s) with room to spare.
    assert READ_COST + t.fast_interval < 0.44 / 1.5


def test_the_fast_phase_ends_and_costs_a_bounded_number_of_reads() -> None:
    """A switch that never completes: reads are bounded by timeout and interval."""
    trace = Trace("gsm7252ps")
    trace.window = (0.0, 1e9)  # stays "in process" forever
    writer = SnmpWriter(SyncClient(trace), get_model("gsm7252ps"))  # type: ignore[arg-type]
    t = SaveConfigTimeouts(timeout=30.0)
    with pytest.raises(WriteVerificationError):
        writer.save_config(timeouts=t, sleep=trace.sleep, clock=trace.clock)
    fast = t.fast_window / (READ_COST + t.fast_interval)
    slow = (30.0 - t.fast_window) / (READ_COST + t.poll_interval)
    assert len(trace.get_log) <= fast + slow + 4

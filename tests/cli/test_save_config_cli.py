"""``ngsw save-config``: gates, output, and an exit code that never overstates."""

from __future__ import annotations

import io
import json

import pytest

from netgear_switch import SaveConfigResult, SaveConfigStatus, WriteVerificationError
from netgear_switch.cli import context
from netgear_switch.cli.main import main
from netgear_switch.registry import get_model

C = SaveConfigStatus.SAVING_COMPLETE
S = SaveConfigStatus.SAVING_IN_PROCESS


class RecordingSwitch:
    def __init__(self, result: SaveConfigResult | Exception) -> None:
        self.model = get_model("gsm7252ps")
        self.host = "10.0.0.1"
        self.calls: list[tuple[object, ...]] = []
        self._result = result

    def save_config(self, *, force: bool = False) -> SaveConfigResult:
        self.calls.append(("save_config", force))
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


def result(*, confirmed: bool) -> SaveConfigResult:
    return SaveConfigResult(
        model_key="gsm7252ps",
        status_before=C,
        statuses_after=(S, C) if confirmed else (C,),
        confirmed=confirmed,
        write_verified=False,
    )


def run(
    argv: list[str], switch: RecordingSwitch, stdin: str = ""
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(
        argv,
        switch_factory=lambda a, c: switch,  # type: ignore[arg-type,return-value]
        stdin=io.StringIO(stdin),
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


def test_dry_run_sends_nothing() -> None:
    switch = RecordingSwitch(result(confirmed=True))
    code, out, _ = run(["save-config", "--dry-run"], switch)
    assert code == context.EXIT_OK
    assert "DRY-RUN" in out
    assert switch.calls == []


def test_declining_the_prompt_sends_nothing() -> None:
    switch = RecordingSwitch(result(confirmed=True))
    code, _, err = run(["save-config"], switch, stdin="n\n")
    assert code == context.EXIT_ERROR
    assert "aborted" in err
    assert switch.calls == []


def test_confirmed_save_exits_zero_and_says_confirmed() -> None:
    switch = RecordingSwitch(result(confirmed=True))
    code, out, _ = run(["save-config", "--yes"], switch)
    assert code == context.EXIT_OK
    assert switch.calls == [("save_config", False)]
    assert "CONFIRMED" in out
    assert "NOT CONFIRMED" not in out
    assert "SAVING_IN_PROCESS -> SAVING_COMPLETE" in out
    assert "this write is not verified" in out  # the write is unverified: say so


def test_an_unconfirmed_save_does_not_exit_zero_or_claim_success() -> None:
    switch = RecordingSwitch(result(confirmed=False))
    code, out, _ = run(["save-config", "--yes"], switch)
    assert code == context.EXIT_VERIFY
    assert "NOT CONFIRMED" in out
    assert "ok:" not in out


def test_json_output_names_the_statuses() -> None:
    switch = RecordingSwitch(result(confirmed=False))
    code, out, _ = run(["--json", "save-config", "--yes"], switch)
    assert code == context.EXIT_VERIFY
    report = json.loads(out)
    assert report == {
        "model": "gsm7252ps",
        "status_before": "SAVING_COMPLETE",
        "statuses_after": ["SAVING_COMPLETE"],
        "in_process_seen": False,
        "confirmed": False,
        "write_verified": False,
    }


def test_a_failed_save_is_reported_as_an_error() -> None:
    switch = RecordingSwitch(
        WriteVerificationError("save FAILED", before=C, after=(SaveConfigStatus(4),))
    )
    code, out, err = run(["save-config", "--yes"], switch)
    assert code == context.EXIT_VERIFY
    assert "save FAILED" in err
    assert "CONFIRMED" not in out


@pytest.mark.parametrize("flag", ["--force"])
def test_force_is_passed_through(flag: str) -> None:
    switch = RecordingSwitch(result(confirmed=True))
    run(["save-config", "--yes", flag], switch)
    assert switch.calls == [("save_config", True)]

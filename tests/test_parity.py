"""The committed capability table the Go library checks itself against."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from netgear_switch.capabilities import OPERATIONS, backends_for
from netgear_switch.parity import matrix_json, matrix_rows
from netgear_switch.registry import MODELS

TABLE = Path(__file__).parent.parent / "parity" / "capabilities.json"


def test_committed_table_is_current() -> None:
    assert TABLE.read_text(encoding="utf-8") == matrix_json(), (
        "parity/capabilities.json is out of date; regenerate it with "
        "`python -m netgear_switch.parity > parity/capabilities.json`, and give "
        "the Go library the same change"
    )


def test_every_model_backend_and_operation_has_exactly_one_row() -> None:
    keys = [(r["model_key"], r["backend"], r["operation"]) for r in matrix_rows()]
    assert sorted(keys) == sorted(
        (model, backend.name.lower(), op.name)
        for model in MODELS
        for backend in backends_for(model)
        for op in OPERATIONS
    )


def test_a_reason_and_a_caveat_are_told_apart() -> None:
    """A reason is for a refusal; the one caveat is the GS728TPP's inferred unit."""
    rows = matrix_rows()
    for r in rows:
        assert r["reason_nonempty"] is (r["support"] != "supported"), r
    assert [
        (r["model_key"], r["backend"], r["operation"], r["support"])
        for r in rows
        if r["caveat_nonempty"]
    ] == [("gs728tpp", "snmp", "get_poe_budget", "supported")]


def test_running_the_module_prints_the_table() -> None:
    out = subprocess.run(
        [sys.executable, "-W", "error", "-m", "netgear_switch.parity"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout == matrix_json()

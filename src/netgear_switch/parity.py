"""Export the capability matrix for a cross-check against the Go library.

``go-netgear-switch-library`` compares its own matrix with this one row by row.
The table is committed as ``parity/capabilities.json``, so the comparison needs
no Python environment, and ``tests/test_parity.py`` fails when it is out of date.

.. code-block:: sh

   python -m netgear_switch.parity > parity/capabilities.json

Reason *text* is left out on purpose: the two libraries word their refusals
differently. A row records only whether there is a reason (why an operation is not
supported) and whether there is a caveat (what to know about the answer of one that
is).
"""

from __future__ import annotations

import json
import sys
from typing import TypedDict

from .capabilities import matrix

__all__ = ["MatrixRow", "matrix_json", "matrix_rows"]


class MatrixRow(TypedDict):
    """One (model, backend, operation) verdict, in the form the Go test reads."""

    model_key: str
    backend: str
    operation: str
    support: str
    reason_nonempty: bool
    caveat_nonempty: bool


def matrix_rows() -> list[MatrixRow]:
    """Every verdict of :func:`netgear_switch.capabilities.matrix`, sorted."""
    rows = [
        MatrixRow(
            model_key=c.model_key,
            backend=c.backend.name.lower(),
            operation=c.operation.name,
            support=c.support.value,
            reason_nonempty=bool(c.reason),
            caveat_nonempty=bool(c.caveat),
        )
        for c in matrix()
    ]
    rows.sort(key=lambda r: (r["model_key"], r["backend"], r["operation"]))
    return rows


def matrix_json() -> str:
    """:func:`matrix_rows` as the exact text of ``parity/capabilities.json``."""
    return json.dumps(matrix_rows(), indent=2) + "\n"


if __name__ == "__main__":
    sys.stdout.write(matrix_json())

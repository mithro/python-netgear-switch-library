"""The PoE power budget: which backends can read it, and what every backend checks.

One place, so that the facades, the readers and ``capabilities`` give the same answer
about what is missing, and the CLI and the web pages read power the same way.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import TYPE_CHECKING

from .errors import UnsupportedCapabilityError
from .models import PoEBudget, PoESupplyStatus
from .registry import Backend

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .errors import NetgearSwitchError
    from .registry import SwitchModel

#: model -> the web page to capture, for a model whose budget page is not captured.
_HTTP_PAGE = {
    "m4300-16x": (
        "its PoE configuration page (poeConfiguration.html on the GSM7252PS and "
        "S3300; not confirmed here)"
    ),
    "gs728tpp": (
        "the page beside PoE Port Configuration, and the wcd query it makes "
        "(name not known)"
    ),
    "gs305ep": "a real getPoePortStatus.cgi and the pages beside it",
}


def _missing_capture(model: SwitchModel, needed: str) -> str:
    return (
        f"model {model.key!r}: no capture shows the PoE power budget on this "
        f"backend (UNVERIFIED-pending-capture); needed: {needed}"
    )


def _nsdp_gap(model: SwitchModel) -> str:
    return _missing_capture(
        model,
        "an NSDP tag sweep of this model (no known tag carries it, and the one "
        "sweep made was of a GS110EMX, which has no PoE)",
    )


def poe_budget_gap(model: SwitchModel, backend: Backend) -> str | None:
    """Why ``backend`` cannot read the budget of this PoE switch yet, or ``None``.

    Each answer is a missing capture or measurement, not a limit of the switch.
    """
    from .protocols.cli.commands import cli_spec
    from .protocols.http.endpoints import http_spec

    if backend is Backend.SNMP:
        if model.snmp_poe_budget is None:
            return (
                f"model {model.key!r}: the unit of pethMainPseTable is not measured "
                "(UNVERIFIED-pending-capture); the MIB says watts, but switches differ"
            )
    elif backend is Backend.NSDP:
        return _nsdp_gap(model)
    elif backend is Backend.HTTP:
        if http_spec(model).poe_budget_path is None:
            needed = _HTTP_PAGE.get(model.key, "its PoE configuration page")
            return _missing_capture(model, needed)
    elif cli_spec(model).poe_budget_cmd is None:
        return _missing_capture(model, "the output of 'show poe'")
    return None


def poe_budget_caveat(model: SwitchModel, backend: Backend) -> str:
    """What a caller must know about a budget that ``backend`` does read, or ``""``."""
    rules = model.snmp_poe_budget
    if backend is Backend.SNMP and rules is not None and not rules.unit_confirmed:
        return (
            f"model {model.key!r} gives bare numbers, and that they are watts is "
            "inferred, not measured: power_unit_confirmed is False"
        )
    return ""


def _no_poe(model: SwitchModel) -> UnsupportedCapabilityError:
    return UnsupportedCapabilityError(f"model {model.key!r} has no PoE (no PSE ports)")


def nsdp_poe_budget_refusal(model: SwitchModel) -> UnsupportedCapabilityError:
    """The error of the NSDP readers, which have no way to read the budget."""
    if model.poe_port_count == 0:
        return _no_poe(model)
    return UnsupportedCapabilityError(_nsdp_gap(model))


def require_poe_budget(model: SwitchModel, backend: Backend) -> None:
    """Raise unless ``backend`` can read this model's PoE power budget."""
    if model.poe_port_count == 0:
        raise _no_poe(model)
    gap = poe_budget_gap(model, backend)
    if gap is not None:
        raise UnsupportedCapabilityError(gap)


def checked_budget(
    budget: PoEBudget, where: str, error: type[NetgearSwitchError]
) -> PoEBudget:
    """``budget``, or ``error`` for a number that no switch can mean."""
    for name, power in (
        ("nominal power", budget.nominal_mw),
        ("consumption", budget.consumed_mw),
    ):
        if power is not None and power < 0:
            raise error(f"{where}: group {budget.group} has a negative {name}")
    # 1 to 99 is the range RFC 3621 gives, and the web pages of the GSM7252PS and
    # S3300 accept.
    percent = budget.threshold_percent
    if percent is not None and not 1 <= percent <= 99:
        raise error(
            f"{where}: group {budget.group} has a usage threshold of {percent}, "
            "outside 1 to 99 percent"
        )
    return budget


#: The unit words of ``show poe`` and poeConfiguration.html. The GSM7252PS uses two in
#: one answer.
_MILLIWATTS = {"mW": 1, "W": 1000, "Watt": 1000, "Watts": 1000}


def budget_from_words(
    group: str,
    fields: Mapping[str, str],
    *,
    status: str,
    consumed: str,
    threshold: str,
    where: str,
    error: type[NetgearSwitchError],
) -> PoEBudget:
    """One group's budget from the label and value pairs of the CLI or a web page.

    ``status``, ``consumed`` and ``threshold`` are the labels that differ between the
    two. A power is a number and its unit, such as ``"384 W"``. A label that is not
    there, or a value that is not understood, raises.

    A switch that runs from another source than its main supply raises too: every
    capture says ``Main AC``, so which total then counts is not known.
    """

    def need(label: str) -> str:
        if label not in fields:
            raise error(f"{where}: no {label!r}; found {sorted(fields)}")
        return fields[label]

    def whole(label: str, text: str) -> int:
        if not re.fullmatch(r"-?[0-9]+", text):
            raise error(f"{where}: {label!r} is {text!r}, not a whole number")
        return int(text)

    def power(label: str) -> int:
        text = need(label)
        parts = re.fullmatch(r"(-?[0-9]+(?:\.[0-9]+)?) (\S+)", text)
        if parts is None or parts[2] not in _MILLIWATTS:
            raise error(
                f"{where}: {label!r} is {text!r}, not a power in one of "
                f"{', '.join(_MILLIWATTS)}"
            )
        return round(Decimal(parts[1]) * _MILLIWATTS[parts[2]])

    source = need("Power Source")
    if source != "Main AC":
        raise error(
            f"{where}: the power source is {source!r}; only 'Main AC' is captured"
        )
    word = need(status)
    try:
        oper_status = PoESupplyStatus(word.lower())
    except ValueError:
        raise error(f"{where}: {status!r} is {word!r}, not a known status") from None
    budget = PoEBudget(
        group=whole("Unit", group),
        nominal_mw=power("Total Power (Main AC)"),
        consumed_mw=power(consumed),
        oper_status=oper_status,
        threshold_percent=whole(threshold, need(threshold)),
    )
    return checked_budget(budget, where, error)

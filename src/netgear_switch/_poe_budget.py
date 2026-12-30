"""Which backends can read the PoE power budget, and what is missing for the rest.

One place, because the facades, the readers and ``capabilities`` must all give the
same answer.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .errors import UnsupportedCapabilityError
from .registry import Backend

if TYPE_CHECKING:
    from .registry import SwitchModel

#: model -> the web page to capture. Only its file name is known, and only from the
#: navigation list in the scripts of the two gsm72xx PoE port pages
#: (tests/fixtures/http/gsm72*_xe_poeInterfaceConfiguration.js).
_HTTP_PAGE = {
    "gsm7252ps": "poeConfiguration.html, which its PoE port page links to",
    "gsm7228ps": "poeConfiguration.html, which its PoE port page links to",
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


def _missing_capture(model: SwitchModel, backend: Backend) -> str:
    if backend is Backend.HTTP:
        needed = _HTTP_PAGE.get(model.key, "its PoE configuration page")
    elif backend is Backend.NSDP:
        needed = (
            "an NSDP tag sweep of this model (no known tag carries it, and the one "
            "sweep made was of a GS110EMX, which has no PoE)"
        )
    else:
        needed = "the output of 'show poe'"
    return (
        f"model {model.key!r}: no capture shows the PoE power budget on this "
        f"backend (UNVERIFIED-pending-capture); needed: {needed}"
    )


def poe_budget_gap(model: SwitchModel, backend: Backend) -> str | None:
    """Why ``backend`` cannot read the budget of this PoE switch yet, or ``None``.

    Each answer is a missing capture or measurement, not a limit of the switch.
    """
    if backend is not Backend.SNMP:
        return _missing_capture(model, backend)
    if model.snmp_poe_budget_unit_mw is None:
        return (
            f"model {model.key!r}: the unit of pethMainPseTable is not measured "
            "(UNVERIFIED-pending-capture); the MIB says watts, but switches differ"
        )
    return None


def _no_poe(model: SwitchModel) -> UnsupportedCapabilityError:
    return UnsupportedCapabilityError(f"model {model.key!r} has no PoE (no PSE ports)")


def poe_budget_refusal(
    model: SwitchModel, backend: Backend
) -> UnsupportedCapabilityError:
    """The error of a reader that has no way to read the budget: every one but
    SNMP's. The CLI's three transports share one answer."""
    if model.poe_port_count == 0:
        return _no_poe(model)
    return UnsupportedCapabilityError(_missing_capture(model, backend))


def require_poe_budget(model: SwitchModel, backend: Backend) -> None:
    """Raise unless ``backend`` can read this model's PoE power budget."""
    if model.poe_port_count == 0:
        raise _no_poe(model)
    gap = poe_budget_gap(model, backend)
    if gap is not None:
        raise UnsupportedCapabilityError(gap)

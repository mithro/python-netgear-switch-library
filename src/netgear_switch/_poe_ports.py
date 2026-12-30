"""The check every backend makes on a PoE table it has read."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .errors import NetgearSwitchError
    from .models import PoEStatus
    from .registry import SwitchModel


def require_every_poe_port(
    model: SwitchModel,
    poe: list[PoEStatus],
    source: str,
    error: type[NetgearSwitchError],
) -> list[PoEStatus]:
    """Return ``poe``, or raise ``error`` unless it is ports 1 to ``poe_port_count``.

    A walk, a page or a CLI table that was cut short ends without an error, and
    what is left of it looks whole.
    """
    expected = set(range(1, model.poe_port_count + 1))
    ports = {p.port for p in poe}
    if ports != expected:
        raise error(
            f"model {model.key!r} has PoE ports 1-{model.poe_port_count}, but "
            f"{source} answered {len(ports)}: missing {sorted(expected - ports)}, "
            f"unexpected {sorted(ports - expected)}"
        )
    return poe

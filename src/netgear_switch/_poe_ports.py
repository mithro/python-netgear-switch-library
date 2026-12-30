"""The check every backend makes on a PoE table it has read."""

from __future__ import annotations

from collections import Counter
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
    what is left of it looks whole. A port that occurs twice raises too: the ports
    of a stack's units have the same numbers, so one unit could hide a gap in another.
    """
    expected = set(range(1, model.poe_port_count + 1))
    counts = Counter(p.port for p in poe)
    twice = sorted(port for port, count in counts.items() if count > 1)
    if twice:
        raise error(
            f"model {model.key!r}: {source} answered PoE ports {twice} more than once"
        )
    ports = set(counts)
    if ports != expected:
        raise error(
            f"model {model.key!r} has PoE ports 1-{model.poe_port_count}, but "
            f"{source} answered {len(ports)}: missing {sorted(expected - ports)}, "
            f"unexpected {sorted(ports - expected)}"
        )
    return poe

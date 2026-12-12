"""The two measured event-log tables the virtual switch serves.

Each table is the FULL 256-row vendor event table of a real switch, read over
SNMP on 12 December 2026 (``<vendor base>.1.1.2.4.1``), in TABLE-INDEX order:
row ``i`` is index ``i``, NOT the ``i``-th oldest event. The switch writes the
indices round and round, so the newest event sits at ``(total - 1) % 256``;
the readers must find the order, and the mock must not have done it for them.

Nothing here is computed. The totals, uptimes and ``unviewed`` counts are the
values the switches reported with those tables. The messages hold no address of
any kind.
"""

from __future__ import annotations

from typing import NamedTuple


class MeasuredEventLog(NamedTuple):
    """One switch's table as captured, with the scalars read beside it."""

    #: Events logged since the switch started (``.1.0``).
    total: int
    #: Events since the log was last viewed on the switch (``.3.0``).
    unviewed: int
    #: ``sysUpTime`` in 1/100 s, read first in the same capture.
    up_time_ticks: int
    #: ``(time text, message)`` per table index, 0..255.
    rows: tuple[tuple[str, str], ...]


#: GSM7252PS (vendor base 4526.10), a switch with no clock set. Its times
#: count from 1 January 1970 at its start.
GSM7252PS_EVENT_LOG = MeasuredEventLog(
    total=12137,
    unviewed=8320,
    up_time_ticks=1228317500,
    rows=(
        ("MAY 23 03:47:16 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:47:22 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:47:37 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:47:46 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:47:47 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:47:51 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:47:58 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:48:08 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:48:11 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:48:16 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:48:23 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:48:33 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:48:33 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:48:38 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:48:45 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:48:54 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:48:57 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:49:06 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:49:19 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:49:24 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:49:28 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:49:30 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:49:38 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:49:40 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:50:02 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:50:03 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:50:06 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:50:08 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:50:15 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:50:15 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:50:25 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:50:25 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:50:48 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:50:49 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:50:53 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:50:53 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:51:01 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:51:04 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:51:11 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:51:14 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:51:33 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:51:39 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:51:42 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:51:44 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:51:52 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:52:02 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:52:07 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:52:17 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:52:28 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:52:33 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:52:40 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:52:42 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:52:50 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:52:52 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:53:13 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:53:16 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:53:21 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:53:23 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:53:29 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:53:38 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:53:47 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:53:57 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:54:05 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:54:10 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:54:17 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:54:22 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:54:26 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:54:27 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:54:35 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:54:47 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:54:53 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:54:58 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:55:06 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:55:10 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:55:15 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:55:19 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:55:41 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:55:43 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:55:45 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:55:52 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:55:54 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:56:04 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:56:15 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:56:25 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:56:31 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:56:35 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:56:44 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:56:50 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:56:54 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:56:56 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:56:59 1970", "PoE: 1/0/12    power down"),
        ("MAY 23 03:57:00 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:57:11 1970", "PoE: 1/0/12    power up"),
        ("MAY 23 03:57:18 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:57:23 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:57:32 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:57:44 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:57:49 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:57:55 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:58:05 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:58:28 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:58:38 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:59:02 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:59:11 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:59:34 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:30:44 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:30:44 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:30:54 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:30:55 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:31:05 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:31:18 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:31:23 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:31:30 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:31:31 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:31:34 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:31:41 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:31:47 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:31:57 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:32:06 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:32:10 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:32:17 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:32:22 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:32:27 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:32:27 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:32:40 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:32:49 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:32:51 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:33:01 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:33:14 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:33:19 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:33:25 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:33:27 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:33:30 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:33:37 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:33:38 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:33:49 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:34:03 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:34:07 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:34:14 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:34:17 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:34:19 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:34:26 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:34:28 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:34:38 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:34:51 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:34:57 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:34:58 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:35:05 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:35:08 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:35:15 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:35:32 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:35:37 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:35:40 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:35:44 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:35:45 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:35:53 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:35:55 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:36:02 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:36:19 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:36:24 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:36:27 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:36:31 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:36:32 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:36:42 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:36:47 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:36:56 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:37:03 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:37:13 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:37:22 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:37:26 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:37:34 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:37:38 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:37:43 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:37:43 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:37:50 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:38:00 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:38:08 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:38:13 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:38:21 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:38:23 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:38:30 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:38:35 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:38:55 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:38:58 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:39:00 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:39:08 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:39:11 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:39:21 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:39:32 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:39:42 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:39:47 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:39:51 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:40:00 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:40:06 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:40:10 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:40:16 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:40:34 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:40:37 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:40:39 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:40:45 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:40:47 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:40:55 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:41:09 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:41:18 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:41:21 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:41:25 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:41:33 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:41:40 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:41:42 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:41:50 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:42:07 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:42:11 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:42:11 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:42:18 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:42:21 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:42:28 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:42:42 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:42:52 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:42:52 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:42:59 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:43:06 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:43:13 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:43:15 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:43:25 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:43:40 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:43:45 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:43:48 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:43:58 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:43:58 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:44:07 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:44:19 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:44:29 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:44:32 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:44:37 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:44:49 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:44:53 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:44:58 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:45:03 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:45:23 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:45:25 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:45:28 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:45:35 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:45:35 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:45:45 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:45:59 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:46:09 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:46:10 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:46:14 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:46:24 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:46:32 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:46:33 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:46:42 1970", "Link Up: 1/0/16"),
        ("MAY 23 03:46:58 1970", "Link Down: 1/0/12"),
        ("MAY 23 03:47:03 1970", "Link Up: 1/0/12"),
        ("MAY 23 03:47:06 1970", "Link Down: 1/0/16"),
        ("MAY 23 03:47:12 1970", "Link Down: 1/0/12"),
    ),
)

#: S3300-52X (vendor base 4526.11), a switch with a clock set; the time zone
#: of its text is not stated.
S3300_EVENT_LOG = MeasuredEventLog(
    total=3773,
    unviewed=2805,
    up_time_ticks=188646100,
    rows=(
        (
            "Dec 10 18:38:17 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:19 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:21 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:21 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:23 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:25 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:27 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:28 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:30 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:32 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:32 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:34 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:36 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:36 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:38 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:40 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:40 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:42 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:44 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:44 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:46 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:48 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:22 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:24 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:26 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:26 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:28 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:30 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:32 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:33 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:35 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:37 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:37 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:39 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:41 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:41 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:43 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:45 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:45 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:47 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:49 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:49 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:51 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:53 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:53 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:55 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:57 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:57 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:18:59 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:19:01 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:19:01 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:19:03 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:19:05 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:19:05 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:19:07 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 19:19:09 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:39 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:41 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:43 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:45 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:47 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:49 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:51 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:51 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:53 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:55 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:57 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:57:58 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:00 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:02 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:02 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:04 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:06 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:06 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:08 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:10 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:10 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:12 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:14 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:14 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:16 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:18 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:18 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:20 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:22 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:22 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:24 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:26 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:26 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:28 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 20:58:30 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:19 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:21 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:23 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:25 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:27 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:29 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:31 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:33 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:35 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:37 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:39 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:41 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:43 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:44 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:46 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:46 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:48 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:50 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:50 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:52 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:54 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:54 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:56 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:58 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:23:58 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:00 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:02 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:02 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:04 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:06 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:06 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:08 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 23:24:10 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:47 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:49 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:51 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:53 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:55 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:56 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:57 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:47:59 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:01 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:03 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:05 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:07 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:09 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:11 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:13 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:15 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:17 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:19 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:21 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:23 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:25 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:27 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:29 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:31 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:33 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:35 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 11 06:48:37 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        ("Dec 12 01:48:07 2026", "Link Down: 1/g30"),
        ("Dec 12 01:48:11 2026", "PoE: 1/g30     power down"),
        ("Dec 12 01:48:20 2026", "PoE: 1/g30     power up"),
        ("Dec 12 01:48:30 2026", "Link Up: 1/g30"),
        ("Dec 12 01:51:14 2026", "Link Down: 1/g42"),
        ("Dec 12 01:52:18 2026", "Link Up: 1/g42"),
        ("Dec 12 01:53:03 2026", "PoE: 1/g10     power down"),
        ("Dec 12 01:53:12 2026", "PoE: 1/g10     power up"),
        ("Dec 12 01:53:23 2026", "Link Up: 1/g10"),
        ("Dec 12 01:53:50 2026", "Link Down: 1/g10"),
        ("Dec 12 01:53:54 2026", "Link Up: 1/g10"),
        ("Dec 12 01:54:47 2026", "Link Down: 1/g42"),
        ("Dec 12 01:54:47 2026", "Link Up: 1/g42"),
        ("Dec 12 01:55:00 2026", "Link Down: 1/g30"),
        ("Dec 12 01:55:05 2026", "PoE: 1/g30     power down"),
        ("Dec 12 01:55:14 2026", "PoE: 1/g30     power up"),
        ("Dec 12 01:55:24 2026", "Link Up: 1/g30"),
        ("Dec 12 01:55:52 2026", "PoE: 1/g2      power down"),
        ("Dec 12 01:56:02 2026", "PoE: 1/g2      power up"),
        ("Dec 12 01:56:14 2026", "Link Up: 1/g2"),
        ("Dec 12 01:56:40 2026", "Link Down: 1/g2"),
        ("Dec 12 01:56:45 2026", "Link Up: 1/g2"),
        ("Dec 12 02:05:10 2026", "Link Down: 1/g38"),
        ("Dec 12 02:05:12 2026", "PoE: 1/g38     power down"),
        ("Dec 12 02:05:16 2026", "PoE: 1/g38     power up"),
        ("Dec 12 02:05:21 2026", "Link Up: 1/g38"),
        ("Dec 12 02:05:25 2026", "Link Up: 1/g37"),
        ("Dec 12 02:05:40 2026", "Link Down: 1/g37"),
        ("Dec 12 02:05:42 2026", "Link Down: 1/g38"),
        ("Dec 12 02:05:48 2026", "Link Up: 1/g38"),
        ("Dec 12 02:08:21 2026", "Link Down: 1/g42"),
        ("Dec 12 02:08:24 2026", "Link Up: 1/g42"),
        ("Dec 12 02:10:58 2026", "Link Down: 1/g42"),
        ("Dec 12 02:11:01 2026", "Link Up: 1/g42"),
        ("Dec 12 02:25:25 2026", "PoE: 1/g14     power down"),
        ("Dec 12 02:25:30 2026", "PoE: 1/g14     power up"),
        ("Dec 12 02:25:37 2026", "Link Up: 1/g14"),
        ("Dec 12 02:25:46 2026", "Link Down: 1/g14"),
        (
            "Dec 10 13:40:32 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:34 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:36 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:38 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:40 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:42 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:44 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:46 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:48 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:50 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:52 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:52 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:54 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:56 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:56 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:40:58 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:00 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:00 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:02 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:04 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:04 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:06 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:08 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:08 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:10 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:12 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:12 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:14 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 13:41:16 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:12 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:14 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:16 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:18 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:20 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:22 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:24 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:26 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:27 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:29 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:31 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:31 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:33 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:35 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:37 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:39 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:41 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:42 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:44 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:46 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:46 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:48 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:50 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:50 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:52 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:54 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:54 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:56 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 17:51:58 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:02 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:04 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:06 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:08 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:10 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:12 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:13 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:15 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
        (
            "Dec 10 18:38:17 2026",
            "Spanning Tree Topology Change Received: MSTID: 0 1/xg51   ",
        ),
    ),
)

GSM7252PS
=========

.. ngsw-model-photo:: gsm7252ps

.. ngsw-model-diagram:: gsm7252ps

A Fully Managed stackable switch: 52 ports, 48 of them PoE. It has the widest
verified backend coverage in this fleet — SNMP, the XE FASTPATH web UI and the
CLI all cross-verified against each other — and the equivalence tests lean on it
hardest.

At a glance
-----------

.. ngsw-model-facts:: gsm7252ps

Live-verified at 10.1.5.22. Its seed,
:py:func:`~netgear_switch.virtual.seed.seed_gsm7252ps`, is the most exhaustively
documented in the project: every read operation has at least one non-empty,
non-vacuous example, so the parsers are exercised against real data rather than
empty tables.

What works, over which protocol
-------------------------------

.. ngsw-model-support:: gsm7252ps

Measured behaviour
------------------

**Q-BRIDGE really is writable here** — and that is verified, not assumed. A walk
of the vendor switchport table ``1.3.6.1.4.1.4526.10.1.2.8.37`` returns **zero
rows** on this switch, versus 1520 on the M4300-24X, so the standard
read-modify-write dialect is not merely the one that happened to work first: it
is the only membership mechanism this agent publishes.

**A single combined PDU applies correctly.** Unlike the S3300, this firmware
honours egress and untagged varbinds travelling together, so this model keeps
the atomic write rather than the split-PDU workaround.

**Its VLAN PortList is 79 bytes wide** — a property of the device, not derivable
from its 52 ports. The mock seeds that measured width instead of computing it,
which is what makes the wire-conformance test meaningful.

**"It refuses PoE writes over HTTP" was our bug, not the firmware's.** The web
form needs a list-navigation field (``v_1_1_1``) that the writer was not
sending; with it, PoE writes apply cleanly. See :doc:`../protocols/http`.

**VLANs can be created and deleted over HTTP.** Run on 2026-12-30 on 10.1.5.23
(firmware 10.0.0.53): VLAN 4001 was created and deleted twice, and SNMP showed no
change to any other VLAN, to the PVIDs, or to the ports' admin state, descriptions
and PoE admin state. With 102 VLANs one write took 8 to 18 seconds. The page's own Reset Configuration control erases every VLAN, so the
writer never sends that field.

Four things have not been measured: how the switch reports a refusal, what it does
with a blank name, deleting a VLAN that has member ports, and a delete while
someone else changes the VLAN table. That last one could remove the wrong VLAN; the
library then raises an error, but cannot bring the VLAN back.

**A port's PVID can be set over HTTP.** Run on 2026-12-30 on 10.1.5.23 (firmware
10.0.0.53), with the sync and the async writer: port 1/0/45, link-down, went from PVID
1 to 4001 and back. SNMP showed no change to any other port's PVID, to the VLANs, or to
the ports' admin state, descriptions and PoE admin state. One write took 9 to 12
seconds. On a port in a LAG, which was not tried, the write may succeed and have no
effect: the page then shows a Current PVID of 0, and only the Configured PVID is
checked. How the switch reports a refusal, and whether the web login or the write saves
the configuration, are not known.

Protocols
---------

* :doc:`../protocols/snmp` — vendor subtree ``4526.10``, the default backend.
* :doc:`../protocols/http` — the ``XE_FASTPATH`` dialect, ``CHEETAH_FORM``
  login.
* :doc:`../protocols/cli` — SSH or telnet, and SCP certificate deployment.

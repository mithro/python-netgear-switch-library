GS110EMX
========

.. ngsw-model-photo:: gs110emx

.. ngsw-model-diagram:: gs110emx

A Plus switch: 10 ports, multi-gigabit uplinks, no PoE. Like every Plus model it
has **no SNMP agent**, so NSDP and its web UI are the only ways in.

At a glance
-----------

.. ngsw-model-facts:: gs110emx

Live-verified on units at 10.1.5.25–.27, firmware 1.0.2.8. Seed:
:py:func:`~netgear_switch.virtual.seed.seed_gs110emx`.

What works, over which protocol
-------------------------------

.. ngsw-model-support:: gs110emx

Measured behaviour
------------------

**No MAC table, LLDP or sensors — on either interface.** Established
independently on both: an exhaustive sweep of the NSDP tag space against a live
unit *and* the web UI's page set, rather than measuring one and extrapolating to
the other. The refusal messages name the sweep as their evidence.

**NSDP v2 write authentication was cracked on this switch.** It advertises
``0x10`` for tag ``0x0014``, meaning the salted challenge-response: read a
rotating 4-byte salt from ``0x0017``, then write an 8-byte XOR fold of the
password, the salt and the switch's own MAC in tag ``0x001A`` — **first** in the
packet, before the configuration TLVs, or it is rejected.
:doc:`../protocols/nsdp` records the full investigation, including the
transforms that were tried and refused.

**Every 10G link used to report as down.** The ``PORT_STATUS`` speed byte value
``0x06`` means 10 Gbit/s; treating unknown values as "down" was a real defect,
found by the tag sweep and since fixed.

**Its web UI uses the Gambit session scheme**, and unlike NSDP it *does* expose
port administrative enable — which is why
:py:meth:`~netgear_switch.sync_api.SyncSwitch.set_port_enabled` works over HTTP but not
NSDP on this model.

**Creating and deleting VLANs over HTTP is written but untested on hardware.** The
page that does it, ``Cf8021q.html``, also holds a radio button that turns 802.1Q
VLANs on or off, and its own warning says that changing it either way "will erase
all current VLAN settings". The browser sends that button's value with every form.
So the writer sends it only as ``Enable``, and only when the page already shows
``Enable``. Until a live run proves the write, the library refuses it; use NSDP.
Three things to know:

* The page has no field for a name, so a name given to
  :py:meth:`~netgear_switch.sync_api.SyncSwitch.create_vlan` is ignored, as it is
  over NSDP.
* Creating a VLAN that already exists raises over HTTP. Over NSDP it does nothing.
* A VLAN that is still a port's PVID is not deleted. Change the PVID first.

See :doc:`support`.

**NSDP and the web UI disagree about one port.** Read on 2026-10-14 from the unit
at 10.1.5.25 (firmware 1.0.2.8), each backend on its own:

* NSDP reports port 6 as *tagged* in VLAN 4.
* The web UI's VLAN Membership page shows port 6 as *untagged* in VLAN 4.
* Both report PVID 4 for port 6, and both give the same membership for VLAN 1.

Which answer is right is not known, because the raw NSDP record was not captured.
`issue #20 <https://github.com/mithro/python-netgear-switch-library/issues/20>`__
tracks it. The seed
:py:func:`~netgear_switch.virtual.seed.seed_gs110emx_fw1028` holds the NSDP
answer, so its web page differs from the real one for that port.

Protocols
---------

* :doc:`../protocols/nsdp` — the default backend.
* :doc:`../protocols/http` — the ``GAMBIT`` scheme, ``GS110EMX`` page dialect.

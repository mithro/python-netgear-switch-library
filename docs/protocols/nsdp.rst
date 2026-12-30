NSDP
====

The **Netgear Switch Discovery Protocol**: a UDP, TLV-based management protocol,
and one of only two ways to manage a Plus switch. The vendor documents none of
it; everything here was established by capture and by measurement against live
hardware.

Switches that speak it
----------------------

.. ngsw-backend-models:: NSDP

What it can do, per switch
--------------------------

.. ngsw-backend-operations:: NSDP

The wire format
---------------

A 32-byte header — signature ``NSDP``, version, operation, error status, the
blamed TLV tag, the client and device MACs, a sequence number — followed by
type-length-value entries and the end marker ``ff ff 00 00``. The library sends
from UDP port **63321** to port **63322**.

.. code-block:: text

   +--------------------------------+
   | "NSDP" header (32 bytes)       |
   |   version / operation / error  |
   |   blamed tag / client MAC      |
   |   device MAC / sequence number |
   +--------------------------------+
   | TLV: tag(2) len(2) value(len)  |
   | TLV: ...                       |
   | ff ff 00 00                    |
   +--------------------------------+

Because it is broadcast-based, **the sending interface matters** on a
multi-homed host. Pass ``nsdp_interface=`` to the facade, ``nsdp.interface`` in
the inventory, or ``--nsdp-interface`` on the command line.

.. note::

   The error status names the TLV that caused it: header bytes 4–5 carry the
   *blamed tag*. That is the single most useful field when a write is rejected,
   and the library surfaces it.

Which reply is taken, and sharing the port
------------------------------------------

A reply is taken only if it comes from the switch's own IP address, carries the
request's sequence number and is the response to that operation. Anything else is
ignored until the timeout, and the timeout error then says what arrived. The
evidence for each check, and what is assumed, is in
`netgear_switch.protocols.nsdp.match`.

Every request leaves from port 63321, so only one can be under way at a time:

* **In one process**, threads and event loops take turns. Reading many
  switches at once is safe but not faster, and each one that does not answer
  holds the others up for its timeout (2 seconds).
* **In several processes**, the port is bound for one exchange at a time. A
  process that cannot get it within 10 seconds raises
  :py:obj:`~netgear_switch.protocols.nsdp.client.NsdpError`, "in use by another
  program", having sent nothing. Another NSDP tool that keeps the port open has to
  be closed first.
* **A synchronous client called from a coroutine** raises if a task of the same
  event loop has the port, because neither could then finish.
* **If the event loop of the exchange that has the port is blocked**, those waiting
  raise once it is past its time limit (17 seconds, or 29 for a v2 write), having
  sent nothing. A long queue is not cut short.

Writes with v2 authentication (below) to the same switch take turns in one process
too, because each read of the salt makes the one before it useless. A write from
another program at the same moment can still get yours refused; the error names
that beside a bad password, and the write is not repeated.

The checks on a reply were measured on three GS110EMX. For the GS105PE they rest on
its original firmware run in a simulator, and for the GS305EP on what other NSDP
clients require; neither was measured on hardware.

The library queries switches it knows the address of. It has no broadcast
discovery, so no request here expects more than one answer.

What NSDP can and cannot do
---------------------------

Reads: port status, per-port statistics, VLANs, PVIDs, and the management IP.
Writes: PVID, VLAN membership, VLAN create and delete, and the management IP.

It has **no** MAC/FDB table, LLDP, sensor or PoE capability — not an assumption,
but the finding of an exhaustive sweep of the tag space against a live GS110EMX.
The refusal messages the library raises say so, and they name that sweep as
their evidence.

Port administrative enable is also refused, as unproven rather than absent: no
tag has been shown to do it.

:py:obj:`~netgear_switch.sync_api.SyncSwitch.nsdp_device` returns the complete raw device record — firmware,
serial number, DHCP mode, VLAN engine, QoS engine, port mirroring, IGMP
snooping, broadcast filtering, loop detection — including fields no other
backend exposes, and with per-port values left unconverted.

Write authentication
--------------------

Tag ``0x0014`` (``AUTH_V2_ENCPASS``) advertises which of the two schemes a
switch wants: ``1`` means v1, ``0x10`` means v2.

**v1** (older firmware)
    The admin password travels in a ``PASSWORD`` TLV (``0x000A``) "encrypted" by
    a repeating XOR against the 19-byte key ``NtgrSmartSwitchRock``. XOR is its
    own inverse, so one function both encodes and decodes.

**v2** (newer firmware, including GS110EMX 1.0.2.8)
    A challenge-response. The client reads a fresh 4-byte salt from tag
    ``0x0017`` — which rotates on *every* read — then writes an 8-byte token in
    tag ``0x001A`` alongside the configuration change. The token is not a hash:
    it is an 8-byte XOR fold of the 20-byte password, the 4-byte salt and the
    switch's own 6-byte MAC, taken from the salt read's response header. Each
    output byte XORs three password bytes — the weakness documented as
    CVE-2020-35221.

.. warning::

   **The token TLV must come first**, before the configuration TLVs. Sending it
   last is rejected. This cost real debugging time and is pinned by a test.

Two facts about v2, both easy to get wrong by assumption:

* The token is **not** ``md5(merge(password, salt))``. That transform *is* what
  the switch's web UI uses — confirmed by a successful HTTP login — but the two
  authentication paths do not share it. Every md5 variant was tried live against
  a real unit and rejected with error 13.
* Tag ``0x001A`` is write-only: reading it returns error 3.

Cross-checked against other implementations
-------------------------------------------

The v2 fold reproduces ``go-nsdp``'s own test vector byte for byte, and two
independent third-party tools decoded the mock's packets. ProSafeLinux decodes
the GS110EMX and GS105PE mocks completely, with every value matching the seed
(the third NSDP model, the GS305EP, is seeded from invention rather than a
capture, so decoding it would prove nothing); the C
implementation ``ngadmin`` validated the header and surfaced a real four-byte
sequence-number bug, since fixed.

That is the point of an independent cross-check: a mock validated only by the
client that talks to it proves nothing.

Gotchas
-------

**No answer from another network.** On 2026-12-30 three GS110EMX answered a host on
their own network, but NSDP sent from a desktop through a VPN got no answer. Run the library on the switch's own network.

**Every 10G link reports as down.** In ``PORT_STATUS``, the speed byte value
``0x06`` means 10 Gbit/s; treating unknown values as "down" made every 10G link
on the GS110EMX read that way — a real defect the tag sweep found.

**The same TLV is not the same length on every firmware.** ``PORT_MIRRORING``
varies between firmware versions; parsers must not assume a fixed size.

**A device reply without a model is refused.** A ``get_device`` response missing
its ``MODEL`` TLV is not a valid identification, and the parser says so rather
than inventing one.

API
---

* `netgear_switch.nsdp_read` — :py:obj:`~netgear_switch.nsdp_read.NsdpReader`, :py:obj:`~netgear_switch.nsdp_read.AsyncNsdpReader`.
* `netgear_switch.nsdp_write` — :py:obj:`~netgear_switch.nsdp_write.NsdpWriter`, :py:obj:`~netgear_switch.nsdp_write.AsyncNsdpWriter`.
* `netgear_switch.protocols.nsdp.protocol` — header, tags and error codes.
* `netgear_switch.protocols.nsdp.match` — which datagram answers a request.
* `netgear_switch.protocols.nsdp.auth` — v1 XOR and the v2 fold, with the full
  investigation record in the module docstring.
* `netgear_switch.protocols.nsdp.types` — :py:obj:`~netgear_switch.protocols.nsdp.types.NsdpDevice` and its components.

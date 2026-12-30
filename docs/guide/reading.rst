Reading a switch
================

Every read below is available on :py:obj:`~netgear_switch.sync_api.SyncSwitch` and :py:obj:`~netgear_switch.aio_api.AsyncSwitch` alike, and each
takes an optional ``backend=``. They return frozen dataclasses from
`netgear_switch.models`, identical whichever protocol produced them.

The operations
--------------

.. list-table::
   :header-rows: 1
   :widths: 22 26 52

   * - Method
     - Returns
     - Notes
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_ports`
     - ``list[PortStatus]``
     - Port number, ``ifName``, admin state, link state, speed in Mbit/s, and
       the operator-set description (``ifAlias``) where the backend can read
       one. ``speed_config`` carries the port's **configured** speed/duplex,
       which is a different question from the negotiated ``speed_mbps`` —
       see :ref:`speed-vs-negotiated`. The CLI and the GoAhead web UI both
       report it; SNMP and NSDP leave it ``None``, because ``ifSpeed`` and
       NSDP's port record are both the negotiated rate.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_stats`
     - ``list[PortStats]``
     - RX/TX bytes, packets and errors. Any counter a backend cannot read is
       ``None``, never zero.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_vlans`
     - ``list[VLANInfo]``
     - VLAN id, name, and three port sets: ``member_ports``, ``tagged_ports``,
       ``untagged_ports``.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_pvids`
     - ``list[tuple[int, int]]``
     - ``(port, vlan)`` pairs.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_lldp`
     - ``list[LLDPNeighbor]``
     - Local port plus the neighbour's system name, chassis id, port id and
       port description.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_macs`
     - ``list[MacEntry]``
     - The forwarding table: MAC, port, VLAN.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_poe`
     - ``list[PoEStatus]``
     - Admin state, detection state (:py:obj:`~netgear_switch.models.PoEDetect`), delivered milliwatts, and
       the port's configuration. See `PoE configuration`_.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_poe_budget`
     - ``list[PoEBudget]``
     - How much PoE power the switch can supply and is supplying. See
       `PoE power budget`_.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_sensors`
     - ``list[Sensor]``
     - Fan, PSU and temperature readings with their units.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_mgmt_ip`
     - :py:obj:`~netgear_switch.models.MgmtIpConfig`
     - Address, netmask, gateway, DHCP-or-static mode, and the switch's base
       MAC.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_hostname`
     - ``str``
     - The switch's configured host name.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_users`
     - ``list[SwitchUser]``
     - Local login accounts. ``access_mode`` is the switch's own wording for
       the account, kept verbatim because it differs by *face*, not just by
       firmware: asked over the CLI the same admin account reads
       ``Privilege-15`` on one image and ``Read/Write`` on another, while both
       switches' web UIs call it ``Super User``. The normalised ``privileged``
       flag beside it agrees across all three.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_services`
     - ``list[ServiceStatus]``
     - Whether http, https, telnet and ssh are enabled, and on which port
       where the firmware reports one.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_syslog`
     - :py:obj:`~netgear_switch.models.SyslogConfig`
     - Whether remote logging is on, the local source port, and the configured
       collectors.
   * - :py:obj:`~netgear_switch.sync_api.SyncSwitch.get_event_log`
     - :py:obj:`~netgear_switch.models.EventLog`
     - The switch's own log of its last 256 events (link up/down, PoE power,
       spanning tree), **newest first**, with the total since it started.
       Not ``get_syslog``, which says only where the switch *sends* its log.
       SNMP only, and only for the GSM7252PS and S3300, the two models a
       capture proves; a read takes about 5 s. Each
       :py:obj:`~netgear_switch.models.Event` keeps the switch's time text as
       it stands and gives ``age_seconds`` only for a switch with no clock set
       (see below).

Not every model serves every one of these on every backend.
:doc:`../models/support` has the complete grid, and
`netgear_switch.capabilities.support` answers the question in code.

The event log
-------------

The switch keeps its last 256 events in a ring. The table's index is *not* the
order of the events: the switch writes index 0, 1, 2 ... 255 and then starts
again at 0, so the newest event is at ``(total - 1) % 256``. Both captured
switches (12 December 2026) agree: the GSM7252PS, with 12137 events logged, has
its newest row at index 104, and the S3300, with 3773, at index 188; reading
forward from the next index round to that one the times never go back.
``get_event_log`` walks the indices down from the newest, wrapping, so the list
is newest first, and events of the same second come newest first too, which is
the reverse of the table's order.

``Event.time_text`` is the switch's own text, never converted. What it means
depends on the switch:

* **No clock set** (the GSM7252PS in the capture). The switch counts from
  1 January 1970 at its start, so ``MAY 23 03:47:16 1970`` is 142 days 3:47:16
  after the start. For these ``age_seconds`` is the uptime minus that count
  (see below for long uptimes).
* **Clock set** (the S3300 in the capture, ``Dec 12 02:25:46 2026``). The text
  is a wall-clock time in a zone the switch does not state, and the switch
  publishes no clock to compare it with, so ``age_seconds`` is ``None``. The
  capture cannot say whether its text is UTC or local time: its newest event
  is 1 h 07 m before the read if the text is UTC and 11 h 37 m before it if the
  text is local.

``Event.message`` is also the firmware's own: padding is kept
(``"PoE: 1/g14     power down"``). A message names a port by its interface
name, which differs between models (``1/0/12`` on a GSM7252PS, ``1/g14`` and
``1/xg51`` on an S3300); the CLI and MCP ``port`` option takes a port *number*
and looks the name up on the switch, then matches it as a whole word, so
``1/0/1`` does not match ``1/0/12``.

A read takes about 5 s, and 9 to 20 s with ``port``, whose name has to be looked
up first (a GSM7252PS and an S3300, 12 December 2026). A busy switch logs events
meanwhile. The
total is read before the walk (T0) and after it (T1). New events overwrite
exactly the rows ``(T0 .. T1-1) % 256`` and no others, so every other row held
still and its time and message belong together. The result is the events
numbered below T0 that were not overwritten (``256 - (T1 - T0)`` of them once
the ring is full), newest first, and ``total`` is T0. It raises only when
nothing trustworthy is left: ``T1 - T0 >= 256``, or ``T1 < T0`` (the switch
restarted or its log was cleared), or ``sysUpTime`` is lower at the end than at
the start although the total did not go down (a restart between the walks),
unless the read began within 10 minutes of the 497-day wrap, when that is just
the wrap. What stays possible: a restart of a switch that had been up for less
time than the read took, or one within 10 minutes of a wrap, can go unseen.

``age_seconds`` is relative to the ``sysUpTime`` read just before the walk. A
switch with no clock stamps 1970 plus its uptime, so after 365 days the stamps
say 1971: any stamp of a year before 2000 counts from the switch's start, and
from 2000 on a clock is set and the age is ``None``. ``sysUpTime`` wraps every
497 days (2\ :sup:`32` hundredths of a second) and the GSM7252PS has no counter
that does not wrap, so the uptime is taken as ``sysUpTime + k * 497 days`` with
the smallest ``k`` that is not before the newest such stamp. The log's clock and
``sysUpTime`` may differ a little: a stamp up to 60 s ahead gives age 0, and a
stamp further ahead counts as a wrap. An age that cannot be worked out is
``None``, never an error.

One case cannot be seen: when the switch has logged nothing since the last wrap,
no stamp shows it and every age is too small by a multiple of 497 days.

``port`` takes a port number. The name the switch uses for it is read from the
switch and matched as a whole word in the message: port 1 (``1/0/1``)
does not match ``1/0/10``, and ``1/g14`` does not match ``1/g4``. An uplink
such as ``1/xg51`` selects every message that names it, which on the captured
S3300 means the spanning-tree topology changes *received on* that port as well
as its link and PoE events.

Other failures raise ``SnmpError``: a table that lacks a row it should hold or
holds one it should not, and a time text of any other form. Other models refuse
by name: the M4300s share the GSM7252PS's vendor subtree but have no capture
(``UNVERIFIED``), and the GS728TPP has no vendor subtree at all.

Absent data is ``None``, never a substitute
-------------------------------------------

A field a backend genuinely cannot read stays ``None``:

* ``PortStatus.description`` is ``None`` where the backend has no ``ifAlias``
  equivalent — not ``""``. NSDP is **not** such a backend: tag 0xB000 carries
  the operator's label and was cross-checked byte-for-byte against three real
  GS110EMX units' own "Port Description" column, so it fills this field like
  SNMP's ifAlias does. ``PortStatus.name`` is the opposite way round there:
  NSDP reports a port NUMBER and no interface identifier, so ``name`` is None
  over NSDP while SNMP gives ``1/0/1`` and the web UI ``g1``.
* ``PoEStatus.power_mw`` is ``None`` on a switch with no vendor power column
  (the GS728TPP serves everything from standard MIBs and has no such column) —
  not ``0``.
* The configuration fields of ``PoEStatus`` depend on the backend. See
  `PoE configuration`_.
* ``MgmtIpConfig.base_mac`` is ``None`` where the model's web UI has no page
  carrying it.

An operation that cannot be answered at all *raises*; it does not return an
empty list. An empty list means the switch really reported nothing.

PoE configuration
-----------------

:py:obj:`~netgear_switch.sync_api.SyncSwitch.get_poe` also reports how each port is configured. The web UI is
the backend to ask: the CLI table and SNMP each carry only two of
the fields. Power is always in milliwatts, whichever unit the switch prints.

.. list-table::
   :header-rows: 1
   :widths: 20 30 20 15 15

   * - Field
     - Meaning
     - Web UI
     - CLI
     - SNMP
   * - ``power_mode``
     - 802.3af, legacy, pre-802.3at, 802.3at or UPOE
       (:py:obj:`~netgear_switch.models.PoEPowerMode`)
     - GSM7252PS, S3300, M4300-16X
     - none
     - none
   * - ``priority``
     - Low, medium, high or critical
       (:py:obj:`~netgear_switch.models.PoEPriority`)
     - GSM7252PS, S3300, M4300-16X, GS728TPP
     - none
     - GSM7252PS, S3300, M4300-16X, GS728TPP
   * - ``limit_type``
     - Whether the limit comes from the device's class or from the user
       (:py:obj:`~netgear_switch.models.PoELimitType`)
     - GSM7252PS, S3300, M4300-16X
     - none
     - none
   * - ``power_limit_mw``
     - The configured limit
     - GSM7252PS, S3300, M4300-16X, GS728TPP
     - none
     - none
   * - ``max_power_mw``
     - The most the port can deliver
     - GSM7252PS, S3300, M4300-16X
     - GSM7252PS, S3300, M4300-16X
     - none
   * - ``detection_type``
     - How the port looks for a device
       (:py:obj:`~netgear_switch.models.PoEDetectionType`)
     - GSM7252PS, S3300, M4300-16X
     - none
     - none
   * - ``pd_class``
     - Class of the attached device
       (:py:obj:`~netgear_switch.models.PoEClass`)
     - GSM7252PS, S3300, M4300-16X, GS728TPP
     - GSM7252PS, S3300, M4300-16X
     - GSM7252PS, S3300, M4300-16X, GS728TPP

The GS305EP has no captured page with any of these, so all are ``None`` there.

* ``None`` means this backend's answer does not carry the field.
* A plain ``str`` is the switch's own word where no capture shows its meaning.
  The web pages carry ``"Disable"`` as a port's mode. The M4300 and S3300 pages
  display it as 802.3af, so there it becomes ``PoEPowerMode.DOT3AF``; the
  GSM7252PS page does not, so there it stays ``"Disable"``. Over SNMP, only the
  number every captured port answered is known to mean low (4 on the FASTPATH
  switches, 3 on the GS728TPP); any other is returned as a string such as ``"2"``.
* Read ``pd_class`` only on a port that is ``delivering``. An idle port reads
  ``PoEClass.UNKNOWN`` on the GSM7252PS, S3300 and M4300-16X, but class 0 on the
  GS728TPP.

On the GS728TPP, ``get_poe`` over SNMP takes 44 seconds in all, about half of it
for priority and class (measured on 10.2.5.10, 2026-12-30: 44 seconds with the sync
client, 43 with the async one). Its web UI answers in one request.

These fields are read-only: the library has no operation to change them.

PoE power budget
----------------

:py:obj:`~netgear_switch.sync_api.SyncSwitch.get_poe_budget` returns one
:py:obj:`~netgear_switch.models.PoEBudget` for each PSE group, a power source with
its ports. Every switch measured has one group. Power is always in milliwatts.

Over SNMP the numbers come from the standard ``pethMainPseTable``. The standard says
watts, but switches differ, so the unit is measured for each model, by comparing the
consumption with the sum of the ports' power. Read on 2026-12-30:

.. list-table::
   :header-rows: 1
   :widths: 26 18 14 22 20

   * - Switch
     - Available
     - In use
     - Sum of the ports (mW)
     - Unit
   * - GSM7252PS (10.1.5.22)
     - 384000
     - 152300
     - 150900
     - mW
   * - GSM7252PS (10.1.5.23)
     - 384000
     - 37300
     - 38000
     - mW
   * - S3300 (10.1.5.11)
     - 0
     - 130600
     - 128400
     - mW
   * - M4300-16X (10.1.5.20)
     - 199
     - 14
     - 14200
     - W
   * - GS728TPP (10.2.5.10)
     - 384
     - 10
     - not available over SNMP
     - W, **not confirmed**

* **The GS728TPP's unit is an inference.** It reported 10 while three ports were
  delivering power, which is too little to be milliwatts. Its budgets have
  ``power_unit_confirmed`` ``False``, ``ngsw poe-budget`` prints a warning under the
  table, and ``support()`` gives a ``caveat``.
* On the M4300-16X and GS728TPP, ``consumed_mw`` is a whole number of watts.
* ``oper_status`` was ``ON`` on all five. No switch whose supply is off or faulty has
  been read.

The GSM7252PS and S3300 also say it over the CLI (``show poe``) and the web UI
(``poeConfiguration.html``). Both state the unit of each power, and it is taken from
there. The GSM7252PS mixes them: ``384 W`` in total, ``37700 mW`` in use. All read on
2026-12-30, not at the same moment:

.. list-table::
   :header-rows: 1
   :widths: 28 24 24 24

   * - Switch, value in mW
     - SNMP
     - CLI
     - Web UI
   * - GSM7252PS (10.1.5.23), available
     - 384000
     - 384000
     - 384000
   * - GSM7252PS (10.1.5.23), in use
     - 37600
     - 37700
     - 37700
   * - S3300 (10.1.5.11), available
     - ``None`` (it answers 0)
     - 390000
     - 390000
   * - S3300 (10.1.5.11), in use
     - 127500
     - 128200
     - 126200

* **The S3300 gives no** ``nominal_mw`` **over SNMP.** Use its CLI or web UI for that.
* The power in use changes from one reading to the next, so the backends do not agree
  to the last digit. The S3300's CLI and web UI round to 0.1 W.
* Both captures are of a switch on its own, running from its main supply. A page that
  shows fewer units than its selector lists raises, and so does another power source.
* What ``show poe`` prints on a stack is not measured: it might be one unit only. So
  the CLI read also asks for ``show poe port info all``, and raises if that lists ports
  of a unit without a budget. That this list covers a whole stack is not measured
  either, so check a stack's answer.
* The switches also show a threshold power. It is not a field, because it is
  ``nominal_mw`` times ``threshold_percent``: 345.6 W and 370.5 W.

The other backends refuse, because no capture shows the budget there. This is what
has to be captured, not a limit of the switches:

* CLI, M4300-16X: the output of ``show poe``.
* Web UI, M4300-16X: its PoE configuration page, probably ``poeConfiguration.html``.
* Web UI, GS728TPP: the page beside PoE Port Configuration, and the query it makes.
* Web UI, GS305EP: its real PoE pages. The one in the test fixtures is made up.
* NSDP, GS305EP: a tag sweep of that switch. No known tag carries the budget.

Two special reads
-----------------

:py:obj:`~netgear_switch.sync_api.SyncSwitch.identify` asks the switch what it actually is, over SNMP, ignoring
the model the facade was constructed with. That is the point: use it to confirm
or discover a model when you only have a host and a community.

.. tab-set::

   .. tab-item:: Sync
      :sync: sync

      .. code-block:: python

         detected = switch.identify()
         if detected.matched and detected.key != switch.model.key:
             raise SystemExit(f"{switch.host} is really a {detected.key}")

   .. tab-item:: Async
      :sync: async

      .. code-block:: python

         detected = await switch.identify()
         if detected.matched and detected.key != switch.model.key:
             raise SystemExit(f"{switch.host} is really a {detected.key}")

Matching prefers ``sysObjectID`` — an unambiguous product identifier that can
distinguish SKUs whose ``sysDescr`` text is identical — and falls back to
``sysDescr``. ``key`` is ``None`` when neither matched; it is never a guess.

:py:obj:`~netgear_switch.sync_api.SyncSwitch.nsdp_device` returns the complete raw NSDP device record for a Plus
switch: firmware, serial, DHCP mode, VLAN engine, port mirroring, IGMP snooping
and the unconverted per-port fields. It is NSDP-only by nature and bypasses
backend dispatch.

Snapshots
---------

:py:obj:`~netgear_switch.sync_api.SyncSwitch.snapshot` runs every read over **one** backend and returns a
:py:obj:`~netgear_switch.models.SwitchData`:

.. tab-set::

   .. tab-item:: Sync
      :sync: sync

      .. code-block:: python

         snap = switch.snapshot()
         print(snap.model, snap.host, len(snap.ports), len(snap.vlans))

   .. tab-item:: Async
      :sync: async

      .. code-block:: python

         snap = await switch.snapshot()
         print(snap.model, snap.host, len(snap.ports), len(snap.vlans))

Fields the backend cannot serve degrade to ``()`` or ``None``. They are *not*
re-read over another protocol — so a snapshot describes what one protocol
really reports, rather than a blend of several. To compare protocols, take two
snapshots:

.. tab-set::

   .. tab-item:: Sync
      :sync: sync

      .. code-block:: python

         from netgear_switch import Backend

         over_snmp = switch.snapshot(backend=Backend.SNMP)
         over_web = switch.snapshot(backend=Backend.HTTP)
         assert over_snmp.vlans == over_web.vlans

   .. tab-item:: Async
      :sync: async

      .. code-block:: python

         from netgear_switch import Backend

         over_snmp = await switch.snapshot(backend=Backend.SNMP)
         over_web = await switch.snapshot(backend=Backend.HTTP)
         assert over_snmp.vlans == over_web.vlans

The cross-backend equivalence tests do exactly this; see
``tests/test_cross_backend_equivalence.py``.

.. note::

   ``snapshot`` is the one place where an unsupported operation is swallowed
   rather than raised, because its job is "collect what this protocol can tell
   me". Every individual ``get_*`` call still raises. If you need to know
   *why* a field is empty, call the operation directly, or ask
   `netgear_switch.capabilities.support`.

Reading a fleet
---------------

Here the two APIs stop being interchangeable: the asynchronous facade reads
every switch at once, the synchronous one reads them in turn.

.. tab-set::

   .. tab-item:: Sync
      :sync: sync

      .. code-block:: python

         from netgear_switch import SyncSwitch, get_model

         def sweep(hosts: list[str]) -> None:
             for host in hosts:
                 switch = SyncSwitch(
                     get_model("gsm7252ps"), host=host, snmp_community="public"
                 )
                 snap = switch.snapshot()
                 print(snap.host, len(snap.ports))

   .. tab-item:: Async
      :sync: async

      .. code-block:: python

         import asyncio

         from netgear_switch import AsyncSwitch, get_model

         async def sweep(hosts: list[str]) -> None:
             switches = [
                 AsyncSwitch(get_model("gsm7252ps"), host=h, snmp_community="public")
                 for h in hosts
             ]
             try:
                 for snap in await asyncio.gather(*(s.snapshot() for s in switches)):
                     print(snap.host, len(snap.ports))
             finally:
                 await asyncio.gather(*(s.aclose() for s in switches))

:py:class:`~netgear_switch.aio_api.AsyncSwitch` requires the ``[async]`` extra for SNMP
(:pypi:`pysnmp`) and ``[http]`` for web-UI backends.

Handling refusals
-----------------

.. tab-set::

   .. tab-item:: Sync
      :sync: sync

      .. code-block:: python

         from netgear_switch import Backend, UnsupportedCapabilityError, support

         # Ask first — no network traffic:
         if support(switch.model, Backend.SNMP, "get_sensors").supported:
             print(switch.get_sensors(backend=Backend.SNMP))

         # Or act and handle the refusal, which names the backend that refused:
         try:
             switch.get_poe()
         except UnsupportedCapabilityError as exc:
             print(exc)

   .. tab-item:: Async
      :sync: async

      .. code-block:: python

         from netgear_switch import Backend, UnsupportedCapabilityError, support

         # support() is a plain function — the question needs no switch and no await.
         if support(switch.model, Backend.SNMP, "get_sensors").supported:
             print(await switch.get_sensors(backend=Backend.SNMP))

         # Or act and handle the refusal, which names the backend that refused:
         try:
             await switch.get_poe()
         except UnsupportedCapabilityError as exc:
             print(exc)

Capturing what a switch says
----------------------------

``ngsw capture`` writes a complete JSON record of a switch's readable state.
This project's fixtures and mock seeds are produced with it:

.. code-block:: sh

   ngsw --switch core capture core-2026-07-31.json

See :doc:`../fake/internals` for how a capture becomes a mock.

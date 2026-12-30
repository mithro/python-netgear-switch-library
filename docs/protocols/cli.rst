FASTPATH CLI
============

The switch's own command line, as an ordinary backend: ``show`` commands for
reads, configuration-mode sequences for writes.

Switches that speak it
----------------------

.. ngsw-backend-models:: CLI

The transport column is not uniform: three of these offer SSH, and the S3300 is
telnet only, on a non-standard port.

What it can do, per switch
--------------------------

.. ngsw-backend-operations:: CLI

Three transports, one command surface
-------------------------------------

.. list-table::
   :header-rows: 1
   :widths: 16 30 54

   * - Transport
     - Class
     - Notes
   * - SSH
     - ``SshCliTransport``
     - The default for a model that has it. Needs :pypi:`paramiko` from the
       ``[ssh]`` extra.
   * - Telnet
     - ``TelnetCliTransport``
     - Used automatically for a model with telnet but no SSH. The port comes
       from the model's spec.
   * - Serial console
     - ``ConsoleCliTransport``
     - The same CLI over a serial line, via :pypi:`pyserial`. Never selected
       automatically — it needs a device path, not a host — so construct it and
       pass it as ``cli_client=``.

All three satisfy the ``CliSession`` protocol, so :py:obj:`~netgear_switch.cli_read.CliReader` and :py:obj:`~netgear_switch.cli_write.CliWriter`
work unchanged across them, and equally against the mock CLI face.

.. note::

   ``Backend.CONSOLE`` is therefore not registered on any model: it names a
   transport for the CLI backend, not a network-reachable backend of its own.
   Asking for it via ``backend=`` raises, and the support tables say why.

Two transport facts learned the hard way
-----------------------------------------

**The S3300 listens on telnet port 60000**, not 23, and runs no SSH listener on
any port — its own ``tcpConnTable`` shows only 80, 443 and 60000. Its CLI
backend is telnet only, and the transport dials the port from its spec rather
than the default.

**Old FASTPATH needs legacy SSH algorithms.** The GSM7252PS and M4300 offer only
``diffie-hellman-group14-sha1`` key exchange and an ``ssh-rsa`` (SHA-1) host key,
both dropped from paramiko 3.0's defaults. The dependency is pinned below 3.0
*and* the transport re-inserts those algorithms explicitly.

**A failed command ends the session.** An answer is recognised by the prompt after
it, so after a timeout the late answer would be taken for the next command's. Every
failure closes the connection and raises ``CliTransportError``; the next command
opens a new session. A serial console cannot be closed at the switch's end, so there
the next command is refused until ``connect()`` is called.

**A reboot succeeds only if the switch hangs up.** ``reboot()`` first proves the
session alive with ``show version``, logging in again if it had ended, and sends
``reload`` once. It returns when the switch has asked whether to reboot, was told yes,
and then closed the connection. It never saves the configuration: a line that asks
to save is answered no. Yes is the answer to two exact questions only, "Are you sure
you want to reload the stack? (y/n)", which a user of an M4300 reported, and "Are you
sure you would like to reset the system? (y/n)", which is assumed. This project has
captured neither. Any other question is quoted in an error and not answered. If a
prompt comes back instead, it raises with the switch's answer. If nothing comes, it
raises an error that says the outcome is unknown. Over a serial console that is
always so: no connection closes there, and no recording shows what a switch prints
when it reboots.

The console login types the user name and password only where it is asked for them. If
the line is waiting on some other question, it raises and quotes it. It has to press
Enter once first, because a console shows nothing until a key is pressed. That Enter
runs a command somebody left half typed there, and accepts the default answer of a
question that has one, so leave the console at a prompt or logged out.

``timeout`` limits the whole login. For a command it limits each wait for more of the
answer, since a long answer or a file copy may take longer in all.

Commands per model
------------------

Every command is a field on a ``CliModelSpec`` — the ``show`` command for each
read, the configuration sequence for each write, and the interface-name template
(``1/0/{port}``, with a separate template for uplink ports where a model needs
one). A model that words a command differently is supported by overriding that
one field, with no fork of the reader.

Reads map to ``show`` commands: port status, VLAN brief and per-VLAN detail,
PVIDs, MAC address table, LLDP remote devices, PoE port info, environment, and
network. Writes drive the real configuration sequences — ``vlan database``,
``configure`` / ``interface`` / ``vlan participation`` / ``vlan tagging`` /
``vlan pvid``, ``poe`` and ``no poe``, ``shutdown`` and ``no shutdown``.

.. warning::

   ``get_stats`` costs **one round trip per port**: FASTPATH has no "all ports"
   counter command, so counters come from a per-port
   ``show interface ethernet 1/0/<n>``. On a 52-port switch that is 52 commands.
   Prefer SNMP for statistics where the model has it.

   The port list is taken from the switch's own ``show port all``, not from the
   registry's ``port_count`` — which is a nominal value that can exceed the
   physical port count. Iterating the nominal range issued doomed queries for
   ports that do not exist and fabricated empty counters for them.

Verification gates
------------------

``CliModelSpec.reads_verified`` and ``writes_verified`` gate live dispatch
exactly as the HTTP flags do. ``writes_verified`` requires ``reads_verified``,
and not incidentally: every CLI write confirms itself by reading back through
:py:obj:`~netgear_switch.cli_read.CliReader`, so a model whose CLI reads are not trusted cannot honestly verify a
CLI write either.

The readers themselves are *not* gated — they can always be constructed
directly, which is what the mock tests do. Only the facade refuses.

Certificate deployment
----------------------

The Fully Managed FASTPATH line takes an HTTPS certificate over SCP rather than
an HTTP form. :py:obj:`~netgear_switch.sync_api.SyncSwitch.upload_certificate_scp` runs the real sequence:
disable HTTPS, ``copy scp://<source> nvram:sslpem-server``, optionally the root
chain, re-enable HTTPS to load it, save the configuration. No reboot.

The certificate files must be staged on the SCP source first; the switch pulls
them. See :doc:`../guide/writing`.

Using the CLI backend
---------------------

.. tab-set::

   .. tab-item:: Sync
      :sync: sync

      .. code-block:: python

         from netgear_switch import Backend, SyncSwitch, get_model

         switch = SyncSwitch(
             get_model("gsm7252ps"), host="10.1.5.22", http_password="...",
         )
         vlans = switch.get_vlans(backend=Backend.SSH)

   .. tab-item:: Async
      :sync: async

      .. code-block:: python

         # There is no async CLI backend. All three CLI transports are
         # synchronous, so AsyncSwitch refuses SSH/TELNET/CONSOLE outright:
         #
         #   UnsupportedCapabilityError: model 'gsm7252ps' CLI reads are not
         #   available via the async facade (CLI is synchronous ...)
         #
         # Use SyncSwitch for the CLI backend, or run it in an executor:
         import asyncio

         from netgear_switch import Backend, SyncSwitch, get_model

         switch = SyncSwitch(
             get_model("gsm7252ps"), host="10.1.5.22", http_password="...",
         )
         vlans = await asyncio.to_thread(switch.get_vlans, backend=Backend.SSH)

The CLI password defaults to the web-admin password and the username to
``admin``. The session is **lazy**: nothing is opened until a command needs it,
so an operation the reader refuses outright — PoE on a switch with no PSE
ports — raises :py:obj:`~netgear_switch.errors.UnsupportedCapabilityError` without ever dialling, rather
than a spurious :py:obj:`~netgear_switch.errors.CredentialError` for a password it was never going to use.

Pass your own session with ``cli_client=`` to use the serial console, to reuse a
connection, or to point at the mock:

.. tab-set::

   .. tab-item:: Sync
      :sync: sync

      .. code-block:: python

         from netgear_switch.virtual.server import VirtualSwitch

         with VirtualSwitch(model="gsm7252ps") as mock:
             switch = SyncSwitch(
                 get_model("gsm7252ps"), host="127.0.0.1",
                 cli_client=mock.cli_session(),
             )
             print(switch.get_vlans(backend=Backend.SSH))

   .. tab-item:: Async
      :sync: async

      .. code-block:: python

         from netgear_switch.virtual.server import VirtualSwitch

         with VirtualSwitch(model="gsm7252ps") as mock:
             switch = AsyncSwitch(
                 get_model("gsm7252ps"), host="127.0.0.1",
                 cli_client=mock.cli_session(),
             )
             try:
                 print(await switch.get_vlans(backend=Backend.SSH))
             finally:
                 await switch.aclose()

API
---

* `netgear_switch.cli_read` — :py:obj:`~netgear_switch.cli_read.CliReader`.
* `netgear_switch.cli_write` — :py:obj:`~netgear_switch.cli_write.CliWriter` and the SCP certificate flow.
* `netgear_switch.protocols.cli.commands` — the per-model command specs.
* `netgear_switch.protocols.cli.parse` — pure parsers over command output.
* `netgear_switch.transport.cli.session` — the ``CliSession`` protocol.

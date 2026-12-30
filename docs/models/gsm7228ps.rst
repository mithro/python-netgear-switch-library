S3300-52X-PoE+
==============

.. ngsw-model-photo:: gsm7228ps

.. ngsw-model-diagram:: gsm7228ps

A 52-port Smart Managed Pro switch with 48 PoE ports — despite the
``GSM7228PS`` part-number family suggesting 28. The registry key is
``gsm7228ps``; ``s3300`` is an alias for the same record, because the firmware's
own ``sysDescr`` and the marketing name are both "S3300-52X".

At a glance
-----------

.. ngsw-model-facts:: gsm7228ps

Live-verified at 10.1.5.11. Capture:
``tests/fixtures/captures/gsm7228ps.json``; seed:
:py:func:`~netgear_switch.virtual.seed.seed_gsm7228ps`.

What works, over which protocol
-------------------------------

.. ngsw-model-support:: gsm7228ps

.. warning::

   **Every login to this switch's web UI saves its running configuration.** So an
   HTTP *read* through this library makes every unsaved change on the switch
   permanent, whoever made it, and a reboot no longer undoes it. Measured on
   10.1.5.11, firmware 6.6.4.26, on 30 December 2026: four web logins, four saves,
   each in the same second. Telnet logins and SNMP reads did not save, so read over
   SNMP (the default) or the CLI if there may be unsaved changes. Uploading a
   certificate always logs in over the web. Not known: whether an SNMP write or
   APPLY in the web UI saves, and whether other models do this.

   Logging in again after a lost session (an idle timeout, for example) is such a
   login too, so it should save the configuration once more. The request that finds
   the session lost raises; the next one logs in again. That follows from the
   measurement above; it was not measured by itself.

Measured behaviour
------------------

**Identified by sysObjectID, not sysDescr.** Its description text is
indistinguishable from the unregistered S3300-28X, so matching on it would be a
coin flip. :py:func:`~netgear_switch.sync_api.detect_model` prefers the product OID
``4526.100.10.19`` — the product *identifier*, distinct from the ``4526.11``
vendor **data** subtree its sensors and PoE live under. Confusing the two is
what made auto-detection fail on this switch.

**Its CLI is telnet on port 60000**, not 23, and it runs no SSH listener on any
port — its own ``tcpConnTable`` shows only 80, 443 and 60000. So the CLI backend
here is telnet only, and the transport dials the port from its spec.

**Setting a port's egress bit makes it an untagged member.** That side effect
beats an untagged varbind carried in the same PDU, so a ``TAGGED`` request
silently lands untagged:

.. code-block:: text

   one PDU  : egress=[1] untagged=[1]   ← untagged intent lost
   two PDUs : egress=[1] untagged=[]    ← correct, CLI confirms "Tagged"

:py:attr:`~netgear_switch.registry.SwitchModel.snmp_vlan_split_membership_writes` turns
the two-PDU sequence on for this model alone.

**"The SNMP agent is dead" was a wrong credential.** This switch has no
``private`` community; it publishes ``pib`` and ``public``, both read-write. An
agent silently *drops* an unauthorised request, so a wrong write community looks
exactly like an unreachable host — reads had worked the whole time.

**Creating and deleting a VLAN over HTTP is written but has never been run on a
real switch**, so the facade refuses it; use SNMP or the CLI. The requests are
those the switch's own page sent in a browser. Creating one sends the page's Reset
Configuration control, set to ``Disable``; the writer sends nothing if the page
shows that control as anything else, because set it erases every VLAN. A VLAN needs
a name here: for a blank one the page fills in, say, ``VLAN4007``, and the writer
raises instead.

**Certificate upload is an HTTP multipart form**, not SCP — the opposite of its
FASTPATH cousins. :py:meth:`~netgear_switch.sync_api.SyncSwitch.upload_certificate`
is the right call for this model.

Protocols
---------

* :doc:`../protocols/snmp` — vendor subtree ``4526.11``.
* :doc:`../protocols/http` — ``CHEETAH_FORM`` login, ``S3300`` page dialect.
* :doc:`../protocols/cli` — telnet on port 60000 only.

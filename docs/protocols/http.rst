HTTP web UI
===========

The switch's own web interface, driven the way a browser drives it: log in,
fetch a page, parse it, and post the form the page would have posted. Available
on every model in this fleet except the two unverified SNMP-only entries.

Sometimes it is the *only* reachable interface — through a firewall that permits
nothing else — and on Plus switches it is the only route to PoE control, which
NSDP has no tag for.

Switches that speak it
----------------------

.. ngsw-backend-models:: HTTP

What it can do, per switch
--------------------------

Web UIs vary enormously: a ``—`` below means that model's firmware ships no page
carrying the data, which is a real limit of the interface rather than a missing
implementation here.

.. ngsw-backend-operations:: HTTP

Five web-UI protocols, not one
------------------------------

Netgear has no single web UI. Five distinct login schemes run across this fleet,
each paired with its own HTML dialect, and they share a transport and almost
nothing else — different credential handling, different session mechanics,
different page sets. Each gets its own page:

.. ngsw-http-scheme-table::

.. toctree::
   :maxdepth: 1

   http/merge-hash-cgi
   http/gambit
   http/cheetah-form
   http/cheetah-v1
   http/xml-api

Everything below this point holds for all five.

Endpoint specs
--------------

Every model's page set is one ``HttpModelSpec`` record: the login path and field
names, and a path per operation — dashboard, statistics, PoE status and config,
VLAN config and membership, PVIDs, MAC table, LLDP, system info, management IP,
port config, certificate upload, reboot, logout.

A ``None`` path means *this firmware ships no such page*, and the reader raises
rather than inventing data. That is precisely what the
:doc:`../models/support` gaps table reports. A page that exists but has not been
found yet looks identical from here — which is why those entries are treated as
work rather than as facts about the hardware.

Non-standard transport details are in the spec too: the M4300-16X's web UI is on
**HTTPS port 49152**, and its spec carries both.

Reads are gated on verification
-------------------------------

``HttpModelSpec.reads_verified`` records whether a model's web reads have been
cross-verified against live hardware. While it is ``False`` the facade refuses
to dispatch HTTP for reads *and* writes: output nobody has checked is worse than
no output. Certificate upload is the one deliberate exception — a grounded write
flow that does not depend on read verification.

Ending a session
----------------

The GS110EMX holds a slot for each login until that session is logged out or
times out, and with every slot taken it refuses new logins. No other model's
limit has been measured. So close the
:py:obj:`~netgear_switch.sync_api.SyncSwitch` or :py:obj:`~netgear_switch.aio_api.AsyncSwitch` when done: that fetches the model's
logout page, where one is known.

.. ngsw-http-logout-table::

Only the GS110EMX's logout has been tried on a real switch (firmware 1.0.2.8),
where it freed the slot at once. ``/logout.cgi`` has only been tested in
software, never on a switch.

A logout counts as accepted on **any HTTP 200**, whatever the page says: the
GS110EMX answers with the same page whether or not the session was live. One
that fails (no connection, or an HTTP error status) does not make closing
raise. It is logged as a warning, by the ``netgear_switch.transport.http.client``
logger, naming the host and model. Calling ``logout()`` on the HTTP client
itself does raise.

**When the switch drops the session first,** the call that finds out raises
:py:obj:`~netgear_switch.errors.HttpAuthError` and the next call logs in again. A write is never sent
twice. Its error says "was sent, outcome unknown": check the switch, then repeat
it yourself if needed. Reading VLANs also sends requests that only select which
VLAN to show; for those the error says that nothing was changed. The GS305EP is
the exception: its select was never captured, so its error stays "outcome
unknown". On the GS728TPP a read logs in again and repeats
itself once, without raising.

What a switch sends for a session it dropped has been captured only on the
GS110EMX and GS728TPP, and the M4300-16X was seen redirecting reads to its login
page. For the other models the library looks for their login page or a redirect
to it, which is an assumption.

Threads or tasks that share one switch object share one session. Closing the
object while it is logging in waits for that login, then ends it.

Rebooting
---------

``HttpWriter.reboot()`` always raises "was sent, outcome unknown" once it has
sent the request, even if the switch does reboot. No switch's answer to it has
been captured, so the library cannot tell acceptance from refusal. Check the
switch itself.

Gotchas
-------

**On the S3300-52X, even a read saves the configuration.** Every web login there
makes the switch save its running configuration, so unsaved changes become
permanent and a reboot no longer undoes them. Logging in again after a lost session
should do the same, but that was not measured by itself. SNMP reads and telnet logins
do not do this. SNMP writes and other models have not been checked. See
:doc:`../models/gsm7228ps`.

**The switch answers with a login page instead of the page you asked for.**
:py:obj:`~netgear_switch.errors.HttpUnexpectedPageError` almost always means the session went away.

**Logins start failing under frequent polling.** The switch's session table is
probably full. Close each switch object when done with it. For a model with no known
logout page, keep one object open and reuse it rather than logging in each time.

**Errors arrive with HTTP 200.** On the FASTPATH XUI dialects a failed write
reports itself in hidden ``err_flag`` / ``err_msg`` fields while the response
code stays 200, so a write that "succeeded" by status code may not have — see
:doc:`http/cheetah-form`.

**A write is refused in a way that looks like a device limitation.** Web-UI
writes replay the whole form, including hidden and list-navigation fields, and
the firmware rejects an incomplete one — which is all "the GSM7252PS refuses PoE
writes" ever was: one absent list-unit field.

API
---

* `netgear_switch.http_read` — :py:obj:`~netgear_switch.http_read.HttpReader`, :py:obj:`~netgear_switch.http_read.AsyncHttpReader`.
* `netgear_switch.http_write` — :py:obj:`~netgear_switch.http_write.HttpWriter`, :py:obj:`~netgear_switch.http_write.AsyncHttpWriter`, and the
  certificate-upload flows.
* `netgear_switch.protocols.http.endpoints` — every model's spec, with the
  capture that grounds it named in comments.
* `netgear_switch.protocols.http.parse` — the per-dialect parsers.
* `netgear_switch.protocols.http.forms` — form scraping and replay.
* `netgear_switch.protocols.http.crypt` — the login hash transforms.

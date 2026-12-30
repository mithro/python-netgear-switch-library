# Measured SNMP surface — hostname, logging, users, ports

Ground truth for expanding the library's functional coverage. Everything here
was **measured**, not inferred: each OID below was read from a live switch, and
where a CLI equivalent exists the two were compared.

Captured 2026-08-02 by `snmpbulkwalk -v2c -c public -On <host> 1.3.6.1`.
All five reachable switches answer on community `public`.

| Host | Model | OIDs walked |
|---|---|---|
| 10.1.5.11 | `gsm7228ps` (S3300-52X) | 103071 |
| 10.1.5.13 | `m4300-24x` | 190448 |
| 10.1.5.20 | `m4300-16x` | (walk in progress) |
| 10.1.5.22 | `gsm7252ps` | (walk in progress) |
| 10.2.5.10 | `gs728tpp` | (walk in progress) |

## How the vendor OIDs were located

Not by guessing at a MIB — no Netgear MIB file is available here, and
`snmptranslate` cannot name even the standard subtrees because only the
NET-SNMP MIBs are installed.

Instead: read the switch's configuration over its CLI first, then **search the
walk for those exact values**. The syslog server `10.1.5.1`, the local port
`514`, the severity `info` and the username `admin` are all distinctive enough
to pin the column they live in. This is faster than the walk/change/walk diff
and just as grounded, because the CLI output and the OID value are the same
fact observed twice.

It also caught a mislabelling that a MIB-free guess would have shipped: the
subtree `4526.<family>.17` looks like logging until you notice it holds port
`123` and the string `"NTP Bits: 0x1c6900a8"`. **`4526.x.17` is SNTP, not
syslog.** The syslog host `10.1.5.1` appears in both subtrees because the same
box is this fleet's NTP server and its syslog server.

## Functional map of the surface (gsm7228ps, 87684 parsed varbinds)

| Varbinds | Area | Library covers it? |
|---|---|---|
| 42612 | NETGEAR vendor `4526.11` | a few OIDs only |
| 35777 | RMON-MIB `1.3.6.1.2.1.16` | no |
| 1502 | IF-MIB `ifTable` | yes (ports, admin/oper status) |
| 1501 | IF-MIB `ifXTable` | partly (HC counters, `ifHighSpeed`, `ifAlias`) |
| 1416 | **EtherLike-MIB `dot3` — duplex** | **no** |
| 1329 | P-BRIDGE-MIB | no |
| 880 | ENTITY-MIB | yes (fan/PSU inventory) |
| 780 | BRIDGE-MIB FDB | yes (`get_macs`) |
| 563 | Q-BRIDGE-MIB | yes (VLANs) |
| 537 | POWER-ETHERNET-MIB | yes (PoE) |
| 206 | SNMPv2-MIB system | partly — `sysName` **not** exposed |
| 194 | SNMP-USER-BASED-SM / VACM | no (SNMP users, distinct from local users) |

## Hostname

`sysName` — `1.3.6.1.2.1.1.5.0` — reads on **all five** switches. Standard MIB,
so it does not depend on a vendor subtree, and it is the one hostname source
that works on the `gs728tpp` (which has no vendor OIDs at all).

**`sysName` is not the same value as the configured `hostname`.** Measured on
`m4300-16x` (10.1.5.20):

| Source | Value |
|---|---|
| `sysName` (SNMP) | `sw-netgear-m4300-16x-poe-s2` |
| `show hosts` → "Host name" | `sw-netgear-m4300-16x-poe-s2` |
| `show running-config \| include hostname` | `manage-sw-netgear-m4300-16x-poe-s2` |

So `sysName` tracks `show hosts`, and the configured `hostname` is a *different*
string. On `gsm7252ps` the divergence is starker: `show running-config | include
hostname` returns **nothing at all** while `sysName` and `show hosts` both
report `sw-netgear-gsm7252ps-s1`.

A `get_hostname` that reads `sysName` on SNMP and `show running-config` on the
CLI would therefore return **different answers for the same switch** — which the
cross-backend equivalence tests would rightly fail. The CLI reader must parse
`show hosts`, not `show running-config`.

## Logging / syslog

`4526.<family>.14` on **both** vendor families, with the same column layout —
`4526.11.14` on the S3300 family and `4526.10.14` on FASTPATH.

| OID (family arc as `x`) | Meaning | Measured |
|---|---|---|
| `4526.x.14.1.1.1.0` | console logging admin mode | `1` |
| `4526.x.14.1.1.4.0` | console severity filter | `1` |
| `4526.x.14.1.2.1.0` | buffered logging admin mode | `2` |
| `4526.x.14.1.2.2.0` | buffered severity filter | `3` |
| `4526.x.14.1.4.1.0` | **syslog admin mode** | `1` (m4300), `2` (S3300) |
| `4526.x.14.1.4.3.0` | **syslog local port** | `514` |
| `4526.x.14.1.4.4.0` | syslog max hosts | `8` |
| `4526.x.14.1.6.2.0` | email-alert from-address | `switch@netgear.com` |
| `4526.x.14.2.1.0` | log messages received | `82948` |
| `4526.x.14.2.2.0` | log messages dropped | `0` |
| `4526.x.14.3.1.0` | buffered log entry count | `82081` |
| `4526.x.14.3.2.1.2.<n>` | buffered log message text | `<13> Aug 2 05:14:36 …` |

### Syslog host table — `4526.10.14.1.4.5.1.<col>.<index>`

Present on `m4300-24x`, absent on `gsm7228ps` (which has no syslog host
configured — consistent, not a MIB difference).

| Col | Meaning | Measured | CLI cross-check |
|---|---|---|---|
| 2 | address type | `1` | — |
| 3 | **host address** | `10.1.5.1` | `10.1.5.1` |
| 4 | **port** | `514` | `514` |
| 5 | **severity** | `6` | `info` |
| 7 | **row status / state** | `1` | `Active` |
| 9, 10 | counters | `1`, `0` | — |

Every field of `show logging hosts` is accounted for by a column, and the two
agree. That is a genuine SNMP↔CLI cross-verification of the same state.

### CLI equivalents (measured on 3 FASTPATH switches)

- `show logging` — globals. The m4300s additionally report a source interface.
- `show logging hosts` — the host table. **The column set differs by firmware**:
  the m4300s emit `Index/IP/Severity/Port/Status/Mode/Auth/Cert#`, the
  `gsm7252ps` emits only the first five. A parser fixed to one shape breaks on
  the other.
- `show syslog` does **not** exist — `% Invalid input detected` on all three.

## Local users

Found on the S3300 family at `4526.11.1.2.1.3.2.1.<col>.0`:

| Col | Measured |
|---|---|
| 2 | `"admin"` (username) |
| 4, 5, 6, 7, 9 | `2`, `1`, `2`, `1`, `0` |
| 11 | `15` (privilege level) |

**The FASTPATH family does not mirror this**: `4526.10.1.2.1.3` is empty on the
m4300-24x, and no varbind anywhere in its 156077 parsed values equals the string
`admin`. Local users therefore look absent from FASTPATH SNMP and will need the
CLI (`show users`) — but that is a statement about one firmware on one SKU and
must be confirmed on the other FASTPATH units before it is recorded as a limit.

Note `1.3.6.1.6.3.15.1.2.2.1.3…` also yields `admin` — that is an **SNMPv3 USM
user**, a different thing from a local login account. They must not be conflated.

## Not yet located

- Service protocols (HTTP/HTTPS/telnet/SSH enable state and ports). Searching
  the vendor subtree for the values 22/23/80/443 returns only false positives,
  where the number is a table *index* rather than a configured port.
- Port speed/duplex **configuration** (as opposed to `ifHighSpeed`, which is the
  negotiated rate). EtherLike-MIB `dot3` at `1.3.6.1.2.1.10.7` carries 1416
  varbinds on the S3300 and is the obvious candidate for duplex status.


## Local users and service protocols — CLI, measured 2026-08-02

Captured from m4300-24x (10.1.5.13) and gsm7252ps (10.1.5.22). Three things
here would have been got wrong by assuming, which is why they are recorded
before any code is written against them.

### `show users` — two users, and the access-mode WORDS differ by firmware

Both switches carry `admin` and `guest`, and both print the same five columns
(User Name, User Access Mode, three SNMPv3 columns). The **values** are not the
same vocabulary:

| Switch | admin | guest |
|---|---|---|
| m4300-24x | `Privilege-15` | `Privilege-1` |
| gsm7252ps | `Read/Write` | `Read Only` |

A parser mapping the access-mode column to an enum must accept both spellings.
Matching on `Privilege-N` alone would silently fail on the gsm7252ps and vice
versa — the same shape of defect as the `show logging hosts` column count.

`show users long` prints just the names, on both.

### `show telnet` is OUTBOUND telnet, not the telnet server

    Outbound Telnet Login Timeout (minutes)........ 5
    Maximum Number of Outbound Telnet Sessions..... 5
    Allow New Outbound Telnet Sessions............. Yes

Every field is about the switch acting as a telnet **client**. None of it
reports whether the inbound telnet server — the thing this library's TELNET
backend connects to — is enabled. Reading "Allow New Outbound Telnet Sessions:
Yes" as "telnet is on" would be wrong in exactly the way that looks right.
The inbound server state has NOT been located yet.

### `show ip ssh` works, but its field set differs by firmware

    Administrative Mode: .......................... Enabled
    SSH Port: ..................................... 22          <- m4300 ONLY
    Protocol Levels: .............................. Version 2
    Max SSH Sessions Allowed: ..................... 5

The gsm7252ps prints **no `SSH Port` line at all**, and reports its protocol
levels as `Versions 1 and 2` against the m4300's `Version 2`. A reader must
treat the port as optional rather than assume every FASTPATH image reports it.

### HTTP has no `show ip http server`

Both switches answer `% Invalid input detected` to `show ip http server` and to
`show ip http secure-server`. The command that reports web-server state has not
been found yet; it is not either of those.

### What this means for implementation

`get_users` is implementable on the FASTPATH CLI today, across both firmwares,
provided the access-mode parser accepts both vocabularies. Note the SNMP side
disagrees about scope: the S3300's vendor user table (`4526.11.1.2.1.3`) held
only ONE user, while its CLI shows two — so the two backends are not reporting
the same set, and that must be resolved before `get_users` is registered as a
cross-backend operation.

Service protocols are NOT implementable yet: SSH state is readable, inbound
telnet state is unlocated, and HTTP state is unlocated. Recording that as three
separate unknowns rather than one blocked feature.


## Service-protocol WRITE commands — attempted, not established

Reading service state is done (`show ip http`, `show telnetcon`, `show ip ssh`;
see `get_services`). The commands that CHANGE it are not, and this section
records the attempt so the next person does not repeat it.

Toggling a management service on a production switch can lock out the very
session doing it — disabling SSH on 10.1.5.13 would end the connection issuing
the command — so no toggle was performed. The safe substitute this project uses
elsewhere is the device's own context-sensitive help (`<partial> ?`), which is
read-only and abandons the line.

That substitute did **not** work cleanly here. Asked in config mode on
m4300-24x:

| Query | Answer |
|---|---|
| `ip http ?` | lists only `accounting` and `authentication` |
| `ip ssh ?` | `% Unrecognized command` |
| `ip telnet ?` | `% Unrecognized command` |
| `telnet ?` | `% Unrecognized command` |

Two reasons to distrust the negative results rather than record them as limits:

1. **`ip http secure-server` is demonstrably valid on this switch** — it appears
   in its own `show running-config | include http` output. So the `ip http ?`
   listing above is incomplete, not authoritative, and the help query is being
   partly consumed by the shell driver rather than fully captured.
2. `show running-config | include telnet` returns `line telnet`, which suggests
   the inbound telnet server is configured inside a `line telnet` sub-mode
   rather than at global-config level. That would explain the `ip telnet`
   rejection without meaning the capability is absent.

**Conclusion: unresolved, and deliberately not implemented.** What is needed is
either a capture of the help output through a driver that does not swallow it,
or a toggle performed on a switch that is safe to lose contact with. Writing
`ip http server` / `no ip ssh server` on the strength of FASTPATH convention
would be precisely the inference this project forbids — and the cost of being
wrong is a switch that can no longer be reached.


## DEFECT: HTTP `create_vlan` cannot work on the FASTPATH models

Found 2026-08-02 by driving `create_vlan` over each backend of gsm7252ps
(10.1.5.22) against the live switch:

| Backend | Result |
|---|---|
| SNMP | created, deleted, VLAN set restored — PASS |
| SSH | created, deleted, VLAN set restored — PASS |
| **HTTP** | **`HttpUnexpectedPageError: no CSRF 'hash' token on page before write`** |

`HttpWriter.create_vlan` was written for the **Plus** dialect and only ever
worked there. Its own comment says so — *"web UI 8021qCf.cgi has no VLAN-name
field"* — that is the gs305ep/gs105pe `.cgi` page. It scrapes an
`<input name="hash">` CSRF token and posts `forms.vlan_add_form`.

On a FASTPATH model `vlan_config_path` is `/vlanStatus.html`, and a live
capture of that page (`tests/fixtures/http/gsm7252ps_vlan_status_live.html`)
shows it carries **no `hash` input at all** — only `applet_port`,
`applet_unit`, `dbgopt` and the XUI cell hiddens (`1.N.14.v_1_1_M`). It is an
XUI page and needs the two-`FORM` `submit_flag` shape, not the Plus form.

### Why nothing caught it

* **The capability oracle says HTTP=yes.** `_http_path_for` only asks whether
  `vlan_config_path` is set. It is — it just points at a page this writer
  cannot drive.
* **The mock passes.** `virtual/web.py` emits
  `<input type="hidden" name="hash" ...>` on *every* rendered page, including
  the FASTPATH ones. The real FASTPATH page has no such input, so the mock and
  the writer agree with each other while both disagree with the device — the
  exact failure principle 5 describes, and why a green suite proved nothing.

### Scope

Confirmed on gsm7252ps. The same code path and page type apply to `gsm7228ps`,
`m4300-24x` and `m4300-16x`, so they are expected to fail identically — an
inference, and each needs its own live check before it is recorded as fact.
`gs728tpp` is a different dialect (GoAhead XML) and untested here.

### What has to change

1. The mock must stop emitting a `hash` token on pages that do not have one.
   That alone will turn the existing suite red, which is the correct outcome.
2. `create_vlan` needs an XUI implementation for the FASTPATH dialects.
3. Until it exists, the oracle must report HTTP `create_vlan` unsupported on
   those models rather than claiming it works.


### Follow-up: no FASTPATH page carries the token, and the tests cannot see it

Probing every write page on the live gsm7252ps:

| Page | `hash` present |
|---|---|
| `/vlanStatus.html` | no |
| `/poeInterfaceConfiguration.html` | no |
| `/portPvidConfiguration.html` | no |
| `/switching/dot1q/vlan_port_cfg.html` | no |
| `/portsConfiguration.html` | no |

So the token is absent from the **whole XE FASTPATH dialect**, not just the VLAN
page, and every `_csrf`-scraping write is affected on those models — not only
`create_vlan`.

The mock is now faithful: `virtual/web.py` emits the token only for the Plus
dialects that really have it, and driving HTTP `create_vlan` against the fake
reproduces the live failure on gsm7252ps while still succeeding on gs305ep.

**`tests/test_capabilities.py` stayed green through that change, and it was
right to.** Its `_refused()` counts only `UnsupportedCapabilityError` and
`NotImplementedError` as a refusal; anything else "means the backend ACCEPTED
the operation and tried, which is exactly what Support.SUPPORTED claims". An
`HttpUnexpectedPageError` is therefore success by that definition. The test
verifies **dispatch**, not **outcome** — by design — so it can never catch a
write that reaches the right backend and then fails there.

That is a gap in the safety net, not a bug in the test. Catching this class
needs a different check: drive each write against the mock and assert the state
actually changed. Recorded here so the next person does not assume a green
capability suite means the writes work.


### CORRECTION: the dialect is drivable; `create_vlan` just lacks the branch

An earlier paragraph above implied the missing CSRF token makes the whole XE
FASTPATH dialect undrivable for writes. **That is wrong, and this corrects it.**

`HttpWriter.set_poe` branches on `_is_fastpath_dialect` into `_xui_poe_admin`,
which posts the two-`FORM` `submit_flag` shape and needs no `hash` at all. Its
docstring records it as LIVE-PROVEN on gsm7228ps (10.1.5.11, port `1/g12`),
m4300-16x (10.1.5.20:49152, port 1/0/15) and gsm7252ps (10.1.5.22). Driving
`set_poe` over HTTP against the now-faithful mock succeeds on all three
FASTPATH models.

So XUI writes work. `create_vlan`/`delete_vlan` simply have no XUI branch —
they go straight to the Plus form and its token. That makes HTTP VLAN creation
on FASTPATH a **missing implementation**, which principle 2 is explicit about:
*"A backend missing an operation is a missing implementation, to be built. It is
not a device limitation until proven otherwise."*

### Consequence: the capability marking committed above is itself wrong

`_CSRF_HTTP_WRITES` now makes the oracle report `Support.UNSUPPORTED` for HTTP
`create_vlan`/`delete_vlan` on those models. But `Support.UNSUPPORTED`'s own
docstring says it is *"Never a stand-in for 'not implemented yet'"* — and that
is exactly what it is being used for here.

The published support table therefore now tells a different lie from the one it
told before: it previously claimed a broken write worked; it now implies the
hardware cannot do something it can. The first lie was worse, so this is not a
regression — but it is not the end state.

**The correct fix is to implement `_xui_vlan_create`/`_xui_vlan_delete`**
alongside `_xui_poe_admin`, modelled on the same two-`FORM` `submit_flag` post,
then remove the `_CSRF_HTTP_WRITES` entry entirely so the table can say
"supported" truthfully. Until that lands, the xfail in
`tests/virtual/test_write_outcomes.py` and this note are the honest record.


### Root cause: `vlan_config_path` points at a STATUS page, not a config page

The reason HTTP `create_vlan` cannot work on FASTPATH is narrower and more
fixable than "no CSRF token".

`HTTP_SPECS['gsm7252ps'].vlan_config_path` is `/vlanStatus.html`. A live capture
(`tests/fixtures/http/gsm7252ps_vlan_status_live.html`) shows it *does* have the
XUI two-`FORM` shape — `ACTION="/vlanStatus.html/a0"` and `/a1`, plus
`submit_flag` — but it carries **no `v_2_*` action buttons at all**. It is a
read-only status page. `_xui_poe_admin` works because
`poeInterfaceConfiguration.html` is a *configuration* page and does have them.

The real page is **`/vlanConfiguration.html`** — 23104 bytes, titled "NetGear -
VLAN Configuration", carrying `v_2_1_1` through `v_2_1_4`. Captured as
`tests/fixtures/http/gsm7252ps_vlan_configuration_live.html`.

So the fix is two parts, and neither is a device limitation:

1. The spec needs a separate write path for VLAN creation — the read path
   (`vlanStatus.html`) is correct for `get_vlans` and simply cannot serve a
   write. This mirrors `vlan_membership_path` vs `vlan_membership_post_path`,
   which already makes exactly this distinction for membership.
2. `create_vlan`/`delete_vlan` then need an XUI branch posting to that page's
   action with the appropriate `v_2_1_*` button, modelled on
   `_xui_poe_admin`/`forms.xui_row_apply_form`.

Which of the four buttons is Add and which is Delete has NOT been established —
that needs the page's own markup read carefully, and the write driven against a
switch with a throwaway VLAN id before anything is claimed.


### `/vlanConfiguration.html` field semantics (read off the capture)

Correcting the previous note again: `v_2_1_1`..`v_2_1_4` are **row cell fields,
not action buttons**. From the capture:

| Field | Value in row 1 | Meaning |
|---|---|---|
| `1.0.14.v_2_1_1` | `1` | VLAN id |
| `1.0.14.v_2_1_2` | `default` | VLAN name |
| `1.0.14.v_2_1_3` | `Default` | VLAN type |
| `1.0.14.v_2_1_4` | `Add` | per-row action, in a `display:none` cell |

Two `FORM`s as expected: `/vlanConfiguration.html/a0` and `/a1`.

So this is the standard XUI editable-table shape the library already handles for
PoE (`parse_xui_list_page` + `forms.xui_row_apply_form`), with one difference
that matters: PoE **edits an existing row**, whereas creating a VLAN means
**submitting a NEW row** carrying the id, the name and the action cell.

`xui_row_apply_form` builds its body from a row the parser found on the page, so
it cannot express "a row that is not there yet". Creating a VLAN needs a sibling
builder — an add-row form — rather than a new argument to the existing one.

**Not yet established, and deliberately not guessed:** whether the action cell
takes the literal `Add` for a new row, what a delete row carries in that cell,
and whether the id/name cells for a new row are indexed `v_2_<n>_<col>` at the
next free row number or at a fixed "new row" index. Every one of those is
readable from the page's own JavaScript or from a browser-driven capture of a
real Add. Until then this stays unimplemented: posting a guessed action to a
switch's live VLAN table is the one write here that could disrupt production
VLANs, and the project's rule is that a wrong guess must never be shipped as a
capability.


### RESOLVED: the action cell is SNMP RowStatus, read from the page's own JS

`/scripts/_xe_vlanConfiguration.js` (captured as
`tests/fixtures/http/gsm7252ps_vlan_configuration.js`) defines the `2_1_4`
column's value list:

    [ "Invalid","Active","Not In Service","Not Ready","Add","Reserve","Delete","Modify" ]

Indexed from 0, that is **SNMP RowStatus**:

| Index | Label | RowStatus |
|---|---|---|
| 1 | Active | `active(1)` |
| 2 | Not In Service | `notInService(2)` |
| 3 | Not Ready | `notReady(3)` |
| **4** | **Add** | **`createAndGo(4)`** |
| 5 | Reserve | `createAndWait(5)` |
| **6** | **Delete** | **`destroy(6)`** |

The web UI is a thin skin over the same Q-BRIDGE row semantics the SNMP backend
already writes — and the library already names those constants:
`oids.ROW_STATUS_CREATE_AND_GO = 4` and `oids.ROW_STATUS_DESTROY = 6`.

The same file gives the two action buttons:

    xeData.xbImage_6_1_1 = "/base/images/Add_on.gif"     -> button 6_1_1 = Add
    xeData.xbImage_6_1_2 = "/base/images/Delete_on.gif"  -> button 6_1_2 = Delete

So all three unknowns from the previous note are now answered **from the
device's own code**, with no guessing and no write attempted:

* the action cell takes `4` to create and `6` to delete;
* a create submits a new row carrying id, name and action `4`;
* the submit buttons are `6_1_1` (Add) and `6_1_2` (Delete).

That is enough to implement `_xui_vlan_create`/`_xui_vlan_delete` against
`/vlanConfiguration.html`, posting to its `/a0` or `/a1` action alongside the
existing `submit_flag`. It still needs driving against a switch with a throwaway
VLAN id and reading back before `reads_verified`-style confidence is claimed —
but the mechanism is no longer inferred.


### The ADD button is client-side; APPLY carries the new row

Posting `v_6_1_1=ADD` to `/vlanConfiguration.html/a1` (with the page's tokens
and nav) returns **12 bytes** — not a form. So `ADD` is a JavaScript action that
reveals an input row in the table the browser already has; it is not a server
round trip and it creates nothing.

Section 6 is the page-button block (the page's own comment marks it
`page_buttons_end`):

| Field | Value |
|---|---|
| `v_6_1_1` | `ADD` |
| `v_6_1_2` | `DELETE` |
| `v_6_1_3` | `CANCEL` |
| `v_6_1_4`, `v_6_1_5` | `APPLY` |

The display table is 14 rows addressed `1.<row0>.14.v_2_1_<col>`, all hidden
inputs, with columns 1=id, 2=name, 3=type and 4=RowStatus.

So the create flow is a SINGLE post: the new row's cells plus an APPLY button,
with the action cell carrying `createAndGo(4)` — and delete is the same shape
with `destroy(6)`. It is NOT the two-step ADD-then-APPLY a browser appears to
perform.

Also captured: `page.action` is `/vlanConfiguration.html/a1`, `page.tokens` is
empty for this page, and `page.nav` is
`{v_1_1_1: Disable, v_4_1_1: 4093, v_4_2_1: Descending}` — the nav block that
`xui_row_apply_form` already knows to send.

**Still unresolved:** the row index a new row must use. Existing rows occupy
`1.0.14` .. `1.13.14`; whether a create uses `1.14.14` (next free), a fixed
sentinel, or re-uses index 0 has not been established, and getting it wrong
would edit an existing VLAN rather than add one. That is the single remaining
unknown, and it is readable from `xui_common.js`'s row-add handler.


### Next action: capture the real POST with a browser

`xui_common.js` (18027 bytes) is generic framework — it drives `submit_flag`
and the `xeData` attribute maps but contains no row-add handler.
`_xe_vlanConfiguration.js` only declares column attributes (column 1 carries
`"mandate"`, i.e. the VLAN id is required). Neither states the index a new row
takes, and further reading of the framework is poor value.

The definitive answer is one browser capture: load `/vlanConfiguration.html`
with Playwright, click ADD, enter a throwaway VLAN id from the reserved
4001-4008 range, click APPLY, and record the actual request body. That yields
the exact field names and row index the firmware expects, rather than any
inference — and it is the same technique that cracked the M4300's read-page
URLs when static analysis dead-ended.

This IS a real create, so it runs under the project's live-hardware rules:
throwaway id only, record the prior VLAN set, delete afterwards, and prove the
restore by re-reading. Those rules exist precisely to sanction this kind of
measurement, and creating VLAN 4007 on a switch that already carries 14 VLANs
is the least invasive write in this whole area.

Once that body is captured, `_xui_vlan_create`/`_xui_vlan_delete` are a small
addition next to `_xui_poe_admin`, the `_CSRF_HTTP_WRITES` entry comes out of
`capabilities.py`, and the xfail in `test_write_outcomes.py` should flip to
passing — at which point HTTP VLAN creation works on all four FASTPATH models
and the support table can say so truthfully.

### CORRECTION (2026-12-30): what the captures do and do not prove

Re-read from the committed files only; no switch was contacted. Three statements
above are wrong or unsupported:

* **"The action cell takes `4` / `6`."** The page and its script use the LABELS.
  `xa_6_1_2` (DELETE) writes `"Delete"` into `2_1_4|g_2_1_4`, `xa_6_1_4` (APPLY)
  writes `"Active"`, and `xa_6_1_1` (ADD) writes nothing, leaving `"Add"`.
* **"ADD is client-side."** Its metadata says it submits: `xt_6_1_1 = "8"`
  (`xui_operation_submit`) and `xbt_6_1_1 = "buttonSubmit"`, the same as DELETE
  and APPLY. The 12-byte reply (`/index.html `) to the hand-made ADD post proves
  nothing about ADD. As described, that post carried the nav block, which holds
  `v_1_1_1`, a field ADD disables, and it is not recorded as carrying a template
  row. Why the switch answered that way is unknown.
* **"The row index is the single remaining unknown."** A new row has no index.
  The page renders a template row, `v_g_2_1_1` (id), `v_g_2_1_2` (name),
  `v_g_2_1_3` (type) and `v_g_2_1_4` (status, already `"Add"`).

Established for gsm7252ps, pinned by `tests/test_http_fastpath_vlan_evidence.py`:

| Item | Value |
|---|---|
| Page, form action | `/vlanConfiguration.html`, `/vlanConfiguration.html/a1` |
| Data row | `1.<row>.<count>.v_2_1_1`..`_4`, checkbox `1.<row>.<count>.gecb302` |
| Sent disabled | `2_1_5` (type) and `2_1_6` (make static), in rows and template |
| Buttons | ADD `v_6_1_1`, DELETE `v_6_1_2`, CANCEL `v_6_1_3`, APPLY `v_6_1_4` and `v_6_1_5` |
| ADD, DELETE, `v_6_1_4` must not send | section 1, `v_1_1_1`: the switch-wide **Reset Configuration** control. `XuiListPage.nav` includes it, so the existing row builders would echo it |
| Error report | `err_flag` / `err_msg`, as on the other XUI pages |

The scripts fetched later the same day settle the rest for gsm7252ps, as the
next section records.


### The submit code, and the gsm7252ps forms (2026-12-30)

The static scripts were fetched with plain GETs, no login. They are NETGEAR's, so
they are not in this repository. `tests/fixtures/http/fastpath_vlan_scripts.json`
lists each one: host, URL path, date, size and SHA-256. The lines that decide a
point are quoted here.

What the scripts show, on gsm7252ps (10.1.5.22):

* **A create is ADD, not APPLY.** With no row selected,
  `vlan_validate_name_and_type_apply` (NetGearAppJS.js) disables the name cell:
  `if(vlan_types.length == 0) { ... name_field.disabled=true;`. ADD has no
  handler.
* **Blank template cells are not sent**, unless marked `evalBlank`. The name is
  marked; VLAN Type is not. So a create sends the id, the name and the status
  `"Add"`.
* **Unselected rows are not sent**, and the template row is not sent once a row
  is selected.
* **The DELETE handler changes nothing for a `Static` row.** It keeps the type
  cell disabled. For `Default`, `Auto-Video` and `Dynamic` rows it also disables
  the name, so those would need a different form.

| Button | Fields, besides `submit_flag=8` and the redirection block |
|---|---|
| ADD | `v_4_1_1`, `v_4_2_1`, `v_g_2_1_1`, `v_g_2_1_2`, `v_g_2_1_4=Add`, `v_6_1_1=ADD`, `v_6_1_4=APPLY` |
| DELETE | `v_4_1_1`, `v_4_2_1`, the row's checkbox, `_1`, `_2`, `_3`, `_4=Delete`, `v_6_1_2=DELETE`, `v_6_1_4=APPLY` |

Both are implemented for gsm7252ps, in `HttpWriter` and `AsyncHttpWriter`.
Both have been run on a real switch; see "The live run" below.

**A delete can race with another change.** The form names a row by its index in the
table (`1.<row>.<count>.`) and also carries the VLAN id. If the table changes
between the read and the write, which of the two the firmware obeys is unknown, so
it might delete another VLAN. The writer reads the page immediately before it
writes, with no request in between. That shortens the window but cannot close it.
The read-back compares every VLAN's id, name and type, and the page's settings, so
it reports such a loss, but cannot undo it.

**The forms were produced by the page itself, in a browser.**
`tests/browser_vlan_forms.py` loads the captured page with the switch's own
scripts, unchanged, in headless Chromium with no network, and presses the
buttons. What it sent is in `gsm7252ps_vlan_submitted_forms.json`. The writer
sends the same names and values. What the runs show:

* **A deleted row's id cell is sent.** `noEdit` disables only the template row's
  visible box (`xuiDisableDataValue (noEdit_Nodes[index],false)`), not the hidden
  input the row copies its disabled state from.
* **`v_6_1_4=APPLY` goes along with both buttons.** As the page loads, it runs the
  reset control's `"Disable"` action, whose enable list is `6_1_4`:
  `xa_1_1_1 = [..., "Disable","","both","6_1_4","6_1_5","6_1_5","6_1_4","",[]]`.
  That enables the hidden input, and nothing disables it again.
* **Four fields are sent twice**, with equal values: `v_4_1_1`, `v_4_2_1`, and the
  typed id and name. The page draws a visible control under the name of the hidden
  input. The writer sends each once.
* **The form is sent twice, too.** The page's code calls `form.submit()`, and the
  image button then submits the form again by itself, adding the click position as
  `x` and `y`. A browser drops the first in favour of the second. The writer sends
  one form, without `x` and `y`.

Still assumed. `_xeobj_buttonStyles.js`, `_xeobj_validate.js`, `_xeobj_jsvars.js`,
`xui_types.js`, `xui_error.js`, `xui_debug.js`, `range_type.js` and `browser.js`
are not captured from this switch:

* That buttons are drawn as images. With text buttons, tried as well, the fields
  are the same, without `x` and `y`.
* That validation accepts the id and the name. It can only stop a submit.
* That `xui_operation_submit` is 8, as captured from the M4300-24X. The page's own
  `xt_6_1_1 = "8"` agrees.
* That the other files' load and error hooks change no field.
* That the page behaves the same inside the switch's frames, where its script can
  copy the buttons into the outer document. The runs loaded it on its own.

**The live run (2026-12-30, 15:36 to 15:40 +10:30).** On 10.1.5.23 (GSM7252PS,
firmware 10.0.0.53, 102 VLANs), `HttpWriter` and then `AsyncHttpWriter` each ran
`create_vlan(4001, "ngsw-test")` and `delete_vlan(4001)` once, driven directly. The
forms, and the reply with most rows left out, are in
`gsm7252ps_vlan_live_write.json`.

* The switch answers both with the full page, HTTP 200, `err_flag` 0 and an empty
  `err_msg`. The reply to the delete was identical to the page before the create.
* The new VLAN is the last row, 102 of 0 to 102, with type `Static`. Its id was the
  highest, so this does not show whether the table is sorted.
* In SNMP it has no egress or forbidden port, and every port and LAG in the untagged
  set. The rest of what was compared did not change: other VLANs, PVIDs, port admin
  state, descriptions and PoE admin state. After the delete all of it equalled the start.
  No save was issued. Whether this firmware saves by itself at a web login is not
  known: its buffered log has no entry for the time of the run, and it has no
  `show startup-config`.
* The writes took 11.2 s and 17.3 s (sync), 17.8 s and 8.5 s (async), each with a
  read of the page before and after; the first of each pair also logged in. The
  requests were not timed one by one, so one could have come close to the client's
  15 s limit. This page now gets 60 s.

Not measured: a refusal by the switch, a blank name, deleting a VLAN that has
member ports, and the concurrent change described above.

**gsm7228ps (10.1.5.11) sends a different form, now built, and stays refused.**
**NO form has been sent to a real S3300**: the verdict is UNVERIFIED
(`vlan_rows_verified` is False) until a live run. The page and the scripts it loads
were captured on 2026-12-30, when the switch had 53 VLANs. The page was then opened
in a browser from a local web server and its buttons pressed
(`tests/browser_vlan_forms_gsm7228ps.py`; results in
`gsm7228ps_vlan_submitted_forms.json`). The outer frame and nine of the scripts the
page loads were never captured, so stand-ins took their place, and
`_xeobj_jsvars.js` is the M4300-24X's. That the real ones change no field is
ASSUMED.

Besides the fields gsm7252ps sends, without its two allocation settings:

* ADD sends `v_g_2_1_6=Disable` ("Make Static") and `v_1_1_1=Disable`. **That
  second one is the Reset Configuration control, which erases every VLAN when set.**
  "Disable" is its "no": it is a checkbox with the values `["Enable","Disable"]`,
  `xui_submit.js` sends the first if ticked and the second if not, and only
  "Enable" asks "Are you sure you want to reset all the VLAN Configuration?". With
  the box ticked, the browser sent `Enable`, and `v_6_1_5` in place of `v_6_1_4`.
* DELETE sends `v_2_2_1`, "Last VLAN To Delete": the id of the VLAN, or of the last
  one ticked. It does not send `v_1_1_1`.
* A blank name is sent as `VLAN4007` (id 7: `VLAN0007`). The writer refuses a blank
  name and names that default, so the caller always knows the name.

The writer sends nothing if the page shows the reset control as anything but
"Disable", for DELETE too, and never sends `v_6_1_5`. The emulator erases every VLAN
if either rule is broken. Still ASSUMED: every reply of the switch, and that a new
VLAN has no member ports.

**gsm7228ps: every web login saves the running configuration.** Measured on
10.1.5.11, firmware 6.6.4.26, on 2026-12-30, from `show logging buffered` and
`show startup-config`:

| Login (UTC) | How | Configuration saved? |
|---|---|---|
| 05:10:41, 05:22:04, 05:51:38, 05:51:42 | web, all to read only | yes, at once |
| 05:22:32, 06:02:14, 06:09:23, 06:09:57 | telnet | no |

Each web login is followed at once by "UNITMGR[emWeb] ... Configuration propagation
successful for config type 0". Afterwards the header of the saved configuration
said "Current SNTP Synchronized Time: Dec 30 05:51:42 2026 UTC".

SNMP reads did not save: `pethMainPseTable` was walked over SNMP v2c at about 05:52,
after the last web login, and at 06:10 that header still said 05:51:42. SNMP writes
are not measured.

So on this model even an HTTP read makes unsaved changes permanent, and so does
`upload_certificate`, which always logs in over the web. It also weakens a reload as the way back from a bad write: after the next
web login, the saved configuration holds the bad write too. Not known: whether a web
APPLY saves as well, and whether other models do this. There will be no live HTTP
run on this switch unless its owner agrees.

The same line, dated Aug 3 02:21:02, was once read as an operator's change to the
syslog settings. INFERRED now: a web login made it. Not explained: it was the only
one in the buffer. Older ones may have been overwritten, but that capture was not
kept, so this cannot be checked.

**M4300: still refused.** `/v1/scripts/_xe_vlanConfiguration.js` is a 404 on the
-24X (10.1.5.13), whose pages carry their own cell metadata. Its handlers are
captured and branch on `js_USMWEB_IF_CHEETAH_SMART`, which its
`_xeobj_jsvars.js` (since captured) does not define. The -16X
(10.1.5.20:49152) answered 403 and 404 without a login.

Still needed, all read-only GETs with a login:

| Model | Capture |
|---|---|
| m4300-24x | its VLAN Configuration page (URL assumed: `/v1/vlanConfiguration.html`) |
| m4300-16x | the same page, plus its `NetGearAppJS.js` and `NetGearGlobalJS.js` |

**An untested lead for the syslog collector add.** The body the M4300-24X refused on
2026-08-05 used APPLY with status `"Active"` and carried every blank template
cell. This submit code, read on gsm7252ps, suggests ADD, status `"Add"`, and no
blank cells. **Nobody has tried it**, on a switch or in the emulator, and the
syslog code is unchanged.

## PoE power budget — readers run live, 2026-12-30

`get_poe_budget` on the switches, at about 16:22 +10:30. Values in mW; each reading is
from its own moment, so they differ a little.

| Switch | Backend | In use | Available |
|---|---|---|---|
| GSM7252PS (10.1.5.23) | HTTP, two reads | 37800, 38000 | 384000 |
| GSM7252PS (10.1.5.23) | CLI | 38300 | 384000 |
| GSM7252PS (10.1.5.23) | SNMP | 38300 | 384000 |
| S3300 (10.1.5.11) | HTTP, two reads | 127300, 128100 | 390000 |
| S3300 (10.1.5.11) | SNMP | 125800 | it answers 0 |

That CLI read ran as `show poe` alone. The check of its units against
`show poe port info all` was added afterwards, and the CLI reader was run again with
it on both switches at about 16:32: 39300 of 384000 on the GSM7252PS over SSH, and
128700 of 390000 on the S3300 over telnet, there with PR #38's telnet client.

No stack has been read on any backend.

## DEFECT: HTTP `set_pvid` could not work on the FASTPATH models (2026-12-30)

The table called it supported on `gsm7252ps`, `gsm7228ps`, `m4300-24x` and
`m4300-16x`, but nothing was ever sent. The writer read the VLAN list as a Plus page
and failed there; past that, it needs the `hash` token, which these pages do not have.
Nothing caught it because the capability test counts any error but a refusal as
support. `tests/virtual/test_write_outcomes.py` now runs every supported write and
looks at the state afterwards.

What the captures say about the request (`portPvidConfiguration.html`):

| Model | Verdict | Why |
|---|---|---|
| gsm7252ps | Built, and run on 10.1.5.23 | Page and scripts from 10.1.5.22, but the PVID script from 10.1.5.23. Both run 10.0.0.53, and page and script name the same columns |
| gsm7228ps | Built, UNVERIFIED | Page and scripts from 10.1.5.11 (6.6.4.26) |
| m4300-24x | Built, UNVERIFIED | Page and scripts from 10.1.5.13 (12.0.13.8) |
| m4300-16x | Not established | Neither its page nor its scripts are captured. It runs another firmware |

`tests/browser_pvid_form.py` runs each page with the switch's own scripts, ticks a port,
types a PVID and presses APPLY. `fastpath_pvid_submitted_forms.json` holds what is sent:
the ticked row as the page showed it, but for `v_1_2_4` = the PVID, and `v_3_1_2`. The
differences:

- The GSM7252PS row has no `v_1_2_40`. The S3300 serves it as `0`; the M4300-24X serves
  it empty and its scripts make it `0`.
- The S3300 and M4300-24X rows hold the port's VLAN lists, `v_1_2_41` and `v_1_2_42`.
  Where one says "Exceeded data limit to display", the scripts send neither.
- The GSM7252PS row has a Current PVID, `v_1_2_9`, which is sent back
  unchanged. On 10.1.5.22 it is 0 on ports 50 and 51, which are in a LAG. `set_pvid`
  checks only the Configured PVID, so on a port in a LAG it may succeed and have no
  effect.

The request sends back the port's other settings, so `set_pvid` compares every row of
the page with what it was. Anything else that changed is a `WriteVerificationError`
naming the port and column. These may differ, because they are ASSUMED to change by
themselves when a link or LAG comes up or GVRP adds a VLAN; none was seen to:

- Current Ingress Filtering (`v_1_2_10`) and Dynamic VLANs (`v_1_2_14`).
- Current PVID, to 0 or to the port's Configured PVID.
- In the VLAN lists, a VLAN that Dynamic VLANs names before or after.

NETGEAR's scripts are not in this repository. Of the two that were missing,
`/scripts/_xe_portPvidConfiguration.js`, the SHA-256 is
`6dbeff8fc4d8a6b6c992ccdf225c8516288bb2e86669427b1650f95b2a473355` (10.1.5.23) and
`3587273f104bdbcb61cf275d39e319436c0ecd54ccab4a26b4bd4c5ff31c81c8` (10.1.5.11).

Run on a GSM7252PS, 10.1.5.23 (10.0.0.53), 2026-12-30, 21:20 to 21:30: port 1/0/45
(link-down, undescribed, not in a LAG) went from PVID 1 to 4001 and back with
`HttpWriter`, then with `AsyncHttpWriter`.

- Each of the 4 POSTs was answered in about 2 s with the page again: `err_flag` 0,
  `err_msg` empty, `submit_flag` 0. Only the two PVID cells of that port changed. The
  replies are described in `tests/fixtures/http/gsm7252ps_pvid_apply_replies.json`.
- Current PVID followed the Configured one at once.
- In the first form, which only holds page state, `m_68` and `m_69` are `.` in a reply;
  a GET of 10.1.5.22 has `1` and `^Physical$`.
- Over SNMP only that port's PVID changed, each time.
- One `set_pvid` took 8.7 to 12.2 s.
- `show logging buffered` had one line for each web login and none for the POSTs. Whether
  a login or an APPLY saves the configuration is still not known: this switch has no
  `show startup-config` to look with.

The emulator's PVID pages now have the inputs they lacked: the row for all ports, the
"Go To Interface" boxes and the first form's fields. The GSM7252PS one answers as
measured.

Not known, for a live run to settle:

- What the page answers when it refuses, on any model, and what the S3300 and the M4300
  answer when they accept. The emulator's answers there are assumed.
- On the GSM7252PS, what it does for a port in a LAG.
- What it does for a port in access mode. Over the CLI, `vlan pvid` is accepted there
  and does nothing on the M4300 and the S3300, so on those a PVID and the access VLAN
  are tied together. The emulator's page does the same, and `set_pvid` then raises
  `WriteVerificationError`. The GSM7252PS has no switchport modes: its CLI rejects
  `switchport mode`, and 10.1.5.23 has no switchport table (4526.10.1.2.8.37) over SNMP.
- Whether a new PVID moves the VLAN lists of an M4300 trunk. On 10.1.5.13 (12.0.13.8)
  the trunks with PVID 1 show Tagged VLANs `2-4093`, every VLAN but the PVID. If the list
  follows the PVID, a good write there raises `WriteVerificationError` with "more
  changed". The check is not loosened on a guess.
- The scripts that are not captured (`xui_types`, `xui_error`, `_xeobj_validate`,
  `_xeobj_buttonStyles` and others) are assumed to change no field. For `_xeobj_jsvars`
  on the GSM models the M4300-24X's stood in; on the M4300-24X jQuery 3.5.1 did for
  1.12.4.

## FIXED: a VLAN write over the CLI read every VLAN's members, twice (2026-12-30)

On 10.1.5.23 (gsm7252ps, 10.0.0.53, 102 VLANs) creating an empty VLAN over the CLI and
deleting it took about 2 minutes each: 153 and 160 s in the log of the PVID run, less
29 s for each SNMP snapshot and 6 s for a log read. No wait timed out: a read
returns as soon as the prompt comes.

`CliWriter` looked for its VLAN with `get_vlans()`, before and after the write. That
sends `show vlan brief` and then one `show vlan N` for every VLAN, about 205 in all. So
each took about 0.6 s; that is worked out from the totals, not timed.

`create_vlan`, `delete_vlan` and `set_vlan_membership` now send `show vlan brief` and
`show vlan N` for their own VLAN only. `set_pvid`, which only needs to know that the VLAN
exists, sends `show vlan brief`. Measured on the same switch and day: creating VLAN 4001
took 7.0 s and deleting it 6.8 s, connecting not included. The other two were not timed.
`get_vlans()` itself still needs a command for every VLAN.

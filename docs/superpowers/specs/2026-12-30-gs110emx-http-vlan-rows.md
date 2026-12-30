# GS110EMX: creating and deleting VLANs over HTTP (2026-12-30)

Issue #24. **No form described here has been sent to a real switch.** The library
refuses both operations over HTTP until `HttpModelSpec.vlan_rows_verified` is set.

## Evidence

* The page is `tests/fixtures/http/gs110emx_cf8021q.html`, a capture of
  `/iss/specific/Cf8021q.html`.
* Its scripts, `/function.js` and `/frame.js`, were fetched without a login from
  10.1.5.25, .26 and .27, and are identical on all three. They are NETGEAR's, so they
  are not in this repository. `tests/fixtures/http/gs110emx_vlan_scripts.json` lists
  host, URL path, date, size and SHA-256.
* `tests/browser_gs110emx_vlan_forms.py` runs the page with those scripts,
  unchanged, in headless Chromium with no network, and presses the buttons. What it
  sent is in `gs110emx_vlan_submitted_forms.json`.

## What the browser sends

A POST to `/iss/specific/Cf8021q.html`:

| Field | Add | Delete | Radio button to Disable, then Apply |
|---|---|---|---|
| `Gambit` | session token | session token | session token |
| `status` | `Enable` | `Enable` | **`Disable`** |
| `ADD_VLANID` | `4007` | blank | blank |
| `checkbox` | not sent | blank, once per ticked row | not sent |
| `selectedVLANs` | blank | `121;` | blank |
| `ACTION` | `Add` | `Delete` | blank |

* `Delete` asks for confirmation first ("This will remove the selected VLAN(s).").
  Declining sends nothing.
* The VLAN to delete is named by its id. The table's order plays no part, so a change
  to the table between read and write cannot redirect a delete to another VLAN.
* `errMsg` is disabled and never sent. The buttons are in the outer document, so they
  are not part of the form.

## The radio button

`status` turns Advanced 802.1Q VLANs on or off. The page's script warns, for both
directions: "Changing Advanced 802.1Q Based VLAN to ... will erase all current VLAN
settings." The browser sends it with **every** form, because `initRadioCtrlPage()`
enables the button and `selectObj()` ticks the one named by `data-select-value`.

So leaving it out would be a form no browser sends, with an unknown effect, and the
writer sends it. To keep it from changing anything, the writer:

* builds and sends nothing unless the page shows `Enable`. On a switch with these
  VLANs off, `Enable` would turn them on and erase the settings;
* checks the finished form: exactly the fields above, `status` exactly `Enable`;
* refuses a page with any control, or any row in its VLAN table, that the capture
  does not show.

**One gap cannot be closed.** If someone turns 802.1Q VLANs off between the read and
the write, the form may turn them back on. The page is read immediately before the
write, and the read-back, done even when the switch refuses, reports a changed table,
but cannot undo it.

## Measured and assumed

Measured, on this model's *other* pages (10.1.5.25, firmware 1.0.2.8, 2026-10-14):

* a refusal is HTTP 200 with the page unchanged and the reason in `errMsg`;
* a POST the membership page cannot use gets an empty body;
* the membership page will not take a port out of the VLAN its PVID names;
* a VLAN created over NSDP has no ports on the web UI.

Assumed, because nothing was ever posted to this page:

* that it answers in those same ways, and every refusal text in the emulator;
* that a VLAN added here has no ports. If it has, `create_vlan` raises;
* that the switch refuses to delete VLAN 1 or a VLAN that is a PVID. The writer refuses
  both by itself;
* that a mode change leaves only VLAN 1, with every port in it;
* how the page looks with 802.1Q VLANs off (`data-select-value="Disable"`);
* that the outer document, a stand-in in the browser run, adds nothing to the form.

The page shows which ports a VLAN has, but not which are tagged. The read-back
therefore cannot see a change of tagging.

## What a live run needs

**Step 2 below is the first real test of `status=Enable`.** That it changes nothing on
a switch already set to `Enable` is an assumption. If it is wrong, step 2 erases every
VLAN: every port is hit at once, and whoever runs the test may be cut off from the
switch. The writer reports that afterwards; it cannot prevent it.

### Before anything is sent

All five must be true. If one is not, do not start.

1. **An accepted outage.** The switch is a spare one, or nothing on it is in use, and
   its owner has agreed that it may stop working completely and may need a factory
   reset. Not a switch that carries other people's traffic.
2. **A direct connection that does not depend on the VLANs under test.** The test
   machine is cabled straight to a port of this switch that is an untagged member of
   VLAN 1 with PVID 1, with an address in the switch's management subnet set by hand,
   and the switch's own address is static, not from DHCP. That is the state an erase is
   assumed to leave every port in, so the cable should still work afterwards; this too
   is untested. Check beforehand that HTTP and NSDP both answer over this cable with
   every other cable unplugged. Never change this port.
3. **No LAG on the switch.** The library cannot restore a LAG's VLAN membership.
4. **A full record**, kept on the test machine: for HTTP and for NSDP separately, every
   VLAN id, its member ports, which are tagged, and every PVID (`get_vlans` and
   `get_pvids` with `backend=Backend.HTTP`, then `backend=Backend.NSDP`), and the
   802.1Q state (the radio button on `/iss/specific/Cf8021q.html`, which must show
   `Enable`, and `NsdpReader.get_device().vlan_engine`). Record both backends, because
   they are known to disagree on tagging (issue #20). Also the management address,
   netmask, gateway, port names and firmware version, for a factory reset.
5. **The recovery procedure below**, read through and with its calls ready as a script,
   and the web UI's password at hand.

### Recovery procedure

`switch` is a `SyncSwitch` for this switch, with its HTTP and NSDP passwords. The calls
do not go through the operation under test: VLANs are created over **NSDP**.

**A. 802.1Q is off** (the page shows `Disable`). `HttpWriter.create_vlan` and
`delete_vlan` refuse to work, and nothing in the library turns 802.1Q on. In a browser,
log in, open VLAN > 802.1Q > Advanced > VLAN Configuration
(`/iss/specific/Cf8021q.html`), choose `Enable`, accept the warning, press Apply. That
erases the VLANs again, so go on with B.

**B. 802.1Q is on and VLANs are missing or wrong.** In this order, from the HTTP record:

1. `switch.create_vlan(vlan, "", backend=Backend.NSDP)` for each missing VLAN.
2. `switch.set_vlan_membership(vlan, port, mode, force=True, backend=Backend.HTTP)` for
   each recorded member, `VlanMode.TAGGED` or `VlanMode.UNTAGGED`, VLAN 1 included.
3. `switch.set_pvid(port, pvid, force=True, backend=Backend.HTTP)` for each port. The
   switch refuses a PVID for a VLAN the port is not in, so this comes after 2.
4. The same `set_vlan_membership` with `VlanMode.EXCLUDED` for each port that should not
   be in a VLAN. The switch refuses to take a port out of the VLAN its PVID names, so
   this comes after 3.
5. `switch.delete_vlan(vlan, force=True, backend=Backend.NSDP)` for each VLAN not in the
   record.
6. Read everything again over both backends and compare with the record.

If the web UI does not answer, do 2 to 4 with `backend=Backend.NSDP`.

**C. The switch does not answer at all** on the direct cable. Reset it to factory
defaults with its reset button. That presumably resets the password too, and then A and B
cannot log in with the recorded one. So log in with the factory password from its label
or manual, set the recorded password first, then the recorded address, netmask and
gateway, and the switch and port names. Then do A if needed, and B.

**D. The switch's own configuration backup** could serve instead of B. Its scripts
download `/iss/file/get/startup-config` (`backup_conf()`) and upload to
`/iss/file/post/startup-config` (Maintenance > Restore Configuration,
`/iss/specific/restore.html`). Take a backup before step 2 if the page offers one, but do
not count on it: nothing in this repository shows either one working, or whether the
file includes changes not yet saved. The file may hold the password: never commit it.

What of this has been tested:

| Step | Tested on a real GS110EMX? |
|---|---|
| A, turning 802.1Q on in the browser | **no** |
| B1, create over NSDP | yes, 10.1.5.25, firmware 1.0.2.8, with 802.1Q on; **not** after an erase |
| B2, B3, B4 over HTTP, and one port over NSDP | yes, same switch, one port at a time; **not** after an erase |
| B5, delete over NSDP | yes, same switch, throwaway VLAN 4001 (commits 7631854 and 717b1ef) |
| B as a whole, in this order | **no**; on the emulator only, in `tests/test_http_gs110emx_vlan_write.py` |
| C, factory reset | **no** |
| D, configuration backup and restore | **no** |
| That restarting the switch brings the old VLANs back | **no**: whether it saves changes by itself is not known |

### Rules

There are two kinds of write, with different rules.

* **Test writes** (steps 2 to 4) name only **A** and **B**, two throwaway VLAN ids from
  4001 to 4008 that are not on the switch in the record, agreed with anyone else
  testing. Never 1, 99, 121 or any recorded VLAN. VLAN creates and deletes go through
  `HttpWriter`, never a hand-made post: it reads the page afresh, sends nothing unless
  the page shows `Enable`, and compares the whole VLAN list afterwards.
* **Restore writes** (the end of the PVID probe, and step 6) put back what the record
  says and nothing else. They may name any recorded VLAN and PVID, and may use NSDP and
  HTTP, but only by the calls and pages of the recovery procedure. They never use
  `HttpWriter.create_vlan` or `HttpWriter.delete_vlan`, the operations under test.
* If a step ends in any way not listed here, the test is over: no more test writes.
  Read everything, then go to step 6.
* Never save the configuration.

### Keeping the raw replies

Neither the writer nor its errors hand back the switch's whole reply, so the script
wraps the session's `post_form`. No library change is needed:

```python
from pathlib import Path

from netgear_switch.http_write import HttpWriter
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.registry import get_model
from netgear_switch.transport.http.client import HttpClient

model = get_model("gs110emx")
client = HttpClient(host, password, http_spec(model))
folder = Path("replies")  # outside the repository
folder.mkdir()  # fails rather than overwrite an earlier run
real_post_form = client.post_form
count = 0


def post_form(path, data):
    global count
    count += 1
    name = f"{count:02}-{path.rsplit('/', 1)[-1]}"
    (folder / f"{name}.sent.txt").write_text(repr(data))
    reply = real_post_form(path, data)
    (folder / name).write_text(reply)
    return reply


client.post_form = post_form
writer = HttpWriter(client, model)
try:
    ...  # the steps below
finally:
    client.close()  # logs out: the switch holds only about five sessions
```

An empty reply gives an empty file. A `.sent.txt` with no reply beside it means that the
outcome is **unknown**: the switch may have applied it. The exception says what went
wrong; the test is over, so read everything, then go to step 6. A reply holds the session's `Gambit` token: replace
it before a reply is committed.

### Steps

1. Make the record of "Before anything is sent" and choose A and B.
2. `writer.create_vlan(A, "")`, driven directly, as the facades refuse. Then read
   everything over HTTP and NSDP. A must be there with no ports, and nothing else may
   have changed, **tagging included**, which the writer cannot see. If VLANs are gone or
   802.1Q is off, `status=Enable` is not harmless: go to step 6, and the operation must
   stay disabled.
3. The refusals, while A exists. Each bypasses ONE guard of the writer, for that call
   only; the others stay.

   | Probe | Replace in `netgear_switch.http_write` | Call | Expected |
   |---|---|---|---|
   | id exists | `_gs110emx_vlan_add_body` with `lambda page, vlan: forms.gs110emx_vlan_add_form(page, vlan=vlan)` | `create_vlan(A, "")` | refused, nothing changed |
   | id missing | `_gs110emx_vlan_delete_body` with `lambda page, vlan: forms.gs110emx_vlan_delete_form(page, vlan=vlan)` | `delete_vlan(B)` | refused, nothing changed |
   | id is a PVID | `_require_no_gs110emx_pvid` with `lambda *args: None` | `delete_vlan(A)` | refused, nothing changed |

   The PVID probe is optional. Run it only on a port that is link-down **and** has no
   description (or `empty`), with the calls of B2 to B4: put the port in A untagged, set
   its PVID to A, probe, then set the recorded PVID back **before** taking the port out
   of A. With no such port, skip the probe and record that it was not run. If the switch
   deletes A instead of refusing, set the recorded PVID back at once.
4. `writer.delete_vlan(A)`, with no guard bypassed.
5. Read everything again, over HTTP and over NSDP, and compare it with the record. It
   must be identical. This is the proof of the restore; quote it in the findings.
6. If it is not identical, or a step went wrong, follow the recovery procedure, then
   repeat step 5 until it is.
7. If every step went as listed, put the real replies in the emulator, then set
   `vlan_rows_verified=True` and regenerate `parity/capabilities.json`.

`tests/test_http_gs110emx_vlan_write.py` runs the three probes of step 3 against the
emulator.

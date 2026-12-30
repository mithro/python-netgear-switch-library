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

One GS110EMX, a login, and two throwaway VLAN ids from 4001 to 4008, **A** and **B**.
Agree them with anyone else testing. Rules for every step:

* Only A and B may ever be named in a write. Never 1, 99, 121, or any VLAN that is on
  the switch in step 1. If A or B is there already, pick another.
* Every write goes through `HttpWriter`, never a hand-made post. It reads the page
  afresh before each post and sends nothing unless the page shows `Enable`, and it
  compares the whole VLAN list afterwards.
* If a step ends in any way not listed here, stop. Send nothing more over HTTP, read
  everything, and go to step 6.
* Never save the configuration.

1. Record the VLAN list, all memberships and all PVIDs, over HTTP and over NSDP. The
   page must show `Enable`.
2. `HttpWriter.create_vlan(A, "")`, driven directly, as the facades refuse. Save the raw
   reply. Check that A has no ports and that nothing else moved.
3. The refusals, while A exists. Each bypasses ONE guard of the writer, for that call
   only; the others stay. Save each raw reply.

   | Probe | Replace in `netgear_switch.http_write` | Call | Expected |
   |---|---|---|---|
   | id exists | `_gs110emx_vlan_add_body` with `lambda page, vlan: forms.gs110emx_vlan_add_form(page, vlan=vlan)` | `create_vlan(A, "")` | refused, nothing changed |
   | id missing | `_gs110emx_vlan_delete_body` with `lambda page, vlan: forms.gs110emx_vlan_delete_form(page, vlan=vlan)` | `delete_vlan(B)` | refused, nothing changed |
   | id is a PVID | `_require_no_gs110emx_pvid` with `lambda *args: None` | `delete_vlan(A)` | refused, nothing changed |

   The PVID probe is optional. Run it only on a port that is link-down **and** has no
   description (or `empty`): record the port's PVID and its membership of A, put it in A
   untagged, set its PVID to A, probe, then set the PVID back **before** taking the port
   out of A. With no such port, skip the probe and record that it was not run. If the
   switch deletes A instead of refusing, set the port's PVID back at once.
4. `HttpWriter.delete_vlan(A)`, with no guard bypassed. Save the raw reply.
5. Read everything again, over HTTP and over NSDP, and compare it with step 1. It must
   be identical. This is the proof of the restore; quote it in the record.
6. If it is not identical, restore each difference over NSDP or HTTP from the record of
   step 1, then repeat step 5 until it is.
7. Put the real replies in the emulator, then set `vlan_rows_verified=True` and
   regenerate `parity/capabilities.json`.

`tests/test_http_gs110emx_vlan_write.py` runs the three probes of step 3 against the
emulator.

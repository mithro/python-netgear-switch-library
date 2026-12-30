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
* refuses a page with any control the capture does not show.

**One gap cannot be closed.** If someone turns 802.1Q VLANs off between the read and
the write, the form may turn them back on. The page is read immediately before the
write, and the read-back reports a changed table, but cannot undo it.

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

One GS110EMX, a login, and a throwaway VLAN id from 4001 to 4008:

1. Record the VLAN list, all memberships and all PVIDs, over HTTP and over NSDP.
2. Drive `HttpWriter.create_vlan` directly, as the facades refuse. Save the raw reply.
   Check the new VLAN's ports, and that nothing else moved.
3. With the VLAN empty, `HttpWriter.delete_vlan`. Save the reply and compare
   everything with step 1.
4. For the refusals, post the recorded forms by hand: an id that exists, an id that does
   not, and a VLAN that is the PVID of a link-down, undescribed port. Never post
   `status=Disable`.
5. Put the real replies in the emulator, then set `vlan_rows_verified=True` and
   regenerate `parity/capabilities.json`.

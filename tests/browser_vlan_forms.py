# tests/browser_vlan_forms.py
"""Record what the GSM7252PS VLAN page submits, by pressing its buttons.

Loads the captured page with the switch's own scripts in a headless Chromium,
types a VLAN or ticks a row, presses ADD or DELETE and records what is sent. Not a
test: it wrote ``fixtures/http/gsm7252ps_vlan_submitted_forms.json``, which
``test_http_fastpath_vlan_evidence.py`` compares the writer and emulator with.

    python tests/browser_vlan_forms.py SCRIPT_DIR CHROMIUM > forms.json

The scripts are NETGEAR's and are not in this repository. Put them in SCRIPT_DIR
under any name: they are found by the SHA-256 in
``fixtures/http/fastpath_vlan_scripts.json``, which also says where on the switch
each one is served. No switch is contacted.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "http"
PAGE = "gsm7252ps_vlan_configuration_live.html"
MANIFEST = "fastpath_vlan_scripts.json"

# In the order the page loads them.
SCRIPTS = (
    "xui_common.js",
    "_xeobj_enum.js",
    "xui_submit.js",
    "xui_shed.js",
    "xui_map.js",
    "xui_load.js",
    "xui_oem.js",
    "xui_oem_util.js",
    "_xe_vlanConfiguration.js",
    "NetGearGlobalJS.js",
    "NetGearAppJS.js",
)

_ADD = {"button": "6_1_1", "vlan": "4007", "name": "throwaway"}
_DELETE = {"button": "6_1_2", "row": "141"}
RUNS: dict[str, dict[str, str]] = {
    "add": _ADD,
    "add_blank_name": {**_ADD, "name": ""},
    "delete": _DELETE,
    "delete_default": {**_DELETE, "row": "1"},
    # What getButtonStyle answers is assumed, so both kinds of button are tried.
    "add_text_button": {**_ADD, "style": "button"},
    "delete_text_button": {**_DELETE, "style": "button"},
}

# Stand-ins for the page's scripts that are not captured. ASSUMED: that the real ones
# change no field, except as noted.
STUBS = """
"use strict";
var problems = [];
window.alert = function (s) { problems.push(String(s)); };
window.onerror = function (m, u, line) { problems.push(m + " (line " + line + ")"); };
function nothing() {}
// _xeobj_jsvars.js, with the values captured from the M4300-24X.
var xui_operation_submit = 8, xui_operation_reload = 1, xui_operation_redirect = 2;
// xui_debug.js: logging. A complaint from the page's own scripts is recorded.
var xLog = { init: nothing, time: nothing, trace: nothing, report: nothing,
             error: function (s) { problems.push(String(s)); } };
function xLogSet() {}
// xui_types.js, xui_error.js, range_type.js, browser.js.
function xuiTypesInit() {}
function xuiCheckError() {}
function range_type_LoadStart() {}
var is_ie6 = false, xeValData = {};
// _xeobj_buttonStyles.js: "image" or "button".
function getButtonStyle() { return RUN.style || "image"; }
function getButtonPrefix() { return ""; }
function getButtonSuffix() { return ""; }
// _xeobj_validate.js: every value passes. A refusal would stop the submit.
function jScriptValidate() { return null; }
function jScriptValidateMinMax() { return null; }
function jScriptValidateMapIdToVal() { return null; }
"""

DRIVER = """
function press(xid) {
  var sent = [], control = document.querySelector(
    'INPUT[xid="' + xid + '"]').parentNode.querySelector(
    "INPUT[type=image], INPUT[type=button]");
  // A form sends what FormData lists, which leaves out every disabled control.
  function record(by, form, submitter) {
    sent.push({ by: by, action: form.getAttribute("action"),
                fields: Array.from(new FormData(form, submitter).entries()) });
  }
  // The page's code calls submit(). An image button then submits the form again
  // by itself, which adds the click position, x and y.
  HTMLFormElement.prototype.submit = function () { record("script", this, null); };
  document.addEventListener("submit", function (e) {
    e.preventDefault();
    record("image button", e.target, e.submitter);
  });
  if (control.disabled) problems.push("button " + xid + " is off");
  control.click();
  return sent;
}
function drive() {
  if (RUN.vlan) {
    var typed = { v_g_2_1_1: RUN.vlan, v_g_2_1_2: RUN.name };
    for (var name in typed) {
      var box = document.querySelector('INPUT[type=text][name="' + name + '"]');
      box.value = typed[name];
      NetGearGlobalJS_EventEnd("onkeypress", box, null);
    }
  }
  if (RUN.row) {
    Array.from(document.querySelectorAll('INPUT[xid="2_1_1"]')).find(function (n) {
      return n.value === RUN.row;
    }).closest("tr").querySelector("INPUT[xgc]").click();
  }
  return press(RUN.button);
}
window.addEventListener("load", function () {
  var sent = [];
  try { sent = drive(); } catch (e) { problems.push(String(e.stack)); }
  var out = document.createElement("pre");
  out.textContent = "@@" + JSON.stringify({ sent: sent, problems: problems }) + "@@";
  document.body.append(out);
});
"""


def load_scripts(directory: Path) -> dict[str, str]:
    manifest = json.loads((FIXTURES / MANIFEST).read_text())["scripts"]
    wanted = {
        s["path"].rpartition("/")[2]: s["sha256"]
        for s in manifest
        if s["model"] == "gsm7252ps"
    }
    found = {
        hashlib.sha256(f.read_bytes()).hexdigest(): f for f in directory.glob("*.js")
    }
    missing = [name for name in SCRIPTS if wanted[name] not in found]
    if missing:
        raise SystemExit(f"{directory}: no file with the recorded SHA-256: {missing}")
    return {name: found[wanted[name]].read_text("latin-1") for name in SCRIPTS}


def build_page(scripts: dict[str, str], run: dict[str, str]) -> str:
    """The captured page, with every script inlined instead of fetched."""

    def tag(source: str) -> str:
        return "<script>" + source.replace("</script", "<\\/script") + "</script>\n"

    head = tag(f"var RUN = {json.dumps(run)};{STUBS}")
    for name, source in scripts.items():
        head += tag(source)
        if name == "xui_common.js":
            head += tag("xuiDocWrite = function () {};")  # stops script includes
    page = (FIXTURES / PAGE).read_text("latin-1")
    page = re.sub(r"<script[^>]*\bsrc=.*?</script>|<link[^>]*>", "", page, flags=re.I)
    page = re.sub(r"<script[^>]*>xuiIncludeCommonJSFiles.*?</script>", "", page)
    page = page.replace("</HEAD>", head + "</HEAD>")
    return page.replace("</BODY>", tag(DRIVER) + "</BODY>")


def submit(browser: str, page: str) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "page.html"
        path.write_text(page, "latin-1")
        dom = subprocess.run(
            [
                browser,
                "--headless",
                "--disable-gpu",
                "--proxy-server=127.0.0.1:9",  # nothing can leave this machine
                f"--user-data-dir={tmp}/profile",
                "--virtual-time-budget=4000",
                "--dump-dom",
                path.as_uri(),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        ).stdout
    match = re.search(r"<pre>@@(.*?)@@</pre>", dom, re.S)
    if match is None:
        raise SystemExit("the page produced no result")
    result = json.loads(html.unescape(match[1]))
    assert isinstance(result, dict)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("script_dir", type=Path)
    parser.add_argument("chromium", help="path of a Chromium binary")
    args = parser.parse_args()
    scripts = load_scripts(args.script_dir)
    note = "Written by tests/browser_vlan_forms.py; not a capture from a switch."
    runs = [
        f"  {json.dumps(name)}: "
        + json.dumps({"run": run, **submit(args.chromium, build_page(scripts, run))})
        for name, run in RUNS.items()
    ]
    sys.stdout.write(
        f'{{\n "note": {json.dumps(note)},\n "page": {json.dumps(PAGE)},\n'
        ' "runs": {\n' + ",\n".join(runs) + "\n }\n}\n"
    )


if __name__ == "__main__":
    main()

"""Record what the M4300-24X PVID page submits, by pressing its APPLY button.

Loads the captured page with the switch's own scripts in a headless Chromium, ticks
a port, types a PVID, presses APPLY and records what is sent. Not a test: it wrote
``fixtures/http/m4300_24x_pvid_submitted_form.json``, which
``test_http_fastpath_pvid.py`` compares the writer with.

    python tests/browser_pvid_form.py SCRIPT_DIR CHROMIUM > form.json

The scripts are NETGEAR's and are not in this repository. Put them in SCRIPT_DIR
under any name: they are found by SHA-256. jQuery is a stand-in for the 1.12.4 that
the page loads, and goes there too. No switch is contacted.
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
PAGE = "m4300_pvid.html"

# In the order the page loads them, as served by 10.1.5.13 (firmware 12.0.13.8).
SCRIPTS = {
    "jquery-3.5.1.min.js": (
        "f7f6a5894f1d19ddad6fa392b2ece2c5e578cbf7da4ea805b6885eb6985b6e3d"
    ),
    "xui_common.js": (
        "76124c6e150af9c2b5530e3af1d61300245267a0c2297ffe6008b3bf59593e25"
    ),
    "_xeobj_jsvars.js": (
        "45273d8994bce16952cc1a7e72762bbb6937a446c0f179de177729f751852255"
    ),
    "_xeobj_enum.js": (
        "eeb46484b7186b44ef605b73414622f7f5ca9a81829080eba63ed13f869ef4ad"
    ),
    "xui_submit.js": (
        "1ae22b6a6b28f092da7a88bc7382e9e8c2b4cde65efaf6c2022b1ad29cefa6ed"
    ),
    "xui_shed.js": ("fb970f9d8a7c3873b156432b5a2f787d11132303f12ba49c1c4aad2630247376"),
    "xui_map.js": ("af9b4b1f66bbb60fcd9e0600e8406488ea4e6479075671f4ed45c0593868e1bd"),
    "xui_load.js": ("3292bba5ec80da88ebe878d1771f1c514690e5a897b85a72a5f012500af11698"),
    "xui_oem.js": ("2c7d8055c2cea66999dcb3b44d16db62a7b0808054d518fcda11b75ce75f1b99"),
    "xui_oem_util.js": (
        "1d1da8102a74ee37944b47d15e2b6f04513933ac2b1d016d7fbe7c33612f980b"
    ),
    "NetGearGlobalJS.js": (
        "7524a691a44fc1466c05fc1eed9382e8519e0e7e9489d96cff6dfb156f4ebc73"
    ),
    "NetGearAppJS.js": (
        "b5bfd40dbc2a81fd378c18e4e6a864b45c994931cc3cfd2479f72f2226adca2f"
    ),
}

RUNS: dict[str, dict[str, str]] = {
    "apply": {"port": "1/0/5", "vlan": "4007"},
    # What getButtonStyle answers is assumed, so both kinds of button are tried.
    "apply_text_button": {"port": "1/0/5", "vlan": "4007", "style": "button"},
}

# Stand-ins for the page's scripts that are not captured. ASSUMED: that the real ones
# change no field.
STUBS = """
"use strict";
var problems = [];
window.alert = function (s) { problems.push(String(s)); };
window.onerror = function (m, u, line) { problems.push(m + " (line " + line + ")"); };
function nothing() {}
// xui_debug.js: logging. An error from the page's own scripts is recorded.
var xLog = { init: nothing, time: nothing, trace: nothing, report: nothing,
             warn: nothing, error: function (s) { problems.push(String(s)); } };
function xLogSet() {}
// xui_types.js, xui_error.js, range_type.js, browser.js.
function xuiTypesInit() {}
function xuiCheckError() {}
function range_type_LoadStart() {}
var is_ie = false, is_ie6 = false, xeValData = {};
// xui_enhancements.js and the frame around the page: layout.
function verifyParentWindow() { return true; }
function horizScrollRelocation() {}
// _xeobj_buttonStyles.js: "image" or "button".
function getButtonStyle() { return RUN.style || "image"; }
function getButtonBaseType() { return RUN.style || "image"; }
function getButtonPrefix() { return ""; }
function getButtonSuffix() { return ""; }
// _xeobj_validate.js: every value passes. A refusal would stop the submit.
function jScriptValidate() { return null; }
function jScriptValidateMinMax() { return null; }
function jScriptValidateMapIdToVal() { return null; }
"""

DRIVER = """
function drive() {
  var sent = [];
  function record(by, form, submitter) {
    // FormData leaves out every disabled control, as a submitted form does.
    sent.push({ by: by, action: form.getAttribute("action"),
                fields: Array.from(new FormData(form, submitter).entries()) });
  }
  HTMLFormElement.prototype.submit = function () { record("script", this, null); };
  document.addEventListener("submit", function (e) {
    e.preventDefault();
    record("image button", e.target, e.submitter);
  });
  Array.from(document.querySelectorAll('INPUT[xid="1_2_1"]')).find(function (n) {
    return n.value === RUN.port;
  }).closest("tr").querySelector("INPUT[xgc]").click();
  var box = document.querySelector('INPUT[type=text][name="v_g_1_2_4"]');
  box.value = RUN.vlan;
  NetGearGlobalJS_EventEnd("onkeypress", box, null);
  var apply = document.querySelector('INPUT[xid="3_1_2"]').parentNode.querySelector(
    "INPUT[type=image], INPUT[type=button]");
  if (apply.disabled) problems.push("APPLY is off");
  apply.click();
  return sent;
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
    found = {
        hashlib.sha256(f.read_bytes()).hexdigest(): f for f in directory.glob("*.js")
    }
    missing = [name for name, sha in SCRIPTS.items() if sha not in found]
    if missing:
        raise SystemExit(f"{directory}: no file with the recorded SHA-256: {missing}")
    return {n: found[sha].read_text("latin-1") for n, sha in SCRIPTS.items()}


def build_page(scripts: dict[str, str], run: dict[str, str]) -> str:
    """The captured page, with every script inlined instead of fetched."""

    def tag(source: str) -> str:
        return "<script>" + source.replace("</script", "<\\/script") + "</script>\n"

    # The translated texts (nav_nls.js): each one is its own name here.
    texts = sorted(set(re.findall(r"js_NLS_\w+", "".join(scripts.values()))))
    names = "".join(f"var {t} = {json.dumps(t)};" for t in texts)
    head = tag(f"var RUN = {json.dumps(run)};{STUBS}{names}")
    for name, source in scripts.items():
        head += tag(source)
        if name.startswith("jquery"):
            head += tag("jQuery.fn.nanoScroller = nothing;")  # a scroll bar
        if name == "xui_common.js":
            head += tag("xuiDocWrite = xuiIncludeJSFile = nothing;")
    page = (FIXTURES / PAGE).read_text("latin-1")
    page = re.sub(r"<script[^>]*\bsrc=.*?</script>|<link[^>]*>", "", page, flags=re.I)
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
    note = "Written by tests/browser_pvid_form.py; not a capture from a switch."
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

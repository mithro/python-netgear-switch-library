"""Record what three switches' PVID pages submit, by pressing their APPLY button.

Loads the captured page with the switch's own scripts in a headless Chromium, ticks
a port, types a PVID, presses APPLY and records what is sent. Not a test: it wrote
``fixtures/http/fastpath_pvid_submitted_forms.json``, which
``test_http_fastpath_pvid.py`` compares the writer with.

    python tests/browser_pvid_form.py SCRIPT_DIR CHROMIUM > forms.json

The scripts are NETGEAR's and are not in this repository. Put them in SCRIPT_DIR
under any name: they are found by SHA-256. No switch is contacted.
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
PAGES = {
    "m4300-24x": "m4300_pvid.html",
    "gsm7252ps": "gsm7252ps_portPvidConfiguration.html",
    "gsm7228ps": "gsm7228ps_portPvidConfiguration.html",
}

# SHA-256 and name, in the order each page loads them. From 10.1.5.13 (firmware
# 12.0.13.8), 10.1.5.22 (and the PVID script from 10.1.5.23, 10.0.0.53) and 10.1.5.11
# (6.6.4.26). Two are from another switch: jQuery on the m4300-24x, which loads 1.12.4,
# and _xeobj_jsvars.js, names and constants only, on the other two.
SCRIPTS = {
    "m4300-24x": """
        f7f6a5894f1d19ddad6fa392b2ece2c5e578cbf7da4ea805b6885eb6985b6e3d jquery-3.5.1.min.js
        76124c6e150af9c2b5530e3af1d61300245267a0c2297ffe6008b3bf59593e25 xui_common.js
        45273d8994bce16952cc1a7e72762bbb6937a446c0f179de177729f751852255 _xeobj_jsvars.js
        eeb46484b7186b44ef605b73414622f7f5ca9a81829080eba63ed13f869ef4ad _xeobj_enum.js
        1ae22b6a6b28f092da7a88bc7382e9e8c2b4cde65efaf6c2022b1ad29cefa6ed xui_submit.js
        fb970f9d8a7c3873b156432b5a2f787d11132303f12ba49c1c4aad2630247376 xui_shed.js
        af9b4b1f66bbb60fcd9e0600e8406488ea4e6479075671f4ed45c0593868e1bd xui_map.js
        3292bba5ec80da88ebe878d1771f1c514690e5a897b85a72a5f012500af11698 xui_load.js
        2c7d8055c2cea66999dcb3b44d16db62a7b0808054d518fcda11b75ce75f1b99 xui_oem.js
        1d1da8102a74ee37944b47d15e2b6f04513933ac2b1d016d7fbe7c33612f980b xui_oem_util.js
        7524a691a44fc1466c05fc1eed9382e8519e0e7e9489d96cff6dfb156f4ebc73 NetGearGlobalJS.js
        b5bfd40dbc2a81fd378c18e4e6a864b45c994931cc3cfd2479f72f2226adca2f NetGearAppJS.js
    """,  # noqa: E501
    "gsm7252ps": """
        4b830a11989170c9eeabbe5d036e5a174730301c5a274a18c501d18671afdf50 xui_common.js
        45273d8994bce16952cc1a7e72762bbb6937a446c0f179de177729f751852255 _xeobj_jsvars.js
        2be7371ce0dc9199896aac30e70fbcb6e4e007318343ee48408450abcbd235d1 _xeobj_enum.js
        0575c44c898fd94b3aa1987e6346e4f6674b0728f5e7f4907ad1e76ed9d42fc6 xui_submit.js
        0fd7b497f066becaf0ddd771ac96440c28a4843300a812dc141489439f60f1c0 xui_shed.js
        af9b4b1f66bbb60fcd9e0600e8406488ea4e6479075671f4ed45c0593868e1bd xui_map.js
        f7c133fc89c6c9c6a18be160832fef6694347de4d5081a612c35ac67505090e1 xui_load.js
        2c7d8055c2cea66999dcb3b44d16db62a7b0808054d518fcda11b75ce75f1b99 xui_oem.js
        b760c6a381106cc03ec2da17f1c8f723b58467137a358337cd85399863ffc3b3 xui_oem_util.js
        6dbeff8fc4d8a6b6c992ccdf225c8516288bb2e86669427b1650f95b2a473355 _xe_portPvidConfiguration.js
        f30bada3b8192478301cfcda8cb63a80df46b5b6a2b0a6d071d0ef3ab6a5e45f NetGearGlobalJS.js
        8c4d224136ce9b69d78af9790abe77cb8399460d5d2e0866751868c78cdb1dda NetGearAppJS.js
    """,  # noqa: E501
    "gsm7228ps": """
        f7f6a5894f1d19ddad6fa392b2ece2c5e578cbf7da4ea805b6885eb6985b6e3d jquery-3.5.1.min.js
        a6f239842c24457c4bd4f0d09778f71d312d116e4b80ebde57fa7aa4bdc541a4 chosen.jquery.js
        51eb4b89f75e0d1d63a43a7124eb73678a84fd5793dab87213ef1a8c01d15523 xui_enhancements.js
        4b830a11989170c9eeabbe5d036e5a174730301c5a274a18c501d18671afdf50 xui_common.js
        45273d8994bce16952cc1a7e72762bbb6937a446c0f179de177729f751852255 _xeobj_jsvars.js
        ca113d62416445ebc3592e518cf3dfd1cbdcba3b25535035394a91dfa54642b2 _xeobj_enum.js
        0575c44c898fd94b3aa1987e6346e4f6674b0728f5e7f4907ad1e76ed9d42fc6 xui_submit.js
        a0883508050a2a9b7a15211a7b7ea2d769acf1968323b108964478cff18f3526 xui_shed.js
        af9b4b1f66bbb60fcd9e0600e8406488ea4e6479075671f4ed45c0593868e1bd xui_map.js
        fb847f5fd318bdf9fc521564ec6585502b7136ec71883769994d08620c19e4ec xui_load.js
        2c7d8055c2cea66999dcb3b44d16db62a7b0808054d518fcda11b75ce75f1b99 xui_oem.js
        b760c6a381106cc03ec2da17f1c8f723b58467137a358337cd85399863ffc3b3 xui_oem_util.js
        3587273f104bdbcb61cf275d39e319436c0ecd54ccab4a26b4bd4c5ff31c81c8 _xe_portPvidConfiguration.js
        e74bcb2d51cd3a9c58c566f3f3ce7800523b7c7f76719e058dfb479dc2c973fc NetGearGlobalJS.js
        397d4ea1a251e71294081d53663f02159b996f2d55993da613de8716b7abe535 NetGearAppJS.js
        28ce75d953678c4942df47a11707a15e3c756021cf89090e3e6aa7ad6b6971c3 jquery-ui-1.12.1.min.js
        69ea08d5d36fb38ba414924b495730f2f2c2c2834876db9c8ebb22bc71713f39 jquery.nanoscroller.min.js
    """,  # noqa: E501
}

#: What a VLAN cell says when the list is too long for it.
TOO_LONG = "Exceeded data limit to display"
RUNS: dict[str, dict[str, str]] = {
    "apply": {"vlan": "4007"},
    # What getButtonStyle answers is assumed, so both kinds of button are tried.
    "apply_text_button": {"vlan": "4007", "style": "button"},
    "apply_list_too_long": {"vlan": "4007", "member": TOO_LONG},
}
PORTS = {"m4300-24x": "1/0/5", "gsm7252ps": "1/0/6", "gsm7228ps": "1/xg49"}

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
  setTimeout(function () {  // the S3300's scripts finish the page after this event
    var sent = [];
    try { sent = drive(); } catch (e) { problems.push(String(e.stack)); }
    var out = document.createElement("pre");
    out.textContent = "@@" + JSON.stringify({ sent: sent, problems: problems }) + "@@";
    document.body.append(out);
  }, 1500);
});
"""


def _lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip()]


def load_scripts(directory: Path, model: str) -> dict[str, str]:
    wanted = {
        name: sha for sha, name in (line.split() for line in _lines(SCRIPTS[model]))
    }
    found = {
        hashlib.sha256(f.read_bytes()).hexdigest(): f for f in directory.glob("*.js")
    }
    missing = [name for name, sha in wanted.items() if sha not in found]
    if missing:
        raise SystemExit(f"{directory}: no file with the recorded SHA-256: {missing}")
    return {n: found[sha].read_text("latin-1") for n, sha in wanted.items()}


def build_page(model: str, scripts: dict[str, str], run: dict[str, str]) -> str:
    """The captured page, with every script inlined instead of fetched."""

    def tag(source: str) -> str:
        return "<script>" + source.replace("</script", "<\\/script") + "</script>\n"

    # The translated texts (nav_nls.js): each one is its own name here.
    texts = sorted(set(re.findall(r"js_NLS_\w+", "".join(scripts.values()))))
    names = "".join(f"var {t} = {json.dumps(t)};" for t in texts)
    head = tag(f"var RUN = {json.dumps(run)};{STUBS}{names}")
    for name, source in scripts.items():
        head += tag(source)
        if name.startswith("jquery-3"):
            head += tag("jQuery.fn.nanoScroller = nothing;")  # a scroll bar
        if name == "xui_common.js":
            head += tag("xuiDocWrite = xuiIncludeJSFile = nothing;")
    page = (FIXTURES / PAGES[model]).read_text("latin-1")
    page = re.sub(r"<script[^>]*\bsrc=.*?</script>|<link[^>]*>", "", page, flags=re.I)
    page = re.sub(r"<script[^>]*>xuiIncludeCommonJSFiles.*?</script>", "", page)
    if "member" in run:
        row = re.escape(run["port"]).replace("/", "(?:/|&#x2F;)")
        page, changed = re.subn(
            rf'(v_1_2_1 VALUE="{row}".*?v_1_2_41 VALUE=")[^"]*',
            rf"\g<1>{run['member']}",
            page,
            count=1,
            flags=re.S,
        )
        assert changed == 1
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
    note = "Written by tests/browser_pvid_form.py; not a capture from a switch."
    models = []
    for model, page in PAGES.items():
        scripts = load_scripts(args.script_dir, model)
        runs = []
        for name, extra in RUNS.items():
            if "member" in extra and model == "gsm7252ps":
                continue  # its page has no such column
            run = {"port": PORTS[model], **extra}
            sent = submit(args.chromium, build_page(model, scripts, run))
            runs.append(f"   {json.dumps(name)}: {json.dumps({'run': run, **sent})}")
        models.append(
            f' {json.dumps(model)}: {{\n  "page": {json.dumps(page)},\n  "runs": {{\n'
            + ",\n".join(runs)
            + "\n  }\n }"
        )
    sys.stdout.write(
        f'{{\n "note": {json.dumps(note)},\n' + ",\n".join(models) + "\n}\n"
    )


if __name__ == "__main__":
    main()

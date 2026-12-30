# tests/browser_vlan_forms_gsm7228ps.py
"""Record what the S3300-52X VLAN page submits, by pressing its buttons.

Serves the captured page, unchanged, and the switch's own scripts from a web server
on 127.0.0.1, opens it in a headless Chromium inside a frame, as the switch does,
and records each POST the server receives. Not a test: it wrote
``fixtures/http/gsm7228ps_vlan_submitted_forms.json``, which
``test_http_gsm7228ps_vlan_evidence.py`` compares the writer and emulator with.

    python tests/browser_vlan_forms_gsm7228ps.py CHROMIUM SCRIPT_DIR... > forms.json

The scripts are NETGEAR's and are not in this repository. Put them in the
SCRIPT_DIRs under any name: they are found by the SHA-256 in
``fixtures/http/fastpath_vlan_scripts.json``. No switch is contacted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

FIXTURES = Path(__file__).parent / "fixtures" / "http"
PAGE = "gsm7228ps_vlan_configuration_live.html"
PATH = "/vlanConfiguration.html"
MANIFEST = "fastpath_vlan_scripts.json"

_ADD = {"button": "6_1_1", "vlan": "4007", "name": "throwaway"}
RUNS: dict[str, dict[str, Any]] = {
    "add": _ADD,
    "add_blank_name": {**_ADD, "name": ""},
    "add_blank_name_short_id": {**_ADD, "vlan": "7", "name": ""},
    "delete": {"button": "6_1_2", "rows": ["2203"]},
    "delete_two": {"button": "6_1_2", "rows": ["5", "2203"]},
    "delete_default": {"button": "6_1_2", "rows": ["1"]},
    # The box "Reset Configuration" ticked: what the reset looks like when sent.
    "add_reset_ticked": {**_ADD, "reset": True},
    "delete_reset_ticked": {"button": "6_1_2", "rows": ["2203"], "reset": True},
    # The page's own copy of the button, which it hides: a page opened by itself.
    "add_inner_button": {**_ADD, "inner": True},
    "delete_inner_button": {"button": "6_1_2", "rows": ["2203"], "inner": True},
    "add_text_button": {**_ADD, "style": "button"},
    "delete_text_button": {"button": "6_1_2", "rows": ["2203"], "style": "button"},
}

# The scripts the page asks for that were not captured, by path. None of these can
# change a field, except by refusing a value, which would stop the submit.
STAND_INS = {
    # Errors and complaints are sent to the server, which records them.
    "/scripts/xui_debug.js": """
function problem(s) {
  var r = new XMLHttpRequest();
  r.open("POST", "/__problem", false); r.send(String(s));
}
window.addEventListener("error", function (e) {
  if (e.message) problem(e.message + " " + e.filename + ":" + e.lineno);
});
var xLog = { init: function () {}, time: function () {}, trace: function () {},
             report: function () {}, error: problem };
function xLogSet() {}
""",
    "/scripts/xui_error.js": "",  # xui_enhancements.js defines it again, captured
    "/scripts/xui_types.js": "function xuiTypesInit() {}",
    "/scripts/_xeobj_validate.js": """
var xeValData = {};
function jScriptValidate() { return null; }
function jScriptValidateMinMax() { return null; }
function jScriptValidateMapIdToVal() { return null; }
""",
    "/scripts/_xeobj_buttonStyles.js": """
function getButtonStyle() { return parent.RUN.style || "image"; }
function getButtonPrefix() { return ""; }
function getButtonSuffix() { return ""; }
""",
    "/scripts/xui_jspagination.js": "",
    "/scripts/_xeobj_refresh_profiles.js": "",
    "/scripts/range_type.js": "function range_type_LoadStart() {}",
    "/base/js/browser.js": "var is_ie = false, is_ie6 = false, is_ie7 = false;",
}
#: Captured from another switch, the M4300-24X: names and constants only.
FROM_M4300 = {"/scripts/_xeobj_jsvars.js": "/v1/scripts/_xeobj_jsvars.js"}

FRAME = """<!DOCTYPE html><html><head>
<script src="/base/js/jquery-3.5.1.min.js"></script>
<script src="/base/js/jquery-ui-1.12.1.min.js"></script>
<script src="/base/js/jquery.nanoscroller.min.js"></script>
<script>
var RUN = @RUN@;
// The outer page is not captured. The page copies its buttons into the outer
// page's ButtonsDiv, through window_ref, and asks it to move a scroll bar.
document.window_ref = window;
function horizScrollRelocation() {}
function report(what) {
  var r = new XMLHttpRequest();
  r.open("POST", "/__problem", false); r.send(what);
}
function next() { location.replace("@NEXT@"); }
var loaded = false;
function drive(frame) {
  if (loaded) { setTimeout(next, 500); return; }  // the answer to the submit
  loaded = true;
  setTimeout(function () { report("nothing was submitted"); next(); }, 30000);
  var w = frame.contentWindow, d = w.document;
  function box(xid) { return d.querySelector('INPUT[xid="' + xid + '"]'); }
  if (RUN.vlan) {
    var typed = { v_g_2_1_1: RUN.vlan, v_g_2_1_2: RUN.name };
    for (var name in typed) {
      var text = d.querySelector('INPUT[type=text][name="' + name + '"]');
      text.value = typed[name];
      w.NetGearGlobalJS_EventEnd("onkeypress", text, null);
    }
  }
  (RUN.rows || []).forEach(function (vlan) {
    Array.from(d.querySelectorAll('INPUT[xid="2_1_1"]')).find(function (n) {
      return n.value === vlan;
    }).closest("tr").querySelector("INPUT[xgc]").click();
  });
  if (RUN.reset) {
    box("1_1_1").parentNode.querySelector("INPUT[type=checkbox]").click();
    document.querySelector("a.msgButton a").click();  // "Are you sure": OK
  }
  var button = (RUN.inner ? d : document).querySelector(
    'INPUT[xid="' + RUN.button + '"]').parentNode.querySelector(
    "INPUT[type=image], INPUT[type=button]");
  if (button.disabled) report("button " + RUN.button + " is off");
  button.click();
  var shown = document.getElementById("alertDialogShortDescription");
  if (shown) report("alert: " + shown.textContent);
}
</script></head><body class="mainPageBody">
<div id="ButtonsDiv"></div>
<iframe name="maincontent" id="maincontent" src="@PATH@" width="1200" height="900"
 onload="try { drive(this) } catch (e) { report(e.stack) }"></iframe>
</body></html>"""


def load_scripts(directories: list[Path]) -> dict[str, bytes]:
    """``{path on the switch: content}``, for every captured script."""
    manifest = json.loads((FIXTURES / MANIFEST).read_text())["scripts"]
    by_model = {
        model: {s["path"]: s["sha256"] for s in manifest if s["model"] == model}
        for model in ("gsm7228ps", "m4300-24x")
    }
    wanted = dict(by_model["gsm7228ps"])
    for path, other in FROM_M4300.items():
        wanted[path] = by_model["m4300-24x"][other]
    found = {
        hashlib.sha256(f.read_bytes()).hexdigest(): f
        for directory in directories
        for f in directory.glob("*.js")
    }
    missing = [path for path, digest in wanted.items() if digest not in found]
    if missing:
        raise SystemExit(f"no file with the recorded SHA-256 for: {missing}")
    return {path: found[digest].read_bytes() for path, digest in wanted.items()}


def record(
    chromium: str, scripts: dict[str, bytes], runs: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Open one outer page per run, one after the other, in one browser."""
    names = list(runs)
    results: dict[str, Any] = {}
    done = threading.Event()
    answer = (FIXTURES / PAGE).read_bytes()

    def outer(index: int) -> bytes:
        run = runs[names[index]]
        results[names[index]] = {"run": run, "sent": [], "problems": []}
        frame = FRAME.replace("@RUN@", json.dumps(run)).replace("@PATH@", PATH)
        return frame.replace("@NEXT@", f"/run/{index + 1}").encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def reply(self, status: int, kind: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == f"/run/{len(names)}":
                self.reply(200, "text/html", b"")
                done.set()
            elif self.path.startswith("/run/"):
                index = int(self.path.rpartition("/")[2])
                self.reply(200, "text/html", outer(index))
            elif self.path == PATH:
                self.reply(200, "text/html", answer)
            elif self.path in scripts:
                self.reply(200, "text/javascript", scripts[self.path])
            elif self.path in STAND_INS:
                self.reply(200, "text/javascript", STAND_INS[self.path].encode())
            else:
                if self.path.endswith(".js"):
                    current()["problems"].append(f"no such script: {self.path}")
                self.reply(404, "text/plain", b"")

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            if self.path == "/__problem":
                current()["problems"].append(body)
                self.reply(200, "text/plain", b"")
                return
            fields = [list(f) for f in parse_qsl(body, keep_blank_values=True)]
            current()["sent"].append({"action": self.path, "fields": fields})
            self.reply(200, "text/html", answer)

    def current() -> dict[str, Any]:
        result = results[list(results)[-1]]
        assert isinstance(result, dict)
        return result

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        browser = subprocess.Popen(
            [
                chromium,
                "--headless",
                "--disable-gpu",
                "--proxy-server=127.0.0.1:9",  # nothing can leave this machine
                f"--user-data-dir={profile}",
                "--remote-debugging-port=0",  # keeps it open until terminated
                f"http://127.0.0.1:{server.server_port}/run/0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            if not done.wait(600):
                raise SystemExit(f"stuck after {json.dumps(results)}")
        finally:
            browser.kill()
            browser.wait()
            server.shutdown()
            server.server_close()
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("chromium", help="path of a Chromium binary")
    parser.add_argument("script_dirs", type=Path, nargs="+")
    args = parser.parse_args()
    scripts = load_scripts(args.script_dirs)
    note = "Written by tests/browser_vlan_forms_gsm7228ps.py; not sent to a switch."
    runs = [
        f"  {json.dumps(name)}: {json.dumps(result)}"
        for name, result in record(args.chromium, scripts, RUNS).items()
    ]
    sys.stdout.write(
        f'{{\n "note": {json.dumps(note)},\n "page": {json.dumps(PAGE)},\n'
        ' "runs": {\n' + ",\n".join(runs) + "\n }\n}\n"
    )


if __name__ == "__main__":
    main()

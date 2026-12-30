# tests/browser_gs110emx_vlan_forms.py
"""Record what the GS110EMX VLAN page submits, by pressing its buttons.

Loads the captured page with the switch's own scripts in a headless Chromium,
types a VLAN or ticks a row, presses Add or Delete and records what is sent. Not a
test: it wrote ``fixtures/http/gs110emx_vlan_submitted_forms.json``, which
``test_http_gs110emx_vlan_evidence.py`` compares the writer and emulator with.

    python tests/browser_gs110emx_vlan_forms.py SCRIPT_DIR CHROMIUM > forms.json

The scripts are NETGEAR's and are not in this repository. Put them in SCRIPT_DIR
under any name: they are found by the SHA-256 in
``fixtures/http/gs110emx_vlan_scripts.json``, which also says where on the switch
each one is served. No switch is contacted.

The page runs in a frame, as on the switch: the outer document holds the buttons
and the confirmation box. That outer document was never captured, so ``OUTER`` is
a stand-in with only the elements the scripts look up. The menu in it is drawn by
the switch's own ``getSubTree``.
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
PAGE = "gs110emx_cf8021q.html"
MANIFEST = "gs110emx_vlan_scripts.json"

# In the order the page loads them.
SCRIPTS = ("frame.js", "function.js")

RUNS: dict[str, dict[str, object]] = {
    "add": {"type": "4007", "press": ["btn_Add"]},
    "delete": {"tick": ["121"], "press": ["btn_Delete", "btn_OK"]},
    "delete_not_confirmed": {"tick": ["121"], "press": ["btn_Delete", "closeBtn"]},
    "delete_two": {"tick": ["99", "121"], "press": ["btn_Delete", "btn_OK"]},
    "delete_default": {"tick": ["1"], "press": ["btn_Delete", "btn_OK"]},
    # The page's radio button, which erases every VLAN. The writer must never
    # send this, so what it looks like has to be known.
    "turn_off": {"radio": "Disable", "press": ["btn_OK", "btn_Apply"]},
    # The same page as the switch would render it with 802.1Q VLANs off: only the
    # attribute the page's selectObj() reads is changed. ASSUMED, not a capture.
    "turn_on": {
        "shown": "Disable",
        "radio": "Enable",
        "press": ["btn_OK", "btn_Apply"],
    },
}

OUTER = """<!DOCTYPE html><html><head><title>outer</title>SCRIPTS</head><body>
<input type="hidden" id="gambit" value="GAMBITTOKEN">
<div id="tableStyle"><div id="Tree"><div id="treeFrame"></div></div>
<iframe name="maincontent" id="maincontent" width="900" height="900"></iframe>
<div id="ButtonsDiv"></div></div>
<div id="popUp_overlay"></div>
<div id="popUp"><div id="popUp_text"></div><div id="popUp_head"></div>
<div id="popUp_bodyText"></div><div id="popUp_footer">
<div id="comfirmBtn"><button id="btn_OK">OK</button></div>
<button id="closeBtn">Close</button></div></div>
DRIVER</body></html>"""

DRIVER = """
"use strict";
var problems = [], sent = [], said = [];
window.onerror = function (m, u, line) { problems.push(m + " (line " + line + ")"); };
function wait() { return new Promise(function (done) { setTimeout(done, 50); }); }
function press(id) {
  var button = document.getElementById(id);
  if (!button || button.className === "buttonsOff") {
    problems.push("button " + id + " is off");
    return;
  }
  button.click();
  // What the confirmation box says, when it is open.
  if (document.getElementById("popUp").style.display === "block")
    said.push(document.getElementById("popUp_head").textContent);
}
async function drive(frame) {
  var win = frame.contentWindow, doc = win.document;
  // A form sends what FormData lists, which leaves out every disabled control.
  win.HTMLFormElement.prototype.submit = function () {
    sent.push({ method: this.method, action: this.getAttribute("action"),
                fields: Array.from(new win.FormData(this).entries()) });
  };
  if (RUN.type) {
    var box = doc.getElementById("idSetInput");
    box.value = RUN.type;
    box.dispatchEvent(new win.KeyboardEvent("keyup"));
    await wait();  // checkForNumber() blanks a bad value from a timer
  }
  (RUN.tick || []).forEach(function (vid) {
    Array.from(doc.querySelectorAll("tr.vlanID")).find(function (row) {
      return row.cells[1].textContent === vid;
    }).querySelector("input").click();
  });
  if (RUN.radio) {
    doc.querySelector('input[name="status"][value="' + RUN.radio + '"]').click();
    said.push(document.getElementById("popUp_head").textContent);
  }
  for (var id of RUN.press) { press(id); await wait(); }
}
getSubTree("802.1Q");
var frame = document.getElementById("maincontent");
frame.onload = async function () {
  frame.contentWindow.onerror = window.onerror;
  try { await drive(frame); } catch (e) { problems.push(String(e.stack)); }
  var out = document.createElement("pre");
  out.textContent = "@@" + JSON.stringify(
    { said: said, sent: sent, problems: problems }) + "@@";
  document.body.append(out);
};
// Not srcdoc: with virtual time, that never finishes loading.
frame.contentDocument.open();
frame.contentDocument.write(PAGE);
frame.contentDocument.close();
"""


def load_scripts(directory: Path) -> list[str]:
    manifest = json.loads((FIXTURES / MANIFEST).read_text())["scripts"]
    wanted = {s["path"].rpartition("/")[2]: s["sha256"] for s in manifest}
    found = {
        hashlib.sha256(f.read_bytes()).hexdigest(): f for f in directory.glob("*.js")
    }
    missing = [name for name in SCRIPTS if wanted[name] not in found]
    if missing:
        raise SystemExit(f"{directory}: no file with the recorded SHA-256: {missing}")
    return [found[wanted[name]].read_text("latin-1") for name in SCRIPTS]


def build_page(scripts: list[str], run: dict[str, object]) -> str:
    """The captured page in its frame, with every script inlined."""

    def tag(source: str) -> str:
        return "<script>" + source.replace("</script", "<\\/script") + "</script>\n"

    inlined = "".join(tag(source) for source in scripts)
    page = (FIXTURES / PAGE).read_text("latin-1")
    shown = run.get("shown", "Enable")
    page = page.replace('data-select-value="Enable"', f'data-select-value="{shown}"')
    page = re.sub(r"<script src=.*?</script>\n|<link[^>]*>", "", page)
    page = page.replace("<head>", "<head>" + inlined, 1)
    literal = json.dumps(page).replace("</", "<\\/")
    driver = tag(f"var RUN = {json.dumps(run)};\nvar PAGE = {literal};") + tag(DRIVER)
    return OUTER.replace("SCRIPTS", inlined).replace("DRIVER", driver)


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
    note = (
        "Written by tests/browser_gs110emx_vlan_forms.py; not a capture from a switch."
    )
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

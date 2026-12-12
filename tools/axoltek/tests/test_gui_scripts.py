# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Browser-free guard for the GUI's inline JavaScript.

A real-browser failure (blank language selector, dead theme toggle, tutorial not opening)
was caused by a single-backslash `\\n` in the embedded JS: the non-raw Python string that
holds the dashboard turned it into a real newline, splitting a JS string literal and
throwing `SyntaxError` — which aborts the ENTIRE inline <script>, so nothing wires up.

This renders the real served dashboard and runs `node --check` on every inline <script>,
catching that whole class of bug without a browser. Skipped if node is unavailable.
"""

import re
import sys
import shutil
import subprocess
import threading
import urllib.request
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[2]  # .../tools
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

_NODE = shutil.which("node")


@pytest.mark.skipif(_NODE is None, reason="node not available for JS syntax check")
def test_gui_inline_scripts_have_valid_syntax(tmp_path):
    import gui_server as g

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    srv = None
    port = None
    for p in range(9300, 9360):
        try:
            srv = g.GuiServer(("127.0.0.1", p), g.OrchestratorHandler)
            port = p
            break
        except OSError:
            continue
    assert srv is not None, "could not bind a loopback port for the GUI test"

    g.ALLOWED_HOSTS.update({f"127.0.0.1:{port}", f"localhost:{port}"})
    g.SESSION_COOKIE = f"axoltek_session_{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cookie = f"{g.SESSION_COOKIE}={g.SESSION_TOKEN}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/",
            headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie},
        )
        html = opener.open(req, timeout=30).read().decode("utf-8", "replace")
    finally:
        srv.shutdown()

    scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", html, re.S)
    assert len(scripts) >= 2, f"expected the i18n + main inline scripts, found {len(scripts)}"

    for i, body in enumerate(scripts):
        js = tmp_path / f"gui_inline_{i}.js"
        js.write_text(body, encoding="utf-8")
        r = subprocess.run([_NODE, "--check", str(js)], capture_output=True, text=True)
        assert r.returncode == 0, f"GUI inline script #{i} has a syntax error:\n{r.stderr}"

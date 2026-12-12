# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""GUI "Audit evidence pack" section: routes, gating, markup and i18n (lane COMPLIANCE)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import patch

import gui_server as gs
from test_gui_credentialed import _handler, make_eng, post

from axoltek.governance import evidence_pack as EP
from axoltek.i18n import CATALOG


def get(path, eng):
    h, out = _handler(path)
    sent = {}

    def send_file(_h, real, name, ctype="application/zip"):
        sent["path"], sent["name"] = real, name
        out["code"] = 200
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)), patch.object(gs, "g1_send_file", send_file):
        h.do_GET()
    out["sent"] = sent
    return out


def test_build_then_download(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    lines = []
    monkeypatch.setattr(gs, "append_log", lambda s, *a, **k: lines.append(s))
    out = post("/api/audit-evidence-pack/build", {"engagementDir": "x"}, eng)
    assert out["code"] in (None, 200) and out["data"]["ok"], out
    d = out["data"]
    assert EP.PACK_NAME_RE.fullmatch(d["file"]) and re.fullmatch(r"[0-9a-f]{64}", d["manifestSha256"])
    assert d["message_key"] == "gui.api.aep_built"
    pack = eng / "report" / d["file"]
    assert EP.verify_audit_evidence_pack(pack, manifest_sha256=d["manifestSha256"])["ok"]
    assert any(d["manifestSha256"] in s for s in lines)
    assert gs.MAINT["name"] is None
    got = get(f"/api/audit-evidence-pack/download?eng=x&file={d['file']}", eng)
    assert got["sent"]["name"] == d["file"]


def test_download_refuses_other_names(tmp_path):
    eng = make_eng(tmp_path)
    (eng / "report").mkdir()
    (eng / "report" / "auditor-pack-20260101T000000Z.zip").write_bytes(b"x")
    for name in ("../scope.json", "auditor-pack-20260101T000000Z.zip", "audit-evidence-pack-1.zip",
                 "audit-evidence-pack-20260101T000000Z.zip"):
        out = get(f"/api/audit-evidence-pack/download?eng=x&file={name}", eng)
        assert out["code"] == 404 and not out["sent"], name
        assert out["data"]["message_key"] == "gui.api.aep_not_found"


def test_failure_reason_has_no_local_path(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    secret = str(tmp_path / "Users" / "someone")

    def boom(*a, **k):
        raise OSError(f"denied: '{secret}'")
    monkeypatch.setattr(EP, "build_audit_evidence_pack", boom)
    lines = []
    monkeypatch.setattr(gs, "append_log", lambda s, *a, **k: lines.append(s))
    out = post("/api/audit-evidence-pack/build", {"engagementDir": "x"}, eng)
    assert out["code"] == 500 and out["data"]["message_key"] == "gui.api.aep_failed"
    assert "someone" not in json.dumps(out["data"]) + "\n".join(lines)
    assert gs.MAINT["name"] is None


def test_refused_while_busy(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    monkeypatch.setitem(gs.MAINT, "name", "Something else")
    out = post("/api/audit-evidence-pack/build", {"engagementDir": "x"}, eng)
    assert out["code"] == 409


def test_routes_are_registered_and_gated():
    assert gs.G1_POST_ROUTES["/api/audit-evidence-pack/build"] is gs.aep_post_build
    assert gs.G1_GET_ROUTES["/api/audit-evidence-pack/download"] is gs.aep_get_download
    assert "/api/audit-evidence-pack/build" in gs.AUP_GATED_POST_PATHS


def _page():
    src = Path(gs.__file__).read_text(encoding="utf-8")
    return src


def test_markup_keys_and_help_exist():
    src = _page()
    sec = src[src.index('id="aep-section"'):src.index("</section>", src.index('id="aep-section"'))]
    for key in re.findall(r'data-i18n="([^"]+)"', sec):
        assert key in CATALOG, key
    assert 'data-help="auditevidencepack"' in sec
    for part in ("title", "what", "when", "safe", "skip"):
        assert f"help.auditevidencepack.{part}" in CATALOG
    for fn in ("aepBuild", "aepDownload"):
        assert f'data-onclick="{fn}()"' in sec and f"async function {fn}()" in src
    for key in ("aep.building", "aep.done", "aep.chains_intact", "aep.chains_problems", "aep.build_first",
                "aep.downloaded", "gui.api.aep_built", "gui.api.aep_failed", "gui.api.aep_not_found"):
        assert key in CATALOG


def test_status_text_is_set_with_textcontent_only():
    src = _page()
    js = src[src.index("async function aepBuild()"):src.index("function cwInit()")]
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js

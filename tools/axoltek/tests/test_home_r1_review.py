# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""v2.9.8 R1 review repairs.

* Remote (GUI) select inside the Universal Remote screens is default-deny: only the navigation lists
  (category picker, category menu, brand pickers, My remotes) take it; My remotes > a remote's button
  list and the HEATER WARNING card never do. A remote click accepted on one row is dropped when the
  highlight moves before it is consumed.
* The quick 9-brand sweep is only staged by the universal_remote RPC and by remote / voice launches:
  a START card on the device needs the physical press.
* Report rows: plain class words for Find my brand, the current menu path, sweep re-sends counted apart.
* NOTICE / LICENSES never show the MIT community project name; the release gate pins the library blob.
* Tutorial intro and Home Remotes section describe the v2.9.8 category picker in every locale.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from axoltek.home import libcatalog, libdata
from axoltek.rf import capture_findings
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]
TUT = ROOT / "docs" / "axoltek-tutorial"
LOCALES = ("en", "de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


# ============================================================================ quick sweep: staged only


def test_bridge_reports_a_staged_quick_sweep():
    bridge = db.AxoltekDeviceBridge("TEST_ONLY")
    bridge.cached_networks = []
    reply = {"status": "ok", "cmd": "universal_remote", "staged": True, "brands_sent": 0, "outcome": "staged",
             "summary": "Staged: press the wheel on the device to start the sweep.", "rf_sent": False}
    with patch.object(bridge, "send_rpc", return_value=reply):
        out = bridge.execute_command("universal_remote", {"menu": 4})
    assert out["staged"] is True and out["brands_sent"] == 0 and out["awaiting"] == "device_click_to_start"
    assert out["rf_sent"] is False and "press the wheel" in out["summary"]
    src = _read(ROOT / "tools" / "axoltek" / "rf" / "device_bridge.py")
    blk = src[src.index('if action == "universal_remote":'):]
    blk = blk[:blk.index("return out")]
    assert '"staged": staged' in blk and '"device_click_to_start"' in blk
    assert "Swept 8 IR Brands" not in blk


# ============================================================================ report rows
def test_find_report_uses_plain_class_words_and_current_path():
    rec = {"type": "home_find", "id": "f1", "class": "climate_off", "brand": "Mitsubishi", "sends": 2,
           "result": "bound", "verdict": "IR-CONTROLLABLE", "outcome": "BOUND", "severity": "Info"}
    f = capture_findings.analysis_to_finding(rec)
    blob = " ".join(str(v) for v in f.values())
    assert "climate_off" not in blob and "heat pump / air conditioner" in f["title"]
    assert "Home Remotes on the device" not in blob and "My remotes" in blob
    av = capture_findings.analysis_to_finding(dict(rec, **{"class": "av", "brand": "Yamaha"}))
    assert "soundbar / AV receiver" in av["title"]


def test_sweep_report_counts_resends_apart():
    rec = {"type": "home_sweep", "id": "s2", "class": "light", "brand": "Generic", "set_label": "Generic LED",
           "steps": 13, "sent": 13, "resends": 3, "result": "bound", "verdict": "IR-CONTROLLABLE",
           "outcome": "BOUND", "severity": "Info"}
    f = capture_findings.analysis_to_finding(rec)
    blob = " ".join(str(v) for v in f.values())
    assert "13 of 13" in blob and "3 single re-send" in blob
    old = dict(rec, resends=0)
    assert "re-send" not in " ".join(str(v) for v in capture_findings.analysis_to_finding(old).values())


# ============================================================================ licensing / release gate
def test_notice_never_shows_the_upstream_project_name():
    notice = _read(libdata.NOTICE)
    assert "smartir" not in notice.lower() and "[mit-community]" in notice
    assert not (libdata.LICENSES / "smartir.txt").exists()
    assert (libdata.LICENSES / "mit-community.txt").is_file()
    assert libcatalog.license_file("smartir") == "mit-community.txt"
    assert libcatalog.license_file("ha-irp") == "ha-irp.txt"
    assert libdata.check() == []


def test_release_gate_pins_the_library_blob():
    ps = _read(ROOT / "tools" / "Export-PublicRelease.ps1")
    m = re.search(r"'tools/axoltek/home/data/universal/all\.bin': \('AXLB', '([0-9a-f]{64})'\)", ps)
    assert m, "library blob is not pinned in the release gate"
    assert m.group(1) == hashlib.sha256(libdata.LIB_BIN.read_bytes()).hexdigest()
    gate = ps[ps.index("if rp in PINNED_DATA_BLOBS:"):]
    assert gate.index("PINNED_BLOB_MISMATCH") < gate.index("BLOCK_BINARY_EXT")
    assert "'.bin'" in ps                                   # every other .bin stays blocked


# ============================================================================ tutorial
def test_tutorial_intro_and_home_remotes_describe_the_category_picker():
    for lang in LOCALES:
        t = _read(TUT / lang / "infrared.md")
        assert "Find my code, Learn a remote, Power sweep" not in t, lang
        assert "Find my code、Learn a remote、Power sweep" not in t, lang
        assert "v2.9.6, 2. Universal Remote" not in t and "v2.9.6 から、2. Universal Remote" not in t, lang
        intro = t.split("<!-- feature:", 1)[0]
        assert "v2.9.8" in intro and "UNIVERSAL REMOTE" in intro, lang
        assert t.count("UNIVERSAL REMOTE") >= 4, lang
    en = _read(TUT / "en" / "infrared.md")
    assert "opens Home Remotes" not in en and "can still be started from the GUI" not in en

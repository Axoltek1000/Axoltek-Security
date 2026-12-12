# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""v2.9.5 review (platform side): the capture-policy verdict and the NFC hint reach the GUI, the
tx_region / homefs device records reach the report's home_assist section (not a generic UNKNOWN
capture finding), and `pio run -t buildfs/uploadfs` is refused (it would hit the voice models).

Pure tests: no serial port is opened and nothing reaches hardware.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

import gui_server
from axoltek.home import report_log
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf.capture_findings import analysis_to_finding, commit_analyses
from axoltek.rf.device_bridge import AxoltekDeviceBridge

ROOT = Path(__file__).resolve().parents[3]
NEW_KEYS = ("dev29.an_saved_playable", "dev29.an_evidence_only", "dev29.sg_evidence_only", "dev29.nfc_hint")


@pytest.fixture
def bridge():
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.cached_networks = []
    return b


def test_subghz_scan_keeps_the_capture_policy_fields(bridge):
    reply = {"status": "ok", "outcome": "DONE", "signal_captured": True, "code_hex": "1A2B3C", "bit_length": 66,
             "encoding": "OOK fixed-length (66-bit frame)", "rf_class": "ROLLING", "playable": False,
             "vault": "evidence_only", "presses_captured": 3, "note": "Kept as evidence only"}
    with patch.object(bridge, "send_rpc", side_effect=lambda p, **k: dict(reply)):
        out = bridge.execute_command("subghz_scan", {"duration_ms": 30000})
    sg = out["subghz"]
    assert sg["rf_class"] == "ROLLING" and sg["playable"] is False and sg["vault"] == "evidence_only"
    assert sg["presses_captured"] == 3 and sg["note"] == "Kept as evidence only"


def test_nfc_scan_keeps_the_nothing_found_hint(bridge):
    reply = {"status": "ok", "detected": False, "outcome": "NOTHING FOUND", "pn532_ready": True,
             "hint": "13.56 MHz only: 125 kHz fobs are not readable"}
    with patch.object(bridge, "send_rpc", side_effect=lambda p, **k: dict(reply)):
        out = bridge.execute_command("nfc_scan", {"duration_ms": 15000})
    assert out["nfc"]["hint"].startswith("13.56 MHz")


def test_gui_shows_evidence_only_and_hint_and_classify_destination():
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    assert 'tf("dev29.sg_evidence_only"' in src and "d.subghz.playable === false" in src
    assert 'tf("dev29.nfc_hint"' in src and "d.nfc.hint" in src
    assert 't("dev29.an_saved_playable"' in src and 't("dev29.an_evidence_only"' in src


def test_new_strings_are_in_the_catalogue_and_every_locale():
    for k in NEW_KEYS:
        assert k in CATALOG
    for loc in ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"):   # the 9 GUI locales
        p = Path(LOCALE_DIR) / f"{loc}.json"
        data = json.loads(p.read_text(encoding="utf-8"))
        for k in NEW_KEYS:
            assert data.get(k), f"{p.name} misses {k}"
        assert "{cls}" in data["dev29.sg_evidence_only"] and "{hint}" in data["dev29.nfc_hint"]


TX_REGION_REC = {"type": "tx_region", "id": "an-0007", "finding": "tx_region_changed", "old_region": "NZ",
                 "new_region": "EU", "source": "serial+typed+physical", "outcome": "DONE", "severity": "Medium",
                 "remediation": "Change it back to NZ."}


def test_tx_region_record_is_not_a_generic_unknown_capture_finding():
    f = analysis_to_finding(TX_REGION_REC)
    assert f["title"] == "Transmit region changed NZ -> EU"
    assert "UNKNOWN" not in f["title"] and f["check_id"] == "axoltek.home.tx_region"
    info = analysis_to_finding(dict(TX_REGION_REC, new_region="NZ", old_region="EU", severity="Info"))
    assert info["severity"] == "Info" and info["evidence_only"] == "true"
    hf = analysis_to_finding({"type": "homefs", "id": "an-0008", "finding": "homefs_formatted", "state": "OK",
                              "outcome": "DONE", "severity": "Info"})
    assert "homefs" in hf["title"] and "UNKNOWN" not in hf["title"]


def test_commit_routes_home_records_to_the_report_home_assist_section(tmp_path):
    eng = tmp_path / "eng"
    eng.mkdir()
    out = commit_analyses(str(eng), [TX_REGION_REC])
    assert out["ok"] and out["files"] == [] and out["home_log_rows"] == ["an-0007"]
    assert not (eng / "findings").exists() or not list((eng / "findings").glob("*.md"))
    # Committing the same record again does not log it twice.
    assert commit_analyses(str(eng), [TX_REGION_REC])["home_log_rows"] == []
    sec = report_log.load_section(eng, "NZ")
    assert len(sec["region_changes"]) == 1
    titles = {x["title"]: x["severity"] for x in sec["findings"]}
    assert titles.get("Transmit region changed NZ -> EU") == "Medium"


def test_commit_still_writes_capture_findings_alongside_home_records(tmp_path):
    eng = tmp_path / "eng"
    eng.mkdir()
    sub = {"type": "subghz", "id": "an-0001", "verdict": "FIXED", "severity": "High", "freq_mhz": 433.92,
           "presses": 3, "outcome": "DONE"}
    out = commit_analyses(str(eng), [sub, TX_REGION_REC])
    assert len(out["files"]) == 1 and out["home_log_rows"] == ["an-0007"]



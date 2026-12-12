# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Provenance guard: a production report (demo_mode=False) must NEVER render synthetic/demo
call-home telemetry, even if a stale demo file sits in the engagement's assets dir."""

import json
from pathlib import Path

from axoltek.report.model import build_report_model

_SYNTH_CONN = {
    "connections": [
        {"proto": "tcp", "local_ip": "192.168.1.50", "local_port": 51236,
         "remote_ip": "198.51.100.23", "remote_port": 443, "state": "ESTABLISHED", "pid": 4412},
    ],
    "processes": {"4412": {"pid": 4412, "name": "updater_svc.exe", "path": "C:\\Windows\\Temp\\updater_svc.exe",
                           "parent_pid": 1024, "sha256": "b9", "signed": False, "signer": "Unsigned"}},
}


def _engagement(tmp_path: Path, telemetry: dict) -> Path:
    eng = tmp_path / "engagement"
    (eng / "assets").mkdir(parents=True)
    (eng / "findings").mkdir()
    (eng / "scope.json").write_text(json.dumps({"engagementId": "ENG-T", "companyName": "T"}), encoding="utf-8")
    (eng / "assets" / "call-home-telemetry.json").write_text(json.dumps(telemetry), encoding="utf-8")
    return eng


def test_synthetic_telemetry_excluded_from_production_report(tmp_path):
    tel = dict(_SYNTH_CONN, synthetic=True)
    model = build_report_model(_engagement(tmp_path, tel), demo_mode=False)
    assert model["call_home_flows"] == [], "synthetic telemetry must not render in production"


def test_demo_mode_true_still_renders_marked_telemetry(tmp_path):
    tel = dict(_SYNTH_CONN, synthetic=True)
    model = build_report_model(_engagement(tmp_path, tel), demo_mode=True)
    assert len(model["call_home_flows"]) == 1, "demo mode may show demo telemetry"


def test_real_telemetry_renders_in_production(tmp_path):
    tel = dict(_SYNTH_CONN, synthetic=False)  # genuine capture, provenance-clean
    model = build_report_model(_engagement(tmp_path, tel), demo_mode=False)
    assert len(model["call_home_flows"]) == 1, "real telemetry must render"

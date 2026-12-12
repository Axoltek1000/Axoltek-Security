# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Invoke-ExpandedDiscovery.ps1 Module 7 merge of findings/telemetry-prereqs.json.

Runs only the Add-TelemetryCheck helper and the merge block (extracted from the script) under
pwsh / Windows PowerShell, so no host check is executed. Skipped when no PowerShell is present.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "Invoke-ExpandedDiscovery.ps1"
SHELLS = [s for s in ("pwsh", "powershell") if shutil.which(s)]


def _harness(tmp_path: Path) -> Path:
    src = SCRIPT.read_text(encoding="utf-8")
    fn = src[src.index("function Add-TelemetryCheck"):src.index("function Get-RegDword")]
    merge = src[src.index("$mergedChecks = [ordered]@{}"):src.index("Save-PostureJson ($telemetryDoc")]
    contract = tmp_path / "telemetry-prereqs.json"
    ps = (
        "param([switch]$DemoMode)\n$telemetryChecks = @()\n" + fn +
        f"\n$telemetryPath = '{contract}'\n"
        'Add-TelemetryCheck "D0-AWS-CLOUDTRAIL-MULTIREGION" "cloud" "trail" "not_assessed" "placeholder"\n'
        'Add-TelemetryCheck "D0-WIN-SYSMON" "windows" "sysmon" "pass" "this run"\n'
        'Add-TelemetryCheck "D0-WIN-AUDIT-4662" "windows" "dc" "not_assessed" "applies to domain controllers; this host is not a DC"\n'
        "$script:telemetryChecks[-1]['applicable'] = $false\n" + merge +
        "\n$telemetryDoc | ConvertTo-Json -Depth 5 -Compress\n")
    h = tmp_path / "merge.ps1"
    h.write_text(ps, encoding="utf-8")
    return h


def _run(shell: str, h: Path, demo: bool):
    args = [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(h)] + (["-DemoMode"] if demo else [])
    out = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.skipif(not SHELLS, reason="PowerShell not installed")
@pytest.mark.parametrize("shell", SHELLS)
def test_ps_merge_stamps_provenance_per_check(tmp_path, shell):
    h = _harness(tmp_path)
    prev = {"synthetic": True, "checks": [
        {"id": "D0-AWS-CLOUDTRAIL-MULTIREGION", "domain": "cloud", "description": "trail", "status": "pass",
         "evidence": "demo", "synthetic": True},
        {"id": "D0-WIN-SYSMON", "domain": "windows", "description": "sysmon", "status": "fail",
         "evidence": "real", "synthetic": False}]}
    (tmp_path / "telemetry-prereqs.json").write_text(json.dumps(prev), encoding="utf-8")
    # Demo run: never replaces the real SYSMON result; the demo cloud check stays stamped.
    doc = _run(shell, h, demo=True)
    ids = {c["id"]: c for c in doc["checks"]}
    assert ids["D0-WIN-SYSMON"]["status"] == "fail" and ids["D0-WIN-SYSMON"]["synthetic"] is False
    assert ids["D0-AWS-CLOUDTRAIL-MULTIREGION"]["synthetic"] is True and doc["synthetic"] is True
    # Real run: real checks replace demo ones (a real not_assessed beats a demo pass) and the
    # per-check stamps survive the PowerShell rebuild, so nothing demo is laundered.
    doc = _run(shell, h, demo=False)
    ids = {c["id"]: c for c in doc["checks"]}
    assert ids["D0-AWS-CLOUDTRAIL-MULTIREGION"]["status"] == "not_assessed"
    assert ids["D0-AWS-CLOUDTRAIL-MULTIREGION"]["synthetic"] is False
    assert ids["D0-WIN-SYSMON"]["status"] == "pass" and doc["synthetic"] is False
    assert ids["D0-WIN-AUDIT-4662"]["applicable"] is False and ids["D0-WIN-AUDIT-4662"]["status"] == "not_assessed"

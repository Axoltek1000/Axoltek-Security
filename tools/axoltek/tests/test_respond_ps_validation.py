# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Invoke-Tier2And3Validation.ps1 respond-lane tasks (S-5, S-6, DC-1, D-7) end to end.

Runs the real script against a temporary engagement folder. Nothing here reaches the network:
the egress task is exercised on its refusal path, the DB task with an out-of-scope connection
(skipped before any client runs), and the T3 tasks only write plans. Skipped without PowerShell.
"""

import json
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools" / "Invoke-Tier2And3Validation.ps1"
FIX = Path(__file__).parent / "fixtures" / "respond"
PWSH = shutil.which("pwsh") or shutil.which("powershell")

pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell not available")


def _engagement(tmp_path, approvals=None):
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "scope.json").write_text((FIX / "scope.sample.json").read_text(encoding="utf-8"), encoding="utf-8")
    if approvals is not None:
        (eng / "approvals.json").write_text(json.dumps({"tasks": approvals}), encoding="utf-8")
    return eng


def _run(eng, task, *extra, tier=None):
    tier = tier or (3 if task.startswith("T3-") else 2)
    cmd = [PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT),
           "-DomainTask", task, "-Tier", str(tier), "-EngagementDir", str(eng), "-Target", "127.0.0.1",
           "-PythonExe", sys.executable, *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    results = eng / "assets" / "tier23-validation-results.json"
    data = json.loads(results.read_text(encoding="utf-8-sig")) if results.exists() else []
    if isinstance(data, dict):
        data = [data]
    rec = next((r for r in data if r.get("taskId") == task), None)
    return proc, rec


def _t3(task):
    now = datetime.now(timezone.utc)
    return {"taskId": task, "tier": 3, "status": "APPROVED", "approvedBy": "Aroha Ngata (Identity)",
            "cisoSignoffBy": "Ben Lee (CISO)", "approvedAt": (now - timedelta(minutes=30)).isoformat(),
            "expiresAt": (now + timedelta(hours=3)).isoformat()}


@pytest.mark.parametrize("exe", ["pwsh", "powershell"])
def test_script_parses_on_ps7_and_ps51(exe):
    path = shutil.which(exe)
    if not path:
        pytest.skip(f"{exe} not available")
    ps = ("$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("
          f"'{SCRIPT}',[ref]$t,[ref]$e); $e.Count")
    out = subprocess.run([path, "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True, timeout=120)
    assert out.stdout.strip().splitlines()[-1] == "0", out.stdout + out.stderr


def test_script_is_ascii_and_keeps_existing_task_ids():
    raw = SCRIPT.read_bytes()
    assert all(b < 128 for b in raw) and not raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("ascii")
    for tid in ("T2-VLAN-ISOLATION-01", "T2-CRED-AUDIT-01", "T2-NHI-OAUTH-01", "T2-DB-HANDSHAKE-01", "T2-CLOUD-CSPM-01",
                "T2-EMAIL-SPOOFCHECK-01", "T2-APPSEC-SCAN-01", "T2-K8S-BENCH-01", "T2-HOST-PRIVESC-01", "T2-OT-BOUNDARY-01",
                "T2-CRYPTO-CIPHERS-01", "T2-AI-REDTEAM-01", "T3-HARDENING-FINAL-01", "T3-PURPLE-TELEMETRY-01",
                "T3-IAM-CANARY-01", "T3-NHI-CANARY-01", "T3-DB-CANARY-01", "T3-CLOUD-CANARY-01", "T3-EMAIL-CANARY-01",
                "T3-APPSEC-CANARY-01", "T3-K8S-CANARY-01", "T3-OT-CANARY-01", "T3-CRYPTO-CANARY-01", "T3-AI-CANARY-01",
                "T2-DB-RUNTIME-PRIV-01", "T2-EGRESS-POSTURE-01", "T3-TELEMETRY-REPLAY-01"):
        assert f'"{tid}" {{' in text
    assert "purple_team_canary=owasp_verify_safe" not in text


def test_egress_refused_without_soc_ticket(tmp_path):
    now = datetime.now(timezone.utc)
    eng = _engagement(tmp_path, approvals=[{"taskId": "T2-EGRESS-POSTURE-01", "tier": 2, "status": "APPROVED",
                                            "approvedBy": "Aroha Ngata", "approvedAt": now.isoformat(),
                                            "expiresAt": (now + timedelta(hours=4)).isoformat()}])
    proc, rec = _run(eng, "T2-EGRESS-POSTURE-01")
    assert rec, proc.stdout + proc.stderr
    assert rec["outcome"] == "NOT_EXECUTED" and "socDeconflictionTicket" in rec["summary"]
    assert not (eng / "findings" / "egress-posture.json").exists()


def test_db_runtime_priv_not_assessed_without_connections_or_scope(tmp_path):
    eng = _engagement(tmp_path)
    proc, rec = _run(eng, "T2-DB-RUNTIME-PRIV-01")
    assert rec["outcome"] == "NOT_EXECUTED" and "connections.json" in rec["summary"]
    (eng / "dbpriv").mkdir()
    (eng / "dbpriv" / "connections.json").write_text(json.dumps({"connections": [
        {"name": "offscope", "engine": "mysql", "host": "198.51.100.9", "port": 3306, "user": "axo_ro",
         "passwordEnv": "AXO_TEST_UNSET_PW"}]}), encoding="utf-8")
    proc, rec = _run(eng, "T2-DB-RUNTIME-PRIV-01")
    assert rec["outcome"] == "NOT_EXECUTED", proc.stdout + proc.stderr
    assert (eng / "dbpriv" / "raw" / "offscope.status").read_text(encoding="utf-8").strip() == "invalid"
    doc = json.loads((eng / "findings" / "db-runtime-privileges.json").read_text(encoding="utf-8"))
    assert "not inside scope" in doc["results"][0]["checks"][0]["evidence"]


def test_appsec_canary_uses_per_engagement_token_and_plans_honeytoken(tmp_path):
    eng = _engagement(tmp_path, approvals=[_t3("T3-APPSEC-CANARY-01")])
    proc, rec = _run(eng, "T3-APPSEC-CANARY-01")
    assert rec, proc.stdout + proc.stderr
    assert rec["outcome"] == "NOT_EXECUTED" and rec["taskId"] == "T3-APPSEC-CANARY-01"
    assert "purple_team_canary" not in rec["summary"]
    canary = json.loads((eng / "deception" / "engagement-canary.json").read_text(encoding="utf-8-sig"))
    assert "?" + canary["param"] + "=" in rec["summary"]
    assert canary["value"] not in rec["summary"]  # token value stays in the engagement file only
    reg = json.loads((eng / "deception" / "deception-register.json").read_text(encoding="utf-8"))
    assert reg["entries"][0]["type"] == "decoy_url" and "Honeytoken (decoy_url)" in rec["summary"]
    assert rec["evidence"]["deceptionRegister"] == "deception/deception-register.json"


def test_iam_canary_attestation_still_works_without_correlation_id(tmp_path):
    eng = _engagement(tmp_path, approvals=[])
    proc, rec = _run(eng, "T3-IAM-CANARY-01")
    assert rec["outcome"] == "NOT_EXECUTED" and "not planned" in rec["summary"]
    obs = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    proc, rec = _run(eng, "T3-IAM-CANARY-01", "-SiemAlertId", "INC-4711", "-SiemAnalyst", "Cara Smith (SOC)",
                     "-SiemObservedUtc", obs)
    assert rec["outcome"] == "TELEMETRY_VERIFIED", proc.stdout + proc.stderr
    assert rec["attestation"]["manualTrigger"] is True


def test_telemetry_replay_writes_plan_only(tmp_path):
    eng = _engagement(tmp_path, approvals=[_t3("T3-TELEMETRY-REPLAY-01")])
    proc, rec = _run(eng, "T3-TELEMETRY-REPLAY-01")
    assert rec["outcome"] == "NOT_EXECUTED", proc.stdout + proc.stderr
    assert "Replay plan R" in rec["summary"]
    plans = list((eng / "replay").glob("replay-plan-*.md"))
    assert len(plans) == 1
    assert rec["evidence"]["replayRun"] in plans[0].name

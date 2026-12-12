# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""End-to-end check of the discovery-lane sections of tools/ConvertTo-Findings.ps1.

Runs the correlator (PowerShell, local only) against the recorded fixture engagement in
fixtures/discovery/eng_fixture/ (ai-config-scan, telemetry-prereqs, S-3 AD fields, edge device
inventory and gitleaks/trufflehog/PingCastle/Prowler/testssl/Trivy/OSV outputs). No network and
no real host is touched: the correlator only reads files. Skipped when pwsh is not installed.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CORRELATOR = REPO / "tools" / "ConvertTo-Findings.ps1"
FIX = Path(__file__).resolve().parent / "fixtures" / "discovery" / "eng_fixture"
PWSH = shutil.which("pwsh") or shutil.which("powershell")

EXPECTED_CHECKS = {
    "edge-mgmt-interface-exposed",
    "aicfg-hook-download-exec", "aicfg-wildcard-tool-permissions", "aicfg-offensive-agent-package",
    "telemetry-d0-win-sysmon", "telemetry-d0-aws-cloudtrail-data-events",
    "ad-adcs-esc1-template", "ad-dcsync-rights-nondefault", "ad-gmsa-not-adopted", "ad-ldap-signing-not-required",
    "secret-gitleaks-generic-api-key", "secret-trufflehog-aws", "secret-trufflehog-openai",
    "pingcastle-p-kerberoasting", "pingcastle-a-auditdc", "prowler-iam-root-mfa-enabled",
    "tls-testssl-tls1", "tls-testssl-breach",
    "vuln-trivy-cve-2024-6387", "misconfig-trivy-ds002", "secret-trivy-aws-access-key-id",
    "vuln-osv-ghsa-p6mc-m468-83gw",
}


def materialise_fixture(dest: Path) -> Path:
    """Copy the fixture into a real engagement layout. The fixture is stored with fx_ prefixes
    (fx_assets/, fx_evidence/, fx_findings/, fx_scope.json, *.gnmap.fx) because .gitignore
    deliberately ignores engagement/, assets/, evidence/, findings/, scope.json and *.gnmap."""
    for src in FIX.rglob("*"):
        if not src.is_file():
            continue
        rel = [part[3:] if part.startswith("fx_") else part for part in src.relative_to(FIX).parts]
        if rel[-1].endswith(".fx"):
            rel[-1] = rel[-1][:-3]
        out = dest.joinpath(*rel)
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, out)
    return dest


def run_correlator(eng: Path, *extra: str) -> subprocess.CompletedProcess:
    cmd = [PWSH, "-NoProfile", "-NonInteractive"]
    if PWSH.lower().endswith(("powershell", "powershell.exe")):
        cmd += ["-ExecutionPolicy", "Bypass"]
    cmd += ["-File", str(CORRELATOR), "-EngagementDir", str(eng), *extra]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=300)


def front_matter(path: Path) -> dict:
    out = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([a-z_]+):\s*(.*)$", ln)
        if m:
            out[m.group(1)] = m.group(2)
    return out


@unittest.skipUnless(PWSH, "PowerShell not installed")
class DiscoveryCorrelatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.eng = Path(cls.td.name) / "eng"
        materialise_fixture(cls.eng)
        cls.proc = run_correlator(cls.eng)
        cls.findings = {p: front_matter(p) for p in (cls.eng / "findings").glob("F-*.md")}

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_correlator_succeeds(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stdout[-2000:] + self.proc.stderr[-2000:])

    def test_expected_findings_generated(self):
        checks = {f.get("check_id") for f in self.findings.values()}
        missing = EXPECTED_CHECKS - checks
        self.assertFalse(missing, f"missing: {missing}")

    def test_no_secret_values_anywhere(self):
        for p in list((self.eng / "findings").glob("*.md")) + list((self.eng / "assets").glob("*.json")):
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("DO_NOT_STORE", text, p.name)

    def test_private_home_router_not_flagged(self):
        edge = [f for f in self.findings.values() if f.get("check_id") == "edge-mgmt-interface-exposed"]
        self.assertEqual(len(edge), 1)
        self.assertEqual(edge[0]["asset_key"], "203.0.113.10")
        self.assertEqual(edge[0]["severity"], "High")
        self.assertEqual(edge[0].get("mandiant_layer"), "1")
        cov = json.loads((self.eng / "assets" / "correlation-coverage.json").read_text(encoding="utf-8"))
        self.assertTrue(any(c["check"] == "edge-mgmt-interface-exposed" and c["assetKey"] == "192.168.1.1"
                            and c["result"] == "pass" for c in cov))

    def test_optional_contract_fields(self):
        for f in self.findings.values():
            if f.get("check_id", "").startswith(("aicfg-", "ad-adcs", "ad-dcsync")):
                self.assertTrue(f.get("counter_ids"), f.get("check_id"))
            self.assertNotEqual(f.get("status"), "confirmed")   # automation never confirms

    def test_not_assessed_becomes_coverage_gap(self):
        gaps = json.loads((self.eng / "assets" / "coverage-gaps.json").read_text(encoding="utf-8"))
        self.assertTrue(any("Entra ID sign-in" in g for g in gaps))
        self.assertTrue(any("ntlmAuditNotEnabledDcs" in g for g in gaps))
        checks = {f.get("check_id") for f in self.findings.values()}
        self.assertNotIn("telemetry-d0-entra-diag-settings", checks)
        self.assertNotIn("telemetry-d0-win-ps-scriptblock", checks)   # pass, not a finding
        self.assertNotIn("ad-tier0-not-protected-users", checks)        # count 0 -> pass

    def test_rerun_is_idempotent(self):
        before = len(list((self.eng / "findings").glob("F-*.md")))
        proc = run_correlator(self.eng)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(len(list((self.eng / "findings").glob("F-*.md"))), before)

    def test_every_new_check_is_in_control_map(self):
        cmap = json.loads((REPO / "data" / "check-control-map.json").read_text(encoding="utf-8"))["mappings"]
        prefixes = [k[:-1] for k in cmap if k.endswith("*")]
        for chk in EXPECTED_CHECKS:
            self.assertTrue(chk in cmap or any(chk.startswith(p) for p in prefixes), chk)


WINPS = shutil.which("powershell")


@unittest.skipUnless(WINPS, "Windows PowerShell 5.1 not installed")
class WindowsPowerShell51Tests(unittest.TestCase):
    """5.1 emits a JSON array from ConvertFrom-Json as ONE pipeline object; the tool parsers must
    still see every element (gitleaks / trufflehog-array / Prowler OCSF are JSON arrays)."""

    def test_tool_parsers_on_51(self):
        with tempfile.TemporaryDirectory() as td:
            eng = materialise_fixture(Path(td) / "eng")
            proc = subprocess.run([WINPS, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                   "-File", str(CORRELATOR), "-EngagementDir", str(eng)],
                                  capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
            checks = {front_matter(p).get("check_id") for p in (eng / "findings").glob("F-*.md")}
            missing = EXPECTED_CHECKS - checks
            self.assertFalse(missing, f"missing on Windows PowerShell 5.1: {missing}")


@unittest.skipUnless(PWSH, "PowerShell not installed")
class DemoIsolationTests(unittest.TestCase):
    def test_synthetic_ai_scan_never_reaches_a_real_run(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td) / "eng"
            (eng / "findings").mkdir(parents=True)
            (eng / "assets").mkdir()
            (eng / "scope.json").write_text(json.dumps({"engagementName": "x"}), encoding="utf-8")
            scan = json.loads((FIX / "fx_findings" / "ai-config-scan.json").read_text(encoding="utf-8"))
            scan["synthetic"] = True
            (eng / "findings" / "ai-config-scan.json").write_text(json.dumps(scan), encoding="utf-8")
            proc = run_correlator(eng)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            md = list((eng / "findings").glob("F-*.md"))
            self.assertFalse([p for p in md if "aicfg-" in p.name], [p.name for p in md])
            gaps = json.loads((eng / "assets" / "coverage-gaps.json").read_text(encoding="utf-8"))
            self.assertTrue(any("Synthetic demo record ignored (ai-config-scan.json)" in g for g in gaps))

    def test_mixed_telemetry_file_keeps_real_checks_and_drops_demo_checks(self):
        # File-level synthetic=true means "at least one check is demo"; a real fail stamped
        # synthetic=false must still become a finding, and demo/unstamped checks must not.
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td) / "eng"
            (eng / "findings").mkdir(parents=True)
            (eng / "assets").mkdir()
            (eng / "scope.json").write_text(json.dumps({"engagementName": "x"}), encoding="utf-8")
            tele = json.loads((FIX / "fx_findings" / "telemetry-prereqs.json").read_text(encoding="utf-8"))
            tele["synthetic"] = True
            for c in tele["checks"]:
                if c["id"] == "D0-AWS-CLOUDTRAIL-DATA-EVENTS":
                    c["synthetic"] = False
                elif c["id"] == "D0-WIN-SYSMON":
                    c["demo_mode"] = True
                else:
                    c.pop("synthetic", None)  # unstamped: inherits the file flag
            (eng / "findings" / "telemetry-prereqs.json").write_text(json.dumps(tele), encoding="utf-8")
            proc = run_correlator(eng)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            checks = {front_matter(p).get("check_id") for p in (eng / "findings").glob("F-*.md")}
            self.assertIn("telemetry-d0-aws-cloudtrail-data-events", checks)
            self.assertNotIn("telemetry-d0-win-sysmon", checks)
            gaps = json.loads((eng / "assets" / "coverage-gaps.json").read_text(encoding="utf-8"))
            self.assertTrue(any("demo check(s) skipped" in g for g in gaps), gaps)

    def test_expanded_discovery_keeps_demo_guard_on_mcp_flag(self):
        src = (REPO / "tools" / "Invoke-ExpandedDiscovery.ps1").read_text(encoding="utf-8")
        line = [ln for ln in src.splitlines() if ln.strip().startswith("mcpWildcardToolsDetected")][0]
        # demo value only under -DemoMode; a real run uses the scanner result or $null (not assessed)
        self.assertIn("if ($DemoMode) { $true }", line)
        self.assertIn("$aiCfgResult", line)
        self.assertIn("else { $null }", line)
        self.assertTrue(all(ord(c) < 128 for c in src), "Invoke-ExpandedDiscovery.ps1 must stay ASCII (PS 5.1)")


if __name__ == "__main__":
    unittest.main()

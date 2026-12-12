# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Runner Phase 5 order and -RematchOnly (CREDENTIALED-DEPTH-DESIGN.md section 8).

Text tests over tools/runner/run-engagement.ps1:
  os_patch -> correlator -> device_fingerprint, exposure_rules -> remote_patch -> linux_ssh -> cloud_posture
  -> vuln_correlate -> host_vuln_match -> eol -> hardening_rules -> Phase 6,
each step isolated (try/catch + exit-code log), the STOP flag re-checked before every target-contacting step,
and -RematchOnly running only the offline steps + the report (no collectors, no credentials).

One functional test (Windows + pwsh only) runs the real runner with -RematchOnly against a synthetic
engagement, with a fake `python` first on PATH that only records its arguments: no network, no real hosts.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[2]
RUNNER = TOOLS / "runner" / "run-engagement.ps1"


def _text() -> str:
    return RUNNER.read_text(encoding="utf-8")


def _phase5_body(text: str) -> str:
    start = text.index("# ---- Phase 5 & 6: Automated Evidence Correlation")
    return text[start:]


def _function_body(text: str, name: str) -> str:
    m = re.search(r"^function " + re.escape(name) + r"\b[^\n]*\{", text, re.M)
    assert m, f"function {name} not found"
    depth, i = 0, m.end() - 1
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[m.end():i]
        i += 1
    raise AssertionError(f"unbalanced braces in {name}")


def _code_lines(block: str) -> str:
    """Drop comment lines so the order checks only see executable text."""
    return "\n".join(ln for ln in block.splitlines() if not ln.lstrip().startswith("#"))


def _positions(block: str, needles):
    pos = []
    for n in needles:
        i = block.find(n)
        assert i >= 0, f"{n!r} not found"
        pos.append(i)
    return pos


def test_phase5_main_order():
    body = _code_lines(_phase5_body(_text()))
    order = [
        "'axoltek.patch.os_patch'",
        "& $correlator @corrParams",
        "'axoltek.patch.device_fingerprint'",
        "'axoltek.patch.exposure_rules'",
        "'axoltek.patch.remote_patch'",
        "'axoltek.patch.linux_ssh'",
        "'axoltek.cloud.cloud_posture'",
        "Invoke-OfflineMatching",
        "Complete-Engagement",
    ]
    pos = _positions(body, order)
    assert pos == sorted(pos), dict(zip(order, pos))


def test_offline_matching_order_and_after_collectors():
    text = _text()
    fn = _code_lines(_function_body(text, "Invoke-OfflineMatching"))
    order = ["'axoltek.intel.vuln_correlate'", "'axoltek.intel.host_vuln_match'", "'axoltek.intel.eol'",
             "'axoltek.patch.hardening_rules'"]
    pos = _positions(fn, order)
    assert pos == sorted(pos)
    # the matching modules are only reached through Invoke-OfflineMatching, which Phase 5 calls after
    # both credentialed collectors (vuln_correlate moved from before remote_patch)
    body = _code_lines(_phase5_body(text))
    for mod in order:
        assert mod not in body
    i_call = body.index("Invoke-OfflineMatching")
    assert body.index("'axoltek.patch.remote_patch'") < i_call
    assert body.index("'axoltek.patch.linux_ssh'") < i_call
    # Each matching module appears exactly once in executable code (no stray second call).
    code = _code_lines(text)
    for mod in order:
        assert code.count(mod) == 1, mod


def test_collector_gates():
    body = _code_lines(_phase5_body(_text()))
    assert re.search(r"if \(\$CredentialedScan -and \$env:AXOLTEK_CRED_USER -and \$env:AXOLTEK_CRED_PASS\) \{\s*"
                     r"Invoke-Phase5Step [^\n]*'axoltek\.patch\.remote_patch'[^\n]*-ContactsTarget", body)
    assert re.search(r"if \(\$CredentialedScan -and \$env:AXOLTEK_SSH_USER -and "
                     r"\(\$env:AXOLTEK_SSH_KEY -or \$env:AXOLTEK_SSH_AGENT\)\) \{\s*"
                     r"Invoke-Phase5Step [^\n]*'axoltek\.patch\.linux_ssh'[^\n]*-ContactsTarget", body)
    assert re.search(r"if \(\$CredentialedScan -and \(\$env:AWS_ACCESS_KEY_ID -or \$env:AZURE_CLIENT_ID -or "
                     r"\$env:GOOGLE_APPLICATION_CREDENTIALS\)\) \{\s*"
                     r"Invoke-Phase5Step [^\n]*'axoltek\.cloud\.cloud_posture'[^\n]*-ContactsTarget", body)
    # collectors carry the real tier through
    for mod in ("remote_patch", "linux_ssh", "cloud_posture"):
        line = next(ln for ln in body.splitlines() if f".{mod}'" in ln)
        assert "'--tier', \"$CredentialedTier\"" in line
    # offline steps never claim target contact
    fn = _function_body(_text(), "Invoke-OfflineMatching")
    assert "-ContactsTarget" not in fn


def test_step_helper_isolates_and_logs_exit_code():
    fn = _function_body(_text(), "Invoke-Phase5Step")
    assert re.search(r"if \(\$ContactsTarget\) \{ Assert-NotStopped", fn)
    assert fn.index("Assert-NotStopped") < fn.index("try {")
    assert "catch {" in fn
    assert "$global:LASTEXITCODE = 0" in fn and "$rcP5 = $LASTEXITCODE" in fn
    assert "Write-Phase5Log \"$module exit $rcP5\"" in fn
    assert "& python -m $module @pyArgs" in fn


def test_correlator_is_isolated_and_logged():
    """The correlator (ConvertTo-Findings.ps1) is non-fatal: wrapped in try/catch, exit code logged to the
    activity log, and the later Phase 5 steps still follow it."""
    body = _code_lines(_phase5_body(_text()))
    i_call = body.index("& $correlator @corrParams")
    i_if = body.rindex("if (Test-Path $correlator) {", 0, i_call)
    i_try = body.rindex("try {", 0, i_call)
    assert i_if < i_try          # the try belongs to the correlator block, not an earlier step
    i_log = body.index('Write-Phase5Log "ConvertTo-Findings.ps1 exit $LASTEXITCODE"')
    i_catch = body.index("catch {", i_call)
    i_fail_log = body.index('Write-Phase5Log "ConvertTo-Findings.ps1 failed (error)"')
    i_next = body.index("'axoltek.patch.device_fingerprint'")
    assert i_try < i_call < i_log < i_catch < i_fail_log < i_next


def test_rematch_only_switch_and_branch():
    text = _text()
    assert re.search(r"^\s*\[switch\]\$RematchOnly\s*$", text, re.M)
    i_branch = text.index("if ($RematchOnly) {\r\n  Assert-NotStopped \"before re-match\"") \
        if "\r\n" in text else text.index("if ($RematchOnly) {\n  Assert-NotStopped \"before re-match\"")
    assert i_branch < text.index("# ---- Phase 1: Asset Discovery")
    # the branch: offline matching + report only; it exits inside Complete-Engagement
    branch = text[i_branch:text.index("# ---- Phase 1: Asset Discovery")]
    code = _code_lines(branch)
    assert code.index("Invoke-OfflineMatching") < code.index("Complete-Engagement")
    for forbidden in ("remote_patch", "linux_ssh", "cloud_posture", "Invoke-GuardedTask", "AXOLTEK_CRED",
                      "AXOLTEK_SSH", "$correlator"):
        assert forbidden not in code, forbidden
    assert "exit 0" in _function_body(text, "Complete-Engagement")
    # the switch also drops -CredentialedScan right after parameter parsing, and needs an engagement
    early = text[text.index('$ErrorActionPreference = "Stop"'):text.index("$Utf8NoBom = ")]
    assert "if ($RematchOnly) {" in early and "$CredentialedScan = $false" in early
    assert "-RematchOnly needs an existing engagement folder" in early
    assert "-RematchOnly needs the engagement's scope.json" in early
    # a re-match is not a dry run (real findings + report) and keeps the last run's task table
    assert "$dry  = -not ($Execute -or $RematchOnly)" in text
    assert "if (($Resume -or $RematchOnly) -and (Test-Path $stateJsonPath))" in text


def test_runner_stays_ps51_safe():
    """Non-ASCII only inside comment lines (Invoke-TestPipeline phase 1 rule), no BOM."""
    raw = RUNNER.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    for n, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if any(ord(c) > 127 for c in line):
            assert line.lstrip().startswith("#"), f"line {n}: non-ASCII outside a comment"


def _pwsh():
    return shutil.which("pwsh")


@pytest.mark.skipif(not sys.platform.startswith("win") or not shutil.which("pwsh"),
                    reason="functional runner check needs Windows + pwsh (fake python is a .cmd shim)")
def test_rematch_only_runs_only_offline_steps(tmp_path):
    eng = tmp_path / "eng"
    for sub in ("assets", "evidence", "findings", "report"):
        (eng / sub).mkdir(parents=True)
    scope = eng / "scope.json"
    scope.write_text('{"engagement": "ENG-SYNTH", "inScopeCidrs": ["198.51.100.0/24"], "inScopeHosts": [], '
                     '"maxRatePps": 100}', encoding="utf-8")
    shim = tmp_path / "shim"
    shim.mkdir()
    log = tmp_path / "python-calls.log"
    (shim / "python.cmd").write_text('@echo off\r\necho %*>> "%AXO_FAKE_PY_LOG%"\r\nexit /b 0\r\n', encoding="ascii")
    env = dict(os.environ)
    env["PATH"] = str(shim) + os.pathsep + env.get("PATH", "")
    env["AXO_FAKE_PY_LOG"] = str(log)
    # credentials present in the environment must still never reach a collector under -RematchOnly
    env.update({"AXOLTEK_CRED_USER": "synthetic", "AXOLTEK_CRED_PASS": "synthetic",
                "AXOLTEK_SSH_USER": "synthetic", "AXOLTEK_SSH_AGENT": "1"})
    proc = subprocess.run(
        [_pwsh(), "-NoProfile", "-NonInteractive", "-File", str(RUNNER), "-RematchOnly", "-CredentialedScan",
         "-CredentialedTier", "2", "-EngagementDir", str(eng), "-ScopePath", str(scope)],
        capture_output=True, text=True, env=env, timeout=240)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out[-3000:]
    calls = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
    mods = re.findall(r"-m (axoltek\.[a-z_.]+)", calls)
    offline = ["axoltek.intel.vuln_correlate", "axoltek.intel.host_vuln_match", "axoltek.intel.eol",
               "axoltek.patch.hardening_rules"]
    assert [m for m in mods if m in offline] == offline, calls
    for never in ("axoltek.patch.remote_patch", "axoltek.patch.linux_ssh", "axoltek.cloud.cloud_posture",
                  "axoltek.patch.os_patch", "axoltek.patch.device_fingerprint"):
        assert never not in mods, calls
    assert "[Phase 1]" not in out and "[Phase 6]" in out
    state = (eng / "state.json").read_text(encoding="utf-8")
    assert "Re-match completed" in state
    activity = (eng / "activity-log.md").read_text(encoding="utf-8")
    assert "PHASE5 axoltek.intel.host_vuln_match exit 0" in activity

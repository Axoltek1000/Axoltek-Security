# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 0: the script gate fails closed, probe arguments must be literal, targets travel in a
validated JSON argument file."""

import shutil
from pathlib import Path

import pytest

from axoltek.gate.ast_validator import ScriptAstValidator
from axoltek.gate.runner import ScriptArgsError, ScriptSandboxRunner, validate_script_args

HAS_PWSH = shutil.which("pwsh") is not None
needs_pwsh = pytest.mark.skipif(not HAS_PWSH, reason="PowerShell 7 not installed")

BENIGN = (
    "$probe = Invoke-GuardedProbe -Target '192.168.1.50' -Port 80 -ProbeType 'HTTP-GET'\n"
    "if ($probe.ok) { Write-ScriptEvidence -ArtifactName 'web' -Content ($probe | ConvertTo-Json -Compress) }\n"
)


def _rules(res):
    return [v.rule for v in res.violations]


# --- fail closed -------------------------------------------------------------------------------

def test_refuses_when_pwsh_missing():
    v = ScriptAstValidator(pwsh_path="definitely-not-a-real-pwsh-binary-xyz")
    res = v.validate(BENIGN)
    assert res.valid is False and _rules(res) == ["AST-00-GATE-UNAVAILABLE"]


def test_refuses_when_pwsh_absolute_path_missing(tmp_path):
    res = ScriptAstValidator(pwsh_path=str(tmp_path / "pwsh.exe")).validate(BENIGN)
    assert res.valid is False and _rules(res) == ["AST-00-GATE-UNAVAILABLE"]


def test_refuses_when_checker_script_missing(tmp_path):
    res = ScriptAstValidator(validator_script_path=tmp_path / "missing.ps1").validate(BENIGN)
    assert res.valid is False and _rules(res) == ["AST-00-GATE-UNAVAILABLE"]
    res = ScriptAstValidator(probe_rule_script_path=tmp_path / "missing.ps1").validate(BENIGN)
    assert res.valid is False and _rules(res) == ["AST-00-GATE-UNAVAILABLE"]


def test_no_regex_fallback_when_pwsh_missing():
    """Before Wave 0 a missing pwsh fell back to the regex pre-screen, which passes this script."""
    sneaky = "$t = 'Get-' + 'Process'\n& $t\n"
    v = ScriptAstValidator(pwsh_path="definitely-not-a-real-pwsh-binary-xyz")
    assert v.fast_prescreen(sneaky) == []
    assert v.validate(sneaky).valid is False


@needs_pwsh
def test_refuses_on_unreadable_checker_output(tmp_path):
    bogus = tmp_path / "Bogus.ps1"
    bogus.write_text("param($ScriptPath, $BaseValidator, $AllowedTargetsJson)\nWrite-Output 'hello'\n",
                     encoding="utf-8")
    res = ScriptAstValidator(probe_rule_script_path=bogus).validate(BENIGN)
    assert res.valid is False and _rules(res) == ["AST-00-GATE-ERROR"]


@needs_pwsh
def test_refuses_on_checker_saying_valid_without_bool(tmp_path):
    bogus = tmp_path / "Bogus.ps1"
    bogus.write_text("param($ScriptPath, $BaseValidator, $AllowedTargetsJson)\n"
                     "Write-Output '{\"valid\": \"yes\", \"violations\": []}'\n", encoding="utf-8")
    assert ScriptAstValidator(probe_rule_script_path=bogus).validate(BENIGN).valid is False


@needs_pwsh
def test_refuses_on_checker_timeout(tmp_path):
    slow = tmp_path / "Slow.ps1"
    slow.write_text("param($ScriptPath, $BaseValidator, $AllowedTargetsJson)\nStart-Sleep -Seconds 20\n",
                    encoding="utf-8")
    res = ScriptAstValidator(probe_rule_script_path=slow, timeout=1.0).validate(BENIGN)
    assert res.valid is False and _rules(res) == ["AST-00-GATE-ERROR"]


def test_oversized_script_refused():
    res = ScriptAstValidator().validate("Write-Output 1\n" * 10000)
    assert res.valid is False and _rules(res) == ["SCRIPT_TOO_LARGE"]


# --- literal probe arguments -------------------------------------------------------------------

@needs_pwsh
def test_benign_literal_script_passes():
    assert ScriptAstValidator().validate(BENIGN).valid is True


@needs_pwsh
def test_template_target_from_argument_file_passes():
    from axoltek.agent.loop import AgentLoop
    script = AgentLoop.generate_discovery_script(object.__new__(AgentLoop), "10.0.0.5", 8081, "HYP-SCR-x-8081")
    assert "10.0.0.5" not in script                       # the target is never pasted into the text
    assert "$AxoltekArgs.Target" in script
    res = ScriptAstValidator().validate(script, allowed_targets=["10.0.0.5"])
    assert res.valid, [v.to_dict() for v in res.violations]


BAD_PROBE_CALLS = [
    ("splatted", "$a = @{Target='10.0.0.5'; Port=80; ProbeType='Banner'}\nInvoke-GuardedProbe @a"),
    ("variable probe type", "$t = 'Banner'\nInvoke-GuardedProbe -Target '10.0.0.5' -Port 80 -ProbeType $t"),
    ("expandable probe type", "$x='Ban'\nInvoke-GuardedProbe -Target '10.0.0.5' -Port 80 -ProbeType \"${x}ner\""),
    ("unknown probe type", "Invoke-GuardedProbe -Target '10.0.0.5' -Port 80 -ProbeType 'SMB-Exploit'"),
    ("variable port", "$p = 80\nInvoke-GuardedProbe -Target '10.0.0.5' -Port $p -ProbeType 'Banner'"),
    ("string port", "Invoke-GuardedProbe -Target '10.0.0.5' -Port '80' -ProbeType 'Banner'"),
    ("port out of range", "Invoke-GuardedProbe -Target '10.0.0.5' -Port 70000 -ProbeType 'Banner'"),
    ("variable target", "$h = '10.0.0.5'\nInvoke-GuardedProbe -Target $h -Port 80 -ProbeType 'Banner'"),
    ("expandable target", "$h = '5'\nInvoke-GuardedProbe -Target \"10.0.0.$h\" -Port 80 -ProbeType 'Banner'"),
    ("other args member", "Invoke-GuardedProbe -Target $AxoltekArgs.Other -Port 80 -ProbeType 'Banner'"),
    ("colon syntax", "Invoke-GuardedProbe -Target:'10.0.0.5' -Port:80 -ProbeType:'Banner'"),
    ("abbreviated parameter", "Invoke-GuardedProbe -Tar '10.0.0.5' -Port 80 -Probe 'Banner'"),
    ("positional", "Invoke-GuardedProbe '10.0.0.5' 80 'Banner'"),
    ("missing target", "Invoke-GuardedProbe -Port 80 -ProbeType 'Banner'"),
    ("missing port", "Invoke-GuardedProbe -Target '10.0.0.5' -ProbeType 'Banner'"),
    ("assign args", "$AxoltekArgs = @{ Target = '8.8.8.8' }\n"
                    "Invoke-GuardedProbe -Target $AxoltekArgs.Target -Port 80 -ProbeType 'Banner'"),
    ("assign scoped args", "$global:AxoltekArgs = 1"),
]


@needs_pwsh
@pytest.mark.parametrize("label,script", BAD_PROBE_CALLS, ids=[b[0] for b in BAD_PROBE_CALLS])
def test_non_literal_probe_arguments_refused(label, script):
    res = ScriptAstValidator().validate(script)
    assert res.valid is False, label
    assert "AST-11-PROBE-ARGS" in _rules(res), (label, _rules(res))


@needs_pwsh
def test_literal_target_must_be_in_argument_file():
    script = "Invoke-GuardedProbe -Target '10.0.0.9' -Port 80 -ProbeType 'Banner'"
    assert ScriptAstValidator().validate(script).valid is True
    res = ScriptAstValidator().validate(script, allowed_targets=["10.0.0.5"])
    assert res.valid is False and "AST-11-PROBE-ARGS" in _rules(res)


# --- the validated JSON argument file ----------------------------------------------------------

@pytest.mark.parametrize("args", [
    {"Target": "10.0.0.1; calc"}, {"Target": "$(whoami)"}, {"Target": "a b"}, {"Target": "host\n"},
    {"Target": "x'y"}, {"Target": ""}, {"Target": 5}, {"Port": 0}, {"Port": 70000}, {"Port": True},
    {"Port": "80"}, {"Target": "10.0.0.1", "Extra": 1}, "not a dict",
])
def test_invalid_script_args_refused(args):
    with pytest.raises(ScriptArgsError):
        validate_script_args(args)


def test_valid_script_args():
    assert validate_script_args({"Target": "10.0.0.1", "Port": 443}) == {"Target": "10.0.0.1", "Port": 443}
    assert validate_script_args({"Target": "web-01.example.test"})["Target"] == "web-01.example.test"
    assert validate_script_args({"Target": "::1"})["Target"] == "::1"


def test_runner_refuses_invalid_args_without_running(tmp_path):
    runner = ScriptSandboxRunner(engagement_dir=tmp_path)
    res = runner.execute_script("Write-Output 'ran'", broker_port=1, broker_token="t",
                                script_args={"Target": "10.0.0.1; calc"})
    assert res.success is False and res.exit_code == -3 and "INVALID_SCRIPT_ARGS" in res.error
    assert "ran" not in res.stdout


@needs_pwsh
def test_runner_passes_args_read_only_and_cleans_up(tmp_path):
    runner = ScriptSandboxRunner(engagement_dir=tmp_path, default_timeout=20.0)
    script = (
        "try { $AxoltekArgs = 'evil'; Write-Output 'overwritten' } catch { Write-Output 'blocked' }\n"
        "Write-Output (\"T=\" + $AxoltekArgs.Target + \" P=\" + $AxoltekArgs.Port)\n"
    )
    res = runner.execute_script(script, broker_port=1, broker_token="t",
                                script_args={"Target": "10.0.0.7", "Port": 8081})
    assert res.success, res.stderr
    assert "T=10.0.0.7 P=8081" in res.stdout
    assert "overwritten" not in res.stdout
    assets = Path(tmp_path) / "assets"
    assert not list(assets.glob(".tmp_args_*")) and not list(assets.glob(".tmp_script_*"))

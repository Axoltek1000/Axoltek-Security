# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Double-clicking easy-run opens the Axoltek app (GUI); the console runner is opt-in (--console).

Static checks only: no launcher is executed. They pin the routing so a person who double-clicks easy-run is
never dropped into a console that asks them to edit scope.json, and the GUI launchers never fall back to the
console runner.
"""
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]


def _read(rel):
    return (REPO / rel).read_text(encoding="utf-8", errors="replace")


@pytest.mark.parametrize("rel", ["easy-run.bat", "tools/easy-run.bat"])
def test_bat_no_argument_goes_to_the_gui(rel):
    s = _read(rel)
    assert re.search(r'if "%~1"=="" goto :gui', s, re.I), rel
    assert re.search(r'if /i "%~1"=="--console" goto :console_shift', s, re.I), rel
    gui = s[s.lower().index("\n:gui"):]
    assert "easy-run.ps1" not in gui                      # the GUI branch never starts the console runner


@pytest.mark.parametrize("rel", ["easy-run.sh", "tools/easy-run.sh"])
def test_sh_no_argument_goes_to_the_gui(rel):
    s = _read(rel)
    m = re.search(r'case "\$\{1:-\}" in\s*\n\s*""\|--gui\|-gui\)(.*?);;', s, re.S)
    assert m, rel
    branch = m.group(1)
    assert "easy-run.ps1" not in branch and ("easy-gui.sh" in branch or "gui_server.py" in branch)
    assert "--console|-console)" in s


@pytest.mark.parametrize("rel", ["easy-gui.bat", "easy-gui.ps1", "easy-gui.sh"])
def test_gui_launchers_never_fall_back_to_the_console_runner(rel):
    s = _read(rel)
    code = "\n".join(l for l in s.splitlines() if not re.match(r"\s*(rem |REM |#|echo |Write-Host )", l))
    assert "easy-run.ps1" not in code, rel


def test_easy_run_ps1_takes_the_sudo_opt_in_as_a_parameter_and_prints_block_ids():
    s = _read("tools/easy-run.ps1")
    assert re.search(r"\[switch\]\$AllowSudoThisRun", s)
    assert "if ($AllowSudoThisRun) { $env:AXOLTEK_SSH_SUDO = '1' }" in s
    assert 'Write-Host "AXOLTEK-BLOCK: $Rule"' in s


def test_runner_block_ids_are_known_readiness_rules():
    from axoltek.safety import readiness
    ids = set()
    for rel in ("tools/easy-run.ps1", "tools/runner/run-engagement.ps1"):
        s = _read(rel)
        ids |= set(re.findall(r'AXOLTEK-BLOCK: ([a-z0-9._]+)"', s))
        ids |= set(re.findall(r"Write-BlockLine\s+'([a-z0-9._]+)'", s))
        ids |= set(re.findall(r'Write-BlockLine\s+"([a-z0-9._]+)"', s))
    ids.discard("$Rule")
    assert ids, "no AXOLTEK-BLOCK ids found"
    assert ids <= set(readiness.RULES), sorted(ids - set(readiness.RULES))

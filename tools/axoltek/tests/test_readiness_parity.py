# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Parity: the GUI "Ready to run?" checklist (axoltek/safety/readiness.py) and tools/Test-Scope.ps1 report the
same rule id for the same scope defect. Test-Scope.ps1 prefixes those errors with [RULE:<id>].

Runs PowerShell 7 (pwsh) against synthetic scope files in a temp folder; skipped when pwsh is not installed.
Nothing is scanned or contacted (Test-Scope.ps1 only reads the file).
"""
import datetime as dt
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from axoltek.safety import readiness as R

REPO = Path(__file__).resolve().parents[3]
TEST_SCOPE = REPO / "tools" / "Test-Scope.ps1"
PWSH = shutil.which("pwsh")

pytestmark = pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) is not installed")


def _window(days=7):
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    f = "%Y-%m-%dT%H:%M:%SZ"
    return {"start": (now - dt.timedelta(hours=1)).strftime(f), "end": (now + dt.timedelta(days=days)).strftime(f)}


def base():
    return {"engagementId": "parity-test", "authorizedBy": "Pat Example (IT Manager)",
            "inScopeCidrs": ["192.168.10.0/24"], "inScopeHosts": [], "outOfScope": ["192.168.10.1"],
            "window": _window(), "tier": 1}


CASES = [
    ("auth.approver", {"authorizedBy": "REPLACE with the approver"}),
    ("targets.none", {"inScopeCidrs": [], "inScopeHosts": []}),
    ("targets.invalid", {"inScopeCidrs": ["192.168.10.0/33"]}),
    ("targets.too_broad", {"inScopeCidrs": ["10.0.0.0/8"]}),
    ("targets.public", {"inScopeCidrs": ["203.0.113.0/24"]}),
    ("exclusions.invalid", {"outOfScope": ["192.168.10.0/99"]}),
    ("window.missing", {"window": {}}),
    ("window.zone", {"window": {"start": "2026-12-05T08:00:00", "end": "2026-12-06T08:00:00"}}),
    ("window.order", {"window": {"start": "2026-12-06T08:00:00Z", "end": "2026-12-05T08:00:00Z"}}),
    ("window.too_long", {"window": _window(days=45)}),
]


def ps_rules(eng: Path):
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(TEST_SCOPE),
                        "-ScopePath", str(eng / "scope.json"), "-EngagementDir", str(eng)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    return set(re.findall(r"\[RULE:([a-z0-9._]+)\]", p.stdout + p.stderr)), p.returncode


@pytest.mark.parametrize("rule,over", CASES, ids=[c[0] for c in CASES])
def test_same_rule_id_in_python_and_powershell(tmp_path, rule, over):
    scope = base()
    scope.update(over)
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    py = set(R.check(eng)["blocking"])
    ps, rc = ps_rules(eng)
    assert rule in py, (rule, py)
    assert rule in ps, (rule, ps)
    assert rc != 0


def test_clean_scope_has_no_shared_rule_errors(tmp_path):
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "scope.json").write_text(json.dumps(base()), encoding="utf-8")
    ps, _rc = ps_rules(eng)
    assert ps == set(), ps
    assert R.check(eng)["blocking"] == []


def test_every_powershell_rule_tag_is_a_readiness_rule():
    tags = set(re.findall(r"\[RULE:([a-z0-9._]+)\]", TEST_SCOPE.read_text(encoding="utf-8-sig")))
    assert tags and tags <= set(R.RULES), sorted(tags - set(R.RULES))

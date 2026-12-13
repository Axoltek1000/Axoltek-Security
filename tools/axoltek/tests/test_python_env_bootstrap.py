# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The report must be buildable whichever Python the machine has (too old, too new, packages missing).

tools/ensure-python-env.ps1 finds a Python 3.11+ that imports jinja2, jsonschema and cryptography, or builds
a private environment. These tests pin: every launcher goes through it, it only ever deletes its own folder,
it finds a working interpreter and fails cleanly when there is none, and the report renders in every language
the platform ships (a language-specific crash was one suspect in a field failure).
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
ENSURE = REPO / "tools" / "ensure-python-env.ps1"
PWSH = shutil.which("pwsh")


def _read(rel):
    return (REPO / rel).read_text(encoding="utf-8", errors="replace")


@pytest.mark.parametrize("rel", [
    "easy-gui.bat", "easy-gui.ps1", "easy-gui.sh", "tools/easy-run.ps1", "tools/build-report.ps1",
])
def test_launchers_go_through_the_python_bootstrap(rel):
    assert "ensure-python-env.ps1" in _read(rel), rel


def test_bootstrap_only_deletes_its_own_environment_and_keeps_installs_hash_locked():
    s = ENSURE.read_text(encoding="utf-8")
    assert s.count("Remove-Item") == 1                       # one deletion site, inside Remove-OwnVenv
    body = s[s.index("function Remove-OwnVenv"):]
    body = body[:body.index("\n}\n")]
    assert "Remove-Item" in body and "'.venv-axoltek'" in body
    installs = re.findall(r"'install'[^\n]*", s)
    assert installs and all("'--require-hashes'" in i for i in installs)   # never an unpinned/unhashed install
    assert "$MinMinor  = 11" in s and "$TestedMax = 13" in s


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) not installed")
def test_bootstrap_finds_a_working_python_without_building(tmp_path):
    # Isolated copy: the repo's own .venv / .venv-axoltek must not decide the result.
    (tmp_path / "tools" / "axoltek").mkdir(parents=True)
    shutil.copy(ENSURE, tmp_path / "tools" / "ensure-python-env.ps1")
    shutil.copy(REPO / "tools" / "axoltek" / "requirements.txt", tmp_path / "tools" / "axoltek" / "requirements.txt")
    env = dict(os.environ)
    env.pop("VIRTUAL_ENV", None)
    env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", "")   # the interpreter running this test
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(tmp_path / "tools" / "ensure-python-env.ps1"), "-NoCreate"],
                       capture_output=True, text=True, env=env, timeout=180)
    assert r.returncode == 0, r.stderr
    exe = r.stdout.strip().splitlines()[-1]
    assert Path(exe).is_file(), r.stdout
    probe = subprocess.run([exe, "-c", "import sys, jinja2, jsonschema, cryptography; sys.exit(0 if sys.version_info >= (3, 11) else 1)"],
                           capture_output=True, text=True, timeout=60)
    assert probe.returncode == 0, probe.stderr
    assert not (tmp_path / ".venv-axoltek").exists()         # -NoCreate never builds anything


@pytest.mark.skipif(os.name != "nt" or not shutil.which("powershell"), reason="Windows PowerShell 5.1 only")
def test_bootstrap_fails_cleanly_when_no_python_exists(tmp_path):
    (tmp_path / "tools" / "axoltek").mkdir(parents=True)
    shutil.copy(ENSURE, tmp_path / "tools" / "ensure-python-env.ps1")
    shutil.copy(REPO / "tools" / "axoltek" / "requirements.txt", tmp_path / "tools" / "axoltek" / "requirements.txt")
    ps_dir = os.path.dirname(shutil.which("powershell"))
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    env["PATH"] = ps_dir                                     # no python, no py, no uv
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                        str(tmp_path / "tools" / "ensure-python-env.ps1"), "-NoCreate"],
                       capture_output=True, text=True, env=env, timeout=180)
    assert r.returncode == 1
    assert r.stdout.strip() == ""                            # nothing on stdout: callers see "no interpreter"


def _languages():
    sys.path.insert(0, str(REPO / "tools"))
    try:
        from axoltek.i18n import available_languages
        return sorted(available_languages())
    finally:
        sys.path.pop(0)


@pytest.mark.parametrize("lang", _languages())
def test_report_renders_in_every_language(lang, tmp_path):
    sample = REPO / "examples" / "sample-engagement"
    if not sample.is_dir():
        pytest.skip("sample engagement not present")
    eng = tmp_path / "e"
    shutil.copytree(sample, eng)
    env = dict(os.environ, PYTHONPATH=str(REPO / "tools"))
    r = subprocess.run([sys.executable, "-m", "axoltek.report.cli", "render", str(eng),
                        "--html-out", str(eng / "r.html"), "--md-out", str(eng / "r.md"), "--lang", lang],
                       capture_output=True, text=True, env=env, timeout=300)
    assert r.returncode == 0, f"--lang {lang}\n{r.stderr[-2000:]}"
    assert (eng / "r.html").stat().st_size > 1000 and (eng / "r.md").stat().st_size > 200

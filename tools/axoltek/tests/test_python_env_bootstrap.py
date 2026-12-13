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


def _pypi_reachable():
    import socket
    try:
        for host in ("pypi.org", "files.pythonhosted.org"):
            socket.create_connection((host, 443), timeout=8).close()
        return True
    except OSError:
        return False


needs_build_env = pytest.mark.skipif(
    not PWSH or not _pypi_reachable(),
    reason="needs PowerShell 7 and internet access to PyPI (the bootstrap installs hash-locked packages)")


def _bare_python(tmp_path):
    """A virtual environment with NO packages (no system site-packages): what a fresh machine's Python looks like."""
    venv = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=300)
    return venv / ("Scripts" if os.name == "nt" else "bin")


def _layout(tmp_path, tamper_jinja2=False):
    repo = tmp_path / "repo"
    (repo / "tools" / "axoltek").mkdir(parents=True)
    shutil.copy(ENSURE, repo / "tools" / "ensure-python-env.ps1")
    req = (REPO / "tools" / "axoltek" / "requirements.txt").read_text(encoding="utf-8")
    if tamper_jinja2:
        # Corrupt every published hash of jinja2: a "tampered or wrong" package must never install.
        block = re.search(r"^jinja2==.*?(?=^\S)", req, re.S | re.M).group(0)
        req = req.replace(block, re.sub(r"sha256:[0-9a-f]{64}", "sha256:" + "0" * 64, block))
    (repo / "tools" / "axoltek" / "requirements.txt").write_text(req, encoding="utf-8")
    return repo


def _run_ensure(repo, bindir, *args):
    """pwsh by absolute path, PATH holding ONLY the package-free Python: no other interpreter (and no uv) can be found."""
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    env["PATH"] = str(bindir) + (os.pathsep + os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32") if os.name == "nt" else "")
    return subprocess.run([PWSH, "-NoProfile", "-File", str(repo / "tools" / "ensure-python-env.ps1"), *args],
                          capture_output=True, text=True, env=env, timeout=900)


@needs_build_env
def test_bootstrap_builds_a_private_environment_from_a_package_free_python(tmp_path):
    bindir = _bare_python(tmp_path)
    probe = subprocess.run([str(bindir / ("python.exe" if os.name == "nt" else "python")), "-c", "import jinja2"],
                           capture_output=True, text=True)
    assert probe.returncode != 0, "the starting Python must have none of the report packages"
    repo = _layout(tmp_path)
    r = _run_ensure(repo, bindir)
    assert r.returncode == 0, r.stderr[-3000:]
    exe = Path(r.stdout.strip().splitlines()[-1])
    assert exe.is_file() and repo / ".venv-axoltek" in exe.parents, (exe, r.stderr[-1500:])
    ok = subprocess.run([str(exe), "-c", "import sys, jinja2, jsonschema, cryptography; sys.exit(0 if sys.version_info >= (3, 11) else 1)"],
                        capture_output=True, text=True, timeout=120)
    assert ok.returncode == 0, ok.stderr
    # Second run reuses it: nothing is rebuilt and nothing is downloaded (-NoCreate would fail otherwise).
    again = _run_ensure(repo, bindir, "-NoCreate")
    assert again.returncode == 0 and Path(again.stdout.strip().splitlines()[-1]) == exe, again.stderr[-1500:]


@needs_build_env
def test_bootstrap_refuses_a_tampered_hash_and_leaves_nothing_behind(tmp_path):
    bindir = _bare_python(tmp_path)
    repo = _layout(tmp_path, tamper_jinja2=True)
    r = _run_ensure(repo, bindir)
    assert r.returncode == 1, "a package that does not match its hash must not be installed"
    assert r.stdout.strip() == ""                                    # no interpreter is offered
    assert "hash" in r.stderr.lower()                                # pip's refusal is shown, not swallowed
    assert not (repo / ".venv-axoltek").exists()                     # the half-built environment is removed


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

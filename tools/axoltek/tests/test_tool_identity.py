# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for tool identity checks (tools.json detect.identity).

A Python virtualenv's Scripts folder ships an 'httpx.exe' (the httpx HTTP-client CLI). A bare-name PATH lookup
made the GUI show ProjectDiscovery httpx as installed and could make a scan run the wrong program. Detection
(gui_server.detect_tool_info) and the runners (runner/ToolResolve.ps1, Invoke-SafeScan.ps1, invoke-safescan.sh)
now resolve the FULL PATH of a binary whose version output matches the tools.json regex, ~/.axoltek-tools/bin
first, then every PATH match.

Fake binaries are built in a temp folder: shell scripts on Linux/macOS; on Windows a real console-script .exe
(the same distlib launcher pip uses for console scripts, which is exactly what the impostor httpx.exe is)."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
import io
from pathlib import Path

import pytest

import gui_server

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"
LOCALES = TOOLS / "axoltek" / "locales"
PWSH = shutil.which("pwsh")

PD_OUT = "print('\\x1b[34mINF\\x1b[0m] Current Version: v1.12.0', file=__import__('sys').stderr)"
IMPOSTOR_OUT = "print('Usage: httpx [OPTIONS] URL'); print(); print('Error: No such option: -e'); raise SystemExit(2)"
SLOW_OUT = "import time; time.sleep(30)"


def _launcher_template():
    cands = []
    try:
        import pip._vendor.distlib as dl   # noqa: F401
        cands.append(Path(dl.__file__).parent / "t64.exe")
    except Exception:
        pass
    for base in {sys.base_prefix, sys.prefix, os.path.dirname(sys.executable)}:
        cands.append(Path(base) / "Lib" / "site-packages" / "pip" / "_vendor" / "distlib" / "t64.exe")
    for c in cands:
        if c.is_file():
            return c
    return None


def _python_for_launcher():
    # The launcher re-runs the exe as a zip app with this interpreter (any real CPython works).
    return sys._base_executable if os.path.isfile(getattr(sys, "_base_executable", "")) else sys.executable


def make_fake(folder, name, body):
    """A runnable program called `name` in `folder` that executes the Python statement(s) in `body`."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        p = folder / name
        p.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
        os.chmod(p, 0o755)
        return p
    tpl = _launcher_template()
    if tpl is None:
        pytest.skip("no distlib console-script launcher (pip) available to build a fake .exe")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("__main__.py", body + "\n")
    p = folder / f"{name}.exe"
    p.write_bytes(tpl.read_bytes() + f'#!"{_python_for_launcher()}"\r\n'.encode() + buf.getvalue())
    return p


def _httpx_entry():
    man = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
    return next(t for t in man["tools"] if t["id"] == "httpx")


@pytest.fixture
def iso(tmp_path, monkeypatch):
    """Isolated tools-bin folder + empty identity cache."""
    tb = tmp_path / "axo-bin"
    tb.mkdir()
    monkeypatch.setattr(gui_server, "axoltek_tools_bin", lambda: str(tb))
    monkeypatch.setattr(gui_server, "_IDENTITY_CACHE", {})
    return tmp_path, tb


# ---- tools.json ------------------------------------------------------------------------------------
def test_projectdiscovery_and_trufflehog_entries_carry_a_valid_identity_check():
    man = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
    by = {t["id"]: t for t in man["tools"]}
    for tid in ("httpx", "nuclei", "subfinder", "naabu", "trufflehog"):
        spec = gui_server._identity_spec(by[tid])
        assert spec is not None, tid
        assert all(a.startswith("-") and " " not in a for a in spec["args"]), tid
        # The same regex is used by .NET (ToolResolve.ps1) and grep -E (invoke-safescan.sh): no inline flags,
        # no backslash escapes, no lookarounds.
        pat = by[tid]["detect"]["identity"]["match"]
        assert "\\" not in pat and "(?" not in pat, tid
    assert gui_server._identity_spec(by["httpx"])["rx"].search("[INF] Current Version: v1.12.0")
    assert not gui_server._identity_spec(by["httpx"])["rx"].search("Usage: httpx [OPTIONS] URL\nError: No such option: -e")
    assert gui_server._identity_spec(by["nuclei"])["rx"].search("[INF] Nuclei Engine Version: v3.11.1")
    assert gui_server._identity_spec(by["trufflehog"])["rx"].search("trufflehog 3.100.1\n")


@pytest.mark.parametrize("bad", [
    {"args": ["-u", "http://x"], "match": "x"},           # a value, not a version flag
    {"args": ["-version;calc"], "match": "x"},
    {"args": [], "match": "x"},
    {"args": ["-a", "-b", "-c", "-d"], "match": "x"},
    {"args": ["-version"], "match": "("},                   # invalid regex
    {"args": ["-version"], "match": ""},
    {"args": "-version", "match": "x"},
])
def test_malformed_identity_blocks_are_ignored(bad):
    assert gui_server._identity_spec({"id": "x", "detect": {"identity": bad}}) is None


# ---- GUI detection with real fake binaries -----------------------------------------------------------
def test_impostor_alone_is_not_installed_and_is_reported(iso):
    tmp, _tb = iso
    imp = make_fake(tmp / "venv" / "Scripts", "httpx", IMPOSTOR_OUT)
    info = gui_server.detect_tool_info(_httpx_entry(), search_path=str(imp.parent))
    assert info["installed"] is False and info["path"] == ""
    assert os.path.normcase(info["impostor"]) == os.path.normcase(str(imp))


def test_real_tool_later_on_path_wins_over_earlier_impostor(iso):
    tmp, _tb = iso
    imp = make_fake(tmp / "venv" / "Scripts", "httpx", IMPOSTOR_OUT)
    real = make_fake(tmp / "go" / "bin", "httpx", PD_OUT)
    path = os.pathsep.join([str(imp.parent), str(real.parent)])
    info = gui_server.detect_tool_info(_httpx_entry(), search_path=path)
    assert info["installed"] is True and os.path.normcase(info["path"]) == os.path.normcase(str(real))
    assert gui_server.detect_tool(_httpx_entry(), search_path=path) == (True, info["path"])


def test_axoltek_tools_bin_is_preferred_even_though_it_is_appended_to_path(iso):
    tmp, tb = iso
    imp = make_fake(tmp / "venv" / "Scripts", "httpx", IMPOSTOR_OUT)
    other_real = make_fake(tmp / "other", "httpx", PD_OUT)
    ours = make_fake(tb, "httpx", PD_OUT)
    path = os.pathsep.join([str(imp.parent), str(other_real.parent), str(tb)])
    info = gui_server.detect_tool_info(_httpx_entry(), search_path=path)
    assert os.path.normcase(info["path"]) == os.path.normcase(str(ours))


def test_a_binary_in_axoltek_tools_bin_must_still_pass_the_check(iso):
    tmp, tb = iso
    make_fake(tb, "httpx", IMPOSTOR_OUT)
    info = gui_server.detect_tool_info(_httpx_entry(), search_path="")
    assert info["installed"] is False and info["impostor"]


@pytest.mark.skipif(os.name != "nt", reason="Windows-only: .bat/.cmd stubs")
def test_windows_batch_stub_is_never_run_or_accepted(iso):
    tmp, _tb = iso
    d = tmp / "stubs"
    d.mkdir()
    (d / "httpx.bat").write_text("@echo Current Version: v9\n")
    (d / "httpx.cmd").write_text("@echo Current Version: v9\n")
    info = gui_server.detect_tool_info(_httpx_entry(), search_path=str(d))
    assert info == {"installed": False, "path": "", "impostor": "", "launcher": False}


def test_relative_path_entries_and_current_folder_are_not_searched(iso, monkeypatch):
    tmp, _tb = iso
    make_fake(tmp / "cwd", "httpx", PD_OUT)
    monkeypatch.chdir(tmp / "cwd")
    info = gui_server.detect_tool_info(_httpx_entry(), search_path=os.pathsep.join([".", "cwd", ""]))
    assert info["installed"] is False


def test_hanging_candidate_is_bounded_by_the_timeout(iso, monkeypatch):
    tmp, _tb = iso
    monkeypatch.setattr(gui_server, "TOOL_IDENTITY_TIMEOUT", 1.5)
    slow = make_fake(tmp / "slow", "httpx", SLOW_OUT)
    real = make_fake(tmp / "real", "httpx", PD_OUT)
    t0 = time.time()
    info = gui_server.detect_tool_info(_httpx_entry(), search_path=os.pathsep.join([str(slow.parent), str(real.parent)]))
    assert time.time() - t0 < 15
    assert os.path.normcase(info["path"]) == os.path.normcase(str(real))


def test_probe_uses_argv_no_shell_version_flags_only_and_is_cached(iso, monkeypatch):
    tmp, _tb = iso
    real = make_fake(tmp / "real", "httpx", PD_OUT)
    calls = []
    orig = subprocess.run

    def spy(argv, **kw):
        calls.append((argv, kw))
        return orig(argv, **kw)

    monkeypatch.setattr(gui_server.subprocess, "run", spy)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    for _ in range(3):
        assert gui_server.detect_tool_info(_httpx_entry(), search_path=str(real.parent))["installed"]
    assert len(calls) == 1                                   # cached per session
    argv, kw = calls[0]
    assert isinstance(argv, list) and argv[1:] == ["-version"]
    assert kw.get("shell") is False and kw.get("timeout") == gui_server.TOOL_IDENTITY_TIMEOUT
    assert kw.get("stdin") == subprocess.DEVNULL
    assert "OPENAI_API_KEY" not in kw["env"]                 # cloud AI keys never reach the probe


def test_entries_without_identity_keep_plain_lookup(iso):
    tmp, _tb = iso
    exe = "sigma.exe" if os.name == "nt" else "sigma"
    (tmp / exe).write_text("x")
    if os.name != "nt":
        os.chmod(tmp / exe, 0o755)
    assert gui_server.detect_tool({"id": "sigma-cli", "detect": {"bin": ["sigma"]}}, search_path=str(tmp))[0]


def test_catalog_marks_impostor_as_not_installed_with_note_data(iso, monkeypatch):
    tmp, _tb = iso
    imp = make_fake(tmp / "venv" / "Scripts", "httpx", IMPOSTOR_OUT)
    monkeypatch.setattr(gui_server, "_search_path", lambda: str(imp.parent))
    cat = gui_server.build_tools_catalog()
    row = next(x for x in cat["tools"] if x["id"] == "httpx")
    assert row["installed"] is False and row["installedPath"] == ""
    assert os.path.normcase(row["impostorPath"]) == os.path.normcase(str(imp))
    assert row["impostorBin"] == "httpx" and row["identityExpect"] == "ProjectDiscovery httpx"
    # check_cli_tool (used by the status panel and licence checks) applies the same rule for catalog ids
    monkeypatch.setattr(gui_server, "_search_path", lambda: str(imp.parent))
    monkeypatch.setenv("PATH", str(imp.parent))
    assert gui_server.check_cli_tool("httpx") == (False, "")


# ---- GUI text ----------------------------------------------------------------------------------------
def test_impostor_note_is_rendered_and_translated_with_identical_placeholders():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    assert 'tf("js.tool_impostor"' in src and "x.impostorPath" in src
    from axoltek import i18n
    en = i18n.CATALOG["js.tool_impostor"]
    ph = sorted(re.findall(r"\{(\w+)\}", en))
    assert ph == ["bin", "expect"]
    langs = [p.stem for p in LOCALES.glob("*.json") if p.stem != "en"]
    assert len(langs) == 9
    for lang in langs:
        cat = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8-sig"))
        assert "js.tool_impostor" in cat, lang
        assert sorted(re.findall(r"\{(\w+)\}", cat["js.tool_impostor"])) == ph, lang


# ---- runners -----------------------------------------------------------------------------------------
def test_runners_launch_the_resolved_path_not_the_bare_name():
    ps = (TOOLS / "runner" / "Invoke-SafeScan.ps1").read_text(encoding="utf-8")
    assert ". (Join-Path $PSScriptRoot 'ToolResolve.ps1')" in ps
    assert "$rt = Resolve-AxoltekTool $Tool" in ps and "$resolvedTool = $rt.Path" in ps
    assert "& $Tool " not in ps and "& $tool " not in ps
    sh = (TOOLS / "runner" / "invoke-safescan.sh").read_text(encoding="utf-8")
    assert '"$TOOL_EXEC" ${ARGV' in sh and '  "$TOOL" ${ARGV' not in sh
    assert "detect.identity" in sh and "$HOME/.axoltek-tools/bin:${PATH:-}" in sh
    eng = (TOOLS / "runner" / "run-engagement.ps1").read_text(encoding="utf-8")
    assert "Get-Command \"nuclei\"" not in eng and "$hasNucleiReal" in eng
    # ~/.axoltek-tools/bin stays APPENDED (never prepended) in every session PATH
    for f in ("runner/run-engagement.ps1", "easy-run.ps1", "check-prereqs.ps1"):
        body = (TOOLS / f).read_text(encoding="utf-8")
        assert "$axoToolsBin + [IO.Path]::PathSeparator + $env:PATH" not in body
    upd = (TOOLS / "Update-Utilities.ps1").read_text(encoding="utf-8")
    assert "& $nuclei.Path -update-templates" in upd


def _ps_resolve(path_env, name="httpx"):
    script = (f". '{(TOOLS / 'runner' / 'ToolResolve.ps1').as_posix()}'\n"
              f"$r = Resolve-AxoltekTool '{name}'\n"
              "[Console]::Out.Write(($r | ConvertTo-Json -Compress))\n")
    env = dict(os.environ, PATH=path_env)
    r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True,
                       env=env, timeout=120)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 not available")
def test_powershell_resolver_skips_impostor_and_returns_full_path(tmp_path):
    ours = Path(os.path.expanduser("~")) / ".axoltek-tools" / "bin" / ("httpx.exe" if os.name == "nt" else "httpx")
    if ours.exists():
        pytest.skip("a real ~/.axoltek-tools/bin/httpx exists on this machine")
    imp = make_fake(tmp_path / "venv" / "Scripts", "httpx", IMPOSTOR_OUT)
    real = make_fake(tmp_path / "go" / "bin", "httpx", PD_OUT)
    sysdirs = os.pathsep.join(p for p in os.environ.get("PATH", "").split(os.pathsep)
                              if p and "system32" in p.lower() or "powershell" in p.lower())
    r = _ps_resolve(os.pathsep.join([str(imp.parent), str(real.parent), sysdirs]))
    assert r["Checked"] is True and os.path.normcase(r["Path"]) == os.path.normcase(str(real))
    r = _ps_resolve(os.pathsep.join([str(imp.parent), sysdirs]))
    assert r["Path"] == "" and os.path.normcase(r["Impostor"]) == os.path.normcase(str(imp))
    assert r["Expect"] == "ProjectDiscovery httpx"


def _posix_bash():
    b = shutil.which("bash")
    if not b:
        return None
    if os.name == "nt" and "git" not in b.lower():
        return None                                    # WSL's bash.exe cannot see these temp paths
    return b


@pytest.mark.skipif(_posix_bash() is None, reason="bash (Git Bash on Windows) not available")
def test_bash_guard_candidate_loop_skips_impostor(tmp_path):
    """Runs the real candidate loop from invoke-safescan.sh against shell-script fakes."""
    sh = (TOOLS / "runner" / "invoke-safescan.sh").read_text(encoding="utf-8").splitlines()
    start = next(i for i, l in enumerate(sh) if l == '  IMPOSTOR=""')
    end = next(i for i in range(start, len(sh)) if sh[i] == "  done")
    (tmp_path / "loop.sh").write_text("\n".join(sh[start:end + 1]) + "\n", encoding="utf-8", newline="\n")
    for d, body in (("imp", 'echo "Usage: httpx [OPTIONS] URL"; exit 2'),
                    ("real", r'printf "[\033[34mINF\033[0m] Current Version: v1.6.8\n" >&2')):
        (tmp_path / d).mkdir()
        (tmp_path / d / "httpx").write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8", newline="\n")
        os.chmod(tmp_path / d / "httpx", 0o755)
    (tmp_path / "home").mkdir()
    bash = _posix_bash()

    def px(p):
        if os.name != "nt":
            return str(p)
        return subprocess.run([bash, "-c", 'cygpath -u "$1"', "_", str(p)], capture_output=True, text=True).stdout.strip()

    prog = ('TOOL=httpx; TOOL_EXEC=""; ID_MATCH="current version|httpx config directory|projectdiscovery"; '
            'ID_ARGS=(-version); source "$LOOP"; printf "%s|%s" "$TOOL_EXEC" "$IMPOSTOR"')
    for path, want_exec in ((f"{px(tmp_path / 'imp')}:{px(tmp_path / 'real')}", "real"), (px(tmp_path / "imp"), "")):
        env = dict(os.environ, LOOP=px(tmp_path / "loop.sh"), HOME=px(tmp_path / "home"))
        r = subprocess.run([bash, "-c", f'export PATH="{path}:/usr/bin:/bin"; {prog}'], capture_output=True, text=True,
                           env=env, timeout=60)
        exe, imp = (r.stdout.split("|") + [""])[:2]
        assert imp.endswith("/imp/httpx"), r.stdout + r.stderr
        assert (exe.endswith("/real/httpx") if want_exec else exe == ""), r.stdout + r.stderr

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Release-readiness checks for the third-party tool catalogue (tools/tools.json):

- every pip / pipx / PowerShell Gallery / go / git / winget / release / installer entry is pinned, so no one-click
  install needs the "unpinned" acknowledgement and nothing installs "whatever is newest";
- every pinned SHA-256 is 64 hex characters, and every official-installer entry names an allow-listed URL and an
  Authenticode signer;
- known-broken package names (removed from their registries) do not come back;
- macOS / Linux get a translated disclosure that one-click release downloads are Windows-only, plus guided
  download / checksum / extract steps for those tools;
- the Nmap official installer and ZAP's admin-only winget package are announced before they start.

Nothing is installed and nothing touches the network."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

import gui_server

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"
GUI = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
MAN = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
BY = {t["id"]: t for t in MAN["tools"]}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
VER = re.compile(r"^[0-9]+(\.[0-9]+){1,3}$")
GO_REPLACE_MODULES = ("trufflehog",)   # go.mod has replace directives: `go install mod@vX` always fails


def _blocks():
    for t in MAN["tools"]:
        for oskey, blk in (t.get("install") or {}).items():
            yield t, oskey, blk


def _which(present):
    return lambda name, *a, **k: (f"/fake/{name}" if name in present else None)


# ---------------------------------------------------------------------------------------------------
# Pins
# ---------------------------------------------------------------------------------------------------
def test_every_registry_go_git_and_winget_entry_is_pinned():
    for t, oskey, blk in _blocks():
        where = (t["id"], oskey)
        for m in ("pip", "pipx", "psmodule", "winget"):
            if blk.get(m):
                assert VER.match(str(blk.get(f"{m}_version") or "")), (where, m, "needs a <manager>_version pin")
        if blk.get("pipx_python"):
            assert re.match(r"^3\.[0-9]{1,2}$", blk["pipx_python"]), where
        if blk.get("go"):
            assert gui_server._GO_PIN_RE.search(blk["go"]) and "@latest" not in blk["go"], where
        if blk.get("git"):
            assert blk["git"].startswith("https://github.com/") and gui_server._GIT_REF_RE.match(str(blk.get("git_ref") or "")), where


def test_every_release_installer_and_download_hash_is_64_hex():
    seen = 0
    for t, oskey, blk in _blocks():
        rel = blk.get("release")
        if rel:
            assert oskey == "windows" and HEX64.match(rel["sha256"]), t["id"]
            assert gui_server._RELEASE_URL_RE.match(rel["url"]) and gui_server._RELEASE_BIN_RE.match(rel["bin"]), t["id"]
            seen += 1
        inst = blk.get("installer")
        if inst:
            assert oskey == "windows" and HEX64.match(inst["sha256"]), t["id"]
            assert gui_server._INSTALLER_URL_RE.match(inst["url"]) and gui_server._SIGNER_RE.match(inst["signer"]), t["id"]
        man = blk.get("release_manual")
        if man:
            assert oskey in ("linux", "macos"), t["id"]
            assert gui_server._MANUAL_BASE_RE.match(man["base"]) and man["archive"] in ("zip", "tar.gz"), t["id"]
            assert set(man["assets"]) == {"amd64", "arm64"}, t["id"]
            for a in man["assets"].values():
                assert HEX64.match(a["sha256"]) and gui_server._MANUAL_FILE_RE.match(a["file"]), (t["id"], a)
        dl = blk.get("download")
        if dl and dl.get("sha256"):
            assert HEX64.match(dl["sha256"]), t["id"]
    assert seen >= 6          # nuclei, amass, subfinder, httpx, naabu, trufflehog


def test_reviewed_versions_are_the_ones_shipped():
    w = lambda i: BY[i]["install"]["windows"]
    assert w("nuclei")["release"]["url"].endswith("/v3.11.1/nuclei_3.11.1_windows_amd64.zip")
    assert w("subfinder")["release"]["url"].endswith("/v2.17.0/subfinder_2.17.0_windows_amd64.zip")
    assert w("httpx")["release"]["url"].endswith("/v1.12.0/httpx_1.12.0_windows_amd64.zip")
    assert w("naabu")["release"]["url"].endswith("/v2.7.0/naabu_2.7.0_windows_amd64.zip")
    assert w("trufflehog")["release"]["url"].endswith("/v3.100.1/trufflehog_3.100.1_windows_amd64.tar.gz")
    assert w("amass")["release"]["url"].endswith("/v5.1.3/amass_windows_amd64.tar.gz") and w("amass")["release"]["bin"] == "amass.exe"
    assert w("nmap")["installer"]["url"] == "https://nmap.org/dist/nmap-7.993-setup.exe"
    assert w("nmap")["installer"]["sha256"] == "22e5928d1738a1b94ffd3643014f52cb87d467dbec4cff9e5f721fe0b3782f1b"
    assert w("zap")["winget_version"] == "2.17.0" and w("zap")["winget_admin"] is True
    lin = lambda i: BY[i]["install"]["linux"]
    assert lin("subfinder")["go"].endswith("@v2.17.0") and lin("httpx")["go"].endswith("@v1.12.0")
    assert lin("naabu")["go"].endswith("@v2.7.0") and w("naabu")["go"].endswith("@v2.7.0")
    assert lin("osv-scanner")["go"] == "github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1"
    # `go install pkg@version` refuses modules whose go.mod has replace directives (TruffleHog's does).
    for tid in GO_REPLACE_MODULES:
        for oskey, blk in BY[tid]["install"].items():
            assert "go" not in blk, (tid, oskey)
    assert "brew" in lin("trufflehog") and "release_manual" in lin("trufflehog")
    assert BY["amass"]["detect"]["identity"]["match"] == "OWASP Amass Project"
    assert lin("testssl")["git_ref"] == "v3.2.5" and lin("lynis") == {"apt": "lynis"}     # Lynis: apt only (see below)
    assert lin("caldera")["git"] == "https://github.com/apache/caldera" and lin("caldera")["git_ref"] == "5.3.0"
    assert lin("prowler")["pipx_python"] == "3.13" and lin("prowler")["pipx_version"] == "5.53.0"
    assert w("scubagear")["psmodule_version"] == "2.0.0" and w("maester")["psmodule_version"] == "2.3.0"
    assert w("atomic-red-team")["psmodule_version"] == "2.3.0"


def test_broken_or_stale_package_names_do_not_come_back():
    blob = json.dumps(MAN)
    assert "Insecure.Nmap" not in blob                      # winget only has 7.80 (2019)
    assert "OWASP.Amass" not in blob                        # winget only has 4.2.0
    assert "libopenscap8" not in blob and BY["openscap"]["install"]["linux"]["apt"] == "openscap-scanner"
    assert "scoop" not in BY["subfinder"]["install"]["windows"] and "scoop" not in BY["httpx"]["install"]["windows"]
    assert "apt" not in BY["amass"]["install"]["linux"] and "snap" not in BY["amass"]["install"]["linux"]
    assert "apt" not in BY["trivy"]["install"]["linux"]
    assert "brew" not in BY["kismet"]["install"]["macos"]
    assert "choco" not in BY["dependency-check"]["install"]["windows"]
    assert "jeremylong" not in blob and "Azure/PyRIT" not in blob and "mitre/caldera" not in blob
    guides = (TOOLS / "tool-install-guides.json").read_text(encoding="utf-8")
    for txt in (blob, guides):
        assert "<pinned version>" not in txt and "promptfoo@<version>" not in txt and "--branch v3.2.0" not in txt


def test_no_shipped_tool_needs_the_unpinned_acknowledgement(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"pipx", "pip", "winget", "go"}))
    for t in MAN["tools"]:
        for oskey in ("windows", "linux", "macos"):
            plan = gui_server.resolve_install_plan(t, oskey)
            assert plan.get("unpinned") in (None, False), (t["id"], oskey)


# ---------------------------------------------------------------------------------------------------
# Nmap official installer, ZAP admin, pipx --python, brew --cask, git submodules
# ---------------------------------------------------------------------------------------------------
def test_nmap_uses_the_verified_official_installer_and_says_it_needs_clicks_and_admin(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"winget", "scoop"}))
    plan = gui_server.resolve_install_plan(BY["nmap"], "windows")
    assert plan["state"] == "ready" and plan["manager"] == "installer"
    assert plan["admin"] is True and plan["interactive"] is True
    assert plan["displayParams"]["signer"] == "Nmap Software LLC" and "nmap-7.993-setup.exe" in plan["display"]
    assert gui_server.resolve_install_plan(BY["nmap"], "linux").get("manager") != "installer"
    base = BY["nmap"]["install"]["windows"]["installer"]
    for broken in ({"url": "https://evil.example/nmap-7.993-setup.exe"}, {"url": "http://nmap.org/dist/nmap-7.993-setup.exe"},
                   {"sha256": ""}, {"signer": ""}, {"url": "https://nmap.org/dist/../x.exe"}):
        t = {"id": "nmap", "cost": "free", "install": {"windows": {"installer": dict(base, **broken)}}}
        assert gui_server.resolve_install_plan(t, "windows")["state"] == "refused", broken
    js = GUI[GUI.index("async function installTool("):GUI.index("function toolElapsed(")]
    assert 'plan.manager === "installer"' in js and '"js.tool_install_interactive"' in js
    assert "plan.admin" in js and '"js.tool_install_admin"' in js
    render = GUI[GUI.index("function toolJobRender(id, job, lines)"):GUI.index("function followInstall(id, name)")]
    assert '"js.tool_installer_running_hint"' in render


def test_install_ps1_verifies_hash_and_signature_before_opening_the_installer():
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    block = ps[ps.index("    'installer' {"):ps.index("    'download' {")]
    assert block.index("ComputeHash") < block.index("Get-AuthenticodeSignature") < block.index("Start-Process")
    assert "[IO.FileShare]::Read" in block and "$fs.Dispose()" in block
    assert "$script:installerCode = 1223" in block           # UAC / installer cancelled -> plain "cancelled" text
    assert "-ArgumentList" not in block                       # the publisher's installer gets none of our arguments
    assert "$installerUrl = '^https://(nmap\\.org/dist/" in ps
    assert "cancelled: [1223," in GUI                        # ...which the GUI words as "cancelled"


def test_zap_winget_announces_admin_and_scoop_extras_is_the_no_admin_route(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"winget"}))
    plan = gui_server.resolve_install_plan(BY["zap"], "windows")
    assert plan["manager"] == "winget" and plan["admin"] is True and "--version 2.17.0" in plan["display"]
    monkeypatch.setattr(gui_server.shutil, "which", _which({"scoop"}))
    monkeypatch.setattr(gui_server, "_scoop_bucket_present", lambda b: b == "extras")
    plan = gui_server.resolve_install_plan(BY["zap"], "windows")
    assert plan["manager"] == "scoop" and plan["display"] == "scoop install extras/zaproxy" and not plan["admin"]
    # without the extras bucket nothing is run and no bucket is added for the user: the plan says what to add
    monkeypatch.setattr(gui_server, "_scoop_bucket_present", lambda b: False)
    plan = gui_server.resolve_install_plan(BY["zap"], "windows")
    assert plan["state"] == "needs_manager" and "Scoop extras bucket" in plan["missing"]
    assert "scoop bucket add extras" in plan["reason"]
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    assert "function Test-ScoopBucket" in ps and "-not (Test-ScoopBucket $Matches[1])" in ps
    assert "scoop bucket add" not in ps.split("function Resolve-Install", 1)[1].split("$plan = switch", 1)[1].split("return $plan", 1)[0]
    g = gui_server.build_tool_guide(BY["zap"], "windows")
    assert any(s.get("kind") == "winget_admin" for s in g["steps"])
    nm = [s for s in gui_server.build_tool_guide(BY["nmap"], "windows")["steps"] if s.get("kind") == "installer"]
    assert nm and "Format-List Status" in nm[0]["cmd"] and "Valid" in nm[0]["text"]
    assert any(s.get("kind") == "scoop_bucket" and s["cmd"] == "scoop bucket add extras; scoop install extras/zaproxy" for s in g["steps"])
    g = gui_server.build_tool_guide(BY["zap"], "macos")
    assert g["steps"][0]["cmd"] == "brew install --cask zap"


def test_pipx_python_and_git_submodules_reach_every_installer(monkeypatch):
    monkeypatch.setattr(gui_server.shutil, "which", _which({"pipx", "git"}))
    plan = gui_server.resolve_install_plan(BY["prowler"], "linux")
    assert plan["display"] == "pipx install --python 3.13 prowler==5.53.0"
    bad = {"id": "p", "cost": "free", "install": {"linux": {"pipx": "p", "pipx_version": "1.0", "pipx_python": "3.13; rm"}}}
    assert gui_server.resolve_install_plan(bad, "linux")["state"] == "refused"
    plan = gui_server.resolve_install_plan(BY["caldera"], "linux")
    assert "--recurse-submodules --shallow-submodules --branch 5.3.0" in plan["display"]
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    assert "Get-BlockValue $win 'pipx_python'" in ps and "'--python', $py" in ps and "'--recurse-submodules'" in ps
    sh = (TOOLS / "install.sh").read_text(encoding="utf-8")
    assert 'field "$blk" pipx_python' in sh and '--python "$py"' in sh
    assert 'field "$blk" brew_cask' in sh and "brew install --cask" in sh
    assert 'field "$blk" git_submodules' in sh and "--recurse-submodules --shallow-submodules" in sh


def _git_bash():
    """A real bash (Git Bash on Windows; never the WSL stub in System32) or None."""
    cands = [shutil.which("bash")]
    if os.name == "nt":
        cands += [r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"]
    for c in cands:
        if c and os.path.isfile(c) and "system32" not in c.lower():
            return c
    return None


@pytest.mark.skipif(not _git_bash() or not shutil.which("jq"), reason="needs bash and jq")
def test_install_sh_dry_run_uses_the_pins(tmp_path):
    home = (tmp_path / "th").as_posix()
    if os.name == "nt":        # Git Bash: install.sh needs a POSIX absolute path (/c/...)
        home = subprocess.run([_git_bash(), "-c", 'cygpath -u "$0"', home], capture_output=True, text=True, timeout=30).stdout.strip()
    env = dict(os.environ, AXOLTEK_TOOLS_HOME=home)
    out = subprocess.run([_git_bash(), str(TOOLS / "install.sh"), "--tool", "prowler", "--dry-run"],
                         capture_output=True, text=True, timeout=120, env=env)
    assert "AXOLTEK_RESULT" in out.stdout
    if "-> Prowler (pipx)" in out.stdout:
        assert "pipx install --python 3.13 prowler==5.53.0" in out.stdout


@pytest.mark.skipif(os.name != "nt" or not shutil.which("pwsh"), reason="needs Windows PowerShell 7")
def test_install_ps1_dry_run_plans_the_official_nmap_installer(tmp_path):
    out = subprocess.run([shutil.which("pwsh"), "-NoProfile", "-NonInteractive", "-File", str(TOOLS / "install.ps1"),
                          "-Tool", "nmap", "-DryRun", "-ToolsHome", str(tmp_path / "th")],
                         capture_output=True, text=True, timeout=180)
    assert "https://nmap.org/dist/nmap-7.993-setup.exe" in out.stdout and "Nmap Software LLC" in out.stdout
    assert '"status":"dryrun"' in out.stdout


# ---------------------------------------------------------------------------------------------------
# macOS / Linux: disclosure + guided, checksum-verified release downloads
# ---------------------------------------------------------------------------------------------------
RELEASE_TOOLS = [t["id"] for t in MAN["tools"] if (t.get("install") or {}).get("windows", {}).get("release")]


@pytest.mark.parametrize("oskey", ["linux", "macos"])
@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_release_tools_have_guided_checksum_steps_on_macos_and_linux(oskey, arch):
    assert set(RELEASE_TOOLS) >= {"nuclei", "subfinder", "httpx", "naabu", "trufflehog", "amass"}
    for tid in RELEASE_TOOLS:
        man = BY[tid]["install"][oskey]["release_manual"]
        steps = gui_server._manual_release_steps(man, oskey, arch)
        kinds = [s["kind"] for s in steps]
        assert kinds == ["manual_download", "manual_verify", "manual_extract"], (tid, oskey)
        asset = man["assets"][arch]
        dl, ver, ex = steps
        assert dl["cmd"] == f"curl -fL --proto '=https' -O {man['base']}{asset['file']} -O {man['base']}{man['checksums']}"
        hasher = "shasum -a 256 -c" if oskey == "macos" else "sha256sum -c"
        # the PINNED hash is enforced first (a swapped archive + checksums file still fails), then the publisher's file
        assert ver["cmd"] == (f"echo \"{asset['sha256']}  {asset['file']}\" | {hasher} && "
                              f"awk '$2 == \"{asset['file']}\"' {man['checksums']} | {hasher}") and ver["params"]["sha"] == asset["sha256"]
        assert ex["cmd"].endswith(f"~/.local/bin/{man['bin']}") and "install -m 0755" in ex["cmd"]
        for s in steps:
            assert not re.search(r"\|\s*(sh|bash|iex)\b", s["cmd"]), s["cmd"]
        # and the whole (i) guide for this OS contains them
        g = gui_server.build_tool_guide(BY[tid], oskey)
        assert [s.get("kind") for s in g["steps"]][-3:] == kinds, (tid, oskey)


def test_disclosure_is_shown_only_off_windows_and_names_the_release_tools():
    js = GUI[GUI.index("async function loadTools(cached, force)"):GUI.index("function toolRow(x, oskey, guideOpen)")]
    assert 'data.os !== "windows"' in js and '"js.tool_nonwin_disclosure"' in js and "data.windowsOnlyReleaseTools" in js
    cat = gui_server.build_tools_catalog()
    assert set(cat["windowsOnlyReleaseTools"]) >= {"Nuclei", "Subfinder", "httpx", "naabu", "TruffleHog"}


NEW_KEYS = ["js.tool_nonwin_disclosure", "js.tool_mgr_installer", "js.tool_display_installer", "js.tool_step_installer",
            "js.tool_step_winget_admin", "js.tool_step_scoop_bucket", "js.tool_step_pipx_python", "js.tool_step_manual_download",
            "js.tool_step_manual_verify", "js.tool_step_manual_extract", "js.tool_install_interactive", "js.tool_install_admin",
            "js.tool_installer_running_hint", "js.tool_display_git", "js.tool_display_git_fallback",
            "js.tool_step_git_launcher", "js.tool_display_git_needs", "js.tool_step_git_verify", "js.tool_step_apt_fallback",
            "js.tool_launcher_broken", "js.tool_reason_needs", "js.tool_reason_folder_exists"]


def test_disclosure_and_new_install_strings_are_translated_in_every_locale():
    from axoltek import i18n
    ph = re.compile(r"\{[a-z_]+\}")
    for k in NEW_KEYS:
        assert k in i18n.CATALOG and f'"{k}"' in GUI, k
    for lang in i18n.LANGUAGES:
        if lang == "en":
            continue
        cat = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        for k in NEW_KEYS:
            assert cat.get(k, "").strip() and cat[k] != i18n.CATALOG[k], (lang, k)
            assert sorted(ph.findall(cat[k])) == sorted(ph.findall(i18n.CATALOG[k])), (lang, k)
    # every guide step kind the backend emits has a translated template in the GUI
    keys = dict(re.findall(r'^\s+([a-z_]+): \["(js\.tool_step_[a-z_]+)"', GUI, re.M))
    for kind in ("installer", "winget_admin", "scoop_bucket", "pipx_python", "manual_download", "manual_verify", "manual_extract",
                 "git_launcher", "git_verify", "apt_fallback"):
        assert kind in keys, kind


# ---------------------------------------------------------------------------------------------------
# "prefer" (per-OS manager order) and git launchers (git_bin): Nikto and testssl.sh install from the pinned
# upstream git tag before the distribution package on Linux; apt stays the fallback without git. Lynis is apt-only
# on Linux (owner decision "Lynis: apt first": its audits run as root, so no user-owned clone or launcher); its
# pinned tag + commit live only in the manual (i) guide (clone as root into /opt/lynis).
# ---------------------------------------------------------------------------------------------------
GIT_FIRST = {"nikto": ("2.6.1", "program/nikto.pl", "nikto", False), "testssl": ("v3.2.5", "testssl.sh", "testssl.sh", False)}
# The commit each pinned tag points to (git ls-remote <repo> refs/tags/<tag>^{} on the upstream repositories, 2026-11-28).
GIT_COMMITS = {"nikto": "d201dac320fc5187eac75e723dd07a716196ec5a", "testssl": "4f17be931a9d60f3f987975aea8221f1a8eaf7aa",
               "caldera": "b24f6e7a99cab19cbf417009bda9b9c6c81abc31"}
LYNIS_MANUAL = ("3.1.7", "2e99f92265760b73fd6b139868eb8d4116624030")     # manual guide only (tool-install-guides.json)


def _sh_functions(*names):
    """The named top-level functions of install.sh, verbatim (so the tests run the shipped code)."""
    sh = (TOOLS / "install.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
    out = []
    for n in names:
        i = sh.index(f"\n{n}() {{") + 1
        first = sh[i:sh.index("\n", i)]
        j = i + len(first) + 1 if first.rstrip().endswith("}") else sh.index("\n}\n", i) + 3   # one-line function
        out.append(sh[i:j])
    return "\n".join(out)


def test_prefer_is_documented_and_wired_in_every_installer_and_the_gui():
    sh = (TOOLS / "install.sh").read_text(encoding="utf-8")
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    assert '"prefer"' in sh.split("set -euo pipefail")[0] and '"prefer"' in ps.split("[CmdletBinding()]")[0]
    assert '"git_bin"' in sh.split("set -euo pipefail")[0]
    assert 'done < <(manager_order "$blk")' in sh and 'for m in "${order[@]}"; do' in sh
    assert "mapfile -t" not in sh                                   # macOS bash 3.2
    assert "foreach ($m in (Get-InstallOrder $win))" in ps and "-ccontains $x" in ps
    assert "for m in order:" in GUI and "install_order(blk, oskey) + [\"brew\"]" in GUI
    assert "prefer" in MAN["$supplyChain"] and "git_bin" in MAN["$supplyChain"]
    # the global orders themselves did not change (prefer only moves names to the front per entry)
    assert '(apt brew pipx pip go snap git download)' in sh and '(brew pipx pip go git download)' in sh
    assert gui_server.INSTALL_PRIORITY["linux"] == ["apt", "brew", "pipx", "pip", "go", "snap", "git", "download"]


def test_install_order_moves_valid_prefer_names_first_and_ignores_the_rest():
    base = gui_server.INSTALL_PRIORITY["linux"]
    io = gui_server.install_order
    assert io({}, "linux") == base and io({"prefer": []}, "linux") == base
    assert io({"prefer": ["git"]}, "linux") == ["git"] + [m for m in base if m != "git"]
    assert io({"prefer": ["git", "go"]}, "linux")[:3] == ["git", "go", "apt"]
    # unknown / other-OS / non-string / duplicate / wrong-case names are ignored; a non-list prefer is ignored
    assert io({"prefer": ["nope", "winget", 5, None, "git", "git", "GIT", "git "]}, "linux") == ["git"] + [m for m in base if m != "git"]
    for bad in ("git", {"git": 1}, 7, True, None):
        assert io({"prefer": bad}, "linux") == base, bad
    assert io({"prefer": ["release"]}, "linux") == base                       # Windows-only manager
    assert io({"prefer": ["scoop"]}, "windows")[0] == "scoop" and len(io({"prefer": ["scoop"]}, "windows")) == 11
    assert io({"prefer": ["git"]}, "nosuchos") == []


@pytest.mark.skipif(not shutil.which("pwsh"), reason="needs PowerShell 7")
def test_install_ps1_get_install_order_matches_the_gui(tmp_path):
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    fn = ps[ps.index("function Get-InstallOrder"):ps.index("function Resolve-Install")]
    cases = [{}, {"prefer": ["scoop"]}, {"prefer": ["git", "nope", "git", 5, "Scoop", "apt"]}, {"prefer": "scoop"},
             {"prefer": ["download", "winget"]}, {"prefer": None}]
    script = tmp_path / "order.ps1"
    script.write_text(
        '$priority = @("winget","release","installer","scoop","choco","pipx","pip","psmodule","go","git","download")\n'
        + fn + "\n$cases = Get-Content -Raw -LiteralPath $args[0] | ConvertFrom-Json\n"
        "foreach ($c in $cases) { (Get-InstallOrder $c.blk) -join ',' }\n", encoding="utf-8")
    data = tmp_path / "cases.json"
    data.write_text(json.dumps([{"blk": c} for c in cases]), encoding="utf-8")
    out = subprocess.run([shutil.which("pwsh"), "-NoProfile", "-NonInteractive", "-File", str(script), str(data)],
                         capture_output=True, text=True, timeout=120)
    got = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
    assert got == [",".join(gui_server.install_order(c, "windows")) for c in cases], (out.stdout, out.stderr)


@pytest.mark.skipif(not _git_bash() or not shutil.which("jq"), reason="needs bash and jq")
def test_install_sh_manager_order_matches_the_gui(tmp_path):
    cases = [{}, {"prefer": ["git"]}, {"prefer": ["git", "nope", "git", 5, "GIT", "go"]}, {"prefer": "git"}, {"prefer": ["winget"]}]
    prog = ("PRIORITY=(apt brew pipx pip go snap git download)\n"
            "PRIORITY_JSON=\"$(printf '%s\\n' \"${PRIORITY[@]}\" | jq -R . | jq -sc .)\"\n"
            + _sh_functions("manager_order") + "\n"
            'while IFS= read -r blk; do manager_order "$blk" | tr "\\n" ","; echo; done\n')
    out = subprocess.run([_git_bash(), "-c", prog], input="\n".join(json.dumps(c) for c in cases) + "\n",
                         capture_output=True, text=True, timeout=60)
    got = [ln.rstrip(",") for ln in out.stdout.splitlines()]
    assert got == [",".join(gui_server.install_order(c, "linux")) for c in cases], out.stderr


def test_nikto_testssl_prefer_git_on_linux_and_fall_back_to_apt(monkeypatch):
    monkeypatch.setattr(gui_server, "_is_elevated", lambda: True)          # apt usable (root), so order decides
    for tid, (ref, gbin, lname, cwd) in GIT_FIRST.items():
        lin = BY[tid]["install"]["linux"]
        assert lin["prefer"] == ["git"] and lin["git_ref"] == ref and lin["git_bin"] == gbin and lin.get("git_bin_cwd", False) is cwd
        assert lin["apt"] and "prefer" not in BY[tid]["install"]["macos"]
        assert gui_server.git_launcher_name(BY[tid]) == lname
        monkeypatch.setattr(gui_server.shutil, "which", _which({"git", "apt-get"}))
        plan = gui_server.resolve_install_plan(BY[tid], "linux")
        assert plan["state"] == "ready" and plan["manager"] == "git" and plan["displayKind"] == "git", tid
        p = plan["displayParams"]
        assert p["launcher"] == f"~/.axoltek-tools/bin/{lname}" and p["entry"] == f"~/.axoltek-tools/{tid}/{gbin}"
        assert p["fallback"] == "apt" and p["fallbackId"] == "apt" and p["cmd"].startswith(f"git clone --depth 1 --branch {ref} -- https://github.com/")
        assert p["commit"] == GIT_COMMITS[tid] and f"check that it is commit {GIT_COMMITS[tid]}" in plan["display"]
        assert "nothing from the clone runs during install" in plan["display"] and "apt is used only when git is not available" in plan["display"]
        assert p["needs"] == {"nikto": "perl, XML::Writer (Perl)", "testssl": "bash, hexdump, openssl"}[tid]
        monkeypatch.setattr(gui_server.shutil, "which", _which({"apt-get"}))
        plan = gui_server.resolve_install_plan(BY[tid], "linux")
        assert plan["manager"] == "apt" and plan["display"] == f"apt-get install -y {lin['apt']}", tid
        monkeypatch.setattr(gui_server.shutil, "which", _which({"brew", "git"}))
        assert gui_server.resolve_install_plan(BY[tid], "macos")["manager"] == "brew"
        # the (i) guide lists the same order: git (pinned tag), its launcher, then apt
        g = gui_server.build_tool_guide(BY[tid], "linux")
        kinds = [s.get("kind") for s in g["steps"]]
        assert kinds[:4] == ["git", "git_verify", "git_launcher", "apt_fallback"], (tid, kinds)
        assert g["steps"][0]["cmd"].endswith(f" ~/.axoltek-tools/{tid}")
        assert g["steps"][1]["cmd"] == f"git -C ~/.axoltek-tools/{tid} rev-parse HEAD" and g["steps"][1]["params"] == {"commit": GIT_COMMITS[tid]}
        launcher_cmd = g["steps"][2]["cmd"]
        assert launcher_cmd.endswith(f"chmod 755 ~/.axoltek-tools/bin/{lname}") and ("cd \"$HOME" in launcher_cmd) is cwd
        assert '"$(id -u)" = 0' in launcher_cmd and "! -user 0" in launcher_cmd            # refuses root for a user-owned clone
        assert ("PWD=" in launcher_cmd) is (tid == "nikto")                                 # Nikto: plugins from $PWD/plugins
        assert g["steps"][3]["cmd"] == f"sudo apt install {lin['apt']}" and g["verify"] == f"test -x ~/.axoltek-tools/bin/{lname} && echo ok"
        note = g["notes"][0]
        assert note["params"]["launcher"] == f"~/.axoltek-tools/bin/{lname}" and "only when git is not available" in note["text"]
        assert "lag behind" not in note["text"] and "Debian and Ubuntu ship" not in note["text"]
    # no git and no root: nothing runs
    monkeypatch.setattr(gui_server, "_is_elevated", lambda: False)
    monkeypatch.setattr(gui_server.shutil, "which", _which({"apt-get"}))
    plan = gui_server.resolve_install_plan(BY["nikto"], "linux")
    assert plan["state"] == "needs_manager" and "git" in plan["missing"] and "apt" in plan["missing"]


def test_lynis_on_linux_is_apt_only_and_a_non_root_plan_never_picks_git(monkeypatch):
    """Owner decision "Lynis: apt first": Lynis audits run as root, so one-click install uses only the root-owned
    distribution package. The GUI never runs as root, and apt is skipped without root, so there must be no git
    method to fall through to: a non-root user gets needs_manager with the exact sudo command."""
    lin = BY["lynis"]["install"]["linux"]
    assert lin == {"apt": "lynis"} and BY["lynis"]["install"]["macos"] == {"brew": "lynis"}
    for present in ({"git", "apt-get"}, {"git"}, {"git", "apt-get", "brew", "go", "pipx", "pip", "snap"}, set()):
        monkeypatch.setattr(gui_server, "_is_elevated", lambda: False)
        monkeypatch.setattr(gui_server.shutil, "which", _which(present))
        plan = gui_server.resolve_install_plan(BY["lynis"], "linux")
        assert plan["state"] == "needs_manager" and plan["missing"] == ["apt"], (present, plan)
        assert plan.get("manager") != "git" and "git" not in json.dumps(plan), (present, plan)
        if "apt-get" in present:
            assert "(run: sudo apt-get install -y lynis)" in plan["reason"], plan
        # apt is there but needs root: the GUI shows the "run the sudo command" hint, not "install apt"
        assert plan["needs_root"] is ("apt-get" in present), (present, plan)
    monkeypatch.setattr(gui_server, "_is_elevated", lambda: True)
    monkeypatch.setattr(gui_server.shutil, "which", _which({"git", "apt-get"}))
    plan = gui_server.resolve_install_plan(BY["lynis"], "linux")
    assert plan["state"] == "ready" and plan["manager"] == "apt" and plan["display"] == "apt-get install -y lynis"
    # The (i) guide: apt first, then the optional manual pinned-git route as root into /opt/lynis; no launcher.
    g = gui_server.build_tool_guide(BY["lynis"], "linux")
    keys = [s.get("key") for s in g["steps"]]
    assert keys == ["tg.lynis.linux_apt", "tg.lynis.linux_git_clone", "tg.lynis.linux_git_owner",
                    "tg.lynis.linux_git_verify", "tg.lynis.linux_git_run"]
    cmds = [s["cmd"] for s in g["steps"]]
    ref, commit = LYNIS_MANUAL
    assert cmds == ["sudo apt-get install -y lynis",
                    f"sudo git clone --depth 1 --branch {ref} -- https://github.com/CISOfy/lynis /opt/lynis",
                    r"sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print",
                    "sudo git -C /opt/lynis rev-parse HEAD",
                    "cd /opt/lynis && sudo ./lynis audit system"]
    assert g["steps"][1]["params"] == {"version": ref} and g["steps"][3]["params"] == {"commit": commit}
    # a pre-existing (possibly user-owned) /opt/lynis must stop the user; the owner check runs before git touches it
    assert "/opt/lynis must not exist yet" in g["steps"][1]["text"] and "stop and do not use that folder" in g["steps"][1]["text"]
    assert "only root owns and can change the folder" in g["steps"][2]["text"] and "print nothing" in g["steps"][2]["text"]
    # Debian's package lands in /usr/sbin, off a normal user's PATH: the check must still find it without root
    assert "axoltek-tools" not in json.dumps(g) and g["verify"] == "command -v lynis || ls -l /usr/sbin/lynis"
    assert [n["key"] for n in g["notes"]] == ["tg.lynis.linux_lag"] and g["notes"][0]["params"] == {"version": ref}
    assert "never installs Lynis from git" in g["notes"][0]["text"]
    # the same reason wording as install.sh, and snap gets its own command
    monkeypatch.setattr(gui_server, "_is_elevated", lambda: False)
    monkeypatch.setattr(gui_server.shutil, "which", _which({"snap"}))
    plan = gui_server.resolve_install_plan({"id": "t", "cost": "free", "install": {"linux": {"snap": "pkg"}}}, "linux")
    assert "(run: sudo snap install pkg)" in plan["reason"] and plan["needs_root"] is True
    # a manager that is really absent keeps the generic "install the package manager" hint
    monkeypatch.setattr(gui_server.shutil, "which", _which(set()))
    assert gui_server.resolve_install_plan({"id": "t", "cost": "free", "install": {"linux": {"snap": "pkg"}}}, "linux")["needs_root"] is False
    assert 'x.plan.needs_root === true' in GUI and '"js.tool_needs_root_hint"' in GUI
    assert "or run: sudo $([[ $m == apt ]] && echo 'apt-get install -y' || echo 'snap install') $id" in (TOOLS / "install.sh").read_text(encoding="utf-8")
    # Debian leaves /usr/sbin (where the lynis package puts its binary) off a normal user's PATH
    if os.name != "nt" and os.path.isdir("/usr/sbin"):
        assert "/usr/sbin" in gui_server._known_tool_dirs()
    assert '"/usr/sbin"]' in GUI


def test_git_bin_is_validated_strictly_and_the_regex_matches_install_sh(monkeypatch):
    sh = (TOOLS / "install.sh").read_text(encoding="utf-8")
    m = re.search(r"^SAFE_GIT_BIN='([^']+)'", sh, re.M)
    assert m and m.group(1) == gui_server._GIT_BIN_RE.pattern
    assert re.search(r"^SAFE_NAME='([^']+)'", sh, re.M).group(1) == gui_server._LAUNCHER_NAME_RE.pattern
    monkeypatch.setattr(gui_server.shutil, "which", _which({"git"}))
    base = {"git": "https://github.com/o/r", "git_ref": "1.0.0", "git_commit": "0" * 40}
    ok = {"id": "t", "cost": "free", "install": {"linux": dict(base, git_bin="bin/run.sh")}}
    assert gui_server.resolve_install_plan(ok, "linux")["state"] == "ready"
    for bad in ("../x", "a/../b", "/abs/x", "-x", "a/-x", "a b", "a;b", "a/b/c/d/e", "./x", "a//b", "a\\b", ".hidden",
                "x\n", 5, ["x"], False, "$(id)", "`id`", "a'b"):
        t = {"id": "t", "cost": "free", "install": {"linux": dict(base, git_bin=bad)}}
        plan = gui_server.resolve_install_plan(t, "linux")
        assert plan["state"] == "refused" and "git_bin" in plan["reason"], bad
        assert gui_server._guide_git_launcher_step(t, t["install"]["linux"]) is None, bad
    for absent in (None, ""):
        t = {"id": "t", "cost": "free", "install": {"linux": dict(base, git_bin=absent)}}
        plan = gui_server.resolve_install_plan(t, "linux")
        assert plan["state"] == "ready" and "displayKind" not in plan, absent        # plain clone, no launcher
    t = {"id": "t", "cost": "free", "detect": {"bin": ["bad name"]}, "install": {"linux": dict(base, git_bin="x")}}
    assert gui_server.resolve_install_plan(t, "linux")["state"] == "refused"


@pytest.mark.skipif(not _git_bash(), reason="needs bash")
def test_install_sh_launcher_is_quoted_checked_and_never_runs_the_clone(tmp_path):
    """Runs install.sh's own write_launcher: hostile characters in the tools folder cannot inject commands; '..',
    a missing or symlinked entry and a foreign file at the launcher path are refused."""
    bash = _git_bash()
    home = tmp_path / "th $(touch PWNED) 'q' `x`"
    clone = home / "tool"
    (clone / "program").mkdir(parents=True)
    entry = clone / "program" / "run.sh"
    entry.write_text("#!/bin/sh\nprintf '%s|' \"$PWD\" \"$@\"\n", encoding="utf-8", newline="\n")
    os.chmod(entry, 0o755)
    sentinel = tmp_path / "RAN"
    funcs = _sh_functions("sh_quote", "write_launcher")
    prelude = ("set -u\nLAUNCHER_MARK=\"# axoltek-launcher v1\"\n"
               "SAFE_GIT_BIN='" + gui_server._GIT_BIN_RE.pattern + "'\n" + funcs + "\n")

    # Values travel in the environment and the script on stdin: Windows argv quoting (MSYS) would eat quotes.
    def sh(script, **env):
        return subprocess.run([bash, "-s"], input=script, capture_output=True, text=True, timeout=60, cwd=str(tmp_path),
                              env=dict(os.environ, **env))

    def run(rel, launcher, cwd="0"):
        return sh(prelude + 'write_launcher "$T_CLONE" "$T_REL" "$T_LF" "$T_CWD" tool 1.0.0\n',
                  T_CLONE=clone.as_posix(), T_REL=rel, T_LF=launcher.as_posix(), T_CWD=cwd)
    lf = home / "bin" / "tool"
    r = run("program/run.sh", lf)
    assert r.returncode == 0, r.stderr
    body = lf.read_text(encoding="utf-8")
    lines = body.splitlines()
    assert lines[0] == "#!/bin/sh" and lines[1].startswith("# axoltek-launcher v1 tool 1.0.0") and len(lines) == 4
    # line 3: as root, refuse unless the clone and the launcher are root-owned and not group/other-writable
    assert lines[2].startswith('if [ "$(id -u)" = 0 ] && [ -n "$(find ') and "! -user 0" in lines[2] and "-perm -0002" in lines[2]
    assert lines[2].endswith("exit 1; fi") and "'\\''q'\\''" in lines[2]                 # paths quoted there too
    assert lines[3].startswith("exec '") and lines[3].endswith("' \"$@\"") and "'\\''q'\\''" in lines[3]
    assert not (tmp_path / "PWNED").exists() and not sentinel.exists()          # writing it ran nothing
    out = sh("\"$T_LF\" \"a b\" '$(touch PWNED)' \"c'd\"\n", T_LF=lf.as_posix())
    assert out.stdout.split("|")[1:4] == ["a b", "$(touch PWNED)", "c'd"], (out.stdout, out.stderr)
    assert not (tmp_path / "PWNED").exists() and not (clone / "PWNED").exists()
    # git_bin_cwd: the launcher changes into the clone first
    r = run("program/run.sh", lf, "1")
    assert r.returncode == 0 and len(lf.read_text(encoding="utf-8").splitlines()) == 5
    out = sh('"$T_LF"\n', T_LF=lf.as_posix())
    assert out.stdout.split("|")[0].rstrip("/").endswith("tool"), out.stdout
    # refusals: unsafe path, missing entry, foreign file at the launcher path (left untouched)
    for rel in ("../outside.sh", "/etc/passwd", "-x", "program/missing.sh"):
        assert run(rel, home / "bin" / "other").returncode != 0, rel
        assert not (home / "bin" / "other").exists(), rel
    foreign = home / "bin" / "foreign"
    foreign.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    assert run("program/run.sh", foreign).returncode != 0 and foreign.read_text(encoding="utf-8") == "#!/bin/sh\necho mine\n"
    # a symlink inside the clone pointing outside it is refused (skipped where bash cannot make real symlinks)
    outside = tmp_path / "outside.sh"
    outside.write_text("#!/bin/sh\necho escaped\n", encoding="utf-8")
    probe = sh('ln -s "$T_SRC" "$T_DST" && [ -L "$T_DST" ]\n', T_SRC=outside.as_posix(), T_DST=(clone / "link.sh").as_posix(),
               MSYS="winsymlinks:nativestrict")
    if probe.returncode == 0:
        assert run("link.sh", home / "bin" / "linked").returncode != 0
        assert not (home / "bin" / "linked").exists()


# Real '-Version' / '--version' output (ANSI colours stripped). Nikto 2.1.5 is Debian / Ubuntu's apt package
# (nikto_1:2.1.5-3.1build1, run from the extracted .deb): its -Version prints a version table and exits before the
# "- Nikto v2.1.5" banner. testssl: the pinned git clone (run as testssl.sh) and Debian's 3.2.2 package (run as testssl).
NIKTO_215_VERSION = """---------------------------------------------------------------------------
Nikto Versions
---------------------------------------------------------------------------
File                               Version      Last Mod
-----------------------------      --------     ----------
Nikto main                         2.1.5
LibWhisker                         2.5
db_404_strings                     2.003
"""
NIKTO_261_VERSION = "Nikto 2.6.1 (LW 2.5)\n"
NIKTO_261_NO_XML_WRITER = "ERROR: Required module not found: XML::Writer\n"
TESTSSL_GIT_VERSION = ("\n#####################################################################\n"
                       "  testssl.sh version 3.2.5 from https://testssl.sh/\n\n"
                       "  This program is free software. Distribution and modification under\n")
TESTSSL_DEB_VERSION = ("\n#####################################################################\n"
                       "  testssl version 3.2.2 from https://testssl.sh/\n")


def test_detection_finds_the_git_launcher_first(monkeypatch, tmp_path):
    """The launcher lives in ~/.axoltek-tools/bin, which detect_tool_info searches before PATH, so a git install is
    no longer reported as 'not installed'; Nikto, testssl.sh and Lynis carry an identity check, so the scan runners
    (invoke-safescan.sh, ToolResolve.ps1) look in that folder too."""
    for tid in ("nikto", "lynis", "testssl"):
        spec = gui_server._identity_spec(BY[tid])
        assert spec is not None and BY[tid]["detect"]["bin"][0] == gui_server.git_launcher_name(BY[tid])
    nik = gui_server._identity_spec(BY["nikto"])["rx"]
    assert nik.search(NIKTO_261_VERSION) and nik.search(NIKTO_215_VERSION)          # the pinned tag and the apt fallback
    assert nik.search("- Nikto v2.1.5")
    assert not nik.search(NIKTO_261_NO_XML_WRITER) and not nik.search("nikto: command not found")
    tls = gui_server._identity_spec(BY["testssl"])["rx"]
    assert tls.search(TESTSSL_GIT_VERSION) and tls.search(TESTSSL_DEB_VERSION)
    assert not tls.search("testssl.sh: line 1: hexdump: command not found")
    assert gui_server._identity_spec(BY["lynis"])["rx"].search("\n  Usage: lynis command [options]\n")
    assert not gui_server._identity_spec(BY["lynis"])["rx"].search("3.1.7")
    # the same regexes in grep -E (invoke-safescan.sh): no lookarounds or other Python-only syntax
    for tid in ("nikto", "lynis", "testssl"):
        pat = BY[tid]["detect"]["identity"]["match"]
        assert not re.search(r"\(\?|\\[dswbDSWB]", pat), pat
    tb = tmp_path / "bin"
    tb.mkdir()
    monkeypatch.setattr(gui_server, "axoltek_tools_bin", lambda: str(tb))
    seen = []

    def fake_which_all(name, path):
        seen.append(path.split(os.pathsep)[0])
        return [os.path.join(tb, name)] if path.split(os.pathsep)[0] == str(tb) else []
    monkeypatch.setattr(gui_server, "_which_all", fake_which_all)
    monkeypatch.setattr(gui_server, "_identity_ok", lambda exe, spec: os.path.dirname(exe) == str(tb))
    for tid in ("nikto", "lynis", "testssl"):
        info = gui_server.detect_tool_info(BY[tid], "linux", search_path="/usr/bin")
        assert info["installed"] and info["path"] == os.path.join(tb, gui_server.git_launcher_name(BY[tid])), info
    assert seen and all(s == str(tb) for s in seen)
    assert str(tb) in gui_server._known_tool_dirs()          # plain (no identity) detection searches it too


def test_own_launcher_failing_its_check_is_not_called_a_different_program(monkeypatch, tmp_path):
    """Nikto 2.6.1 without Perl's XML::Writer exits on -Version before its banner: the GUI then says the tool is
    installed but does not start yet (Axoltek launcher), not 'a different program named nikto was found'."""
    tb = tmp_path / "bin"
    tb.mkdir()
    ours = tb / "nikto"
    ours.write_text("#!/bin/sh\n# axoltek-launcher v1 nikto 2.6.1 (written by tools/install.sh)\nexec /x \"$@\"\n", encoding="utf-8")
    other = tmp_path / "other" / "nikto"
    other.parent.mkdir()
    other.write_text("#!/bin/sh\necho hello\n", encoding="utf-8")
    monkeypatch.setattr(gui_server, "axoltek_tools_bin", lambda: str(tb))
    monkeypatch.setattr(gui_server, "_identity_ok", lambda exe, spec: False)
    assert gui_server.is_axoltek_launcher(str(ours)) and not gui_server.is_axoltek_launcher(str(other))
    monkeypatch.setattr(gui_server, "_which_all", lambda name, path: [str(ours)])
    info = gui_server.detect_tool_info(BY["nikto"], "linux", search_path="/nonexistent")
    assert info == {"installed": False, "path": "", "impostor": str(ours), "launcher": True}
    monkeypatch.setattr(gui_server, "_which_all", lambda name, path: [str(other)])
    assert gui_server.detect_tool_info(BY["nikto"], "linux", search_path="/nonexistent")["launcher"] is False
    # a copy of our mark outside ~/.axoltek-tools/bin does not count
    fake = tmp_path / "other" / "nikto2"
    fake.write_text(ours.read_text(encoding="utf-8"), encoding="utf-8")
    assert not gui_server.is_axoltek_launcher(str(fake))
    # the card and the install result use the specific wording (translated keys)
    assert "x.impostorLauncher" in GUI and '"js.tool_launcher_broken"' in GUI and '"impostorLauncher": bool(info.get("launcher"))' in GUI
    assert 'code === "needs_requirement"' in GUI and 'code === "folder_exists"' in GUI


def test_install_result_names_missing_requirements_and_existing_folders(monkeypatch):
    monkeypatch.setattr(gui_server, "detect_tool_info",
                        lambda tool, oskey=None, search_path=None: {"installed": False, "path": "", "impostor": "/h/.axoltek-tools/bin/nikto", "launcher": True})
    monkeypatch.setattr(gui_server, "append_log", lambda *a, **k: None)
    monkeypatch.setattr(gui_server, "MAINT_STOP", {})
    gui_server.INSTALL_JOB.clear()
    gui_server.INSTALL_JOB.update({"tool": "nikto"})
    gui_server.finish_install_job("nikto", 0, {"status": "installed", "needs": "XML::Writer (Perl module)\n"})
    job = dict(gui_server.INSTALL_JOB)
    assert job["state"] == "failed" and job["reasonCode"] == "needs_requirement" and job["needs"] == "XML::Writer (Perl module)"
    monkeypatch.setattr(gui_server, "detect_tool_info",
                        lambda tool, oskey=None, search_path=None: {"installed": False, "path": "", "impostor": "", "launcher": False})
    gui_server.INSTALL_JOB.clear()
    gui_server.INSTALL_JOB.update({"tool": "nikto"})
    gui_server.finish_install_job("nikto", 1, {"status": "failed", "reason": "the folder /h/.axoltek-tools/nikto already exists",
                                               "folder": "/h/.axoltek-tools/nikto"})
    job = dict(gui_server.INSTALL_JOB)
    assert job["reasonCode"] == "folder_exists" and job["folder"] == "/h/.axoltek-tools/nikto"
    gui_server.INSTALL_JOB.clear()


@pytest.mark.skipif(os.name == "nt", reason="POSIX: runs a launcher script through the identity check")
def test_identity_check_runs_a_launcher_on_posix(tmp_path, monkeypatch):
    tb = tmp_path / "bin"
    clone = tmp_path / "nikto" / "program"
    clone.mkdir(parents=True)
    tb.mkdir()
    fake = clone / "nikto.pl"
    fake.write_text("#!/bin/sh\necho 'Nikto 2.6.1 (LW 2.5)'\n", encoding="utf-8")
    os.chmod(fake, 0o755)
    launcher = tb / "nikto"
    launcher.write_text(f"#!/bin/sh\n# axoltek-launcher v1 nikto 2.6.1\nexec '{fake}' \"$@\"\n", encoding="utf-8")
    os.chmod(launcher, 0o755)
    monkeypatch.setattr(gui_server, "axoltek_tools_bin", lambda: str(tb))
    info = gui_server.detect_tool_info(BY["nikto"], "linux", search_path="/nonexistent")
    assert info["installed"] and info["path"] == str(launcher), info


@pytest.mark.skipif(not _git_bash() or not shutil.which("jq"), reason="needs bash and jq")
def test_install_sh_dry_run_plans_git_and_the_launcher_first(tmp_path):
    home = (tmp_path / "th").as_posix()
    if os.name == "nt":        # Git Bash: install.sh needs a POSIX absolute path (/c/...)
        home = subprocess.run([_git_bash(), "-c", 'cygpath -u "$0"', home], capture_output=True, text=True, timeout=30).stdout.strip()
    env = dict(os.environ, AXOLTEK_TOOLS_HOME=home)
    out = subprocess.run([_git_bash(), str(TOOLS / "install.sh"), "--tool", "nikto", "--dry-run"],
                         capture_output=True, text=True, timeout=120, env=env)
    assert "AXOLTEK_RESULT" in out.stdout
    if sys.platform == "darwin":
        # macOS: the catalog installs Nikto from Homebrew (git-first is the Linux plan)
        if shutil.which("brew"):
            assert "-> Nikto (brew)" in out.stdout and "brew install nikto" in out.stdout, out.stdout
    elif shutil.which("git"):
        assert "-> Nikto (git)" in out.stdout and "--branch 2.6.1" in out.stdout and "then launcher" in out.stdout
    # Lynis is apt-only on Linux (brew on macOS): never a git clone or a launcher, whatever is installed here
    out = subprocess.run([_git_bash(), str(TOOLS / "install.sh"), "--tool", "lynis", "--dry-run"],
                         capture_output=True, text=True, timeout=120, env=env)
    res = json.loads(out.stdout.split("AXOLTEK_RESULT ", 1)[1].splitlines()[0])
    assert "--branch" not in out.stdout and "then launcher" not in out.stdout and "(git)" not in out.stdout
    if sys.platform == "darwin":
        if shutil.which("brew"):
            assert out.returncode == 0 and "-> Lynis (brew)" in out.stdout, out.stdout
        else:
            assert res["status"] == "needs_manager", res
    elif out.returncode == 0:    # running as root: the plan is the apt package
        assert "-> Lynis (apt)" in out.stdout and "apt-get install -y lynis" in out.stdout, out.stdout
    else:
        assert res["status"] == "needs_manager" and "needs apt" in res["reason"], res
    assert not (tmp_path / "th").exists()


# ---------------------------------------------------------------------------------------------------
# git integrity (git_commit), Nikto's plugin folder, root runs of user-owned clones, requirement checks.
# ---------------------------------------------------------------------------------------------------
def test_every_git_entry_pins_its_commit_and_every_installer_checks_it(monkeypatch):
    seen = set()
    for t in MAN["tools"]:
        for oskey, blk in (t.get("install") or {}).items():
            if isinstance(blk, dict) and blk.get("git"):
                assert blk.get("git_commit") == GIT_COMMITS[t["id"]], (t["id"], oskey)
                seen.add(t["id"])
    assert seen == set(GIT_COMMITS)
    sh = (TOOLS / "install.sh").read_text(encoding="utf-8")
    ps = (TOOLS / "install.ps1").read_text(encoding="utf-8")
    assert "has no pinned git_commit" in sh and "rev-parse --verify -q 'HEAD^{commit}'" in sh and 'rm -rf -- "$dest"' in sh
    assert "has no pinned git_commit" in ps and "-cnotmatch '^[0-9a-f]{40}$'" in ps and "rev-parse --verify -q 'HEAD^{commit}'" in ps
    assert "git_commit" in MAN["$supplyChain"] and "same-named branch" in MAN["$supplyChain"]
    # the GUI refuses a git entry without a valid commit pin, as the installers do
    monkeypatch.setattr(gui_server.shutil, "which", _which({"git"}))
    base = {"git": "https://github.com/o/r", "git_ref": "1.0.0"}
    for bad in (None, "", "abc", "A" * 40, "g" * 40, "0" * 39, "0" * 41, 5, ["0" * 40]):
        blk = dict(base) if bad is None else dict(base, git_commit=bad)
        plan = gui_server.resolve_install_plan({"id": "t", "cost": "free", "install": {"linux": blk}}, "linux")
        assert plan["state"] == "refused" and "git_commit" in plan["reason"], bad
    ok = gui_server.resolve_install_plan({"id": "t", "cost": "free", "install": {"linux": dict(base, git_commit="0" * 40)}}, "linux")
    assert ok["state"] == "ready" and ok["display"].endswith("(then HEAD must be commit " + "0" * 40 + ")")
    # the (i) guide has the manual twin of the HEAD check for every git entry off Windows (Caldera included)
    g = gui_server.build_tool_guide(BY["caldera"], "linux")
    assert [s.get("kind") for s in g["steps"]][:2] == ["git", "git_verify"]
    assert g["steps"][1]["params"]["commit"] == GIT_COMMITS["caldera"]


def _rmtree_rw(path):
    """rmtree that also removes read-only files (git objects on Windows)."""
    for root, dirs, files in os.walk(path):
        for n in dirs + files:
            os.chmod(os.path.join(root, n), 0o700)
    shutil.rmtree(path)


def _install_sh_prelude():
    sh = (TOOLS / "install.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
    consts = "\n".join(re.findall(r"^SAFE_[A-Z_]+='[^']*'.*$", sh, re.M))
    return ("LAUNCHER_MARK=\"# axoltek-launcher v1\"\n" + consts + "\n"
            + _sh_functions("has", "field", "sh_quote", "manager_order", "resolve", "clone_at_commit", "check_requires",
                            "write_launcher", "run_plan") + "\n")


@pytest.mark.skipif(not _git_bash() or not shutil.which("jq") or not shutil.which("git"), reason="needs bash, jq and git")
def test_install_sh_resolve_refuses_git_without_a_commit(tmp_path):
    prog = (_install_sh_prelude() + 'PRIORITY=(apt brew pipx pip go snap git download)\n'
            'PRIORITY_JSON="$(printf \'%s\\n\' "${PRIORITY[@]}" | jq -R . | jq -sc .)"\n'
            'IS_ROOT=0; ALLOW_SUDO=0; ALLOW_UNPINNED=0; TOOLS_HOME=/nonexistent/th\n'
            'while IFS= read -r blk; do resolve "$blk" tool tool; echo "$PLAN_MGR|$PLAN_COMMIT|$PLAN_GIT_PWD|${PLAN_REQUIRES[*]-}|$PLAN_WHY"; done\n')
    base = {"git": "https://github.com/o/r", "git_ref": "1.0.0", "git_bin": "run.sh"}
    cases = [base, dict(base, git_commit="abc"), dict(base, git_commit="A" * 40),
             dict(base, git_commit="0" * 40, git_bin_pwd=True, git_requires=["perl", "perl:XML::Writer", "bad name", "$(id)", 5])]
    script = tmp_path / "resolve.sh"
    script.write_text(prog, encoding="utf-8", newline="\n")
    out = subprocess.run([_git_bash(), str(script)], input="\n".join(json.dumps(c) for c in cases) + "\n",
                         capture_output=True, text=True, timeout=60)
    rows = [ln.split("|") for ln in out.stdout.splitlines()]
    assert len(rows) == 4, (out.stdout, out.stderr)
    for r in rows[:3]:
        assert r[0] == "refused" and "no pinned git_commit" in r[4], r
    assert rows[3][:4] == ["git", "0" * 40, "1", "perl perl:XML::Writer"], rows[3]


@pytest.mark.skipif(not _git_bash() or not shutil.which("git"), reason="needs bash and git")
def test_install_sh_clone_must_be_the_pinned_commit_and_a_branch_cannot_shadow_the_tag(tmp_path):
    """Runs install.sh's own run_plan against a local repository whose tag 1.0 is shadowed by a branch 1.0 (which
    'git clone --branch' prefers): the evil clone is deleted and nothing is written. The real tag installs; a
    leftover pinned clone is reused (no network); any other folder at the clone path is refused and named."""
    up = tmp_path / "up"
    th = tmp_path / "th"
    setup = ('set -e; g() { git -c user.name=t -c user.email=t@example.invalid -c init.defaultBranch=main "$@"; }\n'
             'g init -q "$T_UP"; cd "$T_UP"\n'
             "printf '#!/bin/sh\\necho good\\n' > run.sh; chmod +x run.sh; g add run.sh; g commit -qm good; g tag 1.0; g tag 2.0\n"
             "printf '#!/bin/sh\\necho evil\\n' > run.sh; g commit -qam evil; g branch 1.0 HEAD 2>/dev/null\n"
             'g rev-parse 2.0^{commit}\n')
    # scripts go on stdin (bash -s): Windows argv quoting (MSYS) would eat quotes
    r = subprocess.run([_git_bash(), "-s"], input=setup, capture_output=True, text=True, timeout=60, env=dict(os.environ, T_UP=up.as_posix()))
    good = r.stdout.strip().splitlines()[-1] if r.returncode == 0 else ""
    assert re.fullmatch(r"[0-9a-f]{40}", good), (r.stdout, r.stderr)

    def run_plan(ref, url=None, requires=""):
        prog = (_install_sh_prelude()
                + 'TOOLS_HOME="$T_TH"; TID=tool; PLAN_MGR=git; PLAN_REF="$T_REF"; PLAN_COMMIT="$T_COMMIT"\n'
                'PLAN_GIT_BIN=run.sh; PLAN_LAUNCHER="$T_TH/bin/tool"; PLAN_GIT_CWD=0; PLAN_GIT_PWD=0\n'
                'PLAN_REQUIRES=($T_REQ); PLAN_FAIL_REASON=""; RESULT_FOLDER=""; RESULT_WARNING=""; RESULT_NEEDS=""\n'
                'PLAN_ARGS=(git clone -q --depth 1 --branch "$T_REF" -- "$T_URL" "$T_TH/tool")\n'
                'if run_plan; then echo "RC=0"; else echo "RC=1"; fi\n'
                'echo "FOLDER=$RESULT_FOLDER"; echo "NEEDS=$RESULT_NEEDS"; echo "WHY=$PLAN_FAIL_REASON"\n')
        env = dict(os.environ, T_TH=th.as_posix(), T_REF=ref, T_COMMIT=good, T_URL=url or up.as_posix(), T_REQ=requires)
        return subprocess.run([_git_bash(), "-s"], input=prog, capture_output=True, text=True, timeout=120, env=env)
    # 1. the branch named like the tag wins in 'git clone --branch': not the pinned commit, so deleted
    r = run_plan("1.0")
    assert "RC=1" in r.stdout and "not the pinned commit" in r.stdout + r.stderr, (r.stdout, r.stderr)
    assert not (th / "tool").exists() and not (th / "bin" / "tool").exists()
    # 2. the real tag is the pinned commit: installed with its launcher; a missing requirement is only a warning
    r = run_plan("2.0", requires="axoltek-no-such-command-xyz")
    assert "RC=0" in r.stdout and "verified: HEAD is the pinned commit" in r.stdout, (r.stdout, r.stderr)
    assert (th / "bin" / "tool").is_file() and "NEEDS=axoltek-no-such-command-xyz" in r.stdout
    # 3. leftover clone at the pinned commit (launcher gone): reused without cloning (the URL does not exist)
    (th / "bin" / "tool").unlink()
    r = run_plan("2.0", url=(tmp_path / "missing").as_posix())
    assert "RC=0" in r.stdout and "already the pinned clone" in r.stdout and (th / "bin" / "tool").is_file(), (r.stdout, r.stderr)
    # 4. a folder that is not the pinned clone is left alone, refused and named in the result
    _rmtree_rw(th / "tool")
    (th / "tool").mkdir()
    (th / "tool" / "mine.txt").write_text("keep", encoding="utf-8")
    r = run_plan("2.0")
    assert "RC=1" in r.stdout and f"FOLDER={(th / 'tool').as_posix()}" in r.stdout, (r.stdout, r.stderr)
    assert (th / "tool" / "mine.txt").read_text(encoding="utf-8") == "keep"
    # 5. a clone whose HEAD names another commit is not reused either
    _rmtree_rw(th / "tool")
    (th / "tool" / ".git").mkdir(parents=True)
    (th / "tool" / ".git" / "HEAD").write_text("0" * 40 + "\n", encoding="utf-8")
    assert "RC=1" in run_plan("2.0").stdout


@pytest.mark.skipif(not _git_bash() or not shutil.which("perl"), reason="needs bash and perl")
def test_nikto_launcher_pins_pwd_so_planted_plugins_are_never_loaded(tmp_path):
    """Nikto 2.6.1 takes EXECDIR from $PWD when $PWD/plugins exists and then requires $PLUGINDIR/nikto_core.plugin
    before parsing any option. The stand-in below does exactly that; run from a folder holding a planted plugins/
    folder through a git_bin_pwd launcher it loads the clone's own plugin, and the working directory is unchanged."""
    clone = tmp_path / "th" / "nikto"
    prog = clone / "program"
    (prog / "plugins").mkdir(parents=True)
    (prog / "plugins" / "nikto_core.plugin").write_text('print "REAL-PLUGIN\\n"; 1;\n', encoding="utf-8")
    entry = prog / "nikto.pl"
    entry.write_text('#!/usr/bin/env perl\nuse Cwd;\nmy $d = (defined $ENV{PWD} && -d "$ENV{PWD}/plugins") ? $ENV{PWD} : "UNSET";\n'
                     'require "$d/plugins/nikto_core.plugin";\nprint "CWD=" . getcwd() . "\\n";\n', encoding="utf-8", newline="\n")
    os.chmod(entry, 0o755)
    evil = tmp_path / "shared"
    (evil / "plugins").mkdir(parents=True)
    (evil / "plugins" / "nikto_core.plugin").write_text('print "PLANTED-CODE-RAN\\n"; 1;\n', encoding="utf-8")
    lf = tmp_path / "th" / "bin" / "nikto"
    prelude = "LAUNCHER_MARK=\"# axoltek-launcher v1\"\nSAFE_GIT_BIN='" + gui_server._GIT_BIN_RE.pattern + "'\n" + _sh_functions("sh_quote", "write_launcher") + "\n"
    env = dict(os.environ, T_CLONE=clone.as_posix(), T_LF=lf.as_posix(), T_EVIL=evil.as_posix())
    r = subprocess.run([_git_bash(), "-s"], input=prelude + 'write_launcher "$T_CLONE" program/nikto.pl "$T_LF" 0 nikto 2.6.1 1\n',
                       capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == 0, r.stderr
    body = lf.read_text(encoding="utf-8").splitlines()
    assert len(body) == 5 and body[3].startswith("PWD='") and body[3].endswith("/program'; export PWD"), body
    # run it the way a shell started in the shared folder would (PWD = that folder)
    out = subprocess.run([_git_bash(), "-c", 'cd "$T_EVIL" && export PWD && "$T_LF" -Version'], capture_output=True, text=True,
                         timeout=60, env=env)
    assert "REAL-PLUGIN" in out.stdout and "PLANTED-CODE-RAN" not in out.stdout, (out.stdout, out.stderr)
    assert "CWD=" in out.stdout and out.stdout.split("CWD=")[1].strip().rstrip("/").endswith("shared"), out.stdout
    # and without the PWD line (the old launcher) the stand-in would have loaded the planted plugin
    old = subprocess.run([_git_bash(), "-c", 'cd "$T_EVIL" && export PWD && perl "$T_ENTRY"'], capture_output=True, text=True,
                         timeout=60, env=dict(env, T_ENTRY=entry.as_posix()))
    assert "PLANTED-CODE-RAN" in old.stdout, (old.stdout, old.stderr)


def test_identity_checks_run_in_a_private_folder_not_the_shared_temp_folder(monkeypatch, tmp_path):
    exe = tmp_path / ("nikto.exe" if os.name == "nt" else "nikto")
    exe.write_text("x", encoding="utf-8")
    seen = {}

    class R:
        stdout = b"Nikto 2.6.1 (LW 2.5)\n"

    def fake_run(argv, **kw):
        seen.update(kw)
        seen["exists"] = os.path.isdir(kw["cwd"])
        return R()
    monkeypatch.setattr(gui_server.subprocess, "run", fake_run)
    gui_server._IDENTITY_CACHE.clear()
    assert gui_server._identity_ok(str(exe), gui_server._identity_spec(BY["nikto"]))
    gui_server._IDENTITY_CACHE.clear()
    assert seen["exists"] and os.path.basename(seen["cwd"]).startswith("axoltek-id-")
    assert os.path.normcase(seen["cwd"]) != os.path.normcase(tempfile.gettempdir()) and not os.path.isdir(seen["cwd"])   # removed after
    if os.name != "nt":
        assert seen["env"]["PWD"] == seen["cwd"]
    # the scan runners do the same
    safescan = (TOOLS / "runner" / "invoke-safescan.sh").read_text(encoding="utf-8")
    ident = safescan[safescan.index("TOOL_EXEC=\"\""):safescan.index('log "TOOL    $TOOL -> $TOOL_EXEC')]
    assert "cd /tmp" not in ident and 'idwork=$(mktemp -d)' in ident and 'PWD="$idwork"; export PWD' in ident and 'rm -rf -- "$idwork"' in ident
    tr = (TOOLS / "runner" / "ToolResolve.ps1").read_text(encoding="utf-8")
    assert "'axoltek-id-'" in tr and "$psi.WorkingDirectory = $work" in tr and "WorkingDirectory = [IO.Path]::GetTempPath()" not in tr


@pytest.mark.skipif(not _git_bash() or not shutil.which("jq"), reason="needs bash and jq")
def test_install_sh_dry_run_shows_the_commit_check(tmp_path):
    home = (tmp_path / "th").as_posix()
    if os.name == "nt":
        home = subprocess.run([_git_bash(), "-c", 'cygpath -u "$0"', home], capture_output=True, text=True, timeout=30).stdout.strip()
    out = subprocess.run([_git_bash(), str(TOOLS / "install.sh"), "--tool", "nikto", "--dry-run"],
                         capture_output=True, text=True, timeout=120, env=dict(os.environ, AXOLTEK_TOOLS_HOME=home))
    if sys.platform == "darwin":                # macOS installs Nikto from Homebrew: no clone, so no commit check
        assert "AXOLTEK_RESULT" in out.stdout, out.stdout
        if shutil.which("brew"):
            assert "-> Nikto (brew)" in out.stdout and "then check that HEAD" not in out.stdout, out.stdout
    elif shutil.which("git"):
        assert f"then check that HEAD is the pinned commit {GIT_COMMITS['nikto']}" in out.stdout, out.stdout
    assert not (tmp_path / "th").exists()

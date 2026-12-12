# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Cross-platform product fixes found by the first Windows / Linux / macOS CI run.

* A1: owner-only folders are 0700 on POSIX (0600 made the key-ceremony folder unusable, even for its owner).
* A2: on Windows the private key gets a protected DACL with exactly one ACE (the current user); a failed
  restriction is an error, never ignored.
* A3: a Windows share or drive path is never mistaken for a folder inside this repository on macOS / Linux, and a
  decoy the deception register refuses is reported as a refusal, not as a file error.
* A4: evidence paths written on Windows ("assets\\file.json") verify on every OS; new manifest lines use "/".
* A5: install.sh puts no '--' after the chmod mode (BSD chmod reads it as a file name), reads the line with 'sed -e', and drops CRLF from a native jq.exe.
* A6: a pasted Windows path ('C:/Windows') is refused as an engagement folder on every OS.
* A7: the GUI state folder survives logout on Linux (XDG_STATE_HOME, never XDG_RUNTIME_DIR), and the GUI and the
  swarm core agree on it.

Temp folders and synthetic data only.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent


# ------------------------------------------------------------------------------------------------- A1 / A2 ---
def _keypair():
    from axoltek.trust.keys import generate_keypair
    return generate_keypair()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_restrict_to_owner_keeps_a_folder_usable_on_posix(tmp_path):
    from axoltek.trust.keys import restrict_to_owner
    d = tmp_path / "private-folder"
    d.mkdir(mode=0o755)
    f = tmp_path / "private-file"
    f.write_bytes(b"x")
    os.chmod(f, 0o644)
    assert restrict_to_owner(d) is True
    assert restrict_to_owner(f) is True
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    # the owner can still enter the folder, create a file in it and list it
    (d / "child").write_bytes(b"y")
    assert [p.name for p in d.iterdir()] == ["child"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_key_ceremony_works_with_the_real_owner_only_step_on_posix(tmp_path, monkeypatch):
    from axoltek.swarm.fixtures_respond import DEMO_OWNER, FIXTURE_CATALOGUE
    from axoltek.trust import ceremony
    monkeypatch.setattr(ceremony, "RESTRICT", None)       # conftest stubs it out; this test needs the real one
    cat = tmp_path / "catalogue" / "remediation-commands.json"
    cat.parent.mkdir()
    shutil.copyfile(FIXTURE_CATALOGUE, cat)
    root = tmp_path / "catalogue-trust"
    pw = "synthetic-pass-" + "x" * 8
    sha = ceremony.review_list(catalogue_path=cat)["catalogue_sha256"]
    res = ceremony.perform(root, owner_name=DEMO_OWNER, passphrase=pw, passphrase_again=pw, reviewed_sha256=sha,
                           confirm=True, catalogue_path=cat)
    assert res.get("ok") is True, res
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert stat.S_IMODE((root / ceremony.KEY_NAME).stat().st_mode) == 0o600
    assert ceremony.status(root, catalogue_path=cat)["state"] == "active"


def _windows_dacl(path):
    """(protected, [(ace_type, ace_flags, mask, sid_string)]) for ``path``, read with the Win32 API."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi32.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
                                               ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
                                               ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
                                                      ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    pdacl, psd = ctypes.c_void_p(), ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(str(path), 1, 0x4, None, None, ctypes.byref(pdacl), None, ctypes.byref(psd))
    assert rc == 0, rc
    try:
        ctrl, rev = wintypes.WORD(), wintypes.DWORD()
        assert advapi32.GetSecurityDescriptorControl(psd, ctypes.byref(ctrl), ctypes.byref(rev))
        protected = bool(ctrl.value & 0x1000)                       # SE_DACL_PROTECTED
        assert pdacl.value, "a NULL DACL grants everyone access"
        ace_count = ctypes.c_ushort.from_address(pdacl.value + 4).value   # ACL = {BYTE, BYTE, WORD, WORD AceCount}
        aces = []
        for i in range(ace_count):
            pace = ctypes.c_void_p()
            assert advapi32.GetAce(pdacl, i, ctypes.byref(pace))
            a_type = ctypes.c_ubyte.from_address(pace.value).value
            a_flags = ctypes.c_ubyte.from_address(pace.value + 1).value
            mask = ctypes.c_uint32.from_address(pace.value + 4).value
            out = ctypes.c_void_p()
            assert advapi32.ConvertSidToStringSidW(ctypes.c_void_p(pace.value + 8), ctypes.byref(out))
            sid = ctypes.wstring_at(out.value)
            kernel32.LocalFree(out)
            aces.append((a_type, a_flags, mask, sid))
        return protected, aces
    finally:
        kernel32.LocalFree(psd)


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL")
def test_private_key_dacl_has_exactly_one_ace_for_the_current_user_on_windows(tmp_path):
    from axoltek.trust import keys
    sid = keys._windows_current_user_sid()
    assert sid and sid.startswith("S-1-")
    priv, pub = _keypair()
    pk, pubf = tmp_path / "operator-private", tmp_path / "operator-public"
    keys.save_keypair(priv, pub, pk, pubf, passphrase="synthetic-passphrase-1")
    protected, aces = _windows_dacl(pk)
    assert protected, "inherited entries must not apply to the private key"
    assert len(aces) == 1, aces
    a_type, a_flags, mask, ace_sid = aces[0]
    assert a_type == 0                       # ACCESS_ALLOWED_ACE_TYPE
    assert a_flags & 0x10 == 0               # not INHERITED_ACE
    assert mask == 0x1F01FF                  # FILE_ALL_ACCESS
    assert ace_sid == sid
    assert not list(tmp_path.glob(".*.tmp"))


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL")
def test_owner_only_folder_is_inherited_by_new_files_on_windows(tmp_path):
    from axoltek.trust import keys
    d = tmp_path / "private-folder"
    d.mkdir()
    assert keys.restrict_to_owner(d) is True
    protected, aces = _windows_dacl(d)
    assert protected and len(aces) == 1 and aces[0][3] == keys._windows_current_user_sid()
    assert aces[0][1] & 0x3 == 0x3           # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    (d / "child").write_bytes(b"x")
    _p, child_aces = _windows_dacl(d / "child")
    assert [a[3] for a in child_aces] == [keys._windows_current_user_sid()]


def test_save_keypair_refuses_when_owner_only_cannot_be_applied(tmp_path, monkeypatch):
    from axoltek.trust import keys
    monkeypatch.setattr(keys, "restrict_to_owner", lambda p: False)
    priv, pub = _keypair()
    pk, pubf = tmp_path / "operator-private", tmp_path / "operator-public"
    with pytest.raises(PermissionError):
        keys.save_keypair(priv, pub, pk, pubf)
    assert not pk.exists() and not pubf.exists()
    assert not [p for p in tmp_path.iterdir()], "no key bytes may be left behind"


def test_save_keypair_refuses_when_the_final_restriction_fails(tmp_path, monkeypatch):
    from axoltek.trust import keys
    calls = []

    def flaky(p):
        calls.append(str(p))
        return len(calls) == 1                # the temp file is restricted, the final file is not

    monkeypatch.setattr(keys, "restrict_to_owner", flaky)
    priv, pub = _keypair()
    pk = tmp_path / "operator-private"
    with pytest.raises(PermissionError):
        keys.save_keypair(priv, pub, pk, tmp_path / "operator-public")
    assert not pk.exists()


def test_restrict_to_owner_reports_a_missing_path(tmp_path):
    from axoltek.trust.keys import restrict_to_owner
    assert restrict_to_owner(tmp_path / "does-not-exist") is False


# ------------------------------------------------------------------------------------------------------ A3 ---
@pytest.mark.parametrize("loc", [
    "\\\\fs01.corp.example.internal\\it$\\creds.txt",
    "\\\\fs01.corp.example.internal\\it$",
    "C:\\Shares\\Finance\\salary-review-0000.xlsx",
    "D:/Shares/Finance/budget.xlsx",
])
def test_windows_share_and_drive_paths_are_not_read_as_repo_folders_on_posix(loc, monkeypatch):
    from axoltek.deception import tokens
    # Behave as macOS / Linux would, on every OS: os.name is the only thing the check reads from os.
    monkeypatch.setattr(tokens, "os", types.SimpleNamespace(name="posix"))
    monkeypatch.chdir(REPO)                    # a relative reading would land inside the repository
    assert tokens.refuse_public_location(loc) is None


def test_public_and_repo_locations_are_still_refused():
    from axoltek.deception import tokens
    assert tokens.refuse_public_location("https://github.com/example/repo") is not None
    assert tokens.refuse_public_location("\\\\fs01\\share\\github.com\\x") is not None   # public host named
    assert tokens.refuse_public_location(str(REPO / "docs" / "decoy.txt")) is not None   # inside this repository


def test_a_refused_decoy_is_reported_as_a_refusal(tmp_path, monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_wave1_core_conductor import make_eng
    from datetime import datetime, timezone
    from axoltek.deception import register
    from axoltek.swarm import decoy_keeper
    from axoltek.swarm.fixtures_respond import DEMO_OWNER, DEMO_SECOND
    now = datetime(2099, 1, 10, 12, 0, 0, tzinfo=timezone.utc)
    e = make_eng(tmp_path)
    pid = decoy_keeper.propose(e, run_id="r1", now=now)["items"][0]["proposal_id"]

    def refuse(*_a, **_k):
        raise register.DeceptionError("location mentions public host 'github.com'; refused")

    monkeypatch.setattr(register, "plan_token", refuse)
    rel = decoy_keeper.release(e, pid, names=[DEMO_OWNER, DEMO_SECOND], now=now)
    assert rel["ok"] is False and rel["error"] == "refused"
    assert "github.com" in rel["reason"]

    def broken(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(register, "plan_token", broken)
    assert decoy_keeper.release(e, pid, names=[DEMO_OWNER, DEMO_SECOND], now=now)["error"] == "io_error"


# ------------------------------------------------------------------------------------------------------ A4 ---
def _manifest(eng, lines):
    (eng / "evidence").mkdir(parents=True, exist_ok=True)
    (eng / "evidence" / "evidence-manifest.jsonl").write_text(
        "".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")


def test_windows_evidence_paths_verify_on_every_os(tmp_path):
    from axoltek.report.auditor_pack import reverify_evidence_manifest
    eng = tmp_path / "eng"
    (eng / "assets").mkdir(parents=True)
    data = b'{"synthetic": "fixture"}\n'
    (eng / "assets" / "host-vuln-status.json").write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    _manifest(eng, [
        {"rel_path": "assets\\host-vuln-status.json", "sha256": sha},
        {"rel_path": "assets\\..\\..\\secret.txt", "sha256": "a" * 64},
        {"rel_path": "\\\\server\\share\\x.json", "sha256": "b" * 64},
        {"rel_path": "C:\\Windows\\win.ini", "sha256": "c" * 64},
        {"rel_path": "\\etc\\passwd", "sha256": "d" * 64},
    ])
    ok, recs = reverify_evidence_manifest(eng)
    by = {r["path"]: r for r in recs}
    assert by["assets\\host-vuln-status.json"]["status"] == "VERIFIED"     # the record keeps the original string
    for bad in ("assets\\..\\..\\secret.txt", "\\\\server\\share\\x.json", "C:\\Windows\\win.ini", "\\etc\\passwd"):
        assert by[bad]["status"] == "REJECTED", by[bad]
    assert ok is False


def test_new_manifest_lines_use_forward_slashes(tmp_path):
    from axoltek.guard.evidence import append_evidence_manifest
    from axoltek.report.auditor_pack import reverify_evidence_manifest
    eng = tmp_path / "eng"
    (eng / "runs").mkdir(parents=True)
    data = b"synthetic output\n"
    (eng / "runs" / "out.txt").write_bytes(data)
    append_evidence_manifest(eng, "runs\\out.txt", hashlib.sha256(data).hexdigest(), kind="ai_script")
    line = json.loads((eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert line["rel_path"] == "runs/out.txt"
    ok, recs = reverify_evidence_manifest(eng)
    assert ok and recs[0]["status"] == "VERIFIED"


# ------------------------------------------------------------------------------------------------------ A5 ---
INSTALL_SH = TOOLS / "install.sh"


def test_install_sh_uses_no_option_end_marker_macos_rejects():
    src = INSTALL_SH.read_text(encoding="utf-8")
    assert not re.search(r"\bchmod\s+[0-7]+\s+--", src), "BSD/macOS chmod reads a '--' after the mode as a file name"
    assert not re.search(r"\bsed\s+-n\s+[^-\s]\S*\s+--", src), "BSD sed reads '--' after the script as a file name"
    assert "sed -n -e 2p --" in src


def _bash():
    if os.name == "nt":
        git = shutil.which("git")
        if git:
            for cand in (Path(git).parent.parent / "bin" / "bash.exe", Path(git).parent / "bash.exe"):
                if cand.is_file():
                    return str(cand)
        return None
    return shutil.which("bash")


@pytest.mark.skipif(not _bash(), reason="needs bash")
def test_install_sh_manager_order_drops_crlf_from_jq():
    src = INSTALL_SH.read_text(encoding="utf-8")
    m = re.search(r"^manager_order\(\) \{\n.*?^\}\n", src, re.S | re.M)
    assert m, "manager_order not found"
    assert 'q="${q%$\'\\r\'}"' in src, "the git_requires loop must drop a trailing CR too"
    script = ("PRIORITY=(apt brew git)\nPRIORITY_JSON='[]'\n"
              "jq() { printf 'git\\r\\napt\\r\\ngit\\r\\n'; }\n" + m.group(0) + "manager_order '{}'\n")
    r = subprocess.run([_bash(), "-c", script], capture_output=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.replace(b"\r\n", b"\n").split(b"\n")[:-1] == [b"git", b"apt", b"brew"], r.stdout
    assert b"\r" not in r.stdout.replace(b"\r\n", b"\n")


# ------------------------------------------------------------------------------------------------------ A6 ---
@pytest.mark.parametrize("raw", ["C:/Windows", "C:\\Windows", "c:relative", "D:", "Z:/x/y"])
def test_pasted_windows_paths_are_never_engagement_folders(raw):
    import gui_server
    with pytest.raises(ValueError):
        gui_server.resolve_eng_dir(raw)


def test_a_plain_relative_engagement_folder_is_still_accepted():
    import gui_server
    p = gui_server.resolve_eng_dir("engagement")
    assert os.path.normcase(p) == os.path.normcase(os.path.realpath(str(REPO / "engagement")))


# ------------------------------------------------------------------------------------------------------ A7 ---
@pytest.fixture
def state_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "Local"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    return home


def test_gui_and_swarm_core_agree_on_the_state_folder(state_env):
    import gui_server
    from axoltek.swarm.ai_config import gui_state_dir
    d = gui_server.user_state_dir()
    assert os.path.normcase(d) == os.path.normcase(str(gui_state_dir()))
    assert Path(d).is_dir() and str(Path(d)).startswith(str(state_env))


@pytest.mark.skipif(os.name == "nt" or sys.platform == "darwin", reason="Linux / other POSIX layout")
def test_linux_state_folder_survives_logout(state_env, tmp_path, monkeypatch):
    import gui_server
    from axoltek.swarm.ai_config import gui_state_dir
    d = gui_server.user_state_dir()
    assert d == str(state_env / ".local" / "state" / "axoltek-gui")
    assert not d.startswith(str(tmp_path / "run"))
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    # a relative XDG_STATE_HOME is ignored (XDG base directory spec), never resolved against the current folder
    monkeypatch.setenv("XDG_STATE_HOME", "relative/state")
    assert str(gui_state_dir()) == str(state_env / ".local" / "state" / "axoltek-gui")


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS layout")
def test_macos_state_folder_is_application_support(state_env):
    import gui_server
    assert gui_server.user_state_dir() == str(state_env / "Library" / "Application Support" / "axoltek-gui")


@pytest.mark.skipif(os.name != "nt", reason="Windows layout")
def test_windows_state_folder_is_unchanged(state_env):
    import gui_server
    assert os.path.normcase(gui_server.user_state_dir()) == os.path.normcase(str(state_env / "Local" / "axoltek-gui"))


@pytest.mark.skipif(os.name == "nt", reason="POSIX upgrade path")
def test_state_from_an_earlier_version_is_moved_once(state_env):
    import gui_server
    old = state_env / ".cache" / "axoltek-gui"
    old.mkdir(parents=True)
    (old / "settings.json").write_text('{"synthetic": true}', encoding="utf-8")
    d = Path(gui_server.user_state_dir())
    assert (d / "settings.json").read_text(encoding="utf-8") == '{"synthetic": true}'
    assert not old.exists()
    # once the new folder exists, an older folder is left alone
    old.mkdir(parents=True)
    (old / "settings.json").write_text("{}", encoding="utf-8")
    gui_server.user_state_dir()
    assert (d / "settings.json").read_text(encoding="utf-8") == '{"synthetic": true}'

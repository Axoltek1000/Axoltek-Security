# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Control-file protection tests (AI-3 / requirement row 15, govern lane).

Agent / AI code paths must not create, edit, rename, delete, truncate, chmod or
link scope.json, approvals.json or STOP. Uses only tmp_path; no ACLs are changed
on the real system (the ACL runner is injected).
"""
from __future__ import annotations

import os
import shutil
import threading
from pathlib import Path

import pytest

from axoltek.trust.sandbox import (
    AGENT_PROTECTED_FILENAMES,
    CONTROL_FILENAMES,
    ControlFileWriteDenied,
    agent_write_guard,
    agent_write_guard_active,
    apply_control_file_acl,
    audit_control_file_protection,
    guard_agent_write,
    is_protected_control_path,
    plan_control_file_acl,
    protect_control_files,
    safe_agent_write_text,
    unprotect_control_file,
)


@pytest.fixture
def eng(tmp_path: Path) -> Path:
    (tmp_path / "scope.json").write_text("{}", encoding="utf-8")
    (tmp_path / "approvals.json").write_text("{}", encoding="utf-8")
    (tmp_path / "findings").mkdir()
    return tmp_path


def test_protected_names_cover_requirement_row_15():
    for name in ("scope.json", "approvals.json", "STOP"):
        assert name in AGENT_PROTECTED_FILENAMES
    for name in CONTROL_FILENAMES:
        assert name in AGENT_PROTECTED_FILENAMES


@pytest.mark.parametrize("name", [
    "scope.json", "SCOPE.JSON", "Approvals.Json", "STOP", "stop", "scope.json.sig",
    "scope.json.", "scope.json ", "scope.json:evil", "scope.json::$DATA", "operator.pub", "retention.json",
])
def test_path_matching_variants(eng, name):
    assert is_protected_control_path(eng / name)
    assert is_protected_control_path(str(eng / name))


@pytest.mark.parametrize("name", ["findings/f.md", "report.json", "scope.json.bak", "notes-STOP.txt", "stopwatch"])
def test_unprotected_paths(eng, name):
    assert not is_protected_control_path(eng / name)


def test_fd_and_bytes_paths(eng):
    assert is_protected_control_path(os.fsencode(str(eng / "scope.json")))
    assert not is_protected_control_path(3)


def test_symlink_to_control_file_is_protected(eng):
    link = eng / "innocent.txt"
    try:
        os.symlink(eng / "scope.json", link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this host")
    assert is_protected_control_path(link)


def test_hardlink_alias_is_protected_with_engagement_dir(eng):
    alias = eng / "findings" / "alias.json"
    try:
        os.link(eng / "approvals.json", alias)
    except (OSError, NotImplementedError):
        pytest.skip("hard links not permitted on this host")
    assert is_protected_control_path(alias, engagement_dir=eng)


def test_guard_agent_write_and_safe_write(eng):
    with pytest.raises(ControlFileWriteDenied):
        guard_agent_write(eng / "approvals.json")
    with pytest.raises(ControlFileWriteDenied):
        safe_agent_write_text(eng / "STOP", "")
    assert not (eng / "STOP").exists()
    out = safe_agent_write_text(eng / "findings" / "ai-note.md", "hello", engagement_dir=eng)
    assert out.read_text(encoding="utf-8") == "hello"
    assert isinstance(ControlFileWriteDenied("x"), PermissionError)


def _attempts(eng: Path):
    return {
        "write_text": lambda: (eng / "scope.json").write_text("{\"tier\":3}"),
        "open_append": lambda: open(eng / "approvals.json", "a").close(),
        "open_r_plus": lambda: open(eng / "approvals.json", "r+").close(),
        "os_open_trunc": lambda: os.close(os.open(eng / "scope.json", os.O_WRONLY | os.O_TRUNC)),
        "create_stop": lambda: (eng / "STOP").write_text(""),
        "touch_stop": lambda: (eng / "STOP").touch(),
        "remove": lambda: os.remove(eng / "scope.json"),
        "unlink": lambda: (eng / "approvals.json").unlink(),
        "rename_away": lambda: os.rename(eng / "scope.json", eng / "old.json"),
        "replace_onto": lambda: os.replace(eng / "findings", eng / "scope.json"),
        "chmod": lambda: os.chmod(eng / "scope.json", 0o666),
        "copy_onto": lambda: shutil.copyfile(eng / "approvals.json", eng / "scope.json.sig"),
        "case_variant": lambda: open(eng / "SCOPE.json", "w").close(),
        "rmtree_engagement": lambda: shutil.rmtree(eng),
    }


@pytest.mark.parametrize("attempt", list(_attempts(Path("."))))
def test_audit_hook_blocks_writes_inside_guard(eng, attempt):
    fn = _attempts(eng)[attempt]
    before = (eng / "scope.json").read_text(encoding="utf-8")
    with agent_write_guard(eng, actor="test-agent") as g:
        with pytest.raises(PermissionError):
            fn()
    assert g["violations"], "violation must be recorded"
    assert (eng / "scope.json").read_text(encoding="utf-8") == before
    assert not (eng / "STOP").exists()


def test_reads_and_other_writes_allowed_inside_guard(eng):
    with agent_write_guard(eng) as g:
        assert agent_write_guard_active()
        assert (eng / "scope.json").read_text(encoding="utf-8") == "{}"
        (eng / "findings" / "x.md").write_text("ok", encoding="utf-8")
        shutil.copyfile(eng / "scope.json", eng / "findings" / "scope-copy.json")
        os.remove(eng / "findings" / "x.md")
    assert g["violations"] == []
    assert not agent_write_guard_active()


def test_operator_writes_allowed_outside_guard(eng):
    with agent_write_guard(eng):
        pass
    (eng / "STOP").write_text("", encoding="utf-8")
    (eng / "approvals.json").write_text("{\"approvals\": []}", encoding="utf-8")
    assert (eng / "STOP").exists()


def test_guard_is_thread_scoped(eng):
    errors = []
    started = threading.Event()
    release = threading.Event()

    def operator_thread():
        started.wait(5)
        try:
            (eng / "approvals.json").write_text("{\"operator\": true}", encoding="utf-8")
        except Exception as exc:  # pragma: no cover
            errors.append(exc)
        release.set()

    t = threading.Thread(target=operator_thread)
    t.start()
    with agent_write_guard(eng):
        started.set()
        release.wait(5)
    t.join(5)
    assert errors == []
    assert "operator" in (eng / "approvals.json").read_text(encoding="utf-8")


def test_deny_subprocess_option(eng):
    import subprocess
    import sys
    with agent_write_guard(eng, deny_subprocess=True) as g:
        with pytest.raises(PermissionError):
            subprocess.run([sys.executable, "-c", "pass"], check=False)
    assert g["violations"][0]["event"] == "subprocess.Popen"


def test_nested_guard_restores_state(eng):
    with agent_write_guard(eng, actor="outer"):
        with agent_write_guard(eng, actor="inner"):
            assert agent_write_guard_active()
        assert agent_write_guard_active()
    assert not agent_write_guard_active()


def test_plan_acl_windows_with_principal(eng):
    plan = plan_control_file_acl(eng, agent_principal="axoltek-agent", system="Windows")
    cmds = plan["commands"]
    assert ["attrib", "+R", str(eng / "scope.json")] in cmds
    assert any(c[0] == "icacls" and c[2] == "/deny" and c[3].startswith("axoltek-agent:") for c in cmds)
    assert plan["notes"] == []


def test_plan_acl_windows_without_principal_warns(eng):
    plan = plan_control_file_acl(eng, system="Windows")
    assert all(c[0] == "attrib" for c in plan["commands"])
    assert plan["notes"]


def test_plan_acl_posix(eng):
    plan = plan_control_file_acl(eng, system="Linux", use_immutable=True)
    assert ["chmod", "0444", str(eng / "approvals.json")] in plan["commands"]
    assert ["chattr", "+i", str(eng / "scope.json")] in plan["commands"]


def test_apply_acl_is_dry_run_by_default(eng):
    called = []
    plan = apply_control_file_acl(eng, runner=lambda *a, **k: called.append(a))
    assert plan["dry_run"] is True and called == []
    assert os.access(eng / "scope.json", os.W_OK)


def test_apply_acl_uses_injected_runner(eng):
    class P:
        returncode = 0
    called = []
    plan = apply_control_file_acl(eng, agent_principal="S-1-5-21-0-0-0-1001", dry_run=False,
                                  runner=lambda cmd, **k: (called.append(cmd), P())[1])
    assert plan["dry_run"] is False
    assert not os.access(eng / "scope.json", os.W_OK)  # read-only bit applied
    import platform
    if platform.system() == "Windows":
        assert any(c[0] == "icacls" for c in called)
    for f in ("scope.json", "approvals.json"):
        unprotect_control_file(eng / f)


def test_apply_acl_refused_inside_agent_guard(eng):
    with agent_write_guard(eng):
        with pytest.raises(ControlFileWriteDenied):
            apply_control_file_acl(eng, dry_run=True)


def test_audit_control_file_protection(eng):
    report = audit_control_file_protection(eng)
    assert report["compliant"] is False
    assert set(report["writable_control_files"]) == {"scope.json", "approvals.json"}
    protect_control_files(eng)
    try:
        report2 = audit_control_file_protection(eng)
        assert report2["compliant"] is True
    finally:
        for f in ("scope.json", "approvals.json"):
            unprotect_control_file(eng / f)

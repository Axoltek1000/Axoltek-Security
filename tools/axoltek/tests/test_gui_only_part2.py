# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""GUI-only operation, part 2: copyable WinRM commands made by the app (axoltek.safety.winrm_prep and
/api/prep/winrm), the "Approvals waiting" decision needing a typed name, the "Compare two runs" errors, and
restoring a saved copy of the scope (approval cleared, refused while running or signed).

Synthetic data only (RFC 5737 / RFC 1918 addresses, example names). Nothing is run on any computer.
"""
import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest

import gui_server as gs
from axoltek.safety import winrm_prep

from test_gui_scope_editors import WHO, get, good_scope, make_eng, post, read_scope   # shared GUI harness

REPO = Path(__file__).resolve().parents[3]
LANGS = ["en", "de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]


@pytest.fixture(autouse=True)
def _idle():
    keep = dict(gs.RUN_STATE)
    gs.RUN_STATE.update(status="IDLE", thread=None, process=None)
    yield
    gs.RUN_STATE.clear()
    gs.RUN_STATE.update(keep)


# ------------------------------------------------------------------------------------------------ WinRM commands
def _workgroup_code(lang):
    text = (REPO / "docs" / "user" / lang / "credentialed-collection.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    sec = text.split("<!-- section: step2-workgroup -->", 1)[1].split("<!-- section:", 1)[0]
    return "\n".join(re.findall(r"```powershell\n(.*?)```", sec, re.S))


@pytest.mark.parametrize("lang", LANGS)
def test_sample_commands_are_exactly_the_user_guide_commands(lang):
    code = _workgroup_code(lang)
    for block, text in winrm_prep.sample().items():
        assert text.strip() in code, (lang, block)


def test_render_fills_in_only_the_typed_values():
    out = winrm_prep.render("192.168.1.20", "192.168.1.5", "pc-office", "")
    assert out["values"] == {"target": "192.168.1.20", "scanner": "192.168.1.5", "name": "PC-OFFICE", "thumbprint": ""}
    assert out["thumbprintMissing"] is True
    joined = "\n".join(out[b] for b in winrm_prep.BLOCKS)
    for sample in (winrm_prep.SAMPLE_TARGET, winrm_prep.SAMPLE_SCANNER, winrm_prep.SAMPLE_NAME):
        assert sample not in joined
    assert "192.168.1.20" in out["setupTarget"] and "PC-OFFICE" in out["setupTarget"]
    assert "Root\\THUMBPRINT" in out["cleanupLocal"]
    # Same text as the guide apart from the values.
    back = joined.replace("192.168.1.20", winrm_prep.SAMPLE_TARGET).replace("192.168.1.5", winrm_prep.SAMPLE_SCANNER) \
                 .replace("PC-OFFICE", winrm_prep.SAMPLE_NAME)
    assert back == "\n".join(winrm_prep.sample()[b] for b in winrm_prep.BLOCKS)
    thumb = "A" * 40
    out = winrm_prep.render("192.168.1.20", "192.168.1.5", "PC-OFFICE", thumb.lower())
    assert out["thumbprintMissing"] is False and ("Root\\" + thumb) in out["cleanupLocal"]


def test_safety_properties_of_the_commands():
    joined = "\n".join(winrm_prep.sample().values())
    assert "TrustedHosts" not in joined.replace("never changes TrustedHosts", "")
    for banned in ("CredSSP", "-Auth Basic", "AllowUnencrypted -Value true", "SkipCACheck", "SkipCNCheck"):
        assert banned not in joined, banned


@pytest.mark.parametrize("target,scanner,name,thumb,field", [
    ("", "192.168.1.5", "PC1", "", "target"),
    ("192.168.1.20; Remove-Item C:\\", "192.168.1.5", "PC1", "", "target"),
    ("127.0.0.1", "192.168.1.5", "PC1", "", "target"),
    ("0.0.0.0", "192.168.1.5", "PC1", "", "target"),
    ("192.168.1.20", "192.168.1.20", "PC1", "", "scanner"),
    ("192.168.1.20", "nope", "PC1", "", "scanner"),
    ("192.168.1.20", "192.168.1.5", "PC1\"; whoami", "", "name"),
    ("192.168.1.20", "192.168.1.5", "$(whoami)", "", "name"),
    ("192.168.1.20", "192.168.1.5", "1234", "", "name"),
    ("192.168.1.20", "192.168.1.5", "A-NAME-THAT-IS-TOO-LONG", "", "name"),
    ("192.168.1.20", "192.168.1.5", "PC1", "XYZ", "thumbprint"),
    ("192.168.1.20", "192.168.1.5", "PC1", "A" * 39 + "'", "thumbprint"),
])
def test_unsafe_or_wrong_values_are_refused(target, scanner, name, thumb, field):
    with pytest.raises(winrm_prep.PrepInputError) as e:
        winrm_prep.render(target, scanner, name, thumb)
    assert e.value.field == field


def test_prep_endpoint_returns_blocks_and_translated_errors(tmp_path):
    out = post("/api/prep/winrm", {"target": "192.168.1.20", "scanner": "192.168.1.5", "name": "pc1"}, tmp_path)
    assert out["code"] in (None, 200) and out["data"]["ok"] is True
    assert set(winrm_prep.BLOCKS) <= set(out["data"]) and out["data"]["scannerSuggested"] is False
    out = post("/api/prep/winrm", {"target": "192.168.1.20", "scanner": "192.168.1.5", "name": "bad name"}, tmp_path)
    assert out["code"] == 400 and out["data"]["message_key"] == "prep.api.bad_name"
    with patch("gui_server.g1_scanner_ip", return_value=None):
        out = post("/api/prep/winrm", {"target": "192.168.1.20", "name": "PC1"}, tmp_path)
    assert out["code"] == 400 and out["data"]["message_key"] == "prep.api.scanner_unknown"
    with patch("gui_server.g1_scanner_ip", return_value="192.168.1.7"):
        out = post("/api/prep/winrm", {"target": "192.168.1.20", "name": "PC1"}, tmp_path)
    assert out["data"]["ok"] and out["data"]["scannerSuggested"] is True and out["data"]["values"]["scanner"] == "192.168.1.7"
    from axoltek import i18n
    for key in ("prep.api.bad_target", "prep.api.bad_name", "prep.api.bad_scanner", "prep.api.bad_thumbprint",
                "prep.api.scanner_unknown"):
        assert key in i18n.CATALOG, key


# ------------------------------------------------------------------------------------------------ Approvals waiting
def _proposal(tmp_path, pid):
    out = post("/api/hitl/submit-proposal", {"id": pid, "tool": "nuclei", "target": "192.168.1.20",
                                             "args": ["-u", "192.168.1.20"], "tier": 2, "risk_class": "R2"}, tmp_path)
    assert out["data"]["ok"] is True


@pytest.mark.parametrize("who", ["", "Operator", "   ", "REPLACE - approver name"])
def test_approving_needs_a_typed_name(tmp_path, who):
    _proposal(tmp_path, "PROP-P2-1")
    try:
        out = post("/api/hitl/decision", {"proposalId": "PROP-P2-1", "decision": "APPROVE", "operator": who}, tmp_path)
        assert out["code"] == 400 and out["data"]["error_key"] == "hitl.api.name_required"
        assert gs.PENDING_HITL_PROPOSALS["PROP-P2-1"].get("status", "PENDING") in ("PENDING", None, "")
    finally:
        gs.PENDING_HITL_PROPOSALS.pop("PROP-P2-1", None)


def test_decisions_record_who_when_and_via(tmp_path):
    _proposal(tmp_path, "PROP-P2-2")
    _proposal(tmp_path, "PROP-P2-3")
    try:
        out = post("/api/hitl/decision", {"proposalId": "PROP-P2-2", "decision": "APPROVE", "operator": WHO, "via": "gui"}, tmp_path)
        assert out["data"]["ok"] is True and out["data"]["decidedBy"] == WHO
        p = gs.PENDING_HITL_PROPOSALS.get("PROP-P2-2") or {}
        if p:
            assert p["decidedBy"] == WHO and p["decidedVia"] == "gui" and re.match(r"^\d{4}-\d\d-\d\dT", p["decidedAt"])
        out = post("/api/hitl/decision", {"proposalId": "PROP-P2-3", "decision": "SKIP", "operator": ""}, tmp_path)
        assert out["data"]["ok"] is True                          # skipping never needs a name
    finally:
        for k in ("PROP-P2-2", "PROP-P2-3"):
            gs.PENDING_HITL_PROPOSALS.pop(k, None)


# ------------------------------------------------------------------------------------------------ Compare two runs
def test_diff_refuses_same_missing_and_reportless_runs(tmp_path):
    a = make_eng(tmp_path, good_scope(), "a")
    b = make_eng(tmp_path, good_scope(), "b")
    with patch("gui_server.resolve_eng_dir", side_effect=ValueError("not found")):
        h, out = __import__("test_gui_scope_editors")._handler("/api/diff/baseline?baseline=x&current=y")
        h.do_GET()
    assert out["code"] == 400 and out["data"]["error_key"] == "diff.api.bad_folder"
    out = get("/api/diff/baseline?baseline=a&current=a", a)
    assert out["code"] == 400 and out["data"]["error_key"] == "diff.api.same"
    paths = iter([str(b), str(a)])
    with patch("gui_server.resolve_eng_dir", side_effect=lambda *x, **k: next(paths)):
        h, out = __import__("test_gui_scope_editors")._handler("/api/diff/baseline?baseline=a&current=b")
        h.do_GET()
    assert out["code"] == 409 and out["data"]["error_key"] == "diff.api.no_report"
    assert out["data"]["hasReport"] == {"baseline": False, "current": False}


# ------------------------------------------------------------------------------------------------ saved copies
def _with_backup(tmp_path, doc=None, name="scope.json.20261201-101500.bak"):
    eng = make_eng(tmp_path, good_scope(tier3Governance={"enabled": True, "socNotified": True,
                                                         "isolatedOrHardenedTargetConfirmed": True,
                                                         "attestations": {"enabled": {"by": WHO, "at": "x"}}}))
    (eng / name).write_text(json.dumps(doc if doc is not None else good_scope(outOfScope=["192.168.10.9"])), encoding="utf-8")
    return eng, name


def test_backups_list_names_not_contents(tmp_path):
    eng, name = _with_backup(tmp_path)
    (eng / "scope.json.20261201-101600.bak").write_text("{broken", encoding="utf-8")
    (eng / "notes.txt").write_text("not a scope copy", encoding="utf-8")
    out = get("/api/scope/backups?eng=x", eng)
    items = {b["name"]: b for b in out["data"]["backups"]}
    assert set(items) == {name, "scope.json.20261201-101600.bak"}
    assert items[name]["readable"] is True and items["scope.json.20261201-101600.bak"]["readable"] is False
    assert all(set(b) == {"name", "size", "readable", "modified"} for b in items.values())


def test_restore_needs_name_and_confirmation_and_clears_the_approval(tmp_path):
    eng, name = _with_backup(tmp_path)
    before = (eng / "scope.json").read_bytes()
    out = post("/api/scope/restore", {"backup": name, "by": WHO}, eng)
    assert out["code"] in (400, 409) and (eng / "scope.json").read_bytes() == before
    out = post("/api/scope/restore", {"backup": name, "by": "REPLACE - approver", "confirmed": True}, eng)
    assert out["code"] == 400 and (eng / "scope.json").read_bytes() == before
    out = post("/api/scope/restore", {"backup": "../scope.json", "by": WHO, "confirmed": True}, eng)
    assert out["code"] == 400 and out["data"]["error_key"] == "restore.api.bad_name"
    out = post("/api/scope/restore", {"backup": name, "by": WHO, "confirmed": True}, eng)
    assert out["data"]["ok"] is True, out
    s = read_scope(eng)
    assert s["outOfScope"] == ["192.168.10.9"]
    assert s["authorizedBy"] == "" and "authorization" not in s
    gov = s["tier3Governance"]
    assert not gov["enabled"] and not gov["socNotified"] and not gov["isolatedOrHardenedTargetConfirmed"]
    assert "attestations" not in gov
    kept = [p for p in eng.iterdir() if p.name.startswith("scope.json.") and p.name.endswith(".bak") and p.name != name]
    assert any(p.read_bytes() == before for p in kept), "the replaced scope is kept as a copy"
    log = (eng / "activity-log.md").read_text(encoding="utf-8") if (eng / "activity-log.md").exists() else ""
    assert "RESTORED" in log or "RESTORED" in json.dumps(out["data"])


def test_restore_refused_while_running_when_signed_or_unreadable(tmp_path):
    eng, name = _with_backup(tmp_path)
    before = (eng / "scope.json").read_bytes()
    gs.RUN_STATE["status"] = "RUNNING"
    out = post("/api/scope/restore", {"backup": name, "by": WHO, "confirmed": True}, eng)
    assert out["code"] == 409 and out["data"]["error_key"] == "scope.api.busy"
    gs.RUN_STATE["status"] = "IDLE"
    (eng / "operator.pub").write_text("synthetic", encoding="utf-8")
    out = post("/api/scope/restore", {"backup": name, "by": WHO, "confirmed": True}, eng)
    assert out["code"] == 409 and out["data"]["error_key"] == "scope.api.signed"
    (eng / "operator.pub").unlink()
    bad = "scope.json.20261201-101700.bak"
    (eng / bad).write_text("{broken", encoding="utf-8")
    out = post("/api/scope/restore", {"backup": bad, "by": WHO, "confirmed": True}, eng)
    assert out["code"] == 409 and out["data"]["error_key"] == "restore.api.unreadable"
    assert (eng / "scope.json").read_bytes() == before


def test_cloud_ai_approval_uses_the_typed_name_rule(tmp_path):
    eng = make_eng(tmp_path, good_scope())
    for who in ("", "Chief Information Security Officer", "REPLACE - approver name"):
        out = post("/api/approve-cloud-ai", {"engagementDir": "x", "action": "approve", "provider": "anthropic",
                                             "approverName": who, "attestation": True}, eng)
        assert out["code"] == 400, who
        assert "aiProcessing" not in json.dumps(read_scope(eng).get("reporting") or {})


@pytest.fixture(autouse=True)
def _legacy_in_memory_hitl(monkeypatch):
    """These tests cover the older in-memory approval list (the fallback while the Wave 3 file-based queue,
    axoltek.swarm.hitl_queue, is not installed). The queue path itself is covered by test_wave3_gui_console."""
    import gui_server as _gs
    real = _gs.swarm_module
    monkeypatch.setattr(_gs, "swarm_module", lambda name: None if name == "hitl_queue" else real(name))

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 0 (adaptive defensive swarm design, sections 7.1, 10 and 14), GUI + report lane:

* /api/hitl/decision: Tier-3 / R3 approvals need two different typed names; placeholders and the same person
  twice are refused; the engagement folder is resolved by the server, never taken from the proposal.
* Honest human_action values in ai-decisions.jsonl (APPROVED_BY:[names], REJECTED, SKIPPED, EXPIRED).
* "Audit log intact" badge (/api/audit-chain): intact / broken (entry number) / no log yet.
* Report AI settings: saved by the GUI, off by default, local options need an installed and chosen model, cloud
  translation follows the engagement's AI policy, injected into child environments; inherited values never apply.
* Renderer: remediation plans come from build_remediation_plan_v2 (catalogue entries shown), v1 as fallback.

Synthetic data only (RFC 5737 / RFC 1918 addresses, example names). Nothing is contacted.
"""
import inspect
import json
import os
import sys
import time
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import gui_server as g

TOOLS = Path(__file__).resolve().parents[2]
LANGS = ["de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
A, B = "Pat Example", "Riley Second"


def _call(method, path, body=None):
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    raw = json.dumps(body or {}).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    (h.do_POST if method == "POST" else h.do_GET)()
    return out


def _records(eng):
    p = Path(eng) / "ai-decisions.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


@pytest.fixture
def eng(tmp_path, monkeypatch):
    d = tmp_path / "eng"
    d.mkdir()
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    yield d
    with g.HITL_QUEUE_LOCK:
        for k in [k for k in g.PENDING_HITL_PROPOSALS if str(k).startswith("PROP-W0-")]:
            g.PENDING_HITL_PROPOSALS.pop(k, None)
            g.HITL_ENG_DIRS.pop(k, None)


def _submit(pid, **kw):
    body = {"id": pid, "tool": "nuclei", "target": "192.0.2.10", "tier": 2, "risk_class": "R2", "rationale": "test"}
    body.update(kw)
    out = _call("POST", "/api/hitl/submit-proposal", body)
    assert out["data"]["ok"] is True, out
    return out["data"]


# ---------------------------------------------------------------------------------------------- two-person R3
def test_r3_needs_two_distinct_named_people(eng):
    d = _submit("PROP-W0-R3", risk_class="R3", tier=3)
    assert d["needsTwoApprovers"] is True
    pend = _call("GET", "/api/hitl/pending")["data"]
    assert [p for p in pend["pending"] if p["id"] == "PROP-W0-R3"][0]["needsTwoApprovers"] is True

    # Wave 3 (owner decision 2): the second person confirms on their own phone (signed ticket). A second name typed
    # in this app is never an approval, so without the file-based queue the request stays a recommendation.
    one = _call("POST", "/api/hitl/decision", {"proposalId": "PROP-W0-R3", "decision": "APPROVE", "operator": A})
    assert one["code"] == 409 and one["data"]["error_key"] == "hitl.api.phone_required"
    for second in ("Operator", "   ", A, B):
        r = _call("POST", "/api/hitl/decision", {"proposalId": "PROP-W0-R3", "decision": "APPROVE",
                                                 "operator": A, "operator2": second, "via": "gui"})
        assert r["code"] == 409 and r["data"]["error_key"] == "hitl.api.phone_required", second
    assert "PROP-W0-R3" in g.PENDING_HITL_PROPOSALS          # refused approvals keep the request waiting
    assert _records(eng) == []                                # and record nothing


def test_tier3_with_lower_risk_label_still_needs_two(eng):
    _submit("PROP-W0-T3", risk_class="R2", tier=3)
    r = _call("POST", "/api/hitl/decision", {"proposalId": "PROP-W0-T3", "decision": "APPROVE", "operator": A})
    assert r["code"] == 409 and r["data"]["error_key"] == "hitl.api.phone_required"


def test_unreadable_tier_is_treated_as_high_risk():
    assert g.hitl_needs_two({"tier": "x", "risk_class": "R1"}) is True
    assert g.hitl_needs_two({"tier": 2, "risk_class": "r3"}) is True
    assert g.hitl_needs_two({"tier": 2, "risk_class": "R2"}) is False


def test_r3_skip_and_reject_need_no_second_name(eng):
    _submit("PROP-W0-R3S", risk_class="R3", tier=3)
    _submit("PROP-W0-R3R", risk_class="R3", tier=3)
    assert _call("POST", "/api/hitl/decision", {"proposalId": "PROP-W0-R3S", "decision": "SKIP"})["data"]["ok"]
    assert _call("POST", "/api/hitl/decision", {"proposalId": "PROP-W0-R3R", "decision": "REJECT"})["data"]["ok"]
    assert [r["human_action"] for r in _records(eng)] == ["SKIPPED", "REJECTED"]


def test_r2_single_approver_and_second_name_ignored(eng):
    _submit("PROP-W0-R2")
    r = _call("POST", "/api/hitl/decision", {"proposalId": "PROP-W0-R2", "decision": "APPROVE",
                                             "operator": A, "operator2": B})
    assert r["data"]["ok"] is True and r["data"]["approvers"] == [A]
    assert _records(eng)[-1]["human_action"] == 'APPROVED_BY:["%s"]' % A


def test_engagement_folder_is_never_taken_from_the_proposal(eng, tmp_path):
    other = tmp_path / "attacker-chosen"
    other.mkdir()
    _submit("PROP-W0-ENG", eng_dir=str(other), engagementDir=str(other))
    assert "eng_dir" not in g.PENDING_HITL_PROPOSALS["PROP-W0-ENG"]
    assert _call("POST", "/api/hitl/decision", {"proposalId": "PROP-W0-ENG", "decision": "SKIP"})["data"]["ok"]
    assert not (other / "ai-decisions.jsonl").exists()
    assert _records(eng)[-1]["proposal"]["id"] == "PROP-W0-ENG"


def test_server_side_folder_prefers_the_current_run(tmp_path, monkeypatch):
    run_dir = tmp_path / "run-eng"
    run_dir.mkdir()
    monkeypatch.setitem(g.RUN_STATE, "engagementDir", str(run_dir))
    assert g.hitl_engagement_dir() == str(run_dir)
    monkeypatch.setitem(g.RUN_STATE, "engagementDir", None)
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(tmp_path / "default"))
    assert g.hitl_engagement_dir() == str(tmp_path / "default")


def test_timeout_is_recorded_as_expired(eng):
    pid = "PROP-W0-TIMEOUT"
    with g.HITL_QUEUE_LOCK:
        g.PENDING_HITL_PROPOSALS[pid] = {"id": pid, "status": "PENDING", "target": "192.0.2.1",
                                         "created_at": time.time() - g.HITL_TIMEOUT_SECONDS - 5}
    g.sweep_expired_hitl()
    assert _records(eng)[-1]["human_action"] == "EXPIRED"


# ---------------------------------------------------------------------------------------------- audit badge
def test_audit_badge_states(eng):
    assert g.audit_chain_status(str(eng))["state"] == "none"
    (eng / "ai-decisions.jsonl").write_text("", encoding="utf-8")
    assert g.audit_chain_status(str(eng))["state"] == "none"
    (eng / "ai-decisions.jsonl").unlink()
    for i in range(3):
        _submit(f"PROP-W0-A{i}")
        assert _call("POST", "/api/hitl/decision", {"proposalId": f"PROP-W0-A{i}", "decision": "SKIP"})["data"]["ok"]
    good = g.audit_chain_status(str(eng))
    assert good["state"] == "intact" and good["entries"] == 3
    # Tamper with entry 2: the link from entry 3 breaks.
    p = eng / "ai-decisions.jsonl"
    lines = p.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["human_action"] = 'APPROVED_BY:["Someone Else"]'
    lines[1] = json.dumps(rec, ensure_ascii=False)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    bad = g.audit_chain_status(str(eng))
    assert bad["state"] == "broken" and bad["brokenAt"] in (2, 3), bad
    # Garbage line
    p.write_text(lines[0] + "\n{not json\n", encoding="utf-8")
    assert g.audit_chain_status(str(eng))["state"] == "broken"


def test_audit_endpoint_uses_confined_folder(eng, monkeypatch):
    monkeypatch.setattr(g, "resolve_eng_dir", lambda raw, allow_examples=False: str(eng))
    out = _call("GET", "/api/audit-chain?eng=./engagement")
    assert out["data"]["ok"] is True and out["data"]["state"] == "none"
    monkeypatch.setattr(g, "resolve_eng_dir", MagicMock(side_effect=ValueError("outside")))
    out = _call("GET", "/api/audit-chain?eng=C:/Windows")
    assert out["code"] == 400


def test_builtin_checker_walks_the_chain_like_append_ai_decision(tmp_path):
    from axoltek.agent.loop import AIDecisionRecord, append_ai_decision
    for i in range(4):
        append_ai_decision(tmp_path, AIDecisionRecord(id=f"D{i}", timestamp="t", model="m", role="r",
                                                      prompt_sha256="", input_refs=[], proposal=None,
                                                      gate_verdict="X"))
    path = tmp_path / "ai-decisions.jsonl"
    res = g._builtin_verify_chain(str(path))
    assert res == {"ok": True, "entries": 4, "broken_at": None, "reason": "ok"}
    # Matches the contract of axoltek.agent.audit_chain when that module exists.
    try:
        from axoltek.agent.audit_chain import verify_chain
    except Exception:
        verify_chain = None
    if verify_chain is not None:
        lane_a = verify_chain(str(path))
        assert lane_a["ok"] is True and lane_a["entries"] == 4
    lines = path.read_text(encoding="utf-8").splitlines()
    lines.pop(1)                                    # a deleted entry breaks the next link
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = g._builtin_verify_chain(str(path))
    assert res["ok"] is False and res["broken_at"] == 2 and res["reason"] == "prev_mismatch"
    path.write_bytes(b"\xff\xfe\x00junk\n")
    assert g._builtin_verify_chain(str(path))["reason"] == "parse_error"
    assert g._builtin_verify_chain(str(tmp_path / "nope.jsonl"))["reason"] == "missing"


def test_badge_falls_back_when_the_checker_module_misbehaves(tmp_path, monkeypatch):
    bad = types.ModuleType("axoltek.agent.audit_chain")

    def boom(path):
        raise RuntimeError("boom")
    bad.verify_chain = boom
    monkeypatch.setitem(sys.modules, "axoltek.agent.audit_chain", bad)
    res = g.audit_chain_status(str(tmp_path))
    assert res["state"] == "none" and res["checker"] == "builtin"


def test_unknown_reason_is_never_shown_as_intact(tmp_path, monkeypatch):
    mod = types.ModuleType("axoltek.agent.audit_chain")
    mod.verify_chain = lambda path: {"ok": False, "entries": 0, "broken_at": None, "reason": "too_large"}
    monkeypatch.setitem(sys.modules, "axoltek.agent.audit_chain", mod)
    assert g.audit_chain_status(str(tmp_path))["state"] == "unknown"


# ---------------------------------------------------------------------------------------------- Report AI
@pytest.fixture
def settings_file(tmp_path, monkeypatch):
    f = tmp_path / "gui-settings.json"
    monkeypatch.setattr(g, "gui_settings_path", lambda: str(f))
    return f


def test_report_ai_is_off_by_default_and_needs_an_installed_chosen_model(settings_file, monkeypatch):
    assert g.report_ai_settings() == {"rewordFixSteps": False, "translateBody": False, "cloudTranslate": False,
                                      "localModel": ""}
    monkeypatch.setattr(g, "report_ai_installed_models", lambda base_url="": None)        # no local AI
    out = _call("GET", "/api/report-ai/settings?eng=./engagement")["data"]
    assert out["ok"] and out["modelReady"] is False and out["ollamaOnline"] is False
    r = _call("POST", "/api/report-ai/settings", {"rewordFixSteps": True, "localModel": "llama3.2:3b"})
    assert r["code"] == 409 and r["data"]["error_key"] == "rai.api.need_model"
    monkeypatch.setattr(g, "report_ai_installed_models", lambda base_url="": ["llama3.2:3b"])
    r = _call("POST", "/api/report-ai/settings", {"translateBody": True, "localModel": ""})
    assert r["code"] == 409 and r["data"]["error_key"] == "rai.api.need_model"
    r = _call("POST", "/api/report-ai/settings", {"rewordFixSteps": True, "localModel": "missing:7b"})
    assert r["code"] == 409
    assert not settings_file.exists()


def test_report_ai_settings_persist(settings_file, monkeypatch):
    monkeypatch.setattr(g, "report_ai_installed_models", lambda base_url="": ["llama3.2:3b"])
    r = _call("POST", "/api/report-ai/settings", {"rewordFixSteps": True, "translateBody": True,
                                                  "cloudTranslate": False, "localModel": "llama3.2:3b"})
    assert r["data"]["ok"] is True
    doc = json.loads(settings_file.read_text(encoding="utf-8"))
    assert doc["reportAi"]["rewordFixSteps"] is True and doc["reportAi"]["localModel"] == "llama3.2:3b"
    got = _call("GET", "/api/report-ai/settings")["data"]
    assert got["settings"]["rewordFixSteps"] is True and got["modelReady"] is True
    # Switching OFF always works, even with the local AI gone.
    monkeypatch.setattr(g, "report_ai_installed_models", lambda base_url="": None)
    r = _call("POST", "/api/report-ai/settings", {"rewordFixSteps": False, "translateBody": False,
                                                  "cloudTranslate": False, "localModel": "llama3.2:3b"})
    assert r["data"]["ok"] is True and g.report_ai_settings()["rewordFixSteps"] is False


def test_report_ai_rejects_bad_values(settings_file):
    assert _call("POST", "/api/report-ai/settings", {"rewordFixSteps": "yes"})["code"] == 400
    assert _call("POST", "/api/report-ai/settings", {"localModel": "x; rm -rf /"})["code"] == 400


def test_other_languages_option_is_local_only_and_not_a_cloud_switch(settings_file, tmp_path, monkeypatch):
    # Review fix: the old "cloud" option never sent anything to a cloud service; it is now labelled as what it
    # is (the same local model translating into more languages) and has no cloud gate or cloud error.
    assert not hasattr(g, "report_ai_cloud_allowed")
    from axoltek.i18n import CATALOG
    assert "rai.cloud_blocked" not in CATALOG and "rai.api.cloud_blocked" not in CATALOG
    assert "cloud" not in CATALOG["rai.cloud"].lower()
    monkeypatch.setattr(g, "report_ai_installed_models", lambda base_url="": ["llama3.2:3b"])
    r = _call("POST", "/api/report-ai/settings", {"cloudTranslate": True, "translateBody": True,
                                                  "localModel": "llama3.2:3b"})
    assert r["data"]["ok"] is True and "cloud_blocked" not in r["data"]
    assert "cloudAllowed" not in _call("GET", "/api/report-ai/settings")["data"]


def test_child_env_gets_gui_settings_and_inherited_values_never_apply(settings_file, tmp_path, monkeypatch):
    monkeypatch.setattr(g, "REPORT_AI_OLLAMA_URL", g.REPORT_AI_DEFAULT_OLLAMA)
    local = g.REPORT_AI_DEFAULT_OLLAMA
    inherited = {"AXOLTEK_REMEDIATION_LLM": "1", "AXOLTEK_LLM_BODY_TRANSLATE": "1", "AXOLTEK_CLOUD_TRANSLATE": "1",
                 "AXOLTEK_REMEDIATION_MODEL": "other", "OLLAMA_HOST": "http://203.0.113.9:11434", "KEEP_ME": "x"}
    env = dict(inherited)
    assert g.apply_report_ai_env(env, str(tmp_path)) == {}
    assert env == {"KEEP_ME": "x"}                                      # all off in the GUI: nothing inherited
    g.save_report_ai_settings({"rewordFixSteps": True, "translateBody": False, "cloudTranslate": True,
                               "localModel": "llama3.2:3b"})
    env = dict(inherited)
    g.apply_report_ai_env(env, str(tmp_path))
    assert env == {"KEEP_ME": "x", "AXOLTEK_REMEDIATION_LLM": "1", "AXOLTEK_REMEDIATION_MODEL": "llama3.2:3b",
                   "OLLAMA_HOST": local}                                # never the inherited remote address
    g.save_report_ai_settings({"rewordFixSteps": False, "translateBody": True, "cloudTranslate": True,
                               "localModel": "llama3.2:3b"})
    env = {}
    g.apply_report_ai_env(env, str(tmp_path))
    assert env == {"AXOLTEK_LLM_BODY_TRANSLATE": "1", "AXOLTEK_TRANSLATE_MODEL": "llama3.2:3b",
                   "AXOLTEK_CLOUD_TRANSLATE": "1", "OLLAMA_HOST": local}


def test_inherited_remote_ollama_host_is_never_used(monkeypatch):
    monkeypatch.setattr(g, "REPORT_AI_OLLAMA_URL", g.REPORT_AI_DEFAULT_OLLAMA)
    monkeypatch.setenv("OLLAMA_HOST", "http://ai.example.net:11434")
    g.drop_inherited_report_ai_env()
    assert g.REPORT_AI_OLLAMA_URL == g.REPORT_AI_DEFAULT_OLLAMA
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:12000")
    g.drop_inherited_report_ai_env()
    assert g.REPORT_AI_OLLAMA_URL == "http://127.0.0.1:12000"
    seen = []

    def fake_open(self, req, timeout=0):
        seen.append(req.full_url)
        raise OSError("no server in tests")
    # The GUI asks the loopback model server through a no-proxy opener (never urlopen / a proxy).
    monkeypatch.setattr(g.urllib.request.OpenerDirector, "open", fake_open)
    g.report_ai_installed_models("http://198.51.100.7:11434")
    assert seen and all(u.startswith("http://127.0.0.1:") for u in seen)


def test_in_process_report_render_uses_gui_settings_and_restores(settings_file, monkeypatch):
    monkeypatch.setenv("AXOLTEK_REMEDIATION_LLM", "1")                 # inherited by the GUI process
    with g.report_ai_environ(None) as add:
        assert add == {} and "AXOLTEK_REMEDIATION_LLM" not in os.environ
    assert os.environ["AXOLTEK_REMEDIATION_LLM"] == "1"                # restored afterwards
    gone = g.drop_inherited_report_ai_env()
    assert "AXOLTEK_REMEDIATION_LLM" in gone and "AXOLTEK_REMEDIATION_LLM" not in os.environ


def test_runs_rematch_and_variants_use_the_settings():
    assert "apply_report_ai_env(env, eng_dir)" in inspect.getsource(g.execute_runner_thread)
    assert "apply_report_ai_env(child_env, eng)" in inspect.getsource(g.g1_post_rematch)
    assert "report_ai_environ(eng)" in inspect.getsource(g.aad_render_variants)
    assert "drop_inherited_report_ai_env()" in inspect.getsource(g.main)


# ---------------------------------------------------------------------------------------------- renderer v2
def _model():
    return {"findings": [{"id": "F-1", "title": "SMB signing not required", "severity_normalized": "High",
                          "workstream": "network", "check_id": "smb-signing", "remediation": "Require SMB signing.",
                          "assets": "192.0.2.10"}], "remediations": []}


def test_renderer_uses_plan_v2_with_catalogue_entries(monkeypatch):
    from axoltek.report import renderer, remediation_agent
    import axoltek.remediation.catalogue as cat_mod
    monkeypatch.setattr(cat_mod, "load_catalogue", lambda *a, **k: object())
    seen = {}

    def fake_v2(f, use_llm=False, ollama_url="", model="", query=None, *, os_token=None, catalogue=None):
        seen["catalogue"] = catalogue
        base = remediation_agent.build_remediation_plan(f)
        base["catalogue"] = {"signed": False, "entries": [{"id": "C-1", "title": "Require SMB signing (audit first)",
                                                            "tier": 2, "guidance": ["Start in audit mode."],
                                                            "guidance_source": "deterministic"}]}
        return base
    monkeypatch.setattr(remediation_agent, "build_remediation_plan_v2", fake_v2)
    items = renderer._remediation_items(_model())
    assert seen["catalogue"] is not None
    assert items[0]["catalogue_entries"][0]["id"] == "C-1" and items[0]["catalogue_signed"] is False
    html = renderer.render_remediation_report(_model())
    assert "Require SMB signing (audit first)" in html
    from axoltek.i18n import CATALOG
    assert CATALOG["rem.catalog_heading"].replace("'", "&#39;") in html
    assert CATALOG["rem.catalog_unsigned"] in html


def test_renderer_falls_back_to_v1_when_v2_fails(monkeypatch):
    from axoltek.report import renderer, remediation_agent
    import axoltek.remediation.catalogue as cat_mod
    monkeypatch.setattr(cat_mod, "load_catalogue", lambda *a, **k: object())

    def broken(*a, **k):
        raise RuntimeError("catalogue argv changed during guidance generation")
    monkeypatch.setattr(remediation_agent, "build_remediation_plan_v2", broken)
    items = renderer._remediation_items(_model())
    assert items and items[0]["tier1_steps"] and items[0]["catalogue_entries"] == []


def test_renderer_v2_with_real_catalogue_never_puts_argv_in_items():
    from axoltek.report import renderer
    items = renderer._remediation_items(_model())
    for it in items:
        for e in it["catalogue_entries"]:
            assert "command" not in e and "argv" not in e


# ---------------------------------------------------------------------------------------------- GUI text
NEW_KEYS = ["hitl.lbl_name2", "hitl.two_help", "hitl.two_badge", "hitl.by_two", "hitl.api.second_required",
            "hitl.api.same_person", "audit.label", "audit.intact", "audit.broken", "audit.none", "audit.unknown",
            "rai.title", "rai.intro", "rai.lbl_model", "rai.opt_no_model", "rai.reword", "rai.translate", "rai.cloud",
            "rai.cloud_note", "rai.need_setup", "rai.choose_model", "rai.model_missing",
            "rai.saved", "rai.api.need_model", "rai.api.bad_value", "rai.api.save_failed",
            "wz.today_title", "wz.today_summary", "wz.today_report", "wz.today_not_yet",
            "rem.catalog_heading", "rem.catalog_signed", "rem.catalog_unsigned",
            "hitl.api.duplicate_id", "audit.btn_recheck_aria", "audit.checked_in", "hitl.records_to"] + \
           [f"help.ai.{h}.{p}" for h in ("auditlog", "reportai") for p in ("title", "what", "when", "safe", "skip")]


@pytest.mark.parametrize("lang", LANGS)
def test_new_strings_are_translated(lang):
    from axoltek.i18n import CATALOG
    data = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
    for k in NEW_KEYS:
        assert k in CATALOG, k
        assert data.get(k) and data[k] != CATALOG[k], (lang, k)
        for ph in ("{a}", "{b}", "{n}"):
            assert (ph in CATALOG[k]) == (ph in data[k]), (lang, k, ph)


def test_gui_page_has_the_wave0_controls_and_no_env_var_instructions():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    # Wave 3: the second-name field is gone (a second person confirms on their own phone, Defence tab).
    for needle in ('id="hitl-two-help" class="help-txt" hidden', 'id="audit-badge"', 'data-help="ai.auditlog"',
                   'id="rai-model"', 'id="rai-reword"', 'id="rai-translate"', 'id="rai-cloud"',
                   'data-help="ai.reportai"', 'id="wizard-ai-today"'):
        assert needle in src, needle
    assert 'id="hitl-name2"' not in src
    from axoltek.i18n import CATALOG
    for k in [k for k in NEW_KEYS if not k.startswith("rem.")]:
        assert "AXOLTEK_" not in CATALOG[k] and "$env:" not in CATALOG[k], k


def test_wizard_text_makes_no_overclaims():
    from axoltek.i18n import CATALOG
    text = " ".join(CATALOG[k] for k in ("wz.today_summary", "wz.today_report", "wz.today_not_yet")).lower()
    # UAT 2026-12 (D-13): the defence helpers now exist (off until switched on, two people per step), so the
    # text no longer says "later versions"; it must still say nothing changes by itself.
    assert "by itself" in text and "two people" in text and "later versions" not in text
    for claim in ("autonomous", "automatically fixes", "protects you", "swarm"):
        assert claim not in text


@pytest.fixture(autouse=True)
def _legacy_in_memory_hitl(monkeypatch):
    """These tests cover the older in-memory approval list (the fallback while the Wave 3 file-based queue,
    axoltek.swarm.hitl_queue, is not installed). The queue path itself is covered by test_wave3_gui_console."""
    import gui_server as _gs
    real = _gs.swarm_module
    monkeypatch.setattr(_gs, "swarm_module", lambda name: None if name == "hitl_queue" else real(name))

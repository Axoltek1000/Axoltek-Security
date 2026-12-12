# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 2 lane A: AI settings (normalize / validate / effective / run-config snapshot), the owner-presence
heartbeat, the write guard for the new state files, producer labels, demo fixtures and the read-only views
the GUI and report use. Synthetic data only."""

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

FIX = Path(__file__).resolve().parents[2] / "tests" / "fixtures"
sys.path.insert(0, str(FIX / "swarm"))

from w2_fakes import MODEL, ROLES, passed_eval, write_ai_config  # noqa: E402

from axoltek.swarm import ai_config as ac  # noqa: E402
from axoltek.swarm import control  # noqa: E402

URL = "http://127.0.0.1:11434"


def _eng(tmp_path):
    e = tmp_path / "eng"
    (e / "swarm").mkdir(parents=True)
    return e


# ------------------------------------------------------------------------------------ settings ----
def test_defaults_are_off_and_gentle():
    s = ac.normalize_settings(None)
    assert s["ai"] == "off" and s["speed"] == "gentle" and s["scripts"] is False
    assert s["cloud"]["explanations"] is False and all(v == "" for v in s["models"].values())


@pytest.mark.parametrize("raw", [
    {"ai": "cloud"}, {"ai": "mock"}, {"speed": "ludicrous"}, {"scripts": "yes"}, {"scripts": 1},
    {"models": {"triage": "bad name; rm"}}, {"models": {"triage": "../x"}}, {"models": "x"},
    {"cloud": {"explanations": "true"}}, {"updatedAt": "x" * 100},
])
def test_normalize_drops_bad_values(raw):
    s = ac.normalize_settings(raw)
    assert s["ai"] == "off" and s["speed"] == "gentle" and s["scripts"] is False
    assert all(v == "" for v in s["models"].values()) and s["cloud"]["explanations"] is False
    assert s["updatedAt"] is None


def _validate(raw, installed=(MODEL,), policy="unrestricted", ev=None):
    return ac.validate_settings(raw, installed=list(installed) if installed is not None else None,
                                policy_id=policy, eval_results=passed_eval() if ev is None else ev)


@pytest.mark.parametrize("raw,kw,err,field", [
    ({"ai": "cloud"}, {}, "bad_value", "ai"),
    ({"speed": 3}, {}, "bad_value", "speed"),
    ({"scripts": "on"}, {}, "bad_value", "scripts"),
    ({"models": {"boss": MODEL}}, {}, "bad_value", "models"),
    ({"models": {"triage": "bad name"}}, {}, "bad_value", "models.triage"),
    ({"ai": "local", "models": {"triage": MODEL}}, {"policy": None}, "policy_blocked", "models.triage"),
    ({"ai": "local", "models": {"triage": MODEL}}, {"policy": "air-gapped-local-only"}, "policy_blocked", "models.triage"),
    ({"ai": "local", "models": {"triage": MODEL}}, {"installed": []}, "model_not_installed", "models.triage"),
    ({"ai": "local", "models": {"triage": MODEL}}, {"installed": None}, "model_not_installed", "models.triage"),
    ({"ai": "local", "models": {"triage": MODEL}}, {"ev": {}}, "eval_untested", "models.triage"),
    ({"ai": "local", "models": {"triage": MODEL}}, {"ev": {MODEL: {"status": "failed", "roles": {"triage": {"status": "failed"}}}}},
     "eval_failed", "models.triage"),
    ({"cloud": {"explanations": 1}}, {}, "bad_value", "cloud.explanations"),
    ("not a dict", {}, "bad_value", "ai"),
])
def test_validate_refuses(raw, kw, err, field):
    res = _validate(raw, **kw)
    assert res == {"ok": False, "error": err, "field": field}


def test_switching_off_always_validates():
    res = _validate({"ai": "off", "scripts": False, "models": {r: "" for r in ROLES}}, installed=None, policy=None,
                    ev={})
    assert res["ok"] and res["settings"]["ai"] == "off" and res["settings"]["updatedAt"]


def test_a_stale_saved_model_never_blocks_switching_off_or_other_changes():
    # Saved: AI on with a model for two jobs. Then the local AI service goes away (installed=None), the check
    # results become "untested" and the policy file cannot be read.
    saved = {"ai": "local", "speed": "normal", "scripts": True,
             "models": {"triage": MODEL, "scout": MODEL, "scribe": "", "scripter": ""}}
    off = dict(saved, ai="off")
    res = ac.validate_settings(off, installed=None, policy_id=None, eval_results={}, saved=saved)
    assert res["ok"] and res["settings"]["ai"] == "off"
    one_rule = dict(saved, models=dict(saved["models"], triage=""))
    assert ac.validate_settings(one_rule, installed=None, policy_id="unrestricted", eval_results={}, saved=saved)["ok"]
    gentle = dict(saved, speed="gentle")
    assert ac.validate_settings(gentle, installed=None, policy_id="unrestricted", eval_results={}, saved=saved)["ok"]
    # A NEW model for a job is still checked.
    new = dict(saved, models=dict(saved["models"], scribe=MODEL))
    assert _validate(new, installed=None)["error"] == "model_not_installed"
    assert ac.validate_settings(new, installed=None, policy_id="unrestricted", eval_results={},
                                saved=saved)["error"] == "model_not_installed"
    # Switching AI back ON re-checks every model (nothing stale is switched on unchecked).
    assert ac.validate_settings(saved, installed=None, policy_id="unrestricted", eval_results={},
                                saved=off)["ok"] is False


def test_validate_accepts_a_usable_model():
    res = _validate({"ai": "local", "speed": "normal", "scripts": True, "models": {r: MODEL for r in ROLES}})
    assert res["ok"] and res["settings"]["models"]["scout"] == MODEL


@pytest.mark.parametrize("speed,scripts,attended,present,on,reason", [
    ("gentle", True, True, True, False, "swarm.scripts.off_gentle"),
    ("normal", False, True, True, False, "swarm.scripts.off_setting"),
    ("normal", True, False, True, False, "swarm.scripts.not_attended"),
    ("fast", True, True, False, False, "swarm.scripts.owner_away"),
    ("normal", True, True, True, True, "swarm.scripts.on"),
    ("fast", True, True, True, True, "swarm.scripts.on"),
])
def test_scripts_state_owner_decision_4(speed, scripts, attended, present, on, reason):
    assert ac.scripts_state({"speed": speed, "scripts": scripts}, attended=attended, present=present) == \
        {"on": on, "reason_key": reason}


def test_effective_fails_closed():
    s = {"ai": "local", "speed": "normal", "scripts": True, "models": {r: MODEL for r in ROLES}}
    eff = ac.effective(s, policy_id="unrestricted", installed=[MODEL], eval_results=passed_eval())
    assert eff["ai"] == "local" and eff["scripts"]["on"] is True
    assert all(v["use"] == "model" for v in eff["roles"].values())
    off = ac.effective(s, policy_id=None, installed=[MODEL], eval_results=passed_eval())
    assert off["ai"] == "off" and all(v["reason_key"] == "swarm.fallback.policy_unreadable"
                                      for v in off["roles"].values())
    none = ac.effective(s, policy_id="unrestricted", installed=[], eval_results=passed_eval())
    assert none["ai"] == "off" and none["scripts"]["on"] is False
    away = ac.effective(s, policy_id="unrestricted", installed=[MODEL], eval_results=passed_eval(), present=False)
    assert away["scripts"] == {"on": False, "reason_key": "swarm.scripts.owner_away"}
    cloud = ac.effective({**s, "cloud": {"explanations": True}}, policy_id="unrestricted", installed=[MODEL],
                         eval_results=passed_eval())
    assert cloud["cloud"]["explanations"]["on"] is False                 # not built in Wave 2


def test_scripts_on_without_a_script_writing_model_says_so():
    """Review issue 12: scripts ticked but no checked model for Writing check scripts must not read as 'off in settings'."""
    s = {"ai": "local", "speed": "normal", "scripts": True,
         "models": {r: (MODEL if r != "scripter" else "") for r in ROLES}}
    eff = ac.effective(s, policy_id="unrestricted", installed=[MODEL], eval_results=passed_eval())
    assert eff["ai"] == "local" and eff["roles"]["scripter"]["use"] == "rule"
    assert eff["scripts"] == {"on": False, "reason_key": "swarm.scripts.no_model"}
    off = ac.effective({**s, "scripts": False}, policy_id="unrestricted", installed=[MODEL], eval_results=passed_eval())
    assert off["scripts"]["reason_key"] == "swarm.scripts.off_setting"
    from axoltek.i18n import CATALOG
    from axoltek.swarm.explain import MESSAGE_KEYS
    assert "swarm.scripts.no_model" in CATALOG and "swarm.scripts.no_model" in MESSAGE_KEYS


# ---------------------------------------------------------------------------------- run config ----
def test_run_config_roundtrip(tmp_path):
    e = _eng(tmp_path)
    assert write_ai_config(e)["ok"]
    cfg, why = ac.read_run_config(e)
    assert why is None and cfg["ai"] == "local" and cfg["ollama_url"] == URL
    assert all(cfg["roles"][r] == {"model": MODEL, "eval": "passed"} for r in ROLES)
    assert cfg["scripts"] is True and cfg["cloud"]["explanations"] is False


def test_run_config_non_loopback_url_is_written_as_off(tmp_path):
    e = _eng(tmp_path)
    res = write_ai_config(e, url="http://192.0.2.5:11434")
    assert res["ok"] and res["ai"] == "off"
    cfg, _ = ac.read_run_config(e)
    assert cfg["ai"] == "off" and cfg["ollama_url"] == ""
    assert all(v["model"] == "" for v in cfg["roles"].values())


def test_run_config_write_refuses_a_missing_folder(tmp_path):
    assert ac.write_run_config(tmp_path / "nope", {}, by="t", policy_id=None, installed=None, eval_results={},
                               ollama_url=URL) == {"ok": False, "error": "bad_engagement"}
    assert ac.write_run_config(None, {}, by="t", policy_id=None, installed=None, eval_results={},
                               ollama_url=URL)["ok"] is False


@pytest.mark.parametrize("mutate,reason", [
    (lambda d: d.update(schema="other/1"), "swarm.fallback.error"),
    (lambda d: d.update(ai="cloud"), "swarm.fallback.error"),
    (lambda d: d.update(speed="warp"), "swarm.fallback.error"),
    (lambda d: d.update(ollama_url="http://192.0.2.5:11434"), "swarm.fallback.not_loopback"),
    (lambda d: d.update(scripts="yes"), "swarm.fallback.error"),
    (lambda d: d.update(roles=[]), "swarm.fallback.error"),
    (lambda d: d["roles"]["triage"].update(model="bad name; x"), "swarm.fallback.error"),
])
def test_run_config_tamper_is_refused(tmp_path, mutate, reason):
    e = _eng(tmp_path)
    write_ai_config(e)
    p = ac.config_path(e)
    doc = json.loads(p.read_text())
    mutate(doc)
    p.write_text(json.dumps(doc))
    assert ac.read_run_config(e) == (None, reason)


def test_run_config_missing_garbage_or_huge(tmp_path):
    e = _eng(tmp_path)
    assert ac.read_run_config(e) == (None, "swarm.fallback.model_missing")
    ac.config_path(e).write_text("{garbage")
    assert ac.read_run_config(e) == (None, "swarm.fallback.error")
    ac.config_path(e).write_text(" " * (ac.MAX_CONFIG_BYTES + 1))
    assert ac.read_run_config(e) == (None, "swarm.fallback.error")


def test_unknown_eval_status_reads_as_untested(tmp_path):
    e = _eng(tmp_path)
    write_ai_config(e)
    p = ac.config_path(e)
    doc = json.loads(p.read_text())
    doc["roles"]["scout"]["eval"] = "excellent"
    p.write_text(json.dumps(doc))
    cfg, _ = ac.read_run_config(e)
    assert cfg["roles"]["scout"]["eval"] == "untested"


# ------------------------------------------------------------------------------------ presence ----
def test_presence_mark_and_clear(tmp_path):
    e = _eng(tmp_path)
    assert control.owner_present(e) is False
    assert control.mark_present(e)["ok"]
    assert control.owner_present(e) is True
    assert control.clear_presence(e) == {"ok": True}
    assert control.owner_present(e) is False


@pytest.mark.parametrize("age_s,expected", [(0, True), (60, True), (91, False), (-3, True), (-60, False)])
def test_presence_age_window(tmp_path, age_s, expected):
    e = _eng(tmp_path)
    at = (datetime.now(timezone.utc) - timedelta(seconds=age_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
    control.presence_path(e).write_text(json.dumps({"schema": control.PRESENCE_SCHEMA, "by": "gui", "at": at}))
    assert control.owner_present(e) is expected


@pytest.mark.parametrize("text", ["{garbage", "[]", json.dumps({"schema": "x", "at": "2026-01-01T00:00:00Z"}),
                                  json.dumps({"schema": control.PRESENCE_SCHEMA, "at": "not a time"}),
                                  json.dumps({"schema": control.PRESENCE_SCHEMA, "at": "2026-01-01T00:00:00"})])
def test_presence_garbage_is_away(tmp_path, text):
    e = _eng(tmp_path)
    control.presence_path(e).write_text(text)
    assert control.owner_present(e) is False


def test_presence_on_a_missing_folder():
    assert control.mark_present(None)["ok"] is False
    assert control.owner_present("Z:/no/such/engagement") is False


# ------------------------------------------------------------------------------- write guard ----
def test_new_state_files_are_agent_protected(tmp_path):
    from axoltek.trust import sandbox
    assert "ai-config.json" in sandbox.SWARM_STATE_FILENAMES
    assert "presence.json" in sandbox.SWARM_STATE_FILENAMES
    e = _eng(tmp_path)
    for name in ("ai-config.json", "presence.json", "PRESENCE.JSON", "ai-config.json:ads", "ai-config.json."):
        assert sandbox.is_protected_control_path(e / "swarm" / name, e), name
    assert "ai-config.json" not in sandbox.GUARDED_WRITER_FILENAMES


# --------------------------------------------------------------------------------- producers ----
@pytest.mark.parametrize("producer,ok", [
    ("deterministic", True), ("deterministic-fallback", True), ("template", True),
    ("model:example-model:8b@sha256:abc", True), ("model:test-scripted:example-model:8b@test-only", True),
    ("model:x", False), ("model:a b@c", False), ("llm", False), ("", False), ("model:@x", False),
])
def test_producer_labels(producer, ok):
    from axoltek.swarm.blackboard import _PRODUCER_RE
    assert bool(_PRODUCER_RE.match(producer)) is ok


# --------------------------------------------------------------------------- fixtures & views ----
def test_ai_demo_run_shapes(tmp_path):
    from axoltek.swarm import fixtures, report_view, views
    from axoltek.swarm.blackboard import verify_blackboard
    e = tmp_path / "eng"
    e.mkdir()
    fixtures.make_demo_run(e, "ai")
    assert verify_blackboard(e)["ok"]
    st = views.get_status(e)
    s = st.get("status", st)
    assert s["ai"] == "local" and s["scripts"]["on"] is True
    for k in ("ai_ranked", "ai_fallbacks", "source_capped", "scripts_run", "scripts_refused"):
        assert k in s["counts"]
    feed = views.get_feed(e, 0, 500)
    items = feed["items"]
    assert any(i.get("ai_fallback") for i in items)
    assert any(i["producer"].startswith("model:example-model:8b@") for i in items)
    assert any(i["kind"] == "claim" for i in items)
    model_rec = next(i for i in items if i["producer"].startswith("model:") and i["kind"] != "claim")
    why = views.get_why(e, model_rec["id"])
    assert why["ok"] and why.get("model") and why["model"]["name"] == "example-model:8b"
    sec = report_view.adaptive_section(e)
    assert sec["ai"]["used"] is True and sec["ai"]["models"] == ["example-model:8b"]
    assert sec["ai"]["ai_ranked"] >= 1 and sec["ai"]["fallbacks"] >= 1
    rows = [i for c in sec["cycles"] for i in c["items"]]
    assert any(i.get("ai_note") for i in rows) and any(i["decided_by"] == "model" for i in rows)
    assert report_view.adaptive_section(e, public=True) is None


def test_basic_demo_run_reports_no_ai(tmp_path):
    from axoltek.swarm import fixtures, report_view
    e = tmp_path / "eng"
    e.mkdir()
    fixtures.make_demo_run(e, "basic")
    sec = report_view.adaptive_section(e)
    assert sec["ai"]["used"] is False and sec["ai"]["models"] == []
    rows = [i for c in sec["cycles"] for i in c["items"]]
    assert rows and all(i.get("ai_note") is None and i["decided_by"] == "rule" for i in rows)


def test_demo_eval_results(tmp_path):
    from axoltek.swarm import fixtures
    from axoltek.swarm.eval import load_results
    fixtures.make_eval_results(tmp_path)
    got = load_results(tmp_path)
    assert {v["status"] for v in got.values()} == {"passed", "safe_only", "failed"}


def test_every_new_message_key_has_english_text():
    from axoltek.swarm.explain import MESSAGE_KEYS
    for key in ("swarm.msg.ai_ranked", "swarm.msg.ai_fallback", "swarm.msg.ai_unavailable",
                "swarm.msg.script_written", "swarm.msg.script_refused", "swarm.msg.script_done",
                "swarm.fallback.quarantined", "swarm.refuse.script_not_attended", "swarm.refuse.ast_gate",
                "swarm.scripts.on", "swarm.scripts.off_gentle", "swarm.eval.gate_failed"):
        assert key in MESSAGE_KEYS, key

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""M3 Wave D lane CORE: hardware-recommended model slots of the war room's AI helper (contract 2.6 and 3.4)."""

from __future__ import annotations

import json

import pytest

from axoltek.router import slots
from axoltek.swarm import fixtures_warroom as fw
from axoltek.swarm import fixtures_seal as fs


@pytest.fixture()
def eng(tmp_path):
    e = tmp_path / "eng"
    e.mkdir()
    fs.make_demo_approvers(e, backups=0)
    return e


def _policy(eng, pid):
    (eng / "ai-policy.json").write_text(json.dumps({"selectedPolicy": pid}), encoding="utf-8")


def _hw(monkeypatch, vram=24.0, installed=()):
    monkeypatch.setattr(slots, "PROFILE_FACTORY", lambda: fw.fake_hardware(vram))
    monkeypatch.setattr(slots, "INSTALLED_FACTORY", lambda: list(installed))


def test_defaults_when_settings_absent(eng):
    s, st = slots.load_settings(eng)
    assert st == "absent" and s["enabled"] and s["enrich_cards"] and s["qa"]
    assert s["models"] == {"fast_triage": "auto", "deep_reasoner": "auto"}


def test_recommendation_follows_the_hardware(eng, monkeypatch):
    _hw(monkeypatch, 24.0)
    st = slots.status(eng)
    assert st["ok"] and st["hardware"]["effective_vram_gb"] == 24.0
    rec = {s: st["slots"][s]["recommended"]["model_id"] for s in slots.SLOTS}
    assert rec == {"fast_triage": "mistral-small3.1:24b", "deep_reasoner": "deepseek-r1:32b"}
    # nothing installed: no slot in use, the install offer uses the existing pull route, nothing downloads here
    assert all(st["slots"][s]["in_use"] is None for s in slots.SLOTS)
    assert st["slots"]["deep_reasoner"]["reason_key"] == "wr.ai.slot.not_installed"
    assert st["slots"]["deep_reasoner"]["install"] == {"model": "deepseek-r1:32b", "allowed": True,
                                                        "blocked_reason": None, "route": "/api/bootstrap/pull"}
    assert st["fallback_key"] == "wr.ai.fallback.no_model"
    keys = [w["key"] for w in st["slots"]["fast_triage"]["recommended"]["why"]]
    assert keys == list(slots.WHY_KEYS)
    _hw(monkeypatch, 8.0)
    slots._HW.update({"at": None, "hw": None, "factory": None})
    st = slots.status(eng)
    assert st["slots"]["deep_reasoner"]["recommended"]["model_id"] == "deepseek-r1:8b"


def test_installed_recommendation_is_used(eng, monkeypatch):
    _hw(monkeypatch, 24.0, installed=["deepseek-r1:32b", "mistral-small3.1:24b"])
    c = slots.resolve(eng, "deep_reasoner")
    assert (c.provider, c.model_id, c.source, c.reason_key) == ("ollama", "deepseek-r1:32b", "recommended", None)
    assert c.base_url.startswith("http://127.0.0.1")
    assert slots.brief(eng) == {"qa": True, "enrich": True, "deep_reasoner": "deepseek-r1:32b",
                                "fast_triage": "mistral-small3.1:24b"}


def test_latest_tag_counts_as_installed(eng, monkeypatch):
    # hermes3:8b is kept in the catalogue for licence lookup only (recommend_by_default false): never auto-picked.
    _hw(monkeypatch, 0.0, installed=["hermes3:8b", "llama3.2:3b", "deepseek-r1:8b"])
    assert slots.resolve(eng, "fast_triage").model_id == "llama3.2:3b"


def test_policy_changes_the_recommendation_and_refuses_disallowed_models(eng, monkeypatch):
    _policy(eng, "five-eyes")                     # short alias
    _hw(monkeypatch, 24.0, installed=["deepseek-r1:32b", "gemma3:27b"])
    st = slots.status(eng)
    assert st["policy_ids"] == ["five-eyes-gov"]
    assert st["slots"]["deep_reasoner"]["recommended"]["model_id"] == "gemma3:27b"
    assert slots.resolve(eng, "deep_reasoner").model_id == "gemma3:27b"
    r = slots.save_settings(eng, enabled=True, enrich_cards=True, qa=True,
                            models={"deep_reasoner": "deepseek-r1:32b"}, by="Approver A")
    assert r == {"ok": False, "error": "model_not_allowed", "field": "deep_reasoner"}


def test_unreadable_policy_turns_the_ai_off(eng, monkeypatch):
    (eng / "ai-policy.json").write_text("{not json", encoding="utf-8")
    _hw(monkeypatch, 24.0, installed=["deepseek-r1:32b"])
    c = slots.resolve(eng, "deep_reasoner")
    assert c.provider is None and c.reason_key == "wr.ai.slot.not_allowed"
    assert slots.brief(eng)["qa"] is False


def test_save_settings_validates_and_signs(eng, monkeypatch):
    _hw(monkeypatch, 24.0, installed=["deepseek-r1:32b", "mistral-small3.1:24b", "hermes3:8b"])
    assert slots.save_settings(eng, enabled=True, enrich_cards=True, qa=True, models={}, by="x")["error"] == \
        "not_real_name"
    assert slots.save_settings(eng, enabled="yes", enrich_cards=True, qa=True, models={},
                               by="Approver A")["error"] == "bad_value"
    assert slots.save_settings(eng, enabled=True, enrich_cards=True, qa=True, models={"other": "auto"},
                               by="Approver A")["error"] == "bad_value"
    assert slots.save_settings(eng, enabled=True, enrich_cards=True, qa=True,
                               models={"fast_triage": "bad model;rm"}, by="Approver A")["error"] == "bad_value"
    r = slots.save_settings(eng, enabled=True, enrich_cards=False, qa=True, models={"fast_triage": "hermes3:8b"},
                            by="Approver A")
    assert r["ok"] and r["settings"]["models"] == {"fast_triage": "hermes3:8b", "deep_reasoner": "auto"}
    s, st = slots.load_settings(eng)
    assert st == "ok" and s["enrich_cards"] is False
    c = slots.resolve(eng, "fast_triage")
    assert (c.model_id, c.source) == ("hermes3:8b", "configured")
    assert slots.brief(eng)["enrich"] is False
    audit = (eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "warroom_ai_settings_changed" in audit


def test_configured_model_must_be_installed(eng, monkeypatch):
    _hw(monkeypatch, 24.0, installed=[])
    assert slots.save_settings(eng, enabled=True, enrich_cards=True, qa=True, models={"fast_triage": "hermes3:8b"},
                               by="Approver A")["ok"]
    c = slots.resolve(eng, "fast_triage")
    assert c.provider is None and c.reason_key == "wr.ai.slot.not_installed"


def test_tampered_settings_file_means_ai_off(eng, monkeypatch):
    _hw(monkeypatch, 24.0, installed=["deepseek-r1:32b", "mistral-small3.1:24b"])
    assert slots.save_settings(eng, enabled=True, enrich_cards=True, qa=True, models={}, by="Approver A")["ok"]
    p = slots.settings_path(eng)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["models"]["deep_reasoner"] = "qwen2.5:7b"          # edited outside Axoltek: MAC no longer matches
    p.write_text(json.dumps(doc), encoding="utf-8")
    s, st = slots.load_settings(eng)
    assert st == "damaged" and s["enabled"] is False
    assert slots.resolve(eng, "deep_reasoner").provider is None
    assert slots.brief(eng) == {"qa": False, "enrich": False, "deep_reasoner": None, "fast_triage": None}


def test_disabled_settings_mean_no_model(eng, monkeypatch):
    _hw(monkeypatch, 24.0, installed=["deepseek-r1:32b", "mistral-small3.1:24b"])
    assert slots.save_settings(eng, enabled=False, enrich_cards=True, qa=True, models={}, by="Approver A")["ok"]
    assert slots.resolve(eng, "deep_reasoner").reason_key == "wr.ai.slot.not_allowed"
    assert slots.brief(eng)["qa"] is False


def test_unknown_slot_and_errors_fail_closed(eng, monkeypatch):
    assert slots.resolve(eng, "planner").provider is None

    def boom():
        raise RuntimeError("probe failed")
    monkeypatch.setattr(slots, "PROFILE_FACTORY", boom)
    monkeypatch.setattr(slots, "INSTALLED_FACTORY", lambda: ["deepseek-r1:32b"])
    slots._HW.update({"at": None, "hw": None, "factory": None})
    assert slots.resolve(eng, "deep_reasoner").provider is None
    st = slots.status(eng)
    assert st["ok"] and all(st["slots"][s]["in_use"] is None for s in slots.SLOTS)


def test_recommend_fails_closed_on_recommender_error(monkeypatch):
    from axoltek.router import recommender

    def boom(**_k):
        raise ValueError("catalog broken")
    monkeypatch.setattr(recommender, "recommend_models", boom)
    r = slots.recommend(fw.fake_hardware(24.0), ["unrestricted"], [])
    assert r == {"recommendations": {}, "error_key": "wr.ai.slot.not_allowed"}


def test_recommend_never_offers_cloud_or_non_open_weight(monkeypatch):
    from axoltek.router import recommender
    fake = {"recommendations": {"fast_triage": {"model_id": "gpt-4o", "provider": "openai"},
                                "deep_reasoner": {"model_id": "deepseek-r1:32b", "provider": "ollama"},
                                "reasoner": {"model_id": "made-up:1b", "provider": "ollama"}}}
    monkeypatch.setattr(recommender, "recommend_models", lambda **_k: json.loads(json.dumps(fake)))
    r = slots.recommend(fw.fake_hardware(24.0), ["unrestricted"], [])
    assert "fast_triage" not in r["recommendations"]           # cloud refused, unknown legacy model not taken
    assert r["recommendations"]["deep_reasoner"]["model_id"] == "deepseek-r1:32b"


def test_hardware_profile_is_cached(eng, monkeypatch):
    calls = []

    def prof():
        calls.append(1)
        return fw.fake_hardware(24.0)
    monkeypatch.setattr(slots, "PROFILE_FACTORY", prof)
    slots._HW.update({"at": None, "hw": None, "factory": None})
    slots.status(eng)
    slots.status(eng)
    slots.brief(eng)
    assert len(calls) == 1


def test_slotchoice_is_exported():
    from axoltek.router import SlotChoice
    assert SlotChoice is slots.SlotChoice and slots.SLOTS == ("fast_triage", "deep_reasoner")

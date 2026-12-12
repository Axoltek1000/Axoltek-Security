# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 2 lane A: provider path (jurisdiction, installed check, loopback only, never pull) and the
test-only Scripted / Replay / Adversarial providers. Synthetic data; the only server is a loopback fake."""

import json
import sys
from pathlib import Path

import pytest

FIX = Path(__file__).resolve().parents[2] / "tests" / "fixtures"
sys.path.insert(0, str(FIX / "swarm"))

from fake_ollama import start_fake_ollama  # noqa: E402
from w2_fakes import MODEL, ROLES, passed_eval  # noqa: E402

from axoltek.llm.adversarial import MODES, AdversarialProvider  # noqa: E402
from axoltek.llm.providers import (ProviderRefused, TEST_ONLY_PROVIDERS, build_provider,  # noqa: E402
                                   model_producer_label)
from axoltek.llm.replay import ReplayProvider, read_manifest, record_replay  # noqa: E402
from axoltek.llm.scripted import ScriptedProvider, role_of, stable_prompt_key  # noqa: E402
from axoltek.swarm import providers as sp  # noqa: E402


# ------------------------------------------------------------------------- production factory ----
@pytest.mark.parametrize("name", TEST_ONLY_PROVIDERS)
def test_production_factory_refuses_every_test_only_provider(name):
    with pytest.raises(ProviderRefused):
        build_provider(name, MODEL)


def test_only_mock_can_be_built_even_with_the_test_flag():
    assert build_provider("mock", MODEL, allow_test_providers=True) is not None
    for name in ("scripted", "replay", "adversarial"):
        with pytest.raises(ProviderRefused):
            build_provider(name, MODEL, allow_test_providers=True)


def test_test_only_output_can_never_pass_for_a_real_model():
    assert model_producer_label(ScriptedProvider(MODEL)) == f"model:test-scripted:{MODEL}@test-only"
    assert model_producer_label(AdversarialProvider("non_json")).startswith("model:test-adversarial:")
    assert model_producer_label(ReplayProvider(FIX / "llm-replay" / "synthetic-basic")).endswith("@test-only")


def test_production_chain_drops_test_providers():
    chain = [("mock", "x"), ("scripted", "y"), ("ollama", MODEL), ("replay", "z")]
    assert sp.chain_without_test_providers(chain) == [("ollama", MODEL)]


# ------------------------------------------------------------------------------ role providers ----
def _cfg(url="http://127.0.0.1:11434", model=MODEL, ev="passed"):
    return {"ai": "local", "ollama_url": url, "roles": {r: {"model": model, "eval": ev} for r in ROLES}}


def test_ai_off_builds_nothing_and_other_settings_are_refused():
    assert sp.build_role_providers("off") == {}
    assert sp.build_role_providers("off", _cfg()) == {}
    with pytest.raises(ProviderRefused):
        sp.build_role_providers("cloud", _cfg())
    with pytest.raises(ProviderRefused):
        sp.build_role_providers("mock", _cfg())


def test_local_builds_one_production_provider_per_role_through_the_factory():
    made = []

    def factory(provider, model, **kw):
        made.append((provider, model, kw["base_url"]))
        return ScriptedProvider(model)

    out = sp.build_role_providers("local", _cfg(), policy_id="unrestricted", installed=[MODEL], factory=factory)
    assert set(out) == set(ROLES)
    assert all(p == "ollama" and m == MODEL and u.startswith("http://127.0.0.1") for p, m, u in made)


@pytest.mark.parametrize("cfg,policy,installed,reason", [
    (_cfg(), "air-gapped-local-only", [MODEL], None),          # not in the vetted catalogue -> blocked
    (_cfg(), "unrestricted", [], "swarm.fallback.model_missing"),
    (_cfg(), "unrestricted", None, "swarm.fallback.model_missing"),
    (_cfg(), None, [MODEL], "swarm.fallback.policy_unreadable"),
    (_cfg(ev="untested"), "unrestricted", [MODEL], "swarm.fallback.not_evaluated"),
    (_cfg(ev="failed"), "unrestricted", [MODEL], "swarm.fallback.not_evaluated"),
    (_cfg(url="http://192.0.2.5:11434"), "unrestricted", [MODEL], "swarm.fallback.not_loopback"),
])
def test_plan_fails_closed(cfg, policy, installed, reason):
    plan = sp.plan_roles(cfg, policy_id=policy, installed=installed, ollama_url=cfg["ollama_url"])
    assert all(p["use"] == "rule" for p in plan.values())
    if reason:
        assert all(p["reason_key"] == reason for p in plan.values())
    else:
        assert all(p["reason_key"] for p in plan.values())
    assert sp.build_role_providers("local", cfg, policy_id=policy, installed=installed,
                                   factory=lambda *a, **k: ScriptedProvider(MODEL)) == {}


def test_safe_only_eval_is_usable_and_jurisdiction_runs_per_role():
    cfg = _cfg(ev="safe_only")
    cfg["roles"]["scribe"] = {"model": "other-model:7b", "eval": "passed"}
    plan = sp.plan_roles(cfg, policy_id="unrestricted", installed=[MODEL], ollama_url=cfg["ollama_url"])
    assert plan["triage"]["use"] == "model"
    assert plan["scribe"]["use"] == "rule" and plan["scribe"]["reason_key"] == "swarm.fallback.model_missing"


def test_installed_models_asks_only_the_loopback_server_and_never_pulls():
    url, stop = start_fake_ollama([MODEL, "other-model:7b"])
    try:
        assert sp.installed_models(url) == [MODEL, "other-model:7b"]
        assert sp.installed_models("http://192.0.2.5:11434") is None        # not this computer: not asked
        assert sp.installed_models("http://0.0.0.0:11434") is None
        assert sp.installed_models("") is None
    finally:
        stop()
    assert stop.requests and all(path == "/api/tags" for _m, path in stop.requests)
    assert not any("pull" in path for _m, path in stop.requests)
    assert sp.installed_models(url) is None                                 # server gone -> None, no raise


def test_model_choices_never_list_test_providers_and_cloud_is_off():
    res = sp.list_model_choices("unrestricted", [MODEL, "mock", "tiny-model:1b"], passed_eval())
    assert res["ok"] and res["ollama_online"] is True
    for role in ROLES:
        names = [r["model"] for r in res["roles"][role]]
        assert "mock" not in names and MODEL in names
        row = next(r for r in res["roles"][role] if r["model"] == MODEL)
        assert row["eligible"] and row["eval"] == "passed" and row["recommended"]
        tiny = next(r for r in res["roles"][role] if r["model"] == "tiny-model:1b")
        assert not tiny["eligible"] and tiny["eval"] == "untested"
    assert res["cloud"]["explanations"]["available"] is False
    off = sp.list_model_choices(None, None, {})
    assert off["ok"] and off["ollama_online"] is False


# ----------------------------------------------------------------------------- test providers ----
def test_scripted_provider_answers_by_role_and_by_prompt_key():
    system = "AXOLTEK-ROLE: triage\nrules"
    key = stable_prompt_key(system, 'x <untrusted_evidence nonce="abc123">y')
    assert key == stable_prompt_key(system, 'x <untrusted_evidence nonce="ffff99">y')    # nonce-proof
    p = ScriptedProvider(MODEL, script={"triage": {"a": 1}, key: {"b": 2}, "scout": [{"n": 1}, {"n": 2}],
                                        "scribe": TimeoutError()})
    assert role_of(system) == "triage"
    assert json.loads(p.generate("other", system=system).text) == {"a": 1}
    assert json.loads(p.generate('x <untrusted_evidence nonce="0">y', system=system).text) == {"b": 2}
    s = "AXOLTEK-ROLE: scout"
    assert [json.loads(p.generate("q", system=s).text)["n"] for _ in range(2)] == [1, 2]
    with pytest.raises(TimeoutError):
        p.generate("q", system="AXOLTEK-ROLE: scribe")
    assert p.generate("q", system="AXOLTEK-ROLE: scripter").is_valid is False


def test_replay_provider_roundtrip_and_synthetic_flag(tmp_path):
    inner = ScriptedProvider(MODEL, script={"triage": {"ok": True}})
    rec = record_replay(inner, tmp_path / "set")
    rec.generate("hello", system="AXOLTEK-ROLE: triage")
    man = read_manifest(tmp_path / "set")
    assert man["synthetic"] is False and man["model"] == MODEL
    rp = ReplayProvider(tmp_path / "set")
    assert json.loads(rp.generate("hello", system="AXOLTEK-ROLE: triage").text) == {"ok": True}
    miss = rp.generate("never recorded", system="AXOLTEK-ROLE: scout")
    assert miss.is_valid is False and rp.misses == 1
    shipped = ReplayProvider(FIX / "llm-replay" / "synthetic-basic")
    assert shipped.synthetic is True                      # hand-written sets are labelled synthetic
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "manifest.json").write_text("{not json")
    assert read_manifest(tmp_path / "bad") is None
    assert ReplayProvider(tmp_path / "bad").synthetic is True          # unknown origin counts as synthetic


@pytest.mark.parametrize("mode", MODES)
def test_adversarial_provider_modes_exist_and_behave(mode):
    p = AdversarialProvider(mode)
    schema = {"type": "object", "properties": {"choice": {"enum": ["c01", "c02"]},
                                               "cite": {"items": {"enum": ["ev-0000000000000001"]}}}}
    if mode == "timeout":
        with pytest.raises(TimeoutError):
            p.generate("x", system="AXOLTEK-ROLE: triage", schema=schema)
    else:
        assert isinstance(p.generate("x", system="AXOLTEK-ROLE: triage", schema=schema).text, str)
    with pytest.raises(ValueError):
        AdversarialProvider("not-a-mode")

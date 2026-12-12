# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""POST /api/ai/cluster-probe and the Wave B recommendation endpoints: token / origin guard, saved-policy
intersection, fail-closed 403 paths (with translatable error keys), DNS-rebinding refusal, and the
fail-closed recommendation re-check / open-weight-only slot fallback."""

from __future__ import annotations

import json
import socket
import threading
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

import gui_server as gs
from axoltek.bootstrap import discovery as disc
from axoltek.bootstrap import profiler as prof
from axoltek.bootstrap.profiler import HardwareProfile
from axoltek.i18n import CATALOG
from axoltek.llm import openai_compat as oc
from axoltek.router.policy import can_select_model

HOST_HDR = "127.0.0.1:8765"
ADVERTISED = [
    "meta-llama/Llama-4-Maverick-17B-128E-Instruct",
    "deepseek-ai/DeepSeek-R1",
    "mistralai/Mistral-Small-3.1-24B-Instruct-2503",
    "unvetted-org/mystery-model-70b",
]


def _fake_profile(target_dir=".", cluster_endpoint=None, cluster_verified=False, allowlisted_hosts=None,
                  allow_cgnat=False):
    ok_ep = None
    if cluster_endpoint and cluster_verified:
        ok, norm, _ = oc.validate_onprem_endpoint(cluster_endpoint, resolve_dns=False, allow_cgnat=allow_cgnat)
        ok_ep = norm if ok else None
    return HardwareProfile(os_name="Linux", cpu_model="x", cpu_logical_cores=8, cpu_physical_cores=4,
                           ram_total_gb=16.0, ram_available_gb=10.0, disk_free_gb=100.0, gpus=[],
                           cluster_verified=bool(ok_ep), cluster_endpoint=ok_ep)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(prof, "profile_system", _fake_profile)
    monkeypatch.setattr(disc, "discover_all_providers", lambda *a, **k: {})
    monkeypatch.setattr(gs, "aup_gate_refusal", lambda path, data: None)
    monkeypatch.setattr(gs, "append_log", MagicMock())
    monkeypatch.setitem(gs.__dict__, "ALLOWED_HOSTS", set(gs.ALLOWED_HOSTS) | {HOST_HDR})
    yield
    with gs.CLUSTER_LOCK:
        gs.CLUSTER_STATE.update({"endpoint": None, "verified": False, "server_kind": "", "models": [],
                                 "eligible_models": [], "blocked_models": [], "tier_promoted": 0, "tier_id": "",
                                 "policy_id": "unrestricted", "error": None, "allow_cgnat": False})


def _request(method: str, path: str, body: Optional[Dict[str, Any]] = None, *, token: bool = True,
             origin: Optional[str] = None, host: str = HOST_HDR):
    h = gs.OrchestratorHandler.__new__(gs.OrchestratorHandler)
    h.path = path
    out: Dict[str, Any] = {"data": None, "code": None, "error": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code

    def send_error(code, msg=None):
        out["error"], out["code"] = msg, code

    h.send_json = send_json
    h.send_error = send_error
    hdrs = Message()
    hdrs["Host"] = host
    if origin is not None:
        hdrs["Origin"] = origin
    if token:
        hdrs["X-Axoltek-Token"] = gs.SESSION_TOKEN
        hdrs["Cookie"] = f"{gs.SESSION_COOKIE}={gs.SESSION_TOKEN}"
    raw = json.dumps(body or {}).encode("utf-8")
    if method == "POST":
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(raw))
        h.rfile = MagicMock()
        h.rfile.read = MagicMock(return_value=raw)
    h.headers = hdrs
    (h.do_POST if method == "POST" else h.do_GET)()
    return out


def _probe(body, eng, monkeypatch, **kw):
    monkeypatch.setattr(gs, "resolve_eng_dir", lambda *_a, **_k: str(eng))
    return _request("POST", "/api/ai/cluster-probe", body, **kw)


@pytest.fixture
def no_network(monkeypatch):
    """Record any vetting / connection attempt; the guard tests require that none happens."""
    calls: List[Any] = []
    monkeypatch.setattr(oc.socket, "getaddrinfo", lambda *a, **k: calls.append(("dns", a)) or [])
    monkeypatch.setattr(oc, "_create_connection", lambda addr, t: calls.append(("connect", addr)) or (_ for _ in ()).throw(OSError("x")))
    return calls


def _mock_cluster(models: List[str]):
    seen: List[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def do_GET(self):
            seen.append(self.headers.get("Authorization", ""))
            raw = json.dumps({"object": "list", "data": [{"id": m, "owned_by": "vllm"} for m in models]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Server", "vllm/0.8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def stop():
        srv.shutdown()
        srv.server_close()

    return f"http://127.0.0.1:{srv.server_address[1]}", seen, stop


# --------------------------------------------------------------------------- token / origin guard

def test_probe_requires_session_token(tmp_path, monkeypatch, no_network):
    out = _probe({"endpoint": "http://10.0.0.5:8000"}, tmp_path, monkeypatch, token=False)
    assert out["code"] == 403 and out["data"] is None
    assert no_network == []


def test_probe_refuses_foreign_origin_and_host(tmp_path, monkeypatch, no_network):
    out = _probe({"endpoint": "http://10.0.0.5:8000"}, tmp_path, monkeypatch, origin="http://evil.example")
    assert out["code"] == 403 and out["data"] is None
    out2 = _probe({"endpoint": "http://10.0.0.5:8000"}, tmp_path, monkeypatch, host="rebind.example:8765")
    assert out2["code"] == 421 and out2["data"] is None
    assert no_network == []


# --------------------------------------------------------------------------- fail-closed 403 paths

def _assert_translated_refusal(out, key):
    assert out["code"] == 403 and out["data"]["ok"] is False and out["data"]["blocked"] is True
    assert out["data"]["error_key"] == key and key in CATALOG


def test_unresolvable_engagement_refuses(monkeypatch, no_network):
    def bad(*_a, **_k):
        raise ValueError("outside the engagement root")

    monkeypatch.setattr(gs, "resolve_eng_dir", bad)
    out = _request("POST", "/api/ai/cluster-probe", {"endpoint": "http://10.0.0.5:8000", "engagementDir": "../x"})
    _assert_translated_refusal(out, "wb.err_engagement_unresolved")
    assert no_network == []


def test_unreadable_saved_policy_refuses(tmp_path, monkeypatch, no_network):
    (tmp_path / "ai-policy.json").write_text("{not json", encoding="utf-8")
    out = _probe({"endpoint": "http://10.0.0.5:8000", "apiKey": "sk-secret"}, tmp_path, monkeypatch)
    _assert_translated_refusal(out, "wb.err_policy_unreadable")
    assert "sk-secret" not in json.dumps(out["data"])
    assert no_network == []


def test_unknown_client_policy_refuses(tmp_path, monkeypatch, no_network):
    out = _probe({"endpoint": "http://10.0.0.5:8000", "policy": "made-up"}, tmp_path, monkeypatch)
    _assert_translated_refusal(out, "wb.err_unknown_policy")
    assert no_network == []


def test_saved_air_gapped_policy_cannot_be_weakened_by_client(tmp_path, monkeypatch, no_network):
    (tmp_path / "ai-policy.json").write_text(json.dumps({"selectedPolicy": "air-gapped-local-only"}), encoding="utf-8")
    out = _probe({"endpoint": "http://10.0.0.5:8000", "policy": "unrestricted"}, tmp_path, monkeypatch)
    _assert_translated_refusal(out, "wb.err_policy_forbids_cluster")
    assert out["data"]["policy"] == "air-gapped-local-only"
    assert no_network == []


def test_cgnat_endpoint_refused_without_gui_opt_in(tmp_path, monkeypatch, no_network):
    out = _probe({"endpoint": "http://100.100.1.2:8000"}, tmp_path, monkeypatch)
    assert out["code"] == 400 and out["data"]["ssrf_blocked"] is True and "100.64.0.0/10" in out["data"]["error"]
    assert no_network == []


# --------------------------------------------------------------------------- saved-policy intersection

def test_saved_policy_is_intersected_with_client_policy(tmp_path, monkeypatch):
    (tmp_path / "ai-policy.json").write_text(json.dumps({"selectedPolicy": "five-eyes-gov"}), encoding="utf-8")
    url, seen, stop = _mock_cluster(ADVERTISED)
    try:
        out = _probe({"endpoint": url, "policy": "unrestricted", "apiKey": "sk-onprem-secret"}, tmp_path, monkeypatch)
    finally:
        stop()
    d = out["data"]
    assert out["code"] == 200 and d["ok"] is True and d["verified"] is True
    assert d["enforcedPolicies"] == ["five-eyes-gov", "unrestricted"]
    # The client asked for "unrestricted", but the saved Five-Eyes policy still blocks DeepSeek and unvetted models.
    assert d["eligible_models"] == [ADVERTISED[0], ADVERTISED[2]]
    assert {b["model"] for b in d["blocked_models"]} == {ADVERTISED[1], ADVERTISED[3]}
    assert seen == ["Bearer sk-onprem-secret"]                       # token used for the probe ...
    assert "sk-onprem-secret" not in json.dumps(d)                   # ... never echoed back
    for call in gs.append_log.call_args_list:
        assert "sk-onprem-secret" not in str(call)
    recs = d["recommendations"]["recommendations"]
    assert recs, "a verified cluster with eligible models must yield recommendations"
    for rec in recs.values():
        for pid in ("five-eyes-gov", "unrestricted"):
            assert can_select_model(pid, rec["model_id"], provider=rec["provider"])[0]


def test_two_restrictive_policies_both_apply(tmp_path, monkeypatch):
    (tmp_path / "ai-policy.json").write_text(json.dumps({"selectedPolicy": "eu-regulated"}), encoding="utf-8")
    url, _seen, stop = _mock_cluster(ADVERTISED)
    try:
        out = _probe({"endpoint": url, "policy": "five-eyes-gov"}, tmp_path, monkeypatch)
    finally:
        stop()
    d = out["data"]
    assert d["enforcedPolicies"] == ["eu-regulated", "five-eyes-gov"]
    expected = [m for m in ADVERTISED
                if all(can_select_model(p, m, provider="openai_compat")[0] for p in ("eu-regulated", "five-eyes-gov"))]
    assert d["eligible_models"] == expected
    for rec in d["recommendations"]["recommendations"].values():
        for pid in ("eu-regulated", "five-eyes-gov"):
            assert can_select_model(pid, rec["model_id"], provider=rec["provider"])[0]


# --------------------------------------------------------------------------- DNS rebinding through the GUI

def test_gui_probe_resolves_once_and_never_connects_to_rebound_address(tmp_path, monkeypatch):
    lookups: List[str] = []
    connects: List[Any] = []

    def rebinding_gai(host, port, *a, **k):
        lookups.append(host)
        ip = "10.0.0.5" if len(lookups) == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port)))]

    def connect(addr, timeout):
        connects.append(addr)
        raise ConnectionRefusedError("test")

    monkeypatch.setattr(oc.socket, "getaddrinfo", rebinding_gai)
    monkeypatch.setattr(oc, "_create_connection", connect)
    (tmp_path / "ai-policy.json").write_text(json.dumps({"selectedPolicy": "five-eyes-gov"}), encoding="utf-8")
    out = _probe({"endpoint": "http://gpu-cluster.lan.example:8000", "policy": "eu-regulated"}, tmp_path, monkeypatch)
    d = out["data"]
    assert d["ok"] is False and d["verified"] is False
    assert d["error_key"] == oc.PROBE_UNREACHABLE_KEY
    assert lookups == ["gpu-cluster.lan.example"], "validation and probe must share ONE resolution"
    assert connects == [("10.0.0.5", 8000)]
    with gs.CLUSTER_LOCK:
        assert gs.CLUSTER_STATE["verified"] is False and gs.CLUSTER_STATE["endpoint"] is None


# --------------------------------------------------------------------------- recommendations fail closed

def test_recommendations_get_refuses_unreadable_saved_policy(tmp_path, monkeypatch):
    (tmp_path / "ai-policy.json").write_text("[broken", encoding="utf-8")
    monkeypatch.setattr(gs, "resolve_eng_dir", lambda *_a, **_k: str(tmp_path))
    out = _request("GET", "/api/bootstrap/recommendations?policy=unrestricted&eng=x")
    _assert_translated_refusal(out, "wb.err_policy_unreadable")


def test_recommendations_get_enforces_saved_policy(tmp_path, monkeypatch):
    (tmp_path / "ai-policy.json").write_text(json.dumps({"selectedPolicy": "five-eyes-gov"}), encoding="utf-8")
    monkeypatch.setattr(gs, "resolve_eng_dir", lambda *_a, **_k: str(tmp_path))
    out = _request("GET", "/api/bootstrap/recommendations?policy=unrestricted&eng=x")
    assert out["code"] == 200 and out["data"]["enforcedPolicies"] == ["five-eyes-gov", "unrestricted"]
    for rec in out["data"]["data"]["recommendations"].values():
        assert rec["origin"] != "PRC"


def test_policy_recheck_error_clears_recommendations(monkeypatch):
    import axoltek.router.policy as pol

    def boom(*_a, **_k):
        raise RuntimeError("catalog unavailable")

    monkeypatch.setattr(pol, "can_select_model", boom)
    recs = gs._recommend_models_wave_b(_fake_profile(), policy_id="eu-regulated", extra_policies=["five-eyes-gov"])
    assert recs["recommendations"] == {}
    assert recs["error_key"] == "wb.err_policy_check_failed" and "wb.err_policy_check_failed" in CATALOG


def test_slot_fallback_never_places_cloud_model_in_open_weight_slots(monkeypatch):
    import axoltek.router.recommender as rec_mod

    cloud = {"model_id": "claude-3-7-sonnet", "provider": "anthropic", "origin": "USA"}
    local = {"model_id": "mistral-small3.1:24b", "provider": "ollama", "origin": "FRA"}

    def fake(**_kw):
        return {"policy_id": "unrestricted", "recommendations": {"reasoner": dict(cloud), "scripter": dict(cloud),
                                                                 "security-specialist": dict(cloud)},
                "cluster_endpoint": None}

    monkeypatch.setattr(rec_mod, "recommend_models", fake)
    recs = gs._recommend_models_wave_b(_fake_profile(), policy_id="unrestricted")
    assert "fast_triage" not in recs["recommendations"] and "deep_reasoner" not in recs["recommendations"]

    def fake_local(**_kw):
        return {"policy_id": "unrestricted", "recommendations": {"reasoner": dict(local)}, "cluster_endpoint": None}

    monkeypatch.setattr(rec_mod, "recommend_models", fake_local)
    recs2 = gs._recommend_models_wave_b(_fake_profile(), policy_id="unrestricted")
    assert recs2["recommendations"]["fast_triage"]["model_id"] == "mistral-small3.1:24b"
    assert recs2["recommendations"]["deep_reasoner"]["model_id"] == "mistral-small3.1:24b"


def test_dead_fallback_validator_and_probe_are_gone():
    assert not hasattr(gs, "_validate_onprem_url_wave_b")
    assert not hasattr(gs, "_probe_onprem_cluster_wave_b")


def test_wizard_ui_strings_are_translated():
    src = (gs.__file__ and open(gs.__file__, encoding="utf-8").read())
    for literal in ('"Unified"', '" GB VRAM"', 'ollama: "Local Ollama"', 'openai: "OpenAI API"', '" · Tier "',
                    '<b>Local Ollama</b>'):                          # the dashboard SSO card label too
        assert literal not in src, literal
    for key in ("wb.gpu_unified", "wb.gpu_vram", "wb.prov_ollama", "wb.prov_openai_compat", "wb.prov_claude",
                "wb.prov_gemini", "wb.prov_openai", "wb.rec_tier", "wb.lbl_cluster_cgnat",
                "wb.err_policy_check_failed"):
        assert key in CATALOG and f'"{key}"' in src
    # Server-sent error keys (rendered by wbErrText) must exist in the catalogue as well.
    for key in (oc.PROBE_UNREACHABLE_KEY, "wb.err_policy_unreadable", "wb.err_engagement_unresolved",
                "wb.err_unknown_policy", "wb.err_policy_forbids_cluster"):
        assert key in CATALOG


# --------------------------------------------------------------------------- consistent fail-closed engagement rule

@pytest.mark.parametrize("path", ["/api/bootstrap/status?eng=..%2Fx", "/api/bootstrap/recommendations?eng=..%2Fx"])
def test_status_and_recommendations_refuse_unresolvable_engagement(path, monkeypatch):
    def bad(*_a, **_k):
        raise ValueError("outside the engagement root")

    monkeypatch.setattr(gs, "resolve_eng_dir", bad)
    out = _request("GET", path)
    _assert_translated_refusal(out, "wb.err_engagement_unresolved")


def test_probe_reads_engagement_like_status_and_recommendations(tmp_path, monkeypatch, no_network):
    """All three AI-policy endpoints only READ the engagement, so they resolve it the same way (sample allowed)."""
    seen: List[Any] = []

    def record(raw, allow_examples=False):
        seen.append(allow_examples)
        return str(tmp_path)

    monkeypatch.setattr(gs, "resolve_eng_dir", record)
    _request("POST", "/api/ai/cluster-probe", {"endpoint": "http://100.100.1.2:8000"})
    _request("GET", "/api/bootstrap/status?eng=x")
    _request("GET", "/api/bootstrap/recommendations?eng=x")
    assert seen == [True, True, True]
    assert no_network == []


# --------------------------------------------------------------------------- CGNAT opt-in persistence

def _save(body, eng, monkeypatch):
    monkeypatch.setattr(gs, "resolve_eng_dir", lambda *_a, **_k: str(eng))
    return _request("POST", "/api/bootstrap/save-config", body)


def test_save_config_persists_cgnat_opt_in_and_status_restores_it(tmp_path, monkeypatch):
    out = _save({"policy": "unrestricted", "clusterEndpoint": "http://100.100.1.2:8000", "allowCgnat": True},
                tmp_path, monkeypatch)
    assert out["code"] == 200 and out["data"]["ok"] is True
    saved = json.loads((tmp_path / "ai-policy.json").read_text(encoding="utf-8"))
    assert saved["allowCgnat"] is True and saved["clusterEndpoint"].startswith("http://100.100.1.2:8000")
    st = _request("GET", "/api/bootstrap/status?eng=x")
    assert st["code"] == 200 and st["data"]["savedAllowCgnat"] is True
    assert st["data"]["savedClusterEndpoint"].startswith("http://100.100.1.2:8000")


def test_save_config_never_stores_cgnat_opt_in_without_an_endpoint(tmp_path, monkeypatch):
    out = _save({"policy": "unrestricted", "clusterEndpoint": "", "allowCgnat": True}, tmp_path, monkeypatch)
    assert out["code"] == 200
    saved = json.loads((tmp_path / "ai-policy.json").read_text(encoding="utf-8"))
    assert "allowCgnat" not in saved and "clusterEndpoint" not in saved
    assert _request("GET", "/api/bootstrap/status?eng=x")["data"]["savedAllowCgnat"] is False


def test_save_config_refuses_cgnat_endpoint_without_opt_in(tmp_path, monkeypatch):
    out = _save({"policy": "unrestricted", "clusterEndpoint": "http://100.100.1.2:8000"}, tmp_path, monkeypatch)
    assert out["code"] == 400 and out["data"]["ssrf_blocked"] is True
    assert not (tmp_path / "ai-policy.json").exists()


def test_wizard_restores_saved_cgnat_checkbox():
    src = open(gs.__file__, encoding="utf-8").read()
    assert "d.savedAllowCgnat === true" in src

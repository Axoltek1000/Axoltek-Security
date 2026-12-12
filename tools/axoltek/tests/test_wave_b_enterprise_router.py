# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave B Enterprise Router, 5-Tier Multi-GPU Profiler & SSRF-Hardened On-Prem Cluster Tests.

Covers:
1. All 5 hardware tiers (Tier 0 Edge/CPU -> Tier 4 Fortune-500 Cluster, 3B -> 671B MoE).
2. Multi-GPU summed VRAM (NVIDIA + AMD ROCm), max_single_vram_gb, gpu_count, and Apple Silicon
   Unified Memory (~75% usable weight allocation).
3. Capability-weighted recommender scoring plus explicit ``fast_triage`` (Watcher) and
   ``deep_reasoner`` (War-Room Commander) slots alongside legacy roles.
4. Server-side jurisdiction policy enforcement across every tier and backend (``ollama`` and
   ``openai_compat``, including HuggingFace repo ID aliases and fail-closed unknown policies).
5. Adversarial SSRF boundary tests (AWS/GCP/Azure/Alibaba/Oracle metadata IPs, 169.254.0.0/16,
   IPv4-mapped IPv6, NAT64, integer/hex/octal obfuscation, non-http/https schemes, 302 redirect
   bounce attacks, and HTTP_PROXY bypass verification).
6. Ephemeral loopback mock ``vLLM`` / ``SGLang`` OpenAI-compatible server discovery, completion,
   ``<think>`` block stripping, secret redaction, and end-to-end swarm ``ai_config`` / ``providers``
   / ``modelcall`` integration.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

import pytest

from axoltek.bootstrap.discovery import discover_all_providers, probe_openai_compat
from axoltek.bootstrap.profiler import (
    MODEL_TIERS,
    TIER_0_EDGE_CPU,
    TIER_1_WORKSTATION_GPU,
    TIER_2_HEAVY_WORKSTATION,
    TIER_3_ENTERPRISE_SERVER,
    TIER_4_FORTUNE500_CLUSTER,
    GpuDevice,
    HardwareProfile,
    compute_hardware_tier,
    compute_model_tier,
    parse_nvidia_smi_output,
    parse_rocm_smi_output,
    probe_openai_compat_cluster,
    validate_onprem_endpoint,
)
from axoltek.llm.openai_compat import PROBE_UNREACHABLE_ERROR, PROBE_UNREACHABLE_KEY, OpenAiCompatProvider
from axoltek.llm.providers import ProviderRefused, build_provider
from axoltek.router.policy import can_pull_model, can_select_model, load_policy_profiles, resolve_policy_profile
from axoltek.router.recommender import load_model_catalog, recommend_models, recommendable_by_default
from axoltek.swarm import ai_config as ac
from axoltek.swarm import providers as sp
from axoltek.swarm.modelcall import ModelSession, rank


def _make_hw(
    gpus: List[GpuDevice],
    ram_total_gb: float = 64.0,
    ram_avail_gb: float = 48.0,
    os_name: str = "Linux",
    cluster_verified: bool = False,
    cluster_endpoint: Optional[str] = None,
) -> HardwareProfile:
    return HardwareProfile(
        os_name=os_name,
        cpu_model="AMD EPYC 9654",
        cpu_logical_cores=64,
        cpu_physical_cores=32,
        ram_total_gb=ram_total_gb,
        ram_available_gb=ram_avail_gb,
        disk_free_gb=500.0,
        gpus=gpus,
        cluster_verified=cluster_verified,
        cluster_endpoint=cluster_endpoint,
    )


# ---------------------------------------------------------------------------
# 1. 5-Tier Multi-GPU & Unified Memory Hardware Profiler
# ---------------------------------------------------------------------------

def test_five_hardware_tiers_and_multi_gpu_vram_sum():
    assert set(MODEL_TIERS.keys()) == {0, 1, 2, 3, 4}

    # Tier 0: CPU-only and 8 GB single GPU (< 12 GB effective VRAM)
    hw_cpu = _make_hw([], ram_total_gb=16.0, ram_avail_gb=12.0)
    assert hw_cpu.model_tier == 0 and hw_cpu.model_tier_id == TIER_0_EDGE_CPU
    assert hw_cpu.gpu_count == 0 and hw_cpu.total_vram_gb == 0.0 and hw_cpu.effective_vram_gb == 0.0
    assert compute_hardware_tier([], 16.0) == "TIER_C_LOW_RAM_CPU"

    hw_8g = _make_hw([GpuDevice("RTX 4060", "NVIDIA", 8.0)], ram_total_gb=16.0)
    assert hw_8g.model_tier == 0 and hw_8g.model_tier_id == TIER_0_EDGE_CPU
    assert hw_8g.total_vram_gb == 8.0 and hw_8g.max_single_vram_gb == 8.0

    # Tier 1: 12-36 GB effective VRAM (single 24 GB RTX 4090)
    hw_24g = _make_hw([GpuDevice("RTX 4090", "NVIDIA", 24.0)], ram_total_gb=64.0)
    assert hw_24g.model_tier == 1 and hw_24g.model_tier_id == TIER_1_WORKSTATION_GPU
    assert hw_24g.gpu_count == 1 and hw_24g.total_vram_gb == 24.0

    # Tier 2: 36-110 GB summed VRAM (2x 24 GB RTX 4090 = 48 GB summed)
    hw_dual_4090 = _make_hw([
        GpuDevice("RTX 4090 #0", "NVIDIA", 24.0),
        GpuDevice("RTX 4090 #1", "NVIDIA", 24.0),
    ], ram_total_gb=128.0)
    assert hw_dual_4090.gpu_count == 2
    assert hw_dual_4090.max_single_vram_gb == 24.0
    assert hw_dual_4090.total_vram_gb == 48.0
    assert hw_dual_4090.model_tier == 2 and hw_dual_4090.model_tier_id == TIER_2_HEAVY_WORKSTATION

    # Tier 3: 110-400 GB summed VRAM (4x 80 GB NVIDIA H100 = 320 GB)
    h100_quad = parse_nvidia_smi_output(
        "NVIDIA H100 80GB HBM3, 81920\n" * 4
    )
    hw_quad_h100 = _make_hw(h100_quad, ram_total_gb=512.0)
    assert hw_quad_h100.gpu_count == 4
    assert hw_quad_h100.max_single_vram_gb == 80.0
    assert hw_quad_h100.total_vram_gb == 320.0
    assert hw_quad_h100.model_tier == 3 and hw_quad_h100.model_tier_id == TIER_3_ENTERPRISE_SERVER

    # Tier 4: 400 GB+ summed VRAM (8x 80 GB NVIDIA H100 = 640 GB)
    h100_octa = parse_nvidia_smi_output(
        "NVIDIA H100 80GB HBM3, 81920\n" * 8
    )
    hw_octa_h100 = _make_hw(h100_octa, ram_total_gb=1024.0)
    assert hw_octa_h100.gpu_count == 8
    assert hw_octa_h100.total_vram_gb == 640.0
    assert hw_octa_h100.model_tier == 4 and hw_octa_h100.model_tier_id == TIER_4_FORTUNE500_CLUSTER
    d = hw_octa_h100.to_dict()
    assert d["model_tier"] == 4 and d["model_tier_id"] == TIER_4_FORTUNE500_CLUSTER
    assert d["total_vram_gb"] == 640.0 and d["gpu_count"] == 8


def test_apple_silicon_unified_memory_and_cluster_promotion():
    # 32 GB Unified -> 24.0 GB usable (75%) -> Tier 1
    mac_32 = _make_hw(
        [GpuDevice("Apple M3 Pro", "Apple", 0.0, unified_memory=True)],
        ram_total_gb=32.0,
        os_name="Darwin",
    )
    assert mac_32.unified_memory_gb == 24.0
    assert mac_32.total_vram_gb == 0.0
    assert mac_32.effective_vram_gb == 24.0
    assert mac_32.model_tier == 1 and mac_32.model_tier_id == TIER_1_WORKSTATION_GPU

    # 64 GB Unified -> 48.0 GB usable -> Tier 2
    mac_64 = _make_hw(
        [GpuDevice("Apple M3 Max", "Apple", 0.0, unified_memory=True)],
        ram_total_gb=64.0,
        os_name="Darwin",
    )
    assert mac_64.unified_memory_gb == 48.0
    assert mac_64.model_tier == 2 and mac_64.model_tier_id == TIER_2_HEAVY_WORKSTATION

    # 128 GB Unified -> 96.0 GB usable -> Tier 2
    mac_128 = _make_hw(
        [GpuDevice("Apple M4 Max", "Apple", 0.0, unified_memory=True)],
        ram_total_gb=128.0,
        os_name="Darwin",
    )
    assert mac_128.unified_memory_gb == 96.0
    assert mac_128.model_tier == 2

    # Headless macOS arm64 fallback without SPDisplaysDataType entry
    tier_arm, tier_arm_id = compute_model_tier([], 192.0, os_name="Darwin", arch="arm64")
    assert tier_arm == 3 and tier_arm_id == TIER_3_ENTERPRISE_SERVER

    # Verified on-prem cluster promotes a thin CPU client directly to Tier 4
    thin_cluster = _make_hw([], ram_total_gb=16.0, cluster_verified=True, cluster_endpoint="http://10.20.0.15:8000")
    assert thin_cluster.model_tier == 4 and thin_cluster.model_tier_id == TIER_4_FORTUNE500_CLUSTER


def test_multi_gpu_rocm_smi_parsing():
    # Real rocm-smi (--showproductname --showmeminfo vram) prints the unit in the label: "(B)" = bytes.
    rocm_text = """
============================ ROCm System Management Interface ============================
=================================== Product Info ===================================
GPU[0]		: Card series: 		AMD Instinct MI300X
GPU[1]		: Card series: 		AMD Instinct MI300X
GPU[2]		: Card series: 		AMD Instinct MI300X
================================== Memory Usage (Bytes) ==================================
GPU[0]		: VRAM Total Memory (B): 206158430208
GPU[0]		: VRAM Total Used Memory (B): 10731520
GPU[1]		: VRAM Total Memory (B): 206158430208
GPU[1]		: VRAM Total Used Memory (B): 10731520
GPU[2]		: VRAM Total Memory (B): 206158430208
GPU[2]		: VRAM Total Used Memory (B): 10731520
==========================================================================================
"""
    gpus = parse_rocm_smi_output(rocm_text)
    assert len(gpus) == 3
    assert all(g.name == "AMD Instinct MI300X" and g.vram_gb == 192.0 for g in gpus)
    hw = _make_hw(gpus, ram_total_gb=512.0)
    assert hw.total_vram_gb == 576.0
    assert hw.model_tier == 4 and hw.model_tier_id == TIER_4_FORTUNE500_CLUSTER


# ---------------------------------------------------------------------------
# 2. 5-Tier Open-Weight Model Catalog & Capability-Weighted Recommender
# ---------------------------------------------------------------------------

def test_catalog_covers_all_five_tiers_and_both_jurisdiction_families():
    catalog = load_model_catalog()
    by_id = {m["id"]: m for m in catalog}
    required_open_weights = {
        0: ("llama3.2:3b", "hermes3:8b", "qwen2.5-coder:7b", "deepseek-r1:8b"),
        1: ("mistral-small3.1:24b", "gemma3:27b", "qwen2.5-coder:32b", "deepseek-r1:32b"),
        2: ("llama3.3:70b", "hermes3:70b", "nemotron:70b", "qwen2.5:72b", "deepseek-r1:70b"),
        3: ("mistral-large:123b", "command-a:111b", "llama4:scout", "qwen3:235b"),
        4: ("llama4:maverick", "deepseek-r1:671b", "deepseek-v3:671b"),
    }

    for tier, ids in required_open_weights.items():
        has_allied = False
        has_prc = False
        for mid in ids:
            assert mid in by_id, f"Missing required Tier {tier} model {mid}"
            entry = by_id[mid]
            assert entry["capabilityTier"] == tier
            assert entry["latencyClass"] in ("fast-triage", "deep-reasoner", "balanced")
            assert entry["supportedBackends"] == ["ollama", "openai_compat"]
            assert isinstance(entry["minVramGb"], (int, float)) and entry["minVramGb"] > 0
            assert isinstance(entry["minRamGb"], (int, float)) and entry["minRamGb"] > 0
            tags = set(entry["policyTags"])
            # Allied = Five-Eyes aligned AND licensed for business use. Llama 4 lost 'eu-aligned' (its licence withholds
            # the multimodal models from EU-domiciled organisations), so Tiers 3-4 have no EU-licensable open model.
            business_ok = entry.get("commercial_use") in ("allowed", "restricted")
            if "five-eyes-aligned" in tags and business_ok and (tier >= 3 or "eu-aligned" in tags):
                has_allied = True
            if entry["origin"] == "PRC" and "prc-origin" in tags:
                has_prc = True
        assert has_allied, f"Tier {tier} lacks a Five-Eyes (and, up to Tier 2, EU) aligned business-licensed model"
        assert has_prc, f"Tier {tier} lacks a PRC-origin open-weight model"


@pytest.mark.parametrize("policy_id,block_prc", [
    ("unrestricted", False),
    ("five-eyes-gov", True),
    ("five-eyes", True),
    ("eu-regulated", True),
    ("eu", True),
    ("air-gapped-local-only", False),
])
def test_recommender_scales_across_all_five_tiers_with_fast_and_deep_slots(policy_id: str, block_prc: bool):
    tier_fixtures = [
        (0, _make_hw([GpuDevice("RTX 4060", "NVIDIA", 8.0)], ram_total_gb=16.0)),
        (1, _make_hw([GpuDevice("RTX 4090", "NVIDIA", 24.0)], ram_total_gb=64.0)),
        (2, _make_hw([GpuDevice("RTX 4090", "NVIDIA", 24.0)] * 2, ram_total_gb=128.0)),
        (3, _make_hw([GpuDevice("H100 80GB", "NVIDIA", 80.0)] * 2, ram_total_gb=256.0)),
        (4, _make_hw([GpuDevice("H100 80GB", "NVIDIA", 80.0)] * 8, ram_total_gb=1024.0)),
    ]

    # Highest tier this policy can fill at all: the licence gate leaves EU profiles without a Tier 3-4 open model
    # (Llama 4's EU restriction; Command A and Mistral Large 2 are non-commercial / research-only).
    profiles = load_policy_profiles()
    pol = resolve_policy_profile(policy_id, profiles=profiles)
    allowed = [m for m in load_model_catalog()
               if recommendable_by_default(m) and "open-weights" in m["policyTags"] and pol.meets_profile(m)[0]]
    max_tier = max(int(m["capabilityTier"]) for m in allowed)
    if policy_id in ("eu-regulated", "eu"):
        assert max_tier == 2
    prev_deep_tier = -1
    for expected_tier, hw in tier_fixtures:
        res = recommend_models(hw=hw, policy_id=policy_id)
        assert res["model_tier"] == expected_tier
        recs = res["recommendations"]
        # Both new Wave B slots + all 4 legacy keys must exist
        for slot in ("fast_triage", "deep_reasoner", "reasoner", "scripter", "security-specialist", "embedder"):
            assert slot in recs, f"Missing slot {slot} at tier {expected_tier} under {policy_id}"

        fast = recs["fast_triage"]
        deep = recs["deep_reasoner"]
        assert fast["min_vram_gb"] <= hw.effective_vram_gb
        assert deep["min_vram_gb"] <= hw.effective_vram_gb

        # Deep reasoner must actually utilize the detected hardware tier (as far as the policy's licences allow)!
        assert deep["capability_tier"] == min(expected_tier, max_tier)
        assert deep["capability_tier"] >= prev_deep_tier
        prev_deep_tier = deep["capability_tier"]

        # On Tiers 1..4, fast_triage and deep_reasoner pick specialized distinct models, unless the policy leaves a
        # single allowed model at the deep reasoner's tier (Five-Eyes at Tier 3: Llama 4 Scout only).
        same_tier = [m for m in allowed if int(m["capabilityTier"]) == deep["capability_tier"]
                     and m["minVramGb"] <= hw.effective_vram_gb]
        if expected_tier >= 1 and len(same_tier) > 1:
            assert fast["model_id"] != deep["model_id"]
            assert fast["latency_class"] in ("fast-triage", "balanced")

        if block_prc:
            for item in recs.values():
                assert item["origin"] != "PRC"


def test_recommender_fails_closed_on_unknown_policy():
    hw = _make_hw([GpuDevice("RTX 4090", "NVIDIA", 24.0)])
    res = recommend_models(hw=hw, policy_id="nonexistent-policy")
    assert res["recommendations"] == {}
    assert "Unknown AI policy" in res.get("error", "")


# ---------------------------------------------------------------------------
# 3. Adversarial SSRF Refusal Suite
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("hostile_url", [
    "http://169.254.169.254/v1/models",
    "http://169.254.169.254:80",
    "https://169.254.169.254",
    "http://169.254.170.2/v1",
    "http://[::ffff:169.254.169.254]:8000",
    "http://[64:ff9b::169.254.169.254]:8000",
    "http://[fe80::1]:8000",
    "http://[fd00:ec2::254]:80",
    "http://100.100.100.200:80",
    "http://192.0.0.192:80",
    "http://metadata.google.internal:80",
    "http://metadata:80",
    "http://instance-data:80",
    "http://0.0.0.0:8000",
    "http://[::]:8000",
    "http://255.255.255.255:8000",
    "http://224.0.0.1:8000",
    "http://2852039166:80",
    "http://0xa9fea9fe:80",
    "http://0251.0376.0251.0376:80",
    "file:///etc/passwd",
    "ftp://10.0.0.10:21",
    "gopher://127.0.0.1:8000",
    "javascript:alert(1)",
    "http://admin:secret@10.0.0.10:8000",
    "http://10.0.0.10:8000/v1?redirect=http://169.254.169.254",
    "http://10.0.0.10:8000/latest/meta-data/iam",
    "http://8.8.8.8:8000",
    "http://[fe80::1%25eth0]:8000",
    "http://[fd00::1%25eth0]:8000",
    "http://100.64.0.5:8000",
    "http://100.127.255.254:8000",
])
def test_ssrf_guard_blocks_hostile_endpoints(hostile_url: str):
    ok, norm, reason = validate_onprem_endpoint(hostile_url, allowlisted_hosts=["169.254.169.254", "metadata"])
    assert not ok and norm is None, f"Should have blocked {hostile_url}: {reason}"

    probe = probe_openai_compat_cluster(hostile_url)
    assert probe["ok"] is False and probe["verified"] is False
    assert probe["ssrf_blocked"] is True

    with pytest.raises(ProviderRefused):
        build_provider("openai_compat", "llama3.3:70b", base_url=hostile_url)


def test_air_gapped_policy_blocks_onprem_cluster_endpoints():
    ok, norm, reason = validate_onprem_endpoint("http://10.0.0.25:8000/v1", policy_id="air-gapped")
    assert not ok and norm is None and "air-gapped-local-only" in reason

    probe = probe_openai_compat_cluster("http://10.0.0.25:8000", policy_id="air-gapped-local-only")
    assert not probe["ok"] and probe["ssrf_blocked"] is False
    assert "air-gapped-local-only" in (probe["error"] or "")


def test_valid_onprem_lan_and_loopback_normalization():
    ok, norm, _ = validate_onprem_endpoint("http://10.42.0.10:8000/v1/models", resolve_dns=False)
    assert ok and norm == "http://10.42.0.10:8000"

    ok2, norm2, _ = validate_onprem_endpoint("https://192.168.50.12:8443/v1/", resolve_dns=False)
    assert ok2 and norm2 == "https://192.168.50.12:8443"

    ok3, norm3, _ = validate_onprem_endpoint("http://127.0.0.1:8080", resolve_dns=False)
    assert ok3 and norm3 == "http://127.0.0.1:8080"


# ---------------------------------------------------------------------------
# 4. Ephemeral Mock vLLM / SGLang Server, Redirect Bounce & Swarm Integration
# ---------------------------------------------------------------------------

def _start_mock_vllm_server(
    models: List[str],
    *,
    server_kind: str = "vllm",
    reply_obj: Optional[Dict[str, Any]] = None,
    wrap_think: bool = False,
    redirect_to: Optional[str] = None,
) -> Tuple[str, List[Tuple[str, str, Dict[str, str]]], Any]:
    requests_seen: List[Tuple[str, str, Dict[str, str]]] = []
    answer_payload = reply_obj or {
        "choice": "c02",
        "ranking": ["c02", "c01"],
        "cite": ["ev-0000000000000001"],
        "explanation": "Prioritize cleartext Telnet exposure first.",
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            requests_seen.append(("GET", self.path, hdrs))
            if redirect_to:
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.end_headers()
                return
            if self.path == "/v1/models":
                doc = {
                    "object": "list",
                    "data": [{"id": m, "object": "model", "owned_by": server_kind} for m in models],
                }
                raw = json.dumps(doc).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Server", f"{server_kind}/0.8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            requests_seen.append(("POST", self.path, hdrs))
            length = int(self.headers.get("Content-Length", "0"))
            req_body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            if redirect_to:
                self.send_response(307)
                self.send_header("Location", redirect_to)
                self.end_headers()
                return
            if self.path == "/v1/chat/completions":
                content = json.dumps(answer_payload)
                if wrap_think:
                    content = "<think>Analyzing packet capture & service banners...</think>\n" + content
                resp_doc = {
                    "id": "chatcmpl-axoltek-test",
                    "object": "chat.completion",
                    "model": req_body.get("model", models[0] if models else "unknown"),
                    "system_fingerprint": "fp_vllm_onprem_01",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": content},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 84, "completion_tokens": 32, "total_tokens": 116},
                }
                raw = json.dumps(resp_doc).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    def stop() -> None:
        srv.shutdown()
        srv.server_close()

    return url, requests_seen, stop


def test_ssrf_blocks_302_redirect_bounce_to_cloud_metadata():
    url, _seen, stop = _start_mock_vllm_server(
        ["llama4:maverick"],
        redirect_to="http://169.254.169.254/latest/meta-data/",
    )
    try:
        # The probe never follows the redirect and answers with the uniform "not reachable" message (no
        # LAN port-scanner oracle that distinguishes redirecting / closed / non-HTTP ports).
        probe = probe_openai_compat_cluster(url)
        assert probe["ok"] is False and probe["verified"] is False
        assert probe["error"] == PROBE_UNREACHABLE_ERROR and probe["error_key"] == PROBE_UNREACHABLE_KEY

        prov = OpenAiCompatProvider(model_id="llama4:maverick", base_url=url, timeout=3.0)
        resp = prov.generate("test prompt")
        assert resp.is_valid is False
        assert "redirect refused" in (resp.validation_error or "").lower()
    finally:
        stop()


def test_mock_vllm_discovery_policy_filtering_completion_and_proxy_bypass(monkeypatch):
    # Ensure inherited HTTP_PROXY is completely bypassed for on-prem clusters
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")

    advertised = [
        "meta-llama/Llama-4-Maverick-17B-128E-Instruct",
        "deepseek-ai/DeepSeek-R1",
        "mistralai/Mistral-Small-3.1-24B-Instruct-2503",
        "unvetted-org/mystery-model-70b",
    ]
    url, seen, stop = _start_mock_vllm_server(advertised, server_kind="vllm", wrap_think=True)
    try:
        # 1. Probe under Five-Eyes: Western models allowed, DeepSeek-R1 + unvetted blocked!
        probe_5e = probe_openai_compat_cluster(url, api_key="sk-onprem-secret-token", policy_id="five-eyes-gov")
        assert probe_5e["ok"] is True and probe_5e["verified"] is True
        assert probe_5e["server_kind"] == "vllm"
        assert probe_5e["tier_promoted"] == 4 and probe_5e["tier_id"] == TIER_4_FORTUNE500_CLUSTER
        assert probe_5e["eligible_models"] == [
            "meta-llama/Llama-4-Maverick-17B-128E-Instruct",
            "mistralai/Mistral-Small-3.1-24B-Instruct-2503",
        ]
        blocked_ids = {b["model"] for b in probe_5e["blocked_models"]}
        assert blocked_ids == {"deepseek-ai/DeepSeek-R1", "unvetted-org/mystery-model-70b"}

        # 2. Discovery wrapper & Recommender promotion with cluster models
        p_stat = probe_openai_compat(url, policy_id="five-eyes")
        assert p_stat.verified is True and p_stat.badge == "VERIFIED CLUSTER"
        all_provs = discover_all_providers(cluster_url=url, policy_id="five-eyes")
        assert all_provs["openai_compat"]["verified"] is True

        laptop_hw = _make_hw([], ram_total_gb=16.0)
        recs = recommend_models(
            hw=laptop_hw,
            policy_id="five-eyes-gov",
            cluster_endpoint=url,
            cluster_models=probe_5e["eligible_models"],
        )
        assert recs["cluster_active"] is True and recs["model_tier"] == 4
        assert recs["recommendations"]["deep_reasoner"]["model_id"] == "llama4:maverick"
        assert recs["recommendations"]["deep_reasoner"]["provider"] == "openai_compat"
        assert recs["recommendations"]["fast_triage"]["model_id"] == "mistral-small3.1:24b"
        assert recs["recommendations"]["fast_triage"]["provider"] == "openai_compat"

        # 3. Provider factory & structured JSON completion (stripping <think>...</think>)
        schema = {
            "type": "object",
            "required": ["choice", "ranking", "cite", "explanation"],
            "properties": {
                "choice": {"type": "string"},
                "ranking": {"type": "array"},
                "cite": {"type": "array"},
                "explanation": {"type": "string"},
            },
        }
        prov = build_provider(
            "vllm",
            "meta-llama/Llama-4-Maverick-17B-128E-Instruct",
            base_url=url,
            api_key="sk-onprem-secret-token",
            timeout=5.0,
        )
        resp = prov.generate("Rank candidates", system="SOC Commander", schema=schema)
        assert resp.is_valid is True and resp.provider == "openai_compat"
        assert resp.data is not None and resp.data["choice"] == "c02"
        assert resp.tokens_measured is True and resp.input_tokens == 84 and resp.output_tokens == 32
        assert resp.model_digest == "fp_vllm_onprem_01"
        assert any(m == "POST" and p == "/v1/chat/completions" for m, p, _h in seen)
    finally:
        stop()


def test_swarm_end_to_end_openai_compat_config_providers_and_modelcall(tmp_path):
    eng = tmp_path / "eng"
    (eng / "swarm").mkdir(parents=True)

    model_id = "llama4:maverick"
    url, _seen, stop = _start_mock_vllm_server([model_id, "deepseek-r1:671b"], server_kind="sglang")
    try:
        installed = sp.installed_cluster_models(url, policy_id="five-eyes-gov")
        assert installed == [model_id]

        evals = {
            model_id: {
                "status": "passed",
                "roles": {r: {"status": "passed", "score": 95.0} for r in ac.AI_ROLES},
            }
        }
        settings = {
            "ai": "local",
            "speed": "normal",
            "models": {r: model_id for r in ac.AI_ROLES},
            "scripts": False,
            "cloud": {"explanations": False},
        }
        w_res = ac.write_run_config(
            eng,
            settings,
            by="gui",
            policy_id="five-eyes-gov",
            installed=installed,
            eval_results=evals,
            ollama_url="",
            backend="openai_compat",
            cluster_url=url,
        )
        assert w_res["ok"] is True and w_res["ai"] == "local"

        cfg, err = ac.read_run_config(eng)
        assert err is None and cfg is not None
        assert cfg["backend"] == "openai_compat" and cfg["cluster_url"] == url

        role_provs = sp.build_role_providers("local", cfg, policy_id="five-eyes-gov", installed=installed)
        assert set(role_provs.keys()) == set(ac.AI_ROLES)

        sess = ModelSession(role_provs["triage"], "triage", timeout_s=5.0)
        ans = rank(
            sess,
            [("c01", "PROBE-HTTP-HEAD on 192.0.2.10 port 80"), ("c02", "PROBE-BANNER on 192.0.2.10 port 23")],
            [("ev-0000000000000001", "open service: asset 192.0.2.10, port 23, service 23/telnet")],
        )
        assert ans.ok is True
        assert ans.order == ["c02", "c01"]
        assert ans.producer == f"model:{model_id}@unknown"

        # Tampering cluster_url in ai-config.json to 169.254.169.254 fails closed!
        cfg_file = ac.config_path(eng)
        tampered = json.loads(cfg_file.read_text(encoding="utf-8"))
        tampered["cluster_url"] = "http://169.254.169.254:80"
        cfg_file.write_text(json.dumps(tampered), encoding="utf-8")
        assert ac.read_run_config(eng) == (None, "swarm.fallback.not_loopback")
    finally:
        stop()

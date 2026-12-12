# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Capability-Weighted Model Recommender (Wave B 5-Tier Edition)
=====================================================================
Determines optimal AI models per architectural role across all 5 hardware tiers
(3B -> 671B MoE) based on:
1. Multi-GPU summed VRAM, Apple Silicon Unified Memory, or verified on-prem cluster.
2. Active jurisdiction & zero-egress security policy profile.
3. Explicit ``fast_triage`` (Watcher / low-latency stream triage) and
   ``deep_reasoner`` (War-Room Commander / attack-path synthesis) slots alongside
   legacy ``reasoner``, ``scripter``, ``security-specialist``, and ``embedder`` keys.
4. Licence: a model whose catalogue licence conflicts with any active profile (for example non-commercial or
   research-only under a business or government profile) is never recommended, nor is an entry marked
   ``recommend_by_default: false``. Every recommendation carries its licence label and a plain note.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from axoltek.bootstrap.profiler import (
    MODEL_TIERS,
    TIER_4_FORTUNE500_CLUSTER,
    HardwareProfile,
)
from axoltek.llm.openai_compat import validate_onprem_endpoint
from axoltek.router.policy import (
    PolicyProfile,
    find_catalog_model,
    load_policy_profiles,
    model_commercial_use,
    model_license_class,
    resolve_policy_profile,
)

RECOMMENDATION_SLOTS: Tuple[str, ...] = (
    "fast_triage",
    "deep_reasoner",
    "reasoner",
    "scripter",
    "security-specialist",
    "embedder",
)

OPEN_WEIGHT_ONLY_SLOTS: Set[str] = {"fast_triage", "deep_reasoner"}


def model_catalog_path() -> str:
    """Path of the bundled ``data/model-catalog.json`` (first existing candidate, else the repo-root path)."""
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    candidates = [
        os.path.join(repo_root, "data", "model-catalog.json"),
        os.path.join(os.path.dirname(repo_root), "data", "model-catalog.json"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "model-catalog.json"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return candidates[0]


def load_model_catalog(file_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Load model definitions from ``data/model-catalog.json``."""
    if not file_path:
        file_path = model_catalog_path()

    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("models", [])


def recommendable_by_default(model: Dict[str, Any]) -> bool:
    """False for catalogue entries kept only for licence lookup and explicit selection (``recommend_by_default``)."""
    return model.get("recommend_by_default", True) is not False


def licence_summary(model: Dict[str, Any]) -> Dict[str, Any]:
    """Licence fields shown next to a recommended model (GUI wizard): label, link, commercial use and a plain note."""
    return {
        "license": model.get("license", ""),
        "license_url": model.get("licenseUrl", ""),
        "commercial_use": model_commercial_use(model),
        "license_class": model_license_class(model),
        "license_note": str(model.get("license_note", "") or ""),
        # Machine-readable conditions; the GUI turns each into a localised line (wz.lic_restr.* / wz.lic_cond.*).
        "license_restrictions": [str(x) for x in (model.get("license_restrictions") or [])],
        "acceptable_use": str(model.get("acceptable_use", "") or ""),
        "acceptable_use_url": str(model.get("acceptable_use_url", "") or ""),
    }


def _role_matches(model: Dict[str, Any], slot: str) -> bool:
    roles = set(model.get("roles") or [])
    if slot in roles:
        return True
    if slot == "fast_triage":
        return bool(roles & {"reasoner", "scripter", "security-specialist"}) and "embedder" not in roles
    if slot == "deep_reasoner":
        return bool(roles & {"reasoner", "security-specialist"})
    return False


def _score_candidate(
    model: Dict[str, Any],
    *,
    slot: str,
    eff_vram_gb: float,
    ram_total_gb: float,
    ram_avail_gb: float,
    legacy_hw_tier: str,
    installed_ollama: Set[str],
    cluster_catalog_ids: Set[str],
    cluster_active: bool,
    has_cluster_filter: bool,
    active_cloud: Set[str],
) -> Tuple[float, str, bool]:
    """Return ``(score, effective_provider, is_installed)`` for one eligible candidate."""
    score, prov, inst, _fit = _evaluate_candidate(
        model,
        slot=slot,
        eff_vram_gb=eff_vram_gb,
        ram_total_gb=ram_total_gb,
        ram_avail_gb=ram_avail_gb,
        legacy_hw_tier=legacy_hw_tier,
        installed_ollama=installed_ollama,
        cluster_catalog_ids=cluster_catalog_ids,
        cluster_active=cluster_active,
        has_cluster_filter=has_cluster_filter,
        active_cloud=active_cloud,
    )
    return score, prov, inst


def _evaluate_candidate(
    model: Dict[str, Any],
    *,
    slot: str,
    eff_vram_gb: float,
    ram_total_gb: float,
    ram_avail_gb: float,
    legacy_hw_tier: str,
    installed_ollama: Set[str],
    cluster_catalog_ids: Set[str],
    cluster_active: bool,
    has_cluster_filter: bool,
    active_cloud: Set[str],
) -> Tuple[float, str, bool, bool]:
    """Return ``(score, effective_provider, is_installed, fits)``. ``fits`` is False when the model cannot run
    here (does not fit VRAM/RAM, cloud provider inactive, or a cloud model in an open-weight-only slot): such a
    candidate must never be selected, whatever its score."""
    mid = str(model.get("id", ""))
    base_provider = str(model.get("provider", "ollama")).lower()
    supported = [str(b).lower() for b in (model.get("supportedBackends") or [base_provider])]
    cap_tier = int(model.get("capabilityTier", 0) or 0)
    latency = str(model.get("latencyClass", "balanced") or "balanced").lower()
    min_vram = float(model.get("minVramGb", 0.0) or 0.0)
    min_ram = float(model.get("minRamGb", 0.0) or 0.0)
    tags = set(model.get("policyTags") or [])

    # Cloud models are only viable when credentials are active, and never fill open-weight-only slots.
    if base_provider not in ("ollama", "openai_compat"):
        is_cloud_active = base_provider in active_cloud
        if slot in OPEN_WEIGHT_ONLY_SLOTS or not is_cloud_active:
            return -500.0, base_provider, False, False
        score = 65.0 + cap_tier * 20.0
        if slot in ("deep_reasoner", "reasoner", "security-specialist") and latency == "deep-reasoner":
            score += 12.0
        elif slot in ("fast_triage", "scripter") and latency == "fast-triage":
            score += 12.0
        return score, base_provider, True, True

    # Open-weight model: check cluster fit vs local VRAM / Unified Memory / CPU RAM fit.
    on_cluster = mid.lower() in cluster_catalog_ids
    is_local_installed = mid in installed_ollama or mid.lower() in {x.lower() for x in installed_ollama}

    eff_provider = "ollama"
    fits = False
    score = 0.0

    if cluster_active and "openai_compat" in supported and (on_cluster or not has_cluster_filter):
        eff_provider = "openai_compat"
        fits = True
        score += 45.0
        if on_cluster:
            score += 30.0
    elif eff_vram_gb > 0.0 and min_vram <= eff_vram_gb:
        fits = True
        score += 40.0
    elif cap_tier == 0:
        # CPU-only fallback for Tier 0 models (3B-8B)
        usable_ram = max(ram_avail_gb, round(ram_total_gb * 0.75, 1))
        if legacy_hw_tier == "TIER_B_HIGH_RAM_CPU" or ram_total_gb >= 16.0:
            if min_ram <= max(usable_ram, 10.0):
                fits = True
                score += 25.0
        else:
            if min_ram <= max(6.0, ram_avail_gb):
                fits = True
                score += 20.0

    if not fits:
        # Heavy penalty proportionate to VRAM overshoot so oversized models never beat fitting models.
        overshoot = max(1.0, min_vram - eff_vram_gb)
        return -200.0 - overshoot, eff_provider, (on_cluster or is_local_installed), False

    # Capability-weighted scoring: prefer the highest capabilityTier that fits!
    if slot == "fast_triage":
        score += cap_tier * 14.0
        if latency == "fast-triage":
            score += 60.0
        elif latency == "balanced":
            score += 10.0
        else:  # deep-reasoner CoT models are slower for stream triage
            score -= 20.0
        if "moe" in tags:
            score += 6.0
        if "agentic" in tags:
            score += 4.0
    elif slot in ("deep_reasoner", "reasoner", "security-specialist"):
        score += cap_tier * 35.0
        score += min(min_vram, 450.0) * 0.06
        if latency == "deep-reasoner":
            score += 18.0
        elif latency == "balanced":
            score += 10.0
        if "reasoning" in tags:
            score += 6.0
        if slot == "security-specialist" and "agentic" in tags:
            score += 10.0
        if slot == "deep_reasoner" and "agentic" in tags:
            score += 5.0
    elif slot == "scripter":
        score += cap_tier * 28.0
        if "code" in (model.get("roles") or []):
            score += 16.0
        if latency in ("fast-triage", "balanced"):
            score += 10.0
    elif slot == "embedder":
        score += 50.0

    # Installed tie-breaker within the same capability tier (never overrides a higher fitting tier's +35).
    if is_local_installed and eff_provider == "ollama":
        score += 12.0

    is_installed = (on_cluster if eff_provider == "openai_compat" else is_local_installed)
    return score, eff_provider, is_installed, True


def _tier_from_effective_vram(eff_vram_gb: float) -> Tuple[int, str]:
    """Local hardware tier from effective VRAM only (used when a claimed cluster is not usable)."""
    for tier in (4, 3, 2, 1):
        if eff_vram_gb >= float(MODEL_TIERS[tier]["min_vram_gb"]):
            return tier, str(MODEL_TIERS[tier]["id"])
    return 0, str(MODEL_TIERS[0]["id"])


def recommend_models(
    hw: HardwareProfile,
    policy_id: str = "unrestricted",
    installed_ollama_models: Optional[List[str]] = None,
    active_cloud_providers: Optional[List[str]] = None,
    catalog_path: Optional[str] = None,
    policy_path: Optional[str] = None,
    cluster_models: Optional[List[str]] = None,
    cluster_endpoint: Optional[str] = None,
    extra_policy_ids: Optional[Sequence[str]] = None,
    allow_cgnat: bool = False,
) -> Dict[str, Any]:
    """Compute capability-weighted recommended model assignments per role across all 5 tiers.

    ``policy_id`` plus every id in ``extra_policy_ids`` is enforced at once: a model must meet ALL of them (an
    unknown id fails closed). The on-prem cluster (Tier 4) is only activated by a validated ``cluster_endpoint``
    (or ``hw.cluster_endpoint``); advertised ``cluster_models`` alone never activate it. A slot whose best
    candidate cannot run here (does not fit, inactive cloud provider, cloud model in an open-weight-only slot)
    is left empty and explained in ``unfilled_slots``.
    """
    installed_models = set(installed_ollama_models or [])
    active_cloud = set(active_cloud_providers or [])

    profiles = load_policy_profiles(policy_path)
    policy_ids: List[str] = []
    for pid in [policy_id] + list(extra_policy_ids or []):
        s = str(pid if pid is not None else "")
        if s not in policy_ids:
            policy_ids.append(s)
    policies: List[PolicyProfile] = []
    unknown_id: Optional[str] = None
    for pid in policy_ids:
        pobj = resolve_policy_profile(pid, profiles=profiles)
        if pobj is None:
            unknown_id = pid
            break
        if pobj.id not in [p.id for p in policies]:
            policies.append(pobj)
    policy: Optional[PolicyProfile] = policies[0] if (policies and unknown_id is None) else None

    eff_vram = float(getattr(hw, "effective_vram_gb", None) or 0.0)
    hw_model_tier = int(getattr(hw, "model_tier", None) or 0)
    hw_model_tier_id = str(getattr(hw, "model_tier_id", None) or MODEL_TIERS[hw_model_tier]["id"])
    legacy_hw_tier = str(getattr(hw, "hardware_tier", None) or "TIER_C_LOW_RAM_CPU")

    if policy is None:
        bad = unknown_id if unknown_id is not None else policy_id
        return {
            "policy_id": str(policy_id),
            "hardware_tier": legacy_hw_tier,
            "model_tier": hw_model_tier,
            "model_tier_id": hw_model_tier_id,
            "effective_vram_gb": eff_vram,
            "cluster_active": False,
            "cluster_endpoint": None,
            "recommendations": {},
            "error": f"Unknown AI policy '{bad}'; refusing model recommendations (fail closed).",
        }

    # Validate optional on-prem cluster state against SSRF and EVERY active policy. Only a validated endpoint
    # activates the cluster: a list of advertised models without an endpoint never does.
    raw_ep = cluster_endpoint or getattr(hw, "cluster_endpoint", None)
    cluster_active = False
    norm_cluster_ep: Optional[str] = None
    openai_compat_allowed = all(
        (not p.allowed_providers) or ("openai_compat" in [x.lower() for x in p.allowed_providers])
        for p in policies
    )

    if openai_compat_allowed and raw_ep:
        ep_ok, norm_ep, _why = validate_onprem_endpoint(
            raw_ep,
            policy_ids=[p.id for p in policies],
            resolve_dns=False,
            allow_cgnat=allow_cgnat,
        )
        if ep_ok and norm_ep:
            cluster_active = True
            norm_cluster_ep = norm_ep

    catalog = load_model_catalog(catalog_path)

    # Map advertised cluster models (Ollama tags or HuggingFace repo IDs) to catalog IDs.
    cluster_catalog_ids: Set[str] = set()
    has_cluster_filter = cluster_models is not None and len(cluster_models) > 0
    if has_cluster_filter:
        for cm in cluster_models or []:
            matched = find_catalog_model(cm, catalog)
            if matched is not None:
                cluster_catalog_ids.add(str(matched["id"]).lower())

    if cluster_active:
        eff_tier, eff_tier_id = 4, TIER_4_FORTUNE500_CLUSTER
    elif getattr(hw, "cluster_verified", False) or hw_model_tier_id == TIER_4_FORTUNE500_CLUSTER:
        # A tier promoted only by a cluster that is not usable here falls back to the local hardware tier.
        eff_tier, eff_tier_id = _tier_from_effective_vram(eff_vram)
    else:
        eff_tier, eff_tier_id = hw_model_tier, hw_model_tier_id

    eligible_models: List[Dict[str, Any]] = []
    for m in catalog:
        backend_check = "openai_compat" if (
            cluster_active
            and "openai_compat" in [str(b).lower() for b in (m.get("supportedBackends") or [])]
            and (str(m.get("id", "")).lower() in cluster_catalog_ids or not has_cluster_filter)
        ) else None
        if not recommendable_by_default(m):
            continue
        if all(p.meets_profile(m, backend=backend_check)[0] for p in policies):
            eligible_models.append(m)

    recommendations: Dict[str, Dict[str, Any]] = {}
    unfilled: Dict[str, str] = {}
    for slot in RECOMMENDATION_SLOTS:
        candidates = [m for m in eligible_models if _role_matches(m, slot)]
        if slot in OPEN_WEIGHT_ONLY_SLOTS:
            # Strict: these slots only ever hold open-weight models served locally or on the on-prem cluster.
            candidates = [
                m for m in candidates
                if "open-weights" in (m.get("policyTags") or [])
                and str(m.get("provider", "ollama")).lower() in ("ollama", "openai_compat")
            ]
        if not candidates:
            unfilled[slot] = "No model allowed by the active policy can fill this role."
            continue

        scored: List[Tuple[float, str, bool, Dict[str, Any]]] = []
        for c in candidates:
            sc, prov, inst, fits = _evaluate_candidate(
                c,
                slot=slot,
                eff_vram_gb=eff_vram,
                ram_total_gb=float(getattr(hw, "ram_total_gb", 16.0) or 16.0),
                ram_avail_gb=float(getattr(hw, "ram_available_gb", 8.0) or 8.0),
                legacy_hw_tier=legacy_hw_tier,
                installed_ollama=installed_models,
                cluster_catalog_ids=cluster_catalog_ids,
                cluster_active=cluster_active,
                has_cluster_filter=has_cluster_filter,
                active_cloud=active_cloud,
            )
            if fits:
                scored.append((sc, prov, inst, c))

        if not scored:
            unfilled[slot] = "No allowed model fits this hardware (or its cloud provider is not active)."
            continue

        scored.sort(key=lambda item: item[0], reverse=True)
        _best_score, best_prov, best_inst, best = scored[0]
        recommendations[slot] = {
            "model_id": best["id"],
            "model_name": best["name"],
            "provider": best_prov,
            "is_installed": best_inst,
            "origin": best["origin"],
            **licence_summary(best),
            "parameters": best.get("parameters", ""),
            "capability_tier": int(best.get("capabilityTier", 0) or 0),
            "latency_class": best.get("latencyClass", "balanced"),
            "min_vram_gb": float(best.get("minVramGb", 0.0) or 0.0),
            "supported_backends": list(best.get("supportedBackends") or [best["provider"]]),
            "hardware_tier": legacy_hw_tier,
            "model_tier": eff_tier,
            "model_tier_id": eff_tier_id,
            "policy": policy.id,
            # Other allowed models that also fit here, best first, so a person can pick one in the GUI. Every one
            # already passed the same policy, role and fit checks as the recommendation.
            "alternatives": [
                {"model_id": c["id"], "model_name": c["name"], "provider": prov, "is_installed": inst,
                 "origin": c["origin"], **licence_summary(c),
                 "capability_tier": int(c.get("capabilityTier", 0) or 0)}
                for _sc, prov, inst, c in scored[1:6]
            ],
        }

    return {
        "policy_id": policy.id,
        "enforced_policies": [p.id for p in policies],
        "hardware_tier": legacy_hw_tier,
        "model_tier": eff_tier,
        "model_tier_id": eff_tier_id,
        "effective_vram_gb": eff_vram,
        "cluster_active": cluster_active,
        "cluster_endpoint": norm_cluster_ep,
        "recommendations": recommendations,
        "unfilled_slots": unfilled,
    }

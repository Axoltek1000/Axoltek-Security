# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Hardware-recommended model slots for the war room's local AI (Milestone 3 Wave D, contract 2.6 and 3.4).

Two slots: ``fast_triage`` (rewords cards) and ``deep_reasoner`` (answers questions). Each resolves to an
open-weight model served on this computer (loopback Ollama) that the engagement's AI policy allows and that is
installed, or to "no model" with a reason key. The recommendation mirrors the GUI's Wave B rule
(``gui_server._recommend_models_wave_b``): every active policy is enforced, every slot is re-checked with
``router.policy.can_select_model``, the legacy fallback only ever takes an open-weight local model, and any error
clears every recommendation (fail closed). Nothing here downloads a model; the GUI's install button uses the
existing ``/api/bootstrap/pull`` route.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

PathLike = Union[str, Path]

SLOTS = ("fast_triage", "deep_reasoner")
SETTINGS_SCHEMA = "axoltek.swarm.warroom-ai/1"
SETTINGS_NAME = "warroom-ai.json"
HARDWARE_CACHE_S = 600
INSTALLED_CACHE_S = 30
#: Seam: ``() -> HardwareProfile``; None = ``bootstrap.profiler.profile_system``.
PROFILE_FACTORY: Optional[Callable[[], Any]] = None
#: Seam: ``() -> list of installed model names`` (or None = cannot ask); None = loopback Ollama ``/api/tags``.
INSTALLED_FACTORY: Optional[Callable[[], Optional[List[str]]]] = None
SLOT_REASONS = ("wr.ai.slot.not_installed", "wr.ai.slot.not_allowed", "wr.ai.slot.no_fit")
WHY_KEYS = ("wr.ai.why.tier", "wr.ai.why.vram", "wr.ai.why.ram", "wr.ai.why.policy", "wr.ai.why.open_weight",
            "wr.ai.why.local_only")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,119}$")
_POLICY_ALIASES = {"five-eyes": "five-eyes-gov", "eu": "eu-regulated", "air-gapped": "air-gapped-local-only",
                   "unrestricted": "unrestricted"}
_POLICY_RANK = {"air-gapped-local-only": 3, "five-eyes-gov": 2, "eu-regulated": 2, "unrestricted": 0}
_LEGACY = (("fast_triage", ("scripter", "reasoner")), ("deep_reasoner", ("security-specialist", "reasoner")))

_LOCK = threading.Lock()
_HW: Dict[str, Any] = {"at": None, "hw": None, "factory": None}
_INST: Dict[str, Any] = {"at": None, "names": None}


@dataclass(frozen=True)
class SlotChoice:
    slot: str
    provider: Optional[str]
    model_id: Optional[str]
    base_url: Optional[str]
    source: str
    reason_key: Optional[str]


def _none(slot: str, reason: str) -> SlotChoice:
    return SlotChoice(slot=slot, provider=None, model_id=None, base_url=None, source="none", reason_key=reason)


def _now(now: Optional[datetime]) -> datetime:
    n = now if isinstance(now, datetime) else datetime.now(timezone.utc)
    return (n if n.tzinfo else n.replace(tzinfo=timezone.utc)).replace(microsecond=0)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------- settings ---
def settings_path(eng: PathLike) -> Path:
    return Path(eng) / "swarm" / SETTINGS_NAME


def default_settings() -> Dict[str, Any]:
    return {"schema": SETTINGS_SCHEMA, "enabled": True, "enrich_cards": True, "qa": True,
            "models": {"fast_triage": "auto", "deep_reasoner": "auto"}, "changed_at": None, "changed_by": None}


def load_settings(eng: PathLike) -> Tuple[Dict[str, Any], str]:
    """``(settings, state)``: ``ok`` | ``absent`` (defaults) | ``damaged`` (AI off for the war room)."""
    p = settings_path(eng)
    if not p.exists():
        return default_settings(), "absent"
    try:
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm.stateio import read_json
        doc = read_json(p, limit=64 * 1024)
        if not isinstance(doc, dict) or doc.get("schema") != SETTINGS_SCHEMA or not ad.mac_ok(eng, b"warroom-ai|", doc):
            raise ValueError("damaged")
        models = doc.get("models")
        if not all(isinstance(doc.get(k), bool) for k in ("enabled", "enrich_cards", "qa")) \
                or not isinstance(models, dict) or set(models) != set(SLOTS) \
                or not all(isinstance(v, str) and (v == "auto" or _MODEL_RE.fullmatch(v)) for v in models.values()):
            raise ValueError("damaged")
        return {k: v for k, v in doc.items() if k != "mac"}, "ok"
    except Exception:
        off = default_settings()
        off.update({"enabled": False, "enrich_cards": False, "qa": False})
        return off, "damaged"


def save_settings(eng: PathLike, *, enabled: bool, enrich_cards: bool, qa: bool, models: Mapping[str, str], by: str,
                  now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm.stateio import atomic_write
        if not ad.is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        if not all(isinstance(x, bool) for x in (enabled, enrich_cards, qa)) or not isinstance(models, Mapping) \
                or not set(models) <= set(SLOTS):
            return {"ok": False, "error": "bad_value"}
        clean: Dict[str, str] = {}
        for s in SLOTS:
            v = models.get(s, "auto")
            if not isinstance(v, str) or not (v == "auto" or _MODEL_RE.fullmatch(v)):
                return {"ok": False, "error": "bad_value", "field": s}
            if v != "auto" and not _allowed(eng, v):
                return {"ok": False, "error": "model_not_allowed", "field": s}
            clean[s] = v
        body = {"schema": SETTINGS_SCHEMA, "enabled": enabled, "enrich_cards": enrich_cards, "qa": qa,
                "models": clean, "changed_at": _iso(n), "changed_by": " ".join(str(by).split())[:120]}
        body["mac"] = ad.mac_of(eng, b"warroom-ai|", body)
        settings_path(eng).parent.mkdir(parents=True, exist_ok=True)
        atomic_write(settings_path(eng), body)
        try:
            from axoltek.alerting import audit
            audit.append(eng, "warroom_ai_settings_changed", {"enabled": enabled, "enrich_cards": enrich_cards,
                                                              "qa": qa, "models": clean, "by": body["changed_by"]},
                         now=n)
        except Exception:
            pass
        return {"ok": True, "settings": {k: v for k, v in body.items() if k != "mac"}}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------ hardware & policy ---
def _policies(eng: PathLike) -> Optional[List[str]]:
    """The active policy ids (saved engagement policy, canonical); None = unreadable (AI off)."""
    try:
        from axoltek.swarm.ai_config import engagement_policy_id
        pid = engagement_policy_id(eng)
    except Exception:
        return None
    if pid is None:
        return None
    return [_POLICY_ALIASES.get(pid.lower(), pid)]


def _strictest(pols: List[str]) -> str:
    best, score = "unrestricted", -1
    for p in pols or ["unrestricted"]:
        s = _POLICY_RANK.get(p, 1)
        if s > score:
            best, score = p, s
    return best


def hardware() -> Optional[Any]:
    """The hardware profile, cached for :data:`HARDWARE_CACHE_S` seconds (per factory). None on any error."""
    t = time.monotonic()
    fac = PROFILE_FACTORY
    with _LOCK:
        if _HW["hw"] is not None and _HW["factory"] is fac and _HW["at"] is not None \
                and t - _HW["at"] < HARDWARE_CACHE_S:
            return _HW["hw"]
    try:
        if fac is not None:
            hw = fac()
        else:
            from axoltek.bootstrap.profiler import profile_system
            hw = profile_system()
    except Exception:
        return None
    with _LOCK:
        _HW.update({"at": t, "hw": hw, "factory": fac})
    return hw


def installed() -> Optional[List[str]]:
    fac = INSTALLED_FACTORY
    try:
        if fac is not None:
            names = fac()
            return [str(x) for x in names] if isinstance(names, (list, tuple)) else None
        t = time.monotonic()
        with _LOCK:
            if _INST["at"] is not None and t - _INST["at"] < INSTALLED_CACHE_S:
                return _INST["names"]
        from axoltek.llm.ollama_url import DEFAULT_OLLAMA_URL
        from axoltek.swarm.providers import installed_models
        names = installed_models(DEFAULT_OLLAMA_URL)
        with _LOCK:
            _INST.update({"at": t, "names": names})
        return names
    except Exception:
        return None


def _is_installed(model_id: str, names: Optional[List[str]]) -> bool:
    if not names:
        return False
    low = {n.lower() for n in names}
    m = model_id.lower()
    return m in low or (":" not in m and f"{m}:latest" in low)


def _allowed(eng: PathLike, model_id: str) -> bool:
    pols = _policies(eng)
    if not pols:
        return False
    try:
        from axoltek.router.policy import can_select_model
        return all(can_select_model(p, model_id, provider="ollama", endpoint_url=None, allow_cgnat=False)[0]
                   for p in pols)
    except Exception:
        return False


def _open_weight_local(rec: Any) -> bool:
    if not isinstance(rec, dict) or not rec.get("model_id") or str(rec.get("provider") or "") != "ollama":
        return False
    try:
        from axoltek.router.policy import find_catalog_model
        from axoltek.router.recommender import load_model_catalog
        m = find_catalog_model(str(rec["model_id"]), load_model_catalog())
        return bool(m is not None and "open-weights" in (m.get("policyTags") or []))
    except Exception:
        return False


def recommend(hw: Any, pols: List[str], names: Optional[List[str]]) -> Dict[str, Any]:
    """Mirror of ``gui_server._recommend_models_wave_b`` for the two war-room slots (local Ollama only, no cloud,
    no cluster). Fails closed: any error -> ``{"recommendations": {}, "error_key"}``."""
    failed = {"recommendations": {}, "error_key": "wr.ai.slot.not_allowed"}
    try:
        from axoltek.router.policy import can_select_model
        from axoltek.router.recommender import recommend_models
        pid = _strictest(pols)
        recs = recommend_models(hw=hw, policy_id=pid, installed_ollama_models=list(names or []),
                                active_cloud_providers=[], cluster_models=None, cluster_endpoint=None,
                                extra_policy_ids=[p for p in pols if p != pid], allow_cgnat=False)
        if not isinstance(recs, dict) or not isinstance(recs.get("recommendations"), dict) or recs.get("error"):
            return failed
        rmap = recs["recommendations"]
        for key in list(rmap):
            slot = rmap.get(key)
            if not isinstance(slot, dict) or not slot.get("model_id") or str(slot.get("provider") or "") != "ollama":
                rmap.pop(key, None)
                continue
            if not all(can_select_model(p, slot["model_id"], provider="ollama", endpoint_url=None,
                                        allow_cgnat=False)[0] for p in pols):
                rmap.pop(key, None)
        for key, sources in _LEGACY:
            if key in rmap:
                continue
            for src in sources:
                if _open_weight_local(rmap.get(src)):
                    rmap[key] = dict(rmap[src])
                    break
        for key in SLOTS:
            if key in rmap and not _open_weight_local(rmap[key]):
                rmap.pop(key, None)
        return recs
    except Exception:
        return failed


def _hw_view(hw: Any) -> Dict[str, Any]:
    try:
        tier = int(getattr(hw, "model_tier", 0) or 0)
        return {"tier": tier, "tier_label": str(getattr(hw, "model_tier_id", "") or ""),
                "effective_vram_gb": round(float(getattr(hw, "effective_vram_gb", 0.0) or 0.0), 1),
                "ram_gb": round(float(getattr(hw, "ram_total_gb", 0.0) or 0.0), 1),
                "gpu_count": int(getattr(hw, "gpu_count", 0) or 0),
                "apple_unified": bool(getattr(hw, "unified_memory_gb", None))}
    except Exception:
        return {"tier": 0, "tier_label": "", "effective_vram_gb": 0.0, "ram_gb": 0.0, "gpu_count": 0,
                "apple_unified": False}


def _why(rec: Mapping[str, Any], hwv: Mapping[str, Any], pols: List[str]) -> List[Dict[str, Any]]:
    return [{"key": "wr.ai.why.tier", "params": {"tier": int(rec.get("model_tier") or hwv["tier"])}},
            {"key": "wr.ai.why.vram", "params": {"gb": hwv["effective_vram_gb"]}},
            {"key": "wr.ai.why.ram", "params": {"gb": hwv["ram_gb"]}},
            {"key": "wr.ai.why.policy", "params": {"policies": ", ".join(pols), "what": ", ".join(pols)}},
            {"key": "wr.ai.why.open_weight", "params": {}},
            {"key": "wr.ai.why.local_only", "params": {}}]


def _base_url() -> Optional[str]:
    try:
        from axoltek.llm.ollama_url import DEFAULT_OLLAMA_URL, loopback_ollama_url
        return loopback_ollama_url(DEFAULT_OLLAMA_URL)
    except Exception:
        return None


def _resolve(eng: PathLike, slot: str, settings: Mapping[str, Any], sstate: str, pols: Optional[List[str]],
             recs: Mapping[str, Any], names: Optional[List[str]]) -> SlotChoice:
    if slot not in SLOTS:
        return _none(str(slot), "wr.ai.slot.not_allowed")
    if sstate == "damaged" or not settings.get("enabled") or not pols:
        return _none(slot, "wr.ai.slot.not_allowed")
    base = _base_url()
    if not base:
        return _none(slot, "wr.ai.slot.not_allowed")
    want = str((settings.get("models") or {}).get(slot) or "auto")
    if want == "auto":
        rec = (recs.get("recommendations") or {}).get(slot)
        if not isinstance(rec, dict) or not rec.get("model_id"):
            return _none(slot, "wr.ai.slot.no_fit" if not recs.get("error_key") else "wr.ai.slot.not_allowed")
        mid = str(rec["model_id"])
        if not _is_installed(mid, names):
            return _none(slot, "wr.ai.slot.not_installed")
        return SlotChoice(slot=slot, provider="ollama", model_id=mid, base_url=base, source="recommended",
                          reason_key=None)
    if not _MODEL_RE.fullmatch(want) or not _allowed(eng, want):
        return _none(slot, "wr.ai.slot.not_allowed")
    if not _is_installed(want, names):
        return _none(slot, "wr.ai.slot.not_installed")
    return SlotChoice(slot=slot, provider="ollama", model_id=want, base_url=base, source="configured", reason_key=None)


def _context(eng: PathLike) -> Tuple[Dict[str, Any], str, Optional[List[str]], Dict[str, Any], Optional[List[str]], Any]:
    settings, sstate = load_settings(eng)
    pols = _policies(eng)
    names = installed()
    hw = hardware()
    if pols and hw is not None and sstate != "damaged":
        recs = recommend(hw, pols, names)
    else:
        recs = {"recommendations": {}, "error_key": "wr.ai.slot.not_allowed"}
    return settings, sstate, pols, recs, names, hw


def resolve(eng: PathLike, slot: str) -> SlotChoice:
    """The model a slot uses now, or ``provider None`` with a ``wr.ai.slot.*`` reason. Never raises."""
    try:
        settings, sstate, pols, recs, names, _hw = _context(eng)
        return _resolve(eng, slot, settings, sstate, pols, recs, names)
    except Exception:
        return _none(str(slot), "wr.ai.slot.not_allowed")


def brief(eng: PathLike) -> Dict[str, Any]:
    try:
        settings, sstate, pols, recs, names, _hw = _context(eng)
        fast = _resolve(eng, "fast_triage", settings, sstate, pols, recs, names)
        deep = _resolve(eng, "deep_reasoner", settings, sstate, pols, recs, names)
        on = bool(settings.get("enabled")) and sstate != "damaged"
        return {"qa": bool(on and settings.get("qa") and (deep.model_id or fast.model_id)),
                "enrich": bool(on and settings.get("enrich_cards") and fast.model_id),
                "deep_reasoner": deep.model_id, "fast_triage": fast.model_id}
    except Exception:
        return {"qa": False, "enrich": False, "deep_reasoner": None, "fast_triage": None}


def status(eng: PathLike, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        settings, sstate, pols, recs, names, hw = _context(eng)
        hwv = _hw_view(hw)
        slots: Dict[str, Any] = {}
        for s in SLOTS:
            rec = (recs.get("recommendations") or {}).get(s)
            choice = _resolve(eng, s, settings, sstate, pols, recs, names)
            recommended = None
            install = None
            inst = False
            if isinstance(rec, dict) and rec.get("model_id"):
                mid = str(rec["model_id"])
                inst = _is_installed(mid, names)
                recommended = {"model_id": mid, "provider": "ollama", "tier": int(rec.get("capability_tier") or 0),
                               "why": _why(rec, hwv, pols or [])}
                if not inst:
                    ok = _allowed(eng, mid)
                    install = {"model": mid, "allowed": ok, "blocked_reason": None if ok else "wr.ai.slot.not_allowed",
                               "route": "/api/bootstrap/pull"}
            want = str((settings.get("models") or {}).get(s) or "auto")
            slots[s] = {"recommended": recommended,
                        "unfilled_reason_key": None if recommended else ("wr.ai.slot.not_allowed" if not pols
                                                                         or recs.get("error_key")
                                                                         else "wr.ai.slot.no_fit"),
                        "installed": inst, "configured": None if want == "auto" else want,
                        "in_use": {"model_id": choice.model_id, "provider": choice.provider}
                        if choice.model_id else None,
                        "reason_key": choice.reason_key, "install": install}
        none_in_use = all(v["in_use"] is None for v in slots.values())
        return {"ok": True, "hardware": hwv, "policy_ids": list(pols or []), "slots": slots,
                "settings": settings, "settings_state": sstate,
                "fallback_key": "wr.ai.fallback.no_model" if none_in_use else None}
    except Exception:
        return {"ok": False, "error": "io_error"}


__all__ = ["SLOTS", "SETTINGS_SCHEMA", "HARDWARE_CACHE_S", "PROFILE_FACTORY", "INSTALLED_FACTORY", "SlotChoice",
           "status", "brief", "resolve", "save_settings", "load_settings", "recommend", "default_settings"]

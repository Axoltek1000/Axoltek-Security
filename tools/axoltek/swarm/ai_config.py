# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Adaptive defence AI settings (docs/dev/SWARM-WAVE2-CONTRACT.md sections 2.1, 2.2 and 3.1).

The GUI keeps the owner's choices per user (``gui-settings.json`` ``swarmAi``, normalised here) and, at
run launch, writes a snapshot to ``<eng>/swarm/ai-config.json`` through :func:`write_run_config`. The
Conductor reads that snapshot with :func:`read_run_config`. Nothing here is set through an environment
variable and nothing here touches the network.

Fail closed everywhere: a missing, unreadable or invalid file, an unreadable ``ai-policy.json``, a model
that is not installed, not allowed by the AI policy or not evaluated, means "rule-based" for that role
(or for the whole run). Every function returns a plain dict and never raises.
"""

from __future__ import annotations

import copy
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME

AI_MODES = ("off", "local")
AI_BACKENDS = ("ollama", "openai_compat")
AI_ROLES = ("triage", "scout", "scribe", "scripter")
SPEEDS = ("gentle", "normal", "fast")
PRESENCE_MAX_AGE_S = 90
CONFIG_SCHEMA = "axoltek.swarm.ai-config/1"
CONFIG_NAME = "ai-config.json"
MAX_CONFIG_BYTES = 64 * 1024
#: Model evaluation results a role may use (``safe_only`` only when the owner picked it on purpose).
USABLE_EVAL = ("passed", "safe_only")
#: Design 3.4 "Resident models": how many DIFFERENT models a run may keep loaded at once.
RESIDENT_MODELS = {"gentle": 1, "normal": 1, "fast": 2}
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,119}$")

DEFAULT_SETTINGS: Dict[str, Any] = {
    "ai": "off",
    "speed": "gentle",
    "models": {r: "" for r in AI_ROLES},
    "scripts": False,
    "cloud": {"explanations": False},
    "updatedAt": None,
}


def _iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_model_name(value: Any) -> str:
    """A model name as Ollama lists it (``name:tag``), or "" when it does not look like one."""
    s = value.strip() if isinstance(value, str) else ""
    return s if _MODEL_RE.match(s) and ".." not in s else ""


def normalize_settings(raw: Any) -> Dict[str, Any]:
    """Any input -> the contract 2.2 shape (unknown or bad values fall back to the defaults)."""
    out = copy.deepcopy(DEFAULT_SETTINGS)
    try:
        if not isinstance(raw, dict):
            return out
        if raw.get("ai") in AI_MODES:
            out["ai"] = raw["ai"]
        if raw.get("speed") in SPEEDS:
            out["speed"] = raw["speed"]
        models = raw.get("models") if isinstance(raw.get("models"), dict) else {}
        for r in AI_ROLES:
            out["models"][r] = clean_model_name(models.get(r))
        out["scripts"] = raw.get("scripts") is True
        cloud = raw.get("cloud") if isinstance(raw.get("cloud"), dict) else {}
        out["cloud"]["explanations"] = cloud.get("explanations") is True
        ts = raw.get("updatedAt")
        out["updatedAt"] = ts if isinstance(ts, str) and len(ts) <= 40 else None
    except Exception:
        return copy.deepcopy(DEFAULT_SETTINGS)
    return out


# ------------------------------------------------------------------------------- policy / models ----
def engagement_policy_id(eng: Union[str, Path, None]) -> Optional[str]:
    """``selectedPolicy`` of ``<eng>/ai-policy.json``; ``"unrestricted"`` when the file is absent; None when it
    exists but cannot be read or names no policy (fail closed: AI off)."""
    try:
        if eng is None:
            return None
        p = Path(eng) / "ai-policy.json"
        if not p.exists():
            return "unrestricted"
        if p.stat().st_size > MAX_CONFIG_BYTES:
            return None
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        pid = doc.get("selectedPolicy") if isinstance(doc, dict) else None
        if not isinstance(pid, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", pid):
            return None
        return pid
    except Exception:
        return None


def model_allowed(
    policy_id: Optional[str],
    model: str,
    *,
    provider: str = "ollama",
    endpoint_url: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """Jurisdiction filter (router/policy.py) for one model on ``ollama`` or ``openai_compat``.

    A model in Axoltek's model catalogue (matched by primary id, HuggingFace/vLLM alias, or another spelling of
    the same weights such as ``:latest`` or a longer Ollama tag) must meet the policy profile, including its
    licence gate. A name from a well-known non-commercial family (catalogue ``restrictedFamilies``) is refused by
    every profile whose licence gate excludes non-commercial models. Any other model not in the catalogue has no
    recorded licence: it is allowed only by a profile without origin or tag rules whose licence gate accepts
    ``unverified`` licences. Among the built-in profiles that is only Default (``unrestricted``), which lets a
    model the person names through with a licence warning but never recommends it; the government, EU and
    air-gapped profiles refuse it. An unknown or unreadable policy refuses (fail closed).
    """
    try:
        if not policy_id:
            return False, "swarm.fallback.policy_unreadable"
        mid = str(model or "").strip()
        if not mid:
            return False, "swarm.fallback.model_missing"
        from axoltek.router.policy import can_select_model
        ok, _why = can_select_model(
            policy_id,
            mid,
            provider=provider,
            endpoint_url=endpoint_url,
        )
        return (True, None) if ok else (False, "swarm.fallback.policy_blocked")
    except Exception:
        return False, "swarm.fallback.policy_blocked"


def cloud_allowed(policy_id: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Whether the AI policy permits any cloud provider at all (air-gapped profiles do not)."""
    try:
        if not policy_id:
            return False, "swarm.fallback.policy_unreadable"
        from axoltek.router.policy import load_policy_profiles
        policy = load_policy_profiles().get(policy_id)
        if policy is None:
            return False, "swarm.fallback.policy_blocked"
        if not any(p in ("anthropic", "openai", "gemini") for p in policy.allowed_providers):
            return False, "swarm.fallback.policy_blocked"
        return True, None
    except Exception:
        return False, "swarm.fallback.policy_blocked"


def role_eval_status(eval_results: Any, model: str, role: str) -> str:
    """The evaluation status of ``model`` for ``role`` (``untested`` when there is no usable result)."""
    try:
        ent = (eval_results or {}).get(model)
        if not isinstance(ent, dict):
            return "untested"
        roles = ent.get("roles") if isinstance(ent.get("roles"), dict) else {}
        r = roles.get(role) if isinstance(roles.get(role), dict) else None
        if r is None:
            return "untested"
        st = r.get("status")
        return st if st in ("untested", "running", "passed", "safe_only", "failed", "error") else "untested"
    except Exception:
        return "untested"


def model_usable(model: str, role: str, *, policy_id: Optional[str], installed: Optional[List[str]],
                 eval_results: Any, provider: str = "ollama",
                 endpoint_url: Optional[str] = None) -> Tuple[bool, Optional[str], str]:
    """``(usable, reason_key, eval_status)`` for one role's model."""
    ev = role_eval_status(eval_results, model, role) if model else "untested"
    if not model:
        return False, None, ev
    if policy_id is None:
        return False, "swarm.fallback.policy_unreadable", ev
    ok, why = model_allowed(policy_id, model, provider=provider, endpoint_url=endpoint_url)
    if not ok:
        return False, why, ev
    if installed is None or model not in set(installed):
        return False, "swarm.fallback.model_missing", ev
    if ev not in USABLE_EVAL:
        return False, "swarm.fallback.not_evaluated", ev
    return True, None, ev


def resident_limit(speed: Any) -> int:
    """Design 3.4: 1 different model on Gentle and Normal, 2 on Fast (unknown speed -> Gentle's limit)."""
    return RESIDENT_MODELS.get(speed if isinstance(speed, str) else "", RESIDENT_MODELS["gentle"])


def apply_resident_limit(roles: Dict[str, Dict[str, Any]], speed: Any) -> Dict[str, Dict[str, Any]]:
    """Keep at most :func:`resident_limit` different models among the roles that would use one (in
    :data:`AI_ROLES` order: the first models win). Any other role falls back to the fixed rules with
    ``swarm.fallback.resident_limit``. Changes ``roles`` in place and returns it."""
    limit = resident_limit(speed)
    kept: List[str] = []
    for role in AI_ROLES:
        r = roles.get(role)
        if not isinstance(r, dict) or r.get("use") != "model":
            continue
        m = str(r.get("model") or "")
        if m in kept:
            continue
        if len(kept) < limit:
            kept.append(m)
            continue
        r["use"] = "rule"
        r["reason_key"] = "swarm.fallback.resident_limit"
    return roles


# ----------------------------------------------------------------------------------- validation ----
def validate_settings(raw: Any, *, installed: Optional[List[str]], policy_id: Optional[str],
                      eval_results: Any, saved: Any = None) -> Dict[str, Any]:
    """Check a settings change from the GUI. Switching anything OFF always validates.

    A model is checked only when it would be used (AI "local") AND it is new: a job's model that is already
    saved and did not change is not re-checked, so a model that later stopped being usable (the local AI
    service is not running, the model was removed, its check is out of date, the policy changed) never
    blocks switching AI off, choosing "Fixed rules" for a job or changing the speed. Such a model is simply
    not used by a run (``effective`` says why). Setting a job to "" is always valid.

    With AI on, the jobs may use at most :func:`resident_limit` different models for the chosen speed
    (design 3.4: one on Gentle and Normal, two on Fast); more gives ``too_many_models``."""
    try:
        if not isinstance(raw, dict):
            return {"ok": False, "error": "bad_value", "field": "ai"}
        if "ai" in raw and raw.get("ai") not in AI_MODES:
            return {"ok": False, "error": "bad_value", "field": "ai"}
        if "speed" in raw and raw.get("speed") not in SPEEDS:
            return {"ok": False, "error": "bad_value", "field": "speed"}
        if "scripts" in raw and not isinstance(raw.get("scripts"), bool):
            return {"ok": False, "error": "bad_value", "field": "scripts"}
        cloud = raw.get("cloud", {})
        if not isinstance(cloud, dict) or ("explanations" in cloud and not isinstance(cloud.get("explanations"), bool)):
            return {"ok": False, "error": "bad_value", "field": "cloud.explanations"}
        models = raw.get("models", {})
        if not isinstance(models, dict) or set(models) - set(AI_ROLES):
            return {"ok": False, "error": "bad_value", "field": "models"}
        will_use = raw.get("ai", "off") == "local"
        old = normalize_settings(saved) if isinstance(saved, dict) else None
        for role in AI_ROLES:
            m = models.get(role, "")
            if m in ("", None):
                continue
            if not isinstance(m, str) or not clean_model_name(m):
                return {"ok": False, "error": "bad_value", "field": f"models.{role}"}
            m = clean_model_name(m)
            if not will_use:
                continue                    # AI off: the model is kept for later but not used, nothing to check
            if old is not None and old["ai"] == "local" and old["models"].get(role) == m:
                continue                    # unchanged and already saved: never blocks another change
            if policy_id is None or not model_allowed(policy_id, m)[0]:
                return {"ok": False, "error": "policy_blocked", "field": f"models.{role}"}
            if installed is None or m not in set(installed):
                return {"ok": False, "error": "model_not_installed", "field": f"models.{role}"}
            st = role_eval_status(eval_results, m, role)
            if st in ("failed", "error"):
                return {"ok": False, "error": "eval_failed", "field": f"models.{role}"}
            if st not in USABLE_EVAL:
                return {"ok": False, "error": "eval_untested", "field": f"models.{role}"}
        if will_use:
            # Design 3.4 "Resident models": Gentle and Normal keep ONE model loaded, Fast at most two.
            distinct = {clean_model_name(m) for m in models.values() if isinstance(m, str) and clean_model_name(m)}
            if len(distinct) > resident_limit(raw.get("speed", "gentle")):
                return {"ok": False, "error": "too_many_models", "field": "models"}
        if cloud.get("explanations") is True and not cloud_allowed(policy_id)[0]:
            return {"ok": False, "error": "policy_blocked", "field": "cloud.explanations"}
        settings = normalize_settings(raw)
        settings["updatedAt"] = _iso()
        return {"ok": True, "settings": settings}
    except Exception:
        return {"ok": False, "error": "bad_value", "field": "ai"}


def scripts_state(settings: Dict[str, Any], *, attended: bool, present: bool) -> Dict[str, Any]:
    """Owner decision 4: never on Gentle; on Normal/Fast only when the setting is on, the run was started by
    a person in the GUI (attended) AND that person is at the app (fresh presence)."""
    if not settings.get("scripts"):
        return {"on": False, "reason_key": "swarm.scripts.off_setting"}
    if settings.get("speed") not in ("normal", "fast"):
        return {"on": False, "reason_key": "swarm.scripts.off_gentle"}
    if not attended:
        return {"on": False, "reason_key": "swarm.scripts.not_attended"}
    if not present:
        return {"on": False, "reason_key": "swarm.scripts.owner_away"}
    return {"on": True, "reason_key": "swarm.scripts.on"}


def gui_state_dir() -> Path:
    """The app's per-user state folder (where the GUI keeps the release check recorded on this computer).
    Read only; nothing is created. Must name the same folder as ``gui_server.user_state_dir``.

    Windows: %LOCALAPPDATA%/axoltek-gui. macOS: ~/Library/Application Support/axoltek-gui. Linux and other
    POSIX: $XDG_STATE_HOME/axoltek-gui (default ~/.local/state/axoltek-gui); never $XDG_RUNTIME_DIR, which is
    wiped at every logout or reboot."""
    import sys
    home = os.path.expanduser("~")
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    elif sys.platform == "darwin":
        base = os.path.join(home, "Library", "Application Support")
    else:
        xdg = os.environ.get("XDG_STATE_HOME") or ""
        base = xdg if os.path.isabs(xdg) else os.path.join(home, ".local", "state")
    return Path(base) / "axoltek-gui"


def scripts_policy(*, speed: str, attended: bool, sandbox_state: str, owner_unattended_opt_in: bool,
                   release_gate_passed: bool) -> Dict[str, Any]:
    """Wave 5 (docs/dev/SWARM-WAVE5-CONTRACT.md 3.6, owner decision 4). Gentle: never. Attended: the Wave 2 rule
    (Normal / Fast only). Unattended: only when the OS sandbox check is ``verified`` AND the owner switched
    unattended scripts on AND the release gate passed. Anything unknown fails closed."""
    if speed not in ("normal", "fast"):
        return {"allowed": False, "reason_key": "swarm.scripts.gentle_off"}
    if attended is True:
        return {"allowed": True, "reason_key": "swarm.scripts.allowed"}
    if sandbox_state != "verified":
        return {"allowed": False, "reason_key": "swarm.scripts.sandbox_unverified"}
    if owner_unattended_opt_in is not True:
        return {"allowed": False, "reason_key": "swarm.scripts.opt_in_off"}
    if release_gate_passed is not True:
        return {"allowed": False, "reason_key": "swarm.scripts.gate_off"}
    return {"allowed": True, "reason_key": "swarm.scripts.allowed"}


def effective(settings: Any, *, policy_id: Optional[str], installed: Optional[List[str]], eval_results: Any,
              attended: bool = True, present: bool = True, provider: str = "ollama",
              endpoint_url: Optional[str] = None) -> Dict[str, Any]:
    """What a run would really use with these settings (contract 3.1). Never raises."""
    s = normalize_settings(settings)
    roles: Dict[str, Dict[str, Any]] = {}
    off_reason: Optional[str] = None
    if s["ai"] != "local":
        off_reason = None
    elif policy_id is None:
        off_reason = "swarm.fallback.policy_unreadable"
    any_model = False
    for role in AI_ROLES:
        m = s["models"][role]
        if s["ai"] != "local" or off_reason:
            roles[role] = {"use": "rule", "model": m, "reason_key": off_reason}
            continue
        ok, why, _ev = model_usable(m, role, policy_id=policy_id, installed=installed,
                                    eval_results=eval_results, provider=provider, endpoint_url=endpoint_url)
        roles[role] = {"use": "model" if ok else "rule", "model": m, "reason_key": why}
    apply_resident_limit(roles, s["speed"])
    any_model = any(r["use"] == "model" for r in roles.values())
    ai ="local" if (s["ai"] == "local" and not off_reason and any_model) else "off"
    if ai == "local" and roles["scripter"]["use"] == "model":
        scripts = scripts_state(s, attended=attended, present=present)
    elif s["scripts"] and s["speed"] not in ("normal", "fast"):
        scripts = {"on": False, "reason_key": "swarm.scripts.off_gentle"}
    elif s["scripts"]:
        # Switched on, but no usable model for "Writing check scripts" (the scripter role says why in ai_roles).
        scripts = {"on": False, "reason_key": "swarm.scripts.no_model"}
    else:
        scripts = {"on": False, "reason_key": "swarm.scripts.off_setting"}
    if s["cloud"]["explanations"]:
        ok, why = cloud_allowed(policy_id)
        # Wave 2: no cloud provider is configured from the GUI yet, so cloud explanations stay off even when
        # the policy would allow them (reported honestly as "no model").
        cloud = {"on": False, "reason_key": why or "swarm.fallback.model_missing"}
    else:
        cloud = {"on": False, "reason_key": None}
    return {"ai": ai, "roles": roles, "scripts": scripts, "cloud": {"explanations": cloud}}


# ---------------------------------------------------------------------------------- run config ----
def config_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / CONFIG_NAME


def write_run_config(eng: Union[str, Path, None], settings: Any, *, by: str, policy_id: Optional[str],
                     installed: Optional[List[str]], eval_results: Any, ollama_url: str,
                     scripts_unattended: bool = False, backend: str = "ollama",
                     cluster_url: str = "") -> Dict[str, Any]:
    """Write ``<eng>/swarm/ai-config.json`` atomically (always, also for AI off). The GUI calls this at launch.

    ``scripts_unattended`` is the owner's stored "Let AI check scripts run when I am away" (gui-settings
    ``swarmScripts.unattended``). It is only a wish: the run checks the safety box and the release check itself
    (:func:`scripts_policy`, contract 3.6) and refuses while either has not passed."""
    try:
        if eng is None or not Path(eng).is_dir():
            return {"ok": False, "error": "bad_engagement"}
    except Exception:
        return {"ok": False, "error": "bad_engagement"}
    try:
        from axoltek.guard.lock import atomic_write_json
        from axoltek.llm.ollama_url import loopback_ollama_url
        from axoltek.llm.openai_compat import validate_onprem_endpoint
        from axoltek.swarm.explain import clean_text
        if backend not in AI_BACKENDS:
            return {"ok": False, "error": "bad_backend"}
        s = normalize_settings(settings)
        if backend == "openai_compat":
            ep_ok, norm_cluster, _why = validate_onprem_endpoint(
                cluster_url,
                policy_id=policy_id if isinstance(policy_id, str) and policy_id else None,
                resolve_dns=False,
            )
            valid_url = norm_cluster if ep_ok else None
            eff = effective(s, policy_id=policy_id, installed=installed, eval_results=eval_results,
                            provider="openai_compat", endpoint_url=valid_url)
            ai = eff["ai"] if valid_url else "off"
            url = ""
        else:
            url = loopback_ollama_url(ollama_url)
            valid_url = url
            eff = effective(s, policy_id=policy_id, installed=installed, eval_results=eval_results)
            ai = eff["ai"] if url else "off"
        roles = {}
        for role in AI_ROLES:
            m = s["models"][role] if (ai == "local" and eff["roles"][role]["use"] == "model") else ""
            roles[role] = {"model": m, "eval": role_eval_status(eval_results, m, role) if m else "untested"}
        doc = {
            "schema": CONFIG_SCHEMA, "written_at": _iso(), "by": clean_text(by, limit=80) or "gui",
            "ai": ai, "speed": s["speed"], "policy_id": policy_id if isinstance(policy_id, str) else "",
            "ollama_url": url or "", "roles": roles, "scripts": bool(s["scripts"]),
            "scripts_unattended": bool(s["scripts"]) and scripts_unattended is True,
            "cloud": {"explanations": bool(s["cloud"]["explanations"])},
        }
        if backend == "openai_compat":
            doc["backend"] = "openai_compat"
            doc["cluster_url"] = valid_url or ""
        p = config_path(eng)
        p.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(p, doc)
        return {"ok": True, "ai": ai, "speed": s["speed"], "scripts": bool(s["scripts"])}
    except Exception:
        return {"ok": False, "error": "io_error"}


def read_run_config(eng: Union[str, Path]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """``(config, None)`` or ``(None, reason_key)``. Strict: anything unexpected is refused (AI off)."""
    try:
        p = config_path(eng)
        if not p.is_file():
            return None, "swarm.fallback.model_missing"
        if p.stat().st_size > MAX_CONFIG_BYTES:
            return None, "swarm.fallback.error"
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != CONFIG_SCHEMA:
            return None, "swarm.fallback.error"
        if doc.get("ai") not in AI_MODES or doc.get("speed") not in SPEEDS:
            return None, "swarm.fallback.error"
        backend = doc.get("backend", "ollama")
        if backend not in AI_BACKENDS:
            return None, "swarm.fallback.error"
        from axoltek.llm.ollama_url import loopback_ollama_url
        from axoltek.llm.openai_compat import validate_onprem_endpoint
        pid = doc.get("policy_id")
        pid_str = pid if isinstance(pid, str) else ""
        url = doc.get("ollama_url") or ""
        norm_cluster = ""
        if backend == "openai_compat":
            raw_cluster = doc.get("cluster_url") or ""
            ep_ok, checked_cluster, _why = validate_onprem_endpoint(
                raw_cluster,
                policy_id=pid_str or None,
                resolve_dns=False,
            )
            if doc["ai"] == "local" and not (ep_ok and checked_cluster):
                return None, "swarm.fallback.not_loopback"
            norm_cluster = checked_cluster or ""
        else:
            if doc["ai"] == "local" and not loopback_ollama_url(url):
                return None, "swarm.fallback.not_loopback"
        roles = doc.get("roles")
        if not isinstance(roles, dict):
            return None, "swarm.fallback.error"
        clean_roles = {}
        for role in AI_ROLES:
            r = roles.get(role) if isinstance(roles.get(role), dict) else {}
            m = r.get("model", "")
            if m and not clean_model_name(m):
                return None, "swarm.fallback.error"
            ev = r.get("eval") if r.get("eval") in ("untested", "running", "passed", "safe_only", "failed",
                                                     "error") else "untested"
            clean_roles[role] = {"model": m or "", "eval": ev}
        if not isinstance(doc.get("scripts"), bool):
            return None, "swarm.fallback.error"
        su = doc.get("scripts_unattended", False)
        if not isinstance(su, bool):
            return None, "swarm.fallback.error"
        cloud = doc.get("cloud") if isinstance(doc.get("cloud"), dict) else {}
        out_cfg: Dict[str, Any] = {
            "ai": doc["ai"], "speed": doc["speed"], "policy_id": pid_str,
            "ollama_url": loopback_ollama_url(url) or "", "roles": clean_roles, "scripts": doc["scripts"],
            "scripts_unattended": bool(doc["scripts"]) and su,
            "cloud": {"explanations": cloud.get("explanations") is True},
            "by": str(doc.get("by") or "")[:80],
        }
        if backend == "openai_compat":
            out_cfg["backend"] = "openai_compat"
            out_cfg["cluster_url"] = norm_cluster
        return out_cfg, None
    except Exception:
        return None, "swarm.fallback.error"

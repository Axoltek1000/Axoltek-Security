# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Model providers for the swarm roles (design 3.2 ``providers.py``, 3.4; Wave 2 contract 3.5 and 4.1).

The swarm builds providers ONLY through :func:`axoltek.llm.providers.build_provider` over a chain
filtered by :func:`axoltek.llm.providers.production_chain`, so the test-only providers (``mock``,
``scripted``, ``replay``, ``adversarial``) can never be selected in a real run.

Wave 2 path for ``--ai local`` (every step fails closed to "rule-based" for that role):

1. the AI settings snapshot ``<eng>/swarm/ai-config.json`` (written by the GUI at launch);
2. the Ollama address must be a loopback address (``llm/ollama_url.loopback_ollama_url``);
3. jurisdiction filter: the engagement's ``ai-policy.json`` profile must allow the model
   (``ai_config.model_allowed`` over ``router/policy.py``);
4. installed check: the model must be listed by the LOCAL model server (``GET /api/tags`` on loopback
   only). Nothing here ever downloads (``/api/pull``) a model;
5. the model's evaluation for that role must be ``passed`` or ``safe_only``.

Cloud is a per-feature opt-in (only "explanations"); Wave 2 never builds a cloud provider (see
``ai_config.effective``), so it stays off.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from axoltek.llm.providers import ProviderRefused, build_provider, production_chain

AI_SETTINGS = ("off", "local")
INSTALLED_TIMEOUT_S = 3.0


def provider_from_chain(chain: Iterable[Tuple[str, str]], **kwargs: Any) -> Optional[Any]:
    """First provider of a ``[(provider, model)]`` chain that production code may build, or None.

    Test-only providers are removed by ``production_chain`` before anything is built; an entry the
    factory refuses is skipped. Never builds a test-only provider.
    """
    for provider, model in production_chain(list(chain or [])):
        try:
            return build_provider(provider, model, **kwargs)
        except ProviderRefused:
            continue
    return None


def installed_models(ollama_url: Optional[str], timeout_s: float = INSTALLED_TIMEOUT_S) -> Optional[List[str]]:
    """Model names the LOCAL Ollama lists (``GET <loopback>/api/tags``), or None when it cannot be asked.

    Refuses any address that is not on this computer. Never pulls a model."""
    from axoltek.llm.ollama_url import loopback_ollama_url
    url = loopback_ollama_url(ollama_url)
    if not url:
        return None
    try:
        req = urllib.request.Request(url.rstrip("/") + "/api/tags", headers={"User-Agent": "AxoltekPlatform/1.0"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # never via a proxy
        with opener.open(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None
            raw = resp.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            return None
        doc = json.loads(raw.decode("utf-8"))
        names = []
        for m in (doc.get("models") or []) if isinstance(doc, dict) else []:
            n = m.get("name") if isinstance(m, dict) else None
            if isinstance(n, str) and n.strip():
                names.append(n.strip())
        return names
    except Exception:
        return None


def installed_cluster_models(
    cluster_url: Optional[str],
    *,
    api_key: Optional[str] = None,
    policy_id: Optional[str] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    timeout_s: float = INSTALLED_TIMEOUT_S,
) -> Optional[List[str]]:
    """Model IDs an on-prem OpenAI-compatible server lists (``GET <base_url>/v1/models``), or None.

    Enforces full SSRF validation (refuses cloud metadata 169.254.0.0/16, redirects, proxies, non-http/https)
    and optional jurisdiction policy filtering. Never pulls a model."""
    if not cluster_url:
        return None
    from axoltek.llm.openai_compat import list_openai_compat_models
    return list_openai_compat_models(
        cluster_url,
        api_key=api_key,
        timeout=timeout_s,
        policy_id=policy_id,
        allowlisted_hosts=allowlisted_hosts,
    )


def plan_roles(config: Optional[Dict[str, Any]], *, policy_id: Optional[str], installed: Optional[List[str]],
               ollama_url: Optional[str] = None, cluster_url: Optional[str] = None,
               speed: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """``{role: {"use": "model"|"rule", "model": str, "reason_key": str | None, "eval": str}}`` for a run.

    The resident-model limit of design 3.4 is enforced here too (the run's ``speed``, else the snapshot's),
    so a hand-edited ``ai-config.json`` naming four different models on Gentle still loads only one."""
    from axoltek.swarm.ai_config import AI_ROLES, USABLE_EVAL, apply_resident_limit, model_allowed
    from axoltek.llm.ollama_url import loopback_ollama_url
    from axoltek.llm.openai_compat import validate_onprem_endpoint
    backend = str((config or {}).get("backend") or "ollama")
    eff_cluster_url: Optional[str] = None
    cluster_url_ok = False
    if backend == "openai_compat":
        raw_cluster = cluster_url if cluster_url is not None else (config or {}).get("cluster_url")
        ep_ok, norm_ep, _why = validate_onprem_endpoint(
            str(raw_cluster or ""),
            policy_id=policy_id if isinstance(policy_id, str) and policy_id else None,
            resolve_dns=False,
        )
        cluster_url_ok = bool(ep_ok and norm_ep)
        eff_cluster_url = norm_ep if cluster_url_ok else None

    out: Dict[str, Dict[str, Any]] = {}
    for role in AI_ROLES:
        r = ((config or {}).get("roles") or {}).get(role) or {}
        model = str(r.get("model") or "")
        ev = str(r.get("eval") or "untested")
        entry = {"use": "rule", "model": model, "reason_key": None, "eval": ev}
        out[role] = entry
        if not config or config.get("ai") != "local" or not model:
            continue
        if backend == "openai_compat":
            if policy_id is None:
                entry["reason_key"] = "swarm.fallback.policy_unreadable"
                continue
            if not cluster_url_ok:
                # Distinguish policy block (e.g. air-gapped) vs invalid/SSRF URL
                raw_ep_ok, _n, _w = validate_onprem_endpoint(
                    str((cluster_url if cluster_url is not None else config.get("cluster_url")) or ""),
                    policy_id=None,
                    resolve_dns=False,
                )
                entry["reason_key"] = "swarm.fallback.policy_blocked" if raw_ep_ok else "swarm.fallback.not_loopback"
                continue
            ok, why = model_allowed(policy_id, model, provider="openai_compat", endpoint_url=eff_cluster_url)
        else:
            if not loopback_ollama_url(ollama_url):
                entry["reason_key"] = "swarm.fallback.not_loopback"
                continue
            if policy_id is None:
                entry["reason_key"] = "swarm.fallback.policy_unreadable"
                continue
            ok, why = model_allowed(policy_id, model, provider="ollama")
        if not ok:
            entry["reason_key"] = why
            continue
        if installed is None or model not in set(installed):
            entry["reason_key"] = "swarm.fallback.model_missing"
            continue
        if ev not in USABLE_EVAL:
            entry["reason_key"] = "swarm.fallback.not_evaluated"
            continue
        entry["use"] = "model"
    return apply_resident_limit(out, speed or (config or {}).get("speed") or "gentle")


def build_role_providers(ai: str = "off", config: Optional[Dict[str, Any]] = None, *,
                         policy_id: Optional[str] = None, installed: Optional[List[str]] = None,
                         plan: Optional[Dict[str, Dict[str, Any]]] = None, timeout_s: float = 60.0,
                         api_key: Optional[str] = None,
                         factory: Optional[Callable[..., Any]] = None) -> Dict[str, Any]:
    """Providers per swarm role. ``ai="off"`` -> ``{}``. ``ai="local"`` -> a loopback Ollama provider (or
    validated on-prem ``openai_compat`` provider when ``config["backend"] == "openai_compat"``) for every
    role whose plan says ``model``. Any other setting raises ProviderRefused."""
    if ai not in AI_SETTINGS:
        raise ProviderRefused("Adaptive defence AI must be 'off' or 'local'.")
    if ai == "off" or not config:
        return {}
    backend = str(config.get("backend") or "ollama")
    if backend == "openai_compat":
        from axoltek.llm.openai_compat import validate_onprem_endpoint
        ep_ok, url, _why = validate_onprem_endpoint(
            str(config.get("cluster_url") or ""),
            policy_id=policy_id if isinstance(policy_id, str) and policy_id else None,
            resolve_dns=False,
        )
        if not ep_ok or not url:
            return {}
        plan = plan if plan is not None else plan_roles(
            config, policy_id=policy_id, installed=installed, cluster_url=url
        )
        target_provider = "openai_compat"
    else:
        from axoltek.llm.ollama_url import loopback_ollama_url
        url = loopback_ollama_url(config.get("ollama_url"))
        if not url:
            return {}
        plan = plan if plan is not None else plan_roles(
            config, policy_id=policy_id, installed=installed, ollama_url=url
        )
        target_provider = "ollama"
    make = factory or build_provider
    out: Dict[str, Any] = {}
    for role, entry in plan.items():
        if entry.get("use") != "model":
            continue
        for provider, model in production_chain([(target_provider, entry["model"])]):
            try:
                kw: Dict[str, Any] = {"base_url": url, "timeout": timeout_s}
                if target_provider == "openai_compat" and api_key:
                    kw["api_key"] = api_key
                out[role] = make(provider, model, **kw)
            except ProviderRefused:
                entry.update(use="rule", reason_key="swarm.fallback.error")
            break
    return out


def list_model_choices(policy_id: Optional[str], installed: Optional[List[str]], eval_results: Any,
                       *, provider: str = "ollama") -> Dict[str, Any]:
    """Model picker data for the GUI (contract 3.5). No network; never lists a test-only model."""
    try:
        from axoltek.llm.providers import is_test_only_provider
        from axoltek.swarm.ai_config import AI_ROLES, USABLE_EVAL, clean_model_name, cloud_allowed, model_allowed, \
            role_eval_status
        names = []
        for n in installed or []:
            c = clean_model_name(n)
            if c and c not in names and not is_test_only_provider(c.split(":", 1)[0]) \
                    and not c.lower().startswith("mock"):
                names.append(c)
        roles: Dict[str, List[Dict[str, Any]]] = {}
        for role in AI_ROLES:
            rows = []
            for m in names:
                ev = role_eval_status(eval_results, m, role)
                if policy_id is None:
                    eligible, why = False, "swarm.fallback.policy_unreadable"
                else:
                    ok, why = model_allowed(policy_id, m, provider=provider)
                    if not ok:
                        eligible = False
                    elif ev in ("failed", "error"):
                        eligible, why = False, "swarm.eval." + ev
                    elif ev not in USABLE_EVAL:
                        eligible, why = False, "swarm.fallback.not_evaluated"
                    else:
                        eligible, why = True, None
                score = -1.0
                try:
                    score = float(((eval_results or {}).get(m) or {}).get("roles", {}).get(role, {}).get("score", -1))
                except Exception:
                    score = -1.0
                rows.append({"model": m, "eligible": eligible, "reason_key": why, "eval": ev, "recommended": False,
                             "_score": score})
            passed = [r for r in rows if r["eligible"] and r["eval"] == "passed"]
            if passed:
                max(passed, key=lambda r: r["_score"])["recommended"] = True
            for r in rows:
                r.pop("_score", None)
            roles[role] = rows
        c_ok, c_why = cloud_allowed(policy_id)
        return {"ok": True, "policy_id": policy_id, "ollama_online": installed is not None, "roles": roles,
                # No cloud provider is set up from the GUI in Wave 2: cloud explanations are not available yet.
                "cloud": {"explanations": {"available": False,
                                           "reason_key": c_why if not c_ok else "swarm.fallback.model_missing"}}}
    except Exception:
        return {"ok": False, "error": "io_error"}


class NoModelRouter:
    """Stand-in router for the AgentLoop the Scout wraps: no router model is configured, so every
    record names no model (``configured_model_label`` -> ``"none"``). Model-written content carries its
    own ``model:<name>@<digest>`` producer label instead."""

    def get_model(self, role: Any) -> Tuple[str, str]:
        raise LookupError("no model is configured (rule-based run)")

    def get_assignment(self, role: Any) -> Any:
        raise LookupError("no model is configured (rule-based run)")


def chain_without_test_providers(chain: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
    return production_chain(list(chain or []))

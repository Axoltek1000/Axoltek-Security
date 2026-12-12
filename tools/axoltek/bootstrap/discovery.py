# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Verified Provider Discovery
===================================
Discovers and actively tests local and cloud LLM providers:
- Local Ollama (/api/tags, /api/version)
- Anthropic (Claude CLI session / ANTHROPIC_API_KEY)
- Google Gemini (gcloud application-default / GEMINI_API_KEY)
- OpenAI (OPENAI_API_KEY)
"""

from __future__ import annotations

import os
import sys
import json
import shutil
import subprocess
import urllib.request
import urllib.error
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Any, Optional, Sequence

from axoltek.llm.openai_compat import (
    probe_openai_compat_cluster,
    validate_onprem_endpoint,
)

@dataclass
class ProviderStatus:
    provider: str
    installed: bool = False
    active: bool = False
    verified: bool = False
    auth_type: str = "none"
    models: List[str] = field(default_factory=list)
    details: str = "Not detected"
    badge: str = "OFFLINE"
    #: Stable machine code for the GUI (translated there); ``details`` / ``badge`` stay English for logs and CLI.
    code: str = "offline"
    model_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def probe_ollama(base_url: Optional[str] = None, timeout: float = 2.0) -> ProviderStatus:
    """Probe local Ollama instance and discover available models.

    ``base_url=None`` uses :func:`axoltek.llm.ollama_url.local_ollama_url`, i.e. a loopback ``OLLAMA_HOST`` is
    honoured exactly as everywhere else in the product (a non-loopback value is ignored there)."""
    if not base_url:
        from axoltek.llm.ollama_url import local_ollama_url
        base_url = local_ollama_url()
    status = ProviderStatus(provider="ollama")
    ol_path = shutil.which("ollama")
    if ol_path:
        status.installed = True
        status.badge = "INSTALLED"
        status.code = "local_stopped"

    url = f"{base_url.rstrip('/')}/api/tags"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AxoltekPlatform/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                models = [m.get("name", "") for m in body.get("models", []) if m.get("name")]
                status.active = True
                status.verified = True
                status.installed = True        # a running service is an installed one, even when not on PATH
                status.auth_type = "local"
                status.models = models
                status.model_count = len(models)
                status.details = f"Active loopback ({base_url}) · {len(models)} model(s) available"
                status.badge = "VERIFIED LOCAL"
                status.code = "local_ready"
    except Exception as e:
        if status.installed:
            status.details = f"Ollama binary on PATH ({ol_path}) but server inactive: {e}"
        else:
            status.details = f"Ollama not running on {base_url}"
            status.code = "local_missing"

    return status


def probe_claude() -> ProviderStatus:
    """Probe Claude Code CLI and Anthropic API credentials."""
    status = ProviderStatus(provider="claude")
    claude_bin = shutil.which("claude")
    if claude_bin:
        status.installed = True
        status.details = f"Claude CLI found ({claude_bin})"
        status.badge = "INSTALLED"

    # Check for CLI auth config
    home = os.path.expanduser("~")
    has_conf = os.path.exists(os.path.join(home, ".claude.json")) or os.path.exists(os.path.join(home, ".claude"))
    if has_conf and status.installed:
        # Test CLI execution
        try:
            res = subprocess.run([claude_bin, "--version"], capture_output=True, text=True, errors="replace", timeout=3)
            if res.returncode == 0:
                status.active = True
                status.verified = True
                status.auth_type = "cli_session"
                status.details = f"Claude Code CLI authenticated ({res.stdout.strip()})"
                status.badge = "CLI VERIFIED"
                status.code = "cli_ok"
        except Exception:
            status.details = "Claude Code config present"
            status.badge = "CONFIG FOUND"
            status.code = "config_found"

    # Check for env key
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if api_key:
        status.active = True
        status.auth_type = "api_key"
        if api_key.startswith("sk-ant-") and len(api_key) > 20:
            status.verified = True
            status.details = "Valid Anthropic API key format in environment"
            status.badge = "KEY FORMAT OK"        # only the format was checked, never the key itself
            status.code = "key_format_ok"
        else:
            status.details = "ANTHROPIC_API_KEY set in environment"
            status.badge = "KEY IN ENV"
            status.code = "key_in_env"

    return status


def probe_gemini() -> ProviderStatus:
    """Probe Google Gemini API key or gcloud credentials."""
    status = ProviderStatus(provider="gemini")
    gcloud_bin = shutil.which("gcloud")
    if gcloud_bin:
        status.installed = True
        status.badge = "INSTALLED"
        try:
            res = subprocess.run([gcloud_bin, "config", "get-value", "account"], capture_output=True, text=True, errors="replace", timeout=3)
            acc = res.stdout.strip()
            if acc and "@" in acc and "ERROR" not in acc:
                status.active = True
                status.verified = True
                status.auth_type = "gcloud_adc"
                status.details = f"gcloud active account: {acc}"
                status.badge = "GCLOUD VERIFIED"
                status.code = "cli_ok"
        except Exception:
            pass

    gemini_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if gemini_key:
        status.active = True
        status.auth_type = "api_key"
        if len(gemini_key.strip()) >= 30:
            status.verified = True
            status.details = "Valid Gemini API key format in environment"
            status.badge = "KEY FORMAT OK"        # only the format was checked, never the key itself
            status.code = "key_format_ok"
        else:
            status.details = "GEMINI_API_KEY in environment"
            status.badge = "KEY IN ENV"
            status.code = "key_in_env"

    return status


def probe_openai() -> ProviderStatus:
    """Probe OpenAI credentials."""
    status = ProviderStatus(provider="openai")
    oa_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if oa_key:
        status.installed = True
        status.active = True
        status.auth_type = "api_key"
        if oa_key.startswith("sk-") and len(oa_key) >= 20:
            status.verified = True
            status.details = "Valid OpenAI API key format in environment"
            status.badge = "KEY FORMAT OK"        # only the format was checked, never the key itself
            status.code = "key_format_ok"
        else:
            status.details = "OPENAI_API_KEY in environment"
            status.badge = "KEY IN ENV"
            status.code = "key_in_env"

    return status


def probe_openai_compat(
    base_url: str,
    *,
    api_key: Optional[str] = None,
    timeout: float = 3.0,
    policy_id: Optional[str] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
) -> ProviderStatus:
    """Probe an on-prem OpenAI-compatible inference cluster (vLLM / SGLang / llama.cpp)."""
    status = ProviderStatus(provider="openai_compat")
    res = probe_openai_compat_cluster(
        base_url,
        api_key=api_key,
        timeout=timeout,
        policy_id=policy_id,
        allowlisted_hosts=allowlisted_hosts,
    )
    if res.get("verified"):
        models = list(res.get("eligible_models") if policy_id is not None else res.get("models") or [])
        kind = res.get("server_kind", "openai_compat")
        ep = res.get("endpoint") or base_url
        status.installed = True
        status.active = True
        status.verified = True
        status.auth_type = "api_key" if api_key else "onprem_lan"
        status.models = models
        status.details = f"Active {kind} cluster ({ep}) · {len(models)} model(s) available"
        status.badge = "VERIFIED CLUSTER"
        status.code = "cluster_ok"
        status.model_count = len(models)
    else:
        status.details = str(res.get("error") or "On-prem cluster unreachable")
        status.badge = "SSRF BLOCKED" if res.get("ssrf_blocked") else "OFFLINE"
        status.code = "cluster_blocked" if res.get("ssrf_blocked") else "cluster_offline"
    return status


def discover_all_providers(
    ollama_url: Optional[str] = None,
    cluster_url: Optional[str] = None,
    policy_id: Optional[str] = None,
) -> Dict[str, Dict[str, Any]]:
    """Discover all supported provider states."""
    out: Dict[str, Dict[str, Any]] = {
        "ollama": probe_ollama(ollama_url).to_dict(),
        "claude": probe_claude().to_dict(),
        "gemini": probe_gemini().to_dict(),
        "openai": probe_openai().to_dict(),
    }
    if cluster_url:
        out["openai_compat"] = probe_openai_compat(cluster_url, policy_id=policy_id).to_dict()
    return out


if __name__ == "__main__":
    providers = discover_all_providers()
    print(json.dumps(providers, indent=2))


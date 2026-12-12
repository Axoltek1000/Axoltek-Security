# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Remediation agents (roadmap #9) — Tier 1 guided + Tier 2 HITL-assisted.

For each finding this produces:
  - Tier 1: short, plain-English, device-aware guided steps a non-technical user
    can follow themselves. Deterministic by default; optionally refined by a LOCAL
    open model (Ollama, e.g. llama3.2:3b) when enabled.
  - Tier 2: a human-in-the-loop ASSISTED action — only where a safe, documented,
    reversible mechanism exists (currently: application updates via winget). The
    command is REVIEW-before-run and never executes automatically. All other
    findings stay guided-only. Fully autonomous router/device reconfiguration is
    intentionally out of scope.

Safety: Tier 2 commands come from a fixed, audited map in THIS file, or from the signed
catalogue data/remediation-commands.json (axoltek.remediation, see build_remediation_plan_v2),
never from the LLM, so the model can only improve wording — it can never inject a command.
The local-LLM call runs inside trust.sandbox.agent_write_guard (control files are unwritable).
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional

# ---- Tier 1 deterministic step templates by workstream / check ---------------
def _deterministic_steps(finding: Dict[str, Any]) -> List[str]:
    ws = str(finding.get("workstream", "")).lower()
    check = str(finding.get("check_id", "")).lower()
    asset = str(finding.get("assets", "")).strip()
    rem = " ".join(str(finding.get("remediation", "")).split())

    if ws == "patch" and "app" in check:
        return [
            "Open your app store or updater (on Windows, open 'winget' or the Microsoft Store).",
            "Review the list of available updates.",
            "Install all of them, then restart any apps that ask you to.",
            "Turn on automatic updates so this stays current.",
        ]
    if ws == "patch":
        return [
            "Open Settings and go to Windows Update (or your system's update tool).",
            "Click 'Check for updates' and install everything offered.",
            "Restart the device if asked.",
            "Turn on automatic updates so security patches apply each month.",
        ]
    if ws == "iot" or "firmware" in check:
        steps = [
            f"Find this device's app or admin page{(' (' + asset + ')') if asset else ''}.",
            "Look for a 'Firmware update' or 'Software update' option and apply it.",
            "Let the device restart, then confirm it shows the latest version.",
            "Turn on automatic firmware updates if the device offers them.",
        ]
        if "router" in (finding.get("assets", "") + check).lower() or "router" in str(finding.get("title", "")).lower():
            steps.append("Also change the router's default admin password and turn off remote administration.")
        return steps
    if ws in ("network", "database", "exposure"):
        return [
            f"Identify the device running this service{(' (' + asset + ')') if asset else ''}.",
            rem or "Disable or restrict the exposed service.",
            "Re-check that the service is now closed or limited to trusted users.",
        ]
    # Generic fallback: decompose the owner-ready remediation text.
    parts = [p.strip(" -*\t") for p in re.split(r"(?:\n|\. |; )", rem) if p.strip()]
    return parts[:5] if parts else ["Review this finding with your IT support and apply the recommended fix."]


# ---- Tier 2 safe assisted-action map (NEVER from the LLM) ---------------------
def _tier2_action(finding: Dict[str, Any]) -> Optional[Dict[str, str]]:
    check = str(finding.get("check_id", "")).lower()
    if "app-updates" in check:
        return {
            "kind": "assisted",
            "label": "Update all applications (review first)",
            "command": "winget upgrade --all --accept-source-agreements --include-unknown",
            "caution": "Review the list before running. Some apps may close/restart. Nothing runs without your approval.",
        }
    if "os-updates" in check or "os-patch" in check:
        return {
            "kind": "guided",
            "label": "Install operating-system updates",
            "command": "",
            "caution": "Use Settings -> Windows Update -> Check for updates -> Install all.",
        }
    return None  # guided-only (device/router/exposure changes are not auto-proposed)


# ---- Optional LOCAL LLM refinement of Tier 1 wording -------------------------
_SYSTEM = (
    "You are a friendly IT helper for non-technical home and small-business users. "
    "Given a security issue, write 2 to 5 very short, plain-English numbered steps to fix it. "
    "No jargon, no preamble, no warnings about consulting professionals. "
    "Each step on its own line, starting with a number and a period."
)


def _llm_steps(finding: Dict[str, Any], query: Callable[[str, str], str]) -> List[str]:
    prompt = (
        f"Issue: {finding.get('title','')}\n"
        f"What it means: {finding.get('business_impact','')}\n"
        f"Suggested fix: {finding.get('remediation','')}\n"
        f"Affected: {finding.get('assets','')}\n\n"
        "Write the numbered steps now:"
    )
    try:
        # Requirement row 15: the AI step cannot write scope.json / approvals.json / STOP.
        try:
            from axoltek.trust.sandbox import agent_write_guard
        except Exception:  # pragma: no cover - sandbox module unavailable
            agent_write_guard = None
        if agent_write_guard is not None:
            with agent_write_guard(None, actor="remediation-agent"):
                text = query(prompt, _SYSTEM) or ""
        else:
            text = query(prompt, _SYSTEM) or ""
    except Exception:
        return []
    steps = []
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^\d+[.)]\s*(.+)$", line)
        if m:
            steps.append(m.group(1).strip())
        elif line.startswith(("- ", "* ")) and len(line) > 3:
            steps.append(line[2:].strip())
    return [s for s in steps if s][:6]


def _ollama_query(ollama_url: str, model: str) -> Callable[[str, str], str]:
    def q(prompt: str, system: str) -> str:
        from axoltek.llm.ollama import OllamaProvider
        prov = OllamaProvider(model_id=model, base_url=ollama_url, timeout=45.0)
        resp = prov.generate(prompt=prompt, system=system, temperature=0.2)
        return getattr(resp, "text", "") or ""
    return q


def build_remediation_plan(
    finding: Dict[str, Any],
    use_llm: bool = False,
    ollama_url: str = "http://127.0.0.1:11434",
    model: str = "llama3.2:3b",
    query: Optional[Callable[[str, str], str]] = None,
) -> Dict[str, Any]:
    """Return {tier1_steps, tier1_source, tier2} for one finding. Never raises;
    falls back to deterministic steps if the LLM is unavailable or returns junk."""
    steps: List[str] = []
    source = "deterministic"
    if use_llm:
        q = query or _ollama_query(ollama_url, model)
        steps = _llm_steps(finding, q)
        if steps:
            source = "local-llm"
    if not steps:
        steps = _deterministic_steps(finding)
    return {"tier1_steps": steps, "tier1_source": source, "tier2": _tier2_action(finding)}


# ---- R-3: catalogue-backed extension (additive; legacy behaviour unchanged) ----
def build_remediation_plan_v2(
    finding: Dict[str, Any],
    use_llm: bool = False,
    ollama_url: str = "http://127.0.0.1:11434",
    model: str = "llama3.2:3b",
    query: Optional[Callable[[str, str], str]] = None,
    *,
    os_token: Optional[str] = None,
    catalogue: Any = None,
) -> Dict[str, Any]:
    """build_remediation_plan() plus a 'catalogue' block from the signed command
    catalogue (data/remediation-commands.json). The legacy keys (tier1_steps,
    tier1_source, tier2) are returned unchanged. The LLM may only reword the
    catalogue guidance text; entries and argv come only from the signed catalogue."""
    base = build_remediation_plan(finding, use_llm=use_llm, ollama_url=ollama_url, model=model, query=query)
    try:
        from axoltek.remediation.guidance import extend_plan
    except Exception:  # remediation package unavailable: legacy plan only
        return base
    q = (query or _ollama_query(ollama_url, model)) if use_llm else None
    return extend_plan(finding, base, catalogue=catalogue, os_token=os_token, use_llm=use_llm, query=q)

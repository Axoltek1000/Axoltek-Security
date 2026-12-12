# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""IR-1 containment runbooks: data + generators + execution gates.

Runbook data lives in ``data/response/containment-runbooks.json``. ``render_runbook`` fills
validated parameters into it and produces a document (markdown) plus a machine-readable spec of
pre-check / execute / post-check / rollback steps (PowerShell, CLI or HTTP request specs).

Self-DoS resistance (roadmap section 6.7, requirements row 19) is enforced by ``evaluate_request``:
  1. never triggered by LLM output: the request origin (and any human_trigger origin) must be
     exactly "human" / "operator" (allowlist, ``gov.is_human_origin``); anything else, e.g.
     "llama3.2:3b" or "remediation_agent", is a hard refusal. The LLM keyword denylist
     (``gov.llm_origin``) stays as an extra layer;
  2. never-isolate asset class (DCs, backup, hypervisors, OT, scope.neverTouchAssets) -> REFUSED,
     whatever the approvals say;
  3. needs >= 2 independent signals (distinct sources, each on the detector allowlist
     ``gov.DEFAULT_DETECTOR_SOURCES`` + ``scope.containmentSignalSources``) OR an explicit,
     named human trigger;
  4. Tier 3: scope.tier3Governance enabled, SOC notified, real change ticket;
  5. two distinct named approvers, each approval at most 4 h old;
  6. ``execute=True`` must be asked for explicitly; otherwise the result is DRY_RUN.

Even when every gate passes, this module only WRITES an execution package (rendered steps bound to
a SHA-256) under ``<engagement>/response/approved/``. It never runs a command or calls an API; the
package is dispatched by a human or by the existing approval machinery.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from axoltek.response import governance as gov

PathLike = Union[str, Path]
_REPO_ROOT = Path(__file__).resolve().parents[3]
RUNBOOKS_PATH = _REPO_ROOT / "data" / "response" / "containment-runbooks.json"
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
APPROVAL_MAX_AGE_HOURS = gov.TIER3_MAX_HOURS
COUNTER_IDS = ["C16"]

DECISION_REFUSED = "REFUSED"
DECISION_DRY_RUN = "DRY_RUN"
DECISION_EXECUTE = "EXECUTION_PACKAGE_APPROVED"


class RunbookError(ValueError):
    """Unknown runbook or invalid parameter (never auto-corrected)."""


def load_runbooks(path: Optional[PathLike] = None) -> Dict[str, Dict[str, Any]]:
    data = gov.load_json(path or RUNBOOKS_PATH, default={}) or {}
    books = data.get("runbooks", []) if isinstance(data, dict) else []
    return {b["id"]: b for b in books if isinstance(b, dict) and b.get("id")}


def _fill(obj: Any, params: Mapping[str, str]) -> Any:
    if isinstance(obj, str):
        return _PLACEHOLDER.sub(lambda m: params.get(m.group(1), m.group(0)), obj)
    if isinstance(obj, list):
        return [_fill(x, params) for x in obj]
    if isinstance(obj, dict):
        return {k: _fill(v, params) for k, v in obj.items()}
    return obj


def validate_params(book: Mapping[str, Any], params: Mapping[str, Any]) -> Dict[str, str]:
    clean: Dict[str, str] = {}
    spec = book.get("params", {})
    for name, rule in spec.items():
        val = params.get(name)
        if val is None or str(val) == "":
            raise RunbookError(f"runbook {book['id']}: parameter '{name}' ({rule.get('description', '')}) is required")
        sval = str(val)
        if not re.fullmatch(rule["pattern"], sval):
            raise RunbookError(f"runbook {book['id']}: parameter '{name}' value is not valid for {rule.get('description', name)}")
        clean[name] = sval
    extra = set(params) - set(spec)
    if extra:
        raise RunbookError(f"runbook {book['id']}: unknown parameter(s) {', '.join(sorted(extra))}")
    return clean


def render_runbook(runbook_id: str, params: Mapping[str, Any], *, approver_names: Sequence[str] = (),
                   egress_domains: Sequence[str] = (), runbooks: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    books = runbooks if runbooks is not None else load_runbooks()
    if runbook_id not in books:
        raise RunbookError(f"unknown runbook '{runbook_id}'; available: {', '.join(sorted(books))}")
    book = books[runbook_id]
    clean = validate_params(book, params)
    filled = {k: _fill(copy.deepcopy(book.get(k, [])), clean) for k in ("pre_check", "execute", "post_check", "rollback")}
    spec = {
        "runbook_id": runbook_id,
        "title": book["title"],
        "platform": book.get("platform"),
        "target_time_minutes": book.get("target_time_minutes"),
        "params": clean,
        "named_approvers": list(approver_names),
        "notes": list(book.get("notes", [])),
        "docs": book.get("docs"),
        "counter_ids": list(COUNTER_IDS),
        **filled,
    }
    if runbook_id == "block-egress-category":
        spec["blocklist_data"] = sorted({d for d in egress_domains if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", str(d))})
    spec["sha256"] = hashlib.sha256(json.dumps({k: spec[k] for k in ("runbook_id", "params", "pre_check", "execute", "post_check", "rollback")},
                                               sort_keys=True).encode("utf-8")).hexdigest()
    return spec


def runbook_markdown(spec: Mapping[str, Any]) -> str:
    lines = [
        f"# Containment runbook: {spec['title']}",
        "",
        "> Tier 3. Two distinct named approvers. Never run against a domain controller, backup server, hypervisor or OT asset.",
        "> Never triggered by LLM output or a single unverified signal.",
        "",
        f"- Runbook: `{spec['runbook_id']}` (platform: {spec.get('platform')})",
        f"- Target time to execute: {spec.get('target_time_minutes')} minutes from approval",
        f"- Parameters: {', '.join(f'{k}={v}' for k, v in spec['params'].items())}",
        f"- Named approvers: {', '.join(spec.get('named_approvers') or []) or '(record two before execution)'}",
        f"- Spec SHA-256: `{spec['sha256']}`",
        f"- Reference: {spec.get('docs')}",
    ]
    for section, title in (("pre_check", "Pre-check"), ("execute", "Execute"), ("post_check", "Post-check"), ("rollback", "Rollback")):
        lines += ["", f"## {title}", ""]
        for i, st in enumerate(spec.get(section, []), 1):
            if st.get("shell") == "http":
                body = json.dumps(st.get("body")) if st.get("body") is not None else ""
                lines += [f"{i}. HTTP request (permission: {st.get('permission', 'read')})", "", "```http",
                          f"{st.get('method')} {st.get('url')}", *( [body] if body else [] ), "```", ""]
                if st.get("expect"):
                    lines.append(f"   Expect: {st['expect']}")
            else:
                lines += [f"{i}. {st.get('shell')}", "", f"```{st.get('shell')}", str(st.get("command", "")), "```", ""]
    if spec.get("blocklist_data"):
        lines += ["", "## Blocklist data (domains, not commands)", ""] + [f"- `{d}`" for d in spec["blocklist_data"]]
    if spec.get("notes"):
        lines += ["", "## Notes", ""] + [f"- {n}" for n in spec["notes"]]
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# Execution gates
# ---------------------------------------------------------------------------

def _independent_sources(signals: Sequence[Mapping[str, Any]],
                         scope: Optional[Mapping[str, Any]] = None,
                         notes: Optional[List[str]] = None) -> Tuple[List[str], List[str]]:
    """Distinct detector sources that may count toward the 2-signal threshold.

    Allowlist first: a source counts only when it exactly names a configured detector
    (``gov.is_detector_source``). A signal ``origin``, when given, must itself be a detector or a
    human. The LLM denylist stays as an extra layer (source/origin loose, kind strict).

    Returns (sources, problems): ``problems`` (LLM/AI-sourced signals) are gate failures; signals
    that merely are not on the allowlist are not counted and are reported in ``notes``."""
    sources, problems = [], []
    seen: set = set()
    notes = notes if notes is not None else []
    for s in signals or []:
        if not isinstance(s, Mapping):
            continue
        sid = s.get('id', '?')
        src = str(s.get("source", "")).strip().lower()
        sig_origin = s.get("origin")
        # Explicit model/AI tags only (gov.llm_model_tag): generic words such as "agent"/"bot" in a
        # real detector name ("elastic-agent", "wazuh-agent") must not turn a corroborating signal
        # into a gate failure; the allowlist below decides what counts. Loose-only hits are notes.
        if gov.llm_model_tag(src) or gov.llm_model_tag(sig_origin) or gov.llm_origin(s.get("kind"), loose=False):
            problems.append(f"signal '{sid}' comes from an LLM/AI source and cannot count toward containment")
            continue
        if not src:
            notes.append(f"signal '{sid}' has no source and cannot count toward containment")
            continue
        if not gov.is_detector_source(src, scope):
            notes.append(f"signal '{sid}' source '{src}' is not on the detector allowlist "
                            "(EDR/SIEM/WAF/IDS/honeytoken...; extend with scope.containmentSignalSources) and does not count")
            continue
        if sig_origin not in (None, "") and not (gov.is_detector_source(sig_origin, scope) or gov.is_human_origin(sig_origin)):
            notes.append(f"signal '{sid}' origin '{sig_origin}' is not a configured detector or a human and does not count")
            continue
        # De-duplicate on the canonical product id: "defender" + "mde" is ONE source.
        canon = gov.detector_id(src)
        if canon in seen:
            if src not in sources:
                notes.append(f"signal '{sid}' source '{src}' is the same detector as an earlier signal "
                             f"('{canon}') and does not count as an independent source")
            continue
        seen.add(canon)
        sources.append(src)
    return sources, problems


def evaluate_request(
    request: Mapping[str, Any],
    *,
    scope: Mapping[str, Any],
    execute: bool = False,
    now: Optional[datetime] = None,
    runbooks: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Decide what may happen with a containment request. Returns decision + reasons + spec.

    request = {"runbook_id", "params", "target_asset": {...}|str, "origin": "human"|...,
               "human_trigger": {"by", "at", "reason"} | None,
               "signals": [{"id", "source", "kind"}], "approvals": [{"name", "at"}], "ticket": str}
    """
    now = now or gov.utcnow()
    reasons: List[str] = []
    hard: List[str] = []
    origin = request.get("origin")
    if origin is None:
        origin = "human"  # requests are human-authored JSON; an absent origin keeps that default
    trig = request.get("human_trigger") if isinstance(request.get("human_trigger"), Mapping) else None
    trig_origin = trig.get("origin") if trig else None
    if gov.llm_origin(origin) or (trig and gov.llm_origin(trig_origin)):
        hard.append("containment can never be triggered by LLM/AI output")
    elif not gov.is_human_origin(origin) or (trig_origin is not None and not gov.is_human_origin(trig_origin)):
        hard.append(f"containment origin must be exactly one of {', '.join(gov.HUMAN_ORIGINS)} "
                    f"(got '{origin if not gov.is_human_origin(origin) else trig_origin}'); "
                    "any other origin, including LLM/AI model names, is refused")
    if trig and gov.llm_named_identity(trig.get("by")):
        hard.append(f"human_trigger.by '{trig.get('by')}' names an LLM/AI model; containment can never be "
                    "triggered by LLM/AI output")
    target_asset = request.get("target_asset")
    if not target_asset or (isinstance(target_asset, Mapping) and not any(
            target_asset.get(k) for k in ("name", "hostname", "host", "fqdn", "ip", "id"))):
        hard.append("target_asset must identify the asset (name/hostname/ip) so the never-isolate check can run")
    cls = gov.never_touch_class(target_asset, scope)
    if cls:
        hard.append(f"target is in the never-isolate class '{cls}' (domain controllers, backup servers, hypervisors, OT): hard refusal, act manually")
    try:
        spec = render_runbook(str(request.get("runbook_id", "")), request.get("params") or {},
                              approver_names=[a.get("name") if isinstance(a, Mapping) else str(a) for a in request.get("approvals") or []],
                              egress_domains=request.get("egress_domains") or [], runbooks=runbooks)
    except RunbookError as exc:
        spec = None
        hard.append(str(exc))
    signal_notes: List[str] = []
    sources, sig_problems = _independent_sources(request.get("signals") or [], scope, signal_notes)
    reasons.extend(sig_problems)
    # The trigger must name a real person: not a placeholder, not an LLM/AI model, not a bare
    # "human"/"operator" token and not a detector name (gov.is_human_name).
    human_ok = bool(trig and gov.is_human_name(trig.get("by"), scope) and str(trig.get("reason", "")).strip())
    if trig and not human_ok and not gov.is_human_name(trig.get("by"), scope):
        reasons.append(f"human_trigger.by '{trig.get('by')}' is not a real named person and does not count as a human trigger")
    if not human_ok and len(sources) < 2:
        reasons.append(f"needs >= 2 independent signals (distinct allowlisted detector sources; found {len(sources)}) or an explicit named human trigger with a reason")
        reasons.extend(signal_notes)
    ok, t3 = gov.check_tier3_governance(scope)
    reasons.extend(t3)
    if gov.is_placeholder(request.get("ticket")):
        reasons.append("an incident/change ticket reference is required")
    approvals = request.get("approvals") or []
    ok2, two = gov.check_two_person(approvals)
    reasons.extend(two if not ok2 else [])
    for a in approvals:
        if not isinstance(a, Mapping):
            reasons.append(f"approval '{a}' must be an object with a name and a zone-qualified 'at' timestamp")
            continue
        at = gov.parse_instant(a.get("at"))
        if at is None:
            reasons.append(f"approval by '{a.get('name')}' has no zone-qualified timestamp")
        elif at > now + timedelta(minutes=5):
            reasons.append(f"approval by '{a.get('name')}' is in the future")
        elif now - at > timedelta(hours=APPROVAL_MAX_AGE_HOURS):
            reasons.append(f"approval by '{a.get('name')}' is older than {APPROVAL_MAX_AGE_HOURS} h")
    if hard:
        decision = DECISION_REFUSED
    elif not execute:
        decision = DECISION_DRY_RUN
    elif reasons:
        decision = DECISION_REFUSED
    else:
        decision = DECISION_EXECUTE
    return {
        "decision": decision,
        "hard_refusals": hard,
        "gate_failures": reasons,
        "independent_sources": sources,
        "signal_notes": signal_notes,
        "human_trigger": bool(human_ok),
        "never_touch_class": cls,
        "evaluated_at": gov.iso(now),
        "spec": spec,
    }


def write_outputs(engagement_dir: PathLike, request: Mapping[str, Any], result: Mapping[str, Any]) -> List[Path]:
    """Write the runbook document (always, unless hard-refused) and, only for an approved
    execution decision, the execution package. Nothing is executed."""
    eng = Path(engagement_dir)
    written: List[Path] = []
    spec = result.get("spec")
    stamp = result["evaluated_at"].replace(":", "").replace("-", "")
    if spec and not result.get("hard_refusals"):
        p = eng / "response" / "runbooks" / f"{spec['runbook_id']}-{stamp}.md"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(runbook_markdown(spec), encoding="utf-8")
        written.append(p)
    decision_doc = {k: v for k, v in result.items() if k != "spec"}
    decision_doc["request"] = {k: request.get(k) for k in ("runbook_id", "params", "target_asset", "origin", "ticket", "signals", "approvals", "human_trigger")}
    written.append(gov.write_json(eng / "response" / "decisions" / f"decision-{stamp}.json", decision_doc))
    if result["decision"] == DECISION_EXECUTE and spec:
        pkg = {"schema": "axoltek.containment-package/1", "spec": spec, "decision": decision_doc,
               "dispatch": "manual-or-approval-machinery-only", "executed": False}
        written.append(gov.write_json(eng / "response" / "approved" / f"{spec['runbook_id']}-{stamp}.json", pkg))
    return written

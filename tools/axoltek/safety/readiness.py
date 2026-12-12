# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The "Ready to run?" pre-flight checklist: one Python source for what blocks an assessment start.

The GUI shows these items (each with a translated message and a Fix button that opens the panel where the
person fixes it) and ``/api/run-assessment`` refuses to start while any ``block`` item is open (409). Nothing
here writes a file, contacts a target or resolves a name.

Rule ids are the same ids the PowerShell runner prints as ``AXOLTEK-BLOCK: <rule-id>`` before it refuses
(tools/easy-run.ps1, tools/runner/run-engagement.ps1) and that Test-Scope.ps1 prefixes as ``[RULE:<rule-id>]``.
The runner and the guards keep their own checks (defence in depth); this module never replaces them, it only
lets a person see and fix every problem in the GUI before a run is tried. Parity with Test-Scope.ps1 is
checked by tests/test_readiness_parity.py.

Each item: ``{"id", "group", "ok", "severity": "block"|"warn", "key", "params", "fix": {"panel", "focus"}}``.
``key`` is the catalog key ``ready.<id>`` (the problem, shown only when ``ok`` is False); ``group`` selects the
always-shown label ``ready.lbl.<group>``.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Union

from axoltek.safety import authorization as _auth
from axoltek.safety.approver import approver_issue, same_approver

MAX_WINDOW_DAYS = 31                      # Test-Scope.ps1 (DOM-14)
DEFAULT_MIN_PREFIX = 16                   # Test-Scope.ps1: broader than /16 needs allowBroadRanges:true
BROAD_MIN_PREFIX = 8
PLACEHOLDER_CIDRS = ("192.168.1.0/24", "10.0.0.0/24")   # gui_server PLACEHOLDER_CIDR_SETS / run-engagement.ps1
TIER3_FLAGS = ("enabled", "socNotified", "isolatedOrHardenedTargetConfirmed")
_NON_PUBLIC = [ipaddress.ip_network(n) for n in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16")]
_ZONED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$")

# id -> (group, fix panel, field to focus). Panels are the GUI ids openFix() understands.
RULES: Dict[str, tuple] = {
    "aup":                 ("aup", "aup", ""),
    "stop":                ("stop", "stop", ""),
    "scope.unreadable":    ("scope", "restore", "restore-list"),
    "scope.signed":        ("scope", "scope", ""),
    # Printed by the runner only (AXOLTEK-BLOCK); the GUI maps them to the same Fix panels.
    "scope.review":        ("targets", "targets", "tgt-add-value"),
    "scope.invalid":       ("scope", "scope", ""),
    "scope.signature":     ("scope", "scope", ""),
    "cloudsync":           ("scope", "scope", "eng-dir"),
    "auth.approver":       ("approver", "approver", "approver-name"),
    "targets.none":        ("targets", "targets", "tgt-add-value"),
    "targets.placeholder": ("targets", "proposals", "proposal-decider"),
    "targets.invalid":     ("targets", "targets", "tgt-add-value"),
    "targets.too_broad":   ("targets", "targets", "tgt-add-value"),
    "targets.public":      ("targets", "targets", "tgt-add-value"),
    "targets.pending":     ("pending", "proposals", "proposal-decider"),
    "exclusions.invalid":  ("exclusions", "exclusions", "excl-add-value"),
    "window.missing":      ("window", "window", "win-start"),
    "window.zone":         ("window", "window", "win-start"),
    "window.order":        ("window", "window", "win-start"),
    "window.too_long":     ("window", "window", "win-start"),
    "window.ended":        ("window", "window", "win-start"),
    "window.not_started":  ("window", "window", "win-start"),
    "window.blackout":     ("window", "window", "win-start"),
    "retention":           ("retention", "retention", ""),
    "tier2.admin":         ("tier2", "tier", "approver-name"),
    "tier2.tasks":         ("tier2", "tasks", ""),
    "tier3.flags":         ("tier3", "tier3", "t3a-name-enabled"),
    "tier3.people":        ("tier3", "tier3", "t3-admin"),
    "tier3.tasks":         ("tier3", "tasks", ""),
    "sudo.not_allowed":    ("sudo", "sudo", "env-linux-sudo"),
}
GROUP_ORDER = ("aup", "stop", "scope", "approver", "targets", "pending", "exclusions", "window", "retention",
               "tier2", "tier3", "sudo")


def _item(rule: str, ok: bool, severity: str = "block", **params: Any) -> Dict[str, Any]:
    group, panel, focus = RULES[rule]
    return {"id": rule, "group": group, "ok": bool(ok), "severity": severity, "key": "ready." + rule,
            "params": {k: (v if isinstance(v, (int, float)) else str(v)) for k, v in params.items()},
            "fix": {"panel": panel, "focus": focus}}


def _ok(group: str) -> Dict[str, Any]:
    """A passing placeholder item for a group (shows the label with a tick)."""
    rule = next(r for r, spec in RULES.items() if spec[0] == group)
    it = _item(rule, True)
    it["id"] = group + ".ok"
    return it


# ------------------------------------------------------------------ value checks (ported from Test-Scope.ps1)
def is_canonical_ipv4(s: Any) -> bool:
    s = str(s or "")
    return bool(re.fullmatch(r"(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}", s)) and all(int(o) <= 255 for o in s.split("."))


def is_canonical_cidr(s: Any) -> bool:
    m = re.fullmatch(r"([0-9.]+)/(\d|[12]\d|3[0-2])", str(s or ""))
    return bool(m) and is_canonical_ipv4(m.group(1))


def looks_like_ip(s: Any) -> bool:
    return bool(re.fullmatch(r"(0[xX][0-9a-fA-F]*|\d+)(\.(0[xX][0-9a-fA-F]*|\d+)){0,3}(/\d+)?", str(s or "")))


def looks_like_ipv6(s: Any) -> bool:
    s = str(s or "")
    return s.startswith("[") or len(s.split(":")) > 2


def is_hostname(s: Any) -> bool:
    s = str(s or "")
    return len(s) <= 253 and bool(re.fullmatch(
        r"(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?", s))


def is_domain(s: Any) -> bool:
    s = str(s or "").strip()
    if s.startswith("*."):
        s = s[2:]
    return is_hostname(s) and not looks_like_ip(s)


def is_non_public(value: str) -> bool:
    net = ipaddress.ip_network(value if "/" in value else value + "/32", strict=False)
    return any(net.subnet_of(p) for p in _NON_PUBLIC)


def target_issue(kind: str, value: Any, scope: Optional[Mapping[str, Any]] = None) -> Optional[str]:
    """None when ``value`` is an acceptable in-scope target of ``kind`` (cidr | host | domain), else a rule id
    (targets.invalid | targets.too_broad | targets.public). Same rules as Test-Scope.ps1."""
    scope = scope or {}
    v = str(value or "").strip()
    if kind == "cidr":
        if looks_like_ipv6(v) or not is_canonical_cidr(v):
            return "targets.invalid"
        bits = int(v.split("/")[1])
        min_prefix = BROAD_MIN_PREFIX if scope.get("allowBroadRanges") is True else DEFAULT_MIN_PREFIX
        if bits < BROAD_MIN_PREFIX or bits < min_prefix:
            return "targets.too_broad"
        if not is_non_public(v) and scope.get("allowPublicTargets") is not True:
            return "targets.public"
        return None
    if kind == "host":
        if looks_like_ipv6(v):
            return "targets.invalid"
        if is_canonical_ipv4(v):
            return None if (is_non_public(v) or scope.get("allowPublicTargets") is True) else "targets.public"
        if looks_like_ip(v) or not is_hostname(v):
            return "targets.invalid"
        return None
    if kind == "domain":
        return None if is_domain(v) else "targets.invalid"
    return "targets.invalid"


def classify_target(value: Any) -> str:
    """cidr | host | domain for a typed target (a name with a dot and no IP shape counts as a domain only when
    it starts with '*.'; plain names are hosts, as in inScopeHosts)."""
    v = str(value or "").strip()
    if "/" in v:
        return "cidr"
    if v.startswith("*."):
        return "domain"
    return "host"


def exclusion_ok(value: Any) -> bool:
    """Test-Scope.ps1 outOfScope rules: IPv4, CIDR, hostname or *.wildcard (IPv6 is informational, allowed)."""
    v = str(value or "").strip()
    if not v:
        return False
    if looks_like_ipv6(v) or is_canonical_ipv4(v) or is_canonical_cidr(v):
        return True
    if "/" in v or looks_like_ip(v):
        return False
    if v.startswith("*.") and is_hostname(v[2:]):
        return True
    return is_hostname(v)


def zoned_instant(v: Any) -> Optional[_dt.datetime]:
    """A zone-qualified ISO 8601 instant (Z or +hh:mm), else None (Test-Scope ConvertTo-ScopeInstant)."""
    s = str(v or "").strip()
    if not _ZONED_RE.match(s):
        return None
    return _auth.parse_instant(s)


# ------------------------------------------------------------------ helpers
def load_scope_status(eng_dir: Union[str, Path]) -> tuple:
    """(scope dict, state) with state 'missing' | 'unreadable' | 'ok'."""
    p = Path(eng_dir) / "scope.json"
    if not p.exists():
        return {}, "missing"
    try:
        text = p.read_text(encoding="utf-8-sig")
        if not text.strip():
            return {}, "missing"
        data = json.loads(text)
    except Exception:  # noqa: BLE001 - any read or parse error is "unreadable" (fail closed)
        return {}, "unreadable"
    return (data, "ok") if isinstance(data, dict) else ({}, "unreadable")


def _proposals(eng_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    try:
        doc = json.loads((Path(eng_dir) / "scope-proposals.json").read_text(encoding="utf-8-sig"))
    except Exception:  # noqa: BLE001
        return []
    props = doc.get("proposals") if isinstance(doc, dict) else None
    if isinstance(props, dict):
        props = [props]
    return [p for p in (props or []) if isinstance(p, dict)]


def _list(scope: Mapping[str, Any], key: str) -> List[str]:
    v = scope.get(key)
    return [str(x).strip() for x in v if str(x or "").strip()] if isinstance(v, list) else []


def _retention_ended(eng_dir: Union[str, Path], today: _dt.date) -> Optional[str]:
    p = Path(eng_dir) / "retention.json"
    if not p.exists():
        return None
    try:
        d = _dt.date.fromisoformat(str(json.loads(p.read_text(encoding="utf-8-sig")).get("destroyBy")).strip())
    except Exception:  # noqa: BLE001
        return "?"
    return d.isoformat() if d < today else None


# ------------------------------------------------------------------ the checklist
def check(eng_dir: Union[str, Path], run: Optional[Mapping[str, Any]] = None, *, now: Optional[_dt.datetime] = None,
          today: Optional[_dt.date] = None, aup_accepted: Optional[bool] = None,
          overlay: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Every pre-flight item for ``eng_dir`` and the run form ``run`` (tier, planOnly, adminName, cisoName,
    changeTicket, rollbackPlan, approveTasks, approveTier3Tasks, sshSudo). ``aup_accepted`` None = not checked.
    ``overlay`` replaces top-level scope values the run itself writes (the approver typed on the run form)."""
    run = dict(run or {})
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=_dt.timezone.utc)
    today = today or _dt.date.today()
    try:
        tier = int(run.get("tier") or 1)
    except (TypeError, ValueError):
        tier = 1
    plan_only = run.get("planOnly") is True
    items: List[Dict[str, Any]] = []
    add = items.append
    eng = Path(eng_dir)

    if aup_accepted is not None:
        add(_item("aup", aup_accepted))
    # run-engagement.ps1:475 (exit 3) / cred_gate.stop_issue
    add(_item("stop", not (eng / "STOP").exists()))

    scope, state = load_scope_status(eng)
    if overlay and state != "unreadable":
        scope = dict(scope)
        scope.update({k: v for k, v in overlay.items() if v not in (None, "")})
    if state == "unreadable":
        add(_item("scope.unreadable", False))
    elif (eng / "operator.pub").exists():
        add(_item("scope.signed", False, "warn"))

    # easy-run.ps1:392-398 and Test-Scope.ps1 authorizedBy rules
    issue = approver_issue(scope.get("authorizedBy"))
    add(_item("auth.approver", issue is None, value=str(scope.get("authorizedBy") or "")[:80]))

    # run-engagement.ps1:620-693 (scope review gate) + Test-Scope.ps1 target rules
    cidrs, hosts, domains = _list(scope, "inScopeCidrs"), _list(scope, "inScopeHosts"), _list(scope, "inScopeDomains")
    target_items: List[Dict[str, Any]] = []
    if not (cidrs or hosts or domains):
        target_items.append(_item("targets.none", False))
    else:
        accepted = {str(p.get("value") or "").strip() for p in _proposals(eng)
                    if p.get("status") == "ACCEPTED" and p.get("kind") in ("initialScope", "addCidr")
                    and str(p.get("decidedBy") or "").strip()}
        if len(cidrs) == 1 and cidrs[0] in PLACEHOLDER_CIDRS and cidrs[0] not in accepted \
                and all(h == re.sub(r"\.0/24$", ".1", cidrs[0]) for h in hosts) and not domains:
            target_items.append(_item("targets.placeholder", False, value=cidrs[0]))
        for kind, vals in (("cidr", cidrs), ("host", hosts), ("domain", domains)):
            for v in vals:
                rule = target_issue(kind, v, scope)
                if rule:
                    prefix = BROAD_MIN_PREFIX if scope.get("allowBroadRanges") is True else DEFAULT_MIN_PREFIX
                    target_items.append(_item(rule, False, value=v, bits=prefix))
    items.extend(target_items or [_ok("targets")])
    pending = [p for p in _proposals(eng) if p.get("status") == "PENDING"]
    if pending:
        add(_item("targets.pending", False, "warn", count=len(pending)))

    bad_excl = [v for v in _list(scope, "outOfScope") if not exclusion_ok(v)]
    if bad_excl:
        for v in bad_excl:
            add(_item("exclusions.invalid", False, value=v))
    else:
        add(_ok("exclusions"))

    # Test-Scope.ps1:84-99 window rules; cred_gate.window_issue / Invoke-SafeScan.ps1 (open now)
    w = scope.get("window") if isinstance(scope.get("window"), dict) else {}
    time_sev = "warn" if plan_only else "block"
    if not (w.get("start") and w.get("end")):
        add(_item("window.missing", False))
    else:
        ws, we = zoned_instant(w.get("start")), zoned_instant(w.get("end"))
        if not ws or not we:
            add(_item("window.zone", False))
        elif we <= ws:
            add(_item("window.order", False))
        elif (we - ws).total_seconds() / 86400 > MAX_WINDOW_DAYS:
            add(_item("window.too_long", False, days=int((we - ws).total_seconds() // 86400)))
        elif now > we:
            add(_item("window.ended", False, time_sev, end=str(w.get("end"))))
        elif now < ws:
            add(_item("window.not_started", False, time_sev, start=str(w.get("start"))))
        else:
            bad_b = [b for b in (w.get("blackouts") or []) if b and not (
                isinstance(b, dict) and zoned_instant(b.get("start")) and zoned_instant(b.get("end")))]
            add(_item("window.blackout", False) if bad_b else _ok("window"))

    ended = _retention_ended(eng, today)
    add(_item("retention", ended is None, date=ended or ""))

    # Run-form governance (gui_server do_POST + easy-run.ps1 Step 3); a plan approves nothing.
    if tier >= 2 and not plan_only:
        add(_item("tier2.admin", approver_issue(run.get("adminName")) is None))
        t2 = run.get("approveTasks") if isinstance(run.get("approveTasks"), list) else []
        if tier == 2:
            add(_item("tier2.tasks", bool(t2)))
    if tier == 3:
        gov = scope.get("tier3Governance") if isinstance(scope.get("tier3Governance"), dict) else {}
        missing = [f for f in TIER3_FLAGS if gov.get(f) is not True]
        add(_item("tier3.flags", not missing, missing=",".join(missing)))
        a, c = str(run.get("adminName") or "").strip(), str(run.get("cisoName") or "").strip()
        people_ok = (approver_issue(a) is None and approver_issue(c) is None and not same_approver(a, c)
                     and bool(str(run.get("changeTicket") or "").strip())
                     and not str(run.get("changeTicket") or "").strip().upper().startswith("CHG-ADHOC-")
                     and bool(str(run.get("rollbackPlan") or "").strip()))
        add(_item("tier3.people", people_ok))
        t3 = run.get("approveTier3Tasks") if isinstance(run.get("approveTier3Tasks"), list) else []
        add(_item("tier3.tasks", bool(t3)))

    # Sudo double opt-in (contract 5.5): the per-run toggle needs scope credentialedScope.linux.sudoAllowed.
    if run.get("sshSudo") is True:
        lin = ((scope.get("credentialedScope") or {}).get("linux") or {}) if isinstance(scope.get("credentialedScope"), dict) else {}
        add(_item("sudo.not_allowed", isinstance(lin, dict) and lin.get("authorized") is True and lin.get("sudoAllowed") is True))

    order = {g: i for i, g in enumerate(GROUP_ORDER)}
    items.sort(key=lambda it: order.get(it["group"], 99))
    blocking = [it for it in items if not it["ok"] and it["severity"] == "block"]
    return {"ready": not blocking, "items": items, "blocking": [it["id"] for it in blocking],
            "now": now.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def blocking_rule_ids(result: Mapping[str, Any]) -> List[str]:
    return list(result.get("blocking") or [])

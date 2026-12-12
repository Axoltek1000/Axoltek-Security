# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The six rule-based swarm roles (Wave 1: fixed code rules, no model).

* **Sentinel** turns the engagement's files into facts (open services, findings, known-exploited
  matches, fast-acting accounts) and asks for the offline engagement-wide steps (KEV fast lane,
  tempo, drift, scope suggestions).
* **Triage** ranks what to do next (SSVC for known-exploited items, risky services first) and drops
  what was already done in this run or is cooling down after no answer.
* **Scout** wraps the existing :class:`axoltek.agent.loop.AgentLoop` rules: its hypotheses are mapped
  onto the fixed registry (read-only probes, a fixed Tier-1 SafeScan profile, recommendations).
* **Hardener** only writes files (fix plans, tickets, a fix list, detection rules) and recommends
  Tier-2/3 fixes for a person.
* **Verifier** re-checks what an earlier run found, and reads the KEV list's patched state.
* **Scribe** writes the run timeline for the report.

Every role only *proposes* :class:`Intent` objects; the Conductor asks the Warden and runs them.
Nothing here can add a target, change a tier or run a command that is not in the registry.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from axoltek.swarm import SWARM_DIRNAME, actions
from axoltek.swarm.evidence import register_input, write_evidence
from axoltek.swarm.explain import clean_text, message

WEB_PORTS = (80, 8080, 8000, 443, 8443)
CLEARTEXT_PORTS = (21, 23)
RISKY_PORTS = (445, 3389, 23, 21, 5900, 1433, 3306)
OLD_TLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")
MAX_FACTS_PER_KIND = 200
MAX_FINDINGS = 50
TEMPO_MIN_SCORE = 40
MAX_EVIDENCE_TEXT = 256 * 1024


class Halted(Exception):
    """STOP was pressed while a step was running."""


class BudgetHit(Exception):
    """A rate or time budget was used up."""


@dataclass
class Intent:
    action_id: str
    role: str
    asset: Optional[str] = None
    subject: str = ""
    priority: int = 50
    why: Optional[Dict[str, Any]] = None
    cites: List[str] = field(default_factory=list)
    evidence_ids: List[str] = field(default_factory=list)
    params: Dict[str, Any] = field(default_factory=dict)
    verify: bool = False                     # re-check of an earlier run's issue
    recommend_only: bool = False             # Tier 2/3 by design: never dispatched
    # Wave 2 (AI in the loop). The model never changes any field above; it can only change the ORDER.
    producer: str = "deterministic"          # model:<name>@<digest> when a model decided its place
    ranked_by: Optional[str] = None          # the ai_ranked record that placed it
    hold_reason: str = ""                    # swarm.refuse.* suffix forcing a recommendation (quarantine)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: Optional[datetime] = None) -> str:
    return (dt or _now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_name(*parts: Any) -> str:
    raw = "-".join(str(p) for p in parts if p not in (None, ""))
    s = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)[:60].strip("._") or "x"
    return s + "-" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:8]


def _read_json(path: Path, limit: int = 32 * 1024 * 1024) -> Any:
    try:
        if not path.is_file() or path.stat().st_size > limit:
            return None
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


# ------------------------------------------------------------------------------------- Sentinel ----
class Sentinel:
    role = "sentinel"

    def load_inventory(self, ctx) -> None:
        from axoltek.agent.loop import normalize_inventory
        raw = _read_json(ctx.eng / "assets" / "inventory.json")
        hosts = normalize_inventory(raw) if raw is not None else []
        raw_hosts: Dict[str, Dict[str, Any]] = {}
        raw_list = raw.get("hosts", []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        for h in raw_list if isinstance(raw_list, list) else []:
            if isinstance(h, dict):
                ip = h.get("ip") or h.get("target")
                if isinstance(ip, str) and ip.strip():
                    raw_hosts[ip.strip()] = h
        ctx.inventory = hosts
        ctx.hosts = {h["ip"]: raw_hosts.get(h["ip"], h) for h in hosts}
        ctx.inv_ev = register_input(ctx.eng, "assets/inventory.json", kind="swarm_input") if hosts else None

    def observe(self, ctx) -> int:
        """Append new facts. Returns how many were added."""
        self.load_inventory(ctx)
        added = 0
        ev = [ctx.inv_ev] if ctx.inv_ev else []
        n = 0
        for h in ctx.inventory:
            for port in h["ports"]:
                n += 1
                if n > MAX_FACTS_PER_KIND:
                    break
                svc = ""
                for s in h.get("services") or []:
                    if str(s).startswith(f"{port}/"):
                        svc = str(s)
                        break
                added += ctx.add_fact(f"svc|{h['ip']}|{port}", asset=h["ip"], evidence_ids=ev,
                                      msg=message("swarm.msg.fact_open_service", asset=h["ip"], port=port, service=svc),
                                      data={"port": port})
        try:
            from axoltek.intel.kev_fastlane import _finding_asset, load_findings
            for f in load_findings(ctx.eng)[:MAX_FINDINGS]:
                title = clean_text(f.get("title") or f.get("name") or f.get("id") or "")
                asset = clean_text(_finding_asset(f), limit=64) or None
                if not title:
                    continue
                added += ctx.add_fact(f"finding|{asset}|{title}", asset=asset, evidence_ids=[],
                                      msg=message("swarm.msg.fact_finding", asset=asset or "", title=title))
        except Exception:
            pass
        added += self.kev_facts(ctx)
        added += self.tempo_facts(ctx)
        return added

    def kev_facts(self, ctx) -> int:
        doc = _read_json(ctx.eng / "intel" / "kev-emergency.json")
        if not isinstance(doc, dict):
            return 0
        ev = register_input(ctx.eng, "intel/kev-emergency.json", kind="swarm_input")
        added = 0
        for it in (doc.get("items") or [])[:MAX_FACTS_PER_KIND]:
            if not isinstance(it, dict) or not it.get("still_detected", True):
                continue
            if it.get("state") in ("patched", "verified", "closed", "accepted"):
                continue
            cve = clean_text(it.get("cve"), limit=32)
            asset = clean_text(it.get("asset"), limit=64) or None
            if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve or ""):
                continue
            added += ctx.add_fact(f"kev|{cve}|{asset}", asset=asset, evidence_ids=[ev] if ev else [],
                                  msg=message("swarm.msg.fact_kev_match", asset=asset or "", cve=cve),
                                  why=message("swarm.why.kev_listed", cve=cve),
                                  data={"cve": cve, "internet_facing": bool(it.get("internet_facing")),
                                        "never_auto_touch": bool(it.get("never_auto_touch"))})
        return added

    def tempo_facts(self, ctx) -> int:
        doc = _read_json(ctx.eng / "findings" / "tempo.json")
        if not isinstance(doc, dict):
            return 0
        ev = register_input(ctx.eng, "findings/tempo.json", kind="swarm_input")
        added = 0
        for ident in (doc.get("identities") or [])[:MAX_FACTS_PER_KIND]:
            if not isinstance(ident, dict):
                continue
            try:
                score = int(ident.get("agent_tempo_score") or 0)
            except (TypeError, ValueError):
                continue
            if score < TEMPO_MIN_SCORE:
                continue
            who = clean_text(ident.get("identity"), limit=120)
            if not who:
                continue
            added += ctx.add_fact(f"tempo|{who}", asset=None, evidence_ids=[ev] if ev else [],
                                  msg=message("swarm.msg.fact_tempo", identity=who, score=score),
                                  data={"identity": who, "score": score})
        return added

    def intents(self, ctx) -> List[Intent]:
        out: List[Intent] = []
        ev = [ctx.inv_ev] if ctx.inv_ev else []
        if ctx.inventory:
            out.append(Intent("KEV-FASTLANE", self.role, subject="engagement", priority=95, evidence_ids=ev))
            out.append(Intent("DRIFT-COMPARE", self.role, subject="engagement", priority=95, evidence_ids=ev))
        if (ctx.eng / "evidence" / "imported-logs").is_dir():
            out.append(Intent("TEMPO-CORRELATE", self.role, subject="engagement", priority=95))
        for ip in sorted(ctx.hosts):
            if not ctx.in_scope(ip) and not ctx.excluded(ip):
                out.append(Intent("SCOPE-PROPOSAL", self.role, asset=ip, subject="addHost", priority=20,
                                  why=message("swarm.why.scope_gap", asset=ip), evidence_ids=ev,
                                  cites=ctx.fact_ids_for(ip)))
        return out


# --------------------------------------------------------------------------------------- Triage ----
class Triage:
    role = "triage"

    @staticmethod
    def kev_priority(ctx, cve: str, internet_facing: bool) -> int:
        try:
            from axoltek.intel.epss import EpssCatalog
            from axoltek.intel.prioritizer import ExposureState, SsvcPrioritizer
            if ctx.kev_catalog is None:
                raise LookupError
            res = SsvcPrioritizer(ctx.kev_catalog, EpssCatalog()).evaluate(
                cve, exposure=ExposureState.OPEN if internet_facing else ExposureState.CONTROLLED)
            return {"Act Now": 100, "Attend": 80, "Track*": 60, "Track": 40}.get(res.decision.value, 80)
        except Exception:
            return 100 if internet_facing else 80

    def rank(self, ctx, intents: List[Intent], cap: int) -> List[Intent]:
        from axoltek.swarm.lessons import lesson_key
        seen = set()
        ranked: List[Tuple[float, int, Intent]] = []
        for i, it in enumerate(intents):
            key = lesson_key(it.action_id, it.asset, it.subject)
            if key in seen or ctx.lessons.done_in_run(key, ctx.run_id):
                continue
            seen.add(key)
            if ctx.lessons.cooling_down(key):
                ctx.note_cooldown(it, key)
                continue
            score = it.priority * ctx.lessons.priority_factor(key, ctx.run_id)
            ranked.append((-score, i, it))
        ranked.sort(key=lambda t: (t[0], t[1]))
        return [t[2] for t in ranked[:max(0, cap)]]


# ---------------------------------------------------------------------------------------- Scout ----
class Scout:
    role = "scout"

    def intents(self, ctx) -> List[Intent]:
        if ctx.no_network or ctx.loop is None:
            return []
        out: List[Intent] = []
        try:
            hyps = ctx.loop.formulate_hypotheses({"inventory": ctx.inventory})
        except Exception:
            return []
        for hyp in hyps:
            ip = str(hyp.get("target") or "")
            hid = str(hyp.get("id") or "")
            if ip not in ctx.hosts or not ctx.in_scope(ip):
                continue
            # A never-touch device (domain controller and similar) gets no automatic step at all: every
            # idea for it is written down as a Tier-3 recommendation for a person instead.
            chk = self._rec if ctx.never_touch(ip) else self._check
            if hid.startswith("HYP-SMB-"):
                out.append(chk(ctx, "SAFESCAN-T1-PROFILE", ip, 445, profile="service-version"))
                out.append(self._rec(ctx, "PROBE-SMB-NEGOTIATE", ip, 445))
            elif hid.startswith("HYP-TLS-"):
                out.append(chk(ctx, "PROBE-TLS-CERT", ip, 443))
                # Old TLS / SSL versions are found by the guard-checked ssl-enum-ciphers profile: the
                # certificate probe negotiates the newest version and cannot see old ones.
                out.append(chk(ctx, "SAFESCAN-T1-PROFILE", ip, 443, profile="tls-ciphers"))
            elif hid.startswith("HYP-AUTH-"):
                port = 389 if 389 in ctx.ports(ip) else 88
                out.append(self._rec(ctx, "CRED-AUDIT", ip, port))
            elif hid.startswith("HYP-SCR-"):
                port = hyp.get("port")
                if not isinstance(port, int) or isinstance(port, bool):
                    continue
                aid = "PROBE-HTTP-HEAD" if port in WEB_PORTS else "PROBE-BANNER"
                out.append(chk(ctx, aid, ip, port))
        return out

    @staticmethod
    def _base_priority(port: int, action_id: str) -> int:
        if port in RISKY_PORTS:
            return 70
        if action_id == "PROBE-TLS-CERT":
            return 60
        return 50

    def _check(self, ctx, action_id: str, ip: str, port: int, profile: str = "") -> Intent:
        params: Dict[str, Any] = {"port": port}
        if profile:
            params["profile"] = profile
        fid = ctx.facts.get(f"svc|{ip}|{port}")
        subject = f"{port}|{profile}" if profile and profile != "service-version" else f"{port}"
        return Intent(action_id, self.role, asset=ip, subject=subject, priority=self._base_priority(port, action_id),
                      why=message("swarm.why.open_service", asset=ip, port=port),
                      cites=[fid] if fid else [], evidence_ids=[ctx.inv_ev] if ctx.inv_ev else [], params=params)

    def _rec(self, ctx, action_id: str, ip: str, port: int, profile: str = "") -> Intent:
        it = self._check(ctx, action_id, ip, port, profile=profile)
        it.priority = 30
        it.recommend_only = True
        return it


# ------------------------------------------------------------------------------------- Hardener ----
class Hardener:
    role = "hardener"

    def intents(self, ctx) -> List[Intent]:
        out: List[Intent] = []
        for key, rid in list(ctx.facts.items()):
            if key.startswith("kev|"):
                _, cve, asset = key.split("|", 2)
                asset = None if asset in ("None", "") else asset
                meta = ctx.fact_data.get(key, {})
                why = message("swarm.why.kev_listed", cve=cve)
                pri = Triage.kev_priority(ctx, cve, bool(meta.get("internet_facing")))
                nt = bool(meta.get("never_auto_touch")) or (asset is not None and ctx.never_touch(asset))
                out.append(Intent("CATALOGUE-T3-COMMAND" if nt else "AUTO-PATCH", self.role, asset=asset,
                                  # Written straight after the plan and ticket: a known-exploited fix is never
                                  # crowded out of the work list by lower-value checks (it costs no device contact).
                                  subject=cve, priority=pri - 2, why=why, cites=[rid], recommend_only=True,
                                  params={"cve": cve}))
                out.append(Intent("HARDEN-PLAN-FILE", self.role, asset=asset, subject=f"kev|{cve}", priority=pri,
                                  why=why, cites=[rid], params={"cve": cve, "kind": "kev"}))
                out.append(Intent("HARDEN-TICKET-FILE", self.role, asset=asset, subject=f"kev|{cve}",
                                  priority=pri - 1, why=why, cites=[rid], params={"cve": cve, "kind": "kev"}))
            elif key.startswith("tempo|"):
                meta = ctx.fact_data.get(key, {})
                out.append(Intent("DETECTION-RULE-FILE", self.role, subject=key, priority=55, cites=[rid],
                                  params={"identity": meta.get("identity", ""), "score": meta.get("score", 0)}))
        for issue in ctx.issues:
            out.append(Intent("HARDEN-PLAN-FILE", self.role, asset=issue["asset"],
                              subject=f"issue|{issue['action_id']}|{issue['port']}", priority=60,
                              why=issue.get("why"), cites=[issue["record_id"]],
                              evidence_ids=list(issue.get("evidence_ids") or []),
                              params={"kind": "issue", "action_id": issue["action_id"], "port": issue["port"],
                                      "detail": issue.get("detail", "")}))
        if ctx.plans:
            out.append(Intent("HARDEN-EXPORT-FILE", self.role, subject=f"plans-{len(ctx.plans)}", priority=10,
                              cites=[p["record_id"] for p in ctx.plans[-20:] if p.get("record_id")]))
        return out


# ------------------------------------------------------------------------------------- Verifier ----
class Verifier:
    role = "verifier"

    def intents(self, ctx) -> List[Intent]:
        if ctx.no_network:
            return []
        latest: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
        for rec in ctx.previous_records:
            if rec.get("kind") != "outcome" or rec.get("action_id") not in ("PROBE-BANNER", "PROBE-TLS-CERT",
                                                                          "PROBE-HTTP-HEAD", "SAFESCAN-T1-PROFILE"):
                continue
            data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
            # Only a definite answer replaces the earlier one: after "no answer" the open issue stays on
            # the re-check list until a re-check really says fixed or still open.
            if data.get("result") not in ("ok", "issue_found"):
                continue
            k = (rec.get("action_id"), str(rec.get("asset")), str(data.get("port")), str(data.get("profile") or ""))
            latest[k] = rec
        out: List[Intent] = []
        for (aid, asset, _port, _prof), rec in sorted(latest.items()):
            data = rec.get("data") or {}
            if data.get("result") != "issue_found":
                continue
            port = data.get("port")
            if asset not in ctx.hosts or not isinstance(port, int) or isinstance(port, bool):
                continue
            if not ctx.in_scope(asset) or ctx.never_touch(asset):
                continue
            params: Dict[str, Any] = {"port": port}
            if data.get("profile"):
                params["profile"] = str(data["profile"])
            prof = params.get("profile", "")
            subject = f"{port}|{prof}" if prof and prof != "service-version" else f"{port}"
            out.append(Intent(aid, self.role, asset=asset, subject=subject, priority=90,
                              why=message("swarm.why.verify_previous", action_key=actions.label_key(aid)),
                              params=params, verify=True))
        return out


# --------------------------------------------------------------------------------------- Scribe ----
class Scribe:
    role = "scribe"

    def intent(self) -> Intent:
        return Intent("REPORT-TIMELINE", self.role, subject="run", priority=5)


# ---------------------------------------------------------------------------- action handlers ------
@dataclass
class Result:
    result: str                                # ok | issue_found | no_answer | refused | written | quarantined
    evidence_ids: List[str] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)
    detail: str = ""
    producer: str = "deterministic"            # Wave 2: who wrote the script that produced it


def _scan_injection(text: str) -> List[str]:
    try:
        from axoltek.agent.defense import scan_prompt_injection_extended
        return scan_prompt_injection_extended(text or "")
    except Exception:
        return ["detector-unavailable"]        # fail closed


def _quarantine(ctx, ip: str, action_id: str, port: Any, markers: List[str]) -> str:
    doc = {"schema": "axoltek.swarm.injection/1", "target": ip, "port": port, "action_id": action_id,
           "markers": len(markers), "at": _iso(), "run_id": ctx.run_id}
    body = json.dumps(doc, indent=2).encode("utf-8")
    rel = f"{SWARM_DIRNAME}/findings/F-INJECTION-{_safe_name(ip, action_id, port)}.json"
    ev = write_evidence(ctx.eng, rel, body, kind="swarm_injection")
    if ctx.loop is not None:
        ctx.loop.quarantined_targets.add(ip)
    return ev


def run_probe(ctx, it: Intent) -> Result:
    from axoltek.swarm.executors import PROBE_TYPES
    port = int(it.params["port"])
    resp = ctx.executors.probe(it.asset, port, PROBE_TYPES[it.action_id], ctx.probe_timeout_s, halt=ctx.halt)
    if resp.get("status") == "STOPPED":
        raise Halted()
    return probe_result(ctx, it, resp)


def probe_result(ctx, it: Intent, resp: Dict[str, Any]) -> Result:
    """Evidence, injection scan and classification of ONE code-made probe answer (``ProbeResponse`` dict).

    Shared by the fixed probe and by AI-written / template scripts (whose answer is the one the broker itself
    served), so a step is classified by the same rules whoever wrote the script: cleartext service -> issue,
    refused connection on a cleartext port -> closed, old TLS -> issue, hostile banner -> quarantined."""
    from axoltek.swarm.executors import PROBE_TYPES as _T1, TIER2_PROBE_TYPES
    PROBE_TYPES = {**_T1, **TIER2_PROBE_TYPES}       # Wave 3: approved Tier-2 probes use the same rules
    port = int(it.params["port"])
    meta = resp.get("metadata") if isinstance(resp.get("metadata"), dict) else {}
    keep = {"ok": bool(resp.get("ok")), "status": clean_text(resp.get("status"), 40),
            "target": it.asset, "port": port, "probe_type": PROBE_TYPES[it.action_id],
            "banner": str(resp.get("banner") or "")[:4096],
            "tls_version": clean_text(meta.get("version"), 20) if meta.get("version") else None,
            "latency_ms": resp.get("latency_ms"), "error": clean_text(resp.get("error"), 120)}
    headers = meta.get("headers") if isinstance(meta.get("headers"), str) else ""
    rel = f"evidence/swarm/{ctx.run_id[:12]}/{_safe_name(it.action_id, it.asset, port)}.json"
    ev = write_evidence(ctx.eng, rel, json.dumps(keep, indent=2).encode("utf-8"), kind="swarm_probe")
    markers = _scan_injection(keep["banner"] + "\n" + headers[:4096])
    if markers:
        qev = _quarantine(ctx, it.asset, it.action_id, port, markers)
        return Result("quarantined", [ev, qev], {"port": port})
    cleartext = it.action_id == "PROBE-BANNER" and port in CLEARTEXT_PORTS
    if not keep["ok"]:
        if cleartext and connection_refused(resp):
            # The device actively refused the connection: the plain-text service is off (the fix the
            # plan asks for). A timeout or "no route" stays "no answer" (nothing is proven).
            return Result("ok", [ev], {"port": port, "closed": True})
        return Result("no_answer", [ev], {"port": port})
    if it.action_id == "PROBE-TLS-CERT" and keep["tls_version"] in OLD_TLS:
        return Result("issue_found", [ev], {"port": port}, detail="old_tls")
    if cleartext:
        return Result("issue_found", [ev], {"port": port}, detail="cleartext")
    return Result("ok", [ev], {"port": port})


_REFUSED_MARKERS = ("10061", "errno 111", "connection refused", "actively refused", "connectionrefusederror")


def connection_refused(resp: Dict[str, Any]) -> bool:
    """True when the probe failed because the device refused the TCP connection (port closed)."""
    err = str(resp.get("error") or "").lower()
    return any(m in err for m in _REFUSED_MARKERS)


_OLD_TLS_SECTION_RE = re.compile(r"^\|\s+(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1):\s*$", re.MULTILINE)


def old_tls_versions(nmap_text: str) -> List[str]:
    """Old protocol versions listed by nmap's ssl-enum-ciphers script output."""
    return sorted(set(_OLD_TLS_SECTION_RE.findall(nmap_text or "")))


def run_safescan(ctx, it: Intent) -> Result:
    port = int(it.params["port"])
    profile = str(it.params.get("profile") or "service-version")
    task_id = f"SWARM-{ctx.run_id[:8]}-{_safe_name(it.asset, port)[:40]}"
    rc, out, err, _argv = ctx.executors.safescan(ctx.eng, it.asset, profile, port, task_id,
                                                 ctx.safescan_timeout_s, halt=ctx.halt)
    if ctx.halt.is_set():
        raise Halted()
    text = (out or "")[:MAX_EVIDENCE_TEXT]
    body = json.dumps({"target": it.asset, "port": port, "profile": profile, "exit_code": rc,
                       "stdout": text, "stderr": (err or "")[:8192]}, indent=2).encode("utf-8")
    rel = f"evidence/swarm/{ctx.run_id[:12]}/{_safe_name('safescan', it.asset, port)}.json"
    ev = write_evidence(ctx.eng, rel, body, kind="swarm_safescan")
    data = {"port": port, "profile": profile, "exit_code": rc}
    markers = _scan_injection(text)
    if markers:
        qev = _quarantine(ctx, it.asset, it.action_id, port, markers)
        return Result("quarantined", [ev, qev], data)
    if rc == 0:
        if profile == "tls-ciphers":
            if "ssl-enum-ciphers" not in text:
                return Result("no_answer", [ev], data)     # no TLS answer: nothing proven either way
            old = old_tls_versions(text)
            if old:
                data["old_versions"] = old[:4]
                return Result("issue_found", [ev], data, detail="old_tls")
        return Result("ok", [ev], data)
    if rc == 2:
        return Result("refused", [ev], data)
    return Result("no_answer", [ev], data)


def run_kev(ctx, it: Intent) -> Result:
    from axoltek.intel.kev_fastlane import run_fastlane
    try:
        res = run_fastlane(ctx.eng, cache_dir=ctx.cache_dir, kev=ctx.kev_catalog)
    except Exception:
        return Result("no_answer", [], {})
    ev = register_input(ctx.eng, "intel/kev-emergency.json", kind="swarm_kev")
    items = [i for i in (res.get("emergency") or {}).get("items") or [] if isinstance(i, dict)]
    open_items = [i for i in items if i.get("still_detected", True) and i.get("state") not in
                  ("patched", "verified", "closed", "accepted")]
    ctx.kev_verifications = []
    prev_keys = {(r.get("data") or {}).get("fact_key") for r in ctx.previous_records
                 if r.get("kind") == "fact" and str((r.get("data") or {}).get("fact_key", "")).startswith("kev|")}
    seen = set(ctx.hosts)
    for h in ctx.hosts.values():
        for k in ("hostname", "name"):
            if isinstance(h.get(k), str) and h[k].strip():
                seen.add(clean_text(h[k], 64))
    for i in items:
        cve = clean_text(i.get("cve"), 32)
        asset = clean_text(i.get("asset"), 64) or None
        if f"kev|{cve}|{asset}" not in prev_keys:
            continue
        # VERIFIED_FIXED only with proof: a person marked it patched / verified, or the device WAS seen
        # in this run's device list and its software no longer matches the flaw. A device that is
        # simply missing (offline, firewalled, dropped from the list) is "not seen", never "fixed".
        if i.get("state") in ("patched", "verified"):
            state = "fixed"
        elif i.get("still_detected", True):
            state = "open"
        elif asset and asset in seen:
            state = "fixed"
        else:
            state = "not_seen"
        ctx.kev_verifications.append({"cve": cve, "asset": asset, "state": state, "fixed": state == "fixed"})
    return Result("issue_found" if open_items else "ok", [ev] if ev else [], {"open_items": len(open_items)})


def run_tempo(ctx, it: Intent) -> Result:
    from axoltek.compromise.event_importers import import_directory
    from axoltek.graph.tempo import correlate_tempo, write_tempo
    try:
        events = import_directory(ctx.eng / "evidence" / "imported-logs")
        result = correlate_tempo(events)
        write_tempo(result, ctx.eng)
    except Exception:
        return Result("no_answer", [], {})
    ev = register_input(ctx.eng, "findings/tempo.json", kind="swarm_tempo")
    flagged = sum(1 for i in result.get("identities") or []
                  if isinstance(i, dict) and int(i.get("agent_tempo_score") or 0) >= TEMPO_MIN_SCORE)
    return Result("issue_found" if flagged else "ok", [ev] if ev else [], {"flagged": flagged})


def run_drift(ctx, it: Intent) -> Result:
    snap_rel = f"{SWARM_DIRNAME}/inventory-snapshot.json"
    prev = _read_json(ctx.eng / snap_rel)
    current = {h["ip"]: sorted(h["ports"]) for h in ctx.inventory}
    new_hosts: List[str] = []
    new_ports: List[str] = []
    if isinstance(prev, dict) and isinstance(prev.get("hosts"), dict):
        old = prev["hosts"]
        for ip, ports in current.items():
            if ip not in old:
                new_hosts.append(ip)
            else:
                oldp = set(p for p in old.get(ip) or [] if isinstance(p, int))
                new_ports.extend(f"{ip}:{p}" for p in ports if p not in oldp)
    body = json.dumps({"schema": "axoltek.swarm.inventory-snapshot/1", "taken_at": _iso(), "run_id": ctx.run_id,
                       "hosts": current}, indent=2, sort_keys=True).encode("utf-8")
    ev = write_evidence(ctx.eng, snap_rel, body, kind="swarm_snapshot")
    issue = bool(new_hosts or new_ports)
    return Result("issue_found" if issue else "ok", [ev],
                  {"new_hosts": len(new_hosts), "new_ports": len(new_ports), "first_run": prev is None})


def run_scope_proposal(ctx, it: Intent) -> Result:
    from axoltek.guard.lock import FileLock, atomic_write_json
    value = str(it.asset)
    pid = "SP-" + hashlib.sha256(f"addHost|{value}".encode("utf-8")).hexdigest()[:12]
    path = ctx.eng / "scope-proposals.json"
    with FileLock(ctx.eng / "scope-proposals.json.lock", timeout=10.0, stale_age=60.0):
        doc = _read_json(path)
        if not isinstance(doc, dict) or doc.get("schema") != "axoltek.scope-proposals/1" \
                or not isinstance(doc.get("proposals"), list):
            if path.exists():
                return Result("refused", [], {"proposal_id": pid, "why": "unreadable"})   # never overwrite
            doc = {"schema": "axoltek.scope-proposals/1", "proposals": []}
        if any(isinstance(p, dict) and p.get("id") == pid for p in doc["proposals"]):
            return Result("written", [], {"proposal_id": pid, "existing": True})
        doc["proposals"].append({
            "id": pid, "status": "PENDING", "kind": "addHost", "value": value, "source": "runner",
            "reason": "Adaptive defence saw this device in the device list, but it is not in the signed scope.",
            "evidence": "assets/inventory.json", "proposedAt": _iso(), "decidedBy": "", "decidedAt": "",
        })
        doc["updatedAt"] = _iso()
        atomic_write_json(path, doc)
    return Result("written", [], {"proposal_id": pid})


# ---- Hardener files: built only through the shared remediation code (catalogue, tickets, exporters) and the
# ---- shared Sigma generator. Commands come ONLY from the remediation catalogue (never from a model or a template).
SEVERITY_FOR = {"old_tls": "medium", "cleartext": "high"}
# The catalogue has no entry for these network findings: they get fixed, plain Tier-1 guidance that names no
# command (the person changes the service settings themselves).
TIER1_GUIDANCE = {
    "old_tls": ["Turn off old encryption versions (TLS 1.0 / 1.1, SSL) in the service settings.",
                "Keep TLS 1.2 or newer."],
    "cleartext": ["Replace the plain-text service with an encrypted one, or turn it off."],
    "kev": ["Check the vendor's advice for this flaw.", "Plan the update for this device with its owner."],
}
DEFAULT_GUIDANCE = ["Review the evidence file for this check.", "Decide on a fix with the device owner."]


def _catalogue(ctx):
    """The remediation catalogue, loaded once per run (never raises; unsigned means guidance only)."""
    cat = getattr(ctx, "_remediation_catalogue", None)
    if cat is None:
        from axoltek.remediation.catalogue import load_catalogue
        cat = load_catalogue(engagement_dir=ctx.eng)
        try:
            ctx._remediation_catalogue = cat
        except Exception:
            pass
    return cat


def _asset_doc(ctx, asset: Optional[str]) -> Dict[str, Any]:
    h = ctx.hosts.get(asset) if asset else None
    doc = dict(h) if isinstance(h, dict) else {}
    if asset:
        doc.setdefault("ip", asset)
        if ctx.never_touch(asset):
            doc["never_auto_touch"] = True
    return doc


def _remediation_item(ctx, it: Intent) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]], Dict[str, Any]]:
    """(item, catalogue entry or None, asset doc) for a Hardener intent, in the shared remediation item shape."""
    from axoltek.remediation.assets import asset_os
    kind = it.params.get("kind")
    asset = clean_text(it.asset, 64) if it.asset else ""
    adoc = _asset_doc(ctx, it.asset)
    os_token = asset_os(adoc) if adoc else "unknown"
    if kind == "kev":
        cve = clean_text(it.params.get("cve"), 32)
        item = {"id": f"SWARM-{_safe_name(cve, asset)}", "title": f"Known-exploited flaw {cve}",
                "severity": "critical", "kev": True, "cve": cve, "check_id": f"kev-{cve}".lower(),
                "finding_id": cve, "topic": "kev"}
    else:
        aid = str(it.params.get("action_id") or "")
        detail = str(it.params.get("detail") or "")
        port = it.params.get("port")
        if detail == "old_tls":
            title = f"Old encryption version on port {port}"
        elif detail == "cleartext":
            title = f"Plain-text service on port {port}"
        else:
            title = f"Weakness found by {aid} on port {port}"
        item = {"id": f"SWARM-{_safe_name(detail or aid, asset, port)}", "title": title,
                "severity": SEVERITY_FOR.get(detail, "medium"), "kev": False, "cve": "",
                "check_id": (detail or aid).lower(), "finding_id": f"{aid}:{port}", "topic": detail or "issue"}
    item.update({"asset": asset or "unknown", "asset_os": os_token, "tier": 1, "params": {}})
    entry = None
    # Deterministic choice: the first catalogue entry that matches the finding and the device's system and
    # needs no value we do not have (audit stages sort first). No match -> guidance only, no command.
    for e in _catalogue(ctx).lookup({"check_id": item["check_id"], "title": item["title"]}, os_token):
        if not (e.get("params") or {}):
            entry = e
            break
    if entry is not None:
        item["entry_id"] = entry["id"]
    return item, entry, adoc


def _plan_markdown(item: Dict[str, Any], entry: Optional[Dict[str, Any]], ticket: Dict[str, Any]) -> str:
    from axoltek.remediation.exporters import BANNER_LINES
    from axoltek.remediation.guidance import deterministic_guidance
    guidance = deterministic_guidance(entry) if entry else list(TIER1_GUIDANCE.get(item.get("topic"),
                                                                                    DEFAULT_GUIDANCE))
    lines = ["# Fix plan (written by adaptive defence, rule-based, no AI)", ""]
    lines += ["> " + b for b in BANNER_LINES] + [""]
    lines += [f"Device: {ticket['asset']}", f"Topic: {clean_text(item['title'])}", f"Severity: {ticket['severity']}",
              f"Fix by: {ticket['due_by']}", f"Tier: {ticket['tier']}",
              f"Catalogue entry: {ticket['catalogue_entry'] or 'none (guidance only, no command)'}", ""]
    lines += ["## Suggested steps for a person"] + [f"{i}. {clean_text(s, 400)}" for i, s in enumerate(guidance, 1)]
    lines += ["", "## Change plan"] + [f"- {clean_text(s, 600)}" for s in ticket["implementation_plan"]]
    lines += ["", "## Test"] + [f"- {clean_text(s, 600)}" for s in ticket["test_plan"]]
    lines += ["", "## Undo", clean_text(ticket["rollback_plan"], 600),
              "This file only describes steps; nothing on the device was changed. Delete the file to remove it.", ""]
    return "\n".join(lines)


def run_plan(ctx, it: Intent) -> Result:
    from axoltek.remediation.tickets import build_change_ticket
    item, entry, adoc = _remediation_item(ctx, it)
    ticket = build_change_ticket(item, _catalogue(ctx), asset=adoc or None)
    rel = f"{SWARM_DIRNAME}/plans/{_safe_name(it.subject, it.asset)}.md"
    ev = write_evidence(ctx.eng, rel, _plan_markdown(item, entry, ticket).encode("utf-8"), kind="swarm_plan")
    ctx.plans.append({"asset": it.asset or "", "topic": clean_text(item["title"]), "file": rel, "record_id": None,
                      "item": item})
    return Result("written", [ev], {"file": rel, "entry_id": item.get("entry_id"), "tier": ticket["tier"]})


def run_ticket(ctx, it: Intent) -> Result:
    from axoltek.remediation.tickets import build_change_ticket
    item, _entry, adoc = _remediation_item(ctx, it)
    doc = build_change_ticket(item, _catalogue(ctx), asset=adoc or None)
    doc["status"] = "open"
    doc["note"] = "Written by adaptive defence (rule-based). Nothing was changed."
    rel = f"{SWARM_DIRNAME}/tickets/{_safe_name(it.subject, it.asset)}.json"
    ev = write_evidence(ctx.eng, rel, json.dumps(doc, indent=2).encode("utf-8"), kind="swarm_ticket")
    return Result("written", [ev], {"file": rel})


def _csv_cell(v: Any) -> str:
    from axoltek.remediation.exporters import _csv_cell as shared_cell
    return shared_cell(clean_text(v))


def run_export(ctx, it: Intent) -> Result:
    from axoltek.remediation.exporters import export_ansible
    from axoltek.remediation.tickets import export_tickets
    cat = _catalogue(ctx)
    items = [p["item"] for p in ctx.plans if isinstance(p.get("item"), dict)]
    assets = {i["asset"]: _asset_doc(ctx, i["asset"]) for i in items}
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["device", "topic", "plan_file"])
    for p in ctx.plans:
        w.writerow([_csv_cell(p["asset"]), _csv_cell(p["topic"]), _csv_cell(p["file"])])
    outs = [(f"{SWARM_DIRNAME}/exports/fix-list.csv", buf.getvalue())]
    for system in ("jira", "servicenow", "thehive"):
        out = export_tickets(items, cat, system=system, assets=assets)
        outs.append((f"{SWARM_DIRNAME}/exports/tickets-{system}.csv", out["csv"]))
        outs.append((f"{SWARM_DIRNAME}/exports/tickets-{system}.json", json.dumps(out["json"], indent=2)))
    if any(i.get("entry_id") for i in items):
        outs.append((f"{SWARM_DIRNAME}/exports/review-playbook.yml", export_ansible(items, cat)))
    evs: List[str] = []
    files: List[str] = []
    for rel, text in outs:
        evs.append(write_evidence(ctx.eng, rel, text.encode("utf-8"), kind="swarm_export"))
        files.append(rel)
    return Result("written", evs, {"file": files[0], "files": files, "rows": len(ctx.plans)})


def run_detection(ctx, it: Intent) -> Result:
    from axoltek.detections.sigma import generate_tempo_rules
    ident = clean_text(it.params.get("identity"), 120)
    if not ident:
        return Result("refused", [], {"why": "no_identity"})
    text, _docs = generate_tempo_rules(ident, threshold=30, timespan="1m")
    rel = f"{SWARM_DIRNAME}/detections/tempo-{_safe_name(ident)}.yml"
    ev = write_evidence(ctx.eng, rel, text.encode("utf-8"), kind="swarm_detection")
    return Result("written", [ev], {"file": rel})


def run_timeline(ctx, it: Intent) -> Result:
    from axoltek.swarm.blackboard import load_records
    recs, _err = load_records(ctx.eng)
    rows = [{"seq": r.get("seq"), "ts": r.get("ts"), "cycle": r.get("cycle"), "role": r.get("role"),
             "kind": r.get("kind"), "action_id": r.get("action_id"), "asset": r.get("asset"),
             "status": r.get("status"), "msg": r.get("msg")}
            for r in recs if r.get("run_id") == ctx.run_id]
    body = json.dumps({"schema": "axoltek.swarm.timeline/1", "run_id": ctx.run_id, "written_at": _iso(),
                       "items": rows}, indent=2).encode("utf-8")
    ev = write_evidence(ctx.eng, f"{SWARM_DIRNAME}/timeline.json", body, kind="swarm_timeline")
    return Result("written", [ev], {"items": len(rows)})


HANDLERS = {
    "PROBE-BANNER": run_probe,
    "PROBE-TLS-CERT": run_probe,
    "PROBE-HTTP-HEAD": run_probe,
    "SAFESCAN-T1-PROFILE": run_safescan,
    "KEV-FASTLANE": run_kev,
    "TEMPO-CORRELATE": run_tempo,
    "DRIFT-COMPARE": run_drift,
    "SCOPE-PROPOSAL": run_scope_proposal,
    "HARDEN-PLAN-FILE": run_plan,
    "HARDEN-TICKET-FILE": run_ticket,
    "HARDEN-EXPORT-FILE": run_export,
    "DETECTION-RULE-FILE": run_detection,
    "REPORT-TIMELINE": run_timeline,
}

# Wave 4: the Watcher's fixed steps (imported logs only; file-writing and counting, never a device contact).
from axoltek.swarm.watcher import HANDLERS as _WATCHER_HANDLERS  # noqa: E402

HANDLERS.update(_WATCHER_HANDLERS)

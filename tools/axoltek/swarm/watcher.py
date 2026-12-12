# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The Watcher role (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 2 / 2.5).

It reads only the logs a person imported (``swarm/imports``, see :mod:`axoltek.swarm.ingest`) and runs the fixed,
existing detectors over them:

* the agentic detection pack (``detections.agentic_pack``) over security events,
* the AI-scanner fingerprint (``detections.scanner_fingerprint``) over web access logs,
* the beacon detector (``compromise.beacon``) over network flows,
* the agent-tempo measure (``graph.tempo``) over security events.

When a scanner or an agentic alert is seen it may write **tarpit config files** for in-scope web devices (log mode,
``REVIEW BEFORE DEPLOY`` banner) and offer applying them as a Tier-2 recommendation card (``TARPIT-APPLY``), which
is never executed by adaptive defence. Nothing here contacts a device, runs a command or calls a model. Log content
is hostile: only counts, fixed rule names and checked IP addresses leave this module.
"""

from __future__ import annotations

import hashlib
import ipaddress
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.explain import message
from axoltek.swarm.stateio import drop_temp, iso, now_utc, read_json, replace_retry, write_temp

WATCHER_SCHEMA = "axoltek.swarm.watcher/1"
WATCHER_NAME = "watcher.json"
MAX_TARPIT_ASSETS = 3
MAX_FACTS = 20
WEB_PORTS = (80, 443, 8080, 8000, 8443)
TARPIT_TEMPLATE = "nginx"


def _ip(v: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _digest(ids: List[str]) -> str:
    return hashlib.sha256("|".join(sorted(ids)).encode("utf-8")).hexdigest()[:8]


def _state(ctx) -> Dict[str, Any]:
    st = getattr(ctx, "watcher_state", None)
    if not isinstance(st, dict):
        st = {"agentic_alerts": 0, "scanner_clients": 0, "agent_like_identities": 0, "beacons": 0,
              "llm_spend_spikes": 0, "tarpit_files": [], "imports_used": [], "signals": False}
        prev = load(ctx.eng) or {}
        # Carry the last result forward: a family whose imported files did not change is not read again.
        for k in ("agentic_alerts", "scanner_clients", "agent_like_identities", "beacons", "llm_spend_spikes"):
            try:
                st[k] = max(0, int(prev.get(k) or 0))
            except (TypeError, ValueError):
                st[k] = 0
        st["imports_used"] = sorted({str(i) for i in prev.get("imports_used") or [] if isinstance(i, str)})
        st["tarpit_files"] = [r for r in prev.get("tarpit_files") or []
                              if isinstance(r, str) and _tarpit_ip(r) and (Path(ctx.eng) / r).is_file()]
        st["signals"] = st["agentic_alerts"] > 0 or st["scanner_clients"] > 0
        ctx.watcher_state = st
    return st


def _tarpit_ip(rel: str) -> Optional[str]:
    name = str(rel).replace("\\", "/").rsplit("/", 1)[-1]
    if not str(rel).startswith(f"{SWARM_DIRNAME}/tarpit/") or not name.endswith(f"-{TARPIT_TEMPLATE}.conf"):
        return None
    return _ip(name[: -len(f"-{TARPIT_TEMPLATE}.conf")])


def _add_fact(ctx, key: str, *, asset: Optional[str], msg: Dict[str, Any], data: Dict[str, Any]) -> int:
    if key in ctx.facts:
        return 0
    d = dict(data)
    d["fact_key"] = key
    rec = ctx.add(kind="fact", role="watcher", status="OBSERVED", asset=asset, evidence_ids=[], msg=msg, data=d)
    ctx.facts[key] = rec["id"]
    ctx.fact_data[key] = d
    ctx.counts["facts"] += 1
    return 1


# ------------------------------------------------------------------------------------- detectors ----
def scan_events(events: List[Dict[str, Any]], pack_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Agentic pack alerts and agent-like identities over normalised events (counts and rule names only)."""
    out: Dict[str, Any] = {"alerts": [], "agent_like": 0}
    if not events:
        return out
    try:
        from axoltek.detections.agentic_pack import evaluate_pack, load_pack
        for a in evaluate_pack(load_pack(pack_dir), events):
            if a.get("hunting_lead"):
                continue
            out["alerts"].append({"rule": str(a.get("rule_name") or "")[:80],
                                  "count": int(a.get("event_count") or 0)})
    except Exception:
        pass
    try:
        from axoltek.graph.tempo import AGENT_LIKE_SCORE, correlate_tempo
        res = correlate_tempo(events)
        out["agent_like"] = sum(1 for i in res.get("identities") or []
                                if isinstance(i, dict) and int(i.get("agent_tempo_score") or 0) >= AGENT_LIKE_SCORE)
    except Exception:
        pass
    return out


def scan_http(rows: List[Dict[str, Any]]) -> int:
    """How many web clients look like automated scanners."""
    if not rows:
        return 0
    try:
        from axoltek.detections.scanner_fingerprint import HttpRequest, fingerprint_requests
        reqs = []
        for h in rows:
            try:
                reqs.append(HttpRequest(ts=float(h.get("ts") or 0), ip=str(h.get("ip") or ""),
                                        method=str(h.get("method") or ""), path=str(h.get("path") or ""),
                                        query=str(h.get("query") or ""), status=int(h.get("status") or 0),
                                        ua=str(h.get("ua") or ""), ja4=str(h.get("ja4") or ""),
                                        ja4h=str(h.get("ja4h") or "")))
            except (TypeError, ValueError):
                continue
        return int(fingerprint_requests(reqs)["summary"]["flagged_clients"])
    except Exception:
        return 0


def scan_flows(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Regular call-home patterns: ``[{"asset": dst_ip, "port": int}]`` (checked addresses only)."""
    if not rows:
        return []
    try:
        from axoltek.compromise.beacon import BeaconDetector
        out = []
        for c in BeaconDetector().analyze_flows(rows):
            ip = _ip(c.dst_ip)
            if c.is_beacon and ip and isinstance(c.dst_port, int):
                out.append({"asset": ip, "port": int(c.dst_port)})
        return sorted(out, key=lambda b: (b["asset"], b["port"]))[:MAX_FACTS]
    except Exception:
        return []


# -------------------------------------------------------------------------------------- the role ----
class Watcher:
    role = "watcher"

    def intents(self, ctx) -> List[Any]:
        from axoltek.swarm.ingest import list_imports
        from axoltek.swarm.roles import Intent
        out: List[Any] = []
        items = [i for i in (list_imports(ctx.eng).get("items") or []) if i.get("status") == "ok"]
        fams: Dict[str, List[str]] = {}
        for i in items:
            fams.setdefault(str(i.get("family")), []).append(str(i.get("import_id")))
        noted = {str((r.get("data") or {}).get("fact_key")) for r in ctx.previous_records
                 if r.get("kind") == "fact" and r.get("role") == "watcher" and isinstance(r.get("data"), dict)}
        for i in items[:20]:
            if f"import|{i['import_id']}" in noted:
                continue                                 # each imported file is noted once, not every pass
            out.append(Intent("LOG-IMPORT-PARSE", self.role, subject=str(i["import_id"]), priority=68,
                              params={"import_id": str(i["import_id"])}))
        st = _state(ctx)
        seen = set(st["imports_used"])
        for fam, aid in (("events", "WATCH-AGENTIC-PACK"), ("http", "WATCH-SCANNER-FP"), ("flows", "WATCH-BEACON"),
                         ("usage", "WATCH-LLM-SPEND")):
            if fams.get(fam) and not set(fams[fam]) <= seen:      # only when a new file of that kind arrived
                out.append(Intent(aid, self.role, subject=f"{fam}|{_digest(fams[fam])}", priority=72,
                                  params={"import_ids": sorted(fams[fam])}))
        # Milestone 3 Wave D: the live detectors, only when something new arrived since their last pass (new event
        # imports, new signed alerts or changed heartbeats) and at most once per token in this run.
        try:
            from axoltek.detections.live import runner as live_runner
            token = live_runner.needs_run(ctx.eng)
        except Exception:
            token = None
        if token and st.get("live_detect_token") != token:
            out.append(Intent("WATCH-LIVE-DETECT", self.role, subject=f"live_detect|{token}", priority=74,
                              params={"token": token}))
        if st.get("signals"):
            for ip in self.web_assets(ctx):
                if (ctx.eng / tarpit_rel(ip)).is_file():
                    continue                             # already written: the person reviews that file
                out.append(Intent("TARPIT-CONFIG-FILE", self.role, asset=ip, subject=f"tarpit|{ip}", priority=45,
                                  why=message("swarm.watcher.tarpit_file", asset=ip), cites=ctx.fact_ids_for(ip)))
        for ip in self.tarpit_assets(ctx):
            out.append(Intent("TARPIT-APPLY", self.role, asset=ip, subject=f"tarpit-apply|{ip}", priority=40,
                              recommend_only=True, why=message("swarm.watcher.tarpit_file", asset=ip)))
        return out

    @staticmethod
    def tarpit_assets(ctx) -> List[str]:
        """Devices with a tarpit file (this run or an earlier one) that are still in scope."""
        out: List[str] = []
        for rel in _state(ctx).get("tarpit_files") or []:
            ip = _tarpit_ip(rel)
            if ip and ip not in out and ctx.in_scope(ip) and not ctx.never_touch(ip) and (ctx.eng / rel).is_file():
                out.append(ip)
        return out[:MAX_TARPIT_ASSETS]

    @staticmethod
    def web_assets(ctx) -> List[str]:
        out = []
        for h in ctx.inventory:
            ip = h.get("ip")
            if not ip or not ctx.in_scope(ip) or ctx.excluded(ip) or ctx.never_touch(ip):
                continue
            if any(p in WEB_PORTS for p in h.get("ports") or []):
                out.append(ip)
        return sorted(out)[:MAX_TARPIT_ASSETS]


# ------------------------------------------------------------------------------------- handlers ----
def run_agentic(ctx, it) -> Any:
    from axoltek.swarm.ingest import load_records
    from axoltek.swarm.roles import Result
    events, used = load_records(ctx.eng, "events", import_ids=list(it.params.get("import_ids") or []))
    res = scan_events(events)
    st = _state(ctx)
    st["agentic_alerts"] = len(res["alerts"])
    st["agent_like_identities"] = int(res["agent_like"])
    st["imports_used"] = sorted(set(st["imports_used"]) | set(used))
    for a in res["alerts"][:MAX_FACTS]:
        _add_fact(ctx, f"agentic|{a['rule']}", asset=None,
                  msg=message("swarm.watcher.agentic_alert", rule=a["rule"], count=a["count"]),
                  data={"rule": a["rule"], "count": a["count"]})
    if res["agent_like"]:
        _add_fact(ctx, f"agent_tempo|{_digest(used)}", asset=None,
                  msg=message("swarm.watcher.agent_tempo", count=int(res["agent_like"])),
                  data={"count": int(res["agent_like"])})
    if res["alerts"]:
        st["signals"] = True
    found = bool(res["alerts"] or res["agent_like"])
    return Result("issue_found" if found else "ok", [],
                  {"alerts": len(res["alerts"]), "agent_like": int(res["agent_like"]), "imports": len(used)})


def run_scanner(ctx, it) -> Any:
    from axoltek.swarm.ingest import load_records
    from axoltek.swarm.roles import Result
    rows, used = load_records(ctx.eng, "http", import_ids=list(it.params.get("import_ids") or []))
    n = scan_http(rows)
    st = _state(ctx)
    st["scanner_clients"] = n
    st["imports_used"] = sorted(set(st["imports_used"]) | set(used))
    if n:
        st["signals"] = True
        _add_fact(ctx, f"scanner|{_digest(used)}", asset=None, msg=message("swarm.watcher.scanner_client", count=n),
                  data={"count": n})
    return Result("issue_found" if n else "ok", [], {"clients": n, "imports": len(used)})


def run_beacon(ctx, it) -> Any:
    from axoltek.swarm.ingest import load_records
    from axoltek.swarm.roles import Result
    rows, used = load_records(ctx.eng, "flows", import_ids=list(it.params.get("import_ids") or []))
    found = scan_flows(rows)
    st = _state(ctx)
    st["beacons"] = len(found)
    st["imports_used"] = sorted(set(st["imports_used"]) | set(used))
    for b in found:
        _add_fact(ctx, f"beacon|{b['asset']}|{b['port']}", asset=None,
                  msg=message("swarm.watcher.beacon", asset=b["asset"], port=b["port"]),
                  data={"remote": b["asset"], "port": b["port"]})
    return Result("issue_found" if found else "ok", [], {"beacons": len(found), "imports": len(used)})


def scan_usage(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """AI-service spending spikes (``compromise.llm_spend.analyse_spend``, check ``D6-spend-spike``) over imported
    usage records: ``[{"day", "spend"}]``. Never raises."""
    if not rows:
        return []
    try:
        from dataclasses import fields

        from axoltek.compromise.llm_spend import UsageRecord, analyse_spend
        names = [f.name for f in fields(UsageRecord)]
        recs = []
        for r in rows:
            try:
                recs.append(UsageRecord(**{n: r.get(n) for n in names}))
            except TypeError:
                continue
        for r in recs:
            r.cost = float(r.cost or 0)
            r.day = str(r.day or "")
        recs = [r for r in recs if len(r.day) == 10]
        out = [{"day": str(i.get("day")), "spend": float(i.get("spend") or 0)}
               for i in analyse_spend(recs).get("items") or [] if i.get("check_id") == "D6-spend-spike"]
        return out[:MAX_FACTS]
    except Exception:
        return []


def run_llm_spend(ctx, it) -> Any:
    from axoltek.swarm.ingest import load_records
    from axoltek.swarm.roles import Result
    rows, used = load_records(ctx.eng, "usage", import_ids=list(it.params.get("import_ids") or []))
    found = scan_usage(rows)
    st = _state(ctx)
    st["llm_spend_spikes"] = len(found)
    st["imports_used"] = sorted(set(st["imports_used"]) | set(used))
    if found:
        _add_fact(ctx, f"llm_spend|{_digest(used)}", asset=None,
                  msg=message("swarm.watcher.llm_spend", count=len(found)),
                  data={"count": len(found), "days": [f["day"] for f in found]})
    return Result("issue_found" if found else "ok", [], {"spikes": len(found), "imports": len(used)})


def run_live_detect(ctx, it) -> Any:
    """Milestone 3 Wave D: ``detections.live.runner.run`` over the imported logs, signed alerts and heartbeats. It
    proposes containment plans only through ``live_executor.propose_plan`` (two people decide; nothing runs here).
    Only counts and detector ids reach the blackboard."""
    from axoltek.swarm.roles import Result
    st = _state(ctx)
    st["live_detect_token"] = str(it.params.get("token") or "")
    try:
        from axoltek.detections.live import runner as live_runner
        res = live_runner.run(ctx.eng, run_id=str(getattr(ctx, "run_id", "") or ""))
    except Exception:
        return Result("refused", [], {"why": "io_error"})
    if not res.get("ok"):
        return Result("refused", [], {"why": str(res.get("error") or "io_error")[:40]})
    found = list(res.get("findings") or [])
    dets = sorted({str(d) for d in res.get("detectors") or [] if str(d) in live_runner.DETECTORS})
    if found:
        _add_fact(ctx, f"live_detect|{_digest(found)}", asset=None,
                  msg=message("swarm.watcher.live_detect", count=len(found), what=", ".join(dets)),
                  data={"count": len(found), "detectors": dets, "plans": len(res.get("plans") or [])})
    return Result("issue_found" if found else "ok", [],
                  {"findings": len(found), "plans": len(res.get("plans") or []),
                   "advice": len(res.get("advice") or []), "watching": len(res.get("watching") or [])})


def run_tarpit_file(ctx, it) -> Any:
    from axoltek.detections.tarpit import REVIEW_BANNER, TarpitParams, generate_tarpit_configs
    from axoltek.swarm.evidence import write_evidence
    from axoltek.swarm.roles import Result
    ip = _ip(it.asset)
    if not ip or not ctx.in_scope(ip) or ctx.never_touch(ip):
        return Result("refused", [], {"why": "not_owned"})
    host = (ctx.hostname(ip) or ip).lower()
    try:
        files = generate_tarpit_configs(TarpitParams(hosts=[host], owned_infra_confirmed=True, mode="log"))
    except Exception:
        try:
            host = ip
            files = generate_tarpit_configs(TarpitParams(hosts=[ip], owned_infra_confirmed=True, mode="log"))
        except Exception:
            return Result("refused", [], {"why": "bad_host"})
    text = files.get("nginx_limit_req.conf") or ""
    if REVIEW_BANNER not in text:
        text = f"# {REVIEW_BANNER}\n" + text
    rel = tarpit_rel(ip)
    ev = write_evidence(ctx.eng, rel, text.encode("utf-8"), kind="swarm_tarpit")
    st = _state(ctx)
    if rel not in st["tarpit_files"]:
        st["tarpit_files"].append(rel)
    return Result("written", [ev], {"file": rel, "mode": "log"})


def tarpit_rel(ip: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in str(ip))
    return f"{SWARM_DIRNAME}/tarpit/{safe}-{TARPIT_TEMPLATE}.conf"


def run_log_import(ctx, it) -> Any:
    """Re-reads one imported file's normalised records (a count only) and notes it once on the blackboard."""
    from axoltek.swarm.ingest import list_imports, load_records
    from axoltek.swarm.roles import Result
    iid = str(it.params.get("import_id") or "")
    item = next((i for i in list_imports(ctx.eng).get("items") or [] if i.get("import_id") == iid), None)
    if item is None:
        return Result("refused", [], {"why": "not_found"})
    rows, used = load_records(ctx.eng, str(item.get("family")), import_ids=[iid])
    ev = [item["evidence_id"]] if isinstance(item.get("evidence_id"), str) else []
    kind = str(item.get("kind") or "")
    _add_fact(ctx, f"import|{iid}", asset=None, msg=message("swarm.ingest.imported", kind=kind, records=len(rows)),
              data={"import_id": iid, "kind": kind, "records": len(rows)})
    return Result("ok" if used else "no_answer", ev, {"import_id": iid, "records": len(rows)})


HANDLERS = {
    "LOG-IMPORT-PARSE": run_log_import,
    "WATCH-AGENTIC-PACK": run_agentic,
    "WATCH-SCANNER-FP": run_scanner,
    "WATCH-BEACON": run_beacon,
    "WATCH-LLM-SPEND": run_llm_spend,
    "TARPIT-CONFIG-FILE": run_tarpit_file,
    "WATCH-LIVE-DETECT": run_live_detect,
}


# ------------------------------------------------------------------------------------ watcher.json ----
def summary_doc(ctx, now=None) -> Dict[str, Any]:
    st = _state(ctx)
    return {"schema": WATCHER_SCHEMA, "run_id": ctx.run_id, "generated_at": iso(now_utc(now)),
            "agentic_alerts": int(st["agentic_alerts"]), "scanner_clients": int(st["scanner_clients"]),
            "agent_like_identities": int(st["agent_like_identities"]), "beacons": int(st["beacons"]),
            "llm_spend_spikes": int(st.get("llm_spend_spikes") or 0),
            "tarpit_files": list(st["tarpit_files"]), "imports_used": list(st["imports_used"])}


def save(eng: Union[str, Path], doc: Dict[str, Any]) -> bool:
    """Write ``watcher.json`` (inside the agent write guard through this module's own exemption)."""
    path = Path(eng) / SWARM_DIRNAME / WATCHER_NAME
    try:
        tmp = write_temp(path, doc)
    except OSError:
        return False
    try:
        from axoltek.trust.sandbox import guarded_writer
        with guarded_writer(path, writer="watcher"):
            replace_retry(tmp, path)
        return True
    except Exception:
        return False
    finally:
        drop_temp(tmp)


def write_summary(ctx, now=None) -> bool:
    return save(ctx.eng, summary_doc(ctx, now))


def load(eng: Union[str, Path]) -> Optional[Dict[str, Any]]:
    doc = read_json(Path(eng) / SWARM_DIRNAME / WATCHER_NAME)
    return doc if isinstance(doc, dict) and doc.get("schema") == WATCHER_SCHEMA else None

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Demo runs for tests, the report harness and the GUI sandbox (contract section 3.6).

Synthetic data only: RFC 5737 documentation addresses and example names. Writes a valid chained
``swarm/blackboard.jsonl`` plus ``status.json`` (and ``summary.json`` when the run is finished) inside
the given folder. Never touches the network or the operating system, and never anchors outside it.
"""

from __future__ import annotations

import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import STATUS_SCHEMA, SUMMARY_SCHEMA, SWARM_DIRNAME, actions
from axoltek.swarm.blackboard import Blackboard, blackboard_path, verify_blackboard
from axoltek.swarm.evidence import write_evidence
from axoltek.swarm.explain import message, refuse_key, stop_key

SCENARIOS = ("basic", "paused", "working", "broken_chain", "empty", "ai", "approvals", "watch", "respond")
_AI_COUNTS = ("ai_ranked", "ai_fallbacks", "source_capped", "scripts_run", "scripts_refused")


def _ts(base: datetime, s: int) -> str:
    return (base + timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _status(run_id: str, state: str, counts: Dict[str, int], cycle: int, started: str, now: str,
            stop_reason: Any, ai: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    full = dict(counts)
    for k in _AI_COUNTS:
        full.setdefault(k, 0)
    doc: Dict[str, Any] = {
        "schema": STATUS_SCHEMA, "run_id": run_id, "pid": os.getpid(), "state": state, "mode": "per-run",
        "speed": "gentle", "ai": "off", "cycle": cycle, "cycles_max": 6, "started_at": started,
        "updated_at": now, "heartbeat_at": now, "stop_reason": stop_reason, "counts": full,
        "ai_roles": {r: {"use": "rule", "model": "", "reason_key": None} for r in ("triage", "scout", "scribe", "scripter")},
        "scripts": {"on": False, "reason_key": "swarm.scripts.off_setting"}, "attended": False,
        "budget": {"model_calls_used": 0, "model_calls_max": 20, "wall_clock_s": 42, "wall_clock_max_s": 600,
                   "prompt_tokens": 0, "eval_tokens": 0}}
    if ai:
        doc.update({k: v for k, v in ai.items() if k != "budget"})
        doc["budget"].update(ai.get("budget") or {})
    return doc


def make_demo_run(eng: Union[str, Path], scenario: str = "basic") -> Dict[str, Any]:
    try:
        if scenario not in SCENARIOS:
            return {"ok": False, "error": "unknown_scenario"}
        if scenario == "ai":
            from axoltek.swarm.fixtures_ai import make_ai_run
            return make_ai_run(Path(eng))
        if scenario == "watch":
            from axoltek.swarm.fixtures_watch import make_watch_run
            return make_watch_run(Path(eng))
        if scenario == "respond":
            from axoltek.swarm.fixtures_respond import make_respond_run
            return make_respond_run(Path(eng))
        e = Path(eng)
        e.mkdir(parents=True, exist_ok=True)
        sw = e / SWARM_DIRNAME
        sw.mkdir(parents=True, exist_ok=True)
        if blackboard_path(e).exists():
            blackboard_path(e).unlink()
        run_id = secrets.token_hex(16)
        bb = Blackboard(e, anchor=False)
        live = scenario in ("paused", "working")
        base = datetime.now(timezone.utc).replace(microsecond=0) - (timedelta(seconds=30) if live else timedelta(minutes=5))
        t = [0]

        def add(**kw: Any) -> Dict[str, Any]:
            t[0] += 2
            kw.setdefault("cycle", 1)
            return bb.append(run_id=run_id, ts=_ts(base, t[0]), **kw)

        counts = {"facts": 0, "auto_done": 0, "recommended": 0, "verified_fixed": 0, "still_open": 0,
                  "refused": 0, "quarantined": 0}
        add(kind="run", role="conductor", status="INFO", cycle=0, msg=message("swarm.msg.run_started", speed_key="swarm.speed.gentle"),
            data={"mode": "per-run", "tier": 1, "no_network": True, "ai": "off"})
        add(kind="run", role="conductor", status="INFO", msg=message("swarm.msg.cycle_started", cycle=1))
        if scenario == "empty":
            add(kind="run", role="conductor", status="INFO", cycle=0,
                msg=message("swarm.msg.run_finished", cycles=1, reason_key=stop_key("completed")),
                data={"stop_reason": "completed"})
            return _finish(e, run_id, bb, counts, "finished", "completed", base, t[0], 1)

        inv = write_evidence(e, "evidence/swarm/demo/inventory-example.json",
                             json.dumps({"hosts": [{"ip": "192.0.2.10", "hostname": "web01.example.org"},
                                                   {"ip": "192.0.2.20", "hostname": "files01.example.org"},
                                                   {"ip": "192.0.2.30", "hostname": "dc01.example.org"}]},
                                        indent=2).encode("utf-8"), kind="swarm_demo")

        def fact(key: str, asset: str, msg: Dict[str, Any], why: Any = None) -> str:
            counts["facts"] += 1
            return add(kind="fact", role="sentinel", status="OBSERVED", asset=asset, evidence_ids=[inv],
                       msg=msg, why=why, data={"fact_key": key})["id"]

        f443 = fact("svc|192.0.2.10|443", "192.0.2.10",
                    message("swarm.msg.fact_open_service", asset="192.0.2.10", port=443, service="443/https"))
        f23 = fact("svc|192.0.2.10|23", "192.0.2.10",
                   message("swarm.msg.fact_open_service", asset="192.0.2.10", port=23, service="23/telnet"))
        f445 = fact("svc|192.0.2.20|445", "192.0.2.20",
                    message("swarm.msg.fact_open_service", asset="192.0.2.20", port=445, service="445/microsoft-ds"))
        fkev = fact("kev|CVE-2099-0001|192.0.2.30", "192.0.2.30",
                    message("swarm.msg.fact_kev_match", asset="192.0.2.30", cve="CVE-2099-0001"),
                    message("swarm.why.kev_listed", cve="CVE-2099-0001"))
        add(kind="decision", role="triage", status="INFO", msg=message("swarm.msg.triage_ranked", count=6))

        def probe(action_id: str, asset: str, port: int, cite: str, result: str, status: str = "DONE",
                  role: str = "scout", verify: bool = False) -> None:
            spec = actions.REGISTRY[action_id]
            why = (message("swarm.why.verify_previous", action_key=spec.label_key) if verify
                   else message("swarm.why.open_service", asset=asset, port=port))
            it = add(kind="intent", role=role, status="PLANNED", asset=asset, action_id=action_id, tier=1,
                     risk=spec.risk, human_action="AUTO_TIER1", cites=[cite], evidence_ids=[inv], why=why)
            ev = write_evidence(e, f"evidence/swarm/demo/{action_id.lower()}-{asset}-{port}.json",
                                json.dumps({"target": asset, "port": port, "ok": True, "banner": "example service"},
                                           indent=2).encode("utf-8"), kind="swarm_demo")
            if status == "VERIFIED_FIXED":
                msg = message("swarm.msg.verified_fixed", asset=asset, check_key=spec.check_key)
                counts["verified_fixed"] += 1
            elif status == "STILL_OPEN":
                msg = message("swarm.msg.still_open", asset=asset, check_key=spec.check_key)
                counts["still_open"] += 1
            else:
                msg = message("swarm.msg.check_done", asset=asset, check_key=spec.check_key,
                              result_key="swarm.result." + result)
            counts["auto_done"] += 1
            add(kind="outcome", role=role, status=status, asset=asset, action_id=action_id, tier=1, risk=spec.risk,
                human_action="AUTO_TIER1", cites=[it["id"], cite], evidence_ids=[inv, ev], msg=msg, why=why,
                data={"result": result, "port": port})

        probe("PROBE-TLS-CERT", "192.0.2.10", 443, f443, "ok")
        probe("PROBE-BANNER", "192.0.2.10", 23, f23, "issue_found")
        if scenario == "working":
            return _finish(e, run_id, bb, counts, "working", None, base, t[0], 1)
        probe("PROBE-TLS-CERT", "192.0.2.10", 443, f443, "ok", status="VERIFIED_FIXED", role="verifier", verify=True)
        probe("PROBE-BANNER", "192.0.2.10", 23, f23, "issue_found", status="STILL_OPEN", role="verifier", verify=True)

        def recommend(action_id: str, asset: str, cite: str, reason: str, why: Dict[str, Any]) -> None:
            spec = actions.REGISTRY[action_id]
            tier = 3 if reason == "never_touch" else spec.tier
            counts["recommended"] += 1
            add(kind="decision", role="scout" if spec.tier == 2 else "hardener", status="RECOMMENDED", asset=asset,
                action_id=action_id, tier=tier, risk=spec.risk, human_action="NONE", cites=[cite], why=why,
                msg=message("swarm.msg.recommend", asset=asset, action_key=spec.label_key, tier=tier),
                data={"reason_key": refuse_key(reason)})

        recommend("PROBE-SMB-NEGOTIATE", "192.0.2.20", f445, "no_signed_policy",
                  message("swarm.why.open_service", asset="192.0.2.20", port=445))
        recommend("CATALOGUE-T3-COMMAND", "192.0.2.30", fkev, "never_touch",
                  message("swarm.why.kev_listed", cve="CVE-2099-0001"))
        if scenario == "paused":
            add(kind="run", role="warden", status="INFO", msg=message("swarm.msg.paused"))
            from axoltek.swarm.control import request_pause
            request_pause(e, by="demo")
            return _finish(e, run_id, bb, counts, "paused", None, base, t[0], 1)
        if scenario == "approvals":
            # Wave 3: one Tier-2 step a named person approved, run and checked (signed ticket, demo key).
            from axoltek.agent.loop import HumanAction
            spec = actions.REGISTRY["CRED-AUDIT"]
            ha = HumanAction.approved_by(["Alex Example"])
            why = message("swarm.why.open_service", asset="192.0.2.31", port=389)
            it = add(kind="intent", role="scout", status="PLANNED", asset="192.0.2.31", action_id="CRED-AUDIT",
                     tier=2, risk=spec.risk, human_action=ha, why=why, data={"ticket_id": "T-" + "0" * 16})
            ev = write_evidence(e, "evidence/swarm/demo/cred-audit-192.0.2.31.json",
                                json.dumps({"target": "192.0.2.31", "task": "T2-CRED-AUDIT-01", "exit_code": 0},
                                           indent=2).encode("utf-8"), kind="swarm_demo")
            add(kind="outcome", role="scout", status="DONE", asset="192.0.2.31", action_id="CRED-AUDIT", tier=2,
                risk=spec.risk, human_action=ha, cites=[it["id"]], evidence_ids=[ev], why=why,
                msg=message("swarm.msg.approved_verified", asset="192.0.2.31", action_key=spec.label_key),
                data={"result": "ok", "verified": True, "ticket_id": "T-" + "0" * 16})
        add(kind="run", role="conductor", status="INFO", cycle=0,
            msg=message("swarm.msg.run_finished", cycles=1, reason_key=stop_key("completed")),
            data={"stop_reason": "completed"})
        res = _finish(e, run_id, bb, counts, "finished", "completed", base, t[0], 1)
        if scenario == "approvals":
            from axoltek.swarm.fixtures_approvals import make_demo_queue
            q = make_demo_queue(e, run_id)
            res["queue_ok"] = bool(q.get("ok"))
        if scenario == "broken_chain":
            p = blackboard_path(e)
            lines = p.read_text(encoding="utf-8").splitlines()
            mid = len(lines) // 2
            lines[mid] = lines[mid].replace('"cycle":1', '"cycle":7', 1)
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return res
    except Exception as exc:          # test helper: report, never raise
        return {"ok": False, "error": type(exc).__name__}


def _finish(e: Path, run_id: str, bb: Blackboard, counts: Dict[str, int], state: str, reason: Any,
            base: datetime, secs: int, cycle: int, ai: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from axoltek.guard.lock import atomic_write_json
    started = _ts(base, 0)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if state in ("working", "paused") \
        else _ts(base, secs)
    status = _status(run_id, state, counts, cycle, started, now, reason, ai)
    atomic_write_json(e / SWARM_DIRNAME / "status.json", status)
    if state == "finished":
        v = verify_blackboard(e, use_anchor=False)
        summary = dict(status)
        summary.update(schema=SUMMARY_SCHEMA, finished_at=now, exit_code=0,
                       chain={"ok": bool(v.get("ok")), "entries": int(v.get("entries") or 0),
                              "head": v.get("head"), "reason": str(v.get("reason"))})
        atomic_write_json(e / SWARM_DIRNAME / "summary.json", summary)
    return {"ok": True, "run_id": run_id, "records": bb.count}


def make_demo_policy(eng: Union[str, Path], **kw: Any) -> Dict[str, Any]:
    """Wave 3: throwaway operator key + valid signed v2 policy in a sandbox engagement (fixtures_approvals)."""
    from axoltek.swarm.fixtures_approvals import make_demo_policy as _mk
    return _mk(eng, **kw)


def make_demo_alerting(eng: Union[str, Path], **kw: Any) -> Path:
    """Wave 3: ``alerting.json`` with two example approvers (fixtures_approvals)."""
    from axoltek.swarm.fixtures_approvals import make_demo_alerting as _mk
    return _mk(eng, **kw)


def confirm_cosign_from_outbox(eng: Union[str, Path], outbox: Any, name: str, now: Any = None) -> str:
    """Wave 3: simulated phone for tests and E2E (fixtures_approvals)."""
    from axoltek.swarm.fixtures_approvals import confirm_cosign_from_outbox as _c
    return _c(eng, outbox, name, now=now)


def make_demo_watch(eng: Union[str, Path], *, stale: bool = False) -> Dict[str, Any]:
    """Wave 4: only ``swarm/watch.json`` (fixtures_watch)."""
    from axoltek.swarm.fixtures_watch import make_demo_watch as _mk
    return _mk(eng, stale=stale)


def make_demo_alert_setup(eng: Union[str, Path]) -> Dict[str, Any]:
    """Wave 4: two example approvers + loopback public address (fixtures_watch)."""
    from axoltek.swarm.fixtures_watch import make_demo_alert_setup as _mk
    return _mk(eng)


def __getattr__(name: str) -> Any:
    if name == "OutboxSender":
        from axoltek.swarm.fixtures_approvals import OutboxSender
        return OutboxSender
    if name in ("FakeTaskRunner", "FakeLauncher", "FakeProcess"):
        from axoltek.swarm import fixtures_watch
        return getattr(fixtures_watch, name)
    if name in ("FakeExecBackend", "FakeSandboxBackends", "FakeCanaryLauncher"):
        from axoltek.swarm import fixtures_respond
        return getattr(fixtures_respond, name)
    raise AttributeError(name)


def make_demo_ceremony(root: Union[str, Path], *, state: str = "active",
                       catalogue_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Wave 5: throwaway key ceremony in a temp folder only (fixtures_respond)."""
    from axoltek.swarm.fixtures_respond import make_demo_ceremony as _mk
    return _mk(root, state=state, catalogue_path=catalogue_path)


def make_eval_results(state_dir: Union[str, Path]) -> Dict[str, Any]:
    """Wave 2 (contract 3.7): see :func:`axoltek.swarm.fixtures_ai.make_eval_results`."""
    from axoltek.swarm.fixtures_ai import make_eval_results as _mk
    return _mk(state_dir)

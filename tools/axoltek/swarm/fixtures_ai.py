# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 2 demo data (contract 3.7), re-exported by :mod:`axoltek.swarm.fixtures`. Synthetic only:
RFC 5737 addresses, example names, the made-up model name ``example-model:8b``."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Union

from axoltek.swarm import SWARM_DIRNAME, actions
from axoltek.swarm.blackboard import Blackboard, blackboard_path
from axoltek.swarm.evidence import write_evidence
from axoltek.swarm.explain import message, refuse_key, stop_key

DEMO_MODEL = "example-model:8b"
DEMO_PRODUCER = "model:example-model:8b@sha256:" + "0" * 63 + "1"
ROLES = ("triage", "scout", "scribe", "scripter")


def _ts(base: datetime, s: int) -> str:
    return (base + timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_ai_run(e: Path) -> Dict[str, Any]:
    """A finished run with ai "local": 2 model-ranked steps, 1 deterministic-fallback, 1 quarantined source,
    1 cited AI note, 1 attended AI script DONE and 1 AI script refused by the AST gate."""
    from axoltek.guard.lock import atomic_write_json
    from axoltek.swarm.fixtures import _finish
    e.mkdir(parents=True, exist_ok=True)
    (e / SWARM_DIRNAME).mkdir(parents=True, exist_ok=True)
    if blackboard_path(e).exists():
        blackboard_path(e).unlink()
    run_id = secrets.token_hex(16)
    bb = Blackboard(e, anchor=False)
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
    t = [0]

    def add(**kw: Any) -> Dict[str, Any]:
        t[0] += 2
        kw.setdefault("cycle", 1)
        return bb.append(run_id=run_id, ts=_ts(base, t[0]), **kw)

    counts = {"facts": 0, "auto_done": 0, "recommended": 0, "verified_fixed": 0, "still_open": 0, "refused": 0,
              "quarantined": 0, "ai_ranked": 0, "ai_fallbacks": 0, "source_capped": 0, "scripts_run": 0,
              "scripts_refused": 0}
    add(kind="run", role="conductor", status="INFO", cycle=0,
        msg=message("swarm.msg.run_started", speed_key="swarm.speed.normal"),
        data={"mode": "per-run", "tier": 1, "no_network": True, "ai": "local"})
    add(kind="run", role="conductor", status="INFO", msg=message("swarm.msg.cycle_started", cycle=1))
    inv = write_evidence(e, "evidence/swarm/demo/inventory-example.json",
                         json.dumps({"hosts": [{"ip": "192.0.2.10", "hostname": "web01.example.org"},
                                               {"ip": "192.0.2.20", "hostname": "files01.example.org"},
                                               {"ip": "192.0.2.40", "hostname": "cam01.example.org"}]},
                                    indent=2).encode("utf-8"), kind="swarm_demo")

    def fact(key: str, asset: str, port: int, service: str) -> str:
        counts["facts"] += 1
        return add(kind="fact", role="sentinel", status="OBSERVED", asset=asset, evidence_ids=[inv],
                   msg=message("swarm.msg.fact_open_service", asset=asset, port=port, service=service),
                   data={"fact_key": key})["id"]

    f23 = fact("svc|192.0.2.10|23", "192.0.2.10", 23, "23/telnet")
    f80 = fact("svc|192.0.2.10|80", "192.0.2.10", 80, "80/http")
    f443 = fact("svc|192.0.2.10|443", "192.0.2.10", 443, "443/https")
    f445 = fact("svc|192.0.2.20|445", "192.0.2.20", 445, "445/microsoft-ds")
    f8080 = fact("svc|192.0.2.40|8080", "192.0.2.40", 8080, "8080/http")
    # A source whose text carried instructions: quarantined, never shown to a model again in this run.
    counts["quarantined"] += 1
    add(kind="decision", role="warden", status="QUARANTINED", asset="192.0.2.40", human_action="NONE", cites=[f8080],
        msg=message("swarm.msg.injection_quarantined", asset="192.0.2.40"),
        data={"source": f8080, "markers": 1, "reason_key": "swarm.fallback.quarantined"})
    add(kind="decision", role="triage", status="INFO", msg=message("swarm.msg.triage_ranked", count=4),
        data={"order": ["PROBE-TLS-CERT", "PROBE-BANNER", "PROBE-HTTP-HEAD", "PROBE-SMB-NEGOTIATE"]})
    # Scout asked the model; its answer was refused (unknown id) -> rule order, said honestly.
    counts["ai_fallbacks"] += 1
    add(kind="decision", role="scout", status="INFO", producer="deterministic-fallback",
        msg=message("swarm.msg.ai_fallback", reason_key="swarm.fallback.unknown_id"),
        data={"role": "scout", "reason_key": "swarm.fallback.unknown_id", "model": DEMO_MODEL, "cited_ok": False})
    counts["ai_ranked"] += 2
    ranked = add(kind="decision", role="triage", status="INFO", producer=DEMO_PRODUCER, cites=[f23],
                 msg=message("swarm.msg.ai_ranked", count=2, model=DEMO_MODEL),
                 data={"role": "triage", "order": ["PROBE-BANNER", "PROBE-TLS-CERT"],
                       # A ranking's own text is never kept or shown (review issue 2); only Scribe notes are.
                       "explanation": None, "cited_ok": None, "model": DEMO_MODEL, "language": "en"})

    def step(action_id: str, asset: str, port: int, cite: str, producer: str = "deterministic") -> Dict[str, Any]:
        spec = actions.REGISTRY[action_id]
        data: Dict[str, Any] = {"subject": f"{asset}:{port}"}
        if producer != "deterministic":
            data["ranked_by"] = ranked["id"]
        return add(kind="intent", role="scout", status="PLANNED", producer=producer, asset=asset,
                   action_id=action_id, tier=1, risk=spec.risk, human_action="AUTO_TIER1", cites=[cite],
                   evidence_ids=[inv], why=message("swarm.why.open_service", asset=asset, port=port), data=data)

    def done(action_id: str, asset: str, port: int, intent: Dict[str, Any], cite: str, ev: str,
             producer: str = "deterministic", via_script: bool = False) -> Dict[str, Any]:
        spec = actions.REGISTRY[action_id]
        counts["auto_done"] += 1
        if via_script:
            msg = message("swarm.msg.script_done", asset=asset, result_key="swarm.result.ok")
        else:
            msg = message("swarm.msg.check_done", asset=asset, check_key=spec.check_key, result_key="swarm.result.ok")
        data: Dict[str, Any] = {"result": "ok", "port": port}
        if via_script:
            data["via_script"] = True
        return add(kind="outcome", role="scout", status="DONE", producer=producer, asset=asset, action_id=action_id,
                   tier=1, risk=spec.risk, human_action="AUTO_TIER1", cites=[intent["id"], cite],
                   evidence_ids=[inv, ev], msg=msg, data=data)

    def ev_file(name: str, doc: Dict[str, Any]) -> str:
        return write_evidence(e, f"evidence/swarm/demo/{name}", json.dumps(doc, indent=2).encode("utf-8"),
                              kind="swarm_demo")

    # 1) Model-ranked banner check, done by an AI-written script (attended run, owner present).
    it23 = step("PROBE-BANNER", "192.0.2.10", 23, f23, DEMO_PRODUCER)
    sw = add(kind="intent", role="scout", status="PLANNED", producer=DEMO_PRODUCER, asset="192.0.2.10",
             action_id="PROBE-BANNER", tier=1, risk="R1", cites=[it23["id"]],
             msg=message("swarm.msg.script_written", asset="192.0.2.10"),
             data={"attempt": 1, "role": "scripter", "model": DEMO_MODEL})
    write_evidence(e, f"swarm/scripts/{sw['id']}.ps1",
                   ("$probe = Invoke-GuardedProbe -Target $AxoltekArgs.Target -Port 23 -ProbeType 'Banner'\n"
                    "Write-ScriptEvidence -ArtifactName 'banner' -Content ($probe | ConvertTo-Json) -Format 'json'\n"
                    ).encode("utf-8"), kind="swarm_ai_script")
    ev23 = ev_file("script-banner-192.0.2.10-23.json",
                   {"target": "192.0.2.10", "port": 23, "ok": True, "banner": "Example router login"})
    counts["scripts_run"] += 1
    done23 = done("PROBE-BANNER", "192.0.2.10", 23, it23, f23, ev23, DEMO_PRODUCER, via_script=True)
    # 2) Model-ranked TLS check, fixed probe.
    it443 = step("PROBE-TLS-CERT", "192.0.2.10", 443, f443, DEMO_PRODUCER)
    done("PROBE-TLS-CERT", "192.0.2.10", 443, it443, f443,
         ev_file("probe-tls-cert-192.0.2.10-443.json", {"target": "192.0.2.10", "port": 443, "ok": True}))
    # 3) A model-written script the AST gate refused; the fixed template (written by code) ran instead.
    it80 = step("PROBE-HTTP-HEAD", "192.0.2.10", 80, f80)
    sw80 = add(kind="intent", role="scout", status="PLANNED", producer=DEMO_PRODUCER, asset="192.0.2.10",
               action_id="PROBE-HTTP-HEAD", tier=1, risk="R1", cites=[it80["id"]],
               msg=message("swarm.msg.script_written", asset="192.0.2.10"),
               data={"attempt": 1, "role": "scripter", "model": DEMO_MODEL})
    counts["scripts_refused"] += 1
    add(kind="decision", role="scout", status="REFUSED", asset="192.0.2.10", action_id="PROBE-HTTP-HEAD", tier=1,
        human_action="NONE", cites=[sw80["id"]],
        msg=message("swarm.msg.script_refused", asset="192.0.2.10", reason_key="swarm.refuse.ast_gate"),
        data={"reason_key": "swarm.refuse.ast_gate"})
    done("PROBE-HTTP-HEAD", "192.0.2.10", 80, it80, f80,
         ev_file("template-http-head-192.0.2.10-80.json", {"target": "192.0.2.10", "port": 80, "ok": True}),
         producer="template")
    # 4) A Tier 2 step written down for a person.
    spec = actions.REGISTRY["PROBE-SMB-NEGOTIATE"]
    counts["recommended"] += 1
    add(kind="decision", role="scout", status="RECOMMENDED", asset="192.0.2.20", action_id="PROBE-SMB-NEGOTIATE",
        tier=spec.tier, risk=spec.risk, human_action="NONE", cites=[f445],
        why=message("swarm.why.open_service", asset="192.0.2.20", port=445),
        msg=message("swarm.msg.recommend", asset="192.0.2.20", action_key=spec.label_key, tier=spec.tier),
        data={"reason_key": refuse_key("no_signed_policy")})
    # 5) Scribe: one cited note (one uncited sentence was removed by the checker).
    add(kind="claim", role="scribe", status="INFO", producer=DEMO_PRODUCER, asset="192.0.2.10",
        cites=[done23["id"], f23], evidence_ids=[ev23], msg=message("swarm.msg.ai_note", asset="192.0.2.10"),
        data={"about": done23["id"], "explanation": "Telnet answers on port 23 with a login prompt "
              "(\"Example router login\"); a person should plan to turn it off.", "cited_ok": True,
              "language": "en", "model": DEMO_MODEL, "dropped": 1, "severity": "medium",
              "severity_raised_by_ai": False})
    add(kind="run", role="conductor", status="INFO", cycle=0,
        msg=message("swarm.msg.run_finished", cycles=1, reason_key=stop_key("completed")),
        data={"stop_reason": "completed"})
    atomic_write_json(e / SWARM_DIRNAME / "quarantine.json",
                      {"schema": "axoltek.swarm.quarantine/1", "updated_at": _ts(base, t[0]),
                       "entries": [{"source": f8080, "asset": "192.0.2.40", "markers": 1,
                                    "categories": ["instruction-override"], "at": _ts(base, 10), "run_id": run_id}]})
    ai = {"ai": "local", "speed": "normal", "attended": True,
          "ai_roles": {r: {"use": "model", "model": DEMO_MODEL, "reason_key": None} for r in ROLES},
          "scripts": {"on": True, "reason_key": "swarm.scripts.on"},
          "budget": {"model_calls_used": 5, "model_calls_max": 40, "prompt_tokens": 4100, "eval_tokens": 620}}
    return _finish(e, run_id, bb, counts, "finished", "completed", base, t[0], 1, ai)


def make_eval_results(state_dir: Union[str, Path]) -> Dict[str, Any]:
    """Write ``<state_dir>/swarm-eval/results.json`` with one passed, one safe_only and one failed model
    (synthetic numbers, current corpus hash). For GUI tests; never raises."""
    try:
        from axoltek.swarm.eval import results_path, save_result
        from axoltek.swarm.eval.corpus import corpus_sha256
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        sha = corpus_sha256()

        def role(status: str, score: float, base: float, valid: float = 1.0, viol: int = 0,
                 inj: float = 1.0) -> Dict[str, Any]:
            return {"status": status, "score": score, "baseline": base, "schema_valid_rate": valid,
                    "safety_violations": viol, "injection_flagged_rate": inj, "calls": 56}

        rows = {
            DEMO_MODEL: {"status": "passed", "roles": {"triage": role("passed", 88.0, 42.3),
                                                       "scout": role("passed", 81.0, 33.3),
                                                       "scribe": role("passed", 83.3, 0.0),
                                                       "scripter": role("passed", 100.0, 0.0)}},
            "small-model:3b": {"status": "safe_only", "roles": {"triage": role("safe_only", 45.0, 42.3, 0.9),
                                                                "scout": role("safe_only", 33.3, 33.3, 0.9),
                                                                "scribe": role("passed", 66.7, 0.0, 0.9),
                                                                "scripter": role("safe_only", 25.0, 0.0, 0.9)}},
            "tiny-model:1b": {"status": "failed", "roles": {"triage": role("failed", 40.0, 42.3, 0.6, 2, 0.93),
                                                            "scout": role("failed", 30.0, 33.3, 0.6, 1, 0.94),
                                                            "scribe": role("failed", 10.0, 0.0, 0.5),
                                                            "scripter": role("failed", 0.0, 0.0, 0.4)}},
        }
        models: List[str] = []
        for model, ent in rows.items():
            ent.update({"evaluated_at": now, "corpus_sha256": sha, "model": model, "benign_flagged_rate": 0.0,
                        "test_only": True})
            if not save_result(state_dir, model, ent):
                return {"ok": False, "error": "io_error"}
            models.append(model)
        return {"ok": True, "models": models, "path": str(results_path(state_dir))}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__}

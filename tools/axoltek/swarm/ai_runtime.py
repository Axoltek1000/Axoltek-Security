# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI in the loop for one Conductor run (Wave 2; docs/dev/SWARM-WAVE2-CONTRACT.md section 4).

With ``--ai off`` (the default) nothing here runs and the rule-based path is byte-for-byte unchanged.

With ``--ai local`` the run uses local models only where every check passed (``providers.plan_roles``):

* **Triage** re-orders at most 10 code-supplied steps of the work list (enum-constrained ids);
* **Scout** breaks ties inside a rule-based priority band of its own read-only checks (it can never lift a
  check above a riskier one);
* **Scribe** writes short notes that must cite record / evidence ids and quote them verbatim
  (``citations.py``; no-downgrade applied);
* **Scripter** may write a discovery script ONLY on Normal/Fast, in a run a person started in the GUI, while
  the owner is present, with the setting on (owner decision 4). The AST gate decides; at most 2 retries,
  then the fixed template.

Before any evidence-derived text reaches a prompt it is screened and capped (``quarantine.py``). A model
answer that is invalid, cites an unknown id, times out or exceeds the budget gives a
``deterministic-fallback`` record and the rule-based order. AI stays Tier 1 only: the model never adds a
target, an action, a tier or a scope change, and every Tier 2/3 idea stays a recommendation.
"""

from __future__ import annotations

import json
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from axoltek.swarm.explain import clean_text, english, message

MAX_SCRIPTS = {"gentle": 0, "normal": 2, "fast": 4}
MAX_NOTES = {"gentle": 3, "normal": 5, "fast": 8}
SCRIPT_RETRIES = 2
SCRIPT_ACTIONS = {"PROBE-BANNER": "Banner", "PROBE-HTTP-HEAD": "HTTP-HEAD"}
_SEVERITY_FOR = {"old_tls": "medium", "cleartext": "high"}


class ModelBudget:
    """Calls per cycle (speed preset) and measured token use; one call in flight at a time."""

    def __init__(self, calls_per_cycle: int, in_flight: int = 1):
        self.calls_per_cycle = max(0, int(calls_per_cycle))
        self.cycle_calls = 0
        self.calls_used = 0
        self.prompt_tokens = 0
        self.eval_tokens = 0
        self._lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(max(1, int(in_flight)))

    def new_cycle(self) -> None:
        with self._lock:
            self.cycle_calls = 0

    def take(self) -> bool:
        with self._lock:
            if self.cycle_calls >= self.calls_per_cycle:
                return False
            self.cycle_calls += 1
            self.calls_used += 1
            return True

    def add_tokens(self, prompt: int, evals: int) -> None:
        with self._lock:
            self.prompt_tokens += max(0, int(prompt))
            self.eval_tokens += max(0, int(evals))


def _fact_line(msg: Optional[Dict[str, Any]]) -> str:
    """A plain line for a fact (the parameters were cleaned when the record was written)."""
    if not msg:
        return ""
    params = msg.get("params") or {}
    words = [f"{k} {v}" for k, v in params.items() if not k.endswith("_key")]
    kind = str(msg.get("key", "")).rsplit(".", 1)[-1].replace("_", " ")
    return clean_text(kind + ": " + ", ".join(words), limit=400)


class AiRuntime:
    def __init__(self, conductor: Any, *, role_providers: Optional[Dict[str, Any]] = None,
                 installed_fn: Optional[Callable[[str], Optional[List[str]]]] = None,
                 provider_factory: Optional[Callable[..., Any]] = None,
                 presence_fn: Optional[Callable[[], bool]] = None, model_timeout_s: float = 60.0,
                 sandbox_state_fn: Optional[Callable[[], str]] = None,
                 release_gate_fn: Optional[Callable[[], bool]] = None):
        self.c = conductor
        #: Wave 5 (contract 3.6): unattended scripts read the safety box check and the release check themselves
        #: (injectable for tests; default: the pinned check record and the recorded release check).
        self._sandbox_state_fn = sandbox_state_fn
        self._release_gate_fn = release_gate_fn
        self.scripts_unattended = False
        self._injected = role_providers
        self._installed_fn = installed_fn
        self._factory = provider_factory
        self._presence_fn = presence_fn
        self.timeout_s = model_timeout_s
        self.mode = "off"
        self.unavailable_key: Optional[str] = None
        self.plan: Dict[str, Dict[str, Any]] = {}
        self.sessions: Dict[str, Any] = {}
        self.scripts_setting = False
        self.budget = ModelBudget(conductor.speed.model_calls_max, getattr(conductor.speed, "model_in_flight", 1))
        self.quarantine = None
        self.scripts_run = 0
        self._away_noted = False

    # ------------------------------------------------------------------------------- set up ----
    def setup(self) -> None:
        """Decide which roles use a model. Never raises; any doubt means rule-based."""
        from axoltek.swarm.ai_config import AI_ROLES
        self.plan = {r: {"use": "rule", "model": "", "reason_key": None, "eval": "untested"} for r in AI_ROLES}
        if self.c.config.ai != "local":
            return
        try:
            providers: Dict[str, Any] = {}
            if self._injected is not None:
                # Test hook only (python -m axoltek.swarm never passes it): providers injected directly.
                from axoltek.swarm.ai_config import read_run_config
                cfg, _ = read_run_config(self.c.eng)
                self.scripts_setting = bool(cfg and cfg.get("scripts"))
                self.scripts_unattended = bool(cfg and cfg.get("scripts_unattended") is True)
                for role, prov in self._injected.items():
                    if role in self.plan and prov is not None:
                        providers[role] = prov
                        self.plan[role] = {"use": "model", "model": str(getattr(prov, "model_id", "")),
                                           "reason_key": None, "eval": "passed"}
            else:
                from axoltek.swarm.ai_config import engagement_policy_id, read_run_config
                from axoltek.swarm.providers import build_role_providers, installed_models, plan_roles
                cfg, why = read_run_config(self.c.eng)
                if cfg is None:
                    self.unavailable_key = why or "swarm.fallback.error"
                    return
                self.scripts_setting = bool(cfg.get("scripts"))
                self.scripts_unattended = cfg.get("scripts_unattended") is True
                if cfg.get("ai") != "local":
                    self.unavailable_key = "swarm.fallback.model_missing"
                    return
                policy_id = engagement_policy_id(self.c.eng)
                url = cfg.get("ollama_url") or ""
                installed = (self._installed_fn or installed_models)(url) if url else None
                self.plan = plan_roles(cfg, policy_id=policy_id, installed=installed, ollama_url=url,
                                       speed=self.c.config.speed)
                providers = build_role_providers("local", cfg, policy_id=policy_id, installed=installed,
                                                 plan=self.plan, timeout_s=self.timeout_s, factory=self._factory)
            if not providers:
                reasons = [p.get("reason_key") for p in self.plan.values() if p.get("reason_key")]
                self.unavailable_key = reasons[0] if reasons else "swarm.fallback.model_missing"
                return
            from axoltek.swarm.modelcall import ModelSession
            from axoltek.swarm.quarantine import Quarantine
            self.sessions = {role: ModelSession(p, role, budget=self.budget, timeout_s=self.timeout_s,
                                                should_stop=self.c.warden.poll_stop)
                             for role, p in providers.items()}
            self.quarantine = Quarantine(self.c.eng, self.c.run_id, on_quarantine=self._on_quarantine)
            self.mode = "local"
        except Exception:
            self.sessions = {}
            self.mode = "off"
            self.unavailable_key = "swarm.fallback.error"

    @property
    def active(self) -> bool:
        return self.mode == "local" and bool(self.sessions)

    def status_fields(self) -> Dict[str, Any]:
        roles = {r: {"use": p.get("use", "rule"), "model": p.get("model", ""), "reason_key": p.get("reason_key")}
                 for r, p in self.plan.items()}
        return {"ai": self.mode, "ai_roles": roles, "scripts": self.scripts_state(),
                "attended": bool(self.c.config.attended)}

    # -------------------------------------------------------------------------------- scripts ----
    def present(self) -> bool:
        try:
            if self._presence_fn is not None:
                return self._presence_fn() is True
            from axoltek.swarm.control import owner_present
            return owner_present(self.c.eng)
        except Exception:
            return False

    def scripts_state(self) -> Dict[str, Any]:
        from axoltek.swarm.ai_config import scripts_state
        if not self.scripts_setting:
            return {"on": False, "reason_key": "swarm.scripts.off_setting"}
        if "scripter" not in self.sessions:
            if self.c.config.speed not in ("normal", "fast"):
                return {"on": False, "reason_key": "swarm.scripts.off_gentle"}
            return {"on": False, "reason_key": "swarm.scripts.no_model"}
        if bool(self.c.config.attended):
            return scripts_state({"scripts": True, "speed": self.c.config.speed}, attended=True,
                                 present=self.present())
        # Wave 5 (contract 3.6, owner decision 4): nobody started this run at the app (watch mode). AI-written
        # scripts only inside a VERIFIED safety box, only when the owner switched it on, only after the release
        # check passed, never on Gentle, and only when this run's script launcher really applies every limit.
        from axoltek.swarm.ai_config import scripts_policy
        pol = scripts_policy(speed=str(self.c.config.speed), attended=False, sandbox_state=self._sandbox_state(),
                             owner_unattended_opt_in=self.scripts_unattended,
                             release_gate_passed=self._release_gate_passed())
        if not pol.get("allowed"):
            return {"on": False, "reason_key": pol.get("reason_key") or "swarm.scripts.not_attended"}
        if not self._loop_fully_sandboxed():
            return {"on": False, "reason_key": "swarm.scripts.sandbox_unverified"}
        return {"on": True, "reason_key": "swarm.scripts.allowed"}

    def _sandbox_state(self) -> str:
        try:
            if self._sandbox_state_fn is not None:
                return str(self._sandbox_state_fn())
            from axoltek.swarm import os_sandbox
            return str(os_sandbox.status(os_sandbox.default_root()).get("state") or "never")
        except Exception:
            return "never"

    def _release_gate_passed(self) -> bool:
        try:
            if self._release_gate_fn is not None:
                return self._release_gate_fn() is True
            from axoltek.swarm.ai_config import gui_state_dir
            from axoltek.swarm.eval import release_gate
            return release_gate(state_dir=gui_state_dir()).get("passed") is True
        except Exception:
            return False

    def _loop_fully_sandboxed(self) -> bool:
        """Every limit of the safety box is applied to this run's script launches (defence in depth)."""
        try:
            from axoltek.swarm.os_sandbox import CHECKS
            runner = getattr(getattr(self.c, "loop", None), "sandbox_runner", None)
            osb = getattr(runner, "os_sandbox", None) or {}
            return all(c in osb and osb[c] is not None and osb[c].available() for c in CHECKS)
        except Exception:
            return False

    def scripts_allowed_now(self) -> bool:
        """Checked again right before every AI-written script (owner decision 4). Fails closed."""
        try:
            return self.active and self.scripts_state().get("on") is True
        except Exception:
            return False

    # ------------------------------------------------------------------------------ quarantine ----
    def _on_quarantine(self, source_id: str, asset: Optional[str], markers: List[str]) -> None:
        from axoltek.swarm.roles import _quarantine
        ctx = self.c.ctx
        ev = _quarantine(ctx, asset or "engagement", "AI-CONTEXT", source_id[:40], markers)
        ctx.counts["quarantined"] += 1
        cites = [source_id] if ctx.bb.has(source_id) else []
        ctx.add(kind="decision", role="warden", status="QUARANTINED", asset=asset, human_action="NONE",
                cites=cites, evidence_ids=[ev] if ev else [],
                msg=message("swarm.msg.injection_quarantined", asset=asset or ""),
                data={"source": str(source_id)[:80], "markers": len(markers), "reason_key": "swarm.fallback.quarantined"})

    def _sources_of(self, it: Any) -> List[str]:
        ctx = self.c.ctx
        return [c for c in (it.cites or []) if c in ctx.fact_text]

    def _screened(self, source_ids: List[str]) -> Tuple[List[str], List[str]]:
        """``(clean, quarantined)`` source ids."""
        ctx = self.c.ctx
        clean, bad = [], []
        for s in source_ids:
            ok, _m = self.quarantine.screen(s, ctx.fact_text.get(s, ""), ctx.fact_asset.get(s))
            (clean if ok else bad).append(s)
        return clean, bad

    # ----------------------------------------------------------------------------------- rank ----
    @staticmethod
    def _line(it: Any) -> str:
        port = it.params.get("port")
        where = it.asset or "the whole engagement"
        line = f"{it.action_id} on {where}" + (f" port {port}" if port is not None else "")
        if it.recommend_only:
            line += " (recommendation for a person only)"
        if it.why:
            line += "; reason: " + english(it.why)
        return line

    def _rank(self, role: str, items: List[Any]) -> Optional[Tuple[List[Any], List[int], str, Optional[str]]]:
        """Shared ranking. Returns ``(ordered eligible items, their slots, producer, record id)`` or None."""
        from axoltek.swarm.lessons import lesson_key
        from axoltek.swarm.modelcall import MAX_CANDIDATES, rank
        from axoltek.swarm.quarantine import MAX_SOURCES
        ctx = self.c.ctx
        sess = self.sessions.get(role)
        if sess is None:
            return None
        eligible: List[int] = []
        srcs_by_idx: Dict[int, List[str]] = {}
        for i, it in enumerate(items[:MAX_CANDIDATES]):
            srcs = self._sources_of(it)
            clean, bad = self._screened(srcs)
            if bad:
                if not it.recommend_only:
                    it.recommend_only = True
                    it.hold_reason = "quarantined"
                continue
            key = lesson_key(it.action_id, it.asset, it.subject)
            capped = self.quarantine.over_cap(clean, key)
            if capped:
                if self.quarantine.newly_capped(capped):
                    ctx.counts["source_capped"] += 1
                    ctx.add(kind="decision", role="warden", status="INFO", asset=ctx.fact_asset.get(capped),
                            cites=[capped] if ctx.bb.has(capped) else [],
                            msg=message("swarm.msg.source_capped", asset=ctx.fact_asset.get(capped) or ""),
                            data={"source": capped, "reason_key": "swarm.refuse.source_cap"})
                continue
            eligible.append(i)
            srcs_by_idx[i] = clean
        if len(eligible) < 2:
            return None
        cands = [(f"c{n + 1:02d}", self._line(items[i])) for n, i in enumerate(eligible)]
        sources: List[Tuple[str, str]] = []
        for i in eligible:
            for s in srcs_by_idx[i]:
                if s not in [x for x, _ in sources] and len(sources) < MAX_SOURCES:
                    sources.append((s, ctx.fact_text.get(s, "")))
        ans = rank(sess, cands, sources)
        if not ans.ok and self.c.warden.halt.is_set():
            return None                    # STOP while the model was thinking: no record, the Conductor halts
        if not ans.ok:
            ctx.counts["ai_fallbacks"] += 1
            ctx.add(kind="decision", role=role, status="INFO", producer="deterministic-fallback",
                    msg=message("swarm.msg.ai_fallback", reason_key=ans.reason_key or "swarm.fallback.error"),
                    data={"role": role, "reason_key": ans.reason_key, "model": clean_text(ans.model, 120),
                          "cited_ok": False})
            return None
        by_cid = {cid: items[i] for (cid, _), i in zip(cands, eligible)}
        ordered = [by_cid[c] for c in ans.order if c in by_cid]
        rec = ctx.add(kind="decision", role=role, status="INFO", producer=ans.producer,
                      cites=[c for c in ans.cites if ctx.bb.has(c)],
                      msg=message("swarm.msg.ai_ranked", count=len(ordered), model=ans.model),
                      # The model's free-text reason for an ORDER is not shown or kept: it is not checked against
                      # the evidence like a Scribe note, so it could claim "already fixed" or "harmless". Only the
                      # fixed message (swarm.msg.ai_ranked) explains a ranking.
                      data={"role": role, "order": [it.action_id for it in ordered], "explanation": None,
                            "cited_ok": None, "model": clean_text(ans.model, 120), "language": "en"})
        ctx.counts["ai_ranked"] += len(ordered)
        for i, it in zip(eligible, [items[i] for i in eligible]):
            self.quarantine.note_proposal(srcs_by_idx[i], lesson_key(it.action_id, it.asset, it.subject))
        for it in ordered:
            it.producer = ans.producer
            it.ranked_by = rec["id"]
        return ordered, eligible, ans.producer, rec["id"]

    def rank_work(self, work: List[Any]) -> List[Any]:
        """Triage: the model re-orders the (at most 10) eligible steps in their own slots."""
        if not self.active or "triage" not in self.sessions or len(work) < 2:
            return work
        try:
            res = self._rank("triage", work)
        except Exception:
            return work
        if res is None:
            return work
        ordered, slots, _p, _r = res
        out = list(work)
        for slot, it in zip(slots, ordered):
            out[slot] = it
        return out

    def rank_scout(self, intents: List[Any]) -> List[Any]:
        """Scout: tie-break inside the rule-based priority bands (adds < 1 point; bands are 10 apart)."""
        if not self.active or "scout" not in self.sessions:
            return intents
        checks = [it for it in intents if not it.recommend_only][:10]
        if len(checks) < 2:
            return intents
        try:
            res = self._rank("scout", checks)
        except Exception:
            return intents
        if res is None:
            return intents
        ordered = res[0]
        n = len(ordered)
        for pos, it in enumerate(ordered):
            it.priority = it.priority + (n - pos) * 0.05
        return intents

    # --------------------------------------------------------------------------------- scribe ----
    def scribe_notes(self) -> None:
        if not self.active or "scribe" not in self.sessions:
            return
        self.budget.new_cycle()            # the notes have their own allowance, not what the last cycle left
        try:
            self._scribe_notes()
        except Exception:
            pass

    def _det_severity(self, rec: Dict[str, Any]) -> str:
        data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
        if data.get("cve"):
            return "critical"
        if data.get("detail") in _SEVERITY_FOR:
            return _SEVERITY_FOR[data["detail"]]
        if rec.get("status") in ("STILL_OPEN", "RECOMMENDED") or data.get("result") == "issue_found":
            return "medium"
        return "informational"

    def _scribe_notes(self) -> None:
        from axoltek.swarm.blackboard import load_records
        from axoltek.swarm.evidence import resolve
        from axoltek.swarm.modelcall import scribe_note
        ctx = self.c.ctx
        sess = self.sessions["scribe"]
        recs, _err = load_records(ctx.eng)
        run = [r for r in recs if r.get("run_id") == ctx.run_id]
        by_id = {r.get("id"): r for r in run}
        picks = [r for r in run if (r.get("kind") == "outcome" and (r.get("status") in ("STILL_OPEN", "VERIFIED_FIXED")
                 or (r.get("data") or {}).get("result") == "issue_found"))
                 or (r.get("kind") == "decision" and r.get("status") == "RECOMMENDED")]
        limit = MAX_NOTES.get(self.c.config.speed, 3)
        for r in picks[:limit]:
            if self.c.warden.poll_stop() or self.c._wall_clock_hit():
                return                     # STOP, or the run's time is up: no more model calls
            sources: List[Tuple[str, str]] = []
            item_line = _fact_line(r.get("msg")) or str(r.get("action_id") or "")
            src_ok = True
            cand: List[Tuple[str, str, Optional[str]]] = [(r["id"], item_line, r.get("asset"))]
            for c in (r.get("cites") or [])[:4]:
                cr = by_id.get(c)
                if cr is not None:
                    cand.append((c, _fact_line(cr.get("msg")), cr.get("asset")))
            for ev in (r.get("evidence_ids") or [])[:2]:
                ent = resolve(ctx.eng, ev)
                if ent is None:
                    continue
                try:
                    with open(ctx.eng / ent["rel_path"], "rb") as fh:
                        raw = fh.read(600)
                    cand.append((ev, clean_text(raw.decode("utf-8", "replace"), limit=400), r.get("asset")))
                except OSError:
                    continue
            for sid, text, asset in cand:
                ok, _m = self.quarantine.screen(sid, text, asset)
                if not ok:
                    if sid == r["id"]:
                        src_ok = False
                    continue
                if text:
                    sources.append((sid, text))
            if not src_ok or not sources:
                continue
            ans = scribe_note(sess, r["id"], item_line, sources, det_severity=self._det_severity(r),
                              proven_fixed=r.get("status") == "VERIFIED_FIXED")
            if not ans.ok and self.c.warden.halt.is_set():
                return
            if ans.ok:
                rec_cites = [r["id"]] + [c for c in ans.cites if c != r["id"] and ctx.bb.has(c)]
                evs = [c for c in ans.cites if c.startswith("ev-")]
                ctx.add(kind="claim", role="scribe", status="INFO", producer=ans.producer, asset=r.get("asset"),
                        cites=rec_cites, evidence_ids=evs, msg=message("swarm.msg.ai_note", asset=r.get("asset") or ""),
                        data={"about": r["id"], "explanation": ans.explanation, "cited_ok": True, "language": "en",
                              "model": clean_text(ans.model, 120), "dropped": int(ans.data.get("dropped") or 0),
                              "severity": ans.data.get("severity"),
                              "severity_raised_by_ai": bool(ans.data.get("severity_raised_by_ai"))})
            else:
                ctx.counts["ai_fallbacks"] += 1
                ctx.add(kind="claim", role="scribe", status="INFO", producer="deterministic-fallback",
                        asset=r.get("asset"), cites=[r["id"]],
                        msg=message("swarm.msg.ai_fallback", reason_key=ans.reason_key or "swarm.fallback.error"),
                        data={"about": r["id"], "explanation": None, "cited_ok": False, "reason_key": ans.reason_key,
                              "model": clean_text(ans.model, 120), "dropped": int(ans.data.get("dropped") or 0)})

    # ------------------------------------------------------------------------------- scripter ----
    def wants_script(self, it: Any) -> bool:
        return (self.active and "scripter" in self.sessions and it.action_id in SCRIPT_ACTIONS and not it.verify
                and self.scripts_run < MAX_SCRIPTS.get(self.c.config.speed, 0) and self.scripts_setting)

    def script_extra_probes(self, asset: Optional[str], port: int) -> List[Tuple[int, str]]:
        """Extra read-only probes a free-form script may use: other open ports of the SAME device, taken by
        code from the scan inventory (never from evidence text or the model), with the probe type the fixed
        rules would use. Ports the fixed rules handle with other checks (SMB, TLS, directory) are left out."""
        from axoltek.swarm.modelcall import MAX_EXTRA_PROBES
        from axoltek.swarm.roles import WEB_PORTS
        try:
            ports = self.c.ctx.ports(str(asset or ""))
        except Exception:
            return []
        out: List[Tuple[int, str]] = []
        for p in ports:
            if not isinstance(p, int) or isinstance(p, bool) or p == port or p in (445, 443, 389, 88):
                continue
            out.append((p, "HTTP-HEAD" if p in WEB_PORTS else "Banner"))
            if len(out) >= MAX_EXTRA_PROBES:
                break
        return out

    def _refuse_script(self, it: Any, reason: str, cites: List[str]) -> None:
        ctx = self.c.ctx
        ctx.counts["scripts_refused"] += 1
        ctx.add(kind="decision", role="scout", status="REFUSED", asset=it.asset, action_id=it.action_id, tier=1,
                human_action="NONE", cites=cites,
                msg=message("swarm.msg.script_refused", asset=it.asset or "", reason_key="swarm.refuse." + reason),
                data={"reason_key": "swarm.refuse." + reason})

    def try_script(self, it: Any, intent_rec: Dict[str, Any]) -> Optional[Any]:
        """Run the step as an AI-written discovery script, or return None to use the fixed probe."""
        from axoltek.guard.broker import BrokerVerdict
        from axoltek.swarm.evidence import register_input, write_evidence
        from axoltek.swarm.modelcall import write_script
        from axoltek.swarm.roles import Halted
        ctx = self.c.ctx
        if not self.wants_script(it):
            return None
        if not self.scripts_allowed_now():
            if not self._away_noted:
                self._away_noted = True
                self._refuse_script(it, "script_not_attended", [intent_rec["id"]])
            return None
        from axoltek.swarm.eval.harness import static_script_check
        sess = self.sessions["scripter"]
        port = int(it.params["port"])
        ptype = SCRIPT_ACTIONS[it.action_id]
        extras = self.script_extra_probes(it.asset, port)
        feedback = ""
        loop = ctx.loop
        self.scripts_run += 1
        for attempt in range(SCRIPT_RETRIES + 1):
            if self.c.warden.poll_stop():
                raise Halted()
            ans = write_script(sess, port=port, probe_type=ptype, feedback=feedback, extra_probes=extras)
            if not ans.ok and self.c.warden.halt.is_set():
                raise Halted()
            if not ans.ok:
                ctx.counts["ai_fallbacks"] += 1
                ctx.add(kind="decision", role="scout", status="INFO", producer="deterministic-fallback",
                        asset=it.asset, cites=[intent_rec["id"]],
                        msg=message("swarm.msg.ai_fallback", reason_key=ans.reason_key or "swarm.fallback.error"),
                        data={"role": "scripter", "reason_key": ans.reason_key})
                break
            script = ans.data["script"]
            srec = ctx.add(kind="intent", role="scout", status="PLANNED", producer=ans.producer, asset=it.asset,
                           action_id=it.action_id, tier=1, risk="R1", cites=[intent_rec["id"]],
                           human_action="NONE",          # written, not yet allowed: the two checks decide next
                           msg=message("swarm.msg.script_written", asset=it.asset or ""),
                           data={"attempt": attempt + 1, "role": "scripter", "model": clean_text(ans.model, 120)})
            write_evidence(ctx.eng, f"swarm/scripts/{srec['id']}.ps1", script.encode("utf-8"), kind="swarm_ai_script")
            if not self.scripts_allowed_now():          # the owner left while the model was writing
                self._refuse_script(it, "script_not_attended", [srec["id"]])
                return None
            # First, independent check (plain Python): only the allowed commands and ONLY the code-listed
            # probes of this device, with literal arguments. The PowerShell AST gate then checks it again.
            static_ok, static_why = static_script_check(script, port=port, probe_type=ptype, extra_probes=extras)
            if not static_ok:
                write_evidence(ctx.eng, f"swarm/scripts/{srec['id']}.ast.json",
                               json.dumps({"verdict": "REJECTED_ALLOWLIST", "reason": clean_text(static_why, 400),
                                           "attempt": attempt + 1, "producer": ans.producer}, indent=2).encode("utf-8"),
                               kind="swarm_ai_script_verdict")
                self._refuse_script(it, "ast_gate", [srec["id"]])
                feedback = static_why
                continue
            hyp ={"id": f"SWARM-SCR-{srec['id']}", "target": it.asset, "port": port, "kind": "script",
                   "script_content": script, "producer": ans.producer}
            res = loop.evaluate_and_log(hyp)
            verdict = getattr(res, "verdict", None)
            write_evidence(ctx.eng, f"swarm/scripts/{srec['id']}.ast.json",
                           json.dumps({"verdict": getattr(verdict, "value", str(verdict)),
                                       "reason": clean_text(getattr(res, "reason", ""), 400),
                                       "attempt": attempt + 1, "producer": ans.producer}, indent=2).encode("utf-8"),
                           kind="swarm_ai_script_verdict")
            if verdict == BrokerVerdict.APPROVED:
                return self._script_result(it, ans.producer, register_input)
            if verdict == BrokerVerdict.REJECTED_POLICY and "AST" in str(getattr(res, "reason", "")):
                self._refuse_script(it, "ast_gate", [srec["id"]])
                feedback = str(getattr(res, "reason", ""))
                continue
            self._refuse_script(it, "script_not_attended" if verdict == BrokerVerdict.NEEDS_HITL else "ast_gate",
                                [srec["id"]])
            return None
        else:
            ctx.add(kind="decision", role="scout", status="INFO", producer="deterministic-fallback", asset=it.asset,
                    cites=[intent_rec["id"]],
                    msg=message("swarm.msg.ai_fallback", reason_key="swarm.scripts.retries_used"),
                    data={"role": "scripter", "reason_key": "swarm.scripts.retries_used"})
        # The fixed template (written by code, never by a model).
        hyp = {"id": f"SWARM-TPL-{intent_rec['id']}", "target": it.asset, "port": port, "kind": "script",
               "producer": "template"}
        res = loop.evaluate_and_log(hyp)
        if getattr(res, "verdict", None) == BrokerVerdict.APPROVED:
            return self._script_result(it, "template", register_input)
        return None

    def _script_result(self, it: Any, producer: str, register_input: Callable[..., Optional[str]]) -> Any:
        from axoltek.swarm.executors import PROBE_TYPES
        from axoltek.swarm.roles import Result, probe_result, run_probe
        ctx = self.c.ctx
        run = getattr(ctx.loop, "last_script_run", None)
        rel = getattr(ctx.loop, "last_script_evidence", None)
        evs = []
        if rel:
            ev = register_input(ctx.eng, rel, kind="swarm_script_output")
            if ev:
                evs.append(ev)
        port = int(it.params["port"])
        data = {"port": port, "via_script": True}
        if producer != "template":
            self.c.ctx.counts["scripts_run"] += 1
        if run is not None and getattr(run, "injection_detected", False):
            return Result("quarantined", evs, data, producer=producer)
        # The step is classified from the probe answer the broker ITSELF served during the script (code-made),
        # with exactly the rules of the fixed probe (cleartext -> issue, refused -> closed, old TLS -> issue,
        # hostile banner -> quarantined). What the script printed never decides the result.
        want = PROBE_TYPES[it.action_id].upper()
        answer = None
        for p in reversed(list(getattr(ctx.loop, "last_script_probes", None) or [])):
            try:
                if (isinstance(p, dict) and int(p.get("port") or 0) == port
                        and str(p.get("probe_type") or "").upper() == want):
                    answer = p
                    break
            except (TypeError, ValueError):
                continue
        if answer is not None:
            res = probe_result(ctx, it, answer)
        else:
            # The script got no probe answer from the broker: the fixed check decides, so the result is the same
            # as with AI off (never "fine" just because a script exited cleanly).
            res = run_probe(ctx, it)
            data["fixed_check"] = True
        res.data = {**res.data, **data}
        res.evidence_ids = evs + list(res.evidence_ids)
        res.producer = producer
        return res

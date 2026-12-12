# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The Conductor: runs one adaptive defence pass over an engagement (``--mode per-run``).

One cycle = Sentinel observes -> roles propose -> Triage ranks -> for each step the Warden decides ->
Tier 1 runs (through the existing guard broker for anything that contacts a device), everything else
is written down as a recommendation -> outcomes and lessons are recorded on the blackboard.

Safety, in code:

* one run per engagement (``swarm/run.lock``); a refused, stopped or broken run never writes into
  another run's status;
* the run refuses to start without a valid ``scope.json``, past the retention date, outside the
  testing window (unless it is offline-only) and with a damaged OR deleted blackboard (the anchor
  outside the engagement folder remembers how long it was);
* every step that contacts a device re-checks the guard's scope rules on a fresh ``scope.json``
  (window, blackouts, retention, host-name exclusions) twice: in the Warden and right before dispatch.
  When the window closes during a run, the rest of the run is offline-only;
* STOP is honoured within 2 s and nothing is dispatched after it; PAUSE holds before the next step;
* limits per speed (cycles, wall clock including pauses, work list size); a circuit breaker after
  3 failures in a row;
* every cycle runs inside :func:`axoltek.trust.sandbox.agent_write_guard` (control files, STOP, PAUSE
  and the Tier-2 policy files cannot be written by swarm code);
* it never runs Tier 2 or Tier 3. With ``--ai off`` (the default) no model is ever called; with
  ``--ai local`` (Wave 2, ``ai_runtime.py``) local models may only re-order code-supplied steps, write cited
  notes and, in an attended run with the owner present, write discovery scripts that the AST gate checks.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from axoltek.swarm import (END_STATES, EXIT_CODES, STATUS_SCHEMA, SUMMARY_SCHEMA, SWARM_DIRNAME, actions)
from axoltek.swarm.blackboard import Blackboard, BlackboardError, blackboard_path, load_records, verify_blackboard
from axoltek.swarm.explain import message, refuse_key, stop_key
from axoltek.swarm.lessons import NO_ANSWER_COOLDOWN, LessonsStore, lesson_key
from axoltek.swarm.roles import (HANDLERS, BudgetHit, Halted, Hardener, Intent, Result, Scout, Scribe, Sentinel,
                                 Triage, Verifier)
from axoltek.swarm.runlock import RunLock
from axoltek.swarm.warden import Warden, inventory_ip_set, never_touch_asset


@dataclass(frozen=True)
class Speed:
    cycles_max: int
    wall_clock_max_s: float
    model_calls_max: int
    work_list: int
    probe_workers: int          # plumbed for later waves; Wave 1 dispatches one step at a time
    model_in_flight: int = 1    # Wave 2: model calls at the same time (calls are made one by one today)


SPEEDS: Dict[str, Speed] = {
    "gentle": Speed(6, 600.0, 20, 5, 2, 1),
    "normal": Speed(6, 900.0, 40, 10, 4, 1),
    "fast": Speed(10, 1800.0, 120, 20, 8, 2),
}
MODES = ("per-run",)
#: Wave 4: only a RunConfig with ``watch=True`` (built by swarm/watch.py) may use these; ``run --mode`` refuses them.
WATCH_MODES = ("watch-light", "watch-sweep", "watch-full", "watch-event")
MAX_RECOMMENDATIONS = 10            # per run; known-exploited (KEV) fixes are always listed
NO_PROGRESS_CYCLES = 2


@dataclass
class RunConfig:
    mode: str = "per-run"
    tier: int = 1
    speed: str = "gentle"
    no_network: bool = False
    ai: str = "off"
    attended: bool = False                      # Wave 2: a person started this run in the GUI
    probe_timeout_s: float = 4.0
    safescan_timeout_s: float = 300.0
    cycles_max: Optional[int] = None            # overrides (tests)
    wall_clock_max_s: Optional[float] = None
    pause_poll_s: float = 0.25
    ticket_key_requested: bool = False          # Wave 3: --ticket-key-stdin was given (a missing key is said once)
    apply_only: bool = False                    # Wave 3: ``apply``: only run what people approved (no new ideas)
    only_plan: Optional[str] = None             # Wave C: ``apply --plan``: only this containment plan's live card
    # Wave 4 (watch mode, swarm/watch.py only): a watch pass. Never attended, never a ticket key (no Tier 2).
    watch: bool = False
    focus_assets: Optional[List[str]] = None    # event pass: only these devices (plus engagement-wide steps)
    watch_triggers: Optional[List[Dict[str, Any]]] = None


def _iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StatusWriter:
    """Atomic, thread-safe ``status.json`` writes (heartbeat thread + Conductor)."""

    def __init__(self, path: Path, doc: Dict[str, Any], clock: Callable[[], float], started: float):
        self.path = path
        self.doc = doc
        self._lock = threading.Lock()
        self._clock = clock
        self._started = started
        self.enabled = True

    def update(self, **kw: Any) -> None:
        with self._lock:
            self.doc.update(kw)
            self._write_locked()

    def beat(self) -> None:
        with self._lock:
            self.doc["heartbeat_at"] = _iso()
            self._write_locked()

    def _write_locked(self) -> None:
        if not self.enabled:
            return
        from axoltek.guard.lock import atomic_write_json
        now = _iso()
        self.doc["updated_at"] = now
        self.doc.setdefault("heartbeat_at", now)
        self.doc["budget"]["wall_clock_s"] = round(max(0.0, self._clock() - self._started), 1)
        for attempt in range(4):
            try:
                atomic_write_json(self.path, self.doc)
                return
            except OSError:
                time.sleep(0.05 * (attempt + 1))

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self.doc))


class SwarmContext:
    """Shared state for one run (roles read it, the Conductor writes it)."""

    def __init__(self, conductor: "Conductor"):
        c = conductor
        self.eng: Path = c.eng
        self.run_id: str = c.run_id
        self.cycle = 0
        self.bb: Blackboard = c.bb
        self.lessons: LessonsStore = c.lessons
        self.executors = c.executors
        self.loop = c.loop
        self.broker = c.broker
        self.no_network = c.config.no_network
        self.halt: threading.Event = c.warden.halt
        self.kev_catalog = c.kev_catalog
        self.cache_dir = c.cache_dir
        self.probe_timeout_s = c.config.probe_timeout_s
        self.safescan_timeout_s = c.config.safescan_timeout_s
        self.inventory: List[Dict[str, Any]] = []
        self.hosts: Dict[str, Dict[str, Any]] = {}
        self.inv_ev: Optional[str] = None
        self.facts: Dict[str, str] = {}            # fact_key -> record id (this run)
        self.fact_data: Dict[str, Dict[str, Any]] = {}
        self.issues: List[Dict[str, Any]] = []
        self.plans: List[Dict[str, Any]] = []
        self.kev_verifications: List[Dict[str, Any]] = []
        self.cooldown_noted: set = set()
        self.counts = {"facts": 0, "auto_done": 0, "recommended": 0, "verified_fixed": 0, "still_open": 0,
                       "refused": 0, "quarantined": 0, "ai_ranked": 0, "ai_fallbacks": 0, "source_capped": 0,
                       "scripts_run": 0, "scripts_refused": 0, "queued": 0, "approved_done": 0, "policy_done": 0,
                       "expired": 0, "ticket_refused": 0}
        if c.config.watch:
            self.counts.update(routes_open=0, routes_closed=0, triggers=0)    # Wave 4 (watch passes only)
        self.focus: Optional[List[str]] = list(c.config.focus_assets or []) if c.config.watch else None
        self.fact_text: Dict[str, str] = {}        # fact record id -> plain line (Wave 2 model context)
        self.fact_asset: Dict[str, Optional[str]] = {}
        self.previous_records: List[Dict[str, Any]] = []
        self._nt_cache: Dict[str, bool] = {}
        self._conductor = c

    # -- helpers used by the roles --------------------------------------------------------------
    def add(self, **kw: Any) -> Dict[str, Any]:
        kw.setdefault("cycle", self.cycle)
        return self.bb.append(run_id=self.run_id, **kw)

    def add_fact(self, fact_key: str, *, asset: Optional[str], evidence_ids: List[str], msg: Dict[str, Any],
                 why: Optional[Dict[str, Any]] = None, data: Optional[Dict[str, Any]] = None) -> int:
        if fact_key in self.facts:
            return 0
        d = dict(data or {})
        d["fact_key"] = fact_key
        rec = self.add(kind="fact", role="sentinel", status="OBSERVED", asset=asset,
                       evidence_ids=evidence_ids, msg=msg, why=why, data=d)
        self.facts[fact_key] = rec["id"]
        self.fact_data[fact_key] = d
        from axoltek.swarm.ai_runtime import _fact_line
        self.fact_text[rec["id"]] = _fact_line(msg)
        self.fact_asset[rec["id"]] = asset
        self.counts["facts"] += 1
        return 1

    def fact_ids_for(self, ip: str) -> List[str]:
        return [rid for k, rid in self.facts.items() if k.startswith(f"svc|{ip}|")][:10]

    def in_scope(self, ip: str) -> bool:
        try:
            return bool(self.broker.is_ip_in_scope(ip))
        except Exception:
            return False

    def excluded(self, ip: str) -> bool:
        import ipaddress
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return True
        for ex in (self.broker.scope_cache.get("outOfScope") or []):
            try:
                if ("/" in str(ex) and addr in ipaddress.IPv4Network(str(ex), strict=False)) or addr == ipaddress.IPv4Address(str(ex)):
                    return True
            except ValueError:
                continue
        # Excluded by host NAME / *.wildcard: never offered as a scope suggestion either.
        from axoltek.swarm.scope_gate import load_scope, name_excluded, split_exclusions
        _nets, names, wild, _bad = split_exclusions(load_scope(self.eng))
        return name_excluded(self.hostname(ip), names, wild)

    def hostname(self, ip: Optional[str]) -> Optional[str]:
        h = (self.hosts.get(ip) or {}) if ip else {}
        name = h.get("hostname") or h.get("name")
        return str(name) if isinstance(name, str) and name.strip() else None

    def never_touch(self, ip: Optional[str]) -> bool:
        """Never-touch from the device's inventory record. Only answers computed FROM an inventory record are
        cached: before the inventory is loaded (or for a device missing from it) the record is read from
        ``assets/inventory.json`` directly, so an early check can never classify a domain controller as
        touchable for the rest of the run."""
        if not ip:
            return False
        if ip in self._nt_cache:
            return self._nt_cache[ip]
        host = self.hosts.get(ip)
        if host is not None:
            self._nt_cache[ip] = never_touch_asset(host)
            return self._nt_cache[ip]
        from axoltek.swarm.hitl_queue import asset_never_touch
        return asset_never_touch(self.eng, ip)

    def ports(self, ip: str) -> List[int]:
        for h in self.inventory:
            if h["ip"] == ip:
                return list(h["ports"])
        return []

    def note_cooldown(self, it: Intent, key: str) -> None:
        if key in self.cooldown_noted:
            return
        self.cooldown_noted.add(key)
        self.add(kind="lesson", role="triage", status="INFO", asset=it.asset, action_id=it.action_id,
                 msg=message("swarm.msg.lesson_cooldown", asset=it.asset or "",
                             action_key=actions.label_key(it.action_id)),
                 data={"lesson_key": key})


class Conductor:
    def __init__(
        self,
        engagement_dir: Union[str, Path],
        config: Optional[RunConfig] = None,
        *,
        executors: Any = None,
        kev_catalog: Any = None,
        cache_dir: Optional[Union[str, Path]] = None,
        broker: Any = None,
        ownership_check: Optional[Callable[[str], bool]] = None,
        clock: Callable[[], float] = time.monotonic,
        anchor: bool = True,
        lock_alive: Optional[Callable[[Any], bool]] = None,
        heartbeat_s: float = 2.0,
        now_fn: Optional[Callable[[], _dt.datetime]] = None,
        today_fn: Optional[Callable[[], _dt.date]] = None,
        resolver: Optional[Callable[[str], List[str]]] = None,
        role_providers: Optional[Dict[str, Any]] = None,
        installed_fn: Optional[Callable[[str], Optional[List[str]]]] = None,
        provider_factory: Optional[Callable[..., Any]] = None,
        presence_fn: Optional[Callable[[], bool]] = None,
        model_timeout_s: float = 60.0,
        loop_kwargs: Optional[Dict[str, Any]] = None,
        ticket_key: Optional[Dict[str, Any]] = None,
    ):
        from axoltek.swarm.executors import Executors
        # Wave 2 hooks. ``role_providers`` / ``loop_kwargs`` are for tests only (python -m axoltek.swarm never
        # passes them): production providers are built from <eng>/swarm/ai-config.json by providers.py.
        self._ai_kw = dict(role_providers=role_providers, installed_fn=installed_fn,
                           provider_factory=provider_factory, presence_fn=presence_fn,
                           model_timeout_s=model_timeout_s)
        self._loop_kwargs = dict(loop_kwargs or {})
        self.ai = None
        #: Wave 3: the GUI session's PUBLIC ticket key, read from stdin at launch ({"key_id", "public_key",
        #: "public_b64"}); execution of approved items trusts only this key. None = nothing approved can run.
        self.ticket_key = ticket_key if isinstance(ticket_key, dict) and ticket_key.get("key_id") else None
        self.policy = None                      # Wave 3: loaded signed Tier-2 policy (trust.t2policy), or None
        self.now_fn = now_fn
        self.eng = Path(engagement_dir)
        self.config = config or RunConfig()
        if self.config.watch:
            # Watch passes run with nobody at the keyboard: never attended (no AI-written scripts, no signed
            # Tier-2 policy use) and never a ticket key (nothing approved is executed by a watch pass).
            self.config.attended = False
            self.config.ticket_key_requested = False
            self.config.apply_only = False
            self.ticket_key = None
        self.executors = executors or Executors()
        self.kev_catalog = kev_catalog
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.broker = broker
        self._ownership_check = ownership_check
        self.clock = clock
        self.anchor = anchor
        self._lock_alive = lock_alive
        self._heartbeat_s = heartbeat_s
        self.run_id = secrets.token_hex(16)
        self.stop_reason: Optional[str] = None
        self.exit_code: Optional[int] = None
        self.loop = None
        self.bb: Optional[Blackboard] = None
        self.lessons: Optional[LessonsStore] = None
        self.warden: Optional[Warden] = None
        self.status: Optional[StatusWriter] = None
        self.ctx: Optional[SwarmContext] = None
        self.recommendations = 0
        self.dispatched_after_stop = 0
        self.dropped_recommendations = 0
        self.refuse_reason: Optional[str] = None
        self._started = clock()
        self._started_wall = time.time()
        from axoltek.swarm.scope_gate import ScopeGate
        self.scope_gate = ScopeGate(self.eng, now_fn=now_fn, today_fn=today_fn, resolver=resolver)

    # -- limits ---------------------------------------------------------------------------------
    @property
    def speed(self) -> Speed:
        return SPEEDS.get(self.config.speed, SPEEDS["gentle"])

    @property
    def cycles_max(self) -> int:
        return int(self.config.cycles_max or self.speed.cycles_max)

    @property
    def wall_clock_max_s(self) -> float:
        return float(self.config.wall_clock_max_s or self.speed.wall_clock_max_s)

    def _wall_clock_hit(self) -> bool:
        return self.clock() - self._started >= self.wall_clock_max_s

    # -- status -----------------------------------------------------------------------------------
    def _file_name(self, name: str) -> str:
        """A watch pass keeps its own ``watch-status.json`` / ``watch-summary.json``: the person's last run (status,
        summary, the Defence console and the report) is never replaced by a 15-minute watch pass."""
        return ("watch-" + name) if self.config.watch else name

    def _status_doc(self, state: str) -> Dict[str, Any]:
        now = _iso()
        return {
            "schema": STATUS_SCHEMA, "run_id": self.run_id, "pid": os.getpid(), "state": state,
            "mode": self.config.mode, "speed": self.config.speed if self.config.speed in SPEEDS else "gentle",
            "ai": "off", "cycle": 0, "cycles_max": self.cycles_max, "started_at": now, "updated_at": now,
            "heartbeat_at": now, "stop_reason": None, "refuse_key": None,
            "ai_roles": {r: {"use": "rule", "model": "", "reason_key": None}
                         for r in ("triage", "scout", "scribe", "scripter")},
            "scripts": {"on": False, "reason_key": "swarm.scripts.off_setting"},
            "attended": bool(self.config.attended),
            "counts": {"facts": 0, "auto_done": 0, "recommended": 0, "verified_fixed": 0, "still_open": 0,
                       "refused": 0, "quarantined": 0, "ai_ranked": 0, "ai_fallbacks": 0, "source_capped": 0,
                       "scripts_run": 0, "scripts_refused": 0, "queued": 0, "approved_done": 0, "policy_done": 0,
                       "expired": 0, "ticket_refused": 0,
                       **({"routes_open": 0, "routes_closed": 0, "triggers": 0} if self.config.watch else {})},
            # Wave 3 (contract 2.5): the "Needs your OK" queue, the signed Tier-2 policy and the session key id.
            "queue": {"pending_cards": 0, "waiting_second": 0, "cap": 10},
            "policy": {"state": "none", "sha256": None, "expires_at": None},
            "ticket_key": {"key_id": (self.ticket_key or {}).get("key_id")},
            # model_calls_used is the RUN total; the limit is per cycle (model_calls_max == model_calls_max_per_cycle,
            # kept for older readers) and model_calls_this_cycle counts against it.
            "budget": {"model_calls_used": 0, "model_calls_max": self.speed.model_calls_max,
                       "model_calls_max_per_cycle": self.speed.model_calls_max, "model_calls_this_cycle": 0,
                       "wall_clock_s": 0, "wall_clock_max_s": self.wall_clock_max_s,
                       "prompt_tokens": 0, "eval_tokens": 0},
        }

    def _budget_fields(self) -> None:
        if self.ai is None or self.status is None:
            return
        b = self.ai.budget
        bud = self.status.doc.setdefault("budget", {})
        bud.update(model_calls_used=b.calls_used, model_calls_this_cycle=b.cycle_calls,
                   prompt_tokens=b.prompt_tokens, eval_tokens=b.eval_tokens)

    def _finish(self, reason: str, write_files: bool = True) -> int:
        self.stop_reason = reason
        self.exit_code = EXIT_CODES.get(reason, 1)
        if not write_files or self.status is None:
            return self.exit_code
        if self.ctx is not None:
            self.status.doc["counts"] = dict(self.ctx.counts)
        self._queue_fields()
        self._budget_fields()
        rk = refuse_key(self.refuse_reason) if self.refuse_reason else None
        self.status.update(state=END_STATES.get(reason, "error"), stop_reason=reason, refuse_key=rk)
        chain = verify_blackboard(self.eng)
        summary = self.status.snapshot()
        summary.update(schema=SUMMARY_SCHEMA, finished_at=_iso(), exit_code=self.exit_code,
                       chain={"ok": bool(chain.get("ok")), "entries": int(chain.get("entries") or 0),
                              "head": chain.get("head"), "reason": str(chain.get("reason"))})
        dec = self._decisions_check()
        summary["decisions_chain"] = {"ok": bool(dec.get("ok")), "entries": int(dec.get("entries") or 0),
                                      "reason": str(dec.get("reason")), "anchored": bool(dec.get("anchored"))}
        from axoltek.guard.lock import atomic_write_json
        for attempt in range(4):
            try:
                atomic_write_json(self.eng / SWARM_DIRNAME / self._file_name("summary.json"), summary)
                break
            except OSError:
                time.sleep(0.05 * (attempt + 1))
        return self.exit_code

    def _queue_fields(self) -> None:
        if self.status is None:
            return
        try:
            from axoltek.swarm import hitl_queue
            self.status.doc["queue"] = hitl_queue.counts(self.eng)
        except Exception:
            pass

    def _load_policy(self) -> None:
        """Wave 3: load the signed Tier-2 policy (fail closed). Writes a record only when a policy file exists."""
        try:
            from axoltek.trust.t2policy import load_policy
            pol, reason = load_policy(self.eng)
        except Exception:
            pol, reason = None, "swarm.policy.refused.unreadable"
        self.policy = pol
        if reason == "swarm.policy.state.none":
            return
        state = "valid" if pol is not None else ("expired" if reason.endswith(".expired") else "invalid")
        self.status.update(policy={"state": state, "sha256": getattr(pol, "sha256", None),
                                   "expires_at": getattr(pol, "expires_at", None)})
        if pol is not None:
            self.ctx.add(kind="run", role="conductor", status="INFO", cycle=0,
                         msg=message("swarm.msg.policy_loaded", expires=str(pol.expires_at)),
                         data={"policy_sha": pol.sha256})
        else:
            self.ctx.add(kind="run", role="conductor", status="INFO", cycle=0,
                         msg=message("swarm.msg.policy_refused", reason_key=reason), data={"reason_key": reason})

    def _consume(self) -> None:
        """Wave 3: run what people approved (swarm/consumer.py). STOP propagates; any other problem leaves
        the queue as it is (nothing runs)."""
        from axoltek.swarm import consumer
        try:
            consumer.consume(self)
        except (Halted, BudgetHit, BlackboardError):
            raise
        except Exception:
            pass
        self.status.update(counts=dict(self.ctx.counts))
        self._queue_fields()

    # -- run ----------------------------------------------------------------------------------------
    def run(self) -> int:
        if not self.eng.is_dir():
            self.stop_reason, self.exit_code = "refused", 2
            return 2                    # nowhere to write status.json / summary.json
        lock = RunLock(self.eng / SWARM_DIRNAME / "run.lock", self.run_id, alive=self._lock_alive)
        try:
            got = lock.acquire()
        except OSError:
            got = False
        if not got:
            return self._finish("lock_held", write_files=False)
        try:
            self.status = StatusWriter(self.eng / SWARM_DIRNAME / self._file_name("status.json"),
                                       self._status_doc("working"),
                                       self.clock, self._started)
            self.status.update()
            return self._run_locked()
        except Exception:
            return self._finish("error")
        finally:
            if self.warden is not None:
                self.warden.shutdown()
            try:
                if self.broker is not None:
                    self.broker.stop_server()
            except Exception:
                pass
            if self.lessons is not None:
                self.lessons.save()
            try:
                lock.release()
            except Exception:
                pass

    def _refusal(self) -> Optional[str]:
        """Pre-flight checks. Returns a stop reason, or None when the run may start. Every refusal
        still writes status.json / summary.json (the run holds the lock here)."""
        if self.config.mode not in MODES and not (self.config.watch and self.config.mode in WATCH_MODES):
            self.refuse_reason = "needs_person"
            return "refused"
        if self.config.watch and (self.config.mode not in WATCH_MODES or self.config.attended
                                  or self.ticket_key is not None):
            self.refuse_reason = "needs_person"
            return "refused"
        if self.config.ai not in ("off", "local"):
            self.refuse_reason = "needs_person"
            return "refused"
        try:
            from axoltek.swarm.providers import build_role_providers
            build_role_providers(self.config.ai)     # validates the setting; real providers come later
        except Exception:
            self.refuse_reason = "needs_person"
            return "refused"
        if not (self.eng / "scope.json").is_file():
            self.refuse_reason = "out_of_scope"
            return "refused"
        # The guard's engagement-wide rules. Past the retention date nothing runs at all; outside the
        # testing window only an offline (--no-network) run may go ahead.
        why = self.scope_gate.run_issue()
        if why == "retention_ended" or (why and not self.config.no_network):
            self.refuse_reason = why
            return "refused"
        try:
            from axoltek.trust.sandbox import verify_control_boundary
            ok, _violations = verify_control_boundary(self.eng)
        except Exception:
            ok = False
        if not ok:
            self.refuse_reason = "needs_person"
            return "refused"
        # Always verified, also when the files are missing: a deleted or emptied blackboard / AI decision
        # log whose position is anchored outside the engagement folder is damage, not a fresh start.
        if not self._chains_intact():
            self.refuse_reason = "chain_broken"
            return "chain_broken"
        return None

    def _chains_intact(self) -> bool:
        """Both hash chains of the engagement: the swarm blackboard AND ``ai-decisions.jsonl`` (the
        decision log the guard / AgentLoop writes). Checked before the run starts and again at the start
        of every cycle; any doubt counts as broken (fail closed)."""
        for res in (verify_blackboard(self.eng), self._decisions_check()):
            if res.get("ok"):
                continue
            fresh = res.get("reason") in ("missing", "empty") and not res.get("anchored")
            if not fresh:
                return False
        # Wave 5 (contract 3.5): the queue, decision and execution chains must still end where this computer
        # last recorded them (an edited newest line, truncation or deletion = changed = halt).
        try:
            from axoltek.swarm import head_anchor
            if not head_anchor.check_all(self.eng).get("all_intact"):
                return False
        except Exception:
            return False
        return True

    def _decisions_check(self) -> Dict[str, Any]:
        try:
            from axoltek.agent.audit_chain import verify_chain_anchored
            return verify_chain_anchored(self.eng / "ai-decisions.jsonl")
        except Exception:
            return {"ok": False, "reason": "parse_error", "anchored": False}

    def _run_locked(self) -> int:
        refusal = self._refusal()
        if refusal:
            return self._finish(refusal)
        from axoltek.agent.loop import AgentLoop
        from axoltek.guard.broker import GuardBroker
        from axoltek.swarm.providers import NoModelRouter
        from axoltek.trust.sandbox import agent_write_guard

        if self.broker is None:
            from axoltek.swarm.os_sandbox import DEFAULT_BROKER_PORT
            bp = getattr(self.executors, "broker_port", None)
            # The stable broker port (named by the safety box firewall rule); a free port when it is taken.
            self.broker = GuardBroker(self.eng, port=int(bp) if bp is not None else DEFAULT_BROKER_PORT,
                                      port_fallback=True)
        if self.ticket_key is not None and hasattr(self.broker, "ticket_verifier"):
            from axoltek.swarm.consumer import make_ticket_verifier
            self.broker.ticket_verifier = make_ticket_verifier(self)
        self.bb = Blackboard(self.eng, anchor=self.anchor)
        self.lessons = LessonsStore(self.eng)
        from axoltek.swarm import consumer as _consumer
        loop_kw = dict(self._loop_kwargs)
        # Defence in depth (Wave 3): the loop itself uses a signed Tier-2 policy only while the run is
        # attended and the owner is present (the same rule consumer.policy_auto checks first).
        loop_kw.setdefault("tier2_check", lambda: _consumer.present(self))
        loop_kw.setdefault("os_sandbox", self._os_sandbox_backends())
        self.loop = AgentLoop(self.eng, self.broker, NoModelRouter(), policy=None,
                              attended_check=self._scripts_allowed_now, **loop_kw)
        self.warden = Warden(self.eng, self.broker, no_network=self.config.no_network,
                             is_quarantined=self.loop.is_quarantined, ownership_check=self._ownership_check,
                             heartbeat=self.status.beat, heartbeat_s=self._heartbeat_s,
                             scope_gate=self.scope_gate, run_id=self.run_id, run_started_at=self._started_wall)
        self.ctx = SwarmContext(self)
        from axoltek.swarm.ai_runtime import AiRuntime
        self.ai = AiRuntime(self, **self._ai_kw)
        self.ai.setup()
        self.status.update(**self.ai.status_fields())
        prev, _err = load_records(self.eng)
        self.ctx.previous_records = [r for r in prev if r.get("run_id") != self.run_id]
        self.warden.start()
        with agent_write_guard(self.eng, actor="swarm"):
            try:
                reason = self._cycles()
            except Halted:
                reason = "stop_file"
            except BudgetHit:
                reason = "budget"
            except BlackboardError:
                return self._finish("error")
            if reason == "chain_broken":
                return self._finish(reason)
            if reason == "stop_file":
                self._safe_add(kind="run", role="warden", status="INFO", msg=message("swarm.msg.stopped"))
            elif reason == "no_progress":
                self._safe_add(kind="run", role="conductor", status="INFO", msg=message("swarm.msg.no_progress"))
            if self.dropped_recommendations:
                self._safe_add(kind="run", role="triage", status="INFO",
                               msg=message("swarm.msg.more_recommendations", count=self.dropped_recommendations),
                               data={"not_listed": self.dropped_recommendations})
            if reason not in ("stop_file", "circuit_breaker", "error", "chain_broken"):
                try:
                    self._consume()             # Wave 3: approvals that arrived during the last cycle
                except Halted:
                    reason = "stop_file"
                    self._safe_add(kind="run", role="warden", status="INFO", msg=message("swarm.msg.stopped"))
                except (BudgetHit, BlackboardError):
                    pass
            if reason not in ("stop_file", "circuit_breaker", "error"):
                # Out of time or budget: the closing summary is still written, but no AI notes (each could be a
                # slow model call after the limit was reached).
                self._scribe(ai_notes=reason not in ("wall_clock", "budget"))
            self._safe_add(kind="run", role="conductor", status="INFO", cycle=0,
                           msg=message("swarm.msg.run_finished", cycles=self.ctx.cycle, reason_key=stop_key(reason)),
                           data={"stop_reason": reason, "dispatched": len(self.executors.calls)})
        return self._finish(reason)

    # -- Wave 4: routes, coverage, Watcher summary, watch-pass records ----------------------------------
    def _after_cycle(self) -> None:
        """Likely attacker routes (predictions), the coverage grid and the Watcher summary are rebuilt from local
        files after every cycle. Files only, except in a watch pass (a few blackboard lines). Never changes what
        runs; a problem here never ends the run."""
        ctx = self.ctx
        try:
            from axoltek.swarm import coverage, pathfinder, watcher
            from axoltek.swarm.stateio import read_json
            prev = read_json(self.eng / SWARM_DIRNAME / "routes.json") if self.config.watch else None
            res = pathfinder.predict(self.eng, run_id=self.run_id, now=self.now_fn() if self.now_fn else None)
            doc = res.get("doc") if res.get("ok") else None
            coverage.build(self.eng, run_id=self.run_id, routes_doc=doc)
            watcher.write_summary(ctx)
        except Exception:
            return
        if self.config.watch and isinstance(doc, dict):
            try:
                self._route_records(prev, doc)
            except BlackboardError:
                raise
            except Exception:
                pass

    def _route_records(self, prev: Optional[Dict[str, Any]], doc: Dict[str, Any]) -> None:
        ctx = self.ctx
        totals = doc.get("totals") or {}
        ctx.counts["routes_open"] = int(totals.get("open") or 0)
        ctx.counts["routes_closed"] = int(totals.get("closed") or 0)
        for r in (doc.get("routes") or [])[:5]:
            key = f"route|{r['route_id']}|{r['state']}"
            if key in ctx.facts:
                continue
            steps = r.get("steps") or []
            rec = ctx.add(kind="fact", role="pathfinder", status="OBSERVED",
                          asset=steps[0].get("asset") if steps else None, msg=r["title"],
                          data={"fact_key": key, "route_id": r["route_id"], "template_id": r["template_id"],
                                "state": r["state"], "score": r["score"], "is_hypothesis": True})
            ctx.facts[key] = rec["id"]
        before = {}
        if isinstance(prev, dict) and prev.get("run_id") != self.run_id:
            before = {p.get("route_id"): p.get("state") for p in prev.get("routes") or [] if isinstance(p, dict)}
        for r in doc.get("routes") or []:
            key = f"route_closed|{r['route_id']}"
            if r["state"] == "closed" and before.get(r["route_id"]) in ("open", "being_closed") and key not in ctx.facts:
                rec = ctx.add(kind="run", role="pathfinder", status="INFO",
                              msg=message("swarm.msg.route_closed", route=r["route_id"]),
                              data={"route_id": r["route_id"]})
                ctx.facts[key] = rec["id"]
        p_open = (doc.get("previous") or {}).get("open")
        now_open = int(totals.get("open") or 0)
        if isinstance(p_open, int) and not isinstance(p_open, bool) and now_open < p_open \
                and "routes_fewer" not in ctx.facts:
            rec = ctx.add(kind="run", role="pathfinder", status="INFO",
                          msg=message("swarm.msg.routes_fewer", before=p_open, now=now_open),
                          data={"before": p_open, "now": now_open})
            ctx.facts["routes_fewer"] = rec["id"]

    def _watch_records(self) -> None:
        """The pass line and one fact per trigger (``msg.key = swarm.trigger.<kind>``, ``data.trigger``)."""
        from axoltek.swarm.explain import TRIGGER_KINDS, validate_message
        ctx = self.ctx
        kind = self.config.mode.split("-", 1)[1]
        trig = [t for t in (self.config.watch_triggers or []) if isinstance(t, dict)][:50]
        if kind == "event":
            first = next((t for t in trig if t.get("kind") in TRIGGER_KINDS and t.get("kind") != "decision"), None)
            msg = message("swarm.watch.pass_event",
                          kind_key="swarm.trigger.label." + (first["kind"] if first else "alert"))
        else:
            msg = message("swarm.watch.pass_" + kind)
        ctx.add(kind="run", role="conductor", status="INFO", cycle=0, msg=msg,
                data={"watch": kind, "focus": list(ctx.focus or [])[:10]})
        for t in trig:
            k, m = t.get("kind"), t.get("msg")
            if k not in TRIGGER_KINDS or validate_message(m) is not None or m.get("key") != "swarm.trigger." + k:
                continue
            assets = [a for a in (t.get("assets") or []) if isinstance(a, str)]
            ctx.add(kind="fact", role="watcher", status="OBSERVED", cycle=0, asset=assets[0] if assets else None,
                    msg=m, data={"trigger": k})
            ctx.counts["triggers"] += 1
        self._wave5_watch(kind, trig)

    def _wave5_watch(self, kind: str, trig: List[Dict[str, Any]]) -> None:
        """Wave 5 (docs/dev/SWARM-WAVE5-CONTRACT.md 3.4), watch passes only: draft a containment package per
        device named by an ``alert`` / ``decoy_trip`` trigger. Only signals that name the SAME device count toward
        the two independent signals a card needs; ``agent_tempo`` / ``llm_spend`` triggers name no device, so they
        are kept in the package as context and never counted. An open draft for the same device is updated, not
        duplicated. A package is a plan a person carries out. Packages / decoy proposals whose card was rejected,
        skipped or expired are closed first. Full passes also look after decoys (sweep + up to 3 proposals).
        Never stops the pass."""
        ctx = self.ctx
        try:
            from axoltek.swarm import decoy_keeper, responder
            responder.sync_cards(self.eng)
            responder.expire_drafts(self.eng)
            decoy_keeper.sync_cards(self.eng)
        except Exception:
            pass
        try:
            from axoltek.swarm import responder
            per_asset: Dict[str, List[Dict[str, Any]]] = {}
            extra: List[Dict[str, Any]] = []
            at = None
            for t in trig:
                k = t.get("kind")
                if k not in responder.TRIGGERS:
                    continue
                at = at or t.get("at")
                src = {"alert": "alert", "decoy_trip": "decoy", "agent_tempo": "tempo", "llm_spend": "llm_spend"}[k]
                assets = [a for a in (t.get("assets") or []) if isinstance(a, str)]
                if not assets:
                    extra.append({"source": src, "evidence_id": None})
                for a in assets[:3]:
                    per_asset.setdefault(a, []).append({"source": src, "evidence_id": None, "kind": k})
            for asset in sorted(per_asset)[:3]:
                sig = per_asset[asset]
                tk = sig[0]["kind"]
                signals = [{"source": s["source"], "evidence_id": None} for s in sig]
                res = responder.draft(self.eng, trigger={"kind": tk, "at": at, "assets": [asset],
                                                         "signals": signals, "context": extra},
                                      run_id=self.run_id)
                if not res.get("ok"):
                    continue
                if res.get("refuse_key") == "swarm.respond.never_isolate":
                    msg = message("swarm.respond.never_isolate")
                elif res.get("card_id"):
                    msg = message("swarm.respond.drafted", asset=asset, signals=int(res.get("signals") or 0))
                else:
                    msg = message("swarm.respond.one_signal")
                ctx.add(kind="fact", role="conductor", status="OBSERVED", cycle=0, asset=asset, msg=msg,
                        data={"response_id": res.get("response_id"), "card_id": res.get("card_id")})
        except Exception:
            pass
        if kind != "full":
            return
        try:
            from axoltek.swarm import decoy_keeper
            sw = decoy_keeper.sweep(self.eng)
            if sw.get("ok") and int(sw.get("expired") or 0):
                ctx.add(kind="fact", role="conductor", status="OBSERVED", cycle=0, msg=message("swarm.decoy.expired"),
                        data={"expired": int(sw.get("expired") or 0)})
            pr = decoy_keeper.propose(self.eng, run_id=self.run_id)
            for p in pr.get("items") or []:
                ctx.add(kind="fact", role="conductor", status="OBSERVED", cycle=0, asset=p.get("asset"),
                        msg=message("swarm.decoy.proposed", type=str(p.get("type")),
                                    asset=str(p.get("asset") or "")),
                        data={"proposal_id": p.get("proposal_id"), "card_id": p.get("card_id")})
        except Exception:
            pass

    def _os_sandbox_backends(self) -> Optional[Dict[str, Any]]:
        """The OS sandbox backends for AI-written scripts (contract 3.7): injected through ``executors.os_sandbox``
        or the backends whose check passed on this computer (never raises; None = none)."""
        given = getattr(self.executors, "os_sandbox", None)
        if given is not None:
            return dict(given) or None
        try:
            from axoltek.swarm import os_sandbox
            return os_sandbox.passed_backends(os_sandbox.default_root())
        except Exception:
            return None

    def _scripts_allowed_now(self) -> bool:
        """AgentLoop's attended check (owner decision 4): only through the AI runtime; fails closed."""
        try:
            return self.ai is not None and self.ai.scripts_allowed_now()
        except Exception:
            return False

    def _safe_add(self, **kw: Any) -> None:
        try:
            self.ctx.add(**kw)
        except Exception:
            pass

    # -- pause / stop -------------------------------------------------------------------------------
    def _hold_if_paused(self) -> None:
        w = self.warden
        if w.poll_stop():
            raise Halted()
        if not w.paused():
            return
        self.ctx.add(kind="run", role="warden", status="INFO", msg=message("swarm.msg.paused"))
        self.status.update(state="paused")
        while w.paused():
            if w.poll_stop():
                raise Halted()
            if self._wall_clock_hit():
                self.status.update(state="working")
                raise _WallClock()
            w.halt.wait(self.config.pause_poll_s)
        self.ctx.add(kind="run", role="warden", status="INFO", msg=message("swarm.msg.resumed"))
        self.status.update(state="working")

    # -- cycles ---------------------------------------------------------------------------------------
    def _cycles(self) -> str:
        ctx = self.ctx
        rdata: Dict[str, Any] = {"mode": self.config.mode, "tier": 1, "no_network": self.config.no_network,
                                 "ai": self.ai.mode if self.ai is not None else "off"}
        if self.ticket_key is not None:
            # Contract 2.4: the public half of the GUI session key, chained (audit view of old tickets).
            rdata["ticket_key"] = {"key_id": self.ticket_key["key_id"], "public_b64": self.ticket_key.get("public_b64")}
        if self.config.apply_only:
            rdata["apply_only"] = True
        ctx.add(kind="run", role="conductor", status="INFO", cycle=0,
                msg=message("swarm.msg.run_started", speed_key="swarm.speed." + (
                    self.config.speed if self.config.speed in SPEEDS else "gentle")),
                data=rdata)
        if self.config.ticket_key_requested and self.ticket_key is None:
            ctx.add(kind="run", role="conductor", status="INFO", cycle=0, msg=message("swarm.msg.no_ticket_key"))
        self._load_policy()
        if self.config.ai == "local" and self.ai is not None and not self.ai.active:
            # Asked for AI but no model may be used: the run carries on rule-based and says why.
            ctx.add(kind="run", role="conductor", status="INFO", cycle=0,
                    msg=message("swarm.msg.ai_unavailable",
                                reason_key=self.ai.unavailable_key or "swarm.fallback.model_missing"),
                    data={"reason_key": self.ai.unavailable_key or "swarm.fallback.model_missing"})
        if self.config.watch:
            self._watch_records()
        sentinel, triage, scout, hardener, verifier = Sentinel(), Triage(), Scout(), Hardener(), Verifier()
        from axoltek.swarm.watcher import Watcher
        watcher = Watcher()
        if self.config.apply_only:
            # ``apply``: read the inventory (never-touch, host names), then only what people approved runs.
            try:
                self._hold_if_paused()
            except _WallClock:
                return "wall_clock"
            ctx.cycle = 1
            self.status.update(cycle=1)
            sentinel.observe(ctx)
            self._consume()
            return "completed"
        idle = 0
        # The inventory (never-touch roles, host names) is read BEFORE the first approved item is checked.
        sentinel.load_inventory(ctx)
        try:
            for cycle in range(1, self.cycles_max + 1):
                self._hold_if_paused()
                if self._wall_clock_hit():
                    return "wall_clock"
                if not self._chains_intact():
                    # Somebody changed the blackboard or the AI decision log while the run was going:
                    # nothing more is done or written into the damaged chain.
                    self.refuse_reason = "chain_broken"
                    return "chain_broken"
                ctx.cycle = cycle
                self.status.update(cycle=cycle)
                ctx.add(kind="run", role="conductor", status="INFO", msg=message("swarm.msg.cycle_started", cycle=cycle))
                self._consume()                 # Wave 3: approved items first (full gate chain again)
                new_facts = sentinel.observe(ctx)
                self.ai.budget.new_cycle()
                candidates = (verifier.intents(ctx) + sentinel.intents(ctx) + self.ai.rank_scout(scout.intents(ctx))
                              + hardener.intents(ctx) + watcher.intents(ctx))
                if ctx.focus:
                    # Event pass (watch mode): only the devices the trigger named, plus engagement-wide steps.
                    candidates = [c for c in candidates if c.asset is None or c.asset in ctx.focus]
                if self.warden.halt.is_set():
                    raise Halted()              # STOP arrived while a model was ranking
                work = triage.rank(ctx, candidates, self.speed.work_list)
                if not work:
                    self._after_cycle()
                    return "completed"
                ctx.add(kind="decision", role="triage", status="INFO",
                        msg=message("swarm.msg.triage_ranked", count=len(work)),
                        data={"order": [w.action_id for w in work]})
                work = self.ai.rank_work(work)
                if self.warden.halt.is_set():
                    raise Halted()
                progress = new_facts
                for it in work:
                    self._hold_if_paused()
                    if self._wall_clock_hit():
                        return "wall_clock"
                    progress += self._step(it)
                    self._budget_fields()
                    self.status.update(counts=dict(ctx.counts))
                    ctx.lessons.save()          # saved after every step: a killed run keeps what it learned
                    if self.warden.failures_in_row >= 3:
                        return "circuit_breaker"
                self._after_cycle()
                idle = 0 if progress else idle + 1
                if idle >= NO_PROGRESS_CYCLES:
                    return "no_progress"
            return "cycle_cap"
        except _WallClock:
            return "wall_clock"

    # -- one step -------------------------------------------------------------------------------------
    def _step(self, it: Intent) -> int:
        ctx = self.ctx
        key = lesson_key(it.action_id, it.asset, it.subject)
        nt = ctx.never_touch(it.asset)
        inv_ips = inventory_ip_set(ctx.inventory)
        gate = self.warden.check(it.action_id, it.asset, inventory_ips=inv_ips, never_touch=nt,
                                 hostname=ctx.hostname(it.asset), recommend_only=it.recommend_only)
        if gate.reason == "stop":
            raise Halted()
        if gate.status == "REFUSED":
            return self._refused_step(it, gate.reason, gate.tier)
        if gate.status == "RECOMMENDED" or it.recommend_only:
            if it.recommend_only and self.policy is not None and gate.tier == 2 and not it.hold_reason:
                # Wave 3: a signed Tier-2 policy (mode auto) may run this step now, attended + owner present.
                from axoltek.swarm import consumer
                if consumer.policy_auto(self, it, gate.tier):
                    ctx.lessons.record(it.action_id, it.asset, it.subject, "ok", ctx.run_id)
                    return 1
            reason = gate.reason or ("no_signed_policy" if gate.tier == 2 else "needs_person")
            if gate.allow and it.recommend_only:
                reason = "needs_person"
            if it.hold_reason:
                reason = it.hold_reason
            if self._recommend(it, reason, max(gate.tier, actions.REGISTRY[it.action_id].tier)):
                ctx.lessons.record(it.action_id, it.asset, it.subject, "recommended", ctx.run_id)
            return 1
        spec = actions.REGISTRY[it.action_id]
        if spec.network:
            verdict = self._broker_gate(it)
            if verdict is not None:
                kind, reason = verdict
                if kind == "refuse":
                    self._refuse(it, reason, gate.tier)
                    ctx.lessons.record(it.action_id, it.asset, it.subject, "refused", ctx.run_id)
                    self.warden.note_failure()
                else:
                    if self._recommend(it, reason, max(gate.tier, 2)):
                        ctx.lessons.record(it.action_id, it.asset, it.subject, "recommended", ctx.run_id)
                return 1
            # Re-checked right before dispatch (the window can close while the broker decides).
            why = self.warden.device_issue(it.asset or "", ctx.hostname(it.asset))
            if why:
                return self._refused_step(it, why, gate.tier)
        if self.warden.poll_stop():
            raise Halted()
        idata: Dict[str, Any] = {"subject": it.subject[:120]}
        if it.ranked_by:
            idata["ranked_by"] = it.ranked_by
        intent_rec = ctx.add(kind="intent", role=it.role, status="PLANNED", producer=it.producer, asset=it.asset,
                             action_id=it.action_id, tier=gate.tier, risk=spec.risk, human_action="AUTO_TIER1",
                             cites=it.cites, evidence_ids=it.evidence_ids, why=it.why, data=idata)
        try:
            res = self.ai.try_script(it, intent_rec) if self.ai is not None else None
            if res is None:
                res = HANDLERS[it.action_id](ctx, it)
        except Halted:
            raise
        except Exception as exc:          # one failed step never ends the run on its own
            res = Result("no_answer", [], {"error": type(exc).__name__})
            if self.warden.note_failure():
                self._outcome(it, intent_rec, res, gate.tier)
                return 1
        else:
            if res.result in ("ok", "issue_found", "written", "quarantined"):
                self.warden.note_success()
        if self.warden.halt.is_set() and res.result == "no_answer":
            raise Halted()
        self._outcome(it, intent_rec, res, gate.tier)
        cooldown = NO_ANSWER_COOLDOWN if res.result == "no_answer" and spec.network else None
        ctx.lessons.record(it.action_id, it.asset, it.subject, "verified_fixed" if (it.verify and res.result == "ok")
                           else res.result, ctx.run_id, cooldown=cooldown)
        return 1

    def _refused_step(self, it: Intent, reason: str, tier: int) -> int:
        ctx = self.ctx
        self._refuse(it, reason, tier)
        ctx.lessons.record(it.action_id, it.asset, it.subject, "refused", ctx.run_id)
        if reason in ("outside_window", "retention_ended"):
            # The window closed (or a blackout began) during the run: nothing more contacts a device
            # in this run; the offline steps (files, KEV list) carry on. Not an error.
            ctx.no_network = True
            self.warden.no_network = True
        elif reason not in ("no_network",):
            self.warden.note_failure()
        return 1

    def _broker_gate(self, it: Intent):
        """Submit a Tier-1 network step through the existing AgentLoop / guard broker gates."""
        from axoltek.guard.broker import BrokerVerdict, RiskClass
        from axoltek.router.budgets import BudgetExhaustedError
        hyp = {
            "id": f"SWARM-{it.action_id}-{it.asset}-{it.params.get('port', '')}",
            "target": it.asset,
            "kind": "catalog",
            "producer": "deterministic",
            "tool": f"swarm:{it.action_id}",
            "args": {"Action": it.action_id, "Port": it.params.get("port"), "Profile": it.params.get("profile", "")},
            "risk_class": RiskClass.R1,
            "tier": 1,
            "rationale": f"Adaptive defence Tier-1 step {it.action_id} (rule-based).",
            "expected_evidence": "evidence/swarm/",
        }
        try:
            res = self.loop.evaluate_and_log(hyp)
        except BudgetExhaustedError:
            raise BudgetHit()
        v = res.verdict
        if v == BrokerVerdict.APPROVED:
            return None
        if v == BrokerVerdict.REJECTED_STOP:
            self.warden.halt.set()
            raise Halted()
        if v == BrokerVerdict.REJECTED_RATE_LIMIT:
            raise BudgetHit()
        if v == BrokerVerdict.REJECTED_SCOPE:
            return ("refuse", "out_of_scope")
        if v == BrokerVerdict.NEEDS_HITL:
            return ("recommend", "quarantined" if self.loop.is_quarantined(it.asset) else "needs_person")
        return ("refuse", "needs_person")

    # -- records --------------------------------------------------------------------------------------
    def _refuse(self, it: Intent, reason: str, tier: int) -> None:
        ctx = self.ctx
        ctx.counts["refused"] += 1
        action_key = actions.label_key(it.action_id) if it.action_id in actions.REGISTRY else "swarm.refuse.unknown_action"
        ctx.add(kind="decision", role=it.role, status="REFUSED", asset=it.asset,
                action_id=it.action_id if it.action_id in actions.REGISTRY else None,
                tier=tier, human_action="NONE", cites=it.cites, why=it.why,
                msg=message("swarm.msg.refused", asset=it.asset or "", action_key=action_key,
                            reason_key=refuse_key(reason)),
                data={"reason_key": refuse_key(reason)})

    def _recommend(self, it: Intent, reason: str, tier: int) -> bool:
        """Write one recommendation. False when the per-run cap dropped it (counted, and reported in
        one line at the end of the run). Fixes for known-exploited flaws are never dropped."""
        ctx = self.ctx
        kev = bool(it.params.get("cve"))
        if self.recommendations >= MAX_RECOMMENDATIONS and not kev:
            self.dropped_recommendations += 1
            return False
        self.recommendations += 1
        ctx.counts["recommended"] += 1
        spec = actions.REGISTRY[it.action_id]
        self._queue(it, reason, tier)
        ctx.add(kind="decision", role=it.role, status="RECOMMENDED", asset=it.asset, action_id=it.action_id,
                tier=min(3, max(tier, spec.tier)), risk=spec.risk, human_action="NONE", cites=it.cites,
                evidence_ids=it.evidence_ids, why=it.why,
                msg=message("swarm.msg.recommend", asset=it.asset or "", action_key=spec.label_key,
                            tier=min(3, max(tier, spec.tier))),
                data={"reason_key": refuse_key(reason), **{k: v for k, v in it.params.items() if k in ("port", "cve")}})
        return True

    def _queue(self, it: Intent, reason: str, tier: int) -> None:
        """Wave 3: the recommendation also becomes a "Needs your OK" card (queue file only; the blackboard
        record is unchanged). A full queue is said once per run."""
        from axoltek.swarm import consumer
        try:
            res = consumer.queue_step(self, it, reason, tier)
        except Exception:
            return
        if isinstance(res, dict) and res.get("error") == "queue_full" and not getattr(self, "_queue_full_noted", False):
            self._queue_full_noted = True
            self._safe_add(kind="run", role="conductor", status="INFO", msg=message("swarm.msg.queue_full"))

    def _outcome(self, it: Intent, intent_rec: Dict[str, Any], res: Result, tier: int) -> Dict[str, Any]:
        ctx = self.ctx
        spec = actions.REGISTRY[it.action_id]
        asset = it.asset or ""
        data = dict(res.data)
        data["result"] = res.result
        if res.detail:
            data["detail"] = res.detail
        msg = None
        if res.data.get("via_script") and res.result in ("ok", "no_answer") and not res.data.get("closed"):
            status = "DONE" if res.result == "ok" else "FAILED"
            msg = message("swarm.msg.script_done", asset=asset,
                          result_key="swarm.result." + (res.result if res.result in ("ok", "no_answer") else "no_answer"))
        elif res.result == "quarantined":
            status = "QUARANTINED"
            msg = message("swarm.msg.injection_quarantined", asset=asset)
            ctx.counts["quarantined"] += 1
        elif it.verify and res.result == "ok":
            status = "VERIFIED_FIXED"
            msg = message("swarm.msg.verified_fixed", asset=asset, check_key=spec.check_key)
            ctx.counts["verified_fixed"] += 1
        elif it.verify and res.result == "issue_found":
            status = "STILL_OPEN"
            msg = message("swarm.msg.still_open", asset=asset, check_key=spec.check_key)
            ctx.counts["still_open"] += 1
        elif res.result in ("no_answer", "refused"):
            status = "FAILED"
            if spec.check_key:
                msg = message("swarm.msg.check_done", asset=asset, check_key=spec.check_key,
                              result_key="swarm.result." + res.result)
        else:
            status = "DONE"
            if spec.file_key:
                msg = message("swarm.msg.file_written", asset=asset, file_key=spec.file_key)
            elif spec.check_key:
                msg = message("swarm.msg.check_done", asset=asset, check_key=spec.check_key,
                              result_key="swarm.result." + ("issue_found" if res.result == "issue_found" else "ok"))
        if status in ("DONE", "VERIFIED_FIXED", "STILL_OPEN", "QUARANTINED"):
            ctx.counts["auto_done"] += 1
        rec = ctx.add(kind="outcome", role=it.role, status=status, producer=res.producer, asset=it.asset,
                      action_id=it.action_id,
                      tier=tier, risk=spec.risk, human_action="AUTO_TIER1", cites=[intent_rec["id"]] + list(it.cites),
                      evidence_ids=list(it.evidence_ids) + list(res.evidence_ids), msg=msg, why=it.why, data=data)
        if res.result == "issue_found" and spec.network and it.asset:
            ctx.issues.append({"asset": it.asset, "action_id": it.action_id, "port": res.data.get("port"),
                               "record_id": rec["id"], "why": it.why, "evidence_ids": res.evidence_ids,
                               "detail": res.detail})
        if it.action_id == "HARDEN-PLAN-FILE" and ctx.plans and ctx.plans[-1].get("record_id") is None:
            ctx.plans[-1]["record_id"] = rec["id"]
        if it.action_id == "KEV-FASTLANE":
            self._kev_verifications(rec)
            Sentinel().kev_facts(ctx)
        if it.action_id == "TEMPO-CORRELATE":
            Sentinel().tempo_facts(ctx)
        return rec

    def _kev_verifications(self, kev_rec: Dict[str, Any]) -> None:
        ctx = self.ctx
        for v in ctx.kev_verifications[:50]:
            state = v.get("state") or ("fixed" if v.get("fixed") else "open")
            why = message("swarm.why.verify_previous", action_key=actions.label_key("KEV-FASTLANE"))
            common = dict(asset=v["asset"], action_id="KEV-FASTLANE", tier=1, risk="R0", human_action="AUTO_TIER1",
                          cites=[kev_rec["id"]], evidence_ids=list(kev_rec.get("evidence_ids") or []), why=why)
            if state == "not_seen":
                # The device (or its software) was simply not seen this time: nothing proves a fix.
                ctx.add(kind="outcome", role="verifier", status="FAILED",
                        msg=message("swarm.msg.check_done", asset=v["asset"] or "",
                                    check_key="swarm.check.kev_version", result_key="swarm.result.not_seen"),
                        data={"cve": v["cve"], "result": "not_seen"}, **common)
                continue
            fixed = state == "fixed"
            ctx.counts["verified_fixed" if fixed else "still_open"] += 1
            ctx.add(kind="outcome", role="verifier", status="VERIFIED_FIXED" if fixed else "STILL_OPEN",
                    msg=message("swarm.msg.verified_fixed" if fixed else "swarm.msg.still_open",
                                asset=v["asset"] or "", check_key="swarm.check.kev_version"),
                    data={"cve": v["cve"], "result": "ok" if fixed else "issue_found"}, **common)
        ctx.kev_verifications = []

    def _scribe(self, ai_notes: bool = True) -> None:
        if self.warden.halt.is_set():
            return
        if self.ai is not None and ai_notes:
            self.ai.scribe_notes()          # Wave 2: cited AI notes, only when a scribe model may be used
        if self.warden.halt.is_set():
            return                          # STOP arrived while the notes were being written
        try:
            self._step(Scribe().intent())
        except Exception:
            pass


class _WallClock(Exception):
    pass


def run_swarm(engagement_dir: Union[str, Path], config: Optional[RunConfig] = None, **kw: Any) -> int:
    """Run one pass; returns the exit code (see axoltek.swarm.EXIT_CODES)."""
    return Conductor(engagement_dir, config, **kw).run()

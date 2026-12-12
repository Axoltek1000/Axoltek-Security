# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Watch mode (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 2.3 / 3.3 / 5.1). Opt-in only.

The watch child (``python -m axoltek.swarm watch <eng>``) keeps an engagement under light observation:

* every 15 minutes a **light** pass (local files and intel only, ``--no-network`` forced, one cycle);
* daily a **sweep** (Tier-1 R1 probes through the guard broker, two cycles);
* weekly a **full** cycle (the normal per-run budget of the chosen speed);
* a **trigger** (:mod:`axoltek.swarm.triggers`) starts a focused pass of at most two cycles on the affected devices;
  a ``decision`` trigger only records a fact.

Each pass is an ordinary Conductor run: Tier 1 only, the full gate chain, and **never attended**, so no AI-written
script runs and no Tier-2 step is ever dispatched (Tier 2 stays a card). The run lock is held only during a pass; a
per-run Conductor that holds it makes the pass wait (``skipped_busy``). ``watch.stop`` or STOP is seen within about
a second; the child then halts the running pass, writes ``state: "stopped"`` and exits.

Review fixes (contract 5.1):

* **Opt-in on disk.** The child runs only while ``swarm/watch-allowed.json`` says watch mode is allowed for the
  engagement (the GUI writes it when the person chooses watch mode and removes it when they switch it off), so a
  Windows task left behind after watch mode was switched off runs nothing (``stop_reason: "off"``).
* **One stop request, one child.** ``watch.stop`` names the child it was meant for (``target``); a request for
  another child, or an untargeted one older than the child, is stale and removed. The child removes the request it
  honoured, so a later scheduled run is not blocked by an old Stop.
* **Liveness is progress.** ``current.started_at`` is written when a pass starts; :func:`views.get_watch` reports
  ``stale`` when a pass has been working longer than ``kill_after_s`` (twice the wall-clock cap), whatever the
  heartbeat thread says. The child also enforces it itself: it halts the pass at the limit and ends its own process
  (``killed`` / ``watchdog``) when the pass still does not return.
* **Parent check.** A GUI-started child gets ``--parent-pid``; it stops when the app is gone.
* **Event budget.** Event passes are at least ``EVENT_MIN_GAP_S`` apart (triggers that arrive meanwhile are merged
  into one pass), at most ``EVENT_DAILY_CAP`` a day, and a device gets at most ``EVENT_NET_PER_DEVICE`` network
  re-checks a day; beyond that the pass stays offline, and past the daily cap triggers are only counted
  (``counts.suppressed``). An overdue full or sweep pass goes first. A busy run lock is retried after
  ``BUSY_RETRY_S``, not every tick.
* **Quiet light passes.** A light pass whose inputs (scope, inventory, findings, intel, imports, approvals) did not
  change since the last real light pass writes nothing to the blackboard (``counts.light_skipped``); a real light
  pass still runs at least every ``LIGHT_RECHECK_S``.
* **A person is told.** Nobody is at the app during a watch pass (also the Windows task's pass), so when a pass
  leaves a new card waiting for a decision the first person gets one short notice on their own alert channel
  (:mod:`axoltek.swarm.person_notify`: fixed vocabulary, no link, no device details; ``counts.notified``). Never
  with ``--no-network``, never after STOP.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.stateio import atomic_write, iso, now_utc, parse_ts, read_json

WATCH_SCHEMA = "axoltek.swarm.watch/1"
WATCH_STATE_SCHEMA = "axoltek.swarm.watch-state/1"
WALL_CAP_S = {"gentle": 600, "normal": 900, "fast": 1800}
SPEEDS = tuple(WALL_CAP_S)
AI_MODES = ("off", "local")
STATES = ("starting", "watching", "working", "stopping", "stopped", "killed")
LIGHT_EVERY_S = 15 * 60
SWEEP_EVERY_S = 24 * 3600
FULL_EVERY_S = 7 * 24 * 3600
HEARTBEAT_S = 10.0
TICK_S = 1.0
EVENT_CYCLES = 2
SWEEP_CYCLES = 2
PASS_MODES = {"light": "watch-light", "sweep": "watch-sweep", "full": "watch-full", "event": "watch-event"}
EXIT_OK, EXIT_USAGE, EXIT_STOP, EXIT_BUSY, EXIT_CHAIN, EXIT_ERROR = 0, 2, 3, 4, 5, 1
STOP_REASONS = ("requested", "STOP", "watchdog", "error", "off")
ALLOWED_SCHEMA = "axoltek.swarm.watch-allowed/1"
EVENT_MIN_GAP_S = 5 * 60
EVENT_DAILY_CAP = 12
EVENT_NET_PER_DEVICE = 3
BUSY_RETRY_S = 30.0
LIGHT_RECHECK_S = 6 * 3600
STALE_STOP_S = 120.0
PASS_GRACE_S = 60.0
PARENT_CHECK_S = 5.0
MAX_PENDING = 20
#: Inputs of a light pass (relative to the engagement). A light pass that would read the same files is skipped.
LIGHT_INPUTS = ("scope.json", "assets", "findings", "intel", "swarm/imports", "swarm/hitl-queue.jsonl",
                "swarm/hitl-decisions.jsonl", "swarm/t2-policy.json", "swarm/t2-policy.sig")
_FP_MAX_FILES = 4000


def kill_after_s(speed: str) -> int:
    return 2 * WALL_CAP_S.get(speed, WALL_CAP_S["gentle"])


def swarm_dir(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME


def watch_path(eng: Union[str, Path]) -> Path:
    return swarm_dir(eng) / "watch.json"


def stop_path(eng: Union[str, Path]) -> Path:
    return swarm_dir(eng) / "watch.stop"


def state_path(eng: Union[str, Path]) -> Path:
    return swarm_dir(eng) / "watch-state.json"


def allowed_path(eng: Union[str, Path]) -> Path:
    return swarm_dir(eng) / "watch-allowed.json"


def set_allowed(eng: Union[str, Path], allowed: bool, by: str = "gui") -> Dict[str, Any]:
    """Record (or withdraw) the person's choice of watch mode for this engagement. Only the GUI calls this, when the
    person changes the setting; the watch child reads it and refuses to watch without it (fail closed)."""
    try:
        p = allowed_path(eng)
        if allowed:
            atomic_write(p, {"schema": ALLOWED_SCHEMA, "allowed": True, "by": str(by)[:80] or "gui", "at": iso()})
        elif p.exists():
            p.unlink()
        return {"ok": True, "allowed": bool(allowed)}
    except Exception:
        return {"ok": False, "error": "io_error"}


def is_allowed(eng: Union[str, Path]) -> bool:
    try:
        doc = read_json(allowed_path(eng))
        return isinstance(doc, dict) and doc.get("schema") == ALLOWED_SCHEMA and doc.get("allowed") is True
    except Exception:
        return False


# ------------------------------------------------------------------------------------- GUI helpers ----
def watch_argv(eng: Union[str, Path], *, python: str, speed: str = "gentle", ai: str = "off",
               once: bool = False, parent_pid: Optional[int] = None) -> List[str]:
    """The command the GUI (or the scheduled task) starts. Never ``--attended``, never ``--ticket-key-stdin``.
    ``parent_pid``: the GUI's process id; the child stops when that process is gone."""
    sp = speed if speed in SPEEDS else "gentle"
    mode = ai if ai in AI_MODES else "off"
    argv = [str(python), "-m", "axoltek.swarm", "watch", str(eng), "--speed", sp, "--ai", mode]
    if once:
        argv.append("--once")
    if isinstance(parent_pid, int) and not isinstance(parent_pid, bool) and parent_pid > 0:
        argv += ["--parent-pid", str(parent_pid)]
    return argv


def _live_watch_id(eng: Union[str, Path]) -> Optional[str]:
    doc = read_json(watch_path(eng))
    if isinstance(doc, dict) and doc.get("state") in ("starting", "watching", "working", "stopping") \
            and isinstance(doc.get("watch_id"), str):
        return doc["watch_id"]
    return None


def request_stop(eng: Union[str, Path], by: str = "gui", watch_id: Optional[str] = None) -> Dict[str, Any]:
    """Ask the running watch child to stop. The request names that child (``target``), so it never stops a later
    child (for example the next scheduled run) by mistake."""
    try:
        target = watch_id if isinstance(watch_id, str) and watch_id else _live_watch_id(eng)
        atomic_write(stop_path(eng), {"schema": "axoltek.swarm.watch-stop/1", "by": str(by)[:80] or "gui",
                                      "at": iso(), "target": target})
        return {"ok": True, "target": target}
    except Exception:
        return {"ok": False, "error": "io_error"}


def clear_stop(eng: Union[str, Path]) -> Dict[str, Any]:
    try:
        p = stop_path(eng)
        if p.exists():
            p.unlink()
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


def note_killed(eng: Union[str, Path], reason: str = "watchdog") -> Dict[str, Any]:
    try:
        doc = read_json(watch_path(eng)) or {"schema": WATCH_SCHEMA, "pid": None, "watch_id": None,
                                               "started_at": None, "speed": "gentle", "counts": {}}
        doc.update(schema=WATCH_SCHEMA, state="killed", current=None,
                   stop_reason=reason if reason in STOP_REASONS else "watchdog")
        atomic_write(watch_path(eng), doc)
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ----------------------------------------------------------------------------------- watch child ----
def _default_conductor(eng: Path, config: Any) -> Any:
    from axoltek.swarm.orchestrator import Conductor
    return Conductor(eng, config)


class WatchLoop:
    """One watch child. Everything that would touch the OS is injectable (tests pass fakes)."""

    def __init__(self, eng: Union[str, Path], *, speed: str = "gentle", ai: str = "off", once: bool = False,
                 no_network: bool = False,
                 conductor_factory: Optional[Callable[[Path, Any], Any]] = None,
                 clock: Callable[[], float] = time.monotonic,
                 now_fn: Optional[Callable[[], datetime]] = None,
                 tick_s: float = TICK_S, light_every_s: float = LIGHT_EVERY_S, sweep_every_s: float = SWEEP_EVERY_S,
                 full_every_s: float = FULL_EVERY_S, max_passes: Optional[int] = None,
                 heartbeat_s: float = HEARTBEAT_S, lock_alive: Optional[Callable[[Any], bool]] = None,
                 cache_dir: Optional[Union[str, Path]] = None, require_opt_in: bool = True,
                 parent_pid: Optional[int] = None, parent_alive: Optional[Callable[[Any], bool]] = None,
                 pass_limit_s: Optional[float] = None, pass_grace_s: float = PASS_GRACE_S,
                 hard_exit: Optional[Callable[[int], Any]] = None, event_gap_s: float = EVENT_MIN_GAP_S,
                 event_daily_cap: int = EVENT_DAILY_CAP, event_net_cap: int = EVENT_NET_PER_DEVICE,
                 busy_retry_s: float = BUSY_RETRY_S, light_recheck_s: float = LIGHT_RECHECK_S,
                 notify_send: Optional[Callable[[Any, Any], Any]] = None):
        self.eng = Path(eng)
        self.speed = speed if speed in SPEEDS else "gentle"
        self.ai = ai if ai in AI_MODES else "off"
        self.once = bool(once)
        self.no_network = bool(no_network)
        self.factory = conductor_factory or _default_conductor
        self.clock = clock
        self.now_fn = now_fn
        self.tick_s = max(0.01, min(float(tick_s), 1.0))
        self.light_every_s = max(1.0, float(light_every_s))
        self.sweep_every_s = max(1.0, float(sweep_every_s))
        self.full_every_s = max(1.0, float(full_every_s))
        self.max_passes = max_passes
        self.heartbeat_s = max(0.05, min(float(heartbeat_s), HEARTBEAT_S))
        self.lock_alive = lock_alive
        self.cache_dir = cache_dir
        self.require_opt_in = bool(require_opt_in)
        self.parent_pid = parent_pid if isinstance(parent_pid, int) and parent_pid > 0 else None
        self.parent_alive = parent_alive
        self.pass_limit_s = float(pass_limit_s) if pass_limit_s else float(kill_after_s(self.speed))
        self.pass_grace_s = max(0.0, float(pass_grace_s))
        self.hard_exit = hard_exit or os._exit
        self.event_gap_s = max(0.0, float(event_gap_s))
        self.event_daily_cap = max(0, int(event_daily_cap))
        self.event_net_cap = max(0, int(event_net_cap))
        self.busy_retry_s = max(self.tick_s, float(busy_retry_s))
        self.light_recheck_s = max(0.0, float(light_recheck_s))
        self.notify_send = notify_send                  # None: person_notify's default (the alert channel)
        self.watch_id = "W-" + secrets.token_hex(4)
        self.stop_evt = threading.Event()
        self.stop_reason: Optional[str] = None
        self.exit_code = EXIT_OK
        self.passes = 0
        self.dispatches_after_stop = 0
        self._active: Any = None
        self._wlock = threading.Lock()
        self.doc: Dict[str, Any] = {}
        self.cursors: Optional[Dict[str, Any]] = None
        self.due: Dict[str, datetime] = {}
        self.pending: List[Dict[str, Any]] = []
        self.pending_decisions: List[Dict[str, Any]] = []
        self.events: Dict[str, Any] = {}
        self.light_fp: Optional[str] = None
        self._work_sig: Optional[str] = None             # facts derived by the last real pass (settle check)
        self.light_real_at: Optional[datetime] = None
        self._pass_t0: Optional[float] = None
        self._overdue = 0                               # 0 fine, 1 halted at the limit, 2 ended by the watchdog
        self._started_at: Optional[datetime] = None
        self._stop_doc: Optional[Dict[str, Any]] = None
        self._last_parent_check = 0.0

    # -- time ----------------------------------------------------------------------------------------
    def now(self) -> datetime:
        return now_utc(self.now_fn() if self.now_fn else None)

    # -- watch.json ----------------------------------------------------------------------------------
    def _write(self, **kw: Any) -> None:
        with self._wlock:
            self.doc.update(kw)
            self.doc["heartbeat_at"] = iso(self.now())
            for attempt in range(4):
                try:
                    atomic_write(watch_path(self.eng), self.doc)
                    return
                except OSError:
                    time.sleep(0.05 * (attempt + 1))

    def _next_doc(self) -> Dict[str, Any]:
        return {k + "_at": iso(self.due[k]) for k in ("light", "sweep", "full") if k in self.due}

    # -- stop ------------------------------------------------------------------------------------------
    def _stop_seen(self) -> Optional[str]:
        try:
            from axoltek.swarm.control import stop_requested
            if stop_requested(self.eng):
                return "STOP"
        except Exception:
            return "STOP"                               # fail closed
        try:
            p = stop_path(self.eng)
            if not p.exists():
                return None
        except OSError:
            return "requested"
        doc = read_json(p)
        if self._stop_stale(doc):
            try:
                p.unlink()                              # an old request meant for another child
            except OSError:
                pass
            return None
        self._stop_doc = doc if isinstance(doc, dict) else {}
        return "requested"

    def _stop_stale(self, doc: Any) -> bool:
        """A stop request is ours when it names this child, or names no child and is not older than this child
        (with a little slack for a Stop pressed while the child was starting). Unreadable: ours (fail closed)."""
        if not isinstance(doc, dict):
            return False
        target = doc.get("target")
        if isinstance(target, str) and target:
            return target != self.watch_id
        at = parse_ts(doc.get("at"))
        if at is None or self._started_at is None:
            return False
        return (self._started_at - at).total_seconds() > STALE_STOP_S

    def _parent_gone(self) -> bool:
        if self.parent_pid is None:
            return False
        t = self.clock()
        if self._last_parent_check and t - self._last_parent_check < PARENT_CHECK_S:
            return False
        self._last_parent_check = t
        try:
            if self.parent_alive is not None:
                return not self.parent_alive(self.parent_pid)
            from axoltek.swarm.runlock import pid_alive
            return not pid_alive(self.parent_pid)
        except Exception:
            return False

    def _check_stop(self) -> bool:
        if self.stop_evt.is_set():
            return True
        why = self._stop_seen()
        if why is None and self._parent_gone():
            why = "requested"                           # the app that started this child is gone
        if why:
            self.stop_reason = self.stop_reason or why
            self.stop_evt.set()
            c = self._active
            w = getattr(c, "warden", None) if c is not None else None
            if w is not None:
                try:
                    w.halt.set()                        # the running pass stops at its next gate
                except Exception:
                    pass
        return self.stop_evt.is_set()

    def _heartbeat(self) -> None:
        last = 0.0
        while not self._hb_done.is_set():
            self._check_stop()
            self._check_pass_age()
            t = self.clock()
            if t - last >= self.heartbeat_s and self._overdue < 2:
                last = t
                self._write()
            self._hb_done.wait(min(self.tick_s, self.heartbeat_s))

    def _check_pass_age(self) -> None:
        """The child's own watchdog: a pass older than ``pass_limit_s`` is halted; one that still has not returned
        ``pass_grace_s`` later ends the whole child (the GUI watchdog does the same from outside)."""
        t0 = self._pass_t0
        if t0 is None or self._overdue >= 2:
            return
        age = self.clock() - t0
        if age < self.pass_limit_s:
            return
        if self._overdue == 0:
            self._overdue = 1
            c = self._active
            w = getattr(c, "warden", None) if c is not None else None
            if w is not None:
                try:
                    w.halt.set()
                except Exception:
                    pass
        if age >= self.pass_limit_s + self.pass_grace_s:
            self._overdue = 2
            self.stop_reason = "watchdog"
            self.stop_evt.set()
            self._write(state="killed", current=None, stop_reason="watchdog")
            try:
                self.hard_exit(EXIT_ERROR)
            except BaseException:
                pass

    # -- state file -------------------------------------------------------------------------------------
    def _load_state(self) -> None:
        doc = read_json(state_path(self.eng))
        now = self.now()
        if isinstance(doc, dict) and doc.get("schema") == WATCH_STATE_SCHEMA:
            self.cursors = doc.get("cursors") if isinstance(doc.get("cursors"), dict) else None
            nxt = doc.get("next") if isinstance(doc.get("next"), dict) else {}
            for k in ("light", "sweep", "full"):
                ts = parse_ts(nxt.get(k + "_at"))
                if ts is not None:
                    self.due[k] = ts
            ev = doc.get("events")
            self.events = dict(ev) if isinstance(ev, dict) else {}
            lt = doc.get("light") if isinstance(doc.get("light"), dict) else {}
            self.light_fp = lt.get("fingerprint") if isinstance(lt.get("fingerprint"), str) else None
            self.light_real_at = parse_ts(lt.get("at"))
        self.due.setdefault("light", now)
        self.due.setdefault("sweep", now + timedelta(seconds=self.sweep_every_s))
        self.due.setdefault("full", now + timedelta(seconds=self.full_every_s))

    def _save_state(self) -> None:
        try:
            atomic_write(state_path(self.eng), {"schema": WATCH_STATE_SCHEMA, "cursors": self.cursors or {},
                                                "next": self._next_doc(), "events": self.events,
                                                "light": {"fingerprint": self.light_fp,
                                                          "at": iso(self.light_real_at) if self.light_real_at
                                                          else None},
                                                "updated_at": iso(self.now())})
        except Exception:
            pass

    # -- main ---------------------------------------------------------------------------------------------
    def run(self) -> int:
        from axoltek.swarm.runlock import RunLock
        if not self.eng.is_dir() or not (self.eng / "scope.json").is_file():
            return EXIT_USAGE
        try:
            swarm_dir(self.eng).mkdir(parents=True, exist_ok=True)
        except OSError:
            return EXIT_USAGE
        lock = RunLock(swarm_dir(self.eng) / "watch.lock", self.watch_id, alive=self.lock_alive)
        try:
            got = lock.acquire()
        except OSError:
            got = False
        if not got:
            return EXIT_BUSY                            # another watch child: nothing is written
        self._hb_done = threading.Event()
        hb: Optional[threading.Thread] = None
        try:
            now = self.now()
            self._started_at = now
            self.doc = {"schema": WATCH_SCHEMA, "pid": os.getpid(), "watch_id": self.watch_id,
                        "started_at": iso(now), "heartbeat_at": iso(now), "state": "starting", "speed": self.speed,
                        "no_network": self.no_network, "once": self.once, "current": None, "next": {},
                        "last_trigger": None,
                        "counts": {"cycles": 0, "triggers": 0, "skipped_busy": 0, "suppressed": 0,
                                   "light_skipped": 0, "notified": 0},
                        "kill_after_s": max(1, int(round(self.pass_limit_s))), "stop_reason": None}
            self._write()
            if self.require_opt_in and not is_allowed(self.eng):
                self.stop_reason = "off"                # watch mode was switched off: nothing runs
                return self.exit_code
            if self._check_stop():
                self.exit_code = EXIT_STOP if self.stop_reason == "STOP" else EXIT_OK
                return self.exit_code
            if not self._chain_ok():
                self.stop_reason, self.exit_code = "error", EXIT_CHAIN
                return self.exit_code
            self._load_state()
            self._write(state="watching", next=self._next_doc())
            hb = threading.Thread(target=self._heartbeat, name="axoltek-watch-heartbeat", daemon=True)
            hb.start()
            self.exit_code = self._loop()
            return self.exit_code
        except Exception:
            self.stop_reason, self.exit_code = "error", EXIT_ERROR
            return self.exit_code
        finally:
            self._hb_done.set()
            if hb is not None:
                hb.join(timeout=2.0)
            self._save_state()
            reason = self.stop_reason
            if reason is None:
                reason = "requested" if self.exit_code == EXIT_OK else "error"
            if self._stop_doc is not None:
                self._clear_honoured_stop()
            if self._overdue < 2:
                self._write(state="stopped", current=None, stop_reason=reason)
            try:
                lock.release()
            except Exception:
                pass

    def _clear_honoured_stop(self) -> None:
        """Remove the stop request this child honoured (only when it is still that same request)."""
        try:
            p = stop_path(self.eng)
            cur = read_json(p)
            mine = self._stop_doc or {}
            if cur is None or not mine or (cur.get("at"), cur.get("target")) == (mine.get("at"), mine.get("target")):
                if p.exists():
                    p.unlink()
        except Exception:
            pass

    def _chain_ok(self) -> bool:
        from axoltek.swarm.blackboard import verify_blackboard
        res = verify_blackboard(self.eng)
        return bool(res.get("ok")) or (res.get("reason") in ("missing", "empty") and not res.get("anchored"))

    def _loop(self) -> int:
        while True:
            if self._check_stop():
                return EXIT_STOP if self.stop_reason == "STOP" else EXIT_OK
            self._detect()
            kind = self._due_kind()
            if kind is not None:
                before = self.passes
                code = self._pass(kind)
                if code is not None:
                    return code
                if self.passes == before:               # the run lock was busy: try again a little later
                    self.stop_evt.wait(self.busy_retry_s)
                    continue
                if self.once:
                    self.stop_reason = self.stop_reason or "requested"
                    return EXIT_OK
                if self.max_passes is not None and self.passes >= self.max_passes:
                    self.stop_reason = self.stop_reason or "requested"
                    return EXIT_OK
            if self.pending_decisions:
                self._record_decisions()
            self.stop_evt.wait(self.tick_s)

    def _detect(self) -> None:
        from axoltek.swarm import triggers
        try:
            found, self.cursors = triggers.detect(self.eng, self.cursors, self.now(), cache_dir=self.cache_dir)
        except Exception:
            return
        self._save_state()
        if not found:
            return
        counts = dict(self.doc.get("counts") or {})
        counts["triggers"] = int(counts.get("triggers", 0)) + len(found)
        last = found[-1]
        budget_left = int(self._events_today().get("passes") or 0) < self.event_daily_cap
        for t in found:
            if t["kind"] == "decision":
                if len(self.pending_decisions) < MAX_PENDING:
                    self.pending_decisions.append(t)
            elif budget_left:
                self._merge_pending(t)
            else:
                counts["suppressed"] = int(counts.get("suppressed", 0)) + 1   # past today's cap: counted only
        self._write(counts=counts, last_trigger={"kind": last["kind"], "at": last["at"], "msg": last["msg"]})

    def _merge_pending(self, t: Dict[str, Any]) -> None:
        """Triggers waiting for the next event pass are merged per kind: one pass covers them all."""
        from axoltek.swarm.triggers import MAX_FOCUS
        for p in self.pending:
            if p.get("kind") == t.get("kind"):
                p["assets"] = sorted(set(p.get("assets") or []) | set(t.get("assets") or []))[:MAX_FOCUS]
                p["msg"], p["at"] = t.get("msg"), t.get("at")
                return
        if len(self.pending) < MAX_PENDING:
            self.pending.append(dict(t))

    def _events_today(self) -> Dict[str, Any]:
        day = self.now().strftime("%Y-%m-%d")
        if self.events.get("day") != day:
            self.events = {"day": day, "passes": 0, "net": {}, "last_at": self.events.get("last_at")}
        if not isinstance(self.events.get("net"), dict):
            self.events["net"] = {}
        return self.events

    def _event_ready(self, now: datetime) -> bool:
        ev = self._events_today()
        if int(ev.get("passes") or 0) >= self.event_daily_cap:
            counts = dict(self.doc.get("counts") or {})
            counts["suppressed"] = int(counts.get("suppressed", 0)) + len(self.pending)
            self.pending = []
            self._write(counts=counts)
            return False
        last = parse_ts(ev.get("last_at"))
        return last is None or (now - last).total_seconds() >= self.event_gap_s

    def _due_kind(self) -> Optional[str]:
        if self.once:
            return "light"
        now = self.now()
        for k in ("full", "sweep"):                     # an overdue bigger pass goes before an event pass
            if self.due.get(k) and now >= self.due[k]:
                return k
        if self.pending and self._event_ready(now):
            return "event"
        if self.due.get("light") and now >= self.due["light"]:
            return "light"
        return None

    def _config(self, kind: str) -> Any:
        from axoltek.swarm.orchestrator import RunConfig
        cfg = RunConfig(mode=PASS_MODES[kind], tier=1, speed=self.speed, ai=self.ai, attended=False,
                        no_network=self.no_network or kind == "light")
        if kind == "light":
            cfg.cycles_max = 1
        elif kind in ("sweep", "event"):
            cfg.cycles_max = SWEEP_CYCLES if kind == "sweep" else EVENT_CYCLES
        cfg.watch = True
        if kind == "event":
            from axoltek.swarm.triggers import focus_assets
            cfg.focus_assets = focus_assets(self.pending)
            net = self._events_today()["net"]
            if any(int(net.get(a, 0) or 0) >= self.event_net_cap for a in cfg.focus_assets):
                cfg.no_network = True                   # today's network re-checks of a device are used up
        # A light pass leaves waiting event triggers for their own (focused) pass.
        waiting = self.pending_decisions if kind == "light" else self.pending + self.pending_decisions
        cfg.watch_triggers = [dict(t) for t in waiting][:50]
        return cfg

    def _fingerprint(self) -> str:
        """What a light pass would read: names, sizes and change times of its input files (never their content)."""
        h = hashlib.sha256()
        n = 0
        for rel in LIGHT_INPUTS:
            base = self.eng / rel
            try:
                if base.is_file():
                    items = [base]
                elif base.is_dir():
                    items = sorted(p for p in base.rglob("*") if p.is_file())
                else:
                    h.update(("-" + rel + "\n").encode("utf-8"))
                    continue
            except OSError:
                return secrets.token_hex(8)             # unreadable: never skip
            for p in items:
                n += 1
                if n > _FP_MAX_FILES:
                    return secrets.token_hex(8)
                try:
                    st = p.stat()
                except OSError:
                    continue
                h.update(f"{p.relative_to(self.eng).as_posix()}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8"))
        return h.hexdigest()

    def _light_unchanged(self, now: datetime) -> bool:
        if self.pending_decisions or self.light_fp is None or self.light_real_at is None:
            return False
        if (now - self.light_real_at).total_seconds() >= self.light_recheck_s:
            return False
        return self._fingerprint() == self.light_fp

    def _reschedule(self, kind: str, now: datetime) -> None:
        every = {"light": self.light_every_s, "sweep": self.sweep_every_s, "full": self.full_every_s}
        if kind in every:
            self.due[kind] = now + timedelta(seconds=every[kind])
            if kind in ("sweep", "full"):               # a bigger pass also covers the smaller ones
                self.due["light"] = now + timedelta(seconds=self.light_every_s)
            if kind == "full":
                self.due["sweep"] = now + timedelta(seconds=self.sweep_every_s)

    def _pass(self, kind: str) -> Optional[int]:
        if kind == "light" and self._light_unchanged(self.now()):
            # Nothing a light pass reads has changed: nothing is written to the blackboard (contract 5.1).
            counts = dict(self.doc.get("counts") or {})
            counts["light_skipped"] = int(counts.get("light_skipped", 0)) + 1
            self.passes += 1
            self._reschedule(kind, self.now())
            self._save_state()
            self._write(state="watching", current=None, counts=counts, next=self._next_doc())
            return None
        cfg = self._config(kind)
        conductor = self.factory(self.eng, cfg)
        self._active = conductor
        self._overdue = 0
        self._pass_t0 = self.clock()
        self._write(state="working", current={"kind": kind, "run_id": getattr(conductor, "run_id", None),
                                              "started_at": iso(self.now())})
        try:
            if self.stop_evt.is_set():
                return EXIT_STOP if self.stop_reason == "STOP" else EXIT_OK
            code = conductor.run()
        finally:
            self._active = None
            self._pass_t0 = None
        if self._overdue >= 2:
            return EXIT_ERROR                           # ended by its own watchdog (a test double came back)
        reason = getattr(conductor, "stop_reason", None)
        counts = dict(self.doc.get("counts") or {})
        if reason == "lock_held":
            counts["skipped_busy"] = int(counts.get("skipped_busy", 0)) + 1
            self._write(state="watching", current=None, counts=counts)
            return None                                  # tried again a little later
        ctx = getattr(conductor, "ctx", None)
        counts["cycles"] = int(counts.get("cycles", 0)) + int(getattr(ctx, "cycle", 0) or 0)
        self.passes += 1
        now = self.now()
        if kind == "event":
            ev = self._events_today()
            ev["passes"] = int(ev.get("passes") or 0) + 1
            ev["last_at"] = iso(now)
            if not cfg.no_network:
                for a in cfg.focus_assets or []:
                    ev["net"][a] = int(ev["net"].get(a, 0) or 0) + 1
        if kind != "light":
            self.pending = []
        self.pending_decisions = []
        self._reschedule(kind, now)
        if kind in ("light", "sweep", "full"):
            # Skipping is allowed only once the passes have settled: this pass derived exactly the same facts as
            # the previous real pass. Work done in a pass can lead to follow-up steps in the next one (for example a
            # tarpit file after a scanner fingerprint), so until then every light pass runs.
            sig = hashlib.sha256("|".join(sorted(map(str, getattr(ctx, "facts", None) or {}))).encode("utf-8")
                                 ).hexdigest()
            quiet = sig == self._work_sig
            self._work_sig = sig
            self.light_fp = self._fingerprint() if quiet else None   # taken after the pass: its own writes are not news
            self.light_real_at = now
        self._save_state()
        if not self.stop_evt.is_set() and code not in (3, 5) and reason not in ("stop_file", "chain_broken"):
            if self._notify_person():
                counts["notified"] = int(counts.get("notified", 0)) + 1
        self._write(state="watching", current=None, counts=counts, next=self._next_doc())
        if self.stop_evt.is_set():
            return EXIT_STOP if self.stop_reason == "STOP" else EXIT_OK
        if code == 3 or reason == "stop_file":
            self.stop_reason = self.stop_reason or "STOP"
            return EXIT_STOP
        if code == 5 or reason == "chain_broken":
            self.stop_reason = "error"
            return EXIT_CHAIN
        return None

    def _notify_person(self) -> bool:
        """Design 5.1: nobody is at the app during a watch pass, so a new card that needs a person is told to the
        first person's own phone channel (one short Tier-1 notice, no link, no device details). Not with
        ``--no-network`` (the person asked for no network use at all). True when a notice went out."""
        if self.no_network:
            return False
        try:
            from axoltek.swarm.person_notify import notify_new_cards
            return notify_new_cards(self.eng, send=self.notify_send, now=self.now()).get("status") == "sent"
        except Exception:
            return False

    def _record_decisions(self) -> None:
        """A ``decision`` trigger only records a fact (under the run lock, so no pass writes at the same time)."""
        from axoltek.swarm.blackboard import Blackboard
        from axoltek.swarm.runlock import RunLock
        lock = RunLock(swarm_dir(self.eng) / "run.lock", self.watch_id, alive=self.lock_alive)
        try:
            if not lock.acquire():
                return                                   # a pass is running: it will record them
        except OSError:
            return
        try:
            bb = Blackboard(self.eng)
            run_id = secrets.token_hex(16)
            for t in self.pending_decisions[:20]:
                bb.append(run_id=run_id, cycle=0, kind="fact", role="watcher", status="OBSERVED", asset=None,
                          msg=t["msg"], data={"trigger": t["kind"]})
            self.pending_decisions = []
        except Exception:
            pass
        finally:
            try:
                lock.release()
            except Exception:
                pass


def run_watch(eng: Union[str, Path], **kw: Any) -> int:
    return WatchLoop(eng, **kw).run()

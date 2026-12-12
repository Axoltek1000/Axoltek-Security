# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 demo data for tests, the report harness and the GUI sandbox (docs/dev/SWARM-WAVE4-CONTRACT.md 3.7).

Synthetic only: RFC 5737 / RFC 1918 addresses and example names. Writes inside the given folder only; never touches
the network or the operating system. :class:`FakeTaskRunner` and :class:`FakeLauncher` stand in for
``schtasks.exe`` and ``subprocess.Popen``: they record what would have been run and start nothing.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.explain import TRIGGER_KINDS, TRIGGER_PARAM, message, stop_key
from axoltek.swarm.stateio import atomic_write, iso

WEB = "192.0.2.10"
FILES = "192.0.2.20"
DC = "192.0.2.30"
_TRIGGER_VALUES = {"count": 2, "cve": "CVE-2099-0001", "asset": "192.0.2.40"}

_DEMO_ACCESS_LOG = "".join(
    f'192.0.2.66 - - [20/Nov/2026:09:00:{i:02d} +0000] "GET /{p}?id={i} HTTP/1.1" 404 153 "-" "python-httpx/0.27.0"\n'
    for i, p in enumerate([".env", "wp-login.php", "admin", ".git/config", "phpmyadmin/", "backup.zip"] * 4))
_DEMO_ZEEK = "".join(json.dumps({"ts": 1795165200 + 60 * i, "uid": f"CDemo{i:02d}", "id.orig_h": "192.168.1.20",
                                 "id.orig_p": 50000 + i, "id.resp_h": "198.51.100.77", "id.resp_p": 443,
                                 "proto": "tcp", "service": "ssl", "conn_state": "SF"}) + "\n" for i in range(10))


def _route(tpl: Dict[str, Any], entry: str, target: str, state: str, score: int,
           ports: Dict[str, Tuple[int, str]]) -> Dict[str, Any]:
    import hashlib
    steps = []
    for s in tpl["steps"]:
        asset = entry if s["on"] == "entry" else target
        port, svc = ports.get(asset, (0, ""))
        steps.append({"phase": s["phase"], "asset": asset,
                      "what": message(f"swarm.route.step.{s['phase']}.{s['pattern']}", asset=asset, port=port,
                                      service=svc),
                      "fact_ids": [], "is_hypothesis": True, "port": port})
    rid = "RT-" + hashlib.sha256(f"{tpl['id']}|{entry}|{target}".encode()).hexdigest()[:8]
    counters = sorted({c for s in tpl["steps"] for c in s["counter"]})
    return {"route_id": rid, "template_id": tpl["id"],
            "title": message(f"swarm.route.title.{tpl['key']}", asset=entry), "steps": steps,
            "target": {"asset": target, "crown_jewel": True}, "score": score, "state": state,
            "counter": message(f"swarm.route.counter.{tpl['key']}"), "counter_action_ids": counters,
            "card_ids": [], "evidence_ids": [], "producer": "deterministic"}


def _routes_doc(run_id: str, now: datetime) -> Dict[str, Any]:
    from axoltek.swarm.pathfinder import load_templates, templates_sha256
    tpls, _why = load_templates()
    by = {t["key"]: t for t in tpls or []}
    ports = {WEB: (23, "23/telnet"), FILES: (445, "445/microsoft-ds"), DC: (389, "389/ldap")}
    routes = [_route(by["cleartext_creds"], WEB, FILES, "open", 85, ports),
              _route(by["exposed_admin"], WEB, DC, "being_closed", 70, ports),
              _route(by["directory_takeover"], FILES, DC, "closed", 65, ports)]
    return {"schema": "axoltek.swarm.routes/1", "run_id": run_id, "generated_at": iso(now),
            "templates_sha256": templates_sha256(), "routes": routes,
            "choke_points": [{"asset": WEB, "port": 23, "service": "telnet",
                              "route_ids": [routes[0]["route_id"], routes[1]["route_id"]], "score": 90},
                             {"asset": FILES, "port": 445, "service": "microsoft-ds",
                              "route_ids": [routes[0]["route_id"]], "score": 85}],
            "totals": {"open": 1, "being_closed": 1, "closed": 1},
            "previous": {"run_id": "0" * 32, "open": 3}}


def _watch_doc(now: datetime, *, stale: bool) -> Dict[str, Any]:
    hb = now - timedelta(seconds=2 * 1200 + 60) if stale else now
    return {"schema": "axoltek.swarm.watch/1", "pid": os.getpid(), "watch_id": "W-" + secrets.token_hex(4),
            "started_at": iso(hb - timedelta(minutes=20)), "heartbeat_at": iso(hb), "state": "watching",
            "speed": "gentle", "no_network": False, "once": False, "current": None,
            "next": {"light_at": iso(now + timedelta(minutes=15)), "sweep_at": iso(now + timedelta(hours=20)),
                     "full_at": iso(now + timedelta(days=6))},
            "last_trigger": {"kind": "log_import", "at": iso(hb - timedelta(minutes=5)),
                             "msg": message("swarm.trigger.log_import", count=1)},
            "counts": {"cycles": 3, "triggers": len(TRIGGER_KINDS), "skipped_busy": 0},
            "kill_after_s": 1200, "stop_reason": None}


def make_demo_watch(eng: Union[str, Path], *, stale: bool = False) -> Dict[str, Any]:
    try:
        e = Path(eng)
        (e / SWARM_DIRNAME).mkdir(parents=True, exist_ok=True)
        atomic_write(e / SWARM_DIRNAME / "watch.json", _watch_doc(datetime.now(timezone.utc).replace(microsecond=0),
                                                                    stale=stale))
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__}


def make_watch_run(eng: Union[str, Path]) -> Dict[str, Any]:
    """The ``watch`` scenario of :func:`axoltek.swarm.fixtures.make_demo_run`."""
    from axoltek.swarm.blackboard import Blackboard
    from axoltek.swarm.coverage import build_coverage
    from axoltek.swarm.evidence import write_evidence
    from axoltek.swarm.fixtures import _finish, make_demo_run
    from axoltek.swarm.ingest import import_log
    e = Path(eng)
    base_res = make_demo_run(e, "basic")
    if not base_res.get("ok"):
        return base_res
    now = datetime.now(timezone.utc).replace(microsecond=0)
    imp = [import_log(e, _DEMO_ACCESS_LOG.encode(), filename="web-access.log", kind="access-log", by="demo",
                      now=now - timedelta(minutes=9)),
           import_log(e, _DEMO_ZEEK.encode(), filename="conn.log", kind="zeek-conn", by="demo",
                      now=now - timedelta(minutes=8))]
    run_id = secrets.token_hex(16)
    bb = Blackboard(e, anchor=False)
    base = now - timedelta(minutes=4)
    t = [0]

    def add(**kw: Any) -> Dict[str, Any]:
        t[0] += 2
        kw.setdefault("cycle", 1)
        return bb.append(run_id=run_id, ts=(base + timedelta(seconds=t[0])).strftime("%Y-%m-%dT%H:%M:%SZ"), **kw)

    add(kind="run", role="conductor", status="INFO", cycle=0,
        msg=message("swarm.msg.run_started", speed_key="swarm.speed.gentle"),
        data={"mode": "watch-event", "tier": 1, "no_network": False, "ai": "off"})
    add(kind="run", role="conductor", status="INFO", cycle=0,
        msg=message("swarm.watch.pass_event", kind_key="swarm.trigger.label.log_import"),
        data={"watch": "event", "focus": [WEB]})
    counts = {"facts": 0, "auto_done": 0, "recommended": 0, "verified_fixed": 0, "still_open": 0, "refused": 0,
              "quarantined": 0, "routes_open": 1, "routes_closed": 1, "triggers": 0}
    for k in TRIGGER_KINDS:
        p = TRIGGER_PARAM[k]
        val = _TRIGGER_VALUES[p]
        add(kind="fact", role="watcher", status="OBSERVED", cycle=0, asset=val if p == "asset" else None,
            msg=message("swarm.trigger." + k, **{p: val}), data={"trigger": k})
        counts["triggers"] += 1
        counts["facts"] += 1
    add(kind="run", role="conductor", status="INFO", msg=message("swarm.msg.cycle_started", cycle=1))
    routes = _routes_doc(run_id, now)
    for r in routes["routes"]:
        add(kind="fact", role="pathfinder", status="OBSERVED", asset=r["steps"][0]["asset"], msg=r["title"],
            data={"fact_key": f"route|{r['route_id']}|{r['state']}", "route_id": r["route_id"],
                  "template_id": r["template_id"], "state": r["state"], "score": r["score"], "is_hypothesis": True})
        counts["facts"] += 1
    add(kind="run", role="pathfinder", status="INFO", msg=message("swarm.msg.route_closed",
                                                                  route=routes["routes"][2]["route_id"]),
        data={"route_id": routes["routes"][2]["route_id"]})
    add(kind="run", role="pathfinder", status="INFO", msg=message("swarm.msg.routes_fewer", before=3, now=1),
        data={"before": 3, "now": 1})
    add(kind="run", role="conductor", status="INFO", cycle=0,
        msg=message("swarm.msg.run_finished", cycles=1, reason_key=stop_key("completed")),
        data={"stop_reason": "completed"})
    sw = e / SWARM_DIRNAME
    atomic_write(sw / "routes.json", routes)
    # One decoy that is live, so exactly one phase (lateral movement) stays a gap in the coverage grid.
    dec = e / "deception"
    dec.mkdir(parents=True, exist_ok=True)
    atomic_write(dec / "deception-register.json",
                 {"schema": "axoltek.deception-register/1", "entries": [
                     {"id": "DC-0001", "type": "decoy_url", "status": "deployed", "asset": WEB}]})
    cov = build_coverage(e, run_id=run_id, now=now, records=[], routes_doc=routes)
    atomic_write(sw / "coverage.json", cov)
    from axoltek.detections.tarpit import REVIEW_BANNER, TarpitParams, generate_tarpit_configs
    text = generate_tarpit_configs(TarpitParams(hosts=["web01.example.org"], owned_infra_confirmed=True,
                                                mode="log"))["nginx_limit_req.conf"]
    if REVIEW_BANNER not in text:
        text = f"# {REVIEW_BANNER}\n" + text
    rel = f"{SWARM_DIRNAME}/tarpit/{WEB}-nginx.conf"
    write_evidence(e, rel, text.encode("utf-8"), kind="swarm_tarpit")
    atomic_write(sw / "watcher.json", {"schema": "axoltek.swarm.watcher/1", "run_id": run_id, "generated_at": iso(now),
                                       "agentic_alerts": 1, "scanner_clients": 1, "agent_like_identities": 1,
                                       "beacons": 1, "tarpit_files": [rel],
                                       "imports_used": [i.get("import_id") for i in imp if i.get("ok")]})
    res = _finish(e, run_id, bb, counts, "finished", "completed", base, t[0], 1)
    for name in ("status.json", "summary.json"):
        p = sw / name
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            doc["mode"] = "watch-event"
            atomic_write(p, doc)
        except Exception:
            pass
    atomic_write(sw / "watch.json", _watch_doc(now, stale=False))
    res.update(routes=len(routes["routes"]), gaps=cov["gaps"], imports=sum(1 for i in imp if i.get("ok")))
    return res


def make_demo_alert_setup(eng: Union[str, Path]) -> Dict[str, Any]:
    """Two example approvers on an example ntfy server and a loopback public address."""
    from axoltek.swarm import alert_setup
    try:
        Path(eng).mkdir(parents=True, exist_ok=True)
        a = alert_setup.save_approver(eng, slot="first", name="Alex Example", server_url="https://ntfy.example.org")
        b = alert_setup.save_approver(eng, slot="second", name="Sam Example", server_url="https://ntfy.example.org")
        u = alert_setup.set_public_url(eng, "http://127.0.0.1:8711")
        ok = bool(a.get("ok") and b.get("ok") and u.get("ok"))
        return {"ok": ok, "approver_ids": [a.get("approver_id"), b.get("approver_id")]}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__}


# ------------------------------------------------------------------------------- OS stand-ins ----
class _Outbox:
    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)
        self._lock = threading.Lock()

    def add(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def entries(self) -> List[Dict[str, Any]]:
        try:
            return [json.loads(ln) for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        except (OSError, ValueError):
            return []


class FakeTaskRunner(_Outbox):
    """Stands in for ``schtasks.exe``: ``runner(argv, timeout_s) -> (rc, stdout, stderr)``. Records every call and
    answers like the real tool would (a task exists after /Create until /Delete). Starts nothing."""

    def __init__(self, outbox_path: Union[str, Path], *, fail: bool = False):
        super().__init__(outbox_path)
        self.fail = fail

    def _registered(self, name: str) -> bool:
        state = False
        for ent in self.entries():
            argv = ent.get("argv") or []
            if name in argv and ent.get("rc") == 0:
                if "/Create" in argv:
                    state = True
                elif "/Delete" in argv:
                    state = False
        return state

    def __call__(self, argv: List[str], timeout_s: float = 30.0) -> Tuple[int, str, str]:
        argv = [str(a) for a in argv]
        name = argv[argv.index("/TN") + 1] if "/TN" in argv and argv.index("/TN") + 1 < len(argv) else ""
        if self.fail or not argv or Path(argv[0]).name.lower() != "schtasks.exe":
            rc, out, err = 1, "", "ERROR: Access is denied."
        elif "/Create" in argv:
            rc, out, err = 0, f'SUCCESS: The scheduled task "{name}" has successfully been created.', ""
        elif "/Delete" in argv:
            ok = self._registered(name)
            rc, out, err = (0, f'SUCCESS: The scheduled task "{name}" was successfully deleted.', "") if ok \
                else (1, "", "ERROR: The system cannot find the file specified.")
        elif "/Query" in argv:
            ok = self._registered(name)
            rc, out, err = (0, "<Task/>", "") if ok else (1, "", "ERROR: The system cannot find the file specified.")
        else:
            rc, out, err = 1, "", "ERROR: Invalid argument/option."
        self.add({"argv": argv, "timeout_s": float(timeout_s), "rc": rc})
        return rc, out, err


class FakeProcess:
    _next_pid = 424200

    def __init__(self, outbox: _Outbox, argv: List[str]):
        FakeProcess._next_pid += 1
        self.pid = FakeProcess._next_pid
        self.argv = list(argv)
        self.returncode: Optional[int] = None
        self._outbox = outbox

    def poll(self) -> Optional[int]:
        return self.returncode

    def terminate(self) -> None:
        if self.returncode is None:
            self.returncode = 0
            self._outbox.add({"event": "terminate", "pid": self.pid})

    def kill(self) -> None:
        if self.returncode is None:
            self.returncode = -9
            self._outbox.add({"event": "kill", "pid": self.pid})

    def wait(self, timeout: Optional[float] = None) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class FakeLauncher(_Outbox):
    """Stands in for ``subprocess.Popen``: ``launcher(argv) -> process``. Records the argv and returns a fake
    process object (``pid``, ``poll()``, ``terminate()``, ``kill()``, ``wait()``). Starts nothing."""

    def __init__(self, outbox_path: Union[str, Path]):
        super().__init__(outbox_path)
        self.processes: List[FakeProcess] = []

    def __call__(self, argv: List[str], **_kw: Any) -> FakeProcess:
        proc = FakeProcess(self, [str(a) for a in argv])
        self.processes.append(proc)
        self.add({"event": "launch", "argv": proc.argv, "pid": proc.pid})
        return proc

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Command line for the adaptive defence swarm (normally started by the GUI run switch).

    python -m axoltek.swarm run <engagement> --mode per-run [--tier 1] [--speed gentle|normal|fast]
                                             [--no-network] [--ai off|local] [--attended]
                                             [--ticket-key-stdin]
    python -m axoltek.swarm apply <engagement> --ticket-key-stdin [--attended] [--speed s] [--no-network]
    python -m axoltek.swarm verify <engagement>
    python -m axoltek.swarm watch <engagement> [--speed s] [--ai off|local] [--once] [--no-network]
    python -m axoltek.swarm import-log <engagement> <path> [--kind k]
    python -m axoltek.swarm replay <engagement>
    python -m axoltek.swarm sandbox-status

Exit codes: 0 finished, 2 refused / bad usage, 3 STOP honoured, 4 run lock held, 5 chain broken,
6 circuit breaker, 1 unexpected error. ``python -m axoltek.agent`` is the same command.

Advanced (the app sets these itself). ``--ai local`` reads the AI settings snapshot the GUI writes at launch
(``<eng>/swarm/ai-config.json``); with no usable model the run is rule-based (exit 0). ``--speed`` given here
wins over the file. ``--attended`` is only passed for a run a person started in the GUI, never by a schedule;
AI-written scripts also need the owner to be present at the app.

Wave 3: ``--ticket-key-stdin`` reads ONE line from standard input (5 s): the public half of the app's session
key (``AXOLTEK-TICKET-KEY v1 <key_id> <public_b64>``). Only steps a named person approved with that key can run,
and only in an attended run with the owner present. ``apply`` runs nothing but approved steps (exit 2 without a key).
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:          # bad usage -> exit 2 with a plain message
        sys.stderr.write(f"adaptive defence: {message}\n")
        raise SystemExit(2)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="python -m axoltek.swarm",
                description="Adaptive defence (rule-based by default; local AI only when set up in the app). "
                            "Off unless started on purpose.")
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="run one pass over an engagement")
    r.add_argument("engagement")
    r.add_argument("--mode", default="per-run")
    r.add_argument("--tier", type=int, default=1, choices=(1, 2, 3))
    r.add_argument("--speed", default=None, choices=("gentle", "normal", "fast"))
    r.add_argument("--no-network", action="store_true")
    r.add_argument("--ai", default="off")
    r.add_argument("--attended", action="store_true")
    r.add_argument("--ticket-key-stdin", action="store_true")
    a = sub.add_parser("apply", help="run only the steps people approved in the app")
    a.add_argument("engagement")
    a.add_argument("--ticket-key-stdin", action="store_true")
    a.add_argument("--attended", action="store_true")
    a.add_argument("--speed", default=None, choices=("gentle", "normal", "fast"))
    a.add_argument("--no-network", action="store_true")
    # Wave C: "Run approved plan" on one containment plan: only the live card of this plan is considered (other
    # approved cards wait for their own button press).
    a.add_argument("--plan", dest="plan_id", default=None, help="only this containment plan (LP-xxxxxxxx)")
    # Wave 5, test-only: approved catalogue steps go to a recording fake that runs nothing (contract 5.1).
    a.add_argument("--exec-outbox", default=None, help=argparse.SUPPRESS)
    # Wave C, test-only: live containment connectors answer from the offline fake estate (fixtures_live) and every
    # call is recorded in this folder; refused unless the engagement and the folder are temporary folders.
    a.add_argument("--connector-mock", default=None, help=argparse.SUPPRESS)
    v = sub.add_parser("verify", help="check the blackboard and decision log chains")
    v.add_argument("engagement")
    # Wave 4. ``watch`` has no --attended and no --ticket-key-stdin (nobody is at the keyboard: Tier 1 only).
    w = sub.add_parser("watch", help="keep watching an engagement (light checks; opt-in, started by the app)")
    w.add_argument("engagement")
    w.add_argument("--speed", default="gentle", choices=("gentle", "normal", "fast"))
    w.add_argument("--ai", default="off", choices=("off", "local"))
    w.add_argument("--once", action="store_true")
    w.add_argument("--no-network", action="store_true")
    w.add_argument("--parent-pid", type=int, default=None, help=argparse.SUPPRESS)   # set by the app only
    for flag, typ in (("--tick-s", float), ("--light-every-s", float), ("--sweep-every-s", float),
                      ("--full-every-s", float), ("--max-passes", int)):
        w.add_argument(flag, type=typ, default=None, help=argparse.SUPPRESS)
    il = sub.add_parser("import-log", help="import one exported log file (read only, never run)")
    il.add_argument("engagement")
    il.add_argument("path")
    il.add_argument("--kind", default=None)
    rp = sub.add_parser("replay", help="replay harmless sample events through the detection rules (in memory)")
    rp.add_argument("engagement")
    sub.add_parser("sandbox-status", help="show the result of the last script-safety check on this computer")
    return p


STDIN_TIMEOUT_S = 5.0


def read_ticket_key(stream=None, timeout_s: float = STDIN_TIMEOUT_S) -> Optional[Dict[str, Any]]:
    """Exactly one stdin line, parsed by trust.tickets.parse_stdin_key. Missing, late or malformed -> None.
    The line is never written to a file, log or environment variable."""
    import threading
    src = stream if stream is not None else sys.stdin
    box: Dict[str, Any] = {}

    def _read() -> None:
        try:
            box["line"] = src.readline(512)
        except Exception:
            box["line"] = ""

    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(timeout_s)
    line = box.get("line")
    if not isinstance(line, str) or not line:
        return None
    from axoltek.trust.tickets import parse_stdin_key
    return parse_stdin_key(line.strip())


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0) if isinstance(exc.code, int) else 2
    if args.cmd == "verify":
        from axoltek.swarm.views import get_audit
        res = get_audit(args.engagement)
        print(json.dumps(res, indent=2))
        if not res.get("ok"):
            return 2
        broken = any(res[k]["state"] in ("broken", "unknown") for k in ("blackboard", "decisions"))
        return 5 if broken else 0
    if args.cmd == "watch":
        return _watch(args)
    if args.cmd == "replay":
        from pathlib import Path
        from axoltek.swarm import replay
        if not Path(args.engagement).is_dir():
            sys.stderr.write("adaptive defence: the engagement folder is missing.\n")
            return 2
        res = replay.run(args.engagement)
        print(json.dumps(res))
        return 0 if res.get("ok") else 2
    if args.cmd == "sandbox-status":
        from axoltek.swarm import os_sandbox
        print(json.dumps(os_sandbox.status(os_sandbox.default_root())))
        return 0
    if args.cmd == "import-log":
        from axoltek.swarm.ingest import KINDS, import_path
        if args.kind is not None and args.kind not in KINDS:
            sys.stderr.write("adaptive defence: unknown log kind.\n")
            return 2
        res = import_path(args.engagement, args.path, kind=args.kind, by="cli")
        print(json.dumps(res))
        return 0 if res.get("ok") else 2
    if args.cmd not in ("run", "apply"):
        _parser().print_help()
        return 2
    tkey = read_ticket_key() if args.ticket_key_stdin else None
    if args.cmd == "apply":
        return _apply(args, tkey)
    # Refusals (bad mode, --ai, missing scope, closed window ...) are made by the Conductor itself, so
    # status.json / summary.json are written on every exit path where the folder exists.
    if args.mode != "per-run":
        sys.stderr.write("adaptive defence: only --mode per-run is available in this version.\n")
    if args.ai not in ("off", "local"):
        sys.stderr.write("adaptive defence: --ai must be off or local.\n")
    from pathlib import Path
    eng = Path(args.engagement)
    if not eng.is_dir():
        sys.stderr.write("adaptive defence: the engagement folder is missing.\n")
        return 2
    if not (eng / "scope.json").is_file():
        sys.stderr.write("adaptive defence: the engagement's scope.json is missing.\n")
    from axoltek.swarm.orchestrator import Conductor, RunConfig
    if args.tier > 1:
        sys.stderr.write("adaptive defence: Tier 2 and Tier 3 steps are written down as recommendations only.\n")
    speed = args.speed
    if speed is None and args.ai == "local":
        from axoltek.swarm.ai_config import read_run_config
        snap, _why = read_run_config(eng)
        speed = snap.get("speed") if snap else None
    cfg = RunConfig(mode=args.mode, tier=args.tier, speed=speed or "gentle", no_network=args.no_network,
                    ai=args.ai, attended=bool(args.attended), ticket_key_requested=bool(args.ticket_key_stdin))
    c = Conductor(eng, cfg, ticket_key=tkey)
    code = c.run()
    counts = c.ctx.counts if c.ctx is not None else {}
    print(json.dumps({"run_id": c.run_id, "stop_reason": c.stop_reason, "exit_code": code, "counts": counts}))
    return code


def _apply(args: Any, tkey: Optional[Dict[str, Any]]) -> int:
    """Only the steps people approved (contract 5). Exit 2 without a session key."""
    from pathlib import Path
    eng = Path(args.engagement)
    if not eng.is_dir():
        sys.stderr.write("adaptive defence: the engagement folder is missing.\n")
        return 2
    if tkey is None:
        sys.stderr.write("adaptive defence: no session key from the app; nothing approved can run.\n")
        return 2
    if getattr(args, "exec_outbox", None) and not _simulation_allowed(eng, args.exec_outbox):
        sys.stderr.write("adaptive defence: --exec-outbox is for tests only (temporary folders); nothing ran.\n")
        return 2
    if getattr(args, "connector_mock", None):
        if not _simulation_allowed(eng, args.connector_mock):
            sys.stderr.write("adaptive defence: --connector-mock is for tests only (temporary folders); nothing ran.\n")
            return 2
        _install_connector_mock(args.connector_mock)
    import re as _re
    plan_id = getattr(args, "plan_id", None)
    if plan_id is not None and not _re.fullmatch(r"LP-[0-9a-f]{8}", str(plan_id)):
        sys.stderr.write("adaptive defence: --plan must name one containment plan (LP-xxxxxxxx); nothing ran.\n")
        return 2
    from axoltek.swarm.orchestrator import Conductor, RunConfig
    cfg = RunConfig(mode="per-run", tier=1, speed=args.speed or "gentle", no_network=args.no_network, ai="off",
                    attended=bool(args.attended), apply_only=True, ticket_key_requested=True, only_plan=plan_id)
    c = Conductor(eng, cfg, ticket_key=tkey, executors=_apply_executors(args))
    code = c.run()
    counts = c.ctx.counts if c.ctx is not None else {}
    print(json.dumps({"run_id": c.run_id, "stop_reason": c.stop_reason, "exit_code": code, "counts": counts}))
    return code


def _simulation_allowed(eng: Any, outbox: Any) -> bool:
    """The recording fake (``--exec-outbox``) is a test seam: allowed only when the engagement AND the outbox are
    inside the system temp folder (pytest, the E2E sandbox), never for an engagement in the owner's folders. Its
    results are stamped ``simulated`` (shown as a test run, never as a fix that ran)."""
    import tempfile
    from pathlib import Path
    try:
        t = Path(tempfile.gettempdir()).resolve()
        return all(t in Path(p).resolve().parents for p in (eng, outbox))
    except Exception:
        return False


def _install_connector_mock(folder: Any) -> None:
    """Wave C test seam: the live executor's transport and runner become the offline fake estate of
    :mod:`axoltek.swarm.fixtures_live`; every call is appended to ``<folder>/connector-calls.jsonl``. The fake
    identity state (accounts, sign-in methods, inbox rules) is kept in ``<folder>/fake-identity-estate.json`` so a
    later run of the same test (the two-person undo of an account containment) sees what the first run changed."""
    from pathlib import Path
    from axoltek.alerting.connectors.base import MockRunner, MockTransport
    from axoltek.swarm import fixtures_live, live_executor
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    estate = fixtures_live.FakeEstate()
    state_file = out / "fake-identity-estate.json"
    identity = ("users", "methods", "rules")
    try:
        saved = json.loads(state_file.read_text(encoding="utf-8"))
        for k in identity:
            if isinstance(saved.get(k), dict):
                setattr(estate, k, saved[k])
    except (OSError, ValueError):
        pass

    class _Recording(MockTransport):
        def request(self, method, url, **kw):  # type: ignore[override]
            res = super().request(method, url, **kw)
            with open(out / "connector-calls.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"kind": "http", "method": self.calls[-1]["method"],
                                     "url": self.calls[-1]["url"]}) + "\n")
            if str(method).upper() != "GET":
                state_file.write_text(json.dumps({k: getattr(estate, k) for k in identity}), encoding="utf-8")
            return res

    class _RecordingRunner(MockRunner):
        def __call__(self, argv, **kw):  # type: ignore[override]
            res = super().__call__(argv, **kw)
            with open(out / "connector-calls.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"kind": "argv", "tool": str(argv[0])[-40:] if argv else ""}) + "\n")
            return res

    live_executor.TRANSPORT_FACTORY = lambda eng: _Recording(fixtures_live.mock_routes(estate))
    live_executor.RUNNER_FACTORY = lambda: _RecordingRunner(fixtures_live.mock_script(estate), tool_dir=out / "tools")


def _apply_executors(args: Any) -> Any:
    """Wave 5: an execution backend only for an attended apply. ``--exec-outbox`` (hidden, tests) records and runs
    nothing; otherwise the real launcher is handed in only while the owner's key ceremony is active (the run checks
    the ceremony, target, tickets and catalogue again before every step)."""
    from axoltek.swarm.executors import Executors
    if not getattr(args, "attended", False):
        return Executors()
    if getattr(args, "exec_outbox", None):
        if not _simulation_allowed(getattr(args, "engagement", ""), args.exec_outbox):
            return Executors()
        from axoltek.swarm.fixtures_respond import FakeExecBackend
        return Executors(exec_backend=FakeExecBackend(args.exec_outbox))
    try:
        from axoltek.trust import ceremony
        if ceremony.status(ceremony.default_root()).get("state") == "active":
            from axoltek.remediation.executor import subprocess_backend
            return Executors(exec_backend=subprocess_backend)
    except Exception:
        pass
    return Executors()


def _watch(args: Any) -> int:
    """Wave 4 watch child (contract 5.1). Exit: 0 stopped (normally or by watch.stop), 2 bad usage / missing scope,
    3 STOP honoured, 4 another watch child is running, 5 chain broken, 1 unexpected. Watch mode must be switched on
    for the engagement in the app (``swarm/watch-allowed.json``); otherwise nothing runs (``stop_reason: "off"``)."""
    from pathlib import Path
    from axoltek.swarm.watch import WatchLoop
    eng = Path(args.engagement)
    if not eng.is_dir() or not (eng / "scope.json").is_file():
        sys.stderr.write("adaptive defence: the engagement folder or its scope.json is missing.\n")
        return 2
    kw: Dict[str, Any] = {}
    for name in ("tick_s", "light_every_s", "sweep_every_s", "full_every_s", "max_passes"):
        val = getattr(args, name, None)
        if val is not None:
            kw[name] = val
    loop = WatchLoop(eng, speed=args.speed, ai=args.ai, once=bool(args.once), no_network=bool(args.no_network),
                     parent_pid=getattr(args, "parent_pid", None), **kw)
    code = loop.run()
    print(json.dumps({"watch_id": loop.watch_id, "stop_reason": loop.stop_reason, "exit_code": code,
                      "passes": loop.passes}))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

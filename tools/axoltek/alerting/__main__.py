# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CLI: python -m axoltek.alerting <command> --engagement E ...

  serve [--bind HOST] [--port N]     run the alert intake service (127.0.0.1 by default; a LAN bind
                                     needs --bind AND service.allowNonLoopbackBind true in alerting.json).
                                     Refuses to start (exit 2) when approvers share a channel/destination
                                     or are not two distinct real people (two-person rule).
                                     It stops by itself when <engagement>/alerts/state/service.stop appears
                                     (the app's Stop button, also for a service the app did not start) and,
                                     with --parent-pid (set by the app), when the app's process is gone.
  status                             configuration, opt-in state, blocks, packages, audit chain
  sweep                              remove expired auto-blocks (verified read-back), expire packages
  verify                             verify the hash-chained audit log against the evidence manifest
  test-notify [--channel NAME]       send a minimal "test" notification to each (or one) channel
  provision-device [--label L] [--device-id MAC]
                                     create a fresh 32-byte device key, store it in alerting.json and
                                     print it once with the sink URL (hand it to the device over the
                                     paired serial link: RPC set_alert_sink {"url","key_hex"})
  confirm-removal --block-id ID --by NAME [--note TEXT]
                                     a named human confirms an unverified block removal

Execution is dry-run unless alerting.json execution.live is true. Decoy auto-response is off unless
the engagement opted in (scope.alerting.decoyAutoResponse or alerting.json deception.autoResponse,
enabled + approvedBy + approvedAt).
"""

from __future__ import annotations

import argparse
import json
import logging
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from axoltek.alerting import audit, auto_response, notify
from axoltek.alerting import config as acfg
from axoltek.alerting.service import BindError, Service, status
from axoltek.response import governance as gov


STOP_NAME = "service.stop"
WATCH_EVERY_S = 2.0


def stop_file(eng) -> Path:
    return Path(eng) / "alerts" / "state" / STOP_NAME


def request_stop(eng, by: str = "gui") -> dict:
    """Ask a running ``serve`` for this engagement to shut down (it checks every few seconds)."""
    try:
        p = stop_file(eng)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"by": str(by)[:80], "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}),
                     encoding="utf-8")
        return {"ok": True}
    except OSError:
        return {"ok": False, "error": "io_error"}


def _stop_watch(eng, srv, parent_pid, done: threading.Event, alive=None) -> None:
    """Shut the server down when a stop request appears or the parent (the app) is gone."""
    if alive is None:
        from axoltek.swarm.runlock import pid_alive as alive
    while not done.wait(WATCH_EVERY_S):
        gone = parent_pid is not None and not alive(parent_pid)
        try:
            asked = stop_file(eng).exists()
        except OSError:
            asked = False
        if gone or asked:
            try:
                if asked:
                    stop_file(eng).unlink()
            except OSError:
                pass
            srv.shutdown()
            return


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="axoltek.alerting")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("serve", "status", "sweep", "verify", "test-notify", "provision-device", "confirm-removal"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", required=True)
        if name == "serve":
            p.add_argument("--bind", default=None, help="explicit bind address (non-loopback needs config opt-in)")
            p.add_argument("--port", type=int, default=None)
            p.add_argument("--parent-pid", type=int, default=None, help=argparse.SUPPRESS)
        if name == "test-notify":
            p.add_argument("--channel", default=None)
        if name == "provision-device":
            p.add_argument("--label", default="handheld")
            p.add_argument("--device-id", default="")
        if name == "confirm-removal":
            p.add_argument("--block-id", required=True)
            p.add_argument("--by", required=True)
            p.add_argument("--note", default="")
    a = ap.parse_args(argv)
    eng = a.engagement

    if a.cmd == "provision-device":
        try:
            key_hex, url = acfg.provision_device(eng, label=a.label, device_id=a.device_id)
        except acfg.ConfigError as exc:
            print(json.dumps({"error": str(exc)}))
            return 2
        audit.append(eng, "device_provisioned", {"label": a.label[:40]})
        out = {"key_hex": key_hex, "sink_url": url}
        warn = acfg.sink_warning(acfg.load(eng))
        if warn:
            # The key is still valid for the serial bridge; HTTP delivery from the handheld would fail.
            out["http_delivery"] = False
            out["warning"] = warn
        # Printed once for the operator / GUI to pass to the device; never written to any log.
        print(json.dumps(out))
        return 0
    if a.cmd == "status":
        print(json.dumps(status(eng), indent=2))
        return 0
    if a.cmd == "verify":
        res = audit.verify(eng)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if a.cmd == "confirm-removal":
        try:
            b = auto_response.confirm_removal(eng, a.block_id, by=a.by, note=a.note, scope=gov.load_scope(eng))
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}))
            return 1
        print(json.dumps({"block_id": b["block_id"], "status": b["status"]}))
        return 0

    svc = Service(eng)
    if a.cmd == "sweep":
        print(json.dumps(svc.sweep_once(), indent=2))
        return 0
    if a.cmd == "test-notify":
        msg = notify.build_message(svc.short, "info", "test", "TEST-" + secrets.token_hex(4).upper(), "")
        chans = [a.channel] if a.channel else sorted((svc.cfg.get("channels") or {}).keys())
        out = [svc.notifier.send(c, msg, recipient="test") for c in chans]
        for r in out:
            audit.append(eng, "notification", {"ref_id": msg["package_id"], "event_class": "test", "channel": r.get("channel"),
                                               "ok": r.get("ok")})
        print(json.dumps(out, indent=2))
        return 0 if out and all(r.get("ok") for r in out) else 1
    if a.cmd == "serve":
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        problems = acfg.validate(svc.cfg, svc.scope)
        for p in problems:
            logging.getLogger("axoltek.alerting").warning("config: %s", p)
        fatal = acfg.blocking_problems(svc.cfg, svc.scope)
        if fatal:
            # MUST rule 13: never run with a configuration that lets one person pass the two-person gate.
            audit.append(eng, "service_refused", {"problems": fatal})
            print(json.dumps({"error": "configuration breaks the two-person rule; fix alerting.json",
                              "problems": fatal}))
            return 2
        explicit = a.bind is not None
        bind = a.bind if explicit else svc.cfg["service"]["bind"]
        port = a.port or int(svc.cfg["service"]["port"])
        try:
            srv = svc.make_server(bind, port, explicit_bind=explicit)
        except BindError as exc:
            print(json.dumps({"error": str(exc)}))
            return 2
        audit.append(eng, "service_started", {"bind": bind, "port": port,
                                              "live": svc.cfg["execution"].get("live") is True})
        try:
            stop_file(eng).unlink()                 # a stop request from before this start is not for us
        except OSError:
            pass
        svc.start_background()
        print(json.dumps({"listening": f"{bind}:{port}", "dry_run": svc.cfg["execution"].get("live") is not True}))
        sys.stdout.flush()
        done = threading.Event()
        threading.Thread(target=_stop_watch, args=(eng, srv, a.parent_pid, done), daemon=True,
                         name="axoltek-alert-stop-watch").start()
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            done.set()
            srv.server_close()
            svc.stop()
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

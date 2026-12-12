# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CLI: python -m axoltek.deception <command> --engagement <dir> ...

Commands: plan, deployed, verify, sweep, retire, confirm-retired, status, canary, task-hook.
All output is JSON. Exit 0 on success, 3 when a lifecycle action is refused, 2 on usage errors.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from axoltek.deception import register as reg
from axoltek.deception.tokens import TOKEN_TYPES
from axoltek.response.governance import load_json


def _evidence(path: str):
    data = load_json(Path(path), default=None)
    if not isinstance(data, dict):
        raise reg.DeceptionError(f"evidence file {path} is missing or not a JSON object")
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="axoltek.deception", description="DC-1 honeytoken lifecycle manager")
    ap.add_argument("--engagement", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--type", required=True, choices=TOKEN_TYPES)
    p.add_argument("--params", default="{}", help="JSON object of type parameters")
    p.add_argument("--owner", required=True)
    p.add_argument("--approver", required=True)
    p.add_argument("--alert-route", required=True)
    p.add_argument("--location", default="")
    p.add_argument("--days", type=int, default=reg.DEFAULT_LIFETIME_DAYS)
    d = sub.add_parser("deployed")
    d.add_argument("--id", required=True)
    d.add_argument("--by", required=True)
    d.add_argument("--task", default="")
    v = sub.add_parser("verify")
    v.add_argument("--id", required=True)
    v.add_argument("--evidence", required=True)
    v.add_argument("--by", required=True)
    sub.add_parser("sweep")
    r = sub.add_parser("retire")
    r.add_argument("--id", required=True)
    r.add_argument("--by", required=True)
    c = sub.add_parser("confirm-retired")
    c.add_argument("--id", required=True)
    c.add_argument("--evidence", required=True)
    c.add_argument("--by", required=True)
    sub.add_parser("status")
    sub.add_parser("canary")
    t = sub.add_parser("task-hook")
    t.add_argument("--task", required=True)
    args = ap.parse_args(argv)
    eng = args.engagement
    try:
        if args.cmd == "plan":
            params = json.loads(args.params)
            if not isinstance(params, dict):
                raise reg.DeceptionError("--params must be a JSON object")
            e = reg.plan_token(eng, args.type, params, owner=args.owner, approver=args.approver,
                               alert_route=args.alert_route, location=args.location, lifetime_days=args.days)
            e.pop("_plan", None)
            out = e
        elif args.cmd == "deployed":
            out = reg.mark_deployed(eng, args.id, deployed_by=args.by, task_id=args.task)
        elif args.cmd == "verify":
            out = reg.verify_token(eng, args.id, _evidence(args.evidence), verified_by=args.by)
        elif args.cmd == "sweep":
            out = reg.sweep(eng)
            for w in out["warnings"]:
                print(w, file=sys.stderr)
        elif args.cmd == "retire":
            out = reg.retire_token(eng, args.id, requested_by=args.by)
        elif args.cmd == "confirm-retired":
            out = reg.confirm_retired(eng, args.id, _evidence(args.evidence), confirmed_by=args.by)
        elif args.cmd == "status":
            out = reg.load_register(eng)
        elif args.cmd == "canary":
            out = reg.engagement_canary(eng)
        else:
            out = reg.task_hook(eng, args.task)
    except (reg.DeceptionError, json.JSONDecodeError) as exc:
        print(json.dumps({"refused": True, "reason": str(exc)}))
        return 3
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

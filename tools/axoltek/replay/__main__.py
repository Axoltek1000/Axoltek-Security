# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CLI: python -m axoltek.replay --engagement E <plan|record-alert|verify-cleanup|overdue> ...

``plan`` reads optional defaults from <engagement>/replay/replay-config.json:
  {"actions": [...], "canaryFqdn": "...", "endpointUrl": "https://...", "directory": "local|ad",
   "ttlMinutes": 60, "callerIdentityCalls": 5, "intervalSeconds": 5, "awsProfile": ""}
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from axoltek.replay import plan as rp
from axoltek.response.governance import load_json


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="axoltek.replay", description="D-7 benign telemetry replay (plans only)")
    ap.add_argument("--engagement", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    r = sub.add_parser("record-alert")
    r.add_argument("--run", required=True)
    r.add_argument("--action", required=True, choices=rp.ACTIONS)
    r.add_argument("--by", required=True)
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--alert-id")
    g.add_argument("--no-alert", action="store_true")
    v = sub.add_parser("verify-cleanup")
    v.add_argument("--run", required=True)
    v.add_argument("--output", required=True, help="text printed by the post-check command")
    v.add_argument("--by", required=True)
    sub.add_parser("overdue")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "plan":
            cfg = load_json(Path(args.engagement) / "replay" / "replay-config.json", default={}) or {}
            p = rp.build_plan(args.engagement,
                              actions=cfg.get("actions") or ["test_account"] + (["dns_canary"] if cfg.get("canaryFqdn") else [])
                              + (["owned_endpoint"] if cfg.get("endpointUrl") else []) + (["caller_identity"] if cfg.get("awsProfile") else []),
                              canary_fqdn=cfg.get("canaryFqdn", ""), endpoint_url=cfg.get("endpointUrl", ""),
                              directory=cfg.get("directory", "local"), ttl_minutes=int(cfg.get("ttlMinutes", rp.DEFAULT_TTL_MINUTES)),
                              caller_identity_calls=int(cfg.get("callerIdentityCalls", 5)),
                              interval_seconds=int(cfg.get("intervalSeconds", 5)), aws_profile=cfg.get("awsProfile", ""))
            out = {"run_id": p["run_id"], "actions": [a["id"] for a in p["actions"]],
                   "plan": f"replay/replay-plan-{p['run_id']}.md", "overdue": rp.overdue(args.engagement)}
        elif args.cmd == "record-alert":
            out = rp.record_alert(args.engagement, args.run, args.action, recorded_by=args.by,
                                  alert_id=args.alert_id or "", no_alert=args.no_alert)
        elif args.cmd == "verify-cleanup":
            out = rp.verify_cleanup(args.engagement, args.run, post_check_output=args.output, verified_by=args.by)
        else:
            out = {"overdue": rp.overdue(args.engagement)}
    except (rp.ReplayError, ValueError) as exc:
        print(json.dumps({"refused": True, "reason": str(exc)}))
        return 3
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

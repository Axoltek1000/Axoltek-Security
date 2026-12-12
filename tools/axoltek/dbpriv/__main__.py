# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CLI: python -m axoltek.dbpriv {queries|plan|assess|report} ...

Used by T2-DB-RUNTIME-PRIV-01 in tools/Invoke-Tier2And3Validation.ps1. Output is JSON on stdout.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from axoltek.dbpriv.parsers import assess
from axoltek.dbpriv.planner import build_plan, write_report
from axoltek.dbpriv.queries import ENGINES, query_set, render_script


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="axoltek.dbpriv", description="S-5 read-only database runtime-privilege review")
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("queries", help="print the read-only query set for an engine")
    q.add_argument("--engine", required=True, choices=ENGINES)
    q.add_argument("--sql", action="store_true", help="print client stdin text instead of JSON")
    p = sub.add_parser("plan", help="print client invocation plan for <engagement>/dbpriv/connections.json")
    p.add_argument("--engagement", required=True)
    p.add_argument("--connections", default=None)
    a = sub.add_parser("assess", help="assess one raw client output file")
    a.add_argument("--engine", required=True, choices=ENGINES)
    a.add_argument("--input", required=True)
    a.add_argument("--app-users", default="")
    r = sub.add_parser("report", help="assess all raw outputs and write findings/db-runtime-privileges.json")
    r.add_argument("--engagement", required=True)
    r.add_argument("--connections", default=None)
    args = ap.parse_args(argv)

    if args.cmd == "queries":
        if args.sql:
            sys.stdout.write(render_script(args.engine))
        else:
            print(json.dumps(query_set(args.engine), indent=2))
        return 0
    if args.cmd == "plan":
        print(json.dumps(build_plan(args.engagement, args.connections), indent=2))
        return 0
    if args.cmd == "assess":
        text = Path(args.input).read_text(encoding="utf-8", errors="replace")
        apps = [u for u in args.app_users.split(",") if u.strip()]
        print(json.dumps(assess(args.engine, text, apps), indent=2))
        return 0
    doc = write_report(args.engagement, args.connections)
    print(json.dumps(doc["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

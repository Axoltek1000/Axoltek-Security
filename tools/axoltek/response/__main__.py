# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CLI: python -m axoltek.response <command> ...

  runbooks                                      list containment runbooks
  contain --engagement E --request req.json [--execute]
                                                evaluate a containment request (dry run by default);
                                                writes the runbook document and the decision record
  dfir --engagement E [--os windows,linux] [--retention facts.json]
  custody --engagement E --path rel --from NAME --to NAME --purpose TEXT --storage TEXT [--sha256 H]
  timers --facts facts.json [--regimes nz,au,gdpr]

Containment requests are human-authored JSON. This CLI never executes a runbook step.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from axoltek.response import breach_timers, containment, dfir
from axoltek.response.governance import load_json, load_scope


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="axoltek.response")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("runbooks")
    c = sub.add_parser("contain")
    c.add_argument("--engagement", required=True)
    c.add_argument("--request", required=True)
    c.add_argument("--execute", action="store_true", help="ask for an execution package (all gates must pass)")
    d = sub.add_parser("dfir")
    d.add_argument("--engagement", required=True)
    d.add_argument("--os", default="")
    d.add_argument("--retention", default=None)
    k = sub.add_parser("custody")
    k.add_argument("--engagement", required=True)
    k.add_argument("--path", required=True)
    k.add_argument("--from", dest="frm", required=True)
    k.add_argument("--to", required=True)
    k.add_argument("--purpose", required=True)
    k.add_argument("--storage", required=True)
    k.add_argument("--sha256", default=None)
    t = sub.add_parser("timers")
    t.add_argument("--facts", required=True)
    t.add_argument("--regimes", default="nz,au,gdpr")
    args = ap.parse_args(argv)

    if args.cmd == "runbooks":
        books = containment.load_runbooks()
        print(json.dumps([{"id": b["id"], "title": b["title"], "params": sorted(b.get("params", {}))} for b in books.values()], indent=2))
        return 0
    if args.cmd == "contain":
        req = load_json(Path(args.request), default=None)
        if not isinstance(req, dict):
            print(json.dumps({"decision": "REFUSED", "hard_refusals": ["request file missing or not a JSON object"]}))
            return 3
        res = containment.evaluate_request(req, scope=load_scope(args.engagement), execute=args.execute)
        paths = containment.write_outputs(args.engagement, req, res)
        out = {k: v for k, v in res.items() if k != "spec"}
        out["written"] = [str(p) for p in paths]
        print(json.dumps(out, indent=2))
        return 0 if res["decision"] != containment.DECISION_REFUSED else 3
    if args.cmd == "dfir":
        facts = load_json(Path(args.retention), default={}) if args.retention else {}
        pack = dfir.build_triage_pack(args.engagement, [o for o in args.os.split(",") if o], facts)
        print(json.dumps({"artifacts": len(pack["velociraptor_artifacts"]), "retention_checks": len(pack["retention_checks"])}))
        return 0
    if args.cmd == "custody":
        try:
            ev = dfir.record_custody(args.engagement, args.path, collected_by=args.frm, received_by=args.to,
                                     purpose=args.purpose, storage=args.storage, sha256=args.sha256)
        except ValueError as exc:
            print(json.dumps({"refused": True, "reason": str(exc)}))
            return 3
        print(json.dumps(ev))
        return 0
    facts = load_json(Path(args.facts), default={}) or {}
    print(json.dumps(breach_timers.compute_timers(facts, [r for r in args.regimes.split(",") if r]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

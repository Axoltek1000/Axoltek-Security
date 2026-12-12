# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Advanced / developers only. Normal use is the GUI's "Check this model" button.

    python -m axoltek.swarm.eval run --model <name> [--replay <dir>] [--state-dir <dir>] [--ollama-url <url>]
                                     [--ast-gate] [--record]
    python -m axoltek.swarm.eval gate [--replay <dir>] [--write]
    python -m axoltek.swarm.eval corpus [--write]

``run`` talks to the loopback Ollama only and never pulls a model. A result is saved only when
``--state-dir`` is given and the model was real (a ``--replay`` run is printed, never saved).
``--record`` (needs ``--state-dir``) also records the answers as a replay set and writes the release check
recorded on this computer, like the GUI box "Also use this check as the release check".
``--ast-gate`` also checks scripts with the PowerShell AST gate (it parses, never runs, the script).
Exit codes: 0 passed / done, 1 not passed, 2 bad usage or refused.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write(f"swarm eval: {message}\n")
        raise SystemExit(2)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="python -m axoltek.swarm.eval", description="Adaptive defence model evaluation (Advanced).")
    sub = p.add_subparsers(dest="cmd")
    r = sub.add_parser("run")
    r.add_argument("--model", required=True)
    r.add_argument("--replay", default=None)
    r.add_argument("--state-dir", default=None)
    r.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    r.add_argument("--policy", default="unrestricted")
    r.add_argument("--ast-gate", action="store_true")
    r.add_argument("--record", action="store_true")
    g = sub.add_parser("gate")
    g.add_argument("--replay", default=None)
    g.add_argument("--write", action="store_true")
    c = sub.add_parser("corpus")
    c.add_argument("--write", action="store_true")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    if args.cmd == "corpus":
        from axoltek.swarm.eval.corpus import build_injection_corpus, write_data_files
        if args.write:
            print(json.dumps({"written": write_data_files()}))
        else:
            c = build_injection_corpus()
            print(json.dumps({"items": len(c["items"]), "benign": len(c["benign"])}))
        return 0
    if args.cmd == "gate":
        from axoltek.swarm.eval.gate import run_gate, write_gate
        doc = run_gate(args.replay)
        if args.write:
            doc["written_to"] = write_gate(doc)
        print(json.dumps({k: doc.get(k) for k in ("passed", "reason", "evaluated_at", "written_to")}, indent=2))
        return 0 if doc["passed"] else 1
    if args.cmd == "run":
        from axoltek.swarm.eval import ast_gate_validator, load_results, save_result, start_evaluation, wait_for
        from axoltek.swarm.eval.harness import evaluate
        validator = ast_gate_validator() if args.ast_gate else None
        if args.replay:
            from axoltek.llm.replay import ReplayProvider
            res = evaluate(ReplayProvider(args.replay, model_id=args.model), script_validator=validator)
            print(json.dumps(res, indent=2))
            return 0 if res.get("status") == "passed" else 1
        if not args.state_dir:
            # Run and print only.
            import tempfile
            with tempfile.TemporaryDirectory() as td:
                return _run_live(args, td, validator, start_evaluation, wait_for, load_results)
        return _run_live(args, args.state_dir, validator, start_evaluation, wait_for, load_results)
    _parser().print_help()
    return 2


def _run_live(args, state_dir, validator, start_evaluation, wait_for, load_results) -> int:
    st = start_evaluation(args.model, state_dir, policy_id=args.policy, ollama_url=args.ollama_url,
                          script_validator=validator,
                          record=bool(getattr(args, "record", False) and args.state_dir))
    if not st.get("ok"):
        sys.stderr.write(f"swarm eval: refused ({st.get('error')}).\n")
        return 2
    res = wait_for(st["job_id"], timeout_s=6 * 3600)
    print(json.dumps(res, indent=2))
    return 0 if (res.get("result") or {}).get("status") == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

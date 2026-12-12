# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CLI: python -m axoltek.egress --engagement <dir> [--https]

Prints {"outcome","summary","path"} JSON for T2-EGRESS-POSTURE-01. Exit code 0 always when the
document was written (a refusal is a valid, recorded result), 2 on usage errors.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from axoltek.egress.posture import outcome_for, run_posture


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="axoltek.egress", description="S-6 egress posture test (org-owned canaries only)")
    ap.add_argument("--engagement", required=True)
    ap.add_argument("--https", action="store_true", help="also TCP-connect to the org-owned httpsCanary (no data sent)")
    args = ap.parse_args(argv)
    doc = run_posture(args.engagement, https=args.https)
    outcome, summary = outcome_for(doc)
    print(json.dumps({"outcome": outcome, "summary": summary, "status": doc["status"],
                      "path": str(Path(args.engagement) / "findings" / "egress-posture.json")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

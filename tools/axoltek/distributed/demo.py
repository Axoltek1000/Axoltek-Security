# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Two-collector distributed-scanning demo (no live scanning).

Builds two collector engagements whose evidence chains use the EXACT guard format (compact JSON
per line, prevEntrySha256 = SHA-256 of the previous line's text — proven byte-identical to real
guard output), signs each as its own collector, then runs the real aggregator:
verify signatures + chains → merge → one unified report. Also demonstrates the safety path by
tampering a third bundle and showing it is quarantined and excluded.

In PRODUCTION the collector step is simply `run-engagement.ps1` run locally inside each VLAN/site;
the guard writes the chain, Export-CollectorBundle.ps1 packages it. This demo stands in for that
step so the merge/verify/report machinery can be exercised end-to-end offline.

Run:  python -m axoltek.distributed.demo [<workdir>]   (see --help)
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
from pathlib import Path

from axoltek.distributed import aggregate, bundle
from axoltek.trust.keys import generate_keypair, save_keypair


def _sha_text(t: str) -> str:
    return hashlib.sha256(t.encode("utf-8")).hexdigest().lower()


def _sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest().lower()


def build_engagement(root: Path, cid: str, cidrs, hosts, site: str, n=3, eng_id="ENG-DEMO") -> Path:
    for d in ("evidence", "assets", "findings"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "scope.json").write_text(json.dumps({
        "engagement": eng_id, "engagementId": eng_id, "companyName": "ACME Corp",
        "authorizedBy": "Jane Admin (IT Director)", "inScopeCidrs": cidrs, "inScopeHosts": hosts,
        "maxRatePps": 1000,
    }, indent=2), encoding="utf-8")

    lines, prev = [], ""
    for i in range(1, n + 1):
        art = root / "evidence" / f"scan_{cid}_{i}.txt"
        art.write_text(f"[{site}] collector {cid} nmap evidence #{i}\n", encoding="utf-8")
        entry = {
            "schema": "axoltek.evidence/v1", "seq": i, "timestamp": f"2026-11-08T12:00:0{i}Z",
            "taskId": f"T1-SVC-{cid}-{i}", "tier": 1, "tool": "nmap",
            "target": (cidrs + hosts)[0], "command": "nmap -sV -T3", "exitCode": 0,
            "durationSec": 0.5, "file": f"evidence/scan_{cid}_{i}.txt", "sha256": _sha_file(art),
            "outputs": [{"file": f"evidence/scan_{cid}_{i}.txt", "sha256": _sha_file(art)}],
            "prevEntrySha256": (prev and _sha_text(prev)) or "",
        }
        line = json.dumps(entry, separators=(",", ":"))
        lines.append(line); prev = line
    (root / "evidence" / "evidence-manifest.jsonl").write_text(
        "".join(l + "\n" for l in lines), encoding="utf-8")

    (root / "findings" / f"F-{cid.upper()}-01.md").write_text(
        f"id: F-{cid.upper()}-01\n"
        f"title: Exposed service at {site}\n"
        "severity: High\nworkstream: network\n"
        "cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n", encoding="utf-8")
    return root


def run_demo(workdir: Path) -> dict:
    # Resolve to an absolute path: the trust file stores pubkey paths that the aggregator resolves
    # against the trust file's own folder, so a relative workdir would otherwise appear twice.
    workdir = Path(workdir).resolve()
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)

    collectors = [
        ("collector-a", ["10.10.0.0/24"], [], "HQ-VLAN10"),
        ("collector-b", ["10.20.0.0/24"], ["10.20.5.9"], "DC-VLAN20"),
    ]
    trust = {"schema": "axoltek.collector-trust/1", "collectors": []}
    bundles = []
    for cid, cidrs, hosts, site in collectors:
        eng = build_engagement(workdir / cid, cid, cidrs, hosts, site)
        priv, pub = generate_keypair()
        keydir = workdir / "keys" / cid
        keydir.mkdir(parents=True, exist_ok=True)
        save_keypair(priv, pub, keydir / "collector.key", keydir / "collector.pub")
        trust["collectors"].append({"id": cid, "pubkey": str(keydir / "collector.pub")})
        bp = bundle.export_bundle(eng, cid, workdir / "inbox", site=site,
                                  private_key_path=keydir / "collector.key")
        bundles.append(bp)
        print(f"  [collector] {cid} ({site}) -> signed bundle {bp.name}")

    # tampered third bundle to prove quarantine
    import tarfile as _t
    ex = workdir / "_tmp_tamper"; ex.mkdir()
    with _t.open(bundles[0], "r:gz") as t:
        t.extractall(ex, filter="data")
    (ex / "evidence" / "scan_collector-a_1.txt").write_text("FORGED EVIDENCE", encoding="utf-8")
    tampered = workdir / "inbox" / "collector-a-TAMPERED.tgz"
    with _t.open(tampered, "w:gz") as t:
        for p in sorted(ex.rglob("*")):
            if p.is_file():
                t.add(p, arcname=p.relative_to(ex).as_posix())
    shutil.rmtree(ex)
    print(f"  [attacker] forged a tampered copy: {tampered.name} (must be quarantined)")

    trust_file = workdir / "collectors.trust.json"
    trust_file.write_text(json.dumps(trust, indent=2), encoding="utf-8")

    print("\n  [aggregator] verifying signatures + chains, merging, building ONE report...\n")
    result = aggregate.aggregate_bundles(
        bundles + [tampered], trust_file, workdir / "merged", build_report=True, render_html=True)

    print("  Accepted collectors:")
    for a in result["accepted"]:
        print(f"    - {a['collectorId']} ({a['site']}): {a['evidenceEntryCount']} evidence entries, "
              f"cidrs={a['cidrs']} hosts={a['hosts']}")
    print("  Quarantined bundles:")
    for q in result["quarantined"]:
        print(f"    - {q['bundle']} (collector={q['collectorId']}): {q['errors']}")

    agg = result["summary"]["aggregateChain"]
    print(f"\n  Aggregate evidence chain: {agg['entries']} entries, intact={agg['intact']}")
    model = json.loads(Path(result["reportModel"]).read_text(encoding="utf-8"))
    print(f"  Unified report: {model['findings_summary']['total']} findings "
          f"(critical={model['findings_summary']['critical']}, high={model['findings_summary']['high']})")
    print(f"  Coverage CIDRs (union of sites): {model['coverage']['in_scope_cidrs']}")
    print(f"  Evidence integrity: {model['evidence_integrity']['total_evidence_entries']} entries, "
          f"head={str(model['evidence_integrity']['chain_head_hash'])[:16]}...")
    print(f"\n  report-model.json: {result['reportModel']}")
    if result.get("reportHtml"):
        print(f"  posture-report.html: {result['reportHtml']}")
        print(f"  posture-report.md:   {result['reportMd']}")
    elif result.get("renderWarning"):
        print(f"  (HTML render skipped: {result['renderWarning']})")
    return result


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        prog="python -m axoltek.distributed.demo",
        description="Offline two-collector demo: builds two signed collector bundles plus one "
                    "tampered copy, then verifies, merges and builds one report. No live scanning "
                    "and no network. The work folder is deleted and re-created on every run.")
    ap.add_argument("workdir", nargs="?", default="./_distributed-demo",
                    help="scratch folder for the demo (default: ./_distributed-demo)")
    args = ap.parse_args(argv)
    print("=== Axoltek Distributed Scanning — Two-Collector Demo ===\n")
    res = run_demo(Path(args.workdir))
    ok = (len(res["accepted"]) == 2 and len(res["quarantined"]) == 1
          and res["summary"]["aggregateChain"]["intact"])
    print("\n=== DEMO " + ("PASSED" if ok else "FAILED") + " ===")
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())

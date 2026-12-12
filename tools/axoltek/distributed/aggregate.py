# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Aggregator: ingest verified collector bundles, merge, and build one unified report.

The aggregator performs NO active scanning and needs no scope authorization — it only reads bundles
collectors produced. For each bundle it:
  1. verifies signature + content digest + evidence chain (bundle.verify_bundle);
  2. preserves that collector's chain verbatim under evidence/collectors/<id>/ (never re-hashed);
  3. namespaces assets/<id>/ and copies findings/ (prefixed) so nothing collides;
  4. appends an AGGREGATE pointer entry (axoltek.evidence-aggregate/1) to the merged chain —
     a new chain the aggregator owns, referencing each source line by {collectorId, sourceSeq,
     sourceLineSha256}, so the merged manifest is readable WITHOUT rewriting any signed chain.
Before the report it runs the offline matching steps centrally over the merged dir
(run_central_matching: host_vuln_match -> eol -> hardening_rules; they read ``assets/**``, so every
collector's namespaced inventory is seen in one pass). Then it runs the UNCHANGED build_report_model once
over the merged engagement dir, and adds a coverage-by-collector section. A bundle that fails
verification is quarantined and excluded.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from axoltek.distributed.bundle import verify_bundle
from axoltek.distributed.chain_verify import verify_chain

AGGREGATE_ENTRY_SCHEMA = "axoltek.evidence-aggregate/1"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest().lower()


def load_trust_map(trust_file: Union[str, Path]) -> Dict[str, str]:
    """Load {collectorId: publicKeyPath} from aggregator/collectors.trust.json.

    Schema: {"schema":"axoltek.collector-trust/1","collectors":[{"id":..,"pubkey":..}, ...]}.
    Relative pubkey paths resolve against the trust file's directory.
    """
    tf = Path(trust_file)
    data = json.loads(tf.read_text(encoding="utf-8"))
    out: Dict[str, str] = {}
    for c in data.get("collectors", []):
        cid = str(c.get("id", "")).strip()
        pk = str(c.get("pubkey", "")).strip()
        if not cid or not pk:
            continue
        pkp = Path(pk)
        if not pkp.is_absolute():
            pkp = tf.parent / pkp
        out[cid] = str(pkp)
    return out


@dataclass
class IngestOutcome:
    collector_id: Optional[str]
    bundle: str
    accepted: bool
    errors: List[str] = field(default_factory=list)
    entry_count: int = 0
    site: str = ""
    cidrs: List[str] = field(default_factory=list)
    hosts: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "collectorId": self.collector_id, "bundle": self.bundle, "accepted": self.accepted,
            "errors": self.errors, "evidenceEntryCount": self.entry_count, "site": self.site,
            "cidrs": self.cidrs, "hosts": self.hosts,
        }


class Aggregator:
    """Builds a merged engagement directory from verified collector bundles."""

    def __init__(self, merged_dir: Union[str, Path]):
        self.merged = Path(merged_dir)
        (self.merged / "evidence" / "collectors").mkdir(parents=True, exist_ok=True)
        (self.merged / "assets").mkdir(parents=True, exist_ok=True)
        (self.merged / "findings").mkdir(parents=True, exist_ok=True)
        self._agg_lines: List[str] = []
        self._prev_text = ""
        self._seq = 1
        self._coverage: List[Dict[str, Any]] = []
        self._union_cidrs: List[str] = []
        self._union_hosts: List[str] = []
        self._identity: Dict[str, Any] = {}

    def _append_aggregate_entry(self, entry: Dict[str, Any]) -> None:
        entry = dict(entry)
        entry["seq"] = self._seq
        entry["prevEntrySha256"] = self._prev_text and _sha256_text(self._prev_text) or ""
        line = json.dumps(entry, separators=(",", ":"), sort_keys=True)
        self._agg_lines.append(line)
        self._prev_text = line
        self._seq += 1

    def ingest(self, bundle_path: Union[str, Path], trust_map: Dict[str, Union[str, Path]],
               allow_unsigned: bool = False) -> IngestOutcome:
        bundle_path = Path(bundle_path)
        with tempfile.TemporaryDirectory() as td:
            res = verify_bundle(bundle_path, trust_map, Path(td) / "x", allow_unsigned=allow_unsigned)
            if not res.ok:
                return IngestOutcome(res.collector_id, bundle_path.name, False, res.errors)

            cid = res.collector_id
            src = res.extracted_dir
            manifest = res.manifest or {}

            # 2: preserve this collector's chain + evidence files verbatim under a namespace.
            dest_ev = self.merged / "evidence" / "collectors" / cid
            if dest_ev.exists():
                return IngestOutcome(cid, bundle_path.name, False,
                                     [f"collector '{cid}' already ingested (duplicate bundle)"])
            src_ev = src / "evidence"
            if src_ev.is_dir():
                shutil.copytree(src_ev, dest_ev)
            else:
                dest_ev.mkdir(parents=True, exist_ok=True)

            # Re-verify the preserved copy in its new location (defense in depth).
            preserved_manifest = dest_ev / "evidence-manifest.jsonl"
            pres = verify_chain(preserved_manifest, engagement_root=src, check_files=False)
            # (file re-check already done in verify_bundle against src; links must still hold here)
            if not pres.intact:
                shutil.rmtree(dest_ev, ignore_errors=True)
                return IngestOutcome(cid, bundle_path.name, False,
                                     ["preserved chain failed re-verification after copy"])

            # 3: namespace assets + copy findings (prefixed, flat so build_report_model globs them).
            src_assets = src / "assets"
            if src_assets.is_dir():
                shutil.copytree(src_assets, self.merged / "assets" / cid, dirs_exist_ok=True)
            src_findings = src / "findings"
            copied_findings = 0
            if src_findings.is_dir():
                for f in sorted(src_findings.glob("*.md")):
                    if f.name.startswith("_"):
                        continue
                    (self.merged / "findings" / f"{cid}__{f.name}").write_text(
                        self._attribute_finding(f.read_text(encoding="utf-8"), cid, manifest.get("site", "")),
                        encoding="utf-8")
                    copied_findings += 1

            # 4: append one aggregate pointer entry per source evidence line.
            src_lines = [ln for ln in preserved_manifest.read_text(encoding="utf-8").splitlines()
                         if ln.strip()] if preserved_manifest.exists() else []
            for i, ln in enumerate(src_lines, start=1):
                src_entry = json.loads(ln)
                self._append_aggregate_entry({
                    "schema": AGGREGATE_ENTRY_SCHEMA,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "collectorId": cid,
                    "site": manifest.get("site", ""),
                    "sourceSeq": src_entry.get("seq", i),
                    "sourceLineSha256": _sha256_text(ln),
                    "sourceManifest": f"evidence/collectors/{cid}/evidence-manifest.jsonl",
                    # expose sha256 so build_report_model's evidence_integrity.chain_head_hash populates
                    "sha256": _sha256_text(ln),
                })

            # capture scope/identity for the merged scope + coverage
            scope_src = src / "scope.json"
            cidrs: List[str] = []
            hosts: List[str] = []
            if scope_src.exists():
                try:
                    sc = json.loads(scope_src.read_text(encoding="utf-8-sig"))
                    cidrs = [str(x) for x in (sc.get("inScopeCidrs") or [])]
                    hosts = [str(x) for x in (sc.get("inScopeHosts") or [])]
                    for k in ("engagementId", "companyName", "authorizedBy", "engagement"):
                        if k in sc and k not in self._identity:
                            self._identity[k] = sc[k]
                except Exception:
                    pass
            for c in cidrs:
                if c not in self._union_cidrs:
                    self._union_cidrs.append(c)
            for h in hosts:
                if h not in self._union_hosts:
                    self._union_hosts.append(h)

            site = str(manifest.get("site", ""))
            self._coverage.append({
                "collectorId": cid, "site": site, "cidrs": cidrs, "hosts": hosts,
                "evidenceEntryCount": len(src_lines), "findingsCopied": copied_findings,
                "accepted": True,
            })
            return IngestOutcome(cid, bundle_path.name, True, [], len(src_lines), site, cidrs, hosts)

    @staticmethod
    def _attribute_finding(text: str, cid: str, site: str) -> str:
        """Prepend provenance lines (flattened key: value) so each finding names its origin."""
        cid_clean = str(cid).replace("\r", " ").replace("\n", " ").strip()
        site_clean = str(site).replace("\r", " ").replace("\n", " ").strip()
        return f"source_collector: {cid_clean}\nsite: {site_clean}\n{text}"

    def finalize(self, quarantined: List[IngestOutcome]) -> Dict[str, Any]:
        """Write the merged evidence chain, merged scope.json, and the aggregate summary."""
        # merged aggregate chain
        chain_path = self.merged / "evidence" / "evidence-manifest.jsonl"
        chain_path.write_text("".join(ln + "\n" for ln in self._agg_lines), encoding="utf-8")

        # self-check: the aggregate chain we just wrote must itself be link/seq intact
        self_chain = verify_chain(chain_path, engagement_root=self.merged, check_files=False)

        # merged scope.json (union of accepted slices + inherited identity)
        merged_scope = dict(self._identity)
        merged_scope["inScopeCidrs"] = self._union_cidrs
        merged_scope["inScopeHosts"] = self._union_hosts
        merged_scope["distributedAggregate"] = True
        (self.merged / "scope.json").write_text(json.dumps(merged_scope, indent=2), encoding="utf-8")

        summary = {
            "schema": "axoltek.aggregate-summary/1",
            "generatedAt": datetime.now(timezone.utc).isoformat(),
            "collectorsAccepted": [c for c in self._coverage],
            "collectorsQuarantined": [q.to_dict() for q in quarantined],
            "aggregateChain": {
                "entries": len(self._agg_lines),
                "intact": self_chain.intact,
                "errors": self_chain.errors,
            },
            "coverage": {
                "cidrs": self._union_cidrs, "hosts": self._union_hosts,
                "collectorCount": len(self._coverage),
            },
        }
        (self.merged / "evidence" / "aggregate-summary.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8")
        return summary


# --------------------------------------------------------------------------- central matching hook
# CREDENTIALED-DEPTH-DESIGN.md section 8: aggregators run steps 6-8 (host_vuln_match, eol, hardening_rules)
# after the merge. All three are offline (no target contact, no credentials read) and read ``assets/**``, so
# the namespaced ``assets/<collectorId>/`` copies are all evaluated together. Collectors may also have run
# them locally (the runner does by default): after a central step that really evaluated, the collector
# copies of that step's findings (``<collectorId>__f-vuln-cred-NN*.md`` etc.) for the hosts / platforms the
# central step re-assessed are renamed to ``*.md.superseded`` so the merged report holds one copy. Copies
# for hosts the central step could NOT evaluate (no data for that source) are kept, mirroring the steps'
# own carry-forward rule.

MatchStep = Tuple[str, Callable[[str, Optional[Path]], Dict[str, Any]]]

SUPERSEDED_SUFFIX = ".superseded"
# Temporary unprefixed copies of collector banner findings, so host_vuln_match's own ``f-vuln-[0-9]*.md`` /
# ``f-vuln-*.md`` globs (potential explanations, known asset keys) see them. Removed after the step.
_STAGE_PREFIX = "f-vuln-0aggstage"


def _skip_if_own_module_missing(exc: ModuleNotFoundError, module: str, label: str) -> Dict[str, Any]:
    """Same convention as host_vuln_match.rematch_engagement: only the step's own module being absent is a
    benign skip; a missing dependency or broken import deeper inside is a real failure."""
    if exc.name != module:
        raise exc
    return {"_skipped": True, "note": f"{label} not available in this build ({module})"}


def _stage_collector_vuln_findings(merged: Path) -> List[Path]:
    """Copy every ``<cid>__f-vuln-*.md`` to an unprefixed ``f-vuln-0aggstage<n>.md`` (see _STAGE_PREFIX)."""
    fdir = merged / "findings"
    _unstage(fdir)   # a crashed earlier run must not leave staged copies behind
    staged: List[Path] = []
    if not fdir.is_dir():
        return staged
    for n, p in enumerate(sorted(fdir.glob("*__f-vuln-*.md")), start=1):
        try:
            dst = fdir / f"{_STAGE_PREFIX}{n:04d}.md"
            dst.write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            staged.append(dst)
        except (OSError, UnicodeDecodeError):
            continue
    return staged


def _unstage(fdir: Path) -> None:
    if not fdir.is_dir():
        return
    for p in fdir.glob(f"{_STAGE_PREFIX}*.md"):
        try:
            p.unlink()
        except OSError:
            pass


def _step_host_vuln_match(merged: str, cache_dir: Optional[Path]) -> Dict[str, Any]:
    try:
        from axoltek.intel.host_vuln_match import write_host_vuln_findings
    except ModuleNotFoundError as exc:
        return _skip_if_own_module_missing(exc, "axoltek.intel.host_vuln_match", "credentialed vulnerability check")
    m = Path(merged)
    _stage_collector_vuln_findings(m)
    try:
        return write_host_vuln_findings(merged, cache_dir=cache_dir)
    finally:
        _unstage(m / "findings")


def _step_eol(merged: str, cache_dir: Optional[Path]) -> Dict[str, Any]:
    try:
        from axoltek.intel.eol import write_eol_findings
    except ModuleNotFoundError as exc:
        return _skip_if_own_module_missing(exc, "axoltek.intel.eol", "end-of-life check")
    return write_eol_findings(merged, cache_dir=cache_dir)


def _step_hardening_rules(merged: str, cache_dir: Optional[Path]) -> Dict[str, Any]:
    try:
        from axoltek.patch.hardening_rules import write_hardening_findings
    except ModuleNotFoundError as exc:
        return _skip_if_own_module_missing(exc, "axoltek.patch.hardening_rules", "hardening check")
    return write_hardening_findings(merged)


# ---- supersede collector copies after a central step that really evaluated

_DONE_NOTE_KEYS = {
    "host_vuln_match": "vulndata.match_done",
    "eol": "vulndata.eol_done",
    "hardening_rules": "harden.note_done",
}


def _kv(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return out
    for line in text.lstrip("﻿").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out.setdefault(k.strip(), v.strip())
    return out


def _source_family(src: Any) -> str:
    s = str(src or "").strip().lower()
    return "osv" if s.startswith("osv") else s


def _key_ip(asset_key: str, marker_re: str) -> Optional[str]:
    m = re.search(marker_re, asset_key or "", re.IGNORECASE)
    return asset_key[:m.start()].strip() if m and m.start() > 0 else None


def _hvm_superseded(merged: Path) -> Callable[[Dict[str, str]], bool]:
    """A collector copy is superseded when the central status re-assessed that host for that source family."""
    evaluated: Dict[str, set] = {}
    try:
        doc = json.loads((merged / "assets" / "host-vuln-status.json").read_text(encoding="utf-8"))
        for h in doc.get("hosts") or []:
            if isinstance(h, dict) and h.get("ip"):
                evaluated[str(h["ip"])] = {_source_family(s) for s in h.get("evaluated_sources") or []}
    except (OSError, ValueError, AttributeError):
        pass

    def _pred(kv: Dict[str, str]) -> bool:
        ip = _key_ip(kv.get("asset_key", ""), r":CVE-\d{4}-\d{4,7}(?::|$)")
        fam = _source_family(kv.get("match_source"))
        return bool(ip and fam and fam in evaluated.get(ip, set()))
    return _pred


def _eol_superseded(res: Dict[str, Any]) -> Callable[[Dict[str, str]], bool]:
    """Central eol (index present) re-assessed every credentialed host it listed."""
    ips = {str(h.get("ip")) for h in res.get("hosts") or [] if isinstance(h, dict) and h.get("ip")}

    def _pred(kv: Dict[str, str]) -> bool:
        ip = _key_ip(kv.get("asset_key", ""), r":eol:")
        return bool(ip and ip in ips)
    return _pred


def _harden_superseded(res: Dict[str, Any]) -> Callable[[Dict[str, str]], bool]:
    """Central hardening re-assessed a rule when any host of its platform was listed for it."""
    covered = set()
    for rid, buckets in (res.get("results") or {}).items():
        if isinstance(buckets, dict) and any(buckets.get(s) for s in ("fail", "pass", "not_evaluated",
                                                                         "not_applicable")):
            covered.add(str(rid))

    def _pred(kv: Dict[str, str]) -> bool:
        return kv.get("check_id", "") in covered and kv.get("asset_key", "") == f"rule:{kv.get('check_id', '')}"
    return _pred


_COLLECTOR_COPY_GLOBS = {
    "host_vuln_match": "*__f-vuln-cred-[0-9]*.md",
    "eol": "*__f-eol-[0-9]*.md",
    "hardening_rules": "*__f-harden-[0-9]*.md",
}


def supersede_collector_copies(merged_dir: Union[str, Path], step: str, res: Dict[str, Any]) -> List[str]:
    """Rename collector copies of ``step``'s findings that the central run re-assessed to ``*.md.superseded``.

    Only when the central step really evaluated (its "done" note key); a skip / no-data run keeps every
    collector copy. Returns the renamed file names (original names)."""
    if step not in _COLLECTOR_COPY_GLOBS or res.get("note_key") != _DONE_NOTE_KEYS.get(step):
        return []
    merged = Path(merged_dir)
    fdir = merged / "findings"
    if not fdir.is_dir():
        return []
    if step == "host_vuln_match":
        pred = _hvm_superseded(merged)
    elif step == "eol":
        pred = _eol_superseded(res)
    else:
        pred = _harden_superseded(res)
    out: List[str] = []
    for p in sorted(fdir.glob(_COLLECTOR_COPY_GLOBS[step])):
        if not pred(_kv(p)):
            continue
        try:
            p.replace(p.with_name(p.name + SUPERSEDED_SUFFIX))
            out.append(p.name)
        except OSError:
            continue
    return out


CENTRAL_MATCH_STEPS: Tuple[MatchStep, ...] = (
    ("host_vuln_match", _step_host_vuln_match),
    ("eol", _step_eol),
    ("hardening_rules", _step_hardening_rules),
)


def _one_line(text: Any, cap: int = 200) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= cap else s[: cap - 3] + "..."


def run_central_matching(merged_dir: Union[str, Path], *, cache_dir: Optional[Union[str, Path]] = None,
                         steps: Optional[Sequence[MatchStep]] = None) -> List[Dict[str, Any]]:
    """Run the offline matching steps over the merged engagement, in contract order.

    Each step is isolated: a failure is recorded and the next step still runs. Returns
    ``[{"step", "ok", "note", "findings", "supersededCollectorCopies"}]`` where ``ok`` is True (ran), None
    (the step returned ``{"_skipped": True}``: its own module is not in this build) or False (raised; this
    includes a ModuleNotFoundError for anything other than the step's own module). After a step that really
    evaluated, collector copies of its findings it re-assessed are renamed (supersede_collector_copies).
    ``steps`` is injectable for tests."""
    merged = str(Path(merged_dir))
    cdir = Path(cache_dir) if cache_dir else None
    out: List[Dict[str, Any]] = []
    for name, fn in (CENTRAL_MATCH_STEPS if steps is None else tuple(steps)):
        try:
            res = fn(merged, cdir) or {}
            if res.get("_skipped") is True:
                out.append({"step": name, "ok": None, "note": _one_line(res.get("note", "")), "findings": 0,
                            "supersededCollectorCopies": []})
                continue
            superseded = supersede_collector_copies(merged, name, res)
            out.append({"step": name, "ok": True, "note": _one_line(res.get("note", "")),
                        "findings": len(res.get("findings") or []),
                        "supersededCollectorCopies": superseded})
        except Exception as exc:  # one failing step never stops the next one or the report
            out.append({"step": name, "ok": False, "note": _one_line(f"{type(exc).__name__}: {exc}"),
                        "findings": 0, "supersededCollectorCopies": []})
    return out


def aggregate_bundles(
    bundle_paths: List[Union[str, Path]],
    trust_file: Union[str, Path],
    merged_dir: Union[str, Path],
    allow_unsigned: bool = False,
    build_report: bool = True,
    render_html: bool = False,
    demo_mode: bool = False,
    lang: str = "en",
    central_match: bool = True,
    cache_dir: Optional[Union[str, Path]] = None,
    match_steps: Optional[Sequence[MatchStep]] = None,
) -> Dict[str, Any]:
    """Full aggregator pipeline. Returns a result dict with per-bundle outcomes + the summary.

    build_report=True runs the UNCHANGED build_report_model over the merged dir and writes
    report/report-model.json, exactly as a local engagement would.

    render_html=True additionally runs the UNCHANGED Report v2 engine (build_report_v2) over the
    merged dir to emit posture-report.html + posture-report.md, exactly like a local engagement's
    build-report.ps1. The renderer rebuilds and re-saves report-model.json as its first step, so we
    always (re)inject the `distributed` facts AFTER rendering — the JSON facts core keeps the
    coverage-by-collector section while the HTML is the standard posture report. If the Report v2
    deps (jinja2 etc.) are not importable, rendering is skipped with a recorded warning and the
    verified merge + model still succeed — no synthetic data is ever introduced.

    central_match=True (default) runs run_central_matching over the merged dir after the merge and
    before the report, when at least one bundle was accepted. The steps seal their check results onto
    the merged (aggregate) manifest, so the chain is re-verified afterwards and the summary rewritten.
    """
    trust_map = load_trust_map(trust_file)
    agg = Aggregator(merged_dir)
    accepted: List[IngestOutcome] = []
    quarantined: List[IngestOutcome] = []

    for bp in bundle_paths:
        out = agg.ingest(bp, trust_map, allow_unsigned=allow_unsigned)
        (accepted if out.accepted else quarantined).append(out)

    summary = agg.finalize(quarantined)

    central_steps: List[Dict[str, Any]] = []
    if central_match and accepted:
        central_steps = run_central_matching(merged_dir, cache_dir=cache_dir, steps=match_steps)
        chk = verify_chain(Path(merged_dir) / "evidence" / "evidence-manifest.jsonl",
                           engagement_root=Path(merged_dir), check_files=False)
        # "entries" stays the count of aggregate pointer entries; the sealed check-result snapshots the
        # steps chained on are counted in "manifestEntries" and covered by the re-verified intact flag.
        summary["aggregateChain"] = dict(summary["aggregateChain"], intact=chk.intact, errors=chk.errors,
                                         manifestEntries=chk.entry_count)
        summary["centralMatching"] = central_steps
        (Path(merged_dir) / "evidence" / "aggregate-summary.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8")

    report_model_path = None
    report_html_path = None
    report_md_path = None
    render_warning = None
    if (build_report or render_html) and accepted:
        from axoltek.report.model import build_report_model, save_report_model

        # 1. Render HTML/MD first (the renderer overwrites report-model.json as its step 1).
        if render_html:
            try:
                from axoltek.report.renderer import build_report_v2
                html_p, md_p, _rem = build_report_v2(
                    engagement_dir=merged_dir, demo_mode=demo_mode, lang=lang)
                report_html_path = str(html_p)
                report_md_path = str(md_p)
            except Exception as exc:  # deps missing / render failure must not lose the verified merge
                render_warning = f"HTML render skipped: {type(exc).__name__}: {exc}"

        # 2. (Re)build the facts core and inject the distributed section LAST so it survives.
        model = build_report_model(merged_dir, demo_mode=demo_mode)
        model["distributed"] = {
            "aggregate": True,
            "collectors": summary["collectorsAccepted"],
            "quarantined": summary["collectorsQuarantined"],
            "aggregateChain": summary["aggregateChain"],
        }
        report_model_path = str(Path(merged_dir) / "report" / "report-model.json")
        save_report_model(model, report_model_path)

    return {
        "mergedDir": str(Path(merged_dir)),
        "accepted": [a.to_dict() for a in accepted],
        "quarantined": [q.to_dict() for q in quarantined],
        "summary": summary,
        "reportModel": report_model_path,
        "reportHtml": report_html_path,
        "reportMd": report_md_path,
        "renderWarning": render_warning,
        "centralMatching": central_steps,
    }


if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="Aggregate collector bundles into one unified report.")
    ap.add_argument("--trust", required=True, help="collectors.trust.json")
    ap.add_argument("--merged", required=True, help="output merged engagement dir")
    ap.add_argument("--allow-unsigned", action="store_true", help="accept unsigned bundles (NOT default)")
    ap.add_argument("--no-report", action="store_true", help="merge only; skip build_report_model")
    ap.add_argument("--render-html", action="store_true",
                    help="also render posture-report.html + .md via the Report v2 engine")
    ap.add_argument("--demo-mode", action="store_true", help="pass demo_mode to build_report_model")
    ap.add_argument("--lang", default="en", help="report chrome language for --render-html (default en)")
    ap.add_argument("--no-central-match", action="store_true",
                    help="skip the offline host_vuln_match / eol / hardening_rules pass over the merged dir")
    ap.add_argument("--cache-dir", default=None,
                    help="intel cache folder for the central matching pass (default data/intel-cache)")
    ap.add_argument("bundles", nargs="+", help="collector bundle .tgz paths")
    args = ap.parse_args()

    result = aggregate_bundles(
        args.bundles, args.trust, args.merged,
        allow_unsigned=args.allow_unsigned, build_report=not args.no_report,
        render_html=args.render_html, demo_mode=args.demo_mode, lang=args.lang,
        central_match=not args.no_central_match, cache_dir=args.cache_dir,
    )
    print(json.dumps(result, indent=2))
    # exit non-zero if any bundle was quarantined, so CI/operators notice
    sys.exit(1 if result["quarantined"] else 0)

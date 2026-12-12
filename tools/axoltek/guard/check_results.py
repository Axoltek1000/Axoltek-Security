# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Recorded check results (``evidence/check-results.jsonl``, schema ``axoltek.check-result/1``).

A finding says "something is wrong". A check result says "this check RAN, on n targets, and passed /
failed / errored / was skipped". The gap view needs both: a control with no finding is only "no gap
observed" when a mapped check actually ran and passed; otherwise it is "coverage unknown".

Layout:
  * ``evidence/check-results.jsonl``: live, append-only (FileLock), not anchored itself.
  * ``evidence/check-results/<run_id>__<collector>.jsonl``: one sealed snapshot per collector run,
    chained into the evidence manifest (kind ``check_results``) by :func:`seal_run`.

Result semantics: ``pass`` ran on >= 1 target and found no issue; ``fail`` issue on >= 1 target;
``error`` could not run on any target; ``skipped`` gated or no input; ``n/a`` not applicable.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import secrets
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Union

from axoltek.guard.lock import FileLock

SCHEMA = "axoltek.check-result/1"
RESULTS = ("pass", "fail", "error", "skipped", "n/a")
LIVE_REL = "evidence/check-results.jsonl"
SNAPSHOT_DIR_REL = "evidence/check-results"
MANIFEST_KIND = "check_results"
KEYS_CAP = 5000
NOTE_MAX = 200
RUN_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{6}$")
_CHECK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:+-]{0,127}$")
_COLLECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$")
# Worst first: merging two collectors' latest results for one check keeps the worse one.
_SEVERITY_ORDER = {"fail": 0, "error": 1, "pass": 2, "skipped": 3, "n/a": 4}


def new_run_id(now: Optional[_dt.datetime] = None) -> str:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is not None:
        now = now.astimezone(_dt.timezone.utc)
    return now.strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(3)


def _ts(ts: Optional[_dt.datetime]) -> str:
    ts = ts or _dt.datetime.now(_dt.timezone.utc)
    if ts.tzinfo is not None:
        ts = ts.astimezone(_dt.timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _rel_ok(p: Any) -> bool:
    if not isinstance(p, str) or not p.strip():
        return False
    s = p.replace("\\", "/")
    if s.startswith("/") or (len(s) > 1 and s[1] == ":"):
        return False
    return ".." not in s.split("/")


def _str_list(v: Iterable[Any], cap: int = KEYS_CAP) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for x in v or ():
        s = str(x).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
        if len(out) >= cap:
            break
    return out


def make_record(check_id: str, run_id: str, collector: str, *, result: str, targets_total: int,
                targets_ok: int, passed_asset_keys: Iterable[str] = (), failed_asset_keys: Iterable[str] = (),
                evidence_rel_paths: Iterable[str] = (), note: str = "", collector_version: str = "1.0.0",
                ts: Optional[_dt.datetime] = None) -> Dict[str, Any]:
    """Build (and validate) one check-result record. Raises ValueError on an invalid field."""
    rec = {
        "schema": SCHEMA,
        "check_id": str(check_id),
        "run_id": str(run_id),
        "ts": _ts(ts),
        "collector": str(collector),
        "collector_version": str(collector_version),
        "result": str(result),
        "targets_total": int(targets_total),
        "targets_ok": int(targets_ok),
        "passed_asset_keys": _str_list(passed_asset_keys),
        "failed_asset_keys": _str_list(failed_asset_keys),
        "evidence_rel_paths": [p.replace("\\", "/") for p in _str_list(evidence_rel_paths, 200)],
        "note": " ".join(str(note or "").split())[:NOTE_MAX],
    }
    problem = record_problem(rec)
    if problem:
        raise ValueError(f"invalid check result: {problem}")
    return rec


def record_problem(rec: Any) -> Optional[str]:
    """None when ``rec`` is a valid check-result record; else the name of the first bad field."""
    if not isinstance(rec, dict):
        return "record"
    if rec.get("schema") != SCHEMA:
        return "schema"
    if not isinstance(rec.get("check_id"), str) or not _CHECK_ID_RE.match(rec["check_id"]):
        return "check_id"
    if not isinstance(rec.get("run_id"), str) or not RUN_ID_RE.match(rec["run_id"]):
        return "run_id"
    if not isinstance(rec.get("collector"), str) or not _COLLECTOR_RE.match(rec["collector"]):
        return "collector"
    if rec.get("result") not in RESULTS:
        return "result"
    tt, to = rec.get("targets_total"), rec.get("targets_ok")
    if not isinstance(tt, int) or isinstance(tt, bool) or tt < 0:
        return "targets_total"
    if not isinstance(to, int) or isinstance(to, bool) or to < 0 or to > tt:
        return "targets_ok"
    for k in ("passed_asset_keys", "failed_asset_keys"):
        v = rec.get(k, [])
        if not isinstance(v, list) or len(v) > KEYS_CAP or not all(isinstance(x, str) for x in v):
            return k
    ev = rec.get("evidence_rel_paths", [])
    if not isinstance(ev, list) or not all(_rel_ok(x) for x in ev):
        return "evidence_rel_paths"
    if not isinstance(rec.get("note", ""), str) or len(rec.get("note", "")) > NOTE_MAX:
        return "note"
    if not isinstance(rec.get("ts"), str) or not rec["ts"]:
        return "ts"
    return None


def _line(rec: Dict[str, Any]) -> str:
    return json.dumps(rec, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def append_check_results(engagement_dir: Union[str, Path], records: Iterable[Dict[str, Any]]) -> int:
    """Validate and append records to the live file under FileLock. Invalid records raise ValueError
    before anything is written. Returns the number of lines written."""
    recs = list(records or [])
    for r in recs:
        problem = record_problem(r)
        if problem:
            raise ValueError(f"invalid check result: {problem}")
    if not recs:
        return 0
    live = Path(engagement_dir) / LIVE_REL
    live.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(live.with_name(live.name + ".lock"), timeout=5.0):
        with open(live, "a", encoding="utf-8", newline="\n") as f:
            for r in recs:
                f.write(_line(r) + "\n")
            f.flush()
    return len(recs)


def append_check_result(engagement_dir: Union[str, Path], check_id: str, run_id: str, targets_total: int,
                        targets_ok: int, result: str, evidence_rel_paths: Iterable[str] = (),
                        collector: str = "", version: str = "1.0.0", *,
                        passed_asset_keys: Iterable[str] = (), failed_asset_keys: Iterable[str] = (),
                        note: str = "", ts: Optional[_dt.datetime] = None) -> Dict[str, Any]:
    """Convenience: build one record and append it to the live file. Returns the record. The run's lines
    are chained into the evidence manifest when the collector calls :func:`seal_run` at the end."""
    rec = make_record(check_id, run_id, collector, result=result, targets_total=targets_total,
                      targets_ok=targets_ok, passed_asset_keys=passed_asset_keys,
                      failed_asset_keys=failed_asset_keys, evidence_rel_paths=evidence_rel_paths,
                      note=note, collector_version=version, ts=ts)
    append_check_results(engagement_dir, [rec])
    return rec


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return out
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if record_problem(obj) is None:
            out.append(obj)
    return out


def snapshot_rel(run_id: str, collector: str) -> str:
    if not RUN_ID_RE.match(str(run_id)) or not _COLLECTOR_RE.match(str(collector)):
        raise ValueError("invalid run_id or collector")
    return f"{SNAPSHOT_DIR_REL}/{run_id}__{collector}.jsonl"


def seal_run(engagement_dir: Union[str, Path], run_id: str, collector: str) -> Optional[str]:
    """Write ``evidence/check-results/<run_id>__<collector>.jsonl`` with that run's live lines, chain it
    into the evidence manifest (kind ``check_results``) and return its sha256 (None if no lines)."""
    from axoltek.guard.evidence import write_anchored
    rel = snapshot_rel(run_id, collector)
    eng = Path(engagement_dir)
    live = eng / LIVE_REL
    if not live.exists():
        return None
    with FileLock(live.with_name(live.name + ".lock"), timeout=5.0):
        recs = [r for r in _read_jsonl(live) if r.get("run_id") == run_id and r.get("collector") == collector]
    if not recs:
        return None
    data = "".join(_line(r) + "\n" for r in recs).encode("utf-8")
    return write_anchored(eng, rel, data, MANIFEST_KIND)


def load_check_results(engagement_dir: Union[str, Path]) -> List[Dict[str, Any]]:
    """Live file + ``evidence/check-results/**/*.jsonl`` (also distributed layouts), de-duplicated,
    invalid lines dropped, ordered by (ts, run_id, check_id, collector)."""
    eng = Path(engagement_dir)
    seen: Set[str] = set()
    out: List[Dict[str, Any]] = []
    paths = [eng / LIVE_REL]
    snap = eng / SNAPSHOT_DIR_REL
    if snap.is_dir():
        paths.extend(sorted(snap.rglob("*.jsonl")))
    for p in paths:
        if not p.is_file():
            continue
        for r in _read_jsonl(p):
            sig = _line(r)
            if sig not in seen:
                seen.add(sig)
                out.append(r)
    out.sort(key=lambda r: (r.get("ts", ""), r.get("run_id", ""), r.get("check_id", ""), r.get("collector", "")))
    return out


def _latest_per_collector(records: Iterable[Dict[str, Any]]) -> Dict[tuple, Dict[str, Any]]:
    best: Dict[tuple, Dict[str, Any]] = {}
    for r in records or []:
        if record_problem(r) is not None:
            continue
        key = (r["check_id"], r["collector"])
        cur = best.get(key)
        if cur is None or (r["ts"], r["run_id"]) >= (cur["ts"], cur["run_id"]):
            best[key] = r
    return best


def latest_by_check(records: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """check_id -> merged view of the most recent record per (check_id, collector). Worst result wins
    (fail > error > pass > skipped > n/a); asset keys and evidence paths are unioned, target counts
    summed, ``collectors`` lists the contributing collectors."""
    merged: Dict[str, Dict[str, Any]] = {}
    for (cid, _col), r in sorted(_latest_per_collector(records).items()):
        m = merged.get(cid)
        if m is None:
            m = dict(r)
            m["collectors"] = [r["collector"]]
            merged[cid] = m
            continue
        if _SEVERITY_ORDER[r["result"]] < _SEVERITY_ORDER[m["result"]]:
            m["result"] = r["result"]
        m["targets_total"] += r["targets_total"]
        m["targets_ok"] += r["targets_ok"]
        for k in ("passed_asset_keys", "failed_asset_keys", "evidence_rel_paths"):
            m[k] = _str_list(list(m.get(k, [])) + list(r.get(k, [])), KEYS_CAP)
        if (r["ts"], r["run_id"]) > (m["ts"], m["run_id"]):
            m["ts"], m["run_id"] = r["ts"], r["run_id"]
        m["collectors"].append(r["collector"])
    return merged


def passed_fingerprints(engagement_dir: Union[str, Path]) -> Set[str]:
    """lifecycle fingerprint(check_id, key) for every passed asset key of the latest records (a key that
    any latest record lists as failed is excluded)."""
    from axoltek.lifecycle.store import fingerprint
    out: Set[str] = set()
    for cid, m in latest_by_check(load_check_results(engagement_dir)).items():
        failed = set(m.get("failed_asset_keys", []))
        for k in m.get("passed_asset_keys", []):
            if k not in failed:
                out.add(fingerprint(cid, k))
    return out


def verify_check_results(engagement_dir: Union[str, Path]) -> Dict[str, Any]:
    """{"lines", "anchored", "unanchored"}: live lines that are (or are not) present in a snapshot whose
    bytes match a ``check_results`` manifest entry."""
    eng = Path(engagement_dir)
    anchored_hashes: Set[str] = set()
    mf = eng / "evidence" / "evidence-manifest.jsonl"
    if mf.exists():
        for ln in mf.read_text(encoding="utf-8").splitlines():
            try:
                obj = json.loads(ln)
            except ValueError:
                continue
            if isinstance(obj, dict) and obj.get("kind") == MANIFEST_KIND:
                anchored_hashes.add(str(obj.get("sha256")))
    from axoltek.guard.evidence import sha256_file
    anchored_lines: Set[str] = set()
    snap = eng / SNAPSHOT_DIR_REL
    if snap.is_dir():
        for p in sorted(snap.rglob("*.jsonl")):
            try:
                if sha256_file(p) not in anchored_hashes:
                    continue
            except OSError:
                continue
            for r in _read_jsonl(p):
                anchored_lines.add(_line(r))
    live = _read_jsonl(eng / LIVE_REL)
    n_anchored = sum(1 for r in live if _line(r) in anchored_lines)
    return {"lines": len(live), "anchored": n_anchored, "unanchored": len(live) - n_anchored}

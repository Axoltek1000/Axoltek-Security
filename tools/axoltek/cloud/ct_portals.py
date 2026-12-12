# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""S-1 forgotten-portal discovery from Certificate Transparency logs - GATED STUB.

Roadmap S-1 / WS-discovery request 6: CT-log discovery is public-internet reconnaissance, so it
runs only for domains whose ownership is verified (OWN, ``axoltek.ownership.verify``) with a
valid record made with the engagement's CURRENT token and less than 30 days old.

This module is a stub on purpose:
  * it never contacts a CT log by itself - there is no built-in network fetcher. A caller must
    inject ``fetcher(domain) -> iterable of {"hostname", "first_seen", "issuer"}`` (for example
    an operator-reviewed client for a CT search service); without one every domain is
    reported ``not_assessed``;
  * unverified domains are refused before any fetcher call;
  * returned hostnames must be the verified domain or one of its subdomains (anything else is
    dropped), so a misbehaving fetcher cannot widen scope.

Output contract (``<engagement>/assets/ct-portal-candidates.json``)::

    {"schema": "axoltek.ct-portal-candidates/1", "generated_at": iso, "status": "assessed|not_assessed",
     "refused": [{"domain", "reason"}],
     "candidates": [{"hostname", "first_seen", "issuer", "verified_owner_domain"}]}

Candidates are leads for a human to review (and to add to scope deliberately); nothing scans them.

Command line (read-only, offline)::

    python -m axoltek.cloud.ct_portals <engagement> [--ct-export FILE] [--no-write]

The CLI never contacts a CT log either. ``--ct-export`` reads a JSON file of CT records the operator
saved beforehand (for example an export from a CT search service, opened in a browser and saved);
``export_file_fetcher`` turns it into the injected fetcher, so the same gate applies: unverified
domains are refused before the file is consulted and out-of-domain names are dropped. Without
``--ct-export`` the run records every domain as ``not_assessed``.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

SCHEMA = "axoltek.ct-portal-candidates/1"
OUT_REL = Path("assets") / "ct-portal-candidates.json"
_HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

Fetcher = Callable[[str], Iterable[Dict[str, Any]]]


def _norm(name: Any) -> str:
    return str(name or "").strip().rstrip(".").lower().lstrip("*.")


def verified_domains(scope: Dict[str, Any], engagement_dir: Path, now: Optional[datetime] = None) -> Dict[str, str]:
    """Domains in scope (inScopeDomains + ownership.domains) with a valid ownership record.

    Returns ``{domain: ""}`` for verified ones and ``{domain: reason}`` for refused ones.
    """
    from axoltek.ownership import verify as ov

    now = now or datetime.now(timezone.utc)
    token = ov.scope_token(scope)
    cache = ov.load_cache(Path(engagement_dir))
    recs = ov._valid_records(cache, token, now) if token else []
    names: List[str] = []
    own = scope.get("ownership") if isinstance(scope.get("ownership"), dict) else {}
    for d in list(scope.get("inScopeDomains") or []) + list(own.get("domains") or []):
        n = _norm(d)
        if n and _HOST_RE.match(n) and n not in names:
            names.append(n)
    out: Dict[str, str] = {}
    for n in names:
        if not token:
            out[n] = ("scope.json has no ownership.token. In the app, open AI-Adversary Defence > Ownership verification (public targets) and press Create token (if missing), then press Check "
                      "(Advanced: Test-Ownership.ps1 -NewToken, then -Verify)")
        elif any(r.get("kind") == "domain" and _norm(r.get("subject"))
                 and (n == _norm(r.get("subject")) or n.endswith("." + _norm(r.get("subject"))))
                 for r in recs):
            out[n] = ""
        else:
            out[n] = "no valid (< 30 days) domain ownership record for this domain"
    return out


def discover_ct_candidates(scope: Dict[str, Any], engagement_dir: Path, fetcher: Optional[Fetcher] = None,
                           now: Optional[datetime] = None, write: bool = True, max_per_domain: int = 2000) -> Dict[str, Any]:
    """Gated CT-log candidate discovery. See the module docstring for the safety rules."""
    now = now or datetime.now(timezone.utc)
    decisions = verified_domains(scope, engagement_dir, now)
    refused = [{"domain": d, "reason": r} for d, r in decisions.items() if r]
    allowed = [d for d, r in decisions.items() if not r]
    candidates: List[Dict[str, Any]] = []
    status = "not_assessed"
    if fetcher is not None and allowed:
        status = "assessed"
        seen = set()
        for dom in allowed:
            count = 0
            for item in fetcher(dom) or []:
                if count >= max_per_domain:
                    break
                if not isinstance(item, dict):
                    continue
                host = _norm(item.get("hostname"))
                if not host or not _HOST_RE.match(host) or not (host == dom or host.endswith("." + dom)):
                    continue  # never widen beyond the verified domain
                if host in seen:
                    continue
                seen.add(host)
                count += 1
                candidates.append({"hostname": host, "first_seen": str(item.get("first_seen") or "")[:40],
                                   "issuer": str(item.get("issuer") or "")[:200], "verified_owner_domain": dom})
    elif fetcher is None and allowed:
        refused.extend({"domain": d, "reason": "no CT fetcher configured (stub: nothing was queried)"} for d in allowed)
    doc = {"schema": SCHEMA, "generated_at": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
           "status": status, "refused": refused, "candidates": candidates}
    if write:
        p = Path(engagement_dir) / OUT_REL
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return doc


def _names_from_record(rec: Dict[str, Any]) -> List[str]:
    """Hostnames in one exported CT record: ``hostname``, ``common_name`` and ``name_value``
    (crt.sh-style exports put several names in ``name_value``, one per line)."""
    out: List[str] = []
    for key in ("hostname", "common_name", "name_value"):
        for part in str(rec.get(key) or "").replace(",", "\n").splitlines():
            n = _norm(part)
            if n and n not in out:
                out.append(n)
    return out


def export_file_fetcher(path: Path) -> Fetcher:
    """Fetcher backed by a saved CT export (JSON list of records, or ``{"records": [...]}``).

    Reads a local file only; it never opens a network connection. Each record may carry
    ``hostname`` / ``common_name`` / ``name_value`` plus ``first_seen`` (or ``not_before`` /
    ``entry_timestamp``) and ``issuer`` (or ``issuer_name``).
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    records = raw.get("records") if isinstance(raw, dict) else raw
    if not isinstance(records, list):
        raise ValueError("CT export must be a JSON list of records (or an object with a 'records' list)")

    def fetch(domain: str) -> Iterable[Dict[str, Any]]:
        for rec in records:
            if not isinstance(rec, dict):
                continue
            first_seen = rec.get("first_seen") or rec.get("not_before") or rec.get("entry_timestamp") or ""
            issuer = rec.get("issuer") or rec.get("issuer_name") or ""
            for host in _names_from_record(rec):
                if host == domain or host.endswith("." + domain):
                    yield {"hostname": host, "first_seen": first_seen, "issuer": issuer}

    return fetch


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(
        prog="python -m axoltek.cloud.ct_portals",
        description="Forgotten-portal leads from certificate-transparency records (read-only, offline). "
                    "Only domains with a valid ownership proof are used; nothing is scanned.")
    ap.add_argument("engagement", help="engagement folder (reads scope.json and the ownership records)")
    ap.add_argument("--ct-export", default=None,
                    help="JSON file of CT records you saved beforehand; without it nothing is looked up")
    ap.add_argument("--no-write", action="store_true",
                    help="print only; do not write assets/ct-portal-candidates.json")
    a = ap.parse_args(argv)

    eng = Path(a.engagement)
    scope_path = eng / "scope.json"
    if not scope_path.is_file():
        print(f"ct-portals: no scope.json in {eng}")
        return 2
    try:
        scope = json.loads(scope_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        print(f"ct-portals: cannot read scope.json: {exc}")
        return 2
    if not isinstance(scope, dict):
        print("ct-portals: scope.json must be a JSON object")
        return 2
    fetcher: Optional[Fetcher] = None
    if a.ct_export:
        try:
            fetcher = export_file_fetcher(Path(a.ct_export))
        except (OSError, ValueError) as exc:
            print(f"ct-portals: cannot read the CT export: {exc}")
            return 2
    doc = discover_ct_candidates(scope, eng, fetcher=fetcher, write=not a.no_write)
    print(f"ct-portals: status={doc['status']}, {len(doc['candidates'])} candidate(s) to review, "
          f"{len(doc['refused'])} domain(s) not looked up")
    for c in doc["candidates"]:
        print(f"  lead: {c['hostname']} (verified domain {c['verified_owner_domain']})")
    for r in doc["refused"]:
        print(f"  not looked up: {r['domain']} - {r['reason']}")
    if not a.no_write:
        print(f"  written: {eng / OUT_REL}")
    print("  These are leads only. Review each one and add it to scope on purpose before any scan.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.exit(main())

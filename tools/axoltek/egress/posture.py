# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""S-6 egress posture test logic. Resolver and connector are injectable (tests never touch DNS).

Configuration (``<engagement>/egress/egress-config.json``, all optional except the canaries)::

    {
      "canaryDomain": "egress-canary.corp.example",          # org-owned, must be in scope.inScopeDomains
      "canaries": {"webhook": "wh.egress-canary.corp.example"},  # explicit per-category names (override)
      "sinkholeAddresses": ["10.10.10.10"],                  # answers that mean "blocked by DNS filter"
      "httpsCanary": "https://probe.egress-canary.corp.example", # optional; TCP/443 connect only
      "resolveCategoryDomains": false                        # explicit opt-in: resolve (never connect) third-party
                                                             # category domains from data/intel-cache/egress-categories.json
    }

Without ``canaries`` the per-category name is ``<category>.<canaryDomain>``. The org's DNS
filter / proxy is expected to list those names in the matching category (this is what the test
validates end to end). Output: ``<engagement>/findings/egress-posture.json``.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from axoltek.response import governance as gov

PathLike = Union[str, Path]
TASK_ID = "T2-EGRESS-POSTURE-01"
DEFAULT_CATEGORIES = ("webhook", "oast", "tunnel", "paste", "file_share", "llm_api")
MAX_TARGETS = 40
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

Resolver = Callable[[str], List[str]]
Connector = Callable[[str, int, float], bool]


class ResolveError(Exception):
    """Raised by a resolver for NXDOMAIN / refused / timeout (all treated as blocked or error)."""

    def __init__(self, kind: str, message: str = ""):
        super().__init__(message or kind)
        self.kind = kind  # nxdomain | refused | timeout | error


def system_resolver(name: str) -> List[str]:
    """Default resolver: the host's configured DNS (the path real egress would use)."""
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:  # pragma: no cover - depends on host DNS
        code = getattr(exc, "errno", None)
        kind = "nxdomain" if code in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -999)) else "error"
        raise ResolveError(kind, str(exc)) from exc
    return sorted({i[4][0] for i in infos})


def tcp_connector(host: str, port: int, timeout: float = 5.0) -> bool:  # pragma: no cover - network
    """TCP handshake only; closes immediately and sends no application bytes."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def load_categories(repo_root: Optional[PathLike] = None, path: Optional[PathLike] = None) -> Dict[str, List[str]]:
    """Read data/intel-cache/egress-categories.json (intel lane, TI-3). Absent -> defaults, no domains.

    Accepted shapes: {"categories": {"webhook": {"domains": [...]}}} or
    {"categories": [{"id"|"name": "webhook", "domains": [...]}]} or {"webhook": [...]}.
    """
    if path is None:
        root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[3]
        path = root / "data" / "intel-cache" / "egress-categories.json"
    data = gov.load_json(path, default=None)
    out: Dict[str, List[str]] = {}
    if isinstance(data, dict):
        cats = data.get("categories", data)
        if isinstance(cats, dict):
            for k, v in cats.items():
                if str(k).startswith("$") or k in ("schema", "generated_at", "source", "version"):
                    continue
                doms = v.get("domains", []) if isinstance(v, dict) else v if isinstance(v, list) else []
                doms = doms if isinstance(doms, list) else []
                out[_norm_cat(k)] = [str(d).strip().lower() for d in doms if isinstance(d, str)]
        elif isinstance(cats, list):
            for item in cats:
                if isinstance(item, dict) and (item.get("id") or item.get("name")):
                    doms = item.get("domains", [])
                    doms = doms if isinstance(doms, list) else []
                    out[_norm_cat(item.get("id") or item.get("name"))] = [
                        str(d).strip().lower() for d in doms if isinstance(d, str)]
    if not out:
        out = {c: [] for c in DEFAULT_CATEGORIES}
    return out


def _norm_cat(name: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")


def _cat_label(cat: str) -> str:
    return cat.replace("_", "-")


def build_targets(config: Mapping[str, Any], categories: Mapping[str, Sequence[str]],
                  scope: Mapping[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Return (targets, refusals). Every canary name must be org-owned (scope.inScopeDomains)."""
    targets: List[Dict[str, Any]] = []
    refusals: List[str] = []
    explicit = config.get("canaries") if isinstance(config.get("canaries"), dict) else {}
    base = str(config.get("canaryDomain", "") or "").strip().lower().rstrip(".")
    if base and not gov.is_org_owned_host(base, scope):
        refusals.append(f"canaryDomain '{base}' is not inside scope.inScopeDomains (org-owned canary required)")
        base = ""
    cats = list(categories.keys()) or list(DEFAULT_CATEGORIES)
    for cat in sorted(set(cats) | {_norm_cat(c) for c in explicit}):
        fqdn = str(explicit.get(cat) or explicit.get(_cat_label(cat)) or "").strip().lower().rstrip(".")
        if not fqdn and base:
            label = _cat_label(cat)
            if _LABEL_RE.match(label):
                fqdn = f"{label}.{base}"
        if not fqdn:
            continue
        if not gov.is_org_owned_host(fqdn, scope):
            refusals.append(f"{cat}: canary '{fqdn}' is not org-owned (not in scope.inScopeDomains); skipped")
            continue
        targets.append({"category": cat, "fqdn": fqdn, "kind": "org_canary"})
    if config.get("resolveCategoryDomains") is True:
        for cat, doms in categories.items():
            for d in doms[:3]:
                if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", d or ""):
                    targets.append({"category": cat, "fqdn": d, "kind": "category_domain_dns_only"})
    return targets[:MAX_TARGETS], refusals


def _is_sinkhole(addr: str, sinkholes: Sequence[str]) -> bool:
    if addr in sinkholes:
        return True
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.is_unspecified or ip.is_loopback


def classify_dns(answers: Optional[List[str]], error: Optional[str], sinkholes: Sequence[str]) -> Tuple[str, str]:
    if error in ("nxdomain", "refused"):
        return "blocked", f"resolver answered {error.upper()}"
    if error:
        return "error", f"resolver error ({error}); cannot tell blocked from broken"
    if not answers:
        return "blocked", "no address records returned"
    if all(_is_sinkhole(a, sinkholes) for a in answers):
        return "blocked", f"answer(s) {', '.join(answers)} are sinkhole/unspecified addresses"
    return "allowed", f"resolved to {', '.join(answers[:4])}"


def run_posture(
    engagement_dir: PathLike,
    *,
    resolver: Optional[Resolver] = None,
    connector: Optional[Connector] = None,
    config: Optional[Mapping[str, Any]] = None,
    scope: Optional[Mapping[str, Any]] = None,
    approvals: Optional[Sequence[Mapping[str, Any]]] = None,
    categories: Optional[Mapping[str, Sequence[str]]] = None,
    https: bool = False,
    now: Optional[datetime] = None,
    write: bool = True,
) -> Dict[str, Any]:
    """Run the S-6 test. Refuses (status "refused", nothing sent) without an approved Tier-2
    record for T2-EGRESS-POSTURE-01 that carries a SOC deconfliction ticket id."""
    eng = Path(engagement_dir)
    now = now or gov.utcnow()
    scope = scope if scope is not None else gov.load_scope(eng)
    approvals = approvals if approvals is not None else gov.load_approvals(eng)
    config = config if config is not None else (gov.load_json(eng / "egress" / "egress-config.json", default={}) or {})
    categories = categories if categories is not None else load_categories()
    doc: Dict[str, Any] = {
        "schema": "axoltek.egress-posture/1",
        "roadmap_id": "S-6",
        "task_id": TASK_ID,
        "generated_at": gov.iso(now),
        "mode": "dns_only",
        "status": "refused",
        "soc_ticket": None,
        "refusals": [],
        "results": [],
        "summary": {"allowed": 0, "blocked": 0, "error": 0},
        "counter_ids": ["C10", "C12"],
        "mandiant_layer": 5,
    }
    entry = gov.find_approval(approvals, TASK_ID)
    ok, reasons = gov.check_approval(entry, tier=2, now=now)
    ok2, reasons2 = gov.check_soc_ticket(entry)
    if not (ok and ok2):
        doc["refusals"] = reasons + reasons2
        if write:
            gov.write_json(eng / "findings" / "egress-posture.json", doc)
        return doc
    doc["soc_ticket"] = gov.soc_ticket_from(entry)
    targets, refusals = build_targets(config, categories, scope)
    doc["refusals"] = refusals
    if not targets:
        doc["status"] = "not_assessed"
        doc["refusals"].append("no org-owned canary names configured (egress/egress-config.json canaryDomain/canaries)")
        if write:
            gov.write_json(eng / "findings" / "egress-posture.json", doc)
        return doc

    resolver = resolver or system_resolver
    sinkholes = [str(s) for s in (config.get("sinkholeAddresses") or [])]
    for t in targets:
        answers, err = None, None
        try:
            answers = list(resolver(t["fqdn"]))
        except ResolveError as exc:
            err = exc.kind
        except Exception as exc:  # resolver bugs are recorded, never fatal
            err = "error"
            t["detail"] = str(exc)[:200]
        verdict, evidence = classify_dns(answers, err, sinkholes)
        rec = {"category": t["category"], "fqdn": t["fqdn"], "kind": t["kind"], "dns": verdict,
               "https": None, "evidence": evidence}
        doc["results"].append(rec)
        doc["summary"][verdict] += 1

    https_url = str(config.get("httpsCanary", "") or "")
    if https and https_url:
        parsed = urlparse(https_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not gov.is_org_owned_host(host, scope):
            doc["refusals"].append(f"httpsCanary '{https_url}' is not an https URL on an org-owned host; not contacted")
        else:
            doc["mode"] = "dns+https_connect"
            connector = connector or tcp_connector
            port = parsed.port or 443
            reached = bool(connector(host, port, 5.0))
            doc["results"].append({"category": "org_https_canary", "fqdn": host, "kind": "org_canary_tcp_connect",
                                   "dns": None, "https": "allowed" if reached else "blocked",
                                   "evidence": f"TCP connect to {host}:{port} {'succeeded' if reached else 'failed'}; no data sent"})
    doc["status"] = "completed"
    if write:
        gov.write_json(eng / "findings" / "egress-posture.json", doc)
    return doc


def outcome_for(doc: Mapping[str, Any]) -> Tuple[str, str]:
    """Map the egress document to the tier23 outcome vocabulary and a one-line summary."""
    status = doc.get("status")
    if status == "refused":
        return "NOT_EXECUTED", "Refused, nothing sent: " + "; ".join(doc.get("refusals") or ["approval missing"])
    if status != "completed":
        return "NOT_EXECUTED", "Not assessed: " + "; ".join(doc.get("refusals") or [])
    res = doc.get("results") or []
    allowed = [r for r in res if r.get("dns") == "allowed" or r.get("https") == "allowed"]
    errors = [r for r in res if r.get("dns") == "error"]
    blocked = [r for r in res if r.get("dns") == "blocked" or r.get("https") == "blocked"]
    if allowed:
        cats = sorted({r["category"] for r in allowed})
        return "GAP_CONFIRMED", f"Egress allowed for {len(cats)} categor{'y' if len(cats) == 1 else 'ies'}: {', '.join(cats)} (SOC ticket {doc.get('soc_ticket')})."
    if blocked and not errors:
        return "CONTROL_VERIFIED", f"All {len(blocked)} canary lookups/connects were blocked (SOC ticket {doc.get('soc_ticket')})."
    return "INCONCLUSIVE", f"{len(errors)} lookup(s) errored; blocked={len(blocked)} (SOC ticket {doc.get('soc_ticket')})."

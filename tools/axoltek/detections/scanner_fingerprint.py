# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI-scanner fingerprinting over WAF / proxy / web access logs (roadmap FP).

Detection only. Parses exported access logs offline and scores each client for signs of an
automated or AI-driven scanner:

  * agent-like user agents (python-httpx, aiohttp, Go-http-client, headless Chrome, nuclei,
    sqlmap, ...; patterns in ``data/detections/fingerprints/agent-user-agents.json``);
  * JA4 / JA4H, when the log has them: watchlist hits (``ja4-watchlist.json``, ships empty),
    a browser user agent on a TLS stack without browser ALPN, and JA4H showing no cookie, no
    referer and no Accept-Language;
  * cadence: requests per minute bursts and machine-regular inter-arrival times;
  * "fuzz then iterate on error text": many 4xx/5xx responses followed by repeated variations
    of the same path, and wide 404 path enumeration.

Supported inputs: Combined/Common Log Format (Apache, nginx, optionally with trailing
``ja4=...``/``ja4h=...`` tokens), W3C extended (IIS, with ``#Fields:``), JSON Lines with common
field names, AWS WAF logs and Azure Front Door / Application Gateway access logs. Log content
is untrusted data; nothing is executed and no network access is made.

Output: ``<engagement>/findings/ai-scanner-fingerprints.json``.
"""

from __future__ import annotations

import json
import re
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]
FP_DATA_DIR = REPO_ROOT / "data" / "detections" / "fingerprints"

_CLF_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) \S+(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?(?P<rest>.*)$')
_KV_RE = re.compile(r'\b(ja4h?|ja4_fingerprint|ja4h_fingerprint)="?([A-Za-z0-9_]+)"?')
_BROWSER_UA = re.compile(r"Mozilla/5\.0 .*(Chrome|Firefox|Safari|Edg)/", re.I)


@dataclass
class HttpRequest:
    ts: float
    ip: str
    method: str
    path: str
    query: str
    status: int
    ua: str
    ja4: str = ""
    ja4h: str = ""


@dataclass
class ClientProfile:
    client: str
    requests: List[HttpRequest] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _epoch(v: Any) -> Optional[float]:
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v) / (1000.0 if v > 1e11 else 1.0)
    s = str(v).strip()
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return _epoch(float(s))
    for fmt in ("%d/%b/%Y:%H:%M:%S %z",):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            pass
    s2 = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
    for cand in (s2, s2.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(cand)
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            continue
    return None


def _split_target(target: str) -> Tuple[str, str]:
    try:
        parts = urlsplit(target)
        return parts.path or "/", parts.query
    except ValueError:
        return target, ""


def _g(d: Dict[str, Any], *paths: str) -> Any:
    for path in paths:
        cur: Any = d
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, ""):
            return cur
    return None


def _from_json(rec: Dict[str, Any]) -> Optional[HttpRequest]:
    headers = _g(rec, "httpRequest.headers")
    ua = _g(rec, "http_user_agent", "user_agent", "userAgent", "useragent", "ua", "properties.userAgent",
            "request.headers.User-Agent", "cs(User-Agent)")
    if not ua and isinstance(headers, list):
        for h in headers:
            if isinstance(h, dict) and str(h.get("name", "")).lower() == "user-agent":
                ua = h.get("value")
    ip = _g(rec, "remote_addr", "client_ip", "clientIp", "clientIP", "src_ip", "c-ip", "ClientIP", "ip",
            "httpRequest.clientIp", "properties.clientIP", "properties.clientIp")
    target = _g(rec, "request_uri", "uri", "url", "path", "requestUri", "httpRequest.uri", "properties.requestUri",
                "request.uri")
    ts = _epoch(_g(rec, "time", "timestamp", "@timestamp", "ts", "time_local", "TimeGenerated", "time_iso8601"))
    if ip is None or target is None or ts is None:
        return None
    path, query = _split_target(str(target))
    q = _g(rec, "args", "query", "query_string", "httpRequest.args", "cs-uri-query")
    if q and not query:
        query = str(q)
    status = _g(rec, "status", "statusCode", "httpStatus", "response_code", "properties.httpStatus",
                "properties.httpStatusCode", "responseCodeSent", "sc-status")
    try:
        status_i = int(status) if status is not None else 0
    except (TypeError, ValueError):
        status_i = 0
    return HttpRequest(ts=ts, ip=str(ip), method=str(_g(rec, "method", "request_method", "httpRequest.httpMethod",
                                                         "properties.httpMethod") or "GET"),
                       path=path, query=query, status=status_i, ua=str(ua or ""),
                       ja4=str(_g(rec, "ja4", "ja4Fingerprint", "tls.ja4", "ja4_fingerprint", "properties.ja4") or ""),
                       ja4h=str(_g(rec, "ja4h", "ja4hFingerprint", "http.ja4h", "ja4h_fingerprint") or ""))


def parse_access_log(path: Union[str, Path]) -> List[HttpRequest]:
    """Parse one access/WAF log export into :class:`HttpRequest` rows."""
    p = Path(path)
    if not p.is_file():
        return []
    text = p.read_text(encoding="utf-8-sig", errors="ignore")
    out: List[HttpRequest] = []
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = []
        for rec in data if isinstance(data, list) else []:
            r = _from_json(rec) if isinstance(rec, dict) else None
            if r:
                out.append(r)
        return out
    w3c_fields: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#Fields:"):
            w3c_fields = line[len("#Fields:"):].split()
            continue
        if line.startswith("#"):
            continue
        if line.startswith("{"):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            records = rec.get("records") if isinstance(rec, dict) and isinstance(rec.get("records"), list) else [rec]
            for rr in records:
                r = _from_json(rr) if isinstance(rr, dict) else None
                if r:
                    out.append(r)
            continue
        m = _CLF_RE.match(line)
        if m:
            ts = _epoch(m.group("ts"))
            if ts is None:
                continue
            path_, query = _split_target(m.group("target"))
            kv = dict((k.replace("_fingerprint", ""), v) for k, v in _KV_RE.findall(m.group("rest") or ""))
            out.append(HttpRequest(ts=ts, ip=m.group("ip"), method=m.group("method"), path=path_, query=query,
                                   status=int(m.group("status")), ua=m.group("ua") or "",
                                   ja4=kv.get("ja4", ""), ja4h=kv.get("ja4h", "")))
            continue
        if w3c_fields:
            parts = line.split(" ")
            if len(parts) != len(w3c_fields):
                continue
            row = dict(zip(w3c_fields, parts))
            ts = _epoch(f"{row.get('date', '')}T{row.get('time', '')}Z")
            if ts is None:
                continue
            q = row.get("cs-uri-query", "-")
            out.append(HttpRequest(ts=ts, ip=row.get("c-ip", ""), method=row.get("cs-method", "GET"),
                                   path=row.get("cs-uri-stem", "/"), query="" if q == "-" else q,
                                   status=int(row.get("sc-status", "0") or 0) if row.get("sc-status", "0").isdigit() else 0,
                                   ua=row.get("cs(User-Agent)", "").replace("+", " ")))
    return out


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def load_ua_patterns(path: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    p = Path(path) if path else FP_DATA_DIR / "agent-user-agents.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        return [x for x in data.get("patterns", []) if isinstance(x, dict) and x.get("pattern")]
    except (OSError, ValueError, AttributeError):
        return []


def load_ja4_watchlist(path: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    p = Path(path) if path else FP_DATA_DIR / "ja4-watchlist.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        return [x for x in data.get("items", []) if isinstance(x, dict) and (x.get("ja4") or x.get("ja4h"))]
    except (OSError, ValueError, AttributeError):
        return []


def _max_in_window(times: List[float], window: float) -> int:
    best = start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _ja4_alpn(ja4: str) -> str:
    # JA4_a = protocol(1) version(2) sni(1) ciphers(2) extensions(2) alpn(2), e.g. t13d1516h2
    a = ja4.split("_", 1)[0]
    return a[8:10] if len(a) >= 10 else ""


def _ja4h_flags(ja4h: str) -> Dict[str, Any]:
    # JA4H_a = method(2) version(2) cookie(c|n) referer(r|n) header-count(2) language(4)
    a = ja4h.split("_", 1)[0]
    if len(a) < 12:
        return {}
    return {"cookie": a[4] == "c", "referer": a[5] == "r", "lang": a[8:12]}


def score_client(reqs: List[HttpRequest], ua_patterns: List[Dict[str, Any]],
                 ja4_watch: List[Dict[str, Any]], burst_rpm: int = 60) -> Dict[str, Any]:
    reqs = sorted(reqs, key=lambda r: r.ts)
    times = [r.ts for r in reqs]
    signals: List[Dict[str, Any]] = []
    uas: Dict[str, int] = {}
    for r in reqs:
        uas[r.ua] = uas.get(r.ua, 0) + 1
    # user agents
    seen_labels = set()
    for ua in uas:
        low = ua.lower()
        if not ua.strip() or ua.strip() == "-":
            if "empty" not in seen_labels:
                seen_labels.add("empty")
                signals.append({"id": "empty_user_agent", "detail": "requests without a User-Agent", "weight": 0.3})
            continue
        for pat in ua_patterns:
            if str(pat["pattern"]).lower() in low and pat.get("label") not in seen_labels:
                seen_labels.add(pat.get("label"))
                signals.append({"id": f"ua_{pat.get('kind', 'agent')}", "detail": pat.get("label"),
                                "weight": float(pat.get("weight", 0.3))})
    if len(uas) >= 5:
        signals.append({"id": "ua_rotation", "detail": f"{len(uas)} distinct user agents", "weight": 0.35})
    # JA4 / JA4H
    ja4s = {r.ja4 for r in reqs if r.ja4}
    ja4hs = {r.ja4h for r in reqs if r.ja4h}
    for w in ja4_watch:
        if (w.get("ja4") and w["ja4"] in ja4s) or (w.get("ja4h") and w["ja4h"] in ja4hs):
            ver = str(w.get("verification", "U"))
            signals.append({"id": "ja4_watchlist", "detail": f"{w.get('label', 'watchlisted fingerprint')}"
                            f"{' (unverified)' if ver == 'U' else ''}", "weight": float(w.get("weight", 0.6)),
                            "verification": ver})
    if any(_BROWSER_UA.search(r.ua) and r.ja4 and _ja4_alpn(r.ja4) not in ("h2", "h3", "") for r in reqs):
        signals.append({"id": "ua_tls_mismatch", "detail": "browser user agent on a TLS stack without browser ALPN",
                        "weight": 0.45})
    flags = [_ja4h_flags(h) for h in ja4hs]
    if flags and all(f and not f["cookie"] and not f["referer"] and f["lang"] == "0000" for f in flags):
        signals.append({"id": "ja4h_non_browser", "detail": "no cookie, referer or Accept-Language (JA4H)",
                        "weight": 0.3})
    # cadence
    rpm = _max_in_window(times, 60.0) if times else 0
    if rpm >= burst_rpm:
        signals.append({"id": "burst", "detail": f"{rpm} requests in 60 s", "weight": min(0.3 + rpm / 600.0, 0.6)})
    gaps = [b - a for a, b in zip(times, times[1:])]
    if len(gaps) >= 19:
        mean_gap = statistics.fmean(gaps)
        cv = (statistics.pstdev(gaps) / mean_gap) if mean_gap > 0 else 0.0
        if cv < 0.3:
            signals.append({"id": "machine_cadence", "detail": f"inter-arrival CV {cv:.2f}", "weight": 0.3})
    # fuzz / iterate on error text
    errors = [r for r in reqs if r.status >= 400]
    if len(reqs) >= 20 and len(errors) / len(reqs) >= 0.5:
        signals.append({"id": "error_heavy", "detail": f"{len(errors)}/{len(reqs)} responses were 4xx/5xx",
                        "weight": 0.35})
    by_path: Dict[str, List[HttpRequest]] = {}
    for r in reqs:
        by_path.setdefault(r.path, []).append(r)
    iterated = []
    for path, rs in by_path.items():
        variants = {r.query for r in rs}
        errs = sum(1 for r in rs if r.status >= 400)
        if len(variants) >= 5 and errs >= 3:
            first_err = next((i for i, r in enumerate(rs) if r.status >= 400), None)
            after = {r.query for r in rs[first_err:]} if first_err is not None else set()
            if len(after) >= 4:
                iterated.append(path)
    if iterated:
        signals.append({"id": "iterates_on_errors", "detail": f"variations after errors on {', '.join(sorted(iterated)[:5])}",
                        "weight": 0.55})
    not_found_paths = {r.path for r in reqs if r.status == 404}
    if len(not_found_paths) >= 50 and len(not_found_paths) / max(len(by_path), 1) >= 0.7:
        signals.append({"id": "path_enumeration", "detail": f"{len(not_found_paths)} distinct 404 paths",
                        "weight": 0.5})
    conf = 1.0
    for s in signals:
        conf *= (1.0 - max(0.0, min(s["weight"], 0.99)))
    confidence = round(1.0 - conf, 3)
    top_uas = sorted(uas.items(), key=lambda kv: -kv[1])[:5]
    return {
        "requests": len(reqs),
        "first_seen": datetime.fromtimestamp(times[0], tz=timezone.utc).isoformat() if times else None,
        "last_seen": datetime.fromtimestamp(times[-1], tz=timezone.utc).isoformat() if times else None,
        "max_requests_per_minute": rpm,
        "error_responses": len(errors),
        "distinct_paths": len(by_path),
        "user_agents": [u for u, _ in top_uas],
        "ja4": sorted(ja4s)[:5],
        "ja4h": sorted(ja4hs)[:5],
        "signals": signals,
        "confidence": confidence,
        "confidence_label": "high" if confidence >= 0.8 else "medium" if confidence >= 0.5 else "low",
    }


def fingerprint_requests(requests: Iterable[HttpRequest], min_confidence: float = 0.3,
                         ua_patterns: Optional[List[Dict[str, Any]]] = None,
                         ja4_watchlist: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    pats = ua_patterns if ua_patterns is not None else load_ua_patterns()
    watch = ja4_watchlist if ja4_watchlist is not None else load_ja4_watchlist()
    by_ip: Dict[str, List[HttpRequest]] = {}
    total = 0
    for r in requests:
        by_ip.setdefault(r.ip, []).append(r)
        total += 1
    clients = []
    for ip, reqs in by_ip.items():
        res = score_client(reqs, pats, watch)
        if res["confidence"] >= min_confidence:
            res.update({"client": ip, "check_id": "FP-ai-scanner", "counter_ids": ["C01", "C04"],
                        "mandiant_layer": 1, "detection_only": True})
            clients.append(res)
    clients.sort(key=lambda c: (-c["confidence"], c["client"]))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {"requests": total, "clients": len(by_ip), "flagged_clients": len(clients),
                    "high_confidence": sum(1 for c in clients if c["confidence_label"] == "high"),
                    "ja4_present": any(c["ja4"] or c["ja4h"] for c in clients)},
        "clients": clients,
    }


def fingerprint_logs(paths: Iterable[Union[str, Path]], min_confidence: float = 0.3,
                     ua_patterns: Optional[List[Dict[str, Any]]] = None,
                     ja4_watchlist: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    reqs: List[HttpRequest] = []
    names = []
    for p in paths:
        reqs.extend(parse_access_log(p))
        names.append(Path(p).name)
    res = fingerprint_requests(reqs, min_confidence, ua_patterns, ja4_watchlist)
    res["source_files"] = names
    return res


def write_fingerprints(result: Dict[str, Any], engagement_dir: Union[str, Path]) -> Path:
    out = Path(engagement_dir) / "findings" / "ai-scanner-fingerprints.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return out

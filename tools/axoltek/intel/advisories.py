# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Advisory ingestion and inventory matching (AI-adversary roadmap TI-1; feeds Rep-2 and S-7).

Two strictly separated halves:

1. **Explicit update** (``update_advisories``): fetch each enabled feed listed in
   data/intel-cache/advisory-sources.json (CISA KEV JSON, CISA advisories, NCSC NZ, ASD/ACSC,
   CCCS, NCSC UK, GTIG blog), store the raw bytes under data/intel-cache/advisories/raw/,
   and compile a normalised offline index data/intel-cache/advisories/index.json. This is the
   only code path that touches the network, it runs only when an operator asks for an update,
   and the fetcher is injectable so tests never touch the network.

2. **Offline matching** (``match_advisories`` / ``write_advisory_matches``): match the cached
   advisories against the engagement inventory (service banners via cpe_match, optional NVD
   version ranges) and write the shared contract ``<engagement>/intel/advisory-matches.json``.

Untrusted-input rules: feed text is DATA. It is stored raw, parsed with the stdlib XML/JSON
parsers (DOCTYPE/ENTITY declarations are refused before parsing), reduced to plain text, and
reduced again by deterministic regexes (CVE ids, known product names, dates). No LLM is
needed. Injection markers found by agent/defense.py are recorded on the item, and
``fence_for_llm`` wraps text with defense.fence_untrusted_evidence before any optional LLM use.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple, Union

from axoltek.agent.defense import fence_untrusted_evidence, scan_prompt_injection_canary
from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.intel.cpe_match import PRODUCT_ALIASES, NvdIndex
from axoltek.intel.freshness import (
    STALE_AFTER,
    classify_age,
    iso,
    parse_iso,
    record_fetch,
    utcnow,
)
from axoltek.intel.inventory_products import inventory_products, load_inventory

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_CACHE_DIR = _REPO_ROOT / "data" / "intel-cache"
SOURCES_FILE = "advisory-sources.json"
ADVISORY_DIR = "advisories"
INDEX_FILE = "index.json"
INDEX_SCHEMA = "axoltek.advisory-cache/1"
MATCHES_SCHEMA = "axoltek.advisory-matches/1"

MAX_FEED_BYTES = 15 * 1024 * 1024
MAX_TITLE = 300
MAX_SUMMARY = 2000
DEFAULT_WINDOW_DAYS = 30

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]{0,2000}>")
_WS_RE = re.compile(r"\s+")
_DTD_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_ATOM = "{http://www.w3.org/2005/Atom}"

Fetcher = Callable[[str], bytes]


class FeedError(ValueError):
    """A feed could not be parsed safely."""


@dataclass
class AdvisorySource:
    id: str
    name: str
    publisher: str
    kind: str
    url: str
    enabled: bool = True
    verification: str = "V"
    country: str = ""
    url_verified: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------------------------

def _read_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def load_config(cache_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    data = _read_json(Path(cache_dir or DEFAULT_CACHE_DIR) / SOURCES_FILE)
    return data if isinstance(data, dict) else {"sources": [], "product_keywords": {}}


def load_sources(cache_dir: Optional[Union[str, Path]] = None,
                 config: Optional[Dict[str, Any]] = None) -> List[AdvisorySource]:
    cfg = config if config is not None else load_config(cache_dir)
    out: List[AdvisorySource] = []
    for s in cfg.get("sources") or []:
        if not isinstance(s, dict) or not s.get("id") or not s.get("url"):
            continue
        kind = str(s.get("kind") or "rss").lower()
        if kind not in ("rss", "atom", "cisa_kev_json"):
            continue
        out.append(AdvisorySource(
            id=str(s["id"]), name=str(s.get("name") or s["id"]),
            publisher=str(s.get("publisher") or ""), kind=kind, url=str(s["url"]),
            enabled=bool(s.get("enabled", True)),
            verification=str(s.get("verification") or "U") if str(s.get("verification") or "U") in ("V", "S", "U") else "U",
            country=str(s.get("country") or ""), url_verified=bool(s.get("url_verified", False)),
        ))
    return out


def product_vocabulary(config: Optional[Dict[str, Any]] = None) -> Dict[str, Tuple[str, str]]:
    """Known product term -> (cpe_vendor, cpe_product). cpe_match aliases + config keywords."""
    vocab: Dict[str, Tuple[str, str]] = {}
    for term, vp in PRODUCT_ALIASES.items():
        # Skip very short or generic tokens that would match ordinary prose.
        if len(term) < 4 or term in ("bind", "apache", "php"):
            continue
        vocab[term] = (vp[0], vp[1])
    for term, vp in ((config or {}).get("product_keywords") or {}).items():
        if isinstance(vp, (list, tuple)) and len(vp) == 2:
            vocab[str(term).lower()] = (str(vp[0]).lower(), str(vp[1]).lower())
    return vocab


# ---------------------------------------------------------------------------------------------
# Deterministic extraction
# ---------------------------------------------------------------------------------------------

def clean_text(value: Any, limit: int = MAX_SUMMARY) -> str:
    """HTML/markup -> single-line plain text, length-capped. Never interprets the content."""
    s = str(value or "")
    s = _TAG_RE.sub(" ", s)
    s = html.unescape(s)
    s = _TAG_RE.sub(" ", s)  # entities that decoded into tags
    s = "".join(ch for ch in s if ch >= " " or ch in "\t\n")
    s = _WS_RE.sub(" ", s).strip()
    return s[:limit]


def extract_cves(text: str) -> List[str]:
    return sorted({f"CVE-{m.group(1)}-{m.group(2)}" for m in CVE_RE.finditer(text or "")})


def extract_products(text: str, vocab: Dict[str, Tuple[str, str]]) -> List[str]:
    low = (text or "").lower()
    found: Set[str] = set()
    for term in sorted(vocab, key=len, reverse=True):
        if re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", low):
            v, p = vocab[term]
            found.add(f"{v}:{p}")
    return sorted(found)


def parse_date(value: Any) -> Optional[datetime]:
    """RFC 822 (RSS pubDate) or ISO-8601 (Atom, KEV) -> aware UTC datetime."""
    s = str(value or "").strip()
    if not s:
        return None
    try:
        dt = parsedate_to_datetime(s)
        if dt is not None:
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    return parse_iso(s)


def _safe_url(u: Any) -> str:
    s = str(u or "").strip()
    return s[:1000] if re.match(r"^https?://[^\s<>\"']+$", s) else ""


def _advisory_id(source_id: str, key: str) -> str:
    return f"{source_id}:{hashlib.sha256(key.encode('utf-8', 'replace')).hexdigest()[:16]}"


def _make_item(source: AdvisorySource, *, key: str, title: str, summary: str, url: str,
               published: Optional[datetime], vocab: Dict[str, Tuple[str, str]],
               extra_cves: Iterable[str] = (), extra_products: Iterable[str] = (),
               kev: bool = False, kev_due: Optional[str] = None) -> Dict[str, Any]:
    t = clean_text(title, MAX_TITLE)
    s = clean_text(summary, MAX_SUMMARY)
    text = f"{t} {s}"
    cves = sorted(set(extract_cves(text)) | {c.upper() for c in extra_cves if c})
    products = sorted(set(extract_products(text, vocab)) | set(extra_products))
    markers = scan_prompt_injection_canary(text)
    return {
        "advisory_id": _advisory_id(source.id, key or t or url),
        "source": source.id,
        "publisher": source.publisher,
        "title": t,
        "summary": s,
        "published": iso(published),
        "url": _safe_url(url),
        "cves": cves,
        "products": products,
        "kev": bool(kev),
        "kev_due_date": kev_due,
        "verification": source.verification,
        "injection_markers": markers,
    }


def _reject_dtd(raw: bytes) -> None:
    # UTF-16/32 documents interleave NUL bytes, which would hide '<!DOCTYPE' from a plain byte
    # search; dropping NULs exposes the ASCII markup of any of those encodings.
    probe = raw.replace(b"\x00", b"") if b"\x00" in raw else raw
    if _DTD_RE.search(probe):
        raise FeedError("feed contains a DOCTYPE/ENTITY declaration; refused (XXE / entity expansion)")


def _child_text(el: ET.Element, *names: str) -> str:
    for n in names:
        c = el.find(n)
        if c is not None:
            if c.text and c.text.strip():
                return c.text
            href = c.get("href")
            if href:
                return href
    return ""


def parse_feed_xml(raw: bytes, source: AdvisorySource,
                   vocab: Optional[Dict[str, Tuple[str, str]]] = None) -> List[Dict[str, Any]]:
    """Parse RSS 2.0 or Atom bytes into normalised advisory items."""
    if len(raw) > MAX_FEED_BYTES:
        raise FeedError("feed too large")
    _reject_dtd(raw)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise FeedError(f"malformed XML: {exc}") from exc
    vocab = vocab if vocab is not None else product_vocabulary()
    items: List[Dict[str, Any]] = []
    rss_items = root.findall("./channel/item") or root.findall(".//item")
    for it in rss_items:
        title = _child_text(it, "title")
        link = _child_text(it, "link")
        guid = _child_text(it, "guid")
        desc = _child_text(it, "description", "{http://purl.org/rss/1.0/modules/content/}encoded")
        pub = parse_date(_child_text(it, "pubDate", "{http://purl.org/dc/elements/1.1/}date"))
        items.append(_make_item(source, key=guid or link or title, title=title, summary=desc,
                                url=link, published=pub, vocab=vocab))
    for en in root.findall(f".//{_ATOM}entry"):
        title = _child_text(en, f"{_ATOM}title")
        link_el = en.find(f"{_ATOM}link")
        link = link_el.get("href", "") if link_el is not None else ""
        eid = _child_text(en, f"{_ATOM}id")
        summ = _child_text(en, f"{_ATOM}summary", f"{_ATOM}content")
        pub = parse_date(_child_text(en, f"{_ATOM}published", f"{_ATOM}updated"))
        items.append(_make_item(source, key=eid or link or title, title=title, summary=summ,
                                url=link, published=pub, vocab=vocab))
    return items


def kev_product_key(vendor: str, product: str,
                    vocab: Optional[Dict[str, Tuple[str, str]]] = None) -> str:
    """KEV vendorProject/product -> 'cpe_vendor:cpe_product' (exact vocabulary hits only)."""
    from axoltek.intel.inventory_products import normalise_vendor_product
    vocab = vocab or {}
    for cand in (f"{vendor} {product}", product):
        k = re.sub(r"[^a-z0-9&]+", " ", cand.lower()).strip()
        if k in vocab:
            v, p = vocab[k]
            return f"{v}:{p}"
    v, p = normalise_vendor_product(vendor, product)
    return f"{v}:{p}"


def parse_kev_json(raw: bytes, source: AdvisorySource,
                   vocab: Optional[Dict[str, Tuple[str, str]]] = None) -> List[Dict[str, Any]]:
    """CISA KEV catalogue JSON -> one advisory item per KEV entry."""
    if len(raw) > MAX_FEED_BYTES:
        raise FeedError("feed too large")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FeedError(f"malformed KEV JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedError("KEV JSON has no 'vulnerabilities' list")
    vocab = vocab if vocab is not None else product_vocabulary()
    items = []
    for v in data["vulnerabilities"]:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID") or "").strip().upper()
        if not CVE_RE.fullmatch(cve):
            continue
        vendor, product = str(v.get("vendorProject") or ""), str(v.get("product") or "")
        items.append(_make_item(
            source, key=cve, title=v.get("vulnerabilityName") or cve,
            summary=v.get("shortDescription") or "",
            url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            published=parse_date(v.get("dateAdded")), vocab=vocab,
            extra_cves=[cve], extra_products=[kev_product_key(vendor, product, vocab)],
            kev=True, kev_due=(iso(parse_date(v.get("dueDate"))) if v.get("dueDate") else None)))
    return items


def parse_feed(raw: bytes, source: AdvisorySource,
               vocab: Optional[Dict[str, Tuple[str, str]]] = None) -> List[Dict[str, Any]]:
    if source.kind == "cisa_kev_json":
        return parse_kev_json(raw, source, vocab)
    return parse_feed_xml(raw, source, vocab)


def fence_for_llm(item: Dict[str, Any], nonce: Optional[str] = None) -> Tuple[str, str]:
    """Fence an advisory's untrusted text before it reaches any (optional) LLM summariser.
    The LLM may extract; it never instructs, selects commands or triggers actions."""
    text = f"title: {item.get('title', '')}\nsummary: {item.get('summary', '')}"
    return fence_untrusted_evidence(text, nonce)


# ---------------------------------------------------------------------------------------------
# Explicit update (the only network path)
# ---------------------------------------------------------------------------------------------

class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https:// URLs (no silent downgrade to plain http)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if not str(newurl).lower().startswith("https://"):
            raise FeedError("redirect to a non-https URL refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_fetcher(url: str, timeout: int = 30, max_bytes: int = MAX_FEED_BYTES) -> bytes:
    """HTTPS-only GET with a size cap. Used only by an explicit operator update."""
    if not str(url).lower().startswith("https://"):
        raise FeedError("only https:// feed URLs are fetched")
    req = urllib.request.Request(url, headers={"User-Agent": "axoltek-intel-updater/1",
                                               "Accept": "application/rss+xml, application/xml, application/json"})
    opener = urllib.request.build_opener(_HttpsOnlyRedirect)
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310 - https enforced above and on redirects
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise FeedError("feed too large")
    return data


def _write_atomic(path: Path, data: Union[bytes, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    if isinstance(data, str):
        tmp.write_text(data, encoding="utf-8")
    else:
        tmp.write_bytes(data)
    tmp.replace(path)


def load_index(cache_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    data = _read_json(Path(cache_dir or DEFAULT_CACHE_DIR) / ADVISORY_DIR / INDEX_FILE)
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return {"schema": INDEX_SCHEMA, "fetched_at": None, "sources": {}, "items": []}
    return data


def update_advisories(
    cache_dir: Optional[Union[str, Path]] = None,
    fetcher: Optional[Fetcher] = None,
    now: Optional[datetime] = None,
    source_ids: Optional[Iterable[str]] = None,
    refresh_kev_catalog: bool = False,
    max_items: int = 5000,
) -> Dict[str, Any]:
    """Fetch enabled feeds, store raw copies, and rebuild the offline advisory index.

    Explicit-update only (never called during a scan). Per-source failures are recorded and do
    not abort the others. With ``refresh_kev_catalog=True`` a valid KEV download also replaces
    data/intel-cache/cisa_kev.json, snapshotting the previous catalogue first (kev_delta)."""
    from axoltek.intel.kev_delta import snapshot_before_update

    now = now or utcnow()
    cdir = Path(cache_dir or DEFAULT_CACHE_DIR)
    cfg = load_config(cdir)
    vocab = product_vocabulary(cfg)
    fetch = fetcher or default_fetcher
    wanted = set(source_ids) if source_ids else None
    index = load_index(cdir)
    prior = {it.get("advisory_id"): it for it in index.get("items", []) if isinstance(it, dict)}
    merged: Dict[str, Dict[str, Any]] = dict(prior)
    report: Dict[str, Any] = {}

    for src in load_sources(cdir, cfg):
        if wanted is not None and src.id not in wanted:
            continue
        if not src.enabled:
            report[src.id] = {"status": "disabled"}
            continue
        try:
            raw = fetch(src.url)
            if not isinstance(raw, (bytes, bytearray)):
                raise FeedError("fetcher returned non-bytes")
            raw = bytes(raw)
            ext = "json" if src.kind == "cisa_kev_json" else "xml"
            _write_atomic(cdir / ADVISORY_DIR / "raw" / f"{src.id}.{ext}", raw)
            items = parse_feed(raw, src, vocab)
        except Exception as exc:  # network, parse or size errors: record and continue
            report[src.id] = {"status": "error", "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                              "attempted_at": iso(now)}
            continue
        for it in items:
            old = merged.get(it["advisory_id"])
            it["first_seen"] = (old or {}).get("first_seen") or iso(now)
            merged[it["advisory_id"]] = it
        report[src.id] = {"status": "ok", "count": len(items), "fetched_at": iso(now),
                          "url_verified": src.url_verified}
        if src.kind == "cisa_kev_json" and refresh_kev_catalog:
            snapshot_before_update(cdir)
            _write_atomic(cdir / "cisa_kev.json", raw)
            record_fetch(cdir, "cisa_kev", "cisa_kev.json", now=now)

    items_sorted = sorted(merged.values(), key=lambda i: (i.get("published") or "", i["advisory_id"]),
                          reverse=True)[:max_items]
    sources_meta = dict(index.get("sources") or {})
    sources_meta.update(report)
    ok_any = any(r.get("status") == "ok" for r in report.values())
    new_index = {
        "schema": INDEX_SCHEMA,
        "fetched_at": iso(now) if ok_any else index.get("fetched_at"),
        "sources": sources_meta,
        "items": items_sorted,
    }
    _write_atomic(cdir / ADVISORY_DIR / INDEX_FILE,
                  json.dumps(new_index, indent=2, ensure_ascii=False) + "\n")
    if ok_any:
        record_fetch(cdir, "advisories", f"{ADVISORY_DIR}/{INDEX_FILE}", now=now)
    return {"sources": report, "items": len(items_sorted), "fetched_at": new_index["fetched_at"]}


# ---------------------------------------------------------------------------------------------
# Offline matching -> <engagement>/intel/advisory-matches.json
# ---------------------------------------------------------------------------------------------

def _cve_hits_by_asset(records: List[Dict[str, Any]], nvd: Optional[NvdIndex]) -> Dict[str, Dict[str, Set[str]]]:
    """asset -> product-key -> CVEs whose NVD version range contains the detected version."""
    out: Dict[str, Dict[str, Set[str]]] = {}
    if not nvd or not nvd.loaded:
        return out
    for r in records:
        if not r.get("version"):
            continue
        for hit in nvd.match(r["vendor"], r["product"], r["version"]):
            out.setdefault(r["asset"], {}).setdefault(f"{r['vendor']}:{r['product']}", set()).add(hit["cve"])
    return out


def match_advisories(
    items: List[Dict[str, Any]],
    inventory: List[Dict[str, Any]],
    kev: Optional[CisaKevCatalog] = None,
    nvd: Optional[NvdIndex] = None,
    now: Optional[datetime] = None,
    window_days: Optional[int] = DEFAULT_WINDOW_DAYS,
    mitigated: Optional[Iterable[str]] = None,
    not_affected_when_unmatched: bool = True,
) -> List[Dict[str, Any]]:
    """Match advisories to inventory. Returns contract items (plus optional extra fields).

    Match bases, strongest first:
      * ``cve_version_range``  the detected version is inside an NVD range for an advisory CVE;
      * ``product_name``       the advisory names a product present in the inventory (version
                               unknown or not in the NVD index) -> confirm before acting.
    """
    now = now or utcnow()
    kev = kev or CisaKevCatalog()
    mitigated_ids = set(mitigated or [])
    records = inventory_products(inventory)
    cve_hits = _cve_hits_by_asset(records, nvd)
    cutoff = (now - timedelta(days=window_days)) if window_days else None

    out: List[Dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        pub = parse_iso(it.get("published"))
        if cutoff and pub and pub < cutoff:
            continue
        adv_cves = set(it.get("cves") or [])
        adv_products = set(it.get("products") or [])
        details: List[Dict[str, Any]] = []
        assets: Set[str] = set()
        for r in records:
            pkey = f"{r['vendor']}:{r['product']}"
            version_cves = cve_hits.get(r["asset"], {}).get(pkey, set()) & adv_cves
            if version_cves:
                basis = "cve_version_range"
            elif pkey in adv_products:
                basis = "product_name"
            else:
                continue
            assets.add(r["asset"])
            details.append({"asset": r["asset"], "product": pkey, "version": r.get("version") or None,
                            "basis": basis, "cves": sorted(version_cves),
                            "internet_facing": r["internet_facing"],
                            "never_auto_touch": r["never_auto_touch"]})
        kev_cves = sorted(c for c in adv_cves if kev.contains(c))
        is_kev = bool(it.get("kev")) or bool(kev_cves)
        due: Optional[str] = None
        dues = [kev.get(c).due_date for c in kev_cves if kev.get(c) and kev.get(c).due_date]
        if it.get("kev_due_date"):
            dues.append(str(it["kev_due_date"]))
        parsed_dues = sorted(d for d in (parse_iso(x) for x in dues) if d)
        if is_kev and parsed_dues:
            due = iso(parsed_dues[0])
        if it.get("advisory_id") in mitigated_ids:
            status = "mitigated"
        elif assets:
            status = "open"
        else:
            status = "not_affected" if not_affected_when_unmatched else "open"
        out.append({
            "advisory_id": it.get("advisory_id"),
            "source": it.get("source"),
            "title": it.get("title", ""),
            "published": it.get("published"),
            "url": it.get("url", ""),
            "cves": sorted(adv_cves),
            "products": sorted(adv_products),
            "matched_assets": sorted(assets),
            "kev": is_kev,
            "due_by": due,
            "status": status,
            "verification": it.get("verification") if it.get("verification") in ("V", "S", "U") else "U",
            # Optional, additive fields:
            "match_details": details,
            "injection_markers": list(it.get("injection_markers") or []),
            "counter_ids": ["C02"] if (adv_cves and assets) else [],
        })
    # Newest first, then open-and-KEV ahead of the rest (stable sorts).
    out.sort(key=lambda x: x.get("published") or "", reverse=True)
    out.sort(key=lambda x: (x["status"] != "open", not x["kev"]))
    return out


def index_staleness(index: Dict[str, Any], now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or utcnow()
    fetched = parse_iso(index.get("fetched_at"))
    age = (now - fetched) if fetched else None
    status = classify_age(age) if fetched else "missing"
    return {"fetched_at": index.get("fetched_at"), "status": status,
            "age_hours": round(age.total_seconds() / 3600.0, 1) if age is not None else None,
            "stale": (age is None) or age > STALE_AFTER}


def build_advisory_matches(
    engagement_dir: Union[str, Path],
    cache_dir: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
    window_days: Optional[int] = DEFAULT_WINDOW_DAYS,
    nvd: Optional[NvdIndex] = None,
    kev: Optional[CisaKevCatalog] = None,
    mitigated: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    now = now or utcnow()
    cdir = Path(cache_dir or DEFAULT_CACHE_DIR)
    index = load_index(cdir)
    inventory = load_inventory(engagement_dir)
    if kev is None:
        kev = CisaKevCatalog.from_file(cdir / "cisa_kev.json")
    if nvd is None:
        nvd = NvdIndex.from_dir(cdir / "nvd")
    fresh = index_staleness(index, now)
    items = match_advisories(index.get("items") or [], inventory, kev=kev, nvd=nvd, now=now,
                             window_days=window_days, mitigated=mitigated)
    return {
        "schema": MATCHES_SCHEMA,
        "generated_at": iso(now),
        "stale": fresh["stale"],
        "intel_freshness": fresh,
        "inventory_assessed": bool(inventory),
        "window_days": window_days,
        "items": items,
    }


def write_advisory_matches(engagement_dir: Union[str, Path], **kwargs: Any) -> Path:
    """Write <engagement>/intel/advisory-matches.json (shared contract) and return its path."""
    result = build_advisory_matches(engagement_dir, **kwargs)
    out = Path(engagement_dir) / "intel" / "advisory-matches.json"
    _write_atomic(out, json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Advisory ingestion (explicit --update) and offline inventory matching")
    ap.add_argument("--update", action="store_true", help="fetch enabled feeds now (network) into the offline cache")
    ap.add_argument("--refresh-kev", action="store_true", help="with --update: also replace cisa_kev.json (snapshot kept)")
    ap.add_argument("--source", action="append", default=None, help="limit --update to this source id (repeatable)")
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--engagement", default=None, help="write <engagement>/intel/advisory-matches.json")
    ap.add_argument("--window-days", type=int, default=DEFAULT_WINDOW_DAYS)
    args = ap.parse_args(argv)
    if not args.update and not args.engagement:
        ap.error("nothing to do: pass --update and/or --engagement")
    if args.update:
        res = update_advisories(args.cache_dir, source_ids=args.source, refresh_kev_catalog=args.refresh_kev)
        for sid, r in sorted(res["sources"].items()):
            print(f"  {sid}: {r.get('status')} {r.get('count', '')} {r.get('error', '')}".rstrip())
        print(f"advisory index: {res['items']} item(s)")
    if args.engagement:
        p = write_advisory_matches(args.engagement, cache_dir=args.cache_dir, window_days=args.window_days)
        data = json.loads(p.read_text(encoding="utf-8"))
        n_open = sum(1 for i in data["items"] if i["status"] == "open")
        print(f"advisory matches: {len(data['items'])} in window, {n_open} affecting inventory"
              + (" (intel is stale)" if data["stale"] else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

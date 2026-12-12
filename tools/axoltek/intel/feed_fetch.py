# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Safe downloader and content validators for runtime-only vulnerability feeds.

Credentialed-depth design, sections 2.14 and 5.8. Used by ``intel/vuln_content_sync`` (MSRC CVRF,
OSV.dev ecosystem dumps, endoflife.date) and, through the command line, by
``tools/Update-Utilities.ps1 -UpdateCveFeed`` (NVD).

Safety rules (all enforced here so pytest covers them):

* HTTPS only, and the URL host must be in the caller's allow-list. Every redirect hop is checked
  against the same allow-list, and so is the final URL.
* stdlib ``urllib.request`` with default TLS verification (no custom SSL context, no proxies added).
* ``User-Agent: Axoltek-Intel-Sync/1.0``; at least ``rate_limit_s`` seconds between requests to one host.
* The body is streamed to ``<dest>.download-<pid>.tmp`` and the download is aborted past ``max_bytes``.
  The validator runs on the temp file, then ``os.replace`` moves it into place. The temp file is
  deleted in ``finally``, so the previous cache file is kept on ANY failure.
* Zip archives (OSV) are read member by member and never extracted to disk. Member names must match
  ``MEMBER_NAME_RE``; member count, member size, total uncompressed size and the compression ratio are
  capped. JSON only, no XML parsing.

No user or engagement data is ever sent: requests carry only the fixed feed URL and the headers above.

Command line::

    python -m axoltek.intel.feed_fetch --validate {msrc,osv,eol,nvd,epss} <file>
    python -m axoltek.intel.feed_fetch --fetch {msrc,osv,eol,nvd,epss} <https-url> <dest-file>
    python -m axoltek.intel.feed_fetch --record-fetch <feed> <file-relative-to-cache>
                                       [--cache-dir DIR] [--sha256 HEX] [--source-url URL] [--records N]

``--validate`` prints one JSON line (``{"ok": true, "feed", "file", "bytes", "sha256"}`` or
``{"ok": false, "feed", "file", "error"}``) and exits 0 / 1. ``--fetch`` runs :func:`fetch` with the
feed's allow-list, size cap and validator (so PowerShell callers get every rule above) and prints one
JSON line; exit 0 ok / 1 failed (dest kept) / 2 bad arguments. ``--record-fetch`` stamps
``manifest.json`` ``sources.<feed>.fetched_at`` via ``freshness.record_fetch`` (exit 0 / 1); the feed
must already be registered in ``manifest.json`` with its licence labels, otherwise exit 2.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

USER_AGENT = "Axoltek-Intel-Sync/1.0"

ALLOWED_HOSTS: Dict[str, Set[str]] = {
    "msrc": {"api.msrc.microsoft.com"},
    "osv": {"osv-vulnerabilities.storage.googleapis.com"},
    "eol": {"endoflife.date"},
    "nvd": {"nvd.nist.gov"},
    # EPSS full-score CSV (gzip). The service has been published from both hosts; a redirect between
    # them must not be refused.
    "epss": {"epss.cyentia.com", "epss.empiricalsecurity.com"},
}

MiB = 2 ** 20
GiB = 2 ** 30

# Download caps per feed (design 5.8). NVD is a gzip of one yearly/modified/recent feed.
MAX_BYTES: Dict[str, int] = {
    "msrc": 64 * MiB,
    "osv": 2 * GiB,
    "eol": 32 * MiB,
    "nvd": 512 * MiB,
    "epss": 64 * MiB,
}
# Decompressed cap for one NVD gzip feed (the largest yearly feeds are a few hundred MiB).
NVD_MAX_DECOMPRESSED = 2 * GiB

# OSV all.zip limits. Measured live on 2026-12-04: Ubuntu/all.zip is ~0.9 GB compressed, ~9.0 GiB
# uncompressed in ~78k members, the largest member (a kernel USN) is ~5.7 MiB and the highest
# per-member ratio is ~40. The old 4 GiB total / 5 MiB member caps refused the real Ubuntu archive.
# Members are parsed one at a time and never written to disk, so the total cap only bounds work; the
# ratio cap (zip bomb) and the per-member cap (memory) are the safety limits.
OSV_ZIP_MAX_MEMBERS = 500_000
OSV_ZIP_MAX_MEMBER_BYTES = 32 * MiB
OSV_ZIP_MAX_TOTAL_BYTES = 48 * GiB
OSV_ZIP_MAX_RATIO = 100

# Zip member names: flat file names only (no directories, no path separators, no drive letters
# with a separator). ':' is allowed because real OSV ids contain it (for example "ALSA-2024:1234");
# it is harmless here because members are never written to disk.
MEMBER_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]+\.json$")

DEFAULT_TIMEOUT_S = 60.0
_CHUNK = 64 * 1024

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent.parent.parent / "data" / "intel-cache"

# Per-host time of the last request (monotonic seconds), for the >= rate_limit_s spacing.
_LAST_REQUEST: Dict[str, float] = {}
# Indirection so tests can replace the clock and the sleep without patching the time module.
_monotonic: Callable[[], float] = time.monotonic
_sleep: Callable[[float], None] = time.sleep


class FeedError(Exception):
    """A download or validation failed. The existing cache file was not touched."""


# --------------------------------------------------------------------------------------- URL checks

def _check_url(url: str, allowed_hosts: Set[str]) -> str:
    """Return the lower-case host of ``url`` or raise FeedError (HTTPS + allow-listed host only)."""
    if not isinstance(url, str) or not url:
        raise FeedError("empty URL")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise FeedError(f"unparseable URL: {exc}") from None
    if parts.scheme.lower() != "https":
        raise FeedError(f"refused non-HTTPS URL (scheme {parts.scheme or 'none'!r})")
    if parts.username is not None or parts.password is not None:
        raise FeedError("refused URL with embedded credentials")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise FeedError("URL has no host")
    try:
        port = parts.port
    except ValueError:
        raise FeedError("URL has an invalid port") from None
    if port not in (None, 443):
        raise FeedError(f"refused non-standard port {port}")
    allowed = {h.lower().rstrip(".") for h in (allowed_hosts or set())}
    if host not in allowed:
        raise FeedError(f"host {host!r} is not in the feed allow-list")
    return host


class _AllowListRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows redirects only to HTTPS URLs on allow-listed hosts."""

    def __init__(self, allowed_hosts: Set[str]) -> None:
        super().__init__()
        self._allowed = set(allowed_hosts)

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib API
        try:
            _check_url(newurl, self._allowed)
        except FeedError as exc:
            raise urllib.error.HTTPError(newurl, code, f"redirect refused: {exc}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_opener(allowed_hosts: Set[str]) -> Callable[..., Any]:
    # Only the handlers we need: HTTPS (default certificate verification) plus the checked redirect
    # handler. build_opener still adds its default handler set; the redirect check and the final-URL
    # check below are what keep traffic on HTTPS allow-listed hosts.
    op = urllib.request.build_opener(_AllowListRedirectHandler(allowed_hosts))
    return op.open


def _rate_limit(host: str, rate_limit_s: float) -> None:
    if rate_limit_s and rate_limit_s > 0:
        last = _LAST_REQUEST.get(host)
        if last is not None:
            wait = rate_limit_s - (_monotonic() - last)
            if wait > 0:
                _sleep(wait)
    _LAST_REQUEST[host] = _monotonic()


def _temp_path(dest: Path) -> Path:
    return dest.with_name(f"{dest.name}.download-{os.getpid()}.tmp")


# --------------------------------------------------------------------------------------- download

def fetch(url: str, dest: Path, *, allowed_hosts: Set[str], max_bytes: int,
          validator: Optional[Callable[[Path], None]] = None, opener: Optional[Callable] = None,
          headers: Optional[Dict[str, str]] = None, rate_limit_s: float = 1.0,
          timeout: float = DEFAULT_TIMEOUT_S) -> Dict[str, Any]:
    """Download ``url`` to ``dest`` safely.

    Returns ``{"sha256", "bytes", "url", "final_url"}``. Raises :class:`FeedError` on any problem;
    ``dest`` is never modified unless the download completed, fitted in ``max_bytes`` and passed
    ``validator``. ``opener(request, timeout=...)`` is injectable for tests and must return a
    response object with ``read(n)``, ``geturl()``, ``getcode()`` (or ``status``) and ``close()``.
    """
    host = _check_url(url, allowed_hosts)
    if not isinstance(max_bytes, int) or max_bytes <= 0:
        raise FeedError("max_bytes must be a positive integer")
    dest = Path(dest)
    tmp = _temp_path(dest)
    hdrs = {"Accept": "*/*"}
    for k, v in (headers or {}).items():
        if k.lower() in ("user-agent", "host", "cookie", "authorization"):
            continue  # fixed UA; never send credentials or cookies to a feed host
        hdrs[k] = v
    hdrs["User-Agent"] = USER_AGENT
    open_fn = opener or _default_opener(allowed_hosts)
    resp = None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        _rate_limit(host, rate_limit_s)
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        try:
            resp = open_fn(req, timeout=timeout)
        except FeedError:
            raise
        except urllib.error.HTTPError as exc:
            raise FeedError(f"HTTP {exc.code} from {host}: {exc.reason}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise FeedError(f"download failed ({type(exc).__name__}): {exc}") from None

        final_url = url
        geturl = getattr(resp, "geturl", None)
        if callable(geturl):
            final_url = geturl() or url
        _check_url(final_url, allowed_hosts)  # redirect landed off the allow-list -> refuse

        code = None
        getcode = getattr(resp, "getcode", None)
        if callable(getcode):
            code = getcode()
        if code is None:
            code = getattr(resp, "status", None)
        if code is not None and int(code) != 200:
            raise FeedError(f"unexpected HTTP status {code} from {host}")

        resp_headers = getattr(resp, "headers", None)
        clen = None
        if resp_headers is not None:
            try:
                raw_len = resp_headers.get("Content-Length")
                clen = int(raw_len) if raw_len not in (None, "") else None
            except (TypeError, ValueError, AttributeError):
                clen = None
        if clen is not None and clen > max_bytes:
            raise FeedError(f"download is {clen} bytes, over the {max_bytes}-byte cap")

        digest = hashlib.sha256()
        total = 0
        with open(tmp, "wb") as fh:
            while True:
                try:
                    chunk = resp.read(_CHUNK)
                except (OSError, ValueError) as exc:
                    raise FeedError(f"download interrupted: {exc}") from None
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FeedError(f"download exceeded the {max_bytes}-byte cap")
                digest.update(chunk)
                fh.write(chunk)
        if total == 0:
            raise FeedError("empty download")

        if validator is not None:
            try:
                validator(tmp)
            except FeedError:
                raise
            except Exception as exc:  # a validator bug or parse error must never replace the cache
                raise FeedError(f"validation failed ({type(exc).__name__}): {exc}") from None

        os.replace(tmp, dest)
        return {"sha256": digest.hexdigest(), "bytes": total, "url": url, "final_url": final_url}
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------------------- zip reading

def iter_zip_json(path: Path, *, max_members: int = OSV_ZIP_MAX_MEMBERS,
                  max_member_bytes: int = OSV_ZIP_MAX_MEMBER_BYTES,
                  max_total_bytes: int = OSV_ZIP_MAX_TOTAL_BYTES, max_ratio: int = OSV_ZIP_MAX_RATIO,
                  stats: Optional[Dict[str, int]] = None) -> Iterator[Tuple[str, Any]]:
    """Yield ``(member_name, parsed_json)`` for each member of a zip, without extracting anything.

    The whole archive is rejected (FeedError) when: it is not a zip; it has more than
    ``max_members`` entries; any member name fails ``MEMBER_NAME_RE`` (directories, path separators,
    traversal); any member is encrypted; a member's declared or actual size exceeds
    ``max_member_bytes``; the summed size exceeds ``max_total_bytes``; or a member's
    uncompressed/compressed ratio exceeds ``max_ratio`` (zip bomb). A member that is not valid
    UTF-8 JSON is skipped and counted in ``stats["invalid_json"]``.
    """
    st = stats if stats is not None else {}
    st.setdefault("members", 0)
    st.setdefault("invalid_json", 0)
    try:
        zf = zipfile.ZipFile(Path(path))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise FeedError(f"not a readable zip archive: {exc}") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            raise FeedError(f"zip has {len(infos)} members, over the {max_members} cap")
        declared_total = 0
        for info in infos:
            name = info.filename
            if not MEMBER_NAME_RE.match(name or ""):
                raise FeedError(f"zip member name refused: {name[:80]!r}")
            if info.flag_bits & 0x1:
                raise FeedError(f"zip member is encrypted: {name}")
            if info.file_size > max_member_bytes:
                raise FeedError(f"zip member {name} is {info.file_size} bytes, over the {max_member_bytes} cap")
            declared_total += info.file_size
            if declared_total > max_total_bytes:
                raise FeedError(f"zip uncompressed total exceeds the {max_total_bytes}-byte cap")
            if info.file_size > 0:
                if info.compress_size <= 0 or info.file_size / info.compress_size > max_ratio:
                    raise FeedError(f"zip member {name} compression ratio exceeds {max_ratio} (possible zip bomb)")

        actual_total = 0
        for info in infos:
            try:
                with zf.open(info, "r") as fh:
                    data = fh.read(max_member_bytes + 1)
            except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, RuntimeError) as exc:
                raise FeedError(f"zip member {info.filename} could not be read: {exc}") from None
            if len(data) > max_member_bytes:
                raise FeedError(f"zip member {info.filename} is larger than declared (over the cap)")
            actual_total += len(data)
            if actual_total > max_total_bytes:
                raise FeedError(f"zip uncompressed total exceeds the {max_total_bytes}-byte cap")
            st["members"] += 1
            try:
                obj = json.loads(data.decode("utf-8-sig"))
            except (UnicodeDecodeError, ValueError):
                st["invalid_json"] += 1
                continue
            yield info.filename, obj


# --------------------------------------------------------------------------------------- validators

def _check_size(path: Path, cap: int, label: str) -> int:
    try:
        size = Path(path).stat().st_size
    except OSError as exc:
        raise FeedError(f"{label}: file not readable: {exc}") from None
    if size == 0:
        raise FeedError(f"{label}: file is empty")
    if size > cap:
        raise FeedError(f"{label}: file is {size} bytes, over the {cap}-byte cap")
    return size


def _load_json_file(path: Path, label: str) -> Any:
    try:
        return json.loads(Path(path).read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise FeedError(f"{label}: not valid JSON ({exc.__class__.__name__})") from None


def validate_msrc(path: Path) -> None:
    """MSRC CVRF v3 JSON document: DocumentTracking, ProductTree.FullProductName[], Vulnerability[]."""
    _check_size(path, MAX_BYTES["msrc"], "msrc")
    doc = _load_json_file(path, "msrc")
    if not isinstance(doc, dict):
        raise FeedError("msrc: document is not a JSON object (captive portal or error page?)")
    if not isinstance(doc.get("DocumentTracking"), dict):
        raise FeedError("msrc: missing DocumentTracking")
    tree = doc.get("ProductTree")
    if not isinstance(tree, dict) or not isinstance(tree.get("FullProductName"), list):
        raise FeedError("msrc: missing ProductTree.FullProductName list")
    if not isinstance(doc.get("Vulnerability"), list):
        raise FeedError("msrc: missing Vulnerability list")


def _is_osv_record(obj: Any) -> bool:
    return (isinstance(obj, dict) and isinstance(obj.get("id"), str) and bool(obj["id"].strip())
            and isinstance(obj.get("affected"), list))


def validate_osv_zip(path: Path) -> None:
    """OSV ecosystem ``all.zip``: safe zip limits, and at least one record with ``id`` + ``affected``.

    ``iter_zip_json`` checks every member's name, declared size, the total and the compression ratio
    from the central directory before it yields the first record, so the validator stops at the first
    valid record instead of parsing the whole archive twice (the live Ubuntu archive is ~9 GiB of JSON).
    The caller's full pass still enforces the actual-size caps on every member."""
    _check_size(path, MAX_BYTES["osv"], "osv")
    for _name, obj in iter_zip_json(path):
        if _is_osv_record(obj):
            return
    raise FeedError("osv: archive holds no valid OSV record")


def _eol_release_ok(rel: Any) -> bool:
    if not isinstance(rel, dict):
        return False
    # Legacy API (/api/<slug>.json): {"cycle", "eol", ...}
    if "cycle" in rel and "eol" in rel:
        return True
    # API v1 (/api/v1/products/<slug>/): {"name", "isEol", "eolFrom", ...}
    return "name" in rel and ("isEol" in rel or "eolFrom" in rel)


def validate_eol(path: Path) -> None:
    """endoflife.date product data (legacy list, v1 product, or v1 full dump) with cycle/eol keys."""
    _check_size(path, MAX_BYTES["eol"], "eol")
    doc = _load_json_file(path, "eol")
    releases: List[Any] = []
    if isinstance(doc, list):
        releases = doc
    elif isinstance(doc, dict):
        result = doc.get("result", doc)
        if isinstance(result, dict) and isinstance(result.get("releases"), list):
            releases = result["releases"]
        elif isinstance(result, list):
            # v1 full dump: a list of products, each with "releases"
            for prod in result:
                if isinstance(prod, dict) and isinstance(prod.get("releases"), list):
                    releases.extend(prod["releases"])
    else:
        raise FeedError("eol: unexpected JSON shape")
    if not releases or not any(_eol_release_ok(r) for r in releases):
        raise FeedError("eol: no release entries with cycle/eol information")


def validate_nvd(path: Path, *, max_decompressed: int = NVD_MAX_DECOMPRESSED) -> None:
    """NVD 2.0 ``*.json.gz`` feed: gzip magic ``1f 8b`` and a JSON object with a ``vulnerabilities`` list."""
    _check_size(path, MAX_BYTES["nvd"], "nvd")
    with open(path, "rb") as fh:
        magic = fh.read(2)
    if magic != b"\x1f\x8b":
        raise FeedError("nvd: not a gzip file (captive portal or error page?)")
    buf = bytearray()
    try:
        with gzip.open(path, "rb") as gz:
            while True:
                chunk = gz.read(1 * MiB)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_decompressed:
                    raise FeedError(f"nvd: decompressed size exceeds the {max_decompressed}-byte cap")
    except FeedError:
        raise
    except (OSError, EOFError, zipfile.BadZipFile) as exc:
        raise FeedError(f"nvd: gzip stream is corrupt: {exc}") from None
    try:
        # json.loads accepts a bytearray and detects UTF-8 (with or without a BOM) itself, so the
        # decompressed feed is not copied twice more before parsing.
        doc = json.loads(buf)
    except (UnicodeDecodeError, ValueError):
        raise FeedError("nvd: decompressed content is not valid JSON") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise FeedError("nvd: no 'vulnerabilities' list")


def validate_epss(path: Path) -> None:
    """EPSS ``epss_scores-current.csv.gz``: gzip magic and a ``cve,epss,...`` CSV header within the
    first decompressed lines (the file starts with a ``#model_version`` comment line)."""
    _check_size(path, MAX_BYTES["epss"], "epss")
    with open(path, "rb") as fh:
        magic = fh.read(2)
    if magic != b"\x1f\x8b":
        raise FeedError("epss: not a gzip file (captive portal or error page?)")
    try:
        with gzip.open(path, "rb") as gz:
            head = gz.read(64 * 1024)
    except (OSError, EOFError) as exc:
        raise FeedError(f"epss: gzip stream is corrupt: {exc}") from None
    lines = [ln.strip().lower() for ln in head.decode("utf-8", "replace").splitlines()[:5]]
    if not any(ln.startswith("cve,") and "epss" in ln for ln in lines):
        raise FeedError("epss: no 'cve,epss,...' CSV header")


VALIDATORS: Dict[str, Callable[[Path], None]] = {
    "msrc": validate_msrc,
    "osv": validate_osv_zip,
    "eol": validate_eol,
    "nvd": validate_nvd,
    "epss": validate_epss,
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------------------- CLI

def main(argv: Optional[List[str]] = None, *, opener: Optional[Callable] = None) -> int:
    """Command line. ``opener`` is injectable for tests (used by ``--fetch`` only)."""
    ap = argparse.ArgumentParser(prog="python -m axoltek.intel.feed_fetch",
                                 description="Validate or safely download a feed file, or stamp a feed's fetch time.")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--validate", nargs=2, metavar=("FEED", "FILE"),
                     help="validate FILE as feed FEED (msrc, osv, eol, nvd, epss)")
    grp.add_argument("--fetch", nargs=3, metavar=("FEED", "URL", "DEST"),
                     help="download URL to DEST with FEED's host allow-list, size cap and validator")
    grp.add_argument("--record-fetch", nargs=2, metavar=("FEED", "FILE"),
                     help="stamp manifest.json sources.FEED.fetched_at; FILE is relative to the cache dir")
    ap.add_argument("--cache-dir", default=None, help="intel cache directory (default: data/intel-cache)")
    ap.add_argument("--sha256", default=None)
    ap.add_argument("--source-url", default=None)
    ap.add_argument("--records", type=int, default=None)
    args = ap.parse_args(argv)

    if args.validate:
        feed, file_arg = args.validate
        out: Dict[str, Any] = {"feed": feed, "file": str(file_arg)}
        fn = VALIDATORS.get(feed)
        if fn is None:
            out.update({"ok": False, "error": f"unknown feed {feed!r} (expected one of {sorted(VALIDATORS)})"})
            print(json.dumps(out))
            return 2
        path = Path(file_arg)
        try:
            fn(path)
            out.update({"ok": True, "bytes": path.stat().st_size, "sha256": _sha256_file(path)})
            print(json.dumps(out))
            return 0
        except FeedError as exc:
            out.update({"ok": False, "error": str(exc)})
        except Exception as exc:  # never a traceback for an operator-facing check
            out.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        print(json.dumps(out))
        return 1

    if args.fetch:
        feed, url, dest_arg = args.fetch
        fout: Dict[str, Any] = {"feed": feed, "dest": str(dest_arg)}
        if feed not in VALIDATORS or feed not in ALLOWED_HOSTS or feed not in MAX_BYTES:
            fout.update({"ok": False, "error": f"unknown feed {feed!r} (expected one of {sorted(VALIDATORS)})"})
            print(json.dumps(fout))
            return 2
        try:
            res = fetch(url, Path(dest_arg), allowed_hosts=ALLOWED_HOSTS[feed], max_bytes=MAX_BYTES[feed],
                        validator=VALIDATORS[feed], opener=opener)
            fout.update({"ok": True, "bytes": res["bytes"], "sha256": res["sha256"]})
            print(json.dumps(fout))
            return 0
        except FeedError as exc:
            fout.update({"ok": False, "error": str(exc)})
        except Exception as exc:  # never a traceback for an operator-facing download
            fout.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        print(json.dumps(fout))
        return 1

    feed, file_rel = args.record_fetch
    if not re.match(r"^[a-z0-9_]{1,40}$", feed or ""):
        print(json.dumps({"ok": False, "error": "invalid feed id"}))
        return 2
    rel = Path(file_rel)
    if rel.is_absolute() or ".." in rel.parts:
        print(json.dumps({"ok": False, "error": "FILE must be relative to the cache directory"}))
        return 2
    from axoltek.intel.freshness import _read_json, record_fetch  # local import keeps validation import-light

    cache = Path(args.cache_dir) if args.cache_dir else DEFAULT_CACHE_DIR
    # Only a feed already registered in manifest.json (which carries its licence, attribution and
    # redistribution labels, design 3.10) may be stamped: never create an unlabelled source entry.
    current = _read_json(cache / "manifest.json")
    srcs = current.get("sources") if isinstance(current, dict) else None
    if not isinstance(srcs, dict) or not isinstance(srcs.get(feed), dict):
        print(json.dumps({"ok": False, "error": f"feed {feed!r} is not registered in manifest.json sources"}))
        return 2
    extra: Dict[str, Any] = {}
    if args.sha256:
        extra["snapshot_sha256"] = args.sha256
    if args.source_url:
        extra["source_url"] = args.source_url
    if args.records is not None:
        extra["records"] = args.records
    try:
        record_fetch(cache, feed, rel.as_posix(), allow_new=False, **extra)
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": f"could not write manifest: {exc}"}))
        return 1
    print(json.dumps({"ok": True, "feed": feed, "file": rel.as_posix()}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

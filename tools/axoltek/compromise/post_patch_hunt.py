# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Post-patch compromise hunt (roadmap D-3).

"A gateway patched after the disclosure may still host an attacker." After a KEV-driven
patch, this hunt looks for what an agentic intruder leaves behind between the disclosure
date and the patch:

  * new server-side script files in web roots since the disclosure date;
  * new local administrators and AD privileged-group members;
  * new scheduled tasks, services (and cron/systemd/launchd items) and SSH ``authorized_keys``;
  * outbound connections to webhook / OAST / tunnel / LLM-API egress categories.

Input is collected data, never live access to a remote host: either a *hunt bundle* JSON
(produced by a collector or exported by an administrator) or a
:class:`~axoltek.compromise.collector.HostCompromiseSnapshot` (``to_dict()``), optionally with
a pre-incident baseline snapshot for diffing items that carry no timestamp. Two small local,
read-only Tier-1 helpers (:func:`collect_web_root_files`, :func:`collect_authorized_keys`) only
``stat``/read files on the machine the tool runs on.

Each check reports ``pass`` (looked, found nothing), ``fail`` (found items to review) or
``not_assessed`` (no data supplied) so the report can show "Not assessed" honestly.
Output: ``<engagement>/findings/post-patch-hunt.json``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from axoltek.compromise.egress import EgressClassifier

WEBSHELL_EXTENSIONS = (".jsp", ".jspx", ".php", ".phtml", ".asp", ".aspx", ".ashx", ".asmx", ".cfm", ".war")
PRIVILEGED_GROUPS = ("administrators", "domain admins", "enterprise admins", "schema admins",
                     "account operators", "backup operators", "server operators", "dnsadmins",
                     "group policy creator owners", "wheel", "sudo", "admin")
MAX_WALK_FILES = 200_000

CHECK_META = {
    "web_root_new_files": ("New server-side script files in web root since disclosure", "High", ["C05", "C02"], 2),
    "new_local_admins": ("New local administrators since disclosure", "High", ["C09"], 3),
    "new_ad_admins": ("New AD privileged-group members since disclosure", "Critical", ["C09", "C08"], 3),
    "new_scheduled_tasks": ("New scheduled tasks / cron / launchd items since disclosure", "High", ["C09"], 2),
    "new_services": ("New services / systemd units since disclosure", "High", ["C09"], 2),
    "new_authorized_keys": ("New SSH authorized_keys entries since disclosure", "High", ["C09"], 3),
    "suspicious_egress": ("Outbound connections to webhook / OAST / tunnel / LLM-API services", "High", ["C10", "C12"], 5),
}


def _epoch(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) / (1000.0 if value > 1e11 else 1.0)
    s = str(value).strip()
    m = re.match(r"^/Date\((\d+)", s)
    if m:
        return int(m.group(1)) / 1000.0
    s = s.replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    for cand in (s, s.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(cand)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def _iso(epoch: Optional[float]) -> Optional[str]:
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _first_time(item: Dict[str, Any], *keys: str) -> Optional[float]:
    for k in keys:
        t = _epoch(item.get(k))
        if t is not None:
            return t
    return None


# ---------------------------------------------------------------------------
# Local read-only helpers (Tier 1)
# ---------------------------------------------------------------------------

def collect_web_root_files(roots: Iterable[Union[str, Path]], since: Any = None,
                           extensions: Iterable[str] = WEBSHELL_EXTENSIONS,
                           max_files: int = MAX_WALK_FILES) -> List[Dict[str, Any]]:
    """List script files under *roots* (stat only, never opened or executed)."""
    since_e = _epoch(since)
    exts = tuple(e.lower() for e in extensions)
    out: List[Dict[str, Any]] = []
    seen = 0
    for root in roots:
        rp = Path(root)
        if not rp.is_dir():
            continue
        for dirpath, _dirs, files in os.walk(rp, followlinks=False):
            for fn in files:
                seen += 1
                if seen > max_files:
                    return out
                if not fn.lower().endswith(exts):
                    continue
                fp = Path(dirpath) / fn
                try:
                    st = fp.stat()
                except OSError:
                    continue
                newest = max(st.st_mtime, st.st_ctime)
                if since_e is not None and newest < since_e:
                    continue
                out.append({"path": str(fp), "mtime": _iso(st.st_mtime), "ctime": _iso(st.st_ctime),
                            "size": st.st_size})
    return out


def _key_fingerprint(blob_b64: str) -> str:
    try:
        raw = base64.b64decode(blob_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def parse_authorized_keys(text: str, user: str = "", path: str = "", mtime: Any = None) -> List[Dict[str, Any]]:
    """Parse authorized_keys content into fingerprints (keys are data; never used to log in)."""
    out: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.search(r"\b((?:ssh|ecdsa|sk)-[\w@.-]+)\s+([A-Za-z0-9+/=]{20,})(?:\s+(.*))?$", line)
        if not m:
            continue
        out.append({"user": user, "path": path, "type": m.group(1), "fingerprint": _key_fingerprint(m.group(2)),
                    "comment": (m.group(3) or "").strip()[:120], "options": line[:m.start()].strip()[:200],
                    "mtime": mtime})
    return out


def collect_authorized_keys(paths: Iterable[Union[str, Path]]) -> List[Dict[str, Any]]:
    """Read local authorized_keys files (read-only) and return key fingerprints."""
    out: List[Dict[str, Any]] = []
    for p in paths:
        fp = Path(p)
        if not fp.is_file():
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
            mtime = _iso(fp.stat().st_mtime)
        except OSError:
            continue
        user = fp.parent.parent.name if fp.parent.name == ".ssh" else ""
        out.extend(parse_authorized_keys(text, user=user, path=str(fp), mtime=mtime))
    return out


# ---------------------------------------------------------------------------
# Hunt
# ---------------------------------------------------------------------------

def _since_check(items: Optional[List[Dict[str, Any]]], since: float, time_keys: tuple,
                 baseline_keys: Optional[set], key_fn) -> Dict[str, Any]:
    if items is None:
        return {"status": "not_assessed", "items": []}
    hits = []
    for it in items:
        if not isinstance(it, dict):
            continue
        t = _first_time(it, *time_keys)
        reason = None
        if t is not None and t >= since:
            reason = "created_after_disclosure"
        elif baseline_keys is not None and key_fn(it) not in baseline_keys:
            reason = "absent_from_baseline"
        elif t is None and baseline_keys is None and it.get("new") is True:
            reason = "collector_marked_new"
        if reason:
            row = dict(it)
            row["reason"] = reason
            hits.append(row)
    return {"status": "fail" if hits else "pass", "items": hits}


def _persistence_from_snapshot(snapshot: Dict[str, Any], kinds: tuple) -> Optional[List[Dict[str, Any]]]:
    pers = snapshot.get("persistence")
    if pers is None:
        return None
    return [p for p in pers if isinstance(p, dict) and str(p.get("kind", "")).lower() in kinds]


def hunt_host(bundle: Dict[str, Any], disclosure_date: Any,
              baseline: Optional[Dict[str, Any]] = None,
              classifier: Optional[EgressClassifier] = None) -> Dict[str, Any]:
    """Run every D-3 check over one host's collected data."""
    since = _epoch(disclosure_date)
    if since is None:
        raise ValueError("disclosure_date must be an ISO date/time")
    clf = classifier or EgressClassifier()
    base = baseline or {}
    checks: Dict[str, Dict[str, Any]] = {}

    # web roots
    web = bundle.get("web_root_files")
    if web is not None:
        web = [w for w in web if isinstance(w, dict) and str(w.get("path", "")).lower().endswith(WEBSHELL_EXTENSIONS)]
    base_web = {str(w.get("path", "")).lower() for w in base.get("web_root_files", []) or []} if "web_root_files" in base else None
    checks["web_root_new_files"] = _since_check(web, since, ("created", "ctime", "mtime", "first_seen"),
                                                base_web, lambda w: str(w.get("path", "")).lower())

    # admins
    def admin_key(a: Dict[str, Any]) -> str:
        return f"{str(a.get('group', '')).lower()}|{str(a.get('name', '')).lower()}"

    for key, fld in (("new_local_admins", "local_admins"), ("new_ad_admins", "ad_admins")):
        items = bundle.get(fld)
        if items is not None:
            items = [a if isinstance(a, dict) else {"name": str(a)} for a in items]
            if fld == "ad_admins":
                items = [a for a in items if not a.get("group") or str(a.get("group")).lower() in PRIVILEGED_GROUPS]
        base_items = base.get(fld)
        base_keys = {admin_key(a if isinstance(a, dict) else {"name": str(a)}) for a in base_items} if base_items is not None else None
        checks[key] = _since_check(items, since, ("added", "whenChanged", "created", "first_seen", "whenCreated"),
                                   base_keys, admin_key)

    # tasks/services: explicit lists, else snapshot persistence
    def pkey(p: Dict[str, Any]) -> str:
        return f"{str(p.get('kind', '')).lower()}|{str(p.get('name', '')).lower()}|{str(p.get('path', p.get('command', ''))).lower()}"

    for key, fld, kinds in (("new_scheduled_tasks", "scheduled_tasks", ("scheduled_task", "cron", "launchd", "task")),
                            ("new_services", "services", ("service", "systemd"))):
        items = bundle.get(fld)
        if items is None:
            items = _persistence_from_snapshot(bundle, kinds)
        base_items = base.get(fld)
        if base_items is None and base.get("persistence") is not None:
            base_items = _persistence_from_snapshot(base, kinds)
        base_keys = {pkey(p) for p in base_items} if base_items is not None else None
        checks[key] = _since_check(items, since, ("created", "registration_date", "install_date", "first_seen", "mtime"),
                                   base_keys, pkey)

    # authorized_keys
    keys = bundle.get("authorized_keys")
    base_fp = {k.get("fingerprint") for k in base.get("authorized_keys", []) or []} if "authorized_keys" in base else None
    checks["new_authorized_keys"] = _since_check(keys, since, ("added", "first_seen", "mtime"), base_fp,
                                                 lambda k: k.get("fingerprint"))

    # egress
    conns = bundle.get("connections")
    if conns is None:
        checks["suspicious_egress"] = {"status": "not_assessed", "items": []}
    else:
        ip_names: Dict[str, List[str]] = {}
        for d in bundle.get("dns_cache") or []:
            if isinstance(d, dict) and d.get("data"):
                ip_names.setdefault(str(d["data"]), []).append(str(d.get("entry", "")))
        hits = []
        for c in conns:
            if not isinstance(c, dict):
                continue
            names = [c.get("remote_host") or c.get("hostname") or ""] + ip_names.get(str(c.get("remote_ip", "")), [])
            for n in names:
                cat = clf.classify(n)
                if cat:
                    hits.append({"remote_ip": c.get("remote_ip"), "remote_port": c.get("remote_port"),
                                 "remote_host": n, "category": cat, "pid": c.get("pid"),
                                 "process": c.get("process") or c.get("image")})
                    break
        for d in bundle.get("dns_cache") or []:
            if isinstance(d, dict):
                cat = clf.classify(d.get("entry"))
                if cat and not any(h["remote_host"] == d.get("entry") for h in hits):
                    hits.append({"remote_ip": d.get("data"), "remote_port": None, "remote_host": d.get("entry"),
                                 "category": cat, "pid": None, "process": None, "via": "dns_cache"})
        checks["suspicious_egress"] = {"status": "fail" if hits else "pass", "items": hits}

    return {"hostname": bundle.get("hostname", ""), "collected_at": bundle.get("collected_at"),
            "checks": checks}


def run_post_patch_hunt(collections: Iterable[Dict[str, Any]], disclosure_date: Any,
                        baselines: Optional[Dict[str, Dict[str, Any]]] = None,
                        classifier: Optional[EgressClassifier] = None,
                        cve: Optional[str] = None) -> Dict[str, Any]:
    """Hunt every host collection; returns the ``post-patch-hunt.json`` document."""
    clf = classifier or EgressClassifier()
    hosts = []
    items = []
    for bundle in collections:
        host = str(bundle.get("hostname", ""))
        res = hunt_host(bundle, disclosure_date, (baselines or {}).get(host), clf)
        hosts.append(res)
        for check_id, chk in res["checks"].items():
            if chk["status"] != "fail":
                continue
            title, sev, cids, layer = CHECK_META[check_id]
            items.append({"check_id": f"D3-{check_id}", "asset": host, "title": title, "severity": sev,
                          "count": len(chk["items"]), "evidence": chk["items"][:50],
                          "counter_ids": cids, "mandiant_layer": layer, "cve": cve})
    statuses = [c["status"] for h in hosts for c in h["checks"].values()]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "disclosure_date": _iso(_epoch(disclosure_date)),
        "cve": cve,
        "hosts": hosts,
        "items": items,
        "summary": {"hosts": len(hosts), "fail": statuses.count("fail"), "pass": statuses.count("pass"),
                    "not_assessed": statuses.count("not_assessed"),
                    "verdict": "review_required" if items else ("clean" if hosts and "pass" in statuses else "not_assessed")},
    }


def write_hunt(result: Dict[str, Any], engagement_dir: Union[str, Path]) -> Path:
    out = Path(engagement_dir) / "findings" / "post-patch-hunt.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return out


def load_collection(path: Union[str, Path]) -> List[Dict[str, Any]]:
    """Load a hunt bundle file (one object, a list, or ``{"hosts": [...]}``)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict) and isinstance(data.get("hosts"), list):
        data = data["hosts"]
    if isinstance(data, dict):
        data = [data]
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def hunt_for_kev_items(engagement_dir: Union[str, Path], collections: List[Dict[str, Any]],
                       classifier: Optional[EgressClassifier] = None) -> List[Dict[str, Any]]:
    """For each ``intel/kev-emergency.json`` item whose state is ``patched``/``verified``, run
    the hunt on that asset using ``kev_date_added`` as the disclosure date. Returns proposed
    state updates (``hunted`` or ``review_required``); it never rewrites the KEV file, which
    belongs to the intel/remediation lanes. Absent file => ``[]``."""
    p = Path(engagement_dir) / "intel" / "kev-emergency.json"
    try:
        kev = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    # KEV items name the asset by IP (inventory key) or hostname; index bundles by both.
    by_host: Dict[str, Dict[str, Any]] = {}
    for c in collections:
        if not isinstance(c, dict):
            continue
        for n in [c.get("hostname"), c.get("ip")] + list(c.get("ips") or []):
            if n:
                by_host.setdefault(str(n).lower(), c)
    out = []
    for it in kev.get("items", []) if isinstance(kev, dict) else []:
        if not isinstance(it, dict) or it.get("state") not in ("patched", "verified"):
            continue
        bundle = by_host.get(str(it.get("asset", "")).lower())
        if bundle is None or _epoch(it.get("kev_date_added")) is None:
            out.append({"cve": it.get("cve"), "asset": it.get("asset"), "proposed_state": it.get("state"),
                        "hunt": "not_assessed"})
            continue
        res = run_post_patch_hunt([bundle], it["kev_date_added"], classifier=classifier, cve=it.get("cve"))
        out.append({"cve": it.get("cve"), "asset": it.get("asset"),
                    # "hunted" only when the hunt ran clean; a bundle where nothing could be
                    # assessed (all checks not_assessed) must not close the KEV item.
                    "proposed_state": "hunted" if res["summary"]["verdict"] == "clean" else it.get("state"),
                    "hunt": res["summary"]["verdict"], "findings": len(res["items"])})
    return out

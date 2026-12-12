# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Watch-mode triggers (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 2.3).

:func:`detect` compares local files with the cursors kept in ``swarm/watch-state.json`` and returns what is new.
A trigger never runs anything itself: the watch child turns it into a short Tier-1 re-check pass (or, for
``decision``, only a fact on the blackboard). Kinds:

* ``alert`` / ``decoy_trip``: new lines in ``alerts/events-*.jsonl`` (decoy classes are decoy trips);
* ``kev_delta``: a new known-exploited match (``intel/kev-emergency.json``) on a device in the inventory, also when
  the cached KEV catalogue grew (``intel/kev_delta``);
* ``new_device`` / ``new_port``: the inventory has a device or port not in ``swarm/inventory-snapshot.json`` and
  not reported before;
* ``log_import``: a new item in ``swarm/imports/index.json``;
* ``agent_tempo``: a new identity at or above ``graph.tempo.AGENT_LIKE_SCORE`` in ``findings/tempo.json``;
* ``decision``: new lines in ``swarm/hitl-decisions.jsonl``;
* ``llm_spend`` (Wave 5): a newly imported AI-service usage file (kind ``llm-usage``) with at least one spending
  spike (``compromise.llm_spend`` check ``D6-spend-spike``). It rides on the import cursor, so it fires once.

The first call (no cursors yet) only records a baseline and fires nothing, and cursors are saved by the caller after
every call, so a restart never fires the same thing twice.

Cursors: alert files are read from a byte offset, and only up to the last complete line (a line the alert service is
still writing is read on the next call, never skipped); a large file is read in bounded pieces. "Seen" lists never drop
an item that is still present (only items that are gone are trimmed), so an unchanged large inventory never fires again,
and each call reports at most ``MAX_FOCUS`` new devices and ports.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.explain import TRIGGER_KINDS, message
from axoltek.swarm.stateio import iso, now_utc, read_json

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_READ_BYTES = 4 * 1024 * 1024
MAX_SEEN = 5000
MAX_FOCUS = 10
DECOY_CLASSES = ("decoy_hit", "device_canary_hit")
IGNORED_CLASSES = ("test",)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_EVENTS_FILE = re.compile(r"^events-\d{8}\.jsonl$")


def _ip(v: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _complete_lines(path: Path, start: int) -> Tuple[List[str], int]:
    """Complete (newline-terminated) lines from byte ``start``, at most ``MAX_READ_BYTES`` per call, and the offset
    just after the last complete line. A file shorter than ``start`` was replaced: read again from the top."""
    try:
        if not path.is_file():
            return [], 0
        size = path.stat().st_size
        if start < 0 or start > size:
            start = 0
        with open(path, "rb") as fh:
            fh.seek(start)
            chunk = fh.read(MAX_READ_BYTES)
    except OSError:
        return [], start
    end = chunk.rfind(b"\n")
    if end < 0:
        if len(chunk) >= MAX_READ_BYTES:       # one absurdly long line: skip it rather than stall forever
            return [], start + len(chunk)
        return [], start
    body = chunk[:end + 1]
    return body.decode("utf-8", errors="replace").splitlines(), start + len(body)


def _count_complete_lines(path: Path) -> Optional[int]:
    try:
        if not path.is_file():
            return 0
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_bytes().count(b"\n")
    except OSError:
        return None


def _keep_seen(seen: Any, current: Any) -> List[str]:
    """Every current item stays "seen"; older items that are gone fill the rest up to ``MAX_SEEN``."""
    cur = {str(x) for x in current}
    gone = sorted({str(x) for x in (seen or [])} - cur)
    room = max(0, MAX_SEEN - len(cur))
    return sorted(cur | set(gone[-room:] if room else []))


def _inventory(eng: Path) -> Dict[str, List[int]]:
    p = eng / "assets" / "inventory.json"
    raw: Any = read_json(p, limit=MAX_FILE_BYTES)
    if raw is None:
        # ConvertTo-Findings writes a plain list of hosts (read_json only returns objects).
        try:
            if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
                lst = json.loads(p.read_text(encoding="utf-8-sig"))
                raw = {"hosts": lst} if isinstance(lst, list) else None
        except (OSError, ValueError, RecursionError):
            raw = None
    out: Dict[str, List[int]] = {}
    try:
        from axoltek.agent.loop import normalize_inventory
        hosts = normalize_inventory(raw) if raw is not None else []
    except Exception:
        hosts = []
    for h in hosts:
        ip = _ip(h.get("ip"))
        if ip:
            out[ip] = sorted(p for p in h.get("ports") or [] if isinstance(p, int) and not isinstance(p, bool))
    return out


def _snapshot(eng: Path) -> Dict[str, List[int]]:
    doc = read_json(eng / SWARM_DIRNAME / "inventory-snapshot.json")
    hosts = (doc or {}).get("hosts")
    if not isinstance(hosts, dict):
        return {}
    return {str(k): [p for p in v if isinstance(p, int)] for k, v in hosts.items() if isinstance(v, list)}


def _trigger(kind: str, at: str, *, assets: Optional[List[str]] = None, **param: Any) -> Dict[str, Any]:
    return {"kind": kind, "at": at, "msg": message("swarm.trigger." + kind, **param),
            "assets": sorted(set(assets or []))[:MAX_FOCUS]}


# ------------------------------------------------------------------------------------- per kind ----
def _alerts(eng: Path, cur: Dict[str, int]) -> Tuple[Dict[str, int], int, int, List[str], Dict[str, int]]:
    """(new cursor, alerts, decoy trips, focus assets). The cursor is a byte offset per file."""
    d = eng / "alerts"
    new_cur: Dict[str, int] = {}
    alerts = trips = 0
    focus: List[str] = []
    inv = None
    try:
        files = sorted(f for f in d.iterdir() if _EVENTS_FILE.match(f.name)) if d.is_dir() else []
    except OSError:
        files = []
    for f in files[-14:]:
        try:
            start = int(cur.get(f.name, 0) or 0)
        except (TypeError, ValueError):
            start = 0
        lines, new_off = _complete_lines(f, start)
        for ln in lines:
            try:
                ev = json.loads(ln)
            except (ValueError, RecursionError):
                continue
            if not isinstance(ev, dict):
                continue
            cls = str(ev.get("event_class") or "")
            if cls in IGNORED_CLASSES:
                continue
            if cls in DECOY_CLASSES:
                trips += 1
            else:
                alerts += 1
            for k in ("dst_ip", "target", "src_ip"):
                ip = _ip(ev.get(k))
                if ip:
                    if inv is None:
                        inv = _inventory(eng)
                    if ip in inv:
                        focus.append(ip)
        new_cur[f.name] = new_off
    return new_cur, alerts, trips, focus, {}


def _kev(eng: Path, seen: List[str], cache_dir: Optional[Union[str, Path]]) -> Tuple[List[str], List[Tuple[str, str]]]:
    inv = _inventory(eng)
    doc = read_json(eng / "intel" / "kev-emergency.json")
    current: List[Tuple[str, str]] = []
    for it in (doc or {}).get("items") or []:
        if not isinstance(it, dict) or not it.get("still_detected", True):
            continue
        if it.get("state") in ("patched", "verified", "closed", "accepted"):
            continue
        cve = str(it.get("cve") or "")
        asset = _ip(it.get("asset"))
        if _CVE.match(cve) and asset and asset in inv:
            current.append((cve, asset))
    added: set = set()
    if cache_dir:
        try:
            from axoltek.intel.kev_delta import delta_from_cache
            added = set(getattr(delta_from_cache(cache_dir), "added_cves", None) or [])
        except Exception:
            added = set()
    known = set(seen)
    new = [(c, a) for c, a in current if f"{c}|{a}" not in known]
    # A CVE the catalogue just added is reported again for a device even when an older line was seen under a
    # different key; ordering: newly catalogued first.
    new.sort(key=lambda t: (t[0] not in added, t[0], t[1]))
    return _keep_seen(known, {f"{c}|{a}" for c, a in current}), new


def _tempo(eng: Path, seen: List[str]) -> Tuple[List[str], int]:
    doc = read_json(eng / "findings" / "tempo.json")
    try:
        from axoltek.graph.tempo import AGENT_LIKE_SCORE
    except Exception:
        AGENT_LIKE_SCORE = 70
    ids = []
    for i in (doc or {}).get("identities") or []:
        try:
            if isinstance(i, dict) and int(i.get("agent_tempo_score") or 0) >= AGENT_LIKE_SCORE:
                ids.append(str(i.get("identity") or "")[:200])
        except (TypeError, ValueError):
            continue
    known = set(seen)
    new = [i for i in ids if i and i not in known]
    return _keep_seen(known, ids), len(new)


def _llm_spend(eng: Path, new_ids: List[str]) -> int:
    """Spending spikes in newly imported usage files (offline; counts only). Never raises."""
    try:
        from axoltek.swarm.ingest import list_imports, load_records
        from axoltek.swarm.watcher import scan_usage
        ids = [str(i.get("import_id")) for i in list_imports(eng).get("items") or []
               if i.get("family") == "usage" and i.get("status") == "ok" and str(i.get("import_id")) in new_ids]
        if not ids:
            return 0
        rows, _ = load_records(eng, "usage", import_ids=ids)
        return len(scan_usage(rows))
    except Exception:
        return 0


# ---------------------------------------------------------------------------------------- detect ----
def detect(eng: Union[str, Path], state: Optional[Dict[str, Any]], now: Optional[datetime] = None,
           cache_dir: Optional[Union[str, Path]] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """``(triggers, new_cursors)``. ``state`` is the ``cursors`` object of ``watch-state.json`` (or None)."""
    e = Path(eng)
    at = iso(now_utc(now))
    baseline = not isinstance(state, dict) or not state.get("initialised")
    cur: Dict[str, Any] = dict(state) if isinstance(state, dict) else {}
    out: List[Dict[str, Any]] = []

    prev_alerts = cur.get("alerts") if isinstance(cur.get("alerts"), dict) else {}
    if cur.get("alerts_unit") != "bytes":
        prev_alerts = {}                       # an older cursor (line counts): take a fresh baseline of alerts
        baseline_alerts = True
    else:
        baseline_alerts = baseline
    acur, alerts, trips, focus, _ = _alerts(e, prev_alerts)
    if baseline_alerts and not baseline:
        alerts = trips = 0
    if not baseline:
        if alerts:
            out.append(_trigger("alert", at, assets=focus, count=alerts))
        if trips:
            out.append(_trigger("decoy_trip", at, assets=focus, count=trips))

    kseen, knew = _kev(e, list(cur.get("kev") or []), cache_dir)
    if not baseline:
        for cve, asset in knew[:MAX_FOCUS]:
            out.append(_trigger("kev_delta", at, assets=[asset], cve=cve))

    inv = _inventory(e)
    snap = _snapshot(e)
    seen_inv = set(cur.get("inventory") or [])
    current_keys = set()
    for ip, ports in inv.items():
        current_keys.add(ip)
        current_keys.update(f"{ip}:{p}" for p in ports)
    if not baseline:
        devs = ports_n = 0
        for ip in sorted(inv):
            if ip not in snap and ip not in seen_inv:
                if devs < MAX_FOCUS:
                    out.append(_trigger("new_device", at, assets=[ip], asset=ip))
                devs += 1
            elif ip in snap or ip in seen_inv:
                new_ports = [p for p in inv[ip] if p not in snap.get(ip, []) and f"{ip}:{p}" not in seen_inv]
                if new_ports and ports_n < MAX_FOCUS:
                    out.append(_trigger("new_port", at, assets=[ip], asset=ip))
                if new_ports:
                    ports_n += 1
    inv_seen = _keep_seen(seen_inv, current_keys)

    try:
        from axoltek.swarm.ingest import list_imports
        ids = [str(i.get("import_id")) for i in list_imports(e).get("items") or [] if i.get("status") == "ok"]
    except Exception:
        ids = []
    known_imp = set(cur.get("imports") or [])
    new_imp = [i for i in ids if i not in known_imp]
    if not baseline and new_imp:
        out.append(_trigger("log_import", at, count=len(new_imp)))
        spikes = _llm_spend(e, new_imp)
        if spikes:
            out.append(_trigger("llm_spend", at, count=spikes))

    tseen, tnew = _tempo(e, list(cur.get("tempo") or []))
    if not baseline and tnew:
        out.append(_trigger("agent_tempo", at, count=tnew))

    dprev = int(cur.get("decisions", 0) or 0)
    counted = _count_complete_lines(e / SWARM_DIRNAME / "hitl-decisions.jsonl")
    dlines = dprev if counted is None else counted     # too large to count: wait, never fire on a guess
    if dprev > dlines:
        dprev = 0
    if not baseline and dlines > dprev:
        out.append(_trigger("decision", at, count=dlines - dprev))

    new_state = {"initialised": True, "alerts": acur, "alerts_unit": "bytes", "kev": kseen, "inventory": inv_seen,
                 "imports": _keep_seen(known_imp, ids), "tempo": tseen, "decisions": dlines,
                 "updated_at": at}
    return [t for t in out if t["kind"] in TRIGGER_KINDS], new_state


def focus_assets(triggers: List[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for t in triggers:
        for a in t.get("assets") or []:
            if a not in out:
                out.append(a)
    return out[:MAX_FOCUS]


def needs_pass(triggers: List[Dict[str, Any]]) -> bool:
    """A ``decision`` alone only records a fact; every other kind asks for a focused re-check pass."""
    return any(t.get("kind") != "decision" for t in triggers)

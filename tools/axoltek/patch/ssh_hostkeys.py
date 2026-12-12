# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""SSH host-key trust: keyscan first pass, operator approval, hash-anchored pins, strict afterwards [OD-3].

docs/CREDENTIALED-DEPTH-DESIGN.md sections 2.9 and 3.5. Flow:

1. ``keyscan_hosts`` (a network contact, so gated by ``CredentialGate(kind="linux").preflight()`` and a
   per-host refusal check) runs ``ssh-keyscan`` one host at a time, parses only well-formed key lines,
   computes the SHA256 fingerprints itself (no ssh-keygen), compares them with the current pins
   (``new | trusted | changed | no_key``) and persists the scan as evidence under a random scan token.
2. The operator approves fingerprints in the GUI. ``approve_pins`` / ``save_pins`` accept ONLY
   (host, keyType, sha256) triples that are present in that persisted scan and still within its TTL, so
   a client can never inject a key blob. A ``changed`` key needs an explicit ``allow_replace``.
3. Each save writes ``credentialed/ssh-host-keys.json`` and an identical immutable snapshot anchored in
   the evidence manifest (kind ``ssh_hostkey_pins``). ``pins_integrity_issue`` (called by the gate before
   every Linux run) refuses when the live file no longer matches the anchored hash or any pin's
   fingerprint does not match its key (tamper => refuse).
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import ipaddress
import json
import re
import secrets
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Union

from axoltek.guard.evidence import (append_evidence_manifest, atomic_write_bytes, latest_entry, sha256_bytes,
                                    write_anchored)

PINS_REL = "credentialed/ssh-host-keys.json"
PINS_SCHEMA = "axoltek.ssh-pins/1"
SCAN_SCHEMA = "axoltek.ssh-keyscan/1"
PINS_KIND = "ssh_hostkey_pins"
SCAN_KIND = "ssh_hostkey_scan"
PINS_SNAPSHOT_DIR = "evidence/credentialed/pins"
SCAN_DIR = "evidence/credentialed/keyscan"
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
SCAN_TTL_S = 900
KEYSCAN_TIMEOUT_S = 20
STATUSES = ("new", "trusted", "changed", "no_key")

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\Z")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}\Z")
_BLOB_RE = re.compile(r"^[A-Za-z0-9+/]{1,2048}={0,2}\Z")
_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}\Z")


def _msg(key: str, **params: Any) -> str:
    from axoltek.safety.authorization import message
    return message(key, **params)


def _iso(dt: _dt.datetime) -> str:
    if dt.tzinfo is not None:
        dt = dt.astimezone(_dt.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(v: Any) -> Optional[_dt.datetime]:
    try:
        return _dt.datetime.strptime(str(v), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def _is_ipv4(ip: Any) -> bool:
    if not isinstance(ip, str) or not _IPV4_RE.match(ip):
        return False
    try:
        return str(ipaddress.IPv4Address(ip)) == ip
    except ValueError:
        return False


# ---------------------------------------------------------------------------- fingerprints + parsing

def fingerprint(blob_b64: str) -> str:
    """``"SHA256:" + b64(sha256(b64decode(blob))).rstrip("=")`` (same as ``ssh-keygen -lf``)."""
    raw = base64.b64decode(blob_b64, validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def blob_key_type(blob_b64: str) -> Optional[str]:
    """The key type string encoded at the start of the blob (must equal the declared keyType)."""
    try:
        raw = base64.b64decode(blob_b64, validate=True)
    except (ValueError, TypeError):
        return None
    if len(raw) < 4:
        return None
    n = int.from_bytes(raw[:4], "big")
    if n <= 0 or n > 64 or len(raw) < 4 + n:
        return None
    try:
        return raw[4:4 + n].decode("ascii")
    except UnicodeDecodeError:
        return None


def _key_ok(key_type: Any, blob: Any) -> bool:
    return (key_type in KEY_TYPES and isinstance(blob, str) and bool(_BLOB_RE.match(blob))
            and blob_key_type(blob) == key_type)


def parse_keyscan(output: str, ip: str) -> List[Dict[str, str]]:
    """Only lines ``<ip> <keyType> <blob>`` for exactly this ip are accepted; comments, banners, other
    hosts, unknown types and malformed blobs are ignored. One entry per key type (first wins)."""
    out: List[Dict[str, str]] = []
    seen = set()
    for ln in str(output or "").splitlines()[:200]:
        parts = ln.strip().split()
        if len(parts) != 3 or parts[0] != ip:
            continue
        kt, blob = parts[1], parts[2]
        if kt in seen or not _key_ok(kt, blob):
            continue
        seen.add(kt)
        out.append({"keyType": kt, "key": blob, "sha256": fingerprint(blob)})
    return out


def preferred(keys: List[Dict[str, str]]) -> Optional[Dict[str, str]]:
    """ed25519 > ecdsa (256, 384, 521) > rsa."""
    ranked = sorted((k for k in keys or [] if k.get("keyType") in KEY_TYPES),
                    key=lambda k: KEY_TYPES.index(k["keyType"]))
    return ranked[0] if ranked else None


# ---------------------------------------------------------------------------- pin store

def _pins_list(doc: Any) -> List[Dict[str, Any]]:
    pins = doc.get("pins") if isinstance(doc, dict) else None
    return [p for p in pins if isinstance(p, dict)] if isinstance(pins, list) else []


def load_pins(engagement_dir: Union[str, Path]) -> Dict[str, Any]:
    """host -> pin entry ({} when there is no pin file or it does not parse). Callers that gate on pins
    must call ``pins_integrity_issue`` first (the gate does this in preflight)."""
    try:
        doc = json.loads((Path(engagement_dir) / PINS_REL).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return {str(p.get("host")): p for p in _pins_list(doc) if isinstance(p.get("host"), str)}


def pins_problems(doc: Any) -> List[str]:
    """Structural problems of a pin document ([] = ok)."""
    if not isinstance(doc, dict) or doc.get("schema") != PINS_SCHEMA or not isinstance(doc.get("pins"), list):
        return ["pin file schema"]
    probs: List[str] = []
    hosts = set()
    for i, p in enumerate(doc["pins"]):
        if not isinstance(p, dict):
            probs.append(f"pin {i}: not an object")
            continue
        h = p.get("host")
        if not _is_ipv4(h):
            probs.append(f"pin {i}: host")
        elif h in hosts:
            probs.append(f"pin {i}: duplicate host")
        else:
            hosts.add(h)
        if not _key_ok(p.get("keyType"), p.get("key")):
            probs.append(f"pin {i}: key")
        elif p.get("sha256") != fingerprint(p["key"]):
            probs.append(f"pin {i}: fingerprint does not match key")
    return probs


DISTRIBUTED_BINDING_FIELD = "sshPinsSha256"  # scope.json distributedCollector.<field> (signed with the slice)


def distributed_pins_binding(engagement_dir: Union[str, Path], *,
                             scope: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """The pin-file sha256 that a distributed collector slice's scope.json binds (written by
    ``distributed.scope_split.write_slices`` BEFORE the slice is signed), or None when this engagement is
    not a pin-bound slice. The evidence manifest of a slice is unsigned and travels with it, so the
    manifest anchor alone cannot stop a swap in transit; this signed value can. A present but malformed
    value is returned as-is (it can never equal a real digest, so the pins are refused: fail closed).
    ``scope`` (an already-loaded scope.json dict, as the gate holds) avoids a second read of scope.json."""
    if scope is None:
        try:
            scope = json.loads((Path(engagement_dir) / "scope.json").read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return None  # no/unreadable scope: the gate refuses on its own scope check
    dc = scope.get("distributedCollector") if isinstance(scope, dict) else None
    if not isinstance(dc, dict) or DISTRIBUTED_BINDING_FIELD not in dc:
        return None
    v = dc.get(DISTRIBUTED_BINDING_FIELD)
    return v if isinstance(v, str) else "invalid"


def pins_integrity_issue(engagement_dir: Union[str, Path]) -> Optional[str]:
    """None when the pin file is absent (= no pins) or intact: sha256 of the live file equals the latest
    ``ssh_hostkey_pins`` manifest entry AND every pin's fingerprint equals ``fingerprint(key)``."""
    eng = Path(engagement_dir)
    try:
        raw: Optional[bytes] = (eng / PINS_REL).read_bytes()
    except FileNotFoundError:
        raw = None
    except OSError:
        return _msg("cred.gate.pins_tampered")
    return pins_integrity_issue_bytes(eng, raw)


def pins_integrity_issue_bytes(engagement_dir: Union[str, Path], raw: Optional[bytes], *,
                               scope: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """The full pin-integrity check on bytes the CALLER read once (``raw`` None = the pin file is absent),
    so the bytes checked are exactly the bytes the caller then parses and uses: manifest anchor, the
    signed distributed-slice binding, and every pin's fingerprint == ``fingerprint(key)``."""
    eng = Path(engagement_dir)
    bound = distributed_pins_binding(eng, scope=scope)
    if raw is None:
        # A signed distributed slice that binds pins must carry exactly those pins.
        return _msg("cred.gate.pins_tampered") if bound is not None else None
    ent = latest_entry(eng, PINS_KIND)
    if not ent or ent.get("sha256") != sha256_bytes(raw):
        return _msg("cred.gate.pins_tampered")
    if bound is not None and bound != sha256_bytes(raw):
        return _msg("cred.gate.pins_tampered")
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return _msg("cred.gate.pins_tampered")
    if pins_problems(doc):
        return _msg("cred.gate.pins_tampered")
    return None


def _next_snapshot_rel(eng: Path) -> str:
    d = eng / PINS_SNAPSHOT_DIR
    n = 0
    if d.is_dir():
        for f in d.glob("ssh-host-keys-*.json"):
            m = re.match(r"^ssh-host-keys-(\d{4,})\.json$", f.name)
            if m:
                n = max(n, int(m.group(1)))
    return f"{PINS_SNAPSHOT_DIR}/ssh-host-keys-{n + 1:04d}.json"


def pins_bytes(pins: Iterable[Dict[str, Any]]) -> bytes:
    ordered = sorted((dict(p) for p in pins), key=lambda p: tuple(int(x) for x in str(p["host"]).split(".")))
    return (json.dumps({"schema": PINS_SCHEMA, "pins": ordered}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def write_pins(engagement_dir: Union[str, Path], pins: Iterable[Dict[str, Any]]) -> str:
    """Write the live pin file and an identical anchored snapshot; returns the sha256."""
    eng = Path(engagement_dir)
    data = pins_bytes(pins)
    probs = pins_problems(json.loads(data.decode("utf-8")))
    if probs:
        raise ValueError("refusing to write invalid pins: " + "; ".join(probs))
    atomic_write_bytes(eng / PINS_REL, data)
    return write_anchored(eng, _next_snapshot_rel(eng), data, PINS_KIND)


def write_known_hosts(pins: Dict[str, Any], hosts: Iterable[str], path: Path) -> Path:
    """Run-private known_hosts: ``<ip> <keyType> <key>`` for pinned hosts only (invalid pins skipped)."""
    lines = []
    for h in hosts:
        p = pins.get(h) if isinstance(pins, dict) else None
        if _is_ipv4(h) and isinstance(p, dict) and _key_ok(p.get("keyType"), p.get("key")) \
                and p.get("sha256") == fingerprint(p["key"]):
            lines.append(f"{h} {p['keyType']} {p['key']}")
    path = Path(path)
    atomic_write_bytes(path, ("\n".join(lines) + ("\n" if lines else "")).encode("ascii"))
    return path


# ---------------------------------------------------------------------------- compare

def diff_against_pins(pins: Dict[str, Any], scanned: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Per scanned host: {"host", "keyType", "sha256", "status", "pinned"}. Status: ``no_key`` (nothing
    usable returned), ``new`` (no pin), ``trusted`` (the pinned key type is offered with the pinned
    fingerprint), ``changed`` (pinned type offered with another fingerprint, or no longer offered)."""
    out: List[Dict[str, Any]] = []
    for row in scanned or []:
        host = row.get("host")
        keys = [k for k in row.get("keys") or [] if isinstance(k, dict)]
        pin = pins.get(host) if isinstance(pins, dict) else None
        pinned = {"keyType": pin.get("keyType"), "sha256": pin.get("sha256")} if isinstance(pin, dict) else None
        if not keys:
            out.append({"host": host, "keyType": None, "sha256": None, "status": "no_key", "pinned": pinned})
            continue
        if not pinned:
            k = preferred(keys)
            out.append({"host": host, "keyType": k["keyType"], "sha256": k["sha256"], "status": "new",
                        "pinned": None})
            continue
        same = next((k for k in keys if k["keyType"] == pinned["keyType"]), None)
        if same and same["sha256"] == pinned["sha256"]:
            out.append({"host": host, "keyType": same["keyType"], "sha256": same["sha256"], "status": "trusted",
                        "pinned": pinned})
        else:
            k = same or preferred(keys)
            out.append({"host": host, "keyType": k["keyType"], "sha256": k["sha256"], "status": "changed",
                        "pinned": pinned})
    return out


# ---------------------------------------------------------------------------- keyscan (network, gated)

def _default_keyscan_runner(argv: List[str], timeout: float) -> Dict[str, Any]:
    from axoltek.patch.ssh_exec import _default_runner
    return _default_runner(argv, timeout)


def keyscan_argv(keyscan_path: str, ip: str) -> List[str]:
    if not _is_ipv4(ip):
        raise ValueError("target must be a literal IPv4 address")
    return [str(keyscan_path), "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", "22", "--", ip]


def keyscan_hosts(engagement_dir: Union[str, Path], hosts: List[str], *, tier: int,
                  runner: Optional[Callable[[List[str], float], Dict[str, Any]]] = None, resolver=None,
                  now_fn: Optional[Callable[[], _dt.datetime]] = None, environ=None,
                  keyscan_path: Optional[str] = None) -> Dict[str, Any]:
    """Gated first pass. Returns {"ok", "note", "refusal_code", "scan_token", "expires_at", "results":
    [{"host", "keyType", "sha256", "status", "keys"}], "refused": [{"host", "reason"}]}. Nothing is
    contacted unless ``CredentialGate(kind="linux").preflight()`` passes; each host is re-checked."""
    from axoltek.guard.check_results import new_run_id
    from axoltek.safety.cred_gate import CredentialGate
    eng = Path(engagement_dir)
    gate = CredentialGate(eng, "linux", tier, resolver=resolver, now_fn=now_fn, environ=environ)
    base: Dict[str, Any] = {"ok": False, "note": "", "refusal_code": None, "scan_token": None,
                            "expires_at": None, "results": [], "refused": []}
    why = gate.preflight()
    if why:
        base.update(note=why, refusal_code=gate.refusal_code)
        return base
    if keyscan_path is None and runner is None:
        from axoltek.patch.ssh_exec import find_ssh_client
        keyscan_path = find_ssh_client(tool="ssh-keyscan")
        if not keyscan_path:
            base.update(note=_msg("cred.ssh_no_client"), refusal_code="no_client")
            return base
    path = keyscan_path or "ssh-keyscan"
    run = runner or _default_keyscan_runner
    targets: List[str] = []
    for h in dict.fromkeys(str(x).strip() for x in hosts or []):
        r = gate.host_refusal(h, require_pin=False)
        if r:
            base["refused"].append({"host": h, "reason": r})
        else:
            targets.append(h)
    if not targets:
        base.update(note=_msg("cred.keyscan.no_targets"), ok=True)
        return base
    gate.anchor(new_run_id(gate.now()))   # authorization record into the evidence chain before contact
    scanned: List[Dict[str, Any]] = []
    for h in targets:
        stop = gate.check()
        if stop:
            base["refused"].append({"host": h, "reason": stop})
            continue
        res = run(keyscan_argv(path, h), KEYSCAN_TIMEOUT_S)
        scanned.append({"host": h, "keys": parse_keyscan(str(res.get("stdout") or ""), h)})
    pins = getattr(gate, "_pins", None) or {}
    statuses = {d["host"]: d for d in diff_against_pins(pins, scanned)}
    now = gate.now()
    token = re.sub(r"[^A-Za-z0-9_-]", "", secrets.token_urlsafe(16))
    expires = now + _dt.timedelta(seconds=SCAN_TTL_S)
    doc = {"schema": SCAN_SCHEMA, "scan_token": token, "created_at": _iso(now), "expires_at": _iso(expires),
           "results": [{"host": s["host"], "keys": s["keys"], "status": statuses[s["host"]]["status"]}
                       for s in scanned]}
    write_anchored(eng, f"{SCAN_DIR}/{token}.json",
                   (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), SCAN_KIND)
    results = []
    for s in scanned:
        d = statuses[s["host"]]
        results.append({"host": s["host"], "keyType": d["keyType"], "sha256": d["sha256"], "status": d["status"],
                        "pinned": d["pinned"],
                        "keys": [{"keyType": k["keyType"], "sha256": k["sha256"]} for k in s["keys"]]})
    base.update(ok=True, scan_token=token, expires_at=doc["expires_at"], results=results,
                scanned=doc)
    return base


keyscan = keyscan_hosts   # short name used by the GUI plan


# ---------------------------------------------------------------------------- approval

def load_scan(engagement_dir: Union[str, Path], scan_token: str) -> Optional[Dict[str, Any]]:
    """The persisted keyscan for a token, only if it is still anchored unchanged in the evidence manifest."""
    if not isinstance(scan_token, str) or not _TOKEN_RE.match(scan_token):
        return None
    eng = Path(engagement_dir)
    rel = f"{SCAN_DIR}/{scan_token}.json"
    try:
        raw = (eng / rel).read_bytes()
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != SCAN_SCHEMA or doc.get("scan_token") != scan_token:
        return None
    digest = sha256_bytes(raw)
    try:
        lines = (eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for ln in lines:
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("kind") == SCAN_KIND and e.get("rel_path") == rel and e.get("sha256") == digest:
            return doc
    return None


def save_pins(engagement_dir: Union[str, Path], approvals: List[Dict[str, str]], scanned: Dict[str, Any], *,
              approved_via: str = "gui", allow_replace: bool = False,
              now_fn: Optional[Callable[[], _dt.datetime]] = None) -> Dict[str, Any]:
    """Pin the approved keys. ``scanned`` is a keyscan document (``axoltek.ssh-keyscan/1``, e.g. the
    server-side cache). An approval is accepted only when its (host, keyType, sha256) is present in
    ``scanned`` AND in the anchored, persisted scan for the same token, within the TTL. The key blob is
    always taken from the scan, never from the caller. Returns {"approved": [...], "refused": [...]}."""
    eng = Path(engagement_dir)
    now = (now_fn or (lambda: _dt.datetime.now(_dt.timezone.utc)))()
    out: Dict[str, Any] = {"approved": [], "refused": []}
    token = scanned.get("scan_token") if isinstance(scanned, dict) else None
    persisted = load_scan(eng, token) if token else None
    exp = _parse_iso((scanned or {}).get("expires_at")) if isinstance(scanned, dict) else None
    if persisted is None or exp is None or now >= exp or _parse_iso(persisted.get("expires_at")) != exp:
        for a in approvals or []:
            out["refused"].append({"host": str((a or {}).get("host") or ""), "reason": _msg("cred.hostkey.scan_expired")})
        return out
    integrity = pins_integrity_issue(eng)
    if not integrity and distributed_pins_binding(eng) is not None:
        # Pins of a pin-bound distributed slice are managed on the master (signed with the slice);
        # a local approval would break that binding, so it is refused with a plain explanation.
        integrity = _msg("cred.hostkey.pins_distributed")
    if integrity:
        for a in approvals or []:
            out["refused"].append({"host": str((a or {}).get("host") or ""), "reason": integrity})
        return out

    def index(doc: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        return {str(r.get("host")): r for r in doc.get("results") or [] if isinstance(r, dict)}

    mine, theirs = index(scanned), index(persisted)
    pins = load_pins(eng)
    changed = False
    seen_hosts = set()
    for a in approvals or []:
        a = a if isinstance(a, dict) else {}
        host, kt, fp = str(a.get("host") or ""), a.get("keyType"), a.get("sha256")
        if host in seen_hosts or not _is_ipv4(host) or kt not in KEY_TYPES or not isinstance(fp, str) \
                or not _FP_RE.match(fp):
            out["refused"].append({"host": host, "reason": _msg("cred.hostkey.not_in_scan")})
            continue
        seen_hosts.add(host)
        r1, r2 = mine.get(host), theirs.get(host)
        k1 = next((k for k in (r1 or {}).get("keys") or [] if k.get("keyType") == kt and k.get("sha256") == fp), None)
        k2 = next((k for k in (r2 or {}).get("keys") or [] if k.get("keyType") == kt and k.get("sha256") == fp), None)
        if not k1 or not k2 or k1.get("key") != k2.get("key") or not _key_ok(kt, k2.get("key")) \
                or fingerprint(k2["key"]) != fp:
            out["refused"].append({"host": host, "reason": _msg("cred.hostkey.not_in_scan")})
            continue
        cur = pins.get(host)
        if isinstance(cur, dict) and cur.get("keyType") == kt and cur.get("sha256") == fp:
            out["approved"].append({"host": host, "keyType": kt, "sha256": fp, "status": "trusted"})
            continue
        replaces = None
        if isinstance(cur, dict):
            if not allow_replace:
                out["refused"].append({"host": host, "reason": _msg("cred.hostkey.changed_needs_replace")})
                continue
            replaces = {"keyType": cur.get("keyType"), "sha256": cur.get("sha256")}
        pins[host] = {"host": host, "keyType": kt, "key": k2["key"], "sha256": fp, "approvedAt": _iso(now),
                      "approvedVia": re.sub(r"[^a-z0-9_-]", "", str(approved_via or "gui").lower())[:16] or "gui",
                      "scanToken": token, "replaces": replaces}
        changed = True
        out["approved"].append({"host": host, "keyType": kt, "sha256": fp,
                                "status": "replaced" if replaces else "new"})
    if changed:
        out["pins_sha256"] = write_pins(eng, pins.values())
    return out


def approve_pins(engagement_dir: Union[str, Path], scan_token: str, approvals: List[Dict[str, str]], *,
                 approved_via: str = "gui", allow_replace: bool = False,
                 now_fn: Optional[Callable[[], _dt.datetime]] = None) -> Dict[str, Any]:
    """Approve against the persisted scan for ``scan_token`` (contract 2.9)."""
    doc = load_scan(engagement_dir, scan_token)
    if doc is None:
        return {"approved": [], "refused": [{"host": str((a or {}).get("host") or ""),
                                             "reason": _msg("cred.hostkey.scan_expired")} for a in approvals or []]}
    return save_pins(engagement_dir, approvals, doc, approved_via=approved_via, allow_replace=allow_replace,
                     now_fn=now_fn)


def pinned_count(engagement_dir: Union[str, Path]) -> int:
    """Number of pins in an intact pin file (0 when absent or failing the integrity check)."""
    if pins_integrity_issue(engagement_dir):
        return 0
    return len(load_pins(engagement_dir))


__all__ = ["PINS_REL", "PINS_SCHEMA", "KEY_TYPES", "SCAN_TTL_S", "fingerprint", "parse_keyscan", "preferred",
           "load_pins", "pins_integrity_issue", "pins_integrity_issue_bytes", "keyscan_hosts", "keyscan", "diff_against_pins", "save_pins",
           "approve_pins", "write_known_hosts", "write_pins", "load_scan", "pinned_count", "pins_bytes",
           "pins_problems"]

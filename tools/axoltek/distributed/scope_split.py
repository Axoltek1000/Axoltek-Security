# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Derive per-collector scope slices from a human-reviewed master scope (fail-closed).

Distribution SPLITS the authorized scope; it never WIDENS it. Every slice CIDR/host must be
contained in the master's inScopeCidrs/inScopeHosts, or the slice is refused. Each generated slice
is an ordinary scope.json that carries the master's outOfScope, maxRatePps, window, ownedInfra,
allowPublicTargets, tier3Governance, retention, the credentialed authorization record and the
reporting framework selection unchanged — so each collector passes the exact
same guard checks a local run would. A collector can only ever be NARROWER than the master.

Canonical IPv4 only (matching the guard: leading-zero/octal/hex and IPv6 are refused).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

# Fields copied verbatim from master into every slice so the collector's guard behaves identically.
_INHERITED_FIELDS = [
    "engagement", "engagementId", "companyName", "authorizedBy",
    "outOfScope", "inScopeDomains", "maxRatePps", "window", "ownedInfra",
    "allowPublicTargets", "tier3Governance", "stopFlagPath", "credentialedScope", "cloudTenants",
    # OD-12: every credentialed collector refuses without the signed authorization record, and the
    # collector-side gap views need the framework selection (reporting.frameworks / CDE tags).
    "authorization", "reporting",
]


class ScopeSplitError(Exception):
    """Raised when a slice is not fully contained in the master scope (fail-closed)."""


# Collector ids become directory names and are echoed to signing wrappers: allow-list them
# (CWE-22 / CWE-94). No path separators, no '..', no leading dot/dash, bounded length.
_COLLECTOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def validate_collector_id(cid: str) -> str:
    """Return cid if it matches the collector-id allow-list, else raise ScopeSplitError."""
    if not isinstance(cid, str) or not _COLLECTOR_ID_RE.fullmatch(cid) or ".." in cid:
        raise ScopeSplitError(
            f"invalid collector id {cid!r}: must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}$"
        )
    return cid


def _is_canonical_ipv4(s: str) -> bool:
    s = s.strip()
    if not s or s.count(".") != 3:
        return False
    for octet in s.split("."):
        if not octet.isdigit():
            return False
        if len(octet) > 1 and octet[0] == "0":  # leading zero → octal ambiguity, refuse
            return False
        if int(octet) > 255:
            return False
    return True


def _parse_host(s: str) -> ipaddress.IPv4Address:
    if not _is_canonical_ipv4(s):
        raise ScopeSplitError(f"'{s}' is not a canonical IPv4 address (leading zeros/IPv6/hex refused)")
    return ipaddress.IPv4Address(s)


def _parse_cidr(s: str) -> ipaddress.IPv4Network:
    s = s.strip()
    if "/" not in s:
        # a bare host as a /32
        return ipaddress.IPv4Network(f"{_parse_host(s)}/32")
    base, bits = s.split("/", 1)
    if not _is_canonical_ipv4(base):
        raise ScopeSplitError(f"'{s}' is not a canonical IPv4 CIDR")
    if not bits.isdigit() or not (0 <= int(bits) <= 32):
        raise ScopeSplitError(f"'{s}' has an invalid prefix length")
    return ipaddress.IPv4Network(s, strict=False)


def _host_in_master(host: str, master_cidrs: List[ipaddress.IPv4Network],
                    master_hosts: set[str]) -> bool:
    if host in master_hosts:
        return True
    try:
        addr = _parse_host(host)
    except ScopeSplitError:
        return False
    return any(addr in net for net in master_cidrs)


def _cidr_in_master(cidr: ipaddress.IPv4Network,
                    master_cidrs: List[ipaddress.IPv4Network]) -> bool:
    return any(cidr.subnet_of(net) for net in master_cidrs)


def derive_collector_scope(master: Dict[str, Any], collector: Dict[str, Any]) -> Dict[str, Any]:
    """Build one collector's scope.json dict from the master and a collector slice spec.

    Raises ScopeSplitError if any slice entry is not contained in the master scope.
    """
    cid = str(collector.get("id", "")).strip()
    if not cid:
        raise ScopeSplitError("collector entry is missing 'id'")
    validate_collector_id(cid)

    master_cidrs = [_parse_cidr(c) for c in (master.get("inScopeCidrs") or []) if str(c).strip()]
    master_hosts = {str(h).strip() for h in (master.get("inScopeHosts") or []) if str(h).strip()}

    slice_cidrs = [str(c).strip() for c in (collector.get("inScopeCidrs") or []) if str(c).strip()]
    slice_hosts = [str(h).strip() for h in (collector.get("inScopeHosts") or []) if str(h).strip()]

    if not slice_cidrs and not slice_hosts:
        raise ScopeSplitError(f"collector '{cid}' has an empty slice (no inScopeCidrs/inScopeHosts)")

    # Fail-closed containment: every slice CIDR ⊆ some master CIDR; every slice host ∈ master.
    for c in slice_cidrs:
        net = _parse_cidr(c)
        if not _cidr_in_master(net, master_cidrs):
            raise ScopeSplitError(
                f"collector '{cid}': CIDR {c} is NOT contained in the master inScopeCidrs "
                f"(a collector can only be narrower than the authorized scope)"
            )
    for h in slice_hosts:
        # a host may be a name listed in master inScopeHosts, or an IP inside master scope
        if not _host_in_master(h, master_cidrs, master_hosts):
            raise ScopeSplitError(
                f"collector '{cid}': host {h} is NOT in the master inScopeCidrs/inScopeHosts"
            )

    scope: Dict[str, Any] = {}
    for fld in _INHERITED_FIELDS:
        if fld in master:
            scope[fld] = master[fld]
    scope["inScopeCidrs"] = slice_cidrs
    scope["inScopeHosts"] = slice_hosts
    # Provenance: record which distributed collector this slice is for (ignored by the guard).
    scope["distributedCollector"] = {"id": cid, "site": str(collector.get("site", "")).strip()}
    return scope


def split_master(master: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Return [(collectorId, scope_dict), ...] for every collector in the master.

    Raises ScopeSplitError on the first non-contained slice (fail-closed: no partial output).
    """
    if str(master.get("schema", "")) != "axoltek.distributed-scope/1":
        raise ScopeSplitError("master scope must have schema 'axoltek.distributed-scope/1'")
    collectors = master.get("collectors") or []
    if not collectors:
        raise ScopeSplitError("master scope has no collectors[]")
    ids = [str(c.get("id", "")).strip() for c in collectors]
    for cid in ids:  # fail closed on ANY bad id before anything is derived or written
        validate_collector_id(cid)
    if len(set(ids)) != len(ids):
        raise ScopeSplitError(f"duplicate collector id(s) in master: {ids}")
    return [(str(c["id"]).strip(), derive_collector_scope(master, c)) for c in collectors]


# ---------------------------------------------------------------- SSH host-key pin distribution
# Approved SSH host-key pins (credentialed/ssh-host-keys.json, [OD-3]) of the master engagement are
# distributed FILTERED to each collector's slice: a collector only receives pins for hosts inside its own
# slice (and never for an outOfScope literal). Each slice gets the pin file plus an identical snapshot
# anchored in the slice's own evidence manifest (kind ssh_hostkey_pins) and a provenance record (kind
# ssh_hostkey_pins_distributed) naming the master pin file's sha256. The master pin file must pass its
# integrity check first (tampered => the whole split is refused, nothing written).
# The slice folder (and its evidence manifest) is unsigned in transit; only scope.json is signed
# (New-CollectorScope.ps1). So the pin file's sha256 is written into the slice scope as
# distributedCollector.sshPinsSha256 BEFORE scope.json is written/signed, and the collector's gate
# (ssh_hostkeys.pins_integrity_issue) refuses any pin file that does not match it. A re-split that leaves a
# slice with no pins but finds an old pin file there writes an EMPTY, bound pin set (a revoked key never
# stays trusted). Pin-bound collectors cannot approve keys locally (approve on the master, re-split).
# A slice with no pins and no earlier pin file is left unbound: that collector approves its own keys.

PINS_REL = "credentialed/ssh-host-keys.json"
PINS_PROVENANCE_REL = "evidence/credentialed/pins/distributed-from.json"
PINS_BINDING_FIELD = "sshPinsSha256"  # == ssh_hostkeys.DISTRIBUTED_BINDING_FIELD


def _slice_contains(scope: Dict[str, Any], ip: str) -> bool:
    try:
        addr = _parse_host(ip)
    except ScopeSplitError:
        return False
    out_literals = {str(x).strip() for x in (scope.get("outOfScope") or [])}
    if ip in out_literals:
        return False
    for o in out_literals:
        if "/" in o:
            try:
                if addr in _parse_cidr(o):
                    return False
            except (ScopeSplitError, ValueError):
                continue
    if ip in {str(h).strip() for h in (scope.get("inScopeHosts") or [])}:
        return True
    for c in scope.get("inScopeCidrs") or []:
        try:
            if addr in _parse_cidr(str(c)):
                return True
        except (ScopeSplitError, ValueError):
            continue
    return False


def filter_pins_for_slice(pins: List[Dict[str, Any]], scope: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pins whose host lies inside this slice's inScopeCidrs/inScopeHosts and not in its outOfScope."""
    return [dict(p) for p in pins or [] if isinstance(p, dict) and _slice_contains(scope, str(p.get("host") or ""))]


def load_master_pins(source_dir: Union[str, Path]) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """(pins, sha256 of the master pin file) after the integrity check; ([], None) when there is no pin
    file. Raises ScopeSplitError when the pin file fails its integrity check (fail closed)."""
    from axoltek.patch import ssh_hostkeys
    src = Path(source_dir)
    p = src / PINS_REL
    if not p.exists():
        return [], None
    why = ssh_hostkeys.pins_integrity_issue(src)
    if why:
        raise ScopeSplitError(f"SSH host-key pins of the master engagement failed the integrity check: {why}")
    raw = p.read_bytes()
    doc = json.loads(raw.decode("utf-8-sig"))
    return [x for x in doc.get("pins") or [] if isinstance(x, dict)], hashlib.sha256(raw).hexdigest()


def write_slice_pins(slice_dir: Union[str, Path], pins: List[Dict[str, Any]], *, collector_id: str,
                     source_sha256: Optional[str], allow_empty: bool = False) -> Optional[str]:
    """Write the filtered pins into a slice folder (live file + anchored snapshot + provenance).
    Returns the pin file sha256, or None when there is nothing to distribute (``allow_empty`` writes an
    empty pin set instead, used to revoke stale pins left by an earlier split)."""
    if not pins and not allow_empty:
        return None
    from axoltek.guard.evidence import write_anchored
    from axoltek.patch import ssh_hostkeys
    sdir = Path(slice_dir)
    prov = {"schema": "axoltek.ssh-pins-distribution/1", "collector": collector_id,
            "master_pins_sha256": source_sha256, "hosts": sorted(str(p.get("host")) for p in pins)}
    write_anchored(sdir, PINS_PROVENANCE_REL, (json.dumps(prov, indent=2) + "\n").encode("utf-8"),
                   "ssh_hostkey_pins_distributed")
    return ssh_hostkeys.write_pins(sdir, pins)


def write_slices(master_path: Union[str, Path], out_dir: Union[str, Path], *,
                 pins_source: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    """Read a master distributed-scope file and write one <out_dir>/<id>/scope.json per collector.

    SSH host-key pins: read from ``pins_source`` (default: the folder holding the master file) when it has
    ``credentialed/ssh-host-keys.json``; each slice receives only its own hosts' pins (see above).

    Returns a list of {id, site, scopePath, cidrs, hosts, pins}. Signing of each slice is done by the
    PowerShell wrapper (New-CollectorScope.ps1) via the existing trust layer, matching the runner's
    operator.pub gate; this function only derives + writes the (unsigned) slice JSON.
    """
    master = json.loads(Path(master_path).read_text(encoding="utf-8-sig"))
    out_dir = Path(out_dir)
    out_root = out_dir.resolve()
    slices = split_master(master)
    master_pins, master_pins_sha = load_master_pins(pins_source if pins_source is not None
                                                    else Path(master_path).resolve().parent)
    # Containment check for every slice BEFORE any write (no partial output).
    for cid, _scope in slices:
        validate_collector_id(cid)
        if not (out_dir / cid).resolve().is_relative_to(out_root):
            raise ScopeSplitError(f"collector id {cid!r} escapes the output directory")
    results = []
    for cid, scope in slices:
        cdir = out_dir / cid
        cdir.mkdir(parents=True, exist_ok=True)
        sp = cdir / "scope.json"
        slice_pins = filter_pins_for_slice(master_pins, scope)
        pins_sha = write_slice_pins(cdir, slice_pins, collector_id=cid, source_sha256=master_pins_sha)
        if pins_sha is None and (cdir / PINS_REL).exists():
            # Stale pins from an earlier split: replace them with an anchored, bound EMPTY set.
            pins_sha = write_slice_pins(cdir, [], collector_id=cid, source_sha256=master_pins_sha,
                                        allow_empty=True)
        if pins_sha is not None:
            # Bind the pins to the slice scope that New-CollectorScope.ps1 signs.
            scope.setdefault("distributedCollector", {})[PINS_BINDING_FIELD] = pins_sha
        sp.write_text(json.dumps(scope, indent=2), encoding="utf-8")
        results.append({
            "id": cid,
            "site": scope.get("distributedCollector", {}).get("site", ""),
            "scopePath": str(sp),
            "cidrs": scope["inScopeCidrs"],
            "hosts": scope["inScopeHosts"],
            "pins": len(slice_pins),
        })
    return results


if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="Split a master distributed-scope into per-collector slices.")
    ap.add_argument("master", help="path to scope.master.json (schema axoltek.distributed-scope/1)")
    ap.add_argument("out_dir", help="output directory; writes <id>/scope.json per collector")
    args = ap.parse_args()
    try:
        res = write_slices(args.master, args.out_dir)
        print(json.dumps(res, indent=2))
    except ScopeSplitError as exc:
        print(f"SCOPE SPLIT REFUSED (fail-closed): {exc}", file=sys.stderr)
        sys.exit(2)

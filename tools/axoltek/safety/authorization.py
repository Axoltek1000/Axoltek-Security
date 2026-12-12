# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Credentialed-access authorization record (``scope.json`` -> ``authorization``) [OD-12].

Before any credentialed collector (Windows WinRM or Linux SSH) contacts a host, the engagement must
carry a filled-in record of WHO authorised the authenticated access, on what basis, under which
signed document, for how long, and for which hosts. Credentialed collectors refuse when the record is
missing, expired / not yet valid, still contains the template token ``REPLACE``, claims delegated
authority without a delegation reference, or does not cover the target.

The record holds no secrets, user names, key paths or pins. Its SHA-256 (over canonical JSON bytes)
is written to the evidence manifest at the start of each credentialed run (:func:`anchor_record`).

Problem messages name FIELDS only, never values, so they are safe to show in the GUI and logs.
English text comes from ``i18n.CATALOG`` (keys ``cred.auth.*``); :func:`validate_record_keys` returns
the (key, params) pairs for callers that translate.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

SCHEMA = "axoltek.authorization/1"
RECORD_FIELDS_REQUIRED = ("authorizer", "authority_basis", "signed_document", "valid_from", "valid_to",
                          "credentialed", "aup_text_version", "recorded_by", "recorded_at")
AUTHORITY_BASES = ("owner", "delegated")
WINDOWS_METHODS = ("winrm-https", "winrm-kerberos", "winrm-negotiate")
LINUX_METHODS = ("ssh-key", "ssh-agent")
METHODS_FOR_PLATFORM = {"windows": WINDOWS_METHODS, "linux": LINUX_METHODS}
PLATFORMS = tuple(METHODS_FOR_PLATFORM)
PLACEHOLDER_TOKEN = "REPLACE"
RECORD_REL_TEMPLATE = "evidence/credentialed/{run_id}/authorization-record.json"
MANIFEST_KIND = "authorization_record"

# Zone-qualified ISO 8601 instant: identical to the testing-window rule used by the guard.
INSTANT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

Problem = Tuple[str, Dict[str, Any]]


def parse_instant(v: Any) -> Optional[_dt.datetime]:
    """Aware datetime for a zone-qualified ISO 8601 instant, else None (zone-less is rejected)."""
    s = str(v or "").strip()
    if not INSTANT_RE.match(s):
        return None
    try:
        return _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def message(key: str, **params: Any) -> str:
    """English text for a ``cred.*`` CATALOG key (falls back to the key itself)."""
    try:
        from axoltek.i18n import CATALOG
        text = CATALOG.get(key, key)
    except Exception:  # noqa: BLE001 - i18n must never break a safety gate
        text = key
    try:
        return text.format(**params)
    except (KeyError, IndexError, ValueError):
        return text


# ---------------------------------------------------------------------------- canonical form + hash

def canonical_record_bytes(record: Dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_sha256(record: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_record_bytes(record)).hexdigest()


# ---------------------------------------------------------------------------- validation

def _nonempty_str(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


def _valid_ipv4(s: Any) -> bool:
    if not isinstance(s, str) or not _IPV4_RE.match(s.strip()):
        return False
    try:
        ipaddress.IPv4Address(s.strip())
        return True
    except ValueError:
        return False


def _valid_cidr(s: Any) -> bool:
    if not isinstance(s, str) or not s.strip():
        return False
    try:
        ipaddress.IPv4Network(s.strip(), strict=False)
        return True
    except ValueError:
        return False


def _host_list_problems(section: Dict[str, Any], prefix: str) -> List[Problem]:
    out: List[Problem] = []
    hosts = section.get("hosts", [])
    cidrs = section.get("cidrs", [])
    if hosts is None:
        hosts = []
    if cidrs is None:
        cidrs = []
    if not isinstance(hosts, list) or not all(_valid_ipv4(h) for h in hosts):
        out.append(("cred.auth.field_invalid", {"field": f"{prefix}.hosts"}))
    if not isinstance(cidrs, list) or not all(_valid_cidr(c) for c in cidrs):
        out.append(("cred.auth.field_invalid", {"field": f"{prefix}.cidrs"}))
    return out


def _platform_problems(record: Dict[str, Any], platform: str) -> List[Problem]:
    cred = record.get("credentialed")
    sec = cred.get(platform) if isinstance(cred, dict) else None
    if not isinstance(sec, dict):
        return [("cred.auth.platform_missing", {"platform": platform})]
    prefix = f"credentialed.{platform}"
    out = _host_list_problems(sec, prefix)
    if out:
        return out
    if not (sec.get("hosts") or sec.get("cidrs")):
        return [("cred.auth.platform_missing", {"platform": platform})]
    methods = METHODS_FOR_PLATFORM.get(platform, ())
    if sec.get("method") not in methods:
        out.append(("cred.auth.method_invalid", {"platform": platform, "methods": ", ".join(methods)}))
    return out


def validate_record_keys(record: Any, now: Optional[_dt.datetime] = None) -> List[Problem]:
    """[(catalog key, params)] for every rule the record breaks; [] = valid. Params never carry values
    from the record (field names, platform names and allowed-method lists only)."""
    if not isinstance(record, dict) or not record:
        return [("cred.auth.missing", {})]
    probs: List[Problem] = []
    if any(PLACEHOLDER_TOKEN in s for s in _strings(record)):
        probs.append(("cred.auth.placeholder", {}))
    for f in RECORD_FIELDS_REQUIRED:
        if f not in record or record.get(f) in (None, "", {}, []):
            probs.append(("cred.auth.field_missing", {"field": f}))

    auth = record.get("authorizer")
    if "authorizer" in record and record.get("authorizer") not in (None, "", {}, []):
        if not isinstance(auth, dict):
            probs.append(("cred.auth.field_invalid", {"field": "authorizer"}))
        else:
            for f in ("name", "role", "organisation"):
                if not _nonempty_str(auth.get(f)):
                    probs.append(("cred.auth.field_missing", {"field": f"authorizer.{f}"}))

    basis = record.get("authority_basis")
    if basis not in (None, ""):
        if basis not in AUTHORITY_BASES:
            probs.append(("cred.auth.basis_invalid", {}))
        elif basis == "delegated" and not _nonempty_str(record.get("delegation_ref")):
            probs.append(("cred.auth.delegation_ref", {}))

    doc = record.get("signed_document")
    if doc not in (None, "", {}, []):
        if not isinstance(doc, dict):
            probs.append(("cred.auth.field_invalid", {"field": "signed_document"}))
        else:
            if not _nonempty_str(doc.get("ref")):
                probs.append(("cred.auth.field_missing", {"field": "signed_document.ref"}))
            if not (isinstance(doc.get("sha256"), str) and _SHA256_RE.match(doc["sha256"])):
                probs.append(("cred.auth.field_invalid", {"field": "signed_document.sha256"}))
            d = doc.get("date")
            ok_date = False
            if isinstance(d, str) and _DATE_RE.match(d):
                try:
                    _dt.date.fromisoformat(d)
                    ok_date = True
                except ValueError:
                    ok_date = False
            if not ok_date:
                probs.append(("cred.auth.field_invalid", {"field": "signed_document.date"}))

    vf_raw, vt_raw = record.get("valid_from"), record.get("valid_to")
    vf, vt = parse_instant(vf_raw), parse_instant(vt_raw)
    if vf_raw not in (None, "") and vf is None:
        probs.append(("cred.auth.field_invalid", {"field": "valid_from"}))
    if vt_raw not in (None, "") and vt is None:
        probs.append(("cred.auth.field_invalid", {"field": "valid_to"}))
    if vf and vt:
        if vt <= vf:
            probs.append(("cred.auth.validity_order", {}))
        else:
            now = now or _dt.datetime.now(_dt.timezone.utc)
            if now < vf:
                probs.append(("cred.auth.not_yet_valid", {}))
            elif now >= vt:
                probs.append(("cred.auth.expired", {}))

    cred = record.get("credentialed")
    if cred not in (None, "", {}, []):
        if not isinstance(cred, dict):
            probs.append(("cred.auth.field_invalid", {"field": "credentialed"}))
        else:
            for plat, sec in cred.items():
                if plat not in PLATFORMS or sec in (None, {}):
                    continue
                if not isinstance(sec, dict):
                    probs.append(("cred.auth.field_invalid", {"field": f"credentialed.{plat}"}))
                    continue
                probs.extend(_host_list_problems(sec, f"credentialed.{plat}"))
                if (sec.get("hosts") or sec.get("cidrs")) and sec.get("method") not in METHODS_FOR_PLATFORM[plat]:
                    probs.append(("cred.auth.method_invalid",
                                  {"platform": plat, "methods": ", ".join(METHODS_FOR_PLATFORM[plat])}))

    tps = record.get("third_party_systems", [])
    if tps is None:
        tps = []
    if not isinstance(tps, list):
        probs.append(("cred.auth.field_invalid", {"field": "third_party_systems"}))
    else:
        for i, item in enumerate(tps):
            if not isinstance(item, dict) or not _nonempty_str(item.get("system")) or not _nonempty_str(item.get("owner")):
                probs.append(("cred.auth.third_party_invalid", {"index": i + 1}))
                continue
            probs.extend(_host_list_problems(item, f"third_party_systems[{i + 1}]"))

    for f in ("aup_text_version", "recorded_by", "recorded_at"):
        if f in record and record.get(f) not in (None, "") and not _nonempty_str(record.get(f)):
            probs.append(("cred.auth.field_invalid", {"field": f}))

    # De-duplicate while keeping order (a field can trip two rules).
    seen = set()
    uniq: List[Problem] = []
    for k, p in probs:
        sig = (k, tuple(sorted((str(a), str(b)) for a, b in p.items())))
        if sig not in seen:
            seen.add(sig)
            uniq.append((k, p))
    return uniq


def validate_record(record: Any, now: Optional[_dt.datetime] = None) -> List[str]:
    """[] = valid; else plain-English problems (field names only, never values)."""
    return [message(k, **p) for k, p in validate_record_keys(record, now)]


def record_issue_key(scope: Dict[str, Any], platform: str,
                     now: Optional[_dt.datetime] = None) -> Optional[List[Problem]]:
    record = scope.get("authorization") if isinstance(scope, dict) else None
    probs = validate_record_keys(record, now)
    if not probs:
        probs = _platform_problems(record, platform)
    return probs or None


def record_issue(scope: Dict[str, Any], platform: str, now: Optional[_dt.datetime] = None) -> Optional[str]:
    """None when ``scope.authorization`` is valid now AND covers ``platform`` (``windows`` | ``linux``);
    otherwise one plain-English reason (all problems joined, so the operator can fix them in one go)."""
    if platform not in PLATFORMS:
        return message("cred.auth.platform_missing", platform=str(platform))
    probs = record_issue_key(scope, platform, now)
    if not probs:
        return None
    return message("cred.auth.refused", reason="; ".join(message(k, **p) for k, p in probs))


def _ip_in_lists(ip: str, hosts: Any, cidrs: Any) -> bool:
    try:
        addr = ipaddress.IPv4Address(str(ip).strip())
    except ValueError:
        return False
    for h in hosts or []:
        if isinstance(h, str) and h.strip() == str(ip).strip():
            return True
    for c in cidrs or []:
        try:
            if addr in ipaddress.IPv4Network(str(c).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def target_covered(record: Dict[str, Any], platform: str, ip: str) -> bool:
    """ip equals an entry of credentialed.<platform>.hosts or lies inside one of its cidrs. In addition
    to (never instead of) the scope check."""
    if not isinstance(record, dict):
        return False
    cred = record.get("credentialed")
    sec = cred.get(platform) if isinstance(cred, dict) else None
    if not isinstance(sec, dict):
        return False
    return _ip_in_lists(ip, sec.get("hosts"), sec.get("cidrs"))


def third_party_refusal(record: Dict[str, Any], ip: str) -> Optional[str]:
    """Refusal reason when ``ip`` belongs to a recorded third-party system with no consent reference."""
    if not isinstance(record, dict):
        return None
    for item in record.get("third_party_systems") or []:
        if not isinstance(item, dict):
            continue
        if _ip_in_lists(ip, item.get("hosts"), item.get("cidrs")) and not _nonempty_str(item.get("consent_ref")):
            return message("cred.auth.third_party_no_consent", ip=str(ip))
    return None


# ---------------------------------------------------------------------------- anchoring + summary

def anchor_record(engagement_dir: Union[str, Path], record: Dict[str, Any], run_id: str) -> str:
    """Write ``evidence/credentialed/<run_id>/authorization-record.json`` (canonical bytes), chain it into
    the evidence manifest (kind ``authorization_record``) and return its sha256."""
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id) or ".." in run_id:
        raise ValueError("run_id has an invalid format")
    from axoltek.guard.evidence import write_anchored
    return write_anchored(engagement_dir, RECORD_REL_TEMPLATE.format(run_id=run_id),
                          canonical_record_bytes(record), MANIFEST_KIND)


def record_summary(record: Dict[str, Any], *, mask: bool = True) -> Dict[str, Any]:
    """GUI/report-safe view: authorizer role + organisation (name only when ``mask`` is False; contact
    never), basis, validity, document ref/date, host/CIDR counts per platform, record sha256."""
    if not isinstance(record, dict):
        return {"present": False}
    auth = record.get("authorizer") if isinstance(record.get("authorizer"), dict) else {}
    doc = record.get("signed_document") if isinstance(record.get("signed_document"), dict) else {}
    cred = record.get("credentialed") if isinstance(record.get("credentialed"), dict) else {}
    platforms = {}
    for plat in PLATFORMS:
        sec = cred.get(plat)
        if isinstance(sec, dict):
            platforms[plat] = {"hosts": len(sec.get("hosts") or []), "cidrs": len(sec.get("cidrs") or []),
                               "method": sec.get("method") if sec.get("method") in METHODS_FOR_PLATFORM[plat] else None}
    out = {
        "present": True,
        "schema": record.get("schema"),
        "authorizer": {"role": auth.get("role"), "organisation": auth.get("organisation")},
        "authority_basis": record.get("authority_basis"),
        "delegation_ref": record.get("delegation_ref"),
        "signed_document": {"ref": doc.get("ref"), "date": doc.get("date"), "sha256": doc.get("sha256")},
        "valid_from": record.get("valid_from"),
        "valid_to": record.get("valid_to"),
        "platforms": platforms,
        "third_party_systems": len(record.get("third_party_systems") or []),
        "aup_text_version": record.get("aup_text_version"),
        "recorded_at": record.get("recorded_at"),
        "sha256": record_sha256(record),
    }
    if not mask:
        out["authorizer"]["name"] = auth.get("name")
    return out

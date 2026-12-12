# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Signed Tier-2 policy, version 2 (docs/dev/SWARM-WAVE3-CONTRACT.md 2.1 and 3.2).

``<engagement>/t2-policy.json`` says which Tier-2 actions adaptive defence may run, how (``auto``: within a
limit, no person per item; ``ask``: one named person approves each item in the GUI), on which addresses and
until when (at most 30 days). The owner signs it in the GUI with their operator key; the file is verified
against ``<engagement>/operator.pub`` every time it is loaded. Anything wrong (bad signature, other key,
expired, other engagement, unknown class, address outside scope) means: no policy (recommendations only).

Owner decision 5 (2026-12-05): the ``unattended`` flag exists in the format, but this release never runs a
Tier-2 class while nobody is at the app. The wizard cannot set it and the loader always reads it as false.

A version-1 policy (``axoltek.t2-policy/1``) still verifies and is read as "every class auto, not
unattended", so the existing AgentLoop behaves as before. The GUI only ever writes version 2.

Nothing here touches the network or a key folder: the GUI loads the private key and passes it in.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from cryptography.hazmat.primitives import serialization

from axoltek.trust.keys import canonical_json, sign_canonical, verify_canonical
from axoltek.trust.policy import SCHEMA as SCHEMA_V1
from axoltek.trust.policy import Tier2Policy

SCHEMA_V2 = "axoltek.t2-policy/2"
POLICY_CLASSES = ("PROBE-HTTP-GET", "PROBE-SMB-NEGOTIATE", "CRED-AUDIT", "CATALOGUE-T2-COMMAND", "AUTO-PATCH")
#: CRED-AUDIT is not executable: its fixed task reads only the computer running the app, never the device a
#: card names (it stays a recommendation until a target-aware check exists).
EXECUTABLE_CLASSES = ("PROBE-HTTP-GET", "PROBE-SMB-NEGOTIATE")
#: Classes that wait for the owner's catalogue-signing key setup (owner decision 6).
CEREMONY_CLASSES = ("CATALOGUE-T2-COMMAND", "AUTO-PATCH")
#: Wave 5: may be put in a policy only while the owner's key ceremony is active. AUTO-PATCH steps additionally
#: pass the update-ring gate (swarm.hardener_exec.patch_gate) when the card is made AND again before they run;
#: a person still approves each one and it runs only attended ("Do approved steps now"; contract 8.1).
CEREMONY_POLICY_CLASSES = ("CATALOGUE-T2-COMMAND", "AUTO-PATCH")


def _ceremony_active(ceremony_root: Any = None) -> bool:
    try:
        from axoltek.trust import ceremony
        root = ceremony_root if ceremony_root is not None else ceremony.default_root()
        # The owner's key is set up and not revoked. A catalogue changed since signing still counts here: nothing
        # runs until it is signed again (checked at run time), but the policy itself stays valid.
        return ceremony.status(root).get("state") in ("active", "catalogue_changed")
    except Exception:
        return False


def executable_classes(ceremony_root: Any = None, *, ceremony_active: Optional[bool] = None) -> Tuple[str, ...]:
    """Classes a policy may list now: the two probes, plus catalogue fixes on this computer once the owner's
    catalogue key ceremony is active (contract 2.6). ``unattended`` stays refused for every class."""
    act = _ceremony_active(ceremony_root) if ceremony_active is None else bool(ceremony_active)
    return EXECUTABLE_CLASSES + (CEREMONY_POLICY_CLASSES if act else ())
MODES = ("auto", "ask")
MAX_DAYS = 30
MAX_LIMIT = 50
MIN_SECONDS = 3600
CLOCK_SKEW_S = 300
POLICY_NAME = "t2-policy.json"
MAX_POLICY_BYTES = 256 * 1024
#: Older AgentLoop action-class names and the v2 class each one counts as.
CLASS_ALIASES = {"http-enum": "PROBE-HTTP-GET", "smb-enumeration": "PROBE-SMB-NEGOTIATE",
                 "cred-audit": "CRED-AUDIT"}

#: validate_draft errors (``swarm.policy.err.<error>``).
DRAFT_ERRORS = ("bad_value", "name_required", "no_classes", "unknown_class", "not_executable_yet",
                "unattended_not_available", "target_not_in_scope", "expiry_too_long", "no_operator_key")
#: load_policy refusal reasons (``swarm.policy.refused.<reason>``).
LOAD_REFUSALS = ("unreadable", "bad_signature", "no_operator_key", "wrong_key", "expired", "other_engagement",
                 "unknown_class", "target_outside_scope", "bad_value")
STATES = ("none", "valid", "expired", "invalid")
DESCRIBE_KEYS = ("header", "class_auto", "class_ask", "targets", "attended_only", "engagement", "no_unattended")

_TOP_FIELDS = {"schema", "issued_at", "expires_at", "operator", "engagement_id", "classes", "allowed_targets",
               "key_fingerprint", "signature"}


# ------------------------------------------------------------------------------------------ helpers ---
def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: Any) -> Optional[datetime]:
    from axoltek.trust.tickets import parse_ts
    return parse_ts(value)


def _now(now: Optional[datetime]) -> datetime:
    return now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)


def _eng(eng: Union[str, Path, None]) -> Optional[Path]:
    try:
        if eng is None or (isinstance(eng, str) and not eng.strip()):
            return None
        p = Path(eng)
        return p if p.is_dir() else None
    except Exception:
        return None


def fingerprint(public_key: Any) -> str:
    """``sha256:<hex>`` of the raw 32-byte Ed25519 public key."""
    raw = public_key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _operator_key(e: Path) -> Any:
    from axoltek.trust.keys import load_public_key
    pub = e / "operator.pub"
    if not pub.is_file() or pub.stat().st_size > 16384:
        return None
    try:
        return load_public_key(pub)
    except Exception:
        return None


def read_scope(e: Path) -> Dict[str, Any]:
    try:
        p = e / "scope.json"
        if not p.is_file() or p.stat().st_size > 4 * 1024 * 1024:
            return {}
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _nets(values: Any) -> List[ipaddress.IPv4Network]:
    out = []
    for v in values if isinstance(values, list) else []:
        try:
            out.append(ipaddress.IPv4Network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return out


def target_in_scope(value: Any, scope: Dict[str, Any]) -> bool:
    """An IPv4 address or CIDR that lies wholly inside the signed scope and touches no exclusion."""
    try:
        s = str(value).strip()
        if not s or len(s) > 18:
            return False
        net = ipaddress.IPv4Network(s, strict=False) if "/" in s else ipaddress.IPv4Network(s + "/32")
    except ValueError:
        return False
    if net.prefixlen < 16:
        return False
    for ex in _nets(scope.get("outOfScope")):
        if net.overlaps(ex):
            return False
    inside = _nets(scope.get("inScopeCidrs")) + _nets([h for h in (scope.get("inScopeHosts") or [])
                                                        if isinstance(h, str) and "/" not in h])
    return any(net.subnet_of(n) for n in inside)


def canonical_class(action_class: Any) -> str:
    s = str(action_class or "")
    return CLASS_ALIASES.get(s, s)


# ---------------------------------------------------------------------------------- loaded policy ---
class _V2Tier2Policy(Tier2Policy):
    """A v2 policy in the Tier2Policy shape PolicyUsageStore / evaluate_policy_allowance use.

    Only ``auto`` classes are listed as allowed (``ask`` items always go to a person). The signature check
    (trust.policy.verify_tier2_policy) and the policy hash use the signed v2 document itself."""

    v2_doc: Dict[str, Any]

    def compute_policy_hash(self) -> str:   # type: ignore[override]
        return policy_sha(self.v2_doc)

    @staticmethod
    def canonical_class(action_class: Any) -> str:
        return canonical_class(action_class)


@dataclass(frozen=True)
class LoadedPolicy:
    schema: str
    sha256: str
    operator: str
    issued_at: str
    expires_at: str
    engagement_id: str
    classes: Dict[str, Dict[str, Any]]
    targets: Tuple[str, ...]
    doc: Dict[str, Any] = field(repr=False, compare=False, default_factory=dict)
    v1: Optional[Tier2Policy] = field(repr=False, compare=False, default=None)

    def mode(self, cls: Any) -> Optional[str]:
        c = self.classes.get(canonical_class(cls))
        return c["mode"] if c else None

    def limit(self, cls: Any) -> int:
        c = self.classes.get(canonical_class(cls))
        return int(c["limit"]) if c else 0

    def unattended(self, cls: Any) -> bool:
        return False                      # owner decision 5: never in this release

    def allows_target(self, ip: Any) -> bool:
        try:
            addr = ipaddress.IPv4Address(str(ip).strip())
        except ValueError:
            return False
        for t in self.targets:
            try:
                if addr in ipaddress.IPv4Network(t if "/" in t else t + "/32", strict=False):
                    return True
            except ValueError:
                continue
        return False

    def as_tier2_policy(self) -> Tier2Policy:
        if self.v1 is not None:
            return self.v1
        auto = sorted(c for c, v in self.classes.items() if v["mode"] == "auto" and c in EXECUTABLE_CLASSES)
        p = _V2Tier2Policy(issued_at=self.issued_at, expires_at=self.expires_at, operator=self.operator,
                           allowed_action_classes=auto,
                           per_class_limits={c: int(self.classes[c]["limit"]) for c in auto},
                           allowed_targets=list(self.targets), signature=str(self.doc.get("signature") or ""),
                           schema=SCHEMA_V2)
        p.v2_doc = dict(self.doc)
        return p


def signed_body(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in doc.items() if k != "signature"}


def policy_sha(doc: Dict[str, Any]) -> str:
    """SHA-256 hex of the canonical signed body (``AUTO_POLICY:<sha>``, usage counter key)."""
    return hashlib.sha256(canonical_json(signed_body(doc))).hexdigest()


def _check_v2(doc: Any, *, scope: Dict[str, Any], now: datetime, require_current: bool = True) -> Optional[str]:
    """Structure, expiry, engagement and scope checks of a v2 document (no signature). A reason or None."""
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_V2 or set(doc) - _TOP_FIELDS:
        return "bad_value"
    from axoltek.trust.tickets import is_real_name
    if not is_real_name(doc.get("operator")):
        return "bad_value"
    issued, expires = _parse(doc.get("issued_at")), _parse(doc.get("expires_at"))
    if issued is None or expires is None:
        return "bad_value"
    span = (expires - issued).total_seconds()
    if span < MIN_SECONDS - 1 or span > MAX_DAYS * 86400 + 1:
        return "bad_value"
    if require_current and (now >= expires or issued > now + timedelta(seconds=CLOCK_SKEW_S)):
        return "expired"
    if str(doc.get("engagement_id") or "") != str(scope.get("engagementId") or ""):
        return "other_engagement"
    classes = doc.get("classes")
    if not isinstance(classes, dict) or not classes or len(classes) > len(POLICY_CLASSES):
        return "bad_value"
    for cls, spec in classes.items():
        if cls not in POLICY_CLASSES:
            return "unknown_class"
        if not isinstance(spec, dict) or spec.get("mode") not in MODES:
            return "bad_value"
        lim = spec.get("limit")
        if isinstance(lim, bool) or not isinstance(lim, int) or not 1 <= lim <= MAX_LIMIT:
            return "bad_value"
        if set(spec) - {"mode", "limit", "unattended"}:
            return "bad_value"
    targets = doc.get("allowed_targets")
    if not isinstance(targets, list) or not targets or len(targets) > 256:
        return "bad_value"
    for t in targets:
        if not isinstance(t, str) or not target_in_scope(t, scope):
            return "target_outside_scope"
    if not isinstance(doc.get("key_fingerprint"), str):
        return "bad_value"
    return None


def verify_v2_signature(doc: Dict[str, Any], public_key: Any) -> Tuple[bool, str]:
    """Signature and expiry of a v2 document (used by trust.policy.verify_tier2_policy)."""
    try:
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_V2:
            return False, "not a version-2 policy"
        if doc.get("key_fingerprint") != fingerprint(public_key):
            return False, "policy was signed by a different key"
        if not verify_canonical(signed_body(doc), str(doc.get("signature") or ""), public_key):
            return False, "Digital signature verification failed against operator public key"
        exp = _parse(doc.get("expires_at"))
        if exp is None or datetime.now(timezone.utc) >= exp:
            return False, "policy expired"
        return True, f"Policy verified (operator: {doc.get('operator')})"
    except Exception as exc:
        return False, f"policy could not be verified ({type(exc).__name__})"


def _loaded_v2(doc: Dict[str, Any]) -> LoadedPolicy:
    classes = {c: {"mode": s["mode"], "limit": int(s["limit"]), "unattended": False}
               for c, s in sorted(doc["classes"].items())}
    return LoadedPolicy(schema=SCHEMA_V2, sha256=policy_sha(doc), operator=str(doc["operator"]),
                        issued_at=str(doc["issued_at"]), expires_at=str(doc["expires_at"]),
                        engagement_id=str(doc.get("engagement_id") or ""), classes=classes,
                        targets=tuple(sorted(set(doc["allowed_targets"]))), doc=dict(doc))


def _loaded_v1(pol: Tier2Policy) -> LoadedPolicy:
    classes = {}
    for c in pol.allowed_action_classes:
        lim = pol.per_class_limits.get(c, 0)
        classes[str(c)] = {"mode": "auto", "limit": int(lim) if isinstance(lim, int) else 0, "unattended": False}
    return LoadedPolicy(schema=SCHEMA_V1, sha256=pol.compute_policy_hash(), operator=str(pol.operator),
                        issued_at=str(pol.issued_at), expires_at=str(pol.expires_at), engagement_id="",
                        classes=classes, targets=tuple(sorted(set(str(t) for t in pol.allowed_targets))),
                        doc=pol.to_dict(), v1=pol)


def load_policy(eng: Union[str, Path, None], now: Optional[datetime] = None) -> Tuple[Optional[LoadedPolicy], str]:
    """``(policy, reason_key)``. ``policy`` is None unless every check passed (fail closed). Never raises."""
    try:
        e = _eng(eng)
        if e is None:
            return None, "swarm.policy.refused.unreadable"
        p = e / POLICY_NAME
        if not p.exists():
            return None, "swarm.policy.state.none"
        if not p.is_file() or p.stat().st_size > MAX_POLICY_BYTES:
            return None, "swarm.policy.refused.unreadable"
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None, "swarm.policy.refused.unreadable"
        if not isinstance(doc, dict):
            return None, "swarm.policy.refused.unreadable"
        key = _operator_key(e)
        if key is None:
            return None, "swarm.policy.refused.no_operator_key"
        n = _now(now)
        if doc.get("schema") == SCHEMA_V1:
            from axoltek.trust.policy import verify_tier2_policy
            pol = Tier2Policy.from_dict(doc)
            exp = _parse(pol.expires_at)
            if exp is None:
                return None, "swarm.policy.refused.bad_value"
            if n >= exp:
                return None, "swarm.policy.refused.expired"
            ok, _why = verify_tier2_policy(pol, key)
            if not ok:
                return None, "swarm.policy.refused.bad_signature"
            return _loaded_v1(pol), "swarm.policy.state.valid"
        if doc.get("schema") != SCHEMA_V2:
            return None, "swarm.policy.refused.bad_value"
        if doc.get("key_fingerprint") != fingerprint(key):
            return None, "swarm.policy.refused.wrong_key"
        if not verify_canonical(signed_body(doc), str(doc.get("signature") or ""), key):
            return None, "swarm.policy.refused.bad_signature"
        why = _check_v2(doc, scope=read_scope(e), now=n)
        if why:
            return None, "swarm.policy.refused." + why
        return _loaded_v2(doc), "swarm.policy.state.valid"
    except Exception:
        return None, "swarm.policy.refused.unreadable"


# ------------------------------------------------------------------------------------------- wizard ---
def wizard_choices(eng: Union[str, Path, None], *, ceremony_root: Any = None) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        from axoltek.swarm import actions
        classes = []
        allowed = executable_classes(ceremony_root)
        for c in POLICY_CLASSES:
            ex = c in allowed
            classes.append({"id": c, "label_key": actions.label_key(c), "executable": ex,
                            "reason_key": None if ex else ("swarm.refuse.ceremony_pending" if c in CEREMONY_CLASSES
                                                            else "swarm.refuse.later_wave")})
        scope = read_scope(e)
        targets: List[Dict[str, str]] = []
        seen = set()
        try:
            from axoltek.agent.loop import normalize_inventory
            inv_p = e / "assets" / "inventory.json"
            inv = normalize_inventory(json.loads(inv_p.read_text(encoding="utf-8-sig"))) \
                if inv_p.is_file() and inv_p.stat().st_size < 8 * 1024 * 1024 else []
        except Exception:
            inv = []
        from axoltek.swarm.explain import clean_text
        for h in inv:
            ip = str(h.get("ip") or "")
            if ip in seen or not target_in_scope(ip, scope):
                continue
            seen.add(ip)
            name = clean_text(h.get("hostname") or "", limit=80)
            targets.append({"value": ip, "label": f"{ip} ({name})" if name else ip})
        for v in list(scope.get("inScopeCidrs") or []) + list(scope.get("inScopeHosts") or []):
            s = str(v).strip()
            if s in seen or not target_in_scope(s, scope):
                continue
            seen.add(s)
            targets.append({"value": s, "label": s})
        return {"ok": True, "classes": classes, "targets": targets[:256],
                "signed_engagement": (e / "operator.pub").is_file(),
                "unattended_available": False, "max_days": MAX_DAYS, "max_limit": MAX_LIMIT,
                "modes": list(MODES)}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _err(code: str, fld: str = "") -> Dict[str, Any]:
    return {"ok": False, "error": code, "field": fld}


def validate_draft(draft: Any, *, eng: Union[str, Path, None], now: Optional[datetime] = None,
                   ceremony_root: Any = None) -> Dict[str, Any]:
    """Check a wizard draft and build the unsigned v2 document plus plain-language preview lines."""
    try:
        e = _eng(eng)
        if e is None:
            return _err("bad_value", "engagementDir")
        if not isinstance(draft, dict):
            return _err("bad_value", "draft")
        from axoltek.trust.tickets import is_real_name
        from axoltek.swarm.explain import clean_text
        operator = draft.get("operator")
        if not is_real_name(operator):
            return _err("name_required", "operator")
        days = draft.get("days")
        if isinstance(days, str) and days.strip().isdigit():
            days = int(days.strip())
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            return _err("bad_value", "days")
        if days > MAX_DAYS:
            return _err("expiry_too_long", "days")
        classes_in = draft.get("classes")
        if not isinstance(classes_in, dict) or not classes_in:
            return _err("no_classes", "classes")
        if len(classes_in) > len(POLICY_CLASSES):
            return _err("unknown_class", "classes")
        classes: Dict[str, Dict[str, Any]] = {}
        allowed = executable_classes(ceremony_root)
        for cls, spec in classes_in.items():
            if cls not in POLICY_CLASSES:
                return _err("unknown_class", "classes")
            if cls not in allowed:
                return _err("not_executable_yet", "classes." + cls)
            if not isinstance(spec, dict):
                return _err("bad_value", "classes." + cls)
            if spec.get("unattended") not in (None, False):
                return _err("unattended_not_available", "classes." + cls + ".unattended")
            if spec.get("mode") not in MODES:
                return _err("bad_value", "classes." + cls + ".mode")
            lim = spec.get("limit")
            if isinstance(lim, str) and lim.strip().isdigit():
                lim = int(lim.strip())
            if isinstance(lim, bool) or not isinstance(lim, int) or not 1 <= lim <= MAX_LIMIT:
                return _err("bad_value", "classes." + cls + ".limit")
            classes[cls] = {"mode": spec["mode"], "limit": lim, "unattended": False}
        targets_in = draft.get("targets")
        if not isinstance(targets_in, list) or not targets_in or len(targets_in) > 256:
            return _err("bad_value", "targets")
        scope = read_scope(e)
        targets = []
        for t in targets_in:
            if not isinstance(t, str) or not target_in_scope(t, scope):
                return _err("target_not_in_scope", "targets")
            targets.append(t.strip())
        key = _operator_key(e)
        if key is None:
            return _err("no_operator_key", "engagementDir")
        n = _now(now).replace(microsecond=0)
        policy = {
            "schema": SCHEMA_V2, "issued_at": _iso(n), "expires_at": _iso(n + timedelta(days=days)),
            "operator": " ".join(str(operator).split()), "engagement_id": str(scope.get("engagementId") or ""),
            "classes": {c: classes[c] for c in sorted(classes)}, "allowed_targets": sorted(set(targets)),
            "key_fingerprint": fingerprint(key),
        }
        from axoltek.swarm import actions
        from axoltek.swarm.explain import message
        describe = [message("swarm.policy.describe.header", operator=policy["operator"],
                            expires=policy["expires_at"])]
        for c, s in policy["classes"].items():
            describe.append(message("swarm.policy.describe.class_" + s["mode"], action_key=actions.label_key(c),
                                    limit=s["limit"]))
        describe.append(message("swarm.policy.describe.targets", count=len(policy["allowed_targets"]),
                                targets=clean_text(", ".join(policy["allowed_targets"][:6]))))
        describe.append(message("swarm.policy.describe.attended_only"))
        describe.append(message("swarm.policy.describe.no_unattended"))
        if policy["engagement_id"]:
            describe.append(message("swarm.policy.describe.engagement", engagement=policy["engagement_id"]))
        return {"ok": True, "policy": policy, "describe": describe}
    except Exception:
        return _err("bad_value", "")


def sign_and_write(eng: Union[str, Path, None], policy: Any, private_key: Any,
                   now: Optional[datetime] = None, *, ceremony_root: Any = None) -> Dict[str, Any]:
    """Re-check ``policy`` (an unsigned v2 document from :func:`validate_draft`), sign it with the operator
    key whose public half is ``<eng>/operator.pub``, write it atomically, then load and verify it again."""
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_value"}
        key = _operator_key(e)
        if key is None:
            return {"ok": False, "error": "no_operator_key"}
        if not isinstance(policy, dict):
            return {"ok": False, "error": "bad_value"}
        doc = {k: v for k, v in policy.items() if k != "signature"}
        try:
            priv_fp = fingerprint(private_key.public_key())
        except Exception:
            return {"ok": False, "error": "key_mismatch"}
        if priv_fp != fingerprint(key) or doc.get("key_fingerprint") != priv_fp:
            return {"ok": False, "error": "key_mismatch"}
        allowed = executable_classes(ceremony_root)
        for cls, spec in (doc.get("classes") or {}).items() if isinstance(doc.get("classes"), dict) else []:
            if cls not in allowed or not isinstance(spec, dict) or spec.get("unattended") not in (None, False):
                return {"ok": False, "error": "bad_value"}
            spec["unattended"] = False
        if _check_v2(doc, scope=read_scope(e), now=_now(now)) is not None:
            return {"ok": False, "error": "bad_value"}
        doc["signature"] = sign_canonical(signed_body(doc), private_key)
        target = e / POLICY_NAME
        try:
            from axoltek.guard.lock import atomic_write_json
            atomic_write_json(target, doc)
        except Exception:
            return {"ok": False, "error": "io_error"}
        loaded, _why = load_policy(e, now=now)
        if loaded is None or loaded.sha256 != policy_sha(doc):
            return {"ok": False, "error": "io_error"}
        return {"ok": True, "sha256": loaded.sha256, "expires_at": loaded.expires_at}
    except Exception:
        return {"ok": False, "error": "io_error"}


def policy_summary(eng: Union[str, Path, None], now: Optional[datetime] = None) -> Dict[str, Any]:
    """What the console shows about the Tier-2 policy. Never raises."""
    empty = {"ok": True, "state": "none", "reason_key": None, "sha256": None, "operator": None,
             "issued_at": None, "expires_at": None, "classes": {}, "targets": [], "schema": None}
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        pol, why = load_policy(e, now=now)
        if pol is None:
            if why == "swarm.policy.state.none":
                return empty
            out = dict(empty)
            out.update(state="expired" if why == "swarm.policy.refused.expired" else "invalid", reason_key=why)
            return out
        from axoltek.gate.policy_usage import PolicyUsageStore
        store = PolicyUsageStore(e)
        classes = {}
        usage_ok = True
        for c, spec in pol.classes.items():
            try:
                used = store.count(pol.sha256, c)
            except Exception:
                used, usage_ok = int(spec["limit"]), False      # cannot be trusted: show it as used up
            classes[c] = {"mode": spec["mode"], "limit": int(spec["limit"]), "used": int(used), "unattended": False}
        return {"ok": True, "state": "valid", "reason_key": None, "sha256": pol.sha256, "operator": pol.operator,
                "issued_at": pol.issued_at, "expires_at": pol.expires_at, "classes": classes,
                "targets": list(pol.targets), "schema": pol.schema, "usage_ok": usage_ok}
    except Exception:
        return {"ok": False, "error": "io_error"}


def revoke(eng: Union[str, Path, None], by: str) -> Dict[str, Any]:
    """Move ``t2-policy.json`` to ``swarm/archive/t2-policy-<ts>.json`` (and note who did it)."""
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_value"}
        p = e / POLICY_NAME
        if not p.is_file():
            return {"ok": False, "error": "none"}
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        arch = e / "swarm" / "archive"
        arch.mkdir(parents=True, exist_ok=True)
        dest = arch / f"t2-policy-{ts}.json"
        n = 1
        while dest.exists():
            dest = arch / f"t2-policy-{ts}-{n}.json"
            n += 1
        os.replace(p, dest)
        from axoltek.guard.lock import atomic_write_json
        from axoltek.swarm.explain import clean_text
        atomic_write_json(dest.with_name(dest.stem + ".revoked.json"),
                          {"schema": "axoltek.t2-policy-revocation/1", "by": clean_text(by, limit=120) or "gui",
                           "at": _iso(datetime.now(timezone.utc)), "archived_as": dest.name})
        return {"ok": True, "archived_as": dest.name}
    except Exception:
        return {"ok": False, "error": "io_error"}

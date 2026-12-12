# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Identity detectors D1-D5 (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.1). Pure functions over imported Entra
sign-in and Microsoft 365 audit records plus signed alerts. No I/O, no model; only validated values leave."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from axoltek.detections.live.base import (
    Finding, build, events, field_of, lower, make_signal, norm_op, truthy, utc, validate_target, with_alerts)

Rec = Mapping[str, Any]
TR = Tuple[datetime, Rec]

INBOX_RULE_OPS = ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "New-TransportRule")
MAILBOX_OPS = ("MailItemsAccessed", "Send")
SECURITY_INFO_OPS = ("Admin registered security info", "Admin deleted security info",
                     "User registered security info", "User deleted security info", "Reset user password.",
                     "Register device", "Add registered owner to device.")
CONSENT_OPS = ("Consent to application.", "Add delegated permission grant.",
               "Add app role assignment grant to user.")
SP_CRED_OPS = ("Add service principal credentials.",
               "Update application – Certificates and secrets management",
               "Update application - Certificates and secrets management")
FEDERATION_OPS = ("Set domain authentication.", "Set federation settings on domain.",
                  "Add unverified domain to company.")
# Compared on norm_op (case, dashes, spacing and a trailing full stop do not matter).
_CONSENT_N = frozenset(norm_op(x) for x in CONSENT_OPS)
_SP_CRED_N = frozenset(norm_op(x) for x in SP_CRED_OPS)
_FEDERATION_N = frozenset(norm_op(x) for x in FEDERATION_OPS)
RISKY_LEVELS = ("medium", "high")
RISKY_STATES = ("atrisk", "confirmedcompromised")


def _eid(r: Rec) -> Optional[str]:
    v = r.get("_eid")
    return v if isinstance(v, str) else None


def _sig(source: str, family: str, items: Sequence[TR]):
    return make_signal(source, family, [(t, _eid(r)) for t, r in items])


def _user(r: Rec) -> str:
    return lower(r.get("identity"), 255)


def _success(r: Rec) -> bool:
    return r.get("action") == "signin_success"


def _asn(r: Rec) -> str:
    v = field_of(r, "Asn")
    return lower(v, 20) if isinstance(v, (int, str)) and not isinstance(v, bool) else ""


def _thr(settings: Mapping[str, Any], name: str, default: int) -> int:
    v = (settings.get("thresholds") or {}).get(name, default)
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else default


def _attack(settings: Mapping[str, Any]) -> Mapping[str, Tuple[str, ...]]:
    return settings.get("attack") or {}


def _signins(records: Sequence[Rec]) -> List[TR]:
    return events(records, source="entra_signin")


def _ual(records: Sequence[Rec], ops: Sequence[str]) -> List[TR]:
    return events(records, source="m365_ual", actions=ops)


def _by_user(items: Sequence[TR]) -> Dict[str, List[TR]]:
    out: Dict[str, List[TR]] = defaultdict(list)
    for t, r in items:
        u = _user(r)
        if u:
            out[u].append((t, r))
    return out


def _user_target(u: str) -> Dict[str, Any]:
    v = validate_target("user", u)
    return {"user": v} if v else {}


# ------------------------------------------------------------------------------------------ D1 ---
def d1(records, alerts, heartbeats, settings, now) -> List[Finding]:
    window = timedelta(minutes=_thr(settings, "d1_window_min", 60))
    sign = _by_user(_signins(records))
    rules = _by_user(_ual(records, INBOX_RULE_OPS))
    out: List[Finding] = []
    for user, rl in sorted(rules.items()):
        hist = sign.get(user, [])
        risky: List[TR] = []
        seen_asn: Set[str] = set()
        for t, r in hist:
            if not _success(r):
                continue
            lvl = lower(field_of(r, "RiskLevelDuringSignIn"))
            st = lower(field_of(r, "RiskState"))
            asn = _asn(r)
            first_asn = bool(asn) and bool(seen_asn) and asn not in seen_asn
            if lvl in RISKY_LEVELS or st in RISKY_STATES or first_asn:
                risky.append((t, r))
            if asn:
                seen_asn.add(asn)
        hit_s: List[TR] = []
        hit_r: List[TR] = []
        gaps: List[int] = []
        for t, r in rl:
            before = [(ts, rs) for ts, rs in risky if ts <= t and t - ts <= window]
            if before:
                hit_r.append((t, r))
                for x in before:
                    if x not in hit_s:
                        hit_s.append(x)
                gaps.append(int((t - before[-1][0]).total_seconds() // 60))
        if not hit_r:
            continue
        f = build("risky_signin_inbox_rule", primary=user,
                  signals=[_sig("entra_signin", "risky_signin", hit_s), _sig("m365_ual", "inbox_rule", hit_r)],
                  targets=_user_target(user), facts={"minutes": min(gaps), "rules": len(hit_r)},
                  attack=_attack(settings))
        if f is not None:
            out.append(with_alerts(f, alerts, [user]))
    return out


# ------------------------------------------------------------------------------------------ D2 ---
def d2(records, alerts, heartbeats, settings, now) -> List[Finding]:
    window = timedelta(minutes=_thr(settings, "d2_window_min", 60))
    groups: Dict[Tuple[str, str], List[TR]] = defaultdict(list)
    for t, r in _signins(records):
        if not _success(r):
            continue
        for name in ("SessionId", "UniqueTokenId"):
            v = lower(field_of(r, name), 128)
            if v:
                groups[(name, v)].append((t, r))
    mail = _ual(records, MAILBOX_OPS)
    per_user: Dict[str, Dict[str, Any]] = {}
    for (_n, _v), items in sorted(groups.items()):
        users = {_user(r) for _t, r in items if _user(r)}
        if len(users) != 1:
            continue                                  # one session id shared by different users is not "reuse"
        user = next(iter(users))
        for i, (t0, _r0) in enumerate(items):
            win = [(t, r) for t, r in items[i:] if t - t0 <= window]
            places = {_asn(r) or ("c:" + lower(field_of(r, "Location"), 8)) for _t, r in win}
            places.discard("c:")
            noninteractive = any(field_of(r, "IsInteractive") is not None and not truthy(field_of(r, "IsInteractive"))
                                 for _t, r in win)
            if len(places) >= 2 and noninteractive:
                agg = per_user.setdefault(user, {"items": [], "places": set()})
                for x in win:
                    if x not in agg["items"]:
                        agg["items"].append(x)
                agg["places"] |= places
                break
    out: List[Finding] = []
    for user, agg in sorted(per_user.items()):
        items = sorted(agg["items"], key=lambda x: x[0])
        ips = {lower(r.get("src_ip"), 64) for _t, r in items if r.get("src_ip")}
        t_first, t_last = items[0][0], items[-1][0]
        acc = [(t, r) for t, r in mail if _user(r) == user and lower(r.get("src_ip"), 64) in ips
               and t_first <= t <= t_last + window]
        f = build("token_replay", primary=user,
                  signals=[_sig("entra_signin", "session_reuse", items),
                           _sig("m365_ual", "mailbox_access", acc) if acc else None],
                  targets=_user_target(user),
                  facts={"asns": len(agg["places"]), "minutes": int((t_last - t_first).total_seconds() // 60)},
                  attack=_attack(settings))
        if f is not None:
            out.append(with_alerts(f, alerts, [user]))
    return out


# ------------------------------------------------------------------------------------------ D3 ---
def _device_code(r: Rec) -> bool:
    return lower(field_of(r, "AuthenticationProtocol")) == "devicecode" \
        or lower(field_of(r, "OriginalTransferMethod")) == "devicecodeflow"


def d3(records, alerts, heartbeats, settings, now) -> List[Finding]:
    days = _thr(settings, "d3_baseline_days", 30)
    sign = _by_user(_signins(records))
    ual_all = events(records, source="m365_ual")
    out: List[Finding] = []
    for user, items in sorted(sign.items()):
        dc = [(t, r) for t, r in items if _device_code(r)]
        hits: List[TR] = []
        for t, r in dc:
            if not _success(r):
                continue
            prior = [x for x in dc if x[0] < t and t - x[0] <= timedelta(days=days)]
            if not prior:
                hits.append((t, r))
        if not hits:
            continue
        ips = {lower(r.get("src_ip"), 64) for _t, r in hits if r.get("src_ip")}
        act = [(t, r) for t, r in ual_all if lower(r.get("src_ip"), 64) in ips
               and any(timedelta(0) <= t - h <= timedelta(minutes=60) for h, _r in hits)]
        f = build("device_code_phish", primary=user,
                  signals=[_sig("entra_signin", "device_code_signin", hits),
                           _sig("m365_ual", "post_signin_activity", act) if act else None],
                  targets=_user_target(user), facts={"baseline_days": days}, attack=_attack(settings))
        if f is not None:
            out.append(with_alerts(f, alerts, [user]))
    return out


# ------------------------------------------------------------------------------------------ D4 ---
def _affected_user(r: Rec) -> str:
    tgt = lower(r.get("target"), 255)
    if "@" in tgt and validate_target("user", tgt):
        return tgt
    return _user(r)


def d4(records, alerts, heartbeats, settings, now) -> List[Finding]:
    window = timedelta(hours=_thr(settings, "d4_window_h", 24))
    baseline = timedelta(days=_thr(settings, "d4_baseline_days", 30))
    burst_n = _thr(settings, "d4_burst_count", 5)
    codes = {str(c) for c in settings.get("mfa_failure_codes") or ()}
    sign = _by_user(_signins(records))
    changes: Dict[str, List[TR]] = defaultdict(list)
    for t, r in _ual(records, SECURITY_INFO_OPS):
        u = _affected_user(r)
        if u:
            changes[u].append((t, r))
    out: List[Finding] = []
    for user in sorted(set(changes) | set(sign)):
        hist = sign.get(user, [])
        ch = changes.get(user, [])
        # pattern 1: a change, then a sign-in from a device / network not seen for this user in the baseline
        new_dev: List[TR] = []
        used_ch: List[TR] = []
        for t, r in hist:
            if not _success(r):
                continue
            dev = lower(field_of(r, "DeviceId"), 80)
            asn = _asn(r)
            prior = [x for x in hist if x[0] < t and t - x[0] <= baseline and _success(x[1])]
            seen_dev = {lower(field_of(x[1], "DeviceId"), 80) for x in prior} - {""}
            seen_asn = {_asn(x[1]) for x in prior} - {""}
            is_new = (dev and dev not in seen_dev) or (asn and asn not in seen_asn)
            before = [c for c in ch if c[0] <= t and t - c[0] <= window]
            if is_new and before:
                new_dev.append((t, r))
                for c in before:
                    if c not in used_ch:
                        used_ch.append(c)
        if new_dev:
            hours = int((new_dev[0][0] - used_ch[0][0]).total_seconds() // 3600)
            f = build("mfa_reset_new_device", primary=user,
                      signals=[_sig("m365_ual", "security_info_change", used_ch),
                               _sig("entra_signin", "new_device_signin", new_dev)],
                      targets=_user_target(user), facts={"pattern": "reset_then_new_device", "hours": hours},
                      attack=_attack(settings))
            if f is not None:
                out.append(with_alerts(f, alerts, [user]))
            continue
        # pattern 2: a burst of failed sign-in checks, then a success (the person gave in to the prompts)
        fails = [(t, r) for t, r in hist if not _success(r) and str(field_of(r, "ResultType")) in codes]
        for t, r in hist:
            if not _success(r):
                continue
            burst = [x for x in fails if x[0] <= t and t - x[0] <= timedelta(minutes=10)]
            if len(burst) >= burst_n:
                f = build("mfa_reset_new_device", primary=user,
                          signals=[_sig("entra_signin", "mfa_burst", burst + [(t, r)])],
                          targets=_user_target(user), facts={"pattern": "burst_then_accept", "hours": 0},
                          attack=_attack(settings))
                if f is not None:
                    out.append(with_alerts(f, alerts, [user]))
                break
    return out


# ------------------------------------------------------------------------------------------ D5 ---
def d5(records, alerts, heartbeats, settings, now) -> List[Finding]:
    allowed = {lower(a, 255) for a in settings.get("d5_allowed_actors") or ()}
    ual_all = events(records, source="m365_ual")
    sign = _signins(records)
    groups: Dict[Tuple[str, str], List[TR]] = defaultdict(list)
    for t, r in ual_all:
        op = norm_op(r.get("action"))
        if _user(r) in allowed:
            continue
        if op in _CONSENT_N:
            cls = "oauth_consent_abuse"
        elif op in _SP_CRED_N:
            cls = "sp_credential_added"
        elif op in _FEDERATION_N:
            cls = "tenant_trust_change"
        else:
            continue
        obj = lower(r.get("target"), 200) if cls != "tenant_trust_change" else "tenant"
        groups[(cls, obj or "unknown:" + _user(r))].append((t, r))
    out: List[Finding] = []
    fam = {"oauth_consent_abuse": "consent", "sp_credential_added": "sp_credential",
           "tenant_trust_change": "federation"}
    for (cls, obj), items in sorted(groups.items()):
        targets: Dict[str, Any] = {}
        if cls == "oauth_consent_abuse" and validate_target("grant_id", obj):
            targets["grant_id"] = obj
        if cls == "sp_credential_added" and validate_target("object_id", obj):
            targets["object_id"] = obj
        first = items[0][0]
        seen_ips: Dict[str, Set[str]] = defaultdict(set)
        act: List[TR] = []
        for t, r in sorted(list(ual_all) + list(sign), key=lambda x: x[0]):
            who = {_user(r), lower(r.get("target"), 200)}
            if obj not in who or obj.startswith("unknown:") or cls == "tenant_trust_change":
                continue
            if norm_op(r.get("action")) in _CONSENT_N | _SP_CRED_N:
                continue                       # the grant itself is not the app's own activity
            ip = lower(r.get("src_ip"), 64)
            if t >= first and ip and ip not in seen_ips[obj]:
                act.append((t, r))
            if ip:
                seen_ips[obj].add(ip)
        src_of = {"entra_signin": "entra_signin", "m365_ual": "m365_ual"}
        sigs = [_sig("m365_ual", fam[cls], items)]
        by_src: Dict[str, List[TR]] = defaultdict(list)
        for t, r in act:
            s = src_of.get(str(r.get("source")))
            if s:
                by_src[s].append((t, r))
        for s, xs in sorted(by_src.items()):
            sigs.append(_sig(s, "app_activity", xs))
        facts: Dict[str, Any] = {"app_count": 1 if not obj.startswith("unknown:") else 0}
        scopes = [field_of(r, "Scope") for _t, r in items if isinstance(field_of(r, "Scope"), str)]
        if scopes:
            facts["scopes_count"] = len({s for x in scopes for s in str(x).replace(",", " ").split() if s})
        f = build(cls, primary=obj, signals=sigs, targets=targets, facts=facts, attack=_attack(settings))
        if f is not None:
            out.append(with_alerts(f, alerts, [obj] + list(targets.values())))
    return out


DETECTORS = {"D1": d1, "D2": d2, "D3": d3, "D4": d4, "D5": d5}

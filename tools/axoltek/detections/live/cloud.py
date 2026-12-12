# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Cloud detector D8: backups or cloud data being destroyed, and unusual new cloud keys
(docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.1 / 5.2). Pure function over imported CloudTrail records.

Only a long-term access key (``AKIA...``) can be switched off by a plan. A temporary key (``ASIA...``) belongs to a
role session that a person ends in the cloud console, so such a finding is advice only."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from axoltek.detections.live.base import Finding, build, events, lower, make_signal, validate_target, with_alerts

Rec = Mapping[str, Any]
TR = Tuple[datetime, Rec]

RECOVERY_DELETE = ("DeleteSnapshot", "DeleteDBSnapshot", "DeleteDBClusterSnapshot", "DeleteRecoveryPoint",
                   "DeleteBackupVault", "DeleteBackupPlan", "DeleteBackupSelection")
BACKUP_WEAKEN = ("UpdateBackupPlan", "PutBackupVaultAccessPolicy", "DeleteBackupVaultLockConfiguration",
                 "PutBucketVersioning", "PutBucketLifecycleConfiguration", "DeleteBucketLifecycle",
                 "PutBucketLifecycle", "PutBucketObjectLockConfiguration")
SSEC_OPS = ("PutObject", "CopyObject", "UploadPart")
KEY_CREATE = ("CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile")
SSEC_PARAM = "x-amz-server-side-encryption-customer-algorithm"
WINDOW = timedelta(minutes=15)
PAIR_WINDOW = timedelta(minutes=60)


def _f(r: Rec) -> Mapping[str, Any]:
    f = r.get("fields")
    return f if isinstance(f, Mapping) else {}


def _uid(r: Rec) -> Mapping[str, Any]:
    u = _f(r).get("userIdentity")
    return u if isinstance(u, Mapping) else {}


def _req(r: Rec) -> Mapping[str, Any]:
    q = _f(r).get("requestParameters")
    return q if isinstance(q, Mapping) else {}


def _principal(r: Rec) -> str:
    u = _uid(r)
    return lower(u.get("arn") or u.get("userName") or u.get("principalId") or r.get("identity"), 300)


def _eid(r: Rec) -> Optional[str]:
    v = r.get("_eid")
    return v if isinstance(v, str) else None


def _sig(source: str, family: str, items: Sequence[TR]):
    return make_signal(source, family, [(t, _eid(r)) for t, r in items])


def _weakens(r: Rec) -> bool:
    op = r.get("action")
    if op == "PutBucketVersioning":
        vc = _req(r).get("VersioningConfiguration")
        st = vc.get("Status") if isinstance(vc, Mapping) else None
        return lower(st) == "suspended"
    return op in BACKUP_WEAKEN


def _burst(items: Sequence[TR], n: int) -> List[TR]:
    """The first run of >= n events within 15 minutes (all events of that run), else []."""
    j = 0
    for i in range(len(items)):
        while items[i][0] - items[j][0] > WINDOW:
            j += 1
        if i - j + 1 >= n:
            k = i
            while k + 1 < len(items) and items[k + 1][0] - items[j][0] <= WINDOW:
                k += 1
            return list(items[j:k + 1])
    return []


def _key_targets(rs: Sequence[TR]) -> Tuple[Dict[str, Any], bool]:
    """Targets from the actor's ``userIdentity`` (structured CloudTrail fields only) and whether the key is temporary."""
    t: Dict[str, Any] = {}
    temp = False
    for _ts, r in rs:
        u = _uid(r)
        key = str(u.get("accessKeyId") or "")
        if key.upper().startswith("ASIA"):
            temp = True
        for name, v in (("access_key_id", key), ("user_name", u.get("userName")),
                        ("account_id", u.get("accountId") or _f(r).get("recipientAccountId"))):
            if name not in t and v:
                val = validate_target(name, v)
                if val is not None and not (name == "access_key_id" and not str(val).startswith("AKIA")):
                    t[name] = val
    return t, temp


def d8(records, alerts, heartbeats, settings, now) -> List[Finding]:
    th = settings.get("thresholds") or {}
    n_del = th.get("d8_delete_count", 10) if isinstance(th.get("d8_delete_count"), int) else 10
    n_ssec = th.get("d8_ssec_count", 20) if isinstance(th.get("d8_ssec_count"), int) else 20
    attack = settings.get("attack") or {}
    ct = events(records, source="cloudtrail")
    by: Dict[str, Dict[str, List[TR]]] = defaultdict(lambda: defaultdict(list))
    for t, r in ct:
        p = _principal(r)
        if not p:
            continue
        op = r.get("action")
        if op in RECOVERY_DELETE:
            by[p]["recovery_delete"].append((t, r))
        elif op in BACKUP_WEAKEN and _weakens(r):
            by[p]["backup_weaken"].append((t, r))
        elif op in SSEC_OPS and SSEC_PARAM in _req(r):
            by[p]["ssec_burst"].append((t, r))
        elif op in KEY_CREATE:
            by[p]["key_create"].append((t, r))
    out: List[Finding] = []
    for p, fams in sorted(by.items()):
        hits: Dict[str, List[TR]] = {}
        dels = _burst(fams.get("recovery_delete", []), max(1, n_del))
        if dels:
            hits["recovery_delete"] = dels
        if fams.get("backup_weaken"):
            hits["backup_weaken"] = list(fams["backup_weaken"])
        ssec = _burst(fams.get("ssec_burst", []), max(1, n_ssec))
        if ssec:
            hits["ssec_burst"] = ssec
        if hits:
            anchor = min(xs[0][0] for xs in hits.values())
            near = {k: [x for x in xs if abs(x[0] - anchor) <= PAIR_WINDOW] for k, xs in hits.items()}
            near = {k: v for k, v in near.items() if v}
            allrs = [x for xs in near.values() for x in xs]
            targets, temp = _key_targets(allrs)
            sigs = [_sig("cloudtrail_data" if k == "ssec_burst" else "cloudtrail", k, v)
                    for k, v in sorted(near.items())]
            span = max(x[0] for x in allrs) - min(x[0] for x in allrs)
            facts = {"deletes": len(near.get("recovery_delete", [])), "ssec_writes": len(near.get("ssec_burst", [])),
                     "minutes": int(span.total_seconds() // 60)}
            if temp:
                facts["key_type"] = "temporary"
            prim = targets.get("access_key_id") or targets.get("user_name") or p
            f = build("cloud_ransom_precursor", primary=prim, signals=sigs, targets=targets, facts=facts,
                      attack=attack, advice_only=True if (temp or "access_key_id" not in targets) else None)
            if f is not None:
                out.append(with_alerts(f, alerts, [x for x in (targets.get("access_key_id"),
                                                               targets.get("user_name"), p) if x]))
        kc = fams.get("key_create", [])
        new_keys = []
        for t, r in kc:
            if not any(x[0] < t and t - x[0] <= timedelta(days=30) for x in kc):
                new_keys.append((t, r))
        if new_keys:
            targets, temp = _key_targets(new_keys)
            facts: Dict[str, Any] = {"minutes": 0}
            if temp:
                facts["key_type"] = "temporary"
            prim = targets.get("access_key_id") or targets.get("user_name") or p
            f = build("cloud_key_anomaly", primary=prim, signals=[_sig("cloudtrail", "key_create", new_keys)],
                      targets=targets, facts=facts, attack=attack,
                      advice_only=True if (temp or "access_key_id" not in targets) else None)
            if f is not None:
                out.append(with_alerts(f, alerts, [x for x in (targets.get("access_key_id"),
                                                               targets.get("user_name"), p) if x]))
    return out


DETECTORS = {"D8": d8}

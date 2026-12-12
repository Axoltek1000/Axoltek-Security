# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C: live containment plans, runs, block expiry and the counter-move watch
(docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 2.9-2.11, 3.7 and 7.1).

What this module does, and what it never does:

* A **plan** is built by code from a fixed map (:data:`PLAYBOOKS`, detection class -> verbs) and the validated
  structured fields of an alert. No model and no free text ever chooses a verb or a target. The plan file
  (``swarm/live/plans/LP-<8hex>.json``) is written once, never edited, and bound by its ``plan_sha256``.
* A plan becomes ONE ``LIVE-CONTAINMENT`` (or ``LIVE-ROLLBACK``) card that two distinct named people approve on
  two enrolled devices inside an active war-room seal (lane SEAL checks that). The AI may recommend; it never
  approves and never runs anything alone. There is no unattended execution.
* :func:`run_plan` re-checks the seal, STOP / Pause, live mode, permission, target scope, connector host
  allow-list, never-isolate class and every parameter **before every step**, then runs pre-check -> snapshot
  (when needed) -> action -> read-back verification. Each phase is one line in the ``live-runs.jsonl`` hash chain
  (anchored on this computer). In dry run (the default) every check still runs, each phase records the request it
  WOULD send, and the transport, the runner and the vault's secrets are never touched.
* A failed action or verification runs that step's own undo once; the remaining steps are held (earlier steps are
  kept) and the card is reopened for people to decide.
* Every block has an end time (:func:`expire_due`); with live mode off nothing is called and a person is told.
  :func:`watch_tick` only READS state and raises an alert on a counter-move; it never changes anything.

Every public function returns a plain dict and never raises. Records hold ids, verb names, path templates,
statuses and hashes only: no response body, header, token or secret.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME

PathLike = Union[str, Path]

PLAN_SCHEMA = "axoltek.swarm.live-plan/1"
RUN_SCHEMA = "axoltek.swarm.live-run/1"
BLOCKS_SCHEMA = "axoltek.swarm.live-blocks/1"
WATCH_SCHEMA = "axoltek.swarm.live-watch/1"
RUNS_NAME = "live-runs.jsonl"
LOCK_NAME = "live-runs.jsonl.lock"
OUTCOMES = ("dry_run_recorded", "verified_success", "precheck_failed", "verify_failed", "held_partial",
            "auto_rolled_back_step", "manual_intervention", "stopped", "refused")
RUN_KINDS = ("plan_proposed", "run_started", "step", "run_finished", "expiry", "review_due", "watch_check",
             "counter_move", "connector_tested")
PHASES = ("precheck", "snapshot", "execute", "verify", "rollback", "fallback", "read", "test")
LINE_STATUSES = ("ok", "failed", "skipped", "refused", "dry_run")
BLOCK_STATES = ("active", "expired", "removed", "expiry_needs_people", "removal_failed")
WATCH_STATES = ("watching", "alerted", "ended")
PLAN_STATES = ("proposed", "waiting_second", "approved", "running", "done", "refused", "expired")
MAX_STEPS = 8
MAX_LINES = 20000
DEFAULT_TTL_MIN = 60
WATCH_MIN_GAP_S = 60
#: The verb of ``external_attack_source``: the scope's edge connector decides between the two block verbs.
EDGE_BLOCK = "<edge>.block_ip"
PLAYBOOKS: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    "risky_signin_inbox_rule": ("identity_kill_chain",),
    "token_replay": ("identity_kill_chain",),
    "device_code_phish": ("identity_kill_chain",),
    "mfa_reset_new_device": ("identity_kill_chain",),
    "oauth_consent_abuse": ("entra.revoke_oauth_grant",),
    "sp_credential_added": ("entra.disable_service_principal",),
    "cloud_key_anomaly": ("aws.deactivate_access_key",),
    "edr_heartbeat_lost": ("defender.isolate_machine",),
    "external_attack_source": (EDGE_BLOCK,),
    "vpn_session_anomaly": ("vpn.terminate_sessions",),
    "soar_contain": ("webhook.contain",),
    # Milestone 3 Wave D (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.2): classes of the live detectors.
    "cloud_ransom_precursor": ("aws.deactivate_access_key",),
    "edr_silent_host": ("network.isolate_host",),
    "byovd_driver_load": ("network.isolate_host",),
    "rmm_unsanctioned": ("network.isolate_host",),
})
#: Structured alert fields a plan may take its targets from (nothing else is read).
TARGET_FIELDS = ("user", "method_ids", "added_since", "rule_ids", "grant_id", "object_id", "account_id",
                 "user_name", "access_key_id", "machine_id", "isolation_type", "host_ip", "host_name", "host_role",
                 "ip", "ttl_minutes", "vpn_user", "target_kind", "target", "review_after_minutes", "incident_id")
ISOLATE_VERBS = ("defender.isolate_machine", "network.isolate_host")
#: Identity-like parameters (for the blast-radius comparison of lane SEAL) and address-like ones.
_IDENTITY_PARAMS = ("user", "sam", "vpn_user", "user_name", "object_id")
_ADDRESS_PARAMS = ("ip", "host_ip")

#: Seams. None = the real pinned HTTPS transport / subprocess runner (both refused under the test suite).
TRANSPORT_FACTORY: Optional[Callable[[Any], Any]] = None
RUNNER_FACTORY: Optional[Callable[[], Any]] = None
#: Test seam for notifications: ``hook(eng, event_class, ref_id) -> bool``. None = the alert channel.
NOTIFY_HOOK: Optional[Callable[[Any, str, str], Any]] = None
#: Test seam for this computer's own addresses (never blocked).
OWN_ADDRESSES: Optional[Callable[[], Iterable[str]]] = None
#: Seam: the wait between two read-back checks of a change that the service reports as still in progress
#: (``time.sleep``; tests install a no-op).
SLEEP: Callable[[float], None] = time.sleep
#: Read-back waits per connector kind: ``(total seconds, seconds between checks)``. Defender: a machine action
#: is ``Pending`` / ``InProgress`` for a while and the device's heartbeat after the action can take up to
#: 10 minutes (contract 3.5 table). Other kinds: a short wait only while the service says "in progress".
VERIFY_WAIT: Mapping[str, Tuple[int, int]] = MappingProxyType({"defender": (600, 30)})
VERIFY_WAIT_DEFAULT: Tuple[int, int] = (120, 15)
#: Verbs whose failed read-back is never undone automatically (contract 3.5: no heartbeat within 10 min ->
#: verify_failed and the pre-approved fallback is offered as a new plan; nothing is released on its own).
NO_AUTO_UNDO_ON_VERIFY: Tuple[str, ...] = ("defender.isolate_machine",)
#: MAC prefixes of the block and watch files (per-engagement service key): a hand-written or edited entry is
#: never acted on.
_BLOCKS_MAC = b"live-blocks|"
_WATCH_MAC = b"live-watch|"
_DAMAGED_SEEN: Dict[str, str] = {}

_PLAN_ID = re.compile(r"^LP-[0-9a-f]{8}$")
_RUN_ID = re.compile(r"^LR-[0-9a-f]{8}$")
_INC = re.compile(r"^INC-\d{8}-[0-9A-F]{8}$")
_RSP = re.compile(r"^RSP-[0-9a-f]{8}$")
_EV = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SNAP = re.compile(r"^SNAP-[0-9a-f]{8}$")
_CN = re.compile(r"^CN-[0-9a-f]{8}$")


class ChainBroken(Exception):
    pass


# ------------------------------------------------------------------------------------------ helpers ---
def _now(now: Optional[datetime]) -> datetime:
    n = now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)
    return n.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(v: Any) -> Optional[datetime]:
    try:
        from axoltek.trust.tickets import parse_ts
        return parse_ts(v)
    except Exception:
        return None


def _swarm(eng: PathLike) -> Path:
    return Path(eng) / SWARM_DIRNAME


def runs_path(eng: PathLike) -> Path:
    return _swarm(eng) / RUNS_NAME


def plans_dir(eng: PathLike) -> Path:
    return _swarm(eng) / "live" / "plans"


def plan_path(eng: PathLike, plan_id: str) -> Path:
    return plans_dir(eng) / f"{plan_id}.json"


def blocks_path(eng: PathLike) -> Path:
    return _swarm(eng) / "live" / "blocks.json"


def watch_path(eng: PathLike) -> Path:
    return _swarm(eng) / "live" / "watchlist.json"


def plan_sha256(plan: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical JSON of the plan without its ``plan_sha256`` field (contract 2.9; the same rule as
    ``cosign.plan_sha256``)."""
    from axoltek.trust.keys import canonical_json
    return hashlib.sha256(canonical_json({k: v for k, v in plan.items() if k != "plan_sha256"})).hexdigest()


def _replace(tmp: Path, p: Path) -> None:
    """Atomic replace through the sandbox's narrow ``guarded_writer`` exemption for this module's own files
    (``live-runs.jsonl``, ``live/blocks.json``, ``live/watchlist.json``, ``live/plans/LP-*.json``): the attended
    apply pass runs inside the swarm's agent write guard. Any other name is refused by the guard (fail closed)."""
    from axoltek.swarm.stateio import replace_retry
    try:
        from axoltek.trust.sandbox import ControlFileWriteDenied, guarded_writer
        try:
            cm = guarded_writer(p, writer="live-executor")
        except ControlFileWriteDenied:
            cm = None
    except Exception:
        cm = None
    if cm is None:
        replace_retry(tmp, p)
        return
    with cm:
        replace_retry(tmp, p)


def _tmp_dir(p: Path) -> Path:
    """The ``swarm`` folder above ``p`` (same volume, and not a protected sub-folder, so the temp file itself is
    not a protected path inside the agent write guard); ``p.parent`` when there is none."""
    for anc in p.parents:
        if anc.name.lower() == SWARM_DIRNAME.lower():
            return anc
    return p.parent


def _write_bytes(p: Path, data: bytes) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = _tmp_dir(p) / f".live-write-{os.getpid()}-{secrets.token_hex(4)}.tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _replace(tmp, p)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _write_json(p: Path, doc: Any) -> None:
    _write_bytes(p, (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8"))


def _read_json(p: Path) -> Any:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _audit(eng: PathLike, rtype: str, data: Mapping[str, Any], now: datetime, *, anchor: bool = False) -> None:
    try:
        from axoltek.alerting import audit
        audit.append(eng, rtype, dict(data), now=now)
        if anchor:
            audit.anchor(eng, rtype)
    except Exception:
        pass


def _seal_mod():
    """Lane SEAL's session_seal, or None (missing module = nothing live can run: fail closed)."""
    try:
        from axoltek.swarm import session_seal
        return session_seal
    except Exception:
        return None


def _vault():
    from axoltek.alerting import vault_bridge
    return vault_bridge


def _settings(eng: PathLike) -> Dict[str, int]:
    out = {"seal_ttl_minutes": 60, "watch_minutes": 60, "edr_silent_minutes": 30}
    ss = _seal_mod()
    try:
        if ss is not None:
            v = ss.settings_values(eng)
            for k in out:
                x = v.get(k)
                if isinstance(x, int) and not isinstance(x, bool) and x > 0:
                    out[k] = x
    except Exception:
        pass
    return out


def _scope_state(eng: PathLike) -> Tuple[Dict[str, Any], str]:
    """``(scope, state)`` with state ``ok`` / ``missing`` / ``invalid``. ``invalid`` (unreadable, not an object, or
    failing ``data/scope.schema.json``, Wave E 7.3) gives an empty scope; callers that propose, block or isolate
    refuse on it (fail closed, same rule as the guard broker)."""
    p = Path(eng) / "scope.json"
    if not p.is_file():
        return {}, "missing"
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:
        return {}, "invalid"
    if not isinstance(doc, dict):
        return {}, "invalid"
    try:
        from axoltek import schema_check
        issues = schema_check.check(doc, "scope")
    except Exception:
        return {}, "invalid"
    if issues:
        return {}, "invalid"
    return doc, "ok"


def _scope(eng: PathLike) -> Dict[str, Any]:
    return _scope_state(eng)[0]


def _scope_invalid(eng: PathLike) -> bool:
    return _scope_state(eng)[1] == "invalid"


def _msg_key(key: Any, fallback: str = "swarm.live.step.failed") -> str:
    try:
        from axoltek.swarm.explain import is_message_key
        return str(key) if is_message_key(key) else fallback
    except Exception:
        return fallback


def _short(v: Any, n: int = 200) -> Any:
    if v is None or isinstance(v, bool) or (isinstance(v, int) and abs(v) < 10 ** 15):
        return v
    if isinstance(v, float):
        return round(v, 3)
    return str(v)[:n]


def _clean_evidence(ev: Any) -> Dict[str, Any]:
    """Only the allow-listed evidence fields (contract 2.10): request template, status / rc, body hash, observed
    scalar values. Response bodies, headers and secrets are never kept."""
    ev = ev if isinstance(ev, Mapping) else {}
    req = ev.get("request") if isinstance(ev.get("request"), Mapping) else None
    out: Dict[str, Any] = {"request": None, "http_status": None, "rc": None, "body_sha256": None, "observed": {}}
    if req is not None:
        out["request"] = {k: str(req.get(k) or "")[:300] for k in ("method", "host", "path")}
    for k in ("http_status", "rc"):
        v = ev.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            out[k] = v
    b = ev.get("body_sha256")
    if isinstance(b, str) and _HEX64.fullmatch(b):
        out["body_sha256"] = b
    obs = ev.get("observed") if isinstance(ev.get("observed"), Mapping) else {}
    clean_obs: Dict[str, Any] = {}
    for k, v in list(obs.items())[:20]:
        if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,40}", k):
            continue
        if isinstance(v, (list, tuple)):
            clean_obs[k] = [_short(x, 80) for x in list(v)[:20]]
        elif isinstance(v, Mapping):
            continue
        else:
            clean_obs[k] = _short(v)
    out["observed"] = clean_obs
    try:
        from axoltek.alerting.vault_bridge import redact
        txt = json.dumps(out, sort_keys=True)
        if redact(txt) != txt:
            out["observed"] = {}
            if out["request"] is not None:
                out["request"] = {k: redact(v) for k, v in out["request"].items()}
    except Exception:
        pass
    return out


# ---------------------------------------------------------------------------------------- the chain ---
def _line(rec: Dict[str, Any]) -> str:
    ln = json.dumps(rec, ensure_ascii=True, separators=(",", ":"))
    for ch, esc in (("\u0085", "\\u0085"), (" ", "\\u2028"), (" ", "\\u2029")):
        ln = ln.replace(ch, esc)
    return ln


def _entry_sha(rec: Mapping[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k != "entry_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def read_runs(eng: PathLike) -> Tuple[List[Dict[str, Any]], bool, str]:
    """``(records, ok, reason)`` of ``live-runs.jsonl`` (incl. every ``entry_sha256``). Never raises."""
    try:
        from axoltek.swarm.hitl_queue import read_chain
        recs, _lines, ok, why = read_chain(runs_path(eng))
        if ok:
            for i, r in enumerate(recs, start=1):
                if r.get("entry_sha256") != _entry_sha(r):
                    return recs[: i - 1], False, f"entry_changed:{i}"
        return recs, ok, why
    except Exception:
        return [], False, "unreadable"


def _append(eng: PathLike, rec: Dict[str, Any]) -> Dict[str, Any]:
    """Append one record. RAISES :class:`ChainBroken` when the chain or its anchor does not match."""
    from axoltek.guard.lock import FileLock
    from axoltek.swarm import head_anchor
    from axoltek.swarm.hitl_queue import _sha, read_chain
    p = runs_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(p.with_name(LOCK_NAME), timeout=5.0):
        recs, lines, ok, why = read_chain(p)
        if ok:
            for r in recs:
                if r.get("entry_sha256") != _entry_sha(r):
                    ok, why = False, "entry_changed"
                    break
        if not ok:
            raise ChainBroken(why)
        if len(lines) >= MAX_LINES:
            raise ChainBroken("full")
        if not head_anchor.append_allowed(eng, RUNS_NAME, lines):
            raise ChainBroken("head_changed")
        out = dict(rec)
        out.pop("entry_sha256", None)
        out["seq"] = len(lines) + 1
        out["prev_entry_sha256"] = _sha(lines[-1]) if lines else ""
        out["entry_sha256"] = _entry_sha(out)
        ln = _line(out)
        _write_bytes(p, "".join(x + "\n" for x in lines + [ln]).encode("utf-8"))
        try:
            head_anchor.record_position(eng, RUNS_NAME, len(lines) + 1, _sha(ln))
        except Exception:
            pass
        return out


def _rec(kind: str, *, at: datetime, **fields: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {"schema": RUN_SCHEMA, "kind": kind, "run_id": None, "plan_id": None, "plan_sha256": None,
                            "seal_id": None, "mode": None, "ticket_id": None, "approvers": [], "step": None,
                            "verb": None, "connector_id": None, "phase": None, "ok": None, "status": None,
                            "detail_key": None, "evidence": None, "snapshot_ref": None, "outcome": None,
                            "watch_until": None, "started_at": None, "ended_at": None, "at": _iso(at)}
    for k, v in fields.items():
        if k in base:
            base[k] = v
    if base["detail_key"] is not None:
        base["detail_key"] = _msg_key(base["detail_key"])
    if base["status"] is not None and base["status"] not in LINE_STATUSES:
        base["status"] = "failed"
    if base["outcome"] is not None and base["outcome"] not in OUTCOMES:
        base["outcome"] = "refused"
    if base["evidence"] is not None:
        base["evidence"] = _clean_evidence(base["evidence"])
    return base


# -------------------------------------------------------------------------------------------- plans ---
def _load_plan(eng: PathLike, plan_id: Any) -> Optional[Dict[str, Any]]:
    """The plan when its file is intact (schema, id and ``plan_sha256`` match), else None."""
    try:
        if not isinstance(plan_id, str) or not _PLAN_ID.fullmatch(plan_id):
            return None
        plan = _read_json(plan_path(eng, plan_id))
        if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA or plan.get("plan_id") != plan_id:
            return None
        stored = plan.get("plan_sha256")
        if not isinstance(stored, str) or not _HEX64.fullmatch(stored) or stored != plan_sha256(plan):
            return None
        steps = plan.get("steps")
        if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
            return None
        return plan
    except Exception:
        return None


def _new_block_id() -> str:
    return "AXO-AB-" + secrets.token_hex(4).upper()


def _new_incident(now: datetime) -> str:
    return f"INC-{now.strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"


def _clean_targets(targets: Any) -> Dict[str, Any]:
    """Only :data:`TARGET_FIELDS`, with plain values (str / int / list of str). Anything else is dropped."""
    out: Dict[str, Any] = {}
    if not isinstance(targets, Mapping):
        return out
    for k in TARGET_FIELDS:
        v = targets.get(k)
        if v is None:
            continue
        if isinstance(v, bool):
            out[k] = v                      # kept so the validator refuses it (a bool is never a valid value)
        elif isinstance(v, (str, int)):
            out[k] = v
        elif isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
            out[k] = list(v)[:50]
        else:
            out[k] = v                      # refused by validate_params (wrong type)
    return out


def _edge(eng: PathLike) -> Tuple[Optional[str], Optional[str]]:
    """``(connector_id, kind)`` of the scope's edge connector, or ``(None, None)``."""
    ss = _seal_mod()
    try:
        ad = ss.active_defence(eng) if ss is not None else {}
        cid = ad.get("edgeConnector")
        cfg = _vault().connector_config(eng, cid) if isinstance(cid, str) else None
        if cfg is not None and cfg.kind in ("opnsense", "linux_firewall"):
            return cfg.connector_id, cfg.kind
    except Exception:
        pass
    return None, None


def _connector_for(eng: PathLike, verb: str) -> Optional[str]:
    from axoltek.alerting.executor import VERBS
    spec = VERBS[verb]
    if spec.connector_kind == "edge":
        return _edge(eng)[0]
    try:
        ids = _vault().connectors_of_kind(eng, spec.connector_kind)
    except Exception:
        ids = []
    return ids[0] if ids else None


def _params_for(verb: str, t: Mapping[str, Any]) -> Dict[str, Any]:
    from axoltek.alerting.executor import VERBS
    spec = VERBS[verb]
    p: Dict[str, Any] = {}
    for ps in spec.params:
        n = ps.name
        if n == "block_id":
            p[n] = _new_block_id()
        elif n == "ttl_minutes":
            needs = spec.requires_ttl or (verb == "webhook.contain" and t.get("target_kind") == "ip")
            v = t.get("ttl_minutes", DEFAULT_TTL_MIN if needs else None)
            if v is not None:
                p[n] = v
        elif n == "isolation_type":
            p[n] = t.get("isolation_type", "Full")
        elif n in t:
            p[n] = t[n]
    return p


def _field_of(exc: Exception) -> str:
    m = re.search(r"parameter '([a-z_]{1,40})'", str(exc))
    if m:
        return m.group(1)
    return "ttl_minutes" if getattr(exc, "code", "") == "ttl_required" else "params"


def _own_addresses() -> List[str]:
    try:
        if OWN_ADDRESSES is not None:
            return [str(a) for a in OWN_ADDRESSES()]
        from axoltek.alerting.netguard import local_addresses
        return local_addresses()
    except Exception:
        return ["127.0.0.1", "::1"]


def _block_ok(eng: PathLike, ip: str) -> bool:
    """The address passes ``netguard.never_block_reasons`` (public, not in scope, not ours, not protected)."""
    try:
        from axoltek.alerting import config as acfg
        from axoltek.alerting.netguard import never_block_reasons
        try:
            cfg = acfg.load(eng)
        except Exception:
            cfg = {}
        scope, sst = _scope_state(eng)
        if sst == "invalid":
            return False
        return not never_block_reasons(ip, cfg, scope, own_addresses=_own_addresses())
    except Exception:
        return False


def _in_scope_host(eng: PathLike, host: str) -> bool:
    try:
        from axoltek.response.governance import host_in_scope
        scope, sst = _scope_state(eng)
        return sst != "invalid" and bool(host_in_scope(host, scope)[0])
    except Exception:
        return False


def _connector_hosts(cfg: Any) -> Optional[List[str]]:
    """Hosts a connector talks to (None = cannot be determined: refuse)."""
    vb = _vault()
    out: List[str] = []
    kind = getattr(cfg, "kind", None)
    settings = getattr(cfg, "settings", {}) or {}
    if kind == "linux_firewall":
        h = str(settings.get("host") or "").strip().lower()
        return [h] if h else None
    for h in vb.KIND_HOSTS.get(kind, ()):
        if h == "":
            url = settings.get("base_url") or settings.get("url")
            h = vb.url_host(url)
            if not h:
                return None
        out.append(h)
    return out


def _target_issue(eng: PathLike, ss: Any, verb: str, params: Mapping[str, Any], cfg: Any) -> Optional[str]:
    """Scope rules for the target of one step (contract 7.1 step 3). None = allowed, else a detail key."""
    ad = ss.active_defence(eng)
    if not ad.get("valid"):
        return "swarm.live.refuse.scope_changed"
    out_of_scope = "swarm.refuse.out_of_scope"
    kind = getattr(cfg, "kind", None)
    settings = getattr(cfg, "settings", {}) or {}
    if kind in ("graph", "defender"):
        if str(settings.get("tenant_id") or "").lower() not in {str(t).lower() for t in ad.get("tenantIds") or []}:
            return out_of_scope
    if kind == "aws":
        acct = str(params.get("account_id") or "")
        if acct not in (ad.get("awsAccountIds") or []) or acct != str(settings.get("account_id") or ""):
            return out_of_scope
    user = params.get("user")
    if isinstance(user, str) and "@" in user and not ss.identity_allowed(eng, user):
        return out_of_scope
    sam = params.get("sam")
    if isinstance(sam, str):
        dom = str(settings.get("domain") or "")
        if not dom or not ss.identity_allowed(eng, f"{sam}@{dom}"):
            return out_of_scope
    vu = params.get("vpn_user")
    if isinstance(vu, str) and "@" in vu and not ss.identity_allowed(eng, vu):
        return out_of_scope
    from axoltek.alerting.executor import BLOCK_VERBS
    if verb in BLOCK_VERBS and not _block_ok(eng, str(params.get("ip") or "")):
        return out_of_scope
    if verb in ISOLATE_VERBS or verb == "network.release_host":
        hip = params.get("host_ip")
        if not isinstance(hip, str) or not _in_scope_host(eng, hip):
            return out_of_scope
    if verb in ("webhook.contain", "webhook.rollback"):
        tk_, tg = params.get("target_kind"), str(params.get("target") or "")
        if tk_ == "ip" and verb == "webhook.contain" and not _block_ok(eng, tg):
            return out_of_scope
        if tk_ == "user" and "@" in tg and not ss.identity_allowed(eng, tg):
            return out_of_scope
        if tk_ == "host" and not _in_scope_host(eng, tg):
            return out_of_scope
    return None


def _never_class(eng: PathLike, params: Mapping[str, Any], targets: Optional[Mapping[str, Any]] = None
                 ) -> Optional[str]:
    """Never-isolate class of an isolation target (domain controller, hypervisor, backup, OT), or None."""
    try:
        from axoltek.response.governance import never_touch_class
        from axoltek.swarm import hitl_queue
        hip = params.get("host_ip")
        asset: Dict[str, Any] = {}
        if isinstance(hip, str):
            asset.update(hitl_queue.inventory_host(eng, hip) or {})
            asset.setdefault("ip", hip)
        t = targets or {}
        if isinstance(t.get("host_name"), str):
            asset["name"] = t["host_name"]
        if isinstance(t.get("host_role"), str):
            asset["role"] = t["host_role"]
        if not asset:
            return None
        scope, sst = _scope_state(eng)
        if sst == "invalid":
            return "unknown"                 # a scope that breaks its schema: treat as never-isolate
        cls = never_touch_class(asset, scope)
        if cls:
            return str(cls)
        if isinstance(hip, str) and hitl_queue.asset_never_touch(eng, hip):
            return "never_touch"
        return None
    except Exception:
        return "unknown"                     # any doubt: treat as never-isolate (needs the override)


def _targets_of(steps: List[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    idents: List[str] = []
    addrs: List[str] = []
    for s in steps:
        for st in [s] + ([s["fallback"]] if isinstance(s.get("fallback"), dict) else []):
            p = st.get("params") or {}
            for k in _IDENTITY_PARAMS:
                v = p.get(k)
                if isinstance(v, str) and v not in idents:
                    idents.append(v)
            for k in _ADDRESS_PARAMS:
                v = p.get(k)
                if isinstance(v, str) and v not in addrs:
                    addrs.append(v)
            if p.get("target_kind") == "ip" and isinstance(p.get("target"), str) and p["target"] not in addrs:
                addrs.append(p["target"])
            if p.get("target_kind") == "user" and isinstance(p.get("target"), str) and p["target"] not in idents:
                idents.append(p["target"])
    return idents, addrs


def _step_obj(n: int, verb: str, cid: str, params: Dict[str, Any], review: Optional[int],
              fallback: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {"step": n, "verb": verb, "connector_id": cid, "params": params,
            "ttl_minutes": params.get("ttl_minutes"), "review_after_minutes": review, "fallback": fallback}


def _card(action_id: str, steps: int) -> Dict[str, Any]:
    from axoltek.swarm.explain import card_key, message
    suffix = action_id.lower().replace("-", "_")
    return {"what": message(card_key("what", action_id)), "why": message("swarm.card.why." + suffix, steps=steps),
            "if_no": message(card_key("if_no", action_id)), "undo": message(card_key("undo", action_id)),
            "who": message("swarm.card.who.two_people")}


def _queue(eng: PathLike, plan: Mapping[str, Any], *, run_id: str, action_id: str, evidence_ids: List[str],
           now: datetime) -> Dict[str, Any]:
    from axoltek.swarm import hitl_queue
    ttl_s = max(60, int(_settings(eng)["seal_ttl_minutes"]) * 60)
    return hitl_queue.propose(
        eng, run_id=str(run_id or "")[:64], source="swarm", action_id=action_id, asset=None,
        args={"plan_id": plan["plan_id"], "plan_sha256": plan["plan_sha256"]}, tier=3, risk="R3",
        approval_path="two_people", executable=True, not_executable_key=None,
        card=_card(action_id, len(plan["steps"])), evidence_ids=[e for e in evidence_ids if _EV.fullmatch(e)][:20],
        now=now, expires_s=ttl_s,
        detail={"kind": "live_plan", "plan_id": plan["plan_id"], "incident_id": plan["incident_id"],
                "playbook_id": plan["playbook_id"], "steps": [s["verb"] for s in plan["steps"]],
                "plan_sha256": plan["plan_sha256"], "needs_override": plan.get("needs_override"),
                "kind_of_plan": plan["kind"]})


def _write_plan(eng: PathLike, plan: Dict[str, Any]) -> None:
    plan["plan_sha256"] = plan_sha256(plan)
    p = plan_path(eng, plan["plan_id"])
    if p.exists():
        raise FileExistsError("plan exists")
    _write_json(p, plan)


def propose_plan(eng: PathLike, *, response_id: str, detection_class: str, targets: Mapping[str, Any],
                 source_event_ids: List[str], run_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Build one containment plan from :data:`PLAYBOOKS` and the structured ``targets`` (3.7); writes the plan
    file, appends ``plan_proposed`` and queues one ``LIVE-CONTAINMENT`` card (two people). Never raises."""
    n = _now(now).replace(microsecond=0)
    try:
        from axoltek.alerting.executor import BUNDLES, VERBS, ParamError, validate_params, validate_review
        if not isinstance(detection_class, str) or detection_class not in PLAYBOOKS:
            return {"ok": False, "error": "unknown_playbook"}
        ss = _seal_mod()
        if ss is None or not ss.active_defence(eng).get("valid"):
            return {"ok": False, "error": "scope_not_ready"}
        if _scope_invalid(eng):
            _audit(eng, "schema_violation", {"schema": "scope", "where": "live_plan_proposal"}, n)
            return {"ok": False, "error": "scope_not_ready"}
        t = _clean_targets(targets)
        verbs: List[str] = []
        playbook_id = "single_verb"
        for v in PLAYBOOKS[detection_class]:
            if v in BUNDLES:
                playbook_id = v
                verbs.extend(BUNDLES[v])
            elif v == EDGE_BLOCK:
                _cid, kind = _edge(eng)
                if kind is None:
                    return {"ok": False, "error": "connector_missing"}
                verbs.append(f"{kind}.block_ip")
            else:
                verbs.append(v)
        steps: List[Dict[str, Any]] = []
        needs_override: Optional[str] = None
        for verb in verbs:
            spec = VERBS[verb]
            params = _params_for(verb, t)
            if playbook_id == "identity_kill_chain" and verb in ("entra.remove_mfa_methods",
                                                                   "exchange.delete_inbox_rule"):
                need = ("method_ids", "added_since") if verb == "entra.remove_mfa_methods" else ("rule_ids",)
                if not all(k in t for k in need):
                    continue                 # that part of the chain has nothing to remove for this alert
            try:
                params = validate_params(verb, params)
                review = validate_review(t.get("review_after_minutes")) if spec.review else None
            except ParamError as exc:
                return {"ok": False, "error": "bad_target", "field": _field_of(exc)}
            if not ss.permission_allowed(eng, spec.permission):
                return {"ok": False, "error": "permission_missing"}
            cid = _connector_for(eng, verb)
            cfg = _vault().connector_config(eng, cid) if cid else None
            if cfg is None:
                return {"ok": False, "error": "connector_missing"}
            hosts = _connector_hosts(cfg)
            if hosts is None or not all(ss.host_allowed(eng, h) for h in hosts):
                return {"ok": False, "error": "connector_missing"}
            if _target_issue(eng, ss, verb, params, cfg) is not None:
                return {"ok": False, "error": "bad_target", "field": "target"}
            fallback = None
            if verb in ISOLATE_VERBS:
                cls = _never_class(eng, params, t)
                if cls:
                    needs_override = cls
            if verb == "defender.isolate_machine":
                fallback = _fallback_step(eng, ss, len(steps) + 1, params, t)
            steps.append(_step_obj(len(steps) + 1, verb, cid, params, review, fallback))
        if not steps:
            return {"ok": False, "error": "bad_target", "field": "user"}
        if len(steps) > MAX_STEPS:
            return {"ok": False, "error": "bad_target", "field": "steps"}
        inc = t.get("incident_id") if isinstance(t.get("incident_id"), str) and _INC.fullmatch(t["incident_id"]) \
            else _new_incident(n)
        idents, addrs = _targets_of(steps)
        plan: Dict[str, Any] = {
            "schema": PLAN_SCHEMA, "plan_id": "LP-" + secrets.token_hex(4), "kind": "containment",
            "created_at": _iso(n), "incident_id": inc,
            "response_id": response_id if isinstance(response_id, str) and _RSP.fullmatch(response_id) else None,
            "playbook_id": playbook_id, "detection_class": detection_class,
            "source_event_ids": [e for e in (source_event_ids or []) if isinstance(e, str) and _EV.fullmatch(e)][:20],
            "rollback_of": None, "on_failure": "hold", "needs_override": needs_override, "steps": steps,
            "target_identities": idents, "target_addresses": addrs}
        return _publish(eng, plan, run_id=run_id, action_id="LIVE-CONTAINMENT", now=n)
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------- plans from signed alerts ---
#: How far back the alert store is read for the second, independent detector.
ALERT_LOOKBACK = timedelta(hours=24)
#: The structured fields of a signed SIEM alert (alerting.intake.validate_siem) a plan may take a target from.
_ALERT_TARGET_MAP = (("ip", "host_ip"), ("hostname", "host_name"), ("role", "host_role"))
#: The field that names "the same thing" two detectors must agree on (first one present), when the detection class
#: has no entry in :data:`_CLASS_PRIMARY`.
_PRIMARY_FIELDS = ("user", "object_id", "grant_id", "access_key_id", "machine_id", "vpn_user", "user_name",
                   "host_ip", "ip", "target")
_IDENTITY_PRIMARY = ("user", "object_id", "user_name")
#: Per detection class: what the playbook acts on. An attack from outside is about the ATTACKER's address (``ip``,
#: from ``src_ip``), never the victim host the SIEM also names (``target.ip`` -> ``host_ip``).
_CLASS_PRIMARY: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    "risky_signin_inbox_rule": _IDENTITY_PRIMARY, "token_replay": _IDENTITY_PRIMARY,
    "device_code_phish": _IDENTITY_PRIMARY, "mfa_reset_new_device": _IDENTITY_PRIMARY,
    "oauth_consent_abuse": ("grant_id",) + _IDENTITY_PRIMARY, "sp_credential_added": ("object_id",),
    "cloud_key_anomaly": ("access_key_id", "user_name"), "edr_heartbeat_lost": ("machine_id", "host_ip"),
    "external_attack_source": ("ip",), "vpn_session_anomaly": ("vpn_user", "user"), "soar_contain": ("target", "ip"),
    "cloud_ransom_precursor": ("access_key_id", "user_name"), "edr_silent_host": ("host_ip",),
    "byovd_driver_load": ("host_ip",), "rmm_unsanctioned": ("host_ip",),
})
#: Plan states that still cover their target: new alerts about the same thing wait for that plan.
_OPEN_PLAN_STATES = ("proposed", "waiting_second", "approved", "running")


def _alert_events(eng: PathLike, now: datetime) -> List[Dict[str, Any]]:
    d = Path(eng) / "alerts"
    out: List[Dict[str, Any]] = []
    try:
        files = sorted(f for f in d.iterdir() if re.fullmatch(r"events-\d{8}\.jsonl", f.name)) if d.is_dir() else []
    except OSError:
        return out
    for f in files[-3:]:
        try:
            lines = f.read_text(encoding="utf-8").splitlines()[-5000:]
        except OSError:
            continue
        for ln in lines:
            try:
                ev = json.loads(ln)
            except ValueError:
                continue
            if not isinstance(ev, dict) or ev.get("event_class") != "siem_alert" or ev.get("decoy_id"):
                continue
            at = _parse(ev.get("received_at"))
            if at is None or at > now + timedelta(minutes=5) or now - at > ALERT_LOOKBACK:
                continue
            out.append(ev)
    return out


def _alert_targets(ev: Mapping[str, Any]) -> Dict[str, str]:
    """Targets from the structured fields of one signed alert only (never from free text)."""
    t: Dict[str, str] = {}
    cont = ev.get("containment") if isinstance(ev.get("containment"), Mapping) else {}
    params = cont.get("params") if isinstance(cont.get("params"), Mapping) else {}
    for k, v in list(params.items())[:8]:
        if k in TARGET_FIELDS and k != "incident_id" and isinstance(v, str) and v.strip() and len(v) <= 200:
            t[k] = v.strip()
    tgt = ev.get("target") if isinstance(ev.get("target"), Mapping) else {}
    for src, dst in _ALERT_TARGET_MAP:
        v = tgt.get(src)
        if isinstance(v, str) and v.strip() and len(v) <= 200 and dst not in t:
            t[dst] = v.strip()
    src_ip = ev.get("src_ip")
    if isinstance(src_ip, str) and src_ip.strip() and "ip" not in t:
        t["ip"] = src_ip.strip()
    return t


def propose_from_alerts(eng: PathLike, *, run_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Wave C plan path from the alert service (contract 3.7): a containment plan is proposed when TWO
    independent detectors (different detector products on the scope's detector list) sent signed alerts in the
    last 24 hours with the same known detection class (the alert ``kind`` is a :data:`PLAYBOOKS` key) about the
    same account / address / device (per class: :data:`_CLASS_PRIMARY`; an outside attack is grouped by the attacker's
    address). Verbs come from the fixed playbook and targets only from the alerts' structured fields. An alert
    already in a plan never starts another, but new alerts about the same thing can, once no plan about it is still
    open (and, for an address, no block on it is still active). The plan is one ``LIVE-CONTAINMENT`` card for two
    people; nothing runs from here. Never raises."""
    n = _now(now).replace(microsecond=0)
    out: Dict[str, Any] = {"ok": True, "proposed": [], "refused": []}
    try:
        ss = _seal_mod()
        if ss is None or not ss.active_defence(eng).get("present"):
            return out
        from axoltek.response import governance as gov
        scope, sst = _scope_state(eng)
        if sst == "invalid":
            return out                       # propose_plan would refuse every group anyway (scope_not_ready)
        groups: Dict[Tuple[str, str], List[Tuple[Dict[str, Any], Dict[str, str], str]]] = {}
        for ev in _alert_events(eng, n):
            src = str(ev.get("source") or "").strip().lower()
            if not src or gov.llm_model_tag(src) or gov.llm_origin(ev.get("origin")) \
                    or not gov.is_detector_source(src, scope):
                continue
            cls = str(ev.get("type") or "").strip().lower()
            if cls not in PLAYBOOKS or not isinstance(ev.get("id"), str) or not _EV.fullmatch(ev["id"]):
                continue
            t = _alert_targets(ev)
            primary = next((t[k].lower() for k in _CLASS_PRIMARY.get(cls, _PRIMARY_FIELDS) if k in t), None)
            if primary is None:
                continue
            groups.setdefault((cls, primary), []).append((ev, t, gov.detector_id(src)))
        used: set = set()
        open_ids: set = set()
        d = plans_dir(eng)
        if d.is_dir():
            for p in d.glob("LP-*.json"):
                plan = _load_plan(eng, p.stem)
                if plan is not None:
                    src = {str(e) for e in plan.get("source_event_ids") or []}
                    used.update(src)
                    if _plan_state(eng, plan["plan_id"], n)[0] in _OPEN_PLAN_STATES:
                        open_ids.update(src)
        blocked = _active_block_addresses(eng, n)
        for (cls, primary), all_items in sorted(groups.items()):
            if open_ids.intersection(ev["id"] for ev, _t, _d in all_items):
                continue            # a plan about this same thing still waits or runs: it is not proposed twice
            if cls == "external_attack_source" and primary in blocked:
                continue            # this address is blocked right now; a second block would fail its pre-check
            # Alerts already used by an earlier plan (refused, expired or finished) are not used again, but NEW
            # alerts about the same thing can start a new plan.
            items = [x for x in all_items if x[0]["id"] not in used]
            ids = [ev["id"] for ev, _t, _d in items]
            detectors = {det for _ev, _t, det in items}
            if len(detectors) < 2:
                continue
            merged: Dict[str, str] = {}
            conflict: set = set()
            for _ev, t, _d in items:
                for k, v in t.items():
                    if k in merged and merged[k].lower() != v.lower():
                        conflict.add(k)
                    merged.setdefault(k, v)
            for k in conflict:
                merged.pop(k, None)             # two detectors disagree on a detail: that detail is not used
            res = propose_plan(eng, response_id="", detection_class=cls, targets=merged,
                               source_event_ids=ids[:20], run_id=run_id, now=n)
            used.update(ids)
            if res.get("ok"):
                out["proposed"].append(res.get("plan_id"))
                _audit(eng, "live_plan_from_alerts", {"plan_id": res.get("plan_id"), "detection_class": cls,
                                                      "detectors": sorted(detectors), "events": ids[:20]}, n)
            else:
                out["refused"].append({"detection_class": cls, "error": res.get("error")})
        return out
    except Exception:
        return {"ok": False, "error": "io_error", "proposed": [], "refused": []}


def _active_block_addresses(eng: PathLike, now: datetime) -> set:
    """Addresses (lower case) with an active block that has not reached its end time."""
    out: set = set()
    try:
        if not blocks_path(eng).is_file():
            return out
        doc = _load_blocks(eng)
        for b in doc.get("blocks") or []:
            exp = _parse(b.get("expires_at"))
            if b.get("state") in ("active", "expiry_needs_people", "removal_failed") and isinstance(b.get("ip"), str) \
                    and (exp is None or now < exp):
                out.add(b["ip"].lower())
    except Exception:
        pass
    return out


def _fallback_step(eng: PathLike, ss: Any, n: int, params: Mapping[str, Any], t: Mapping[str, Any]
                   ) -> Optional[Dict[str, Any]]:
    """The pre-approved network fallback for a silent endpoint agent (edge isolation of the same device)."""
    try:
        from axoltek.alerting.executor import validate_params
        cid, _kind = _edge(eng)
        if cid is None or not isinstance(params.get("host_ip"), str):
            return None
        if not ss.permission_allowed(eng, "endpoint.isolate"):
            return None
        fp = validate_params("network.isolate_host", {"host_ip": params["host_ip"],
                                                      "ttl_minutes": t.get("ttl_minutes", DEFAULT_TTL_MIN),
                                                      "block_id": _new_block_id()})
        return _step_obj(n, "network.isolate_host", cid, fp, None, None)
    except Exception:
        return None


def _publish(eng: PathLike, plan: Dict[str, Any], *, run_id: str, action_id: str, now: datetime) -> Dict[str, Any]:
    _write_plan(eng, plan)
    try:
        _append(eng, _rec("plan_proposed", at=now, plan_id=plan["plan_id"], plan_sha256=plan["plan_sha256"],
                          detail_key="swarm.live.plan_proposed" if plan["kind"] == "containment"
                          else "swarm.live.rollback_proposed", status="ok", ok=True))
    except Exception:
        return {"ok": False, "error": "io_error", "plan_id": plan["plan_id"]}
    q = _queue(eng, plan, run_id=run_id, action_id=action_id, evidence_ids=list(plan.get("source_event_ids") or []),
               now=now)
    _audit(eng, "live_plan_proposed", {"plan_id": plan["plan_id"], "incident_id": plan["incident_id"],
                                       "kind": plan["kind"], "steps": len(plan["steps"]),
                                       "card_id": q.get("card_id") if q.get("ok") else None}, now)
    if not q.get("ok"):
        # No card reached anyone: the plan file is withdrawn so it never shows as "waiting for approvals" with no
        # way to approve it. Its alerts stay unused, so the next sweep proposes again once the queue has room.
        try:
            plan_path(eng, plan["plan_id"]).unlink()
        except OSError:
            pass
        _audit(eng, "live_plan_not_queued", {"plan_id": plan["plan_id"], "reason": str(q.get("error") or "io_error")},
               now)
        return {"ok": False, "error": "queue_full" if q.get("error") == "queue_full" else "io_error",
                "plan_id": plan["plan_id"]}
    return {"ok": True, "plan_id": plan["plan_id"], "card_id": q.get("card_id"), "item_id": q.get("item_id"),
            "incident_id": plan["incident_id"]}


# ------------------------------------------------------------------------------------- plan readers ---
def _queue_item_for(eng: PathLike, plan_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], Any]:
    """``(item, status_line, snapshot)`` of the newest queue item of a plan."""
    try:
        from axoltek.swarm import hitl_queue
        snap = hitl_queue.snapshot(eng)
        for iid in reversed(snap.get("order") or []):
            it = snap["items"].get(iid) or {}
            args = it.get("args") if isinstance(it.get("args"), dict) else {}
            if args.get("plan_id") == plan_id:
                return it, snap["status"].get(iid), snap
        return None, None, snap
    except Exception:
        return None, None, None


def _plan_state(eng: PathLike, plan_id: str, now: datetime) -> Tuple[str, Optional[str]]:
    it, st, snap = _queue_item_for(eng, plan_id)
    if it is None:
        return "proposed", None
    card = it.get("card_id")
    if st is not None:
        s = st.get("status")
        return ({"DONE": "done", "FAILED": "done", "CLAIMED": "running", "EXPIRED": "expired"}
                .get(s, "refused"), card)
    exp = _parse(it.get("expires_at"))
    if exp is not None and now >= exp:
        return "expired", card
    try:
        last = snap["state"].latest_ticket(it["id"])
        if last is not None and last.get("decision") == "APPROVE" and last.get("kind") != "first_approval":
            return "approved", card
        if last is not None and last.get("decision") in ("REJECT", "SKIP"):
            return "refused", card
        if last is not None and last.get("kind") == "first_approval":
            # the first person approved with a device code; the plan waits for the second person's phone.
            # Without a recorded device approval the first person approves again (state stays "proposed").
            from axoltek.swarm import cosign
            if cosign.first_recorded(eng, str(it["id"]), last.get("ticket_id")):
                return "waiting_second", card
    except Exception:
        pass
    return "proposed", card


#: Verbs whose preview can show "who uses it" from a read-only look-up (live mode only, person-opened plan).
WHO_USES_VERBS = ("aws.deactivate_access_key",)


def _who_uses_it(eng: PathLike, verb: str, params: Mapping[str, Any], cfg: Any, transport: Any,
                 now: datetime) -> Optional[Dict[str, str]]:
    """Read-only "which service and region last used this key" for the plan preview. Only in live mode (dry-run
    mode makes no connector call at all), only to hosts the signed scope allows. None on any doubt."""
    try:
        ss = _seal_mod()
        if verb not in WHO_USES_VERBS or cfg is None or ss is None or ss.current_mode(eng) != "live" \
                or not ss.active_defence(eng).get("valid"):
            return None
        hosts = _connector_hosts(cfg)
        if hosts is None or not all(ss.host_allowed(eng, h) for h in hosts):
            return None
        from axoltek.alerting.executor import ConnectorExecutor
        ex = ConnectorExecutor(eng, live=True, transport=_resolve_transport(eng, transport, cfg),
                               runner=_NoCall(), now=now, run_id="LR-" + secrets.token_hex(4))
        r = ex.precheck(verb, dict(params), cfg)
        who = (getattr(r, "observed", None) or {}).get("who_uses_it")
        if isinstance(who, dict):
            return {k: str(who.get(k) or "")[:64] for k in ("service", "region", "last_used")}
    except Exception:
        pass
    return None


def get_plan(eng: PathLike, plan_id: str, now: Optional[datetime] = None, *, lookup: bool = False,
             transport: Any = None) -> Dict[str, Any]:
    """``{"ok", "plan", "state", "preview", "needs_override", "card_id"}`` (3.7). With ``lookup=True`` (a person
    opened the plan in the app) and live mode on, steps in :data:`WHO_USES_VERBS` get a read-only "who uses it"
    look-up for a plan that still waits for approval. Never raises."""
    try:
        from axoltek.alerting.executor import VERBS, verb_key
        plan = _load_plan(eng, plan_id)
        if plan is None:
            return {"ok": False, "error": "not_found"}
        state, card = _plan_state(eng, plan_id, _now(now))
        vb = _vault()
        preview = []
        for s in plan["steps"]:
            spec = VERBS.get(s.get("verb"))
            if spec is None:
                return {"ok": False, "error": "not_found"}
            cfg = vb.connector_config(eng, s.get("connector_id"))
            p = s.get("params") or {}
            preview.append({"step": s.get("step"), "verb": s.get("verb"), "label_key": spec.label_key,
                            "impact_key": verb_key(spec.verb_id, "impact"), "undo_key": verb_key(spec.verb_id, "undo"),
                            "reversible": spec.reversible, "rollback_verb": spec.rollback_verb,
                            "ttl_minutes": s.get("ttl_minutes"), "review_after_minutes": s.get("review_after_minutes"),
                            "connector_label": cfg.label if cfg is not None else None,
                            "targets": {k: v for k, v in p.items() if k not in ("block_id", "snapshot_ref")},
                            "who_uses_it": _who_uses_it(eng, str(s.get("verb")), p, cfg, transport, _now(now))
                            if lookup and state in ("proposed", "waiting_second", "approved") else None,
                            "fallback_verb": (s.get("fallback") or {}).get("verb") if s.get("fallback") else None})
        return {"ok": True, "plan": plan, "state": state, "preview": preview,
                "needs_override": plan.get("needs_override"), "card_id": card}
    except Exception:
        return {"ok": False, "error": "io_error"}


def list_plans(eng: PathLike, *, limit: int = 50, now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        n = _now(now)
        out = []
        d = plans_dir(eng)
        if d.is_dir():
            for p in d.glob("LP-*.json"):
                plan = _load_plan(eng, p.stem)
                if plan is None:
                    continue
                state, card = _plan_state(eng, plan["plan_id"], n)
                out.append({"plan_id": plan["plan_id"], "kind": plan["kind"], "created_at": plan["created_at"],
                            "incident_id": plan["incident_id"], "playbook_id": plan["playbook_id"],
                            "detection_class": plan.get("detection_class") if plan.get("detection_class") in PLAYBOOKS else None,
                            "steps": len(plan["steps"]), "verbs": [s.get("verb") for s in plan["steps"]],
                            "state": state, "card_id": card, "needs_override": plan.get("needs_override")})
        out.sort(key=lambda x: (str(x["created_at"]), x["plan_id"]), reverse=True)
        lim = limit if isinstance(limit, int) and not isinstance(limit, bool) and 0 < limit <= 500 else 50
        return {"ok": True, "plans": out[:lim]}
    except Exception:
        return {"ok": False, "error": "io_error", "plans": []}


# ------------------------------------------------------------------------------------------ the run ---
class _NoCall:
    """Stands in for the transport / runner in a dry run: any use is a bug and fails closed."""

    cache_key = "dry-run"

    def request(self, *a: Any, **k: Any) -> Any:
        raise RuntimeError("dry run: no connector call")

    def __call__(self, *a: Any, **k: Any) -> Any:
        raise RuntimeError("dry run: no command")

    def tool_path(self, tool: str) -> Optional[str]:
        return None


def _resolve_transport(eng: PathLike, given: Any, cfg: Any = None) -> Any:
    """The transport for one connector. The real pinned HTTPS transport trusts the connector's own private CA
    certificate (``ca_pem`` setting, e.g. an OPNsense or VPN appliance with an internal certificate) on top of
    the system store; connectors without one use the system store only."""
    if given is not None:
        return given
    if TRANSPORT_FACTORY is not None:
        return TRANSPORT_FACTORY(eng)
    from axoltek.alerting.connectors.base import real_transport
    return real_transport(eng, ca_pem=_ca_pem_of(cfg))


def _ca_pem_of(cfg: Any) -> Optional[str]:
    try:
        v = (getattr(cfg, "settings", None) or {}).get("ca_pem")
        return v if isinstance(v, str) and v.strip() else None
    except Exception:
        return None


class _Transports:
    """One transport per distinct ``ca_pem`` within a run (a connector with its own CA never shares a TLS
    context with one that has none)."""

    def __init__(self, eng: PathLike, given: Any):
        self.eng = eng
        self.given = given
        self._cache: Dict[str, Any] = {}

    def for_config(self, cfg: Any) -> Any:
        if self.given is not None or TRANSPORT_FACTORY is not None:
            key = "-"
        else:
            key = hashlib.sha256((_ca_pem_of(cfg) or "").encode("utf-8")).hexdigest()
        if key not in self._cache:
            self._cache[key] = _resolve_transport(self.eng, self.given, cfg)
        return self._cache[key]

    def bind(self, ex: Any, cfg: Any) -> None:
        """Point the executor at this connector's transport (live runs only)."""
        if getattr(ex, "live", False):
            ex.transport = self.for_config(cfg)


def _resolve_runner(given: Any) -> Any:
    if given is not None:
        return given
    if RUNNER_FACTORY is not None:
        return RUNNER_FACTORY()
    from axoltek.alerting.connectors.base import real_runner
    return real_runner()


def _approvers_list(approvals: Any) -> List[Dict[str, str]]:
    out = []
    for a in getattr(approvals, "approvers", ()) or ():
        try:
            name, aid, dev = a[0], a[1], a[2]
        except Exception:
            continue
        out.append({"name": str(name)[:80], "approver_id": str(aid)[:40], "device_id": str(dev)[:20]})
    return out


def _approvals_issue(approvals: Any) -> Optional[str]:
    """Defence in depth on lane SEAL's ApprovalCheck: ok, two distinct people on two distinct devices."""
    if approvals is None or getattr(approvals, "ok", False) is not True:
        rk = getattr(approvals, "reason_key", None)
        return rk if isinstance(rk, str) and rk.startswith("swarm.live.refuse.") else \
            "swarm.live.refuse.approvals_invalid"
    aps = _approvers_list(approvals)
    if len(aps) != 2:
        return "swarm.live.refuse.approvals_invalid"
    try:
        from axoltek.trust import tickets as tk
        if not all(tk.is_real_name(a["name"]) for a in aps):
            return "swarm.live.refuse.approvals_invalid"
        if tk.name_key(aps[0]["name"]) == tk.name_key(aps[1]["name"]) or aps[0]["approver_id"] == aps[1]["approver_id"]:
            return "swarm.live.refuse.same_person"
    except Exception:
        return "swarm.live.refuse.approvals_invalid"
    if aps[0]["device_id"] == aps[1]["device_id"]:
        return "swarm.live.refuse.same_device"
    return None


def _stopped(eng: PathLike, stop_check: Optional[Callable[[], bool]]) -> bool:
    try:
        if callable(stop_check) and stop_check():
            return True
    except Exception:
        return True
    try:
        from axoltek.swarm import control
        if control.stop_requested(eng):
            return True
        return bool(control.is_paused(eng))
    except Exception:
        return True


class _Run:
    """One run's bookkeeping (lines of the chain, completed steps, blocks and watches to write at the end)."""

    def __init__(self, eng: PathLike, plan: Optional[Mapping[str, Any]], plan_id: Any, run_id: str, seal_id: Any,
                 ticket_id: Any, live: bool, approvers: List[Dict[str, str]], started: datetime,
                 clock: Callable[[], datetime]):
        self.eng = eng
        self.plan = plan
        self.plan_id = plan_id if isinstance(plan_id, str) and _PLAN_ID.fullmatch(plan_id) else None
        self.plan_sha = (plan or {}).get("plan_sha256")
        self.run_id = run_id
        self.seal_id = seal_id if isinstance(seal_id, str) else None
        self.ticket_id = str(ticket_id)[:80] if ticket_id else None
        self.mode = "live" if live else "dry_run"
        self.approvers = approvers
        self.started = started
        self.clock = clock
        self.completed: List[int] = []
        self.blocks: List[Dict[str, Any]] = []
        self.watches: List[Dict[str, Any]] = []
        self.reviews: List[Dict[str, Any]] = []
        self.removed_blocks: List[str] = []
        self.chain_error = False

    def line(self, kind: str, **fields: Any) -> Optional[Dict[str, Any]]:
        try:
            return _append(self.eng, _rec(kind, at=self.clock(), run_id=self.run_id, plan_id=self.plan_id,
                                          plan_sha256=self.plan_sha, seal_id=self.seal_id, mode=self.mode,
                                          ticket_id=self.ticket_id, approvers=self.approvers, **fields))
        except Exception:
            self.chain_error = True
            return None

    def step_line(self, step: Mapping[str, Any], phase: Optional[str], res: Any = None, *, status: Optional[str] = None,
                  detail: Optional[str] = None, snapshot_ref: Optional[str] = None,
                  verb: Optional[str] = None, connector_id: Optional[str] = None) -> None:
        st = status or (getattr(res, "status", None) if res is not None else "skipped")
        ok = bool(getattr(res, "ok", False)) if res is not None and status is None else (st in ("ok", "dry_run"))
        self.line("step", step=step.get("step"), verb=verb or step.get("verb"),
                  connector_id=connector_id or step.get("connector_id"), phase=phase, ok=ok, status=st,
                  detail_key=detail or (getattr(res, "detail_key", None) if res is not None else None),
                  evidence=dict(getattr(res, "evidence", {}) or {}) if res is not None else None,
                  snapshot_ref=snapshot_ref)


def _halt_reason(key: str) -> bool:
    return key in ("swarm.live.refuse.stopped", "swarm.live.refuse.live_off", "swarm.live.refuse.scope_changed",
                   "swarm.live.refuse.seal_missing", "swarm.live.refuse.seal_expired", "swarm.live.refuse.seal_invalid",
                   "swarm.live.refuse.seal_revoked")


def _step_issue(eng: PathLike, ss: Any, run: _Run, step: Mapping[str, Any], *, live: bool, approvals: Any,
                stop_check: Optional[Callable[[], bool]], plan: Mapping[str, Any]) -> Tuple[Optional[str], Any, Any]:
    """Checks before one step (7.1 step 3). ``(detail_key or None, validated params, connector config)``."""
    from axoltek.alerting.executor import VERBS, ParamError, validate_params
    n = run.clock()
    chk = ss.check(eng, run.seal_id, require_live=live, now=n)
    if not chk.ok:
        key = _msg_key(chk.reason_key, "swarm.live.refuse.seal_invalid")
        if key == "swarm.live.refuse.seal_revoked":
            # A seal closed because the scope changed or live mode was switched off says so (G4 / G7).
            try:
                why = (ss.load_seal(eng, run.seal_id) or {}).get("revoked_reason")
            except Exception:
                why = None
            key = {"scope_changed": "swarm.live.refuse.scope_changed",
                   "mode_dry_run": "swarm.live.refuse.live_off"}.get(str(why), key)
        return key, None, None
    if (chk.seal or {}).get("incident_id") != plan.get("incident_id"):
        return "swarm.live.refuse.seal_invalid", None, None
    if _stopped(eng, stop_check):
        return "swarm.live.refuse.stopped", None, None
    if live and ss.current_mode(eng) != "live":
        return "swarm.live.refuse.live_off", None, None
    verb = step.get("verb")
    spec = VERBS.get(verb) if isinstance(verb, str) else None
    if spec is None:
        return "swarm.live.refuse.unknown_verb", None, None
    if not ss.permission_allowed(eng, spec.permission):
        return "swarm.live.refuse.permission_missing", None, None
    try:
        params = validate_params(verb, step.get("params") or {})
    except ParamError as exc:
        return f"swarm.live.refuse.{exc.code}", None, None
    cid = step.get("connector_id")
    cfg = _vault().connector_config(eng, cid) if isinstance(cid, str) and _CN.fullmatch(cid) else None
    if cfg is None or not (cfg.kind == spec.connector_kind or (spec.connector_kind == "edge"
                                                               and cfg.kind in ("opnsense", "linux_firewall"))):
        return "swarm.live.refuse.connector_missing", None, None
    hosts = _connector_hosts(cfg)
    if hosts is None:
        return "swarm.live.refuse.connector_missing", None, None
    if not all(ss.host_allowed(eng, h) for h in hosts):
        return "swarm.live.refuse.host_not_allowed", None, None
    issue = _target_issue(eng, ss, verb, params, cfg)
    if issue is not None:
        return issue, None, None
    if verb in ISOLATE_VERBS:
        cls = _never_class(eng, params)
        if (cls or plan.get("needs_override")) and getattr(approvals, "override_confirmed", False) is not True:
            return "swarm.live.refuse.never_isolate", None, None
    return None, params, cfg


def _run_step(eng: PathLike, ss: Any, run: _Run, ex: Any, step: Mapping[str, Any], params: Dict[str, Any], cfg: Any,
              *, live: bool, rollback_plan: bool, watch_minutes: int, transports: Optional[_Transports] = None,
              stop_check: Optional[Callable[[], bool]] = None) -> Tuple[str, Optional[str]]:
    """Phases of one step. ``(result, detail)``: result ``ok`` | ``precheck_failed`` | ``refused`` |
    ``undone`` (failed, own undo ran) | ``undo_failed`` | ``failed_no_undo`` | ``verify_undone`` | ``edr_silent`` |
    ``verify_held`` (not confirmed in time, nothing undone on its own: people decide)."""
    from axoltek.alerting.executor import VERBS
    spec = VERBS[step["verb"]]
    verb = spec.verb_id
    if transports is not None:
        transports.bind(ex, cfg)
    since = run.clock()
    ex.set_now(run.clock())
    pre = ex.precheck(verb, params, cfg)
    run.step_line(step, "precheck", pre, detail=None if pre.ok and pre.status != "dry_run"
                  else (pre.detail_key if not pre.ok else None))
    if not pre.ok:
        if pre.detail_key == "swarm.live.edr_silent_fallback":
            return "edr_silent", pre.detail_key
        return ("refused" if pre.status == "refused" else "precheck_failed"), pre.detail_key
    snap_ref: Optional[str] = None
    if spec.needs_snapshot:
        sres, snap_ref = ex.snapshot(verb, params, cfg)
        run.step_line(step, "snapshot", sres, snapshot_ref=snap_ref)
        if not sres.ok:
            return ("refused" if sres.status == "refused" else "precheck_failed"), sres.detail_key
    if _stopped(eng, None):
        return "refused", "swarm.live.refuse.stopped"
    ex.set_now(run.clock())
    exe = ex.execute(verb, params, cfg)
    run.step_line(step, "execute", exe, detail=None if exe.status == "dry_run" else
                  ("swarm.live.step.executed" if exe.ok else exe.detail_key))
    if not exe.ok:
        return _undo(run, ex, step, params, cfg, snap_ref, verify_failed=False, rollback_plan=rollback_plan,
                     refused=exe.status == "refused")
    ver = _verify_with_wait(eng, run, ex, verb, params, cfg, since=since, live=live, stop_check=stop_check)
    run.step_line(step, "verify", ver, detail=None if ver.status == "dry_run" else
                  ("swarm.live.step.verified" if ver.ok else "swarm.live.step.verify_failed"))
    if not ver.ok:
        if verb in NO_AUTO_UNDO_ON_VERIFY and not rollback_plan:
            # The change may still complete on the device: never released on its own. The run stops as
            # verify_failed and the plan is reopened with the pre-approved fallback for people to decide.
            return "verify_held", "swarm.live.step.verify_failed"
        return _undo(run, ex, step, params, cfg, snap_ref, verify_failed=True, rollback_plan=rollback_plan,
                     refused=False)
    if live:
        _collect(run, step, params, spec, ver, snap_ref, watch_minutes, pre_observed=dict(pre.observed or {}))
        ref = params.get("snapshot_ref")
        if rollback_plan and isinstance(ref, str) and _SNAP.fullmatch(ref):
            # the saved settings were put back and read back as restored: the sealed copy is deleted (it would
            # otherwise stay in the vault for ever); a second undo of the same step is refused for lack of it
            try:
                _vault().drop_blob(eng, ref)
            except Exception:
                pass
    return "ok", None


def _pending(res: Any) -> bool:
    """True when the service said the change is still in progress (e.g. a Defender machine action ``Pending`` /
    ``InProgress``, or ``Succeeded`` without the device's heartbeat after it yet)."""
    try:
        return (not res.ok) and bool((getattr(res, "observed", None) or {}).get("pending") is True)
    except Exception:
        return False


def _verify_with_wait(eng: PathLike, run: _Run, ex: Any, verb: str, params: Dict[str, Any], cfg: Any, *,
                      since: datetime, live: bool, stop_check: Optional[Callable[[], bool]]) -> Any:
    """Read back the change; while the service reports it as still in progress, check again every few seconds
    up to the kind's limit (:data:`VERIFY_WAIT`). STOP / Pause ends the waiting (the last answer is used). A
    bounded number of read-only checks; nothing is changed while waiting."""
    ex.set_now(run.clock())
    ver = ex.verify(verb, params, cfg, since=since)
    if not live or not _pending(ver):
        return ver
    total, gap = VERIFY_WAIT.get(str(getattr(cfg, "kind", "")), VERIFY_WAIT_DEFAULT)
    tries = max(0, int(total) // max(1, int(gap)))
    for _ in range(tries):
        if _stopped(eng, stop_check):
            break
        try:
            SLEEP(float(gap))
        except Exception:
            break
        ex.set_now(run.clock())
        ver = ex.verify(verb, params, cfg, since=since)
        if not _pending(ver):
            break
    return ver


def _undo(run: _Run, ex: Any, step: Mapping[str, Any], params: Dict[str, Any], cfg: Any, snap_ref: Optional[str],
          *, verify_failed: bool, rollback_plan: bool, refused: bool) -> Tuple[str, Optional[str]]:
    """The step's own compensating undo, once (a refused request changed nothing: no undo)."""
    from axoltek.alerting.executor import VERBS
    spec = VERBS[step["verb"]]
    if refused:
        return "refused", None
    if rollback_plan:
        # an undo step of a rollback plan is retried once, never more
        ex.set_now(run.clock())
        again = ex.execute(spec.verb_id, params, cfg)
        ok = again.ok
        if ok:
            ver = ex.verify(spec.verb_id, params, cfg, since=run.clock())
            ok = ver.ok
            run.step_line(step, "rollback", ver, status="ok" if ok else "failed",
                          detail="swarm.live.step.rolled_back" if ok else "swarm.live.step.rollback_failed")
        else:
            run.step_line(step, "rollback", again, status="failed", detail="swarm.live.step.rollback_failed")
        return ("ok", None) if ok else ("undo_failed", "swarm.live.step.rollback_failed")
    if not spec.rollback_verb or spec.reversible not in ("yes", "partial"):
        return "failed_no_undo", "swarm.live.step.failed"
    if spec.needs_snapshot and not snap_ref:
        return "undo_failed", "swarm.live.step.rollback_failed"
    ex.set_now(run.clock())
    rb = ex.rollback(spec.verb_id, params, cfg, snapshot_ref=snap_ref)
    run.step_line(step, "rollback", rb, verb=spec.rollback_verb)
    if not rb.ok:
        return "undo_failed", "swarm.live.step.rollback_failed"
    return ("verify_undone" if verify_failed else "undone"), "swarm.live.step.rolled_back"


def _collect(run: _Run, step: Mapping[str, Any], params: Mapping[str, Any], spec: Any, ver: Any,
             snap_ref: Optional[str], watch_minutes: int, pre_observed: Optional[Mapping[str, Any]] = None) -> None:
    from axoltek.alerting.executor import BLOCK_VERBS
    n = run.clock()
    run.completed.append(int(step["step"]))
    if spec.verb_id in BLOCK_VERBS or spec.verb_id == "network.isolate_host":
        ttl = int(params.get("ttl_minutes") or DEFAULT_TTL_MIN)
        run.blocks.append({"block_id": params.get("block_id"), "run_id": run.run_id, "step": step["step"],
                           "verb": spec.verb_id, "connector_id": step.get("connector_id"),
                           "ip": params.get("ip") or params.get("host_ip"), "params": dict(params),
                           "created_at": _iso(n), "expires_at": _iso(n + timedelta(minutes=ttl)), "state": "active"})
    if spec.verb_id in ("windows_firewall.unblock_ip", "linux_firewall.unblock_ip", "opnsense.unblock_ip",
                        "network.release_host"):
        if isinstance(params.get("block_id"), str):
            run.removed_blocks.append(params["block_id"])
    rv = step.get("review_after_minutes")
    if spec.review and isinstance(rv, int) and not isinstance(rv, bool):
        target = _target_text(params)
        run.reviews.append({"run_id": run.run_id, "step": step["step"], "verb": spec.verb_id, "target": target,
                            "due_at": _iso(n + timedelta(minutes=rv)), "done": False})
    obs = dict(getattr(ver, "observed", {}) or {})
    until = n + timedelta(minutes=watch_minutes)
    own_block = next((b for b in run.blocks if b.get("step") == step["step"] and b.get("run_id") == run.run_id),
                     None)
    if own_block is not None:
        # a watch never outlives the block it watches: a block that ended on time is not a counter-move
        exp = _parse(own_block.get("expires_at"))
        if exp is not None and exp < until:
            until = exp
    for kind in spec.watch:
        baseline = {k: obs.get(k) for k in ("count", "ids_sha256", "client_id", "status") if k in obs}
        cid = (pre_observed or {}).get("clientId")
        if isinstance(cid, str):
            baseline["client_id"] = cid
        run.watches.append({"watch_id": "W-" + secrets.token_hex(4), "run_id": run.run_id, "kind": kind,
                            "step": step["step"], "block_id": (own_block or {}).get("block_id"),
                            "target": _target_text(params), "verb": spec.verb_id, "params": dict(params),
                            "connector_id": step.get("connector_id"), "baseline": baseline,
                            "baseline_sha256": hashlib.sha256(json.dumps(baseline, sort_keys=True).encode()).hexdigest(),
                            "until": _iso(until), "last_checked_at": None,
                            "state": "watching"})


def _target_text(params: Mapping[str, Any]) -> str:
    for k in ("user", "sam", "user_name", "vpn_user", "object_id", "grant_id", "machine_id", "ip", "host_ip",
              "target", "access_key_id"):
        v = params.get(k)
        if isinstance(v, str):
            return v[:200]
    return ""


def _outcome_for(result: str, done_before: bool) -> str:
    if result == "undo_failed":
        return "manual_intervention"
    if result in ("precheck_failed", "edr_silent"):
        return "held_partial" if done_before else "precheck_failed"
    if result == "refused":
        return "held_partial" if done_before else "refused"
    if result in ("verify_undone", "verify_held"):
        return "held_partial" if done_before else "verify_failed"
    if result == "undone":
        return "held_partial" if done_before else "auto_rolled_back_step"
    if result == "failed_no_undo":
        return "held_partial" if done_before else "manual_intervention"
    return "refused"


def run_plan(eng: PathLike, plan_id: str, *, seal_id: str, approvals: Any, item: Mapping[str, Any], ticket_id: str,
             live: bool, transport: Any = None, runner: Any = None, stop_check: Optional[Callable[[], bool]] = None,
             now: Optional[datetime] = None) -> Dict[str, Any]:
    """Run (or, with ``live=False``, dry-run) one approved plan in the order of contract 7.1. Never raises.
    Returns the ``run_finished`` record (2.10) plus ``chain_error`` when a line could not be written."""
    base_now = _now(now)
    t0 = datetime.now(timezone.utc)

    def clock() -> datetime:
        # an injected ``now`` moves forward with real time, so phase times are ordered
        return (base_now + (datetime.now(timezone.utc) - t0)).replace(microsecond=0)

    live = live is True
    run_id = "LR-" + secrets.token_hex(4)
    plan = _load_plan(eng, plan_id)
    run = _Run(eng, plan, plan_id, run_id, seal_id, ticket_id, live, _approvers_list(approvals), clock(), clock)
    settings = _settings(eng)

    def finish(outcome: str, detail: Optional[str] = None, watch_until: Optional[str] = None) -> Dict[str, Any]:
        rec = run.line("run_finished", outcome=outcome, status="ok" if outcome in ("verified_success",
                                                                                   "dry_run_recorded") else "failed",
                       ok=outcome in ("verified_success", "dry_run_recorded"),
                       detail_key=detail or f"swarm.live.outcome.{outcome}", watch_until=watch_until,
                       started_at=_iso(run.started), ended_at=_iso(clock()))
        out = dict(rec) if rec is not None else dict(_rec("run_finished", at=clock(), run_id=run_id,
                                                          plan_id=run.plan_id, outcome=outcome,
                                                          detail_key=detail or f"swarm.live.outcome.{outcome}"))
        out["chain_error"] = run.chain_error
        try:
            from axoltek.swarm import head_anchor
            head_anchor.record(eng, RUNS_NAME)
        except Exception:
            pass
        _audit(eng, "live_run_finished", {"run_id": run_id, "plan_id": run.plan_id, "mode": run.mode,
                                          "outcome": outcome, "steps_done": len(run.completed)}, clock(),
               anchor=True)
        if live and outcome in ("verify_failed", "held_partial", "manual_intervention", "auto_rolled_back_step"):
            _notify(eng, "verify_failed", run_id)
        return out

    try:
        # 1. the plan, unchanged since it was approved, and the card it was approved on
        args = item.get("args") if isinstance(item, Mapping) and isinstance(item.get("args"), Mapping) else {}
        if plan is None or args.get("plan_id") != plan_id or args.get("plan_sha256") != plan.get("plan_sha256"):
            return finish("refused", "swarm.live.refuse.plan_changed")
        # 2. seal, approvals, STOP
        ss = _seal_mod()
        if ss is None:
            return finish("refused", "swarm.live.refuse.seal_missing")
        chk = ss.check(eng, seal_id, require_live=live, now=clock())
        if not chk.ok:
            return finish("refused", _msg_key(chk.reason_key, "swarm.live.refuse.seal_invalid"))
        if (chk.seal or {}).get("incident_id") != plan.get("incident_id"):
            return finish("refused", "swarm.live.refuse.seal_invalid")
        issue = _approvals_issue(approvals)
        if issue is not None:
            return finish("refused", _msg_key(issue, "swarm.live.refuse.approvals_invalid"))
        if _stopped(eng, stop_check):
            return finish("stopped", "swarm.live.refuse.stopped")
        if run.line("run_started", detail_key="swarm.live.run_started", status="ok", ok=True,
                    started_at=_iso(run.started)) is None:
            return finish("refused", "swarm.live.refuse.plan_changed")
        _audit(eng, "live_run_started", {"run_id": run_id, "plan_id": plan_id, "mode": run.mode,
                                         "approvers": [a["name"] for a in run.approvers]}, clock())
        try:
            ss.touch(eng, seal_id, now=clock())
        except Exception:
            pass
        from axoltek.alerting.executor import ConnectorExecutor, clear_token_cache
        trs = _Transports(eng, transport) if live else None
        if live:
            # the transport is chosen per step's connector (its own CA certificate, if any): see _Transports
            tr, rn = _NoCall(), _resolve_runner(runner)
        else:
            tr, rn = _NoCall(), _NoCall()
        ex = ConnectorExecutor(eng, live=live, transport=tr, runner=rn, now=clock(), run_id=run_id,
                               edr_silent_minutes=settings["edr_silent_minutes"])
        rollback_plan = plan.get("kind") == "rollback"
        steps = list(plan["steps"])
        outcome: Optional[str] = None
        detail: Optional[str] = None
        for i, step in enumerate(steps):
            issue, params, cfg = _step_issue(eng, ss, run, step, live=live, approvals=approvals,
                                             stop_check=stop_check, plan=plan)
            if issue is not None:
                if _halt_reason(issue):
                    # STOP / Pause, live mode off, seal or scope changed: nothing of this step was attempted.
                    run.step_line(step, None, status="skipped", detail=issue)
                    outcome = "stopped"
                else:
                    run.step_line(step, None, status="refused", detail=issue)
                    outcome = "held_partial" if run.completed else "refused"
                detail = issue
                _skip_rest(run, steps[i + 1:])
                break
            result, rdetail = _run_step(eng, ss, run, ex, step, params, cfg, live=live, rollback_plan=rollback_plan,
                                        watch_minutes=settings["watch_minutes"], transports=trs,
                                        stop_check=stop_check)
            if result == "edr_silent":
                fb = step.get("fallback")
                if isinstance(fb, dict):
                    run.step_line(step, "fallback", status="ok", detail="swarm.live.edr_silent_fallback",
                                  verb=fb.get("verb"), connector_id=fb.get("connector_id"))
                    fissue, fparams, fcfg = _step_issue(eng, ss, run, fb, live=live, approvals=approvals,
                                                        stop_check=stop_check, plan=plan)
                    if fissue is None:
                        result, rdetail = _run_step(eng, ss, run, ex, fb, fparams, fcfg, live=live,
                                                    rollback_plan=False, watch_minutes=settings["watch_minutes"],
                                                    transports=trs, stop_check=stop_check)
                    else:
                        run.step_line(fb, None, status="refused", detail=fissue)
                        result, rdetail = "refused", fissue
            if result != "ok":
                outcome = _outcome_for(result, bool(run.completed))
                detail = rdetail
                _skip_rest(run, steps[i + 1:])
                break
            if not live:
                run.completed.append(int(step["step"]))
            try:
                ss.touch(eng, seal_id, now=clock())
            except Exception:
                pass
        if outcome is None:
            outcome = "verified_success" if live else "dry_run_recorded"
            detail = None
        watch_until = None
        if live:
            watch_until = _save_after_run(eng, run, clock())
        clear_token_cache()
        return finish(outcome, f"swarm.live.outcome.{outcome}" if detail is None or outcome in
                      ("verified_success", "dry_run_recorded") else _msg_key(detail, f"swarm.live.outcome.{outcome}"),
                      watch_until)
    except Exception:
        try:
            return finish("refused", "swarm.live.outcome.refused")
        except Exception:
            return {"schema": RUN_SCHEMA, "kind": "run_finished", "run_id": run_id, "plan_id": run.plan_id,
                    "outcome": "refused", "chain_error": True}


def _skip_rest(run: _Run, rest: List[Mapping[str, Any]]) -> None:
    for s in rest:
        run.step_line(s, None, status="skipped", detail="swarm.live.step.skipped")


def _save_after_run(eng: PathLike, run: _Run, now: datetime) -> Optional[str]:
    """Blocks, review reminders and watch items of a live run (written even after a held run: what was done
    stays recorded with its end time)."""
    until = None
    try:
        undone = _undone_by(run)
        n = _iso(now)
        if run.blocks or run.reviews or run.removed_blocks or undone:
            doc = _load_blocks(eng)
            doc["blocks"].extend(run.blocks)
            for b in doc["blocks"]:
                gone = b.get("block_id") in run.removed_blocks or \
                    (b.get("run_id") in undone and b.get("step") in undone[b.get("run_id")])
                if gone and b.get("state") in ("active", "expiry_needs_people", "removal_failed"):
                    b["state"] = "removed"
                    b["ended_at"] = n
            for r in doc["reviews"]:
                if r.get("run_id") in undone and r.get("step") in undone[r.get("run_id")]:
                    r["done"] = True
            doc["reviews"].extend(run.reviews)
            doc["blocks"] = doc["blocks"][-500:]
            doc["reviews"] = doc["reviews"][-500:]
            _save_blocks(eng, doc)
        if run.watches or undone or run.removed_blocks:
            w = _load_watch(eng)
            for x in w["items"]:
                if x.get("state") in ("watching", "alerted") and (
                        (x.get("run_id") in undone and (x.get("step") is None or x.get("step") in undone[x["run_id"]]))
                        or (x.get("block_id") is not None and x.get("block_id") in run.removed_blocks)):
                    # the change was undone on purpose by two people: re-enabling it is not a counter-move (an
                    # alert raised while that undo was still running is explained by it and ends too)
                    if x.get("state") == "alerted":
                        x["alert_explained_by_undo"] = run.run_id
                    x["state"] = "ended"
                    x["ended_reason"] = "undone"
            w["items"].extend(run.watches)
            w["items"] = w["items"][-500:]
            _save_watch(eng, w)
            if run.watches:
                until = max(x["until"] for x in run.watches)
                run.line("watch_check", status="ok", ok=True, detail_key="swarm.live.watch.started",
                         watch_until=until)
    except Exception:
        run.chain_error = True
    return until


def _undone_by(run: _Run) -> Dict[str, set]:
    """``{original run_id: {steps}}`` that this (rollback) run undid and verified."""
    plan = run.plan or {}
    rb = plan.get("rollback_of")
    if plan.get("kind") != "rollback" or not isinstance(rb, dict) or not isinstance(rb.get("run_id"), str):
        return {}
    done = set(run.completed)
    steps = set()
    for s in plan.get("steps") or []:
        if isinstance(s, dict) and s.get("step") in done and isinstance(s.get("undoes_step"), int):
            steps.add(int(s["undoes_step"]))
    return {rb["run_id"]: steps} if steps else {}


def _doc_mac(eng: PathLike, prefix: bytes, doc: Mapping[str, Any]) -> str:
    from axoltek.swarm import approver_devices
    return approver_devices.mac_of(eng, prefix, {k: v for k, v in doc.items() if k not in ("mac", "damaged")})


def _save_signed(eng: PathLike, p: Path, prefix: bytes, doc: Mapping[str, Any]) -> None:
    body = {k: v for k, v in doc.items() if k not in ("mac", "damaged")}
    body["mac"] = _doc_mac(eng, prefix, body)
    _write_json(p, body)


def _load_signed(eng: PathLike, p: Path, prefix: bytes, schema: str, lists: Tuple[str, ...]) -> Dict[str, Any]:
    """The file when its schema and MAC are right. Absent = empty. Any other file reads as empty with
    ``damaged: True``: nothing in it is ever acted on (a person is told instead)."""
    import hmac as _hmac
    empty: Dict[str, Any] = {"schema": schema, **{k: [] for k in lists}}
    if not p.exists():
        return empty
    doc = _read_json(p)
    ok = isinstance(doc, dict) and doc.get("schema") == schema and all(isinstance(doc.get(k), list) for k in lists)
    if ok:
        try:
            ok = isinstance(doc.get("mac"), str) and _hmac.compare_digest(doc["mac"], _doc_mac(eng, prefix, doc))
        except Exception:
            ok = False
    if not ok:
        return dict(empty, damaged=True)
    out = {"schema": schema}
    for k in lists:
        out[k] = [x for x in doc[k] if isinstance(x, dict)]
    return out


def _load_blocks(eng: PathLike) -> Dict[str, Any]:
    return _load_signed(eng, blocks_path(eng), _BLOCKS_MAC, BLOCKS_SCHEMA, ("blocks", "reviews"))


def _save_blocks(eng: PathLike, doc: Mapping[str, Any]) -> None:
    _save_signed(eng, blocks_path(eng), _BLOCKS_MAC, doc)


def _load_watch(eng: PathLike) -> Dict[str, Any]:
    return _load_signed(eng, watch_path(eng), _WATCH_MAC, WATCH_SCHEMA, ("items",))


def _save_watch(eng: PathLike, doc: Mapping[str, Any]) -> None:
    _save_signed(eng, watch_path(eng), _WATCH_MAC, doc)


def _damaged_once(eng: PathLike, name: str, now: datetime) -> None:
    """Record (once per file content) that a block / watch file was changed outside the app."""
    try:
        p = blocks_path(eng) if name == "blocks" else watch_path(eng)
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        key = str(p.resolve())
        if _DAMAGED_SEEN.get(key) == digest:
            return
        _DAMAGED_SEEN[key] = digest
        _audit(eng, "live_state_damaged", {"file": name}, now, anchor=True)
        _notify(eng, "expiry_due", name)
    except Exception:
        pass


# ------------------------------------------------------------------------------------- notifications ---
def _notify(eng: PathLike, event_class: str, ref_id: str) -> bool:
    """One minimal alert (engagement short id, severity, event class, reference id; no host, address, identity
    or secret) to the first person's own channel. Never raises."""
    try:
        if NOTIFY_HOOK is not None:
            return bool(NOTIFY_HOOK(eng, event_class, ref_id))
        from axoltek.alerting import config as acfg
        from axoltek.alerting import notify
        from axoltek.swarm import person_notify
        if not acfg.config_path(eng).is_file():
            return False
        cfg = acfg.load(eng)
        person = person_notify._first_person(cfg)
        if person is None:
            return False
        msg = notify.build_message(acfg.short_id(cfg, _scope(eng)), "high", event_class, ref_id)
        return bool(person_notify.DEFAULT_SENDER_FACTORY(eng, cfg)(person, msg))
    except Exception:
        return False


# ------------------------------------------------------------------------------- expiry and watching ---
def _live_on(eng: PathLike) -> bool:
    ss = _seal_mod()
    try:
        return ss is not None and ss.current_mode(eng) == "live"
    except Exception:
        return False


def expire_due(eng: PathLike, *, transport: Any = None, runner: Any = None,
               now: Optional[datetime] = None) -> Dict[str, Any]:
    """End every block whose end time has passed (G11). Live mode off: nothing is called, the block is marked
    ``expiry_needs_people`` and a person is told (``expiry_due``). Review reminders that are due are recorded."""
    n = _now(now).replace(microsecond=0)
    out = {"ok": True, "expired": 0, "needs_people": 0, "failed": 0, "reviews": 0}
    try:
        if not blocks_path(eng).is_file():
            return out
        doc = _load_blocks(eng)
        if doc.get("damaged"):
            # changed outside the app: nothing in it is trusted or acted on; a person is told
            _damaged_once(eng, "blocks", n)
            return {"ok": False, "error": "damaged", "expired": 0, "needs_people": 0, "failed": 0, "reviews": 0}
        changed = False
        live = _live_on(eng)
        stopped = _stopped(eng, None)
        ss = _seal_mod()
        idx: Optional[Dict[str, Any]] = None
        trs = _Transports(eng, transport)
        ex = None
        for b in doc["blocks"]:
            exp = _parse(b.get("expires_at"))
            if b.get("state") not in ("active", "expiry_needs_people") or exp is None or n < exp:
                continue
            ip = str(b.get("ip") or "")
            issue: Optional[str] = None
            params: Optional[Dict[str, Any]] = None
            cfg = None
            if live and not stopped:
                if idx is None:
                    idx = _chain_index(eng)
                issue, params, cfg = _block_issue(eng, ss, b, idx)
            if issue is not None and b.get("state") != "expiry_needs_people":
                b["state"] = "expiry_needs_people"
                changed = True
                out["needs_people"] += 1
                _chain(eng, "expiry", n, run_id=b.get("run_id"), step=b.get("step"), verb=b.get("verb"),
                       connector_id=b.get("connector_id"), status="refused", ok=False,
                       detail_key=_msg_key(issue, "swarm.live.expiry.needs_people"), mode="live")
                _audit(eng, "live_expiry_needs_people", {"block_id": b.get("block_id"), "run_id": b.get("run_id"),
                                                         "reason_key": issue}, n)
                _notify(eng, "expiry_due", str(b.get("run_id") or ""))
                continue
            if issue is not None:
                continue
            if not live or stopped:
                if b.get("state") != "expiry_needs_people":
                    b["state"] = "expiry_needs_people"
                    changed = True
                    out["needs_people"] += 1
                    _chain(eng, "expiry", n, run_id=b.get("run_id"), step=b.get("step"), verb=b.get("verb"),
                           connector_id=b.get("connector_id"), status="skipped", ok=False,
                           detail_key="swarm.live.expiry.needs_people", mode="dry_run")
                    _audit(eng, "live_expiry_needs_people", {"block_id": b.get("block_id"), "run_id": b.get("run_id")},
                           n)
                    _notify(eng, "expiry_due", str(b.get("run_id") or ""))
                continue
            # The file says it is due: check that against the chain (verified step time + the TTL two people
            # approved). blocks.json can be re-signed by anyone who can write the folder, so its end time alone never
            # lifts a block. An end time moved earlier is a change made outside the app: a person is told (once per
            # file content, audited and anchored) and the block stays until it is really due.
            due = _chain_due(eng, b, idx or {})
            if due is None or n < due:
                if due is None or exp < due - timedelta(seconds=60):
                    _damaged_once(eng, "blocks", n)
                continue
            from axoltek.alerting.executor import ConnectorExecutor
            if ex is None:
                ex = ConnectorExecutor(eng, live=True, transport=_NoCall(),
                                       runner=_resolve_runner(runner), now=n,
                                       run_id=b.get("run_id") if isinstance(b.get("run_id"), str) else None,
                                       edr_silent_minutes=_settings(eng)["edr_silent_minutes"])
            trs.bind(ex, cfg)
            # only the verb and parameters that two people approved in the plan (cross-checked above)
            r = ex.rollback(str(b.get("verb")), dict(params or {}), cfg, snapshot_ref=None) \
                if cfg is not None else None
            ok = bool(r is not None and r.ok)
            b["state"] = "expired" if ok else "removal_failed"
            b["ended_at"] = _iso(n)
            changed = True
            out["expired" if ok else "failed"] += 1
            _chain(eng, "expiry", n, run_id=b.get("run_id"), step=b.get("step"), verb=b.get("verb"),
                   connector_id=b.get("connector_id"), status="ok" if ok else "failed", ok=ok, mode="live",
                   detail_key="swarm.live.expiry.done" if ok else "swarm.live.expiry.failed",
                   evidence=dict(getattr(r, "evidence", {}) or {}) if r is not None else None)
            if ok:
                _audit(eng, "live_block_expired", {"block_id": b.get("block_id"), "run_id": b.get("run_id")}, n)
            else:
                _notify(eng, "expiry_due", str(b.get("run_id") or ""))
            _ = ip
        for r in doc["reviews"]:
            due = _parse(r.get("due_at"))
            if r.get("done") or due is None or n < due:
                continue
            r["done"] = True
            changed = True
            out["reviews"] += 1
            _chain(eng, "review_due", n, run_id=r.get("run_id"), step=r.get("step"), verb=r.get("verb"),
                   status="ok", ok=True, detail_key="swarm.live.review_due")
        if changed:
            _save_blocks(eng, doc)
        return out
    except Exception:
        return {"ok": False, "error": "io_error", "expired": 0, "needs_people": 0, "failed": 0, "reviews": 0}


def _chain_index(eng: PathLike) -> Dict[str, Any]:
    """What the hash chain proves: live runs that started (plan id and hash) and steps whose change was read back
    as done. Empty when the chain does not verify (then no block is trusted)."""
    recs, ok, _why = read_runs(eng)
    started: Dict[str, Tuple[Any, Any]] = {}
    verified: set = set()
    verified_at: Dict[Tuple[Any, Any, Any, Any], datetime] = {}
    if not ok or _chain_state(eng, ok) == "changed":
        return {"started": started, "verified": verified, "verified_at": verified_at}
    for r in recs:
        rid = r.get("run_id")
        if not isinstance(rid, str):
            continue
        if r.get("kind") == "run_started" and r.get("mode") == "live":
            started[rid] = (r.get("plan_id"), r.get("plan_sha256"))
        elif (r.get("kind") == "step" and r.get("phase") == "verify" and r.get("ok") is True
              and r.get("status") == "ok" and r.get("mode") == "live"):
            key = (rid, r.get("step"), r.get("verb"), r.get("connector_id"))
            verified.add(key)
            at = _parse(r.get("at"))
            if at is not None:
                verified_at[key] = max(at, verified_at.get(key, at))
    return {"started": started, "verified": verified, "verified_at": verified_at}


def _chain_due(eng: PathLike, b: Mapping[str, Any], idx: Mapping[str, Any]) -> Optional[datetime]:
    """When a block is really due, from what the hash chain and the approved plan prove: the time its step was read
    back as done plus the ``ttl_minutes`` two people approved. The ``expires_at`` in blocks.json is never trusted on
    its own (that file can be re-signed by anyone who can write the folder). None = nothing in the chain proves it."""
    key = (b.get("run_id"), b.get("step"), b.get("verb"), b.get("connector_id"))
    at = (idx.get("verified_at") or {}).get(key)
    st = (idx.get("started") or {}).get(b.get("run_id")) if isinstance(b.get("run_id"), str) else None
    if at is None or st is None:
        return None
    plan = _load_plan(eng, st[0])
    if plan is None or plan.get("plan_sha256") != st[1]:
        return None
    ttl = None
    for s in plan.get("steps") or []:
        if not isinstance(s, dict) or s.get("step") != b.get("step"):
            continue
        for x in (s, s.get("fallback")):
            if isinstance(x, dict) and x.get("verb") == b.get("verb") and x.get("connector_id") == b.get("connector_id"):
                v = (x.get("params") or {}).get("ttl_minutes", DEFAULT_TTL_MIN)
                if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                    ttl = v
    return at + timedelta(minutes=ttl) if ttl is not None else None


def _block_issue(eng: PathLike, ss: Any, b: Mapping[str, Any], idx: Mapping[str, Any]
                 ) -> Tuple[Optional[str], Optional[Dict[str, Any]], Any]:
    """Every check before a block is lifted at its end time. Only a block that (1) is a block / isolate verb,
    (2) was written by a live run in the hash chain whose step was read back as done, and (3) has exactly the
    parameters and connector of that step in the approved plan file (bound by its hash) is ever lifted; the
    scope permission, the connector kind and host allow-list and the target rules are checked again.
    ``(detail_key or None, params, connector config)``."""
    from axoltek.alerting.executor import BLOCK_VERBS, VERBS, ParamError, validate_params
    verb = b.get("verb")
    if not isinstance(verb, str) or (verb not in BLOCK_VERBS and verb != "network.isolate_host"):
        return "swarm.live.refuse.unknown_verb", None, None
    if ss is None:
        return "swarm.live.refuse.seal_missing", None, None
    rid, step, cid = b.get("run_id"), b.get("step"), b.get("connector_id")
    st = idx["started"].get(rid) if isinstance(rid, str) else None
    if st is None or (rid, step, verb, cid) not in idx["verified"]:
        return "swarm.live.refuse.plan_changed", None, None
    plan = _load_plan(eng, st[0])
    if plan is None or plan.get("plan_sha256") != st[1]:
        return "swarm.live.refuse.plan_changed", None, None
    try:
        params = validate_params(verb, b.get("params") or {})
    except ParamError:
        return "swarm.live.refuse.plan_changed", None, None
    approved = False
    for s in plan.get("steps") or []:
        if not isinstance(s, dict) or s.get("step") != step:
            continue
        for x in (s, s.get("fallback")):
            if isinstance(x, dict) and x.get("verb") == verb and x.get("connector_id") == cid:
                try:
                    approved = approved or validate_params(verb, x.get("params") or {}) == params
                except ParamError:
                    pass
    if not approved:
        return "swarm.live.refuse.plan_changed", None, None
    spec = VERBS[verb]
    try:
        if not ss.permission_allowed(eng, spec.permission):
            return "swarm.live.refuse.permission_missing", None, None
    except Exception:
        return "swarm.live.refuse.permission_missing", None, None
    cfg = _vault().connector_config(eng, cid) if isinstance(cid, str) and _CN.fullmatch(cid) else None
    if cfg is None or not (cfg.kind == spec.connector_kind or (spec.connector_kind == "edge"
                                                               and cfg.kind in ("opnsense", "linux_firewall"))):
        return "swarm.live.refuse.connector_missing", None, None
    hosts = _connector_hosts(cfg)
    if hosts is None:
        return "swarm.live.refuse.connector_missing", None, None
    if not all(ss.host_allowed(eng, h) for h in hosts):
        return "swarm.live.refuse.host_not_allowed", None, None
    issue = _target_issue(eng, ss, verb, params, cfg)
    if issue is not None:
        return issue, None, None
    return None, params, cfg


def _chain(eng: PathLike, kind: str, now: datetime, **fields: Any) -> None:
    try:
        rid = fields.get("run_id")
        if not (isinstance(rid, str) and _RUN_ID.fullmatch(rid)):
            fields["run_id"] = None
        _append(eng, _rec(kind, at=now, **fields))
    except Exception:
        pass


def watch_tick(eng: PathLike, *, transport: Any = None, runner: Any = None,
               now: Optional[datetime] = None) -> Dict[str, Any]:
    """Read-only counter-move checks (G12). Live mode off or STOP: nothing is checked. A counter-move raises an
    alert (``counter_move``); nothing is ever changed by the watch."""
    n = _now(now).replace(microsecond=0)
    out = {"ok": True, "checked": 0, "alerts": 0, "ended": 0}
    try:
        if not watch_path(eng).is_file():
            return out
        doc = _load_watch(eng)
        if doc.get("damaged"):
            _damaged_once(eng, "watch", n)
            return {"ok": False, "error": "damaged", "checked": 0, "alerts": 0, "ended": 0}
        changed = False
        live = _live_on(eng) and not _stopped(eng, None)
        ex = None
        trs = _Transports(eng, transport)
        recs, chain_ok, _why = read_runs(eng)
        undone = _rolled_back_steps(recs, eng) if chain_ok else {}
        undoing = _rollbacks_in_progress(eng, recs, n)
        blocks = _load_blocks(eng)
        block_state = {b.get("block_id"): b.get("state") for b in blocks["blocks"] if b.get("block_id")}
        for w in doc["items"]:
            if w.get("state") != "watching":
                continue
            until = _parse(w.get("until"))
            rid = w.get("run_id")
            was_undone = rid in undone and (w.get("step") is None or w.get("step") in undone[rid])
            bid = w.get("block_id")
            block_gone = bid is not None and block_state.get(bid, "active") not in (
                "active", "expiry_needs_people", "removal_failed")
            if until is None or n >= until or was_undone or block_gone:
                # ended on time, undone on purpose by two people, or its block ended: never a counter-move
                w["state"] = "ended"
                if was_undone or block_gone:
                    w["ended_reason"] = "undone" if was_undone else "block_ended"
                changed = True
                out["ended"] += 1
                _chain(eng, "watch_check", n, run_id=w.get("run_id"), verb=w.get("verb"), status="ok", ok=True,
                       detail_key="swarm.live.watch.ended")
                continue
            if not live:
                continue
            if rid in undoing:
                # two people approved an undo of this run and it is running or about to: what the watch would see
                # is the team's own undo, not a counter-move. Checked again once that undo has finished.
                continue
            last = _parse(w.get("last_checked_at"))
            if last is not None and (n - last).total_seconds() < WATCH_MIN_GAP_S:
                continue
            from axoltek.alerting.executor import ConnectorExecutor
            if ex is None:
                ex = ConnectorExecutor(eng, live=True, transport=_NoCall(),
                                       runner=_resolve_runner(runner), now=n, run_id=None,
                                       edr_silent_minutes=_settings(eng)["edr_silent_minutes"])
            cfg = _vault().connector_config(eng, w.get("connector_id"))
            if cfg is None:
                continue
            trs.bind(ex, cfg)
            r = ex.read_state(str(w.get("kind")), str(w.get("target") or ""), cfg, verb_id=w.get("verb"),
                              params=dict(w.get("params") or {}), baseline=dict(w.get("baseline") or {}))
            w["last_checked_at"] = _iso(n)
            changed = True
            out["checked"] += 1
            if r.ok and (r.observed or {}).get("counter_move") is True:
                w["state"] = "alerted"
                w["alerted_at"] = _iso(n)
                out["alerts"] += 1
                _chain(eng, "counter_move", n, run_id=w.get("run_id"), verb=w.get("verb"),
                       connector_id=w.get("connector_id"), phase="read", status="ok", ok=True, mode="live",
                       detail_key=f"swarm.live.watch.counter_move.{w.get('kind')}", evidence=dict(r.evidence or {}))
                _audit(eng, "live_counter_move", {"watch_id": w.get("watch_id"), "run_id": w.get("run_id"),
                                                  "kind": w.get("kind")}, n)
                _notify(eng, "counter_move", str(w.get("watch_id") or ""))
            elif not r.ok:
                _chain(eng, "watch_check", n, run_id=w.get("run_id"), verb=w.get("verb"), phase="read",
                       status=r.status if r.status in LINE_STATUSES else "failed", ok=False, mode="live",
                       detail_key=r.detail_key)
        if changed:
            _save_watch(eng, doc)
        return out
    except Exception:
        return {"ok": False, "error": "io_error", "checked": 0, "alerts": 0, "ended": 0}


# -------------------------------------------------------------------------------------- read models ---
def _chain_state(eng: PathLike, ok: bool) -> str:
    if not runs_path(eng).exists():
        return "none"
    if not ok:
        return "changed"
    try:
        from axoltek.swarm import head_anchor
        st = head_anchor.check(eng, RUNS_NAME)
        return "changed" if st.get("state") == "changed" else "intact"
    except Exception:
        return "intact"


def _rollbacks_in_progress(eng: PathLike, recs: List[Dict[str, Any]], now: datetime) -> set:
    """Run ids an undo is underway for: a rollback run that started and has not finished, or a rollback plan that
    two people approved (or that is running) but has not finished yet."""
    out: set = set()
    try:
        finished = {r.get("run_id") for r in recs if r.get("kind") == "run_finished"}
        for r in recs:
            if r.get("kind") == "run_started" and r.get("run_id") not in finished:
                rb = (_load_plan(eng, r.get("plan_id")) or {}).get("rollback_of")
                if isinstance(rb, dict) and isinstance(rb.get("run_id"), str):
                    out.add(rb["run_id"])
        d = plans_dir(eng)
        if d.is_dir():
            for p in d.glob("LP-*.json"):
                plan = _load_plan(eng, p.stem)
                rb = (plan or {}).get("rollback_of")
                if plan is None or plan.get("kind") != "rollback" or not isinstance(rb, dict) \
                        or not isinstance(rb.get("run_id"), str) or rb["run_id"] in out:
                    continue
                if _plan_state(eng, plan["plan_id"], now)[0] in ("approved", "running"):
                    out.add(rb["run_id"])
    except Exception:
        pass
    return out


def _rolled_back_steps(recs: List[Dict[str, Any]], eng: PathLike) -> Dict[str, set]:
    """``{run_id: {steps}}`` undone by a rollback run that finished ``verified_success``."""
    finished = {r.get("run_id"): r.get("outcome") for r in recs if r.get("kind") == "run_finished"}
    out: Dict[str, set] = {}
    for r in recs:
        if r.get("kind") != "run_started" or finished.get(r.get("run_id")) != "verified_success":
            continue
        plan = _load_plan(eng, r.get("plan_id"))
        rb = (plan or {}).get("rollback_of")
        if isinstance(rb, dict) and isinstance(rb.get("run_id"), str):
            out.setdefault(rb["run_id"], set()).update(int(s) for s in rb.get("steps") or [] if isinstance(s, int))
    return out


def _runs(eng: PathLike, recs: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    from axoltek.alerting.executor import VERBS
    runs: Dict[str, Dict[str, Any]] = {}
    undone = _rolled_back_steps(recs, eng)
    for r in recs:
        rid = r.get("run_id")
        if not isinstance(rid, str) or r.get("kind") not in ("run_started", "step", "run_finished"):
            continue
        run = runs.setdefault(rid, {"run_id": rid, "plan_id": r.get("plan_id"), "mode": r.get("mode"),
                                    "outcome": None, "approvers": [a.get("name") for a in r.get("approvers") or []
                                                                   if isinstance(a, dict)],
                                    "steps": [], "watch_until": None, "started_at": None, "ended_at": None,
                                    "_steps": {}})
        if r.get("kind") == "run_started":
            run["started_at"] = r.get("started_at") or r.get("at")
        elif r.get("kind") == "run_finished":
            run["outcome"] = r.get("outcome")
            run["watch_until"] = r.get("watch_until")
            run["ended_at"] = r.get("ended_at")
            run["started_at"] = run["started_at"] or r.get("started_at")
        else:
            n = r.get("step")
            s = run["_steps"].setdefault(n, {"step": n, "verb": r.get("verb"), "label_key": None, "phases": [],
                                             "rollback_available": False, "snapshot_ref": None, "verified": False,
                                             "connector_id": r.get("connector_id")})
            s["phases"].append({"phase": r.get("phase"), "ok": r.get("ok"), "status": r.get("status"),
                                "detail_key": r.get("detail_key"), "at": r.get("at"), "verb": r.get("verb")})
            if r.get("snapshot_ref"):
                s["snapshot_ref"] = r.get("snapshot_ref")
            if r.get("phase") == "verify" and r.get("ok") and r.get("status") == "ok":
                s["verified"] = True
                s["verb"] = r.get("verb")
                s["connector_id"] = r.get("connector_id")
            if r.get("phase") == "rollback" and r.get("ok"):
                s["verified"] = False
    for rid, run in runs.items():
        for n in sorted(k for k in run["_steps"] if isinstance(k, int)):
            s = run["_steps"][n]
            spec = VERBS.get(s.get("verb")) if isinstance(s.get("verb"), str) else None
            s["label_key"] = spec.label_key if spec else None
            s["rollback_available"] = bool(spec is not None and run["mode"] == "live" and s["verified"]
                                           and spec.reversible in ("yes", "partial") and spec.rollback_verb
                                           and n not in undone.get(rid, set()))
            run["steps"].append(s)
    return runs


def timeline(eng: PathLike, run_id: Optional[str] = None, *, limit: int = 100) -> Dict[str, Any]:
    """Runs with their phases, newest first (3.7). Never raises."""
    try:
        recs, ok, _why = read_runs(eng)
        runs = _runs(eng, recs)
        items = []
        for r in runs.values():
            if run_id is not None and r["run_id"] != run_id:
                continue
            item = {k: v for k, v in r.items() if k != "_steps"}
            item["steps"] = [{k: v for k, v in s.items() if k not in ("snapshot_ref", "verified", "connector_id")}
                             for s in r["steps"]]
            items.append(item)
        items.sort(key=lambda x: str(x.get("started_at") or ""), reverse=True)
        lim = limit if isinstance(limit, int) and not isinstance(limit, bool) and 0 < limit <= 1000 else 100
        return {"ok": True, "available": bool(recs), "chain": _chain_state(eng, ok), "runs": items[:lim]}
    except Exception:
        return {"ok": False, "error": "io_error", "available": False, "chain": "none", "runs": []}


def watchlist(eng: PathLike, now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        w = _load_watch(eng)
        b = _load_blocks(eng)
        items = [{k: v for k, v in i.items() if k not in ("params", "baseline")} for i in w["items"]]
        blocks = [{k: v for k, v in x.items() if k != "params"} for x in b["blocks"]]
        return {"ok": True, "items": items, "blocks": blocks,
                "damaged": bool(w.get("damaged") or b.get("damaged"))}
    except Exception:
        return {"ok": False, "error": "io_error", "items": [], "blocks": []}


# --------------------------------------------------------------------------------------- rollback ---
def propose_rollback(eng: PathLike, run_id: str, *, steps: Optional[List[int]], by: str,
                     now: Optional[datetime] = None) -> Dict[str, Any]:
    """A rollback plan (only reversible steps that succeeded and were not undone), queued as a ``LIVE-ROLLBACK``
    card that needs two people on two devices like any plan. Never raises."""
    n = _now(now).replace(microsecond=0)
    try:
        from axoltek.alerting.executor import VERBS, ParamError, rollback_params
        from axoltek.trust import tickets as tk
        if not tk.is_real_name(" ".join(str(by or "").split())):
            return {"ok": False, "error": "not_real_name"}
        if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
            return {"ok": False, "error": "not_found"}
        recs, ok, _why = read_runs(eng)
        if not ok:
            return {"ok": False, "error": "io_error"}
        run = _runs(eng, recs).get(run_id)
        if run is None or run.get("mode") != "live":
            return {"ok": False, "error": "not_found"}
        orig = _load_plan(eng, run.get("plan_id"))
        if orig is None:
            return {"ok": False, "error": "not_found"}
        undone = _rolled_back_steps(recs, eng).get(run_id, set())
        by_step = {s["step"]: s for s in run["steps"]}
        avail = [s["step"] for s in run["steps"] if s.get("rollback_available")]
        if steps is None:
            wanted = list(avail)
        else:
            if not isinstance(steps, list) or not steps or not all(isinstance(x, int) and not isinstance(x, bool)
                                                                    for x in steps):
                return {"ok": False, "error": "not_reversible"}
            wanted = sorted(set(steps))
        if not wanted:
            return {"ok": False, "error": "not_reversible" if not undone else "already_rolled_back"}
        for s in wanted:
            if s in undone:
                return {"ok": False, "error": "already_rolled_back"}
            if s not in avail:
                return {"ok": False, "error": "not_reversible"}
        plan_steps: List[Dict[str, Any]] = []
        orig_steps = {int(s.get("step")): s for s in orig["steps"]}
        for num in sorted(wanted, reverse=True):          # undo in reverse order
            src = by_step[num]
            verb = src.get("verb")
            ostep = orig_steps.get(num) or {}
            params = ostep.get("params") or {}
            cid = src.get("connector_id") or ostep.get("connector_id")
            fb = ostep.get("fallback")
            if isinstance(fb, dict) and verb == fb.get("verb"):
                params = fb.get("params") or {}
                cid = fb.get("connector_id")
            spec = VERBS.get(verb)
            if spec is None or not spec.rollback_verb:
                return {"ok": False, "error": "not_reversible"}
            try:
                rp = rollback_params(verb, params, src.get("snapshot_ref"))
            except ParamError:
                return {"ok": False, "error": "not_reversible"}
            so = _step_obj(len(plan_steps) + 1, spec.rollback_verb, cid, rp, None, None)
            so["undoes_step"] = num                 # which step of the original run this one undoes
            plan_steps.append(so)
        idents, addrs = _targets_of(plan_steps)
        plan: Dict[str, Any] = {
            "schema": PLAN_SCHEMA, "plan_id": "LP-" + secrets.token_hex(4), "kind": "rollback",
            "created_at": _iso(n), "incident_id": orig["incident_id"], "response_id": orig.get("response_id"),
            "playbook_id": orig.get("playbook_id"), "detection_class": orig.get("detection_class"),
            "source_event_ids": list(orig.get("source_event_ids") or []),
            "rollback_of": {"run_id": run_id, "steps": sorted(wanted)}, "on_failure": "rollback_step",
            "needs_override": None, "steps": plan_steps, "target_identities": idents, "target_addresses": addrs}
        res = _publish(eng, plan, run_id=run_id, action_id="LIVE-ROLLBACK", now=n)
        if res.get("ok"):
            _audit(eng, "live_rollback_proposed", {"plan_id": plan["plan_id"], "run_id": run_id,
                                                   "steps": sorted(wanted), "by": " ".join(str(by).split())[:80]}, n)
        return res
    except Exception:
        return {"ok": False, "error": "io_error"}


def reopen(eng: PathLike, run_id: str, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """W7: after ``verify_failed`` / ``held_partial`` a new plan with the failed and the skipped steps (same
    incident, same targets) is queued as a new LIVE card for people to decide. Never raises."""
    n = _now(now).replace(microsecond=0)
    try:
        recs, ok, _why = read_runs(eng)
        run = _runs(eng, recs).get(run_id) if ok else None
        if run is None:
            return {"ok": False, "error": "not_found"}
        orig = _load_plan(eng, run.get("plan_id"))
        if orig is None:
            return {"ok": False, "error": "not_found"}
        done = {s["step"] for s in run["steps"] if s.get("verified")}
        tried = {s["step"]: s for s in run["steps"]}
        remaining = []
        for s in orig["steps"]:
            if int(s.get("step")) in done:
                continue
            st = dict(s)
            fb = s.get("fallback")
            t = tried.get(s.get("step"))
            primary_failed = t is not None and any(p.get("phase") == "verify" and p.get("verb") == s.get("verb")
                                                   and p.get("ok") is not True for p in t.get("phases") or [])
            if isinstance(fb, dict) and primary_failed:
                # contract 3.5: the device did not confirm the EDR isolation in time -> the pre-approved network
                # fallback is offered as the new plan's step (people decide; nothing runs on its own)
                st = dict(fb)
                st["fallback"] = None
            st["step"] = len(remaining) + 1
            remaining.append(st)
        if not remaining:
            return {"ok": False, "error": "nothing_left"}
        idents, addrs = _targets_of(remaining)
        plan = dict(orig)
        plan.pop("plan_sha256", None)
        plan.update({"plan_id": "LP-" + secrets.token_hex(4), "created_at": _iso(n), "steps": remaining,
                     "target_identities": idents, "target_addresses": addrs})
        action = "LIVE-ROLLBACK" if plan.get("kind") == "rollback" else "LIVE-CONTAINMENT"
        return _publish(eng, plan, run_id=run_id, action_id=action, now=n)
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------ connector test ---
def test_connector(eng: PathLike, connector_id: str, *, transport: Any = None, runner: Any = None,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """The person-pressed, read-only "Test connection" (works in dry-run mode). Scope host allow-list and the
    SSRF rules apply. ``{"ok": True, "reachable", "error_key"}``. Never raises."""
    n = _now(now).replace(microsecond=0)
    try:
        vb = _vault()
        cfg = vb.connector_config(eng, connector_id) if isinstance(connector_id, str) else None
        if cfg is None:
            return {"ok": False, "error": "connector_missing"}
        ss = _seal_mod()
        hosts = _connector_hosts(cfg)
        error_key: Optional[str] = None
        r = None
        if ss is None or not ss.active_defence(eng).get("valid"):
            error_key = "swarm.live.refuse.scope_changed"
        elif hosts is None:
            error_key = "swarm.live.refuse.connector_missing"
        elif not all(ss.host_allowed(eng, h) for h in hosts):
            error_key = "swarm.live.refuse.host_not_allowed"
        else:
            from axoltek.alerting.executor import ConnectorExecutor
            ex = ConnectorExecutor(eng, live=True, transport=_resolve_transport(eng, transport, cfg),
                                   runner=_resolve_runner(runner), now=n, run_id="LR-" + secrets.token_hex(4))
            r = ex.test(cfg)
            if not r.ok:
                error_key = _msg_key(r.detail_key)
        reachable = error_key is None
        try:
            vb.record_test(eng, cfg.connector_id, ok=reachable, error_key=error_key, now=n)
        except Exception:
            pass
        _chain(eng, "connector_tested", n, connector_id=cfg.connector_id, phase="test",
               status="ok" if reachable else ("refused" if r is None else (r.status if r.status in LINE_STATUSES
                                                                          else "failed")),
               ok=reachable, detail_key="swarm.live.connector_tested",
               evidence=dict(r.evidence or {}) if r is not None else None)
        _audit(eng, "live_connector_tested", {"connector_id": cfg.connector_id, "kind": cfg.kind, "ok": reachable,
                                              "error_key": error_key}, n)
        return {"ok": True, "reachable": reachable, "error_key": error_key}
    except Exception:
        return {"ok": True, "reachable": False, "error_key": "swarm.live.step.failed"}


__all__ = ["PLAN_SCHEMA", "RUN_SCHEMA", "OUTCOMES", "PLAYBOOKS", "TRANSPORT_FACTORY", "RUNNER_FACTORY",
           "propose_plan", "get_plan", "list_plans", "run_plan", "propose_rollback", "expire_due", "watch_tick",
           "timeline", "watchlist", "test_connector", "reopen", "plan_sha256", "read_runs"]

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The "Needs your OK" queue (design 7.1; docs/dev/SWARM-WAVE3-CONTRACT.md 2.2, 2.3, 3.3).

Two hash-chained files in ``<engagement>/swarm/``:

* ``hitl-queue.jsonl``: what adaptive defence (or the legacy agent loop) **asks** for, plus status lines
  ("done", "expired", ...). The swarm may only append here, and only through this module (its narrow
  guarded-writer exemption).
* ``hitl-decisions.jsonl``: what a named person **decided** in the GUI. Every line is a ticket signed with
  the GUI's in-memory session key (trust/tickets.py). The swarm never writes this file.

Rules in code: Tier-2 items expire after 24 h and Tier-3 items after 4 h (expiry means skip, never
approve); at most 10 cards wait at once (a batch of up to 20 similar Tier-2 items counts as one; Tier 3 is
never batched); a Tier-3 card needs a first person in the GUI and a genuinely different second person on
their phone (swarm/cosign.py). Every function here: never raises, no network, no subprocess.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME, actions
from axoltek.trust import tickets as tk

QUEUE_SCHEMA = "axoltek.swarm.queue/1"
QUEUE_NAME = "hitl-queue.jsonl"
DECISIONS_NAME = "hitl-decisions.jsonl"
LOCK_NAME = "hitl-queue.jsonl.lock"
PENDING_CAP = 10
BATCH_MAX = 20
MAX_BYTES = 8 * 1024 * 1024
MAX_LINES = 20000
EXPIRY_S = dict(tk.EXPIRY_S)
STATUSES = ("EXPIRED", "DONE", "FAILED", "REFUSED", "SKIPPED", "REJECTED", "APPROVED_LATER", "CLAIMED")
#: A ``CLAIMED`` line is written (under the lock, ticket recorded as used) BEFORE an approved step runs; the
#: final ``DONE`` / ``FAILED`` line follows it. A claimed item without a final line was interrupted (killed,
#: Emergency Stop, disk full): its ticket counts as used and it needs a new approval. Only these may follow
#: a ``CLAIMED`` line of the same ticket.
FINAL_AFTER_CLAIM = ("DONE", "FAILED")
#: Lines kept free for status lines: a new proposal is refused once the queue file is this close to
#: MAX_LINES, so a "claimed" / "done" line always fits.
STATUS_HEADROOM = 1000
#: A step a person rejected (or skipped) is not proposed again for this long (design 4: lessons block repeats).
DECLINED_COOLDOWN_S = {"REJECTED": 30 * 86400, "SKIPPED": 86400}
APPROVAL_PATHS = ("policy_ask", "person", "two_people", "recommendation")
#: CRED-AUDIT is NOT executable: the fixed T2-CRED-AUDIT-01 task only reads the computer running the app, so it
#: could never check the device a card names. It stays a recommendation until a target-aware check exists.
EXECUTABLE_ACTIONS = ("PROBE-HTTP-GET", "PROBE-SMB-NEGOTIATE")
#: Actions that stay recommendation-only until the catalogue-signing key ceremony (owner decision 6).
CEREMONY_ACTIONS = ("CATALOGUE-T2-COMMAND", "CATALOGUE-T3-COMMAND", "AUTO-PATCH")
#: Wave 5: catalogue / patch steps that run on THIS computer once the owner's key ceremony is active
#: (``classify(..., ceremony_active=True, local_target=True)``); otherwise they stay recommendations.
CEREMONY_EXEC_ACTIONS = CEREMONY_ACTIONS + ("CATALOGUE-ROLLBACK",)
#: Wave 5: two-person "release the package" actions (nothing on the network changes: a person carries it out).
PACKAGE_ACTIONS = ("CONTAINMENT", "DECOY-DEPLOY")
#: Actions that stay recommendation-only until a later wave.
LATER_WAVE_ACTIONS = ("CONTAINMENT", "DECOY-DEPLOY", "CRED-AUDIT",
                      "TARPIT-APPLY")      # Wave 4: applying a tarpit config is a recommendation only
#: Wave C: live containment / rollback plans (two people on two enrolled devices, never batched; the card expires
#: ``seal_ttl_minutes`` after creation).
LIVE_ACTIONS = ("LIVE-CONTAINMENT", "LIVE-ROLLBACK")
PROBE_TYPES = {"PROBE-HTTP-GET": "HTTP-GET", "PROBE-SMB-NEGOTIATE": "SMB-NEGOTIATE"}
CARD_WHY = ("open_service", "kev_listed", "auth_service", "agent_proposal", "never_touch")
ERRORS = ("not_found", "not_pending", "expired", "name_required", "not_executable", "same_person", "io_error",
          "chain_broken", "duplicate_id", "bad_value", "queue_full")
_STATUS_STATE = {"EXPIRED": "expired", "DONE": "done", "FAILED": "failed", "REFUSED": "refused",
                 "SKIPPED": "skipped", "REJECTED": "rejected", "APPROVED_LATER": "approved_later",
                 "CLAIMED": "interrupted"}
_CARD_ID = re.compile(r"^C-[0-9a-f]{8}$")
_ITEM_ID = re.compile(r"^Q-\d{6}-[0-9a-f]{8}$")
_LINE_BREAKS = {"\u0085": "\\u0085", " ": "\\u2028", " ": "\\u2029"}


# ------------------------------------------------------------------------------------------ basics ---
def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def queue_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / QUEUE_NAME


def decisions_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / DECISIONS_NAME


def _lock(e: Path):
    from axoltek.guard.lock import FileLock
    return FileLock(e / SWARM_DIRNAME / LOCK_NAME, timeout=5.0)


def _line(rec: Dict[str, Any]) -> str:
    return json.dumps(rec, ensure_ascii=True, separators=(",", ":"))


def _sha(line: str) -> str:
    return hashlib.sha256(line.strip().encode("utf-8")).hexdigest()


def read_chain(path: Path) -> Tuple[List[Dict[str, Any]], List[str], bool, str]:
    """``(records, raw_lines, ok, reason)``. A missing file is an empty, intact chain."""
    if not path.exists():
        return [], [], True, "missing"
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return [], [], False, "too_large"
        text = path.read_bytes().decode("utf-8")
    except Exception:
        return [], [], False, "unreadable"
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if len(lines) > MAX_LINES:
        return [], [], False, "too_large"
    recs: List[Dict[str, Any]] = []
    prev = ""
    for i, ln in enumerate(lines, start=1):
        try:
            obj = json.loads(ln)
        except ValueError:
            return recs, lines, False, f"bad_json:{i}"
        if not isinstance(obj, dict) or obj.get("prev_entry_sha256") != prev or obj.get("seq") != i:
            return recs, lines, False, f"chain_broken:{i}"
        recs.append(obj)
        prev = _sha(ln)
    return recs, lines, True, "ok"


def _write_lines(path: Path, lines: List[str]) -> None:
    """Atomic replace (temp file + os.replace). The queue file is replaced through this module's narrow
    guarded-writer exemption, so it also works inside the swarm's agent write guard."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    data = "".join(ln + "\n" for ln in lines).encode("utf-8")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        if path.name == QUEUE_NAME:
            from axoltek.trust.sandbox import guarded_writer
            with guarded_writer(path, writer="hitl-queue"):
                _replace(tmp, path)
        else:
            _replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _replace(tmp: Path, path: Path, attempts: int = 40, delay_s: float = 0.05) -> None:
    """``os.replace`` with a short retry: on Windows it fails with "access denied" while another process (the
    GUI polling the list) has the file open for reading. Gives up after about two seconds (the caller then
    reports ``io_error`` and nothing is treated as written)."""
    import time
    for i in range(attempts):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(delay_s)


def _append_locked(path: Path, build: Callable[[int, str], Dict[str, Any]]) -> Dict[str, Any]:
    """Append one record (caller holds the lock). ``build(seq, prev_sha)`` returns the record."""
    recs, lines, ok, reason = read_chain(path)
    if not ok:
        raise _ChainBroken(reason)
    if len(lines) >= MAX_LINES:
        raise _Full()
    # Wave 5: never append to a log whose newest line no longer matches this computer's record (a cut-off or
    # edited end); appending would re-anchor and hide the change. A person accepts the logs in the app first.
    from axoltek.swarm import head_anchor
    if not head_anchor.append_allowed(path.parent.parent, path.name, lines):
        raise _ChainBroken("head_changed")
    prev = _sha(lines[-1]) if lines else ""
    rec = build(len(lines) + 1, prev)
    rec["seq"] = len(lines) + 1
    rec["prev_entry_sha256"] = prev
    ln = _line(rec)
    for ch, esc in _LINE_BREAKS.items():
        ln = ln.replace(ch, esc)
    _write_lines(path, lines + [ln])
    try:   # Wave 5: remember the newest line on this computer (never stops the writer)
        from axoltek.swarm import head_anchor
        head_anchor.record_position(path.parent.parent, path.name, len(lines) + 1, _sha(ln))
    except Exception:
        pass
    return rec


class _ChainBroken(Exception):
    pass


class _Full(Exception):
    pass


def engagement_id(e: Path) -> str:
    """The id a ticket is bound to: ``scope.json`` ``engagementId``, or (Wave 5 integration) for an engagement
    without one -- every engagement made in the app, whose scope template leaves it empty -- a stable id derived
    from the engagement folder (the same derivation as the audit anchors). Before, an empty id refused every
    ticket (``item_mismatch``), so nothing approved could ever run there; a ticket copied into another folder
    still does not verify."""
    from axoltek.trust.t2policy import read_scope
    eid = str(read_scope(e).get("engagementId") or "").strip()
    if eid:
        return eid
    try:
        p = str(Path(e).resolve())
    except Exception:
        p = str(e)
    if os.name == "nt":
        p = p.lower()
    return "folder:" + hashlib.sha256(p.encode("utf-8", "replace")).hexdigest()[:32]


# -------------------------------------------------------------------------------------------- cards ---
def build_card(action_id: str, asset: Optional[str], *, port: Any = None, why: str = "open_service",
               why_params: Optional[Dict[str, Any]] = None, approval_path: str = "person") -> Dict[str, Any]:
    """The five plain-language parts of a card (What / Why / If no / Undo / Who), as message keys."""
    from axoltek.swarm.explain import card_key, message
    why = why if why in CARD_WHY else "agent_proposal"
    wp = dict(why_params or {})
    if why in ("open_service", "auth_service"):
        wp = {"asset": asset or "", "port": port if port is not None else ""}
    elif why in ("agent_proposal", "never_touch"):
        wp = {"asset": asset or ""}
    elif why == "kev_listed":
        wp = {"cve": str(wp.get("cve") or "")}
    path = approval_path if approval_path in APPROVAL_PATHS else "recommendation"
    return {"what": message(card_key("what", action_id), asset=asset or "", port=port if port is not None else ""),
            "why": message("swarm.card.why." + why, **wp),
            "if_no": message(card_key("if_no", action_id), asset=asset or ""),
            "undo": message(card_key("undo", action_id)),
            "who": message("swarm.card.who." + path)}


def classify(action_id: str, tier: int, policy: Any = None, asset: Optional[str] = None,
             attended_auto_ok: bool = False, *, ceremony_active: bool = False,
             local_target: bool = False, patch_gate: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Approval path and executability, computed by code (never from a proposal's own labels).

    ``policy`` is a loaded policy (trust.t2policy.LoadedPolicy) or None. Wave 5: catalogue / patch steps are
    executable only with an active key ceremony AND this computer as the target; containment / decoy cards are
    two-person "release the package" cards. ``AUTO-PATCH`` also needs ``patch_gate`` (the update-ring gate,
    :func:`axoltek.swarm.hardener_exec.patch_gate`) to say ok; without it the card is a recommendation."""
    if action_id in CEREMONY_EXEC_ACTIONS:
        if not ceremony_active:
            return {"approval_path": "recommendation", "executable": False,
                    "not_executable_key": "swarm.refuse.ceremony_pending"}
        if action_id == "AUTO-PATCH":
            # The update-ring gate (patch.rings.decide_auto_patch / promotion_decision, contract 8.1): ring order,
            # known-exploited / critical, asset class on the allow-list, never-auto-touch. A closed maintenance
            # window does not block the card (the step waits for the window when it would run).
            g = patch_gate if isinstance(patch_gate, dict) else {}
            gk = g.get("reason_key")
            if not (g.get("ok") or gk == "swarm.refuse.maintenance_window") or int(g.get("required_tier") or 3) >= 3:
                return {"approval_path": "recommendation", "executable": False,
                        "not_executable_key": gk if gk in ("swarm.refuse.ring_order", "swarm.refuse.patch_not_eligible")
                        else "swarm.refuse.patch_not_eligible"}
        if not local_target:
            return {"approval_path": "recommendation", "executable": False,
                    "not_executable_key": "swarm.refuse.remote_target"}
        if int(tier) >= 3 or action_id == "CATALOGUE-T3-COMMAND":
            return {"approval_path": "two_people", "executable": True, "not_executable_key": None}
        # Owner decision 1: Tier 2 runs only under a verified signed policy that lists the fix class (ask / auto);
        # a named person then approves each one. Without it the card is a recommendation. The target is always
        # this computer (checked above), so the policy's device list (addresses inside the scope) does not apply.
        pclass = "AUTO-PATCH" if action_id == "AUTO-PATCH" else "CATALOGUE-T2-COMMAND"
        try:
            ok = policy is not None and policy.mode(pclass) in ("ask", "auto") and bool(asset)
        except Exception:
            ok = False
        if ok:
            return {"approval_path": "policy_ask", "executable": True, "not_executable_key": None}
        return {"approval_path": "recommendation", "executable": False,
                "not_executable_key": "swarm.refuse.no_signed_policy"}
    if action_id in PACKAGE_ACTIONS or action_id in LIVE_ACTIONS:
        return {"approval_path": "two_people", "executable": True, "not_executable_key": None}
    if action_id in LATER_WAVE_ACTIONS or action_id not in EXECUTABLE_ACTIONS:
        return {"approval_path": "recommendation", "executable": False,
                "not_executable_key": "swarm.refuse.later_wave"}
    if tier >= 3:
        return {"approval_path": "two_people", "executable": True, "not_executable_key": None}
    if policy is not None and policy.mode(action_id) in ("ask", "auto") and asset and policy.allows_target(asset):
        return {"approval_path": "policy_ask", "executable": True, "not_executable_key": None}
    return {"approval_path": "person", "executable": True, "not_executable_key": None}


DETAIL_KINDS = ("catalogue", "containment", "decoy", "live_plan")
_DETAIL_FIELDS = {"catalogue": ("entry_id", "title", "stage", "argv", "precheck", "postcheck", "rollback",
                                "rollback_method", "maintenance_window", "catalogue_version"),
                  "containment": ("response_id", "runbook_id", "signals"),
                  "decoy": ("proposal_id", "token_type", "expires"),
                  # Wave C
                  "live_plan": ("plan_id", "incident_id", "playbook_id", "steps", "plan_sha256", "needs_override",
                                "kind")}


def _clean_detail(detail: Dict[str, Any]) -> Dict[str, Any]:
    """Wave 5 card ``detail`` (display data only; never sent back by the browser). Strings capped, lists of
    strings only."""
    kind = str(detail.get("kind"))
    out: Dict[str, Any] = {"kind": kind}
    for k in _DETAIL_FIELDS.get(kind, ()):
        v = detail.get(k)
        if isinstance(v, bool) or v is None:
            out[k] = v
        elif isinstance(v, int):
            out[k] = v
        elif isinstance(v, (list, tuple)):
            out[k] = [str(x)[:400] for x in v][:40]
        else:
            out[k] = str(v)[:400]
    return out


# ---------------------------------------------------------------------------------------- state ---
class _State:
    def __init__(self, e: Path):
        self.e = e
        self.q_recs, _l, self.q_ok, self.q_reason = read_chain(queue_path(e))
        self.d_recs, _l2, self.d_ok, self.d_reason = read_chain(decisions_path(e))
        self.items: Dict[str, Dict[str, Any]] = {}
        self.order: List[str] = []
        self.status: Dict[str, Dict[str, Any]] = {}
        self.used: Set[str] = set()
        for r in self.q_recs:
            if r.get("schema") != QUEUE_SCHEMA:
                continue
            if r.get("kind") == "proposal" and isinstance(r.get("id"), str) and r["id"] not in self.items:
                self.items[r["id"]] = r
                self.order.append(r["id"])
            elif r.get("kind") == "status" and r.get("item_id") in self.items and r.get("status") in STATUSES:
                self.status[r["item_id"]] = r
                if isinstance(r.get("ticket_id"), str):
                    self.used.add(r["ticket_id"])
        self.tickets: Dict[str, List[Dict[str, Any]]] = {}
        for t in self.d_recs:
            if isinstance(t, dict) and t.get("schema") == tk.TICKET_SCHEMA and t.get("item_id") in self.items:
                self.tickets.setdefault(t["item_id"], []).append(t)

    @property
    def ok(self) -> bool:
        return self.q_ok and self.d_ok

    def latest_ticket(self, item_id: str, key_id: Optional[str] = None,
                      kinds: Tuple[str, ...] = ("decision", "first_approval")) -> Optional[Dict[str, Any]]:
        for t in reversed(self.tickets.get(item_id, [])):
            if t.get("kind") in kinds and (key_id is None or t.get("key_id") == key_id):
                return t
        return None

    def item_state(self, item_id: str, key_id: Optional[str]) -> Tuple[str, bool]:
        """``(state, needs_reapproval)`` of one item."""
        st = self.status.get(item_id)
        if st is not None:
            return _STATUS_STATE.get(st.get("status"), "refused"), False
        last = self.latest_ticket(item_id)
        if last is None:
            return "pending", False
        if last.get("decision") in ("REJECT", "SKIP"):
            return ("rejected" if last["decision"] == "REJECT" else "skipped"), False
        current = key_id is None or last.get("key_id") == key_id
        if not current:
            return "pending", True             # approved under an earlier GUI session: approve again
        if last.get("kind") == "first_approval":
            return "waiting_second", False
        return "approved", False


def _card_state(states: List[str]) -> str:
    for s in ("pending", "waiting_second", "approved"):
        if s in states:
            return s
    for s in ("done", "failed", "interrupted", "approved_later", "refused", "rejected", "skipped", "expired"):
        if s in states:
            return s
    return "pending"


NON_TERMINAL = ("pending", "waiting_second", "approved")

def _open_card_ids(st: "_State", now: datetime) -> set:
    """Card ids that take a place under the cap (PENDING_CAP): any unexpired item still waiting for a person,
    for a second person, or approved and waiting to run. ``propose`` and ``list_items`` use the same rule."""
    out = set()
    for iid in st.order:
        s, _r = st.item_state(iid, None)
        exp = tk.parse_ts(st.items[iid].get("expires_at"))
        if s in NON_TERMINAL and exp is not None and now < exp:
            out.add(str(st.items[iid].get("card_id")))
    return out


def _cards(st: _State, key_id: Optional[str], now: datetime, include_done: bool) -> List[Dict[str, Any]]:
    by_card: Dict[str, List[str]] = {}
    for iid in st.order:
        by_card.setdefault(str(st.items[iid].get("card_id")), []).append(iid)
    out = []
    for cid, iids in by_card.items():
        first = st.items[iids[0]]
        states, reapp, its = [], False, []
        for iid in iids:
            s, r = st.item_state(iid, key_id)
            states.append(s)
            reapp = reapp or r
            it = st.items[iid]
            its.append({"item_id": iid, "asset": it.get("asset"), "argsSha256": it.get("argsSha256"), "status": s})
        state = _card_state(states)
        if not include_done and state not in NON_TERMINAL:
            continue
        exps = [tk.parse_ts(st.items[i].get("expires_at")) for i in iids]
        exps = [x for x in exps if x is not None]
        exp = min(exps) if exps else now
        decided_by: List[str] = []
        first_approver = None
        for iid in iids:
            for t in st.tickets.get(iid, []):
                for a in t.get("approvers") or []:
                    n = str(a.get("name") or "")
                    if n and n not in decided_by:
                        decided_by.append(n)
            fa = st.latest_ticket(iid, key_id, kinds=("first_approval",))
            if fa and (fa.get("approvers") or []):
                first_approver = str(fa["approvers"][0].get("name") or "") or None
        cosign = {"state": "none", "approver_name": None}
        if int(first.get("tier") or 0) >= 3:
            try:
                from axoltek.swarm.cosign import cosign_status
                cs = cosign_status(st.e, cid)
                cur = st.latest_ticket(iids[0], None, kinds=("first_approval",))
                # A phone link answers ONE first approval: after a new first approval an older link is stale.
                stale = state == "waiting_second" and (cur is None or cs.get("first_ticket_id") != cur.get("ticket_id"))
                if cs.get("ok") and not stale:
                    cosign = {"state": cs.get("state", "none"), "approver_name": cs.get("approver_name")}
            except Exception:
                pass
        out.append({
            "card_id": cid, "items": its, "action_id": first.get("action_id"), "tier": first.get("tier"),
            "risk": first.get("risk"), "approval_path": first.get("approval_path"),
            "executable": bool(first.get("executable")), "not_executable_key": first.get("not_executable_key"),
            "card": first.get("card"), "created_at": first.get("created_at"), "expires_at": _iso(exp),
            "expires_in_s": max(0, int((exp - now).total_seconds())), "source": first.get("source"),
            "state": state, "first_approver": first_approver if state == "waiting_second" else first_approver,
            "cosign": cosign, "needs_reapproval": bool(reapp and state == "pending"), "decided_by": decided_by,
            "evidence_ids": list(first.get("evidence_ids") or [])[:20], "cites": list(first.get("cites") or [])[:20],
        })
        if isinstance(first.get("detail"), dict):
            out[-1]["detail"] = dict(first["detail"])
    return out


# ------------------------------------------------------------------------------------- public API ---
def expire(eng: Union[str, Path, None], now: Optional[datetime] = None) -> Dict[str, Any]:
    """Mark every waiting item past its expiry as EXPIRED (expiry means skip). ``{"ok", "expired": [...]}``."""
    e = _eng(eng)
    if e is None:
        return {"ok": False, "error": "bad_value"}
    n = _now(now)
    try:
        if not queue_path(e).exists():
            return {"ok": True, "expired": []}
        done: List[str] = []
        with _lock(e):
            st = _State(e)
            if not st.q_ok:
                return {"ok": False, "error": "chain_broken"}
            for iid in st.order:
                if iid in st.status:
                    continue
                exp = tk.parse_ts(st.items[iid].get("expires_at"))
                if exp is None or n >= exp:
                    _append_status_locked(e, iid, "EXPIRED", None, None, None, n)
                    done.append(iid)
        return {"ok": True, "expired": done}
    except _ChainBroken:
        return {"ok": False, "error": "chain_broken"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def list_items(eng: Union[str, Path, None], *, signer_key_id: Optional[str], now: Optional[datetime] = None,
               include_done: bool = False) -> Dict[str, Any]:
    e = _eng(eng)
    if e is None:
        return {"ok": False, "error": "bad_value"}
    n = _now(now)
    try:
        expire(e, now=n)
        st = _State(e)
        cards = _cards(st, signer_key_id, n, include_done)
        # "N waiting for you" = cards that still need a decision (approved cards wait for a run, not a person).
        pending = sum(1 for c in cards if c["state"] == "pending" and c["expires_in_s"] > 0)
        waiting = sum(1 for c in cards if c["state"] == "waiting_second" and c["expires_in_s"] > 0)
        reason = "ok" if st.ok else (st.q_reason if not st.q_ok else st.d_reason)
        # open_cards: places taken under the cap (also approved cards still waiting to run), same rule as propose.
        return {"ok": True, "cap": PENDING_CAP, "pending_cards": pending, "waiting_second": waiting,
                "open_cards": len(_open_card_ids(st, n)), "chain": {"ok": st.ok, "reason": reason}, "cards": cards}
    except Exception:
        return {"ok": False, "error": "io_error"}


def counts(eng: Union[str, Path, None], now: Optional[datetime] = None) -> Dict[str, int]:
    """``{"pending_cards", "waiting_second", "cap"}`` without writing anything (status.json, views)."""
    try:
        e = _eng(eng)
        if e is None or not queue_path(e).exists():
            return {"pending_cards": 0, "waiting_second": 0, "cap": PENDING_CAP}
        n = _now(now)
        st = _State(e)
        cards = _cards(st, None, n, False)
        live = [c for c in cards if c["expires_in_s"] > 0]
        return {"pending_cards": sum(1 for c in live if c["state"] == "pending"),
                "waiting_second": sum(1 for c in live if c["state"] == "waiting_second"), "cap": PENDING_CAP}
    except Exception:
        return {"pending_cards": 0, "waiting_second": 0, "cap": PENDING_CAP}


def pending_card_ids(eng: Union[str, Path, None], now: Optional[datetime] = None) -> List[str]:
    """Ids of unexpired cards still waiting for a person's decision, without writing anything (Wave 4: the watch
    child notifies the first person when this list gains a card). Empty on any error."""
    try:
        e = _eng(eng)
        if e is None or not queue_path(e).exists():
            return []
        cards = _cards(_State(e), None, _now(now), False)
        return sorted(str(c["card_id"]) for c in cards if c["state"] == "pending" and c["expires_in_s"] > 0)
    except Exception:
        return []


def propose(eng: Union[str, Path, None], *, run_id: str, source: str, action_id: str, asset: Optional[str],
            args: Dict[str, Any], tier: int, risk: str, approval_path: str, executable: bool,
            not_executable_key: Optional[str], card: Dict[str, Any], cites: Optional[List[str]] = None,
            evidence_ids: Optional[List[str]] = None, record_id: Optional[str] = None,
            external_id: Optional[str] = None, now: Optional[datetime] = None,
            detail: Optional[Dict[str, Any]] = None, expires_s: Optional[int] = None) -> Dict[str, Any]:
    """Append one proposal (the only thing the swarm may add). Batches similar Tier-2 items, refuses an
    11th waiting card (``queue_full``) and never adds the same step twice while one is waiting.
    ``expires_s`` (Wave C, LIVE cards only): a shorter expiry than the tier default (60 s .. tier default)."""
    e = _eng(eng)
    if e is None:
        return {"ok": False, "error": "bad_value"}
    try:
        if action_id not in actions.REGISTRY or source not in ("swarm", "agent-loop") \
                or approval_path not in APPROVAL_PATHS or risk not in ("R0", "R1", "R2", "R3"):
            return {"ok": False, "error": "bad_value"}
        tier = int(tier)
        if tier not in (2, 3):
            return {"ok": False, "error": "bad_value"}
        if approval_path == "recommendation" and executable:
            return {"ok": False, "error": "bad_value"}
        if tier == 3 and approval_path not in ("two_people", "recommendation"):
            return {"ok": False, "error": "bad_value"}
        if asset is not None:
            asset = str(ipaddress.IPv4Address(str(asset)))
        life_s = EXPIRY_S[tier]
        if expires_s is not None:
            if action_id not in LIVE_ACTIONS or isinstance(expires_s, bool) or not isinstance(expires_s, int) \
                    or not 60 <= expires_s <= EXPIRY_S[tier]:
                return {"ok": False, "error": "bad_value"}
            life_s = expires_s
        sha = tk.args_sha256(action_id, asset, args)
        n = _now(now).replace(microsecond=0)
        with _lock(e):
            st = _State(e)
            if not st.q_ok:
                return {"ok": False, "error": "chain_broken"}
            if len(st.q_recs) >= MAX_LINES - STATUS_HEADROOM:
                return {"ok": False, "error": "queue_full"}       # status lines must always still fit
            for iid in st.order:
                # A person said no to exactly this step recently: do not ask again (design 4).
                it = st.items[iid]
                stl = st.status.get(iid) or {}
                cool = DECLINED_COOLDOWN_S.get(str(stl.get("status")))
                if cool and it.get("action_id") == action_id and it.get("asset") == asset \
                        and it.get("argsSha256") == sha:
                    at = tk.parse_ts(stl.get("ts"))
                    if at is not None and n < at + timedelta(seconds=cool):
                        return {"ok": True, "item_id": iid, "card_id": it.get("card_id"), "duplicate": True,
                                "declined": True, "batched": False}
            key_live = {}
            for iid in st.order:
                s, _r = st.item_state(iid, None)
                it = st.items[iid]
                exp = tk.parse_ts(it.get("expires_at"))
                if s in NON_TERMINAL and exp is not None and n < exp:
                    key_live[iid] = it
                    if external_id and it.get("external_id") == external_id:
                        return {"ok": False, "error": "duplicate_id"}
                    # Wave 5 integration: a waiting recommendation does not swallow the same step once it became
                    # executable (e.g. after the owner's key ceremony); the new item gets its own card.
                    if it.get("action_id") == action_id and it.get("asset") == asset and it.get("argsSha256") == sha \
                            and bool(it.get("executable")) == bool(executable) \
                            and it.get("approval_path") == approval_path:
                        return {"ok": True, "item_id": iid, "card_id": it.get("card_id"), "duplicate": True,
                                "batched": False}
            card_id = None
            # Wave 5: a catalogue / patch step always gets its own card (its exact command is shown).
            if tier == 2 and action_id not in CEREMONY_EXEC_ACTIONS:
                sizes: Dict[str, int] = {}
                for it in key_live.values():
                    sizes[str(it.get("card_id"))] = sizes.get(str(it.get("card_id")), 0) + 1
                for it in key_live.values():
                    cid = str(it.get("card_id"))
                    if (it.get("action_id") == action_id and it.get("tier") == 2
                            and it.get("approval_path") == approval_path and it.get("run_id") == run_id
                            and it.get("source") == source and sizes.get(cid, 0) < BATCH_MAX
                            and all(st.item_state(i, None)[0] == "pending" and not st.tickets.get(i)
                                    for i, x in key_live.items() if x.get("card_id") == cid)):
                        card_id = cid
                        break
            if card_id is None:
                if len(_open_card_ids(st, n)) >= PENDING_CAP:
                    return {"ok": False, "error": "queue_full"}
                card_id = "C-" + secrets.token_hex(4)
            batched = card_id in {str(it.get("card_id")) for it in key_live.values()}

            def build(seq: int, _prev: str) -> Dict[str, Any]:
                rec = {"schema": QUEUE_SCHEMA, "seq": seq, "id": f"Q-{seq:06d}-{secrets.token_hex(4)}",
                       "ts": _iso(n), "kind": "proposal", "run_id": str(run_id or ""), "source": source,
                       "card_id": card_id, "action_id": action_id, "asset": asset, "args": args,
                       "argsSha256": sha, "tier": tier, "risk": risk, "approval_path": approval_path,
                       "executable": bool(executable), "not_executable_key": not_executable_key,
                       "card": card, "cites": list(cites or [])[:20], "evidence_ids": list(evidence_ids or [])[:20],
                       "created_at": _iso(n), "expires_at": _iso(n + timedelta(seconds=life_s))}
                if record_id:
                    rec["record_id"] = str(record_id)
                if external_id:
                    rec["external_id"] = str(external_id)[:120]
                if isinstance(detail, dict) and detail.get("kind") in DETAIL_KINDS:
                    rec["detail"] = _clean_detail(detail)
                return rec

            rec = _append_locked(queue_path(e), build)
            return {"ok": True, "item_id": rec["id"], "card_id": card_id, "duplicate": False, "batched": batched}
    except _ChainBroken:
        return {"ok": False, "error": "chain_broken"}
    except _Full:
        return {"ok": False, "error": "queue_full"}
    except (ValueError, TypeError):
        return {"ok": False, "error": "bad_value"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _append_status_locked(e: Path, item_id: str, status: str, ticket_id: Optional[str], reason_key: Optional[str],
                          outcome_record: Optional[str], now: datetime) -> Dict[str, Any]:
    def build(seq: int, _prev: str) -> Dict[str, Any]:
        return {"schema": QUEUE_SCHEMA, "seq": seq, "id": f"Q-{seq:06d}-{secrets.token_hex(4)}", "ts": _iso(now),
                "kind": "status", "item_id": item_id, "status": status, "ticket_id": ticket_id,
                "reason_key": reason_key, "outcome_record": outcome_record}
    return _append_locked(queue_path(e), build)


def write_status(eng: Union[str, Path], item_id: str, status: str, *, ticket_id: Optional[str] = None,
                 reason_key: Optional[str] = None, outcome_record: Optional[str] = None,
                 now: Optional[datetime] = None) -> Dict[str, Any]:
    """Record what happened to one item (the consumer). A second status for the same item is refused."""
    e = _eng(eng)
    if e is None or status not in STATUSES:
        return {"ok": False, "error": "bad_value"}
    try:
        with _lock(e):
            st = _State(e)
            if not st.q_ok:
                return {"ok": False, "error": "chain_broken"}
            if item_id not in st.items:
                return {"ok": False, "error": "not_found"}
            prev = st.status.get(item_id)
            if prev is not None:
                # Only the final line of a claimed step, with the same ticket, may follow a CLAIMED line.
                if not (prev.get("status") == "CLAIMED" and status in FINAL_AFTER_CLAIM
                        and ticket_id and prev.get("ticket_id") == ticket_id):
                    return {"ok": False, "error": "not_pending"}
            elif status == "CLAIMED" and not ticket_id:
                return {"ok": False, "error": "bad_value"}
            elif ticket_id and ticket_id in st.used:
                return {"ok": False, "error": "not_pending"}
            rec = _append_status_locked(e, item_id, status, ticket_id, reason_key, outcome_record, _now(now))
            return {"ok": True, "id": rec["id"]}
    except _ChainBroken:
        return {"ok": False, "error": "chain_broken"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def claim(eng: Union[str, Path], item_id: str, ticket_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Mark an approved item as being run, BEFORE it runs (its ticket is then used, whatever happens next).
    The caller may run the step only when this returns ``ok``."""
    if not isinstance(ticket_id, str) or not ticket_id:
        return {"ok": False, "error": "bad_value"}
    return write_status(eng, item_id, "CLAIMED", ticket_id=ticket_id, now=now)


def closed_cards(eng: Union[str, Path]) -> Dict[str, str]:
    """``{card_id: STATUS}`` for cards whose every item has a final status line (``DONE``, ``EXPIRED``,
    ``REJECTED``, ``SKIPPED``, ``REFUSED``, ``FAILED``, ``APPROVED_LATER``, ``CLAIMED``); the most telling one wins
    (DONE first). Read-only; ``{}`` on any doubt."""
    try:
        snap = snapshot(eng)
        by_card: Dict[str, List[Optional[str]]] = {}
        for iid, it in snap["items"].items():
            cid = it.get("card_id")
            if isinstance(cid, str):
                by_card.setdefault(cid, []).append((snap["status"].get(iid) or {}).get("status"))
        out: Dict[str, str] = {}
        for cid, sts in by_card.items():
            if any(s is None for s in sts):
                continue
            for s in ("DONE", "CLAIMED", "APPROVED_LATER", "REJECTED", "REFUSED", "FAILED", "SKIPPED", "EXPIRED"):
                if s in sts:
                    out[cid] = s
                    break
        return out
    except Exception:
        return {}


def snapshot(eng: Union[str, Path]) -> Dict[str, Any]:
    """Read-only view for the consumer: items, status lines, tickets, used ticket ids and chain state."""
    e = Path(eng)
    st = _State(e)
    return {"ok": st.ok, "q_ok": st.q_ok, "d_ok": st.d_ok, "items": st.items, "order": list(st.order),
            "status": st.status, "tickets": st.tickets, "used": set(st.used), "state": st}


def _write_ticket_locked(e: Path, signer: Any, *, kind: str, item: Dict[str, Any], decision: str,
                         approvers: List[Dict[str, Any]], now: datetime) -> Dict[str, Any]:
    eid = engagement_id(e)

    def build(seq: int, _prev: str) -> Dict[str, Any]:
        return tk.build_ticket(signer, seq=seq, kind=kind, item=item, decision=decision, approvers=approvers,
                               engagement_id=eid, now=now)
    return _append_locked(decisions_path(e), build)


def _clean_name(name: Any) -> str:
    return " ".join(str(name or "").split())[:120]


def _live_first_unrecorded(e: Path, st: Any, item_id: str) -> bool:
    """A LIVE item waiting for the second person whose latest first-approval ticket has no device-bound record."""
    try:
        if st.items[item_id].get("action_id") not in LIVE_ACTIONS:
            return False
        last = st.latest_ticket(item_id)
        if last is None or last.get("kind") != "first_approval":
            return False
        from axoltek.swarm import cosign
        return not cosign.first_recorded(e, item_id, last.get("ticket_id"))
    except Exception:
        return False


def decide(eng: Union[str, Path, None], card_id: Any, decision: Any, *, approver: Any, signer: Any,
           now: Optional[datetime] = None) -> Dict[str, Any]:
    """A person's decision on one card, written as signed tickets (one per item)."""
    e = _eng(eng)
    if e is None:
        return {"ok": False, "error": "bad_value"}
    if not isinstance(card_id, str) or not _CARD_ID.fullmatch(card_id):
        return {"ok": False, "error": "not_found"}
    decision = str(decision or "").upper().strip()
    if decision not in ("APPROVE", "REJECT", "SKIP"):
        return {"ok": False, "error": "bad_value"}
    if not isinstance(signer, tk.SessionSigner):
        return {"ok": False, "error": "io_error"}
    n = _now(now).replace(microsecond=0)
    name = _clean_name(approver)
    if decision == "APPROVE" and not tk.is_real_name(name):
        return {"ok": False, "error": "name_required"}
    if decision != "APPROVE" and not tk.is_real_name(name):
        name = tk.NO_NAME_LABEL
    try:
        expire(e, now=n)
        with _lock(e):
            st = _State(e)
            if not st.ok:
                return {"ok": False, "error": "chain_broken"}
            iids = [i for i in st.order if st.items[i].get("card_id") == card_id]
            if not iids:
                return {"ok": False, "error": "not_found"}
            states = [st.item_state(i, signer.key_id)[0] for i in iids]
            if all(s == "expired" for s in states):
                return {"ok": False, "error": "expired"}
            open_iids = [i for i, s in zip(iids, states) if s == "pending"]
            first = st.items[iids[0]]
            tier = int(first.get("tier") or 0)
            if decision == "APPROVE" and "waiting_second" in states:
                # A LIVE card whose device-bound first approval was never recorded (e.g. the record was refused
                # after the queue line was written) may be approved again; any other second APPROVE is refused.
                redo = [i for i, s in zip(iids, states) if s == "waiting_second" and _live_first_unrecorded(e, st, i)]
                if not redo or len(redo) != sum(1 for s in states if s == "waiting_second"):
                    return {"ok": False, "error": "not_pending"}
                open_iids = redo
            if not open_iids and not (decision != "APPROVE" and any(s in NON_TERMINAL for s in states)):
                return {"ok": False, "error": "not_pending"}
            if decision != "APPROVE":
                targets = [i for i, s in zip(iids, states) if s in NON_TERMINAL]
                # A skip / reject needs no name; the record then says "gui" (never a made-up person).
                appr = [{"name": name, "via": "gui", "at": _iso(n)}]
                ids = []
                for i in targets:
                    t = _write_ticket_locked(e, signer, kind="decision", item=st.items[i], decision=decision,
                                             approvers=appr, now=n)
                    _append_status_locked(e, i, "REJECTED" if decision == "REJECT" else "SKIPPED",
                                          t["ticket_id"], None, None, n)
                    ids.append(t["ticket_id"])
                return {"ok": True, "state": "rejected" if decision == "REJECT" else "skipped", "ticket_ids": ids}
            if not first.get("executable") or first.get("approval_path") == "recommendation":
                return {"ok": False, "error": "not_executable"}
            appr = [{"name": name, "via": "gui", "at": _iso(n)}]
            if tier >= 3:
                t = _write_ticket_locked(e, signer, kind="first_approval", item=st.items[open_iids[0]],
                                         decision="APPROVE", approvers=appr, now=n)
                return {"ok": True, "state": "waiting_second", "ticket_ids": [t["ticket_id"]]}
            ids = []
            for i in open_iids:
                t = _write_ticket_locked(e, signer, kind="decision", item=st.items[i], decision="APPROVE",
                                         approvers=appr, now=n)
                ids.append(t["ticket_id"])
            return {"ok": True, "state": "approved", "ticket_ids": ids}
    except _ChainBroken:
        return {"ok": False, "error": "chain_broken"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def finalize_cosigned(eng: Union[str, Path, None], *, signer: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Write the final two-person ticket for every Tier-3 card whose phone confirmation arrived.

    Adds no human act of its own: both people already acted (GUI + phone). Idempotent."""
    e = _eng(eng)
    if e is None:
        return {"ok": False, "error": "bad_value"}
    if not isinstance(signer, tk.SessionSigner):
        return {"ok": True, "finalized": []}
    n = _now(now).replace(microsecond=0)
    try:
        if not queue_path(e).exists():
            return {"ok": True, "finalized": []}
        from axoltek.swarm import cosign
        done: List[str] = []
        with _lock(e):
            st = _State(e)
            if not st.ok:
                return {"ok": False, "error": "chain_broken"}
            for iid in st.order:
                s, _r = st.item_state(iid, signer.key_id)
                if s != "waiting_second":
                    continue
                item = st.items[iid]
                fa = st.latest_ticket(iid, signer.key_id, kinds=("first_approval",))
                if fa is None or not fa.get("approvers"):
                    continue
                conf = cosign.confirmed_record(e, str(item.get("card_id")), now=n)
                if not conf:
                    continue
                # The phone agreement must answer exactly THIS first approval (same ticket, same person) and may
                # be used for one final ticket only.
                if conf.get("first_ticket_id") != fa.get("ticket_id") \
                        or tk.name_key(conf.get("first_approver")) != tk.name_key(fa["approvers"][0].get("name")):
                    continue
                if any(isinstance(a, dict) and a.get("cosign_id") == conf["cosign_id"]
                       for ts in st.tickets.values() for t in ts for a in (t.get("approvers") or [])):
                    continue
                first = dict(fa["approvers"][0])
                second = {"name": conf["name"], "via": "phone-link", "approver_id": conf["approver_id"],
                          "cosign_id": conf["cosign_id"], "first_ticket_id": fa.get("ticket_id"), "at": conf["at"]}
                if tk.name_key(first.get("name")) == tk.name_key(second["name"]):
                    continue
                if not cosign.verify_confirmation(e, conf["cosign_id"], card_id=str(item.get("card_id")),
                                                  first_ticket_id=str(fa.get("ticket_id"))):
                    continue
                _write_ticket_locked(e, signer, kind="decision", item=item, decision="APPROVE",
                                     approvers=[first, second], now=n)
                done.append(str(item.get("card_id")))
        return {"ok": True, "finalized": done}
    except _ChainBroken:
        return {"ok": False, "error": "chain_broken"}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ----------------------------------------------------------------------------- legacy submissions ---
#: Fields a submitted proposal may never set (the server / code decides them).
SERVER_ONLY_FIELDS = ("eng_dir", "engagementDir", "engagement_dir", "policy_usage", "human_action", "approvers",
                      "decidedBy", "decidedAt", "decidedVia", "decision", "approval_path", "executable",
                      "argsSha256", "card_id", "item_id", "run_id", "status", "ticket", "ticket_id")
_PROBE_NAMES = {"HTTP-GET": "PROBE-HTTP-GET", "HTTP-ENUM": "PROBE-HTTP-GET", "SMB-NEGOTIATE": "PROBE-SMB-NEGOTIATE",
                "SMB-ENUMERATION": "PROBE-SMB-NEGOTIATE"}


def _strings(value: Any, depth: int = 0):
    if depth > 4:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in list(value.items())[:100]:
            yield str(k)
            yield from _strings(v, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in list(value)[:100]:
            yield from _strings(v, depth + 1)


def _external_action(p: Dict[str, Any]) -> Tuple[Optional[str], Dict[str, Any]]:
    """Registry action and canonical args of a legacy proposal (fixed rules; unknown -> None)."""
    args = p.get("args") if isinstance(p.get("args"), dict) else {}
    texts = [s.upper() for s in _strings([p.get("tool"), p.get("task"), p.get("Task"), args, p.get("action_class")])]
    if any("T2-CRED-AUDIT" in s for s in texts):
        port = args.get("Port", args.get("port", 389))
        port = port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else 389
        return "CRED-AUDIT", {"port": port, "task": "T2-CRED-AUDIT-01"}
    pt = str(args.get("ProbeType") or args.get("probe_type") or args.get("probeType") or "").upper().strip()
    aid = _PROBE_NAMES.get(pt)
    if aid is None:
        # Any other tool is a catalogue command: written down for a person, never run before the owner's
        # catalogue-signing key ceremony (owner decision 6). The args are bound by their hash only.
        tool = re.sub(r"[^A-Za-z0-9_.:-]", "", str(p.get("tool") or ""))[:80]
        if not tool:
            return None, {}
        from axoltek.trust.keys import canonical_json
        try:
            ah = hashlib.sha256(canonical_json(args)).hexdigest()
        except Exception:
            return None, {}
        return "CATALOGUE-T2-COMMAND", {"tool": tool, "args_sha256": ah}
    port = args.get("Port", args.get("port"))
    if isinstance(port, str) and port.strip().isdigit():
        port = int(port.strip())
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        port = 445 if aid == "PROBE-SMB-NEGOTIATE" else 80
    return aid, {"port": port, "probe_type": PROBE_TYPES[aid]}


def inventory_host(eng: Union[str, Path], ip: str) -> Optional[Dict[str, Any]]:
    """The raw inventory record of ``ip`` (``assets/inventory.json``), or None. Never raises."""
    try:
        p = Path(eng) / "assets" / "inventory.json"
        if not p.is_file() or p.stat().st_size > MAX_BYTES:
            return None
        raw = json.loads(p.read_text(encoding="utf-8-sig"))
        hosts = raw.get("hosts", []) if isinstance(raw, dict) else raw
        for h in hosts if isinstance(hosts, list) else []:
            if isinstance(h, dict) and str(h.get("ip") or h.get("target") or "").strip() == ip:
                return h
    except Exception:
        return None
    return None


def asset_never_touch(eng: Union[str, Path], ip: str) -> bool:
    """Never-touch from the device's inventory record (role, host name, flags), not from the bare address.
    A device without an inventory record is classified by its address only (the gates refuse unknown devices
    anyway). Fails closed."""
    from axoltek.swarm.warden import never_touch_asset
    try:
        return bool(never_touch_asset(inventory_host(eng, ip) or {"ip": ip}))
    except Exception:
        return True


def submit_external(eng: Union[str, Path, None], proposal: Any, *, now: Optional[datetime] = None,
                    policy: Any = None) -> Dict[str, Any]:
    """Legacy ``/api/hitl/submit-proposal`` (and the agent loop): into the queue as ``source: agent-loop``.

    Server-only fields are dropped, the step is mapped to a registry action by fixed rules, the tier can only
    go up from the code's own value (labels never lower it), and the args hash is computed here."""
    e = _eng(eng)
    if e is None or not isinstance(proposal, dict):
        return {"ok": False, "error": "bad_value"}
    try:
        p = {k: v for k, v in proposal.items() if k not in SERVER_ONLY_FIELDS}
        ext = str(p.get("id") or "").strip()[:120]
        if not ext:
            return {"ok": False, "error": "bad_value"}
        aid, args = _external_action(p)
        if aid is None:
            return {"ok": False, "error": "bad_value"}
        try:
            asset = str(ipaddress.IPv4Address(str(p.get("target") or "").strip()))
        except ValueError:
            return {"ok": False, "error": "bad_value"}
        spec = actions.REGISTRY[aid]
        tier = spec.tier
        rc = str(p.get("risk_class") or "").strip().upper()
        if rc not in ("R0", "R1", "R2"):
            tier = 3                         # R3, missing or unknown risk: two people (fail closed)
        lab = p.get("tier")
        if isinstance(lab, int) and not isinstance(lab, bool) and lab >= 3:
            tier = 3
        if any(re.search(r"(?<![A-Za-z0-9])T3[-_]", s, re.IGNORECASE) for s in _strings(
                [p.get("tool"), p.get("task"), p.get("Task"), p.get("args"), p.get("action_class")])):
            tier = 3
        nt = asset_never_touch(e, asset)
        if nt:
            tier = 3
        tier = min(3, max(2, tier))
        if aid == "CATALOGUE-T2-COMMAND" and tier >= 3:
            aid = "CATALOGUE-T3-COMMAND"
        cls = classify(aid, tier, policy, asset)
        why = "auth_service" if aid == "CRED-AUDIT" else ("never_touch" if tier >= 3 and nt else "agent_proposal")
        card = build_card(aid, asset, port=args.get("port"), why=why, approval_path=cls["approval_path"])
        res = propose(e, run_id="", source="agent-loop", action_id=aid, asset=asset, args=args, tier=tier,
                      risk="R3" if tier >= 3 else "R2", card=card, external_id=ext, now=now, **cls)
        if not res.get("ok"):
            return res
        if res.get("duplicate"):
            return {"ok": False, "error": "duplicate_id"}
        return {"ok": True, "item_id": res["item_id"], "card_id": res["card_id"], "needs_two": tier >= 3}
    except Exception:
        return {"ok": False, "error": "io_error"}

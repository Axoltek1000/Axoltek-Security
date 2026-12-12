# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Runs what people approved, and what a signed Tier-2 policy allows (docs/dev/SWARM-WAVE3-CONTRACT.md 3.4).

The Conductor calls :func:`consume` at the start of every cycle and before the run ends (it is also the whole
of ``python -m axoltek.swarm apply``). For every approved queue item the full gate chain runs again:

1. the ticket verifies against the **stdin key of this process only** (an older GUI session's ticket is not
   run: the card asks for approval again), for exactly this item, its run and its argument hash, unused and
   in time; a Tier-3 ticket also needs a confirmed phone link from a genuinely different second person;
2. the action is one of the two executable Tier-2 steps (the HTTP and SMB answer checks; catalogue commands
   and patches wait for the owner's key ceremony; the password-settings check stays a recommendation;
   live containment cards go to :mod:`axoltek.swarm.execution` and :mod:`axoltek.swarm.live_executor`);
3. scope, ownership, device window, never-touch, quarantine, STOP and Pause;
4. the run is attended and the owner is present (otherwise the item simply stays approved and waits);
5. the guard broker approves the exact step with the ticket;

then the item is CLAIMED in the queue (a status line, written under the queue lock, that marks its ticket
used) and only if that line was saved does the fixed executor run it; evidence is saved, ``intent`` +
``outcome`` records carry ``APPROVED_BY:[...]`` (or ``AUTO_POLICY:<sha>``), and the queue gets a final
``DONE`` / ``FAILED`` line. A claimed item without a final line (killed, Emergency Stop, disk full) shows as
"interrupted" and needs a new approval: a ticket can never run twice, not even across processes.

A Tier-3 card that is not a package or a live containment card is a recommendation only: a valid two-person
ticket records the decision (queue status ``APPROVED_LATER``, record ``swarm.msg.approved_later``) and nothing
runs. Live containment runs only through the two-device, war-room-sealed path of Wave C. Any doubt = nothing runs.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from axoltek.swarm import actions, hitl_queue
from axoltek.swarm.explain import message, refuse_key
from axoltek.swarm.roles import Halted, Intent, Result
from axoltek.trust import tickets as tk

#: Ticket problems after which the card stays waiting for a person (approve again), not refused.
REAPPROVE_REASONS = ("unknown_key",)


def _now(c: Any) -> datetime:
    fn = getattr(c, "now_fn", None)
    try:
        v = fn() if callable(fn) else None
        if isinstance(v, datetime) and v.tzinfo is not None:
            return v
    except Exception:
        pass
    return datetime.now(timezone.utc)


def trusted_keys(c: Any) -> Dict[str, Any]:
    tkey = getattr(c, "ticket_key", None)
    if isinstance(tkey, dict) and tkey.get("key_id") and tkey.get("public_key") is not None:
        return {tkey["key_id"]: tkey["public_key"]}
    return {}


def cosign_check(c: Any):
    def check(cosign_id: str, card_id: str) -> bool:
        from axoltek.swarm import cosign
        return cosign.verify_confirmation(c.eng, cosign_id, card_id=card_id) is True
    return check


def make_ticket_verifier(c: Any):
    """``verifier(ticket, args_sha256) -> (ok, reason, tier)`` for the guard broker (stdin key only).

    In this release only a Tier-2 ticket can ever verify here (Tier 3 is approval-only: a two-person ticket
    never unlocks a step), and never for a never-touch device or while the owner is away."""
    def verify(ticket: Any, sha: str) -> Tuple[bool, str, int]:
        trusted = trusted_keys(c)
        if not trusted or not isinstance(ticket, dict):
            return False, "unknown_key", 0
        snap = hitl_queue.snapshot(c.eng)
        if not snap["ok"]:
            return False, "malformed", 0
        item = snap["items"].get(ticket.get("item_id"))
        if item is None or item.get("argsSha256") != sha:
            return False, "args_mismatch", 0
        tier = int(item.get("tier") or 0)
        if tier != 2 or ticket.get("tier") != 2:
            return False, "tier_mismatch", tier
        if ticket.get("item_id") in snap["status"]:
            return False, "used", tier
        try:
            if c.ctx.never_touch(str(item.get("asset") or "")) or not present(c):
                return False, "malformed", tier
        except Exception:
            return False, "malformed", tier
        ok, why = tk.verify_ticket(ticket, trusted=trusted, item=item, used=snap["used"], now=_now(c),
                                   cosign_check=cosign_check(c), engagement_id=hitl_queue.engagement_id(c.eng))
        return ok, why, tier
    return verify


def present(c: Any) -> bool:
    """Attended run and owner present right now (owner decision 4 / contract 3.4). Fails closed."""
    try:
        if not bool(c.config.attended):
            return False
        if c.ai is not None:
            return c.ai.present() is True
        from axoltek.swarm.control import owner_present
        return owner_present(c.eng)
    except Exception:
        return False


def _names(ticket: Dict[str, Any]) -> List[str]:
    return [str(a.get("name")) for a in (ticket.get("approvers") or []) if isinstance(a, dict) and a.get("name")]


def _intent_for(item: Dict[str, Any]) -> Intent:
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    port = args.get("port")
    params: Dict[str, Any] = {}
    if isinstance(port, int) and not isinstance(port, bool):
        params["port"] = port
    asset = item.get("asset")
    why = (message("swarm.why.open_service", asset=asset or "", port=port if port is not None else "")
           if asset else None)
    return Intent(str(item.get("action_id")), "scout", asset=asset, subject=str(port or ""), priority=30,
                  why=why, params=params)


# --------------------------------------------------------------------------------------- dispatch ---
def dispatch(c: Any, it: Intent) -> Result:
    """Run ONE approved Tier-2 step through its fixed executor (no other code path, never an LLM command)."""
    from axoltek.swarm.executors import TIER2_PROBE_TYPES
    from axoltek.swarm.roles import probe_result
    ctx = c.ctx
    if it.action_id in TIER2_PROBE_TYPES:
        port = int(it.params["port"])
        resp = ctx.executors.probe(it.asset, port, TIER2_PROBE_TYPES[it.action_id], ctx.probe_timeout_s,
                                   halt=ctx.halt)
        if resp.get("status") == "STOPPED":
            raise Halted()
        return probe_result(ctx, it, resp)
    # CRED-AUDIT is never dispatched: the fixed T2-CRED-AUDIT-01 task reads only the computer running the app,
    # so it could not check the device a card names (it stays a recommendation; hitl_queue.EXECUTABLE_ACTIONS).
    return Result("refused", [], {"reason": "not_executable"})


def _verified(res: Result) -> bool:
    """The step's answer was received and saved as evidence (a person can open and check it)."""
    return bool(res.evidence_ids) and res.result in ("ok", "issue_found")


def record_run(c: Any, it: Intent, *, tier: int, human_action: str, data: Dict[str, Any],
               names: Optional[List[str]] = None, policy: bool = False) -> Tuple[Dict[str, Any], Result]:
    """Write the intent, dispatch, write the outcome (with ``data.verified``). Returns (outcome, result)."""
    ctx = c.ctx
    spec = actions.REGISTRY[it.action_id]
    intent_rec = ctx.add(kind="intent", role=it.role, status="PLANNED", asset=it.asset, action_id=it.action_id,
                         tier=tier, risk=spec.risk, human_action=human_action, why=it.why,
                         data={"subject": it.subject[:120], **data})
    try:
        res = dispatch(c, it)
    except Halted:
        raise
    except Exception as exc:
        res = Result("no_answer", [], {"error": type(exc).__name__})
    verified = _verified(res)
    if res.result == "quarantined":
        status = "QUARANTINED"
        ctx.counts["quarantined"] += 1
    elif res.result in ("ok", "issue_found"):
        status = "DONE"
    else:
        status = "FAILED"
    if policy:
        msg = message("swarm.msg.policy_done", asset=it.asset or "", action_key=spec.label_key)
    elif verified:
        msg = message("swarm.msg.approved_verified", asset=it.asset or "", action_key=spec.label_key)
    else:
        msg = message("swarm.msg.approved_done", asset=it.asset or "", action_key=spec.label_key,
                      names=", ".join(names or []))
    odata = {**dict(res.data), "result": res.result, "verified": verified, **data}
    if res.detail:
        odata["detail"] = res.detail
    rec = ctx.add(kind="outcome", role=it.role, status=status, producer=res.producer, asset=it.asset,
                  action_id=it.action_id, tier=tier, risk=spec.risk, human_action=human_action,
                  cites=[intent_rec["id"]], evidence_ids=list(res.evidence_ids), msg=msg, why=it.why, data=odata)
    if res.result == "issue_found" and it.asset:
        ctx.issues.append({"asset": it.asset, "action_id": it.action_id, "port": res.data.get("port"),
                           "record_id": rec["id"], "why": it.why, "evidence_ids": res.evidence_ids,
                           "detail": res.detail})
    return rec, res


# ---------------------------------------------------------------------------------------- gates ---
def gate_chain(c: Any, item: Dict[str, Any]) -> Optional[str]:
    """Re-run every gate for one approved Tier-2 item. Returns None (may run), ``"wait:<reason>"`` (keep it
    approved, try later) or a ``swarm.refuse.*`` suffix (refuse). Raises Halted on STOP."""
    w = c.warden
    aid = str(item.get("action_id"))
    if aid not in actions.REGISTRY:
        return "unknown_action"
    if aid in hitl_queue.CEREMONY_ACTIONS:
        return "ceremony_pending"
    if aid not in hitl_queue.EXECUTABLE_ACTIONS or not item.get("executable"):
        return "later_wave"
    try:
        ip = str(ipaddress.IPv4Address(str(item.get("asset") or "")))
    except ValueError:
        return "out_of_scope"
    if w.poll_stop() or w.halt.is_set():
        raise Halted()
    if w.paused():
        return "wait:paused"
    if c.ctx.no_network or w.no_network:
        return "wait:no_network"
    if not present(c):
        return "wait:" + ("owner_away" if c.config.attended else "unattended")
    if c.broker is None or not c.broker.is_ip_in_scope(ip):
        return "out_of_scope"
    if c.ctx.never_touch(ip) or hitl_queue.asset_never_touch(c.eng, ip):
        return "never_touch"
    why = w.device_issue(ip, c.ctx.hostname(ip))
    if why:
        return why if why not in ("outside_window",) else "wait:outside_window"
    if not w._owned(ip):
        return "not_owned"
    if w._is_quarantined(ip):
        return "quarantined"
    return None


def broker_ok(c: Any, item: Dict[str, Any], ticket: Dict[str, Any]) -> Optional[str]:
    """The guard broker approves exactly this step with the ticket. None = approved, else a refuse suffix."""
    from axoltek.guard.broker import ActionProposal, BrokerVerdict, RiskClass
    import secrets
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    tier = int(item.get("tier") or 2)
    prop = ActionProposal(id=f"PROP-Q-{secrets.token_hex(4)}", tool=f"swarm:{item.get('action_id')}",
                          target=str(item.get("asset")), args={"Action": item.get("action_id"), **args},
                          tier=tier, risk_class=RiskClass.R3 if tier >= 3 else RiskClass.R2, kind="catalog",
                          hypothesis_id=f"QUEUE-{item.get('id')}",
                          rationale="A person approved this step in the app (signed ticket).")
    auth = getattr(c.broker, "authorize", None)
    if not callable(auth):
        return "ticket_invalid"
    res = auth(prop, args_sha256=str(item.get("argsSha256")), ticket=ticket)
    v = res.verdict
    if v == BrokerVerdict.APPROVED:
        return None
    if v == BrokerVerdict.REJECTED_STOP:
        c.warden.halt.set()
        raise Halted()
    if v == BrokerVerdict.REJECTED_RATE_LIMIT:
        return "wait:rate_limit"
    if v == BrokerVerdict.REJECTED_SCOPE:
        return "out_of_scope"
    return "ticket_invalid"


# --------------------------------------------------------------------------------------- consume ---
def _once(c: Any, key: str) -> bool:
    seen = c.__dict__.setdefault("_consumer_noted", set())
    if key in seen:
        return False
    seen.add(key)
    return True


def _refuse_item(c: Any, item: Dict[str, Any], ticket_id: Optional[str], reason_key: str, tier: int) -> None:
    ctx = c.ctx
    aid = str(item.get("action_id"))
    hitl_queue.write_status(c.eng, str(item.get("id")), "REFUSED", ticket_id=ticket_id, reason_key=reason_key,
                            now=_now(c))
    ctx.counts["ticket_refused"] = ctx.counts.get("ticket_refused", 0) + 1
    ctx.add(kind="decision", role="conductor", status="REFUSED", asset=item.get("asset"),
            action_id=aid if aid in actions.REGISTRY else None, tier=tier, human_action="NONE",
            msg=message("swarm.msg.ticket_refused", asset=item.get("asset") or "", reason_key=reason_key),
            data={"reason_key": reason_key, "queue_item": str(item.get("id")), "ticket_id": ticket_id})


def _policy_ask_used(snap: Dict[str, Any], aid: str, since: Any) -> int:
    """How many ``policy_ask`` items of ``aid`` were claimed (run or interrupted) under the current policy."""
    n = 0
    for iid, it in snap["items"].items():
        if it.get("action_id") != aid or it.get("approval_path") != "policy_ask":
            continue
        claimed = [r for r in snap["state"].q_recs if r.get("kind") == "status" and r.get("item_id") == iid
                   and r.get("status") == "CLAIMED"]
        for r in claimed[:1]:
            ts = tk.parse_ts(r.get("ts"))
            if since is None or (ts is not None and ts >= since):
                n += 1
    return n


def policy_ask_limit_reached(c: Any, item: Dict[str, Any], snap: Dict[str, Any]) -> bool:
    """The signed policy says "asks one named person each time, at most N times": the N is enforced here."""
    if item.get("approval_path") != "policy_ask":
        return False
    pol = getattr(c, "policy", None)
    aid = str(item.get("action_id"))
    if pol is None or pol.mode(aid) not in ("ask", "auto"):
        return False                          # no policy now: the item stays a plain one-person approval
    try:
        limit = int(pol.limit(aid))
    except Exception:
        return True
    fresh = hitl_queue.snapshot(c.eng)          # claims made earlier in this same pass count too
    if not fresh["ok"]:
        return True
    return _policy_ask_used(fresh, aid, tk.parse_ts(getattr(pol, "issued_at", None))) >= limit


def consume(c: Any) -> Dict[str, int]:
    """One pass over the queue. Returns ``{"done", "refused", "later", "expired", "waiting"}``."""
    out = {"done": 0, "refused": 0, "later": 0, "expired": 0, "waiting": 0}
    eng = c.eng
    if not hitl_queue.queue_path(eng).exists():
        _verify_pending(c)
        return out
    ctx = c.ctx
    now = _now(c)
    from datetime import timedelta
    started = c.__dict__.setdefault("_consumer_started", now - timedelta(seconds=5))
    exp = hitl_queue.expire(eng, now=now)
    snap = hitl_queue.snapshot(eng)
    # Items that expired during this run, whoever wrote the line (the GUI's list also expires items while open).
    expired_ids = list(exp.get("expired") or [])
    for iid, stl in snap["status"].items():
        ts = tk.parse_ts(stl.get("ts"))
        if stl.get("status") == "EXPIRED" and ts is not None and ts >= started and iid not in expired_ids:
            expired_ids.append(iid)
    for iid in expired_ids:
        item = snap["items"].get(iid) or {}
        aid = str(item.get("action_id"))
        if aid in actions.REGISTRY and _once(c, "exp:" + iid):
            out["expired"] += 1
            ctx.counts["expired"] = ctx.counts.get("expired", 0) + 1
            ctx.add(kind="decision", role="conductor", status="INFO", asset=item.get("asset"), action_id=aid,
                    tier=int(item.get("tier") or 2), human_action="EXPIRED",
                    msg=message("swarm.msg.expired", asset=item.get("asset") or "",
                                action_key=actions.label_key(aid)),
                    data={"queue_item": iid})
    if not snap["ok"]:
        return out
    trusted = trusted_keys(c)
    key_id = next(iter(trusted), None)
    st = snap["state"]
    for iid in snap["order"]:
        if iid in snap["status"]:
            continue
        item = snap["items"][iid]
        aid = str(item.get("action_id"))
        if aid not in actions.REGISTRY:
            continue
        only_plan = getattr(c.config, "only_plan", None)
        if only_plan is not None:
            # "Run approved plan" for one containment plan: every other card waits for its own button press
            iargs = item.get("args") if isinstance(item.get("args"), dict) else {}
            if aid not in ("LIVE-CONTAINMENT", "LIVE-ROLLBACK") or iargs.get("plan_id") != only_plan:
                continue
        last = st.latest_ticket(iid)
        if last is None or last.get("decision") != "APPROVE":
            continue
        tier = int(item.get("tier") or 2)
        if key_id is None:
            continue                                   # no session key: nothing can be checked or run
        if last.get("key_id") != key_id:
            if _once(c, "reapp:" + iid):
                ctx.add(kind="decision", role="conductor", status="INFO", asset=item.get("asset"), action_id=aid,
                        tier=tier, human_action="NONE",
                        msg=message("swarm.msg.reapproval_needed", asset=item.get("asset") or ""),
                        data={"queue_item": iid, "reason_key": "swarm.ticket.unknown_key"})
            continue
        if last.get("kind") == "first_approval":
            if _once(c, "wait2:" + iid):
                ctx.add(kind="decision", role="conductor", status="INFO", asset=item.get("asset"), action_id=aid,
                        tier=tier, human_action="NONE",
                        msg=message("swarm.msg.waiting_second", asset=item.get("asset") or "",
                                    action_key=actions.label_key(aid)),
                        data={"queue_item": iid})
            continue
        ok, why = tk.verify_ticket(last, trusted=trusted, item=item, used=snap["used"], now=now,
                                   cosign_check=cosign_check(c), engagement_id=hitl_queue.engagement_id(eng))
        if not ok:
            if why in REAPPROVE_REASONS:
                continue
            _refuse_item(c, item, last.get("ticket_id"), "swarm.ticket." + why, tier)
            out["refused"] += 1
            continue
        names = _names(last)
        human = _approved_by(names)
        from axoltek.swarm import execution
        if execution.handles(aid):
            # Wave 5: catalogue / patch / rollback steps (apply --attended only) and two-person package release.
            execution.handle(c, item, last, names, human, now, out, snap)
            continue
        if tier >= 3:
            # Owner decision: a Tier-3 recommendation is never dispatched from here. Two genuinely different people
            # agreed, so the decision is recorded and the card stays a recommendation (nothing runs).
            res = hitl_queue.write_status(eng, iid, "APPROVED_LATER", ticket_id=last.get("ticket_id"),
                                          reason_key="swarm.refuse.recommendation_only", now=now)
            if res.get("ok"):
                out["later"] += 1
                ctx.add(kind="decision", role="conductor", status="RECOMMENDED", asset=item.get("asset"),
                        action_id=aid, tier=3, risk=actions.REGISTRY[aid].risk, human_action=human,
                        msg=message("swarm.msg.approved_later", asset=item.get("asset") or "",
                                    action_key=actions.label_key(aid), names=", ".join(names)),
                        data={"queue_item": iid, "ticket_id": last.get("ticket_id"),
                              "reason_key": "swarm.refuse.recommendation_only"})
            continue
        gate = gate_chain(c, item)
        if gate is not None and gate.startswith("wait:"):
            reason = gate[5:]
            out["waiting"] += 1
            if _once(c, f"waiting:{iid}:{reason}"):
                ctx.add(kind="decision", role="conductor", status="INFO", asset=item.get("asset"), action_id=aid,
                        tier=tier, human_action="NONE",
                        msg=message("swarm.msg.approved_waiting", asset=item.get("asset") or "",
                                    reason_key=refuse_key(reason)),
                        data={"queue_item": iid, "reason_key": refuse_key(reason)})
            continue
        if gate is None and policy_ask_limit_reached(c, item, snap):
            gate = "policy_limit"
        if gate is None:
            gate = broker_ok(c, item, last)
            if gate is not None and gate.startswith("wait:"):
                out["waiting"] += 1
                continue
        if gate is not None:
            _refuse_item(c, item, last.get("ticket_id"), refuse_key(gate), tier)
            out["refused"] += 1
            continue
        if c.warden.poll_stop():
            raise Halted()
        # Claim BEFORE running: the ticket is recorded as used in the queue file first. If that line cannot be
        # saved, nothing runs (the card stays approved and is tried again later).
        cl = hitl_queue.claim(eng, iid, str(last.get("ticket_id")), now=now)
        if not cl.get("ok"):
            rel = getattr(c.broker, "release_ticket", None)
            if callable(rel):
                rel(last.get("ticket_id"))            # nothing ran: the next pass may try again
            out["waiting"] += 1
            continue
        it = _intent_for(item)
        rec, res = record_run(c, it, tier=tier, human_action=human, names=names,
                              data={"ticket_id": last.get("ticket_id"), "queue_item": iid})
        # The final line; if it cannot be written the item stays "claimed" (= interrupted, ticket used), never
        # refused and never run again.
        hitl_queue.write_status(eng, iid, "DONE" if res.result in ("ok", "issue_found", "quarantined") else "FAILED",
                                ticket_id=last.get("ticket_id"), outcome_record=rec["id"], now=now)
        ctx.counts["approved_done"] = ctx.counts.get("approved_done", 0) + 1
        out["done"] += 1
    _verify_pending(c)
    return out


def _verify_pending(c: Any) -> None:
    """The Verifier also checks again any finished fix that has no check yet (contract 8.4); attended apply only."""
    if getattr(c.config, "apply_only", False) and getattr(c.config, "attended", False):
        try:
            from axoltek.swarm import execution as _exec
            _exec.verify_pending(c)
        except Exception:
            pass


def _approved_by(names: List[str]) -> str:
    from axoltek.agent.loop import HumanAction
    return HumanAction.approved_by(names)


# ------------------------------------------------------------------------------- queue a proposal ---
def queue_step(c: Any, it: Intent, reason: str, tier: int) -> Optional[Dict[str, Any]]:
    """Add a Conductor recommendation to the "Needs your OK" queue (no blackboard change). None = not queued."""
    aid = it.action_id
    if aid not in actions.REGISTRY or reason == "quarantined":
        return None
    if aid not in hitl_queue.EXECUTABLE_ACTIONS + hitl_queue.CEREMONY_ACTIONS + hitl_queue.LATER_WAVE_ACTIONS:
        return None
    try:
        asset = str(ipaddress.IPv4Address(str(it.asset))) if it.asset else None
    except ValueError:
        return None
    if asset is None and aid in hitl_queue.EXECUTABLE_ACTIONS:
        return None
    tier = min(3, max(2, int(tier), actions.REGISTRY[aid].tier))
    if asset and (c.ctx.never_touch(asset) or hitl_queue.asset_never_touch(c.eng, asset)):
        tier = 3
    port = it.params.get("port")
    if aid in hitl_queue.CEREMONY_ACTIONS and asset:
        # Wave 5 (contract 8.1): a Hardener fix becomes a catalogue card (exact command, checks and undo step;
        # AUTO-PATCH through the update-ring gate). No catalogue entry fits -> the plain recommendation card below.
        try:
            from axoltek.swarm import hardener_exec
            res = hardener_exec.queue_proposal(c, it, tier)
        except Exception:
            res = None
        if isinstance(res, dict):
            if res.get("ok") and not res.get("duplicate"):
                c.ctx.counts["queued"] = c.ctx.counts.get("queued", 0) + 1
            return res
    from axoltek.swarm.executors import TIER2_PROBE_TYPES
    if aid in TIER2_PROBE_TYPES:
        args: Dict[str, Any] = {"port": port, "probe_type": TIER2_PROBE_TYPES[aid]}
    elif aid == "CRED-AUDIT":
        args = {"port": port, "task": "T2-CRED-AUDIT-01"}          # recommendation only (never dispatched)
    else:
        args = {k: v for k, v in it.params.items() if k in ("port", "cve")}
    cls = hitl_queue.classify(aid, tier, getattr(c, "policy", None), asset)
    why = "kev_listed" if it.params.get("cve") else ("never_touch" if tier >= 3 and asset else
                                                     ("auth_service" if aid == "CRED-AUDIT" else "open_service"))
    try:
        card = hitl_queue.build_card(aid, asset, port=port, why=why, why_params={"cve": it.params.get("cve")},
                                     approval_path=cls["approval_path"])
    except Exception:
        return None
    res = hitl_queue.propose(c.eng, run_id=c.run_id, source="swarm", action_id=aid, asset=asset, args=args,
                             tier=tier, risk="R3" if tier >= 3 else "R2", card=card, cites=list(it.cites)[:20],
                             evidence_ids=list(it.evidence_ids)[:20], now=_now(c), **cls)
    if res.get("ok") and not res.get("duplicate"):
        c.ctx.counts["queued"] = c.ctx.counts.get("queued", 0) + 1
    return res


# ------------------------------------------------------------------------------ policy auto path ---
def policy_auto(c: Any, it: Intent, tier: int) -> Optional[int]:
    """Signed Tier-2 policy, mode ``auto``: run the step now when the run is attended and the owner present.

    Goes through AgentLoop.evaluate_and_log (guard broker + PolicyUsageStore.check_and_consume with the REAL
    persistent count, ai-decisions record with ``AUTO_POLICY`` and the usage anchor). Returns 1 when it ran,
    None when the step must go to the queue instead."""
    from axoltek.guard.broker import BrokerVerdict, RiskClass
    from axoltek.gate.policy_usage import policy_sha
    pol = getattr(c, "policy", None)
    aid = it.action_id
    if pol is None or tier != 2 or aid not in hitl_queue.EXECUTABLE_ACTIONS or not it.asset:
        return None
    if pol.mode(aid) != "auto" or not pol.allows_target(it.asset) or not present(c):
        return None
    item = {"action_id": aid, "asset": it.asset, "executable": True}
    gate = gate_chain(c, item)
    if gate is not None:
        return None
    t2 = pol.as_tier2_policy()
    if t2 is None or c.loop is None:
        return None
    c.loop.policy = t2
    port = it.params.get("port")
    hyp = {"id": f"SWARM-T2-{aid}-{it.asset}-{port}", "target": it.asset, "kind": "catalog",
           "producer": "deterministic", "tool": f"swarm:{aid}", "args": {"Action": aid, "Port": port},
           "risk_class": RiskClass.R2, "tier": 2, "action_class": aid,
           "rationale": f"Adaptive defence Tier-2 step {aid} allowed by the signed policy.",
           "expected_evidence": "evidence/swarm/"}
    try:
        res = c.loop.evaluate_and_log(hyp)
    finally:
        c.loop.policy = None
    if res.verdict == BrokerVerdict.REJECTED_STOP:
        c.warden.halt.set()
        raise Halted()
    if res.verdict != BrokerVerdict.APPROVED:
        return None                                   # limit reached, out of scope ...: a person decides
    sha = policy_sha(t2)
    from axoltek.agent.loop import HumanAction
    record_run(c, it, tier=2, human_action=HumanAction.auto_policy(sha), policy=True,
               data={"policy_sha": sha})
    c.ctx.counts["policy_done"] = c.ctx.counts.get("policy_done", 0) + 1
    return 1

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5: what happens to an APPROVED catalogue, patch, rollback or package card (docs/dev/SWARM-WAVE5-CONTRACT.md 2.6).

Called by :func:`axoltek.swarm.consumer.consume` after the signed ticket verified (stdin key only; Tier 3 with a
genuinely different second person by phone link). Two kinds of card:

* **Package cards** (``CONTAINMENT``, ``DECOY-DEPLOY``, Tier 3, two people): approving releases the prepared
  package (files a person carries out). Nothing on the network changes. The queue item ends ``DONE``.
* **Execution cards** (``CATALOGUE-T2-COMMAND``, ``CATALOGUE-T3-COMMAND``, ``AUTO-PATCH``, ``CATALOGUE-ROLLBACK``):
  run ONLY in ``python -m axoltek.swarm apply --attended`` with an execution backend (the app's "Do approved steps
  now"); a per-run pass leaves them approved and says so once (``swarm.exec.wait_apply``). Before anything runs:
  owner present, STOP / Pause, the owner's key ceremony active (catalogue signed by the ceremony key ONLY), this
  computer as the target, and :func:`axoltek.remediation.catalogue.prepare_tier2_execution` (audit stage,
  maintenance window, rollback, approval bound to the exact argv). The item is CLAIMED before the first step.
* **Live containment cards** (``LIVE-CONTAINMENT``, ``LIVE-ROLLBACK``, Wave C, Tier 3): also only in the attended
  pass, inside an active war-room seal, with both device-bound approvals verified for exactly this plan
  (:mod:`axoltek.swarm.cosign`); :func:`axoltek.swarm.live_executor.run_plan` checks every step again. Dry run
  unless the engagement's live mode is on.

Any doubt = nothing runs.
"""

from __future__ import annotations

import socket
from typing import Any, Dict, List, Optional

from axoltek.swarm import actions, hitl_queue
from axoltek.swarm.explain import message
from axoltek.swarm.roles import Halted

EXEC_ACTIONS = ("CATALOGUE-T2-COMMAND", "CATALOGUE-T3-COMMAND", "AUTO-PATCH", "CATALOGUE-ROLLBACK")
PACKAGE_ACTIONS = ("CONTAINMENT", "DECOY-DEPLOY")
PACKAGE_RELEASED = "package_released"
#: The signed Tier-2 policy class a step is checked against (an undo step counts as the fix it undoes).
POLICY_CLASS = {"CATALOGUE-ROLLBACK": "CATALOGUE-T2-COMMAND"}


#: Wave C live containment cards (run by :func:`_live` through :mod:`axoltek.swarm.live_executor`).
LIVE_ACTIONS = hitl_queue.LIVE_ACTIONS


def handles(aid: str) -> bool:
    return aid in EXEC_ACTIONS or aid in PACKAGE_ACTIONS or aid in LIVE_ACTIONS


def _once(c: Any, key: str) -> bool:
    seen = c.__dict__.setdefault("_w5_once", set())
    if key in seen:
        return False
    seen.add(key)
    return True


def local_addresses(c: Any) -> List[str]:
    """This computer's own addresses. Injectable (``executors.local_addresses``); no network traffic."""
    ex = getattr(c, "executors", None)
    given = getattr(ex, "local_addresses", None)
    if given is not None:
        return [str(a) for a in given]
    out = ["127.0.0.1", "::1"]
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.append(str(info[4][0]))
    except Exception:
        pass
    return out


def ceremony_root(c: Any) -> Any:
    ex = getattr(c, "executors", None)
    root = getattr(ex, "ceremony_root", None)
    if root is not None:
        return root
    from axoltek.trust.ceremony import default_root
    return default_root()


def catalogue_path(c: Any) -> Any:
    return getattr(getattr(c, "executors", None), "catalogue_path", None)


def ceremony_active(c: Any) -> bool:
    try:
        from axoltek.trust.ceremony import status
        return status(ceremony_root(c), catalogue_path=catalogue_path(c)).get("state") == "active"
    except Exception:
        return False


def _ctx_add(c: Any, item: Dict[str, Any], *, status: str, human: str, msg: Dict[str, Any],
             data: Dict[str, Any], kind: str = "decision") -> Optional[Dict[str, Any]]:
    aid = str(item.get("action_id"))
    try:
        return c.ctx.add(kind=kind, role="conductor", status=status, asset=item.get("asset"), action_id=aid,
                         tier=int(item.get("tier") or 2), risk=actions.REGISTRY[aid].risk, human_action=human,
                         msg=msg, data=data)
    except Exception:
        return None


def _refuse(c: Any, item: Dict[str, Any], ticket_id: Any, reason_key: str, human: str, now: Any,
            out: Dict[str, int], *, exec_record: bool = True) -> None:
    from axoltek.remediation import executor
    iid = str(item.get("id"))
    res = hitl_queue.write_status(c.eng, iid, "REFUSED", ticket_id=ticket_id, reason_key=reason_key, now=now)
    if not res.get("ok"):
        return
    if exec_record and item.get("action_id") in EXEC_ACTIONS:
        executor.refused(c.eng, item=dict(item, ticket_ids=[ticket_id] if ticket_id else []),
                         refuse_key=reason_key, human_action=human, now=now)
    out["refused"] += 1
    c.ctx.counts["ticket_refused"] = c.ctx.counts.get("ticket_refused", 0) + 1
    _ctx_add(c, item, status="REFUSED", human=human,
             msg=message("swarm.msg.refused", asset=item.get("asset") or "",
                         action_key=actions.label_key(str(item.get("action_id"))), reason_key=reason_key),
             data={"queue_item": iid, "ticket_id": ticket_id, "reason_key": reason_key})


def _wait(c: Any, item: Dict[str, Any], reason_key: str, out: Dict[str, int]) -> None:
    out["waiting"] += 1
    iid = str(item.get("id"))
    if _once(c, f"w5wait:{iid}:{reason_key}"):
        msg = (message("swarm.exec.wait_apply") if reason_key == "swarm.exec.wait_apply"
               else message("swarm.msg.approved_waiting", asset=item.get("asset") or "", reason_key=reason_key))
        _ctx_add(c, item, status="INFO", human="NONE", msg=msg, data={"queue_item": iid, "reason_key": reason_key})


# ------------------------------------------------------------------------------------------ packages ---
def _release_package(c: Any, item: Dict[str, Any], ticket: Dict[str, Any], names: List[str], human: str,
                     now: Any, out: Dict[str, int]) -> None:
    aid = str(item.get("action_id"))
    iid = str(item.get("id"))
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    cl = hitl_queue.claim(c.eng, iid, str(ticket.get("ticket_id")), now=now)
    if not cl.get("ok"):
        out["waiting"] += 1
        return
    if aid == "CONTAINMENT":
        from axoltek.swarm import responder
        rel = responder.release(c.eng, str(args.get("response_id") or ""), names=names, now=now)
        key = "swarm.respond.released"
    else:
        from axoltek.swarm import decoy_keeper
        rel = decoy_keeper.release(c.eng, str(args.get("proposal_id") or ""), names=names, now=now)
        key = "swarm.decoy.released"
    ok = bool(rel.get("ok"))
    rec = _ctx_add(c, item, status="DONE" if ok else "FAILED", human=human, kind="outcome",
                   msg=message(key) if ok else message("swarm.msg.refused", asset=item.get("asset") or "",
                                                       action_key=actions.label_key(aid),
                                                       reason_key="swarm.refuse.not_executable"),
                   data={"queue_item": iid, "ticket_id": ticket.get("ticket_id"),
                         "outcome": PACKAGE_RELEASED if ok else "failed", "names": names})
    hitl_queue.write_status(c.eng, iid, "DONE" if ok else "FAILED", ticket_id=ticket.get("ticket_id"),
                            reason_key=key if ok else None, outcome_record=(rec or {}).get("id"), now=now)
    out["done" if ok else "refused"] += 1


# ----------------------------------------------------------------------------------------- execution ---
_CATALOGUE_REFUSALS = (("audit stage", "swarm.refuse.audit_stage"), ("maintenance window", "swarm.refuse.maintenance_window"),
                       ("rollback", "swarm.refuse.rollback_missing"), ("approval refused", "swarm.refuse.approval_mismatch"),
                       ("Tier-2 execution refused", "swarm.refuse.ceremony_changed"))


def _refusal_key(exc: Exception) -> str:
    text = str(exc)
    if text.startswith("approval refused"):
        return "swarm.refuse.approval_mismatch"
    for needle, key in _CATALOGUE_REFUSALS:
        if needle in text:
            return key
    return "swarm.refuse.approval_mismatch"


def _window_open(c: Any) -> Optional[bool]:
    fn = getattr(getattr(c, "executors", None), "maintenance_window_open", None)
    try:
        return bool(fn()) if callable(fn) else None
    except Exception:
        return None


def _prepare(c: Any, cat: Any, item: Dict[str, Any], tickets: List[Dict[str, Any]], now: Any) -> Dict[str, Any]:
    """The prepared step (raises CatalogueError / ValueError on any refusal)."""
    from axoltek.remediation import executor
    from axoltek.remediation.catalogue import CatalogueError, argv_sha256, prepare_tier2_execution, render_entry
    from axoltek.swarm import exec_results
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    aid = str(item.get("action_id"))
    if aid == "CATALOGUE-ROLLBACK":
        orig = exec_results.find(c.eng, str(args.get("rollback_of") or ""))
        rb = list(args.get("argv") or [])
        if orig is None or orig.get("outcome") != "succeeded" or not rb \
                or argv_sha256(rb) != orig.get("rollback_sha256") or orig.get("rollback_sha256") != args.get("argv_sha256"):
            raise CatalogueError("rollback refused: it does not match the approved undo step")
        if args.get("catalogue_sha256") != cat.sha256:
            raise CatalogueError("Tier-2 execution refused: catalogue changed since approval")
        if any(r.get("rollback_of") == orig.get("result_id") and r.get("outcome") == "succeeded"
               for r in exec_results.results(c.eng)[0]):
            raise CatalogueError("rollback refused: already rolled back")
        # The same maintenance-window rule as the fix itself (fail closed: unknown window = closed).
        entry = (getattr(cat, "entries", None) or {}).get(str(orig.get("entry_id") or "")) or {}
        if (bool(args.get("maintenance_window")) or bool(entry.get("requires_maintenance_window"))) \
                and _window_open(c) is not True:
            raise CatalogueError("rollback refused: the maintenance window is not open")
        return {"entry_id": orig.get("entry_id"), "tier": int(item.get("tier") or 2), "argv": rb, "stdin": None,
                "precheck": [], "postcheck": list(args.get("postcheck") or []), "rollback": None,
                "rollback_method": "none", "argv_sha256": argv_sha256(rb), "catalogue_sha256": cat.sha256}
    entry_id = str(args.get("entry_id") or "")
    params = args.get("params") if isinstance(args.get("params"), dict) else {}
    rendered = render_entry(cat, entry_id, params)
    if list(rendered.command) != list(args.get("argv") or []):
        raise CatalogueError("approval refused: the command differs from what was approved")
    approval = executor.approval_from_ticket(item, tickets, rendered)
    return prepare_tier2_execution(cat, entry_id, params, approval,
                                   completed_stages=exec_results.done_stages(c.eng, item.get("asset")),
                                   in_maintenance_window=_window_open(c), now=now)


def _exec_gate(c: Any, item: Dict[str, Any], snap: Dict[str, Any]) -> Optional[str]:
    """The run-wide gates ``gate_chain`` applies to every other approved step, for a step that runs on THIS
    computer: None (may run), ``"wait:<reason>"`` or a ``swarm.refuse.*`` key. Decision (contract 8.1): this
    computer is the target, so scope membership and ownership of an address are replaced by the local-target
    check; the testing window, blackouts, retention date, quarantine, --no-network and the signed Tier-2 policy
    (owner decision 1) still apply."""
    from axoltek.swarm.consumer import policy_ask_limit_reached
    from axoltek.swarm.explain import refuse_key
    w = c.warden
    aid = str(item.get("action_id"))
    spec = actions.REGISTRY.get(aid)
    if spec is None:
        return "swarm.refuse.unknown_action"
    if spec.network and (getattr(c.ctx, "no_network", False) or getattr(w, "no_network", False)):
        return "wait:no_network"
    sg = getattr(w, "scope_gate", None)
    try:
        why = sg.run_issue() if sg is not None else "out_of_scope"
    except Exception:
        why = "out_of_scope"
    if why == "outside_window":
        return "wait:outside_window"
    if why:
        return refuse_key(why)
    try:
        if w._is_quarantined(str(item.get("asset") or "")):
            return "swarm.refuse.quarantined"
    except Exception:
        return "swarm.refuse.quarantined"
    if int(item.get("tier") or 2) < 3:
        # Owner decision 1: a Tier-2 step runs only under a verified signed policy that lists it (ask / auto) for
        # this device; checked again now, not only when the card was made.
        pol = getattr(c, "policy", None)
        cls = POLICY_CLASS.get(aid, aid)
        try:
            # the target is this computer (local-target check), so the policy's device list does not apply
            ok = pol is not None and pol.mode(cls) in ("ask", "auto")
        except Exception:
            ok = False
        if not ok:
            return "swarm.refuse.no_signed_policy"
        if aid != "CATALOGUE-ROLLBACK" and policy_ask_limit_reached(c, item, snap):
            return "swarm.refuse.policy_limit"
    if aid == "AUTO-PATCH":
        return _patch_regate(c, item)
    return None


def _patch_regate(c: Any, item: Dict[str, Any]) -> Optional[str]:
    """The update-ring gate again, right before a patch step runs (contract 8.1): ring order (an earlier ring
    still running or soaking = wait; a halted ring = refuse), still eligible, and the device's maintenance
    window open (closed = wait)."""
    from axoltek.swarm.consumer import _now
    from axoltek.swarm.hardener_exec import patch_gate
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    g = patch_gate(c.eng, str(item.get("asset") or ""), cve=str(args.get("cve") or ""),
                   entry_id=str(args.get("entry_id") or ""), entry_tier=int(item.get("tier") or 2), now=_now(c),
                   check_window=True)
    if g.get("ok"):
        return None
    key = str(g.get("reason_key") or "swarm.refuse.patch_not_eligible")
    if key == "swarm.refuse.maintenance_window":
        return "wait:maintenance_window"
    if key == "swarm.refuse.ring_order" and not any(r.get("halt") for r in g.get("earlier_rings") or []):
        return "wait:ring_order"
    return key


def _already_ran(c: Any, item: Dict[str, Any], tickets: List[Dict[str, Any]]) -> Optional[str]:
    """Replay guard from the execution log itself: the same queue item or ticket already has a result (anything
    but a refusal). None = never ran; else a refuse key. A broken log refuses too."""
    from axoltek.swarm import exec_results
    recs, ok = exec_results.results(c.eng)
    if not ok:
        return "swarm.refuse.head_changed"
    iid = str(item.get("id"))
    tids = {str(t.get("ticket_id")) for t in tickets if isinstance(t, dict) and t.get("ticket_id")}
    for r in recs:
        if r.get("outcome") == "refused":
            continue
        if r.get("item_id") == iid or tids & {str(x) for x in (r.get("ticket_ids") or [])}:
            return "swarm.ticket.used"
    return None


def _execute(c: Any, item: Dict[str, Any], ticket: Dict[str, Any], tickets: List[Dict[str, Any]],
             names: List[str], human: str, now: Any, out: Dict[str, int], snap: Dict[str, Any]) -> None:
    from axoltek.remediation import executor
    from axoltek.remediation.catalogue import CatalogueError
    from axoltek.swarm.consumer import present
    from axoltek.trust import ceremony
    iid = str(item.get("id"))
    aid = str(item.get("action_id"))
    tid = ticket.get("ticket_id")
    backend = getattr(getattr(c, "executors", None), "exec_backend", None)
    if not (c.config.apply_only and c.config.attended) or backend is None:
        _wait(c, item, "swarm.exec.wait_apply", out)
        return
    w = c.warden
    if w.poll_stop() or w.halt.is_set():
        raise Halted()
    if w.paused():
        _wait(c, item, "swarm.refuse.paused", out)
        return
    if not present(c):
        _wait(c, item, "swarm.refuse.owner_away", out)
        return
    gate = _exec_gate(c, item, snap)
    if gate is not None:
        if gate.startswith("wait:"):
            _wait(c, item, "swarm.refuse." + gate[5:], out)
        else:
            _refuse(c, item, tid, gate, human, now, out)
        return
    try:
        from axoltek.swarm import head_anchor
        if not head_anchor.check_all(c.eng)["all_intact"]:
            _refuse(c, item, tid, "swarm.refuse.head_changed", human, now, out)
            return
    except Exception:
        _refuse(c, item, tid, "swarm.refuse.head_changed", human, now, out)
        return
    cat, why = ceremony.load_for_execution(ceremony_root(c), catalogue_path=catalogue_path(c))
    if cat is None:
        _refuse(c, item, tid, why or "swarm.refuse.ceremony_damaged", human, now, out)
        return
    if not executor.is_local_target(item.get("asset"), local_addresses(c)):
        _refuse(c, item, tid, "swarm.refuse.remote_target", human, now, out)
        return
    if c.ctx.never_touch(str(item.get("asset") or "")) or hitl_queue.asset_never_touch(c.eng, str(item.get("asset"))):
        _refuse(c, item, tid, "swarm.refuse.never_touch", human, now, out)
        return
    used = _already_ran(c, item, tickets)
    if used:
        _refuse(c, item, tid, used, human, now, out)
        return
    try:
        prepared = _prepare(c, cat, item, tickets, now)
    except (CatalogueError, ValueError, KeyError, TypeError) as exc:
        _refuse(c, item, tid, _refusal_key(exc), human, now, out)
        return
    if w.poll_stop() or w.halt.is_set():
        raise Halted()
    cl = hitl_queue.claim(c.eng, iid, str(tid), now=now)
    if not cl.get("ok"):
        out["waiting"] += 1
        return
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    run_item = dict(item, ticket_ids=[str(t.get("ticket_id")) for t in tickets if t.get("decision") == "APPROVE"],
                    ceremony_key=ceremony.key_ref(ceremony_root(c)), ring=args.get("ring"),
                    rollback_of=args.get("rollback_of"), simulated=getattr(backend, "simulated", False) is True)
    intent = _ctx_add(c, item, status="PLANNED", human=human, kind="intent",
                      msg=message("swarm.exec.started", entry=str(prepared.get("entry_id") or ""),
                                  asset=item.get("asset") or ""),
                      data={"queue_item": iid, "ticket_id": tid})
    # STOP ends at once (before every step); Pause only keeps a fix from starting its command. Once the command
    # ran, the check after it (and the undo step if needed) always runs, so a Pause never leaves a half-done fix.
    stop_check = (lambda: bool(w.poll_stop() or w.halt.is_set()))
    try:
        rec = executor.run_prepared(c.eng, prepared, item=run_item, human_action=human, backend=backend,
                                    stop_check=stop_check, pause_check=w.paused, now=now)
    except Exception:
        hitl_queue.write_status(c.eng, iid, "FAILED", ticket_id=tid, now=now)
        out["refused"] += 1
        return
    outcome = str(rec.get("outcome"))
    ok = outcome == "succeeded"
    orec = _ctx_add(c, item, status="DONE" if ok else "FAILED", human=human, kind="outcome",
                    msg=message("swarm.exec.outcome." + outcome),
                    data={"queue_item": iid, "ticket_id": tid, "result_id": rec.get("result_id"),
                          "outcome": outcome, "cites": [(intent or {}).get("id")]})
    hitl_queue.write_status(c.eng, iid, "DONE" if ok else "FAILED", ticket_id=tid,
                            reason_key="swarm.exec.outcome." + outcome, outcome_record=(orec or {}).get("id"), now=now)
    c.ctx.counts["approved_done"] = c.ctx.counts.get("approved_done", 0) + 1
    out["done"] += 1
    if outcome == "stopped" and (w.poll_stop() or w.halt.is_set()):
        raise Halted()
    if ok and aid != "CATALOGUE-ROLLBACK":
        verify_result(c, rec, prepared, backend, now=now, cites=[(orec or {}).get("id")])


# ------------------------------------------------------------------------------------------ Verifier ---
def verify_result(c: Any, rec: Dict[str, Any], prepared: Dict[str, Any], backend: Any, *, now: Any = None,
                  cites: Optional[List[Any]] = None) -> Optional[str]:
    """The Verifier (contract 8.4): after a fix finished, check again with the catalogue's own post-check (the
    same audited argv, run through the same backend) and record ``VERIFIED_FIXED`` / ``STILL_OPEN`` in the
    execution log and on the blackboard. Never raises; None when nothing could be checked (no post-check, STOP,
    or the log could not be written)."""
    from axoltek.remediation import executor
    from axoltek.swarm import exec_results
    post = list(prepared.get("postcheck") or [])
    rid = str(rec.get("result_id") or "")
    if not post or not rid or rec.get("outcome") != "succeeded" or rec.get("verified"):
        return None
    w = c.warden
    try:
        if w.poll_stop() or w.halt.is_set():
            return None
    except Exception:
        return None
    try:
        from axoltek.swarm.consumer import _now
        n = _now(c)
        step = executor._run_step(c.eng, rid, "verify", post, None, backend, lambda: n)
        verdict = "VERIFIED_FIXED" if step["rc"] == 0 and not step["timed_out"] else "STILL_OPEN"
        exec_results.append_verify(c.eng, rid, verdict, at=exec_results.iso(n),
                                   finding_key=str(rec.get("entry_id") or "") or None)
    except Exception:
        return None
    try:
        aid = str(rec.get("action_id") or "CATALOGUE-T2-COMMAND")
        c.ctx.add(kind="outcome", role="verifier", status=verdict, asset=rec.get("asset"), action_id=aid,
                  tier=int(rec.get("tier") or 2), risk=actions.REGISTRY[aid].risk, human_action="NONE",
                  msg=message("swarm.exec.verified" if verdict == "VERIFIED_FIXED" else "swarm.exec.still_open"),
                  data={"result_id": rid, "verified": verdict, "evidence_id": step.get("output_evidence_id"),
                        "cites": [x for x in (cites or []) if x]})
    except Exception:
        pass
    return verdict


def verify_pending(c: Any, *, limit: int = 5) -> int:
    """Check again any finished fix that has no verification yet (e.g. the app was closed between the fix and its
    check). Only in an attended apply with an execution backend and an active ceremony (the post-check argv is
    taken from the signed catalogue again, never from the log). Returns how many were checked."""
    from axoltek.remediation.catalogue import CatalogueError, render_entry
    from axoltek.swarm import exec_results
    from axoltek.trust import ceremony
    backend = getattr(getattr(c, "executors", None), "exec_backend", None)
    if backend is None or not (c.config.apply_only and c.config.attended):
        return 0
    cat, _why = ceremony.load_for_execution(ceremony_root(c), catalogue_path=catalogue_path(c))
    if cat is None:
        return 0
    recs, ok = exec_results.results(c.eng)
    if not ok:
        return 0
    from axoltek.remediation import executor
    local = local_addresses(c)
    done = 0
    for r in recs:
        if done >= limit:
            break
        if r.get("outcome") != "succeeded" or r.get("verified") or r.get("action_id") == "CATALOGUE-ROLLBACK":
            continue
        if r.get("simulated") is True and not getattr(backend, "simulated", False):
            continue                         # a test double's result is never checked on the real computer
        if not executor.is_local_target(r.get("asset"), local):
            continue                         # the check runs on this computer only
        if any(x.get("rollback_of") == r.get("result_id") and x.get("outcome") == "succeeded" for x in recs):
            continue
        try:
            entry = (getattr(cat, "entries", None) or {}).get(str(r.get("entry_id") or "")) or {}
            if entry.get("params"):
                continue                     # needs the approved values; only checked right after the fix
            rendered = render_entry(cat, str(r.get("entry_id") or ""), {})
        except (CatalogueError, ValueError, KeyError, TypeError):
            continue
        if verify_result(c, r, {"postcheck": list(rendered.postcheck)}, backend) is not None:
            done += 1
    return done


def _approved_later(c: Any, item: Dict[str, Any], ticket: Dict[str, Any], names: List[str], human: str, now: Any,
                    out: Dict[str, int], reason_key: str) -> None:
    """Wave 3 rule kept: two people agreed on a Tier-3 recommendation; it is recorded as decided (terminal, so it
    no longer takes a place under the card cap) and nothing runs: it stays a recommendation."""
    aid = str(item.get("action_id"))
    iid = str(item.get("id"))
    res = hitl_queue.write_status(c.eng, iid, "APPROVED_LATER", ticket_id=ticket.get("ticket_id"),
                                  reason_key=reason_key, now=now)
    if not res.get("ok"):
        return
    out["later"] += 1
    try:
        c.ctx.add(kind="decision", role="conductor", status="RECOMMENDED", asset=item.get("asset"), action_id=aid,
                  tier=3, risk=actions.REGISTRY[aid].risk, human_action=human,
                  msg=message("swarm.msg.approved_later", asset=item.get("asset") or "",
                              action_key=actions.label_key(aid), names=", ".join(names)),
                  data={"queue_item": iid, "ticket_id": ticket.get("ticket_id"), "reason_key": reason_key})
    except Exception:
        pass


def _live_stop(c: Any):
    def check() -> bool:
        try:
            w = c.warden
            return bool(w.poll_stop() or w.halt.is_set())
        except Exception:
            return True
    return check


def _live(c: Any, item: Dict[str, Any], ticket: Dict[str, Any], names: List[str], human: str, now: Any,
          out: Dict[str, int]) -> None:
    """Wave C: an approved ``LIVE-CONTAINMENT`` / ``LIVE-ROLLBACK`` card (contract 7.1). Runs ONLY in the attended
    "Do approved steps now" pass, inside an active war-room seal, with both device-bound approvals verified for
    exactly this plan; every step is checked again by :func:`axoltek.swarm.live_executor.run_plan`. Dry run unless
    the engagement's live mode is on. Any doubt = nothing runs."""
    from axoltek.swarm import live_executor
    iid = str(item.get("id"))
    tid = ticket.get("ticket_id")
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    try:
        from axoltek.trust import tickets as tk
        people = {tk.name_key(n) for n in names if tk.is_real_name(" ".join(str(n or "").split()))}
    except Exception:
        people = set()
    if int(item.get("tier") or 0) < 3 or len(people) < 2:
        _refuse(c, item, tid, "swarm.ticket.one_approver", human, now, out, exec_record=False)
        return
    if not (getattr(c.config, "apply_only", False) and getattr(c.config, "attended", False)):
        _wait(c, item, "swarm.exec.wait_apply", out)
        return
    try:
        w = c.warden
        if w.poll_stop() or w.halt.is_set():
            raise Halted()
    except Halted:
        raise
    except Exception:
        _refuse(c, item, tid, "swarm.live.refuse.stopped", human, now, out, exec_record=False)
        return
    try:
        from axoltek.swarm import cosign, session_seal
    except Exception:
        _refuse(c, item, tid, "swarm.live.refuse.seal_missing", human, now, out, exec_record=False)
        return
    plan_id = args.get("plan_id")
    got = live_executor.get_plan(c.eng, plan_id, now=now) if isinstance(plan_id, str) else {"ok": False}
    plan = got.get("plan") if got.get("ok") else None
    if plan is None or args.get("plan_sha256") != plan.get("plan_sha256"):
        _refuse(c, item, tid, "swarm.live.refuse.plan_changed", human, now, out, exec_record=False)
        return
    seal_id = session_seal.active_seal_for_incident(c.eng, plan.get("incident_id"), now=now)
    if not seal_id:
        _refuse(c, item, tid, "swarm.live.refuse.seal_missing", human, now, out, exec_record=False)
        return
    first = cosign._first_approval(c.eng, iid)
    approvals = cosign.verify_plan_approvals(
        c.eng, plan_id=plan["plan_id"], plan_sha256=plan["plan_sha256"], seal_id=seal_id, item_id=iid,
        first_ticket_id=str((first or {}).get("ticket_id") or ""), needs_override=bool(plan.get("needs_override")),
        now=now)
    if not approvals.ok:
        _refuse(c, item, tid, str(approvals.reason_key or "swarm.live.refuse.approvals_invalid"), human, now, out,
                exec_record=False)
        return
    # Live only when BOTH the engagement's live mode is on AND the two people sealed this war room in live mode;
    # a war room opened for a dry run stays a dry run even if live mode is switched on later.
    seal_doc = session_seal.load_seal(c.eng, seal_id) or {}
    live = session_seal.current_mode(c.eng) == "live" and seal_doc.get("mode") == "live"
    cl = hitl_queue.claim(c.eng, iid, str(tid or ""), now=now)
    if not cl.get("ok"):
        _refuse(c, item, tid, "swarm.ticket.used", human, now, out, exec_record=False)
        return
    res = live_executor.run_plan(c.eng, plan["plan_id"], seal_id=seal_id, approvals=approvals, item=item,
                                 ticket_id=str(tid or ""), live=live, stop_check=_live_stop(c), now=now)
    outcome = str(res.get("outcome") or "refused")
    good = outcome in ("verified_success", "dry_run_recorded")
    hitl_queue.write_status(c.eng, iid, "DONE" if good else "FAILED", ticket_id=tid,
                            reason_key=str(res.get("detail_key") or f"swarm.live.outcome.{outcome}"),
                            outcome_record=str(res.get("run_id") or "") or None, now=now)
    if good:
        out["done"] += 1
    else:
        out["refused"] += 1
        if outcome in ("verify_failed", "held_partial", "auto_rolled_back_step", "precheck_failed") \
                and res.get("run_id"):
            live_executor.reopen(c.eng, str(res["run_id"]), now=now)
    _ctx_add(c, item, status="DONE" if good else "FAILED", human=human,
             msg=message(f"swarm.live.outcome.{outcome}"),
             data={"queue_item": iid, "ticket_id": tid, "plan_id": plan["plan_id"], "run_id": res.get("run_id"),
                   "mode": "live" if live else "dry_run", "outcome": outcome})


def handle(c: Any, item: Dict[str, Any], ticket: Dict[str, Any], names: List[str], human: str, now: Any,
           out: Dict[str, int], snap: Dict[str, Any]) -> None:
    aid = str(item.get("action_id"))
    tickets = list(snap.get("tickets", {}).get(str(item.get("id")), []) or [])
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    if aid in LIVE_ACTIONS:
        _live(c, item, ticket, names, human, now, out)
        return
    if aid in PACKAGE_ACTIONS:
        if int(item.get("tier") or 0) < 3 or len({n.casefold() for n in names}) < 2:
            _refuse(c, item, ticket.get("ticket_id"), "swarm.ticket.one_approver", human, now, out, exec_record=False)
            return
        pkg_id = str(args.get("response_id" if aid == "CONTAINMENT" else "proposal_id") or "")
        if not item.get("executable") or not pkg_id:
            # A card made before Wave 5 (no package behind it): a recorded recommendation (nothing runs).
            _approved_later(c, item, ticket, names, human, now, out, "swarm.refuse.recommendation_only")
            return
        _release_package(c, item, ticket, names, human, now, out)
        return
    if int(item.get("tier") or 0) >= 3 and len({n.casefold() for n in names}) < 2:
        _refuse(c, item, ticket.get("ticket_id"), "swarm.ticket.one_approver", human, now, out)
        return
    if not item.get("executable"):
        # A recommendation that people decided as a record (Wave 3 rule): terminal, never left "approved".
        key = str(item.get("not_executable_key") or "swarm.refuse.ceremony_pending")
        if int(item.get("tier") or 0) >= 3:
            _approved_later(c, item, ticket, names, human, now, out, key)
        else:
            _refuse(c, item, ticket.get("ticket_id"), key, human, now, out, exec_record=False)
        return
    _execute(c, item, ticket, tickets, names, human, now, out, snap)

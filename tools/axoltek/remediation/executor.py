# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Runs ONE prepared catalogue step on this computer (docs/dev/SWARM-WAVE5-CONTRACT.md 3.2).

``prepared`` always comes from :func:`axoltek.remediation.catalogue.prepare_tier2_execution`, the single refusal
point (owner-signed catalogue, audit stage done, maintenance window, rollback rendered, approval bound to the exact
argv and rollback argv). Commands come only from that signed catalogue, never from an AI model.

Order: STOP / Pause check -> pre-check (rc != 0: nothing changed, ``precheck_failed``) -> command -> post-check.
A failing command / post-check / time-out leads to :func:`axoltek.patch.rings.rollback_decision`: the undo step
runs only when its argv hash equals the approved ``rollback_sha256``; otherwise the result says a person must
undo it (``failed_manual_rollback``). STOP is checked before every step (``stopped``). Every result is appended
to ``exec-results.jsonl`` (hash chain, head anchored) and outputs are saved as evidence (redacted, capped).

``backend`` has no default: tests pass a fake that runs nothing; only ``swarm.executors`` hands in
:func:`subprocess_backend`, and only for ``apply --attended`` with an active key ceremony.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

ExecBackend = Callable[[List[str], Optional[str], float], Tuple[int, str, str]]
STEP_TIMEOUT_S = 300
OUTCOMES = ("succeeded", "precheck_failed", "failed_rolled_back", "failed_manual_rollback", "refused", "stopped")
EXEC_ACTIONS = ("CATALOGUE-T2-COMMAND", "CATALOGUE-T3-COMMAND", "AUTO-PATCH", "CATALOGUE-ROLLBACK")
OUTPUT_CAP = 256 * 1024
_SECRETISH = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)\b(\s*[:=]\s*)(\S+)")
_BEARER = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}")

#: Test seam (set by tools/axoltek/tests/conftest.py): raise to refuse the real backend under pytest.
REAL_BACKEND_GUARD: Optional[Callable[[], None]] = None


def _iso(dt: Optional[datetime] = None) -> str:
    d = dt if isinstance(dt, datetime) and dt.tzinfo is not None else datetime.now(timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_local_target(asset_ip: Any, local_addresses: Iterable[str]) -> bool:
    """True only for this computer: a loopback address or one of its own addresses (given by the caller)."""
    try:
        ip = ipaddress.ip_address(str(asset_ip).strip())
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    own = set()
    for a in local_addresses or []:
        try:
            own.add(ipaddress.ip_address(str(a).strip()))
        except ValueError:
            continue
    return ip in own


def _names(tickets: List[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for t in tickets or []:
        for a in (t.get("approvers") or []) if isinstance(t, dict) else []:
            n = str((a or {}).get("name") or "").strip() if isinstance(a, dict) else ""
            if n and n not in out:
                out.append(n)
    return out


def approval_from_ticket(item: Dict[str, Any], tickets: List[Dict[str, Any]], rendered: Any) -> Dict[str, Any]:
    """An approvals.json-shaped record for :func:`prepare_tier2_execution`, made from the signed queue ticket(s).

    The argv / rollback hashes come from the item the people approved (``item["args"]``), never from the
    catalogue rendering, so a catalogue changed after approval does not match. Tier 3: the first person is
    ``approvedBy``, the genuinely different second person ``cisoApprovedBy`` and the final ticket id the change
    ticket. A missing piece leaves the record incomplete, so verification refuses it."""
    args = item.get("args") if isinstance(item.get("args"), dict) else {}
    final = None
    for t in reversed(tickets or []):
        if isinstance(t, dict) and t.get("decision") == "APPROVE" and t.get("kind") == "decision":
            final = t
            break
    names = _names([final] if final else [])
    tier = int(item.get("tier") or 2)
    rec: Dict[str, Any] = {
        "taskId": f"SWARM-{item.get('id')}",
        "tier": tier,
        "status": "APPROVED" if final is not None else "PENDING",
        "approvedBy": names[0] if names else None,
        "approvedAt": (final or {}).get("issued_at"),
        "expiresAt": (final or {}).get("expires_at"),
        "catalogueEntry": args.get("entry_id"),
        "args": list(args.get("argv") or []),
        "argvSha256": args.get("argv_sha256"),
        "rollbackArgs": list(args.get("rollback") or []) if args.get("rollback") else None,
        "rollbackSha256": args.get("rollback_sha256"),
        "catalogueSha256": args.get("catalogue_sha256"),
    }
    if tier >= 3:
        rec["changeTicket"] = (final or {}).get("ticket_id")
        rec["cisoApprovedBy"] = names[1] if len(names) > 1 else None
    return rec


def _redact(text: str) -> str:
    s = _SECRETISH.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", str(text or ""))
    return _BEARER.sub(lambda m: f"{m.group(1)} [REDACTED]", s)


def _save_output(eng: Union[str, Path], result_id: str, step: str, out: str, err: str) -> Optional[str]:
    try:
        from axoltek.swarm.evidence import write_evidence
        body = ("[stdout]\n" + _redact(out) + "\n[stderr]\n" + _redact(err) + "\n").encode("utf-8", "replace")
        if len(body) > OUTPUT_CAP:
            body = body[:OUTPUT_CAP - 20] + b"\n[cut at 256 KB]\n"
        return write_evidence(eng, f"swarm/exec/{result_id}-{step}.txt", body, "swarm-exec-output")
    except Exception:
        return None


def _sha(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8", "replace")).hexdigest()


def _run_step(eng: Union[str, Path], result_id: str, step: str, argv: List[str], stdin: Optional[str],
              backend: ExecBackend, now_fn: Callable[[], datetime]) -> Dict[str, Any]:
    started = _iso(now_fn())
    timed_out = False
    try:
        rc, out, err = backend(list(argv), stdin, float(STEP_TIMEOUT_S))
        rc = int(rc)
        if rc == -1 and str(err).strip() == "timeout":
            timed_out = True
    except Exception as exc:
        rc, out, err = -1, "", type(exc).__name__
    ev = _save_output(eng, result_id, step, out, err)
    return {"step": step, "rc": rc, "timed_out": timed_out, "started_at": started, "ended_at": _iso(now_fn()),
            "output_evidence_id": ev, "stdout_sha256": _sha(out), "stderr_sha256": _sha(err)}


def run_prepared(eng: Union[str, Path], prepared: Dict[str, Any], *, item: Dict[str, Any], human_action: str,
                 backend: ExecBackend, stop_check: Callable[[], bool], now: Optional[datetime] = None,
                 pause_check: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    """Run pre-check, command, post-check (and the approved undo step on failure); append and return 2.1.

    ``stop_check`` (STOP) is asked before every step. ``pause_check`` (Pause) is asked only before the command:
    a paused fix that has not changed anything yet ends ``stopped`` (``refuse_key`` ``swarm.refuse.paused``);
    once the command ran, the check after it and the undo step still run."""
    from axoltek.remediation.catalogue import argv_sha256
    from axoltek.swarm import exec_results
    if backend is None or not callable(backend):
        raise ValueError("an execution backend is required")
    n0 = now if isinstance(now, datetime) and now.tzinfo is not None else None
    now_fn = (lambda: n0) if n0 is not None else (lambda: datetime.now(timezone.utc))
    rid = exec_results.new_result_id()
    rollback = list(prepared.get("rollback") or []) or None
    approved_rb = argv_sha256(rollback) if rollback else None
    base = {"result_id": rid, "run_id": str(item.get("run_id") or ""), "item_id": item.get("id"),
            "card_id": item.get("card_id"), "ticket_ids": list(item.get("ticket_ids") or []),
            "action_id": str(item.get("action_id") or ""), "entry_id": prepared.get("entry_id"),
            "asset": item.get("asset"), "tier": int(prepared.get("tier") or item.get("tier") or 2),
            "human_action": str(human_action), "argv_sha256": prepared.get("argv_sha256"),
            "rollback_sha256": approved_rb, "catalogue_sha256": prepared.get("catalogue_sha256"),
            "ceremony_key": str(item.get("ceremony_key") or ""), "ring": item.get("ring"),
            "rollback_of": item.get("rollback_of"), "refuse_key": None, "verified": None}
    if item.get("simulated") is True:
        base["simulated"] = True             # a test double ran nothing (never shown as a real fix)
    steps: List[Dict[str, Any]] = []

    def stopped() -> bool:
        try:
            return bool(stop_check())
        except Exception:
            return True                      # any doubt: stop

    def finish(outcome: str, refuse_key: Optional[str] = None) -> Dict[str, Any]:
        rec = dict(base, steps=steps, outcome=outcome, refuse_key=refuse_key, at=_iso(now_fn()))
        return exec_results.append_result(eng, rec)

    if stopped():
        return finish("stopped")
    pre = list(prepared.get("precheck") or [])
    if pre:
        s = _run_step(eng, rid, "precheck", pre, None, backend, now_fn)
        steps.append(s)
        if s["rc"] != 0:
            return finish("precheck_failed")
    if stopped():
        return finish("stopped")
    if pause_check is not None:
        try:
            paused = bool(pause_check())
        except Exception:
            paused = True                    # any doubt: do not start the command
        if paused:
            return finish("stopped", "swarm.refuse.paused")
    s = _run_step(eng, rid, "command", list(prepared["argv"]), prepared.get("stdin"), backend, now_fn)
    steps.append(s)
    cmd_rc = -1 if s["timed_out"] else s["rc"]
    post_ok: Optional[bool] = None
    if cmd_rc == 0:
        if stopped():
            return finish("stopped")
        post = list(prepared.get("postcheck") or [])
        if post:
            p = _run_step(eng, rid, "postcheck", post, None, backend, now_fn)
            steps.append(p)
            post_ok = p["rc"] == 0 and not p["timed_out"]
        else:
            post_ok = False                  # no post-check = cannot confirm: treated as failed (fail closed)
    from axoltek.patch.rings import rollback_decision
    dec = rollback_decision({"exit_code": cmd_rc, "postcheck_passed": post_ok}, approved_rb, rollback)
    if dec.get("action") == "none":
        return finish("succeeded")
    if dec.get("action") == "rollback" and not stopped():
        r = _run_step(eng, rid, "rollback", list(dec["argv"]), None, backend, now_fn)
        steps.append(r)
        if r["rc"] == 0 and not r["timed_out"]:
            return finish("failed_rolled_back")
    return finish("failed_manual_rollback")


def refused(eng: Union[str, Path], *, item: Dict[str, Any], refuse_key: str, human_action: str,
            now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """Record a refusal (nothing ran). Never raises; None when the record could not be written."""
    try:
        from axoltek.swarm import exec_results
        args = item.get("args") if isinstance(item.get("args"), dict) else {}
        rec = {"result_id": exec_results.new_result_id(), "run_id": str(item.get("run_id") or ""),
               "item_id": item.get("id"), "card_id": item.get("card_id"),
               "ticket_ids": list(item.get("ticket_ids") or []), "action_id": str(item.get("action_id") or ""),
               "entry_id": args.get("entry_id"), "asset": item.get("asset"), "tier": int(item.get("tier") or 2),
               "human_action": str(human_action), "argv_sha256": args.get("argv_sha256"),
               "rollback_sha256": args.get("rollback_sha256"), "catalogue_sha256": args.get("catalogue_sha256"),
               "ceremony_key": str(item.get("ceremony_key") or ""), "ring": item.get("ring"),
               "rollback_of": args.get("rollback_of"), "steps": [], "outcome": "refused",
               "refuse_key": str(refuse_key), "verified": None, "at": _iso(now)}
        return exec_results.append_result(eng, rec)
    except Exception:
        return None


# ------------------------------------------------------------------------------------- real backend ---
def subprocess_backend(argv: List[str], stdin: Optional[str], timeout_s: float) -> Tuple[int, str, str]:
    """The real launcher: ``shell=False``, no window, the whole process tree ended on a time-out."""
    if REAL_BACKEND_GUARD is not None:
        REAL_BACKEND_GUARD()
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        return -1, "", "bad argv"
    from axoltek.swarm.executors import kill_tree
    kw: Dict[str, Any] = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kw["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                shell=False, **kw)
    except OSError as exc:
        return -1, "", f"could not start: {type(exc).__name__}"
    box: Dict[str, Any] = {}

    def _talk() -> None:
        try:
            o, e = proc.communicate((stdin or "").encode("utf-8"))
            box["out"], box["err"] = o, e
        except Exception as exc:              # pragma: no cover - defensive
            box["exc"] = exc

    t = threading.Thread(target=_talk, daemon=True)
    t.start()
    deadline = time.monotonic() + max(1.0, float(timeout_s))
    while t.is_alive():
        if time.monotonic() > deadline:
            kill_tree(proc)
            t.join(2.0)
            return -1, "", "timeout"
        t.join(0.1)
    out = (box.get("out") or b"").decode("utf-8", "replace")
    err = (box.get("err") or b"").decode("utf-8", "replace")
    return int(proc.returncode if proc.returncode is not None else -1), out, err


# ------------------------------------------------------------------------------------- rollback ---
def _own_addresses(given: Optional[Iterable[str]]) -> List[str]:
    if given is not None:
        return [str(a) for a in given]
    try:
        from axoltek.swarm.execution import local_addresses
        return local_addresses(None)
    except Exception:
        return ["127.0.0.1", "::1"]


def _policy(eng: Union[str, Path]) -> Any:
    try:
        from axoltek.trust.t2policy import load_policy
        return load_policy(eng)[0]
    except Exception:
        return None


def rollback_check(eng: Union[str, Path], orig: Dict[str, Any], *, ceremony_root: Any = None,
                   catalogue_path: Any = None) -> Optional[str]:
    """Why the undo step of a succeeded result can NOT be asked for now (None = it can): ``ceremony`` (no active
    key ceremony) or ``catalogue_changed`` (the signed list changed since the fix ran, so its undo step no longer
    matches what the owner signed; it must be undone by hand)."""
    from axoltek.trust import ceremony
    cat, _why = ceremony.load_for_execution(ceremony_root, catalogue_path=catalogue_path)
    if cat is None:
        return "ceremony"
    if orig.get("catalogue_sha256") != cat.sha256:
        return "catalogue_changed"
    return None


def propose_rollback(eng: Union[str, Path], result_id: str, *, by: str, now: Optional[datetime] = None,
                     ceremony_root: Any = None, catalogue_path: Any = None,
                     local_addresses: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Queue a CATALOGUE-ROLLBACK card for a succeeded result (same tier as the original). Its approval path is
    computed like any fix (ceremony active, this computer, signed policy for Tier 2); errors also
    ``catalogue_changed`` (the signed list changed since the fix ran: undo it by hand)."""
    try:
        from axoltek.swarm import exec_results, hitl_queue
        from axoltek.trust.tickets import is_real_name
        name = " ".join(str(by or "").split())[:120]
        if not is_real_name(name):
            return {"ok": False, "error": "not_real_name"}
        recs, ok = exec_results.results(eng)
        if not ok:
            return {"ok": False, "error": "chain_broken"}
        orig = next((r for r in recs if r.get("result_id") == result_id), None)
        if orig is None:
            return {"ok": False, "error": "not_found"}
        if orig.get("outcome") != "succeeded" or not orig.get("rollback_sha256"):
            return {"ok": False, "error": "no_rollback"}
        if any(r.get("rollback_of") == result_id and r.get("outcome") == "succeeded" for r in recs):
            return {"ok": False, "error": "already_rolled_back"}
        snap = hitl_queue.snapshot(eng)
        item = snap["items"].get(orig.get("item_id")) if snap.get("ok") else None
        if item is None:
            return {"ok": False, "error": "not_found"}
        a = item.get("args") if isinstance(item.get("args"), dict) else {}
        rb = list(a.get("rollback") or [])
        if not rb:
            return {"ok": False, "error": "no_rollback"}
        from axoltek.remediation.catalogue import argv_sha256
        if argv_sha256(rb) != orig.get("rollback_sha256"):
            return {"ok": False, "error": "no_rollback"}
        why = rollback_check(eng, orig, ceremony_root=ceremony_root, catalogue_path=catalogue_path)
        if why == "catalogue_changed":
            return {"ok": False, "error": "catalogue_changed"}
        tier = int(orig.get("tier") or 2)
        args = {"entry_id": a.get("entry_id"), "argv": rb, "argv_sha256": argv_sha256(rb), "rollback": None,
                "rollback_sha256": None, "catalogue_sha256": a.get("catalogue_sha256"), "rollback_of": result_id,
                "precheck": [], "postcheck": list(a.get("precheck") or []), "title": a.get("title"),
                "catalogue_version": a.get("catalogue_version")}
        cls = hitl_queue.classify("CATALOGUE-ROLLBACK", tier, _policy(eng), orig.get("asset"),
                                  ceremony_active=why is None,
                                  local_target=is_local_target(orig.get("asset"), _own_addresses(local_addresses)))
        card = hitl_queue.build_card("CATALOGUE-ROLLBACK", orig.get("asset"), why="agent_proposal",
                                     approval_path=cls["approval_path"])
        detail = {"kind": "catalogue", "entry_id": a.get("entry_id"), "title": str(a.get("title") or ""),
                  "stage": "rollback", "argv": rb, "precheck": [], "postcheck": list(a.get("precheck") or []),
                  "rollback": [], "rollback_method": "none", "maintenance_window": bool(a.get("maintenance_window")),
                  "catalogue_version": str(a.get("catalogue_version") or "")}
        res = hitl_queue.propose(eng, run_id=str(orig.get("run_id") or "rollback"), source="swarm",
                                 action_id="CATALOGUE-ROLLBACK", asset=orig.get("asset"), args=args, tier=tier,
                                 risk="R3" if tier >= 3 else "R2", card=card, detail=detail, now=now, **cls)
        if not res.get("ok"):
            err = res.get("error")
            return {"ok": False, "error": err if err in ("queue_full", "chain_broken") else "queue_full"}
        return {"ok": True, "card_id": res.get("card_id"), "requested_by": name,
                "executable": bool(cls["executable"]), "approval_path": cls["approval_path"]}
    except Exception:
        return {"ok": False, "error": "chain_broken"}


# ------------------------------------------------------------------------------------- proposal ---
def propose_catalogue(eng: Union[str, Path], entry_id: str, *, asset: str, run_id: str,
                      params: Optional[Dict[str, Any]] = None, ceremony_root: Any = None,
                      catalogue_path: Any = None, local_addresses: Iterable[str] = (),
                      ring: Optional[str] = None, action_id: Optional[str] = None,
                      now: Optional[datetime] = None, patch_gate: Optional[Dict[str, Any]] = None,
                      why: str = "agent_proposal", why_params: Optional[Dict[str, Any]] = None,
                      cites: Iterable[str] = (), evidence_ids: Iterable[str] = (), cve: str = "") -> Dict[str, Any]:
    """Queue one catalogue fix as a card that shows its exact command, pre-check, post-check and undo step.

    The command comes ONLY from the catalogue entry (rendered with validated parameters), never from a model or
    the caller. It is executable only with an active key ceremony and this computer as the target; otherwise
    the card is a recommendation (contract 2.6). ``{"ok", "item_id", "card_id", "executable"}`` | errors
    ``not_found``, ``bad_value``, ``queue_full``, ``chain_broken``. Never raises."""
    try:
        from axoltek.remediation.catalogue import CatalogueError, load_catalogue, render_entry
        from axoltek.swarm import hitl_queue
        from axoltek.trust import ceremony
        cat, _why = ceremony.load_for_execution(ceremony_root, catalogue_path=catalogue_path)
        active = cat is not None
        if cat is None:
            cat = load_catalogue(catalogue_path or None)      # display only: nothing runs without the ceremony
        try:
            r = render_entry(cat, str(entry_id), dict(params or {}))
        except CatalogueError:
            return {"ok": False, "error": "not_found"}
        aid = action_id or ("CATALOGUE-T3-COMMAND" if int(r.tier) >= 3 else "CATALOGUE-T2-COMMAND")
        if aid not in ("CATALOGUE-T2-COMMAND", "CATALOGUE-T3-COMMAND", "AUTO-PATCH"):
            return {"ok": False, "error": "bad_value"}
        tier = 3 if aid == "CATALOGUE-T3-COMMAND" or int(r.tier) >= 3 else 2
        local = is_local_target(asset, local_addresses)
        if aid == "AUTO-PATCH" and patch_gate is None:
            # A patch step always passes the update-ring gate (patch.rings decide_auto_patch / promotion_decision)
            from axoltek.swarm.hardener_exec import patch_gate as _gate
            patch_gate = _gate(eng, asset, cve=str(cve or ""), entry_id=r.entry_id, entry_tier=int(r.tier), now=now,
                               check_window=False)
        cls = hitl_queue.classify(aid, tier, _policy(eng), asset, ceremony_active=active, local_target=local,
                                  patch_gate=patch_gate)
        args = {"entry_id": r.entry_id, "params": dict(r.params), "argv": list(r.command),
                "argv_sha256": r.argv_sha256, "rollback": list(r.rollback) if r.rollback else None,
                "rollback_sha256": r.rollback_sha256, "catalogue_sha256": r.catalogue_sha256,
                "precheck": list(r.precheck), "postcheck": list(r.postcheck), "title": r.title,
                "catalogue_version": r.catalogue_version, "ring": ring,
                "maintenance_window": bool(r.requires_maintenance_window)}
        if cve:
            args["cve"] = str(cve)[:32]
        card = hitl_queue.build_card(aid, asset, why=why, why_params=dict(why_params or {}),
                                     approval_path=cls["approval_path"])
        detail = {"kind": "catalogue", "entry_id": r.entry_id, "title": r.title, "stage": r.stage,
                  "argv": list(r.command), "precheck": list(r.precheck), "postcheck": list(r.postcheck),
                  "rollback": list(r.rollback or []), "rollback_method": r.rollback_method,
                  "maintenance_window": bool(r.requires_maintenance_window),
                  "catalogue_version": r.catalogue_version}
        res = hitl_queue.propose(eng, run_id=str(run_id or ""), source="swarm", action_id=aid, asset=asset,
                                 args=args, tier=tier, risk="R3" if tier >= 3 else "R2", card=card, detail=detail,
                                 cites=[str(x) for x in cites][:20], evidence_ids=[str(x) for x in evidence_ids][:20],
                                 now=now, **cls)
        if not res.get("ok"):
            err = res.get("error")
            return {"ok": False, "error": err if err in ("queue_full", "chain_broken") else "bad_value"}
        return {"ok": True, "item_id": res.get("item_id"), "card_id": res.get("card_id"),
                "executable": bool(cls["executable"]), "approval_path": cls["approval_path"],
                "duplicate": bool(res.get("duplicate")), "not_executable_key": cls.get("not_executable_key")}
    except Exception:
        return {"ok": False, "error": "bad_value"}

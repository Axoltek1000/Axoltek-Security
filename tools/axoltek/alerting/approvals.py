# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Containment packages and single-use, per-approver approval links (MUST rules 13-19).

Package file: ``<engagement>/alerts/packages/<PKG-ID>.json``. A package is a *proposal* for
containment of a real asset. Its ``sha256`` covers id, timestamps and content; any change through
``update_package`` produces a new hash, voids every existing approval and revokes every link.

Links: ``<publicBaseUrl>/v1/approve/<token>``; ``token = secrets.token_urlsafe(32)``. Only
``sha256(token)`` is stored (``<engagement>/alerts/approvals/tokens.json``), bound to the approver
id and the package hash, expiring no later than the package (default 2 h, package 4 h).

* GET shows a confirmation page and never approves.
* POST needs the CSRF token from that page and the typed approver name (``governance.same_person``)
  plus a reason. Three bad attempts burn the link.
* Two distinct named humans (``governance.check_two_person``) -> status APPROVED. The existing
  ``containment.evaluate_request`` then decides (Tier-3 governance, ticket, never-touch, LLM origin)
  and, only if every gate passes, ``containment.write_outputs`` writes the execution package for
  manual dispatch. Nothing is executed against a real asset by this service.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import html
import json
import re
import secrets
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from axoltek.alerting import SCHEMA_PACKAGE, audit
from axoltek.alerting import config as acfg
from axoltek.alerting.locking import xlock
from axoltek.response import containment
from axoltek.response import governance as gov

PathLike = Union[str, Path]
_PKG_ID = re.compile(r"^PKG-[A-Z0-9]{8}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
MAX_FAILED_ATTEMPTS = 3
_LOCK = threading.RLock()  # kept for compatibility; state changes use the cross-process _xlock

STATUS_PENDING = "PENDING"
STATUS_APPROVED = "APPROVED"
STATUS_EXPIRED = "EXPIRED"
STATUS_VOID = "VOID"


class PackageRefused(ValueError):
    """A package was not created (never-touch target, LLM-originated input, cap reached ...)."""


class ApprovalError(ValueError):
    """An approval attempt was refused. ``public`` is the only text shown to the browser."""

    def __init__(self, internal: str, public: str = "This approval could not be accepted."):
        super().__init__(internal)
        self.public = public


def _dir(eng: PathLike) -> Path:
    return Path(eng) / "alerts"


def package_path(eng: PathLike, pkg_id: str) -> Path:
    if not _PKG_ID.fullmatch(pkg_id):
        raise ValueError("invalid package id")
    return _dir(eng) / "packages" / f"{pkg_id}.json"


def _xlock(eng: PathLike):
    """Cross-process lock for packages + tokens.json (serve, CLI sweep and the GUI share them)."""
    return xlock(_dir(eng) / "state" / "approvals")


def _tokens_path(eng: PathLike) -> Path:
    return _dir(eng) / "approvals" / "tokens.json"


def _service_key(eng: PathLike) -> bytes:
    p = _dir(eng) / "state" / "service-key.json"
    with xlock(p):  # two processes must not each create a different key
        data = gov.load_json(p, default=None)
        if isinstance(data, dict) and re.fullmatch(r"[0-9a-f]{64}", str(data.get("key_hex", ""))):
            return bytes.fromhex(data["key_hex"])
        key = secrets.token_bytes(32)
        gov.write_json(p, {"key_hex": key.hex(), "purpose": "csrf binding for approval pages (local only)"})
        return key


def token_hash(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def package_sha(pkg: Mapping[str, Any]) -> str:
    body = {k: pkg.get(k) for k in ("id", "created_at", "expires_at", "content")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def load_package(eng: PathLike, pkg_id: str) -> Optional[Dict[str, Any]]:
    try:
        data = gov.load_json(package_path(eng, pkg_id), default=None)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _save_package(eng: PathLike, pkg: Mapping[str, Any]) -> None:
    gov.write_json(package_path(eng, pkg["id"]), dict(pkg))


def list_packages(eng: PathLike) -> List[Dict[str, Any]]:
    d = _dir(eng) / "packages"
    out = []
    if d.is_dir():
        for p in sorted(d.glob("PKG-*.json")):
            data = gov.load_json(p, default=None)
            if isinstance(data, dict):
                out.append(data)
    return out


def _signals_llm(content: Mapping[str, Any]) -> bool:
    if gov.llm_origin(content.get("origin")):
        return True
    for s in content.get("signals") or []:
        if not isinstance(s, Mapping):
            continue
        if gov.llm_model_tag(s.get("source")) or gov.llm_model_tag(s.get("origin")) or gov.llm_origin(s.get("kind"), loose=False):
            return True
    return False


def scope_for_eval(scope: Mapping[str, Any]) -> Dict[str, Any]:
    """Scope copy where the handheld counts as a detector source ("axoltek-device")."""
    sc = copy.deepcopy(dict(scope or {}))
    extra = list(sc.get("containmentSignalSources") or [])
    if acfg.DEVICE_SOURCE not in extra:
        extra.append(acfg.DEVICE_SOURCE)
    sc["containmentSignalSources"] = extra
    return sc


def _draft_request(content: Mapping[str, Any], approvals: List[Mapping[str, Any]] = (),
                   trigger: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    req = {
        "runbook_id": content.get("runbook_id") or "",
        "params": dict(content.get("params") or {}),
        "target_asset": content.get("target_asset"),
        "origin": "human",
        "signals": [dict(s) for s in content.get("signals") or []],
        "approvals": [{"name": a["name"], "at": a["at"]} for a in approvals],
        "ticket": content.get("ticket") or "",
    }
    if trigger:
        req["human_trigger"] = dict(trigger)
    return req


def create_package(eng: PathLike, cfg: Mapping[str, Any], scope: Mapping[str, Any], content: Mapping[str, Any],
                   *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Create a PENDING containment proposal. Raises PackageRefused for never-touch / LLM input / cap."""
    now = now or gov.utcnow()
    content = copy.deepcopy(dict(content))
    if _signals_llm(content):
        audit.append(eng, "package_refused", {"reason": "llm_origin"}, now=now)
        raise PackageRefused("containment packages are never created from LLM/AI-originated input")
    target = content.get("target_asset")
    cls = gov.never_touch_class(target, scope) if target else None
    if cls:
        audit.append(eng, "package_refused", {"reason": "never_touch", "class": cls}, now=now)
        raise PackageRefused(f"target is in the never-touch class '{cls}': act manually")
    open_pk = [p for p in list_packages(eng) if p.get("status") == STATUS_PENDING
               and (gov.parse_instant(p.get("expires_at")) or now) > now]
    max_open = int((cfg.get("packages") or {}).get("maxOpen") or 50)
    if len(open_pk) >= max_open:
        audit.append(eng, "package_refused", {"reason": "max_open_packages", "open": len(open_pk)}, now=now)
        raise PackageRefused("too many open packages for this engagement; review the queue")
    if not content.get("ticket"):
        t3 = scope.get("tier3Governance") if isinstance(scope.get("tier3Governance"), Mapping) else {}
        content["ticket"] = str(t3.get("changeWindowTicket") or "")
    pkg: Dict[str, Any] = {
        "schema": SCHEMA_PACKAGE,
        "id": "PKG-" + secrets.token_hex(4).upper(),
        "created_at": gov.iso(now),
        "expires_at": gov.iso(now + timedelta(hours=acfg.PACKAGE_TTL_HOURS)),
        "status": STATUS_PENDING,
        "content": content,
        "approvals": [],
        "history": [],
    }
    pkg["sha256"] = package_sha(pkg)
    if content.get("runbook_id"):
        ev = containment.evaluate_request(_draft_request(content), scope=scope_for_eval(scope), execute=False, now=now)
        pkg["evaluation"] = {k: ev.get(k) for k in ("decision", "hard_refusals", "gate_failures", "independent_sources",
                                                    "never_touch_class")}
    else:
        pkg["evaluation"] = {"decision": "PROPOSAL_ONLY",
                             "note": "no runbook could be derived automatically; approvers confirm the need, "
                                     "the operator picks a runbook via python -m axoltek.response contain"}
    with _xlock(eng):
        _save_package(eng, pkg)
    audit.append(eng, "package_created", {"package_id": pkg["id"], "package_sha256": pkg["sha256"],
                                          "event_class": content.get("event_class"), "severity": content.get("severity"),
                                          "runbook_id": content.get("runbook_id")}, now=now)
    return pkg


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------

def _load_tokens(eng: PathLike) -> Dict[str, Dict[str, Any]]:
    data = gov.load_json(_tokens_path(eng), default={})
    return data if isinstance(data, dict) else {}


def _save_tokens(eng: PathLike, data: Mapping[str, Any]) -> None:
    gov.write_json(_tokens_path(eng), dict(data))


def mint_links(eng: PathLike, cfg: Mapping[str, Any], pkg: Mapping[str, Any], *,
               now: Optional[datetime] = None) -> List[Tuple[Dict[str, Any], str]]:
    """Mint one single-use link per configured approver. Returns [(approver, link)] (tokens not stored)."""
    now = now or gov.utcnow()
    base = str((cfg.get("service") or {}).get("publicBaseUrl") or "").rstrip("/")
    if not base:
        svc = cfg.get("service") or {}
        base = f"http://{svc.get('bind', '127.0.0.1')}:{svc.get('port', acfg.DEFAULT_PORT)}"
    pkg_exp = gov.parse_instant(pkg["expires_at"]) or now
    link_ttl = int((cfg.get("packages") or {}).get("linkTtlMinutes") or 120)
    exp = min(pkg_exp, now + timedelta(minutes=link_ttl))
    out = []
    with _xlock(eng):
        toks = _load_tokens(eng)
        for a in cfg.get("approvers") or []:
            tok = secrets.token_urlsafe(32)
            toks[token_hash(tok)] = {"package_id": pkg["id"], "approver_id": a["id"], "package_sha256": pkg["sha256"],
                                     "created_at": gov.iso(now), "expires_at": gov.iso(exp), "used": False,
                                     "failed_attempts": 0}
            out.append((dict(a), f"{base}/v1/approve/{tok}"))
            audit.append(eng, "link_minted", {"package_id": pkg["id"], "approver_id": a["id"],
                                              "token_hash": token_hash(tok), "expires_at": gov.iso(exp)}, now=now)
        _save_tokens(eng, toks)
    return out


def _revoke_package_tokens(toks: Dict[str, Dict[str, Any]], pkg_id: str, why: str) -> int:
    n = 0
    for rec in toks.values():
        if rec.get("package_id") == pkg_id and not rec.get("used"):
            rec["used"] = True
            rec["revoked"] = why
            n += 1
    return n


def update_package(eng: PathLike, pkg_id: str, changes: Mapping[str, Any], *, by: str,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """Change package content: new hash, all approvals voided, all links revoked (MUST rule 19)."""
    now = now or gov.utcnow()
    with _xlock(eng):
        pkg = load_package(eng, pkg_id)
        if not pkg:
            raise ValueError("no such package")
        old = pkg["sha256"]
        pkg["content"].update(copy.deepcopy(dict(changes)))
        pkg["sha256"] = package_sha(pkg)
        voided = len(pkg.get("approvals") or [])
        pkg["approvals"] = []
        if pkg.get("status") == STATUS_APPROVED:
            pkg["status"] = STATUS_PENDING
        pkg.setdefault("history", []).append({"at": gov.iso(now), "action": "updated", "by": by,
                                              "old_sha256": old, "voided_approvals": voided})
        toks = _load_tokens(eng)
        revoked = _revoke_package_tokens(toks, pkg_id, "package changed")
        _save_tokens(eng, toks)
        _save_package(eng, pkg)
    audit.append(eng, "package_updated", {"package_id": pkg_id, "old_sha256": old, "package_sha256": pkg["sha256"],
                                          "voided_approvals": voided, "revoked_links": revoked, "by": by}, now=now)
    return pkg


def csrf_for(eng: PathLike, th: str, pkg_sha: str) -> str:
    return hmac.new(_service_key(eng), f"{th}|{pkg_sha}".encode(), hashlib.sha256).hexdigest()


def _lookup(eng: PathLike, token: str, now: datetime) -> Tuple[str, Dict[str, Any], Dict[str, Any]]:
    if not _TOKEN.fullmatch(str(token or "")):
        raise ApprovalError("malformed token", "This link is not valid or has expired.")
    th = token_hash(token)
    rec = _load_tokens(eng).get(th)
    if not rec:
        raise ApprovalError("unknown token", "This link is not valid or has expired.")
    if rec.get("used"):
        raise ApprovalError("token already used or revoked", "This link has already been used.")
    exp = gov.parse_instant(rec.get("expires_at"))
    if exp is None or now >= exp:
        raise ApprovalError("token expired", "This link has expired.")
    pkg = load_package(eng, rec["package_id"])
    if not pkg:
        raise ApprovalError("package missing", "This link is not valid or has expired.")
    pexp = gov.parse_instant(pkg.get("expires_at"))
    if pexp is None or now >= pexp:
        raise ApprovalError("package expired", "This containment package has expired.")
    if pkg.get("status") != STATUS_PENDING:
        raise ApprovalError(f"package status {pkg.get('status')}", "This package is no longer awaiting approval.")
    if rec.get("package_sha256") != pkg.get("sha256") or package_sha(pkg) != pkg.get("sha256"):
        raise ApprovalError("package hash changed", "This package changed after the link was sent; a new link is needed.")
    return th, rec, pkg


def _approver(cfg: Mapping[str, Any], approver_id: str) -> Optional[Dict[str, Any]]:
    for a in cfg.get("approvers") or []:
        if a.get("id") == approver_id:
            return dict(a)
    return None


# ---------------------------------------------------------------------------
# Pages (no external assets; served with a strict CSP by the service)
# ---------------------------------------------------------------------------

_CSS = ("body{font-family:system-ui,sans-serif;max-width:36rem;margin:2rem auto;padding:0 1rem;color:#111;background:#fff}"
        "h1{font-size:1.3rem}dt{font-weight:600}dd{margin:0 0 .6rem 0}label{display:block;margin-top:1rem}"
        "input,textarea{width:100%;padding:.5rem;font-size:1rem;box-sizing:border-box}"
        "button{margin-top:1rem;padding:.7rem 1.2rem;font-size:1rem}.warn{color:#8a1c1c}")


def _page(title: str, body: str) -> str:
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<meta name=\"referrer\" content=\"no-referrer\">"
            f"<title>{html.escape(title)}</title><style>{_CSS}</style></head><body>{body}</body></html>")


def error_page(public: str) -> str:
    return _page("Axoltek approval", f"<h1>Axoltek approval</h1><p>{html.escape(public)}</p>")


def render_get(eng: PathLike, cfg: Mapping[str, Any], token: str, *, now: Optional[datetime] = None) -> str:
    """Confirmation page. Never changes state (other than audit)."""
    now = now or gov.utcnow()
    th, rec, pkg = _lookup(eng, token, now)
    c = pkg["content"]
    tgt = c.get("target_asset")
    tgt_txt = ", ".join(f"{k}={v}" for k, v in tgt.items() if k in ("name", "hostname", "ip", "id")) if isinstance(tgt, Mapping) else str(tgt or "")
    ev = pkg.get("evaluation") or {}
    rows = [("Package", pkg["id"]), ("Severity", c.get("severity", "")), ("Event", c.get("event_class", "")),
            ("Proposed runbook", c.get("runbook_id") or "(operator to choose)"), ("Target", tgt_txt),
            ("Why", "; ".join(c.get("reasons") or [])[:600]), ("Package SHA-256", pkg["sha256"]),
            ("Expires", pkg["expires_at"]), ("Gate status now", str(ev.get("decision", "")))]
    dl = "".join(f"<dt>{html.escape(k)}</dt><dd>{html.escape(str(v))}</dd>" for k, v in rows)
    csrf = csrf_for(eng, th, pkg["sha256"])
    # No action attribute: the browser posts back to the same URL, so the token is never echoed.
    form = ("<form method=\"post\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            # The approver's name is NOT shown: the person holding the link has to know it (rule 13).
            "<label>Type your full name (the name this approval link was issued to)"
            "<input name=\"typed_name\" autocomplete=\"off\" required maxlength=\"120\"></label>"
            "<label>Reason (recorded in the audit log)<textarea name=\"reason\" required maxlength=\"500\"></textarea></label>"
            "<button type=\"submit\">Approve containment</button></form>")
    audit.append(eng, "approval_page_viewed", {"package_id": pkg["id"], "approver_id": rec["approver_id"],
                                               "token_hash": th}, now=now)
    body = ("<h1>Containment approval</h1><p class=\"warn\">Two different people must approve. Opening this page "
            "does not approve anything.</p>" f"<dl>{dl}</dl>{form}")
    return _page("Axoltek approval", body)


def approve(eng: PathLike, cfg: Mapping[str, Any], scope: Mapping[str, Any], token: str, form: Mapping[str, str], *,
            now: Optional[datetime] = None) -> Dict[str, Any]:
    """Process a POSTed approval. Raises ApprovalError on refusal (audited)."""
    now = now or gov.utcnow()
    with _xlock(eng):
        try:
            th, rec, pkg = _lookup(eng, token, now)
        except ApprovalError as exc:
            audit.append(eng, "approval_rejected", {"token_hash": token_hash(token) if token else "", "why": str(exc)}, now=now)
            raise
        a = _approver(cfg, rec["approver_id"])

        def fail(why: str, public: str = "This approval could not be accepted.") -> None:
            toks = _load_tokens(eng)
            r = toks.get(th, {})
            r["failed_attempts"] = int(r.get("failed_attempts", 0)) + 1
            if r["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                r["used"] = True
                r["revoked"] = "too many failed attempts"
            toks[th] = r
            _save_tokens(eng, toks)
            audit.append(eng, "approval_rejected", {"package_id": pkg["id"], "approver_id": rec["approver_id"],
                                                    "token_hash": th, "why": why}, now=now)
            raise ApprovalError(why, public)

        if not hmac.compare_digest(str(form.get("csrf") or ""), csrf_for(eng, th, pkg["sha256"])):
            fail("csrf token missing or invalid", "The form expired; open the link again.")
        if not a:
            fail("approver no longer configured")
        name = str(a.get("name") or "")
        typed = str(form.get("typed_name") or "")
        if not gov.is_human_name(name, scope) or gov.llm_named_identity(typed):
            fail("approver identity is not a real named human")
        if not gov.person_key(typed) or not gov.same_person(typed, name):
            fail("typed name does not match the approver", "The typed name does not match the approver for this link.")
        reason = " ".join(str(form.get("reason") or "").split())[:500]
        if len(reason) < 3:
            fail("reason missing", "A reason is required.")
        if any(gov.same_person(x["name"], name) for x in pkg.get("approvals") or []):
            fail("same person already approved", "You have already approved this package; a second, different person is required.")
        approval = {"approver_id": a["id"], "name": name, "at": gov.iso(now), "package_sha256": pkg["sha256"],
                    "reason": reason, "token_hash": th}
        pkg.setdefault("approvals", []).append(approval)
        toks = _load_tokens(eng)
        toks[th]["used"] = True
        toks[th]["used_at"] = gov.iso(now)
        _save_tokens(eng, toks)
        audit.append(eng, "approval_recorded", {"package_id": pkg["id"], "approver_id": a["id"], "token_hash": th,
                                                "package_sha256": pkg["sha256"]}, now=now)
        result: Dict[str, Any] = {"package_id": pkg["id"], "approvals": len(pkg["approvals"]), "status": pkg["status"]}
        valid = [x for x in pkg["approvals"] if x.get("package_sha256") == pkg["sha256"]]
        ok2, _ = gov.check_two_person([x["name"] for x in valid])
        if ok2:
            pkg["status"] = STATUS_APPROVED
            result["status"] = STATUS_APPROVED
            result["completion"] = _complete(eng, scope, pkg, valid, now)
        _save_package(eng, pkg)
    return result


def _complete(eng: PathLike, scope: Mapping[str, Any], pkg: Dict[str, Any], approvals: List[Mapping[str, Any]],
              now: datetime) -> Dict[str, Any]:
    """Two distinct humans approved: hand the request to the EXISTING containment gates."""
    content = pkg["content"]
    first = approvals[0]
    trigger = {"by": first["name"], "at": first["at"], "reason": first.get("reason", ""), "origin": "human"}
    completion: Dict[str, Any] = {"at": gov.iso(now), "approvers": [x["name"] for x in approvals]}
    if content.get("runbook_id"):
        req = _draft_request(content, approvals, trigger)
        result = containment.evaluate_request(req, scope=scope_for_eval(scope), execute=True, now=now)
        written = containment.write_outputs(eng, req, result)
        completion.update({"decision": result["decision"], "hard_refusals": result["hard_refusals"],
                           "gate_failures": result["gate_failures"],
                           "written": [str(Path(p).relative_to(eng)) if str(p).startswith(str(eng)) else str(p) for p in written],
                           "dispatch": "manual: the execution package (if any) is dispatched by a human operator"})
    else:
        completion.update({"decision": "APPROVED_PROPOSAL",
                           "dispatch": "operator builds the request with python -m axoltek.response contain"})
    pkg["completion"] = completion
    audit.append(eng, "package_approved", {"package_id": pkg["id"], "package_sha256": pkg["sha256"],
                                           "decision": completion.get("decision")}, now=now)
    audit.anchor(eng, "package approved")
    return completion


def expire_packages(eng: PathLike, *, now: Optional[datetime] = None) -> List[str]:
    now = now or gov.utcnow()
    expired = []
    with _xlock(eng):
        for pkg in list_packages(eng):
            if pkg.get("status") == STATUS_PENDING:
                exp = gov.parse_instant(pkg.get("expires_at"))
                if exp is None or now >= exp:
                    pkg["status"] = STATUS_EXPIRED
                    _save_package(eng, pkg)
                    expired.append(pkg["id"])
    for pid in expired:
        audit.append(eng, "package_expired", {"package_id": pid}, now=now)
    return expired

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The owner's fix-catalogue key ceremony (owner decision 6; docs/dev/SWARM-WAVE5-CONTRACT.md 3.1).

Until the owner performs this ceremony **in the app**, no fix from the catalogue runs: Tier-2 / Tier-3 catalogue
and patch cards stay recommendations (plans, exports and tickets only). The ceremony:

1. the owner reviews every entry of ``data/remediation-commands.json`` with its exact command, pre-check,
   post-check and undo step (:func:`review_list`);
2. types their full name and a passphrase twice and confirms they read every entry (:func:`perform`);
3. a fresh Ed25519 key is made and saved encrypted with that passphrase in the owner's own profile
   (``~/.axoltek/catalogue-trust/``), the reviewed catalogue is signed with it, and ``ceremony.json`` records who,
   when and which catalogue (signed by the same key).

Execution trusts ONLY this key and the signature kept next to it (:func:`load_for_execution`). The engagement
operator key, ``$AXOLTEK_CATALOGUE_PUBKEY``, ``data/keys/remediation-catalogue.pub`` and any ``.sig`` next to the
repository catalogue never turn execution on. Any change to the catalogue turns execution off
(``catalogue_changed``) until the owner reviews and signs again (:func:`resign`). :func:`revoke` deletes the
signature at once (no passphrase needed: revoking can only take trust away).

Rules: every writer needs an explicit ``root`` (the GUI passes :func:`default_root`, tests pass a temp folder);
nothing is ever written into the repository; passphrases are never logged, returned or stored; there is no
command-line ceremony. Every function returns ``{"ok": False, "error": <code>}`` instead of raising.
The key fingerprint is also pinned OUTSIDE the ceremony folder, in this computer's HMAC-protected audit anchor
store (``~/.axoltek/audit-anchors``, section ``catalogue_ceremony``). A ceremony folder whose key does not match the
pinned fingerprint (or a pin that is missing or edited) reads ``damaged`` and nothing runs. Making a new key after
an earlier one needs that earlier key's passphrase; an owner who lost it can "start over", which is recorded in
the history and shown in the app and the report.

Limit (said plainly in the GUI): this detects a swapped key folder, it does not prevent it. Someone who can change
files in this user's own profile (and so also the anchor store and its key) could still replace both; anything
running as this user can do what this user can do. Deleting the signature only stops execution.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

STATES = ("not_done", "active", "catalogue_changed", "revoked", "damaged")
MIN_PASSPHRASE = 12
SCHEMA = "axoltek.catalogue-ceremony/1"
KEY_NAME = "catalogue-signing.key"
PUB_NAME = "catalogue-signing.pub"
SIG_NAME = "remediation-commands.json.sig"
CEREMONY_NAME = "ceremony.json"
REVOKED_NAME = "revoked.json"
OLD_DIR = "old-keys"
#: The pinned ceremony key fingerprint lives in the audit anchor store (agent.audit_anchor), not in this folder.
PIN_SECTION = "catalogue_ceremony"
PIN_NAME = "key"
MAX_FILE_BYTES = 4 * 1024 * 1024
ERRORS = ("confirm_required", "not_real_name", "weak_passphrase", "passphrase_mismatch", "already_done",
          "catalogue_invalid", "catalogue_changed", "io_error", "not_done", "revoked", "wrong_passphrase",
          "not_owner", "bad_root", "previous_key_required")
REFUSE_KEYS = {"not_done": "swarm.refuse.ceremony_pending", "catalogue_changed": "swarm.refuse.ceremony_changed",
               "revoked": "swarm.refuse.ceremony_revoked", "damaged": "swarm.refuse.ceremony_damaged"}

#: Test seam (set by tools/axoltek/tests/conftest.py): ``check(root) -> bool``; a writer refuses a root it rejects.
WRITE_ROOT_CHECK: Optional[Callable[[Path], bool]] = None
#: Owner-only file permissions (``trust.keys.restrict_to_owner``); injectable for tests.
RESTRICT: Optional[Callable[[Path], Any]] = None


def default_root() -> Path:
    return Path.home() / ".axoltek" / "catalogue-trust"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _iso(dt: Optional[datetime] = None) -> str:
    d = dt if isinstance(dt, datetime) and dt.tzinfo is not None else datetime.now(timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _catalogue_path(catalogue_path: Any) -> Path:
    from axoltek.remediation.catalogue import DEFAULT_CATALOGUE_PATH
    return Path(catalogue_path) if catalogue_path else DEFAULT_CATALOGUE_PATH


def _err(code: str) -> Dict[str, Any]:
    return {"ok": False, "error": code}


def _root_ok(root: Any) -> Optional[Path]:
    """The writer's root, or None when it may not be written (missing, inside the repository, refused by the
    test seam)."""
    if root is None or (isinstance(root, str) and not root.strip()):
        return None
    try:
        r = Path(root).resolve()
        repo = _repo_root().resolve()
        if r == repo or repo in r.parents:
            return None
        if WRITE_ROOT_CHECK is not None and not WRITE_ROOT_CHECK(r):
            return None
        return r
    except Exception:
        return None


def _read_json(p: Path) -> Optional[Dict[str, Any]]:
    try:
        if not p.is_file() or p.stat().st_size > MAX_FILE_BYTES:
            return None
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def _write_json(p: Path, doc: Dict[str, Any]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    os.replace(tmp, p)


def _restrict(p: Path) -> None:
    try:
        fn = RESTRICT
        if fn is None:
            from axoltek.trust.keys import restrict_to_owner as fn  # type: ignore[assignment]
        fn(p)
    except Exception:
        pass


def fingerprint(public_key: Any) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = public_key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


# ------------------------------------------------------------------------------------------ review ---
def _current(catalogue_path: Any) -> Tuple[Optional[Dict[str, Any]], str, List[str]]:
    """(parsed catalogue, sha256 of the bytes, validation errors). The signature is NOT looked at here."""
    from axoltek.remediation.catalogue import load_catalogue
    cat = load_catalogue(_catalogue_path(catalogue_path), public_keys=[_NoKey()])
    if not cat.sha256:
        return None, "", list(cat.errors) or ["unreadable"]
    return (cat.data if cat.data else None), cat.sha256, list(cat.errors)


class _NoKey:
    """A key object that verifies nothing: makes load_catalogue skip every default trust source."""

    def public_bytes(self, *a: Any, **k: Any) -> bytes:   # pragma: no cover - only for fingerprinting
        return b"\x00" * 32

    def verify(self, *a: Any, **k: Any) -> None:
        from cryptography.exceptions import InvalidSignature
        raise InvalidSignature()


def review_list(*, catalogue_path: Any = None) -> Dict[str, Any]:
    """Every entry with its exact argv lists, for the owner to read before signing. Never raises."""
    try:
        data, sha, errors = _current(catalogue_path)
        entries = []
        for e in (data or {}).get("entries") or []:
            if not isinstance(e, dict):
                continue
            rb = e.get("rollback") if isinstance(e.get("rollback"), dict) else {}
            entries.append({"id": str(e.get("id") or ""), "title": str(e.get("title") or ""),
                            "tier": e.get("tier"), "stage": e.get("stage"), "os": list(e.get("os") or []),
                            "command": list(e.get("command") or []), "precheck": list(e.get("precheck") or []),
                            "postcheck": list(e.get("postcheck") or []), "rollback_method": rb.get("method"),
                            "rollback": list(rb.get("argv") or []),
                            "requires_maintenance_window": bool(e.get("requires_maintenance_window")),
                            "domain_wide": bool(e.get("domain_wide"))})
        return {"ok": True, "catalogue_sha256": sha, "version": str((data or {}).get("catalogue_version") or ""),
                "errors": [str(x)[:300] for x in errors][:50], "entries": entries}
    except Exception:
        return _err("io_error")


# ------------------------------------------------------------------------------------------ status ---
def _signed_body(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in doc.items() if k != "sig"}


def _load_pub(root: Path) -> Any:
    from axoltek.trust.keys import load_public_key
    return load_public_key(root / PUB_NAME)


def _ceremony_doc(root: Path) -> Tuple[Optional[Dict[str, Any]], Any]:
    """(verified ceremony body, public key) or (None, None) when damaged. Raises nothing."""
    from axoltek.trust.keys import verify_canonical
    doc = _read_json(root / CEREMONY_NAME)
    if doc is None or doc.get("schema") != SCHEMA or not isinstance(doc.get("sig"), str):
        return None, None
    try:
        pub = _load_pub(root)
    except Exception:
        return None, None
    if doc.get("key_fingerprint") != fingerprint(pub):
        return None, None
    if not verify_canonical(_signed_body(doc), doc["sig"], pub):
        return None, None
    return doc, pub


def _pin(root: Path) -> Tuple[str, Optional[Dict[str, Any]]]:
    """The fingerprint pinned outside the folder: ``("ok", {"entries", "head"})``, ``("none", None)`` (no
    ceremony was ever recorded for this folder on this computer) or ``("tampered", None)``."""
    try:
        from axoltek.agent.audit_anchor import anchored_position
        pos = anchored_position(root, PIN_SECTION, PIN_NAME)
    except Exception:
        return "tampered", None
    if pos is None or not pos.get("head"):
        return "none", None
    return "ok", pos


def _set_pin(root: Path, fp: str, count: int) -> None:
    from axoltek.agent.audit_anchor import _update
    _update(root, PIN_SECTION, PIN_NAME, int(count), str(fp))


def _set_aside_tampered_pin(root: Path, n: datetime) -> None:
    """Start over with an edited pin: the edited anchor file is kept (renamed), never silently repaired."""
    from axoltek.agent.audit_anchor import anchor_path
    ap = anchor_path(root)
    if ap.exists():
        os.replace(ap, ap.with_name(ap.name + ".replaced-" + _iso(n).replace(":", "")))


def _unlock_previous(root: Path, fp: str, passphrase: Any) -> bool:
    """True when ``passphrase`` opens a key in this folder (current or set aside) whose fingerprint is ``fp``."""
    if not isinstance(passphrase, str) or not passphrase:
        return False
    from axoltek.trust.keys import load_private_key
    cands = [root / KEY_NAME]
    try:
        cands += sorted((root / OLD_DIR).glob("*.key"))
    except Exception:
        pass
    for p in cands[:50]:
        try:
            if not p.is_file():
                continue
            priv = load_private_key(p, passphrase=passphrase)
            if fingerprint(priv.public_key()) == fp:
                return True
        except Exception:
            continue
    return False


def _state(root: Path, catalogue_path: Any) -> Tuple[str, Optional[Dict[str, Any]], Any, str]:
    """(state, ceremony doc, public key, current catalogue sha)."""
    _data, cur_sha, _errs = _current(catalogue_path)
    pin_state, pin = _pin(root)
    if not (root / CEREMONY_NAME).exists():
        if (root / KEY_NAME).exists() or (root / SIG_NAME).exists() or pin_state != "none":
            return "damaged", None, None, cur_sha
        return "not_done", None, None, cur_sha
    doc, pub = _ceremony_doc(root)
    if doc is None:
        return "damaged", None, None, cur_sha
    if pin_state != "ok" or (pin or {}).get("head") != doc.get("key_fingerprint"):
        # The key in this folder is not the one this computer recorded: a swapped or hand-made folder.
        return "damaged", None, None, cur_sha
    if (root / REVOKED_NAME).exists():
        return "revoked", doc, pub, cur_sha
    if not (root / SIG_NAME).is_file() or not (root / KEY_NAME).is_file():
        return "damaged", doc, pub, cur_sha
    if not cur_sha or cur_sha != doc.get("catalogue_sha256"):
        return "catalogue_changed", doc, pub, cur_sha
    env = _read_json(root / SIG_NAME)
    from axoltek.trust.keys import key_fingerprint, verify_canonical
    if env is None or env.get("key_fingerprint") != key_fingerprint(pub):
        return "damaged", doc, pub, cur_sha
    if not verify_canonical(_data, str(env.get("signature") or ""), pub):
        return "catalogue_changed", doc, pub, cur_sha
    return "active", doc, pub, cur_sha


def status(root: Any, *, catalogue_path: Any = None) -> Dict[str, Any]:
    try:
        r = Path(root) if root is not None else default_root()
        state, doc, _pub, cur = _state(r, catalogue_path)
        d = doc or {}
        pin_state, _p = _pin(r)
        hist = [h for h in (d.get("history") or []) if isinstance(h, dict)][-20:]
        return {"ok": True, "state": state, "owner_name": d.get("owner_name"), "performed_at": d.get("performed_at"),
                "key_fingerprint": d.get("key_fingerprint"), "catalogue_sha256": d.get("catalogue_sha256"),
                "current_catalogue_sha256": cur or None, "catalogue_version": d.get("catalogue_version"),
                "execution_enabled": state == "active",
                # A new key after an earlier one needs the earlier passphrase (or a recorded "start over").
                "previous_key": state in ("revoked", "damaged") and pin_state != "none",
                "history": [{"event": str(h.get("event") or ""), "at": h.get("at"), "by": str(h.get("by") or "")}
                            for h in hist],
                "started_over": any(h.get("event") == "started_over" for h in hist)}
    except Exception:
        return {"ok": True, "state": "damaged", "owner_name": None, "performed_at": None, "key_fingerprint": None,
                "catalogue_sha256": None, "current_catalogue_sha256": None, "catalogue_version": None,
                "execution_enabled": False, "previous_key": True, "history": [], "started_over": False}


# ---------------------------------------------------------------------------------------- writers ---
def _check_person(name: Any) -> Optional[str]:
    from axoltek.trust.tickets import is_real_name
    return None if is_real_name(" ".join(str(name or "").split())) else "not_real_name"


def _sign_catalogue(root: Path, private_key: Any, data: Dict[str, Any], sha: str, now: datetime) -> None:
    from axoltek.trust.keys import key_fingerprint, sign_canonical
    env = {"signer": "owner-ceremony", "key_fingerprint": key_fingerprint(private_key.public_key()),
           "algorithm": "Ed25519", "signed_at": _iso(now), "catalogue_sha256": sha,
           "signature": sign_canonical(data, private_key)}
    _write_json(root / SIG_NAME, env)


def _write_ceremony(root: Path, private_key: Any, body: Dict[str, Any]) -> None:
    from axoltek.trust.keys import sign_canonical
    doc = dict(body)
    doc.pop("sig", None)
    doc["sig"] = sign_canonical(doc, private_key)
    _write_json(root / CEREMONY_NAME, doc)


def perform(root: Any, *, owner_name: Any, passphrase: Any, passphrase_again: Any, reviewed_sha256: Any,
            confirm: Any, catalogue_path: Any = None, now: Optional[datetime] = None,
            previous_passphrase: Any = None, start_over: Any = False) -> Dict[str, Any]:
    """The ceremony itself (GUI only). Allowed when the state is ``not_done``, ``revoked`` or ``damaged``.

    When this computer already recorded a key for this folder (the pin), the new key is made only with that
    earlier key's passphrase (``previous_passphrase``), so withdrawing the key and making a new one cannot take the
    ceremony over. An owner who lost it passes ``start_over=True``: allowed, and recorded as ``started_over`` in the
    history (shown in the app and the report). The files are staged first and moved into place with
    ``ceremony.json`` last; an earlier key is set aside in ``old-keys/``, never deleted."""
    r = _root_ok(root)
    if r is None:
        return _err("bad_root")
    if confirm is not True:
        return _err("confirm_required")
    name = " ".join(str(owner_name or "").split())[:120]
    bad = _check_person(name)
    if bad:
        return _err(bad)
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE or not passphrase.strip():
        return _err("weak_passphrase")
    if passphrase != passphrase_again:
        return _err("passphrase_mismatch")
    stage: Optional[Path] = None
    try:
        state, old, _pub, cur = _state(r, catalogue_path)
        if state not in ("not_done", "revoked", "damaged"):
            return _err("already_done")
        data, sha, errors = _current(catalogue_path)
        if data is None or errors or not (data.get("entries") or []):
            return _err("catalogue_invalid")
        if not isinstance(reviewed_sha256, str) or reviewed_sha256 != sha:
            return _err("catalogue_changed")
        pin_state, pin = _pin(r)
        started_over = False
        if pin_state != "none":
            if start_over is True:
                started_over = True
            elif pin_state != "ok" or not isinstance(previous_passphrase, str) or not previous_passphrase:
                return _err("previous_key_required")
            elif not _unlock_previous(r, str((pin or {}).get("head")), previous_passphrase):
                return _err("wrong_passphrase")
        from axoltek.trust.keys import export_private_key_pem, export_public_key_pem, generate_keypair
        n = now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)
        priv, pub = generate_keypair()
        fp = fingerprint(pub)
        r.mkdir(parents=True, exist_ok=True)
        _restrict(r)
        stage = r / f".staging-{os.getpid()}-{secrets.token_hex(4)}"
        stage.mkdir()
        _restrict(stage)
        fd = os.open(str(stage / KEY_NAME), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        _restrict(stage / KEY_NAME)
        with os.fdopen(fd, "wb") as fh:
            fh.write(export_private_key_pem(priv, passphrase=passphrase))
        (stage / PUB_NAME).write_bytes(export_public_key_pem(pub))
        _sign_catalogue(stage, priv, data, sha, n)
        prev = old if old is not None else (_read_json(r / CEREMONY_NAME) or {})
        history = [h for h in (prev.get("history") or []) if isinstance(h, dict)][-50:]
        if state == "revoked":
            rev = _read_json(r / REVOKED_NAME) or {}
            history.append({"event": "revoked", "at": str(rev.get("at") or _iso(n)), "by": str(rev.get("by") or ""),
                             "catalogue_sha256": str((old or {}).get("catalogue_sha256") or "")})
        elif state == "damaged":
            history.append({"event": "damaged", "at": _iso(n), "by": "", "catalogue_sha256": ""})
        if started_over:
            history.append({"event": "started_over", "at": _iso(n), "by": name, "catalogue_sha256": sha})
        history.append({"event": "performed", "at": _iso(n), "by": name, "catalogue_sha256": sha})
        body = {"schema": SCHEMA, "owner_name": name, "performed_at": _iso(n), "key_fingerprint": fp,
                "catalogue_sha256": sha, "catalogue_version": str(data.get("catalogue_version") or ""),
                "entries_reviewed": len(data.get("entries") or []), "history": history, "revoked_at": None}
        _write_ceremony(stage, priv, body)
        # Swap in: the earlier key is set aside (an unfinished swap reads "damaged" and can be redone with the
        # earlier passphrase), ceremony.json goes last, then the pin outside the folder.
        if (r / KEY_NAME).exists():
            (r / OLD_DIR).mkdir(exist_ok=True)
            _restrict(r / OLD_DIR)
            os.replace(r / KEY_NAME, r / OLD_DIR / f"{_iso(n).replace(':', '')}-{secrets.token_hex(4)}.key")
        for nm in (KEY_NAME, PUB_NAME, SIG_NAME, CEREMONY_NAME):
            os.replace(stage / nm, r / nm)
        _restrict(r / KEY_NAME)
        if started_over and pin_state == "tampered":
            _set_aside_tampered_pin(r, n)
        _set_pin(r, fp, int((pin or {}).get("entries") or 0) + 1)
        try:
            (r / REVOKED_NAME).unlink()
        except OSError:
            pass
        return {"ok": True, "state": "active", "key_fingerprint": fp, "catalogue_sha256": sha,
                "started_over": started_over}
    except Exception:
        return _err("io_error")
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)


def resign(root: Any, *, owner_name: Any, passphrase: Any, reviewed_sha256: Any, confirm: Any,
           catalogue_path: Any = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """After a catalogue update: the owner reviews again and signs with the SAME key (``catalogue_changed`` ->
    ``active``)."""
    r = _root_ok(root)
    if r is None:
        return _err("bad_root")
    if confirm is not True:
        return _err("confirm_required")
    name = " ".join(str(owner_name or "").split())[:120]
    bad = _check_person(name)
    if bad:
        return _err(bad)
    try:
        state, doc, pub, cur = _state(r, catalogue_path)
        if state == "not_done":
            return _err("not_done")
        if state == "revoked":
            return _err("revoked")
        if state != "catalogue_changed" or doc is None:
            return _err("already_done" if state == "active" else "io_error")
        from axoltek.trust.tickets import name_key
        if name_key(name) != name_key(doc.get("owner_name")):
            return _err("not_owner")
        data, sha, errors = _current(catalogue_path)
        if data is None or errors or not (data.get("entries") or []):
            return _err("catalogue_invalid")
        if not isinstance(reviewed_sha256, str) or reviewed_sha256 != sha:
            return _err("catalogue_changed")
        from axoltek.trust.keys import load_private_key
        try:
            priv = load_private_key(r / KEY_NAME, passphrase=str(passphrase or ""))
        except Exception:
            return _err("wrong_passphrase")
        if fingerprint(priv.public_key()) != doc.get("key_fingerprint"):
            return _err("wrong_passphrase")
        n = now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)
        _sign_catalogue(r, priv, data, sha, n)
        body = {k: v for k, v in doc.items() if k != "sig"}
        body["history"] = list(body.get("history") or [])[-50:] + [
            {"event": "resigned", "at": _iso(n), "by": name, "catalogue_sha256": sha}]
        body["catalogue_sha256"] = sha
        body["catalogue_version"] = str(data.get("catalogue_version") or "")
        body["entries_reviewed"] = len(data.get("entries") or [])
        _write_ceremony(r, priv, body)
        return {"ok": True, "state": "active", "key_fingerprint": doc.get("key_fingerprint"), "catalogue_sha256": sha}
    except Exception:
        return _err("io_error")


def revoke(root: Any, *, by: Any, confirm: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Turn execution off at once: the catalogue signature is deleted and a revocation note is written."""
    r = _root_ok(root)
    if r is None:
        return _err("bad_root")
    if confirm is not True:
        return _err("confirm_required")
    name = " ".join(str(by or "").split())[:120]
    bad = _check_person(name)
    if bad:
        return _err(bad)
    try:
        if not (r / CEREMONY_NAME).exists() and not (r / SIG_NAME).exists():
            return _err("not_done")
        n = now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)
        try:
            (r / SIG_NAME).unlink()
        except FileNotFoundError:
            pass
        _write_json(r / REVOKED_NAME, {"schema": SCHEMA + "#revoked", "by": name, "at": _iso(n)})
        return {"ok": True, "state": "revoked"}
    except Exception:
        return _err("io_error")


# ------------------------------------------------------------------------------------- execution ---
def load_for_execution(root: Any = None, *, catalogue_path: Any = None) -> Tuple[Any, str]:
    """``(LoadedCatalogue, "")`` only when the ceremony is ``active`` and the catalogue signature verifies with the
    ceremony key ONLY (no other trust source is ever consulted); otherwise ``(None, swarm.refuse.* key)``."""
    try:
        r = Path(root) if root is not None else default_root()
        state, doc, pub, cur = _state(r, catalogue_path)
        if state != "active" or doc is None or pub is None:
            return None, REFUSE_KEYS.get(state, "swarm.refuse.ceremony_damaged")
        from axoltek.remediation.catalogue import load_catalogue
        cat = load_catalogue(_catalogue_path(catalogue_path), public_keys=[pub], sig_path=r / SIG_NAME)
        if not cat.tier2_allowed or cat.sha256 != doc.get("catalogue_sha256"):
            return None, "swarm.refuse.ceremony_changed"
        return cat, ""
    except Exception:
        return None, "swarm.refuse.ceremony_damaged"


def key_ref(root: Any = None) -> str:
    """``sha256:...`` fingerprint of the ceremony key (for execution records), or "" when none."""
    try:
        r = Path(root) if root is not None else default_root()
        return fingerprint(_load_pub(r))
    except Exception:
        return ""


def _b64(b: bytes) -> str:          # pragma: no cover - kept for symmetry with trust.keys
    return base64.b64encode(b).decode("ascii")

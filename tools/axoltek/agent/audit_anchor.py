# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Anchors for the AI decision log and the Tier-2 policy usage file, kept OUTSIDE the engagement folder.

The decision log (``ai-decisions.jsonl``) and the policy usage file (``swarm/policy-usage.json``) are
hash chains. A chain on its own cannot show that its newest entries were cut off, that its last entry
was edited, or that the whole file was deleted. So every time this computer appends to one of them,
the newest position (entry count + hash of that entry) is also written here, in the user's own
profile (``~/.axoltek/audit-anchors``), not in the engagement folder that the agent, a sync tool or a
casual edit can change. Each anchor file carries an HMAC made with a per-install key kept next to it,
so an anchor edited by hand is noticed too.

What it gives:
  * a decision log or usage file that is shorter than, or different at, the anchored position is
    reported as changed (not "intact");
  * a log or usage file that was deleted after this computer recorded entries is reported as changed
    (not "no log yet").
Limits (said plainly in the GUI): someone who can change files in this user's own profile can also
rewrite the anchors. Entries appended on another computer (for example a synced copy) are allowed
after the anchored position.

Everything here fails closed for the CHECKS (a damaged anchor counts as "changed") and never stops
the WRITER (a failed anchor update is reported to the caller, which carries on).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any, Dict, Optional, Union

from axoltek.guard.lock import FileLock, atomic_write_json

SCHEMA = "axoltek.audit-anchor/1"


class AnchorTampered(RuntimeError):
    """The anchor file exists but cannot be trusted (unreadable or HMAC mismatch)."""


SANDBOX_ENV = "AXOLTEK_E2E_SANDBOX"
TEST_RUN_ENV = "AXOLTEK_TEST_RUN"      # set by the pytest conftest for the whole session (threads and module fixtures too)


class AnchorOutsideSandbox(AnchorTampered):
    """A test sandbox is active but the anchor folder resolves outside the system temp folder. A subclass of
    AnchorTampered so every check fails closed and every writer reports a failed anchor update."""


def anchor_root() -> Path:
    """``~/.axoltek/audit-anchors``. While a test sandbox is active (``AXOLTEK_E2E_SANDBOX``, set by the GUI E2E
    harness, the screenshot harness and their seeding helpers) or a pytest session is running (``AXOLTEK_TEST_RUN``), the folder MUST be inside the system temp folder:
    a helper that lost its sandbox home would otherwise write anchors into the real profile of this computer."""
    root = Path.home() / ".axoltek" / "audit-anchors"
    if os.environ.get(SANDBOX_ENV) or os.environ.get(TEST_RUN_ENV):
        import tempfile
        try:
            root.resolve().relative_to(Path(tempfile.gettempdir()).resolve())
        except ValueError:
            raise AnchorOutsideSandbox(f"{SANDBOX_ENV} is set but the audit-anchor folder is outside the temp "
                                       "folder; the real profile is never touched by a test run") from None
    return root


def _key_path() -> Path:
    return anchor_root() / "anchor.key"


def _engagement_id(engagement_dir: Union[str, Path]) -> str:
    try:
        p = str(Path(engagement_dir).resolve())
    except Exception:
        p = str(engagement_dir)
    if os.name == "nt":
        p = p.lower()
    return hashlib.sha256(p.encode("utf-8", "replace")).hexdigest()[:32]


def anchor_path(engagement_dir: Union[str, Path]) -> Path:
    return anchor_root() / f"{_engagement_id(engagement_dir)}.json"


def _load_key(create: bool) -> Optional[bytes]:
    kp = _key_path()
    if kp.exists():
        raw = kp.read_bytes().strip()
        try:
            key = bytes.fromhex(raw.decode("ascii"))
        except Exception as exc:
            raise AnchorTampered("anchor key cannot be read") from exc
        if len(key) < 32:
            raise AnchorTampered("anchor key is too short")
        return key
    if not create:
        return None
    kp.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(kp, "x", encoding="ascii") as f:   # exclusive: never replaces an existing key
            f.write(secrets.token_bytes(32).hex())
    except FileExistsError:
        pass
    try:
        from axoltek.trust.keys import restrict_to_owner
        restrict_to_owner(kp)
    except Exception:
        pass
    return _load_key(create=False)


def _mac(key: bytes, body: Dict[str, Any]) -> str:
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


def load_anchor(engagement_dir: Union[str, Path]) -> Optional[Dict[str, Any]]:
    """The verified anchor body for this engagement, or None when this computer never anchored it.

    Raises :class:`AnchorTampered` when an anchor exists but cannot be trusted.
    """
    ap = anchor_path(engagement_dir)
    if not ap.exists():
        return None
    try:
        doc = json.loads(ap.read_text(encoding="utf-8"))
    except Exception as exc:
        raise AnchorTampered("anchor file cannot be read") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("mac"), str):
        raise AnchorTampered("anchor file has an unknown format")
    key = _load_key(create=False)
    if key is None:
        raise AnchorTampered("anchor key is missing")
    body = {k: v for k, v in doc.items() if k != "mac"}
    if not hmac.compare_digest(_mac(key, body), doc["mac"]):
        raise AnchorTampered("anchor file was changed")
    return body


def _update(engagement_dir: Union[str, Path], section: str, name: str, entries: int, head: str) -> None:
    ap = anchor_path(engagement_dir)
    ap.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(ap.with_name(ap.name + ".lock"), timeout=5.0):
        key = _load_key(create=True)
        assert key is not None
        try:
            body = load_anchor(engagement_dir) or {}
        except AnchorTampered:
            # Never silently "repair" a changed anchor: keep the refusal visible.
            raise
        body.setdefault("schema", SCHEMA)
        sec = body.get(section)
        if not isinstance(sec, dict):
            sec = {}
        sec[name] = {"entries": int(entries), "head": str(head)}
        body[section] = sec
        doc = dict(body)
        doc["mac"] = _mac(key, body)
        atomic_write_json(ap, doc)


def record_decisions_head(engagement_dir: Union[str, Path], entries: int, head: str) -> bool:
    """Remember the decision log's newest position. Returns False when it could not be saved."""
    try:
        _update(engagement_dir, "decisions", "ai-decisions.jsonl", entries, head)
        return True
    except Exception:
        return False


def record_usage_head(engagement_dir: Union[str, Path], usage_rel: str, events: int, head: str) -> bool:
    try:
        _update(engagement_dir, "usage", usage_rel, events, head)
        return True
    except Exception:
        return False


def record_blackboard_head(engagement_dir: Union[str, Path], rel_name: str, entries: int, head: str) -> bool:
    """Remember the adaptive defence blackboard's newest position (``swarm/blackboard.jsonl``)."""
    try:
        _update(engagement_dir, "blackboard", rel_name, entries, head)
        return True
    except Exception:
        return False


def anchored_position(engagement_dir: Union[str, Path], section: str, name: str) -> Optional[Dict[str, Any]]:
    """``{"entries": int, "head": str}`` or None. Raises AnchorTampered for a changed anchor."""
    body = load_anchor(engagement_dir)
    if not body:
        return None
    sec = body.get(section)
    if not isinstance(sec, dict):
        return None
    pos = sec.get(name)
    if not isinstance(pos, dict):
        return None
    entries, head = pos.get("entries"), pos.get("head")
    if isinstance(entries, bool) or not isinstance(entries, int) or entries < 0 or not isinstance(head, str):
        raise AnchorTampered("anchor entry has an unknown format")
    return {"entries": entries, "head": head}

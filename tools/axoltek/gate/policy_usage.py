# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Persistent, tamper-evident usage counters for signed Tier-2 policies (Wave 0).

A signed Tier-2 policy says "at most N actions of class X". The count must survive restarts and must
not be resettable by quietly editing a file, otherwise the limit means nothing.

Storage: ``<engagement>/swarm/policy-usage.json`` (one file per engagement)::

    {
      "schema": "axoltek.policy-usage/1",
      "events": [ {"seq": 1, "policy_sha": "...", "action_class": "http-enum", "target": "10.0.0.5",
                   "ts": "...", "prev": "<sha of previous event or ''>"}, ... ],
      "head": "<sha256 of the last event>"
    }

* Counts are never stored on their own: they are recomputed from the hash-chained event list, so an
  edited count is impossible and an edited / removed event breaks the chain.
* Every change happens under an inter-process file lock and is written atomically (temp + replace).
* Check-and-count is one locked step (no race between two processes both seeing "1 left").
* Each counted use is also written into the ai-decisions.jsonl hash chain by the caller
  (``usage_head`` in the decision record). Rolling the file back to an older, internally valid copy is
  caught because the newest head recorded in ai-decisions.jsonl is then missing from the file.
* Each counted use is also anchored outside the engagement folder (axoltek.agent.audit_anchor, in the
  user's profile), so cutting back or deleting BOTH files is caught as well.
* The policy's signature is verified here, where it is used, against <engagement>/operator.pub
  (or the key the caller passes); an unsigned or wrongly signed policy is a recommendation only.
* Anything unreadable, broken or rolled back FAILS CLOSED: the policy allowance is refused and the
  action falls back to "needs a person".
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.guard.lock import FileLock, atomic_write_json
from axoltek.trust.keys import canonical_json
from axoltek.trust.keys import load_public_key
from axoltek.trust.policy import Tier2Policy, evaluate_policy_allowance, verify_tier2_policy

SCHEMA = "axoltek.policy-usage/1"
USAGE_REL_PATH = Path("swarm") / "policy-usage.json"
#: Hard cap on stored events; above it the store refuses (fail closed) instead of growing forever.
MAX_EVENTS = 100_000
MAX_FILE_BYTES = 32 * 1024 * 1024


class PolicyUsageTampered(RuntimeError):
    """The usage file is unreadable, its chain is broken, or it was rolled back."""


def _event_sha(event: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(event)).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def policy_sha(policy: Tier2Policy) -> str:
    """Stable identity of a policy (hash of its signed body)."""
    return policy.compute_policy_hash()


def policy_is_current(policy: Optional[Tier2Policy]) -> Tuple[bool, str]:
    """Cheap structural checks every caller applies (expiry, non-empty). Signature is checked by
    :func:`load_verified_tier2_policy` / the caller's loader against operator.pub."""
    if policy is None:
        return False, "no signed Tier-2 policy is active"
    try:
        exp = datetime.fromisoformat(str(policy.expires_at).replace("Z", "+00:00"))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
    except Exception:
        return False, "policy expiry date cannot be read"
    if datetime.now(timezone.utc) > exp:
        return False, f"policy expired at {policy.expires_at}"
    return True, "policy current"


def load_verified_tier2_policy(path: Union[str, Path], public_key: Any) -> Tuple[Optional[Tier2Policy], str]:
    """Load ``t2-policy.json`` and return it only if the signature and expiry verify (else None)."""
    p = Path(path)
    if not p.exists():
        return None, "no signed Tier-2 policy (recommendation only)"
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            return None, "policy file is not a JSON object"
        ok, why = verify_tier2_policy(doc, public_key)
    except Exception as exc:  # fail closed on any parse / key problem
        return None, f"policy could not be verified ({type(exc).__name__})"
    if not ok:
        return None, why
    return Tier2Policy.from_dict(doc), why


class PolicyUsageStore:
    """Per-engagement persistent counter of policy-approved Tier-2 actions."""

    def __init__(self, engagement_dir: Union[str, Path], path: Optional[Union[str, Path]] = None,
                 public_key: Any = None):
        self.engagement_dir = Path(engagement_dir)
        #: Key the policy signature is checked against; default: <engagement>/operator.pub.
        self._public_key = public_key
        self.path = Path(path) if path else self.engagement_dir / USAGE_REL_PATH
        self.lock_path = self.path.with_name(self.path.name + ".lock")

    # -- reading / verifying -------------------------------------------------
    def _load_unlocked(self) -> Dict[str, Any]:
        if not self.path.exists():
            # A missing file is only "nothing used yet" if the decision log never recorded a use.
            self._check_not_rolled_back([])
            return {"schema": SCHEMA, "events": [], "head": ""}
        try:
            if self.path.stat().st_size > MAX_FILE_BYTES:
                raise PolicyUsageTampered("usage file is larger than allowed")
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except PolicyUsageTampered:
            raise
        except Exception as exc:
            raise PolicyUsageTampered(f"usage file cannot be read ({type(exc).__name__})") from exc
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
            raise PolicyUsageTampered("usage file has an unknown format")
        events = doc.get("events")
        if not isinstance(events, list) or len(events) > MAX_EVENTS:
            raise PolicyUsageTampered("usage event list is missing or too long")
        prev = ""
        for i, ev in enumerate(events, start=1):
            if not isinstance(ev, dict) or ev.get("prev") != prev or ev.get("seq") != i:
                raise PolicyUsageTampered(f"usage chain broken at event {i}")
            prev = _event_sha(ev)
        if doc.get("head", "") != prev:
            raise PolicyUsageTampered("usage chain head does not match its events")
        self._check_not_rolled_back(events)
        return doc

    def _latest_anchored_head(self) -> Optional[str]:
        """Newest ``usage_head`` written into ai-decisions.jsonl by a policy-approved decision.

        Only records the agent loop wrote for a policy-covered action count (``human_action`` is
        ``AUTO_POLICY:<sha>`` of the same policy). Any other record, for example a GUI approval record
        that copies a submitted proposal, cannot plant or move the anchor.
        """
        from axoltek.agent.audit_chain import iter_entries_reversed
        for rec in iter_entries_reversed(self.engagement_dir / "ai-decisions.jsonl"):
            prop = rec.get("proposal")
            ha = str(rec.get("human_action") or "")
            if isinstance(prop, dict) and ha.startswith("AUTO_POLICY:"):
                pu = prop.get("policy_usage")
                if (isinstance(pu, dict) and isinstance(pu.get("usage_head"), str) and pu["usage_head"]
                        and pu.get("policy_sha") == ha[len("AUTO_POLICY:"):]):
                    if pu.get("usage_file") == self._rel_name():
                        return pu["usage_head"]
        return None

    def _rel_name(self) -> str:
        try:
            return self.path.resolve().relative_to(self.engagement_dir.resolve()).as_posix()
        except Exception:
            return self.path.name

    def _check_not_rolled_back(self, events: List[Dict[str, Any]]) -> None:
        anchored = self._latest_anchored_head()
        if anchored and anchored not in {_event_sha(ev) for ev in events}:
            raise PolicyUsageTampered("usage file was rolled back: a counted use recorded in the "
                                      "decision log is missing")
        # The out-of-folder anchor (user profile): catches the usage file AND the decision log being
        # cut back or deleted together, which the in-folder check above cannot see.
        from axoltek.agent.audit_anchor import AnchorTampered, anchored_position
        try:
            pos = anchored_position(self.engagement_dir, "usage", self._rel_name())
        except AnchorTampered as exc:
            raise PolicyUsageTampered(f"usage anchor cannot be trusted ({exc})") from exc
        if pos and pos["entries"] > 0:
            n = pos["entries"]
            if len(events) < n or _event_sha(events[n - 1]) != pos["head"]:
                raise PolicyUsageTampered("usage file was rolled back or removed: it no longer holds the "
                                          "counted uses this computer recorded")

    def _policy_signature_ok(self, policy: Tier2Policy) -> Tuple[bool, str]:
        """The policy must verify against the engagement's operator.pub HERE, where it is used
        (owner decision: Tier 2 without a signed policy is a recommendation only)."""
        key = self._public_key
        if key is None:
            pub = self.engagement_dir / "operator.pub"
            if not pub.exists():
                return False, "no operator public key (operator.pub), so the Tier-2 policy is a recommendation only"
            try:
                key = load_public_key(pub)
            except Exception as exc:
                return False, f"operator public key cannot be read ({type(exc).__name__})"
        try:
            ok, why = verify_tier2_policy(policy, key)
        except Exception as exc:
            return False, f"policy signature could not be checked ({type(exc).__name__})"
        return (True, why) if ok else (False, f"policy is not validly signed ({why}); recommendation only")

    def verify(self) -> Tuple[bool, str]:
        try:
            with FileLock(self.lock_path, timeout=5.0):
                self._load_unlocked()
            return True, "ok"
        except PolicyUsageTampered as exc:
            return False, str(exc)
        except Exception as exc:
            return False, f"usage file check failed ({type(exc).__name__})"

    def count(self, pol_sha: str, action_class: str) -> int:
        """Current count. Raises :class:`PolicyUsageTampered` when the store cannot be trusted."""
        with FileLock(self.lock_path, timeout=5.0):
            doc = self._load_unlocked()
        return self._count(doc["events"], pol_sha, action_class)

    @staticmethod
    def _count(events: List[Dict[str, Any]], pol_sha: str, action_class: str) -> int:
        return sum(1 for ev in events if ev.get("policy_sha") == pol_sha and ev.get("action_class") == action_class)

    # -- the one write path --------------------------------------------------
    def check_and_consume(
        self,
        policy: Optional[Tier2Policy],
        action_class: str,
        target_ip: str,
        tier: int = 2,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Atomically: verify the store, evaluate the policy with the REAL count, and count the use.

        Returns ``(allowed, reason, usage_info)``. ``usage_info`` carries ``policy_sha``, ``count``
        (after consuming), ``usage_head`` and ``usage_file`` for the caller's decision record.
        Fails closed (``allowed=False``) on any problem.
        """
        info: Dict[str, Any] = {"usage_file": self._rel_name()}
        # Wave 3: a version-2 policy counts the older AgentLoop class names ("http-enum", ...) as its own
        # class ids ("PROBE-HTTP-GET", ...), so one limit covers both names.
        canon = getattr(policy, "canonical_class", None)
        if callable(canon):
            try:
                action_class = str(canon(action_class))
            except Exception:
                return False, "policy class could not be read; a person must decide", info
        ok, why = policy_is_current(policy)
        if not ok:
            return False, why, info
        assert policy is not None
        ok, why = self._policy_signature_ok(policy)
        if not ok:
            return False, why, info
        psha = policy_sha(policy)
        info["policy_sha"] = psha
        try:
            with FileLock(self.lock_path, timeout=5.0):
                doc = self._load_unlocked()
                events = doc["events"]
                current = self._count(events, psha, action_class)
                info["count"] = current
                allowed, reason = evaluate_policy_allowance(
                    policy=policy, action_class=action_class, target_ip=target_ip,
                    current_count=current, tier=tier,
                )
                if not allowed:
                    return False, reason, info
                if len(events) >= MAX_EVENTS:
                    return False, "policy usage store is full; a person must decide", info
                ev = {
                    "seq": len(events) + 1,
                    "policy_sha": psha,
                    "action_class": action_class,
                    "target": target_ip,
                    "ts": _now(),
                    "prev": doc.get("head", ""),
                }
                events.append(ev)
                doc["head"] = _event_sha(ev)
                # policy-usage.json is in the agent write guard's list (trust/sandbox.py): this store is
                # the one writer allowed to change it, through the narrow guarded-writer exemption.
                from axoltek.trust.sandbox import guarded_writer
                with guarded_writer(self.path, writer="policy-usage-store"):
                    atomic_write_json(self.path, doc)
                from axoltek.agent.audit_anchor import record_usage_head
                info["anchored"] = record_usage_head(self.engagement_dir, self._rel_name(), len(events), doc["head"])
                info["count"] = current + 1
                info["usage_head"] = doc["head"]
                return True, f"{reason} (use {current + 1} of {policy.per_class_limits.get(action_class, 0)})", info
        except PolicyUsageTampered as exc:
            return False, f"policy usage record cannot be trusted ({exc}); a person must decide", info
        except TimeoutError:
            return False, "policy usage record is busy; a person must decide", info
        except Exception as exc:
            return False, f"policy usage check failed ({type(exc).__name__}); a person must decide", info

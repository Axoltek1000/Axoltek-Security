# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Signed Tier-2 Policy Engine & Re-Derivation (Phase P3).

Design notes:
  - Bounded autonomous execution of Tier-2 validation tasks requires a validly
    signed policy: engagement/t2-policy.json.
  - Controls action classes, limits (e.g. max authentication attempts), allowed targets,
    and expiration timestamp.
  - Signed by operator with Ed25519; verified against operator.pub.
  - At check time, the Guard re-derives approvals tagged 'approvedBy: policy:<hash>'.
  - Tier-3 actions strictly require dual-human sign-off and cannot be auto-approved by policy.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric import ed25519

from axoltek.trust.keys import canonical_json, load_public_key, sign_canonical, verify_canonical

SCHEMA = "axoltek.t2-policy/1"


@dataclass
class Tier2Policy:
    issued_at: str
    expires_at: str
    operator: str
    allowed_action_classes: List[str]
    per_class_limits: Dict[str, int]
    allowed_targets: List[str]
    signature: str = ""
    schema: str = SCHEMA

    def compute_policy_hash(self) -> str:
        """Compute SHA-256 hash of the unsigned policy body."""
        body = {
            "schema": self.schema,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "operator": self.operator,
            "allowed_action_classes": sorted(self.allowed_action_classes),
            "per_class_limits": self.per_class_limits,
            "allowed_targets": sorted(self.allowed_targets)
        }
        return hashlib.sha256(canonical_json(body)).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Tier2Policy:
        return cls(
            issued_at=data.get("issued_at", ""),
            expires_at=data.get("expires_at", ""),
            operator=data.get("operator", ""),
            allowed_action_classes=data.get("allowed_action_classes", []),
            per_class_limits=data.get("per_class_limits", {}),
            allowed_targets=data.get("allowed_targets", []),
            signature=data.get("signature", ""),
            schema=data.get("schema", SCHEMA)
        )


def sign_tier2_policy(
    policy: Tier2Policy,
    private_key: ed25519.Ed25519PrivateKey
) -> Tier2Policy:
    """Sign policy body with operator Ed25519 private key."""
    body = {
        "schema": policy.schema,
        "issued_at": policy.issued_at,
        "expires_at": policy.expires_at,
        "operator": policy.operator,
        "allowed_action_classes": sorted(policy.allowed_action_classes),
        "per_class_limits": policy.per_class_limits,
        "allowed_targets": sorted(policy.allowed_targets)
    }
    sig = sign_canonical(body, private_key)
    policy.signature = sig
    return policy


def verify_tier2_policy(
    policy_doc: Union[Dict[str, Any], Tier2Policy],
    public_key: ed25519.Ed25519PublicKey
) -> Tuple[bool, str]:
    """Verify digital signature, schema, and expiration of a Tier-2 policy.

    Wave 3: a version-2 policy (``axoltek.t2-policy/2``, trust/t2policy.py) is checked against its own
    signed document, also when it arrives in the Tier2Policy shape (``LoadedPolicy.as_tier2_policy``)."""
    v2_doc = policy_doc.get("schema") == "axoltek.t2-policy/2" and policy_doc if isinstance(policy_doc, dict) \
        else getattr(policy_doc, "v2_doc", None)
    if isinstance(v2_doc, dict):
        from axoltek.trust.t2policy import verify_v2_signature
        return verify_v2_signature(v2_doc, public_key)
    if isinstance(policy_doc, dict):
        policy = Tier2Policy.from_dict(policy_doc)
    else:
        policy = policy_doc

    if policy.schema != SCHEMA:
        return False, f"Invalid policy schema: expected '{SCHEMA}', got '{policy.schema}'"

    if not policy.signature:
        return False, "Policy lacks digital signature"

    # Check expiration
    try:
        exp_dt = datetime.fromisoformat(policy.expires_at.replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        if now > exp_dt:
            return False, f"Policy expired at {policy.expires_at} (current UTC: {now.isoformat()})"
    except Exception as e:
        return False, f"Unparseable expiration timestamp: {e}"

    body = {
        "schema": policy.schema,
        "issued_at": policy.issued_at,
        "expires_at": policy.expires_at,
        "operator": policy.operator,
        "allowed_action_classes": sorted(policy.allowed_action_classes),
        "per_class_limits": policy.per_class_limits,
        "allowed_targets": sorted(policy.allowed_targets)
    }

    is_valid = verify_canonical(body, policy.signature, public_key)
    if not is_valid:
        return False, "Digital signature verification failed against operator public key"

    return True, f"Policy verified (operator: {policy.operator})"


def evaluate_policy_allowance(
    policy: Tier2Policy,
    action_class: str,
    target_ip: str,
    current_count: int,
    tier: int = 2
) -> Tuple[bool, str]:
    """Check if an action is permitted under the verified policy.

    Guarantees: Tier-3 actions are NEVER permitted by policy.
    """
    if tier != 2:
        return False, f"Policy only applies to Tier 2 actions (attempted Tier {tier}; Tier-3 requires dual-human sign-off)"

    # Action class check
    if action_class not in policy.allowed_action_classes:
        return False, f"Action class '{action_class}' not permitted by policy"

    # Limit check
    max_count = policy.per_class_limits.get(action_class, 0)
    if current_count >= max_count:
        return False, f"Action class '{action_class}' counter reached limit ({current_count} >= {max_count})"

    # Target check
    try:
        ip = ipaddress.IPv4Address(target_ip)
    except ValueError:
        return False, f"Invalid target IPv4: {target_ip}"

    target_allowed = False
    for allowed in policy.allowed_targets:
        try:
            if "/" in allowed:
                if ip in ipaddress.IPv4Network(allowed, strict=False):
                    target_allowed = True
                    break
            else:
                if ip == ipaddress.IPv4Address(allowed):
                    target_allowed = True
                    break
        except ValueError:
            pass

    if not target_allowed:
        return False, f"Target {target_ip} is outside policy allowed_targets"

    return True, f"Permitted by policy:{policy.compute_policy_hash()[:16]}"


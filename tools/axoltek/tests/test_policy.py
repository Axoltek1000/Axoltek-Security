# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for Axoltek Signed Tier-2 Policy Engine (Phase P3)."""

from datetime import datetime, timedelta, timezone
import pytest

from axoltek.trust.keys import generate_keypair
from axoltek.trust.policy import (
    Tier2Policy,
    sign_tier2_policy,
    verify_tier2_policy,
    evaluate_policy_allowance
)


def test_tier2_policy_sign_and_verify():
    priv, pub = generate_keypair()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(hours=4)

    policy = Tier2Policy(
        issued_at=now.isoformat(),
        expires_at=exp.isoformat(),
        operator="Jane Doe, Lead Auditor",
        allowed_action_classes=["smb-enumeration", "tls-audit"],
        per_class_limits={"smb-enumeration": 10, "tls-audit": 50},
        allowed_targets=["10.50.20.0/24"]
    )

    signed_policy = sign_tier2_policy(policy, priv)
    assert bool(signed_policy.signature) is True

    # 1. Verification succeeds with authentic public key
    valid, msg = verify_tier2_policy(signed_policy, pub)
    assert valid is True
    assert "Jane Doe" in msg

    # 2. Tampered target -> verification fails
    tampered = signed_policy.to_dict()
    tampered["allowed_targets"] = ["10.50.20.0/24", "192.168.1.0/24"]
    valid_tampered, msg_tampered = verify_tier2_policy(tampered, pub)
    assert valid_tampered is False
    assert "verification failed" in msg_tampered

    # 3. Wrong key -> verification fails
    _, other_pub = generate_keypair()
    valid_wrong, msg_wrong = verify_tier2_policy(signed_policy, other_pub)
    assert valid_wrong is False


def test_tier2_policy_expiration():
    priv, pub = generate_keypair()
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    past_exp = past - timedelta(minutes=10)

    expired_policy = Tier2Policy(
        issued_at=past.isoformat(),
        expires_at=past_exp.isoformat(),
        operator="Jane Doe",
        allowed_action_classes=["port-scan"],
        per_class_limits={"port-scan": 10},
        allowed_targets=["10.0.0.0/24"]
    )
    sign_tier2_policy(expired_policy, priv)

    valid, msg = verify_tier2_policy(expired_policy, pub)
    assert valid is False
    assert "expired" in msg.lower()


def test_tier2_policy_allowance_evaluation():
    priv, _ = generate_keypair()
    now = datetime.now(timezone.utc)
    policy = Tier2Policy(
        issued_at=now.isoformat(),
        expires_at=(now + timedelta(hours=2)).isoformat(),
        operator="Auditor",
        allowed_action_classes=["port-scan", "smb-enumeration"],
        per_class_limits={"smb-enumeration": 5},
        allowed_targets=["10.50.20.0/24"]
    )
    sign_tier2_policy(policy, priv)

    # 1. Permitted action in scope under limit
    allowed, reason = evaluate_policy_allowance(
        policy,
        action_class="smb-enumeration",
        target_ip="10.50.20.15",
        current_count=2,
        tier=2
    )
    assert allowed is True
    assert "policy:" in reason

    # 2. Reached limit -> disallowed
    allowed_lim, reason_lim = evaluate_policy_allowance(
        policy,
        action_class="smb-enumeration",
        target_ip="10.50.20.15",
        current_count=5,
        tier=2
    )
    assert allowed_lim is False
    assert "reached limit" in reason_lim

    # 3. Target out of policy scope -> disallowed
    allowed_tgt, reason_tgt = evaluate_policy_allowance(
        policy,
        action_class="smb-enumeration",
        target_ip="192.168.1.10",
        current_count=1,
        tier=2
    )
    assert allowed_tgt is False
    assert "outside" in reason_tgt

    # 4. Action class not in policy -> disallowed
    allowed_cls, reason_cls = evaluate_policy_allowance(
        policy,
        action_class="credential-spray",
        target_ip="10.50.20.15",
        current_count=0,
        tier=2
    )
    assert allowed_cls is False
    assert "not permitted" in reason_cls

    # 5. Tier-3 invariant: Tier-3 action CANNOT be allowed by policy
    allowed_t3, reason_t3 = evaluate_policy_allowance(
        policy,
        action_class="smb-enumeration",
        target_ip="10.50.20.15",
        current_count=0,
        tier=3
    )
    assert allowed_t3 is False
    assert "Tier-3 requires dual-human" in reason_t3


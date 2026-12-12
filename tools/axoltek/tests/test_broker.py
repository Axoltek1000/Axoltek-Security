# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for Axoltek Guard Broker & File Locking (Phase P3 / K2 / K4)."""

import json
import time
from pathlib import Path
import pytest

from axoltek.guard.lock import FileLock, atomic_write_json, update_json_locked
from axoltek.guard.broker import GuardBroker, ActionProposal, RiskClass, BrokerVerdict
from _scope_fixture import valid_scope  # noqa: E402


def test_file_lock_mutual_exclusion(tmp_path: Path):
    lock_file = tmp_path / "test.lock"

    # Acquire lock 1
    lock1 = FileLock(lock_file, timeout=0.5)
    assert lock1.acquire() is True

    # Attempt acquire lock 2 with short timeout -> should fail
    lock2 = FileLock(lock_file, timeout=0.2, retry_delay=0.05)
    assert lock2.acquire() is False

    # Release lock 1
    lock1.release()

    # Lock 2 can now acquire
    assert lock2.acquire() is True
    lock2.release()


def test_atomic_write_json(tmp_path: Path):
    data_file = tmp_path / "state.json"
    doc = {"hello": "world", "counter": 42}

    atomic_write_json(data_file, doc)
    assert data_file.exists()

    loaded = json.loads(data_file.read_text(encoding="utf-8"))
    assert loaded == doc

    # Atomic update
    def inc(c):
        c["counter"] += 1
        return c

    updated = update_json_locked(data_file, inc)
    assert updated["counter"] == 43


def test_guard_broker_scope_evaluation(tmp_path: Path):
    eng = tmp_path / "engagement"
    eng.mkdir()
    assets = eng / "assets"
    assets.mkdir()

    # Scope definition
    scope_file = eng / "scope.json"
    scope_file.write_text(json.dumps(valid_scope({
        "engagementId": "ENG-BROKER-TEST",
        "inScopeCidrs": ["10.50.20.0/24"],
        "inScopeHosts": ["192.168.1.50"],
        "outOfScope": ["10.50.20.254"]
    })), encoding="utf-8")

    broker = GuardBroker(eng)

    # 1. In-scope host (R1) -> Approved with Pinned IP
    p1 = ActionProposal(
        id="PROP-01",
        tool="Invoke-SafeScan.ps1",
        target="10.50.20.10",
        args={"Port": 445},
        risk_class=RiskClass.R1
    )
    res1 = broker.evaluate_proposal(p1)
    assert res1.verdict == BrokerVerdict.APPROVED
    assert res1.pinned_ip == "10.50.20.10"

    # 2. Out-of-scope host -> Rejected
    p2 = ActionProposal(
        id="PROP-02",
        tool="Invoke-SafeScan.ps1",
        target="172.16.0.1",
        args={"Port": 80},
        risk_class=RiskClass.R1
    )
    res2 = broker.evaluate_proposal(p2)
    assert res2.verdict == BrokerVerdict.REJECTED_SCOPE

    # 3. Excluded host inside in-scope CIDR (10.50.20.254) -> Rejected
    p3 = ActionProposal(
        id="PROP-03",
        tool="Invoke-SafeScan.ps1",
        target="10.50.20.254",
        args={"Port": 445},
        risk_class=RiskClass.R1
    )
    res3 = broker.evaluate_proposal(p3)
    assert res3.verdict == BrokerVerdict.REJECTED_SCOPE

    # 4. R2 active validation -> Needs HITL / Policy
    p4 = ActionProposal(
        id="PROP-04",
        tool="Invoke-Tier2And3Validation.ps1",
        target="10.50.20.10",
        args={"Task": "T2-CRED-AUDIT-01"},
        risk_class=RiskClass.R2
    )
    res4 = broker.evaluate_proposal(p4)
    assert res4.verdict == BrokerVerdict.NEEDS_HITL

    # 5. STOP signal active -> Rejected immediately
    (eng / "STOP").write_text("STOP", encoding="utf-8")
    res5 = broker.evaluate_proposal(p1)
    assert res5.verdict == BrokerVerdict.REJECTED_STOP


def test_guard_broker_rate_limiting(tmp_path: Path):
    eng = tmp_path / "engagement"
    eng.mkdir()
    (eng / "scope.json").write_text(json.dumps(valid_scope({
        "inScopeCidrs": ["10.0.0.0/24"]
    })), encoding="utf-8")

    # Set tight limit for R1: 2 requests
    broker = GuardBroker(eng, max_rate_per_class={"R1": 2})

    p = ActionProposal(
        id="PROP-LIMIT",
        tool="test",
        target="10.0.0.5",
        args={},
        risk_class=RiskClass.R1
    )

    r1 = broker.evaluate_proposal(p)
    assert r1.verdict == BrokerVerdict.APPROVED

    r2 = broker.evaluate_proposal(p)
    assert r2.verdict == BrokerVerdict.APPROVED

    # 3rd request hits rate limit
    r3 = broker.evaluate_proposal(p)
    assert r3.verdict == BrokerVerdict.REJECTED_RATE_LIMIT


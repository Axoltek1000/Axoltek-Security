# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for axoltek.trust.sandbox (File ACLs & Control Boundary Auditing)."""

import json
import pytest
from pathlib import Path

from axoltek.trust.sandbox import (
    is_admin_or_root,
    set_readonly,
    protect_control_files,
    unprotect_control_file,
    verify_control_boundary,
)
from axoltek.trust.keys import (
    generate_keypair,
    save_keypair,
    sign_control_file,
)


def test_is_admin_or_root():
    # Should execute without throwing and return a boolean
    result = is_admin_or_root()
    assert isinstance(result, bool)


def test_protect_and_unprotect_control_files(tmp_path: Path):
    eng_dir = tmp_path / "engagement"
    eng_dir.mkdir()

    scope = eng_dir / "scope.json"
    scope.write_text('{"authorizedBy": "Auditor"}', encoding="utf-8")

    approvals = eng_dir / "approvals.json"
    approvals.write_text('{"tasks": {}}', encoding="utf-8")

    protected = protect_control_files(eng_dir)
    assert scope in protected
    assert approvals in protected

    # Unprotect single file
    unprotect_control_file(scope)
    # File is now writable again
    scope.write_text('{"authorizedBy": "Auditor Updated"}', encoding="utf-8")
    assert "Auditor Updated" in scope.read_text(encoding="utf-8")


def test_verify_control_boundary_with_valid_signatures(tmp_path: Path):
    eng_dir = tmp_path / "engagement"
    eng_dir.mkdir()

    priv, pub = generate_keypair()
    pub_file = eng_dir / "operator.pub"
    priv_file = tmp_path / "operator.key"
    save_keypair(priv, pub, priv_file, pub_file)

    scope = eng_dir / "scope.json"
    scope.write_text('{"authorizedBy": "Lead Auditor", "inScopeHosts": ["10.0.0.1"]}', encoding="utf-8")
    sign_control_file(scope, priv)

    ok, violations = verify_control_boundary(eng_dir, require_signatures=True)
    assert ok is True
    assert violations == []


def test_verify_control_boundary_detects_tampered_scope(tmp_path: Path):
    eng_dir = tmp_path / "engagement"
    eng_dir.mkdir()

    priv, pub = generate_keypair()
    pub_file = eng_dir / "operator.pub"
    priv_file = tmp_path / "operator.key"
    save_keypair(priv, pub, priv_file, pub_file)

    scope = eng_dir / "scope.json"
    scope.write_text('{"authorizedBy": "Lead Auditor", "inScopeHosts": ["10.0.0.1"]}', encoding="utf-8")
    sign_control_file(scope, priv)

    # Tamper with scope after signing
    scope.write_text('{"authorizedBy": "Lead Auditor", "inScopeHosts": ["10.0.0.1", "192.168.1.1"]}', encoding="utf-8")

    ok, violations = verify_control_boundary(eng_dir, require_signatures=True)
    assert ok is False
    assert any("Cryptographic signature check failed" in v for v in violations)


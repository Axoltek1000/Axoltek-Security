# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for axoltek.trust.keys (Ed25519 operator signing)."""

import json
import pytest
from pathlib import Path

from axoltek.trust.keys import (
    canonical_json,
    generate_keypair,
    export_private_key_pem,
    export_public_key_pem,
    load_private_key,
    load_public_key,
    save_keypair,
    sign_canonical,
    verify_canonical,
    sign_control_file,
    verify_control_file,
    key_fingerprint,
)


def test_canonical_json_determinism():
    """Verify key ordering and whitespace stripping."""
    d1 = {"b": 2, "a": 1, "c": [1, 2, 3]}
    d2 = {"a": 1, "c": [1, 2, 3], "b": 2}
    raw1 = canonical_json(d1)
    raw2 = canonical_json(d2)
    assert raw1 == raw2
    assert b'{"a":1,"b":2,"c":[1,2,3]}' == raw1


def test_keypair_generation_and_export_import(tmp_path: Path):
    """Verify key export with and without passphrase."""
    priv, pub = generate_keypair()
    priv_file = tmp_path / "operator.key"
    pub_file = tmp_path / "operator.pub"

    save_keypair(priv, pub, priv_file, pub_file, passphrase="correct-battery-horse")
    assert priv_file.exists()
    assert pub_file.exists()

    # Load public key
    loaded_pub = load_public_key(pub_file)
    assert key_fingerprint(loaded_pub) == key_fingerprint(pub)

    # Load private key with correct passphrase
    loaded_priv = load_private_key(priv_file, passphrase="correct-battery-horse")
    assert key_fingerprint(loaded_priv.public_key()) == key_fingerprint(pub)

    # Wrong passphrase must fail
    with pytest.raises(Exception):
        load_private_key(priv_file, passphrase="wrong-passphrase")


def test_sign_and_verify_canonical():
    """Verify Ed25519 signing and verification."""
    priv, pub = generate_keypair()
    payload = {
        "authorizedBy": "Security Team Lead",
        "inScopeCidrs": ["192.168.1.0/24"],
        "maxTier": 2
    }

    sig_b64 = sign_canonical(payload, priv)
    assert isinstance(sig_b64, str)
    assert len(sig_b64) > 20

    # Verification passes
    assert verify_canonical(payload, sig_b64, pub) is True

    # Tampered payload fails
    tampered = dict(payload)
    tampered["maxTier"] = 3
    assert verify_canonical(tampered, sig_b64, pub) is False

    # Different key fails
    _, other_pub = generate_keypair()
    assert verify_canonical(payload, sig_b64, other_pub) is False


def test_sign_and_verify_control_file(tmp_path: Path):
    """Verify signing and verifying a control JSON file."""
    priv, pub = generate_keypair()
    scope_file = tmp_path / "scope.json"
    scope_data = {
        "engagementId": "ENG-2026-TEST",
        "authorizedBy": "Alice Auditor",
        "inScopeHosts": ["10.0.0.1", "10.0.0.2"]
    }
    with open(scope_file, "w", encoding="utf-8") as f:
        json.dump(scope_data, f, indent=2)

    sig_file = sign_control_file(scope_file, priv, signer="Alice Auditor")
    assert sig_file.exists()
    assert sig_file.name == "scope.json.sig"

    # Verify original file
    valid, err = verify_control_file(scope_file, pub)
    assert valid is True
    assert err is None

    # Modify the scope file (simulating untrusted edit)
    scope_data["inScopeHosts"].append("10.99.99.99")
    with open(scope_file, "w", encoding="utf-8") as f:
        json.dump(scope_data, f, indent=2)

    # Verification must fail
    valid, err = verify_control_file(scope_file, pub)
    assert valid is False
    assert "Signature verification failed" in err


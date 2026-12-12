# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for axoltek.trust.crypto (AES-256-GCM, Key Wrapping, Crypto-Erase)."""

import json
import platform
import pytest
from pathlib import Path

from axoltek.trust.crypto import (
    generate_dek,
    encrypt_bytes,
    decrypt_bytes,
    encrypt_json,
    decrypt_json,
    wrap_dek_passphrase,
    unwrap_dek_passphrase,
    wrap_dek,
    unwrap_dek,
    encrypt_file,
    decrypt_file,
    save_engagement_key,
    load_engagement_key,
    crypto_erase,
)


def test_generate_dek_length():
    dek1 = generate_dek()
    dek2 = generate_dek()
    assert len(dek1) == 32
    assert len(dek2) == 32
    assert dek1 != dek2


def test_encrypt_decrypt_bytes_roundtrip():
    dek = generate_dek()
    sample = b"Host 192.168.1.50 has open port 445 (SMB) with vulnerable signing"
    enc = encrypt_bytes(sample, dek)
    assert enc.startswith(b"AXOLENC1")
    assert enc != sample

    dec = decrypt_bytes(enc, dek)
    assert dec == sample


def test_decrypt_bytes_tamper_detection():
    dek = generate_dek()
    sample = b"Deterministic audit finding evidence"
    enc = bytearray(encrypt_bytes(sample, dek))

    # Flip one byte in the ciphertext body
    enc[-5] ^= 0xFF

    with pytest.raises(ValueError, match="tampered"):
        decrypt_bytes(bytes(enc), dek)


def test_encrypt_decrypt_json_roundtrip():
    dek = generate_dek()
    mask_map = {
        "192.168.1.50": "ASSET-01",
        "corp.internal": "TARGET-DOMAIN-01",
        "admin@corp.internal": "USER-REDACTED-01"
    }
    env = encrypt_json(mask_map, dek)
    assert env["cipher"] == "AES-256-GCM"

    recovered = decrypt_json(env, dek)
    assert recovered == mask_map


def test_wrap_unwrap_passphrase():
    dek = generate_dek()
    passphrase = "correct-horse-battery-staple"

    envelope = wrap_dek_passphrase(dek, passphrase)
    assert envelope["mode"] == "scrypt"

    unwrapped = unwrap_dek_passphrase(envelope, passphrase)
    assert unwrapped == dek

    # Incorrect passphrase must fail
    with pytest.raises(ValueError, match="incorrect"):
        unwrap_dek_passphrase(envelope, "wrong-passphrase")


@pytest.mark.skipif(platform.system() != "Windows", reason="DPAPI is Windows-specific")
def test_wrap_unwrap_dpapi():
    dek = generate_dek()
    envelope = wrap_dek(dek, mode="dpapi")
    assert envelope["mode"] == "dpapi"

    unwrapped = unwrap_dek(envelope)
    assert unwrapped == dek


def test_file_encryption_and_crypto_erase(tmp_path: Path):
    dek = generate_dek()
    evidence_file = tmp_path / "evidence.txt"
    evidence_file.write_text("Discovered Active Directory LDAP unauthenticated bind", encoding="utf-8")

    # Encrypt file
    enc_path = encrypt_file(evidence_file, None, dek)
    assert enc_path.exists()
    assert enc_path.name == "evidence.txt.enc"

    # Decrypt to new file
    dec_path = decrypt_file(enc_path, tmp_path / "evidence.restored.txt", dek)
    assert dec_path.read_text(encoding="utf-8") == "Discovered Active Directory LDAP unauthenticated bind"

    # Save DEK wrapped with passphrase
    key_file = tmp_path / "engagement.key"
    save_engagement_key(dek, key_file, mode="scrypt", passphrase="test-passphrase")
    assert key_file.exists()

    # Load back
    loaded_dek = load_engagement_key(key_file, passphrase="test-passphrase")
    assert loaded_dek == dek

    # Crypto-erase key
    destroyed = crypto_erase(key_file)
    assert destroyed is True
    assert not key_file.exists()

    # Once erased, encrypted files cannot be decrypted
    with pytest.raises(Exception):
        load_engagement_key(key_file, passphrase="test-passphrase")


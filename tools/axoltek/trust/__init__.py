# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Trust Boundary and Cryptographic Controls (Phase P1.5).

Exports:
  - Asymmetric signing and verification (Ed25519)
  - Envelope encryption at rest (AES-256-GCM) with DPAPI / Scrypt key wrapping
  - Verifiable crypto-erase
  - Cloud-sync detection and fail-closed blocking
  - Sandbox boundary & control file ACLs
"""

from axoltek.trust.keys import (
    canonical_json,
    generate_keypair,
    key_fingerprint,
    export_private_key_pem,
    export_public_key_pem,
    load_private_key,
    load_public_key,
    save_keypair,
    sign_canonical,
    verify_canonical,
    sign_control_file,
    verify_control_file,
)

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

from axoltek.trust.cloud_sync import (
    detect_cloud_provider,
    is_cloud_synced,
    assert_no_cloud_sync,
    CloudSyncSecurityViolation,
)

from axoltek.trust.sandbox import (
    is_admin_or_root,
    set_readonly,
    protect_control_files,
    unprotect_control_file,
    verify_control_boundary,
)

__all__ = [
    # Keys
    "canonical_json",
    "generate_keypair",
    "key_fingerprint",
    "export_private_key_pem",
    "export_public_key_pem",
    "load_private_key",
    "load_public_key",
    "save_keypair",
    "sign_canonical",
    "verify_canonical",
    "sign_control_file",
    "verify_control_file",
    # Crypto
    "generate_dek",
    "encrypt_bytes",
    "decrypt_bytes",
    "encrypt_json",
    "decrypt_json",
    "wrap_dek_passphrase",
    "unwrap_dek_passphrase",
    "wrap_dek",
    "unwrap_dek",
    "encrypt_file",
    "decrypt_file",
    "save_engagement_key",
    "load_engagement_key",
    "crypto_erase",
    # Cloud sync
    "detect_cloud_provider",
    "is_cloud_synced",
    "assert_no_cloud_sync",
    "CloudSyncSecurityViolation",
    # Sandbox
    "is_admin_or_root",
    "set_readonly",
    "protect_control_files",
    "unprotect_control_file",
    "verify_control_boundary",
]


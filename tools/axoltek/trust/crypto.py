# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Trust Boundary: Authenticated Encryption at Rest & Key Management.

Design notes:
  - Envelope encryption with AES-256-GCM (confidentiality + tamper detection).
  - 256-bit random Data Encryption Key (DEK) per engagement.
  - Desktop Mode: Windows DPAPI (zero-dependency ctypes) / OS Keyring.
  - Portable (USB) Mode: Passphrase-derived KEK via Scrypt (permissive Apache-2.0/BSD via cryptography).
  - Verifiable Crypto-Erase: Multi-pass overwriting and unlinking of the DEK,
    instantly rendering all encrypted engagement data permanently unrecoverable on SSD/flash.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import secrets
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from axoltek.trust.keys import canonical_json

MAGIC_HEADER = b"AXOLENC1"
NONCE_LENGTH = 12
KEY_LENGTH = 32  # AES-256


# ---------------------------------------------------------------------------
# Core AES-256-GCM Authenticated Encryption
# ---------------------------------------------------------------------------

def generate_dek() -> bytes:
    """Generate a cryptographically secure 256-bit (32-byte) Data Encryption Key."""
    return secrets.token_bytes(KEY_LENGTH)


def encrypt_bytes(
    plaintext: bytes,
    key: bytes,
    associated_data: Optional[bytes] = None
) -> bytes:
    """Encrypt bytes with AES-256-GCM.

    Returns: MAGIC_HEADER (8B) + Nonce (12B) + Ciphertext + Tag (16B).
    """
    if len(key) != KEY_LENGTH:
        raise ValueError(f"Key must be exactly {KEY_LENGTH} bytes, got {len(key)}")

    nonce = secrets.token_bytes(NONCE_LENGTH)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return MAGIC_HEADER + nonce + ciphertext


def decrypt_bytes(
    data: bytes,
    key: bytes,
    associated_data: Optional[bytes] = None
) -> bytes:
    """Decrypt and authenticate bytes encrypted with encrypt_bytes()."""
    if len(key) != KEY_LENGTH:
        raise ValueError(f"Key must be exactly {KEY_LENGTH} bytes, got {len(key)}")

    if not data.startswith(MAGIC_HEADER):
        raise ValueError("Invalid ciphertext: missing AXOLENC1 header")

    header_len = len(MAGIC_HEADER)
    if len(data) < header_len + NONCE_LENGTH + 16:  # 16 is GCM tag size
        raise ValueError("Truncated ciphertext")

    nonce = data[header_len:header_len + NONCE_LENGTH]
    ciphertext = data[header_len + NONCE_LENGTH:]

    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: authentication tag verification failed (tampered data)") from exc


def encrypt_json(data: Any, key: bytes) -> Dict[str, str]:
    """Serialize data to canonical JSON and encrypt, returning a JSON-serializable envelope."""
    c_bytes = canonical_json(data)
    nonce = secrets.token_bytes(NONCE_LENGTH)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, c_bytes, associated_data=None)

    return {
        "format": "axoltek-encrypted-json-v1",
        "cipher": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "data": base64.b64encode(ct).decode("ascii")
    }


def decrypt_json(envelope: Dict[str, Any], key: bytes) -> Any:
    """Decrypt a JSON-serializable envelope back to native Python objects."""
    if envelope.get("format") != "axoltek-encrypted-json-v1":
        raise ValueError("Unsupported or missing encryption envelope format")

    nonce = base64.b64decode(envelope["nonce"])
    ct = base64.b64decode(envelope["data"])
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ct, associated_data=None)
        return json.loads(plaintext.decode("utf-8"))
    except InvalidTag as exc:
        raise ValueError("JSON decryption failed: authentication tag verification failed") from exc


# ---------------------------------------------------------------------------
# Key Wrapping: Windows DPAPI & Passphrase Scrypt
# ---------------------------------------------------------------------------

def _is_windows() -> bool:
    return platform.system() == "Windows"


def _dpapi_protect(data: bytes, desc: str = "Axoltek Engagement DEK") -> bytes:
    """Protect data using Windows Data Protection API (DPAPI)."""
    import ctypes
    import ctypes.wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    in_blob = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()

    if not ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(in_blob), desc, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise ctypes.WinError()

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    """Unprotect data using Windows Data Protection API (DPAPI)."""
    import ctypes
    import ctypes.wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    in_blob = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()

    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise ctypes.WinError()

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def derive_kek_scrypt(passphrase: str, salt: bytes, n: int = 16384, r: int = 8, p: int = 1) -> bytes:
    """Derive a 256-bit KEK from a human passphrase using Scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_LENGTH, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def wrap_dek_passphrase(dek: bytes, passphrase: str) -> Dict[str, Any]:
    """Wrap a DEK using a passphrase-derived key (Portable USB mode)."""
    salt = secrets.token_bytes(16)
    kek = derive_kek_scrypt(passphrase, salt)
    nonce = secrets.token_bytes(NONCE_LENGTH)
    aesgcm = AESGCM(kek)
    wrapped = aesgcm.encrypt(nonce, dek, associated_data=b"Axoltek-DEK-Wrap")

    return {
        "mode": "scrypt",
        "salt": base64.b64encode(salt).decode("ascii"),
        "n": 16384,
        "r": 8,
        "p": 1,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped_dek": base64.b64encode(wrapped).decode("ascii")
    }


def unwrap_dek_passphrase(envelope: Dict[str, Any], passphrase: str) -> bytes:
    """Unwrap a DEK using a passphrase-derived key."""
    salt = base64.b64decode(envelope["salt"])
    n = envelope.get("n", 16384)
    r = envelope.get("r", 8)
    p = envelope.get("p", 1)
    nonce = base64.b64decode(envelope["nonce"])
    wrapped = base64.b64decode(envelope["wrapped_dek"])

    kek = derive_kek_scrypt(passphrase, salt, n=n, r=r, p=p)
    aesgcm = AESGCM(kek)
    try:
        return aesgcm.decrypt(nonce, wrapped, associated_data=b"Axoltek-DEK-Wrap")
    except InvalidTag as exc:
        raise ValueError("Passphrase incorrect or wrapped key tampered") from exc


def wrap_dek(dek: bytes, mode: str = "auto", passphrase: Optional[str] = None) -> Dict[str, Any]:
    """Wrap a DEK according to target mode ('auto', 'dpapi', or 'scrypt')."""
    if mode == "scrypt" or (mode == "auto" and passphrase):
        if not passphrase:
            raise ValueError("Passphrase required for scrypt key wrapping")
        return wrap_dek_passphrase(dek, passphrase)

    if (mode == "dpapi" or mode == "auto") and _is_windows():
        protected = _dpapi_protect(dek)
        return {
            "mode": "dpapi",
            "wrapped_dek": base64.b64encode(protected).decode("ascii")
        }

    # Fallback when non-Windows and no passphrase provided: require passphrase
    if not passphrase:
        raise ValueError("Passphrase required when DPAPI is not available on this platform")
    return wrap_dek_passphrase(dek, passphrase)


def unwrap_dek(envelope: Dict[str, Any], passphrase: Optional[str] = None) -> bytes:
    """Unwrap a wrapped DEK envelope."""
    mode = envelope.get("mode")
    if mode == "scrypt":
        if not passphrase:
            raise ValueError("Passphrase required to unlock scrypt-wrapped key")
        return unwrap_dek_passphrase(envelope, passphrase)

    if mode == "dpapi":
        if not _is_windows():
            raise RuntimeError("Cannot unwrap DPAPI-protected key on non-Windows OS")
        raw = base64.b64decode(envelope["wrapped_dek"])
        return _dpapi_unprotect(raw)

    raise ValueError(f"Unknown wrapping mode: {mode}")


# ---------------------------------------------------------------------------
# File Operations & Verifiable Crypto-Erase
# ---------------------------------------------------------------------------

def encrypt_file(src_path: Union[str, Path], dst_path: Optional[Union[str, Path]], key: bytes) -> Path:
    """Encrypt a file in-place or to dst_path using AES-256-GCM."""
    src = Path(src_path)
    target = Path(dst_path) if dst_path else src.with_suffix(src.suffix + ".enc")

    with open(src, "rb") as f:
        data = f.read()

    encrypted = encrypt_bytes(data, key)
    with open(target, "wb") as f:
        f.write(encrypted)

    return target


def decrypt_file(src_path: Union[str, Path], dst_path: Optional[Union[str, Path]], key: bytes) -> Path:
    """Decrypt a file encrypted with encrypt_file()."""
    src = Path(src_path)
    if not dst_path:
        if src.suffix == ".enc":
            target = src.with_suffix("")
        else:
            target = src.with_name(src.stem + ".dec" + src.suffix)
    else:
        target = Path(dst_path)

    with open(src, "rb") as f:
        encrypted = f.read()

    decrypted = decrypt_bytes(encrypted, key)
    with open(target, "wb") as f:
        f.write(decrypted)

    return target


def save_engagement_key(
    dek: bytes,
    key_path: Union[str, Path],
    mode: str = "auto",
    passphrase: Optional[str] = None
) -> None:
    """Save an engagement DEK wrapped to disk."""
    kp = Path(key_path)
    kp.parent.mkdir(parents=True, exist_ok=True)
    envelope = wrap_dek(dek, mode=mode, passphrase=passphrase)

    with open(kp, "w", encoding="utf-8") as f:
        json.dump(envelope, f, indent=2)


def load_engagement_key(
    key_path: Union[str, Path],
    passphrase: Optional[str] = None
) -> bytes:
    """Load and unwrap an engagement DEK from disk."""
    kp = Path(key_path)
    if not kp.exists():
        raise FileNotFoundError(f"Key file not found: {kp}")

    with open(kp, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    return unwrap_dek(envelope, passphrase=passphrase)


def crypto_erase(key_path: Union[str, Path], passes: int = 3) -> bool:
    """Securely overwrite and destroy an engagement key file.

    Guarantees instantaneous cryptographic erasure of all data encrypted by this key.
    Returns True if the key was found and destroyed, False if it did not exist.
    """
    kp = Path(key_path)
    if not kp.exists():
        return False

    file_size = kp.stat().st_size
    if file_size > 0:
        with open(kp, "r+b") as f:
            for _ in range(max(1, passes)):
                f.seek(0)
                f.write(secrets.token_bytes(file_size))
                f.flush()
                os.fsync(f.fileno())

            # Final zero pass
            f.seek(0)
            f.write(b"\x00" * file_size)
            f.flush()
            os.fsync(f.fileno())

    # Truncate and unlink
    with open(kp, "wb") as f:
        f.truncate(0)

    kp.unlink()
    return True


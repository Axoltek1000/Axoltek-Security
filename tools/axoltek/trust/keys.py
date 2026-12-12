# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Trust Boundary: Operator Signing Keys (Ed25519).

Provides asymmetric cryptographic identity for the human operator.
Design notes:
  - Private key requires operator passphrase or hardware custody.
  - Guard and runners hold only the public key (operator.pub).
  - HMAC is strictly avoided because any process that can verify can forge.
  - Signatures cover canonical JSON representations of control files
    (scope.json, approvals.json).
"""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def canonical_json(data: Any) -> bytes:
    """Serialize data into deterministic, canonical UTF-8 JSON.

    Sorted keys, compact separators (no trailing or inter-element whitespace).
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_keypair() -> Tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    """Generate a new Ed25519 asymmetric keypair."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def key_fingerprint(public_key: ed25519.Ed25519PublicKey) -> str:
    """Return a short hex fingerprint of the public key (first 8 bytes)."""
    raw_pub = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return raw_pub.hex()[:16]


def export_private_key_pem(
    private_key: ed25519.Ed25519PrivateKey,
    passphrase: Optional[str] = None
) -> bytes:
    """Export private key to PKCS#8 PEM format, optionally encrypted with a passphrase."""
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()

    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption
    )


def export_public_key_pem(public_key: ed25519.Ed25519PublicKey) -> bytes:
    """Export public key to SubjectPublicKeyInfo PEM format."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_private_key(
    pem_bytes_or_path: Union[bytes, str, Path],
    passphrase: Optional[str] = None
) -> ed25519.Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM bytes or file path."""
    if isinstance(pem_bytes_or_path, (str, Path)):
        with open(pem_bytes_or_path, "rb") as f:
            data = f.read()
    else:
        data = pem_bytes_or_path

    password_bytes = passphrase.encode("utf-8") if passphrase is not None else None
    key = serialization.load_pem_private_key(data, password=password_bytes)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise TypeError(f"Expected Ed25519PrivateKey, got {type(key)}")
    return key


def load_public_key(
    pem_bytes_or_path: Union[bytes, str, Path]
) -> ed25519.Ed25519PublicKey:
    """Load an Ed25519 public key from PEM, OpenSSH, or raw base64 bytes/path."""
    if isinstance(pem_bytes_or_path, (str, Path)):
        with open(pem_bytes_or_path, "rb") as f:
            data = f.read()
    else:
        data = pem_bytes_or_path

    # Try PEM first
    try:
        key = serialization.load_pem_public_key(data)
        if isinstance(key, ed25519.Ed25519PublicKey):
            return key
    except Exception:
        pass

    # Try OpenSSH format
    try:
        key = serialization.load_ssh_public_key(data)
        if isinstance(key, ed25519.Ed25519PublicKey):
            return key
    except Exception:
        pass

    # Try raw 32-byte key (either binary or base64)
    data_stripped = data.strip()
    if len(data_stripped) == 32:
        return ed25519.Ed25519PublicKey.from_public_bytes(data_stripped)

    try:
        raw = base64.b64decode(data_stripped)
        if len(raw) == 32:
            return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except Exception:
        pass

    raise ValueError("Unable to parse Ed25519 public key from provided input")


def _windows_current_user_sid() -> Optional[str]:
    """The current process token's user SID as a string (``S-1-5-21-...``), or None. Windows only."""
    try:
        import ctypes
        from ctypes import wintypes
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                                 ctypes.POINTER(wintypes.DWORD)]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        TOKEN_QUERY, TOKEN_USER_CLASS = 0x0008, 1
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
            return None
        try:
            size = wintypes.DWORD(0)
            advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, ctypes.byref(size))
            if not size.value:
                return None
            buf = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, buf, size, ctypes.byref(size)):
                return None
            # TOKEN_USER = { SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; } }: the first field is the SID pointer.
            psid = ctypes.c_void_p.from_buffer(buf).value
            out = ctypes.c_void_p()
            if not psid or not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(out)):
                return None
            try:
                sid = ctypes.wstring_at(out.value)
            finally:
                kernel32.LocalFree(out)
        finally:
            kernel32.CloseHandle(token)
        return sid if sid.startswith("S-") else None
    except Exception:
        return None


def _windows_protected_owner_dacl(p: str, sid: str, is_dir: bool) -> bool:
    """Replace the DACL of ``p`` with a protected (non-inheriting) DACL holding exactly one full-control ACE for
    ``sid``. Folders get an inheritable ACE (OICI) so files created in them later start owner-only too."""
    try:
        import ctypes
        from ctypes import wintypes
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
                                                       ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
        advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi32.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                                   ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
        SDDL_REVISION_1, SE_FILE_OBJECT = 1, 1
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION = 0x00000004, 0x80000000
        sddl = f"D:P(A;{'OICI' if is_dir else ''};FA;;;{sid})"
        psd = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
                                                                             ctypes.byref(psd), None):
            return False
        try:
            present, defaulted = wintypes.BOOL(), wintypes.BOOL()
            pdacl = ctypes.c_void_p()
            if not advapi32.GetSecurityDescriptorDacl(psd, ctypes.byref(present), ctypes.byref(pdacl),
                                                      ctypes.byref(defaulted)) or not present or not pdacl:
                return False
            rc = advapi32.SetNamedSecurityInfoW(p, SE_FILE_OBJECT,
                                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                                None, None, pdacl, None)
            return rc == 0
        finally:
            kernel32.LocalFree(psd)
    except Exception:
        return False


def _windows_icacls_owner_only(p: str, sid: Optional[str], is_dir: bool) -> bool:
    """Fallback when the Win32 calls are unavailable: icacls with the SID (or DOMAIN\\USER)."""
    if sid:
        principal = f"*{sid}"
    else:
        user = os.environ.get("USERNAME") or ""
        dom = os.environ.get("USERDOMAIN") or ""
        if not user:
            return False
        principal = f"{dom}\\{user}" if dom else user
    grant = f"{principal}:(OI)(CI)F" if is_dir else f"{principal}:F"
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        r = subprocess.run(["icacls", p, "/inheritance:r", "/grant:r", grant],
                           capture_output=True, text=True, errors="replace", timeout=30, creationflags=flags)
        return r.returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def restrict_to_owner(path: Union[str, Path]) -> bool:
    """Owner-only access to ``path`` (SC-12). Returns True when the restriction was applied.

    POSIX: mode 0700 for a folder (the owner must still be able to enter it) and 0600 for a file.
    Windows: os.chmod only toggles the read-only flag, so the DACL is replaced with a protected DACL holding
    exactly one full-control ACE for the current user's SID (no SYSTEM, Administrators or logon-session entries,
    nothing inherited). icacls is used only when the Win32 calls are unavailable."""
    p = str(path)
    is_dir = os.path.isdir(p)
    if os.name != "nt":
        try:
            os.chmod(p, (stat.S_IRWXU) if is_dir else (stat.S_IRUSR | stat.S_IWUSR))
            return True
        except OSError:
            return False
    if not os.path.exists(p):
        return False
    sid = _windows_current_user_sid()
    if sid and _windows_protected_owner_dacl(p, sid, is_dir):
        return True
    return _windows_icacls_owner_only(p, sid, is_dir)


def save_keypair(
    private_key: ed25519.Ed25519PrivateKey,
    public_key: ed25519.Ed25519PublicKey,
    private_path: Union[str, Path],
    public_path: Union[str, Path],
    passphrase: Optional[str] = None
) -> None:
    """Save keypair to disk with secure permissions (0600 for private key)."""
    priv_p = Path(private_path)
    pub_p = Path(public_path)

    priv_p.parent.mkdir(parents=True, exist_ok=True)
    pub_p.parent.mkdir(parents=True, exist_ok=True)

    priv_pem = export_private_key_pem(private_key, passphrase=passphrase)
    pub_pem = export_public_key_pem(public_key)

    # SC-12: the private key is created owner-only BEFORE any key bytes are written (O_EXCL temp file
    # with mode 0600, owner-only DACL on Windows), then atomically moved into place. No window exists
    # in which the PEM is readable with the default umask / inherited ACL.
    tmp_p = priv_p.with_name(f".{priv_p.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    # A failed restriction is an error, never ignored: no key bytes are written to a file others could read.
    fd = os.open(str(tmp_p), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            if not restrict_to_owner(tmp_p):
                raise PermissionError(f"could not make the private key file owner-only: {tmp_p}")
            f.write(priv_pem)
        os.replace(tmp_p, priv_p)
    except BaseException:
        try:
            tmp_p.unlink()
        except OSError:
            pass
        raise
    if not restrict_to_owner(priv_p):
        try:
            priv_p.unlink()
        except OSError:
            pass
        raise PermissionError(f"could not make the private key file owner-only: {priv_p}")

    with open(pub_p, "wb") as f:
        f.write(pub_pem)


def sign_canonical(payload: Any, private_key: ed25519.Ed25519PrivateKey) -> str:
    """Sign a canonical JSON representation of a payload, returning Base64 signature."""
    c_bytes = canonical_json(payload)
    sig = private_key.sign(c_bytes)
    return base64.b64encode(sig).decode("ascii")


def verify_canonical(
    payload: Any,
    signature_b64: str,
    public_key: ed25519.Ed25519PublicKey
) -> bool:
    """Verify an Ed25519 Base64 signature against the canonical JSON of payload."""
    try:
        sig_bytes = base64.b64decode(signature_b64)
        c_bytes = canonical_json(payload)
        public_key.verify(sig_bytes, c_bytes)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign_control_file(
    file_path: Union[str, Path],
    private_key: ed25519.Ed25519PrivateKey,
    sig_path: Optional[Union[str, Path]] = None,
    signer: str = "operator"
) -> Path:
    """Sign a control JSON file (e.g., scope.json or approvals.json) and write .sig file."""
    fpath = Path(file_path)
    if not fpath.exists():
        raise FileNotFoundError(f"Control file not found: {fpath}")

    with open(fpath, "r", encoding="utf-8") as f:
        payload = json.load(f)

    sig_b64 = sign_canonical(payload, private_key)
    fp = key_fingerprint(private_key.public_key())

    sig_envelope = {
        "signer": signer,
        "key_fingerprint": fp,
        "algorithm": "Ed25519",
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "signature": sig_b64
    }

    target_sig_path = Path(sig_path) if sig_path else fpath.with_name(fpath.name + ".sig")
    with open(target_sig_path, "w", encoding="utf-8") as f:
        json.dump(sig_envelope, f, indent=2)

    return target_sig_path


def verify_control_file(
    file_path: Union[str, Path],
    public_key: ed25519.Ed25519PublicKey,
    sig_path: Optional[Union[str, Path]] = None
) -> Tuple[bool, Optional[str]]:
    """Verify a control file against its signature envelope.

    Returns:
        (is_valid: bool, error_reason: Optional[str])
    """
    fpath = Path(file_path)
    if not fpath.exists():
        return False, f"File not found: {fpath}"

    target_sig_path = Path(sig_path) if sig_path else fpath.with_name(fpath.name + ".sig")
    if not target_sig_path.exists():
        return False, f"Signature file not found: {target_sig_path}"

    try:
        # utf-8-sig: a BOM (e.g. a file saved by Windows PowerShell 5.1) is not part of the JSON.
        with open(target_sig_path, "r", encoding="utf-8-sig") as f:
            sig_envelope = json.load(f)

        sig_b64 = sig_envelope.get("signature")
        if not sig_b64:
            return False, "Missing 'signature' field in signature envelope"

        # Check key fingerprint if present
        expected_fp = sig_envelope.get("key_fingerprint")
        actual_fp = key_fingerprint(public_key)
        if expected_fp and expected_fp != actual_fp:
            return False, f"Key fingerprint mismatch (expected {expected_fp}, got {actual_fp})"

        with open(fpath, "r", encoding="utf-8-sig") as f:
            payload = json.load(f)

        valid = verify_canonical(payload, sig_b64, public_key)
        if not valid:
            return False, "Signature verification failed (content modified or invalid key)"

        return True, None
    except Exception as exc:
        return False, f"Verification error: {str(exc)}"



# ---------------------------------------------------------------------------
# Fixed CLI (P3 security): runners call this with an argv array instead of generating
# Python source by string interpolation (CWE-94). Secrets never travel on the command
# line: the private-key passphrase is read from AXOLTEK_KEY_PASSPHRASE (child-only env)
# or, when --passphrase-stdin is given, from the first line of stdin.
# ---------------------------------------------------------------------------

PASSPHRASE_ENV = "AXOLTEK_KEY_PASSPHRASE"


def read_passphrase(from_stdin: bool = False) -> Optional[str]:
    """Return the key passphrase from stdin (opt-in) or AXOLTEK_KEY_PASSPHRASE, else None."""
    if from_stdin:
        import sys as _sys
        line = _sys.stdin.readline()
        line = line.rstrip("\r\n")
        return line or None
    val = os.environ.get(PASSPHRASE_ENV)
    return val if val else None


def verify_engagement_signatures(
    engagement_dir: Union[str, Path],
    scope_path: Union[str, Path],
) -> Tuple[bool, Optional[str]]:
    """Runner trust gate: once operator.pub exists, scope.json AND approvals.json (if present)
    must carry valid operator signatures. A missing .sig is a failure (fail closed)."""
    eng = Path(engagement_dir)
    pub_path = eng / "operator.pub"
    if not pub_path.exists():
        return True, None  # gate not enabled for this engagement (documented residual risk)
    try:
        pub = load_public_key(pub_path)
    except Exception as exc:
        return False, f"Invalid operator.pub: {exc}"
    for target in (Path(scope_path), eng / "approvals.json"):
        if not target.exists():
            continue
        sig = target.with_name(target.name + ".sig")
        if not sig.exists():
            return False, f"Missing signature file for {target.name}"
        valid, err = verify_control_file(target, pub, sig)
        if not valid:
            return False, f"Signature verification failed for {target.name}: {err}"
    return True, None


def main(argv: Optional[list] = None) -> int:
    import argparse
    import sys as _sys

    ap = argparse.ArgumentParser(prog="python -m axoltek.trust.keys",
                                 description="Axoltek operator key operations (sign / verify).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("sign", help="sign a control JSON file (writes <file>.sig)")
    ps.add_argument("--key", required=True, help="Ed25519 private key PEM")
    ps.add_argument("--file", required=True, help="control JSON file to sign")
    ps.add_argument("--signer", default="operator", choices=["operator", "collector"])
    ps.add_argument("--passphrase-stdin", action="store_true",
                    help=f"read the key passphrase from stdin (default: ${PASSPHRASE_ENV})")
    pv = sub.add_parser("verify-engagement",
                        help="verify operator signatures on scope.json / approvals.json")
    pv.add_argument("--engagement-dir", required=True)
    pv.add_argument("--scope", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "sign":
        try:
            priv = load_private_key(args.key, passphrase=read_passphrase(args.passphrase_stdin))
            out = sign_control_file(args.file, priv, signer=args.signer)
        except Exception as exc:  # never echo the passphrase
            print(f"signing failed: {type(exc).__name__}: {exc}", file=_sys.stderr)
            return 1
        print(f"signed {out}")
        return 0
    ok, err = verify_engagement_signatures(args.engagement_dir, args.scope)
    if not ok:
        print(err)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

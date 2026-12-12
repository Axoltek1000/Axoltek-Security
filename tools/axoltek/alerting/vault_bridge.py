# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Connector registry and secret vault for Wave C active defence (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 2.3, 2.4,
3.1).

* ``<eng>/swarm/connectors.json``: the connector registry (kind, label, validated non-secret settings, which secret
  fields are set). No secret, no prefix, no length and no hash of a secret is ever stored here or returned.
* ``<eng>/swarm/vault/vault-key.json``: a random 256-bit data key (DEK) wrapped by the key provider. In normal use the
  provider is Windows DPAPI for the signed-in user (``trust.crypto.wrap_dek(..., mode="dpapi")``). Outside Windows the
  vault is ``unavailable`` (fail closed; live mode cannot be turned on).
* ``<eng>/swarm/vault/connectors.vault.json``: one AES-256-GCM entry per (connector, secret field). The associated
  data binds each ciphertext to the engagement, the connector and the field, so a ciphertext copied to another
  connector, field or engagement does not decrypt.
* Sealed blobs: pre-change snapshots (``SNAP-<8hex>``, written as ``<eng>/swarm/live/snapshots/SNAP-<8hex>.enc``) and
  approver TOTP seeds (``TOTP-<8hex>``, kept inside the vault file), bound the same way.

Secrets are handed out only as :class:`SecretValue` objects, which print as ``[redacted]``, refuse JSON
serialisation, pickling and copying, and give the plain text only through :meth:`SecretValue.reveal` (connector code
only). Nothing in this module reads an environment variable, logs a value, or puts a value in an audit record.

The registry is protected by an HMAC (the alert service's per-engagement key) so a hand-edited file reads as damaged.
This detects tampering by someone without that key; it does not stop a person who controls this Windows account.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets as _secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

PathLike = Union[str, Path]

VAULT_SCHEMA = "axoltek.vault/1"
REGISTRY_SCHEMA = "axoltek.swarm.connectors/1"
KEY_SCHEMA = "axoltek.vault-key/1"
CONNECTOR_KINDS = ("graph", "defender", "aws", "ad", "windows_firewall", "linux_firewall", "opnsense", "vpn",
                   "webhook")
SECRET_FIELDS: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    "graph": ("client_secret",), "defender": ("client_secret",), "aws": ("secret_access_key",), "ad": (),
    "windows_firewall": (), "linux_firewall": (), "opnsense": ("api_key", "api_secret"), "vpn": ("hmac_secret",),
    "webhook": ("hmac_secret",)})
#: Fixed hosts each kind contacts. An empty string means "the host of the connector's own base_url / url".
KIND_HOSTS: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    "graph": ("login.microsoftonline.com", "graph.microsoft.com"),
    "defender": ("login.microsoftonline.com", "api.securitycenter.microsoft.com"),
    "aws": ("iam.amazonaws.com",), "ad": (), "windows_firewall": (), "linux_firewall": (),
    "opnsense": ("",), "vpn": ("",), "webhook": ("",)})
SETTING_FIELDS: Mapping[str, Tuple[str, ...]] = MappingProxyType({
    "graph": ("tenant_id", "client_id"), "defender": ("tenant_id", "client_id"),
    "aws": ("account_id", "access_key_id"), "ad": ("domain", "server"), "windows_firewall": (),
    "linux_firewall": ("host", "user", "host_key_type", "host_key_pin", "agent_public_key"),
    "opnsense": ("base_url", "alias", "ca_pem"), "vpn": ("base_url", "ca_pem"), "webhook": ("url", "ca_pem")})
OPTIONAL_SETTINGS = frozenset({("ad", "server"), ("opnsense", "ca_pem"), ("vpn", "ca_pem"), ("webhook", "ca_pem")})
MAX_CONNECTORS = 20
BLOB_PURPOSES = {"snapshot": "SNAP", "totp": "TOTP"}
REDACTED = "[redacted]"
STATES = ("ready", "absent", "unavailable", "damaged")
ERRORS = ("confirm_required", "not_real_name", "bad_kind", "bad_label", "bad_setting", "bad_secret", "too_many",
          "not_found", "vault_unavailable", "io_error", "in_use", "secrets_again")
#: Settings that say WHERE a saved secret is sent (address, certificate, tenant, application, account, key id,
#: host). Changing one of them on a saved connector needs every secret typed again.
REBIND_SETTINGS = ("base_url", "url", "ca_pem", "tenant_id", "client_id", "account_id", "access_key_id", "host")

#: Seam: the key provider. None = Windows DPAPI for the signed-in user. Tests install a fixed in-memory provider
#: (:class:`StaticKeyProvider`); the GUI passes its ``VAULT_KEY_PROVIDER`` seam here.
KEY_PROVIDER: Optional["KeyProvider"] = None
#: Seam: called before every DPAPI use. The test suite sets it to a function that raises, so no test can wrap a key
#: with the developer's real Windows account.
DPAPI_GUARD: Optional[Callable[[], None]] = None
#: Seam: ``check(path) -> bool`` for every file this module writes (the test suite refuses paths outside the temp
#: folder). None = no extra check.
WRITE_ROOT_CHECK: Optional[Callable[[Path], bool]] = None

_CN_ID = re.compile(r"^CN-[0-9a-f]{8}$")
_BLOB_ID = re.compile(r"^(SNAP|TOTP)-[0-9a-f]{8}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DNS = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_PURPOSE = re.compile(r"^[A-Za-z0-9:_-]{1,80}$")
_FIELD = re.compile(r"^[a-z_]{1,32}$")
_LABEL_BAD = re.compile(r"[<>\"'`\\]")
_HOST_KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
                   "rsa-sha2-256", "rsa-sha2-512")
_PIN = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}=?$")
_ALIAS = re.compile(r"^[A-Za-z0-9_]{1,31}$")
#: One certificate, or a chain of up to 8 (root plus intermediates) pasted one after the other.
_PEM_ONE = r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]{20,16000}?-----END CERTIFICATE-----"
_PEM = re.compile(r"^" + _PEM_ONE + r"(?:\s*" + _PEM_ONE + r"){0,7}\s*$")


class VaultError(Exception):
    """Raised by :func:`resolve_secret`, :func:`seal_blob` and :func:`open_blob`. ``code`` is one of
    ``vault_unavailable``, ``not_found``, ``bad_field``, ``damaged``, ``io_error``. The message never holds a
    secret, a path with a secret, or ciphertext."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------------------- SecretValue ---
class SecretValue:
    """One secret in memory. ``str()``, ``repr()`` and ``format()`` give ``[redacted]``; ``json.dumps`` raises
    ``TypeError``; pickling and copying raise ``TypeError``. :meth:`reveal` returns the plain text (connector code
    only, for exactly one request's headers or body)."""

    __slots__ = ("_v",)

    def __init__(self, value: str):
        if not isinstance(value, str):
            raise TypeError("SecretValue holds text only")
        object.__setattr__(self, "_v", value)

    def reveal(self) -> str:
        return self._v

    def sha256(self) -> str:
        return hashlib.sha256(self._v.encode("utf-8")).hexdigest()

    def __repr__(self) -> str:
        return REDACTED

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return REDACTED

    def __bool__(self) -> bool:
        return bool(self._v)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretValue):
            return NotImplemented
        return hmac.compare_digest(self._v.encode("utf-8"), other._v.encode("utf-8"))

    def __hash__(self) -> int:
        return hash(("SecretValue", self.sha256()))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("SecretValue is read-only")

    def __reduce__(self):
        raise TypeError("SecretValue cannot be pickled")

    def __reduce_ex__(self, protocol):
        raise TypeError("SecretValue cannot be pickled")

    def __getstate__(self):
        raise TypeError("SecretValue cannot be pickled")

    def __copy__(self):
        raise TypeError("SecretValue cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("SecretValue cannot be copied")


@dataclass(frozen=True)
class ConnectorConfig:
    connector_id: str
    kind: str
    label: str
    settings: Mapping[str, str]
    secret_fields: Tuple[str, ...]


# -------------------------------------------------------------------------------------- key providers ---
class KeyProvider:
    """Wraps and unwraps the vault's data key. ``name`` is recorded in ``vault-key.json``."""

    name = "none"

    def available(self) -> bool:  # pragma: no cover - interface
        return False

    def wrap(self, dek: bytes) -> Dict[str, Any]:  # pragma: no cover - interface
        raise VaultError("vault_unavailable")

    def unwrap(self, envelope: Mapping[str, Any]) -> bytes:  # pragma: no cover - interface
        raise VaultError("vault_unavailable")


class DpapiKeyProvider(KeyProvider):
    """Windows DPAPI, current user (``trust.crypto``). Unavailable on any other system."""

    name = "dpapi"

    def available(self) -> bool:
        try:
            from axoltek.trust import crypto
            return bool(crypto._is_windows())
        except Exception:
            return False

    def _guard(self) -> None:
        if DPAPI_GUARD is not None:
            DPAPI_GUARD()

    def wrap(self, dek: bytes) -> Dict[str, Any]:
        self._guard()
        from axoltek.trust import crypto
        env = crypto.wrap_dek(dek, mode="dpapi")
        if env.get("mode") != "dpapi":
            raise VaultError("vault_unavailable")
        return env

    def unwrap(self, envelope: Mapping[str, Any]) -> bytes:
        self._guard()
        from axoltek.trust import crypto
        if envelope.get("mode") != "dpapi":
            raise VaultError("damaged")
        return crypto.unwrap_dek(dict(envelope))


class StaticKeyProvider(KeyProvider):
    """A fixed in-memory key-encryption key (tests, E2E and the demo fixtures only; never the default)."""

    name = "test"

    def __init__(self, kek: bytes):
        if not isinstance(kek, (bytes, bytearray)) or len(kek) != 32:
            raise ValueError("kek must be 32 bytes")
        self._kek = bytes(kek)

    def available(self) -> bool:
        return True

    def wrap(self, dek: bytes) -> Dict[str, Any]:
        from axoltek.trust import crypto
        blob = crypto.encrypt_bytes(dek, self._kek, associated_data=b"axoltek-vault-key|test")
        return {"mode": "test", "wrapped_dek": base64.b64encode(blob).decode("ascii")}

    def unwrap(self, envelope: Mapping[str, Any]) -> bytes:
        from axoltek.trust import crypto
        if envelope.get("mode") != "test":
            raise VaultError("damaged")
        return crypto.decrypt_bytes(base64.b64decode(str(envelope.get("wrapped_dek") or ""), validate=True),
                                    self._kek, associated_data=b"axoltek-vault-key|test")

    def __repr__(self) -> str:
        return "<StaticKeyProvider (key hidden)>"


def _provider() -> KeyProvider:
    return KEY_PROVIDER if KEY_PROVIDER is not None else DpapiKeyProvider()


# ------------------------------------------------------------------------------------------- helpers ---
def _now(now: Optional[datetime]) -> datetime:
    return now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _swarm(eng: PathLike) -> Path:
    return Path(eng) / "swarm"


def registry_path(eng: PathLike) -> Path:
    return _swarm(eng) / "connectors.json"


def vault_dir(eng: PathLike) -> Path:
    return _swarm(eng) / "vault"


def key_path(eng: PathLike) -> Path:
    return vault_dir(eng) / "vault-key.json"


def vault_path(eng: PathLike) -> Path:
    return vault_dir(eng) / "connectors.vault.json"


def snapshot_path(eng: PathLike, blob_id: str) -> Path:
    return _swarm(eng) / "live" / "snapshots" / f"{blob_id}.enc"


def _lock(eng: PathLike):
    from axoltek.guard.lock import FileLock
    d = vault_dir(eng)
    d.mkdir(parents=True, exist_ok=True)
    return FileLock(d / "vault.lock", timeout=5.0)


def _check_root(p: Path) -> None:
    if WRITE_ROOT_CHECK is not None and not WRITE_ROOT_CHECK(p):
        raise VaultError("io_error")


def _write(p: Path, doc: Any) -> None:
    _check_root(p)
    from axoltek.swarm.stateio import atomic_write
    atomic_write(p, doc)


def _read(p: Path) -> Optional[Dict[str, Any]]:
    from axoltek.swarm.stateio import read_json
    return read_json(p)


def _engagement_id(eng: PathLike) -> str:
    from axoltek.swarm import hitl_queue
    return hitl_queue.engagement_id(Path(eng))


def _mac(eng: PathLike, prefix: bytes, body: Mapping[str, Any]) -> str:
    from axoltek.alerting import approvals
    from axoltek.trust.keys import canonical_json
    return hmac.new(approvals._service_key(eng), prefix + canonical_json(dict(body)), hashlib.sha256).hexdigest()


def _real_name(by: Any) -> bool:
    from axoltek.trust import tickets as tk
    return isinstance(by, str) and tk.is_real_name(" ".join(by.split()))


def _clean_name(by: Any) -> str:
    return " ".join(str(by or "").split())[:120]


def _audit(eng: PathLike, rtype: str, data: Mapping[str, Any], now: datetime) -> None:
    try:
        from axoltek.alerting import audit
        audit.append(eng, rtype, dict(data), now=now)
    except Exception:
        pass


# ------------------------------------------------------------------------------------------ registry ---
def _load_registry(eng: PathLike) -> Tuple[Dict[str, Any], str]:
    """``(doc, state)`` with state ``ok`` | ``absent`` | ``damaged``. A damaged registry reads as empty."""
    p = registry_path(eng)
    if not p.exists():
        return {"schema": REGISTRY_SCHEMA, "connectors": {}}, "absent"
    doc = _read(p)
    if not isinstance(doc, dict) or doc.get("schema") != REGISTRY_SCHEMA or not isinstance(doc.get("connectors"), dict):
        return {"schema": REGISTRY_SCHEMA, "connectors": {}}, "damaged"
    body = {k: v for k, v in doc.items() if k != "mac"}
    try:
        good = hmac.compare_digest(str(doc.get("mac") or ""), _mac(eng, b"connectors|", body))
    except Exception:
        good = False
    if not good:
        return {"schema": REGISTRY_SCHEMA, "connectors": {}}, "damaged"
    return body, "ok"


def _save_registry(eng: PathLike, doc: Mapping[str, Any]) -> None:
    body = {"schema": REGISTRY_SCHEMA, "connectors": dict(doc.get("connectors") or {})}
    body["mac"] = _mac(eng, b"connectors|", body)
    _write(registry_path(eng), body)


# ------------------------------------------------------------------------------------------- vault io ---
def _load_vault(eng: PathLike) -> Dict[str, Any]:
    doc = _read(vault_path(eng))
    if doc is None:
        if vault_path(eng).exists():
            raise VaultError("damaged")
        return {"schema": VAULT_SCHEMA, "entries": {}, "blobs": {}}
    if doc.get("schema") != VAULT_SCHEMA or not isinstance(doc.get("entries"), dict) \
            or not isinstance(doc.get("blobs", {}), dict):
        raise VaultError("damaged")
    doc.setdefault("blobs", {})
    return doc


def _save_vault(eng: PathLike, doc: Mapping[str, Any]) -> None:
    _write(vault_path(eng), {"schema": VAULT_SCHEMA, "entries": dict(doc.get("entries") or {}),
                             "blobs": dict(doc.get("blobs") or {})})


def _dek(eng: PathLike, *, create: bool) -> bytes:
    """The engagement's data key. ``create`` makes one when none exists yet. Raises VaultError."""
    prov = _provider()
    if not prov.available():
        raise VaultError("vault_unavailable")
    p = key_path(eng)
    if not p.exists():
        if not create:
            raise VaultError("not_found")
        from axoltek.guard.lock import FileLock
        from axoltek.trust import crypto
        p.parent.mkdir(parents=True, exist_ok=True)
        # Two writers must never each create a different key (the loser's secrets would be lost).
        with FileLock(p.parent / "vault-key.lock", timeout=5.0):
            if not p.exists():
                dek = crypto.generate_dek()
                try:
                    env = prov.wrap(dek)
                except VaultError:
                    raise
                except Exception:
                    raise VaultError("vault_unavailable") from None
                _write(p, {"schema": KEY_SCHEMA, "provider": prov.name, "envelope": env})
                return dek
    doc = _read(p)
    if not isinstance(doc, dict) or doc.get("schema") != KEY_SCHEMA or not isinstance(doc.get("envelope"), dict):
        raise VaultError("damaged")
    if doc.get("provider") != prov.name:
        raise VaultError("damaged")
    try:
        dek = prov.unwrap(doc["envelope"])
    except VaultError:
        raise
    except Exception:
        raise VaultError("damaged") from None
    if not isinstance(dek, (bytes, bytearray)) or len(dek) != 32:
        raise VaultError("damaged")
    return bytes(dek)


def _aad_entry(eng: PathLike, connector_id: str, field: str) -> bytes:
    return b"axoltek-vault|" + _engagement_id(eng).encode("utf-8") + b"|" + connector_id.encode("ascii") \
        + b"|" + field.encode("ascii")


def _aad_blob(eng: PathLike, purpose: str, blob_id: str) -> bytes:
    return b"axoltek-blob|" + _engagement_id(eng).encode("utf-8") + b"|" + purpose.encode("ascii") \
        + b"|" + blob_id.encode("ascii")


def _encrypt(value: bytes, dek: bytes, aad: bytes) -> str:
    from axoltek.trust import crypto
    return base64.b64encode(crypto.encrypt_bytes(value, dek, associated_data=aad)).decode("ascii")


def _decrypt(blob_b64: Any, dek: bytes, aad: bytes) -> bytes:
    from axoltek.trust import crypto
    try:
        raw = base64.b64decode(str(blob_b64 or ""), validate=True)
        return crypto.decrypt_bytes(raw, dek, associated_data=aad)
    except Exception:
        raise VaultError("damaged") from None


def _overwrite_and_drop(path: Path) -> None:
    try:
        if path.is_file():
            size = path.stat().st_size
            with open(path, "r+b") as fh:
                fh.write(_secrets.token_bytes(max(1, size)))
                fh.flush()
                os.fsync(fh.fileno())
            path.unlink()
    except OSError:
        pass


# --------------------------------------------------------------------------------------- validation ---
def _https_url(value: Any) -> bool:
    from urllib.parse import urlsplit
    s = str(value or "").strip()
    if not s or len(s) > 300 or any(c.isspace() or ord(c) < 32 for c in s):
        return False
    try:
        u = urlsplit(s)
        port = u.port  # raises ValueError for a bad port
    except ValueError:
        return False
    del port
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
        return False
    host = u.hostname.lower()
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_DNS.fullmatch(host))


def url_host(value: Any) -> Optional[str]:
    """Lower-case host of an https base URL setting, or None."""
    from urllib.parse import urlsplit
    if not _https_url(value):
        return None
    return (urlsplit(str(value).strip()).hostname or "").lower() or None


def _scope_has_ip(eng: PathLike, ip: str) -> bool:
    try:
        from axoltek.response import governance as gov
        sc = gov.load_scope(eng)
        addr = ipaddress.ip_address(ip)
        for h in sc.get("inScopeHosts") or []:
            try:
                if ipaddress.ip_address(str(h).strip()) == addr:
                    return True
            except ValueError:
                continue
        for c in sc.get("inScopeCidrs") or []:
            try:
                if addr in ipaddress.ip_network(str(c).strip(), strict=False):
                    return True
            except ValueError:
                continue
    except Exception:
        return False
    return False


def _valid_setting(eng: PathLike, kind: str, field: str, value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 16384 or "\x00" in value:
        return False
    v = value.strip()
    if field in ("tenant_id", "client_id"):
        return bool(_UUID.fullmatch(v))
    if field == "account_id":
        return bool(re.fullmatch(r"\d{12}", v))
    if field == "access_key_id":
        return bool(re.fullmatch(r"AKIA[A-Z0-9]{16}", v))
    if field == "domain":
        return bool(_DNS.fullmatch(v))
    if field == "server":
        if _DNS.fullmatch(v):
            return True
        try:
            return isinstance(ipaddress.ip_address(v), ipaddress.IPv4Address) and str(ipaddress.ip_address(v)) == v
        except ValueError:
            return False
    if field == "host":
        try:
            ip = ipaddress.IPv4Address(v)
        except ValueError:
            return False
        return str(ip) == v and _scope_has_ip(eng, v)
    if field == "user":
        from axoltek.patch import ssh_exec
        return ssh_exec.validate_user(v)
    if field == "host_key_type":
        return v in _HOST_KEY_TYPES
    if field == "host_key_pin":
        return bool(_PIN.fullmatch(v))
    if field == "agent_public_key":
        return bool(v) and len(v) <= 260 and v.lower().endswith(".pub") and not v.startswith("-") \
            and not any(ord(c) < 32 for c in v) and Path(v).is_absolute()
    if field in ("base_url", "url"):
        return _https_url(v)
    if field == "alias":
        return bool(_ALIAS.fullmatch(v))
    if field == "ca_pem":
        return bool(_PEM.fullmatch(value.strip() + "\n"))
    return False


def _valid_secret(kind: str, field: str, value: str) -> bool:
    if not isinstance(value, str) or not value or len(value) > 4096:
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return False
    if value != value.strip():
        return False
    if field == "secret_access_key":
        return bool(re.fullmatch(r"[A-Za-z0-9/+=]{40}", value))
    if field == "hmac_secret":
        return len(value) >= 16
    return len(value) <= 1024


def _valid_label(label: Any) -> bool:
    if not isinstance(label, str):
        return False
    s = " ".join(label.split())
    return 1 <= len(s) <= 60 and not _LABEL_BAD.search(s) and not any(ord(c) < 32 for c in label)


# ------------------------------------------------------------------------------------------ public API ---
def vault_status(eng: PathLike) -> Dict[str, Any]:
    """``{"ok": True, "state": "ready|absent|unavailable|damaged", "protection": "dpapi|test|none"}``."""
    try:
        prov = _provider()
        if not prov.available():
            return {"ok": True, "state": "unavailable", "protection": "none"}
        if not key_path(eng).exists():
            return {"ok": True, "state": "absent", "protection": prov.name}
        try:
            _dek(eng, create=False)
            _load_vault(eng)
        except VaultError as exc:
            state = "unavailable" if exc.code == "vault_unavailable" else "damaged"
            return {"ok": True, "state": state, "protection": prov.name}
        return {"ok": True, "state": "ready", "protection": prov.name}
    except Exception:
        return {"ok": True, "state": "damaged", "protection": "none"}


def _vault_entries(eng: PathLike) -> Dict[str, Any]:
    try:
        return dict(_load_vault(eng).get("entries") or {})
    except VaultError:
        return {}


def list_connectors(eng: PathLike) -> Dict[str, Any]:
    """Registry view for the GUI. Never returns a secret, a prefix, a suffix, a length or a hash of a secret."""
    try:
        doc, _state = _load_registry(eng)
        entries = _vault_entries(eng)
        out: List[Dict[str, Any]] = []
        for cid in sorted(doc["connectors"]):
            rec = doc["connectors"][cid]
            if not _CN_ID.fullmatch(str(cid)) or not isinstance(rec, dict) or rec.get("kind") not in CONNECTOR_KINDS:
                continue
            fields = SECRET_FIELDS[rec["kind"]]
            out.append({"connector_id": cid, "kind": rec["kind"], "label": str(rec.get("label") or ""),
                        "settings": {k: str(v) for k, v in (rec.get("settings") or {}).items()},
                        "secrets_set": {f: f"{cid}|{f}" in entries for f in fields},
                        "created_at": rec.get("created_at"), "created_by": rec.get("created_by"),
                        "updated_at": rec.get("updated_at"), "updated_by": rec.get("updated_by"),
                        "last_test": rec.get("last_test")})
        return {"ok": True, "vault": vault_status(eng), "registry": _state, "connectors": out}
    except Exception:
        return {"ok": False, "error": "io_error", "connectors": []}


def save_connector(eng: PathLike, *, connector_id: Optional[str], kind: str, label: str,
                   settings: Mapping[str, Any], secrets: Mapping[str, str], by: str, confirm: bool,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """Add (``connector_id`` None) or change one connector. A secret sent as ``""`` keeps the stored value; a new
    connector needs every secret of its kind. Never echoes a secret back."""
    n = _now(now).replace(microsecond=0)
    try:
        if confirm is not True:
            return {"ok": False, "error": "confirm_required"}
        if not _real_name(by):
            return {"ok": False, "error": "not_real_name"}
        if kind not in CONNECTOR_KINDS:
            return {"ok": False, "error": "bad_kind"}
        if not _valid_label(label):
            return {"ok": False, "error": "bad_label"}
        if connector_id is not None and (not isinstance(connector_id, str) or not _CN_ID.fullmatch(connector_id)):
            return {"ok": False, "error": "not_found"}
        settings = dict(settings or {}) if isinstance(settings, Mapping) else None
        sec_in = dict(secrets or {}) if isinstance(secrets, Mapping) else None
        if settings is None:
            return {"ok": False, "error": "bad_setting", "field": "settings"}
        if sec_in is None:
            return {"ok": False, "error": "bad_secret", "field": "secrets"}
        allowed = SETTING_FIELDS[kind]
        clean: Dict[str, str] = {}
        for k in settings:
            if k not in allowed:
                return {"ok": False, "error": "bad_setting", "field": str(k)[:40]}
        for f in allowed:
            v = settings.get(f)
            if (v is None or v == "") and (kind, f) in OPTIONAL_SETTINGS:
                continue
            if not _valid_setting(eng, kind, f, v):
                return {"ok": False, "error": "bad_setting", "field": f}
            clean[f] = v.strip() if f != "ca_pem" else v.strip() + "\n"
            if f in ("base_url", "url"):
                clean[f] = clean[f].rstrip("/")
        fields = SECRET_FIELDS[kind]
        for k, v in sec_in.items():
            if k not in fields:
                return {"ok": False, "error": "bad_secret", "field": str(k)[:40]}
            if not isinstance(v, str):
                return {"ok": False, "error": "bad_secret", "field": k}
            if v != "" and not _valid_secret(kind, k, v):
                return {"ok": False, "error": "bad_secret", "field": k}
        if fields:
            try:
                dek = _dek(eng, create=True)
            except VaultError as exc:
                return {"ok": False, "error": "vault_unavailable" if exc.code in ("vault_unavailable", "damaged",
                                                                                     "not_found") else "io_error"}
        else:
            dek = b""
        name = _clean_name(by)
        with _lock(eng):
            doc, state = _load_registry(eng)
            if state == "damaged":
                return {"ok": False, "error": "io_error"}
            conns = doc["connectors"]
            if connector_id is None:
                if len(conns) >= MAX_CONNECTORS:
                    return {"ok": False, "error": "too_many"}
                cid = "CN-" + _secrets.token_hex(4)
                while cid in conns:
                    cid = "CN-" + _secrets.token_hex(4)
                rec: Dict[str, Any] = {"kind": kind, "created_at": _iso(n), "created_by": name}
            else:
                cid = connector_id
                if cid not in conns or not isinstance(conns[cid], dict):
                    return {"ok": False, "error": "not_found"}
                rec = dict(conns[cid])
                if rec.get("kind") != kind:
                    return {"ok": False, "error": "bad_kind"}
            try:
                vdoc = _load_vault(eng) if fields else {"entries": {}, "blobs": {}}
            except VaultError:
                return {"ok": False, "error": "vault_unavailable"}
            entries = vdoc["entries"]
            for f in fields:
                v = sec_in.get(f, "")
                if v == "" and f"{cid}|{f}" not in entries:
                    return {"ok": False, "error": "bad_secret", "field": f}
            if connector_id is not None and fields:
                # A saved secret is never sent to a different address, tenant, account or certificate than the
                # one it was entered for: changing any of these needs every secret typed again.
                old = rec.get("settings") or {}
                moved = [f for f in REBIND_SETTINGS if (old.get(f) or "") != (clean.get(f) or "")]
                if moved:
                    for f in fields:
                        if not sec_in.get(f):
                            return {"ok": False, "error": "secrets_again", "field": f}
            changed: List[str] = []
            for f in fields:
                v = sec_in.get(f, "")
                if v:
                    entries[f"{cid}|{f}"] = {"alg": "AES-256-GCM",
                                             "blob": _encrypt(v.encode("utf-8"), dek, _aad_entry(eng, cid, f)),
                                             "set_at": _iso(n), "set_by": name}
                    changed.append(f)
            for f, v in clean.items():
                if (rec.get("settings") or {}).get(f) != v:
                    changed.append(f)
            if set(rec.get("settings") or {}) - set(clean):
                changed.extend(sorted(set(rec.get("settings") or {}) - set(clean)))
            if (rec.get("label") or "") != " ".join(label.split()):
                changed.append("label")
            rec.update({"label": " ".join(label.split()), "settings": clean, "secret_fields": list(fields),
                        "updated_at": _iso(n), "updated_by": name})
            rec.setdefault("last_test", None)
            conns[cid] = rec
            if fields:
                _save_vault(eng, vdoc)
            _save_registry(eng, doc)
        _audit(eng, "vault_connector_saved", {"connector_id": cid, "kind": kind,
                                              "fields_changed": sorted(set(changed)), "by": name}, n)
        return {"ok": True, "connector_id": cid}
    except VaultError:
        return {"ok": False, "error": "io_error"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _connector_in_use(eng: PathLike, connector_id: str, now: datetime) -> bool:
    """True when a waiting LIVE card's plan names this connector (plans are read from their files)."""
    try:
        from axoltek.swarm import hitl_queue
        live_actions = tuple(getattr(hitl_queue, "LIVE_ACTIONS", ("LIVE-CONTAINMENT", "LIVE-ROLLBACK")))
        res = hitl_queue.list_items(eng, signer_key_id=None, now=now, include_done=False)
        for c in res.get("cards") or []:
            if c.get("action_id") not in live_actions:
                continue
            pid = str((c.get("detail") or {}).get("plan_id") or "")
            if not re.fullmatch(r"LP-[0-9a-f]{8}", pid):
                continue
            plan = _read(_swarm(eng) / "live" / "plans" / f"{pid}.json") or {}
            for st in plan.get("steps") or []:
                if not isinstance(st, Mapping):
                    continue
                if st.get("connector_id") == connector_id or \
                        (isinstance(st.get("fallback"), Mapping) and st["fallback"].get("connector_id") == connector_id):
                    return True
    except Exception:
        return False
    return False


def remove_connector(eng: PathLike, connector_id: str, *, by: str, confirm: bool,
                     now: Optional[datetime] = None) -> Dict[str, Any]:
    """Delete one connector and every vault entry of it (overwritten in the file, then removed)."""
    n = _now(now).replace(microsecond=0)
    try:
        if confirm is not True:
            return {"ok": False, "error": "confirm_required"}
        if not _real_name(by):
            return {"ok": False, "error": "not_real_name"}
        if not isinstance(connector_id, str) or not _CN_ID.fullmatch(connector_id):
            return {"ok": False, "error": "not_found"}
        if _connector_in_use(eng, connector_id, n):
            return {"ok": False, "error": "in_use"}
        with _lock(eng):
            doc, state = _load_registry(eng)
            if state == "damaged":
                return {"ok": False, "error": "io_error"}
            rec = doc["connectors"].get(connector_id)
            if not isinstance(rec, dict):
                return {"ok": False, "error": "not_found"}
            kind = str(rec.get("kind") or "")
            try:
                vdoc = _load_vault(eng)
            except VaultError:
                vdoc = None
            if vdoc is not None:
                drop = [k for k in vdoc["entries"] if str(k).startswith(connector_id + "|")]
                if drop:
                    # First overwrite each entry with random bytes on disk, then remove it.
                    for k in drop:
                        vdoc["entries"][k] = {"alg": "AES-256-GCM", "blob": base64.b64encode(
                            _secrets.token_bytes(64)).decode("ascii"), "set_at": _iso(n), "set_by": "removed"}
                    _save_vault(eng, vdoc)
                    for k in drop:
                        vdoc["entries"].pop(k, None)
                    _save_vault(eng, vdoc)
            del doc["connectors"][connector_id]
            _save_registry(eng, doc)
        _audit(eng, "vault_connector_removed", {"connector_id": connector_id, "kind": kind,
                                                "by": _clean_name(by)}, n)
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


def record_test(eng: PathLike, connector_id: str, *, ok: bool, error_key: Optional[str],
                now: Optional[datetime] = None) -> None:
    """Store the last "Test connection" result (called by lane EXEC). Never raises."""
    n = _now(now).replace(microsecond=0)
    try:
        if not isinstance(connector_id, str) or not _CN_ID.fullmatch(connector_id):
            return
        ek = str(error_key)[:80] if error_key else None
        if ek is not None and not re.fullmatch(r"[A-Za-z0-9_.]{1,80}", ek):
            ek = "invalid"
        with _lock(eng):
            doc, state = _load_registry(eng)
            if state != "ok" or connector_id not in doc["connectors"]:
                return
            doc["connectors"][connector_id]["last_test"] = {"at": _iso(n), "ok": ok is True, "error_key": ek}
            _save_registry(eng, doc)
    except Exception:
        return


def connector_config(eng: PathLike, connector_id: str) -> Optional[ConnectorConfig]:
    """The non-secret configuration of one connector, or None (absent, damaged registry, invalid record)."""
    try:
        if not isinstance(connector_id, str) or not _CN_ID.fullmatch(connector_id):
            return None
        doc, state = _load_registry(eng)
        if state != "ok":
            return None
        rec = doc["connectors"].get(connector_id)
        if not isinstance(rec, dict) or rec.get("kind") not in CONNECTOR_KINDS:
            return None
        kind = rec["kind"]
        settings = {str(k): str(v) for k, v in (rec.get("settings") or {}).items() if k in SETTING_FIELDS[kind]}
        return ConnectorConfig(connector_id=connector_id, kind=kind, label=str(rec.get("label") or ""),
                               settings=MappingProxyType(settings), secret_fields=tuple(SECRET_FIELDS[kind]))
    except Exception:
        return None


def connectors_of_kind(eng: PathLike, kind: str) -> List[str]:
    try:
        doc, state = _load_registry(eng)
        if state != "ok":
            return []
        return sorted(cid for cid, rec in doc["connectors"].items()
                      if isinstance(rec, dict) and rec.get("kind") == kind and _CN_ID.fullmatch(str(cid)))
    except Exception:
        return []


def connector_count(eng: PathLike) -> int:
    try:
        doc, state = _load_registry(eng)
        return len(doc["connectors"]) if state == "ok" else 0
    except Exception:
        return 0


def resolve_secret(eng: PathLike, connector_id: str, field: str, *, purpose: str) -> SecretValue:
    """The plain secret of one connector field, wrapped in :class:`SecretValue`. RAISES :class:`VaultError`.

    ``purpose`` names the use (``"LR-1a2b3c4d:2"`` or ``"test:CN-1a2b3c4d"``); it is checked for shape only and is
    never logged together with the value. No audit line is written per read."""
    if not isinstance(purpose, str) or not _PURPOSE.fullmatch(purpose):
        raise VaultError("bad_field")
    if not isinstance(connector_id, str) or not _CN_ID.fullmatch(connector_id):
        raise VaultError("not_found")
    if not isinstance(field, str) or not _FIELD.fullmatch(field):
        raise VaultError("bad_field")
    cfg = connector_config(eng, connector_id)
    if cfg is None:
        raise VaultError("not_found")
    if field not in cfg.secret_fields:
        raise VaultError("bad_field")
    dek = _dek(eng, create=False)
    entry = _load_vault(eng)["entries"].get(f"{connector_id}|{field}")
    if not isinstance(entry, dict) or entry.get("alg") != "AES-256-GCM":
        raise VaultError("not_found")
    raw = _decrypt(entry.get("blob"), dek, _aad_entry(eng, connector_id, field))
    try:
        return SecretValue(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise VaultError("damaged") from None


def seal_blob(eng: PathLike, purpose: str, data: bytes) -> str:
    """Encrypt ``data`` with the vault key. ``purpose`` ``"snapshot"`` -> ``SNAP-<8hex>`` (file under
    ``swarm/live/snapshots``), ``"totp"`` -> ``TOTP-<8hex>`` (inside the vault file). RAISES :class:`VaultError`."""
    if purpose not in BLOB_PURPOSES or not isinstance(data, (bytes, bytearray)) or len(data) > 1024 * 1024:
        raise VaultError("bad_field")
    try:
        dek = _dek(eng, create=True)
        n = _now(None).replace(microsecond=0)
        with _lock(eng):
            vdoc = _load_vault(eng)
            bid = f"{BLOB_PURPOSES[purpose]}-{_secrets.token_hex(4)}"
            while bid in vdoc["blobs"]:
                bid = f"{BLOB_PURPOSES[purpose]}-{_secrets.token_hex(4)}"
            blob = _encrypt(bytes(data), dek, _aad_blob(eng, purpose, bid))
            meta: Dict[str, Any] = {"purpose": purpose, "set_at": _iso(n)}
            if purpose == "snapshot":
                p = snapshot_path(eng, bid)
                _check_root(p)
                p.parent.mkdir(parents=True, exist_ok=True)
                tmp = p.with_name(p.name + f".tmp-{_secrets.token_hex(4)}")
                tmp.write_text(blob, encoding="ascii")
                os.replace(tmp, p)
            else:
                meta["blob"] = blob
            vdoc["blobs"][bid] = meta
            _save_vault(eng, vdoc)
        return bid
    except VaultError:
        raise
    except Exception:
        raise VaultError("io_error") from None


def open_blob(eng: PathLike, purpose: str, blob_id: str) -> bytes:
    """Decrypt one sealed blob. RAISES :class:`VaultError` (``not_found`` / ``damaged`` / ...)."""
    if purpose not in BLOB_PURPOSES or not isinstance(blob_id, str) or not _BLOB_ID.fullmatch(blob_id) \
            or not blob_id.startswith(BLOB_PURPOSES[purpose] + "-"):
        raise VaultError("bad_field")
    dek = _dek(eng, create=False)
    vdoc = _load_vault(eng)
    meta = vdoc["blobs"].get(blob_id)
    if not isinstance(meta, dict) or meta.get("purpose") != purpose:
        raise VaultError("not_found")
    if purpose == "snapshot":
        p = snapshot_path(eng, blob_id)
        try:
            blob = p.read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            raise VaultError("not_found") from None
    else:
        blob = meta.get("blob")
    return _decrypt(blob, dek, _aad_blob(eng, purpose, blob_id))


def drop_blob(eng: PathLike, blob_id: str) -> bool:
    """Delete one sealed blob (snapshot file overwritten first). True when something was removed."""
    try:
        if not isinstance(blob_id, str) or not _BLOB_ID.fullmatch(blob_id):
            return False
        with _lock(eng):
            vdoc = _load_vault(eng)
            meta = vdoc["blobs"].pop(blob_id, None)
            if meta is None:
                return False
            if blob_id.startswith("SNAP-"):
                p = snapshot_path(eng, blob_id)
                _check_root(p)
                _overwrite_and_drop(p)
            _save_vault(eng, vdoc)
        return True
    except Exception:
        return False


_REDACT_PATTERNS = (
    re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)(\bBasic\s+)[A-Za-z0-9+/=]+"),
    re.compile(r"(?i)(X-Axoltek-Signature\s*[:=]\s*)\S+"),
    re.compile(r"(?i)(client_secret\s*[=:]\s*)[^&\s\"']+"),
    re.compile(r"(Signature=)[0-9A-Fa-f]+"),
    re.compile(r"(Credential=)[^,\s\"']+"),
)


def _stored_values(eng: PathLike) -> List[str]:
    try:
        dek = _dek(eng, create=False)
        vdoc = _load_vault(eng)
    except Exception:
        return []
    out: List[str] = []
    for k, e in vdoc["entries"].items():
        try:
            cid, field = str(k).split("|", 1)
            v = _decrypt((e or {}).get("blob"), dek, _aad_entry(eng, cid, field)).decode("utf-8")
            if len(v) >= 4:
                out.append(v)
        except Exception:
            continue
    return sorted(set(out), key=len, reverse=True)


def redact(text: str, *, eng: Optional[PathLike] = None) -> str:
    """``text`` with every stored secret of ``eng`` (when given) and every bearer / basic credential, Axoltek
    signature header, ``client_secret=`` value and AWS ``Signature=`` / ``Credential=`` value replaced by
    ``[redacted]``. Never raises; on any doubt returns ``[redacted]``."""
    try:
        s = str(text)
        if eng is not None:
            for v in _stored_values(eng):
                s = s.replace(v, REDACTED)
        for pat in _REDACT_PATTERNS:
            s = pat.sub(lambda m: m.group(1) + REDACTED, s)
        return s
    except Exception:
        return REDACTED


__all__ = [
    "VAULT_SCHEMA", "REGISTRY_SCHEMA", "CONNECTOR_KINDS", "SECRET_FIELDS", "KIND_HOSTS", "MAX_CONNECTORS",
    "KEY_PROVIDER", "VaultError", "SecretValue", "ConnectorConfig", "KeyProvider", "DpapiKeyProvider",
    "StaticKeyProvider", "vault_status", "list_connectors", "save_connector", "remove_connector", "record_test",
    "connector_config", "connectors_of_kind", "resolve_secret", "seal_blob", "open_blob", "drop_blob", "redact",
]

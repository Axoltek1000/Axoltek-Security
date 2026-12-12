# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Evidence recording for credentialed collectors (WinRM probes and allow-listed SSH commands).

``CommandRecorder`` logs every remote command or probe of one collector run under
``evidence/credentialed/<run_id>/``:

  * ``<host_dir>/<command_id>.txt``  bounded raw output (8 MiB for ``pkg.*``, 512 KiB otherwise)
  * ``commands.jsonl``               one ``axoltek.credentialed-command/1`` line per command
  * ``probes/<probe_id>.ps1``        WinRM probe script text, once per run

Every output file is chained into the evidence manifest (kind ``credentialed_collect``), the probe
scripts as ``credentialed_probe_script`` and ``commands.jsonl`` as ``credentialed_commands`` on
:meth:`CommandRecorder.close`.

Secret handling (contract 5.3): the recorder holds the run's secrets (password, key path) in memory
only and scans every byte string before it is written. A file whose content would contain a secret is
replaced with ``[redacted: secret detected]`` and its jsonl line carries ``secret_redacted: true``.

Also here: the shared host-asset writers for ``assets/software-inventory.json``,
``assets/host-config.json`` and ``assets/remote-patch-results.json`` (two collectors never overwrite
each other's host entries) and the package/version value whitelist.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from axoltek.guard.evidence import (append_evidence_manifest, atomic_write_bytes, normalize_rel,
                                    sha256_bytes, write_anchored)
from axoltek.guard.lock import FileLock

OUTPUT_CAP_PACKAGES = 8 * 1024 * 1024
OUTPUT_CAP_DEFAULT = 512 * 1024
STDERR_EXCERPT_MAX = 200
COMMAND_SCHEMA = "axoltek.credentialed-command/1"
REDACTED = b"[redacted: secret detected]"
HOST_ASSET_NAMES = ("software-inventory.json", "host-config.json", "remote-patch-results.json")

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_COMMAND_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_COLLECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$")
_VALUE_RE = re.compile(r"^[A-Za-z0-9.+~:_\-^ ()]+$")


def host_dir_name(ip: str) -> str:
    """'10.0.0.5' -> '10_0_0_5' (anything outside [A-Za-z0-9] becomes '_')."""
    s = re.sub(r"[^A-Za-z0-9]", "_", str(ip or "").strip())
    if not s.strip("_"):
        raise ValueError("host is empty")
    return s[:64]


def output_cap(command_id: str) -> int:
    """8 MiB for package lists (``pkg.*``) and the WinRM software inventory (``winrm.inventory``, which the
    collector already caps at 8 MiB on stdout); 512 KiB for everything else (contract 3.7)."""
    cid = str(command_id)
    return OUTPUT_CAP_PACKAGES if cid.startswith("pkg.") or cid == "winrm.inventory" else OUTPUT_CAP_DEFAULT


def _to_bytes(v: Any) -> bytes:
    if v is None:
        return b""
    if isinstance(v, bytes):
        return v
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return str(v).encode("utf-8", errors="replace")


class CommandRecorder:
    """Records one collector run's remote commands as bounded, secret-scanned, hash-anchored evidence."""

    def __init__(self, engagement_dir: Union[str, Path], collector: str, run_id: str, *,
                 secrets: Iterable[str] = ()) -> None:
        if not _COLLECTOR_RE.match(str(collector or "")):
            raise ValueError("invalid collector name")
        if not _RUN_ID_RE.match(str(run_id or "")) or ".." in str(run_id):
            raise ValueError("invalid run_id")
        self.engagement_dir = Path(engagement_dir)
        self.collector = collector
        self.run_id = run_id
        self.run_dir_rel = f"evidence/credentialed/{run_id}"
        self.run_dir = self.engagement_dir / self.run_dir_rel
        self._secrets: List[bytes] = []
        for s in secrets or ():
            if not s:
                continue
            for variant in (str(s), str(s).replace("\\", "/"), str(s).replace("/", "\\")):
                # Also the JSON-escaped forms: a dict payload is serialized with json.dumps before the
                # scan, so a quote or backslash in the secret would otherwise slip past (pa\"ss, C:\k).
                for form in (variant, json.dumps(variant, ensure_ascii=False)[1:-1],
                             json.dumps(variant)[1:-1]):
                    b = form.encode("utf-8")
                    if b and b not in self._secrets:
                        self._secrets.append(b)
        self._probes: Dict[str, str] = {}
        self._lines = 0
        self._closed_at_lines = -1
        self._closed_sha: Optional[str] = None

    # ------------------------------------------------------------------ secret scan
    def contains_secret(self, data: Union[str, bytes, None]) -> bool:
        b = _to_bytes(data)
        return any(s in b for s in self._secrets)

    def _scrub_text(self, text: Optional[str]) -> Optional[str]:
        if text is None:
            return None
        return "[redacted: secret detected]" if self.contains_secret(text) else text

    # ------------------------------------------------------------------ writes
    def _append_jsonl(self, rec: Dict[str, Any]) -> None:
        line = json.dumps(rec, ensure_ascii=False, sort_keys=True)
        if self.contains_secret(line):  # last line of defence: never write a secret into the log
            rec = dict(rec, command="[redacted: secret detected]", stderr_excerpt=None, secret_redacted=True)
            line = json.dumps(rec, ensure_ascii=False, sort_keys=True)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        p = self.run_dir / "commands.jsonl"
        with FileLock(p.with_name(p.name + ".lock"), timeout=5.0):
            with open(p, "a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
        self._lines += 1

    def record(self, host: str, command_id: str, command_text: str, *, sudo: bool,
               result: Dict[str, Any], duration_ms: int) -> Dict[str, Any]:
        """Write ``<run_dir>/<host_dir>/<command_id>.txt`` (bounded), append one commands.jsonl line and
        a ``credentialed_collect`` manifest entry. Returns the jsonl record."""
        if not _COMMAND_ID_RE.match(str(command_id or "")):
            raise ValueError("invalid command_id")
        result = result if isinstance(result, dict) else {}
        full = _to_bytes(result.get("stdout"))
        cap = output_cap(command_id)
        truncated = bool(result.get("truncated")) or len(full) > cap
        redacted = False
        # Scan the UNTRUNCATED bytes: a secret straddling the cap would otherwise be cut and missed.
        if self.contains_secret(full):
            raw, redacted = REDACTED, True
        else:
            raw = full[:cap]
        del full
        rel = normalize_rel(f"{self.run_dir_rel}/{host_dir_name(host)}/{command_id}.txt")
        target = self.engagement_dir / rel
        atomic_write_bytes(target, raw)
        digest = sha256_bytes(raw)
        append_evidence_manifest(self.engagement_dir, rel, digest, kind="credentialed_collect")

        stderr = result.get("stderr_excerpt")
        if stderr is not None:
            stderr = " ".join(str(stderr).split())[:STDERR_EXCERPT_MAX]
        cmd = self._scrub_text(str(command_text or ""))
        stderr_clean = self._scrub_text(stderr)
        if cmd != str(command_text or "") or stderr_clean != stderr:
            redacted = True
        exit_code = result.get("exit")
        rec: Dict[str, Any] = {
            "schema": COMMAND_SCHEMA,
            "ts": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "run_id": self.run_id,
            "collector": self.collector,
            "host": str(host),
            "command_id": command_id,
            "command": cmd,
            "sudo": bool(sudo),
            "exit": exit_code if isinstance(exit_code, int) and not isinstance(exit_code, bool) else None,
            "duration_ms": int(duration_ms or 0),
            "stdout_bytes": len(raw),
            "stdout_sha256": digest,
            "truncated": truncated,
            "error_class": result.get("error") if isinstance(result.get("error"), str) else None,
            "stderr_excerpt": stderr_clean,
            "output_file": rel[len(self.run_dir_rel) + 1:],
        }
        if redacted:
            rec["secret_redacted"] = True
        if rec["error_class"] is not None:
            rec["error_class"] = self._scrub_text(" ".join(rec["error_class"].split())[:STDERR_EXCERPT_MAX])
        self._append_jsonl(rec)
        return rec

    def record_probe_script(self, probe_id: str, script_text: str) -> str:
        """Store ``probes/<probe_id>.ps1`` once per run (kind ``credentialed_probe_script``); returns sha256."""
        if not _COMMAND_ID_RE.match(str(probe_id or "")):
            raise ValueError("invalid probe_id")
        if probe_id in self._probes:
            return self._probes[probe_id]
        data = _to_bytes(script_text)
        if self.contains_secret(data):
            data = REDACTED
        digest = write_anchored(self.engagement_dir, f"{self.run_dir_rel}/probes/{probe_id}.ps1", data,
                                "credentialed_probe_script")
        self._probes[probe_id] = digest
        return digest

    def close(self) -> Optional[str]:
        """Anchor ``commands.jsonl`` (kind ``credentialed_commands``). Idempotent: a second call with no new
        lines returns the same sha256 without a new manifest entry. None when nothing was recorded."""
        if self._lines == 0:
            return None
        if self._closed_at_lines == self._lines and self._closed_sha:
            return self._closed_sha
        p = self.run_dir / "commands.jsonl"
        data = p.read_bytes()
        digest = sha256_bytes(data)
        append_evidence_manifest(self.engagement_dir, f"{self.run_dir_rel}/commands.jsonl", digest,
                                 kind="credentialed_commands")
        self._closed_at_lines, self._closed_sha = self._lines, digest
        return digest

    def __enter__(self) -> "CommandRecorder":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------- host assets

def _now_iso(now: Optional[_dt.datetime]) -> str:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is not None:
        now = now.astimezone(_dt.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def write_host_asset(engagement_dir: Union[str, Path], name: str, schema: str, collector: str,
                     hosts: List[Dict[str, Any]], now: Optional[_dt.datetime] = None) -> Path:
    """Read-modify-write ``assets/<name>`` under FileLock: replaces host entries with the same
    (ip, collector), keeps all others, atomic replace. Two collectors never overwrite each other."""
    if name not in HOST_ASSET_NAMES:
        raise ValueError(f"unsupported host asset file: {name}")
    if not _COLLECTOR_RE.match(str(collector or "")):
        raise ValueError("invalid collector name")
    target = Path(engagement_dir) / "assets" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    stamp = _now_iso(now)
    fresh: List[Dict[str, Any]] = []
    for h in hosts or []:
        if not isinstance(h, dict) or not str(h.get("ip") or "").strip():
            continue
        e = dict(h)
        e["ip"] = str(e["ip"]).strip()
        e["collector"] = collector
        e.setdefault("collected_at", stamp)
        fresh.append(e)
    replace = {(e["ip"], collector) for e in fresh}
    with FileLock(target.with_name(target.name + ".lock"), timeout=10.0):
        existing: List[Dict[str, Any]] = []
        try:
            doc = json.loads(target.read_text(encoding="utf-8-sig"))
            if isinstance(doc, dict) and isinstance(doc.get("hosts"), list):
                existing = [x for x in doc["hosts"] if isinstance(x, dict)]
        except (OSError, ValueError):
            existing = []
        kept = [x for x in existing if (str(x.get("ip") or "").strip(), x.get("collector")) not in replace]
        merged = kept + fresh
        merged.sort(key=lambda x: (str(x.get("ip") or ""), str(x.get("collector") or "")))
        out = {"schema": schema, "generated_at": stamp, "hosts": merged}
        atomic_write_bytes(target, (json.dumps(out, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return target


def load_host_assets(engagement_dir: Union[str, Path], name: str) -> List[Dict[str, Any]]:
    """All host entries from ``assets/**/<name>`` (distributed layout ``assets/<collector-id>/...``),
    merged by ip: same ip + same collector -> latest ``collected_at`` wins; different collectors -> both."""
    if name not in HOST_ASSET_NAMES:
        raise ValueError(f"unsupported host asset file: {name}")
    base = Path(engagement_dir) / "assets"
    if not base.is_dir():
        return []
    best: Dict[tuple, Dict[str, Any]] = {}
    for p in sorted(base.rglob(name)):
        try:
            doc = json.loads(p.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        for h in (doc.get("hosts") if isinstance(doc, dict) else None) or []:
            if not isinstance(h, dict) or not str(h.get("ip") or "").strip():
                continue
            key = (str(h["ip"]).strip(), str(h.get("collector") or ""))
            cur = best.get(key)
            if cur is None or str(h.get("collected_at") or "") >= str(cur.get("collected_at") or ""):
                best[key] = h
    return [best[k] for k in sorted(best)]


def sanitize_value(value: Any, max_len: int) -> Optional[str]:
    """Package/version whitelist ``^[A-Za-z0-9.+~:_\\-^ ()]+$`` within ``max_len``; None when rejected."""
    if value is None:
        return None
    s = str(value).strip()
    if not s or len(s) > int(max_len) or not _VALUE_RE.match(s):
        return None
    return s


def monotonic_ms(start: float) -> int:
    """Helper for callers timing a command: elapsed milliseconds since ``time.monotonic()`` ``start``."""
    return int((time.monotonic() - start) * 1000)


__all__ = ["OUTPUT_CAP_PACKAGES", "OUTPUT_CAP_DEFAULT", "STDERR_EXCERPT_MAX", "COMMAND_SCHEMA",
           "HOST_ASSET_NAMES", "host_dir_name", "output_cap", "CommandRecorder", "write_host_asset",
           "load_host_assets", "sanitize_value", "monotonic_ms"]

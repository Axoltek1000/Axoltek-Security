# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Signed remediation command catalogue (AI-adversary roadmap R-3).

``data/remediation-commands.json`` replaces the single-entry safe command map in
``report/remediation_agent.py`` with a data-driven, schema-validated and
Ed25519-signed catalogue. Each entry carries pre-check, command, post-check,
rollback, dry-run, OS, tier and an audit -> enforce stage.

Safety invariants (tested in tests/test_remediate_catalogue.py):
  * Commands are argv arrays and are never run through a shell by Axoltek.
    ``{{name}}`` placeholders are substituted only from DECLARED parameters
    whose values fully match a strict, anchored regex (plus optional semantic
    validators). Undeclared / missing / malformed parameters are refused.
  * Argv whose program is a shell or script interpreter may not contain any
    placeholder, so a parameter can never become code.
  * The catalogue signature is verified on load using the existing trust/
    Ed25519 helpers. Unsigned, tampered or wrong-key catalogues still yield
    Tier-1 guidance, but every Tier-2/3 execution path refuses.
  * Approvals are bound to the SHA-256 of the exact rendered argv AND of the
    catalogue bytes; any change after approval invalidates it. Approvals expire
    after 24 h (4 h at Tier 3, matching the guards and governance.TIER3_MAX_HOURS),
    or at ``expiresAt`` when that is earlier; timestamps must be zone-qualified.
    Tier-3 entries and never-auto-touch assets need a change ticket and CISO
    sign-off from a different person (governance.person_key comparison).
  * Two argv-hash schemes exist on purpose and are NOT interchangeable:
    ``argvSha256`` here is SHA-256 of the canonical JSON of the argv list
    (``argv_sha256``); the guard's ``argsSha256`` (Invoke-SafeScan /
    invoke-safescan.sh, ``axoltek.guard.args_hash``) is SHA-256 of the
    NUL-separated arguments. Neither may change: stored approvals bind to them.
  * The LLM never selects or edits entries (see guidance.py).

This module never executes anything; ``prepare_tier2_execution`` only returns a
verified execution ticket for the existing HITL runner.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from axoltek.trust.keys import (
    canonical_json,
    key_fingerprint,
    load_private_key,
    load_public_key,
    sign_control_file,
    verify_canonical,
)

from axoltek.response.governance import TIER3_MAX_HOURS, parse_instant, person_key

from .assets import asset_key, never_auto_touch_reasons

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CATALOGUE_PATH = REPO_ROOT / "data" / "remediation-commands.json"
DEFAULT_SCHEMA_PATH = REPO_ROOT / "data" / "remediation-commands.schema.json"
DEFAULT_MAINTAINER_PUBKEY = REPO_ROOT / "data" / "keys" / "remediation-catalogue.pub"
PUBKEY_ENV = "AXOLTEK_CATALOGUE_PUBKEY"

APPROVAL_TTL = timedelta(hours=24)
# Tier-3 approvals live at most 4 h (same bound as the guards and governance.TIER3_MAX_HOURS).
TIER3_APPROVAL_TTL = timedelta(hours=TIER3_MAX_HOURS)
APPROVAL_TOOL = "remediation-catalogue"

_PLACEHOLDER_RE = re.compile(r"\{\{([a-z][a-z0-9_]{0,31})\}\}")
_ANY_DOUBLE_BRACE_RE = re.compile(r"\{\{(.*?)\}\}")
# Programs that interpret their arguments as code. Placeholders are forbidden in
# their argv so a parameter value can never be evaluated.
_INTERPRETERS = {
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "busybox",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "python", "python3", "python.exe", "perl", "ruby", "node", "osascript",
    "wscript", "wscript.exe", "cscript", "cscript.exe", "mshta", "mshta.exe",
    "rundll32", "rundll32.exe", "eval", "env", "xargs", "sudo", "doas", "su",
    # Program launchers / LOLBins that can turn an argument into code.
    "py", "pythonw", "php", "lua", "tclsh", "expect", "awk", "gawk", "java", "ssh",
    "nohup", "nice", "timeout", "setsid", "chroot", "nsenter", "systemd-run", "watch", "script",
    "wmic", "schtasks", "regsvr32", "msbuild", "installutil", "forfiles", "runas", "at", "crontab",
}
# Versioned interpreter names (python3.12, perl5.36, pwsh-preview, ...).
_INTERPRETER_PREFIX_RE = re.compile(r"^(python|pythonw|perl|ruby|node|php|lua|pwsh|powershell)[0-9.\-a-z]*$")


def _program_name(argv0: Any) -> str:
    """Basename of argv[0] for BOTH Windows and POSIX separators, lower-case,
    without a trailing .exe (os.path.basename misses backslashes on POSIX)."""
    name = re.split(r"[\\/]", str(argv0))[-1].strip().lower()
    return name[:-4] if name.endswith(".exe") else name


def _is_interpreter(argv0: Any) -> bool:
    name = _program_name(argv0)
    return name in _INTERPRETERS or (name + ".exe") in _INTERPRETERS or bool(_INTERPRETER_PREFIX_RE.match(name))


_FORBIDDEN_TOKENS = ("-encodedcommand", "-enc ", "invoke-expression", "iex ", "downloadstring",
                     "frombase64string", "curl ", "wget ")
# Characters never allowed in a substituted value regardless of the entry regex.
_GLOBAL_VALUE_DENY = re.compile(r"[\x00-\x1f\x7f`$;&|<>\"'\\]")


class CatalogueError(Exception):
    """Catalogue cannot be used for the requested operation."""


class ParamValidationError(CatalogueError):
    """A parameter value was missing, undeclared or failed validation."""


# ---------------------------------------------------------------------------
# Hashing helpers
# ---------------------------------------------------------------------------
def argv_sha256(argv: Sequence[str]) -> str:
    """SHA-256 of the canonical JSON of an argv list (approval binding key).

    This is the catalogue's ``argvSha256``. It is deliberately NOT the guard's
    ``argsSha256`` (SHA-256 of the NUL-separated arguments, computed by
    ``axoltek.guard.args_hash`` / ``tools/runner/Get-ArgsSha256.ps1``); the two
    are not interchangeable and neither may be changed without invalidating
    every stored approval.
    """
    return hashlib.sha256(canonical_json(list(argv))).hexdigest()


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
def _placeholders(argv: Iterable[str]) -> List[str]:
    out: List[str] = []
    for el in argv or []:
        out.extend(_PLACEHOLDER_RE.findall(str(el)))
    return out


def _schema_errors(data: Any, schema_path: Path) -> List[str]:
    try:
        import jsonschema  # allowed dependency
    except ImportError:  # pragma: no cover - jsonschema is a declared dep
        return []
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"schema unreadable: {exc}"]
    validator = jsonschema.Draft202012Validator(schema)
    errs = []
    for e in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path)):
        loc = "/".join(str(x) for x in e.absolute_path) or "<root>"
        errs.append(f"schema: {loc}: {e.message}")
    return errs


def _argv_fields(entry: Dict[str, Any]) -> List[Tuple[str, List[str]]]:
    fields = []
    for name in ("precheck", "command", "postcheck", "dry_run"):
        v = entry.get(name)
        if isinstance(v, list):
            fields.append((name, v))
    rb = entry.get("rollback") or {}
    if isinstance(rb.get("argv"), list):
        fields.append(("rollback", rb["argv"]))
    return fields


def _semantic_errors(data: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return ["entries missing"]
    ids: Dict[str, Dict[str, Any]] = {}
    for e in entries:
        if not isinstance(e, dict):
            errs.append("entry is not an object")
            continue
        eid = str(e.get("id", "?"))
        if eid in ids:
            errs.append(f"{eid}: duplicate id")
        ids[eid] = e
    for eid, e in ids.items():
        params = e.get("params") or {}
        tier = e.get("tier")
        rb = e.get("rollback") or {}
        # Rollback is mandatory for every Tier-2/3 entry.
        if isinstance(tier, int) and tier >= 2:
            if rb.get("method") not in ("argv", "snapshot"):
                errs.append(f"{eid}: tier {tier} entry needs rollback method argv or snapshot")
        if rb.get("method") == "argv" and not rb.get("argv"):
            errs.append(f"{eid}: rollback method argv requires a non-empty argv")
        if e.get("domain_wide") and tier != 3:
            errs.append(f"{eid}: domain_wide entries must be tier 3")
        if e.get("stage") == "enforce" and e.get("category") != "package" and tier and tier >= 2 \
                and not e.get("requires_stage"):
            errs.append(f"{eid}: hardening enforce entry must name its audit stage (requires_stage)")
        rs = e.get("requires_stage")
        if rs:
            target = ids.get(rs)
            if target is None:
                errs.append(f"{eid}: requires_stage '{rs}' does not exist")
            elif target.get("stage") != "audit":
                errs.append(f"{eid}: requires_stage '{rs}' is not an audit-stage entry")
        if isinstance(e.get("stdin"), str) and _ANY_DOUBLE_BRACE_RE.search(e["stdin"]):
            errs.append(f"{eid}: stdin must be a fixed literal (no placeholders)")
        used: set = set()
        for fname, argv in _argv_fields(e):
            for el in argv:
                s = str(el)
                for m in _ANY_DOUBLE_BRACE_RE.findall(s):
                    if not _PLACEHOLDER_RE.fullmatch("{{" + m + "}}"):
                        errs.append(f"{eid}.{fname}: malformed placeholder '{{{{{m}}}}}'")
                low = s.lower()
                for tok in _FORBIDDEN_TOKENS:
                    if tok in low + " ":
                        errs.append(f"{eid}.{fname}: forbidden token '{tok.strip()}'")
            ph = _placeholders(argv)
            used.update(ph)
            for p in ph:
                if p not in params:
                    errs.append(f"{eid}.{fname}: placeholder '{p}' is not a declared parameter")
            prog = _program_name(argv[0]) if argv else ""
            if argv and _is_interpreter(argv[0]) and ph:
                errs.append(f"{eid}.{fname}: placeholders are not allowed in an interpreter argv ({prog})")
            if argv and _placeholders([argv[0]]):
                errs.append(f"{eid}.{fname}: the program (argv[0]) may not be a placeholder")
        for pname, spec in params.items():
            pat = str((spec or {}).get("pattern", ""))
            if not (pat.startswith("^") and pat.endswith("$")):
                errs.append(f"{eid}: param '{pname}' pattern must be anchored")
            try:
                rx = re.compile(pat)
            except re.error as exc:
                errs.append(f"{eid}: param '{pname}' pattern invalid: {exc}")
                continue
            ex = (spec or {}).get("example")
            if ex is not None and not rx.fullmatch(str(ex)):
                errs.append(f"{eid}: param '{pname}' example does not match its pattern")
            if pname not in used:
                errs.append(f"{eid}: param '{pname}' is declared but never used")
    return errs


def validate_catalogue(data: Any, schema_path: Optional[Union[str, Path]] = None) -> List[str]:
    """Return a list of human-readable problems ([] = valid)."""
    errs = _schema_errors(data, Path(schema_path) if schema_path else DEFAULT_SCHEMA_PATH)
    errs.extend(_semantic_errors(data if isinstance(data, dict) else {}))
    return errs


# ---------------------------------------------------------------------------
# Loading + signature verification
# ---------------------------------------------------------------------------
@dataclass
class LoadedCatalogue:
    path: str
    data: Dict[str, Any]
    entries: Dict[str, Dict[str, Any]]
    sha256: str
    signature_valid: bool
    signature_reason: str
    signer_fingerprint: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    @property
    def version(self) -> str:
        return str(self.data.get("catalogue_version", "unknown"))

    @property
    def tier2_allowed(self) -> bool:
        """Tier-2/3 execution needs a valid signature AND a clean validation."""
        return bool(self.signature_valid and not self.errors and self.entries)

    def get(self, entry_id: str) -> Optional[Dict[str, Any]]:
        return self.entries.get(entry_id)

    def lookup(self, finding: Dict[str, Any], os_token: Optional[str] = None) -> List[Dict[str, Any]]:
        """Entries that apply to a finding (deterministic; never LLM-driven).

        Matches ``applies_to.check_ids`` as substrings of the finding check_id and
        ``applies_to.keywords`` in the title. Audit stages sort before enforce.
        """
        from .assets import os_matches  # local import keeps module graph flat

        check = str(finding.get("check_id", "")).lower()
        title = str(finding.get("title", "")).lower()
        out = []
        for e in self.entries.values():
            at = e.get("applies_to") or {}
            hit = any(c and c.lower() in check for c in at.get("check_ids", []))
            hit = hit or any(k and k.lower() in title for k in at.get("keywords", []))
            if not hit:
                continue
            if os_token and os_token != "unknown" and not os_matches(e.get("os", []), os_token):
                continue
            out.append(e)
        out.sort(key=lambda e: (0 if e.get("stage") == "audit" else 1, e.get("tier", 9), e.get("id")))
        return out


def _trusted_keys(public_keys: Optional[Sequence[Any]], engagement_dir: Optional[Union[str, Path]]) -> List[Any]:
    keys: List[Any] = []
    candidates: List[Any] = list(public_keys or [])
    if not candidates:
        env = os.environ.get(PUBKEY_ENV, "").strip()
        if env:
            candidates.append(Path(env))
        if engagement_dir:
            candidates.append(Path(engagement_dir) / "operator.pub")
        candidates.append(DEFAULT_MAINTAINER_PUBKEY)
    for c in candidates:
        try:
            if isinstance(c, (str, Path)):
                if not Path(c).exists():
                    continue
                keys.append(load_public_key(c))
            else:
                keys.append(c)  # already an Ed25519PublicKey
        except Exception:
            continue
    return keys


def load_catalogue(
    path: Optional[Union[str, Path]] = None,
    *,
    public_keys: Optional[Sequence[Any]] = None,
    engagement_dir: Optional[Union[str, Path]] = None,
    sig_path: Optional[Union[str, Path]] = None,
    schema_path: Optional[Union[str, Path]] = None,
) -> LoadedCatalogue:
    """Load, validate and signature-check the catalogue. Never raises.

    The file is read ONCE; the same bytes are parsed, hashed and verified, so a
    swap between verification and use is impossible (no TOCTOU).
    Trusted keys: ``public_keys`` if given, else ``$AXOLTEK_CATALOGUE_PUBKEY``,
    ``<engagement>/operator.pub`` and ``data/keys/remediation-catalogue.pub``.
    """
    p = Path(path) if path else DEFAULT_CATALOGUE_PATH
    try:
        raw = p.read_bytes()
    except OSError as exc:
        return LoadedCatalogue(str(p), {}, {}, "", False, f"catalogue unreadable: {exc}", errors=[str(exc)])
    sha = _sha256_bytes(raw)
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except ValueError as exc:
        return LoadedCatalogue(str(p), {}, {}, sha, False, "catalogue is not valid JSON", errors=[str(exc)])
    errors = validate_catalogue(data, schema_path)
    entries: Dict[str, Dict[str, Any]] = {}
    for e in (data.get("entries") or []) if isinstance(data, dict) else []:
        if isinstance(e, dict) and isinstance(e.get("id"), str):
            entries.setdefault(e["id"], e)

    sp = Path(sig_path) if sig_path else p.with_name(p.name + ".sig")
    valid, reason, fp = False, "", None
    if not sp.exists():
        reason = "catalogue is unsigned (no .sig file): Tier-2 execution refused, Tier-1 guidance only"
    else:
        try:
            env = json.loads(sp.read_text(encoding="utf-8"))
            sig = env.get("signature")
            if not sig:
                raise ValueError("signature envelope has no 'signature'")
            keys = _trusted_keys(public_keys, engagement_dir)
            if not keys:
                reason = "no trusted public key available to verify the catalogue signature"
            else:
                reason = "signature verification failed (catalogue modified or signed by an untrusted key)"
                for k in keys:
                    kfp = key_fingerprint(k)
                    if env.get("key_fingerprint") and env["key_fingerprint"] != kfp:
                        continue
                    if verify_canonical(data, sig, k):
                        valid, fp, reason = True, kfp, f"signature valid (key {kfp})"
                        break
        except Exception as exc:  # malformed envelope etc.
            reason = f"signature envelope unreadable: {exc}"
    return LoadedCatalogue(str(p), data if isinstance(data, dict) else {}, entries, sha, valid, reason, fp, errors)


def sign_catalogue(
    path: Optional[Union[str, Path]] = None,
    private_key: Any = None,
    *,
    sig_path: Optional[Union[str, Path]] = None,
    signer: str = "maintainer",
    schema_path: Optional[Union[str, Path]] = None,
) -> Path:
    """Validate, then sign the catalogue with trust.keys.sign_control_file.

    Refuses to sign an invalid catalogue so a broken or unsafe entry can never
    receive a valid signature.
    """
    p = Path(path) if path else DEFAULT_CATALOGUE_PATH
    data = json.loads(p.read_text(encoding="utf-8-sig"))
    errs = validate_catalogue(data, schema_path)
    if errs:
        raise CatalogueError("refusing to sign an invalid catalogue: " + "; ".join(errs[:5]))
    if private_key is None:
        raise CatalogueError("a private key is required to sign")
    return sign_control_file(p, private_key, sig_path=sig_path, signer=signer)


# ---------------------------------------------------------------------------
# Parameter validation + rendering
# ---------------------------------------------------------------------------
def _validate_value(entry_id: str, name: str, spec: Dict[str, Any], value: Any) -> str:
    if not isinstance(value, str):
        raise ParamValidationError(f"{entry_id}: parameter '{name}' must be a string")
    if value != value.strip() or not value:
        raise ParamValidationError(f"{entry_id}: parameter '{name}' is empty or has surrounding whitespace")
    if value.startswith("-") or value.startswith("/"):
        raise ParamValidationError(f"{entry_id}: parameter '{name}' may not start with '-' or '/' (option injection)")
    if _GLOBAL_VALUE_DENY.search(value):
        raise ParamValidationError(f"{entry_id}: parameter '{name}' contains a forbidden character")
    if "{{" in value or "}}" in value:
        raise ParamValidationError(f"{entry_id}: parameter '{name}' may not contain placeholder syntax")
    if not re.fullmatch(str(spec.get("pattern", "^$")), value):
        raise ParamValidationError(f"{entry_id}: parameter '{name}' does not match its allowed pattern")
    if spec.get("validator") == "ipv4_cidr_not_default":
        try:
            net = ipaddress.IPv4Network(value, strict=False)
        except ValueError as exc:
            raise ParamValidationError(f"{entry_id}: parameter '{name}' is not an IPv4 CIDR: {exc}")
        if net.prefixlen < 8:
            raise ParamValidationError(f"{entry_id}: parameter '{name}' is too broad (/{net.prefixlen}); refusing self-DoS")
    return value


def validate_params(entry: Dict[str, Any], params: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """Validate parameters for an entry. Returns the clean dict or raises."""
    eid = str(entry.get("id"))
    specs = entry.get("params") or {}
    params = dict(params or {})
    extra = sorted(set(params) - set(specs))
    if extra:
        raise ParamValidationError(f"{eid}: undeclared parameter(s): {', '.join(extra)}")
    clean: Dict[str, str] = {}
    for name, spec in specs.items():
        if name not in params:
            continue
        clean[name] = _validate_value(eid, name, spec, params[name])
    return clean


def _render(entry_id: str, argv: Optional[List[str]], clean: Dict[str, str], *, required: bool) -> Optional[List[str]]:
    if argv is None:
        return None
    out: List[str] = []
    for el in argv:
        missing = [p for p in _PLACEHOLDER_RE.findall(el) if p not in clean]
        if missing:
            if required:
                raise ParamValidationError(f"{entry_id}: missing parameter(s): {', '.join(sorted(set(missing)))}")
            return None
        out.append(_PLACEHOLDER_RE.sub(lambda m: clean[m.group(1)], el))
    return out


@dataclass
class RenderedCommand:
    entry_id: str
    title: str
    tier: int
    stage: str
    os: List[str]
    precheck: List[str]
    command: List[str]
    postcheck: List[str]
    dry_run: Optional[List[str]]
    rollback_method: str
    rollback: Optional[List[str]]
    rollback_notes: str
    stdin: Optional[str]
    params: Dict[str, str]
    requires_maintenance_window: bool
    requires_stage: Optional[str]
    domain_wide: bool
    argv_sha256: str
    rollback_sha256: Optional[str]
    catalogue_sha256: str
    catalogue_version: str

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


def render_entry(catalogue: LoadedCatalogue, entry_id: str, params: Optional[Dict[str, Any]] = None) -> RenderedCommand:
    """Render an entry's argv lists with validated parameters.

    The main command, pre-check, post-check and dry-run must be fully rendered;
    the rollback argv is rendered when its parameters (e.g. previous_version)
    are supplied, otherwise it stays ``None`` and Tier-2 preparation refuses.
    """
    entry = catalogue.get(entry_id)
    if entry is None:
        raise CatalogueError(f"unknown catalogue entry '{entry_id}'")
    clean = validate_params(entry, params)
    rb = entry.get("rollback") or {}
    rb_argv = _render(entry_id, rb.get("argv") or None, clean, required=False) if rb.get("method") == "argv" else None
    command = _render(entry_id, entry["command"], clean, required=True) or []
    return RenderedCommand(
        entry_id=entry_id,
        title=str(entry.get("title", "")),
        tier=int(entry.get("tier", 2)),
        stage=str(entry.get("stage", "enforce")),
        os=list(entry.get("os", [])),
        precheck=_render(entry_id, entry.get("precheck") or [], clean, required=True) or [],
        command=command,
        postcheck=_render(entry_id, entry.get("postcheck") or [], clean, required=True) or [],
        dry_run=_render(entry_id, entry.get("dry_run"), clean, required=True),
        rollback_method=str(rb.get("method", "")),
        rollback=rb_argv,
        rollback_notes=str(rb.get("notes", "")),
        stdin=entry.get("stdin"),
        params=clean,
        requires_maintenance_window=bool(entry.get("requires_maintenance_window")),
        requires_stage=entry.get("requires_stage"),
        domain_wide=bool(entry.get("domain_wide")),
        argv_sha256=argv_sha256(command),
        rollback_sha256=argv_sha256(rb_argv) if rb_argv else None,
        catalogue_sha256=catalogue.sha256,
        catalogue_version=catalogue.version,
    )


# ---------------------------------------------------------------------------
# Approval binding
# ---------------------------------------------------------------------------
def _parse_dt(s: Any) -> Optional[datetime]:
    """Zone-qualified ISO 8601 only (same rule as governance.parse_instant): a naive
    timestamp is ambiguous and is rejected (None) rather than assumed to be UTC."""
    if isinstance(s, datetime):
        return s if s.tzinfo is not None else None
    return parse_instant(s)


def required_tier(rendered: RenderedCommand, asset: Optional[Dict[str, Any]] = None) -> int:
    """Effective tier: entry tier, raised to 3 for domain-wide changes and for
    never-auto-touch assets (DC / backup / hypervisor / OT)."""
    tier = rendered.tier
    if rendered.domain_wide:
        tier = 3
    if asset and never_auto_touch_reasons(asset):
        tier = 3
    return max(tier, 1)


def effective_tier(rendered: RenderedCommand, asset: Optional[Dict[str, Any]] = None,
                   approval: Optional[Dict[str, Any]] = None) -> int:
    """required_tier, never lowered below what the approval record itself says.

    If the caller forgets to pass ``asset``, a request that was raised to Tier 3
    for a never-auto-touch asset still needs the Tier-3 checks."""
    tier = required_tier(rendered, asset)
    if isinstance(approval, dict):
        rec = approval.get("tier")
        if isinstance(rec, int) and not isinstance(rec, bool):
            tier = max(tier, rec)
        if approval.get("neverAutoTouch"):
            tier = max(tier, 3)
    return tier


def build_approval_request(
    rendered: RenderedCommand,
    *,
    target: str,
    requested_by: str,
    asset: Optional[Dict[str, Any]] = None,
    change_ticket: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Return an approvals.json ``tasks[]`` record (status PENDING) bound to the
    SHA-256 of the exact argv. A human fills approvedBy / approvedAt."""
    now = now or datetime.now(timezone.utc)
    tier = required_tier(rendered, asset)
    rec = {
        "taskId": f"REM-{rendered.entry_id}-{rendered.argv_sha256[:12]}",
        "tier": tier,
        "title": rendered.title,
        "tool": APPROVAL_TOOL,
        "target": target,
        "args": list(rendered.command),
        "argvSha256": rendered.argv_sha256,
        "rollbackArgs": list(rendered.rollback) if rendered.rollback else None,
        "rollbackSha256": rendered.rollback_sha256,
        "catalogueEntry": rendered.entry_id,
        "catalogueVersion": rendered.catalogue_version,
        "catalogueSha256": rendered.catalogue_sha256,
        "stage": rendered.stage,
        "requiresMaintenanceWindow": rendered.requires_maintenance_window,
        "status": "PENDING",
        "requestedBy": requested_by,
        "requestedAt": now.isoformat(),
        "approvedBy": None,
        "approvedAt": None,
        "description": f"Catalogue remediation {rendered.entry_id} ({rendered.stage}) on {target}. REVIEW-BEFORE-RUN.",
    }
    if tier >= 3:
        rec.update({"changeTicket": change_ticket, "cisoApprovedBy": None})
    if asset is not None:
        rec["assetKey"] = asset_key(asset)
        nat = never_auto_touch_reasons(asset)
        if nat:
            rec["neverAutoTouch"] = nat
    return rec


def verify_approval(
    approval: Dict[str, Any],
    rendered: RenderedCommand,
    *,
    asset: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    ttl: timedelta = APPROVAL_TTL,
) -> Tuple[bool, str]:
    """Check that a human approval matches EXACTLY this rendered command."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(approval, dict):
        return False, "approval missing"
    if str(approval.get("status", "")).upper() != "APPROVED":
        return False, "approval status is not APPROVED"
    approver = str(approval.get("approvedBy") or "").strip()
    if not approver or not person_key(approver):
        # An empty person key ("-", "...") is not a name (same rule as governance.check_two_person).
        return False, "approval has no named approver"
    if approval.get("catalogueEntry") != rendered.entry_id:
        return False, "approval is for a different catalogue entry"
    if approval.get("argsSha256") and not approval.get("argvSha256"):
        return False, ("approval carries the guard's argsSha256 (NUL-separated argv hash) but no argvSha256; "
                       "catalogue approvals bind to argvSha256 = SHA-256 of the canonical JSON argv. Create the "
                       "request with axoltek.remediation.catalogue.build_approval_request (argv_sha256), "
                       "not with tools/runner/Get-ArgsSha256.ps1 / axoltek.guard.args_hash")
    if approval.get("argvSha256") != argv_sha256(rendered.command):
        return False, "argv SHA-256 mismatch: the command differs from what was approved"
    if list(approval.get("args") or []) != list(rendered.command):
        return False, "approved args differ from the rendered command"
    if approval.get("catalogueSha256") != rendered.catalogue_sha256:
        return False, "catalogue changed since approval (SHA-256 mismatch)"
    # The rollback argv (e.g. previous_version) is bound to the approval too:
    # rollback-only parameters must not be swappable after a human approved.
    if (approval.get("rollbackSha256") or None) != rendered.rollback_sha256:
        return False, "rollback SHA-256 mismatch: the rollback differs from what was approved"
    if rendered.rollback is not None and list(approval.get("rollbackArgs") or []) != list(rendered.rollback):
        return False, "approved rollback args differ from the rendered rollback"
    if now.tzinfo is None:
        return False, "evaluation time must be zone-qualified"
    at = _parse_dt(approval.get("approvedAt"))
    if at is None:
        return False, "approvedAt missing, invalid or not zone-qualified (naive timestamps are rejected)"
    if at > now + timedelta(minutes=5):
        return False, "approvedAt is in the future"
    tier = effective_tier(rendered, asset, approval)
    if tier >= 3:
        ttl = min(ttl, TIER3_APPROVAL_TTL)
    if now - at > ttl:
        return False, f"approval expired (older than {int(ttl.total_seconds() // 3600)} h at tier {tier})"
    raw_exp = approval.get("expiresAt")
    if raw_exp not in (None, ""):
        exp = _parse_dt(raw_exp)
        if exp is None:
            return False, "expiresAt is invalid or not zone-qualified (naive timestamps are rejected)"
        if now > exp:
            return False, f"approval expired at expiresAt {raw_exp}"
    if tier >= 3:
        if approver.lower().startswith("policy:"):
            return False, "tier-3 actions cannot be approved by policy"
        if not str(approval.get("changeTicket") or "").strip():
            return False, "tier-3 action requires a change ticket"
        ciso = str(approval.get("cisoApprovedBy") or "").strip()
        if not ciso or not person_key(ciso):
            return False, "tier-3 action requires CISO sign-off (cisoApprovedBy)"
        if person_key(ciso) == person_key(approver):
            return False, "tier-3 approver and CISO must be different people"
    return True, "approval verified"


def prepare_tier2_execution(
    catalogue: LoadedCatalogue,
    entry_id: str,
    params: Optional[Dict[str, Any]],
    approval: Dict[str, Any],
    *,
    asset: Optional[Dict[str, Any]] = None,
    completed_stages: Optional[Iterable[str]] = None,
    in_maintenance_window: Optional[bool] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Return a verified execution ticket for the HITL runner, or raise.

    Never executes anything. Refuses when the catalogue is unsigned/tampered,
    the audit stage was not completed, the maintenance window is closed, the
    rollback cannot be rendered, or the approval does not match the exact argv
    and rollback argv. Read-only Tier-1 audit entries may also be prepared here
    (an enforce step needs its audit stage to have run).
    """
    if not catalogue.tier2_allowed:
        raise CatalogueError("Tier-2 execution refused: " + (catalogue.signature_reason if not catalogue.signature_valid
                                                            else "catalogue failed validation"))
    rendered = render_entry(catalogue, entry_id, params)
    if rendered.requires_stage and rendered.requires_stage not in set(completed_stages or []):
        raise CatalogueError(f"enforce refused: audit stage '{rendered.requires_stage}' has not been completed")
    if rendered.requires_maintenance_window and in_maintenance_window is not True:
        raise CatalogueError("refused: entry requires a maintenance window and none is open")
    if rendered.rollback_method == "argv" and not rendered.rollback:
        raise CatalogueError("refused: rollback argv could not be rendered (supply rollback parameters, e.g. previous_version)")
    ok, why = verify_approval(approval, rendered, asset=asset, now=now)
    if not ok:
        raise CatalogueError(f"approval refused: {why}")
    return {
        "entry_id": rendered.entry_id,
        "tier": effective_tier(rendered, asset, approval),
        "argv": rendered.command,
        "stdin": rendered.stdin,
        "shell": False,
        "precheck": rendered.precheck,
        "postcheck": rendered.postcheck,
        "rollback": rendered.rollback,
        "rollback_method": rendered.rollback_method,
        "argv_sha256": rendered.argv_sha256,
        "catalogue_sha256": rendered.catalogue_sha256,
        "approval_task_id": approval.get("taskId"),
        "approved_by": approval.get("approvedBy"),
    }


# ---------------------------------------------------------------------------
# CLI: validate / sign / verify / list / tickets
# ---------------------------------------------------------------------------
def _main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m axoltek.remediation",
                                 description="Validate, sign or verify the remediation command catalogue.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE_PATH))
    s = sub.add_parser("sign")
    s.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE_PATH))
    s.add_argument("--key", required=True, help="Ed25519 private key PEM (operator or maintainer)")
    s.add_argument("--passphrase-env", default="", help="env var holding the key passphrase")
    s.add_argument("--signer", default="maintainer")
    r = sub.add_parser("verify")
    r.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE_PATH))
    r.add_argument("--pub", action="append", default=[])
    r.add_argument("--engagement", default=None)
    ls = sub.add_parser("list")
    ls.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE_PATH))
    t = sub.add_parser("tickets", help="write review-only change tickets (CSV + JSON) to files; "
                                       "never calls Jira, ServiceNow or TheHive")
    t.add_argument("--items", required=True, help="JSON list of remediation items")
    t.add_argument("--system", choices=("jira", "servicenow", "thehive"), default="jira")
    t.add_argument("--out-dir", required=True, help="folder for tickets-<system>.csv/.json (e.g. <engagement>/report)")
    t.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE_PATH))
    t.add_argument("--approvers", default=None,
                   help="optional JSON object: requester, technical_approver, change_approver, "
                        "ciso_approver, change_ticket_ref (left blank when omitted)")
    a = ap.parse_args(argv)

    if a.cmd == "tickets":
        return _tickets_cmd(a)

    if a.cmd == "validate":
        data = json.loads(Path(a.catalogue).read_text(encoding="utf-8-sig"))
        errs = validate_catalogue(data)
        for e in errs:
            print(e)
        print("OK" if not errs else f"{len(errs)} problem(s)")
        return 0 if not errs else 1
    if a.cmd == "sign":
        pw = os.environ.get(a.passphrase_env) if a.passphrase_env else None
        key = load_private_key(a.key, passphrase=pw)
        out = sign_catalogue(a.catalogue, key, signer=a.signer)
        print(f"signed -> {out}")
        return 0
    if a.cmd == "verify":
        cat = load_catalogue(a.catalogue, public_keys=a.pub or None, engagement_dir=a.engagement)
        print(cat.signature_reason)
        for e in cat.errors:
            print(e)
        return 0 if cat.tier2_allowed else 1
    cat = load_catalogue(a.catalogue)
    for e in cat.entries.values():
        print(f"{e['id']:<40} tier={e['tier']} stage={e['stage']:<7} os={','.join(e['os'])}")
    return 0


def _tickets_cmd(a: argparse.Namespace) -> int:
    """Review-only ticket export: reads local JSON, writes two local files, nothing else."""
    from .tickets import export_tickets  # lazy: tickets imports this module

    try:
        items = json.loads(Path(a.items).read_text(encoding="utf-8-sig"))
        approvers = json.loads(Path(a.approvers).read_text(encoding="utf-8-sig")) if a.approvers else {}
    except (OSError, ValueError) as exc:
        print(f"tickets: cannot read input: {exc}")
        return 2
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        print("tickets: --items must be a JSON list of objects")
        return 2
    if not isinstance(approvers, dict):
        print("tickets: --approvers must be a JSON object")
        return 2
    approvers = {str(k): str(v) for k, v in approvers.items() if isinstance(v, (str, int))}
    try:
        cat = load_catalogue(a.catalogue)
        if not cat.data:   # load_catalogue never raises: an unreadable or non-JSON file comes back empty
            raise CatalogueError(f"{cat.signature_reason} ({a.catalogue})")
        out = export_tickets(items, cat, system=a.system, approvers=approvers)
    except (CatalogueError, OSError, ValueError, TypeError) as exc:
        print(f"tickets: cannot build the tickets: {exc}")
        return 2
    out_dir = Path(a.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / f"tickets-{a.system}.csv"
    json_path = out_dir / f"tickets-{a.system}.json"
    csv_path.write_text(out["csv"], encoding="utf-8", newline="")
    json_path.write_text(json.dumps(out["json"], indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{len(items)} ticket(s) for {a.system} written for review (nothing was sent anywhere):")
    print(f"  {csv_path}")
    print(f"  {json_path}")
    print("Every ticket says REVIEW-BEFORE-RUN. Import the file with your own tools after review.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(_main())

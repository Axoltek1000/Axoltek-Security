# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Audit evidence pack: one local zip per engagement for an auditor (lane COMPLIANCE).

``build_audit_evidence_pack(eng)`` writes ``<eng>/report/audit-evidence-pack-<UTC>.zip`` with:

* ``00-MANIFEST.json``  - every other file with its SHA-256 and size, a pack digest over that list, the summary of
  every verification below and the alignment note;
* ``00-README.md``      - plain language: what is inside, what an auditor will and will not accept, how to check it;
* ``01-scope/``         - the scope (secrets removed, identities masked unless the scope asks for full disclosure),
  the credentialed-access authorisation summary, the signature check of ``scope.json`` / ``approvals.json`` and,
  when the scope allows full disclosure, the signed originals with their ``.sig`` envelopes and ``operator.pub``;
* ``02-audit-chain/``   - the result of re-verifying every hash chain at export time (evidence manifest links and
  file hashes, alert audit log, each war-room thread, live-run log) and, with full disclosure, the raw chains;
* ``03-findings/``      - findings from the report model (CSV and JSON);
* ``04-war-room/``      - incidents, per-incident timeline, decisions (approvals, declines, seals, runs, closes),
  a privacy-breach decision worksheet (NZ Privacy Act Part 6, GDPR Art. 33/34) and the breach reminders;
* ``05-self-check/``    - the last stored result of Axoltek's own safety self-check;
* ``06-framework-mapping/`` - the machine-readable framework mappings, Axoltek's own controls and the gap list
  (``axoltek.governance.compliance_map``).

Local only: nothing here opens a network connection (the self-check is read from its stored result, never run).
No secrets: an allow-list decides which files are read; keys that look like secrets are replaced by
``[redacted]`` before serialising; every text file is scanned for private keys and well-known token shapes before it
is written, and any hit is redacted and counted in the manifest. The pack is deterministic for the same inputs and
clock (fixed zip timestamps, sorted entries).

``verify_audit_evidence_pack(path)`` re-checks a pack: every listed file present with the listed hash, nothing extra,
the digest matches. The manifest's own SHA-256 is returned by the build so the operator can record it elsewhere.

Honest wording: the integrity property is "tamper-evident" (later changes can be detected), never more. The pack is
evidence an auditor may use; it is not an audit opinion, an attestation or a certification.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

PathLike = Union[str, Path]

PACK_SCHEMA = "axoltek.audit-evidence-pack/1"
MANIFEST_NAME = "00-MANIFEST.json"
README_NAME = "00-README.md"
PACK_PREFIX = "audit-evidence-pack-"
PACK_NAME_RE = re.compile(r"^audit-evidence-pack-\d{8}T\d{6}Z\.zip$")
ZIP_DATE_TIME = (1980, 1, 1, 0, 0, 0)
MAX_INCIDENTS = 200
MAX_THREAD_BYTES = 20 * 1024 * 1024
MAX_CHAIN_COPY_BYTES = 50 * 1024 * 1024
VERIFY_MAX_MEMBERS = 5000
VERIFY_MAX_MEMBER_BYTES = 200 * 1024 * 1024
INTEGRITY_LABEL = "tamper-evident"

# ---- plain-language guide (also rendered into docs/compliance/audit-evidence-pack.md) ------------------------
GUIDE_INTRO = (
    "One zip per engagement, built on this computer with no network access, for an auditor or assessor. It "
    "collects what Axoltek recorded: the signed scope and approvals, the result of re-checking every hash-chained "
    "log at export time, the findings, the war-room decisions and timelines, Axoltek's own self-check and the "
    "framework mappings. A manifest lists the SHA-256 fingerprint of every file, so later changes can be detected "
    "(tamper-evident). It is evidence an auditor may use; it is not an audit opinion, an attestation or a "
    "certification, and Axoltek does not decide whether you meet any framework.")
PACK_LAYOUT: List[Tuple[str, str]] = [
    (MANIFEST_NAME, "List of every file with its SHA-256 and size, the pack digest and the verification summary."),
    (README_NAME, "This guide, plus the export time and the verification summary."),
    ("01-scope/scope.json", "The engagement scope. Secrets removed; identities masked unless the scope asks for full disclosure."),
    ("01-scope/authorization-summary.json", "Who authorised the credentialed checks, on what basis, and for how long (masked)."),
    ("01-scope/signature-verification.json", "Whether scope.json and approvals.json carry valid operator signatures."),
    ("01-scope/signed-originals/", "With full disclosure only: scope.json, approvals.json, their .sig envelopes and operator.pub, so the signatures can be checked again."),
    ("02-audit-chain/verification.json", "Re-check of every hash chain at export time: evidence manifest (links and file hashes), alert audit log, each war-room thread, live-run log."),
    ("02-audit-chain/raw/", "With full disclosure only: the raw chain files, so an auditor can recompute them."),
    ("03-findings/findings.csv, findings.json", "Findings from the report model."),
    ("04-war-room/incidents.json", "Every incident with its state and chain status."),
    ("04-war-room/<incident>/timeline.csv, timeline.json", "Every thread event in order, with its time, kind and who acted."),
    ("04-war-room/<incident>/decisions.csv", "Approvals, declines, seals, containment runs and the close, by named person and surface."),
    ("04-war-room/<incident>/breach-decision-worksheet.md", "Facts and questions for a privacy-breach notification decision (NZ Privacy Act Part 6, GDPR Art. 33/34). The decision is yours."),
    ("04-war-room/live-runs.json, breach-reminders.json", "Containment runs with their steps, and the planning reminders from response packages."),
    ("05-self-check/selfcheck.json", "The last result of Axoltek's own safety self-check (not re-run at export)."),
    ("06-framework-mapping/", "Machine-readable framework mappings, Axoltek's own controls and the gap list."),
]
AUDITOR_ACCEPTS = [
    "Records of what was tested, when and under which signed scope and approvals, with matching fingerprints.",
    "Findings and dated remediation evidence as input to their own testing of your controls.",
    "Incident records showing who approved each containment step, on which device type, and when.",
    "The framework mapping as a map of where Axoltek evidence may be relevant, which they will check against the official text.",
]
AUDITOR_DOES_NOT_ACCEPT = [
    "This pack as proof that you meet ISO/IEC 27001, SOC 2, HIPAA, NZISM, the Privacy Act, the PSR, GDPR, the Essential Eight, NIST CSF or the CIS Controls: an auditor tests your controls themselves.",
    "Policies, risk assessments, training records, supplier contracts, business continuity tests or management reviews: Axoltek does not produce them (see the gap list).",
    "Evidence they cannot re-perform or re-check: keep the original engagement folder so they can recompute the hash chains and signatures.",
    "Timestamps as independent proof of time: they come from this computer's clock, not a trusted timestamping service.",
    "A decision about whether a privacy breach is notifiable: the worksheet helps, but the decision and the notification are yours.",
]
HOW_TO_VERIFY = [
    "Compute the SHA-256 of 00-MANIFEST.json and compare it with the fingerprint recorded when the pack was built (it is shown in the GUI and written to the activity log).",
    "For every file listed in the manifest, compute its SHA-256 and compare; there must be no other files in the zip.",
    "With full disclosure, check the .sig envelopes in 01-scope/signed-originals/ with operator.pub, and recompute the chains in 02-audit-chain/raw/.",
    "Read 02-audit-chain/verification.json: any state other than intact or absent needs an explanation from the organisation.",
]

# ---- secret handling -----------------------------------------------------------------------------------------
_SECRET_KEY = re.compile(
    r"(pass(word|wd|phrase)?|secret|private[_-]?key|api[_-]?key|token|cookie|seed|totp|credential_value|"
    r"authorization|bearer|session[_-]?key|hmac[_-]?key|key_hex|wrapped_key|data_key|pin_code|device_code)", re.I)
_SAFE_KEY = re.compile(r"(_sha256|_hash|_id|_fingerprint|_kind|_count|_at|_state|_key_id)$", re.I)
_SECRET_VALUE_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"otpauth://[^\s\"']+"),
]
REDACTED = "[redacted]"


def scrub(obj: Any, _depth: int = 0) -> Any:
    """Copy of ``obj`` with every secret-looking key's value replaced by ``[redacted]``."""
    if _depth > 12:
        return "[depth]"
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ks = str(k)
            # scope.json's "authorization" object is the signed test-authorisation record (who, basis, window),
            # not an HTTP credential: walk into it so the secret-looking fields inside are still redacted.
            if ks.lower() == "authorization" and isinstance(v, dict):
                out[ks] = scrub(v, _depth + 1)
            elif _SECRET_KEY.search(ks) and not _SAFE_KEY.search(ks) and v not in (None, "", [], {}):
                out[ks] = REDACTED
            else:
                out[ks] = scrub(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [scrub(v, _depth + 1) for v in obj]
    return obj


def redact_text(text: str) -> Tuple[str, int]:
    """Replace private keys and well-known token shapes; returns (text, number of redactions)."""
    n = 0
    for rx in _SECRET_VALUE_PATTERNS:
        text, k = rx.subn(REDACTED, text)
        n += k
    return text, n


# ---- small helpers -------------------------------------------------------------------------------------------
def _now(now: Optional[datetime]) -> datetime:
    n = now or datetime.now(timezone.utc)
    if n.tzinfo is None:
        n = n.replace(tzinfo=timezone.utc)
    return n.astimezone(timezone.utc).replace(microsecond=0)


def _iso(n: datetime) -> str:
    return n.strftime("%Y-%m-%dT%H:%M:%SZ")


def pack_file_name(now: Optional[datetime] = None) -> str:
    return PACK_PREFIX + _now(now).strftime("%Y%m%dT%H%M%SZ") + ".zip"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _read_json(p: Path) -> Any:
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _safe_name(name: str) -> str:
    pp = PurePosixPath(name)
    if (not name or "\\" in name or ":" in name or "\x00" in name or pp.is_absolute()
            or any(part in ("", ".", "..") for part in name.split("/"))):
        raise ValueError("unsafe pack entry name")
    return name


def _identity(text: str) -> str:
    return text


def _mask_obj(obj: Any, mask: Callable[[str], str]) -> Any:
    if isinstance(obj, str):
        return mask(obj)
    if isinstance(obj, dict):
        return {(mask(k) if isinstance(k, str) else k): _mask_obj(v, mask) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_mask_obj(v, mask) for v in obj]
    return obj


def _csv_cell(v: Any) -> str:
    if v is None:
        return ""
    s = ";".join(map(str, v)) if isinstance(v, (list, tuple)) else str(v)
    return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s


def _mask_for(eng: Path) -> Tuple[bool, Callable[[str], str]]:
    """(masked mode, mask) from the report engine's identity masking; full disclosure only when the scope says so."""
    try:
        from axoltek.report import auditor_pack as AP
        return AP._mask_fn(eng)
    except Exception:
        return True, _identity            # masking unavailable: still treat as masked (no raw originals)


def _tool_version() -> str:
    try:
        from axoltek.governance.compliance_map import REPO_ROOT
        return (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip() or "unknown"
    except Exception:
        return "unknown"


class _Files:
    """Ordered pack contents with secret redaction and masking applied as files are added."""

    def __init__(self, mask: Callable[[str], str]):
        self.mask = mask
        self.files: Dict[str, bytes] = {}
        self.redactions: Dict[str, int] = {}

    def _put(self, name: str, data: bytes) -> None:
        _safe_name(name)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            self.files[name] = data
            return
        text, n = redact_text(text)
        if n:
            self.redactions[name] = n
        self.files[name] = text.encode("utf-8")

    def json(self, name: str, obj: Any, *, mask: bool = True) -> None:
        o = scrub(obj)
        if mask:
            o = _mask_obj(o, self.mask)
        self._put(name, (json.dumps(o, indent=2, ensure_ascii=False, default=str) + "\n").encode("utf-8"))

    def text(self, name: str, text: str, *, mask: bool = True) -> None:
        self._put(name, (self.mask(text) if mask else text).encode("utf-8"))

    def csv(self, name: str, header: List[str], rows: Iterable[List[Any]], *, mask: bool = True) -> None:
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\r\n")
        m = self.mask if mask else _identity
        w.writerow(header)
        for r in rows:
            w.writerow([_csv_cell(m(_csv_cell(c))) for c in r])
        self._put(name, b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8"))

    def raw(self, name: str, data: bytes) -> None:
        self._put(name, data)


def _state(fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    try:
        return fn()
    except Exception as exc:                                   # a check that cannot run is reported, never hidden
        return {"state": "unavailable", "error": type(exc).__name__}


# ---- sections ------------------------------------------------------------------------------------------------
def _scope_section(eng: Path, F: _Files, masked: bool) -> Dict[str, Any]:
    scope = _read_json(eng / "scope.json")
    if isinstance(scope, dict):
        F.json("01-scope/scope.json", scope)
    out: Dict[str, Any] = {"scope_present": isinstance(scope, dict)}
    rec = (scope or {}).get("authorization") if isinstance(scope, dict) else None
    try:
        from axoltek.safety import authorization as A
        summ = A.record_summary(rec, mask=True) if isinstance(rec, dict) else {"present": False}
    except Exception as exc:
        summ = {"present": isinstance(rec, dict), "error": type(exc).__name__}
    F.json("01-scope/authorization-summary.json", summ)

    def sigs() -> Dict[str, Any]:
        from axoltek.trust import keys as K
        res: Dict[str, Any] = {"operator_key_present": (eng / "operator.pub").is_file(), "files": {}}
        pub = None
        if res["operator_key_present"]:
            try:
                pub = K.load_public_key(eng / "operator.pub")
                res["operator_key_fingerprint"] = K.key_fingerprint(pub)
            except Exception as exc:
                res["operator_key_error"] = type(exc).__name__
        for name in ("scope.json", "approvals.json"):
            f = eng / name
            item: Dict[str, Any] = {"present": f.is_file(), "signature_present": (eng / (name + ".sig")).is_file()}
            if f.is_file():
                item["sha256"] = _sha(f.read_bytes())
            if f.is_file() and pub is not None:
                ok, err = K.verify_control_file(f, pub, eng / (name + ".sig"))
                item["signature_valid"] = bool(ok)
                if not ok:
                    item["problem"] = "missing signature" if not item["signature_present"] else "signature does not match"
            elif f.is_file():
                item["signature_valid"] = None
                item["problem"] = "no operator key: the signature gate is not enabled for this engagement"
            res["files"][name] = item
        files = [v for v in res["files"].values() if v.get("present")]
        res["state"] = ("not_enabled" if pub is None else
                        "valid" if all(v.get("signature_valid") for v in files) else "problems")
        return res

    sig = _state(sigs)
    F.json("01-scope/signature-verification.json", sig, mask=False)
    out["signatures"] = sig.get("state")
    out["signed_originals_included"] = False
    if not masked:
        names = ("scope.json", "scope.json.sig", "approvals.json", "approvals.json.sig", "operator.pub")
        copied = []
        for name in names:
            f = eng / name
            if f.is_file() and not f.is_symlink():
                data = f.read_bytes()
                text = data.decode("utf-8", "replace")
                # A signed original is copied byte for byte so its signature still checks; one that would need
                # redaction (it holds a secret-looking value) is left out instead of altered.
                if redact_text(text)[1] or (name.endswith(".json") and _has_secret_key(_read_json(f))):
                    continue
                F.raw("01-scope/signed-originals/" + name, data)
                copied.append(name)
        out["signed_originals_included"] = bool(copied)
    return out


def _has_secret_key(obj: Any) -> bool:
    return json.dumps(scrub(obj), default=str) != json.dumps(obj, default=str)


#: Evidence-manifest kinds that anchor a file Axoltek keeps rewriting in normal operation (a state file, not a log).
_STATE_FILE_KINDS = ("swarm_live_mode", "swarm_session_seal")
_EXPLAINED = ("APPENDED_SINCE_RECORD", "CHAIN_HEAD_PRESENT", "STATE_FILE_UPDATED", "EVENT_MARKER")
_STATUS_MEANING = {
    "VERIFIED": "The file still has the SHA-256 recorded in the evidence manifest.",
    "CHAIN_HEAD_PRESENT": "The recorded fingerprint is a record hash in that log's own hash chain (a head anchor), "
                          "and that record is still in the log; the log's own verification is reported separately.",
    "APPENDED_SINCE_RECORD": "An append-only log: the recorded fingerprint matches the start of the current file "
                             "exactly, so records were only added after it, none changed.",
    "STATE_FILE_UPDATED": "A state file Axoltek rewrites in normal operation (live mode, session seal). Its earlier "
                          "content cannot be re-checked from the current file; the change is expected, not proven.",
    "EVENT_MARKER": "The line records that an event happened (a phone was enrolled or removed, an approver-change "
                    "hold, a war room closed). Its fingerprint marks that event and is not a hash of a file, so "
                    "there is no file content to compare; the line itself is protected by the manifest hash chain.",
    "TAMPERED": "The file differs from the recorded fingerprint and the difference is not explained. Ask the "
                "organisation why.",
    "MISSING": "The recorded file no longer exists.",
    "REJECTED": "The recorded path points outside the engagement folder and was not opened.",
}


def _manifest_kinds(eng: Path) -> Dict[str, set]:
    out: Dict[str, set] = {}
    p = eng / "evidence" / "evidence-manifest.jsonl"
    try:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and isinstance(rec.get("rel_path"), str):
                    out.setdefault(rec["rel_path"], set()).add(str(rec.get("kind") or ""))
    except OSError:
        pass
    return out


def _explain_change(eng: Path, rec: Dict[str, Any], kinds: set) -> str:
    """Classify a changed manifest entry: an append-only ``.jsonl`` whose recorded hash equals a line-boundary
    prefix of the current file grew legitimately; a known state file was rewritten; anything else stays TAMPERED."""
    rel = str(rec.get("path") or "")
    expected = str(rec.get("expected_sha256") or "")
    f = eng / rel
    try:
        f.resolve().relative_to(eng.resolve())
    except (OSError, ValueError):
        return "TAMPERED"
    if rel.endswith(".jsonl") and expected and f.is_file() and not f.is_symlink():
        try:
            data = f.read_bytes() if f.stat().st_size <= MAX_CHAIN_COPY_BYTES else b""
        except OSError:
            data = b""
        h = hashlib.sha256()
        pos = 0
        if expected == _sha(b""):
            return "APPENDED_SINCE_RECORD"
        while pos < len(data):
            nl = data.find(b"\n", pos)
            end = len(data) if nl < 0 else nl + 1
            h.update(data[pos:end])
            pos = end
            if h.copy().hexdigest() == expected:
                return "APPENDED_SINCE_RECORD"
        # A head anchor records the hash of the chain's last record, not of the file: that record must still be
        # in the log (the log's own verifier, reported below, checks the links).
        if any(k.endswith("_head") for k in kinds) and expected.encode("ascii", "ignore") in data:
            return "CHAIN_HEAD_PRESENT"
    if kinds & set(_STATE_FILE_KINDS):
        return "STATE_FILE_UPDATED"
    return "TAMPERED"


def _chain_section(eng: Path, F: _Files, masked: bool, incidents: List[str]) -> Dict[str, Any]:
    res: Dict[str, Any] = {"verified_at_export": True, "integrity_label": INTEGRITY_LABEL}

    def manifest() -> Dict[str, Any]:
        from axoltek.report import auditor_pack as AP
        present = (eng / "evidence" / "evidence-manifest.jsonl").is_file()
        if not present:
            return {"state": "absent"}
        chain = AP.verify_evidence_chain(eng)
        intact, records = AP.reverify_evidence_manifest(eng)
        kinds = _manifest_kinds(eng)
        counts: Dict[str, int] = {}
        bad = []
        for r in records:
            status = r["status"]
            if status == "TAMPERED":
                status = _explain_change(eng, r, kinds.get(r["path"], set()))
            counts[status] = counts.get(status, 0) + 1
            if status != "VERIFIED" and len(bad) < 200:
                bad.append({"path": r["path"], "status": status, "reason": r.get("reason")})
        unexplained = sum(v for k, v in counts.items() if k not in ("VERIFIED",) + _EXPLAINED)
        links_ok = bool(chain.get("intact", chain.get("ok", False)))
        return {"state": "intact" if (links_ok and not unexplained) else "problems", "links_intact": links_ok,
                "files_unchanged": intact, "unexplained_changes": unexplained, "file_counts": counts,
                "status_meaning": _STATUS_MEANING, "discrepancies": bad,
                "chain": {k: v for k, v in chain.items() if k in ("intact", "ok", "entries", "seq_ok", "errors",
                                                                  "head_sha256", "count", "problems")}}

    def alert_audit() -> Dict[str, Any]:
        from axoltek.alerting import audit
        if not audit.audit_path(eng).is_file():
            return {"state": "absent"}
        v = audit.verify(eng)
        return {"state": "intact" if v.get("ok") else "problems", "records": v.get("records"),
                "head": v.get("head"), "problems": list(v.get("problems") or [])[:200]}

    def threads() -> Dict[str, Any]:
        from axoltek.swarm import warroom as wr
        out = {}
        for inc in incidents:
            v = wr.verify_thread(eng, inc)
            out[inc] = {"state": ("intact" if v.get("chain") == "intact" else
                                  "absent" if v.get("chain") == "none" else "problems") if v.get("ok") else "unavailable",
                        "head_seq": v.get("head_seq"), "head_sha256": v.get("head_sha256"),
                        "anchored": v.get("anchored"), "problem": v.get("problem")}
        return {"state": "intact" if all(x["state"] in ("intact", "absent") for x in out.values()) else "problems",
                "threads": out} if out else {"state": "absent", "threads": {}}

    def runs() -> Dict[str, Any]:
        from axoltek.swarm import live_executor as le
        if not le.runs_path(eng).is_file():
            return {"state": "absent"}
        recs, ok, why = le.read_runs(eng)
        return {"state": "intact" if ok else "problems", "records": len(recs), "problem": None if ok else why}

    res["evidence_manifest"] = _state(manifest)
    res["alert_audit_log"] = _state(alert_audit)
    res["warroom_threads"] = _state(threads)
    res["live_runs"] = _state(runs)
    parts = [res[k].get("state") for k in ("evidence_manifest", "alert_audit_log", "warroom_threads", "live_runs")]
    res["overall"] = "intact" if all(p in ("intact", "absent") for p in parts) else "problems"
    F.json("02-audit-chain/verification.json", res)
    res["raw_included"] = False
    if not masked:
        raw = [("evidence/evidence-manifest.jsonl", "evidence-manifest.jsonl"), ("alerts/audit.jsonl", "alerts-audit.jsonl"),
               ("swarm/live-runs.jsonl", "live-runs.jsonl")]
        try:
            from axoltek.swarm import live_executor as le
            raw[2] = (le.runs_path(eng).relative_to(eng).as_posix(), "live-runs.jsonl")
        except Exception:
            pass
        for rel, name in raw:
            f = eng / rel
            if f.is_file() and not f.is_symlink() and f.stat().st_size <= MAX_CHAIN_COPY_BYTES:
                F.raw("02-audit-chain/raw/" + name, f.read_bytes())
                res["raw_included"] = True
    return res


def _findings_section(eng: Path, F: _Files) -> Dict[str, Any]:
    header = ["finding_id", "title", "severity", "check_id", "confidence", "lifecycle_state", "affected",
              "evidence_reference"]
    try:
        from axoltek.report import auditor_pack as AP
        model = AP._load_report_model(eng)
        findings = [f for f in (model.get("findings") or []) if isinstance(f, dict)]
        state = "ok"
    except Exception as exc:
        findings, state = [], "unavailable:" + type(exc).__name__
    rows = [[f.get("id", "F-UNKNOWN"), f.get("title", ""), f.get("severity_normalized") or f.get("severity"),
             f.get("check_id", ""), f.get("confidence", ""), f.get("lifecycle_state", ""),
             f.get("affected") or f.get("asset") or f.get("asset_key") or "", f.get("evidence", "")]
            for f in findings]
    F.csv("03-findings/findings.csv", header, rows)
    F.json("03-findings/findings.json", {"state": state, "count": len(rows),
                                         "findings": [dict(zip(header, r)) for r in rows]})
    counts: Dict[str, int] = {}
    for r in rows:
        counts[str(r[2] or "unknown")] = counts.get(str(r[2] or "unknown"), 0) + 1
    return {"state": state, "count": len(rows), "by_severity": counts}


_DECISION_KINDS = ("approval_recorded", "decline_recorded", "seal", "run", "plan_refused", "escalation",
                   "incident_closed")


def _event_summary(ev: Dict[str, Any]) -> str:
    d = ev.get("data") or {}
    keep = {k: v for k, v in d.items() if isinstance(v, (str, int, float, bool)) or v is None}
    return json.dumps(scrub(keep), ensure_ascii=False, sort_keys=True)[:400]


def _worksheet(inc: str, entry: Dict[str, Any], events: List[Dict[str, Any]], reminders: List[Dict[str, Any]],
               n: datetime) -> str:
    def first(kind: str, pred: Callable[[Dict[str, Any]], bool] = lambda e: True) -> Optional[str]:
        for e in events:
            if e.get("kind") == kind and pred(e):
                return e.get("at")
        return None
    opened = first("incident_opened") or entry.get("opened_at")
    det = first("detection")
    approved = first("approval_recorded", lambda e: (e.get("data") or {}).get("role") == "second")
    run_done = first("run", lambda e: (e.get("data") or {}).get("phase") == "finished")
    closed = first("incident_closed")
    lines = [
        f"# Privacy-breach decision worksheet: {inc}", "",
        "> Not legal advice. Axoltek records facts; whether this incident is a notifiable privacy breach, and when "
        "and whom to notify, is decided by the organisation. Check the law, contracts and insurer terms that apply "
        "to you.", "",
        f"Prepared at export: {_iso(n)} (from this computer's clock).", "",
        "## Facts from the war-room thread", "",
        "| Fact | Time (UTC) |", "| --- | --- |",
        f"| Incident opened in the war room (a candidate for 'became aware') | {opened or 'not recorded'} |",
        f"| First detection recorded | {det or 'not recorded'} |",
        f"| Second person approved containment | {approved or 'not recorded'} |",
        f"| A containment run finished | {run_done or 'not recorded'} |",
        f"| Incident closed | {closed or 'still open'} |",
        f"| Detection classes | {', '.join(entry.get('detection_classes') or []) or 'not recorded'} |",
        "",
        "## NZ Privacy Act 2020, Part 6 (notifiable privacy breaches)", "",
        "Notify the Privacy Commissioner and affected people **as soon as practicable** after becoming aware of a "
        "notifiable privacy breach (one that has caused or is likely to cause serious harm). The Act lists matters "
        "to consider when assessing serious harm; answer each in your own records:", "",
        "1. What has been done to reduce the risk of harm (see the containment runs above)?",
        "2. Is the personal information sensitive?",
        "3. What kind of harm could people suffer?",
        "4. Who has obtained, or may obtain, the information?",
        "5. Was the information protected by a security measure (for example encryption)?",
        "6. Anything else relevant?", "",
        "Record when the assessment started and finished, who decided, and the reason. If you notify, the "
        "Commissioner's online form (NotifyUs) asks for the facts above.", "",
        "## GDPR Articles 33 and 34 (if it applies to you)", "",
        "Notify the supervisory authority without undue delay and, where feasible, within 72 hours of becoming "
        "aware, unless the breach is unlikely to result in a risk to people's rights and freedoms; tell affected "
        "people without undue delay when the risk is high. Document every breach (Art. 33(5)).", "",
        "## Other regimes", "",
        "Health information in the United States, sector regulators, contracts and insurers can set their own "
        "notice periods. Axoltek's 24-hour / 72-hour / 14-day reminders are planning reminders only.", "",
    ]
    if reminders:
        lines += ["## Breach reminders from response packages", "", "| Package | Reminder | Due (UTC) |",
                  "| --- | --- | --- |"]
        for r in reminders:
            for x in r.get("reminders") or []:
                lines.append(f"| {r.get('response_id', '')} | {x.get('id', '')} | {x.get('due', '')} |")
        lines.append("")
    lines += ["## Decision record (fill in)", "", "| Question | Answer |", "| --- | --- |",
              "| Is personal information involved? | |", "| Is serious harm likely? Why? | |",
              "| Decided by (name, role) and when | |", "| Commissioner notified (when, reference) | |",
              "| Affected people notified (when, how) | |", ""]
    return "\n".join(lines)


def _breach_reminders(eng: Path) -> List[Dict[str, Any]]:
    out = []
    base = eng / "swarm" / "response"
    if not base.is_dir():
        return out
    for d in sorted(base.iterdir()):
        if not (d.is_dir() and re.fullmatch(r"RSP-[0-9a-f]{8}", d.name)):
            continue
        doc = _read_json(d / "breach-timers.json")
        if isinstance(doc, dict) and doc.get("schema") == "axoltek.swarm.breach-timers/1":
            out.append({"response_id": d.name, "detected_at": doc.get("detected_at"), "note": doc.get("note"),
                        "reminders": [x for x in doc.get("reminders") or [] if isinstance(x, dict)]})
    return out


def _warroom_section(eng: Path, F: _Files, masked: bool, n: datetime) -> Tuple[Dict[str, Any], List[str]]:
    reminders = _breach_reminders(eng)
    F.json("04-war-room/breach-reminders.json", {"note": "Planning reminders only; check the deadlines that apply "
                                                         "to you (law, contracts, insurer).", "packages": reminders})
    try:
        from axoltek.swarm import live_executor as le
        F.json("04-war-room/live-runs.json", le.timeline(eng, limit=1000))
    except Exception as exc:
        F.json("04-war-room/live-runs.json", {"ok": False, "error": type(exc).__name__})
    try:
        from axoltek.swarm import warroom as wr
        lst = wr.list_incidents(eng, state="all", limit=500)
    except Exception as exc:
        F.json("04-war-room/incidents.json", {"ok": False, "error": type(exc).__name__, "incidents": []})
        return {"state": "unavailable", "incidents": 0}, []
    incs = [i for i in (lst.get("incidents") or []) if isinstance(i, dict)][:MAX_INCIDENTS]
    F.json("04-war-room/incidents.json", {"ok": bool(lst.get("ok")), "incidents": incs})
    ids = []
    decisions_total = 0
    for entry in incs:
        inc = str(entry.get("incident_id") or "")
        if not re.fullmatch(r"INC-[0-9]{8}-[0-9A-F]{8}", inc):
            continue
        ids.append(inc)
        r = wr.read_since(eng, inc, 0, limit=5000)
        events = [e for e in (r.get("events") or []) if isinstance(e, dict)]
        tl = []
        dec = []
        for e in events:
            a = e.get("actor") or {}
            row = [e.get("seq"), e.get("at"), e.get("kind"), a.get("type"), a.get("name"), a.get("surface"),
                   _event_summary(e), e.get("sha256")]
            tl.append(row)
            if e.get("kind") in _DECISION_KINDS:
                d = e.get("data") or {}
                dec.append([e.get("at"), e.get("kind"), d.get("name") or a.get("name") or d.get("by"),
                            d.get("role"), d.get("surface") or a.get("surface"), d.get("plan_id"),
                            d.get("run_id"), d.get("status") or d.get("phase"), e.get("event_id")])
        decisions_total += len(dec)
        F.csv(f"04-war-room/{inc}/timeline.csv",
              ["seq", "at_utc", "kind", "actor_type", "actor_name", "surface", "data", "event_sha256"], tl)
        F.json(f"04-war-room/{inc}/timeline.json", {"incident": entry, "chain": r.get("chain"), "events": events})
        F.csv(f"04-war-room/{inc}/decisions.csv",
              ["at_utc", "kind", "name", "role", "surface", "plan_id", "run_id", "status", "event_id"], dec)
        F.text(f"04-war-room/{inc}/breach-decision-worksheet.md", _worksheet(inc, entry, events, reminders, n))
        if not masked:
            tp = wr.thread_path(eng, inc)
            if tp.is_file() and not tp.is_symlink() and tp.stat().st_size <= MAX_THREAD_BYTES:
                F.raw(f"02-audit-chain/raw/warroom/{inc}.thread.jsonl", tp.read_bytes())
    return {"state": "ok" if lst.get("ok") else "unavailable", "incidents": len(ids), "decisions": decisions_total,
            "breach_reminder_packages": len(reminders)}, ids


def _selfcheck_section(eng: Path, F: _Files) -> Dict[str, Any]:
    try:
        from axoltek.swarm import selfcheck
        last = selfcheck.last(eng)                          # stored result only: never probes anything
    except Exception as exc:
        last = {"ok": False, "error": type(exc).__name__, "checks": [], "overall": "unknown"}
    last = dict(last)
    last["note"] = "Last stored self-check result; it was not re-run when this pack was built."
    F.json("05-self-check/selfcheck.json", last)
    return {"overall": last.get("overall", "unknown"), "checked_at": last.get("checked_at"),
            "checks": len(last.get("checks") or [])}


def _mapping_section(F: _Files) -> Dict[str, Any]:
    from axoltek.governance import compliance_map as CM
    files = CM.pack_mapping_files()
    for name, data in sorted(files.items()):
        F.raw("06-framework-mapping/" + name, data)
    return {"files": len(files)}


def _readme(summary: Dict[str, Any], generated_at: str, masked: bool) -> str:
    lines = [f"# Axoltek audit evidence pack", "", f"Built at {generated_at} (this computer's clock), "
             f"tool version {summary.get('tool_version', 'unknown')}. Integrity: {INTEGRITY_LABEL}.", "",
             GUIDE_INTRO, "",
             ("Identities are masked (account, host and network names replaced by stable placeholders), so the "
              "signed originals and raw chains are not included; keep the engagement folder for re-checking."
              if masked else "Full disclosure was chosen in the scope: the signed originals and raw chains are "
                             "included so they can be re-checked."), "",
             "## Verification at export", "",
             f"* Signatures of scope.json / approvals.json: {summary['scope'].get('signatures')}",
             f"* Hash chains overall: {summary['audit_chain'].get('overall')}",
             f"* Findings: {summary['findings'].get('count')}",
             f"* Incidents: {summary['war_room'].get('incidents')}; decisions recorded: "
             f"{summary['war_room'].get('decisions')}",
             f"* Self-check: {summary['self_check'].get('overall')} "
             f"(checked {summary['self_check'].get('checked_at') or 'never'})", "",
             "## What is in the zip", ""]
    lines += [f"* `{p}`: {d}" for p, d in PACK_LAYOUT]
    lines += ["", "## What an auditor will usually accept", ""] + [f"* {x}" for x in AUDITOR_ACCEPTS]
    lines += ["", "## What an auditor will not accept from this pack alone", ""] + \
             [f"* {x}" for x in AUDITOR_DOES_NOT_ACCEPT]
    lines += ["", "## How to check the pack", ""] + [f"{i}. {x}" for i, x in enumerate(HOW_TO_VERIFY, 1)]
    lines += ["", "Framework mappings are an alignment indicator, not certification, attestation or legal advice.", ""]
    return "\n".join(lines)


def _digest(entries: List[Dict[str, Any]]) -> str:
    return _sha("".join(f"{e['path']}\t{e['sha256']}\t{e['bytes']}\n" for e in entries).encode("utf-8"))


def _engagement_label(eng: Path, mask: Callable[[str], str]) -> str:
    scope = _read_json(eng / "scope.json")
    for k in ("engagement_name", "engagement", "name", "client"):
        v = scope.get(k) if isinstance(scope, dict) else None
        if isinstance(v, str) and v.strip():
            return mask(v.strip())[:120]
    return "engagement"


def build_audit_evidence_pack(eng: PathLike, out: Optional[PathLike] = None, *,
                              now: Optional[datetime] = None) -> Dict[str, Any]:
    """Build the pack. ``out`` defaults to ``<eng>/report/<pack_file_name(now)>``; it must end in ``.zip``.

    Returns ``{"ok", "path", "file", "files", "manifest_sha256", "pack_digest", "masked", "redactions", "summary"}``.
    Raises ``ValueError`` for a missing engagement folder or an output path that is not a ``.zip``.
    """
    e = Path(eng)
    if not e.is_dir():
        raise ValueError("engagement folder not found")
    n = _now(now)
    generated_at = _iso(n)
    target = Path(out) if out else e / "report" / pack_file_name(n)
    if target.suffix.lower() != ".zip":
        raise ValueError("output must be a .zip file")
    masked, mask = _mask_for(e)
    F = _Files(mask)
    summary: Dict[str, Any] = {"tool_version": _tool_version()}
    summary["scope"] = _scope_section(e, F, masked)
    summary["war_room"], incidents = _warroom_section(e, F, masked, n)
    summary["audit_chain"] = {k: v for k, v in _chain_section(e, F, masked, incidents).items()
                              if k in ("overall", "raw_included")}
    summary["findings"] = _findings_section(e, F)
    summary["self_check"] = _selfcheck_section(e, F)
    summary["framework_mapping"] = _mapping_section(F)
    F.text(README_NAME, _readme(summary, generated_at, masked), mask=False)
    entries = [{"path": name, "sha256": _sha(data), "bytes": len(data)} for name, data in sorted(F.files.items())]
    from axoltek.governance.compliance_map import load_map
    manifest = {
        "schema": PACK_SCHEMA,
        "generated_at": generated_at,
        "clock_note": "Times come from this computer's clock; there is no trusted timestamping service.",
        "tool_version": summary["tool_version"],
        "engagement": _engagement_label(e, mask),
        "integrity_label": INTEGRITY_LABEL,
        "alignment_note": load_map().get("alignment_note"),
        "masked": masked,
        "local_only": True,
        "redactions": dict(sorted(F.redactions.items())),
        "summary": summary,
        "files": entries,
        "pack_digest": _digest(entries),
    }
    mbytes = (json.dumps(manifest, indent=2, ensure_ascii=False, default=str) + "\n").encode("utf-8")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name("." + target.name + ".tmp")
    try:
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name, data in [(MANIFEST_NAME, mbytes)] + sorted(F.files.items()):
                zi = zipfile.ZipInfo(name, date_time=ZIP_DATE_TIME)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                z.writestr(zi, data)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return {"ok": True, "path": str(target), "file": target.name, "files": len(entries) + 1,
            "manifest_sha256": _sha(mbytes), "pack_digest": manifest["pack_digest"],
            "pack_sha256": _sha(target.read_bytes()), "masked": masked,
            "redactions": sum(F.redactions.values()), "summary": summary}


def verify_audit_evidence_pack(pack: PathLike, *, manifest_sha256: Optional[str] = None) -> Dict[str, Any]:
    """Re-check a pack. ``{"ok", "files", "problems", "manifest_sha256", "pack_digest"}``. Never raises for a bad
    pack (a malformed zip is reported as a problem)."""
    problems: List[str] = []
    files: Dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(pack) as z:
            infos = z.infolist()
            if len(infos) > VERIFY_MAX_MEMBERS:
                return {"ok": False, "files": 0, "problems": ["too many files"]}
            for zi in infos:
                if zi.is_dir():
                    continue
                try:
                    _safe_name(zi.filename)
                except ValueError:
                    problems.append(f"unsafe name: {zi.filename!r}")
                    continue
                if zi.file_size > VERIFY_MAX_MEMBER_BYTES:
                    problems.append(f"too large: {zi.filename}")
                    continue
                if zi.filename in files:
                    problems.append(f"duplicate entry: {zi.filename}")
                files[zi.filename] = z.read(zi)
    except (OSError, zipfile.BadZipFile) as exc:
        return {"ok": False, "files": 0, "problems": [f"not a readable zip ({type(exc).__name__})"]}
    mb = files.pop(MANIFEST_NAME, None)
    if mb is None:
        return {"ok": False, "files": len(files), "problems": problems + ["manifest missing"]}
    msha = _sha(mb)
    if manifest_sha256 and manifest_sha256.lower() != msha:
        problems.append("manifest fingerprint does not match the recorded one")
    try:
        manifest = json.loads(mb.decode("utf-8"))
    except ValueError:
        return {"ok": False, "files": len(files), "problems": problems + ["manifest is not JSON"]}
    if manifest.get("schema") != PACK_SCHEMA:
        problems.append("unknown manifest schema")
    listed = {}
    for ent in manifest.get("files") or []:
        if isinstance(ent, dict) and isinstance(ent.get("path"), str):
            listed[ent["path"]] = ent
    for path, ent in listed.items():
        data = files.get(path)
        if data is None:
            problems.append(f"listed but missing: {path}")
        elif _sha(data) != ent.get("sha256") or len(data) != ent.get("bytes"):
            problems.append(f"changed: {path}")
    for path in files:
        if path not in listed:
            problems.append(f"not in manifest: {path}")
    entries = [listed[p] for p in sorted(listed)]
    if _digest(entries) != manifest.get("pack_digest"):
        problems.append("pack digest does not match the file list")
    return {"ok": not problems, "files": len(files) + 1, "problems": problems, "manifest_sha256": msha,
            "pack_digest": manifest.get("pack_digest")}


def latest_packs(eng: PathLike, limit: int = 10) -> List[str]:
    d = Path(eng) / "report"
    if not d.is_dir():
        return []
    names = sorted((p.name for p in d.iterdir() if PACK_NAME_RE.fullmatch(p.name) and p.is_file()), reverse=True)
    return names[:limit]

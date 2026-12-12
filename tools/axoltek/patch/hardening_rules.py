# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Declarative host hardening rules over ``assets/host-config.json`` (contract 2.12 / 3.9, owner decision 2).

Rules live in ``data/hardening/windows.json`` and ``data/hardening/linux.json``. Each rule is one
condition (or one level of ``all`` / ``any``) over the flat, dot-keyed ``facts`` dictionary that the
credentialed collectors write (contract 3.4). There is no regex and no code in a rule: only the
operators in :data:`OPS`.

Evaluation of one rule against one host's facts:

1. ``applies`` (optional) references a missing fact -> ``not_evaluated``; is false -> ``not_applicable``.
2. any fact referenced by ``test`` is missing -> ``not_evaluated`` (never a finding). The operators
   ``exists`` / ``missing`` are the exception: they test presence itself.
3. a fact of the wrong type (for example a string where a number is expected) -> ``not_evaluated``.
4. ``test`` true -> ``fail``; otherwise ``pass``.

A rule only looks at hosts of its own platform (``os.family`` fact, else the collector: ``winrm`` ->
windows, ``ssh`` / ``ssh+sudo`` -> linux). Hosts of the other platform are not counted at all.

Output (:func:`write_hardening_findings`):

* one ``F-HARDEN-NN`` finding per FAILED rule, grouped across hosts: ``asset_key = rule:<RULE-ID>``,
  ``assets`` = first 10 hosts plus ``(+N more)``, the full failing host list in ``evidence``;
  workstream ``endpoint``; ``confidence: confirmed (credentialed)``; ``match_source: hardening-rules``.
  The writer owns ``findings/f-harden-[0-9]*.md`` and replaces them on every run that has input; a
  finding of a platform with no host-config entry in this run is carried over (renumbered), not deleted.
  ``evidence`` names every contributing ``assets/**/host-config.json`` with its ``sha256``.
* one check result per rule (``evidence/check-results.jsonl``, collector ``hardening_rules``), sealed
  into the evidence chain. ``rule:<id>`` is put in ``passed_asset_keys`` only when every applicable host
  of the platform was evaluated and none failed, so a host that could not be read never "fixes" an
  earlier finding through the lifecycle.

When one host has several host-config entries (one per collector), the NEWEST entry (``collected_at``)
that could evaluate the rule decides; "worst status wins" only breaks ties between equal timestamps.

Missing or invalid rule files, an empty rule set and a malformed ``run_id`` raise ``ValueError`` before
anything is written, so callers (GUI re-check, CLI) see a failure instead of a silent empty run.

External benchmark references (``refs``) are identifiers only and ship with ``verified: false``. A person
checks them against a licensed copy before setting ``verified`` to true; findings show unverified
references with the mark ``(unverified cross-reference)``. Rule wording is Axoltek's own.

Display text in other GUI languages: :func:`localized_rule_text` / :func:`localize_finding` read
``data/hardening/i18n/<lang>/<platform>.json`` with per-field English fallback; :func:`validate_rule_sidecars`
checks those files. Findings on disk always stay English.

Command line (offline): ``python -m axoltek.patch.hardening_rules <engagement> [--rules-dir D]``.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "axoltek.hardening-rules/1"
LICENSE = "Apache-2.0"
RULES_DIR = Path(__file__).resolve().parents[3] / "data" / "hardening"
RULE_FILES = ("windows.json", "linux.json")
COLLECTOR = "hardening_rules"
COLLECTOR_VERSION = "1.0.0"
MATCH_SOURCE = "hardening-rules"
CONFIDENCE = "confirmed (credentialed)"
WORKSTREAM = "endpoint"
EVIDENCE_REL = "assets/host-config.json"
UNVERIFIED_MARK = "(unverified cross-reference)"

OPS = ("eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "is_true", "is_false", "exists", "missing",
       "count_gt")
# Short spellings accepted in rule files and normalised on load.
OP_ALIASES = {"true": "is_true", "false": "is_false"}
_NO_VALUE_OPS = ("is_true", "is_false", "exists", "missing")
_NUMERIC_OPS = ("gt", "gte", "lt", "lte")
STATUSES = ("fail", "pass", "not_evaluated", "not_applicable")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
PLATFORMS = ("windows", "linux")
_ID_PREFIX = {"windows": "AXH-WIN-", "linux": "AXH-LNX-"}
RULE_ID_RE = re.compile(r"^AXH-(WIN|LNX)-\d{3}$")
CIS_ID_RE = re.compile(r"^\d+(\.\d+){0,6}$")
TITLE_MAX = 90
TEXT_MAX = 400
TEXT_FIELDS = ("what", "why", "fix", "verify")
ASSETS_SHOWN = 10
_FINDING_VALUE_CAP = 300
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")
_RULE_KEYS = {"id", "platform", "severity", "title", "what", "why", "fix", "verify", "test", "applies",
              "refs", "controls_hint", "effort", "i18n"}
# Owner Q10: rule texts stay English JSON data and canonical. Per-locale display text lives in sidecar files
# data/hardening/i18n/<lang>/<platform>.json (see localized_rule_text below), so locales are file-disjoint.
# The optional per-rule ``i18n`` map ({locale: {title?, what?, why?, fix?, verify?}}) stays accepted by
# validate_rules for compatibility but is not read.
I18N_LOCALES = ("de", "es", "fr", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
_I18N_FIELDS = ("title",) + TEXT_FIELDS
_REQUIRED_RULE_KEYS = ("id", "platform", "severity", "title", "what", "why", "fix", "verify", "test", "refs")
_EFFORTS = ("Low", "Medium", "High")
_COLLECTOR_PLATFORM = {"winrm": "windows", "ssh": "linux", "ssh+sudo": "linux"}

# Fact keys and their types, exactly as contract 3.4.1 - 3.4.3 lists them. A rule that references any
# other key, or a key of the other platform, is rejected by validate_rules.
_B, _I, _S, _L = "bool", "int", "str", "list"
COMMON_FACTS: Dict[str, str] = {"os.family": _S, "updates.rebootRequired": _B, "updates.autoEnabled": _B}
WINDOWS_FACTS: Dict[str, str] = {
    "os.installation_type": _S, "os.is_dc": _B, "os.build": _I, "os.ubr": _I,
    "defender.realtime": _B, "defender.sigAgeDays": _I, "defender.tamperProtected": _B,
    "defender.serviceEnabled": _B, "defender.asrBlockRuleCount": _I, "bitlocker.osVolumeProtected": _B,
    "smb1.serverEnabled": _B, "smb1.clientEnabled": _B, "smb.serverSigningRequired": _B, "llmnr.disabled": _B,
    "firewall.domain.enabled": _B, "firewall.private.enabled": _B, "firewall.public.enabled": _B,
    "firewall.domain.inboundBlock": _B, "firewall.private.inboundBlock": _B, "firewall.public.inboundBlock": _B,
    "laps.mode": _S, "rdp.enabled": _B, "rdp.nla": _B,
    "ps.scriptBlockLogging": _B, "ps.moduleLogging": _B, "ps.transcription": _B, "ps.v2Present": _B,
    "localAdmins.count": _I, "localAdmins.nonDefaultCount": _I, "localAdmins.nonDefault": _L,
    "lsa.runAsPPL": _B, "lsa.lmCompatibilityLevel": _I, "wdigest.useLogonCredential": _B, "uac.enabled": _B,
    "spooler.running": _B, "time.serviceRunning": _B, "eventlog.securityMaxSizeKB": _I,
}
LINUX_FACTS: Dict[str, str] = {
    "os.id": _S, "os.version_id": _S, "kernel.running": _S, "kernel.rebootPending": _B, "kernel.aslr": _I,
    "net.ipForward": _B, "net.listenerCount": _I, "net.legacyServicesListening": _L,
    "ssh.effectiveSource": _S, "ssh.permitRootLogin": _S, "ssh.passwordAuthentication": _B,
    "ssh.permitEmptyPasswords": _B, "ssh.x11Forwarding": _B, "ssh.maxAuthTries": _I,
    "fw.active": _S, "fw.ruleCount": _I, "accounts.uid0Count": _I, "accounts.uid0NonRoot": _L,
    "accounts.adminGroupCount": _I, "perms.shadowMode": _S, "perms.shadowWorldReadable": _B,
    "perms.passwdWorldWritable": _B, "perms.sshdConfigWorldWritable": _B, "mac.mode": _S, "mac.enabled": _B,
    "audit.auditdActive": _B, "audit.ruleCount": _I, "time.synchronized": _B,
}


def facts_for_platform(platform: str) -> Dict[str, str]:
    """Known fact keys (key -> type) a rule of ``platform`` may reference."""
    out = dict(COMMON_FACTS)
    out.update(WINDOWS_FACTS if platform == "windows" else LINUX_FACTS if platform == "linux" else {})
    return out


# --------------------------------------------------------------------------------------- validation

def _norm_cond(cond: Any) -> Any:
    """Copy of a condition with operator aliases normalised (``true`` -> ``is_true``)."""
    if not isinstance(cond, dict):
        return cond
    if "all" in cond or "any" in cond:
        return {k: ([_norm_cond(c) for c in v] if isinstance(v, list) else v) for k, v in cond.items()}
    out = dict(cond)
    if isinstance(out.get("op"), str):
        out["op"] = OP_ALIASES.get(out["op"], out["op"])
    return out


def _leaf_problems(cond: Any, known: Dict[str, str], where: str) -> List[str]:
    if not isinstance(cond, dict):
        return [f"{where}: condition is not an object"]
    extra = set(cond) - {"fact", "op", "value"}
    if extra:
        return [f"{where}: unexpected keys {sorted(extra)}"]
    fact, op = cond.get("fact"), cond.get("op")
    probs: List[str] = []
    if not isinstance(fact, str) or fact not in known:
        probs.append(f"{where}: unknown fact {fact!r}")
    if op not in OPS:
        return probs + [f"{where}: unknown op {op!r}"]
    has_value = "value" in cond
    value = cond.get("value")
    ftype = known.get(fact) if isinstance(fact, str) else None
    if op in _NO_VALUE_OPS:
        if has_value:
            probs.append(f"{where}: op {op} takes no value")
        if op in ("is_true", "is_false") and ftype not in (None, _B):
            probs.append(f"{where}: op {op} needs a boolean fact")
    elif not has_value:
        probs.append(f"{where}: op {op} needs a value")
    elif op in ("in", "not_in"):
        if not isinstance(value, list) or not value or not all(isinstance(v, (str, int)) for v in value):
            probs.append(f"{where}: op {op} needs a non-empty list of strings or integers")
    elif op in _NUMERIC_OPS:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            probs.append(f"{where}: op {op} needs a number")
        elif ftype not in (None, _I):
            probs.append(f"{where}: op {op} needs a numeric fact")
    elif op == "count_gt":
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            probs.append(f"{where}: op count_gt needs a non-negative integer")
        elif ftype not in (None, _L):
            probs.append(f"{where}: op count_gt needs a list fact")
    elif op in ("eq", "ne"):
        if not isinstance(value, (str, int, float, bool)):
            probs.append(f"{where}: op {op} needs a scalar value")
    return probs


def _cond_problems(cond: Any, known: Dict[str, str], where: str) -> List[str]:
    if not isinstance(cond, dict):
        return [f"{where}: condition is not an object"]
    group = [k for k in ("all", "any") if k in cond]
    if group:
        if len(cond) != 1:
            return [f"{where}: a group has exactly one key (all or any)"]
        items = cond[group[0]]
        if not isinstance(items, list) or not items:
            return [f"{where}: {group[0]} needs a non-empty list"]
        probs: List[str] = []
        for i, c in enumerate(items):
            if isinstance(c, dict) and ("all" in c or "any" in c):
                probs.append(f"{where}.{group[0]}[{i}]: groups cannot be nested")
            else:
                probs += _leaf_problems(c, known, f"{where}.{group[0]}[{i}]")
        return probs
    return _leaf_problems(cond, known, where)


def _refs_problems(refs: Any, where: str) -> List[str]:
    if not isinstance(refs, dict):
        return [f"{where}: refs is not an object"]
    probs: List[str] = []
    extra = set(refs) - {"cis", "msBaseline", "verified"}
    if extra:
        probs.append(f"{where}: refs has unexpected keys {sorted(extra)}")
    if not isinstance(refs.get("verified"), bool):
        probs.append(f"{where}: refs.verified must be a boolean")
    cis = refs.get("cis", [])
    if not isinstance(cis, list):
        probs.append(f"{where}: refs.cis is not a list")
    else:
        for i, c in enumerate(cis):
            if not isinstance(c, dict) or set(c) != {"benchmark", "version", "id"}:
                probs.append(f"{where}: refs.cis[{i}] keys must be exactly benchmark, version, id")
                continue
            if not all(isinstance(c[k], str) and c[k].strip() for k in c):
                probs.append(f"{where}: refs.cis[{i}] values must be non-empty strings")
            elif not CIS_ID_RE.match(c["id"]):
                probs.append(f"{where}: refs.cis[{i}].id {c['id']!r} is not a section number")
    ms = refs.get("msBaseline", [])
    if not isinstance(ms, list):
        probs.append(f"{where}: refs.msBaseline is not a list")
    else:
        for i, m in enumerate(ms):
            if not isinstance(m, dict) or set(m) != {"baseline", "setting_id"}:
                probs.append(f"{where}: refs.msBaseline[{i}] keys must be exactly baseline, setting_id")
            elif not all(isinstance(m[k], str) and m[k].strip() and len(m[k]) <= 120 for k in m):
                probs.append(f"{where}: refs.msBaseline[{i}] values must be short non-empty strings")
    return probs


def validate_rules(doc: Dict[str, Any]) -> List[str]:
    """Problems with one rule file document (empty list = valid)."""
    if not isinstance(doc, dict):
        return ["document is not an object"]
    probs: List[str] = []
    if doc.get("schema") != SCHEMA:
        probs.append(f"schema must be {SCHEMA}")
    if doc.get("license") != LICENSE:
        probs.append(f"license must be {LICENSE}")
    if not isinstance(doc.get("provenance"), str) or not doc["provenance"].strip():
        probs.append("provenance is missing")
    file_platform = doc.get("platform")
    if file_platform is not None and file_platform not in PLATFORMS:
        probs.append(f"platform {file_platform!r} is not one of {PLATFORMS}")
    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules:
        return probs + ["rules must be a non-empty list"]
    seen: set = set()
    for n, rule in enumerate(rules):
        where = f"rules[{n}]"
        if not isinstance(rule, dict):
            probs.append(f"{where}: not an object")
            continue
        rid = rule.get("id")
        if isinstance(rid, str):
            where = rid
        missing = [k for k in _REQUIRED_RULE_KEYS if k not in rule]
        if missing:
            probs.append(f"{where}: missing keys {missing}")
            continue
        extra = set(rule) - _RULE_KEYS
        if extra:
            probs.append(f"{where}: unexpected keys {sorted(extra)}")
        platform = rule.get("platform")
        if not isinstance(rid, str) or not RULE_ID_RE.match(rid):
            probs.append(f"{where}: id must look like AXH-WIN-001 or AXH-LNX-001")
        elif rid in seen:
            probs.append(f"{where}: duplicate id")
        else:
            seen.add(rid)
        if platform not in PLATFORMS:
            probs.append(f"{where}: platform must be one of {PLATFORMS}")
            continue
        if isinstance(rid, str) and not rid.startswith(_ID_PREFIX[platform]):
            probs.append(f"{where}: id prefix does not match platform {platform}")
        if file_platform is not None and platform != file_platform:
            probs.append(f"{where}: platform differs from the file platform")
        if rule.get("severity") not in SEVERITIES:
            probs.append(f"{where}: severity must be one of {SEVERITIES}")
        title = rule.get("title")
        if not isinstance(title, str) or not title.strip() or len(title) > TITLE_MAX or "\n" in title:
            probs.append(f"{where}: title must be one line of 1-{TITLE_MAX} characters")
        for k in TEXT_FIELDS:
            v = rule.get(k)
            if not isinstance(v, str) or not v.strip() or len(v) > TEXT_MAX or "\n" in v:
                probs.append(f"{where}: {k} must be one line of 1-{TEXT_MAX} characters")
        if "effort" in rule and rule["effort"] not in _EFFORTS:
            probs.append(f"{where}: effort must be one of {_EFFORTS}")
        if "controls_hint" in rule and (not isinstance(rule["controls_hint"], list)
                                        or not all(isinstance(x, str) for x in rule["controls_hint"])):
            probs.append(f"{where}: controls_hint must be a list of strings")
        if "i18n" in rule:
            probs += _i18n_problems(rule["i18n"], where)
        known = facts_for_platform(platform)
        probs += _cond_problems(_norm_cond(rule.get("test")), known, f"{where}.test")
        if "applies" in rule:
            probs += _cond_problems(_norm_cond(rule.get("applies")), known, f"{where}.applies")
        probs += _refs_problems(rule.get("refs"), where)
    return probs


def _i18n_problems(tr: Any, where: str) -> List[str]:
    """The optional ``i18n`` map: known locales only, known text fields only, same length rules as English."""
    if not isinstance(tr, dict):
        return [f"{where}: i18n must be an object of locale -> texts"]
    out: List[str] = []
    for loc, texts in tr.items():
        if loc not in I18N_LOCALES:
            out.append(f"{where}: i18n locale {loc!r} is not one of {I18N_LOCALES}")
            continue
        if not isinstance(texts, dict):
            out.append(f"{where}: i18n.{loc} must be an object")
            continue
        for k, v in texts.items():
            cap = TITLE_MAX if k == "title" else TEXT_MAX
            if k not in _I18N_FIELDS:
                out.append(f"{where}: i18n.{loc}.{k} is not a translatable field")
            elif not isinstance(v, str) or not v.strip() or len(v) > cap or "\n" in v:
                out.append(f"{where}: i18n.{loc}.{k} must be one line of 1-{cap} characters")
    return out


def load_rules(rules_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """All rules from ``windows.json`` / ``linux.json`` in ``rules_dir`` (default ``data/hardening``),
    validated, operator aliases normalised. Raises ValueError on any invalid file or duplicate id."""
    base = Path(rules_dir) if rules_dir is not None else RULES_DIR
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for name in RULE_FILES:
        p = base / name
        if not p.is_file():
            # A missing file must never look like "no rules": that would wipe earlier findings.
            raise ValueError(f"{name}: rule file missing")
        try:
            doc = json.loads(p.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"{name}: cannot read rule file ({exc.__class__.__name__})") from None
        probs = validate_rules(doc)
        if probs:
            raise ValueError(f"{name}: " + "; ".join(probs[:10]))
        for r in doc["rules"]:
            if r["id"] in seen:
                raise ValueError(f"{name}: duplicate rule id {r['id']} across files")
            seen.add(r["id"])
            rule = dict(r)
            rule["test"] = _norm_cond(r["test"])
            if "applies" in r:
                rule["applies"] = _norm_cond(r["applies"])
            out.append(rule)
    if not out:
        raise ValueError("no hardening rules loaded")
    return out


# --------------------------------------------------------------------------- localised rule text (P4)
#
#   data/hardening/i18n/<lang>/<windows|linux>.json   {rule_id: {title, what, why, fix, verify}}
#
# One file per locale and platform, so translators of different locales never edit the same file; the
# English rule files stay canonical. Keys starting with "_" are metadata and ignored. Every field falls
# back to English on its own. Findings written to an engagement stay English: localize_finding() only
# changes a display copy when a report is rendered in another language. The optional per-rule ``i18n``
# map accepted by validate_rules stays allowed but is unused.

I18N_DIRNAME = "i18n"
SIDECAR_CAPS = {"title": 140, "what": 600, "why": 600, "fix": 600, "verify": 600}
_PLATFORM_OF_PREFIX = {"AXH-WIN-": "windows", "AXH-LNX-": "linux"}
# Finding field -> rule text field it is built from (see _finding_fields).
_FINDING_TEXT_FIELDS = (("description", "what"), ("business_impact", "why"), ("remediation", "fix"),
                        ("verification_steps", "verify"))


def _rule_platform(rule_id: str) -> Optional[str]:
    return next((p for pre, p in _PLATFORM_OF_PREFIX.items() if str(rule_id).startswith(pre)), None)


def rule_sidecar_path(platform: str, lang: str, rules_dir: Optional[Path] = None) -> Path:
    """Where the ``lang`` display text for ``platform`` rules lives."""
    base = Path(rules_dir) if rules_dir is not None else RULES_DIR
    return base / I18N_DIRNAME / lang / f"{platform}.json"


def _sidecar_text_ok(field: str, value: Any) -> bool:
    return (isinstance(value, str) and bool(value.strip()) and "\n" not in value
            and len(value) <= SIDECAR_CAPS.get(field, 600))


@lru_cache(maxsize=8)
def _english_rules(rules_dir: str) -> Dict[str, Dict[str, Any]]:
    try:
        return {r["id"]: r for r in load_rules(Path(rules_dir))}
    except ValueError:
        return {}


@lru_cache(maxsize=64)
def _load_rule_sidecar(rules_dir: str, lang: str, platform: str) -> Dict[str, Dict[str, str]]:
    """Usable entries of one sidecar; a missing or broken file or entry means English (never raises)."""
    p = rule_sidecar_path(platform, lang, Path(rules_dir))
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig")) if p.is_file() else {}
    except (OSError, ValueError):
        return {}
    out: Dict[str, Dict[str, str]] = {}
    for rid, entry in (doc.items() if isinstance(doc, dict) else ()):
        if str(rid).startswith("_") or not isinstance(entry, dict):
            continue
        texts = {f: entry[f] for f in _I18N_FIELDS if _sidecar_text_ok(f, entry.get(f))}
        if texts:
            out[str(rid)] = texts
    return out


def clear_i18n_cache() -> None:
    """Forget cached rules and sidecars (tests, or after a translation update)."""
    _english_rules.cache_clear()
    _load_rule_sidecar.cache_clear()


def localized_rule_text(rule_id: str, lang: Optional[str],
                        rules_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """``{"id", "title", "what", "why", "fix", "verify", "localized": [fields]}`` for display in ``lang``.

    Each field comes from the ``lang`` sidecar when it has it, else from the English rule. ``localized``
    lists the fields actually shown in ``lang``. ``None`` for an unknown rule id.
    """
    base = str(Path(rules_dir) if rules_dir is not None else RULES_DIR)
    rule = _english_rules(base).get(str(rule_id))
    if rule is None:
        return None
    out: Dict[str, Any] = {"id": rule["id"]}
    out.update({f: rule[f] for f in _I18N_FIELDS})
    localized: List[str] = []
    platform = _rule_platform(rule["id"])
    if lang in I18N_LOCALES and platform:
        tr = _load_rule_sidecar(base, lang, platform).get(rule["id"]) or {}
        for f in _I18N_FIELDS:
            if tr.get(f):
                out[f] = tr[f]
                localized.append(f)
    out["localized"] = localized
    return out


def localize_finding(finding: Dict[str, Any], lang: Optional[str],
                     rules_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Display copy of a hardening-rule finding with the rule wording in ``lang``.

    Only findings written by this module (``match_source`` "hardening-rules") change, and only fields
    that still hold the exact English rule text (an edited finding keeps its edits). The host count
    suffix of the title, the evidence and every identifier stay as written. Other findings, English and
    unknown locales return the finding unchanged.
    """
    if (not isinstance(finding, dict) or not lang or lang == "en" or lang not in I18N_LOCALES
            or finding.get("match_source") != MATCH_SOURCE):
        return finding
    tx = localized_rule_text(str(finding.get("check_id") or ""), lang, rules_dir)
    if not tx or not tx["localized"]:
        return finding
    base = str(Path(rules_dir) if rules_dir is not None else RULES_DIR)
    en = _english_rules(base)[tx["id"]]
    out = dict(finding)
    if "title" in tx["localized"]:
        title = str(finding.get("title") or "")
        if title.startswith(en["title"]):
            out["title"] = tx["title"] + title[len(en["title"]):]
    for ffield, rfield in _FINDING_TEXT_FIELDS:
        if rfield in tx["localized"] and finding.get(ffield) == _one_line(en[rfield], TEXT_MAX):
            out[ffield] = tx[rfield]
    return out


def validate_rule_sidecars(rules_dir: Optional[Path] = None) -> List[str]:
    """Problems in ``data/hardening/i18n/``: unknown locale folders or files, rule ids that are not in
    the matching English rule file, unknown fields and malformed text (empty, multi-line, too long)."""
    base = Path(rules_dir) if rules_dir is not None else RULES_DIR
    root = base / I18N_DIRNAME
    if not root.is_dir():
        return []
    try:
        rules = {r["id"]: r for r in load_rules(base)}
    except ValueError as exc:
        return [f"{I18N_DIRNAME}: English rules unreadable: {exc}"]
    problems: List[str] = []
    for sub in sorted(root.iterdir()):
        rel = f"{I18N_DIRNAME}/{sub.name}"
        if sub.name == "README.md":
            continue
        if not sub.is_dir():
            problems.append(f"{rel}: only locale folders (and README.md) belong here")
            continue
        if sub.name not in I18N_LOCALES:
            problems.append(f"{rel}: unknown locale (expected one of {', '.join(I18N_LOCALES)})")
            continue
        for f in sorted(sub.iterdir()):
            frel = f"{rel}/{f.name}"
            if f.name not in RULE_FILES or not f.is_file():
                problems.append(f"{frel}: only {' / '.join(RULE_FILES)} belong here")
                continue
            platform = f.stem
            try:
                doc = json.loads(f.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError) as exc:
                problems.append(f"{frel}: unreadable: {exc.__class__.__name__}")
                continue
            if not isinstance(doc, dict):
                problems.append(f"{frel}: top level must be an object of rule_id -> texts")
                continue
            for rid, entry in doc.items():
                if str(rid).startswith("_"):
                    continue
                if rid not in rules or rules[rid].get("platform") != platform:
                    problems.append(f"{frel}: {rid}: not a rule id of {platform}.json")
                    continue
                if not isinstance(entry, dict) or not entry:
                    problems.append(f"{frel}: {rid}: must be an object of texts")
                    continue
                for k, v in entry.items():
                    if k not in _I18N_FIELDS:
                        problems.append(f"{frel}: {rid}.{k}: not a translatable field {_I18N_FIELDS}")
                    elif not _sidecar_text_ok(k, v):
                        problems.append(f"{frel}: {rid}.{k}: must be one line of 1-{SIDECAR_CAPS[k]} characters")
    return problems


# --------------------------------------------------------------------------------------- evaluation

class _NotEvaluated(Exception):
    """A referenced fact is missing or has an unusable type."""


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _same_kind(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if _is_num(a) and _is_num(b):
        return True
    return type(a) is type(b)


def _leaf(cond: Dict[str, Any], facts: Dict[str, Any]) -> bool:
    fact, op = cond["fact"], OP_ALIASES.get(cond["op"], cond["op"])
    present = fact in facts and facts[fact] is not None
    if op == "exists":
        return present
    if op == "missing":
        return not present
    if not present:
        raise _NotEvaluated(fact)
    v = facts[fact]
    want = cond.get("value")
    if op == "is_true" or op == "is_false":
        if not isinstance(v, bool):
            raise _NotEvaluated(fact)
        return v is (op == "is_true")
    if op in ("eq", "ne"):
        if not _same_kind(v, want):
            raise _NotEvaluated(fact)
        return (v == want) if op == "eq" else (v != want)
    if op in ("in", "not_in"):
        if isinstance(v, (bool, list, dict)):
            raise _NotEvaluated(fact)
        hit = any(_same_kind(v, w) and v == w for w in want)
        return hit if op == "in" else not hit
    if op in _NUMERIC_OPS:
        if not _is_num(v):
            raise _NotEvaluated(fact)
        return {"gt": v > want, "gte": v >= want, "lt": v < want, "lte": v <= want}[op]
    if op == "count_gt":
        if not isinstance(v, list):
            raise _NotEvaluated(fact)
        return len(v) > want
    raise _NotEvaluated(fact)


def _cond(cond: Dict[str, Any], facts: Dict[str, Any]) -> bool:
    """True / False, or raises _NotEvaluated when any referenced fact is missing or unusable."""
    if "all" in cond:
        results = [_leaf(c, facts) for c in cond["all"]]
        return all(results)
    if "any" in cond:
        results = [_leaf(c, facts) for c in cond["any"]]
        return any(results)
    return _leaf(cond, facts)


def evaluate(rule: Dict[str, Any], facts: Dict[str, Any]) -> str:
    """``"fail"`` | ``"pass"`` | ``"not_evaluated"`` | ``"not_applicable"`` for one host's facts."""
    facts = facts if isinstance(facts, dict) else {}
    applies = rule.get("applies")
    if applies:
        try:
            if not _cond(applies, facts):
                return "not_applicable"
        except _NotEvaluated:
            return "not_evaluated"
    try:
        return "fail" if _cond(rule["test"], facts) else "pass"
    except _NotEvaluated:
        return "not_evaluated"


def host_platform(host: Dict[str, Any]) -> Optional[str]:
    """``windows`` / ``linux`` from the ``os.family`` fact, else from the collector; None when unknown."""
    facts = host.get("facts") if isinstance(host.get("facts"), dict) else {}
    fam = facts.get("os.family")
    if fam in PLATFORMS:
        return fam
    return _COLLECTOR_PLATFORM.get(str(host.get("collector") or ""))


def _host_id(host: Dict[str, Any]) -> Optional[str]:
    ip = str(host.get("ip") or "").strip()
    return ip if _HOST_RE.match(ip) else None


# Tie-break only (equal collected_at): the worse status wins.
_STATUS_RANK = {"fail": 0, "pass": 1, "not_evaluated": 2, "not_applicable": 3}


def _pick_status(cands: List[Tuple[str, str]]) -> str:
    """One host's status from its (collected_at, status) candidates: the newest entry that evaluated the
    rule decides (equal timestamps: worst wins); ``not_evaluated`` only when no entry could evaluate it.
    A stale entry from an older collector run therefore never keeps a fixed setting open."""
    newest_first = sorted(cands, key=lambda c: _STATUS_RANK[c[1]])
    newest_first.sort(key=lambda c: c[0], reverse=True)      # stable: rank order kept within a timestamp
    for _ts, st in newest_first:
        if st != "not_evaluated":
            return st
    return "not_evaluated"


def evaluate_hosts(rules: List[Dict[str, Any]], hosts: List[Dict[str, Any]]) -> Dict[str, Dict[str, List[str]]]:
    """rule_id -> {"fail": [ip...], "pass": [...], "not_evaluated": [...], "not_applicable": [...]}.

    Only hosts of the rule's platform are listed; each host appears once. With several entries for one
    host, the newest ``collected_at`` that evaluated the rule decides (see :func:`_pick_status`)."""
    out: Dict[str, Dict[str, List[str]]] = {}
    for rule in rules:
        per_host: Dict[str, List[Tuple[str, str]]] = {}
        for h in hosts or []:
            if not isinstance(h, dict):
                continue
            hid = _host_id(h)
            if hid is None or host_platform(h) != rule["platform"]:
                continue
            st = evaluate(rule, h.get("facts") if isinstance(h.get("facts"), dict) else {})
            per_host.setdefault(hid, []).append((str(h.get("collected_at") or ""), st))
        buckets: Dict[str, List[str]] = {s: [] for s in STATUSES}
        for hid in sorted(per_host, key=_host_sort_key):
            buckets[_pick_status(per_host[hid])].append(hid)
        out[rule["id"]] = buckets
    return out


def _host_sort_key(h: str) -> Tuple:
    parts = h.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts), h)
    return (1, (), h)


# ----------------------------------------------------------------------------------------- findings

def _one_line(s: Any, cap: int = _FINDING_VALUE_CAP) -> str:
    return " ".join(str(s if s is not None else "").split())[:cap]


def _assets_text(ips: List[str]) -> str:
    shown = ", ".join(ips[:ASSETS_SHOWN])
    more = len(ips) - ASSETS_SHOWN
    return f"{shown} (+{more} more)" if more > 0 else shown


def refs_text(refs: Dict[str, Any]) -> str:
    """Cross-references as identifiers only, each marked unverified unless ``verified`` is true."""
    mark = "" if refs.get("verified") is True else f" {UNVERIFIED_MARK}"
    parts = [f"{_one_line(c['benchmark'], 100)} v{_one_line(c['version'], 20)} {c['id']}{mark}"
             for c in refs.get("cis") or []]
    parts += [f"{_one_line(m['baseline'], 100)} setting {_one_line(m['setting_id'], 60)}{mark}"
              for m in refs.get("msBaseline") or []]
    return "; ".join(parts)


def _finding_fields(fid: str, rule: Dict[str, Any], buckets: Dict[str, List[str]], run_id: str,
                    sources: Optional[List[Tuple[str, str]]] = None) -> Dict[str, str]:
    failing = buckets["fail"]
    n_hosts = len(failing)
    unevaluated = len(buckets["not_evaluated"])
    title = f"{rule['title']} ({n_hosts} host{'s' if n_hosts != 1 else ''})"
    # Contract 4.4: name the evidence file(s) and hash so the finding ties to the exact bytes read.
    src = ", ".join(f"{rel} sha256:{digest}" for rel, digest in (sources or [])) or EVIDENCE_REL
    evidence = (f"{src} (credentialed read, run {run_id}); failing hosts ({n_hosts}): "
                + ", ".join(failing))
    if unevaluated:
        evidence += f"; not evaluated on {unevaluated} host(s) (setting could not be read)"
    framework = refs_text(rule.get("refs") or {}) or "n/a"
    return {
        "id": fid,
        "title": _one_line(title, TITLE_MAX + 20),
        "severity": rule["severity"],
        "severity_rationale": _one_line(f"Axoltek hardening rule {rule['id']} ({rule['severity']}), "
                                        "read directly from the host configuration with a login."),
        "cvss": "n/a (not scored)", "cvss_version": "n/a", "cve": "n/a (no CVE)",
        "workstream": WORKSTREAM,
        "assets": _one_line(_assets_text(failing), 400),
        "status": "candidate",
        "check_id": rule["id"],
        "asset_key": f"rule:{rule['id']}",
        "kev": "n/a (no CVE)", "epss": "not checked", "ssvc_decision": "not assessed",
        "confidence": CONFIDENCE, "match_source": MATCH_SOURCE,
        "description": _one_line(rule["what"], TEXT_MAX),
        # Full failing-host list (contract 4.3). Host ids are validated by _HOST_RE, so no length cap here.
        "evidence": " ".join(evidence.split()),
        "attack_path": "Weak host settings like this one are typically used after a first foothold to move to other "
                       "computers or gain more rights; see business impact for this rule.",
        "mitre_attack": "n/a",
        "business_impact": _one_line(rule["why"], TEXT_MAX),
        "remediation": _one_line(rule["fix"], TEXT_MAX),
        "detection_engineering": "Re-run the credentialed hardening check after each change window and alert on any rule that fails again.",
        "verification_steps": _one_line(rule["verify"], TEXT_MAX),
        "owner": "Endpoint",
        "effort": rule.get("effort", "Low"),
        "framework_refs": _one_line(framework, 600),
    }


def _clean_old_findings(fdir: Path) -> None:
    for old in fdir.glob("f-harden-[0-9]*.md"):
        try:
            old.unlink()
        except FileNotFoundError:
            pass


_FINDING_ID_RE = re.compile(r"^F-HARDEN-\d{2,}$")


def _carry_over(fdir: Path, rules: List[Dict[str, Any]], per_platform: Dict[str, int]) -> List[Dict[str, str]]:
    """Earlier findings of rules whose platform has no host-config entry in this run. That run could not
    re-check them, so they are kept (renumbered by the caller) instead of being deleted. Only findings of
    rules that still exist are carried; unreadable or unexpected files are not."""
    by_id = {r["id"]: r for r in rules}
    kept: List[Dict[str, str]] = []
    for old in sorted(fdir.glob("f-harden-[0-9]*.md")):
        try:
            text = old.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        fields: Dict[str, str] = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()
        rule = by_id.get(fields.get("check_id", ""))
        if (rule is None or not _FINDING_ID_RE.match(fields.get("id", ""))
                or fields.get("asset_key") != f"rule:{rule['id']}"
                or per_platform.get(rule["platform"], 0) != 0):
            continue
        kept.append(fields)
    return kept


def _source_hashes(eng: Path) -> List[Tuple[str, str]]:
    """(engagement-relative path, sha256) of every ``assets/**/host-config.json`` (contract 4.4)."""
    from axoltek.guard.evidence import sha256_file

    base = eng / "assets"
    out: List[Tuple[str, str]] = []
    if not base.is_dir():
        return out
    for p in sorted(base.rglob("host-config.json")):
        try:
            out.append((p.relative_to(eng).as_posix(), sha256_file(p)))
        except OSError:
            continue
    return out


def _rule_record(rule: Dict[str, Any], buckets: Dict[str, List[str]], platform_hosts: int,
                 run_id: str, evidence_paths: Optional[List[str]] = None) -> Dict[str, Any]:
    from axoltek.guard.check_results import make_record

    rid = rule["id"]
    key = f"rule:{rid}"
    n_fail, n_pass = len(buckets["fail"]), len(buckets["pass"])
    n_ne = len(buckets["not_evaluated"])
    evaluated = n_fail + n_pass
    passed: List[str] = []
    failed: List[str] = []
    note = ""
    if platform_hosts == 0:
        result, note = "skipped", "harden.note_no_platform_hosts"
    elif n_fail:
        result, failed = "fail", [key]
    elif n_pass:
        result = "pass"
        if n_ne:
            note = "harden.note_partial"     # some hosts unread: do not let the lifecycle close the finding
        else:
            passed = [key]
    elif n_ne:
        result, note = "skipped", "harden.note_not_evaluated"
    else:
        result = "n/a"                       # every platform host is out of the rule's scope
    return make_record(rid, run_id, COLLECTOR, result=result, targets_total=platform_hosts,
                       targets_ok=evaluated, passed_asset_keys=passed, failed_asset_keys=failed,
                       evidence_rel_paths=(evidence_paths or [EVIDENCE_REL]) if platform_hosts else [], note=note,
                       collector_version=COLLECTOR_VERSION)


def write_hardening_findings(engagement_dir: str, *, rules_dir: Optional[Path] = None,
                             run_id: Optional[str] = None) -> Dict[str, Any]:
    """Offline: evaluate every rule over ``assets/**/host-config.json``, replace ``findings/f-harden-[0-9]*.md``,
    append and seal one check result per rule.

    Returns ``{"findings", "written_findings", "results", "hosts", "run_id", "note_key", "note",
    "note_args", "counts"}`` where ``results`` is the host x rule matrix from :func:`evaluate_hosts`.
    Without any host-config entries nothing is deleted; each rule gets a ``skipped`` check result (only
    when the engagement has an ``assets`` folder), so earlier findings are not removed by a run that
    could not evaluate anything. The same holds per platform: findings of a platform with no host in
    this run are carried over.

    Raises ValueError (nothing written or deleted) when ``run_id`` is malformed or the rule files are
    missing, empty or invalid, so a caller never mistakes a run that did not happen for a clean one."""
    from axoltek.guard.check_results import RUN_ID_RE, append_check_results, make_record, new_run_id, seal_run
    from axoltek.patch.collector_evidence import load_host_assets

    empty: Dict[str, Any] = {"findings": [], "written_findings": [], "results": {}, "hosts": []}
    if run_id is not None and (not isinstance(run_id, str) or not RUN_ID_RE.match(run_id)):
        raise ValueError("hardening check refused: run_id is not in the yyyyMMddTHHmmssZ-xxxxxx format")
    try:
        rules = load_rules(rules_dir)
    except ValueError as exc:
        raise ValueError(_one_line(f"hardening rule files invalid: {exc}")) from None
    eng = Path(engagement_dir)
    run_id = run_id or new_run_id()
    hosts = [h for h in load_host_assets(eng, "host-config.json") if _host_id(h) and host_platform(h)]
    host_ids = sorted({_host_id(h) for h in hosts}, key=_host_sort_key)

    if not hosts:
        if (eng / "assets").is_dir() and rules:
            append_check_results(eng, [make_record(r["id"], run_id, COLLECTOR, result="skipped",
                                                   targets_total=0, targets_ok=0,
                                                   note="harden.note_no_hosts",
                                                   collector_version=COLLECTOR_VERSION) for r in rules])
            seal_run(eng, run_id, COLLECTOR)
        return dict(empty, run_id=run_id, note_key="harden.note_no_hosts",
                    note="hardening check: no computers were checked with a login; nothing assessed")

    results = evaluate_hosts(rules, hosts)
    per_platform = {p: len({_host_id(h) for h in hosts if host_platform(h) == p}) for p in PLATFORMS}
    sources = _source_hashes(eng)
    ev_paths = [rel for rel, _d in sources] or [EVIDENCE_REL]
    records = [_rule_record(r, results[r["id"]], per_platform[r["platform"]], run_id, ev_paths) for r in rules]

    failed_rules = [r for r in rules if results[r["id"]]["fail"]]
    fdir = eng / "findings"
    fdir.mkdir(parents=True, exist_ok=True)
    carried = _carry_over(fdir, rules, per_platform)
    sev_of = {r["id"]: r["severity"] for r in rules}
    pending = [_finding_fields("", r, results[r["id"]], run_id, sources) for r in failed_rules] + carried
    pending.sort(key=lambda f: (_SEV_ORDER.get(sev_of.get(f["check_id"], ""), 9), f["asset_key"]))
    _clean_old_findings(fdir)
    written: List[str] = []
    out_findings: List[Dict[str, str]] = []
    for n, pend in enumerate(pending, start=1):
        fid = f"F-HARDEN-{n:02d}"
        fields = dict(pend, id=fid)
        safe = re.sub(r"[^A-Za-z0-9_+-]", "_", fields["asset_key"].replace(".", "_").replace(":", "_"))
        path = fdir / f"{fid.lower()}-{safe}.md"
        path.write_text("\n".join(f"{k}: {v}" for k, v in fields.items()) + "\n", encoding="utf-8")
        written.append(str(path))
        out_findings.append(fields)

    append_check_results(eng, records)
    seal_run(eng, run_id, COLLECTOR)

    counts = {"hosts": len(host_ids), "rules": len(rules), "failed_rules": len(failed_rules),
              "evaluated_rules": sum(1 for r in records if r["result"] in ("pass", "fail")),
              "findings": len(out_findings), "carried_findings": len(carried)}
    note = (f"hardening check: {counts['rules']} rule(s) on {counts['hosts']} host(s), "
            f"{counts['failed_rules']} rule(s) failed")
    return {"findings": out_findings, "written_findings": written, "results": results, "hosts": host_ids,
            "run_id": run_id, "note_key": "harden.note_done", "note": note,
            "note_args": {"rules": counts["rules"], "hosts": counts["hosts"], "failed": counts["failed_rules"]},
            "counts": counts}


# ------------------------------------------------------------------------------------------------ CLI

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m axoltek.patch.hardening_rules",
                                 description="Evaluate host hardening rules over credentialed host-config data (offline).")
    ap.add_argument("engagement", nargs="?", help="engagement folder")
    ap.add_argument("--rules-dir", default=None, help="rule folder (default data/hardening)")
    ap.add_argument("--validate-only", action="store_true", help="only check the rule files")
    args = ap.parse_args(argv)
    rdir = Path(args.rules_dir) if args.rules_dir else None
    if args.validate_only:
        try:
            print(f"hardening rules: {len(load_rules(rdir))} valid rule(s)")
        except ValueError as exc:
            print(f"hardening rules invalid: {exc}", file=sys.stderr)
            return 1
        side = validate_rule_sidecars(rdir)
        if side:
            print("hardening rule translations invalid: " + "; ".join(side[:10]), file=sys.stderr)
            return 1
        return 0
    if not args.engagement or not Path(args.engagement).is_dir():
        print(f"engagement folder not found: {args.engagement}", file=sys.stderr)
        return 2
    try:
        res = write_hardening_findings(args.engagement, rules_dir=rdir)
    except ValueError as exc:
        print(f"hardening check not run: {exc}", file=sys.stderr)
        return 1
    print(f"hardening: {len(res['findings'])} finding(s) ({res.get('note', '')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

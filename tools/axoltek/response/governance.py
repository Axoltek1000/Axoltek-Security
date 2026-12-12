# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared governance gates for the respond lane (S-6, DC-1, IR-1, D-7).

These helpers mirror the rules that ``tools/runner/run-engagement.ps1`` applies to
``approvals.json`` (DOM-09 bounded lifecycle, placeholder rejection, distinct Tier-3 signers)
so Python generators can refuse early with the same vocabulary. They never grant anything:
they only read scope/approval files and return (ok, reasons).

Rules implemented here (roadmap section 6 / requirements rows 19-20):
  - Tier 3 needs ``scope.tier3Governance`` enabled, SOC notified and a real change ticket.
  - Tier-3 approvals need ``approvedBy`` and ``cisoSignoffBy`` that are real and distinct.
  - Containment needs two distinct named approvers (two-person rule).
  - The never-auto-touch asset class (domain controllers, backup servers, hypervisors, OT)
    is excluded from every automation path, whatever the approvals say.
  - LLM output is never a trigger and never a source of commands.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

PathLike = Union[str, Path]

# Same placeholder vocabulary as run-engagement.ps1 ($approverPlaceholder / $t3Placeholders).
PLACEHOLDER_RE = re.compile(r"^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME|XXX|N/?A)\b", re.IGNORECASE)
T3_PLACEHOLDERS = {
    "ciso / designated authority",
    "chief information security officer",
    "security administrator",
    "company director 1",
    "company director 2 / ciso",
    "chg-gui-001",
    "chg-prod-9841",
    "operator sign-off",
}

TIER2_MAX_HOURS = 24
TIER3_MAX_HOURS = 4

# Never-auto-touch asset class (project decision, roadmap section 6 question 4).
NEVER_TOUCH_CLASSES = ("domain_controller", "backup_server", "hypervisor", "ot")
_NEVER_TOUCH_ROLE_ALIASES = {
    "domain_controller": ("domain controller", "domain_controller", "dc", "pdc", "rodc", "adds", "ad ds", "tier0-dc"),
    "backup_server": ("backup", "backup server", "backup_server", "veeam", "commvault", "rubrik", "cohesity", "netbackup", "vault"),
    "hypervisor": ("hypervisor", "esxi", "vcenter", "vsphere", "hyper-v", "hyperv", "proxmox", "xenserver", "nutanix", "kvm-host"),
    "ot": ("ot", "ics", "scada", "plc", "hmi", "rtu", "dcs", "bms", "historian", "iot-ot", "safety-system"),
}
_NEVER_TOUCH_NAME_PATTERNS = {
    "domain_controller": re.compile(r"(^|[-_.])(r?o?dc\d*|pdc\d*|adds\d*)([-_.]|$)", re.IGNORECASE),
    "backup_server": re.compile(r"(backup|veeam|vbr|commvault|rubrik|cohesity|netbackup)", re.IGNORECASE),
    "hypervisor": re.compile(r"(esxi|vcenter|vcsa|hyperv|hyper-v|proxmox|pve\d|xen|nutanix)", re.IGNORECASE),
    "ot": re.compile(r"(scada|plc|hmi|rtu|historian|ics[-_]|[-_]ot[-_\d]|bms)", re.IGNORECASE),
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_instant(value: Any) -> Optional[datetime]:
    """Parse a zone-qualified ISO 8601 timestamp; naive or unparsable values return None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt


def load_json(path: PathLike, default: Any = None) -> Any:
    """Read a JSON file tolerantly (BOM allowed). Missing or unreadable -> ``default``."""
    p = Path(path)
    if not p.is_file():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return default


def write_json(path: PathLike, data: Any) -> Path:
    """Write JSON as UTF-8 without BOM, creating parent folders; atomic via a temp file."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    # WEB-3: a unique temp name per writer, so two concurrent writers never share (and truncate)
    # one '<name>.tmp' before os.replace.
    fd, tmp_name = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(p.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        tmp.replace(p)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return p


def is_placeholder(value: Any) -> bool:
    text = str(value or "").strip()
    if not text:
        return True
    if text.lower() in T3_PLACEHOLDERS:
        return True
    if PLACEHOLDER_RE.match(text):
        return True
    if text.endswith("(Operator)") or text.upper().startswith("CHG-ADHOC-"):
        return True
    return False


# ---------------------------------------------------------------------------
# Scope / approvals
# ---------------------------------------------------------------------------

def load_scope(engagement_dir: PathLike, scope_path: Optional[PathLike] = None) -> Dict[str, Any]:
    path = Path(scope_path) if scope_path else Path(engagement_dir) / "scope.json"
    data = load_json(path, default={})
    return data if isinstance(data, dict) else {}


def load_approvals(engagement_dir: PathLike) -> List[Dict[str, Any]]:
    data = load_json(Path(engagement_dir) / "approvals.json", default={})
    if isinstance(data, dict):
        tasks = data.get("tasks") or []
    elif isinstance(data, list):
        tasks = data
    else:
        tasks = []
    return [t for t in tasks if isinstance(t, dict)]


def find_approval(approvals: Sequence[Mapping[str, Any]], task_id: str) -> Optional[Mapping[str, Any]]:
    for entry in approvals:
        if str(entry.get("taskId", "")) == task_id:
            return entry
    return None


def check_tier3_governance(scope: Mapping[str, Any]) -> Tuple[bool, List[str]]:
    """``scope.tier3Governance`` must be enabled, SOC notified and carry a real change ticket."""
    reasons: List[str] = []
    gov = scope.get("tier3Governance") if isinstance(scope, Mapping) else None
    if not isinstance(gov, Mapping):
        return False, ["scope.tier3Governance is missing"]
    if gov.get("enabled") is not True:
        reasons.append("scope.tier3Governance.enabled is not true")
    if gov.get("socNotified") is not True:
        reasons.append("scope.tier3Governance.socNotified is not true")
    if is_placeholder(gov.get("changeWindowTicket")):
        reasons.append("scope.tier3Governance.changeWindowTicket is empty or a placeholder")
    return (not reasons), reasons


def check_approval(
    entry: Optional[Mapping[str, Any]],
    tier: int,
    now: Optional[datetime] = None,
) -> Tuple[bool, List[str]]:
    """Validate one approvals.json entry the way run-engagement.ps1 does (DOM-09)."""
    now = now or utcnow()
    if not entry:
        return False, ["no approval record"]
    reasons: List[str] = []
    if str(entry.get("status", "")) != "APPROVED":
        reasons.append(f"status is '{entry.get('status')}', not APPROVED")
    approved_at = parse_instant(entry.get("approvedAt"))
    expires_at = parse_instant(entry.get("expiresAt"))
    max_h = TIER3_MAX_HOURS if tier == 3 else TIER2_MAX_HOURS
    if approved_at is None:
        reasons.append("approvedAt missing or not zone-qualified")
    elif approved_at > now + timedelta(minutes=5):
        reasons.append("approvedAt is in the future")
    if expires_at is None:
        reasons.append("expiresAt missing or not zone-qualified")
    elif now > expires_at:
        reasons.append("approval has expired")
    if approved_at and expires_at and (expires_at - approved_at).total_seconds() > max_h * 3600 + 60:
        reasons.append(f"approval window exceeds {max_h}h")
    if is_placeholder(entry.get("approvedBy")):
        reasons.append("approvedBy is empty or a placeholder")
    if tier == 3:
        ciso = entry.get("cisoSignoffBy")
        if is_placeholder(ciso):
            reasons.append("cisoSignoffBy is empty or a placeholder")
        elif not person_key(ciso):
            reasons.append("cisoSignoffBy is empty or a placeholder")
        elif same_person(ciso, entry.get("approvedBy", "")):
            reasons.append("approvedBy and cisoSignoffBy must be different people")
    if not is_placeholder(entry.get("approvedBy")) and not person_key(entry.get("approvedBy")):
        reasons.append("approvedBy is empty or a placeholder")
    return (not reasons), reasons


def check_two_person(approvers: Iterable[Any]) -> Tuple[bool, List[str]]:
    """Two-person rule: at least two distinct, real (non-placeholder) approver names."""
    names: List[str] = []
    reasons: List[str] = []
    for a in approvers or []:
        name = a.get("name") if isinstance(a, Mapping) else a
        if is_placeholder(name):
            reasons.append(f"approver '{name}' is empty or a placeholder")
            continue
        norm = person_key(name)
        if not norm:
            reasons.append(f"approver '{name}' is empty or a placeholder")
            continue
        if norm in names:
            reasons.append(f"approver '{name}' is listed twice; two DISTINCT people are required")
            continue
        names.append(norm)
    if len(names) < 2:
        reasons.append(f"two distinct named approvers are required (found {len(names)})")
        return False, reasons
    return True, reasons


SOC_TICKET_KEYS = ("socDeconflictionTicket", "socTicket", "socDeconflictionTicketId")


def soc_ticket_from(entry: Optional[Mapping[str, Any]]) -> str:
    if not entry:
        return ""
    for key in SOC_TICKET_KEYS:
        val = entry.get(key)
        if val and not is_placeholder(val):
            return str(val).strip()
    return ""


def check_soc_ticket(entry: Optional[Mapping[str, Any]]) -> Tuple[bool, List[str]]:
    ticket = soc_ticket_from(entry)
    if not ticket:
        return False, [
            "the approval record carries no SOC deconfliction ticket id "
            f"(one of {', '.join(SOC_TICKET_KEYS)}); refusing attacker-like telemetry without SOC deconfliction"
        ]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/#-]{2,63}", ticket):
        return False, [f"SOC deconfliction ticket id '{ticket}' has an unexpected format"]
    return True, []


# ---------------------------------------------------------------------------
# Never-touch asset class
# ---------------------------------------------------------------------------

def _scope_never_touch(scope: Optional[Mapping[str, Any]]) -> List[str]:
    if not isinstance(scope, Mapping):
        return []
    out: List[str] = []
    for key in ("neverTouchAssets", "neverIsolate", "neverAutoTouch"):
        val = scope.get(key)
        if isinstance(val, list):
            out.extend(str(v).strip().lower() for v in val if str(v).strip())
    return out


def never_touch_class(asset: Union[str, Mapping[str, Any], None], scope: Optional[Mapping[str, Any]] = None) -> Optional[str]:
    """Return the never-touch class an asset belongs to, or None.

    An asset is a hostname string or a dict with any of: name/hostname/host/fqdn/ip,
    role/roles/assetClass/class/type, tags. Classification is deliberately broad: a false
    positive only means a human must act manually, a false negative could isolate a DC.
    """
    # Shared token-based classifier (axoltek.safety.never_touch): the same rule as the patch,
    # remediation, KEV and deception lanes. It honours every flag spelling (neverAutoTouch,
    # never_auto_touch, neverTouch, neverIsolate) and tokenises role/class/tags/type/name, so
    # "domain-controller", "Domain Controller (AD DS)", "vmware-esxi", "ot-ics" all hit.
    from axoltek.safety.never_touch import classify as _shared_classify

    if asset is None:
        return None
    if isinstance(asset, str):
        asset = {"name": asset}
    shared = _shared_classify(asset)
    if shared:
        if shared[0] == "explicit":
            return "operator_flagged"
        return "backup_server" if shared[0] == "backup" else shared[0]
    # Legacy exact-alias and name-regex passes kept as additive fallbacks (see below).
    names = [str(asset.get(k, "")).strip() for k in ("name", "hostname", "host", "fqdn", "ip", "id") if asset.get(k)]
    labels: List[str] = []
    for k in ("role", "roles", "assetClass", "class", "type", "tags", "category"):
        v = asset.get(k)
        if isinstance(v, (list, tuple)):
            labels.extend(str(x).strip().lower() for x in v)
        elif v:
            labels.append(str(v).strip().lower())
    if asset.get("neverTouch") is True or asset.get("neverIsolate") is True:
        return "operator_flagged"
    for cls in NEVER_TOUCH_CLASSES:
        if cls in labels or any(alias in labels for alias in _NEVER_TOUCH_ROLE_ALIASES[cls]):
            return cls
    # Legacy raw-substring name regexes, kept as an extra OR-ed pass so containment is never
    # less strict than before (xenhost01, lineplc07, vbrproxy01, corpbms01 ...). Only two
    # known-absurd hits are narrowed: "ics" must start a token ("graphics-01" is not OT) and
    # "rtu" must not sit inside "virtual". Opaque ids (uuid, cloud instance ids, long hex) are
    # scrubbed first: a uuid segment "-dc25-" is not a domain controller.
    # The random suffix of an OS default name (DESKTOP-PLC3AWD) is likewise not a role marker.
    from axoltek.safety.never_touch import _DEFAULT_NAME_RE as _nt_default
    from axoltek.safety.never_touch import _scrub_opaque as _nt_scrub

    legacy_names = []
    for n in names:
        low = n.lower()
        dm = _nt_default.match(low)
        if dm:
            low = low[:dm.start(1)] + low[dm.end(1):]
        legacy_names.append(_nt_scrub(low))
    legacy_ot = re.compile(r"(scada|plc|hmi|(?<!vi)rtu(?!al)|historian|(^|[^a-z0-9])ics[-_]|[-_]ot[-_\d]|bms)",
                           re.IGNORECASE)
    for cls in NEVER_TOUCH_CLASSES:
        pat = legacy_ot if cls == "ot" else _NEVER_TOUCH_NAME_PATTERNS[cls]
        if any(pat.search(n) for n in legacy_names):
            return cls
    listed = _scope_never_touch(scope)
    if listed and any(n.lower() in listed for n in names):
        return "scope_never_touch_list"
    return None


# ---------------------------------------------------------------------------
# Org-owned / public checks
# ---------------------------------------------------------------------------

def in_scope_domains(scope: Mapping[str, Any]) -> List[str]:
    vals = scope.get("inScopeDomains") if isinstance(scope, Mapping) else None
    out = []
    for v in vals or []:
        s = str(v).strip().lower().lstrip("*.").rstrip(".")
        if s:
            out.append(s)
    return out


def is_org_owned_host(host: str, scope: Mapping[str, Any]) -> bool:
    """True when ``host`` equals or is a subdomain of a ``scope.inScopeDomains`` entry."""
    h = str(host or "").strip().lower().rstrip(".")
    if not h or not re.fullmatch(r"[a-z0-9.-]+", h):
        return False
    for d in in_scope_domains(scope):
        if h == d or h.endswith("." + d):
            return True
    return False


def host_in_scope(host: str, scope: Mapping[str, Any]) -> Tuple[bool, str]:
    """Scope check for hosts the respond lane connects to (outOfScope always wins).

    IP literal: inside inScopeCidrs or listed in inScopeHosts. Name: listed in inScopeHosts or
    under inScopeDomains. Missing scope -> refused (fail closed).
    """
    import ipaddress

    if not isinstance(scope, Mapping) or not scope:
        return False, "scope.json is missing (fail closed)"
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return False, "empty host"
    out_items = [str(x).strip().lower() for x in scope.get("outOfScope") or []]
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = None
    for o in out_items:
        if ip is not None:
            try:
                if ip in ipaddress.ip_network(o, strict=False):
                    return False, f"{h} is out of scope ({o})"
            except ValueError:
                pass
        elif h == o or h.endswith("." + o):
            return False, f"{h} is out of scope ({o})"
    hosts = [str(x).strip().lower() for x in scope.get("inScopeHosts") or []]
    if h in hosts:
        return True, ""
    if ip is not None:
        for c in scope.get("inScopeCidrs") or []:
            try:
                if ip in ipaddress.ip_network(str(c), strict=False):
                    return True, ""
            except ValueError:
                continue
        return False, f"{h} is not inside scope.inScopeCidrs / inScopeHosts"
    if is_org_owned_host(h, scope):
        return True, ""
    return False, f"{h} is not inside scope.inScopeHosts / inScopeDomains"


_LLM_ORIGIN_RE = re.compile(
    r"\b(llm|ai|gpt|chatgpt|claude|ollama|openai|anthropic|gemini|copilot|ai[-_ ]synthesis|llm[-_ ]output)\b")
# Letter-bounded (digits, ':', '.', '_' and '-' all count as separators) so model tags such as
# "llama3.2:3b", "gpt4", "claude3", "qwen2.5", "deepseek-r1" and "remediation_agent" are caught.
_LLM_ORIGIN_LOOSE_RE = re.compile(
    r"(?<![a-z])(llm|llms|ai|gpt|chatgpt|claude|ollama|openai|anthropic|gemini|copilot|llama|mistral|mixtral|"
    r"qwen|deepseek|phi|gemma|grok|cohere|command[-_ ]?r|bard|bedrock|vertex|huggingface|hf|lmstudio|"
    r"assistant|agent|agentic|chatbot|bot|model|genai|synthesis|remediation[-_ ]?agent)(?![a-z])")


def llm_origin(value: Any, *, loose: bool = True) -> bool:
    """True when a trigger/signal claims to originate from an LLM or AI synthesis.

    This is a DENYLIST and therefore only an extra layer: the authoritative gates are the
    allowlists ``is_human_origin`` (who may trigger containment) and ``is_detector_source``
    (which signal sources count). Anything not on those allowlists is refused / not counted.
    """
    text = str(value or "").strip().lower()
    if not text:
        return False
    # ``loose=False`` keeps only the original word-bounded vocabulary, for free-text fields such
    # as a signal ``kind`` ("user-agent-anomaly" is a detection, not an agent origin).
    return bool(_LLM_ORIGIN_RE.search(text) or (loose and _LLM_ORIGIN_LOOSE_RE.search(text)))


# Explicit model / AI-product tags only (letter-bounded so "llama3.2:3b", "gpt4", "claude3",
# "qwen2.5", "deepseek-r1", "GPT-4o assistant" match). Unlike the loose denylist it carries no
# generic words (agent, bot, model, phi, hf, vertex, bedrock, synthesis), so real detector names
# such as "elastic-agent", "wazuh-agent", "datadog-agent", "cloudflare-bot-management" and
# "phi-dlp" are not mistaken for LLM output. Used on signal source/origin and human-trigger names,
# where the allowlists decide what counts and this check only adds a hard "never AI" layer.
_LLM_MODEL_TAG_RE = re.compile(
    r"(?<![a-z])(llm|llms|gpt|chatgpt|claude|ollama|openai|anthropic|gemini|copilot|llama|mistral|mixtral|"
    r"qwen|deepseek|gemma|grok|chatbot|genai|lmstudio|huggingface|assistant|remediation[-_ ]?agent|"
    r"ai[-_ ]synthesis|llm[-_ ]output)(?![a-z])")


def llm_model_tag(value: Any) -> bool:
    """True when ``value`` names an LLM/AI model or product (strict denylist + explicit model tags)."""
    text = unicodedata.normalize("NFKC", str(value or "")).strip().lower()
    if not text:
        return False
    return bool(_LLM_ORIGIN_RE.search(text) or _LLM_MODEL_TAG_RE.search(text))


def llm_named_identity(value: Any) -> bool:
    """True when a PERSON field (e.g. ``human_trigger.by``) names an LLM/AI model or product.

    Uses only the explicit model-tag vocabulary (no bare "ai", "phi", "bot"...), so human names
    such as "Ai Tanaka" or "Phi Nguyen" are not refused while "llama3.2:3b", "claude" and
    "GPT-4o assistant" are."""
    text = unicodedata.normalize("NFKC", str(value or "")).strip().lower()
    return bool(text) and bool(_LLM_MODEL_TAG_RE.search(text))


def is_human_name(value: Any, scope: Optional[Mapping[str, Any]] = None) -> bool:
    """A real, named human: non-placeholder, non-empty person key, not an LLM/AI model name,
    not a bare origin token ("human"/"operator") and not a configured detector name."""
    if is_placeholder(value) or llm_named_identity(value):
        return False
    key = person_key(value)
    if not key or key in HUMAN_ORIGINS:
        return False
    return key not in {person_key(d) for d in detector_sources(scope)}


# Allowlist: the only request/trigger origins that may start containment (case-insensitive, exact).
HUMAN_ORIGINS = ("human", "operator")

# Allowlist: data-driven default set of detector signal sources (exact, case-insensitive) that may
# count toward the >= 2 independent-signal threshold. Extend per engagement with
# ``scope.containmentSignalSources`` (a list of extra detector names). Never an LLM/AI name.
DEFAULT_DETECTOR_SOURCES = (
    # generic detector classes
    "edr", "xdr", "siem", "soar-alert", "waf", "ids", "ips", "nids", "hids", "ndr", "dlp", "casb",
    "honeytoken", "honeypot", "canary", "canarytoken", "deception", "fim", "av", "antivirus",
    "email-gateway", "proxy", "firewall", "dns-firewall", "itdr", "ueba", "uba", "user-report",
    # common products
    "sentinel", "microsoft-sentinel", "defender", "defender-for-endpoint", "defender-for-identity",
    "defender-for-office", "defender-for-cloud", "defender-for-cloud-apps", "mde", "mdi", "mdo",
    "entra-id-protection", "entra-id", "azure-ad-identity-protection", "crowdstrike", "falcon",
    "sentinelone", "carbon-black", "cortex-xdr", "sophos", "trend-micro", "elastic", "elastic-security",
    "splunk", "splunk-es", "qradar", "chronicle", "sumo-logic", "wazuh", "ossec", "suricata", "zeek",
    "snort", "sysmon", "velociraptor", "osquery", "guardduty", "cloudtrail", "security-hub",
    "aws-guardduty", "gcp-scc", "okta", "okta-threatinsight", "cloudflare-waf", "aws-waf",
    "thinkst-canary", "axoltek-honeytoken", "axoltek-deception", "axoltek-detect",
    "elastic-agent", "wazuh-agent",
)

# Several allowlisted names are aliases of ONE product; two alerts from the same product are one
# source, not two. ``detector_id`` maps an alias to its canonical product id before de-duplication.
DETECTOR_ALIASES = {
    "defender": "defender-for-endpoint", "mde": "defender-for-endpoint",
    "mdi": "defender-for-identity", "mdo": "defender-for-office",
    "sentinel": "microsoft-sentinel",
    "falcon": "crowdstrike",
    "elastic-security": "elastic", "elastic-agent": "elastic",
    "splunk-es": "splunk",
    "guardduty": "aws-guardduty",
    "azure-ad-identity-protection": "entra-id-protection",
    "okta-threatinsight": "okta",
    "wazuh-agent": "wazuh",
    "canarytoken": "canary", "thinkst-canary": "canary",
}


def detector_id(value: Any) -> str:
    """Canonical product id for a detector source name (aliases collapse to one id)."""
    text = str(value or "").strip().lower()
    return DETECTOR_ALIASES.get(text, text)


def is_human_origin(value: Any) -> bool:
    """Allowlist check: True only for an exact (case-insensitive) human/operator origin."""
    text = str(value if value is not None else "").strip().lower()
    return text in HUMAN_ORIGINS and not llm_origin(text)


def detector_sources(scope: Optional[Mapping[str, Any]] = None) -> Tuple[str, ...]:
    """Default detector allowlist plus ``scope.containmentSignalSources`` (LLM-like names dropped)."""
    extra: List[str] = []
    if isinstance(scope, Mapping):
        raw = scope.get("containmentSignalSources")
        if isinstance(raw, (list, tuple)):
            for x in raw:
                t = str(x or "").strip().lower()
                # Explicit model tags only: an operator may allowlist e.g. "elastic-agent".
                if t and not llm_model_tag(t) and t not in HUMAN_ORIGINS:
                    extra.append(t)
    return tuple(dict.fromkeys(list(DEFAULT_DETECTOR_SOURCES) + extra))


def is_detector_source(value: Any, scope: Optional[Mapping[str, Any]] = None) -> bool:
    """Allowlist check: True only when ``value`` exactly names a configured detector."""
    text = str(value or "").strip().lower()
    return bool(text) and not llm_model_tag(text) and text in detector_sources(scope)


def person_key(value: Any) -> str:
    """Canonical identity key for "same person" comparisons (approver vs CISO, two-person rule).

    One rule everywhere (Python, Invoke-SafeScan.ps1, invoke-safescan.sh, run-engagement.ps1,
    gui_server.py, easy-run.ps1): NFKC-normalise (so fullwidth / compatibility forms such as
    fullwidth "Jane Doe" fold to plain "Jane Doe"), casefold, then drop every character that is not a letter
    or digit, so "Jane Doe" == "jane  doe" == "Jane.Doe" == "JaneDoe". An empty key means "no real
    name" and every caller must treat it as missing / a placeholder.
    """
    text = unicodedata.normalize("NFKC", str(value or "")).casefold()
    return "".join(ch for ch in unicodedata.normalize("NFKC", text) if ch.isalnum())


def same_person(a: Any, b: Any) -> bool:
    """True when two approver names normalise to the same person (empty keys count as same)."""
    return person_key(a) == person_key(b)

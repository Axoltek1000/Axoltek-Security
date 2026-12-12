# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Agentic Intrusion Sigma pack: loader, validator, evaluator and SIEM emitter (roadmap D-1).

The rule content lives as data in ``data/detections/agentic/*.yml`` (behaviour and velocity
rules) and ``data/detections/agentic/hunting/*.yml`` (low-confidence hunting leads that
expire 90 days after their ``date``). This module:

  * loads the pack with the dependency-free YAML subset loader (:mod:`.yamlish`);
  * validates every rule (required Sigma fields, UUIDv5 id consistent with
    :func:`axoltek.detections.sigma.agentic_rule_uuid`, ATT&CK tags, level, status, the
    ``axoltek`` metadata block and hunting expiry);
  * augments egress rules with ``data/intel-cache/egress-categories.json`` when the intel
    lane has produced it (absent or malformed file => built-in lists only, never a crash);
  * evaluates rules and Sigma v2 correlations offline over normalised events
    (:mod:`.matcher`) and turns alerts into findings with ``counter_ids``/``mandiant_layer``;
  * emits Microsoft Sentinel KQL and Splunk SPL. Simple single-selection Windows rules can
    be routed through the existing :mod:`axoltek.detections.transpiler` (``prefer_legacy``);
    everything else uses the full emitter here, which understands filters, quantifiers,
    modifiers and correlations.

Detection content only: nothing here executes, deploys or connects to anything.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from axoltek.detections import matcher, yamlish
from axoltek.detections.sigma import agentic_rule_uuid
from axoltek.detections.transpiler import transpile_to_kql, transpile_to_spl

log = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PACK_DIR = REPO_ROOT / "data" / "detections" / "agentic"
DEFAULT_EGRESS_CATEGORIES = REPO_ROOT / "data" / "intel-cache" / "egress-categories.json"

HUNTING_TTL_DAYS = 90
VALID_LEVELS = ("informational", "low", "medium", "high", "critical")
VALID_STATUS = ("stable", "test", "experimental", "deprecated", "unsupported")
_TAG_RE = re.compile(r"^(attack\.(t\d{4}(\.\d{3})?|[a-z_]+)|cve\.\d{4}-\d+|car\.[\w.-]+|tlp\.\w+|detection\.\w+)$")
_COUNTER_RE = re.compile(r"^C(0[1-9]|1\d|2[01])$")
_EGRESS_FIELDS = ("QueryName|endswith", "DestinationHostname|endswith")
_CATEGORY_ALIASES = {"ai_api": "llm_api", "llm": "llm_api", "ai": "llm_api",
                     "oast_callback": "oast", "webhooks": "webhook", "tunnels": "tunnel"}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class PackRule:
    name: str
    doc: Dict[str, Any]
    path: Path
    kind: str  # "base" | "correlation"
    tier: str  # "behaviour" | "hunting"
    expires: Optional[str] = None

    @property
    def rule_id(self) -> str:
        return str(self.doc.get("id", ""))

    @property
    def meta(self) -> Dict[str, Any]:
        m = self.doc.get("axoltek")
        return m if isinstance(m, dict) else {}


@dataclass
class AgenticPack:
    rules: List[PackRule] = field(default_factory=list)
    expired: List[PackRule] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    egress_source: str = "built-in"

    def by_name(self) -> Dict[str, Dict[str, Any]]:
        lookup: Dict[str, Dict[str, Any]] = {}
        for r in self.rules:
            lookup[r.name] = r.doc
            if r.rule_id:
                lookup[r.rule_id] = r.doc
        return lookup

    def get(self, name: str) -> Optional[PackRule]:
        for r in self.rules:
            if r.name == name:
                return r
        return None

    def summary(self) -> Dict[str, Any]:
        return {
            "rules": len(self.rules),
            "base": sum(1 for r in self.rules if r.kind == "base"),
            "correlation": sum(1 for r in self.rules if r.kind == "correlation"),
            "hunting": sum(1 for r in self.rules if r.tier == "hunting"),
            "expired_hunting": [r.name for r in self.expired],
            "errors": list(self.errors),
            "egress_source": self.egress_source,
        }


# ---------------------------------------------------------------------------
# Egress categories (intel lane contract, optional)
# ---------------------------------------------------------------------------

def _norm_domain(d: Any) -> str:
    s = str(d or "").strip().lower()
    while s.startswith(("*.", ".")):
        s = s[2:] if s.startswith("*.") else s[1:]
    return s


def _norm_category(c: Any) -> str:
    s = str(c or "").strip().lower().replace("-", "_").replace(" ", "_")
    return _CATEGORY_ALIASES.get(s, s)


def load_egress_categories(path: Optional[Union[str, Path]] = None) -> Dict[str, List[str]]:
    """Load ``egress-categories.json`` produced by the intel lane.

    Accepted shapes (all optional; anything else => ``{}``):
      * ``{"categories": {"webhook": ["webhook.site", ...], ...}}``
      * ``{"categories": {"webhook": {"domains": [...]}}}``
      * ``{"items": [{"domain": "webhook.site", "category": "webhook"}, ...]}``
      * ``{"webhook": [...], "oast": [...]}``
    """
    p = Path(path) if path else DEFAULT_EGRESS_CATEGORIES
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        log.warning("egress categories unreadable (%s): %s", p, exc)
        return {}
    out: Dict[str, List[str]] = {}

    def add(cat: Any, dom: Any) -> None:
        d = _norm_domain(dom)
        # Mid-pattern globs (intel's label-wise "bedrock-runtime.*.amazonaws.com") have no
        # suffix-match equivalent here and would become literal strings in KQL/SPL; skip them.
        if not d or "/" in d or " " in d or "*" in d:
            return
        lst = out.setdefault(_norm_category(cat), [])
        if d not in lst:
            lst.append(d)

    if not isinstance(data, dict):
        return {}
    cats = data.get("categories", None)
    if isinstance(cats, dict):
        for cat, val in cats.items():
            if isinstance(val, dict):
                val = val.get("domains") or val.get("items") or []
            if isinstance(val, list):
                for d in val:
                    add(cat, d.get("domain") if isinstance(d, dict) else d)
    items = data.get("items")
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict):
                add(it.get("category"), it.get("domain") or it.get("pattern") or it.get("host"))
    if cats is None and items is None:
        for cat, val in data.items():
            if isinstance(val, list):
                for d in val:
                    add(cat, d)
    return out


def augment_egress(doc: Dict[str, Any], categories: Dict[str, List[str]]) -> int:
    """Extend egress selections in *doc* in place; returns the number of domains added."""
    meta = doc.get("axoltek") or {}
    wanted = [_norm_category(c) for c in (meta.get("egress_categories") or [])]
    if not wanted or not categories:
        return 0
    extra: List[str] = []
    for c in wanted:
        for d in categories.get(c, []):
            if d not in extra:
                extra.append(d)
    added = 0
    det = doc.get("detection") or {}
    for key, search in det.items():
        if not isinstance(search, dict):
            continue
        for fkey in _EGRESS_FIELDS:
            if fkey in search:
                cur = search[fkey]
                cur_list = cur if isinstance(cur, list) else [cur]
                lowered = {str(v).lower() for v in cur_list}
                for d in extra:
                    if d not in lowered:
                        cur_list.append(d)
                        lowered.add(d)
                        added += 1
                search[fkey] = cur_list
    return added


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def _parse_date(v: Any) -> Optional[date]:
    try:
        return datetime.strptime(str(v).strip(), "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def validate_rule(doc: Any) -> List[str]:
    """Return a list of human-readable validation errors (empty = valid)."""
    errs: List[str] = []
    if not isinstance(doc, dict):
        return ["rule document is not a mapping"]
    name = doc.get("name") or "<unnamed>"
    for key in ("title", "id", "name", "status", "description", "author", "date", "level", "tags"):
        if not doc.get(key):
            errs.append(f"{name}: missing '{key}'")
    if doc.get("name") and doc.get("id") and doc["id"] != agentic_rule_uuid(doc["name"]):
        errs.append(f"{name}: id is not uuid5(SIGMA_NAMESPACE, 'axoltek:agentic:{doc['name']}')")
    if doc.get("level") and doc["level"] not in VALID_LEVELS:
        errs.append(f"{name}: invalid level {doc['level']}")
    if doc.get("status") and doc["status"] not in VALID_STATUS:
        errs.append(f"{name}: invalid status {doc['status']}")
    if _parse_date(doc.get("date")) is None:
        errs.append(f"{name}: date must be YYYY-MM-DD")
    tags = doc.get("tags") or []
    if not isinstance(tags, list) or not any(str(t).startswith("attack.t") for t in tags):
        errs.append(f"{name}: needs at least one ATT&CK technique tag")
    for t in tags if isinstance(tags, list) else []:
        if not _TAG_RE.match(str(t)):
            errs.append(f"{name}: malformed tag {t}")
    fps = doc.get("falsepositives")
    if not isinstance(fps, list) or not fps:
        errs.append(f"{name}: falsepositives must be a non-empty list")
    if "correlation" in doc:
        corr = doc["correlation"]
        if not isinstance(corr, dict):
            errs.append(f"{name}: correlation must be a mapping")
        else:
            if corr.get("type") not in ("event_count", "value_count", "temporal"):
                errs.append(f"{name}: unsupported correlation type {corr.get('type')}")
            if not corr.get("rules"):
                errs.append(f"{name}: correlation.rules missing")
            try:
                matcher.parse_timespan(corr.get("timespan", ""))
            except matcher.SigmaMatchError:
                errs.append(f"{name}: invalid correlation.timespan")
            if not isinstance(corr.get("condition"), dict):
                errs.append(f"{name}: correlation.condition must be a mapping")
            elif corr.get("type") == "value_count" and not corr["condition"].get("field"):
                errs.append(f"{name}: value_count needs condition.field")
    else:
        if not isinstance(doc.get("logsource"), dict) or not doc["logsource"]:
            errs.append(f"{name}: missing logsource")
        det = doc.get("detection")
        if not isinstance(det, dict) or "condition" not in det:
            errs.append(f"{name}: detection needs a condition")
        else:
            try:
                matcher.match_event(doc, {})
            except matcher.SigmaMatchError as exc:
                errs.append(f"{name}: condition error: {exc}")
            for sname, search in det.items():
                if sname == "condition":
                    continue
                for s in (search if isinstance(search, list) else [search]):
                    if not isinstance(s, dict):
                        continue
                    for key, val in s.items():
                        if "|re" in key:
                            for v in val if isinstance(val, list) else [val]:
                                try:
                                    re.compile(str(v))
                                except re.error as exc:
                                    errs.append(f"{name}: invalid regex in {key}: {exc}")
    meta = doc.get("axoltek")
    if not isinstance(meta, dict):
        errs.append(f"{name}: missing axoltek metadata block")
    else:
        if meta.get("tier") not in ("behaviour", "hunting"):
            errs.append(f"{name}: axoltek.tier must be behaviour|hunting")
        cids = meta.get("counter_ids") or []
        if not isinstance(cids, list) or not cids or not all(_COUNTER_RE.match(str(c)) for c in cids):
            errs.append(f"{name}: axoltek.counter_ids must list C01..C21")
        if meta.get("mandiant_layer") not in (1, 2, 3, 4, 5):
            errs.append(f"{name}: axoltek.mandiant_layer must be 1..5")
        if meta.get("verification") not in ("V", "S", "U"):
            errs.append(f"{name}: axoltek.verification must be V|S|U")
        if meta.get("tier") == "hunting":
            exp = _parse_date(meta.get("expires"))
            start = _parse_date(doc.get("date"))
            if exp is None:
                errs.append(f"{name}: hunting rules need axoltek.expires (YYYY-MM-DD)")
            elif start is not None and exp > start + timedelta(days=HUNTING_TTL_DAYS):
                errs.append(f"{name}: hunting expiry exceeds {HUNTING_TTL_DAYS} days")
    return errs


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _today(today: Optional[Union[date, str]]) -> date:
    if isinstance(today, date):
        return today
    if isinstance(today, str):
        d = _parse_date(today)
        if d:
            return d
    return datetime.now(timezone.utc).date()


def load_pack(
    pack_dir: Optional[Union[str, Path]] = None,
    egress_categories_path: Optional[Union[str, Path]] = None,
    include_hunting: bool = True,
    today: Optional[Union[date, str]] = None,
) -> AgenticPack:
    """Load, validate and (optionally) augment the Agentic Intrusion pack."""
    root = Path(pack_dir) if pack_dir else DEFAULT_PACK_DIR
    pack = AgenticPack()
    if not root.is_dir():
        pack.errors.append(f"pack directory not found: {root}")
        return pack
    categories = load_egress_categories(egress_categories_path)
    if categories:
        pack.egress_source = str(egress_categories_path or DEFAULT_EGRESS_CATEGORIES)
    now = _today(today)
    files = sorted(root.glob("*.yml"))
    if include_hunting and (root / "hunting").is_dir():
        files += sorted((root / "hunting").glob("*.yml"))
    seen: Dict[str, Path] = {}
    for path in files:
        try:
            docs = yamlish.load_all(path.read_text(encoding="utf-8"))
        except (OSError, yamlish.YamlishError) as exc:
            pack.errors.append(f"{path.name}: {exc}")
            continue
        for doc in docs:
            errs = validate_rule(doc)
            if errs:
                pack.errors.extend(f"{path.name}: {e}" for e in errs)
                continue
            name = doc["name"]
            if name in seen:
                pack.errors.append(f"{path.name}: duplicate rule name {name} (also in {seen[name].name})")
                continue
            seen[name] = path
            meta = doc.get("axoltek") or {}
            if categories:
                augment_egress(doc, categories)
            rule = PackRule(
                name=name, doc=doc, path=path,
                kind="correlation" if "correlation" in doc else "base",
                tier=meta.get("tier", "behaviour"), expires=meta.get("expires"),
            )
            if rule.tier == "hunting":
                exp = _parse_date(rule.expires)
                if exp is not None and exp < now:
                    log.warning("hunting rule %s expired on %s; skipped", name, rule.expires)
                    pack.expired.append(rule)
                    continue
            pack.rules.append(rule)
    # correlation references must resolve
    names = {r.name for r in pack.rules} | {r.rule_id for r in pack.rules}
    for r in pack.rules:
        if r.kind == "correlation":
            refs = r.doc["correlation"].get("rules") or []
            for ref in refs if isinstance(refs, list) else [refs]:
                if ref not in names:
                    pack.errors.append(f"{r.path.name}: {r.name} references unknown rule {ref}")
    return pack


# ---------------------------------------------------------------------------
# Evaluation -> alerts -> findings
# ---------------------------------------------------------------------------

def _iso(epoch: Optional[float]) -> Optional[str]:
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def evaluate_pack(pack: AgenticPack, events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Run every rule over *events*. Informational base rules (correlation building blocks)
    do not alert on their own."""
    evs = list(events)
    lookup = pack.by_name()
    alerts: List[Dict[str, Any]] = []
    for r in pack.rules:
        meta = r.meta
        common = {
            "rule_name": r.name, "rule_id": r.rule_id, "title": r.doc.get("title"),
            "level": r.doc.get("level"), "tier": r.tier, "kind": r.kind,
            "counter_ids": list(meta.get("counter_ids") or []),
            "mandiant_layer": meta.get("mandiant_layer"),
            "verification": meta.get("verification", "U"),
            "tags": list(r.doc.get("tags") or []),
        }
        if r.tier == "hunting":
            common["hunting_lead"] = True
            common["expires"] = r.expires
        if r.kind == "correlation":
            for hit in matcher.evaluate_correlation(r.doc, lookup, evs):
                a = dict(common)
                a.update({"group": hit["group"], "value": hit["value"], "event_count": hit["event_count"],
                          "first_seen": _iso(hit["first_epoch"]), "last_seen": _iso(hit["last_epoch"])})
                alerts.append(a)
        else:
            if r.doc.get("level") == "informational":
                continue
            matched = [e for e in evs if matcher.match_event(r.doc, e)]
            if matched:
                epochs = [t for t in (matcher.event_epoch(e) for e in matched) if t is not None]
                a = dict(common)
                a.update({"group": {}, "value": float(len(matched)), "event_count": len(matched),
                          "first_seen": _iso(min(epochs)) if epochs else None,
                          "last_seen": _iso(max(epochs)) if epochs else None})
                alerts.append(a)
    return alerts


_SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
             "informational": "Info"}


def alerts_to_findings(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Shape alerts as ``findings/agentic-detections.json``."""
    items = []
    for a in alerts:
        items.append({
            "check_id": f"D1-{a['rule_name']}",
            "title": a["title"],
            "severity": _SEVERITY.get(str(a.get("level")), "Medium"),
            "tier": a["tier"],
            "hunting_lead": bool(a.get("hunting_lead")),
            "expires": a.get("expires"),
            "rule_id": a["rule_id"],
            "group": a.get("group") or {},
            "event_count": a.get("event_count", 0),
            "first_seen": a.get("first_seen"),
            "last_seen": a.get("last_seen"),
            "counter_ids": a.get("counter_ids") or [],
            "mandiant_layer": a.get("mandiant_layer"),
            "verification": a.get("verification", "U"),
            "tags": a.get("tags") or [],
        })
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "items": items}


# ---------------------------------------------------------------------------
# SIEM emitters
# ---------------------------------------------------------------------------

_CT_MAP = {"eventName": "EventName", "eventSource": "EventSource", "errorCode": "ErrorCode",
           "errorMessage": "ErrorMessage", "awsRegion": "AWSRegion",
           "userIdentity.arn": "UserIdentityArn", "userIdentity.type": "UserIdentityType",
           "sourceIPAddress": "SourceIpAddress", "userAgent": "UserAgent"}
_AZ_ACT_MAP = {"operationName": "OperationNameValue", "caller": "Caller",
               "status": "ActivityStatusValue", "resourceId": "ResourceId",
               "callerIpAddress": "CallerIpAddress"}


def _logsource_profile(logsource: Dict[str, Any]) -> Dict[str, Any]:
    product = str(logsource.get("product", "")).lower()
    service = str(logsource.get("service", "")).lower()
    category = str(logsource.get("category", "")).lower()
    if product == "aws":
        return {"kql": "AWSCloudTrail", "kmap": _CT_MAP, "kjson": ("requestParameters.", "RequestParameters"),
                "spl": "index=aws sourcetype=aws:cloudtrail", "smap": {}}
    if product == "azure" and service == "activitylogs":
        return {"kql": "AzureActivity", "kmap": _AZ_ACT_MAP, "spl": 'index=azure sourcetype="mscs:azure:eventhub"', "smap": {}}
    if product == "azure" and service == "signinlogs":
        return {"kql": "SigninLogs", "kmap": {}, "spl": 'index=azure sourcetype="azure:aad:signin"', "smap": {}}
    if product == "mysql":
        return {"kql": "MySQLAudit_CL", "kmap": {}, "spl": "index=mysql sourcetype=mysql:audit", "smap": {}}
    if product == "windows" and service == "security":
        return {"kql": "SecurityEvent", "kmap": {}, "spl": 'index=wineventlog source="XmlWinEventLog:Security"',
                "smap": {"EventID": "EventCode"}}
    if product == "windows" and service == "ldap_debug":
        return {"kql": 'Event\n| where Source == "Microsoft-Windows-LDAP-Client"', "kmap": {},
                "spl": 'index=wineventlog source="XmlWinEventLog:Microsoft-Windows-LDAP-Client/Debug"',
                "smap": {"EventID": "EventCode"}}
    if category in ("process_creation", "file_event", "network_connection", "dns_query"):
        # Sysmon-shaped data; KQL assumes the community/ASIM "Sysmon" parser function.
        return {"kql": f'Sysmon\n| where EventCategory == "{category}"', "kmap": {},
                "spl": 'index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"',
                "smap": {"EventID": "EventCode"}}
    return {"kql": "SecurityEvent", "kmap": {}, "spl": "index=main", "smap": {}}


def _kql_str(v: Any) -> str:
    return '@"' + str(v).replace('"', '""') + '"'


def _spl_str(v: Any) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _wild_regex(v: str) -> str:
    return "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in v)


def _kql_field(field_name: str, prof: Dict[str, Any]) -> str:
    kmap = prof.get("kmap") or {}
    if field_name in kmap:
        return kmap[field_name]
    kjson = prof.get("kjson")
    if kjson and field_name.startswith(kjson[0]):
        path = field_name[len(kjson[0]):]
        return f"tostring(parse_json({kjson[1]}).{path})"
    if "." in field_name:
        head, _, tail = field_name.partition(".")
        return f"tostring(parse_json({head}).{tail})"
    return field_name


def _spl_field(field_name: str, prof: Dict[str, Any]) -> str:
    return "'" + (prof.get("smap") or {}).get(field_name, field_name) + "'"


def _kql_term(f: str, v: Any, mods: List[str]) -> str:
    if v is None:
        return f"isempty({f})"
    for op, sym in (("gte", ">="), ("gt", ">"), ("lte", "<="), ("lt", "<")):
        if op in mods:
            return f"toreal({f}) {sym} {v}"
    if "cidr" in mods:
        return f"ipv4_is_in_range({f}, {_kql_str(v)})"
    if "re" in mods:
        return f"{f} matches regex {_kql_str(v)}"
    s = str(v)
    if "contains" in mods:
        return f"{f} contains {_kql_str(s)}"
    if "startswith" in mods:
        return f"{f} startswith {_kql_str(s)}"
    if "endswith" in mods:
        return f"{f} endswith {_kql_str(s)}"
    if isinstance(v, int) and not isinstance(v, bool):
        return f"toint({f}) == {v}"
    if "*" in s or "?" in s:
        return f"{f} matches regex {_kql_str('(?i)^' + _wild_regex(s) + '$')}"
    return f"{f} =~ {_kql_str(s)}"


def _spl_term(f: str, v: Any, mods: List[str]) -> str:
    if v is None:
        return f"isnull({f})"
    for op, sym in (("gte", ">="), ("gt", ">"), ("lte", "<="), ("lt", "<")):
        if op in mods:
            return f"tonumber({f}){sym}{v}"
    if "cidr" in mods:
        return f"cidrmatch({_spl_str(v)}, {f})"
    if "re" in mods:
        return f"match({f}, {_spl_str(v)})"
    s = str(v)
    if isinstance(v, int) and not isinstance(v, bool) and not mods:
        return f"tonumber({f})=={v}"
    body = _wild_regex(s)
    if "contains" in mods:
        rx = body
    elif "startswith" in mods:
        rx = "^" + body
    elif "endswith" in mods:
        rx = body + "$"
    else:
        rx = "^" + body + "$"
    return f"match({f}, {_spl_str('(?i)' + rx)})"


def _render_search(search: Any, prof: Dict[str, Any], lang: str) -> str:
    AND, OR = (" and ", " or ") if lang == "kql" else (" AND ", " OR ")
    if isinstance(search, list):
        return "(" + OR.join(_render_search(s, prof, lang) for s in search) + ")"
    parts = []
    for key, val in search.items():
        fname, *mods = key.split("|")
        mods = [m.lower() for m in mods]
        f = _kql_field(fname, prof) if lang == "kql" else _spl_field(fname, prof)
        term = _kql_term if lang == "kql" else _spl_term
        if "exists" in mods:
            want = bool(val)
            if lang == "kql":
                parts.append(f"isnotempty({f})" if want else f"isempty({f})")
            else:
                parts.append(f"isnotnull({f})" if want else f"isnull({f})")
            continue
        vals = val if isinstance(val, list) else [val]
        joiner = AND if "all" in mods else OR
        terms = [term(f, v, mods) for v in vals]
        parts.append(terms[0] if len(terms) == 1 else "(" + joiner.join(terms) + ")")
    return "(" + AND.join(parts) + ")" if len(parts) > 1 else (parts[0] if parts else "true()")


def _render_condition(cond: str, searches: Dict[str, Any], prof: Dict[str, Any], lang: str) -> str:
    tokens = matcher._tokenize(cond)
    kw = {"and": " and ", "or": " or ", "not": "not"} if lang == "kql" else {"and": " AND ", "or": " OR ", "not": "NOT"}
    pos = [0]

    def peek() -> Optional[str]:
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def nxt() -> str:
        t = tokens[pos[0]]
        pos[0] += 1
        return t

    def p_or() -> str:
        parts = [p_and()]
        while peek() and peek().lower() == "or":
            nxt()
            parts.append(p_and())
        return parts[0] if len(parts) == 1 else "(" + kw["or"].join(parts) + ")"

    def p_and() -> str:
        parts = [p_not()]
        while peek() and peek().lower() == "and":
            nxt()
            parts.append(p_not())
        return parts[0] if len(parts) == 1 else "(" + kw["and"].join(parts) + ")"

    def p_not() -> str:
        if peek() and peek().lower() == "not":
            nxt()
            return f"{kw['not']}({p_not()})"
        return p_atom()

    def p_atom() -> str:
        t = nxt()
        if t == "(":
            inner = p_or()
            nxt()
            return inner
        low = t.lower()
        if (low == "all" or low.isdigit()) and peek() and peek().lower() == "of":
            nxt()
            pat = nxt()
            names = [k for k in searches if (pat == "them" or re.fullmatch(_wild_regex(pat), k))]
            rendered = [_render_search(searches[n], prof, lang) for n in names]
            joiner = kw["and"] if low == "all" else kw["or"]
            return rendered[0] if len(rendered) == 1 else "(" + joiner.join(rendered) + ")"
        return _render_search(searches[t], prof, lang)

    return p_or()


def _detection_expr(doc: Dict[str, Any], lang: str) -> Tuple[str, Dict[str, Any]]:
    prof = _logsource_profile(doc.get("logsource") or {})
    det = doc["detection"]
    searches = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
    conds = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    rendered = [_render_condition(c, searches, prof, lang) for c in conds]
    joiner = " or " if lang == "kql" else " OR "
    return (rendered[0] if len(rendered) == 1 else joiner.join(rendered)), prof


def _legacy_eligible(doc: Dict[str, Any]) -> bool:
    det = doc.get("detection") or {}
    ls = doc.get("logsource") or {}
    if set(det) != {"selection", "condition"} or det.get("condition") != "selection":
        return False
    if str(ls.get("product", "")).lower() != "windows" or ls.get("service") not in ("security", "sysmon", "powershell"):
        return False
    for key, val in (det.get("selection") or {}).items():
        mods = key.split("|")[1:]
        if any(m not in ("contains", "startswith", "endswith") for m in mods):
            return False
        for v in val if isinstance(val, list) else [val]:
            if v is None or ("*" in str(v)) or ("?" in str(v)):
                return False
    return True


def emit_kql(doc: Dict[str, Any], lookup: Optional[Dict[str, Dict[str, Any]]] = None,
             prefer_legacy: bool = False) -> str:
    """Emit a Microsoft Sentinel KQL query for a pack rule (base or correlation)."""
    header = f"// {doc.get('title')}\n// Rule ID: {doc.get('id')}\n// Generated by Axoltek Detection-as-Code Engine (Agentic Intrusion pack)\n"
    if "correlation" in doc:
        corr = doc["correlation"]
        refs = corr.get("rules") or []
        refs = refs if isinstance(refs, list) else [refs]
        lookup = lookup or {}
        lets = []
        for i, ref in enumerate(refs):
            base = lookup.get(ref)
            if base is None:
                raise ValueError(f"correlation references unknown rule {ref}")
            expr, prof = _detection_expr(base, "kql")
            lets.append(f"let base{i} = {prof['kql']}\n| where {expr};")
        union = "base0" if len(refs) == 1 else "union " + ", ".join(f"base{i}" for i in range(len(refs)))
        group = [_kql_field(g, _logsource_profile(lookup[refs[0]].get("logsource") or {}))
                 for g in (corr.get("group-by") or [])]
        span = corr.get("timespan", "5m")
        cond = corr.get("condition") or {}
        aggs = ["EventCount = count()"]
        metric = "EventCount"
        if corr.get("type") == "value_count":
            vf = _kql_field(cond["field"], _logsource_profile(lookup[refs[0]].get("logsource") or {}))
            aggs.append(f"ValueCount = dcount({vf})")
            metric = "ValueCount"
        by = ", ".join([f"Group{i} = {g}" for i, g in enumerate(group)] + [f"bin(TimeGenerated, {span})"])
        where = " and ".join(f"{metric} {sym} {cond[op]}" for op, sym in
                             (("gte", ">="), ("gt", ">"), ("lte", "<="), ("lt", "<"), ("eq", "==")) if op in cond)
        return (header + "\n".join(lets) + f"\n{union}\n| summarize {', '.join(aggs)} by {by}\n"
                f"| where {where or 'EventCount > 0'}\n")
    if prefer_legacy and _legacy_eligible(doc):
        return transpile_to_kql(doc)
    expr, prof = _detection_expr(doc, "kql")
    return header + f"{prof['kql']}\n| where {expr}\n"


def emit_spl(doc: Dict[str, Any], lookup: Optional[Dict[str, Dict[str, Any]]] = None,
             prefer_legacy: bool = False) -> str:
    """Emit a Splunk SPL search for a pack rule (base or correlation)."""
    header = f"`comment(\"{doc.get('title')} | Rule ID: {doc.get('id')} | Axoltek Agentic Intrusion pack\")`\n"
    if "correlation" in doc:
        corr = doc["correlation"]
        refs = corr.get("rules") or []
        refs = refs if isinstance(refs, list) else [refs]
        lookup = lookup or {}
        bases = []
        for ref in refs:
            base = lookup.get(ref)
            if base is None:
                raise ValueError(f"correlation references unknown rule {ref}")
            expr, prof = _detection_expr(base, "spl")
            bases.append(f"{prof['spl']} | where {expr}")
        search = bases[0] if len(bases) == 1 else " | append [search " + " ] | append [search ".join(bases) + " ]"
        cond = corr.get("condition") or {}
        group = " ".join(corr.get("group-by") or [])
        stats = "count as event_count"
        metric = "event_count"
        if corr.get("type") == "value_count":
            stats += f" dc({cond['field']}) as value_count"
            metric = "value_count"
        where = " AND ".join(f"{metric}{sym}{cond[op]}" for op, sym in
                             (("gte", ">="), ("gt", ">"), ("lte", "<="), ("lt", "<"), ("eq", "==")) if op in cond)
        return (header + f"{search}\n| bin _time span={corr.get('timespan', '5m')}\n"
                f"| stats {stats} by _time {group}\n| where {where or 'event_count>0'}\n")
    if prefer_legacy and _legacy_eligible(doc):
        return transpile_to_spl(doc)
    expr, prof = _detection_expr(doc, "spl")
    return header + f"{prof['spl']}\n| where {expr}\n"


def export_pack(pack: AgenticPack, out_dir: Union[str, Path], prefer_legacy: bool = False) -> Dict[str, Any]:
    """Write ``<rule>.kql``, ``<rule>.spl`` and ``index.json`` for every loaded rule."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    lookup = pack.by_name()
    index = {"generated_at": datetime.now(timezone.utc).isoformat(), "rules": [],
             "expired_hunting": [r.name for r in pack.expired], "egress_source": pack.egress_source}
    for r in pack.rules:
        kql = emit_kql(r.doc, lookup, prefer_legacy)
        spl = emit_spl(r.doc, lookup, prefer_legacy)
        (out / f"{r.name}.kql").write_text(kql, encoding="utf-8")
        (out / f"{r.name}.spl").write_text(spl, encoding="utf-8")
        index["rules"].append({"name": r.name, "id": r.rule_id, "title": r.doc.get("title"),
                               "kind": r.kind, "tier": r.tier, "level": r.doc.get("level"),
                               "expires": r.expires, "source": r.path.name,
                               "counter_ids": r.meta.get("counter_ids") or [],
                               "mandiant_layer": r.meta.get("mandiant_layer")})
    (out / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
    return index

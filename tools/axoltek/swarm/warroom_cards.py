# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""War-room decision cards in plain words (Milestone 3 Wave D, contract 3.2).

A card is built by code, never by a model, from three things only: the plan file (``live_executor.get_plan``:
verbs, bundle, targets, needs_override), the structured detector facts (numbers, times and validated ids) and the
M2 approval / seal / escalation state. Every text field of a card is a **message key** with validated parameters;
the words live only in the locale files (``wr.*`` keys, lane GUI). Nothing a person or an attacker typed (alert
detail, log text, notes, questions, AI answers) can enter a card, so hostile text cannot change what a card says
or what its buttons do.

``render`` turns a card into text in one of the ten languages (English fallback). ``validate_enrichment`` is the
gate for the local AI's optional rewording: it is display-only and is refused when it adds markup, an identifier,
a number, a target or a claim that something was done, or is in the wrong language.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

PathLike = Union[str, Path]

CARD_SCHEMA = "axoltek.swarm.warroom-card/1"
TEMPLATES_SCHEMA = "axoltek.warroom.card-templates/1"
ASSET_SCHEMA = "axoltek.warroom.asset-classes/1"
TEMPLATE_VERSION = 1
FIELDS = ("what_happening", "analogy", "what_go_does", "risk_go", "risk_wait", "why_recommended")
VERB_FIELDS = ("what", "analogy", "go", "risk_go", "risk_wait", "why")
DETECTION_FIELDS = ("title", "what", "analogy", "risk_wait", "why")
DETECTION_CLASSES = ("risky_signin_inbox_rule", "token_replay", "device_code_phish", "mfa_reset_new_device",
                     "oauth_consent_abuse", "sp_credential_added", "cloud_key_anomaly", "edr_heartbeat_lost",
                     "external_attack_source", "vpn_session_anomaly", "soar_contain", "rmm_unsanctioned",
                     "byovd_driver_load", "edr_silent_host", "cloud_ransom_precursor", "tenant_trust_change",
                     "edge_log_silence", "edge_config_change")
ADVICE_CLASSES = ("tenant_trust_change", "edge_log_silence", "edge_config_change")
WHY_BASES = ("two_sources", "two_detectors", "detector_and_alert", "waiting_second_source", "advice", "rollback")
ASSET_CLASSES = ("mailbox", "user_account", "admin_account", "cloud_key", "cloud_backup", "oauth_app",
                 "service_principal", "computer", "server", "domain_controller", "backup_server", "edge_device", "vpn",
                 "alarm", "network_address", "axoltek")
CARD_KINDS = ("containment", "rollback", "advice")
CARD_STATES = ("waiting", "waiting_second", "approved", "running", "done", "refused", "expired", "advice", "watching")
TARGET_KINDS = ("user", "mailbox", "ip", "host", "access_key", "grant", "service_principal", "machine", "vpn_user",
                "webhook_target")
#: Parameter names a template may use (contract 3.2) ...
ALLOWED_PARAMS = ("who", "what", "where", "minutes", "count", "signals", "sources", "ttl", "key_tail", "steps",
                  "hours", "since", "app", "detector")
#: ... plus the detector fact names the 6.2 detection texts use (decision recorded in contract 10.1). Every value is
#: a number or a validated id from the detector's structured facts, never free text.
FACT_PARAMS = ("asns", "baseline_days", "scopes_count", "minutes_silent", "drivers", "tool", "hosts", "deletes")
LANGS = ("en", "es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
#: Plan state (live_executor) -> card state.
PLAN_STATE_MAP = {"proposed": "waiting", "waiting_second": "waiting_second", "approved": "approved",
                  "running": "running", "done": "done", "refused": "refused", "expired": "expired"}
MAX_ENRICH_CHARS = 400

_REPO = Path(__file__).resolve().parents[3]
TEMPLATE_PATH = _REPO / "data" / "warroom" / "card-templates.json"
ASSET_PATH = _REPO / "data" / "warroom" / "asset-classes.json"
CARD_SCHEMA_PATH = _REPO / "data" / "warroom" / "card.schema.json"

COMPOSITION_KEYS = (
    "wr.undo.yes", "wr.undo.no", "wr.undo.partial", "wr.undo.ends_itself",
    "wr.rollback.what", "wr.rollback.analogy", "wr.rollback.risk_wait",
    "wr.advice.go", "wr.advice.risk_go", "wr.advice.checked_note", "wr.advice.not_needed_note",
    "wr.watch.go", "wr.watch.risk_go", "wr.plan.steps", "wr.plan.needs_override", "wr.plan.refused",
    "wr.state.waiting", "wr.state.waiting_second", "wr.state.approved", "wr.state.running", "wr.state.done",
    "wr.state.refused", "wr.state.expired", "wr.state.advice", "wr.state.watching",
    "wr.countdown.breakout", "wr.countdown.seal", "wr.countdown.over", "wr.countdown.sr")

_INC = re.compile(r"^INC-\d{8}-[0-9A-F]{8}$")
_PLAN = re.compile(r"^LP-[0-9a-f]{8}$")
_CARD = re.compile(r"^WC-[0-9a-f]{8}$")
_QCARD = re.compile(r"^C-[0-9a-f]{8}$")
_FINDING = re.compile(r"^DF-[0-9a-f]{8}$")
_EVID = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_ATTACK = re.compile(r"^T\d{4}(\.\d{3})?$")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_PARAM_STR = re.compile(r"^[A-Za-z0-9._:@/+=…-]{1,254}$")
_FACT_STR = re.compile(r"^[A-Za-z0-9._:@-]{1,64}$")
_FACT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_UPN = re.compile(r"^[A-Za-z0-9_+-](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9_+-])?@"
                  r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_SIMPLE_ID = re.compile(r"^[A-Za-z0-9._@+=-]{1,128}$")
_UUIDISH = re.compile(r"^[0-9a-fA-F-]{20,}$|^[0-9a-f]{40}$")
_AWS_KEY = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_PLACEHOLDER = re.compile(r"\{([a-z_]{1,32})\}")
_KEY_RE = re.compile(r"^wr\.[a-z0-9_]+(\.[a-z0-9_]+){1,4}$")
_TOOL = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")


class TemplateError(ValueError):
    """The structural template map is missing an entry, names an unknown key or an unknown parameter."""


# ------------------------------------------------------------------------------------------- keys ---
def _live_verbs() -> Tuple[str, ...]:
    from axoltek.swarm.explain import LIVE_VERBS
    return tuple(LIVE_VERBS)


def _bundles() -> Dict[str, Tuple[str, ...]]:
    from axoltek.alerting.executor import BUNDLES
    return {k: tuple(v) for k, v in BUNDLES.items()}


def suffix_of(verb_id: str) -> str:
    return str(verb_id).replace(".", "_")


def template_keys() -> Tuple[str, ...]:
    """Every message key a card can contain (contract 6.1-6.4), in a stable order."""
    keys: List[str] = []
    for v in _live_verbs():
        keys += [f"wr.verb.{suffix_of(v)}.{f}" for f in VERB_FIELDS]
    for b in sorted(_bundles()):
        keys += [f"wr.bundle.{b}.{f}" for f in VERB_FIELDS]
    for c in DETECTION_CLASSES:
        keys += [f"wr.det.{c}.{f}" for f in DETECTION_FIELDS]
    keys += [f"wr.why.{b}" for b in WHY_BASES]
    keys += list(COMPOSITION_KEYS)
    for a in ASSET_CLASSES:
        keys += [f"wr.asset.{a}.label", f"wr.asset.{a}.why"]
    return tuple(keys)


MESSAGE_KEYS: Tuple[str, ...] = template_keys()

# --------------------------------------------------------------------------------------- templates ---
_CACHE_LOCK = threading.Lock()
_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}


def _check_params(where: str, params: Any, fields: Tuple[str, ...], allowed: set) -> None:
    if not isinstance(params, dict) or not set(params) <= set(fields):
        raise TemplateError(f"{where}: unknown field")
    for f, names in params.items():
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise TemplateError(f"{where}.{f}: parameter list expected")
        bad = [n for n in names if n not in allowed]
        if bad:
            raise TemplateError(f"{where}.{f}: parameter not allowed: {bad[0]}")


def _validate_templates(doc: Any) -> Dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("schema") != TEMPLATES_SCHEMA:
        raise TemplateError("unknown template file")
    if doc.get("version") != TEMPLATE_VERSION:
        raise TemplateError("template version mismatch")
    facts = doc.get("fact_params", [])
    if not isinstance(facts, list) or not set(facts) <= set(FACT_PARAMS):
        raise TemplateError("unknown fact parameter")
    allowed = set(ALLOWED_PARAMS) | set(facts)
    keys = set(MESSAGE_KEYS)
    verbs = doc.get("verbs")
    if not isinstance(verbs, dict):
        raise TemplateError("verbs missing")
    for v in _live_verbs():
        ent = verbs.get(v)
        if not isinstance(ent, dict) or ent.get("suffix") != suffix_of(v):
            raise TemplateError(f"verb missing: {v}")
        if ent.get("asset_class") not in ASSET_CLASSES:
            raise TemplateError(f"verb {v}: unknown asset class")
        _check_params(f"verb {v}", ent.get("params"), VERB_FIELDS, allowed)
        for f in VERB_FIELDS:
            if f"wr.verb.{ent['suffix']}.{f}" not in keys:
                raise TemplateError(f"verb {v}: key outside MESSAGE_KEYS")
    if set(verbs) - set(_live_verbs()):
        raise TemplateError("unknown verb in templates")
    bundles = doc.get("bundles")
    if not isinstance(bundles, dict):
        raise TemplateError("bundles missing")
    for b in _bundles():
        ent = bundles.get(b)
        if not isinstance(ent, dict) or ent.get("suffix") != b:
            raise TemplateError(f"bundle missing: {b}")
        _check_params(f"bundle {b}", ent.get("params"), VERB_FIELDS, allowed)
    dets = doc.get("detections")
    if not isinstance(dets, dict):
        raise TemplateError("detections missing")
    for c in DETECTION_CLASSES:
        ent = dets.get(c)
        if not isinstance(ent, dict):
            raise TemplateError(f"detection class missing: {c}")
        if ent.get("asset_class") not in ASSET_CLASSES or not isinstance(ent.get("advice"), bool) \
                or not all(a in ASSET_CLASSES for a in ent.get("extra_assets") or []):
            raise TemplateError(f"detection {c}: bad entry")
        if ent["advice"] != (c in ADVICE_CLASSES):
            raise TemplateError(f"detection {c}: advice flag differs from the contract")
        _check_params(f"detection {c}", ent.get("params"), DETECTION_FIELDS, allowed)
    if set(dets) - set(DETECTION_CLASSES):
        raise TemplateError("unknown detection class in templates")
    why = doc.get("why")
    if not isinstance(why, dict) or set(why) != set(WHY_BASES):
        raise TemplateError("why bases differ from the contract")
    for b, names in why.items():
        if not isinstance(names, list) or not set(names) <= allowed:
            raise TemplateError(f"why {b}: parameter not allowed")
    comp = doc.get("composition") or {}
    if not isinstance(comp, dict):
        raise TemplateError("composition must be an object")
    for k, names in comp.items():
        if k not in keys:
            raise TemplateError(f"key outside MESSAGE_KEYS: {k}")
        if not isinstance(names, list) or not set(names) <= allowed:
            raise TemplateError(f"{k}: parameter not allowed")
    claims = doc.get("claim_words")
    if not isinstance(claims, dict) or "en" not in claims or not all(
            isinstance(v, list) and all(isinstance(w, str) and w for w in v) for v in claims.values()):
        raise TemplateError("claim_words missing")
    return doc


def load_templates(path: Optional[PathLike] = None) -> Mapping[str, Any]:
    """The validated template map (cached by file modification time). RAISES :class:`TemplateError`."""
    p = Path(path) if path is not None else TEMPLATE_PATH
    try:
        st = p.stat()
        mtime = st.st_mtime_ns + st.st_size
    except OSError as exc:
        raise TemplateError("template file missing") from exc
    key = str(p)
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None and hit[0] == mtime:
            return hit[1]
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        raise TemplateError("template file unreadable") from exc
    doc = _validate_templates(doc)
    with _CACHE_LOCK:
        _CACHE[key] = (mtime, doc)
    return doc


def load_asset_classes(path: Optional[PathLike] = None) -> Dict[str, Any]:
    """``data/warroom/asset-classes.json`` (validated); a built-in minimal map when unreadable (never raises)."""
    p = Path(path) if path is not None else ASSET_PATH
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("schema") == ASSET_SCHEMA \
                and all(v in ASSET_CLASSES for v in (doc.get("by_target_kind") or {}).values()) \
                and all(v in ASSET_CLASSES for v in (doc.get("by_host_role") or {}).values()):
            return doc
    except Exception:
        pass
    return {"schema": ASSET_SCHEMA, "by_target_kind": {"user": "user_account", "mailbox": "mailbox",
                                                         "ip": "network_address", "host": "computer",
                                                         "access_key": "cloud_key", "grant": "oauth_app",
                                                         "service_principal": "service_principal",
                                                         "machine": "computer", "vpn_user": "vpn",
                                                         "webhook_target": "computer"},
            "by_host_role": {}, "plan_assets": ["axoltek"]}


# ------------------------------------------------------------------------------------------ values ---
def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now(now: Optional[datetime]) -> datetime:
    n = now or datetime.now(timezone.utc)
    return n if n.tzinfo else n.replace(tzinfo=timezone.utc)


def _parse(v: Any) -> Optional[datetime]:
    if not isinstance(v, str) or not _ISO.fullmatch(v):
        return None
    try:
        return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _num(v: Any) -> Optional[Union[int, float]]:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            return None
        v = round(v, 1)
        if v.is_integer():
            v = int(v)
    if not -1_000_000_000 <= v <= 1_000_000_000:
        return None
    return v


def param_value(v: Any) -> Optional[Union[int, float, str]]:
    """A value allowed as a message parameter (number, ISO time or validated id), else None."""
    n = _num(v)
    if n is not None:
        return n
    if isinstance(v, str) and _PARAM_STR.fullmatch(v):
        return v
    return None


def clean_facts(facts: Any) -> Dict[str, Any]:
    """Detector facts reduced to numbers, booleans and validated short ids (at most 16 names)."""
    out: Dict[str, Any] = {}
    if not isinstance(facts, Mapping):
        return out
    for k, v in list(facts.items())[:32]:
        if not isinstance(k, str) or not _FACT_NAME.fullmatch(k) or len(out) >= 16:
            continue
        if isinstance(v, bool):
            out[k] = v
            continue
        n = _num(v)
        if n is not None:
            out[k] = n
        elif isinstance(v, str) and _FACT_STR.fullmatch(v):
            out[k] = v
    return out


def short_id(v: str) -> str:
    return v[:8]


def key_display(key_id: str) -> str:
    """AWS key id shown as ``AKIA…`` + its last four characters (contract 2.4)."""
    return key_id[:4] + "…" + key_id[-4:]


def _display_user(v: Any) -> Optional[str]:
    if not isinstance(v, str) or not v.strip():
        return None
    v = v.strip()
    if _UPN.fullmatch(v):
        return v
    if _UUIDISH.fullmatch(v):
        return short_id(v)
    return v if _SIMPLE_ID.fullmatch(v) else None


def _display_ip(v: Any) -> Optional[str]:
    import ipaddress
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _display_generic(v: Any) -> Optional[str]:
    if not isinstance(v, str):
        return None
    v = v.strip()
    if _UUIDISH.fullmatch(v):
        return short_id(v)
    return v if _PARAM_STR.fullmatch(v) and len(v) <= 128 else None


def targets_from_params(params_list: List[Tuple[str, Mapping[str, Any]]], assets: Mapping[str, Any]) -> List[Dict[str, str]]:
    """``[{kind, display, asset_class}]`` from validated plan step parameters (or a finding's structured targets).
    ``params_list`` = ``[(verb_or_empty, params)]``."""
    by_kind = assets.get("by_target_kind") or {}
    out: List[Dict[str, str]] = []
    seen = set()

    def add(kind: str, disp: Optional[str]) -> None:
        if disp is None or kind not in TARGET_KINDS or not _PARAM_STR.fullmatch(disp):
            return
        if (kind, disp) in seen or len(out) >= 16:
            return
        seen.add((kind, disp))
        out.append({"kind": kind, "display": disp, "asset_class": str(by_kind.get(kind) or "computer")})

    for verb, p in params_list:
        if not isinstance(p, Mapping):
            continue
        mail = str(verb).startswith("exchange.")
        if "user" in p:
            add("mailbox" if mail else "user", _display_user(p.get("user")))
        if "sam" in p:
            add("user", _display_user(p.get("sam")))
        if "vpn_user" in p:
            add("vpn_user", _display_user(p.get("vpn_user")))
        if "grant_id" in p and isinstance(p.get("grant_id"), str):
            g = p["grant_id"].strip()
            add("grant", short_id(g) if _SIMPLE_ID.fullmatch(g) else None)
        if "object_id" in p and isinstance(p.get("object_id"), str):
            o = p["object_id"].strip()
            add("service_principal", short_id(o) if _SIMPLE_ID.fullmatch(o) else None)
        if "access_key_id" in p and isinstance(p.get("access_key_id"), str) \
                and _AWS_KEY.fullmatch(p["access_key_id"].strip()):
            add("access_key", key_display(p["access_key_id"].strip()))
        if "machine_id" in p and isinstance(p.get("machine_id"), str):
            m = p["machine_id"].strip()
            add("machine", short_id(m) if _SIMPLE_ID.fullmatch(m) else None)
        if "host_ip" in p:
            add("host", _display_ip(p.get("host_ip")))
        if "ip" in p:
            add("ip", _display_ip(p.get("ip")))
        if "target" in p:
            add("webhook_target", _display_ip(p.get("target")) or _display_generic(p.get("target")))
    return out


def _first(targets: List[Dict[str, str]], kinds: Tuple[str, ...]) -> Optional[str]:
    for k in kinds:
        for t in targets:
            if t["kind"] == k:
                return t["display"]
    return None


def _msg(key: str, params: Mapping[str, Any], want: List[str]) -> Dict[str, Any]:
    """A message reference with only the parameters the template declares (missing ones are left out)."""
    out = {}
    for n in want:
        if n in params:
            v = param_value(params[n])
            if v is not None:
                out[n] = v
    return {"key": key, "params": out}


def card_sha256(card: Mapping[str, Any]) -> str:
    """sha256 of the canonical JSON of the card without ``card_sha256``, ``escalation``, ``approvals``, ``state``."""
    from axoltek.trust.keys import canonical_json
    body = {k: v for k, v in card.items() if k not in ("card_sha256", "escalation", "approvals", "state", "version")}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def card_id_for(incident_id: str, plan_id: Optional[str], finding_id: Optional[str]) -> str:
    """Stable card id: one card per plan, or one per (incident, finding) for advice / watch cards."""
    ref = f"plan|{plan_id}" if plan_id else f"finding|{incident_id}|{finding_id or 'none'}"
    return "WC-" + hashlib.sha256(("wc|" + ref).encode("utf-8")).hexdigest()[:8]


def _schema_ok(card: Mapping[str, Any]) -> bool:
    try:
        import jsonschema
        schema = json.loads(CARD_SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator(schema).validate(dict(card))
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------------------- building ---
def _finding_view(finding: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """The structured parts of a finding (Finding.to_dict or a thread detection event's data)."""
    f = finding if isinstance(finding, Mapping) else {}
    cls = f.get("detection_class") if f.get("detection_class") in DETECTION_CLASSES else None
    sig = f.get("signals")
    signals = len(sig) if isinstance(sig, (list, tuple)) else (_num(sig) if _num(sig) is not None else 0)
    if isinstance(sig, (list, tuple)):
        try:
            signals = sum(max(0, int(s.get("count") or 0)) for s in sig if isinstance(s, Mapping)) or len(sig)
        except Exception:
            signals = len(sig)
    srcs = _num(f.get("independent_sources"))
    tgts = f.get("targets") if isinstance(f.get("targets"), Mapping) else {}
    return {
        "finding_id": f.get("finding_id") if isinstance(f.get("finding_id"), str) and _FINDING.fullmatch(f["finding_id"]) else None,
        "detection_class": cls,
        "signals": int(signals) if isinstance(signals, (int, float)) and signals >= 0 else 0,
        "sources": int(srcs) if isinstance(srcs, (int, float)) and srcs >= 0 else 0,
        "facts": clean_facts(f.get("facts")),
        "attack": [a for a in (f.get("attack") or []) if isinstance(a, str) and _ATTACK.fullmatch(a)][:20],
        "evidence_ids": [e for e in (f.get("evidence_ids") or []) if isinstance(e, str) and _EVID.fullmatch(e)][:20],
        "advice_only": f.get("advice_only") is True,
        "targets": {k: v for k, v in tgts.items() if isinstance(k, str) and isinstance(v, str)},
        "detector": f.get("detector") if isinstance(f.get("detector"), str) and re.fullmatch(r"D[1-9]", f["detector"]) else None,
    }


def _params_for(view: Mapping[str, Any], targets: List[Dict[str, str]], extra: Mapping[str, Any]) -> Dict[str, Any]:
    p: Dict[str, Any] = {}
    who = _first(targets, ("user", "mailbox", "vpn_user", "service_principal", "grant"))
    where = _first(targets, ("host", "machine", "ip", "webhook_target"))
    if who:
        p["who"] = who
    if where:
        p["where"] = where
    key = _first(targets, ("access_key",))
    if key:
        p["key_tail"] = key[-4:]
    p["signals"] = view.get("signals", 0)
    p["sources"] = view.get("sources", 0)
    facts = view.get("facts") or {}
    for n in ("minutes", "hours", "count") + FACT_PARAMS:
        if n in facts and not isinstance(facts[n], bool):
            v = facts[n]
            if n == "tool" and not (isinstance(v, str) and _TOOL.fullmatch(v)):
                continue
            p[n] = v
    p.update({k: v for k, v in extra.items() if v is not None})
    return p


def _assets(cls: Optional[str], targets: List[Dict[str, str]], tmpl: Mapping[str, Any], assets_map: Mapping[str, Any],
            *, plan: bool, never_class: Optional[str]) -> List[Dict[str, str]]:
    order: List[str] = []
    if cls:
        d = tmpl["detections"][cls]
        order += [d["asset_class"]] + list(d.get("extra_assets") or [])
    order += [t["asset_class"] for t in targets]
    if never_class:
        role = (assets_map.get("by_host_role") or {}).get(never_class)
        if role:
            order.insert(0, role)
    if plan:
        order += list(assets_map.get("plan_assets") or [])
    out, seen = [], set()
    for a in order:
        if a in ASSET_CLASSES and a not in seen:
            seen.add(a)
            out.append({"asset_class": a, "label_key": f"wr.asset.{a}.label", "why_key": f"wr.asset.{a}.why"})
    return out[:16]


def _approvals_have(eng: PathLike, plan_id: str) -> List[Dict[str, str]]:
    try:
        from axoltek.swarm import cosign
        recs = [r for r in cosign._load_approvals(eng).values() if r.get("plan_id") == plan_id]
        recs.sort(key=lambda r: (0 if r.get("role") == "first" else 1, str(r.get("at") or "")))
        out = []
        for r in recs:
            name = " ".join(str(r.get("name") or "").split())[:120]
            surf = r.get("surface") if r.get("surface") in ("desktop-gui", "phone") else "desktop-gui"
            if name and all(x["name"] != name for x in out):
                out.append({"name": name, "surface": surf})
        return out[:2]
    except Exception:
        return []


def _escalation(eng: PathLike, incident_id: str, queue_card_id: Optional[str], now: datetime) -> Optional[Dict[str, Any]]:
    if not queue_card_id:
        return None
    try:
        from axoltek.swarm import cosign
        es = cosign.escalation_state(eng, queue_card_id, now=now)
        if not es.get("ok"):
            return None
        cfg = cosign.get_escalation(eng)
        started = _parse(es.get("started_at")) or now
        budget = int(es.get("breakout_budget_s") or 0)
        seal_exp = None
        try:
            from axoltek.swarm import session_seal
            for s in session_seal.status(eng, incident_id, now=now).get("seals") or []:
                if s.get("state") == "active" and _parse(s.get("expires_at")):
                    seal_exp = s.get("expires_at")
        except Exception:
            seal_exp = None
        stage = es.get("stage") if es.get("stage") in ("waiting", "reminded", "backups_paged", "decided", "expired") \
            else "waiting"
        return {"started_at": _iso(started), "deadline_at": _iso(started + timedelta(seconds=budget)),
                "breakout_budget_s": budget, "seal_expires_at": seal_exp,
                "remind_at": _iso(started + timedelta(minutes=int(cfg.get("remind_primary_min") or 5))),
                "page_backups_at": _iso(started + timedelta(minutes=int(cfg.get("page_backups_min") or 10))),
                "stage": stage}
    except Exception:
        return None


def _undo_for(verbs: List[str], steps: List[Mapping[str, Any]]) -> Tuple[Dict[str, Any], str]:
    from axoltek.alerting.executor import VERBS
    revs = []
    ttl = None
    for v in verbs:
        spec = VERBS.get(v)
        revs.append(spec.reversible if spec is not None else "no")
    for s in steps:
        t = s.get("ttl_minutes") if isinstance(s, Mapping) else None
        if isinstance(t, int) and not isinstance(t, bool) and t > 0:
            ttl = t
            break
    if ttl is not None and all(r in ("yes", "rollback") for r in revs):
        return {"key": "wr.undo.ends_itself", "params": {"ttl": ttl}}, "yes"
    if all(r in ("yes", "rollback") for r in revs):
        return {"key": "wr.undo.yes", "params": {}}, "yes"
    if all(r == "no" for r in revs):
        return {"key": "wr.undo.no", "params": {}}, "no"
    return {"key": "wr.undo.partial", "params": {}}, "partial"


def _latest_detection(eng: PathLike, incident_id: str, cls: Optional[str]) -> Optional[Dict[str, Any]]:
    try:
        from axoltek.swarm import warroom
        return warroom.latest_detection(eng, incident_id, cls)
    except Exception:
        return None


def build_card(eng: PathLike, *, incident_id: str, plan_id: Optional[str] = None,
               finding: Optional[Mapping[str, Any]] = None, now: Optional[datetime] = None,
               watching: bool = False) -> Dict[str, Any]:
    """Deterministic card (contract 2.4). Plan cards read the plan file, approvals, escalation and seal; advice /
    watch cards read the finding only. ``{"ok", "card"}`` (``version`` is 1; the war room numbers versions)."""
    n = _now(now).replace(microsecond=0)
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "bad_value"}
        tmpl = load_templates()
        amap = load_asset_classes()
        if plan_id is not None:
            return _plan_card(eng, incident_id, plan_id, finding, tmpl, amap, n)
        view = _finding_view(finding)
        cls = view["detection_class"]
        if cls is None or view["finding_id"] is None:
            return {"ok": False, "error": "bad_value"}
        targets = targets_from_params([("", view["targets"])], amap)
        params = _params_for(view, targets, {})
        d = tmpl["detections"][cls]
        advice = view["advice_only"] or cls in ADVICE_CLASSES or not watching
        base = "advice" if advice else "waiting_second_source"
        fields = {
            "what_happening": _msg(f"wr.det.{cls}.what", params, d["params"]["what"]),
            "analogy": _msg(f"wr.det.{cls}.analogy", params, d["params"]["analogy"]),
            "what_go_does": [_msg("wr.advice.go" if advice else "wr.watch.go", params, [])],
            "risk_go": [_msg("wr.advice.risk_go" if advice else "wr.watch.risk_go", params, [])],
            "risk_wait": _msg(f"wr.det.{cls}.risk_wait", params, d["params"]["risk_wait"]),
            "why_recommended": _msg(f"wr.why.{base}", params, tmpl["why"][base]),
        }
        card = {
            "schema": CARD_SCHEMA, "card_id": card_id_for(incident_id, None, view["finding_id"]), "version": 1,
            "incident_id": incident_id, "plan_id": None, "queue_card_id": None, "kind": "advice",
            "detection_class": cls, "bundle": None, "verbs": [], "targets": targets, "fields": fields,
            "undo": {"key": "wr.undo.no", "params": {}}, "reversible": "no",
            "assets": _assets(cls, targets, tmpl, amap, plan=False, never_class=None),
            "evidence_ids": view["evidence_ids"], "signals": view["signals"],
            "independent_sources": view["sources"], "attack": view["attack"], "escalation": None,
            "approvals": {"needed": 2, "have": []}, "state": "advice" if advice else "watching",
            "needs_override": None, "template_version": TEMPLATE_VERSION}
        card["card_sha256"] = card_sha256(card)
        if not _schema_ok(card):
            return {"ok": False, "error": "bad_value"}
        return {"ok": True, "card": card}
    except TemplateError:
        return {"ok": False, "error": "templates_invalid"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _plan_card(eng: PathLike, incident_id: str, plan_id: str, finding: Optional[Mapping[str, Any]],
               tmpl: Mapping[str, Any], amap: Mapping[str, Any], n: datetime) -> Dict[str, Any]:
    from axoltek.swarm import live_executor
    if not isinstance(plan_id, str) or not _PLAN.fullmatch(plan_id):
        return {"ok": False, "error": "not_found"}
    gp = live_executor.get_plan(eng, plan_id, now=n)
    if not gp.get("ok"):
        return {"ok": False, "error": "not_found"}
    plan = gp["plan"]
    if plan.get("incident_id") != incident_id:
        return {"ok": False, "error": "not_found"}
    steps = [s for s in plan.get("steps") or [] if isinstance(s, Mapping)]
    verbs = [str(s.get("verb")) for s in steps if s.get("verb") in tmpl["verbs"]]
    if not verbs or len(verbs) != len(steps):
        return {"ok": False, "error": "not_found"}
    bundle = plan.get("playbook_id") if plan.get("playbook_id") in tmpl["bundles"] else None
    kind = "rollback" if plan.get("kind") == "rollback" else "containment"
    cls = plan.get("detection_class") if plan.get("detection_class") in DETECTION_CLASSES else None
    view = _finding_view(finding) if finding is not None else _finding_view(_latest_detection(eng, incident_id, cls))
    if view["detection_class"] not in (None, cls):
        view = _finding_view(None)
    targets = targets_from_params([(str(s.get("verb")), s.get("params") or {}) for s in steps], amap)
    first_ttl = next((s.get("ttl_minutes") for s in steps if isinstance(s.get("ttl_minutes"), int)
                      and not isinstance(s.get("ttl_minutes"), bool)), None)
    extra: Dict[str, Any] = {"ttl": first_ttl, "steps": len(steps)}
    for s in steps:
        p = s.get("params") or {}
        if isinstance(p.get("added_since"), str) and _ISO.fullmatch(p["added_since"]):
            extra.setdefault("since", p["added_since"])
        if isinstance(p.get("rule_ids"), list) and s.get("verb") == "exchange.delete_inbox_rule":
            extra["count"] = len(p["rule_ids"])
    params = _params_for(view, targets, extra)
    if view["detection_class"] is None:
        ev = [e for e in plan.get("source_event_ids") or [] if isinstance(e, str) and _EVID.fullmatch(e)]
        params.setdefault("signals", len(ev))
        if not params.get("signals"):
            params["signals"] = len(ev)
    # what the "Go" does and its risk: always from the verbs / bundle (one entry per step, a bundle gives one)
    if bundle and kind == "containment":
        b = tmpl["bundles"][bundle]
        go = [_msg(f"wr.bundle.{bundle}.go", params, b["params"]["go"])]
        risk = [_msg(f"wr.bundle.{bundle}.risk_go", params, b["params"]["risk_go"])]
        src_key, src_params = f"wr.bundle.{bundle}", b["params"]
    else:
        go, risk = [], []
        for v in verbs:
            vp = tmpl["verbs"][v]
            go.append(_msg(f"wr.verb.{vp['suffix']}.go", params, vp["params"]["go"]))
            risk.append(_msg(f"wr.verb.{vp['suffix']}.risk_go", params, vp["params"]["risk_go"]))
        vp0 = tmpl["verbs"][verbs[0]]
        src_key, src_params = f"wr.verb.{vp0['suffix']}", vp0["params"]
    if kind == "rollback":
        what = _msg("wr.rollback.what", params, [])
        analogy = _msg("wr.rollback.analogy", params, [])
        wait = _msg("wr.rollback.risk_wait", params, [])
        why = _msg("wr.why.rollback", params, [])
    elif cls is not None:
        d = tmpl["detections"][cls]
        what = _msg(f"wr.det.{cls}.what", params, d["params"]["what"])
        analogy = _msg(f"wr.det.{cls}.analogy", params, d["params"]["analogy"])
        wait = _msg(f"wr.det.{cls}.risk_wait", params, d["params"]["risk_wait"])
        base = "two_sources" if view["detection_class"] is not None else "two_detectors"
        why = _msg(f"wr.why.{base}", params, tmpl["why"][base])
    else:
        what = _msg(f"{src_key}.what", params, src_params["what"])
        analogy = _msg(f"{src_key}.analogy", params, src_params["analogy"])
        wait = _msg(f"{src_key}.risk_wait", params, src_params["risk_wait"])
        why = _msg(f"{src_key}.why", params, src_params["why"])
    undo, reversible = _undo_for(verbs, steps)
    if kind == "rollback":
        undo, reversible = {"key": "wr.undo.no", "params": {}}, "no"
    needs = plan.get("needs_override") if isinstance(plan.get("needs_override"), str) \
        and re.fullmatch(r"[a-z_]{1,40}", plan["needs_override"]) else None
    qcard = gp.get("card_id") if isinstance(gp.get("card_id"), str) and _QCARD.fullmatch(gp["card_id"]) else None
    evidence = [e for e in plan.get("source_event_ids") or [] if isinstance(e, str) and _EVID.fullmatch(e)][:20]
    card = {
        "schema": CARD_SCHEMA, "card_id": card_id_for(incident_id, plan_id, None), "version": 1,
        "incident_id": incident_id, "plan_id": plan_id, "queue_card_id": qcard, "kind": kind,
        "detection_class": cls, "bundle": bundle, "verbs": verbs, "targets": targets,
        "fields": {"what_happening": what, "analogy": analogy, "what_go_does": go, "risk_go": risk,
                   "risk_wait": wait, "why_recommended": why},
        "undo": undo, "reversible": reversible,
        "assets": _assets(cls, targets, tmpl, amap, plan=True, never_class=needs),
        "evidence_ids": evidence, "signals": int(params.get("signals") or 0),
        "independent_sources": int(params.get("sources") or 0), "attack": view["attack"],
        "escalation": _escalation(eng, incident_id, qcard, n),
        "approvals": {"needed": 2, "have": _approvals_have(eng, plan_id)},
        "state": PLAN_STATE_MAP.get(str(gp.get("state")), "waiting"),
        "needs_override": needs, "template_version": TEMPLATE_VERSION}
    # both device approvals recorded, the attended apply pass has not picked the card up yet: say "approved"
    if card["state"] in ("waiting", "waiting_second") and len(card["approvals"]["have"]) >= 2:
        card["state"] = "approved"
    card["card_sha256"] = card_sha256(card)
    if not _schema_ok(card):
        return {"ok": False, "error": "bad_value"}
    return {"ok": True, "card": card}


# ----------------------------------------------------------------------------------------- render ---
def _translator(lang: str):
    from axoltek import i18n
    return i18n.translator(lang if lang in LANGS else "en")


#: Title of a plan card that has no detection class (one or more steps from a signed alert / SIEM).
PLAN_TITLE_KEY = "wr.card.title.plan"
#: Plain words for a person / place the evidence did not name (instead of a bare "…").
UNNAMED_KEYS = {"who": "wr.card.unnamed.who", "where": "wr.card.unnamed.where"}


def _fill(text: str, params: Mapping[str, Any], t: Any = None) -> str:
    """Substitute ``{name}`` placeholders with already-validated values only (no attribute / index access). A missing
    ``who`` / ``where`` becomes a translated "an account / a device Axoltek could not name"; anything else "…"."""
    def rep(m: "re.Match[str]") -> str:
        v = params.get(m.group(1))
        if v is not None and param_value(v) is not None:
            return str(v)
        if t is not None and m.group(1) in UNNAMED_KEYS:
            return str(t(UNNAMED_KEYS[m.group(1)]))
        return "…"
    return _PLACEHOLDER.sub(rep, str(text))


def _text(t: Any, msg: Any) -> str:
    if not isinstance(msg, Mapping) or not isinstance(msg.get("key"), str) or msg["key"] not in MESSAGE_KEYS:
        return ""
    params = msg.get("params") if isinstance(msg.get("params"), Mapping) else {}
    return _fill(t(msg["key"]), params, t)


def render(card: Mapping[str, Any], lang: str) -> Dict[str, Any]:
    """The card's words in ``lang`` (English fallback for a missing key). Never raises."""
    try:
        t = _translator(lang)
        f = card.get("fields") if isinstance(card.get("fields"), Mapping) else {}
        cls = card.get("detection_class")
        if card.get("kind") == "rollback":
            title_key = {"key": "wr.rollback.what", "params": {}}
        elif cls in DETECTION_CLASSES:
            title_key = {"key": f"wr.det.{cls}.title", "params": {}}
        else:
            title_key = None                  # a verb-only plan: a short title, not the "what is happening" sentence
        title = _text(t, title_key) if title_key is not None else str(t(PLAN_TITLE_KEY))
        return {
            "title": title,
            "what_happening": _text(t, f.get("what_happening")),
            "analogy": _text(t, f.get("analogy")),
            "what_go_does": [_text(t, m) for m in (f.get("what_go_does") or [])][:8],
            "risk_go": [_text(t, m) for m in (f.get("risk_go") or [])][:8],
            "risk_wait": _text(t, f.get("risk_wait")),
            "why_recommended": _text(t, f.get("why_recommended")),
            # Advice and watching cards run nothing, so "can it be undone" would only confuse.
            "undo": "" if (card.get("kind") == "advice" or card.get("state") in ("advice", "watching"))
            else _text(t, card.get("undo")),
            "state": _text(t, {"key": f"wr.state.{card.get('state')}",
                               "params": {"who": ((card.get("approvals") or {}).get("have") or [{}])[0].get("name")
                                          if card.get("state") == "waiting_second" else None}})
            if card.get("state") in CARD_STATES else "",
            "assets": [{"label": t(a.get("label_key")), "why": t(a.get("why_key"))}
                       for a in (card.get("assets") or []) if isinstance(a, Mapping)
                       and a.get("label_key") in MESSAGE_KEYS and a.get("why_key") in MESSAGE_KEYS],
        }
    except Exception:
        return {"title": "", "what_happening": "", "analogy": "", "what_go_does": [], "risk_go": [], "risk_wait": "",
                "why_recommended": "", "undo": "", "state": "", "assets": []}


# ---------------------------------------------------------------------------------------- enrichment ---
_MARKUP = re.compile(r"[<>]|&(#\d+|#x[0-9a-fA-F]+|[A-Za-z]+);|javascript:|data:text", re.I)
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://|\bwww\.")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6 = re.compile(r"(?i)\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b")
_HOST = re.compile(r"(?i)\b[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9-]{1,63})*\.(?:[a-z]{2,24})\b")
_KEYID = re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{4,}")
_UUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_HEXID = re.compile(r"(?i)\b[0-9a-f]{12,}\b")
_ATTACK_ANY = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_OWN_ID = re.compile(r"\b(?:INC|LP|LR|WC|DF|WL|SEAL|DEV|CS|DA|C|Q)-[0-9A-Za-z-]{4,}\b")
_SNAKE = re.compile(r"\b[a-z]+(?:_[a-z0-9]+)+\b")
_DIGITS = re.compile(r"\d+")
_CONNECTORS = ("opnsense", "linux_firewall", "windows_firewall", "webhook", "defender", "entra", "exchange",
               "nftables", "graph api")
_KANA = re.compile(r"[぀-ヿ]")
_HANGUL = re.compile(r"[가-힯ᄀ-ᇿ]")
_HAN = re.compile(r"[一-鿿]")
_CJK_ANY = re.compile(r"[぀-ヿ가-힯ᄀ-ᇿ一-鿿]")


def _clean(value: Any, limit: int) -> str:
    from axoltek.swarm.explain import clean_text
    return " ".join(clean_text(value, limit).split())[:limit]


def _template_text(card: Mapping[str, Any], lang: str) -> str:
    r = render(card, lang)
    parts = [r["what_happening"], r["analogy"], r["risk_wait"], r["why_recommended"]] + r["what_go_does"] + r["risk_go"]
    return "\n".join(parts)


def _identifier_issue(text: str, displays: List[str]) -> bool:
    stripped = text
    for d in sorted(displays, key=len, reverse=True):
        stripped = stripped.replace(d, " ")
    low = stripped.lower()
    for rx in (_URL, _EMAIL, _IPV4, _KEYID, _UUID, _HEXID, _ATTACK_ANY, _OWN_ID, _SNAKE):
        if rx.search(stripped):
            return True
    if _IPV6.search(stripped) and re.search(r"(?i)[0-9a-f]{1,4}:[0-9a-f]{1,4}:", stripped):
        return True
    for h in _HOST.findall(stripped):
        if "." in h:
            return True
    try:
        from axoltek.swarm.explain import LIVE_VERBS
        for v in LIVE_VERBS:
            if v in low or suffix_of(v) in low:
                return True
    except Exception:
        return True
    return any(c in low for c in _CONNECTORS)


def _words(text: str) -> set:
    return {w.lower() for w in re.findall(r"[^\W\d_]+", text, flags=re.UNICODE)}


def _claim_issue(cand: str, tmpl_text: str, lang: str, claims: Mapping[str, Any]) -> bool:
    words = list(claims.get(lang) or []) + ([] if lang == "en" else list(claims.get("en") or []))
    cjk = lang in ("ja", "ko", "zh-Hans", "zh-Hant")
    cw, tw = _words(cand), _words(tmpl_text)
    for w in words:
        wl = w.lower()
        if cjk and _CJK_ANY.search(w):
            if wl in cand.lower() and wl not in tmpl_text.lower():
                return True
        elif wl in cw and wl not in tw:
            return True
    return False


def _language_issue(text: str, lang: str) -> bool:
    if lang == "ja":
        return not _KANA.search(text) or bool(_HANGUL.search(text))
    if lang == "ko":
        return not _HANGUL.search(text) or bool(_KANA.search(text))
    if lang in ("zh-Hans", "zh-Hant"):
        return not _HAN.search(text) or bool(_KANA.search(text) or _HANGUL.search(text))
    return bool(_CJK_ANY.search(text))


def validate_enrichment(card: Mapping[str, Any], lang: str, raw: Any) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """``(fields, None)`` when the model's rewording may be shown next to the card, else ``(None, reason_key)``."""
    try:
        if lang not in LANGS:
            return None, "wr.ai.enrich_refused.language"
        if not isinstance(raw, Mapping) or set(raw) != set(FIELDS) or not all(isinstance(raw[k], str) for k in FIELDS):
            return None, "wr.ai.enrich_refused.schema"
        out: Dict[str, str] = {}
        for k in FIELDS:
            if _MARKUP.search(raw[k]):
                return None, "wr.ai.enrich_refused.markup"
            v = _clean(raw[k], MAX_ENRICH_CHARS + 1)
            if not 1 <= len(v) <= MAX_ENRICH_CHARS or "█" in v or "[REDACTED" in v.upper():
                return None, "wr.ai.enrich_refused.schema"
            if _MARKUP.search(v):
                return None, "wr.ai.enrich_refused.markup"
            out[k] = v
        allt = "\n".join(out.values())
        tmpl_text = _template_text(card, lang)
        displays = [str(t.get("display")) for t in card.get("targets") or [] if isinstance(t, Mapping) and t.get("display")]
        if _identifier_issue(allt, displays):
            return None, "wr.ai.enrich_refused.identifier"
        for d in displays:
            if (d in tmpl_text) != (d in allt):
                return None, "wr.ai.enrich_refused.identifier"
        stripped, tstripped = allt, tmpl_text
        for d in displays:
            stripped, tstripped = stripped.replace(d, " "), tstripped.replace(d, " ")
        allowed_nums = set(_DIGITS.findall(tstripped))
        if any(x not in allowed_nums for x in _DIGITS.findall(stripped)):
            return None, "wr.ai.enrich_refused.number"
        tmpl = load_templates()
        if _claim_issue(allt, tmpl_text, lang, tmpl.get("claim_words") or {}):
            return None, "wr.ai.enrich_refused.claim"
        if _language_issue(allt, lang):
            return None, "wr.ai.enrich_refused.language"
        return out, None
    except TemplateError:
        return None, "wr.ai.enrich_refused.schema"
    except Exception:
        return None, "wr.ai.enrich_refused.schema"


__all__ = [
    "CARD_SCHEMA", "TEMPLATE_VERSION", "FIELDS", "VERB_FIELDS", "DETECTION_FIELDS", "DETECTION_CLASSES",
    "ADVICE_CLASSES", "WHY_BASES", "ASSET_CLASSES", "CARD_STATES", "TEMPLATE_PATH", "MESSAGE_KEYS", "TemplateError",
    "load_templates", "load_asset_classes", "template_keys", "build_card", "render", "card_sha256",
    "validate_enrichment", "targets_from_params", "card_id_for", "clean_facts", "param_value",
]

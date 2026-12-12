# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unified Python Jinja2 Report Renderer (posture-report.html & posture-report.md).

Design notes:
  - Generates HTML and Markdown reports from deterministic report-model.json and
    validated ai-sections.json.
  - Zero external calls to Google Fonts CDN (self-hosted inlined font stacks, fixing K17).
  - Strict Content Security Policy (CSP) with dynamic SHA-256 inline script hash pinning.
  - Generates identical output across all local and cloud LLM providers.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from jinja2 import Environment, FileSystemLoader, select_autoescape

from axoltek.compromise.classifier import ClassifiedFlow, FlowVerdict
from axoltek.report.ai_sections import validate_and_sanitize_ai_sections
from axoltek.report.map import generate_world_map_svg
from axoltek.graph.models import AttackGraph
from axoltek.graph.renderer import render_attack_graph_svg
from axoltek.report.model import build_report_model, save_report_model
from axoltek.report.compliance_map import build_compliance_rows, STANDARDS as COMPLIANCE_STANDARDS

TEMPLATE_DIR = Path(__file__).parent / "templates"
ASSETS_DIR = Path(__file__).parents[2] / "assets"

_LOGO_CACHE: Optional[str] = None

# Owner decision R6 (2026-12-04): the report BODY (finding titles, descriptions, fix steps and the
# AI narrative) stays in ENGLISH in every language by default. The report chrome (headings, labels,
# legends, catalogue text) is still fully translated, and each non-English report says plainly that
# the finding details are in English. Machine translation of the body by a language model is an
# experimental opt-in: AXOLTEK_LLM_BODY_TRANSLATE=1. Even then the free LOCAL model is only trusted
# for en/es; other languages (ja/ko/zh-*/fr/de/it/pt) also need AXOLTEK_CLOUD_TRANSLATE=1, an
# explicit "less reliable, check the wording" opt-in (GUI: "Also translate into other languages"). The
# flag name is historical: the SAME local model is used and nothing is sent to a cloud service. The
# model address is confined to this computer (axoltek.llm.ollama_url). The meaning guards in
# report_translate.py still apply.
_LOCAL_LLM_BODY_LANGS = {"en", "es"}
_TRUTHY = ("1", "true", "yes")


def _env_on(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY


def _body_translation_allowed(lang: str) -> bool:
    """True if the report body may be machine-translated into `lang`.

    English needs no translation. Any other language needs the explicit, experimental opt-in
    AXOLTEK_LLM_BODY_TRANSLATE=1; with it, the free local model handles es, and any other
    language additionally needs AXOLTEK_CLOUD_TRANSLATE=1. Off by default (decision R6)."""
    lang = lang or "en"
    if lang == "en":
        return True
    if not _env_on("AXOLTEK_LLM_BODY_TRANSLATE"):
        return False
    if lang in _LOCAL_LLM_BODY_LANGS:
        return True
    return _env_on("AXOLTEK_CLOUD_TRANSLATE")


def _load_logo_data_uri() -> str:
    """Load the Axoltek logo as a self-contained data: URI (mime sniffed from magic bytes).

    Returns '' if the asset is missing. CSP allows img-src 'self' data:.
    """
    global _LOGO_CACHE
    if _LOGO_CACHE is not None:
        return _LOGO_CACHE
    _LOGO_CACHE = ""
    try:
        raw = (ASSETS_DIR / "axoltek-logo-b64.txt").read_text(encoding="utf-8")
        b64 = "".join(raw.split())
        if "base64," in b64:  # tolerate a stored full data: URI
            b64 = b64.split("base64,", 1)[1]
        head = base64.b64decode(b64[:24] + "===")[:12]
        if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            mime = "image/webp"
        elif head[:8] == b"\x89PNG\r\n\x1a\n":
            mime = "image/png"
        elif head[:2] == b"\xff\xd8":
            mime = "image/jpeg"
        elif head[:5] == b"<?xml" or head[:4] == b"<svg":
            mime = "image/svg+xml"
        else:
            mime = "image/webp"
        _LOGO_CACHE = f"data:{mime};base64,{b64}"
    except Exception:
        _LOGO_CACHE = ""
    return _LOGO_CACHE


# CSP script-hash placeholder: emitted into the CSP meta at template render time, then
# replaced by _pin_script_hash() with the hash of the EXACT inline <script> bytes as rendered.
_SCRIPT_HASH_PLACEHOLDER = "__AXOLTEK_SCRIPT_HASH__"


class ReportIntegrityError(ValueError):
    """The rendered report contains script markup that is not the template's own control block."""


_ANY_SCRIPT_TAG = re.compile(r"<\s*script\b", re.IGNORECASE)


def compute_script_sha256(html_text: str) -> str:
    """Return base64 SHA-256 of the first inline <script> element's EXACT content.

    The browser hashes the verbatim text node between <script> and </script> (including
    the surrounding newlines) for CSP 'sha256-...' validation, so we must NOT strip. We
    also hash the RENDERED html (not the template), so masking/render differences can
    never desync the pinned hash from the served bytes.
    """
    # P3 security (CSP pinning): a report may contain at most ONE <script> element, the
    # template's own control block. Any other script markup means injected content got into the
    # page; hashing "the first script" would then whitelist the attacker's code, so refuse.
    if len(_ANY_SCRIPT_TAG.findall(html_text)) > 1:
        raise ReportIntegrityError(
            "refusing to write the report: it contains more than one <script> element "
            "(untrusted data was not escaped)")
    match = re.search(r"<script>(.*?)</script>", html_text, re.DOTALL)
    if not match:
        return ""
    script_bytes = match.group(1).encode("utf-8")
    digest = hashlib.sha256(script_bytes).digest()
    return base64.b64encode(digest).decode("ascii")


def _pin_script_hash(html: str) -> str:
    """Pin the CSP script-src sha256 to the hash of the EXACT rendered inline script.

    Handles both the fresh placeholder (first call, after render) and an already-pinned
    hash (second call, after masking) so the CSP self-corrects if any later transform
    changed the served script bytes. No inline script / no CSP hash => no-op.
    """
    real = compute_script_sha256(html)
    if not real:
        return html
    if _SCRIPT_HASH_PLACEHOLDER in html:
        return html.replace(_SCRIPT_HASH_PLACEHOLDER, real)
    return re.sub(
        r"(script-src 'sha256-)[A-Za-z0-9+/=]+(')",
        lambda m: m.group(1) + real + m.group(2),
        html, count=1,
    )


def _mdcell(value: Any) -> str:
    """Markdown table-cell / list-item safe text: one line, pipes escaped, no leading
    heading / quote / list markers (untrusted values are data, never structure)."""
    s = re.sub(r"[\r\n\u2028\u2029]+", " ", "" if value is None else str(value))
    s = s.replace("|", "\\|").replace("`", "'")
    return re.sub(r"^\s*[#>*+-]+\s*", "", s).strip()


def code_label(t: Any, prefix: str, code: Any) -> str:
    """People-facing label for an internal code (finding workstream ``fnd.ws_*``, status ``fnd.st_*``, ...).

    The code is normalised (lower case, non-alphanumerics -> ``_``) and looked up as ``prefix + code`` through the
    report translator ``t``; a code with no catalog key is shown as it is (never the key itself)."""
    raw = "" if code is None else str(code).strip()
    if not raw:
        return ""
    key = prefix + re.sub(r"[^a-z0-9]+", "_", raw.lower()).strip("_")
    try:
        val = t(key, raw)
    except Exception:
        return raw
    return raw if (not val or val == key) else str(val)


def get_jinja_env() -> Environment:
    """Initialize Jinja2 environment with autoescape enabled."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True
    )
    env.filters["mdcell"] = _mdcell
    env.globals["code_label"] = code_label
    from axoltek.legal import TEMPLATE_GLOBALS
    env.globals["legal"] = dict(TEMPLATE_GLOBALS)   # LIC-12 strings, single source: axoltek/legal.py
    return env


_EXT_CATALOG_CACHE: Dict[str, Dict[str, str]] = {}


def _load_ext_catalog(lang: str) -> Dict[str, str]:
    """Report-lane i18n keys not (yet) in the core CATALOG.

    English text lives in tools/axoltek/locales/en.json; a locale file may translate any of
    those keys (missing => English). Core CATALOG keys always win, so existing chrome is
    unchanged. Integration request: merge en.json into axoltek.i18n.CATALOG.
    """
    lang = lang or "en"
    if lang in _EXT_CATALOG_CACHE:
        return _EXT_CATALOG_CACHE[lang]
    out: Dict[str, str] = {}
    try:
        from axoltek.i18n import LOCALE_DIR
        en = json.loads((LOCALE_DIR / "en.json").read_text(encoding="utf-8"))
        if isinstance(en, dict):
            out = {k: v for k, v in en.items() if isinstance(v, str) and not k.startswith("_")}
        if lang != "en":
            f = LOCALE_DIR / f"{lang}.json"
            if f.exists():
                loc = json.loads(f.read_text(encoding="utf-8"))
                for k, v in (loc or {}).items():
                    if k in out and isinstance(v, str) and v.strip():
                        out[k] = v
    except Exception:
        pass
    _EXT_CATALOG_CACHE[lang] = out
    return out


def _report_translator(lang: str = "en"):
    """axoltek.i18n.translator(lang) extended with the report lane's new keys."""
    from axoltek.i18n import CATALOG, translator
    base = translator(lang)
    ext = _load_ext_catalog(lang)

    def t(key: str, default: str = "") -> str:
        if key not in CATALOG and key in ext:
            return ext[key]
        return base(key, default)

    return t


# ---- Wave 1 (adaptive defensive swarm): the report's "Adaptive defence" timeline ----------------------------
# Deterministic: built only from axoltek.swarm.report_view.adaptive_section (the blackboard), never from an AI.
# Every variant shows the section; when there is no adaptive run it says so plainly ("not run"), and the public
# audience versions (board, insurer, regulator) never include blackboard detail.
ADAPTIVE_PUBLIC_VARIANTS = ("board", "insurer", "regulator")
_ADAPT_VERIFICATION = {"VERIFIED_FIXED": "adapt.ver_verified_fixed", "STILL_OPEN": "adapt.ver_still_open",
                       "PENDING": "adapt.ver_pending", "NOT_APPLICABLE": "adapt.ver_not_applicable"}


_EMPTY_PARENS_RE = re.compile(r"[ \t]*[(（][ \t]*[)）]")


class _SafeParams(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def _adaptive_text(t, msg: Any) -> str:
    """Translate a swarm ``{key, params}`` message (or a bare key / plain string). A param whose name ends in
    ``_key`` holds another swarm key and is translated first. Unknown keys fall back to the key itself."""
    if msg is None or msg == "":
        return ""
    if isinstance(msg, str):
        return t(msg, msg) if msg.startswith(("swarm.", "adapt.")) else msg
    if not isinstance(msg, dict):
        return str(msg)
    key = str(msg.get("key") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    vals = {}
    for k, v in params.items():
        if str(k).endswith("_key") and isinstance(v, str) and v.startswith("swarm."):
            vals[k] = t(v, v)
        elif isinstance(v, (list, tuple)):
            vals[k] = ", ".join(str(x) for x in v)
        else:
            vals[k] = "" if v is None else str(v)
    if not key.startswith("swarm."):
        return key
    # A whole-network step (KEV list, drift check) has no single device: say "all devices", not a blank.
    if "asset" in vals and not vals["asset"].strip():
        vals["asset"] = t("adapt.all_devices", "all devices")
    try:
        text = t(key, key).format_map(_SafeParams(vals))
    except Exception:
        text = t(key, key)
    # An optional detail that is empty (e.g. an unknown service name) leaves "()" behind: drop it.
    return _EMPTY_PARENS_RE.sub("", text)


def _adaptive_fmt(t, key: str, default: str, **params) -> str:
    try:
        return t(key, default).format_map(_SafeParams({k: str(v) for k, v in params.items()}))
    except Exception:
        return default


def _adaptive_section_raw(engagement_dir: Optional[Union[str, Path]], public: bool) -> Optional[Dict[str, Any]]:
    """The swarm's report view, or None (no blackboard, public view, swarm core missing, or any error)."""
    if engagement_dir is None:
        return None
    try:
        from axoltek.swarm.report_view import adaptive_section
    except Exception:
        return None
    try:
        sec = adaptive_section(Path(engagement_dir), public=public)
    except Exception:
        return None
    return sec if isinstance(sec, dict) else None


def adaptive_report_context(engagement_dir: Optional[Union[str, Path]], t, public: bool = False) -> Dict[str, Any]:
    """Pre-translated "Adaptive defence" section for the report templates. ``state`` is ``full`` (a run is
    shown), ``public`` (audience version: detail withheld) or ``not_run``. Never raises."""
    out: Dict[str, Any] = {"state": "not_run", "title": t("adapt.title", "Adaptive defence"),
                           "intro": t("adapt.intro", ""), "note": "", "cycles": [], "totals": [],
                           "tempo": [], "chain": "", "chain_ok": True, "stop": "", "when": "", "earlier": "",
                           "ai": None, "approvals": "", "w4": None, "w5": None}
    if public:
        out["state"] = "public"
        out["note"] = t("adapt.public_note", "")
        pub = _adaptive_public_raw(engagement_dir)
        out["w4"] = _adaptive_wave4(pub, t, public=True)
        out["w5"] = _adaptive_wave5(pub, t, public=True)
        return out
    sec = _adaptive_section_raw(engagement_dir, public=False)
    if not sec:
        out["note"] = t("adapt.not_run", "")
        return out
    try:
        out["state"] = "full"
        ai = sec.get("ai") if isinstance(sec.get("ai"), dict) else {}
        if ai.get("used"):                  # Wave 2: a checked local model helped (never shown in public versions)
            models = [str(m)[:80] for m in (ai.get("models") or []) if isinstance(m, str) and m.strip()][:8]

            def _n(v):
                try:
                    return max(0, int(v or 0))
                except (TypeError, ValueError):
                    return 0
            out["intro"] = t("adapt.intro_ai", out["intro"])
            out["ai"] = {"title": t("adapt.ai_title", "AI help in this run"),
                         "summary": _adaptive_fmt(t, "adapt.ai_summary", "", models=", ".join(models) or "-",
                                                  ranked=_n(ai.get("ai_ranked")), fallbacks=_n(ai.get("fallbacks")),
                                                  dropped=_n(ai.get("notes_dropped_uncited")))}
        chain = sec.get("chain") if isinstance(sec.get("chain"), dict) else {}
        out["chain_ok"] = bool(chain.get("ok"))
        if chain.get("ok"):
            out["chain"] = _adaptive_fmt(t, "adapt.chain_ok", "", n=chain.get("entries", 0),
                                         head=str(chain.get("head") or "")[:16])
        else:
            out["chain"] = _adaptive_fmt(t, "adapt.chain_broken", "", reason=chain.get("reason") or "?")
        if sec.get("started_at"):
            out["when"] = _adaptive_fmt(t, "adapt.run_when", "", when=str(sec["started_at"]).replace("T", " ").replace("Z", " UTC"))
        if sec.get("later_attempt"):
            la = str(sec["later_attempt"])
            out["earlier"] = _adaptive_fmt(t, "adapt.later_refused", "", reason=t(f"swarm.stop.{la}", la))
        stop = sec.get("stop_reason")
        if stop:
            out["stop"] = _adaptive_fmt(t, "adapt.stop_reason", "",
                                        reason=t(f"swarm.stop.{stop}", str(stop)))
        for cyc in sec.get("cycles") or []:
            if not isinstance(cyc, dict):
                continue
            rows = []
            for it in cyc.get("items") or []:
                if not isinstance(it, dict):
                    continue
                obs = it.get("observation") if isinstance(it.get("observation"), dict) else {}
                ev = obs.get("evidence_ids") or []
                obs_text = _adaptive_text(t, obs)
                if ev:
                    obs_text += " " + _adaptive_fmt(t, "adapt.evidence", "", ids=", ".join(str(x) for x in ev))
                act = it.get("action") if isinstance(it.get("action"), dict) else {}
                act_text = _adaptive_text(t, act.get("msg")) or str(act.get("action_id") or "")
                tier = act.get("tier")
                act_key = (act.get("msg") or {}).get("key") if isinstance(act.get("msg"), dict) else None
                if tier is not None and act_text and act_key != "swarm.msg.recommend":   # that sentence names the tier
                    act_text = f"{act_text} ({_adaptive_fmt(t, 'dfc.tier', 'Tier {tier}', tier=tier)})"
                appr = str(it.get("approved") or "NONE")
                appr_text = _adaptive_approved(t, appr)
                ver = str(it.get("verification") or "NOT_APPLICABLE")
                dec = str(it.get("decided_by") or "rule")
                rows.append({
                    "time": str(it.get("ts") or ""),
                    "trigger": _adaptive_text(t, it.get("trigger")),
                    "observation": obs_text,
                    "route": _adaptive_text(t, it.get("route")) or "-",
                    "action": act_text or "-",
                    "approved": appr_text,
                    "verification": t(_ADAPT_VERIFICATION.get(ver, "adapt.ver_not_applicable"), ver),
                    "decided": t("adapt.decided_model", "") if dec == "model" else t("adapt.decided_rule", ""),
                    # model-written English note (cited, sanitised by lane A); autoescaped, marked lang="en"
                    "ai_note": (it.get("ai_note").strip()[:600] if isinstance(it.get("ai_note"), str)
                                and out["ai"] else ""),
                })
            out["cycles"].append({"label": _adaptive_fmt(t, "adapt.cycle", "", n=cyc.get("cycle", "")),
                                  "rows": rows})
        tot = sec.get("totals") if isinstance(sec.get("totals"), dict) else {}
        for k, key in (("auto_done", "adapt.tot_auto_done"), ("recommended", "adapt.tot_recommended"),
                       ("verified_fixed", "adapt.tot_verified_fixed"), ("still_open", "adapt.tot_still_open"),
                       ("refused", "adapt.tot_refused"), ("injection_contained", "adapt.tot_injection")):
            out["totals"].append({"label": t(key, k), "value": int(tot.get(k) or 0)})
        # Wave 3: one plain line on approvals (by people / by the signed Tier-2 policy / waiting / expired), only
        # when the run had something to approve.
        # The swarm writes these in a separate "approval_totals" block (contract 8.1: the Wave 1 "totals" key set
        # is pinned); older or hand-made sections may carry them inside "totals".
        apt = sec.get("approval_totals") if isinstance(sec.get("approval_totals"), dict) else tot
        if any(k in apt for k in ("approved_by_people", "auto_policy", "waiting", "expired")):
            ap = {k: _adaptive_count(apt.get(k)) for k in ("approved_by_people", "auto_policy", "waiting", "expired")}
            if any(ap.values()):
                out["approvals"] = _adaptive_fmt(t, "adapt.approvals_line", "", people=ap["approved_by_people"],
                                                 policy=ap["auto_policy"], waiting=ap["waiting"],
                                                 expired=ap["expired"])
        tempo =sec.get("tempo") if isinstance(sec.get("tempo"), dict) else {}
        if tempo.get("evidence_to_action_s") is not None:
            out["tempo"].append(_adaptive_fmt(t, "adapt.tempo_ev", "", s=tempo["evidence_to_action_s"]))
        if tempo.get("kev_to_proposal_s") is not None:
            out["tempo"].append(_adaptive_fmt(t, "adapt.tempo_kev", "", s=tempo["kev_to_proposal_s"]))
        if not out["tempo"]:
            out["tempo"].append(t("adapt.tempo_none", ""))
        out["w4"] = _adaptive_wave4(sec, t, public=False)
        out["w5"] = _adaptive_wave5(sec, t, public=False)
    except Exception:
        out.update(state="not_run", note=t("adapt.not_run", ""), cycles=[], totals=[], tempo=[], ai=None,
                   intro=t("adapt.intro", ""), approvals="", w4=None, w5=None)
    return out


# ---- Wave 4: likely next attacker moves (predictions), attack-stage coverage, defender tempo, Watcher counts ------
# Built from report_view (contract 3.8): adaptive_section for the full report, adaptive_public_section for the
# board / insurer / regulator versions (routes in attack-stage words only: no devices, hosts or ports).
_ADAPT_PHASES = ("recon", "foothold", "privilege_escalation", "internal_recon", "lateral_movement", "persistence",
                 "objectives")
_ADAPT_TEMPO_KINDS = ("evidence_to_proposal", "proposal_to_approval", "approval_to_verified", "trip_to_draft")


def _adaptive_public_raw(engagement_dir: Optional[Union[str, Path]]) -> Optional[Dict[str, Any]]:
    if engagement_dir is None:
        return None
    try:
        from axoltek.swarm.report_view import adaptive_public_section
        sec = adaptive_public_section(Path(engagement_dir))
    except Exception:
        return None
    return sec if isinstance(sec, dict) else None


def _adaptive_dur(t, seconds) -> str:
    try:
        s = max(0, int(seconds))
    except (TypeError, ValueError):
        return "-"
    if s < 120:
        return _adaptive_fmt(t, "adapt.dur_s", "{n} seconds", n=s)
    if s < 7200:
        return _adaptive_fmt(t, "adapt.dur_min", "{n} minutes", n=round(s / 60))
    return _adaptive_fmt(t, "adapt.dur_h", "{n} hours", n=round(s / 3600))


def _adaptive_phase(t, p) -> str:
    p = str(p or "")
    return t("swarm.phase." + p, p.replace("_", " ")) if p in _ADAPT_PHASES else "-"


def _adaptive_wave4(sec: Optional[Dict[str, Any]], t, public: bool) -> Optional[Dict[str, Any]]:
    """Pre-translated Wave 4 parts, or None when the run has none. Never raises. Public versions never carry a
    route title (it names a device): the route is "Predicted route n" with its attack stages."""
    if not isinstance(sec, dict):
        return None
    try:
        out: Dict[str, Any] = {"routes": None, "coverage": None, "tempo": None, "watcher": None}
        rv = sec.get("routes") if isinstance(sec.get("routes"), dict) else None
        if rv is not None:
            rows = []
            for i, r in enumerate((rv.get("top") or [])[:3], start=1):
                if not isinstance(r, dict):
                    continue
                stages = " \u2192 ".join(_adaptive_phase(t, p) for p in (r.get("phases") or [])[:8]) or "-"
                state = r.get("state") if r.get("state") in ("open", "being_closed", "closed") else "open"
                title = _adaptive_fmt(t, "adapt.route_n", "Predicted route {n}", n=i)
                if not public:
                    title = _adaptive_text(t, r.get("title")) or title
                rows.append({"title": title, "stages": stages, "state": t("swarm.route.state." + state, state),
                             "state_id": state, "score": _adaptive_count(r.get("score"))})
            tot = rv.get("totals") if isinstance(rv.get("totals"), dict) else {}
            prev = rv.get("previous") if isinstance(rv.get("previous"), dict) else {}
            now_open = _adaptive_count(tot.get("open"))
            out["routes"] = {
                "title": t("adapt.routes_title", "Likely next attacker moves (predictions)"),
                "intro": t("adapt.routes_intro", ""), "rows": rows,
                "none": t("adapt.routes_none", "") if not rows else "",
                "totals": _adaptive_fmt(t, "adapt.routes_totals", "", open=now_open,
                                        being_closed=_adaptive_count(tot.get("being_closed")),
                                        closed=_adaptive_count(tot.get("closed"))),
                "trend": (_adaptive_fmt(t, "adapt.routes_trend", "", before=_adaptive_count(prev.get("open")),
                                        now=now_open) if prev.get("open") is not None else ""),
                "public": t("adapt.routes_public", "") if public else ""}
        cv = sec.get("coverage") if isinstance(sec.get("coverage"), dict) else None
        if cv is not None:
            rows = []
            for p in (cv.get("phases") or [])[:12]:
                if not isinstance(p, dict) or p.get("phase") not in _ADAPT_PHASES:
                    continue
                st = p.get("state") if p.get("state") in ("covered", "partial", "gap") else "gap"
                rows.append({"phase": _adaptive_phase(t, p.get("phase")),
                             "detections": _adaptive_count(p.get("detections")),
                             "hardening": _adaptive_count(p.get("hardening")),
                             "deception": _adaptive_count(p.get("deception")),
                             "state": t("swarm.coverage." + st, st), "state_id": st})
            out["coverage"] = {"title": t("adapt.coverage_title", "Attack-stage coverage"),
                               "intro": t("adapt.coverage_intro", ""), "rows": rows,
                               "gaps": _adaptive_fmt(t, "adapt.coverage_gaps", "", n=_adaptive_count(cv.get("gaps"))),
                               "none": t("adapt.coverage_none", "") if not rows else ""}
        tp = sec.get("tempo") if isinstance(sec.get("tempo"), dict) else None
        if tp is not None and isinstance(tp.get("items"), list):
            band = tp.get("band_s") if isinstance(tp.get("band_s"), list) and len(tp["band_s"]) == 2 else [900, 14400]
            lines = []
            for it in tp["items"][:6]:
                if not isinstance(it, dict) or it.get("kind") not in _ADAPT_TEMPO_KINDS:
                    continue
                kind = t("adapt.tempo_kind." + it["kind"], it["kind"])
                if it.get("seconds") is None:
                    lines.append(_adaptive_fmt(t, "adapt.tempo_unmeasured", "", kind=kind))
                    continue
                wb = it.get("within_band")
                if wb is True:
                    band_txt = t("adapt.tempo_within", "")
                elif wb is False:
                    band_txt = t("adapt.tempo_outside", "")
                else:
                    band_txt = t("adapt.tempo_band_unknown", "")
                lines.append(_adaptive_fmt(t, "adapt.tempo_line", "", kind=kind, time=_adaptive_dur(t, it["seconds"]),
                                           count=_adaptive_count(it.get("count")), band=band_txt))
            if lines:
                out["tempo"] = {"title": t("adapt.tempo_title", ""),
                                "intro": _adaptive_fmt(t, "adapt.tempo_intro", "", low=_adaptive_dur(t, band[0]),
                                                       high=_adaptive_dur(t, band[1])),
                                "lines": lines}
        wv = sec.get("watcher") if isinstance(sec.get("watcher"), dict) else None
        if wv is not None:
            rows_w = [("agentic_alerts", "adapt.watcher_agentic"), ("scanner_clients", "adapt.watcher_scanners"),
                      ("agent_like_identities", "adapt.watcher_agents"), ("beacons", "adapt.watcher_beacons"),
                      ("tarpit_files", "adapt.watcher_tarpit")]
            if "llm_spend_spikes" in wv:                       # Wave 5 (contract 2.6)
                rows_w.append(("llm_spend_spikes", "adapt.watcher_llm"))
            out["watcher"] = {"title": t("adapt.watcher_title", "What the watcher noticed"),
                              "rows": [{"label": t(key, k), "value": _adaptive_count(wv.get(k))} for k, key in rows_w]}
        if not any(out.values()):
            return None
        return out
    except Exception:
        return None


_ADAPT_CER_STATES = ("not_done", "active", "catalogue_changed", "revoked", "damaged")
_ADAPT_SBX_STATES = ("never", "verified", "partial", "unavailable", "stale")


def _adaptive_wave5(sec: Optional[Dict[str, Any]], t, public: bool) -> Optional[Dict[str, Any]]:
    """Pre-translated Wave 5 parts (contract 3.9): the closed loop (found -> approved -> done -> checked again ->
    still open), response packages, decoys, detections proven on sample attacks, and the safeguards. Counts and
    attack-stage words only, in every variant (no devices, commands, names or decoy locations). None when the run has
    none of these parts. Never raises."""
    if not isinstance(sec, dict):
        return None
    try:
        out: Dict[str, Any] = {"loop": None, "respond": None, "decoys": None, "replay": None, "trust": None}
        ex = sec.get("executions") if isinstance(sec.get("executions"), dict) else None
        if ex is not None:
            tot = sec.get("totals") if isinstance(sec.get("totals"), dict) else {}
            apt = sec.get("approvals") if isinstance(sec.get("approvals"), dict) else {}
            c = {k: _adaptive_count(ex.get(k)) for k in ("succeeded", "rolled_back", "manual_rollback", "refused",
                                                         "verified_fixed")}
            ran = c["succeeded"] + c["rolled_back"] + c["manual_rollback"]
            out["loop"] = {"title": t("adapt.loop_title", "Closed loop: found, approved, done, checked again"),
                           "intro": t("adapt.loop_intro", ""),
                           "line": _adaptive_fmt(t, "adapt.loop_line", "", approved=_adaptive_count(
                               apt.get("approved_by_people")) + _adaptive_count(apt.get("auto_policy")),
                               succeeded=c["succeeded"], rolled_back=c["rolled_back"], manual=c["manual_rollback"],
                               refused=c["refused"], verified=c["verified_fixed"],
                               open=_adaptive_count(tot.get("still_open"))),
                           "none": t("adapt.loop_none", "") if not ran else ""}
        rp = sec.get("respond") if isinstance(sec.get("respond"), dict) else None
        if rp is not None:
            secs = rp.get("trip_to_draft_s")
            out["respond"] = {"title": t("adapt.respond_title", "Response packages"),
                              "line": _adaptive_fmt(t, "adapt.respond_line", "",
                                                    drafts=_adaptive_count(rp.get("drafts")),
                                                    waiting=_adaptive_count(rp.get("waiting_two_people")),
                                                    released=_adaptive_count(rp.get("released")),
                                                    refused=_adaptive_count(rp.get("refused"))),
                              "speed": (_adaptive_fmt(t, "adapt.respond_speed", "", time=_adaptive_dur(t, secs))
                                        if secs is not None else ""),
                              "note": t("adapt.respond_note", "")}
        dc = sec.get("decoys") if isinstance(sec.get("decoys"), dict) else None
        if dc is not None:
            out["decoys"] = {"title": t("adapt.decoys_title", "Decoys"),
                             "line": _adaptive_fmt(t, "adapt.decoys_line", "", active=_adaptive_count(dc.get("active")),
                                                   soon=_adaptive_count(dc.get("expiring_soon")),
                                                   expired=_adaptive_count(dc.get("expired")))}
        rl = sec.get("replay") if isinstance(sec.get("replay"), dict) else None
        if rl is not None:
            rows = []
            for p in (rl.get("phases") or [])[:12]:
                if isinstance(p, dict) and p.get("phase") in _ADAPT_PHASES:
                    rows.append({"phase": _adaptive_phase(t, p.get("phase")), "fired": _adaptive_count(p.get("fired")),
                                 "missed": _adaptive_count(p.get("missed"))})
            rt = rl.get("totals") if isinstance(rl.get("totals"), dict) else {}
            out["replay"] = {"title": t("adapt.replay_title", "Detections proven on sample attacks"),
                             "intro": t("adapt.replay_intro", ""), "rows": rows,
                             "totals": _adaptive_fmt(t, "adapt.replay_totals", "", fired=_adaptive_count(rt.get("fired")),
                                                     partial=_adaptive_count(rt.get("partial")),
                                                     missed=_adaptive_count(rt.get("missed"))),
                             "none": t("adapt.replay_none", "") if not rows else ""}
        tr = sec.get("trust") if isinstance(sec.get("trust"), dict) else None
        if tr is not None:
            cer = tr.get("ceremony") if tr.get("ceremony") in _ADAPT_CER_STATES else "damaged"
            sbx = tr.get("sandbox") if tr.get("sandbox") in _ADAPT_SBX_STATES else "unavailable"
            out["trust"] = {"title": t("adapt.trust_title", "Safeguards"),
                            "rows": [_adaptive_fmt(t, "adapt.trust_ceremony", "", state=t("cer.state." + cer, "")),
                                     _adaptive_fmt(t, "adapt.trust_sandbox", "", state=t("sbx.state." + sbx, "")),
                                     t("adapt.trust_heads_ok" if tr.get("heads_intact") is not False
                                       else "adapt.trust_heads_bad", "")]}
        if not any(out.values()):
            return None
        return out
    except Exception:
        return None


def _adaptive_count(v) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


_APPROVED_BY_RE = re.compile(r'^APPROVED_BY:\[(.{1,400})\]$')


def _adaptive_approved(t, appr: str) -> str:
    """The "Approved by" cell in plain words: automatic Tier 1, nobody, named people (Wave 3 signed tickets), the
    signed Tier-2 policy or expired. Names come from the blackboard (typed by people) and are autoescaped later."""
    if appr == "AUTO_TIER1":
        return t("adapt.approved_auto", "")
    if appr == "NONE":
        return t("adapt.approved_none", "")
    if appr == "EXPIRED":
        return t("adapt.approved_expired", "Nobody decided in time (expired, not run)")
    if appr.startswith("AUTO_POLICY:"):
        return t("adapt.approved_policy", "Your signed Tier-2 policy")
    m = _APPROVED_BY_RE.match(appr)
    if m:
        try:
            names = [str(n).strip()[:80] for n in json.loads("[" + m.group(1) + "]") if str(n).strip()]
        except ValueError:
            names = []
        if names:
            return _adaptive_fmt(t, "adapt.approved_people", "", names=" + ".join(names[:2]))
    if appr.startswith("APPROVED_BY:"):           # Contract 2.5 form "APPROVED_BY:<name>[ + <name>]"
        names = " + ".join(n.strip()[:80] for n in appr[len("APPROVED_BY:"):].split("+") if n.strip())[:200]
        if names:
            return _adaptive_fmt(t, "adapt.approved_people", "", names=names)
    return appr[:120]


def _ai_section_svgs(model: Dict[str, Any], t) -> Dict[str, str]:
    """Inline SVGs for the AI-readiness layer radar and the Rep-4 trend charts."""
    out = {"air_radar_svg": "", "trend_sla_svg": "", "trend_open_svg": "", "trend_mttr_svg": "", "trend_kev_svg": ""}
    try:
        from axoltek.report.charts import build_layer_radar_svg, build_trend_svg
        out["air_radar_svg"] = build_layer_radar_svg((model.get("ai_readiness") or {}).get("layers") or [], t=t)
        series = (model.get("trends") or {}).get("series") or {}
        out["trend_sla_svg"] = build_trend_svg(series.get("sla_compliance_pct"), t("trend.sla", "SLA compliance (%)"), "%", 100)
        out["trend_open_svg"] = build_trend_svg(series.get("open"), t("trend.open", "Open findings"))
        out["trend_mttr_svg"] = build_trend_svg(series.get("mttr_days"), t("trend.mttr", "Mean time to remediate (days)"), "d")
        out["trend_kev_svg"] = build_trend_svg(series.get("kev_exposure_window_hours_max"),
                                               t("trend.kev", "Longest open KEV exposure (hours)"), "h")
    except Exception:
        pass
    return out


def _gap_views(model: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The model's framework gap views (contract 3.13), only well-formed dict entries."""
    views = (model or {}).get("gap_views") or []
    return [v for v in views if isinstance(v, dict) and v.get("framework")] if isinstance(views, list) else []


def _display_views(views: List[Dict[str, Any]], lang: str) -> List[Dict[str, Any]]:
    """Gap views with control titles in ``lang`` for display (P4 per-locale sidecars, English fallback;
    control IDs stay English). Never raises: on any problem the English views are rendered."""
    if not lang or lang == "en":
        return views
    try:
        from axoltek.governance import gap_view as GV
        return GV.localize_gap_views(views, lang)
    except Exception:
        return views


def localized_rule_fields(model: Dict[str, Any], lang: str) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """``[(finding, {field: text in lang})]`` for hardening-rule findings that have sidecar wording in
    ``lang`` (title, description, business impact, remediation, verification). Empty for English, other
    findings and missing translations. Never raises."""
    if not lang or lang == "en":
        return []
    try:
        from axoltek.patch.hardening_rules import localize_finding
    except Exception:
        return []
    out = []
    for f in (model or {}).get("findings") or []:
        if not isinstance(f, dict):
            continue
        try:
            loc = localize_finding(f, lang)
        except Exception:
            continue
        changed = {k: v for k, v in loc.items() if f.get(k) != v}
        if changed:
            out.append((f, changed))
    return out


def framework_attributions(gap_views: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Footer attribution lines for the rendered gap views: one per framework, in view order, taken
    verbatim from the catalogue ``attribution`` field (never translated)."""
    out: List[Dict[str, str]] = []
    seen = set()
    for v in gap_views or []:
        fw = str(v.get("framework") or "")
        att = str(v.get("attribution") or "").strip()
        if not att or fw in seen:
            continue
        seen.add(fw)
        out.append({"framework": fw, "title": str(v.get("title") or fw), "attribution": att})
    return out


def flows_from_model(model: Dict[str, Any]) -> List[ClassifiedFlow]:
    raw_list = model.get("call_home_flows", [])
    flows: List[ClassifiedFlow] = []
    for f in raw_list:
        try:
            verdict_str = f.get("verdict", "UNKNOWN")
            verdict = FlowVerdict(verdict_str) if verdict_str in FlowVerdict._value2member_map_ else FlowVerdict.UNKNOWN
            flows.append(ClassifiedFlow(
                src_ip=f.get("src_ip", "127.0.0.1"),
                src_port=int(f.get("src_port", 0)),
                dst_ip=f.get("dst_ip", ""),
                dst_port=int(f.get("dst_port", 0)),
                protocol=f.get("protocol", "tcp"),
                process_name=f.get("process_name", ""),
                pid=int(f.get("pid", 0)),
                verdict=verdict,
                asn=int(f.get("asn", 0)),
                org=f.get("org", ""),
                country_code=f.get("country_code", "XX"),
                country_name=f.get("country_name", "Unknown"),
                latitude=float(f.get("latitude", 0.0)),
                longitude=float(f.get("longitude", 0.0)),
                threat_source=f.get("threat_source", "None"),
                beacon_jitter=float(f["beacon_jitter"]) if f.get("beacon_jitter") is not None else None,
                is_beacon=bool(f.get("is_beacon", False)),
                rationale=f.get("rationale", "")
            ))
        except Exception:
            pass
    return flows


def render_html_report(
    model: Dict[str, Any],
    ai_sections: Optional[Dict[str, Any]] = None,
    lang: str = "en",
    engagement_dir: Optional[Union[str, Path]] = None,
    body_in_lang: bool = False,
) -> str:
    """Render client-ready HTML report with inlined styles and CSP script pinning.

    ``body_in_lang`` is True only when the finding text was machine-translated into ``lang``
    (experimental opt-in); by default a non-English report says the finding details are in English."""
    t = _report_translator(lang)

    # Strict CSP without external network calls. The script hash is a placeholder here and
    # is pinned to the EXACT rendered <script> bytes by _pin_script_hash() below, so the
    # browser's own hash of the served inline control block always matches script-src.
    csp_header = (
        f"default-src 'none'; style-src 'unsafe-inline'; "
        f"script-src 'sha256-{_SCRIPT_HASH_PLACEHOLDER}'; img-src 'self' data:; "
        f"object-src 'none'; base-uri 'none'; form-action 'none';"
    )

    flows = flows_from_model(model)
    map_svg = generate_world_map_svg(flows) if flows else ""

    raw_graph = model.get("attack_graph")
    if raw_graph:
        graph_obj = AttackGraph.from_dict(raw_graph)
    else:
        graph_obj = AttackGraph()
    attack_graph_svg = render_attack_graph_svg(graph_obj) if graph_obj.nodes else ""

    # Branding + restored rich sections (radar, topology + draw.io, compliance alignment).
    logo_data_uri = _load_logo_data_uri()
    maturity_radar_svg = ""
    topology_svg = ""
    try:
        from axoltek.report.charts import build_maturity_radar_svg, build_topology_svg
        maturity_radar_svg = build_maturity_radar_svg(model.get("maturity_scorecard") or {}, t=t)
        topology_svg = build_topology_svg(model, t=t)
    except Exception:
        pass
    try:
        compliance_rows = build_compliance_rows(model)
    except Exception:
        compliance_rows = []
    drawio_xml = ""
    if engagement_dir is not None:
        try:
            dp = Path(engagement_dir) / "report" / "topology.drawio.xml"
            if dp.exists():
                drawio_xml = dp.read_text(encoding="utf-8")
        except Exception:
            drawio_xml = ""

    # Rich visuals (KPI tiles, donut, attack paths, exposure map, heatmap, asset bars, roadmap, defence flow),
    # all built from the model alone; any that fails or has no data is '' and its section is hidden.
    try:
        from axoltek.report.visuals import visual_context
        visuals = visual_context(model, t=t, compliance_rows=compliance_rows)
    except Exception:
        from axoltek.report.visuals import VISUAL_KEYS
        visuals = {k: "" for k in VISUAL_KEYS}

    gap_views = _display_views(_gap_views(model), lang)
    env = get_jinja_env()
    template = env.get_template("posture_report.html.j2")
    html = template.render(
        model=model,
        ai_sections=ai_sections,
        csp_header=csp_header,
        call_home_map_svg=map_svg,
        attack_graph_svg=attack_graph_svg,
        logo_data_uri=logo_data_uri,
        maturity_radar_svg=maturity_radar_svg,
        topology_svg=topology_svg,
        compliance_rows=compliance_rows,
        compliance_standards=COMPLIANCE_STANDARDS,
        drawio_xml=drawio_xml,
        body_in_lang=body_in_lang,
        gap_views=gap_views,
        framework_attributions=framework_attributions(gap_views),
        adaptive=adaptive_report_context(engagement_dir, t),
        t=t, lang=lang,
        **_ai_section_svgs(model, t),
        **visuals,
    )
    # Contents list + back-to-top links from the sections that actually rendered (no script is added, so the
    # hash pinned below still covers the single inline control block).
    from axoltek.report.navigation import inject_navigation
    html = inject_navigation(html, t)
    return _pin_script_hash(html)


def render_markdown_report(
    model: Dict[str, Any],
    ai_sections: Optional[Dict[str, Any]] = None,
    lang: str = "en",
    body_in_lang: bool = False,
    engagement_dir: Optional[Union[str, Path]] = None,
) -> str:
    """Render executive Markdown report (``body_in_lang`` as for :func:`render_html_report`;
    ``engagement_dir`` feeds the Wave 1 "Adaptive defence" timeline, "not run" when absent)."""
    env = get_jinja_env()
    template = env.get_template("posture_report.md.j2")
    gap_views = _display_views(_gap_views(model), lang)
    t = _report_translator(lang)
    return template.render(
        model=model,
        ai_sections=ai_sections,
        body_in_lang=body_in_lang,
        gap_views=gap_views,
        framework_attributions=framework_attributions(gap_views),
        adaptive=adaptive_report_context(engagement_dir, t),
        t=t, lang=lang,
    )


_PLAIN_PRIORITY = {
    "Critical": "Urgent - do first", "High": "Important - do soon",
    "Medium": "Worth doing", "Low": "Minor", "Info": "Optional",
}


def _remediation_items(model: Dict[str, Any]) -> list:
    """Build the Tier 1 (guided) + Tier 2 (assisted) list for the separate
    remediation report via the remediation agent (roadmap #9), correlating findings
    with their generated scripts.

    Tier 1 steps come from the agent (deterministic by default; refined by a LOCAL
    model when AXOLTEK_REMEDIATION_LLM=1 and Ollama is reachable). Tier 2 assisted
    actions are from the agent's fixed safe-action map; the generated script is also
    attached for review."""
    import os as _os
    from axoltek.report.remediation_agent import build_remediation_plan, build_remediation_plan_v2

    use_llm = _os.environ.get("AXOLTEK_REMEDIATION_LLM", "") in ("1", "true", "yes")
    from axoltek.llm.ollama_url import local_ollama_url
    ollama_url = local_ollama_url()   # loopback only: a remote OLLAMA_HOST is ignored
    model_id = _os.environ.get("AXOLTEK_REMEDIATION_MODEL", "llama3.2:3b")

    # Wave 0 (design 10): plans come from build_remediation_plan_v2 so signed-catalogue entries appear. The
    # catalogue is loaded once; commands still come only from the fixed map / signed catalogue. Any catalogue
    # problem falls back to the v1 plan for that finding (legacy behaviour unchanged).
    catalogue = None
    try:
        from axoltek.remediation.catalogue import load_catalogue
        catalogue = load_catalogue()
    except Exception:
        catalogue = None

    scripts = {r.get("finding_id"): r for r in (model.get("remediations") or [])}
    items = []
    for f in (model.get("findings") or []):
        rem_text = (f.get("remediation") or "").strip()
        if not rem_text and f.get("id") not in scripts:
            continue
        plan = None
        if catalogue is not None:
            try:
                plan = build_remediation_plan_v2(f, use_llm=use_llm, ollama_url=ollama_url, model=model_id,
                                                 catalogue=catalogue)
            except Exception:
                plan = None
        if plan is None:
            plan = build_remediation_plan(f, use_llm=use_llm, ollama_url=ollama_url, model=model_id)
        cat = plan.get("catalogue") if isinstance(plan.get("catalogue"), dict) else {}
        sev = f.get("severity_normalized", "Medium")
        sc = scripts.get(f.get("id"))
        items.append({
            "id": f.get("id"),
            "title": f.get("title", "Finding"),
            "severity": sev,
            "priority": _PLAIN_PRIORITY.get(sev, sev),
            "workstream": f.get("workstream", "general"),
            "assets": f.get("assets", ""),
            "tier1_steps": plan["tier1_steps"],
            "tier1_source": plan["tier1_source"],
            "tier1_text": rem_text or "Review this finding with your IT support.",
            "tier2_action": plan.get("tier2"),
            "tier2_script": (sc or {}).get("script", ""),
            # Signed-catalogue entries (titles + plain guidance only; argv is never placed in the report here).
            "catalogue_entries": [e for e in (cat.get("entries") or []) if isinstance(e, dict)],
            "catalogue_signed": bool(cat.get("signed")),
        })
    return items


def render_remediation_report(model: Dict[str, Any], lang: str = "en", body_in_lang: bool = False) -> str:
    """Render the separate, self-contained HTML remediation plan (Tier 1 + Tier 2).

    ``body_in_lang`` as for :func:`render_html_report`."""
    translator = _report_translator
    # Hashed single inline control block (theme toggle + print), pinned to the rendered bytes.
    csp_header = (
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
        f"script-src 'sha256-{_SCRIPT_HASH_PLACEHOLDER}'; "
        "object-src 'none'; base-uri 'none'; form-action 'none';"
    )
    env = get_jinja_env()
    template = env.get_template("remediation_report.html.j2")
    t = translator(lang)
    try:
        from axoltek.report import visuals as V
        rem_visuals = dict(V.kpi_and_donut(model, t), roadmap_svg=V.roadmap(model, t))
    except Exception:
        rem_visuals = {"kpi_tiles_html": "", "severity_donut_svg": "", "roadmap_svg": ""}
    html = template.render(model=model, rem_items=_remediation_items(model),
                           csp_header=csp_header, t=t, lang=lang,
                           body_in_lang=body_in_lang, logo_data_uri=_load_logo_data_uri(),
                           **rem_visuals)
    return _pin_script_hash(html)


def build_report_v2(
    engagement_dir: Union[str, Path],
    out_html: Optional[Union[str, Path]] = None,
    out_md: Optional[Union[str, Path]] = None,
    demo_mode: bool = False,
    lang: str = "en",
    persist_lifecycle: bool = True,
    frameworks: Optional[List[str]] = None,
) -> Tuple[Path, Path, Path]:
    """Execute complete Report v2 pipeline for an engagement directory.

    ``persist_lifecycle=False`` (dry runs) reads lifecycle/triage.json without updating it.
    ``frameworks`` (e.g. from ``--frameworks``; keys already checked against the loaded catalogues by
    :func:`validate_frameworks`) overrides ``scope.reporting.frameworks`` for the gap views.
    """
    eng = Path(engagement_dir)
    report_dir = eng / "report"
    report_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build and save deterministic facts core
    if frameworks:
        model = build_report_model(eng, demo_mode=demo_mode, persist_lifecycle=persist_lifecycle,
                                   frameworks=list(frameworks))
    else:
        model = build_report_model(eng, demo_mode=demo_mode, persist_lifecycle=persist_lifecycle)
    model_path = report_dir / "report-model.json"
    save_report_model(model, model_path)

    # 2. Check for and validate AI sections
    ai_sections_path = report_dir / "ai-sections.json"
    ai_sections_doc = None
    if ai_sections_path.exists():
        try:
            raw_ai = json.loads(ai_sections_path.read_text(encoding="utf-8"))
            ai_sections_doc, _ = validate_and_sanitize_ai_sections(raw_ai, model)
        except Exception:
            pass

    # 2b. Report BODY language (roadmap #1, owner decision R6). Chrome is handled by i18n. By
    #     default the body (finding + narrative text) stays ENGLISH in every language and no
    #     language model is called. Only the experimental opt-in AXOLTEK_LLM_BODY_TRANSLATE=1
    #     machine-translates it (local model: es; others also need AXOLTEK_CLOUD_TRANSLATE=1),
    #     see _body_translation_allowed. The audience variants use the English
    #     report-model.json saved above plus the same sidecar wording (build_report_variants),
    #     so by default every document carries the same finding text (UAT R7).
    # 2a. Hardening-rule wording from the per-locale sidecars (data/hardening/i18n/<lang>/). Computed from
    #     the English text BEFORE any machine translation and applied AFTER it, so the reviewed sidecar
    #     wording always wins. report-model.json (saved above) keeps the English text.
    rule_text = localized_rule_fields(model, lang)
    body_translated = False
    if lang and lang != "en" and _body_translation_allowed(lang):
        try:
            import os as _os
            from axoltek.llm.ollama_url import local_ollama_url
            from axoltek.report.report_translate import translate_model
            body_translated = translate_model(
                model, lang, engagement_dir=eng,
                ollama_url=local_ollama_url(),   # loopback only: a remote OLLAMA_HOST is ignored
                model_id=_os.environ.get("AXOLTEK_TRANSLATE_MODEL", "llama3.2:3b"),
                ai_sections=ai_sections_doc,
            )
        except Exception:
            body_translated = False  # leave English if the model is unavailable
    for _f, _fields in rule_text:
        _f.update(_fields)

    # 3. Render HTML + Markdown to strings
    body_in_lang = (lang == "en") or body_translated
    html_content = render_html_report(model, ai_sections=ai_sections_doc, lang=lang,
                                      engagement_dir=eng, body_in_lang=body_in_lang)
    md_content = render_markdown_report(model, ai_sections=ai_sections_doc, lang=lang,
                                        body_in_lang=body_in_lang, engagement_dir=eng)

    # 3b. Identity masking (DOM-21): unless credentialDisclosure='full', replace account names,
    #     SSIDs and hostnames with stable tokens in BOTH outputs, and persist the token map on
    #     the assessor side (assets/, never report/). The inline <script> holds no engagement
    #     identifiers, so masking never changes it and the CSP script hash stays valid.
    from axoltek.report.mask import build_mask_map, apply_mask, write_mask_map, should_mask
    scope_data = {}
    scope_path = eng / "scope.json"
    if scope_path.exists():
        try:
            scope_data = json.loads(scope_path.read_text(encoding="utf-8-sig"))
        except Exception:
            scope_data = {}
    mask_map: Dict[str, str] = {}
    if should_mask(scope_data):
        mask_map = build_mask_map(eng, scope_data)
        if mask_map:
            html_content = apply_mask(html_content, mask_map)
            md_content = apply_mask(md_content, mask_map)
            write_mask_map(eng, mask_map)

    # Re-pin the CSP script hash to the FINAL (post-mask) served bytes. Masking is designed
    # never to touch the inline control block, so this is normally a no-op, but it guarantees
    # script-src always matches what the browser will hash (preventing dead report buttons).
    html_content = _pin_script_hash(html_content)

    target_html = Path(out_html) if out_html else report_dir / "posture-report.html"
    target_html.write_text(html_content, encoding="utf-8")

    target_md = Path(out_md) if out_md else report_dir / "posture-report.md"
    target_md.write_text(md_content, encoding="utf-8")

    # 5. Render the separate, self-contained remediation plan (Tier 1 + Tier 2)
    rem_content = render_remediation_report(model, lang=lang, body_in_lang=body_in_lang)
    # The remediation plan is a shareable deliverable too: it carries the same finding text
    # (account names, SSIDs, hostnames), so it gets the same identity masking as the posture
    # report, then its CSP script hash is re-pinned to the final served bytes.
    if mask_map:
        rem_content = _pin_script_hash(apply_mask(rem_content, mask_map))
    target_rem = report_dir / "remediation-report.html"
    target_rem.write_text(rem_content, encoding="utf-8")

    return target_html, target_md, target_rem


# ---------------------------------------------------------------------------
# Rep-3 audience variants (board / regulator / insurer / itadmin). Additive: the default
# render path never builds them; `cli render --variant ...` or build_report_variants() does.
# ---------------------------------------------------------------------------
VARIANT_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
               "base-uri 'none'; form-action 'none'")


#: Audience variants this renderer can write: the Rep-3 set plus the auditor front page (C5).
AUDITOR_VARIANT = "auditor"


def report_variants() -> Tuple[str, ...]:
    """Every variant name ``render --variant`` accepts, in render order."""
    from axoltek.report.ai_readiness import VARIANTS
    return tuple(VARIANTS) + ((AUDITOR_VARIANT,) if AUDITOR_VARIANT not in VARIANTS else ())


def parse_report_variants(value: Optional[str]) -> List[str]:
    """'board,auditor' / 'all' -> ordered list of known variant names; unknown names raise ValueError."""
    if not value:
        return []
    known = report_variants()
    names: List[str] = []
    for part in re.split(r"[,\s]+", str(value).strip().lower()):
        if not part:
            continue
        if part == "all":
            return list(known)
        if part not in known:
            raise ValueError(f"unknown report variant: {part[:40]!r} (use {', '.join(known)} or all)")
        if part not in names:
            names.append(part)
    return names


def available_frameworks() -> List[str]:
    """Gap-view framework keys whose catalogue loads (contract 7.4), in display order."""
    try:
        from axoltek.governance import gap_view as GV
        return [f["key"] for f in GV.list_frameworks()]
    except Exception:
        return []


def validate_frameworks(value: Union[str, List[str], None],
                        available: Optional[List[str]] = None) -> List[str]:
    """``--frameworks`` value -> list of framework keys, each matched EXACTLY against the loaded
    catalogues (``available``; default :func:`available_frameworks`). Raises ValueError naming the
    unknown keys (made terminal-safe). A key is only ever compared with the catalogue keys; it is never
    used to build a file path."""
    if value is None:
        return []
    parts = value if isinstance(value, (list, tuple)) else re.split(r"[,\s]+", str(value))
    keys: List[str] = []
    for p in parts:
        k = str(p).strip()
        if k and k not in keys:
            keys.append(k)
    allowed = list(available) if available is not None else available_frameworks()
    unknown = [k for k in keys if k not in allowed]
    if unknown:
        safe = ", ".join(sorted({re.sub(r"[^A-Za-z0-9._-]", "?", k)[:80] for k in unknown})[:20])
        raise ValueError(f"unknown framework key(s): {safe} (available: {', '.join(allowed) or 'none'})")
    return keys


# Regulator variant (design-C 3.3): jurisdiction / sector -> frameworks. Jurisdiction codes come from
# scope.json "reporting.jurisdictions" (list) or "reporting.jurisdiction" (string); sectors from
# "reporting.sectors". Payment cards are also implied by "reporting.cde" (CDE hosts tagged).
_JURISDICTION_ALIASES = {
    "NZ": "NZ", "NZL": "NZ", "NEW ZEALAND": "NZ", "AOTEAROA": "NZ",
    "EU": "EU", "EEA": "EU", "EUROPEAN UNION": "EU",
    "MX": "MX", "MEX": "MX", "MEXICO": "MX", "MÉXICO": "MX",
    "AU": "AU", "AUS": "AU", "AUSTRALIA": "AU",
    "US": "US", "USA": "US", "UNITED STATES": "US",
}
_JURISDICTION_FRAMEWORKS = {
    "NZ": ("NZ-Privacy-Act-2020", "NZISM-NZPA", "NZ-PSR"),
    "EU": ("GDPR",),
    "MX": ("MX-LFPDPPP-2025",),
    "AU": ("ASD-Essential-Eight",),
}
_SECTOR_ALIASES = {"health": "health", "healthcare": "health", "health-care": "health",
                   "cards": "cards", "payment-cards": "cards", "payments": "cards", "pci": "cards",
                   "card-payments": "cards"}
_REASON_KEYS = {"NZ": "report.reg_reason_nz", "EU": "report.reg_reason_eu", "MX": "report.reg_reason_mx",
                "AU": "report.reg_reason_au", "us_health": "report.reg_reason_us_health",
                "cards": "report.reg_reason_cards", "selected": "report.reg_reason_selected"}


def _str_list(v: Any) -> List[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, (list, tuple)):
        return [x for x in v if isinstance(x, str)]
    return []


def regulator_frameworks(scope: Optional[Dict[str, Any]], model: Optional[Dict[str, Any]] = None,
                         available: Optional[List[str]] = None) -> Dict[str, Any]:
    """Frameworks for the regulator variant: by jurisdiction and sector from scope, then the
    frameworks already selected for the report. Returns ``{"jurisdictions", "sectors", "frameworks":
    [{"key", "reason_keys"}]}``; only keys of loaded gap-view catalogues are kept (never paths)."""
    scope = scope if isinstance(scope, dict) else {}
    rep = scope.get("reporting") if isinstance(scope.get("reporting"), dict) else {}
    raw_j = _str_list(rep.get("jurisdictions")) + _str_list(rep.get("jurisdiction"))
    jurisdictions: List[str] = []
    for j in raw_j:
        code = _JURISDICTION_ALIASES.get(j.strip().upper())
        if code and code not in jurisdictions:
            jurisdictions.append(code)
    sectors: List[str] = []
    for s in _str_list(rep.get("sectors")) + _str_list(rep.get("sector")):
        code = _SECTOR_ALIASES.get(s.strip().lower())
        if code and code not in sectors:
            sectors.append(code)
    cde = rep.get("cde") if isinstance(rep.get("cde"), dict) else {}
    if (cde.get("hosts") or cde.get("cidrs")) and "cards" not in sectors:
        sectors.append("cards")

    allowed = set(available if available is not None else available_frameworks())
    picked: Dict[str, List[str]] = {}

    def add(key: str, reason: str) -> None:
        if key in allowed:
            picked.setdefault(key, [])
            rk = _REASON_KEYS[reason]
            if rk not in picked[key]:
                picked[key].append(rk)

    for j in jurisdictions:
        for fw in _JURISDICTION_FRAMEWORKS.get(j, ()):
            add(fw, j)
    if "health" in sectors and "US" in jurisdictions:
        add("HIPAA-Security", "us_health")
    if "cards" in sectors:
        add("PCI-DSS-4.0.1", "cards")
    for fw in (model or {}).get("selected_frameworks") or []:
        if isinstance(fw, str):
            add(fw, "selected")
    return {"jurisdictions": jurisdictions, "sectors": sectors,
            "frameworks": [{"key": k, "reason_keys": v} for k, v in picked.items()]}


def _read_scope(eng: Optional[Union[str, Path]]) -> Dict[str, Any]:
    if eng is None:
        return {}
    try:
        data = json.loads((Path(eng) / "scope.json").read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _views_for(model: Dict[str, Any], keys: List[str], eng: Optional[Union[str, Path]],
               scope: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Gap views for ``keys``: reuse the model's views, build the missing ones the same way
    ``report/model.attach_gap_views`` does (same check results, evidence index and CDE scope)."""
    have = {v["framework"]: v for v in _gap_views(model)}
    missing = [k for k in keys if k not in have]
    if missing:
        try:
            from axoltek.governance import gap_view as GV
            readable = not any(str(e).startswith("check_results:") for e in (model.get("section_errors") or []))
            built = GV.build_gap_views(
                model, missing, check_results=model.get("check_results") or [],
                evidence_index=GV.evidence_index_from_manifest(eng) if eng is not None else {},
                cde=GV.resolve_cde(scope), check_results_readable=readable)
            for v in built:
                have[v["framework"]] = v
        except Exception:
            pass
    return [have[k] for k in keys if k in have]


def build_regulator_frameworks(model: Dict[str, Any], engagement_dir: Optional[Union[str, Path]] = None,
                               scope: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Regulator variant framework block: selection (with reasons) plus the gap views to render."""
    scope = scope if scope is not None else _read_scope(engagement_dir)
    sel = regulator_frameworks(scope, model)
    keys = [f["key"] for f in sel["frameworks"]]
    views = _views_for(model, keys, engagement_dir, scope)
    reasons = {f["key"]: f["reason_keys"] for f in sel["frameworks"]}
    sel["views"] = [dict(v, reason_keys=reasons.get(v["framework"], [])) for v in views]
    return sel


def _sha256_file(p: Path) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def build_auditor_front(model: Dict[str, Any], engagement_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Auditor variant (front page for the evidence pack): pack file + hash when built, the framework
    summaries already in the model, evidence-chain head and coverage. Reads only the engagement's own
    report/auditor-evidence-pack.zip (fixed name), never a user-supplied path."""
    pack = None
    if engagement_dir is not None:
        p = Path(engagement_dir) / "report" / "auditor-evidence-pack.zip"
        if p.is_file() and not p.is_symlink():
            pack = {"name": p.name, "sha256": _sha256_file(p), "modified_utc": None, "stale": False,
                    "model_generated_at": model.get("generated_at")}
            try:
                mtime = p.stat().st_mtime
                pack["modified_utc"] = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                # A pack built before the saved report model may not match the summaries on this page.
                mp = Path(engagement_dir) / "report" / "report-model.json"
                if mp.is_file() and mtime < mp.stat().st_mtime:
                    pack["stale"] = True
            except OSError:
                pass
    views = _gap_views(model)
    return {
        "pack": pack,
        "views": views,
        "coverage": model.get("coverage") or {},
        "evidence": model.get("evidence_integrity") or {},
        "contents_keys": ["report.aud_contents_scope", "report.aud_contents_method", "report.aud_contents_limits",
                          "report.aud_contents_matrix", "report.aud_contents_readiness",
                          "report.aud_contents_findings", "report.aud_contents_verify",
                          "report.aud_contents_custody", "report.aud_contents_notices"],
    }


def _variant_context(model: Dict[str, Any], variant: str, engagement_dir: Optional[Union[str, Path]]) -> Dict[str, Any]:
    from axoltek.report import ai_readiness as air
    ctx: Dict[str, Any] = {}
    if variant == "board":
        ctx["board"] = air.build_board(model)
    elif variant == "regulator":
        ctx["regulator"] = air.build_regulator(model, engagement_dir)
        try:
            ctx["compliance_rows"] = build_compliance_rows(model)
        except Exception:
            ctx["compliance_rows"] = []
        ctx["compliance_standards"] = COMPLIANCE_STANDARDS
        try:
            ctx["reg_frameworks"] = build_regulator_frameworks(model, engagement_dir)
        except Exception:
            ctx["reg_frameworks"] = {"jurisdictions": [], "sectors": [], "frameworks": [], "views": []}
        ctx["framework_attributions"] = framework_attributions(ctx["reg_frameworks"]["views"])
    elif variant == "insurer":
        ctx["insurer"] = air.build_insurer(model)
    elif variant == "itadmin":
        ctx["checklist"] = air.build_itadmin(model)
    elif variant == AUDITOR_VARIANT:
        ctx["auditor"] = build_auditor_front(model, engagement_dir)
        ctx["framework_attributions"] = framework_attributions(ctx["auditor"]["views"])
    return ctx


#: Which rich visuals each audience version shows (all built from the same model; empty ones are hidden).
_VARIANT_VISUALS = {
    "board": ("kpi", "radar", "roadmap"),
    "insurer": ("kpi",),
    "itadmin": ("roadmap", "asset_bars"),
    "regulator": ("heatmap",),
    AUDITOR_VARIANT: ("radar", "heatmap"),
}


def _variant_visuals(model: Dict[str, Any], variant: str, t) -> Dict[str, str]:
    """Visuals for one audience variant (script-free inline SVG / HTML; '' when not shown). Never raises."""
    out = {"kpi_tiles_html": "", "severity_donut_svg": "", "maturity_radar_svg": "", "roadmap_svg": "",
           "asset_bars_svg": "", "maturity_heatmap_svg": ""}
    want = _VARIANT_VISUALS.get(variant, ())
    try:
        from axoltek.report import visuals as V
        if "kpi" in want:
            out.update(V.kpi_and_donut(model, t))
        if "roadmap" in want:
            out["roadmap_svg"] = V.roadmap(model, t)
        if "asset_bars" in want:
            out["asset_bars_svg"] = V.asset_bars(model, t)
        if "heatmap" in want:
            try:
                rows = build_compliance_rows(model)
            except Exception:
                rows = []
            out["maturity_heatmap_svg"] = V.maturity_heatmap(rows, t)
        if "radar" in want:
            from axoltek.report.charts import build_maturity_radar_svg
            out["maturity_radar_svg"] = build_maturity_radar_svg(model.get("maturity_scorecard") or {}, t=t)
    except Exception:
        pass
    return out


def render_variant(model: Dict[str, Any], variant: str, lang: str = "en",
                   engagement_dir: Optional[Union[str, Path]] = None, fmt: str = "html") -> str:
    """Render one audience variant from the SAME report model (no recomputation of facts)."""
    if variant not in report_variants():
        raise ValueError(f"unknown report variant: {variant!r}")
    env = get_jinja_env()
    name = f"variant_{variant}.md.j2" if fmt == "md" else f"variant_{variant}.html.j2"
    template = env.get_template(name)
    ctx = _variant_context(model, variant, engagement_dir)
    rf = ctx.get("reg_frameworks")
    if isinstance(rf, dict) and rf.get("views"):
        ctx["reg_frameworks"] = dict(rf, views=_display_views(rf["views"], lang))
    # R6: the audience versions always use the English finding text (report-model.json), so they say that
    # plainly (report.body_english_note) instead of a "machine-translated" notice (W5 review).
    t = _report_translator(lang)
    # Wave 1: the adaptive defence timeline; public audience versions never include blackboard detail.
    ctx["adaptive"] = adaptive_report_context(engagement_dir, t, public=variant in ADAPTIVE_PUBLIC_VARIANTS)
    if fmt != "md":
        ctx.update(_variant_visuals(model, variant, t))
    out = template.render(model=model, variant=variant, csp_header=VARIANT_CSP,
                          t=t, lang=lang, body_in_lang=False, **ctx)
    return _pin_script_hash(out) if fmt != "md" else out


def build_report_variants(
    engagement_dir: Union[str, Path],
    variants: List[str],
    model: Optional[Dict[str, Any]] = None,
    demo_mode: bool = False,
    lang: str = "en",
    frameworks: Optional[List[str]] = None,
) -> List[Path]:
    """Write report/variant-<name>.html (and variant-itadmin.md) for each requested variant.

    Uses ``model`` when given, else report/report-model.json written by build_report_v2, else
    builds the model. Identity masking applies exactly as for the posture report (DOM-21).
    ``frameworks`` (validated keys) rebuilds the model when the saved one used a different selection.
    """
    eng = Path(engagement_dir)
    report_dir = eng / "report"
    report_dir.mkdir(parents=True, exist_ok=True)
    if model is None:
        mp = report_dir / "report-model.json"
        if mp.exists():
            try:
                model = json.loads(mp.read_text(encoding="utf-8"))
            except Exception:
                model = None
        if (model is not None and frameworks
                and list(model.get("selected_frameworks") or []) != list(frameworks)):
            model = None
        if model is None or bool(model.get("demo_mode")) != bool(demo_mode):
            if frameworks:
                model = build_report_model(eng, demo_mode=demo_mode, frameworks=list(frameworks))
            else:
                model = build_report_model(eng, demo_mode=demo_mode)

    # Same body language as the posture report (UAT R7): finding text stays English, except the
    # reviewed hardening-rule sidecar wording, which build_report_v2 also applies. Work on a copy so
    # a caller's model (and report-model.json) keeps the English text.
    if lang and lang != "en":
        import copy as _copy
        model = _copy.deepcopy(model)
        for _f, _fields in localized_rule_fields(model, lang):
            _f.update(_fields)

    from axoltek.report.mask import build_mask_map, apply_mask, should_mask
    scope_data: Dict[str, Any] = {}
    sp = eng / "scope.json"
    if sp.exists():
        try:
            scope_data = json.loads(sp.read_text(encoding="utf-8-sig"))
        except Exception:
            scope_data = {}
    mask_map = build_mask_map(eng, scope_data) if should_mask(scope_data) else {}

    written: List[Path] = []
    for v in variants:
        outputs = [("html", report_dir / f"variant-{v}.html")]
        if v == "itadmin":
            outputs.append(("md", report_dir / f"variant-{v}.md"))
        for fmt, target in outputs:
            text = render_variant(model, v, lang=lang, engagement_dir=eng, fmt=fmt)
            if mask_map:
                text = apply_mask(text, mask_map)
            target.write_text(text, encoding="utf-8")
            written.append(target)
    return written


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Axoltek Report v2 Jinja2 Renderer")
    parser.add_argument("engagement_dir", help="Path to engagement directory")
    parser.add_argument("--html-out", help="Custom output path for posture-report.html")
    parser.add_argument("--md-out", help="Custom output path for posture-report.md")
    parser.add_argument("--demo-mode", action="store_true", help="Include synthetic demo findings")
    args = parser.parse_args()

    try:
        html, md, rem = build_report_v2(
            engagement_dir=args.engagement_dir,
            out_html=args.html_out,
            out_md=args.md_out,
            demo_mode=args.demo_mode
        )
        print(f"Report v2 HTML: {html}")
        print(f"Report v2 Markdown: {md}")
    except Exception as e:
        print(f"Error rendering report v2: {e}", file=sys.stderr)
        sys.exit(1)


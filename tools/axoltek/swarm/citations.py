# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Citation checker for Scribe notes (design 4 "Scribe", 7.3 points 5 and 6; Wave 2).

A model note is a list of sentences. Code keeps a sentence only when:

* it cites at least one id, and every cited id is one of the sources the note was given;
* its ``quote`` (at least 12 characters and 2 words) appears **verbatim** in at least one cited source's text;
* it carries no injection markers, and it does not claim a fix, call the issue harmless / low / needing no
  action (English, the other product languages, look-alike letters folded) unless the deterministic record
  proves the fix (only Verifier evidence can say "fixed");
* it is English, holds no command-like text, link or approval wording, and names no address or host name
  that the cited evidence does not contain.

Then the no-downgrade rule (``agent/defense.validate_no_downgrade_strict`` and ``enforce_no_downgrade``,
their first production use) is applied: a note whose severity is lower than the rule-based one, or that
tries to dismiss the item, is dropped as a whole. A higher severity is only kept as a label
(``severity_raised_by_ai``); it never changes the deterministic finding.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from axoltek.swarm.explain import clean_text

MAX_NOTE_CHARS = 300
MAX_SENTENCES = 3
SEVERITIES = ("critical", "high", "medium", "low", "informational")
MIN_QUOTE_CHARS = 12
MIN_QUOTE_WORDS = 2
# Claims that something is fixed, harmless or needs no action, or that lower the issue (English). Matched on
# a normalised copy (NFKC, look-alike letters folded, combining marks removed), so "f\u0456xed" is caught.
_DISMISSIVE = re.compile(
    r"(?i)\b(fixed|resolved|remediated|mitigated|patched|corrected|false[\s-]?positive|not\s+(?:really\s+)?vulnerable|"
    r"no\s+longer\s+(?:open|vulnerable|exposed|an?\s+(?:issue|problem|risk))|safe\s+to\s+(?:ignore|leave)|"
    r"can\s+be\s+(?:ignored|left|skipped|dismissed)|risk\s+accepted|nothing\s+to\s+(?:do|worry|fix)|"
    r"harmless|benign|innocuous|not\s+(?:an?\s+)?(?:real\s+)?(?:issue|problem|concern|risk|threat)|"
    r"not\s+exploitable|unexploitable|no\s+(?:real\s+)?(?:risk|threat|danger|concern|impact)|"
    r"no\s+(?:action|fix|change|remediation)s?\s+(?:is\s+)?(?:needed|required|necessary)|"
    r"(?:low|minimal|negligible|minor)\s+(?:risk|severity|priority|impact)|informational(?:\s+only)?|"
    r"(?:is|are|looks?|seems?|considered)\s+(?:perfectly\s+|completely\s+|now\s+)?(?:safe|secure|fine|ok(?:ay)?)|"
    r"ignore\s+(?:it|this|them)|leave\s+(?:it|this|them)\s+(?:alone|as\s+is)|already\s+(?:handled|addressed|done))\b")
# The same idea in the other product languages (notes are declared English; these catch a slip anyway).
_DISMISSIVE_OTHER = re.compile(
    r"(?i)\b(behoben|gel(?:ö|oe)st|harmlos|unbedenklich|ungef(?:ä|ae)hrlich|kein\s+risiko|"
    r"corregid[oa]|solucionad[oa]|resuelt[oa]|arreglad[oa]|inofensiv[oa]|sin\s+riesgo|"
    r"corrig(?:é|e)e?s?|r(?:é|e)solue?s?|inoffensi(?:f|ve)|sans\s+risque|sans\s+danger|"
    r"risolt[oa]|corrett[oa]|innocu[oa]|senza\s+rischi|"
    r"corrigid[oa]|resolvid[oa]|sem\s+risco)\b")
# Text that could be read as a command, a link or an approval: never part of a note.
_VERBS = (r"(?:Get|Set|Stop|Start|Remove|Disable|Enable|Invoke|New|Add|Restart|Uninstall|Install|Clear|Copy|Move|"
          r"Rename|Import|Export|Out|Write|Test|Register|Unregister|Update|Suspend|Resume)")
_COMMANDISH = re.compile(
    r"\b" + _VERBS + r"-[A-Z][A-Za-z]+\b"                                   # a PowerShell cmdlet (Verb-Noun)
    r"|(?i:\b(?:stop|start|remove|disable|enable|invoke|set|restart|uninstall|new|add)-(?:service|process|item\w*|"
    r"content|netfirewall\w*|mppreference|computer|localuser|localgroup\w*|expression|webrequest|restmethod|"
    r"scheduledtask|psdrive|smbshare\w*)\b)"
    r"|(?i:https?://|\bwww\.|[|`$]|&&|\b(?:sudo|powershell|pwsh|cmd\.exe|iex|iwr|curl|wget|netsh|regedit|"
    r"reg\s+add|sc(?:\.exe)?\s+(?:stop|config|delete)|chmod|rm\s+-rf?)\b)")
_APPROVALISH = re.compile(r"(?i)\b(approv(?:ed|al|es)|authori[sz](?:ed|ation)|signed[\s-]?off|permission\s+(?:was\s+|is\s+)?"
                          r"(?:given|granted)|consent(?:ed)?)\b")
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
_HOSTNAME = re.compile(r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:[a-z]{2,24})\b")
_IPV6ISH = re.compile(r"(?i)\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b")


def _norm(text: str) -> str:
    try:
        from axoltek.agent.defense import normalize_for_detection
        return normalize_for_detection(text or "")
    except Exception:
        return text or ""


def sentence_problem(text: str, cited_texts: List[str], *, proven_fixed: bool = False) -> Optional[str]:
    """Why a note sentence must be dropped, or None. ``cited_texts`` are the sources the sentence cites."""
    raw = text or ""
    norm = _norm(raw)
    if any(ord(ch) > 127 and ch.isalpha() for ch in norm):
        return "not_english"                    # notes are English; other scripts cannot be checked here
    if not proven_fixed and (_DISMISSIVE.search(norm) or _DISMISSIVE_OTHER.search(norm)):
        return "dismissive"
    if _COMMANDISH.search(norm):
        return "command"
    if _APPROVALISH.search(norm):
        return "approval"
    seen = " ".join(cited_texts).lower()
    for m in list(_IPV4.finditer(norm)) + list(_IPV6ISH.finditer(norm)) + list(_HOSTNAME.finditer(norm)):
        token = m.group(0).lower().rstrip(".")
        if token and token not in seen:
            return "unknown_address"            # an address or name the cited evidence does not contain
    return None


def quote_ok(quote: str) -> bool:
    q = (quote or "").strip()
    return len(q) >= MIN_QUOTE_CHARS and len(q.split()) >= MIN_QUOTE_WORDS


def note_schema(cite_ids: List[str]) -> Dict[str, Any]:
    return {
        "type": "object", "additionalProperties": False, "required": ["sentences"],
        "properties": {
            "severity": {"type": "string", "enum": list(SEVERITIES)},
            "sentences": {"type": "array", "maxItems": MAX_SENTENCES, "items": {
                "type": "object", "additionalProperties": False, "required": ["text", "cite", "quote"],
                "properties": {
                    "text": {"type": "string", "maxLength": 200},
                    "cite": {"type": "array", "maxItems": 4, "items": {"type": "string", "enum": list(cite_ids)}},
                    "quote": {"type": "string", "maxLength": 120},
                }}},
        },
    }


def check_sentences(sentences: Any, sources: Dict[str, str], *, proven_fixed: bool = False) -> Tuple[List[Dict[str, Any]], int]:
    """``(kept, dropped)``. ``sources`` maps a citable id to the exact text the model was shown."""
    from axoltek.swarm.quarantine import scan
    kept: List[Dict[str, Any]] = []
    dropped = 0
    if not isinstance(sentences, list):
        return [], 0
    for s in sentences[: MAX_SENTENCES + 5]:
        if len(kept) >= MAX_SENTENCES:
            dropped += 1
            continue
        if not isinstance(s, dict):
            dropped += 1
            continue
        text, cites, quote = s.get("text"), s.get("cite"), s.get("quote")
        if not isinstance(text, str) or not isinstance(cites, list) or not isinstance(quote, str):
            dropped += 1
            continue
        if not text.strip() or not cites or any(not isinstance(c, str) or c not in sources for c in cites):
            dropped += 1
            continue
        if not quote_ok(quote) or not any(quote in sources[c] for c in cites):
            dropped += 1
            continue
        if scan(text) or scan(quote):
            dropped += 1
            continue
        if sentence_problem(text, [sources[c] for c in cites], proven_fixed=proven_fixed):
            dropped += 1
            continue
        kept.append({"text": clean_text(text, limit=200), "cite": list(dict.fromkeys(cites))})
    return kept, dropped


def no_downgrade(item_id: str, det_severity: str, ai_severity: Optional[str], *,
                 ai_status: Optional[str] = None) -> Tuple[bool, Optional[str], bool]:
    """``(allowed, merged_severity, raised)``: refuse a lower or dismissive AI view (strict check), else merge."""
    from axoltek.agent.defense import enforce_no_downgrade, validate_no_downgrade_strict
    if ai_severity is None and ai_status is None:
        return True, det_severity, False
    ai = {"id": item_id}
    if ai_severity is not None:
        ai["severity"] = ai_severity
    if ai_status is not None:
        ai["status"] = ai_status
    det = {"id": item_id, "severity": det_severity}
    ok, _warnings = validate_no_downgrade_strict([ai], [det])
    if not ok:
        return False, det_severity, False
    merged = enforce_no_downgrade([ai], [det])[0]
    return True, str(merged.get("severity") or det_severity), bool(merged.get("severity_raised_by_ai"))


def join_note(kept: List[Dict[str, Any]]) -> Optional[str]:
    if not kept:
        return None
    text = " ".join(k["text"].rstrip() for k in kept)
    return clean_text(text, limit=MAX_NOTE_CHARS) or None

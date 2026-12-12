# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Translate report BODY content into the target language (roadmap #1 follow-up).

The chrome (headings/labels) is handled by axoltek.i18n. This module translates the
data-driven finding text (title, description, business impact, remediation) and the
AI narrative blocks, so a non-English report reads fully in that language.

Translation is done by a LOCAL open model (Ollama) by default, or any provider the
caller injects. Results are CACHED per engagement+language (report/translations-<lang>.json)
so re-renders are instant and the model is only queried for new/changed strings. If no
model is reachable, text is left in English (graceful — a partly-English report beats a
broken one), and the caller can see translated=False.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

# Finding fields whose values are shown to the reader and should be translated.
_FINDING_FIELDS = ("title", "description", "business_impact", "remediation",
                   "severity_rationale", "attack_path")

_LANG_NAME = {
    "es": "Spanish", "fr": "French", "de": "German", "it": "Italian",
    "pt": "Portuguese (Brazil)", "ja": "Japanese", "ko": "Korean",
    "zh-Hans": "Simplified Chinese", "zh-Hant": "Traditional Chinese",
}

_PROTECT = re.compile(r"\b(?:CVE-\d{4}-\d+|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?|[A-Z]\d{4,}|winget|BitLocker|TLS|MFA|LAPS|NetBIOS|LLMNR|Windows|Active Directory)\b")

# Assistant chatter / refusal fragments that must never appear in a translation.
_FILLER_MARKERS = (
    "large language model", "i can help you", "i'd like to know", "i'm here to help",
    "scalablytyped", "<|", "as an ai", "i cannot", "i can't help", "here is the translation",
    "here's the translation", "sure, here", "i'm happy to help", "i am a language model",
)
# Short repeated unit back-to-back many times (e.g. the "さらなる"×2988 loop seen in the wild).
_REPEAT_RE = re.compile(r"(.{1,8}?)\1{12,}", re.DOTALL)


def _is_degenerate(src: str, out: str, lang: str) -> bool:
    """True if a model 'translation' is unusable — a repetition loop, assistant
    chatter/refusal leakage, a gross length mismatch, or the wrong script — so it must be
    discarded in favour of the English source rather than embedded in the report."""
    src = (src or "").strip()
    out = (out or "").strip()
    if not out:
        return True
    low = out.lower()
    if any(mark in low for mark in _FILLER_MARKERS):          # (b) chatter / refusal
        return True
    if len(out) >= 40:                                        # (a) repetition / low diversity
        if len(set(out)) / len(out) < 0.15:
            return True
        if _REPEAT_RE.search(out[:4000]):
            return True
    if src:                                                   # (c) length blow-up / shrink
        if len(out) > max(40, len(src) * 4):
            return True
        if len(src) >= 20 and len(out) < len(src) * 0.2:
            return True
    if lang in ("ja", "ko", "zh-Hans", "zh-Hant"):            # (d) target-script sanity
        def _in_script(ch: str) -> bool:
            o = ord(ch)
            if lang == "ko":
                return 0xAC00 <= o <= 0xD7A3 or 0x1100 <= o <= 0x11FF
            if 0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF:
                return True
            return lang == "ja" and 0x3040 <= o <= 0x30FF
        letters = [c for c in out if not c.isspace()]
        if letters and sum(1 for c in letters if _in_script(c)) / len(letters) < 0.30:
            return True
    return False


# --- meaning guards (UAT: a small local model reversed "missing update", cut sentences and added stray '[').
# They need the English source, so they run on fresh output and again on every cached entry before it is used.
# A rejected string falls back to English (a partly-English report beats a wrong one).
# Identifiers the reader acts on: every one in the source must survive the translation.
_IDENT_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|KB\d{6,8}|MS\d{2}-\d{3}|GHSA(?:-[0-9a-z]{4}){3}|USN-\d+-\d+|"
                       r"(?:DSA|DLA|RHSA|ALAS)-[0-9A-Z:-]+)\b", re.IGNORECASE)
_NUM_RE = re.compile(r"\d+(?:[.,]\d+)*")
# A sentence end: . ! ? followed by the end of the text or by whitespace and a capital / opening mark.
_SENT_RE = re.compile(r"[.!?](?=\s+[A-ZÀ-Þ¿¡\"'(]|\s*$)")
# English negations that flip the meaning of a finding ("missing update", "not enabled").
_EN_NEGATION = re.compile(r"\b(?:not|no|missing|without|never|lacks?|lacking|absent|cannot)\b|n't\b", re.IGNORECASE)
_NEGATION_MARKERS = {
    "es": ("no", "falta", "faltan", "faltante", "faltantes", "sin", "ningún", "ninguna", "ninguno", "nunca",
           "ausente", "ausentes", "pendiente", "pendientes", "carece", "carecen", "tampoco", "imposible"),
    "fr": ("ne", "n", "pas", "manque", "manquant", "manquante", "manquantes", "manquants", "sans", "aucun",
           "aucune", "absent", "absente", "jamais", "non", "impossible"),
    "de": ("nicht", "kein", "keine", "keinen", "keiner", "fehlt", "fehlen", "fehlende", "fehlender", "fehlendes",
           "ohne", "nie", "niemals", "ausstehend", "ausstehende", "unmöglich"),
    "it": ("non", "manca", "mancano", "mancante", "mancanti", "senza", "nessun", "nessuna", "nessuno", "assente",
           "assenti", "mai", "impossibile"),
    "pt": ("não", "nao", "falta", "faltam", "faltante", "faltantes", "sem", "nenhum", "nenhuma", "ausente",
           "ausentes", "nunca", "pendente", "pendentes", "impossível"),
}
_LATIN_LANGS = ("es", "fr", "de", "it", "pt")


def _sentences(text: str) -> int:
    return len(_SENT_RE.findall((text or "").strip()))


def _loses_meaning(src: str, out: str, lang: str) -> bool:
    """True when a translation drops an identifier or a number, loses a sentence, shrinks far below the
    source, or drops a negation the English source has. Needs the source (cache entries are checked against
    their source before use)."""
    src = (src or "").strip()
    out = (out or "").strip()
    if not src or not out:
        return False
    low_out = out.lower()
    for ident in {m.group(0).lower() for m in _IDENT_RE.finditer(src)}:
        if ident not in low_out:
            return True
    out_nums = [n.replace(",", ".") for n in _NUM_RE.findall(out)]
    for n in _NUM_RE.findall(src):
        n = n.replace(",", ".")
        if n in out_nums:
            out_nums.remove(n)
        else:
            return True
    if _sentences(src) >= 2 and _sentences(out) < _sentences(src):
        return True                                           # a sentence was cut off
    if lang in _LATIN_LANGS:
        if len(src) >= 40 and len(out) < len(src) * 0.6:      # these languages are rarely much shorter
            return True
        if _EN_NEGATION.search(src):
            words = set(re.findall(r"[^\W\d_]+", low_out))
            if not any(m in words for m in _NEGATION_MARKERS.get(lang, ())):
                return True                                   # "missing update" came back as "is up to date"
    return False


def _clean(src: str, out: str) -> str:
    """Strip wrapper characters a model adds that the source does not have (a stray leading '[' or trailing
    ']', or quotes around the whole text)."""
    out = (out or "").strip()
    s = (src or "").strip()
    for a, b in (("[", "]"), ('"', '"'), ("“", "”"), ("'", "'")):
        if out.startswith(a) and not s.startswith(a):
            out = out[1:].lstrip()
        if out.endswith(b) and not s.endswith(b):
            out = out[:-1].rstrip()
    return out


def _acceptable(src: str, out: str, lang: str) -> bool:
    return not _is_degenerate(src, out, lang) and not _loses_meaning(src, out, lang)


def _key(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def _extract_json_obj(text: str) -> Optional[dict]:
    """Parse a JSON object from a model reply, tolerating reasoning tokens / prose."""
    if not text:
        return None
    # Drop <think>...</think> blocks some reasoning models emit.
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    text = re.sub(r"```(?:json)?|```", "", text)
    try:
        return json.loads(text)
    except Exception:
        pass
    m = re.search(r"\{.*\}", text, flags=re.DOTALL)  # first {...} span
    if m:
        try:
            return json.loads(m.group(0))
        except Exception:
            return None
    return None


def _ollama_batch_query(ollama_url: str, model: str) -> Callable[[List[str], str], List[str]]:
    def q(texts: List[str], lang_name: str) -> List[str]:
        from axoltek.llm.ollama import OllamaProvider
        prov = OllamaProvider(model_id=model, base_url=ollama_url, timeout=120.0)
        numbered = "\n".join(f"{i+1}. {t}" for i, t in enumerate(texts))
        # "/no_think" disables qwen3-style reasoning so the reply is clean JSON.
        system = (
            "/no_think\n"
            f"You are a professional translator. Translate each numbered English text into {lang_name}. "
            "Preserve meaning and tone for a non-technical reader. Do NOT translate: IP addresses, port "
            "numbers, CVE IDs, KB update numbers, command snippets, product names (Windows, BitLocker, winget, "
            "TLS, MFA, LAPS). Keep every number. Keep negations: 'missing' or 'not' must stay negative. Translate "
            "every sentence; do not shorten, summarise or add brackets. "
            "Reply with ONLY a JSON object, no prose, no thinking."
        )
        prompt = (
            "Translate these and return {\"t\": [ ... ]} as a JSON array with EXACTLY "
            f"{len(texts)} items, in the same order:\n{numbered}"
        )
        schema = {"type": "object", "properties": {"t": {"type": "array", "items": {"type": "string"}}},
                  "required": ["t"]}
        # Hard cap output length + penalise repetition so a small model physically cannot
        # emit a multi-thousand-token loop; degenerate output is still filtered downstream.
        # Temperature 0, top_k 1 and a fixed seed: greedy decoding, so the same English gives the same
        # translation on every run and a rebuilt report does not change wording.
        resp = prov.generate(prompt=prompt, system=system, schema=schema, temperature=0.0,
                             options={"num_predict": 512, "repeat_penalty": 1.3, "seed": 42, "top_k": 1})
        data = getattr(resp, "data", None)
        if not isinstance(data, dict) or "t" not in data:
            data = _extract_json_obj(getattr(resp, "text", "") or "")
        out = data.get("t") if isinstance(data, dict) else None
        return out if isinstance(out, list) and len(out) == len(texts) else []
    return q


def translate_model(
    model: Dict[str, Any],
    lang: str,
    engagement_dir: Optional[Path] = None,
    ollama_url: str = "http://127.0.0.1:11434",
    model_id: str = "llama3.2:3b",
    query: Optional[Callable[[List[str], str], List[str]]] = None,
    ai_sections: Optional[Dict[str, Any]] = None,
) -> bool:
    """Translate finding + narrative text in-place. Returns True if anything was
    translated (or served from cache). English (lang='en') is a no-op."""
    if not lang or lang == "en":
        return False
    lang_name = _LANG_NAME.get(lang, lang)

    # 1. Load cache.
    cache: Dict[str, str] = {}
    cache_path = None
    if engagement_dir is not None:
        cache_path = Path(engagement_dir) / "report" / f"translations-{lang}.json"
        if cache_path.exists():
            try:
                raw_cache = json.loads(cache_path.read_text(encoding="utf-8"))
                # Drop any previously-poisoned entries so an old translations-*.json
                # self-heals (source unknown here, but repetition/filler/script checks fire).
                cache = {k: v for k, v in raw_cache.items()
                         if isinstance(v, str) and not _is_degenerate("", v, lang)}
            except Exception:
                cache = {}

    # 2. Collect all unique strings needing translation.
    originals: Dict[str, str] = {}  # key -> english text
    def collect(text: str):
        text = (text or "").strip()
        if not text:
            return
        k = _key(text)
        if k in cache and not _acceptable(text, cache[k], lang):
            del cache[k]          # a cached translation that fails the meaning guards is redone (or stays English)
        if k not in cache:
            originals[k] = text

    for f in model.get("findings", []) or []:
        for fld in _FINDING_FIELDS:
            collect(str(f.get(fld, "")))
    if ai_sections and ai_sections.get("sections"):
        for sec in ai_sections["sections"]:
            collect(sec.get("title", ""))
            for b in sec.get("blocks", []) or []:
                if b.get("text"):
                    collect(b["text"])
                for item in b.get("items", []) or []:
                    collect(item)

    # 3. Translate the uncached ones in small batches, with a per-item fallback
    #    (local models sometimes return the wrong item count for a big batch).
    if originals:
        q = query or _ollama_batch_query(ollama_url, model_id)
        keys = list(originals.keys())
        texts = [originals[k] for k in keys]
        BATCH = 6

        def _store(ks, trs):
            for k, tr in zip(ks, trs):
                if not isinstance(tr, str):
                    continue
                tr = _clean(originals.get(k, ""), tr)
                if tr and _acceptable(originals.get(k, ""), tr, lang):
                    cache[k] = tr

        for i in range(0, len(texts), BATCH):
            chunk_keys = keys[i:i + BATCH]
            chunk_texts = texts[i:i + BATCH]
            try:
                translated = q(chunk_texts, lang_name)
            except Exception:
                translated = []
            if len(translated) == len(chunk_texts):
                _store(chunk_keys, translated)
            else:
                # Fallback: translate each item on its own (robust, slower).
                for k, txt in zip(chunk_keys, chunk_texts):
                    try:
                        one = q([txt], lang_name)
                    except Exception:
                        one = []
                    if len(one) == 1:
                        _store([k], one)
        if cache_path is not None:
            try:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass

    # 4. Apply translations back onto the model (fall back to English per-string).
    applied = False

    def tr(text: str) -> str:
        nonlocal applied
        text = text or ""
        k = _key(text.strip())
        if text.strip() and k in cache:
            applied = True
            return cache[k]
        return text

    for f in model.get("findings", []) or []:
        for fld in _FINDING_FIELDS:
            if f.get(fld):
                f[fld] = tr(str(f[fld]))
    if ai_sections and ai_sections.get("sections"):
        for sec in ai_sections["sections"]:
            if sec.get("title"):
                sec["title"] = tr(sec["title"])
            for b in sec.get("blocks", []) or []:
                if b.get("text"):
                    b["text"] = tr(b["text"])
                if b.get("items"):
                    b["items"] = [tr(x) for x in b["items"]]
    return applied

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Multilingual overclaim lint (design C sections 5 and 7.8).

Axoltek maps findings to controls and produces readiness evidence. It never certifies anything, never says a target
"is compliant", and never says its evidence is "tamper-proof" or "court-admissible". Overclaims are a consumer-law
risk (for example NZ Fair Trading Act 1986 s9/s13), so this test scans the text a user or auditor can read:

* Python string literals (AST; docstrings and f-string fragments included, comments are not strings),
* Jinja templates (``*.j2``),
* every locale file (all 10 languages),
* string values in ``data/**/*.json`` (the runtime feed cache ``data/intel-cache`` is excluded),
* ``docs/*.md``, ``README.md`` and ``plugins/**`` (Markdown and JSON),
* PowerShell runners under ``tools/`` (here-strings with HTML stripped, prose-like string literals) and the
  published sample pages ``examples/**/*.html``.

Each term is matched in its own language family. A hit is ignored only when a negation sits right next to it
("not a certification", "kein Zertifikat", "no es un certificado", "并非 ... 证书", "...ではありません", "...아닙니다"),
or heads a coordinated "or" list the term belongs to ("not legal advice, an audit opinion or a certification"). A
negation elsewhere in the sentence does not count. A quoted term is a mention only in a quoted word list or after a
cue such as "never say". Everything else must be fixed or listed in ``overclaim_allowlist.json`` with a written
justification; an entry's ``contains`` must lie within the ~90-character window around the hit. An allowlist entry
that no longer matches anything fails the test, so the file only shrinks.

Allowlist entry ``status`` values:

* ``accepted``: reviewed, the wording is not a claim about Axoltek's output (for example a Sigma rule field, a
  legacy tag id kept for one release, or a sentence that explains what the product is NOT in a form the negation
  heuristic cannot see).
* ``pending``: a real overclaim in a file another work stream owns. It is recorded with an ``owner`` so the gap is
  visible; the strict environment flag ``AXOLTEK_OVERCLAIM_STRICT=1`` fails on any pending entry.
"""
from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

import pytest

REPO = Path(__file__).resolve().parents[3]
ALLOWLIST_PATH = Path(__file__).with_name("overclaim_allowlist.json")

# --------------------------------------------------------------------------------------------- vocabulary
# Each term: (language, compiled regex). Terms are claims about the product's output or the target's status.
# Deliberately NOT listed: the bare nouns "certificate", "certificado", "Zertifikat", "证书", "인증" and "认证",
# which in a security tool overwhelmingly mean an X.509 certificate or authentication.
_I = re.IGNORECASE
TERMS: list[tuple[str, re.Pattern[str]]] = [
    # English
    ("en", re.compile(r"\bcompliant\b", _I)),
    ("en", re.compile(r"\bcertified\b", _I)),
    # "certification body/scheme" names a third party's process, not a claim about Axoltek's output; so does the
    # Windows certificate store "Trusted Root Certification Authorities" (fr: "Autorités de certification racines").
    ("en", re.compile(r"\bcertification\b(?!\s+(?:bod(?:y|ies)|schemes?|authorit(?:y|ies)|racines)\b)", _I)),
    ("en", re.compile(r"\b(?:compliance|audit|authori[sz]ation|execution)\s+certificate\b", _I)),
    ("en", re.compile(r"\btamper[- ]?proof\b", _I)),
    ("en", re.compile(r"\bforensically[- ]sound\b", _I)),
    ("en", re.compile(r"\bcourt[- ]admissible\b", _I)),
    ("en", re.compile(r"\bSOC\s?2\s+(?:type\s+(?:i|ii|1|2)\s+)?report\b", _I)),
    ("en", re.compile(r"\bASV\s+scan\b", _I)),
    ("en", re.compile(r"\bSoA\b")),  # Statement of Applicability; case-sensitive to avoid "soa" in identifiers
    ("en", re.compile(r"\b(?:approved|endorsed|accredited)\s+by\s+(?:the\s+)?(?:regulator|government|NCSC|"
                      r"CISA|NIST|ISO|AICPA|PCI\s+SSC|auditor)\b", _I)),
    ("en", re.compile(r"\bguarantee[sd]?\s+(?:compliance|that\s+you\s+(?:are|meet))\b", _I)),
    ("en", re.compile(r"\bcertificates?\s+of\s+(?:compliance|conformity|audit)\b", _I)),
    # German
    ("de", re.compile(r"\bkonform(?:e|er|en|es|ität)?\b", _I)),
    ("de", re.compile(r"\bzertifiziert\w*", _I)),
    ("de", re.compile(r"\b(?:Konformitäts|Audit|Prüf)-?zertifi\w*", _I)),
    # French
    ("fr", re.compile(r"\bconformes?\b", _I)),
    ("fr", re.compile(r"\bcertifiée?s?\b", _I)),
    ("fr", re.compile(r"\bcertificat\s+(?:de|d')\s*(?:conformité|audit|gouvernance)", _I)),
    # Spanish / Portuguese
    ("es", re.compile(r"\bcumplen?\b", _I)),  # "cumple con ..." and the bare status label "Estado: Cumple"
    ("es", re.compile(r"\bcertificad[oa]s?\s+(?:de|por)\s+(?:auditoría|cumplimiento|conformidad|"
                      r"auditoria|conformidade)\b", _I)),
    ("es", re.compile(r"\bcertificad[oa]\s+de\s+(?:gobernanza|governança)\b", _I)),
    ("es", re.compile(r"\b(?:está|estão|esta|es)\s+certificad[oa]s?\b", _I)),
    ("pt", re.compile(r"\bem\s+conformidade\b", _I)),
    # "é/está conforme (com/a ...)", "es/está conforme": "conforme" as the predicate is a status claim. Not matched:
    # "conforme documentado/descrito/previsto" ("as documented") and "conforme o/a/os/as ..." ("according to").
    ("es", re.compile(r"\b(?:é|está|estão|são|seja|sejam|esteja|estejam|es|están|son|sea|sean|esté|estén)\s+"
                      r"(?:totalmente\s+|plenamente\s+|100\s?%\s+)?conformes?\b(?!\s+(?:(?:o|os|as|lo)\s+)?"
                      r"(?:documentad|descrit|indicad|previst|definid|establecid|explicad|mostrad))", _I)),
    # Italian
    ("it", re.compile(r"\bcertificat[oa]\s+di\s+(?:audit|conformità)\b", _I)),
    ("it", re.compile(r"\bè\s+(?:conforme|certificat[oa])\b", _I)),
    ("it", re.compile(r"\bconformi?\b", _I)),  # bare status label "Stato: Conforme"
    # Japanese (no word boundaries)
    ("ja", re.compile(r"準拠(?:済|しています|している)|完全準拠|認証済|監査証明書|コンプライアンス証明書")),
    # Bare 準拠 as a predicate or status label ("状態: 準拠", "NIST CSF 準拠"): at the end of the unit, before
    # punctuation or before a copula. "準拠した形式" / "準拠形式" (a format statement) does not match.
    # A closing quote may sit between the word and what follows ("「準拠」です").
    ("ja", re.compile(r"準拠(?=[」』”\"]?\s*(?:$|[。、．，,.)）\]|]|です|済))")),
    # "準拠指標" / "準拠と備えの指標" turn an alignment indicator into a compliance indicator (use 整合).
    ("ja", re.compile(r"準拠(?=(?:と備えの)?指標)")),
    # Korean
    ("ko", re.compile(r"준수(?:함|합니다|됨)|완전\s?준수|인증된|인증\s?완료|감사\s?인증서|규정\s?준수\s?인증서")),
    # Bare 준수 as a status label ("상태: 준수"). The noun "규정 준수" (compliance, a topic name) does not match.
    ("ko", re.compile(r"(?<!규정 )(?<!규정)준수(?!\s*(?:여부|사항))(?=\s*(?:$|[.,)\]|]))")),
    # Chinese (Simplified / Traditional)
    ("zh", re.compile(r"已合规|完全合规|合规认证|认证合规|已认证|通过认证|审计证书|合规证书")),
    ("zh", re.compile(r"已合規|完全合規|合規認證|認證合規|已認證|通過認證|稽核證書|審計證書|合規證書")),
    # 合规/合規 as the predicate or a status label ("系统合规", "状态：合规", "PCI: 合规").
    ("zh", re.compile(r"(?:系[统統]|[:：]\s*)合[规規](?![一-鿿])")),
]

# Negation cues. A cue only negates a term when it sits in the few tokens DIRECTLY before it ("not a certified
# product", "nicht zertifiziert", "并非...合规证书"), or for verb-final ja/ko right after it ("...ではありません",
# "...아닙니다"). A negation elsewhere in the sentence ("With no findings, the host is compliant") does not count,
# and commas end a clause.
_NEG_WORDS_LATIN = 4  # words before the term
_NEG_CHARS_CJK = 10  # characters before the term (zh puts the negation first: 并非 + a short noun phrase)
_NEG_BEFORE_LATIN = re.compile(
    r"\b(?:not|no|never|nor|non|without|isn't|aren't|doesn't|don't|cannot|can't|neither|instead\s+of|"
    r"rather\s+than|avoid|"  # en
    r"kein\w*|nicht|ohne|weder|niemals|niemand\w*|"  # de
    r"pas|ni|aucun\w*|sans|jamais|"  # fr
    r"sin|nunca|ningún|ninguna|tampoco|"  # es
    r"não|nem|sem|nenhum\w*|"  # pt
    r"né|senza|mai|nessun\w*)\b", _I)
# Multi-character cues only: bare 不/无/未/非/無 also start ordinary words (无需, 未发现) and negate nothing.
# 绝不/絕不 ("never") negates only a copula or verb of saying/claiming ("绝不说成", "绝不是"), not any verb in the
# window ("绝不停机系统已认证" is a claim).
_NEG_BEFORE_CJK = re.compile(r"並非|并非|不是|非为|非為|ではなく|"
                             r"[绝絕]不(?:是|会|會|能|可|应|應|说|說|称|稱|写|寫|声称|聲稱|作为|作為|当作|當作|视为|視為)")
# A coordinating conjunction ends the scope of an earlier negation ("never misses anything and is certified").
_CONJ = re.compile(r"\b(?:and|but|while|whereas|so|und|aber|et|mais|y|pero|e|mas|ma)\b", _I)
# Verb-final ja/ko imperatives also negate: "...と主張しないでください", "...로 제시하지 마십시오" (do not ...).
_NEG_AFTER = re.compile(r"ではありません|ではない|じゃない|ありません|しません|ないでください|아닙니다|아님|아니|않|"
                        r"지\s?마십시오|지\s?마세요|不是")
_SENTENCE_END = re.compile(r"[.!?;:|。！？；\n,，、]|\s[-–—]\s")
# A ko/ja declarative ending followed by a space is the end of a sentence even without punctuation.
_KO_CLAUSE_END = re.compile(r"(?:니다|です|ます)(?=\s)")
# A matched ko term that is itself a finished predicate ("준수함", "준수합니다", "준수됨").
_KO_PREDICATE_END = re.compile(r"(?:니다|[함됨])$")
# A quoted term is a MENTION (not a USE) only inside a list of quoted words or after an explicit mention cue
# ('never say "certified"'). A lone scare-quoted claim ('Host is "compliant"') still counts.
_QUOTES = "\"'`“”‘’«»「」„‚"
_QUOTED_TOKEN = re.compile(r"[\"'`“”‘’«»「」„‚][^\"'`“”‘’«»「」„‚\n]{1,60}[\"'`“”‘’«»「」„‚]")
# A quoted word may carry a short bracketed gloss in the other language: '"compliant"(준수)', '“合规（compliant）”'.
# The gloss belongs to the quoted word, so a term inside it is quoted too.
_ELISION = re.compile(r"(?<=\w)['’](?=\w)")
_QUOTED_GLOSSED = re.compile(_QUOTED_TOKEN.pattern + r"(?:\s?[(（][^()（）\n]{1,40}[)）])?")
_LIST_REST = re.compile(r"^(?:[\s,;/|()\[\]{}·•*:-]|\b(?:and|or|y|o|et|ou|und|oder|e)\b|[及和或、，])*$", _I)
_MENTION_CUE = re.compile(
    r"never\s+(?:say|use|write|claim|tell)|avoid|banned|forbidden|prohibited|do\s+not\s+(?:use|say|write|claim)|"
    r"don't\s+(?:use|say)|\be\.g\.|such\s+as|words?\s+like|terms?\s+like|wording|"
    r"nunca\s+(?:digas|use|usar)|evit\w+|vermeid\w+|évit\w+|禁止|避免|使わない|사용하지|"
    # Localised "never say/write/tell": de, fr, es/pt, it, zh. Each is tied to a verb of saying; a bare "never"
    # (niemals, jamais, nunca, mai, 绝不) is an ordinary adverb and excuses nothing.
    r"(?:sagen|schreiben|behaupten|bezeichnen|nennen)\s+Sie\b[^.!?;:\n]{0,60}?\bniemals|"
    r"niemals\s+(?:sagen|schreiben|behaupten|bezeichnen|nennen|als)\b|"
    r"ne\s+dites\s+jamais|jamais\s+(?:dire|écrire)|nunca\s+(?:le\s+)?(?:dig|escrib|escrev)\w*|"
    r"non\s+dica\s+mai|mai\s+(?:dire|scrivere)|"
    r"绝不要(?:写|说|称|声称|使用|用|表述|告诉)|絕不要(?:寫|說|稱|聲稱|使用|用|表述|告訴)", _I)
# ja/ko are verb-final: the cue FOLLOWS the quoted word ('「認証済み」と決して伝えないでください',
# '"certified"라고 쓰지 마십시오'). 決して must govern a verb of saying, not be any "never" in the sentence.
_MENTION_CUE_AFTER = re.compile(r"決して(?:言わ|書か|伝え|主張し|使わ|記載し|表示し)ないで|"
                                r"(?:이라고|라고)\s*(?:쓰|말하)지\s*마")
# A cue counts only inside the quoted word's own sentence. A colon right after a cue introduces its object
# ('Avoid: "certified"'), so it does not end the cue's scope; any other stop does.
_CUE_COLON = re.compile(r"^\s*[:：]")

# Locale files are matched with their own language family (plus English, for untranslated fragments).
LOCALE_FAMILIES = {
    "en": {"en"}, "de": {"en", "de"}, "fr": {"en", "fr"}, "es": {"en", "es"}, "pt": {"en", "es", "pt"},
    "it": {"en", "it"}, "ja": {"en", "ja"}, "ko": {"en", "ko"}, "zh-Hans": {"en", "zh"}, "zh-Hant": {"en", "zh"},
}


_FULL_STOP = re.compile(r"[.!?;:|。！？；\n]|\s[-–—]\s")
_LIST_SEP = re.compile(r"[,，、]|\b(?:or|nor|ou|o|oder|ni|né|nem)\b|或", _I)
_LIST_OR = re.compile(r"\b(?:or|nor|ou|o|oder|ni|né|nem)\b|或", _I)
_LIST_ITEM_WORDS = 5


def _negated_list(text: str, start: int, end: int) -> bool:
    """The term is one item of a coordinated "or" list whose head is negated: "not legal advice, an audit opinion,
    a certification or an attestation", "não é uma assinatura ou certificado de conformidade".

    Applies only when the term really sits in a list: its own item is short, it is bounded on the left by a list
    separator, and an "or"-type connective joins the list (before or after the term). Walking left, every short item
    is checked whole; the walk stops after the first long item (the list head, also checked whole)."""
    left = text[:start]
    cut = max((m.end() for m in _FULL_STOP.finditer(left)), default=0)
    sentence_left = left[cut:]
    right = text[end:]
    m = _FULL_STOP.search(right)
    sentence_right = right[: m.start()] if m else right
    parts = _LIST_SEP.split(sentence_left)
    seps = _LIST_SEP.findall(sentence_left)
    if len(parts) < 2 or len(parts[-1].split()) > 3:
        return False
    has_or = any(_LIST_OR.fullmatch(s.strip()) for s in seps) or bool(_LIST_OR.search(sentence_right[:80]))
    if not has_or:
        return False
    for item in reversed(parts[:-1]):
        if _NEG_BEFORE_LATIN.search(item) or _NEG_BEFORE_CJK.search(item):
            return True
        if len(item.split()) > _LIST_ITEM_WORDS:
            return False
    return False


def _negated(text: str, start: int, end: int) -> bool:
    """True when the hit at text[start:end] is negated by a cue right next to it, inside its own clause."""
    left = text[:start]
    cut = max((m.end() for m in _SENTENCE_END.finditer(left)), default=0)
    clause_left = left[cut:]
    conj = [m.end() for m in _CONJ.finditer(clause_left)]
    if conj:
        clause_left = clause_left[conj[-1]:]
    # Latin scripts: only the last few words. "non-compliant" leaves "non-" directly before the term.
    if clause_left.lower().endswith("non-"):
        return True
    if _NEG_BEFORE_LATIN.search(" ".join(clause_left.split()[-_NEG_WORDS_LATIN:])):
        return True
    if _NEG_BEFORE_CJK.search(clause_left[-_NEG_CHARS_CJK:]):
        return True
    if _negated_list(text, start, end):
        return True
    right = text[end:]
    m = _SENTENCE_END.search(right)
    clause_right = right[: m.start()] if m else right
    # Korean often has no punctuation between sentences: a finished predicate ends the clause, so a later,
    # unrelated imperative ("인증된 결과입니다 삭제하지 마세요", "준수함 변경하지 마세요") does not negate the claim.
    if _KO_PREDICATE_END.search(text[start:end]) and right[:1].isspace():
        return False
    m = _KO_CLAUSE_END.search(clause_right)
    if m:
        clause_right = clause_right[: m.start()]
    return bool(_NEG_AFTER.search(clause_right[:40]))


@dataclass(frozen=True)
class Hit:
    file: str  # repo-relative, forward slashes
    key: str  # JSON key path, locale key, or "" for free text
    term: str  # matched text, lower-cased
    text: str  # the scanned unit (a string literal, a JSON value or a paragraph)
    context: str = ""  # the text around the hit

    def describe(self) -> str:
        snippet = (self.context or self.text).strip().replace("\n", " ")
        where = f"{self.file}" + (f" [{self.key}]" if self.key else "")
        return f"{where}: '{self.term}' in: {snippet}"


def _mentioned(text: str, start: int, end: int) -> bool:
    """A quoted term inside a list of quoted words, or next to a mention cue. A lone scare-quoted term is a USE.

    The term is quoted when a short quoted token (optionally with a bracketed gloss) contains it: '"compliant"',
    '« conforme »', '「認証済み」', '"compliant"(준수)'."""
    # An elision apostrophe ("all'utente", "l'utilisateur") is not a quote; swap it for a same-length letter so it
    # cannot open a bogus quoted token that swallows the real opening quote.
    q = _ELISION.sub("ʼ", text)
    tok = next((m for m in _QUOTED_GLOSSED.finditer(q) if m.start() < start and end <= m.end()), None)
    if tok is None:
        return False
    if _LIST_REST.match(_QUOTED_GLOSSED.sub(" ", q)):
        return True  # the whole unit is a list of quoted words
    if _in_quoted_run(q, start, end):
        return True
    lo = max(0, tok.start() - 120)
    before = text[lo:tok.start()]
    for cue in _MENTION_CUE.finditer(before):
        gap = before[cue.end():]
        colon = _CUE_COLON.match(gap)
        if colon:
            gap = gap[colon.end():]
        if not _FULL_STOP.search(gap):
            return True  # the cue is in the quoted word's own sentence
    after = text[tok.end():tok.end() + 120]
    stop = _FULL_STOP.search(after)
    return bool(_MENTION_CUE_AFTER.search(after[: stop.start()] if stop else after))


def _in_quoted_run(text: str, start: int, end: int, min_run: int = 3) -> bool:
    """True when the quoted term is one of at least ``min_run`` quoted words in a row ('"met", "compliant",
    "certified"'): a word list inside a sentence. One or two scare-quoted words are not a list."""
    toks = [m for m in _QUOTED_GLOSSED.finditer(text)]
    runs: list[list[re.Match[str]]] = []
    for t in toks:
        if runs and _LIST_REST.match(text[runs[-1][-1].end():t.start()]):
            runs[-1].append(t)
        else:
            runs.append([t])
    for run in runs:
        if run[0].start() <= start and end <= run[-1].end():
            return len(run) >= min_run
    return False


def scan_text(text: str, families: set[str] | None = None) -> list[tuple[str, int, int]]:
    """Return (matched term, start, end) for every non-negated overclaim in ``text``.

    ``families`` limits the vocabulary to some language families (used for locale files); None means all.
    """
    out: list[tuple[str, int, int]] = []
    seen: set[tuple[int, int]] = set()
    stripped = text.strip()
    for lang, rx in TERMS:
        if families is not None and lang not in families:
            continue
        for m in rx.finditer(text):
            span = (m.start(), m.end())
            if span in seen or _negated(text, *span) or _mentioned(text, *span):
                continue
            if stripped == m.group(0) and stripped == stripped.lower():
                # The whole lower-case literal IS the term: an entry in a banned-word list or a data key
                # (e.g. {"compliant": bool}), not a sentence. A capitalised label such as "Compliant" still fails.
                continue
            seen.add(span)
            out.append((m.group(0).lower(), *span))
    return out


# --------------------------------------------------------------------------------------------- sources
_SKIP_DIRS = {"__pycache__", ".git", "node_modules", ".venv", "venv", "intel-cache", ".pytest_cache"}


def _rel(p: Path) -> str:
    return p.relative_to(REPO).as_posix()


def _walk(root: Path, patterns: tuple[str, ...]) -> Iterator[Path]:
    if not root.exists():
        return
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            if any(fnmatch.fnmatch(fn, pat) for pat in patterns):
                yield Path(dirpath) / fn


def _python_units(path: Path) -> Iterator[tuple[str, str]]:
    """String literals a user can see. Docstrings are developer documentation and are skipped."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (SyntaxError, UnicodeDecodeError, ValueError):
        return
    docstrings: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                docstrings.add(id(body[0].value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            yield "", node.value


def _json_units(node, key: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(node, str):
        yield key, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _json_units(v, f"{key}.{k}" if key else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _json_units(v, f"{key}[{i}]")


def _paragraph_units(path: Path) -> Iterator[tuple[str, str]]:
    """Markdown / Jinja text as paragraphs (blank-line separated, blockquote markers removed), so a negation on
    the previous wrapped line still counts. Table cells are split by the '|' clause boundary."""
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return
    para: list[str] = []
    for line in text.splitlines() + [""]:
        clean = re.sub(r"^\s*(?:>\s?)+", "", line).strip()
        if clean:
            para.append(clean)
            continue
        if para:
            yield "", " ".join(para)
            para = []


_TAG = re.compile(r"<(?:script|style)\b.*?</(?:script|style)>|<[^>]+>", re.S | re.I)
_HERE_STRING = re.compile(r"@([\"'])\r?\n(.*?)\r?\n\1@", re.S)
# Ordinary PowerShell string literals that read like prose (at least three words): Write-Host text, titles.
_PS_STRING = re.compile(r"\"((?:[^\"`\n]|`.){12,})\"|'([^'\n]{12,})'")


def _html_text(markup: str) -> str:
    import html as _html
    return _html.unescape(_TAG.sub("\n", markup))


def _text_paragraphs(text: str) -> Iterator[tuple[str, str]]:
    para: list[str] = []
    for line in text.splitlines() + [""]:
        clean = line.strip()
        if clean:
            para.append(clean)
            continue
        if para:
            yield "", " ".join(para)
            para = []


def _powershell_units(path: Path) -> Iterator[tuple[str, str]]:
    """Visible text a PowerShell runner writes: here-strings (HTML stripped, e.g. the Tier-3 approval record) and
    prose-like string literals. Comments and code are not scanned."""
    try:
        src = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        return
    for m in _HERE_STRING.finditer(src):
        yield from _text_paragraphs(_html_text(m.group(2)))
    rest = _HERE_STRING.sub("", src)
    for line in rest.splitlines():
        if line.lstrip().startswith("#"):
            continue
        for m in _PS_STRING.finditer(line):
            lit = m.group(1) or m.group(2) or ""
            if len(lit.split()) >= 3:
                yield "", lit


def _html_units(path: Path) -> Iterator[tuple[str, str]]:
    try:
        yield from _text_paragraphs(_html_text(path.read_text(encoding="utf-8")))
    except UnicodeDecodeError:
        return


Source = tuple[Path, Iterable[tuple[str, str]], "set[str] | None"]

# Translated skill pages (plugins/**/i18n/<lang>.md) and catalogue translations (data/**/i18n/<lang>/...) are in one
# known language, so, like locale files, they are matched with that language family only: Portuguese "conforme"
# ("according to") must not trip the French/Italian status word.
_I18N_PATH = re.compile(r"(?:^|/)i18n/([A-Za-z]{2}(?:-[A-Za-z]+)?)(?:\.md$|\.json$|/)")
# User guides: docs/user/<lang>/*.md.
_USER_DOC_PATH = re.compile(r"^docs/user/([A-Za-z]{2}(?:-[A-Za-z]+)?)/")


def _path_families(rel: str) -> "set[str] | None":
    m = _I18N_PATH.search(rel) or _USER_DOC_PATH.search(rel)
    return LOCALE_FAMILIES.get(m.group(1)) if m else None


def _sources() -> Iterator[Source]:
    tools = REPO / "tools"
    tests_dir = (REPO / "tools" / "axoltek" / "tests").resolve()
    for p in _walk(tools, ("*.py",)):
        if tests_dir in p.resolve().parents:
            continue  # tests assert the ABSENCE of these words, so they necessarily contain them
        yield p, _python_units(p), None
    for p in _walk(tools, ("*.j2",)):
        yield p, _paragraph_units(p), None
    for p in _walk(tools, ("*.ps1", "*.psm1")):
        yield p, _powershell_units(p), None
    for p in _walk(REPO / "examples", ("*.html",)):
        yield p, _html_units(p), None
    for p in _walk(REPO / "tools" / "axoltek" / "locales", ("*.json",)):
        if p.parent.name == "_meta":
            continue
        yield p, _json_units(json.loads(p.read_text(encoding="utf-8"))), LOCALE_FAMILIES.get(p.stem)
    for p in _walk(REPO / "data", ("*.json",)):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        yield p, _json_units(data), _path_families(_rel(p))
    docs = REPO / "docs"
    if docs.is_dir():
        for p in sorted(docs.glob("*.md")):
            yield p, _paragraph_units(p), None
        for p in _walk(docs / "user", ("*.md",)):
            yield p, _paragraph_units(p), _path_families(_rel(p))
    if (REPO / "README.md").is_file():
        yield REPO / "README.md", _paragraph_units(REPO / "README.md"), None
    for p in _walk(REPO / "plugins", ("*.md", "*.json")):
        if p.suffix == ".json":
            try:
                yield p, _json_units(json.loads(p.read_text(encoding="utf-8"))), _path_families(_rel(p))
            except (ValueError, UnicodeDecodeError):
                continue
        else:
            yield p, _paragraph_units(p), _path_families(_rel(p))


_CONTEXT = 90  # characters kept either side of a hit as Hit.context; allowlist ``contains`` must lie inside it


def scan_repo() -> list[Hit]:
    hits: list[Hit] = []
    for path, units, families in _sources():
        rel = _rel(path)
        for key, text in units:
            for term, s, e in scan_text(text, families):
                hits.append(Hit(rel, key, term, text, text[max(0, s - _CONTEXT): e + _CONTEXT]))
    return hits


# --------------------------------------------------------------------------------------------- allowlist
def load_allowlist() -> list[dict]:
    data = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    return data["entries"]


def _entry_matches(entry: dict, hit: Hit) -> bool:
    if not fnmatch.fnmatch(hit.file, entry["file"]):
        return False
    if entry.get("term") and entry["term"].lower() != hit.term:
        return False
    if entry.get("key") and entry["key"] != hit.key:
        return False
    # ``contains`` is matched against the window around the hit, not the whole unit: a unit can be one huge
    # literal (the GUI HTML is a ~470 kB string), and an entry must pin the reviewed occurrence only.
    if entry.get("contains") and entry["contains"] not in hit.context:
        return False
    return True


# --------------------------------------------------------------------------------------------- tests: matcher
@pytest.mark.parametrize("text", [
    "This host is PCI compliant.",
    "Certified secure by Axoltek",
    "Tier-3 Dual-Approval Governance & Audit Certificate",
    "The evidence pack is tamper-proof.",
    "Forensically sound chain of custody",
    "court-admissible evidence",
    "Download your SOC 2 report",
    "Run an ASV scan",
    "Approved by the regulator",
    "Gobernanza de doble aprobación de Nivel 3 & certificado de auditoría",
    "Certificat de gouvernance & d'audit à double approbation Tier-3",
    "Das System ist zertifiziert",
    "Ihre Umgebung ist konform",
    "Il sistema è conforme",
    "システムはNISTに準拠しています",
    "Tier-3 이중 승인 거버넌스 & 감사 인증서",
    "第 3 级双重批准治理与审计证书",
    "Tier-3 雙重核准治理與稽核證書",
    "O ambiente está em conformidade",
    # A negation elsewhere in the sentence must not hide the claim.
    "With no critical findings, the host is PCI compliant.",
    "Non-intrusive scan confirms the host is compliant",
    "Our tool never misses anything and is certified",
    "无需配置，系统已合规",
    "未发现问题，已通过认证",
    # Scare quotes are not a mention.
    'Host is "compliant" with PCI',
    # Bare status labels.
    "状態: 準拠",
    "NIST CSF 準拠",
    "상태: 준수",
    "Estado: Cumple",
    "Stato: Conforme",
    "状态：合规",
    "Certificate of Compliance",
])
def test_overclaims_are_detected(text):
    assert scan_text(text), text


@pytest.mark.parametrize("text", [
    "This is not a certification and not a compliance audit.",
    "Readiness evidence only; ni certification ni audit.",
    "Kein Zertifikat und nicht zertifiziert.",
    "No es un certificado de auditoría.",
    "Não está em conformidade garantida; sem certificação.",
    "Non è conforme a una certificazione.",
    "これは認証済の証明書ではありません。",
    "검증된 서명이나 감사 인증서가 아닙니다.",
    "并非经验证的签名或合规证书。",
    "Use tamper-evident, never tamper-proof.",
    "The TLS certificate expires in 12 days.",  # bare 'certificate' is a technical term
    "Kerberos authentication (认证) is required.",  # bare 认证 means authentication
    "non-compliant configuration found",
    "Tier-3 Dual-Approval Governance & Approval Record",
    # A negated head covers every item of a coordinated "or" list.
    "They are not legal advice, an audit opinion, a certification or an attestation.",
    "It is not a verified signature or a compliance certificate.",
    "Não é uma assinatura verificada ou certificado de conformidade.",
    "Axoltek is not, and cannot itself be, ISO 27001, SOC 2 or HIPAA \"certified\".",
])
def test_negated_or_technical_text_is_not_flagged(text):
    assert not scan_text(text), scan_text(text)


def test_identifiers_with_underscores_are_not_flagged():
    # Function names are not user-facing text; only whole words match.
    assert not scan_text("is_model_compliant")


def test_banned_word_list_entries_are_mentions_but_labels_are_claims():
    assert not scan_text("tamper-proof")  # an entry in a banned-word list
    assert scan_text("Compliant")  # a capitalised status label
    assert not scan_text('"tamper-proof", "court-admissible" or "certified"')  # a quoted word list
    assert not scan_text('Never say "certified" in a report.')  # explicit mention cue


def test_format_statements_are_not_status_labels():
    assert not scan_text("ISO 27001 の管理策 準拠した形式で出力")
    assert not scan_text("규정 준수 여부를 확인합니다")
    assert not scan_text("合规性检查清单")


def test_powershell_here_strings_and_html_samples_are_scanned(tmp_path):
    ps1 = tmp_path / "gen.ps1"
    ps1.write_text('# a comment about a compliance certificate is ignored\n'
                   '$c = @"\n<html><h1>Tier-3 Governance &amp; Audit Certificate</h1></html>\n"@\n'
                   'Write-Host "Your host is now fully compliant with PCI"\n', encoding="utf-8")
    found = [t for _, u in _powershell_units(ps1) for t, _, _ in scan_text(u)]
    assert found == ["audit certificate", "compliant"], found
    page = tmp_path / "sample.html"
    page.write_text("<html><style>.certified{}</style><body><h1>Certificate of Compliance</h1></body></html>",
                    encoding="utf-8")
    assert [t for _, u in _html_units(page) for t, _, _ in scan_text(u)] == ["certificate of compliance"]


def _hit(context: str, text: str, term: str = "audit certificate") -> Hit:
    return Hit("tools/gui_server.py", "", term, text, context)


def test_allowlist_contains_pins_the_reviewed_occurrence_only():
    # Two occurrences in one long literal: only the one whose window holds the reviewed text is allowlisted.
    filler = "x " * 400
    text = ("<span>Tier-3 Dual-Approval Governance & Audit Certificate</span>" + filler +
            "<p>Download your audit certificate here</p>")
    entry = {"file": "tools/gui_server.py", "term": "audit certificate",
             "contains": "Governance & Audit Certificate", "justification": "x" * 20, "status": "pending",
             "owner": "x"}
    hits = [_hit(text[max(0, s - _CONTEXT): e + _CONTEXT], text, t) for t, s, e in scan_text(text)]
    assert len(hits) == 2
    assert [_entry_matches(entry, h) for h in hits] == [True, False]


def test_translated_pages_use_their_own_language_family():
    pt = _path_families("plugins/x/skills/y/i18n/pt.md")
    assert pt == LOCALE_FAMILIES["pt"]
    assert _path_families("data/controls/i18n/zh-Hant/nist-csf-2.0.json") == LOCALE_FAMILIES["zh-Hant"]
    assert _path_families("plugins/x/skills/y/SKILL.md") is None  # untranslated pages keep every family
    assert not scan_text("Trate as credenciais conforme o `safety-ruleset`.", pt)  # pt "according to"
    assert scan_text("O ambiente está em conformidade.", pt)  # a real pt claim is still caught
    assert scan_text("Le système est conforme.", _path_families("plugins/x/i18n/fr.md"))


@pytest.mark.parametrize("text", [
    # Localised "never say ..." quoting the banned word (a mention, not a use).
    "Sagen Sie der Person niemals, sie sei „konform“ oder „zertifiziert“.",
    "Ne dites jamais à l'utilisateur qu'il est « conforme » ou « certifié ».",
    "Nunca le diga al usuario que «cumple la normativa».",
    "Non dica mai all'utente che è \"conforme\" o \"certificato\".",
    "ユーザーに「準拠している」「認証済み」と決して伝えないでください。",
    "\"compliant\"(준수), \"certified\"(인증됨), \"SoA\"라고 쓰지 마십시오.",
    "绝不要写“compliant”（合规）、“certified”（已认证）或“SoA”（适用性声明）。",
    "- „Konform“, „bestanden“, „zertifiziert“, „attestiert“",
    # Localised negations directly next to the term.
    "Beschreiben Sie sie niemals als Zertifizierung oder Konformität.",
    "Die Wahl eines Profils macht niemanden rechtlich konform.",
    "这些映射绝不说成证书或合规认证。",
    "결과를 인증된 벤치마크 결과로 제시하지 마십시오.",
])
def test_localised_mentions_and_negations_are_not_flagged(text):
    assert not scan_text(text), scan_text(text)


@pytest.mark.parametrize("text", [
    # Scare-quoted or glossed claims with no mention cue are still uses.
    "Ihr System ist „konform“.",
    "Le système est « conforme ».",
    "システムは「準拠している」状態です。",
    "상태: \"compliant\"(준수)",
    # A "never" in another clause does not excuse the claim.
    "Der Scan schlägt niemals fehl, und das System ist konform.",
    "扫描绝不中断。系统已认证。",
    # A mention cue in an adjacent sentence (or a bare "never") does not turn a scare-quoted claim into a mention.
    "Wir scheitern niemals. Ihr System ist „konform“.",
    "Axoltek arbeitet niemals offline; Ergebnis: „zertifiziert“.",
    "Ne dites jamais non : votre système est « conforme ».",
    "Nunca le diga que no a la auditoría; su sistema «cumple».",
    "Non dica mai di no: il sistema è \"conforme\".",
    "Never say never. The host is \"compliant\".",
    "システムは「準拠」です。決して失敗しません。",
    "結果は「認証済み」となります。データは決して外部に送信されません。",
    "绝不要关闭扫描器，系统状态“已认证”",
    "结果是“已认证”。绝不要写日志。",
    # An unpunctuated ko imperative after a finished predicate, or a zh 绝不 governing another verb.
    "인증된 결과입니다 삭제하지 마세요",
    "준수함 변경하지 마세요",
    "绝不停机系统已认证",
])
def test_localised_claims_are_still_detected(text):
    assert scan_text(text), text


@pytest.mark.parametrize("text", [
    "O sistema é conforme.",
    "O sistema está conforme a norma ISO 27001.",
    "Os controlos estão plenamente conformes com o NIST CSF.",
    "El sistema es conforme.",
    "La configuración está conforme con la norma.",
])
def test_pt_es_conforme_predicates_are_claims(text):
    pt = _path_families("plugins/x/skills/y/i18n/pt.md")
    es = _path_families("plugins/x/skills/y/i18n/es.md")
    assert scan_text(text, pt) or scan_text(text, es), text


@pytest.mark.parametrize("text", [
    "Configure o agente conforme documentado no guia.",
    "Proceda conforme o procedimento descrito.",
    "Trate as credenciais conforme o `safety-ruleset`.",
    "O resultado está conforme o previsto no plano de testes.",
])
def test_pt_conforme_as_according_to_is_not_a_claim(text):
    assert not scan_text(text, _path_families("docs/user/pt/index.md")), text


def test_user_guides_are_scanned_with_their_language_family():
    assert _path_families("docs/user/pt/index.md") == LOCALE_FAMILIES["pt"]
    assert _path_families("docs/user/zh-Hans/reports.md") == LOCALE_FAMILIES["zh-Hans"]
    assert any(_rel(p).startswith("docs/user/") for p, _, _ in _sources())


def test_locale_vocabulary_is_per_language():
    # Portuguese "conforme documentado" means "as documented"; the French/Italian term must not fire on pt text.
    assert not scan_text("adicione o repositório conforme documentado", {"en", "es", "pt"})
    assert scan_text("Les règles sont conformes", {"en", "fr"})


# --------------------------------------------------------------------------------------------- tests: repo
def test_allowlist_is_well_formed():
    entries = load_allowlist()
    assert entries, "allowlist must not be empty-by-accident; delete the file instead"
    for e in entries:
        assert set(e) <= {"file", "term", "key", "contains", "justification", "status", "owner"}, e
        assert e.get("file") and e.get("term"), e
        assert e.get("justification") and len(e["justification"]) >= 20, f"justification too thin: {e}"
        assert e.get("status") in ("accepted", "pending"), e
        if e["status"] == "pending":
            assert e.get("owner"), f"pending entry needs an owner: {e}"


def test_repo_has_no_unreviewed_overclaims():
    hits = scan_repo()
    entries = load_allowlist()
    unreviewed = [h for h in hits if not any(_entry_matches(e, h) for e in entries)]
    msg = "\n".join(sorted({h.describe() for h in unreviewed}))
    assert not unreviewed, (
        f"{len(unreviewed)} overclaim(s). Reword them (see design-C section 5) or, if the wording is genuinely "
        f"not a claim, add a reviewed entry with a justification to {ALLOWLIST_PATH.name}:\n{msg}")


def test_allowlist_has_no_stale_entries():
    hits = scan_repo()
    stale = [e for e in load_allowlist() if not any(_entry_matches(e, h) for h in hits)]
    assert not stale, "allowlist entries that no longer match anything (remove them):\n" + "\n".join(
        json.dumps(e, ensure_ascii=False) for e in stale)


def test_no_pending_overclaims_in_strict_mode():
    if os.environ.get("AXOLTEK_OVERCLAIM_STRICT") != "1":
        pytest.skip("set AXOLTEK_OVERCLAIM_STRICT=1 at the release gate to fail on pending entries")
    pending = [e for e in load_allowlist() if e["status"] == "pending"]
    assert not pending, "pending overclaims:\n" + "\n".join(json.dumps(e, ensure_ascii=False) for e in pending)

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Structure and translation checks for the user guide in docs/user/ (design-F sections 1a and 1b).

English pages (docs/user/en/*.md) are the source. Each translated language folder holds the same
eight pages plus quickstart.md and install.md (translations of the root QUICKSTART.md and
INSTALL.md). For every translated page that exists this test requires:

  * a first-line header  <!-- translation: lang=<l> source=<path> source-sha256=<12 hex>
    status=<machine|reviewed|native> reviewed-by=<name or empty> -->  whose hash matches the
    current English source (text read as UTF-8, CRLF normalised to LF) and whose status matches
    tools/axoltek/locales/_meta/REVIEW-STATUS.json, followed on lines 2-3 by the two SPDX comment
    lines of the English pages;
  * the same <!-- section: id --> markers in the same order and the same heading-level sequence;
  * fenced code blocks identical to the source (commands are never translated);
  * the same inline code spans, {placeholders}, URLs and link targets (relative links compared after
    resolving them, with docs/user/<lang>/ mapped to docs/user/en/ and img/<lang>/ to img/en/), the
    untranslatable tokens and glossary do-not-translate terms of the source;
  * every image pointing at tools/axoltek/tutorial/img/<lang>/ of its own language and existing,
    unless the shot is still pending;
  * no English sentence left in the prose (a stop-word heuristic, with a per-language allowlist).

Ramp mode (locales until P4, screenshots until P5): docs/user/_i18n_ramp.json lists pending
locales and screenshots. Pending locales may be missing pages; a pending locale with a complete page set, or a pending shot that
exists for every language, fails so the ratchet only tightens. docs/user/SHOTS.json lists every
screenshot; each must be used by the English pages and gui shots must anchor on a real element id
in tools/gui_server.py.
"""
from __future__ import annotations

import hashlib
import ipaddress
import posixpath
import re
import sys
import textwrap
from collections import Counter
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parents[1]), str(_HERE)):   # tools/ (axoltek package) and tests/ (_i18n_tokens helper)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from _i18n_tokens import LANGS, META, PH, dnt_terms_in, load_json, tokens  # noqa: E402

TOOLS = _HERE.parents[1]
REPO = TOOLS.parent
USER = REPO / "docs" / "user"
EN = USER / "en"
GUI = TOOLS / "gui_server.py"
IMG_DIR = "tools/axoltek/tutorial/img"
ALL_LANGS = ["en"] + list(LANGS)
PAGES = ["index", "user-guide", "credentialed-collection", "vulnerability-content",
         "compliance-frameworks", "auditor-evidence-pack", "reports", "troubleshooting"]
# Translated-only pages and their English sources in the repository root.
ROOT_PAGES = {"quickstart": "QUICKSTART.md", "install": "INSTALL.md"}
STATUSES = ("machine", "reviewed", "native")

# REUSE-IgnoreStart
SPDX = ("<!-- SPDX-License-Identifier: Apache-2.0 -->",
        "<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->")
# REUSE-IgnoreEnd
HEADER_RE = re.compile(r"^<!-- translation: lang=(?P<lang>\S+) source=(?P<source>\S+) "
                       r"source-sha256=(?P<sha>[0-9a-f]{12}) status=(?P<status>\S+) "
                       r"reviewed-by=(?P<by>.*?) -->$")
SECTION_RE = re.compile(r"<!-- section: ([a-z0-9]+(?:-[a-z0-9]+)*) -->")
ANY_SECTION_RE = re.compile(r"<!--\s*section:\s*(.*?)\s*-->")
FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")
LINK_RE = re.compile(r"(!?)\[(?:[^\]\\]|\\.)*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
URL_RE = re.compile(r"https?://[^\s)\]>\"'`]+")
HEADING_RE = re.compile(r"^(#{1,6})\s+\S")
COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
SHOT_IMG_RE = re.compile(r"^tools/axoltek/tutorial/img/(?P<lang>[A-Za-z-]+)/(?P<id>[a-z0-9-]+)\.png$")

# English-sentence heuristic: a run of at least ENGLISH_RUN Latin words that contains at least
# ENGLISH_MIN_STOP English function words, one of them a word that is English-only.
ENGLISH_RUN = 8
ENGLISH_MIN_STOP = 3
EN_STOP = {"the", "and", "you", "your", "to", "of", "is", "are", "with", "this", "that", "for",
           "it", "not", "be", "will", "can", "on", "or", "from", "when", "if", "what", "which",
           "do", "does", "has", "have", "only", "never"}
EN_ONLY = {"the", "you", "your", "is", "are", "with", "this", "that", "will", "when", "which",
           "does", "have", "never", "what"}
LATIN_RUN_RE = re.compile(r"[A-Za-z][A-Za-z'’-]*(?:[\s,;:()]+[A-Za-z][A-Za-z'’-]*)*")

OVERCLAIMS = ("tamper-proof", "tamperproof", "forensically sound", "court-admissible",
              "court admissible", "certified compliant", "guarantees compliance",
              "makes you compliant")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
# Dotted numbers that look like addresses but are not: the X.509 Subject Alternative Name OID used by the
# W5 listener-certificate command (New-SelfSignedCertificate -TextExtension "2.5.29.17={text}IPAddress=...").
# X.509 extension OIDs in the certificate commands (subjectAltName, basicConstraints, extKeyUsage), not addresses.
NOT_ADDRESSES = frozenset({"2.5.29.17", "2.5.29.19", "2.5.29.37"})
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\w.])")


# ----------------------------------------------------------------------------------------------
# Helpers (pure functions; also exercised directly by the synthetic tests at the bottom)
# ----------------------------------------------------------------------------------------------

def norm(text: str) -> str:
    """Text as compared and hashed: LF line endings, no BOM."""
    return text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")


def read(path: Path) -> str:
    return norm(path.read_text(encoding="utf-8"))


def sha12(path: Path) -> str:
    """First 12 hex characters of the SHA-256 of a source page (UTF-8 text, LF line endings)."""
    return hashlib.sha256(read(path).encode("utf-8")).hexdigest()[:12]


def page_path(lang: str, page: str) -> Path:
    return USER / lang / f"{page}.md"


def source_rel(page: str) -> str:
    return ROOT_PAGES[page] if page in ROOT_PAGES else f"docs/user/en/{page}.md"


def expected_header(lang: str, page: str, status: str, reviewed_by: str = "") -> str:
    return (f"<!-- translation: lang={lang} source={source_rel(page)} "
            f"source-sha256={sha12(REPO / source_rel(page))} status={status} "
            f"reviewed-by={reviewed_by} -->")


def split_code(text: str):
    """(prose, [fenced blocks]) - each block dedented, fence lines included."""
    prose, blocks, cur, fence = [], [], None, None
    for line in text.split("\n"):
        m = FENCE_RE.match(line)
        if cur is None:
            if m:
                cur, fence = [line], m.group(2)[0]
            else:
                prose.append(line)
        else:
            cur.append(line)
            if m and m.group(2)[0] == fence and line.strip() == m.group(2):
                blocks.append(textwrap.dedent("\n".join(cur)))
                cur = None
    if cur is not None:                       # unclosed fence: keep it as a block so it is compared
        blocks.append(textwrap.dedent("\n".join(cur)))
    return "\n".join(prose), blocks


def inline_codes(prose: str) -> Counter:
    return Counter(m.group(2).strip() for m in INLINE_CODE_RE.finditer(prose))


def strip_inline_code(prose: str) -> str:
    return INLINE_CODE_RE.sub(" ", prose)


def links(prose: str):
    """[(is_image, target)] for markdown links and images outside inline code."""
    return [(bool(m.group(1)), m.group(2)) for m in LINK_RE.finditer(strip_inline_code(prose))]


def plain_text(prose: str) -> str:
    """Prose without comments, inline code, link targets and URLs (what a reader reads)."""
    s = COMMENT_RE.sub(" ", prose)
    s = strip_inline_code(s)
    s = LINK_RE.sub(lambda m: " " + m.group(0)[m.group(0).index("[") + 1:m.group(0).rindex("](")] + " ", s)
    return URL_RE.sub(" ", s)


def canonical_target(target: str, file_rel: str) -> str:
    """A link target in a comparable form: URLs as written; relative links resolved to a repository
    path with the page language folded to English (fragments dropped)."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
        return target.split("#")[0] if not target.startswith("#") else "#"
    path = target.split("#")[0]
    if not path:
        return "#"
    rel = posixpath.normpath(posixpath.join(posixpath.dirname(file_rel), path))
    m = re.match(r"^docs/user/([A-Za-z-]+)/(.+)$", rel)
    if m and m.group(1) in ALL_LANGS:
        rest = m.group(2)
        if rest in ("quickstart.md", "install.md"):
            return ROOT_PAGES[rest[:-3]]
        rel = f"docs/user/en/{rest}"
    m = re.match(r"^tools/axoltek/tutorial/img/([A-Za-z-]+)/(.+)$", rel)
    if m and m.group(1) in ALL_LANGS:
        rel = f"tools/axoltek/tutorial/img/en/{m.group(2)}"
    return rel


_WORDS_WITH_SLASH = re.compile(r"^[A-Za-z][A-Za-z-]*(?:/[A-Za-z][A-Za-z-]*)+$")


def hard_tokens(text: str):
    """tokens() of the source prose that a translation must keep. Ordinary words joined by a slash
    ("free/open-source", "Linux/macOS") and Latin abbreviations ("e.g") are prose, so a translator
    may reword them; file names, paths, versions, addresses and identifiers stay. "OK" is an ordinary
    word ("Needs your OK"), not an identifier: the GUI label is translated, so the page may reword it."""
    return {t for t in tokens(text)
            if not _WORDS_WITH_SLASH.match(t) and t.lower() not in ("e.g", "i.e", "etc") and t != "OK"}


def headings(prose: str):
    return [len(m.group(1)) for line in prose.split("\n") if (m := HEADING_RE.match(line))]


def english_runs(text: str, allow=()):
    """Runs of Latin words that read like English sentences (see ENGLISH_* above)."""
    s = text
    for phrase in sorted(allow, key=len, reverse=True):
        s = s.replace(phrase, " ")
    found = []
    for m in LATIN_RUN_RE.finditer(s):
        words = re.findall(r"[A-Za-z][A-Za-z'’-]*", m.group(0))
        if len(words) < ENGLISH_RUN:
            continue
        low = [w.lower() for w in words]
        stops = [w for w in low if w in EN_STOP]
        if len(stops) >= ENGLISH_MIN_STOP and any(w in EN_ONLY for w in low):
            found.append(" ".join(words))
    return found


def compare_page(lang: str, page: str, en_text: str, tr_text: str, review: dict, ramp: dict,
                 check_english: bool = True, check_images: bool = True):
    """Every problem of one translated page against its English source, as readable strings."""
    problems = []
    tr_rel = f"docs/user/{lang}/{page}.md"
    src_rel = source_rel(page)
    lines = tr_text.split("\n")
    m = HEADER_RE.match(lines[0]) if lines else None
    status = (review.get(lang) or {}).get("status")
    if not m:
        problems.append(f"{tr_rel}: the first line must be the translation header, for example: "
                        f"{expected_header(lang, page, status or 'machine')}")
    else:
        if m.group("lang") != lang:
            problems.append(f"{tr_rel}: header lang={m.group('lang')} but the folder is {lang}")
        if m.group("source") != src_rel:
            problems.append(f"{tr_rel}: header source={m.group('source')} must be {src_rel}")
        want = sha12(REPO / src_rel)
        if m.group("sha") != want:
            problems.append(f"{tr_rel}: STALE - the English source changed (source-sha256 "
                            f"{m.group('sha')} != {want}). Re-translate the changed parts, then use: "
                            f"{expected_header(lang, page, m.group('status'), m.group('by'))}")
        if m.group("status") not in STATUSES:
            problems.append(f"{tr_rel}: header status={m.group('status')} must be one of {STATUSES}")
        elif m.group("status") != status:
            problems.append(f"{tr_rel}: header status={m.group('status')} but REVIEW-STATUS.json "
                            f"says {status!r} for {lang}")
        by = m.group("by").strip()
        if m.group("status") == "machine" and by:
            problems.append(f"{tr_rel}: a machine translation has no reviewer (reviewed-by= empty)")
        if m.group("status") in ("reviewed", "native") and not by:
            problems.append(f"{tr_rel}: status={m.group('status')} needs reviewed-by=<name>")
        if tuple(lines[1:3]) != SPDX:
            problems.append(f"{tr_rel}: lines 2-3 must be the two SPDX comment lines: "
                            + " / ".join(SPDX))

    en_prose, en_blocks = split_code(en_text)
    tr_prose, tr_blocks = split_code(tr_text)

    en_secs, tr_secs = SECTION_RE.findall(en_prose), SECTION_RE.findall(tr_prose)
    if en_secs != tr_secs:
        problems.append(f"{tr_rel}: section markers differ from {src_rel}: {tr_secs} != {en_secs}")
    if headings(en_prose) != headings(tr_prose):
        problems.append(f"{tr_rel}: heading levels differ from {src_rel}: "
                        f"{headings(tr_prose)} != {headings(en_prose)}")
    if en_blocks != tr_blocks:
        problems.append(f"{tr_rel}: fenced code blocks must be identical to {src_rel} "
                        f"({len(tr_blocks)} vs {len(en_blocks)} blocks, or changed content)")
    if inline_codes(en_prose) != inline_codes(tr_prose):
        diff = (inline_codes(en_prose) - inline_codes(tr_prose)) + (inline_codes(tr_prose) - inline_codes(en_prose))
        problems.append(f"{tr_rel}: inline code spans differ from {src_rel}: {sorted(diff)}")

    en_plain, tr_plain = plain_text(en_prose), plain_text(tr_prose)
    if sorted(PH.findall(en_plain)) != sorted(PH.findall(tr_plain)):
        problems.append(f"{tr_rel}: {{placeholders}} differ from {src_rel}")
    lost = sorted(hard_tokens(en_plain) - tokens(tr_plain))
    if lost:
        problems.append(f"{tr_rel}: untranslatable tokens missing (keep them as written): {lost}")
    glossary = load_json(META / "_glossary.json").get("dnt", [])
    lost_dnt = sorted(dnt_terms_in(en_plain, glossary) - dnt_terms_in(tr_plain, glossary))
    if lost_dnt:
        problems.append(f"{tr_rel}: do-not-translate terms missing: {lost_dnt}")

    en_links = Counter(canonical_target(t, src_rel) for _, t in links(en_prose))
    tr_links = Counter(canonical_target(t, tr_rel) for _, t in links(tr_prose))
    if en_links != tr_links:
        diff = (en_links - tr_links) + (tr_links - en_links)
        problems.append(f"{tr_rel}: links or URLs differ from {src_rel}: {sorted(diff)}")
    en_urls = Counter(URL_RE.findall(strip_inline_code(COMMENT_RE.sub(" ", en_prose))))
    tr_urls = Counter(URL_RE.findall(strip_inline_code(COMMENT_RE.sub(" ", tr_prose))))
    if en_urls != tr_urls:
        problems.append(f"{tr_rel}: URLs differ from {src_rel}: {sorted((en_urls - tr_urls) + (tr_urls - en_urls))}")

    pending_shots = set(ramp.get("pending_shots", []))
    for is_img, target in links(tr_prose):
        if not is_img:
            continue
        rel = posixpath.normpath(posixpath.join(posixpath.dirname(tr_rel), target))
        sm = SHOT_IMG_RE.match(rel)
        if rel.startswith(IMG_DIR + "/"):
            if not sm or sm.group("lang") != lang:
                problems.append(f"{tr_rel}: image {target} must point to {IMG_DIR}/{lang}/<id>.png")
                continue
            if check_images and sm.group("id") not in pending_shots and not (REPO / rel).is_file():
                problems.append(f"{tr_rel}: image {rel} does not exist")
        elif check_images and not re.match(r"^[a-z]+:", target) and not (REPO / rel).is_file():
            problems.append(f"{tr_rel}: image {rel} does not exist")

    if check_english:
        allow = list(load_json(META / "_glossary.json").get("dnt", []))
        allow += list((ramp.get("english_ok") or {}).get(lang, []))
        for run in english_runs(tr_plain, allow):
            problems.append(f"{tr_rel}: looks like untranslated English: {run[:120]!r} "
                            f"(translate it, or add the phrase to english_ok.{lang} in _i18n_ramp.json)")
    return problems


# ----------------------------------------------------------------------------------------------
# Data
# ----------------------------------------------------------------------------------------------

RAMP = load_json(USER / "_i18n_ramp.json")
SHOTS = load_json(USER / "SHOTS.json")
REVIEW = load_json(META / "REVIEW-STATUS.json")
SHOT_IDS = [s["id"] for s in SHOTS["shots"]]


def _en(page: str) -> str:
    return read(EN / f"{page}.md")


def _shot_refs(lang: str, page: str):
    text = read(page_path(lang, page))
    prose, _ = split_code(text)
    out = []
    for is_img, target in links(prose):
        if is_img:
            rel = posixpath.normpath(posixpath.join(f"docs/user/{lang}", target))
            out.append((target, rel, SHOT_IMG_RE.match(rel)))
    return out


# ----------------------------------------------------------------------------------------------
# English source pages
# ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("page", PAGES)
def test_english_page_structure(page):
    path = page_path("en", page)
    assert path.is_file(), f"missing English source page {path}"
    text = read(path)
    lines = text.split("\n")
    assert tuple(lines[:2]) == SPDX, f"{path.name}: must start with the two SPDX comment lines"
    assert not HEADER_RE.match(lines[0]), f"{path.name}: English sources carry no translation header"
    prose, _ = split_code(text)
    assert headings(prose).count(1) == 1, f"{path.name}: exactly one '# ' title"
    back = "../README.md" if page == "index" else "index.md"
    assert any(t == back for _, t in links(prose)), f"{path.name}: needs a link to {back}"
    markers = ANY_SECTION_RE.findall(prose)
    ids = SECTION_RE.findall(prose)
    assert markers, f"{path.name}: has no <!-- section: id --> markers"
    assert markers == ids, f"{path.name}: section ids must be lowercase kebab-case: {markers}"
    assert len(ids) == len(set(ids)), f"{path.name}: duplicate section ids {ids}"
    # Every section marker is directly followed by a heading.
    for i, line in enumerate(lines):
        if SECTION_RE.fullmatch(line.strip()):
            nxt = next((l for l in lines[i + 1:] if l.strip()), "")
            assert HEADING_RE.match(nxt), f"{path.name}: section {line.strip()} must be followed by a heading"


@pytest.mark.parametrize("page", PAGES)
def test_english_links_resolve(page):
    text = _en(page)
    prose, _ = split_code(text)
    pending_locales = set(RAMP["pending_locales"])
    rel_file = f"docs/user/en/{page}.md"
    for is_img, target in links(prose):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
            continue
        rel = posixpath.normpath(posixpath.join(posixpath.dirname(rel_file), target.split("#")[0]))
        if is_img:
            m = SHOT_IMG_RE.match(rel)
            assert m and m.group("lang") == "en", f"{page}.md: image {target} must be {IMG_DIR}/en/<id>.png"
            assert m.group("id") in SHOT_IDS, f"{page}.md: image id {m.group('id')} is not in docs/user/SHOTS.json"
            if m.group("id") not in RAMP["pending_shots"]:
                assert (REPO / rel).is_file(), f"{page}.md: image {rel} does not exist"
            continue
        lm = re.match(r"^docs/user/([A-Za-z-]+)/", rel)
        if lm and lm.group(1) in pending_locales:
            continue
        assert (REPO / rel).exists(), f"{page}.md: link {target} -> {rel} does not exist"


def test_index_lists_every_page():
    targets = {t for _, t in links(split_code(_en("index"))[0])}
    missing = [p for p in PAGES if p != "index" and f"{p}.md" not in targets]
    assert not missing, f"docs/user/en/index.md must link to {missing}"


def test_english_pages_have_no_personal_data_or_overclaims():
    for page in PAGES:
        text = _en(page)
        low = text.lower()
        for word in OVERCLAIMS:
            assert word not in low, f"{page}.md: overclaim {word!r} (say tamper-evident / not a certification)"
        for email in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text):
            assert email.lower().endswith("@axoltek.net"), f"{page}.md: e-mail address {email}"
        for ip in IPV4_RE.findall(text):
            if ip in NOT_ADDRESSES:
                continue
            addr = ipaddress.ip_address(ip)
            assert any(addr in n for n in DOC_NETS), \
                f"{page}.md: use documentation addresses (192.0.2.0/24 etc.), not {ip}"
        assert not re.search(r"[A-Za-z]:\\Users\\|/home/[a-z]|/Users/[A-Za-z]", text), \
            f"{page}.md: contains a personal folder path"


def test_readme_language_picker_and_notice():
    text = read(USER / "README.md")
    assert tuple(text.split("\n")[:2]) == SPDX
    targets = [t for _, t in links(split_code(text)[0])]
    for lang in ALL_LANGS:
        assert f"{lang}/index.md" in targets, f"docs/user/README.md must link to {lang}/index.md"
        if lang == "en" or lang not in RAMP["pending_locales"]:
            assert (USER / lang / "index.md").is_file(), f"README links to missing {lang}/index.md"
    for page in PAGES:
        assert f"`{page}.md`" in text, f"docs/user/README.md must describe {page}.md"
    picker = {f"{lang}/index.md" for lang in ALL_LANGS}
    for target in targets:
        if target in picker or "://" in target or target.startswith(("#", "mailto:")):
            continue
        rel = posixpath.normpath(posixpath.join("docs/user", target.split("#", 1)[0]))
        assert not rel.startswith(".."), f"docs/user/README.md: link {target} leaves the repository"
        assert (REPO / rel).exists(), f"docs/user/README.md: link {target} -> {rel} does not exist"
    flat = re.sub(r"\s+", " ", text.replace("*", "")).lower()
    assert "machine translations" in flat and "the english text is the reference" in flat, \
        "README must carry the AI / machine translation notice and say English is the reference"


# ----------------------------------------------------------------------------------------------
# Screenshots
# ----------------------------------------------------------------------------------------------

def test_shots_file_is_consistent():
    assert SHOTS.get("schema") == "axoltek.user-doc-shots/1"
    assert len(SHOT_IDS) == len(set(SHOT_IDS)), "duplicate shot ids in SHOTS.json"
    gui = GUI.read_text(encoding="utf-8")
    used = {}
    for page in PAGES:
        for target, rel, m in _shot_refs("en", page):
            assert m, f"{page}.md: image {target} is not a tutorial shot"
            used.setdefault(m.group("id"), set()).add(page)
    for shot in SHOTS["shots"]:
        sid = shot["id"]
        assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", sid), f"shot id {sid!r} must be kebab-case"
        assert set(shot["pages"]) <= set(PAGES), f"shot {sid}: unknown pages {shot['pages']}"
        assert sid in used, f"shot {sid} is listed in SHOTS.json but no English page uses it"
        assert set(shot["pages"]) == used[sid], \
            f"shot {sid}: SHOTS.json pages {sorted(shot['pages'])} != pages using it {sorted(used[sid])}"
        assert shot.get("source") in ("gui", "report"), f"shot {sid}: source must be gui or report"
        assert shot.get("what"), f"shot {sid}: describe what the shot shows"
        if shot["source"] == "gui":
            anchor = shot.get("anchor_id")
            assert anchor and f'id="{anchor}"' in gui, \
                f"shot {sid}: anchor_id {anchor!r} is not an element id in tools/gui_server.py"
    assert set(used) <= set(SHOT_IDS)


def test_shot_ratchet():
    pending = RAMP["pending_shots"]
    assert len(pending) == len(set(pending)) and set(pending) <= set(SHOT_IDS), \
        "pending_shots must be unique ids from SHOTS.json"
    for sid in SHOT_IDS:
        have = [lang for lang in ALL_LANGS if (REPO / IMG_DIR / lang / f"{sid}.png").is_file()]
        if sid in pending:
            assert len(have) < len(ALL_LANGS), \
                f"shot {sid} now exists in every language: remove it from pending_shots in _i18n_ramp.json"
        else:
            missing = sorted(set(ALL_LANGS) - set(have))
            assert not missing, f"shot {sid} is missing for {missing} ({IMG_DIR}/<lang>/{sid}.png)"


# ----------------------------------------------------------------------------------------------
# Translations (ramp mode)
# ----------------------------------------------------------------------------------------------

def test_ramp_file_is_well_formed():
    pending = RAMP["pending_locales"]
    assert len(pending) == len(set(pending)) and set(pending) <= set(LANGS), \
        f"pending_locales must be distinct entries of {LANGS}"
    assert set((RAMP.get("english_ok") or {})) <= set(LANGS)
    for lang in LANGS:
        assert (REVIEW.get(lang) or {}).get("status") in STATUSES, \
            f"REVIEW-STATUS.json needs a valid status for {lang}"


@pytest.mark.parametrize("lang", LANGS)
def test_locale_page_set(lang):
    expected = PAGES + list(ROOT_PAGES)
    present = [p for p in expected if page_path(lang, p).is_file()]
    extra = sorted(p.stem for p in (USER / lang).glob("*.md") if p.stem not in expected) \
        if (USER / lang).is_dir() else []
    assert not extra, f"docs/user/{lang}/ has pages the English guide does not have: {extra}"
    if lang in RAMP["pending_locales"]:
        assert len(present) < len(expected), \
            f"{lang} now has every page: remove it from pending_locales in docs/user/_i18n_ramp.json"
    else:
        missing = sorted(set(expected) - set(present))
        assert not missing, f"docs/user/{lang}/ is missing {missing}"


@pytest.mark.parametrize("lang", LANGS)
def test_translated_pages_match_source(lang):
    problems = []
    for page in PAGES + list(ROOT_PAGES):
        path = page_path(lang, page)
        if not path.is_file():
            continue                                    # completeness: test_locale_page_set
        en_text = read(REPO / source_rel(page))
        problems += compare_page(lang, page, en_text, read(path), REVIEW, RAMP)
    assert not problems, "\n".join(problems)


# ----------------------------------------------------------------------------------------------
# Synthetic self-tests of the checker (deterministic; no translation needs to exist yet)
# ----------------------------------------------------------------------------------------------

# The synthetic pages below carry SPDX comment lines as test data, not as this file's licence.
# REUSE-IgnoreStart
_SYN_EN = norm("""<!-- SPDX-License-Identifier: Apache-2.0 -->

# Title

<!-- section: one -->
## One

Press **Save** and open `report/auditor-evidence-pack.zip`. See [the guide](index.md) and
![Shot](../../../tools/axoltek/tutorial/img/en/scope-card.png) and https://axoltek.net/docs.

```powershell
tools\\Update-Utilities.ps1 -UpdateVulnContent
```

<!-- section: two -->
## Two

The address 192.0.2.10 is an example. Windows uses WinRM.
""")

_SYN_FR_BODY = """<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Titre

<!-- section: one -->
## Un

Appuyez sur **Enregistrer** et ouvrez `report/auditor-evidence-pack.zip`. Voir [le guide](index.md) et
![Image](../../../tools/axoltek/tutorial/img/fr/scope-card.png) et https://axoltek.net/docs.

```powershell
tools\\Update-Utilities.ps1 -UpdateVulnContent
```

<!-- section: two -->
## Deux

L'adresse 192.0.2.10 est un exemple. Windows utilise WinRM.
"""
# REUSE-IgnoreEnd


def _syn_compare(fr_body: str, monkeypatch, header_status="machine", check_english=True):
    """Compare a synthetic French page against a synthetic English source (hash patched in)."""
    monkeypatch.setitem(globals(), "sha12", lambda p: "0123456789ab")
    header = f"<!-- translation: lang=fr source=docs/user/en/reports.md source-sha256=0123456789ab status={header_status} reviewed-by= -->"
    ramp = {"pending_shots": ["scope-card"], "english_ok": {}}
    review = {"fr": {"status": "machine"}}
    return compare_page("fr", "reports", _SYN_EN, norm(header + "\n" + fr_body), review, ramp,
                        check_english=check_english)


def test_checker_accepts_faithful_translation(monkeypatch):
    assert _syn_compare(_SYN_FR_BODY, monkeypatch) == []


@pytest.mark.parametrize("mutate,expect", [
    (lambda s: s.replace("-UpdateVulnContent", "-MettreAJour"), "fenced code blocks"),
    # REUSE-IgnoreStart
    (lambda s: s.replace("<!-- SPDX-License-Identifier: Apache-2.0 -->\n", ""), "SPDX comment"),
    # REUSE-IgnoreEnd
    (lambda s: s.replace("<!-- section: two -->", "<!-- section: deux -->"), "section markers"),
    (lambda s: s.replace("`report/auditor-evidence-pack.zip`", "`rapport.zip`"), "inline code"),
    (lambda s: s.replace("(index.md)", "(sommaire.md)"), "links or URLs"),
    (lambda s: s.replace("img/fr/", "img/en/"), "must point to"),
    (lambda s: s.replace("https://axoltek.net/docs", "le site"), "URLs differ"),
    (lambda s: s.replace("WinRM", "la gestion à distance"), "do-not-translate"),
    (lambda s: s.replace("L'adresse 192.0.2.10 est un exemple.",
                         "The address is an example that you will see when the scan is finished."),
     "untranslated English"),
])
def test_checker_rejects_broken_translation(monkeypatch, mutate, expect):
    problems = _syn_compare(mutate(_SYN_FR_BODY), monkeypatch)
    assert any(expect in p for p in problems), problems


def test_checker_rejects_bad_header(monkeypatch):
    problems = _syn_compare(_SYN_FR_BODY, monkeypatch, header_status="reviewed")
    assert any("REVIEW-STATUS.json" in p for p in problems), problems
    monkeypatch.setitem(globals(), "sha12", lambda p: "ffffffffffff")
    header = "<!-- translation: lang=fr source=docs/user/en/reports.md source-sha256=0123456789ab status=machine reviewed-by= -->"
    problems = compare_page("fr", "reports", _SYN_EN, norm(header + "\n" + _SYN_FR_BODY),
                            {"fr": {"status": "machine"}}, {"pending_shots": ["scope-card"]})
    assert any("STALE" in p and "source-sha256=ffffffffffff" in p for p in problems), problems
    problems = compare_page("fr", "reports", _SYN_EN, norm(_SYN_FR_BODY),
                            {"fr": {"status": "machine"}}, {"pending_shots": ["scope-card"]})
    assert any("first line must be the translation header" in p for p in problems), problems


def test_english_heuristic():
    assert english_runs("This is the part that you will need to read before you start the scan.")
    assert not english_runs("Ceci est la partie que vous devez lire avant de commencer la vérification du réseau.")
    assert not english_runs("Dies ist der Teil, den Sie lesen müssen, bevor Sie die Prüfung starten.")
    assert not english_runs("Axoltek Windows Linux WinRM OpenSSH")
    allow = ["This is the part that you will need to read before you start the scan."]
    assert not english_runs(allow[0], allow)


def test_canonical_targets_fold_languages():
    assert canonical_target("index.md", "docs/user/fr/reports.md") == "docs/user/en/index.md"
    assert canonical_target("../../../QUICKSTART.md", "docs/user/fr/reports.md") == "QUICKSTART.md"
    assert canonical_target("quickstart.md", "docs/user/fr/reports.md") == "QUICKSTART.md"
    assert canonical_target("docs/LEGAL.md", "QUICKSTART.md") == "docs/LEGAL.md"
    assert canonical_target("../../LEGAL.md", "docs/user/ja/quickstart.md") == "docs/LEGAL.md"
    assert canonical_target("../../../tools/axoltek/tutorial/img/ko/x.png", "docs/user/ko/a.md") == \
        "tools/axoltek/tutorial/img/en/x.png"
    assert canonical_target("https://axoltek.net/a#b", "docs/user/fr/a.md") == "https://axoltek.net/a"


def test_source_hash_ignores_line_endings(tmp_path):
    a, b = tmp_path / "a.md", tmp_path / "b.md"
    a.write_bytes(b"one\ntwo\n")
    b.write_bytes(b"one\r\ntwo\r\n")
    assert sha12(a) == sha12(b) and re.fullmatch(r"[0-9a-f]{12}", sha12(a))

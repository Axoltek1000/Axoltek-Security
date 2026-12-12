# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""No verbatim standard text (design-C section 7.3, owner decision 1).

Catalogues carry control IDs plus Axoltek's OWN short paraphrases only: no ISO, AICPA, PCI SSC or
CIS requirement text. Public heuristics, run on every control catalogue, the check-control map,
the hardening rule files (when present), the ``docs/COMPLIANCE.md`` tables and ``plugins/**``:

* titles at most 90 characters, a single clause, no trailing full stop, no quotation marks;
* none of the normative / standard-document phrases ``shall``, ``should``, ``must``,
  ``the organization`` (US spelling, as in the published standards; house style is
  "organisation"), ``the entity``, ``points of focus``, ``testing procedure``;
* no two catalogues share an identical long title;
* in docs and plugins, no control id immediately followed by a quoted or parenthesised
  Title-Case name (the typical shape of a copied official control name).

A private reference test compares titles against the maintainer's licensed list of official
titles (``AXOLTEK_PRIVATE_STD_TITLES``; never committed). It fails on a difflib ratio >= 0.75 or
a token Jaccard >= 0.6 and is skipped when the variable is unset. Nothing here contains standard
text: every example string below is invented.
"""
import difflib
import json
import os
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
CONTROLS = REPO / "data" / "controls"
CHECK_MAP = REPO / "data" / "check-control-map.json"
HARDENING = REPO / "data" / "hardening"
COMPLIANCE_MD = REPO / "docs" / "COMPLIANCE.md"
PLUGINS = REPO / "plugins"

MAX_TITLE = 90
BANNED = re.compile(r"\b(shall|should|must|the organization|the entity|points? of focus|testing procedures?)\b",
                    re.IGNORECASE)
QUOTES = re.compile(r"[\"“”‘’«»]|(^|\s)'|'(\s|$)")
MULTI_CLAUSE = re.compile(r";|\.\s+[A-Z]")
OWN_WORDS = "own-words-paraphrase"
OFFICIAL_SHORT = "official-short-name-unmodified"

# Reviewed exceptions for legacy v1 catalogues that predate the title policy (no title_policy field).
# The test fails if a NEW violation appears; entries that no longer occur are simply not needed.
# Exact (framework, id, rule) triples, each with a reason.
LEGACY_TITLE_EXCEPTIONS = {
    ("ASD-Essential-Eight", "E8-RESTRICT-ADMIN", "clause"): "semicolon inside an own-words parenthetical",
    ("NIST-AI-RMF-1.0", "GOVERN 1", "length"): "v1 own-words title (NIST AI RMF is public domain); shorten in v2",
    ("NIST-AI-RMF-1.0", "MEASURE 2", "length"): "v1 own-words title (public domain source); shorten in v2",
    ("NIST-AI-RMF-1.0", "MANAGE 2", "length"): "v1 own-words title (public domain source); shorten in v2",
    ("NIST-AI-RMF-1.0", "MANAGE 4", "length"): "v1 own-words title (public domain source); shorten in v2",
}

# Reviewed doc / plugin lines with an official-looking quoted or parenthesised control name that are
# owned by another work unit (docs/skills rewrite). (relative path, matched id) pairs.
PENDING_DOC_REWRITES = {
    ("plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md", "A.8.24"):
        "parenthesised control name; replace with an own-words description in the skills pass",
    ("plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md", "CIS 3.10"):
        "parenthesised safeguard name; CIS wording pending counsel answer B7",
}

# Control-id shapes used by the doc/plugin scans (ISO Annex A, SOC 2, PCI, CSF, CIS safeguards).
ID_TOKEN = (r"(?:A\.[5-8]\.\d{1,2}|CC\d\.\d|PI1\.\d|[ACP]\d\.\d|(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}"
            r"|(?:PCI(?: DSS)? )?(?:Req(?:uirement)?\.? ?)?\d{1,2}\.\d{1,2}\.\d{1,2}|CIS \d{1,2}(?:\.\d{1,2})?)")
ID_THEN_NAME = re.compile(r"(?<![\w.])(" + ID_TOKEN + r")\s*(?:\(|[\"“])\s*([A-Z][A-Za-z]+(?:[ -][A-Za-z&/]+){0,10})")


def title_problems(title, *, strict=True):
    """Rule names a title breaks. ``strict`` adds the length and single-clause rules."""
    t = str(title or "")
    out = []
    if not t.strip():
        return ["empty"]
    if BANNED.search(t):
        out.append("banned-phrase")
    if QUOTES.search(t):
        out.append("quote")
    if t.rstrip().endswith("."):
        out.append("full-stop")
    if strict and len(t) > MAX_TITLE:
        out.append("length")
    if strict and MULTI_CLAUSE.search(t):
        out.append("clause")
    return out


def _catalogue_docs():
    out = []
    for f in sorted(CONTROLS.glob("*.json")):
        d = json.loads(f.read_text(encoding="utf-8-sig"))
        if isinstance(d, dict) and str(d.get("schema", "")).startswith("axoltek.control-catalog/"):
            out.append((f, d))
    return out


def _entries(d):
    return list(d.get("controls") or d.get("strategies") or [])


def _norm(t):
    return " ".join(re.findall(r"[a-z0-9]+", str(t).lower()))


# ------------------------------------------------------------------ heuristics self-test (invented strings)
@pytest.mark.parametrize("title,rules", [
    ("Backups are tested and kept apart from live systems", []),
    ("The entity restricts access", ["banned-phrase"]),
    ("Logs shall be retained", ["banned-phrase"]),
    ("Policies the organization keeps", ["banned-phrase"]),
    ("Policies the organisation keeps", []),
    ("Points of focus for invented thing", ["banned-phrase"]),
    ('Invented "quoted" control', ["quote"]),
    ("Invented control.", ["full-stop"]),
    ("Invented control; second clause", ["clause"]),
    ("Invented first sentence. Second sentence", ["clause"]),
    ("x" * 91, ["length"]),
])
def test_title_heuristics_self_check(title, rules):
    assert title_problems(title) == rules


def test_id_then_name_pattern_self_check():
    assert ID_THEN_NAME.search("see A.8.99 (Invented Control Name) here")
    assert ID_THEN_NAME.search('PCI 99.9.9 "Invented Requirement Words"')
    assert not ID_THEN_NAME.search("A.8.8 (own words: patch promptly)")
    assert not ID_THEN_NAME.search("ISO A.8.8 covers patching")


# ------------------------------------------------------------------ catalogues
def test_catalogue_titles_follow_own_words_rules():
    bad = []
    for f, d in _catalogue_docs():
        policy = d.get("title_policy")
        for e in _entries(d):
            if policy == OFFICIAL_SHORT:
                probs = [p for p in title_problems(e.get("title"), strict=False) if p != "quote"]
            else:
                probs = title_problems(e.get("title"))
            for p in probs:
                if policy is None and (d.get("framework"), e.get("id"), p) in LEGACY_TITLE_EXCEPTIONS:
                    continue
                bad.append((f.name, e.get("id"), p, e.get("title")))
    assert bad == [], bad


def test_v2_catalogues_declare_own_words_policy():
    for f, d in _catalogue_docs():
        if d.get("schema") == "axoltek.control-catalog/2":
            assert d.get("title_policy") in (OWN_WORDS, OFFICIAL_SHORT), f.name
            if d.get("title_policy") == OFFICIAL_SHORT:
                assert d.get("framework") == "CIS-Controls-v8", f.name   # design-C 1.1: CIS only


def test_no_two_catalogues_share_a_long_title():
    seen = {}
    dup = []
    for f, d in _catalogue_docs():
        for e in _entries(d):
            key = _norm(e.get("title"))
            if len(key) < 30:
                continue
            fw = d.get("framework")
            other = seen.get(key)
            if other and other[0] != fw:
                dup.append((other, (fw, e.get("id")), e.get("title")))
            seen.setdefault(key, (fw, e.get("id")))
    assert dup == [], dup


def test_catalogue_free_text_fields_avoid_normative_phrasing():
    """assess_note is own-words guidance too; normative standard phrasing must not creep in."""
    bad = []
    for f, d in _catalogue_docs():
        for e in _entries(d):
            note = e.get("assess_note") or ""
            if re.search(r"\b(shall|the organization|the entity|points? of focus|testing procedures?)\b", note, re.I):
                bad.append((f.name, e.get("id"), note))
    assert bad == [], bad


# ------------------------------------------------------------------ check map and hardening rules
def test_check_map_titles_are_own_words():
    doc = json.loads(CHECK_MAP.read_text(encoding="utf-8-sig"))
    bad = [(k, p, m.get("title")) for k, m in doc["mappings"].items()
           for p in title_problems(m.get("title"), strict=False)]
    assert bad == [], bad
    assert all(len(m.get("title", "")) <= 120 for m in doc["mappings"].values())


def test_hardening_rule_titles_are_own_words():
    files = sorted(HARDENING.glob("*.json")) if HARDENING.is_dir() else []
    if not files:
        pytest.skip("no hardening rule files yet")
    bad = []
    for f in files:
        for r in json.loads(f.read_text(encoding="utf-8-sig")).get("rules") or []:
            bad += [(f.name, r.get("id"), p) for p in title_problems(r.get("title"))]
    assert bad == [], bad


# ------------------------------------------------------------------ docs/COMPLIANCE.md tables and plugins/**
_ID_CELL = re.compile(r"^\**\s*" + ID_TOKEN + r"(?:\s*/\s*" + ID_TOKEN + r")*\s*\**$")


def _table_title_cells(text):
    """(line number, title cell) for markdown table rows whose first cell is a control id."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.lstrip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2 and _ID_CELL.match(cells[0]):
            out.append((n, cells[1].strip("* ")))
    return out


def test_compliance_doc_table_titles():
    if not COMPLIANCE_MD.exists():
        pytest.skip("docs/COMPLIANCE.md not present")
    bad = [(n, cell, p) for n, cell in _table_title_cells(COMPLIANCE_MD.read_text(encoding="utf-8"))
           for p in title_problems(cell)]
    assert bad == [], bad


def _scan_files():
    files = [COMPLIANCE_MD] if COMPLIANCE_MD.exists() else []
    if PLUGINS.is_dir():
        files += sorted(p for p in PLUGINS.rglob("*") if p.suffix.lower() in (".md", ".json") and p.is_file())
    return files


def test_plugins_and_docs_do_not_quote_official_control_names():
    found = set()
    for f in _scan_files():
        rel = f.relative_to(REPO).as_posix()
        text = f.read_text(encoding="utf-8", errors="replace")
        for m in ID_THEN_NAME.finditer(text):
            words = m.group(2).split()
            caps = [w for w in words if len(w) > 3]
            if len(words) >= 2 and caps and all(w[0].isupper() for w in caps):
                found.add((rel, m.group(1)))
        if f.suffix.lower() == ".md" and f != COMPLIANCE_MD:
            for n, cell in _table_title_cells(text):
                for p in title_problems(cell):
                    found.add((rel, f"table line {n}: {p}"))
    unexpected = sorted(found - set(PENDING_DOC_REWRITES))
    assert unexpected == [], unexpected


# ------------------------------------------------------------------ private reference comparison
def _tokens(t):
    return set(re.findall(r"[a-z0-9]+", str(t).lower())) - {"a", "an", "and", "the", "of", "to", "for", "in", "or"}


def similarity(a, b):
    """(difflib ratio, token Jaccard) between two titles, case- and punctuation-insensitive."""
    na, nb = _norm(a), _norm(b)
    ratio = difflib.SequenceMatcher(None, na, nb).ratio()
    ta, tb = _tokens(a), _tokens(b)
    jac = len(ta & tb) / len(ta | tb) if (ta | tb) else 0.0
    return ratio, jac


def too_close(ours, official):
    ratio, jac = similarity(ours, official)
    return ratio >= 0.75 or jac >= 0.6


def load_private_titles(path):
    """{(framework, id): title} from JSON ``{framework: {id: title}}`` or TSV ``framework<TAB>id<TAB>title``."""
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig")
    out = {}
    if p.suffix.lower() == ".json":
        for fw, rows in json.loads(text).items():
            for cid, title in (rows or {}).items():
                out[(fw, str(cid))] = str(title)
        return out
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 3:
            out[(parts[0].strip(), parts[1].strip())] = parts[2].strip()
    return out


def test_similarity_thresholds_on_invented_titles(tmp_path):
    assert too_close("Invented widget calibration log", "Invented widget calibration logs")
    assert not too_close("Gadgets kept apart from live systems", "Widget calibration register")
    f = tmp_path / "ref.tsv"
    f.write_text("# invented\nFW-X\tX.1\tInvented Widget Title\n", encoding="utf-8")
    assert load_private_titles(f) == {("FW-X", "X.1"): "Invented Widget Title"}
    j = tmp_path / "ref.json"
    j.write_text(json.dumps({"FW-X": {"X.1": "Invented Widget Title"}}), encoding="utf-8")
    assert load_private_titles(j) == {("FW-X", "X.1"): "Invented Widget Title"}


def test_private_reference_titles_not_too_similar():
    ref = os.environ.get("AXOLTEK_PRIVATE_STD_TITLES")
    if not ref:
        pytest.skip("AXOLTEK_PRIVATE_STD_TITLES not set (maintainer-only licensed reference list)")
    official = load_private_titles(ref)
    assert official, "private reference list is empty or unreadable"
    close = []
    for f, d in _catalogue_docs():
        if d.get("title_policy") == OFFICIAL_SHORT:
            continue
        fw = d.get("framework")
        for e in _entries(d):
            ref_title = official.get((fw, str(e.get("id"))))
            if ref_title and too_close(e.get("title"), ref_title):
                r, j = similarity(e.get("title"), ref_title)
                # Report scores and our own title only; the licensed title is never echoed.
                close.append((fw, e.get("id"), e.get("title"), round(r, 2), round(j, 2)))
    # docs/COMPLIANCE.md table rows: the framework is implicit, so compare with every official
    # title that has the same id.
    by_id = {}
    for (_fw, cid), title in official.items():
        by_id.setdefault(cid, []).append(title)
    if COMPLIANCE_MD.exists():
        for n, cell in _table_title_cells(COMPLIANCE_MD.read_text(encoding="utf-8")):
            line = COMPLIANCE_MD.read_text(encoding="utf-8").splitlines()[n - 1]
            ids = re.findall(ID_TOKEN, line.split("|")[1])
            for cid in ids:
                if any(too_close(cell, t) for t in by_id.get(cid, [])):
                    close.append(("docs/COMPLIANCE.md", cid, cell, f"line {n}"))
    # Titles with no framework id (check map, hardening rules, plugins/** table cells): compare
    # with every official title (by-title scan).
    close += [row for row in _by_title_scan(_free_titles(), list(official.values()))]
    assert close == [], close


def _free_titles():
    """(source, key, our title) for titles that carry no framework id of their own."""
    out = []
    if CHECK_MAP.exists():
        for k, m in (json.loads(CHECK_MAP.read_text(encoding="utf-8-sig")).get("mappings") or {}).items():
            if isinstance(m, dict) and m.get("title"):
                out.append(("data/check-control-map.json", k, str(m["title"])))
    for f in sorted(HARDENING.glob("*.json")) if HARDENING.is_dir() else []:
        for r in json.loads(f.read_text(encoding="utf-8-sig")).get("rules") or []:
            if isinstance(r, dict) and r.get("title"):
                out.append((f"data/hardening/{f.name}", r.get("id"), str(r["title"])))
    for f in _scan_files():
        if f.suffix.lower() == ".md" and f != COMPLIANCE_MD:
            rel = f.relative_to(REPO).as_posix()
            for n, cell in _table_title_cells(f.read_text(encoding="utf-8", errors="replace")):
                out.append((rel, f"line {n}", cell))
    return out


def _by_title_scan(ours, official_titles):
    """Rows (source, key, our title, ratio, jaccard) whose title is too close to any official title.

    Only our own title and the scores are reported; the licensed title is never echoed.
    """
    rows = []
    for src, key, title in ours:
        best = None
        for t in official_titles:
            if too_close(title, t):
                r, j = similarity(title, t)
                if best is None or (r, j) > best:
                    best = (r, j)
        if best is not None:
            rows.append((src, key, title, round(best[0], 2), round(best[1], 2)))
    return rows


def test_by_title_scan_on_invented_titles():
    ours = [("x.json", "k1", "Invented widget calibration log"), ("x.json", "k2", "Gadgets kept apart")]
    rows = _by_title_scan(ours, ["Invented Widget Calibration Logs", "Unrelated register"])
    assert [r[:3] for r in rows] == [("x.json", "k1", "Invented widget calibration log")]
    assert all("Logs" not in str(r) for r in rows)              # official text never echoed
    assert all(len(row) == 3 and row[2] for row in _free_titles())

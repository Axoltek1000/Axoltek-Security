# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Guard lint: normal use of Axoltek never tells a person to edit a file, run a script or set an environment
variable. Everything a user has to enter, approve or confirm lives in the GUI.

Scanned (plain English sources; translations follow the English):
  1. every English value in CATALOG (tools/axoltek/i18n.py, which also merges tools/axoltek/locales/en.json);
  2. English fallbacks and literals in the GUI page script that reach alert(), confirm(), textContent, t() / tf();
  3. runner text the GUI shows: `throw "..."` and red / yellow `Write-Host` lines of the runner scripts;
  4. docs/user/en/*.md, README.md, QUICKSTART.md, INSTALL.md and the quick-start section of docs/GUIDE.md.

Allowed:
  * docs: anything under a heading that carries the language-neutral marker `<!-- advanced -->` (until the next
    heading of the same or a higher level), and fenced code blocks under a `<!-- gui-generated -->` heading (the
    same commands the GUI fills in and shows with a Copy button);
  * any text after a literal "(Advanced:" in the same string or line;
  * ADVANCED_ALLOW: named exceptions, each with a reason;
  * PENDING_P2: strings whose GUI control has not landed yet. This is a ratchet, not an allowlist: the count
    may only go down, and every entry is listed as a known gap in docs/CHANGELOG.md.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek import i18n

TOOLS = Path(__file__).resolve().parents[2]
REPO = TOOLS.parent

VERBS = r"(?:edit|open|set|fix|add|change|configure|sign|type|fill|switch)"
PATTERNS = [
    ("file+verb", re.compile(r"\b%s\b[^.!?\n]{0,80}?\b[\w.-]+\.json\b|\b[\w.-]+\.json\b[^.!?\n]{0,80}?\b%s\b" % (VERBS, VERBS), re.I)),
    ("set-env", re.compile(r"\b(?:set|export)\s+[A-Z][A-Z0-9_]{3,}\b")),
    ("ps-env", re.compile(r"\$env:[A-Z_]+\s*=", re.I)),
    ("script", re.compile(r"Remove-Item|python -m|\.ps1\b|\.sh\b", re.I)),
    ("terminal", re.compile(r"\b(?:run|type)\s+(?:this|it|these|the following)\b[^.!?\n]{0,20}\bin an? terminal\b", re.I)),
]

# Named exceptions (key, "gui:<snippet>", "ps:<file>:<snippet>" or "doc:<file>:<snippet>") -> reason.
ADVANCED_ALLOW = {
    "ps:easy-run.ps1:": "console runner (easy-run --console): its own messages are shown only in that console, "
                        "which is Advanced use; the app checks the same gates through the Ready-to-run list",
}

# Strings whose GUI control is still to come (FIX-NOW P2). Ratchet: lower MAX_PENDING_P2 as panels land.
PENDING_P2 = {
    "dev28.alert_decoy_readonly": "W: alert-service settings panel (decoy auto-response opt-in with name and date)",
}
# Wave 4 landed the alert service start / stop panel (Defence tab, Alerts and second person), so
# dev28.alert_not_auto left the list and the ratchet went from 2 to 1.
MAX_PENDING_P2 = 1


# Names that look like scripts but are not instructions to run one: the double-click launchers (they open the
# app) and third-party tool or website names.
_NOT_SCRIPTS = re.compile(r"easy-(?:gui|run)\.(?:bat|sh|ps1)\b|\b(?:testssl|scoop|brew)\.sh\b", re.I)


def _allowed(text: str) -> str:
    """The part of `text` that counts: anything after "(Advanced:" is advanced help."""
    i = text.find("(Advanced:")
    return _NOT_SCRIPTS.sub("", text if i < 0 else text[:i])


def _hits(text: str) -> list[str]:
    body = _allowed(text)
    return [name for name, rx in PATTERNS if rx.search(body)]


def _allow(ref: str) -> bool:
    return ref in ADVANCED_ALLOW or ref in PENDING_P2 or any(
        k.endswith(":") and ref.startswith(k) for k in ADVANCED_ALLOW)


# ---------------------------------------------------------------------------------------------- 1. CATALOG
def catalog_violations() -> dict:
    out = {}
    for key, text in i18n.CATALOG.items():
        if isinstance(text, str) and _hits(text) and not _allow(key):
            out[key] = (_hits(text), text[:160])
    return out


def test_catalog_english_has_no_file_or_script_instructions():
    bad = catalog_violations()
    assert not bad, "User text sends people to a file, script or variable (move it into the GUI, or mark " \
                    "it '(Advanced: ...)'): %s" % json.dumps(bad, indent=1, ensure_ascii=False)


# ---------------------------------------------------------------------------------------------- 2. GUI page
def _page_script() -> str:
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    start = src.index('html = """<!DOCTYPE html>')
    end = src.index('"""', start + 12)
    page = src[start:end]
    return "\n".join(re.findall(r"<script\b[^>]*>(.*?)</script>", page, re.S))


_LIT = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'')
_SINK = re.compile(r"\b(?:alert|confirm|tf?)\(|textContent\s*\+?=|cwSet\(|scopeMsg\(")


def gui_violations() -> dict:
    out = {}
    for n, line in enumerate(_page_script().split("\n"), 1):
        if not _SINK.search(line):
            continue
        for m in _LIT.finditer(line):
            lit = m.group(1) if m.group(1) is not None else m.group(2)
            if len(lit) < 12 or " " not in lit:
                continue                      # keys, ids and selectors, not sentences
            h = _hits(lit)
            ref = "gui:" + lit[:60]
            if h and not _allow(ref):
                out[ref] = (h, n)
    return out


def test_gui_page_text_has_no_file_or_script_instructions():
    bad = gui_violations()
    assert not bad, json.dumps(bad, indent=1, ensure_ascii=False)


# ---------------------------------------------------------------------------------------------- 3. runner text
RUNNER_SCRIPTS = ["tools/runner/run-engagement.ps1", "tools/runner/Invoke-SafeScan.ps1", "tools/Test-Scope.ps1",
                  "tools/Test-Ownership.ps1", "tools/easy-run.ps1"]
_PS_TEXT = re.compile(r'^\s*(?:throw\s+(["\'])(.*)\1|Write-Host\s+(["\'])(.*?)\3.*-ForegroundColor\s+(?:Red|Yellow))', re.I)


def runner_violations() -> dict:
    out = {}
    for rel in RUNNER_SCRIPTS:
        name = Path(rel).name
        for n, line in enumerate((REPO / rel).read_text(encoding="utf-8-sig").splitlines(), 1):
            m = _PS_TEXT.match(line)
            if not m:
                continue
            text = m.group(2) or m.group(4) or ""
            h = _hits(text)
            ref = "ps:%s:%s" % (name, text[:60])
            if h and not _allow(ref):
                out["%s:%d" % (name, n)] = (h, text[:160])
    return out


def test_runner_messages_shown_in_the_gui_have_no_file_or_script_instructions():
    bad = runner_violations()
    assert not bad, json.dumps(bad, indent=1, ensure_ascii=False)


# ---------------------------------------------------------------------------------------------- 4. docs
GUIDE = REPO / "docs" / "GUIDE.md"
USER_DOCS = sorted((REPO / "docs" / "user" / "en").glob("*.md")) + [REPO / "README.md", REPO / "QUICKSTART.md",
                                                                    REPO / "INSTALL.md", GUIDE]
# README.md is the short front page and is linted in full. docs/GUIDE.md is the full reference (architecture,
# repository tree, console options); only its quick-start section is user instructions and is linted.
GUIDE_SECTION = "## 🚀 Quickstart: Running an Assessment"
_HEAD = re.compile(r"^(#{1,6})\s")


def normal_use_lines(text: str):
    """Yield (line_no, line) for lines that are normal-use text (outside Advanced / GUI-generated sections)."""
    skip_level = None          # heading level of the current advanced section
    gen_level = None           # heading level of the current GUI-generated section
    fence = False
    for n, line in enumerate(text.splitlines(), 1):
        m = _HEAD.match(line)
        if m and not fence:
            lvl = len(m.group(1))
            if skip_level is not None and lvl <= skip_level:
                skip_level = None
            if gen_level is not None and lvl <= gen_level:
                gen_level = None
            if "<!-- advanced -->" in line:
                skip_level = lvl
            if "<!-- gui-generated -->" in line:
                gen_level = lvl
            continue
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        if skip_level is not None or (fence and gen_level is not None):
            continue
        yield n, line


def doc_violations() -> dict:
    out = {}
    for p in USER_DOCS:
        text = p.read_text(encoding="utf-8")
        offset = 0
        if p == GUIDE:
            head, sep, rest = text.partition(GUIDE_SECTION)
            assert sep, "docs/GUIDE.md quick-start heading not found"
            offset = head.count("\n")
            text = sep + rest.split("\n## ", 1)[0]
        for n, line in normal_use_lines(text):
            n += offset
            h = _hits(line)
            ref = "doc:%s:%s" % (p.name, line.strip()[:60])
            if h and not _allow(ref):
                out["%s:%d" % (p.relative_to(REPO).as_posix(), n)] = (h, line.strip()[:160])
    return out


def test_user_docs_keep_files_scripts_and_variables_under_advanced():
    bad = doc_violations()
    assert not bad, "Move these lines under a heading marked <!-- advanced -->: " + json.dumps(bad, indent=1, ensure_ascii=False)


# ---------------------------------------------------------------------------------------------- ratchet etc.
def test_pending_p2_ratchet_and_changelog():
    assert len(PENDING_P2) <= MAX_PENDING_P2, "PENDING_P2 may only shrink"
    for key in PENDING_P2:
        assert key in i18n.CATALOG, key
        assert _hits(i18n.CATALOG[key]) or "json" in i18n.CATALOG[key], "%s no longer needs to be pending" % key
    changelog = (REPO / "docs" / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased = changelog.replace("\r\n", "\n").split("\n## Unreleased", 1)[1].split("\n## ", 1)[0]
    assert "Known gaps" in unreleased, "list the PENDING_P2 gaps under Unreleased > Known gaps in docs/CHANGELOG.md"


def test_allow_entries_have_reasons_and_are_still_needed():
    for k, why in {**ADVANCED_ALLOW, **PENDING_P2}.items():
        assert isinstance(why, str) and len(why) > 10, k
    for k in ADVANCED_ALLOW:
        if k in i18n.CATALOG:
            assert _hits(i18n.CATALOG[k]), "%s no longer needs an allow entry" % k


@pytest.mark.parametrize("lang", [code for code in i18n.LANGUAGES if code != "en"])
def test_ready_keys_are_translated_everywhere(lang):
    loc = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8-sig"))
    ready = [k for k in i18n.CATALOG if k.startswith("ready.")]
    assert len(ready) >= 20
    missing = [k for k in ready if not str(loc.get(k) or "").strip()]
    assert not missing, (lang, missing)
    same = [k for k in ready if loc[k] == i18n.CATALOG[k] and re.search(r"[A-Za-z]{4}", i18n.CATALOG[k])]
    assert not same, (lang, same)


def test_s12_scenario_writes_no_files():
    src = (TOOLS / "tests" / "test-gui-e2e.mjs").read_text(encoding="utf-8")
    start = src.index("// ---", src.index("const S12_ENG") - 200)       # the S12 section header line
    end = src.index("\n}\n", src.index("async function s12GuiOnly")) # end of the S12 scenario function
    body = src[start:end]
    assert "S12P" in body and "s12GuiOnly" in body
    for call in ("writeFileSync", "appendFileSync", "rmSync", "unlinkSync", "mkdirSync", "writeFile(", "copyFileSync"):
        assert call not in body, call
    assert '"S12"' in src.split("ALL_SCENARIOS", 1)[1].split("]", 1)[0]

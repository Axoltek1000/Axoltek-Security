# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Front-page guard: the short README.md, its nine translations and the full guide (docs/GUIDE.md).

  - README.md links the legal and community files, the full guide and the website;
  - every front page (README.md and docs/i18n/<lang>/README.md) has the language switcher, the
    project-status alert box pointing to DISCLAIMER.md and the website link;
  - every relative link (and #anchor into a Markdown file) in README.md, docs/GUIDE.md and docs/i18n/**
    resolves to a file in the repository;
  - none of these pages names the retired licence model.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

import pytest

REPO = Path(__file__).resolve().parents[3]
README = REPO / "README.md"
GUIDE = REPO / "docs" / "GUIDE.md"
I18N = REPO / "docs" / "i18n"
LANGS = ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
FRONT_PAGES = [README] + [I18N / lang / "README.md" for lang in LANGS]
WEBSITE = "https://www.axoltek.net"

_MD_LINK = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_HTML_LINK = re.compile(r"""\b(?:href|src)\s*=\s*["']([^"']+)["']""")
_HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")
_EXPLICIT_ID = re.compile(r"""<a\s+(?:name|id)\s*=\s*["']([^"']+)["']""")


def _text(p: Path) -> str:
    return p.read_text(encoding="utf-8-sig")


def _outside_fences(text: str):
    fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        if not fence:
            yield line


def _targets(p: Path) -> list[str]:
    out = []
    for line in _outside_fences(_text(p)):
        out +=_MD_LINK.findall(line) + _HTML_LINK.findall(line)
    return out


def _is_external(t: str) -> bool:
    return bool(re.match(r"^[a-z][a-z0-9+.-]*:", t, re.I)) or t.startswith("//")


def _slug(heading: str) -> str:
    h = re.sub(r"<!--.*?-->", "", heading)
    h = re.sub(r"<[^>]+>", "", h)
    h = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", h)
    h = h.replace("`", "").strip().lower()
    h = re.sub(r"[^\w\- ]", "", h)
    return h.replace(" ", "-")


def _anchors(p: Path) -> set[str]:
    seen: dict[str, int] = {}
    out = set()
    text = _text(p)
    for line in _outside_fences(text):
        m = _HEADING.match(line)
        if m:
            s = _slug(m.group(1))
            n = seen.get(s, 0)
            seen[s] = n + 1
            out.add(s if n == 0 else "%s-%d" % (s, n))
    out.update(_EXPLICIT_ID.findall(text))
    return out


def _resolve(page: Path, target: str):
    path, _, frag = target.partition("#")
    dest = (page.parent / unquote(path)).resolve() if path else page
    return dest, unquote(frag)


def _pages_to_check() -> list[Path]:
    return [README, GUIDE] + sorted(I18N.rglob("*.md"))


def test_readme_links_legal_files_guide_and_website():
    text = _text(README)
    targets = {t.split("#", 1)[0] for t in _targets(README)}
    for need in ("DISCLAIMER.md", "LICENSE", "NOTICE", "TRADEMARKS.md", "CONTRIBUTING.md", "SECURITY.md",
                 "docs/GUIDE.md"):
        assert need in targets, "README.md must link %s" % need
    assert WEBSITE in text


@pytest.mark.parametrize("page", FRONT_PAGES, ids=lambda p: p.relative_to(REPO).as_posix())
def test_front_page_has_switcher_status_box_and_website(page: Path):
    text = _text(page)
    linked = {_resolve(page, t)[0] for t in _targets(page) if not _is_external(t)}
    for other in FRONT_PAGES:
        if other != page:
            assert other.resolve() in linked, "%s: language switcher misses %s" % (
                page.relative_to(REPO).as_posix(), other.relative_to(REPO).as_posix())
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if l.strip() == "> [!IMPORTANT]"), None)
    assert start is not None, "%s: project-status alert box missing" % page.name
    box = []
    for l in lines[start:]:
        if not l.startswith(">"):
            break
        box.append(l)
    assert any("DISCLAIMER.md" in l for l in box), "%s: status box must link DISCLAIMER.md" % page.name
    assert text.count(WEBSITE) >= 2, "%s: website link under the tagline and in the footer" % page.name


@pytest.mark.parametrize("page", _pages_to_check(), ids=lambda p: p.relative_to(REPO).as_posix())
def test_relative_links_resolve(page: Path):
    bad = []
    for t in _targets(page):
        if _is_external(t):
            continue
        dest, frag = _resolve(page, t)
        if not dest.exists():
            bad.append(t)
        elif frag and dest.is_file() and dest.suffix.lower() == ".md" and frag not in _anchors(dest):
            bad.append(t)
    assert not bad, "%s: broken links %s" % (page.relative_to(REPO).as_posix(), bad)


@pytest.mark.parametrize("page", _pages_to_check(), ids=lambda p: p.relative_to(REPO).as_posix())
def test_front_pages_do_not_name_the_retired_licence(page: Path):
    text = _text(page).lower()
    assert "polyform" not in text and "commercial-license" not in text, page.relative_to(REPO).as_posix()

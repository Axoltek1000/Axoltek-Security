# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Table of contents and "back to top" links for the rendered posture report.

The template marks where the contents list goes with :data:`TOC_PLACEHOLDER` (the sticky sidebar, the collapsible
list for narrow screens and the printed list all use the same list). After rendering, :func:`inject_navigation`
collects every ``<div class="section-card ..." id="...">`` that really rendered, in page order, labels it with the
text of its first ``<h2>`` (already HTML-escaped by the template) and groups the entries under the executive and
technical views. So the contents only ever list sections that are on the page, whatever the conditional template
logic decided. A "back to top" link is added after each section.

Pure string work on the rendered page: it never adds a ``<script>``, so the CSP script hash (pinned afterwards
over the final bytes) is unaffected, and it runs before identity masking, so masked names are masked here too.
"""
from __future__ import annotations

import html as _html
import re
from typing import Callable, List, Optional, Tuple

TOC_PLACEHOLDER = "<!--AXOLTEK:TOC-->"
BACK_TOP_ANCHOR = "top"

_CARD_RE = re.compile(r'<div class="section-card\b[^"]*"\s+id="([A-Za-z][A-Za-z0-9_.:-]{0,120})"[^>]*>')
_H2_RE = re.compile(r"<h2\b[^>]*>(.*?)</h2>", re.S)
_TAG_RE = re.compile(r"<[^>]*>")
_WS_RE = re.compile(r"\s+")


def _label(fragment: str) -> str:
    """Plain text of an already-escaped heading fragment (tags dropped, whitespace collapsed, entities kept)."""
    text = _WS_RE.sub(" ", _TAG_RE.sub("", fragment)).strip()
    # Any stray '<' or '>' can only come from entities decoding elsewhere; re-escape defensively.
    return _html.escape(_html.unescape(text), quote=True)


def collect_sections(page: str) -> List[Tuple[str, str, str]]:
    """``[(group, id, label_html)]`` for every rendered section card, in page order.
    ``group`` is ``"exec"`` or ``"tech"`` (by which tab view contains it); cards outside both are skipped."""
    exec_at = page.find('id="executive-view"')
    tech_at = page.find('id="technical-view"')
    cards = list(_CARD_RE.finditer(page))
    out: List[Tuple[str, str, str]] = []
    seen = set()
    for i, m in enumerate(cards):
        pos = m.start()
        if tech_at != -1 and pos > tech_at:
            group = "tech"
        elif exec_at != -1 and pos > exec_at:
            group = "exec"
        else:
            continue
        sid = m.group(1)
        if sid in seen:
            continue
        end = cards[i + 1].start() if i + 1 < len(cards) else len(page)
        h2 = _H2_RE.search(page, m.end(), end)
        label = _label(h2.group(1)) if h2 else ""
        if not label:
            continue
        seen.add(sid)
        out.append((group, sid, label))
    return out


def toc_html(sections: List[Tuple[str, str, str]], t: Optional[Callable[[str, str], str]] = None) -> str:
    """The grouped contents list (``<div class="toc-group">`` heading + ``<ol>`` per view)."""
    def tr(key: str, default: str) -> str:
        try:
            v = t(key, default) if callable(t) else default
        except Exception:
            v = default
        return v or default

    names = {"exec": tr("nav.executive", "Executive"), "tech": tr("nav.technical", "Technical")}
    parts: List[str] = []
    for group in ("exec", "tech"):
        items = [(sid, lab) for g, sid, lab in sections if g == group]
        if not items:
            continue
        parts.append('<div class="toc-group">{}</div><ol>'.format(_html.escape(names[group], quote=True)))
        for sid, lab in items:
            parts.append('<li><a href="#{0}">{1}</a></li>'.format(_html.escape(sid, quote=True), lab))
        parts.append("</ol>")
    return "".join(parts)


def _back_top(t: Optional[Callable[[str, str], str]]) -> str:
    try:
        label = t("toc.back_top", "Back to top") if callable(t) else "Back to top"
    except Exception:
        label = "Back to top"
    return '<p class="back-top no-print"><a href="#{0}">&uarr; {1}</a></p>'.format(
        BACK_TOP_ANCHOR, _html.escape(label or "Back to top", quote=True))


def inject_navigation(page: str, t: Optional[Callable[[str, str], str]] = None) -> str:
    """Fill every :data:`TOC_PLACEHOLDER` with the contents list and add "back to top" links after each listed
    section (inserted just before the next section card and at the end of each tab view). Never raises: on any
    problem the page is returned with the placeholders removed."""
    try:
        sections = collect_sections(page)
        toc = toc_html(sections, t)
        listed = {sid for _g, sid, _l in sections}
        back = _back_top(t)
        if listed:
            # Insert a back-to-top link before every listed card except the first card of each view, and before
            # the closing tag of each view, so each section ends with one.
            cards = list(_CARD_RE.finditer(page))
            exec_at = page.find('id="executive-view"')
            tech_at = page.find('id="technical-view"')
            inserts = []
            prev_listed_in = None
            for m in cards:
                view = "tech" if (tech_at != -1 and m.start() > tech_at) else (
                    "exec" if (exec_at != -1 and m.start() > exec_at) else None)
                if view and prev_listed_in == view:
                    inserts.append(m.start())
                if m.group(1) in listed and view:
                    prev_listed_in = view
            for view_id in ("executive-view", "technical-view"):
                at = page.find('id="{}"'.format(view_id))
                if at == -1:
                    continue
                close = page.find("</section>", at)
                if close != -1:
                    inserts.append(close)
            for pos in sorted(set(inserts), reverse=True):
                page = page[:pos] + back + "\n" + page[pos:]
        return page.replace(TOC_PLACEHOLDER, toc)
    except Exception:
        return page.replace(TOC_PLACEHOLDER, "")

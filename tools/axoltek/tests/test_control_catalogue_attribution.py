# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Legal/compliance guard tests for the public release.

- Every control catalogue carries ``source`` (or an attribution naming the source),
  ``attribution`` and an ``alignment_note`` that says "not certification".
- CIS titles hold only short names; Axoltek scope notes live in ``axoltek_scope``.
- LICENSE is the unmodified canonical Apache License 2.0 text (pinned SHA-256, line endings normalised).
- NOTICE names the Apache License 2.0, carries the attribution line, the trademark and firmware notes and
  points to DISCLAIMER.md; it no longer points to a separate commercial licence.
- Nothing under ``examples/`` loads web fonts from Google (privacy / zero-CDN invariant).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
CONTROLS = ROOT / "data" / "controls"
CATALOGUES = sorted(
    p for p in CONTROLS.glob("*.json")
    if str(json.loads(p.read_text(encoding="utf-8-sig")).get("schema", "")).startswith(
        "axoltek.control-catalog/")
)

# sha256 of the canonical Apache License 2.0 text, https://www.apache.org/licenses/LICENSE-2.0.txt (LF line endings)
APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"


def test_catalogues_found():
    assert len(CATALOGUES) >= 15


@pytest.mark.parametrize("path", CATALOGUES, ids=lambda p: p.name)
def test_catalogue_has_source_attribution_and_alignment_note(path):
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    assert doc.get("source"), f"{path.name}: missing 'source'"
    assert doc.get("attribution"), f"{path.name}: missing 'attribution'"
    note = doc.get("alignment_note") or ""
    assert "not certification" in note, f"{path.name}: alignment_note must say 'not certification'"


@pytest.mark.parametrize("path", CATALOGUES, ids=lambda p: p.name)
def test_catalogue_titles_are_short(path):
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    entries = doc.get("controls") or doc.get("strategies") or []
    for e in entries:
        assert e.get("id")
        # Own-words titles only: long passages would suggest copied standard text.
        assert len(e.get("title", "")) < 140, (path.name, e.get("id"))


def test_cis_titles_have_no_axoltek_parentheticals():
    doc = json.loads((CONTROLS / "cis-v8.json").read_text(encoding="utf-8-sig"))
    for e in doc["controls"]:
        assert "(" not in e["title"], e
    assert any("axoltek_scope" in e for e in doc["controls"])
    assert doc.get("title_policy") == "own-words-paraphrase"
    assert "CC BY-NC-ND" not in doc["attribution"]
    assert "paraphrases" in doc["attribution"]


def test_license_is_canonical_apache_2_0_text():
    raw = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw).hexdigest() == APACHE_2_0_SHA256


def test_notice_declares_apache_notices():
    text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    # REUSE-IgnoreStart
    assert "SPDX-License-Identifier: Apache-2.0" in text
    # REUSE-IgnoreEnd
    assert "Copyright (C) 2026 Axoltek (axoltek.net) and contributors" in text
    assert "Apache License, Version 2.0" in text
    assert "Based on Axoltek (axoltek.net) - Apache-2.0 - https://github.com/axoltek/axoltek" in text
    assert "TRADEMARKS.md" in text and "DISCLAIMER.md" in text and "THIRD-PARTY-NOTICES.md" in text
    assert "firmware" in text.lower() and "https://www.axoltek.net" in text
    assert "COMMERCIAL-LICENSE" not in text and "PolyForm" not in text and "Required Notice" not in text


def test_examples_do_not_load_google_fonts():
    bad = []
    for p in (ROOT / "examples").rglob("*"):
        if p.is_file() and p.suffix.lower() in {".html", ".htm", ".css", ".md", ".j2", ".svg"}:
            t = p.read_text(encoding="utf-8", errors="replace")
            if "fonts.googleapis.com" in t or "fonts.gstatic.com" in t:
                bad.append(str(p.relative_to(ROOT)))
    assert bad == []


def test_plugin_manifests_declare_license():
    files = list((ROOT / "plugins").glob("*/.claude-plugin/plugin.json"))
    files.append(ROOT / ".claude-plugin" / "marketplace.json")
    for f in files:
        assert json.loads(f.read_text(encoding="utf-8")).get("license") == "Apache-2.0", f

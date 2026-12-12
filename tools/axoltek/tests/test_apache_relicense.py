# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Relicensing guard (owner decision 2026-12-11): Axoltek's own code, docs and data are Apache-2.0.

  - LICENSE is the canonical Apache License 2.0 text and LICENSES/Apache-2.0.txt is the same text;
  - NOTICE names Apache-2.0, carries the attribution line, the trademark and firmware notes and points
    to DISCLAIMER.md;
  - DISCLAIMER.md exists, carries an Apache-2.0 SPDX header and the "Known limitations" section, and is
    published by the release exporter and staged by the installers;
  - no file outside the history records still says PolyForm or points to COMMERCIAL-LICENSE.md;
  - the GUI catalogue and every locale carry the new legal strings (no commercial-licence link);
  - the AI MODEL licence gate (third-party model weights) is kept.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

from axoltek import i18n

REPO = Path(__file__).resolve().parents[3]
TOOLS = REPO / "tools"
LANGS = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
ATTRIBUTION = "Based on Axoltek (axoltek.net) - Apache-2.0 - https://github.com/axoltek/axoltek"

# Files allowed to name the retired licence or the removed COMMERCIAL-LICENSE.md, with the reason.
HISTORY_ALLOWLIST = {
    "docs/LEGAL.md": "section 7 records the relicensing decision (what the project used before)",
    "GOVERNANCE.md": "licence section records the 2026-12-11 move to Apache-2.0",
    "docs/legal/": "dated legal-review record and counsel questions (history)",
    "docs/CHANGELOG.md": "release history",
    "docs/qa/": "dated UAT / QA records (history)",
    "docs/ARCHITECTURE-HANDOFF.md": "dated engineering handoff; records the Wave A PolyForm migration and the "
                                    "2026-12-11 Apache relicence",
    "data/legal/third-party-inventory.json": "project_licence note records the relicensing",
    "tools/axoltek/tests/": "guards that assert the old licence is gone",
}


def _norm(p: Path) -> bytes:
    return p.read_bytes().replace(b"\r\n", b"\n")


def _repo_files():
    try:
        tracked = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True,
                                 check=True, timeout=60).stdout
        others = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--others", "--exclude-standard"],
                                capture_output=True, check=True, timeout=60).stdout
    except Exception:  # noqa: BLE001
        pytest.skip("git not available")
    names = {n.decode("utf-8", "replace") for n in (tracked + others).split(b"\0") if n}
    return sorted(n for n in names if (REPO / n).is_file())


def _allowed(rel: str) -> bool:
    return any(rel == k or (k.endswith("/") and rel.startswith(k)) for k in HISTORY_ALLOWLIST)


# ------------------------------------------------------------------------------------------- licence files
def test_license_is_the_canonical_apache_2_0_text():
    assert hashlib.sha256(_norm(REPO / "LICENSE")).hexdigest() == APACHE_2_0_SHA256
    assert _norm(REPO / "LICENSES" / "Apache-2.0.txt") == _norm(REPO / "LICENSE")
    assert not (REPO / "COMMERCIAL-LICENSE.md").exists()


def test_notice_is_the_apache_notice_file():
    notice = (REPO / "NOTICE").read_text(encoding="utf-8")
    for needle in ("Apache License, Version 2.0", "SPDX-License-Identifier: Apache-2.0", ATTRIBUTION,
                   "Copyright (C) 2026 Axoltek (axoltek.net) and contributors", "TRADEMARKS.md",
                   "DISCLAIMER.md", "THIRD-PARTY-NOTICES.md", "https://www.axoltek.net",
                   # Bundled third-party attribution that must travel with NOTICE (Apache-2.0 section 4(d)).
                   "Feather icons, Copyright (c) 2013-2017 Cole Bemis"):
        assert needle in notice, needle
    # NOTICE holds attribution notices only (every redistributor must carry it forward): contact addresses
    # and the AI-assistance statement live in SUPPORT.md / SECURITY.md / docs/LEGAL.md instead.
    assert "@axoltek.net" not in notice and "AI coding assistants" not in notice
    low = notice.lower()
    assert "firmware" in low and "proprietary" in low
    assert "polyform" not in low and "commercial-license" not in low and "Required Notice:" not in notice


def test_disclaimer_exists_with_header_and_limitations():
    p = REPO / "DISCLAIMER.md"
    assert p.is_file()
    text = p.read_text(encoding="utf-8-sig")
    head = "\n".join(text.splitlines()[:4])
    assert "SPDX-License-Identifier: Apache-2.0" in head
    assert "SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors" in head
    assert "## Known limitations" in text and "CONTRIBUTING.md" in text
    assert re.search(r"sections?\s+7\b.{0,60}?\band\s+8\b", text, re.S), \
        "DISCLAIMER.md must point to Apache-2.0 sections 7 and 8"
    low = text.lower()
    for word in ("unhackable", "military-grade", "guaranteed secure"):
        assert word not in low, word


# ------------------------------------------------------------------------------------------- release + installers
def _ps_array(src: str, name: str):
    m = re.search(r"\$" + name + r"\s*=\s*@\((.*?)\)", src, re.S)
    assert m, name
    return re.findall(r'"([^"]+)"', m.group(1))


def test_exporter_publishes_the_apache_legal_set():
    src = (TOOLS / "Export-PublicRelease.ps1").read_text(encoding="utf-8")
    files = _ps_array(src, "allowlistFiles")
    for must in ("LICENSE", "NOTICE", "DISCLAIMER.md", "GOVERNANCE.md", "SUPPORT.md", "CODE_OF_CONDUCT.md",
                 "CLA.md", "TRADEMARKS.md", "THIRD-PARTY-NOTICES.md", "SECURITY.md"):
        assert must in files, must
    assert "COMMERCIAL-LICENSE.md" not in files and "COMMERCIAL-LICENSE.md" not in src
    assert "LICENSES" in _ps_array(src, "allowlistDirs")
    # The licence gate refuses a release whose LICENSE / NOTICE are not the Apache ones.
    assert "LICENSES/Apache-2.0.txt" in src and "Version 2\\.0, January 2004" in src
    assert "PolyForm" not in src and "Required Notice" not in src


def test_installers_stage_the_disclaimer():
    import sys
    sys.path.insert(0, str(TOOLS / "packaging"))
    import collect_licenses as cl
    assert "DISCLAIMER.md" in cl.LEGAL_FILES and "SUPPORT.md" in cl.LEGAL_FILES
    assert "COMMERCIAL-LICENSE.md" not in cl.LEGAL_FILES
    iss = (TOOLS / "packaging" / "windows" / "axoltek.iss").read_text(encoding="utf-8")
    assert "DISCLAIMER.md" in iss and "COMMERCIAL-LICENSE" not in iss


# ------------------------------------------------------------------------------------------- repository sweep
# Product paths (code, data, plugins, examples, tutorial, installers) and the root legal files: strict.
PRODUCT_PREFIXES = ("tools/", "data/", "plugins/", ".claude-plugin/", "examples/", "docs/axoltek-tutorial/")
ROOT_LEGAL = ("LICENSE", "NOTICE", "DISCLAIMER.md", "CLA.md", "TRADEMARKS.md", "SUPPORT.md", "SECURITY.md",
              "THIRD-PARTY-NOTICES.md", "QUICKSTART.md", "INSTALL.md", "pyproject.toml", "REUSE.toml")


def _stale(needle_lower: bytes, scope):
    bad = []
    for rel in _repo_files():
        if _allowed(rel) or not scope(rel):
            continue
        if needle_lower in (REPO / rel).read_bytes().lower():
            bad.append(rel)
    return bad


def _product(rel: str) -> bool:
    return rel.startswith(PRODUCT_PREFIXES) or rel in ROOT_LEGAL or (rel.startswith("easy-") and "/" not in rel)


@pytest.mark.parametrize("needle", [b"polyform", b"commercial-license"])
def test_product_files_and_root_legal_files_name_only_apache(needle):
    bad = _stale(needle, _product)
    assert not bad, f"{needle.decode()} still named (relicensed to Apache-2.0):\n" + "\n".join(bad)


@pytest.mark.parametrize("needle", [b"polyform", b"commercial-license"])
def test_no_file_outside_history_names_the_retired_licence(needle):
    # Repository-wide, including READMEs and translated docs (kept up to date by the docs owners).
    bad = _stale(needle, lambda rel: True)
    assert not bad, f"{needle.decode()} still named outside the history records:\n" + "\n".join(bad)


def test_plugin_manifests_are_apache():
    files = sorted((REPO / "plugins").glob("*/.claude-plugin/plugin.json")) + [REPO / ".claude-plugin" / "marketplace.json"]
    assert len(files) > 1
    for f in files:
        doc = json.loads(f.read_text(encoding="utf-8"))
        assert doc.get("license") == "Apache-2.0", f


# ------------------------------------------------------------------------------------------- GUI strings
NEW_KEYS = ("legal.disclaimer_link", "legal.support_link", "legal.status_title", "legal.status_body")
CHANGED_KEYS = ("legal.licence_short", "legal.licence_body", "legal.warranty_body", "legal.source_body",
                "legal.firmware", "legal.rpt_licence", "help.legal.about.what")


def test_catalog_has_the_apache_legal_strings():
    cat = i18n.CATALOG
    assert "legal.commercial_link" not in cat
    for k in NEW_KEYS + CHANGED_KEYS:
        assert k in cat, k
    assert "Apache" in cat["legal.licence_short"] and "Apache" in cat["legal.rpt_licence"]
    assert "DISCLAIMER.md" in cat["legal.status_body"] and "sections 7 and 8" in cat["legal.warranty_body"]
    for k, v in cat.items():
        if k.startswith(("legal.", "help.legal.")):
            assert "polyform" not in v.lower() and "noncommercial" not in v.lower(), k


@pytest.mark.parametrize("lang", LANGS)
def test_every_locale_carries_the_apache_legal_strings(lang):
    loc = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8-sig"))
    assert "legal.commercial_link" not in loc
    for k in NEW_KEYS + CHANGED_KEYS:
        assert loc.get(k), (lang, k)
        assert loc[k] != i18n.CATALOG[k], (lang, k)  # translated, not English
    for k in CHANGED_KEYS + ("legal.status_body",):
        assert "PolyForm" not in loc[k] and "licensing@axoltek.net" not in loc[k], (lang, k)
    for k in ("legal.licence_short", "legal.licence_body", "legal.rpt_licence", "help.legal.about.what"):
        assert "Apache-2.0" in loc[k], (lang, k)
    assert "DISCLAIMER.md" in loc["legal.status_body"] and "Axoltek" in loc["legal.status_body"]


def test_gui_has_no_noncommercial_gate_but_keeps_the_aup_and_model_licence_gate():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    low = src.lower()
    assert "noncommercial use" not in low and "commercial-license" not in low
    # Acceptable-use acknowledgement (authorised use) stays.
    assert "/api/aup/status" in src and "legal.aup_checkbox" in src
    # Third-party AI model licence gate stays (about model weights, not Axoltek's own licence).
    profiles = json.loads((REPO / "data" / "model-policy-profiles.json").read_text(encoding="utf-8"))
    text = json.dumps(profiles)
    assert '"noncommercial"' in text and '"research_only"' in text

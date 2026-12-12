# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""data/intel-cache/manifest.json: every intel source states its licence and redistribution terms.

Credentialed-depth design 3.10 and the runtime-feed licence table (compliance/legal design 6.4):
each source carries ``license``, ``attribution``, ``terms_url``, ``redistribution`` and ``seed``.
Runtime-only sources may never ship real upstream data: their seed is ``synthetic`` or ``none``.
"""
import json
import re
from pathlib import Path

import pytest

from axoltek.intel.freshness import DEFAULT_FEED_FILES

REPO = Path(__file__).resolve().parents[3]
MANIFEST = REPO / "data" / "intel-cache" / "manifest.json"
RUNTIME_FEEDS = {"msrc": "msrc/index.json", "osv": "osv/manifest.json", "endoflife": "eol/index.json",
                 "nvd": "nvd/product-index.json"}
RUNTIME_DIRS = ("msrc", "osv", "eol", "advisories")


def _manifest():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def _sources():
    return sorted(_manifest()["sources"].items())


@pytest.mark.parametrize("sid,src", _sources())
def test_every_source_has_licence_fields(sid, src):
    for key in ("license", "attribution", "terms_url", "redistribution", "seed"):
        assert key in src, f"{sid}: missing {key}"
    for key in ("license", "attribution", "terms_url"):
        assert isinstance(src[key], str) and src[key].strip(), f"{sid}: empty {key}"
    assert src["redistribution"] in ("runtime-only", "permitted"), sid
    assert src["seed"] in ("synthetic", "real", "none"), sid
    if src["redistribution"] == "runtime-only":
        assert src["seed"] in ("synthetic", "none"), f"{sid}: runtime-only source must not ship real data"


def test_runtime_vuln_feeds_registered():
    sources = _manifest()["sources"]
    for sid, rel in RUNTIME_FEEDS.items():
        src = sources[sid]
        assert src["file"] == rel
        assert src["redistribution"] == "runtime-only" and src["seed"] == "none"
        assert src["terms_url"].startswith("https://")
        if sid != "nvd":  # nvd is tracked through its manifest entry, not DEFAULT_FEED_FILES
            assert DEFAULT_FEED_FILES[sid] == rel
    # licence labels that still need confirmation say so
    assert "to verify" in sources["msrc"]["license"].lower()
    osv = sources["osv"]["license"].lower()
    assert "ubuntu" in osv and "debian" in osv and "to verify" in osv
    assert "MIT" in sources["endoflife"]["license"]
    assert "No endorsement by Microsoft" in sources["msrc"]["attribution"]
    assert "to verify" in sources["nvd"]["license"].lower()
    assert "not endorsed" in sources["nvd"]["attribution"].lower()
    assert sources["nvd"]["terms_url"] == "https://nvd.nist.gov/developers/terms-of-use"
    # advisories ship no index/raw copies, so their label is runtime-only too
    assert sources["advisories"]["redistribution"] == "runtime-only"


def test_runtime_caches_excluded_everywhere():
    gi = (REPO / ".gitignore").read_text(encoding="utf-8")
    export = (REPO / "tools" / "Export-PublicRelease.ps1").read_text(encoding="utf-8")
    win = (REPO / "tools" / "packaging" / "build-windows.ps1").read_text(encoding="utf-8")
    for d in RUNTIME_DIRS + ("nvd",):
        assert re.search(rf"^data/intel-cache/{d}/$", gi, re.M), d
        assert f'"data/intel-cache/{d}",' in export, d
        assert f'"{d}"' in win, d
    assert 'foreach ($runtimeCache in @("nvd", "msrc", "osv", "eol", "advisories"))' in win
    for sh in ("build-deb.sh", "build-pkg.sh"):
        body = (REPO / "tools" / "packaging" / sh).read_text(encoding="utf-8")
        for d in RUNTIME_DIRS + ("nvd",):
            assert f'rm -rf' in body and f'"$appdir/data/intel-cache/{d}"' in body, (sh, d)

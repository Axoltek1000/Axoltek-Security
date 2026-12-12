# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Installers carry the legal files (LICENSE Apache-2.0, NOTICE, DISCLAIMER.md) and the repository's LICENSES/
folder holds a text for every licence REUSE.toml or a file header names. Also the permissive-only IR library
build (libbuild --exclude-licence)."""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PKG = REPO / "tools" / "packaging"
sys.path.insert(0, str(PKG))

import collect_licenses as cl  # noqa: E402

from axoltek.home import libbuild  # noqa: E402


def test_every_build_script_stages_the_legal_files():
    for script in ("build-windows.ps1", "build-deb.sh", "build-pkg.sh"):
        text = (PKG / script).read_text(encoding="utf-8")
        assert "collect_licenses.py" in text, script
    iss = (PKG / "windows" / "axoltek.iss").read_text(encoding="utf-8")
    assert "InfoBeforeFile=" in iss and "NOTICE" in iss
    assert "PolyForm" not in iss and "COMMERCIAL-LICENSE" not in iss


def test_stage_and_collect(tmp_path):
    app = tmp_path / "app"
    staged = cl.stage_legal_files(REPO, app)
    for name in cl.LEGAL_FILES:
        assert (app / name).is_file(), name
    assert "LICENSES/" in staged
    assert (app / "LICENSES" / "Apache-2.0.txt").is_file()
    for name in ("LICENSE", "NOTICE", "DISCLAIMER.md", "SUPPORT.md", "TRADEMARKS.md"):
        assert name in cl.LEGAL_FILES, name
    assert "COMMERCIAL-LICENSE.md" not in cl.LEGAL_FILES
    sp = tmp_path / "site"
    (sp / "demo-1.0.dist-info" / "licenses").mkdir(parents=True)
    (sp / "demo-1.0.dist-info" / "licenses" / "LICENSE").write_text("MIT demo", encoding="utf-8")
    (sp / "bare-2.0.dist-info").mkdir(parents=True)
    (sp / "bare-2.0.dist-info" / "LICENSE.txt").write_text("BSD bare", encoding="utf-8")
    home = tmp_path / "py"
    home.mkdir()
    (home / "LICENSE.txt").write_text("PSF", encoding="utf-8")
    out = app / "LICENSES" / "third-party"
    found = cl.collect_third_party([sp], out, home)
    assert set(found) == {"demo-1.0", "bare-2.0", "CPython"}
    assert (out / "demo-1.0" / "LICENSE").read_text(encoding="utf-8") == "MIT demo"
    assert (out / "bare-2.0" / "LICENSE.txt").is_file() and (out / "CPython" / "LICENSE.txt").is_file()


def test_no_lgpl_engine_licence_bundled():
    from axoltek.home import pack
    assert not hasattr(pack, "ENGINE_LICENSE")
    for removed in ("AGPL-3.0-only.txt", "GPL-3.0-only.txt", "LGPL-2.1-only.txt"):
        assert not (REPO / "LICENSES" / removed).exists(), removed


def test_licenses_folder_covers_every_declared_licence():
    reuse = (REPO / "REUSE.toml").read_text(encoding="utf-8")
    ids = set()
    for expr in re.findall(r'SPDX-License-Identifier = "([^"]+)"', reuse):
        ids.update(t for t in re.split(r"\s+(?:AND|OR|WITH)\s+|[()]", expr) if t.strip())
    for rel in ("tools/axoltek/home/climate_frames.py", "tools/axoltek/home/climate_catalog.py"):
        head = (REPO / rel).read_text(encoding="utf-8").splitlines()[0]
        ids.update(head.split(":", 1)[1].replace(" AND ", " ").split())
    have = {p.stem for p in (REPO / "LICENSES").glob("*.txt")}
    assert ids == have, f"missing={sorted(ids - have)}, unused={sorted(have - ids)}"
    # LICENSES/Apache-2.0.txt is the same text as LICENSE.
    norm = lambda p: p.read_bytes().replace(b"\r\n", b"\n")  # noqa: E731
    assert norm(REPO / "LICENSES" / "Apache-2.0.txt") == norm(REPO / "LICENSE")


def _set(lic, src, label):
    return {"label": label, "cls": "tv", "prov": {"source": src, "licence": lic, "file": f"{label}.ir"}}


def test_permissive_only_library_build_drops_gpl_sets():
    sets = [_set("GPL-3.0-only", "flipper-fw", "a"), _set("MIT", "smartir", "b"), _set("CC0-1.0", "flipper-irdb", "c"),
            _set("Apache-2.0", "builtin", "d")]
    excluded = []
    kept = libbuild.exclude_licences(sets, excluded, ["GPL-3.0-only"])
    assert [s["label"] for s in kept] == ["b", "c", "d"]
    assert excluded == [{"label": "a", "cls": "tv", "source": "flipper-fw", "file": "a.ir",
                         "reason": "licence-excluded"}]
    assert libbuild.exclude_licences(sets, [], []) is sets

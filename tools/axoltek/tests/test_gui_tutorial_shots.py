# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Guided-tour and user-guide screenshots (design F 4c).

tools/axoltek/tutorial/SHOTLIST.json drives tools/tests/capture-gui-screenshots.mjs. This test checks, without a
browser, that the list and the captured pictures agree:

  * every TUT_STEPS picture of the GUI (tools/gui_server.py) is a tour entry of SHOTLIST, and every tour entry is
    a TUT_STEPS picture that the GUI's tutorial_image_path pattern serves;
  * every shot of docs/user/SHOTS.json is a doc entry of SHOTLIST (same source), and every doc entry is in
    SHOTS.json, so every SHOTLIST entry is used;
  * every setup step comes from the fixed vocabulary; the languages are the GUI's tutorial languages;
  * the address allowlist is whole-octet prefixes of documentation / simulation ranges only, the product addresses
    are pinned to exactly 127.0.0.1 and 192.168.4.1 (each a whole address in the GUI page), and the capture tool's
    privacy matchers pass their --self-test (when Node.js is installed);
  * every picture exists for every language (English tour pictures in img/, where the GUI serves English; all
    others in img/<lang>/), is a PNG without text metadata, has dimensions within the limits and is at most
    max_bytes; all pictures together stay under max_total_bytes; no stray picture is left in the folders.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
TOOLS = _HERE.parents[1]
REPO = TOOLS.parent
GUI = TOOLS / "gui_server.py"
TUTORIAL = TOOLS / "axoltek" / "tutorial"
IMG = TUTORIAL / "img"
SHOTLIST = json.loads((TUTORIAL / "SHOTLIST.json").read_text(encoding="utf-8"))
SHOTS = json.loads((REPO / "docs" / "user" / "SHOTS.json").read_text(encoding="utf-8"))
GUI_SRC = GUI.read_text(encoding="utf-8")
PNG_SIG = b"\x89PNG\r\n\x1a\n"

LIMITS = SHOTLIST["limits"]
LANGS = SHOTLIST["langs"]
ENTRIES = SHOTLIST["shots"]
TOUR = [s for s in ENTRIES if s["kind"] == "tour"]
DOC = [s for s in ENTRIES if s["kind"] == "doc"]


def _tut_steps():
    m = re.search(r"const TUT_STEPS = \[(.*?)\];", GUI_SRC, re.S)
    assert m, "TUT_STEPS not found in tools/gui_server.py"
    return re.findall(r'img:\s*"([^"]+)"', m.group(1))


def _gui_langs():
    m = re.search(r"^DEVICE_GUIDE_LANGS = \(([^)]*)\)", GUI_SRC, re.M)
    assert m, "DEVICE_GUIDE_LANGS not found in tools/gui_server.py"
    return re.findall(r'"([^"]+)"', m.group(1))


def shot_path(lang: str, shot: dict) -> Path:
    if shot["kind"] == "tour" and lang == "en":
        return IMG / f"{shot['id']}.png"
    return IMG / lang / f"{shot['id']}.png"


def png_info(path: Path):
    """(width, height, chunk types) of a PNG; raises AssertionError when it is not a well-formed PNG."""
    data = path.read_bytes()
    assert data[:8] == PNG_SIG, f"{path.name}: not a PNG"
    pos, chunks, size = 8, [], None
    while pos + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        ctype = ctype.decode("latin-1")
        if ctype == "IHDR":
            size = struct.unpack(">II", data[pos + 8:pos + 16])
        chunks.append(ctype)
        pos += 12 + length
        if ctype == "IEND":
            break
    assert size and chunks[-1] == "IEND", f"{path.name}: truncated PNG"
    return size[0], size[1], chunks


# ----------------------------------------------------------------------------------------------- the list
def test_shotlist_schema_and_ids():
    assert SHOTLIST.get("schema") == "axoltek.tutorial-shotlist/1"
    ids = [s["id"] for s in ENTRIES]
    assert len(ids) == len(set(ids)), "duplicate ids in SHOTLIST.json"
    assert SHOTLIST["viewport"]["deviceScaleFactor"] == 1
    for s in ENTRIES:
        assert s["kind"] in ("tour", "doc"), s
        assert s["source"] in ("gui", "report"), s
        assert s.get("theme") in ("light", "dark"), s
        assert s.get("clip"), f"{s['id']}: no clip"
        if s["kind"] == "tour":
            assert s["source"] == "gui", f"{s['id']}: tour pictures come from the GUI"
    assert 0 < LIMITS["max_bytes"] <= 200 * 1024, "design F 4c: at most 200 KB per picture"
    assert LIMITS["min_width"] < LIMITS["max_width"] and LIMITS["min_height"] < LIMITS["max_height"]


def test_languages_match_the_gui():
    assert LANGS == _gui_langs()


def test_every_tut_steps_picture_is_listed_and_served():
    steps = _tut_steps()
    assert steps, "TUT_STEPS lists no pictures"
    tour_names = [f"{s['id']}.png" for s in TOUR]
    assert sorted(steps) == sorted(tour_names), \
        f"TUT_STEPS {sorted(steps)} != SHOTLIST tour entries {sorted(tour_names)}"
    m = re.search(r'^TUTORIAL_IMG_RE = re\.compile\(r"([^"]+)"\)', GUI_SRC, re.M)
    assert m, "TUTORIAL_IMG_RE not found"
    pattern = re.compile(m.group(1))
    for name in tour_names:
        assert pattern.fullmatch(name), f"the GUI does not serve tour picture {name}"


def test_every_doc_shot_is_listed_and_every_entry_used():
    shots = {s["id"]: s for s in SHOTS["shots"]}
    doc = {s["id"]: s for s in DOC}
    assert set(shots) == set(doc), \
        f"SHOTS.json and SHOTLIST doc entries differ: only in SHOTS {sorted(set(shots) - set(doc))}, " \
        f"only in SHOTLIST {sorted(set(doc) - set(shots))}"
    for sid, s in shots.items():
        for key in ("source", "setup", "clip", "theme"):
            assert doc[sid].get(key) == s.get(key), f"{sid}: {key} differs between SHOTS.json and SHOTLIST.json"
    assert {s["id"] for s in ENTRIES} == set(shots) | {s["id"] for s in TOUR}


def test_setup_steps_come_from_the_vocabulary():
    vocab = {k.split(":")[0].split("[")[0] for k in SHOTLIST["vocabulary"]}
    for s in ENTRIES:
        for step in s["setup"]:
            assert step.split(":")[0] in vocab, f"{s['id']}: setup step {step!r} is not in the vocabulary"
    run_names = {"simulated-run", "sample-engagement"}
    for s in ENTRIES:
        if s["source"] == "report":
            assert any(st.startswith("open-report:") for st in s["setup"]), f"{s['id']}: a report shot opens a report"
            assert any(st.split(":")[0] in run_names for st in s["setup"]), f"{s['id']}: a report needs a run"
    # Report pages replace the GUI page: they come last.
    kinds = [s["source"] for s in ENTRIES]
    assert kinds == sorted(kinds, key=lambda k: k == "report"), "report shots must follow every GUI shot"


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.99.0.0/16")]
PRODUCT_IPV4 = {"127.0.0.1", "192.168.4.1"}


def prefix_is_synthetic(prefix: str) -> bool:
    """True when an allowed prefix is whole octets ending in "." and EVERY address it covers is in a documentation /
    simulation network ("192.0.2" without the dot would also cover 192.0.20.x to 192.0.29.x and 192.0.200.x ...)."""
    if not re.fullmatch(r"(?:\d{1,3}\.){1,3}", prefix):
        return False
    octets = prefix[:-1].split(".")
    if any(int(o) > 255 or str(int(o)) != o for o in octets):
        return False
    covered = ipaddress.ip_network(".".join(octets + ["0"] * (4 - len(octets))) + f"/{8 * len(octets)}")
    return any(covered.subnet_of(n) for n in DOC_NETS)


def test_prefix_check_rejects_loose_prefixes():
    for good in ("10.99.", "192.0.2.", "198.51.100.", "203.0.113.", "10.99.0."):
        assert prefix_is_synthetic(good), good
    for bad in ("192.0.2", "10.99", "10.", "192.0.", "192.168.1.", "10.099.", "10.99.0.1.", "", "a.b."):
        assert not prefix_is_synthetic(bad), bad


def test_address_allowlist_is_synthetic_only():
    for prefix in SHOTLIST["allowed_ipv4_prefixes"]:
        assert prefix_is_synthetic(prefix), f"allowed prefix {prefix!r} is not whole octets of a documentation / simulation range"
    product = {k for k in SHOTLIST.get("product_ipv4", {}) if not k.startswith("_")}
    # Pinned: a home-router address (192.168.1.1, 10.0.0.1 ...) that merely appears somewhere in gui_server.py
    # must never be accepted as a "product" address.
    assert product == PRODUCT_IPV4, f"product_ipv4 must be exactly {sorted(PRODUCT_IPV4)}, got {sorted(product)}"
    for ip in product:
        ipaddress.ip_address(ip)
        assert re.search(rf"(?<!\d)(?<!\d\.){re.escape(ip)}(?!\d|\.\d)", GUI_SRC), f"product address {ip} is not part of the GUI page"
    for ip in (k for k in SHOTLIST.get("well_known_ipv4", {}) if not k.startswith("_")):
        assert ip in ("169.254.169.254", "0.0.0.0"), f"{ip} is not a protocol-defined constant"


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_capture_tool_privacy_self_test():
    """The capture tool's IPv4 / identity matchers on fixed strings (an address at the end of a sentence, a loose
    prefix, a longer number, ...); runs without a browser."""
    r = subprocess.run(["node", str(TOOLS / "tests" / "capture-gui-screenshots.mjs"), "--self-test"],
                       cwd=str(REPO), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "self-test: ok" in r.stdout, r.stdout + r.stderr


# ----------------------------------------------------------------------------------------------- the pictures
@pytest.mark.parametrize("lang", LANGS)
def test_every_picture_exists_and_is_in_bounds(lang):
    problems = []
    for s in ENTRIES:
        p = shot_path(lang, s)
        if not p.is_file():
            problems.append(f"missing {p.relative_to(REPO).as_posix()}")
            continue
        size = p.stat().st_size
        if size > LIMITS["max_bytes"]:
            problems.append(f"{p.name}: {size} bytes > {LIMITS['max_bytes']}")
        w, h, chunks = png_info(p)
        if not (LIMITS["min_width"] <= w <= LIMITS["max_width"]):
            problems.append(f"{p.name}: width {w} outside [{LIMITS['min_width']}, {LIMITS['max_width']}]")
        if not (LIMITS["min_height"] <= h <= LIMITS["max_height"]):
            problems.append(f"{p.name}: height {h} outside [{LIMITS['min_height']}, {LIMITS['max_height']}]")
        meta = sorted({c for c in chunks if c in ("tEXt", "iTXt", "zTXt", "eXIf", "tIME")})
        if meta:
            problems.append(f"{p.name}: metadata chunks {meta} (pictures carry pixels only)")
    assert not problems, f"{lang}:\n  " + "\n  ".join(problems)


def test_total_size_under_cap():
    files = {shot_path(lang, s) for lang in LANGS for s in ENTRIES}
    total = sum(p.stat().st_size for p in files if p.is_file())
    assert total <= LIMITS["max_total_bytes"], f"tutorial pictures total {total} bytes > {LIMITS['max_total_bytes']}"


def test_no_stray_pictures():
    expected = {shot_path(lang, s).resolve() for lang in LANGS for s in ENTRIES}
    found = {p.resolve() for p in IMG.rglob("*") if p.is_file()}
    stray = sorted(p.relative_to(IMG.resolve()).as_posix() for p in found - expected)
    assert not stray, f"pictures not in SHOTLIST.json: {stray}"
    dirs = sorted(p.name for p in IMG.iterdir() if p.is_dir())
    assert set(dirs) <= set(LANGS), f"unexpected folders in img/: {dirs}"


def test_no_pending_shots_once_captured():
    ramp = json.loads((REPO / "docs" / "user" / "_i18n_ramp.json").read_text(encoding="utf-8"))
    pending = set(ramp.get("pending_shots", []))
    captured = {s["id"] for s in DOC if all(shot_path(lang, s).is_file() for lang in LANGS)}
    assert not (pending & captured), f"captured in every language but still pending: {sorted(pending & captured)}"


def test_png_reader_rejects_bad_files(tmp_path):
    bad = tmp_path / "x.png"
    bad.write_bytes(b"not a png")
    with pytest.raises(AssertionError):
        png_info(bad)
    good = tmp_path / "y.png"
    ihdr = struct.pack(">II5B", 3, 2, 8, 2, 0, 0, 0)
    good.write_bytes(PNG_SIG + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + b"\0" * 4
                     + struct.pack(">I", 0) + b"IEND" + b"\0" * 4)
    assert png_info(good) == (3, 2, ["IHDR", "IEND"])

# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Milestone 1 close-out (independent audit): regression tests for the home / legal fixes.

* climate.bin protocol numbers are the device's decode_type_t values (pinned as literals) and the header
  carries the engine version the device checks; optional cross-checks against the gitignored archive and
  firmware header when they exist on a maintainer's workstation;
* climate frame encoder against literal regression frames recorded from the pre-migration encoder;
* no "clean-room" over-claim and no placeholder engine commit;
* opt-in GPL library build fails closed without a GPL-3.0 licence text;
* _meta licence comments, CIS scope-note translations, docs consistency.
Nothing here transmits.
"""
from __future__ import annotations

import json
import re
import struct
import zlib
from pathlib import Path

import pytest

from axoltek.home import climate_catalog as cc, climate_frames as F, libbuild, libcatalog, libdata, pack

ROOT = libdata.ROOT
FIX = Path(__file__).resolve().parent / "fixtures" / "home_climate_frames_regression.json"
LOCALES = ("de", "es", "fr", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
FW = ROOT / "firmware" / "axoltek_os" / "src" / "features"

# The device climate engine's protocol numbers (IRremoteESP8266 decode_type_t, release 2.9.0). Literal on
# purpose: a renumbering of climate_catalog.DECODE_TYPE must fail here, not silently follow the code.
EXPECTED_DECODE_TYPE = {
    "LG": 10, "COOLIX": 15, "DAIKIN": 16, "KELVINATOR": 18, "MITSUBISHI_AC": 20, "GREE": 24, "TOSHIBA_AC": 32,
    "FUJITSU_AC": 33, "MIDEA": 34, "HAIER_AC": 38, "HITACHI_AC": 40, "HITACHI_AC1": 41, "HAIER_AC_YRW02": 44,
    "WHIRLPOOL_AC": 45, "SAMSUNG_AC": 46, "ELECTRA_AC": 48, "PANASONIC_AC": 49, "LG2": 51, "DAIKIN2": 53,
    "TECO": 55, "TCL112AC": 57, "MITSUBISHI_HEAVY_88": 59, "MITSUBISHI_HEAVY_152": 60, "DAIKIN216": 61,
    "SHARP_AC": 62, "DAIKIN160": 65, "DAIKIN176": 67, "DAIKIN128": 68, "DAIKIN152": 70, "MITSUBISHI136": 71,
    "MITSUBISHI112": 72, "HITACHI_AC424": 73, "DAIKIN64": 78, "CARRIER_AC64": 84, "HITACHI_AC344": 85,
    "PANASONIC_AC32": 96, "HAIER_AC176": 101, "KELON": 103, "HITACHI_AC264": 111, "HITACHI_AC296": 113,
    "HAIER_AC160": 115,
}
# Remote-model numbers the device engine expects (i8 model in climate.bin).
EXPECTED_MODELS = {
    "panasonic_ac": {"LKE": 1, "NKE": 2, "DKE": 3, "JKE": 4, "CKP": 5, "RKR": 6},
    "fujitsu_ac": {"AR-RAH2E": 1, "AR-DB1": 2, "AR-REB1E": 3, "AR-JW2": 4, "AR-RY4": 5, "AR-REW4E": 6},
    "lg_ac": {"GE6711AR2853M": 1, "AKB75215403": 2, "AKB74955603": 3, "AKB73757604": 4},
    "gree_ac": {"YAW1F": 1, "YBOFB": 2, "YX1FSF": 3},
    "haier_ac176": {"V9014557-A": 1, "V9014557-B": 2},
    "hitachi_ac1": {"R-LT0541-HTA-A": 1, "R-LT0541-HTA-B": 2},
    "sharp_ac": {"A907": 1, "A705": 2, "A903": 3},
    "tcl_ac": {"TAC09CHSD": 1, "GZ055BE1": 2},
    "whirlpool_ac": {"DG11J1-3A": 1, "DG11J1-91": 2},
}
EXPECTED_DEVICE_ENGINE_VERSION = (2, 9, 0)


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


# ============================================================ 1. protocol numbers = device numbers
def test_decode_type_numbers_are_the_device_numbers():
    assert cc.DECODE_TYPE == EXPECTED_DECODE_TYPE
    assert set(cc.DECODE_TYPE) == set(cc.ENGINE_PROTOCOLS)
    assert len(set(cc.DECODE_TYPE.values())) == len(cc.DECODE_TYPE)
    assert all(0 < v < 256 for v in cc.DECODE_TYPE.values())            # u8 in climate.bin


def test_remote_model_numbers_are_the_device_numbers():
    assert cc.MODEL_ENUMS == EXPECTED_MODELS


def test_climate_bin_carries_device_numbers_and_device_engine_version():
    assert cc.DEVICE_ENGINE_VERSION == EXPECTED_DEVICE_ENGINE_VERSION
    blob = cc.pack()
    hdr = cc.HDR.unpack_from(blob)
    assert hdr[0] == b"AXCL" and hdr[1] == 1
    assert blob[10:13] == bytes(EXPECTED_DEVICE_ENGINE_VERSION)      # what home-climate.cpp checks
    assert hdr[11] == 0                                               # reserved word: no placeholder commit
    nb, nc = hdr[3], hdr[4]
    body = blob[cc.HDR.size:]
    str_off = cc.BRAND.size * nb + cc.CAND.size * nc
    for j in range(nc):
        _lab, dt, _m, _lo, _hi, _caps, _khz, _cf, pn = cc.CAND.unpack_from(body, cc.BRAND.size * nb + cc.CAND.size * j)
        end = body.index(b"\0", str_off + pn)
        name = body[str_off + pn:end].decode("ascii")
        assert dt == EXPECTED_DECODE_TYPE[name], (name, dt)
    back = cc.unpack(blob)
    assert sum(len(e["candidates"]) for e in back) == nc
    ckp = [c for e in back for c in e["candidates"] if c["protocol"] == "PANASONIC_AC" and c["model"] == 5]
    assert ckp and ckp[0]["decode_type"] == 49


def test_unpack_refuses_a_header_with_another_engine_version():
    blob = bytearray(cc.pack())
    blob[10:13] = bytes((1, 0, 0))
    with pytest.raises(cc.ClimateError, match="engine version"):
        cc.unpack(bytes(blob))


def test_unpack_refuses_a_renumbered_protocol():
    blob = bytearray(cc.pack())
    nb = struct.unpack_from("<H", blob, 6)[0]
    first = cc.HDR.size + cc.BRAND.size * nb
    blob[first + 4] = 1                                               # sequential id the old bug wrote
    body = bytes(blob[cc.HDR.size:])
    struct.pack_into("<I", blob, 28, zlib.crc32(body) & 0xFFFFFFFF)
    with pytest.raises(cc.ClimateError, match="protocol id"):
        cc.unpack(bytes(blob))


def test_engine_has_no_placeholder_commit_and_manifest_reports_device_version():
    assert cc.ENGINE.get("commit", "") == ""                       # honest: no upstream commit, no placeholder
    assert "00000000" not in _read(ROOT / "tools/axoltek/home/climate_catalog.py")
    files, info = pack.payload()
    assert info["climate"]["device_engine_version"] == list(EXPECTED_DEVICE_ENGINE_VERSION)
    assert "engine_commit" not in info["climate"]
    assert files["climate.bin"][10:13] == bytes(EXPECTED_DEVICE_ENGINE_VERSION)


def test_numbers_match_the_local_archive_when_present():
    arch = cc.load_lgpl_archive()
    if arch is None:
        pytest.skip("gitignored firmware/irremote_lgpl_archive/ not present (public checkout)")
    for name, num in EXPECTED_DECODE_TYPE.items():
        assert arch["decode_type"][name] == num, name

    def norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]", "", s.lower())

    arch_models = arch["model_enums"]
    for short, variants in EXPECTED_MODELS.items():
        enum = arch_models[f"{short}_remote_model_t"]
        by_norm = {}
        for k, v in enum.items():
            by_norm[norm(k).replace("kpanasonic", "")] = v
        for variant, num in variants.items():
            assert by_norm[norm(variant)] == num, (short, variant)
    for proto, (lo, hi) in cc.PROTO_TEMPS.items():
        assert tuple(arch["proto_temps"][proto][:2]) == (lo, hi), proto
    assert arch["engine"]["version"].lstrip("v") == ".".join(map(str, EXPECTED_DEVICE_ENGINE_VERSION))


def test_numbers_match_the_device_firmware_when_present():
    h = FW / "home-climate.h"
    if not h.is_file():
        pytest.skip("gitignored device firmware not present (public checkout)")
    m = re.search(r"CLIMATE_ENGINE_MAJOR\s*=\s*(\d+),\s*CLIMATE_ENGINE_MINOR\s*=\s*(\d+),\s*"
                  r"CLIMATE_ENGINE_PATCH\s*=\s*(\d+)", _read(h))
    assert m and tuple(int(x) for x in m.groups()) == EXPECTED_DEVICE_ENGINE_VERSION
    src = _read(FW / "home-climate.cpp")
    table = src[src.index("AXC_PROTOCOLS[] = {"):]
    table = table[:table.index("};")]
    assert set(re.findall(r"decode_type_t::(\w+)", table)) == set(EXPECTED_DECODE_TYPE)


def test_climate_bin_equals_the_catalogue_embedded_in_the_device_firmware_when_present():
    """The catalogue the device was built with (gitignored home-climate-data.h) must equal what the pack builder
    ships, except the reserved header word 20..23 the device never reads (it held an upstream commit before)."""
    p = FW / "home-climate-data.h"
    if not p.is_file():
        pytest.skip("gitignored device firmware not present (public checkout)")
    src = _read(p)
    arr = src[src.index("HOME_CLIMATE_BIN["):]
    fw = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", arr[arr.index("{") + 1:arr.index("};")]))
    new = cc.pack()
    assert len(fw) == len(new)
    assert fw[:20] == new[:20] and fw[24:] == new[24:]


# ============================================================ 2. independent frame regression fixtures
def _fixture():
    return json.loads(_read(FIX))


def test_regression_fixture_is_literal_data_with_full_coverage():
    fx = _fixture()
    assert "Apache-2.0" in fx["_comment"] and fx["generator"].startswith("79d96eb:")
    protos = set(F.FRAME_LENGTHS)
    assert {r["protocol"] for r in fx["off"]} == protos
    assert {r["protocol"] for r in fx["encode"]} == protos
    for proto in protos:                                      # every mode of every protocol is sampled
        modes = {r["mode"] for r in fx["encode"] if r["protocol"] == proto and r["power"]}
        assert modes == set(F._MODE_RAW[proto]), proto
    lengths = {(r["protocol"], len(r["off"]) // 2) for r in fx["off"]}
    for need in (("FUJITSU_AC", 6), ("FUJITSU_AC", 7), ("SAMSUNG_AC", 21), ("DAIKIN", 27), ("DAIKIN", 35)):
        assert need in lengths, need                          # every OFF form, incl. short and extended frames


@pytest.mark.parametrize("i", range(len(json.loads(FIX.read_text(encoding="utf-8"))["off"])))
def test_off_frame_matches_pre_migration_bytes(i):
    r = _fixture()["off"][i]
    got = F.off_frame(r["protocol"], bytes.fromhex(r["base"]))
    assert got.hex() == r["off"]
    d = F.decode(r["protocol"], got)
    assert d["power"] is False and d["checksum_ok"]


@pytest.mark.parametrize("i", range(len(json.loads(FIX.read_text(encoding="utf-8"))["encode"])))
def test_encode_matches_pre_migration_bytes(i):
    r = _fixture()["encode"][i]
    got = F.encode(r["protocol"], bytes.fromhex(r["base"]), r["power"], r["mode"], r["temp_c"])
    assert got.hex() == r["frame"]
    d = F.decode(r["protocol"], got)
    assert d["checksum_ok"] and d["power"] is r["power"]
    if r["power"]:
        assert d["mode"] == r["mode"] and d["temp_c"] == r["temp_c"]


def test_out_of_range_set_points_fail_closed_instead_of_wrapping():
    fx = _fixture()
    wrapped = {(r["protocol"], r["temp_c"]) for r in fx["rejected"] if r["old_frame_decoded_temp_c"] != r["temp_c"]}
    # Exactly these were mis-encoded by the old encoder; the fixture comment must not claim more than that.
    assert wrapped == {("LG2", 31), ("MIDEA", 16), ("TOSHIBA_AC", 16)}
    assert len(fx["rejected"]) > sum(1 for r in fx["rejected"] if r["old_frame_decoded_temp_c"] != r["temp_c"])
    assert "silently wrapped" not in fx["_comment"] and "Only some of them" in fx["_comment"]
    for r in fx["rejected"]:
        lo, hi = cc.clamp_range(r["protocol"])
        assert not lo <= r["temp_c"] <= hi, r
        with pytest.raises(F.FrameError, match="outside the unit's range"):
            F.encode(r["protocol"], bytes.fromhex(r["base"]), True, r["mode"], r["temp_c"])
    for proto in F.FRAME_LENGTHS:                                  # every in-range set-point still encodes exactly
        lo, hi = cc.clamp_range(proto)
        mode = next(iter(F._MODE_RAW[proto]))
        base = F.base_frame(proto)
        for t in range(lo, hi + 1):
            assert F.decode(proto, F.encode(proto, base, True, mode, t))["temp_c"] == t, (proto, t)


def test_set_power_and_samsung_extended_match_pre_migration_bytes():
    fx = _fixture()
    for r in fx["set_power"]:
        assert F.set_power(r["protocol"], bytes.fromhex(r["base"]), r["on"]).hex() == r["frame"], r
    for r in fx["samsung_extended"]:
        ext = F.samsung_extended(bytes.fromhex(r["std"]))
        assert ext.hex() == r["extended"]
        assert F.off_frame("SAMSUNG_AC", ext).hex() == r["extended_off"]


# ============================================================ 3. honest provenance wording
def test_no_clean_room_claim_in_climate_sources():
    for p in ("tools/axoltek/home/climate_catalog.py", "tools/axoltek/home/climate_frames.py"):
        t = _read(ROOT / p)
        assert not re.search(r"(?i)clean-room (axoltek|heat|protocol|schema|encoder)", t), p
        assert "legal counsel review pending" in t, p
        assert "LGPL-2.1" in t and "removed" in t, p
    handoff = _read(ROOT / "docs/ARCHITECTURE-HANDOFF.md")
    assert "to clean-room" not in handoff and "legal counsel review is pending" in handoff


# ============================================================ 4. _meta licence comments
def test_locale_meta_files_name_the_current_licence():
    meta = ROOT / "tools/axoltek/locales/_meta"
    for f in ("REVIEW-STATUS.json", "_glossary.json", "_identical_ok.json"):
        doc = json.loads(_read(meta / f))
        assert "Apache-2.0" in doc["_comment"], f
        assert "AGPL" not in doc["_comment"], f
    assert "AGPL-3.0" not in json.loads(_read(meta / "_glossary.json"))["dnt"]


# ============================================================ 5. opt-in GPL build fails closed
def _gpl_set():
    return {"prov": {"source": "flipper-fw", "licence": "GPL-3.0-only", "file": "tv.ir", "commit": "abcdef1"}}


def test_gpl_source_without_licence_text_is_refused(tmp_path):
    errs = libcatalog.licence_text_errors([_gpl_set()], tmp_path)
    assert errs and "flipper-fw.txt missing" in errs[0]
    (tmp_path / "flipper-fw.txt").write_text("placeholder", encoding="utf-8")
    errs = libcatalog.licence_text_errors([_gpl_set()], tmp_path)
    assert errs and "not the full GPL-3.0-only licence text" in errs[0]
    assert libcatalog.licence_text_errors([{"prov": {"source": "builtin"}}], tmp_path) == []


_GPL_HEADER = ("                    GNU GENERAL PUBLIC LICENSE\n"
               "                       Version 3, 29 June 2007\n")


@pytest.mark.parametrize("stub", [
    _GPL_HEADER,                                                                   # two-line header
    "GNU GENERAL PUBLIC LICENSE Version 3 -- full text at https://www.gnu.org/licenses/gpl-3.0.txt",
    _GPL_HEADER + "TERMS AND CONDITIONS\n0. Definitions.\nEND OF TERMS AND CONDITIONS\n",  # markers, too short
])
def test_gpl_header_stubs_are_refused(tmp_path, stub):
    (tmp_path / "flipper-fw.txt").write_text(stub, encoding="utf-8")
    errs = libcatalog.licence_text_errors([_gpl_set()], tmp_path)
    assert errs and "not the full GPL-3.0-only licence text" in errs[0]


def _structurally_complete_gpl(order=None) -> str:
    markers = list(libcatalog.COPYLEFT_LICENCE_MARKERS["GPL-3.0-only"])
    if order:
        markers = order(markers)
    filler = "Lorem ipsum terms of the licence body. " * 120
    return "\n\n".join(m + "\n" + filler for m in markers)


def test_long_text_with_markers_out_of_order_is_refused(tmp_path):
    (tmp_path / "flipper-fw.txt").write_text(_structurally_complete_gpl(lambda m: list(reversed(m))),
                                             encoding="utf-8")
    assert libcatalog.licence_text_errors([_gpl_set()], tmp_path)


def test_structurally_complete_gpl_text_is_accepted(tmp_path):
    (tmp_path / "flipper-fw.txt").write_text(_structurally_complete_gpl(), encoding="utf-8")
    assert libcatalog.licence_text_errors([_gpl_set()], tmp_path) == []


_LOCAL_GPL3 = [Path(p) for p in (r"C:\Program Files\Git\usr\share\licenses\libassuan\COPYING",
                                 "/usr/share/common-licenses/GPL-3", "/usr/share/licenses/common/GPL3/license.txt")]


@pytest.mark.skipif(not any(p.is_file() for p in _LOCAL_GPL3), reason="no system copy of the GPL-3.0 text")
def test_real_full_gpl3_text_is_accepted(tmp_path):
    real = next(p for p in _LOCAL_GPL3 if p.is_file())
    (tmp_path / "flipper-fw.txt").write_text(real.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    assert libcatalog.licence_text_errors([_gpl_set()], tmp_path) == []


def test_opt_in_gpl_build_stops_before_writing_anything(tmp_path, monkeypatch):
    sets = [{"id": "ff_tv_x", "cls": "tv", "brand": "X", "label": "X", "keys": {}, "prov": _gpl_set()["prov"]}]
    monkeypatch.setattr(libbuild, "load_existing_universal", lambda d: (list(sets), [], {}))
    src = tmp_path / "universal"
    (src / "LICENSES").mkdir(parents=True)                      # no flipper-fw.txt bundled
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as ei:
        libbuild.main(["--from-universal", str(src), "--out", str(out), "--no-default-excludes"])
    assert "flipper-fw.txt" in str(ei.value)
    assert not (out / "NOTICE.txt").exists() and not (out / "lib").exists()
    assert not (out / "LICENSES").exists(), "a refused build must not leave LICENSES/ behind"


def test_refused_gpl_build_leaves_an_existing_out_folder_untouched(tmp_path, monkeypatch):
    sets = [{"id": "ff_tv_x", "cls": "tv", "brand": "X", "label": "X", "keys": {}, "prov": _gpl_set()["prov"]}]
    monkeypatch.setattr(libbuild, "load_existing_universal", lambda d: (list(sets), [], {}))
    src = tmp_path / "universal"
    (src / "LICENSES").mkdir(parents=True)
    (src / "LICENSES" / "flipper-fw.txt").write_text(_GPL_HEADER, encoding="utf-8")   # header-only stub
    out = tmp_path / "out"
    (out / "LICENSES").mkdir(parents=True)
    (out / "NOTICE.txt").write_text("previous build", encoding="utf-8")
    before = sorted(p.relative_to(out).as_posix() for p in out.rglob("*"))
    with pytest.raises(SystemExit) as ei:
        libbuild.main(["--from-universal", str(src), "--out", str(out), "--no-default-excludes"])
    assert "not the full GPL-3.0-only licence text" in str(ei.value)
    assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*")) == before
    assert (out / "NOTICE.txt").read_text(encoding="utf-8") == "previous build"


def test_accepted_gpl_build_copies_the_staged_licence_text(tmp_path, monkeypatch):
    sets = [{"id": "ff_tv_x", "cls": "tv", "brand": "X", "label": "X", "keys": {"power": {"p": "NEC", "a": 4, "c": 8}},
             "prov": _gpl_set()["prov"]}]
    monkeypatch.setattr(libbuild, "load_existing_universal", lambda d: (list(sets), [], {}))
    calls = []
    monkeypatch.setattr(libbuild.lc, "to_json", lambda s: calls.append("catalog") or [])
    monkeypatch.setattr(libbuild.lc, "provenance_csv", lambda s, e: "")
    monkeypatch.setattr(libbuild, "notice_text", lambda s: "")
    monkeypatch.setattr(libbuild.libpack, "pack", lambda s: b"")
    monkeypatch.setattr(libbuild.libpack, "size_report", lambda s: {})
    monkeypatch.setattr(libbuild.lc, "stats_of", lambda s: {})
    monkeypatch.setattr(libbuild.lc, "sweep", lambda s, c: [])
    src = tmp_path / "universal"
    (src / "LICENSES").mkdir(parents=True)
    full = _structurally_complete_gpl()
    (src / "LICENSES" / "flipper-fw.txt").write_text(full, encoding="utf-8")
    out = tmp_path / "out"
    assert libbuild.main(["--from-universal", str(src), "--out", str(out), "--no-default-excludes"]) == 0
    assert (out / "LICENSES" / "flipper-fw.txt").read_text(encoding="utf-8") == full
    assert calls == ["catalog"]


def test_shipped_library_passes_the_licence_text_check():
    assert libdata.check() == []
    assert not (libdata.LICENSES / "flipper-fw.txt").exists()


# ============================================================ 6. CIS scope notes translated
def test_cis_scope_notes_are_translated_in_every_locale():
    from axoltek.governance import crosswalk as X
    en = json.loads(_read(ROOT / "data/controls/cis-v8.json"))
    scoped = {c["id"]: c["axoltek_scope"] for c in en["controls"] if c.get("axoltek_scope")}
    assert set(scoped) == {"CIS-3", "CIS-5", "CIS-6", "CIS-8", "CIS-9", "CIS-10", "CIS-12"}
    for lang in LOCALES:
        doc = json.loads(_read(ROOT / "data/controls/i18n" / lang / "cis-v8.json"))
        for cid, en_text in scoped.items():
            tr = doc[cid].get("axoltek_scope")
            assert tr and tr != en_text and "\n" not in tr, (lang, cid)
        for cid, entry in doc.items():
            if not cid.startswith("_") and cid not in scoped:
                assert "axoltek_scope" not in entry, (lang, cid)
    assert X.validate_control_sidecars() == []
    X.clear_i18n_cache()
    tx = X.localized_control_text("CIS-Controls-v8", "CIS-9", "de")
    assert tx["axoltek_scope"] == "DMARC, SPF und Filterung"
    assert X.localized_control_text("CIS-Controls-v8", "CIS-9", "en")["axoltek_scope"] == scoped["CIS-9"]


# ============================================================ 7-9. docs consistency
def test_changelog_has_no_stale_cis_statement_and_records_the_close_out():
    t = _read(ROOT / "docs/CHANGELOG.md")
    assert "CIS Controls titles stay" not in t
    head = t[:t.index("### Adaptive defence (Wave 5)")]
    assert "### Milestone 1 close-out" in head


def test_handoff_figures_and_publishing_warning():
    t = _read(ROOT / "docs/ARCHITECTURE-HANDOFF.md")
    assert "`2,157` files scanned" in t and "does **not** check SPDX licence headers" in t
    assert "`4,468` text elements & `502` buttons" in t and "5 pre-existing failures" in t
    assert "### 2.5 Milestone 1 Close-Out" in t and "Gate 1 re-run results" in t
    close_out = t[t.index("### 2.5 Milestone 1 Close-Out"):]
    assert "0 failed" in close_out[:close_out.index("\n## ")]
    pub = t[t.index("### Publishing to a New Public GitHub Organization"):]
    assert "79d96eb" in pub and "Never `git push` the local `main`" in pub
    assert "push `main` (`git push -u origin main`)" not in pub


def test_tutorial_heat_pump_sentence_is_consistent_in_every_language():
    for lang in ("en",) + LOCALES:
        t = _read(ROOT / "docs/axoltek-tutorial" / lang / "infrared.md")
        s = t[t.index("<!-- feature: ir-heat-pump -->"):t.index("<!-- feature: ir-rooms -->")]
        assert "IRremoteESP8266" in s and "v2.9.0" in s, lang
        # one statement about the device engine, then one about the pack builder shipping protocol facts only
        assert s.count("IRremoteESP8266") == 1, lang
    en = _read(ROOT / "docs/axoltek-tutorial/en/infrared.md")
    assert "uses its protocol numbering" in en and "holds only protocol facts" in en
    assert "The frames are built by the IRremoteESP8266 library" not in en

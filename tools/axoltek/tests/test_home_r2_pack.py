# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""v2.9.9 R2 (U0): signed library packs (.axopack), the heat pump / AC candidate catalogue, the install
path (host model of features/home-pack.cpp) and the firmware wiring. Nothing here transmits."""
from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from axoltek.home import bundle, climate_catalog as cc, libcatalog, libdata, libpack, pack as P


@pytest.fixture(scope="module")
def key():
    return P.generate_key()


@pytest.fixture(scope="module")
def der(key):
    return P.public_der(key)


@pytest.fixture(scope="module")
def signed(key):
    return P.build(key=key)


def _dev(der, **kw):
    return P.DeviceModel(der, **kw)


# ============================================================ ship rules
def test_ship_allowlist_has_the_r2_sources_and_rejects_unknown():
    assert bundle.SHIPPABLE_SOURCES["builtin"] == "Apache-2.0"
    assert bundle.SHIPPABLE_SOURCES["axoltek-climate"] == "Apache-2.0"
    assert bundle.SHIPPABLE_SOURCES["tuya-local"] == "MIT"
    assert bundle.SHIPPABLE_SOURCES["ha-irp"] == "MIT"
    assert "flipper-fw" not in bundle.SHIPPABLE_SOURCES
    assert "irremoteesp8266" not in bundle.SHIPPABLE_SOURCES
    for s in ("tuya-local", "ha-irp", "flipper-irdb", "smartir"):
        assert s in bundle.NOTICES and s in bundle.THIRD_PARTY_SOURCES
    assert bundle.source_decision("ha-irp", "MIT", "c63d2b8")[0]
    assert bundle.source_decision("builtin", "Apache-2.0")[0]
    for src, lic, commit in (("irdb-local", "", "abcdef1"), ("user-import", "", ""), ("smartIR", "MIT", "abcdef1"),
                             (None, None, None), ("", "", ""), ("learned", "owner", ""),
                             ("flipper-fw", "GPL-3.0-only", "abcdef1"),
                             ("irremoteesp8266", "LGPL-2.1-only", "8833210"),
                             ("irremoteesp8266", "LGPL-2.1-or-later", "8833210"), ("tuya-local", "MIT", ""),
                             ("flipper-irdb", "CC0-1.0", "nothex!")):
        assert not bundle.source_decision(src, lic, commit)[0], src
    # profiles: an unknown source still never falls through to "ship"
    prof = {"provenance": {"source": "somewhere-else"}}
    assert bundle.ship_decision(prof)[0] is False


def test_every_pack_set_and_source_passes_the_allowlist(signed):
    m = signed["manifest"]
    assert {s["source"] for s in m["sources"]} <= set(bundle.SHIPPABLE_SOURCES)
    for s in m["sources"]:
        assert bundle.source_decision(s["source"], s["licence"], (s["commits"] or [None])[0]
                                      if s["source"] in bundle.THIRD_PARTY_SOURCES else None)[0]
    for s in libpack.unpack(signed["files"]["entries.bin"]):
        src, lic, commit = (s["source"].split("|") + ["", "", ""])[:3]
        assert bundle.source_decision(src, lic, commit if src in bundle.THIRD_PARTY_SOURCES else None)[0]


def test_no_import_only_provenance_in_the_pack(signed):
    prov = signed["files"]["PROVENANCE.csv"].decode("utf-8")
    import csv
    import io
    rows = [r for r in csv.DictReader(io.StringIO(prov)) if r["shipped"] == "yes"]
    assert len(rows) == signed["manifest"]["library"]["sets"]
    for r in rows:
        assert "_Converted_" not in r["file"]
        assert r["source"] not in ("irdb-local", "user-import")
        if r["source"] == "flipper-irdb":
            assert "cc0_verified=True" in r["extra"]


def test_build_refuses_import_only_or_unknown_provenance():
    good = libdata.PROVENANCE.read_text(encoding="utf-8")
    lines = good.splitlines()
    hdr = lines[0].split(",")
    i = next(k for k, ln in enumerate(lines[1:], 1) if ",flipper-irdb," in ln and ln.endswith(",yes,"))
    for bad in (lines[i].replace("flipper-irdb", "irdb-local"),
                lines[i].replace("cc0_verified=True", "cc0_verified=False"),
                re.sub(r",[^,]*\.ir,", ",_Converted_/TVs/x.ir,", lines[i], count=1)):
        text = "\n".join(lines[:i] + [bad] + lines[i + 1:]) + "\n"
        with pytest.raises(P.PackError):
            P.payload(provenance=text)
    assert "source" in hdr


def test_no_security_or_heat_class_and_climate_stays_off_only(signed):
    sets = libpack.unpack(signed["files"]["entries.bin"])
    assert {s["cls"] for s in sets} <= set(libcatalog.LIB_CLASSES)
    for s in sets:
        pc = libcatalog.PROFILE_CLASS[s["cls"]]
        assert pc not in ("heater", "lock", "alarm", "garage", "gate", "security")
        if s["cls"] == "climate_off":            # sweeps / scenes: one discrete OFF frame only
            assert set(s["keys"]) == {"power_off"}
    idx = P.read_index(signed["files"]["index.bin"])
    for r in idx:
        if r["class"] == "climate_off":
            assert r["off_only"]


def test_g_heat_no_toggle_reachable_from_templates(signed):
    """Climate sets in the code library (the only ones sweeps and scenes reach) carry no toggle, no ON and
    no heat key; fans / purifiers carry no heating function."""
    for s in libpack.unpack(signed["files"]["entries.bin"]):
        if s["cls"] == "climate_off":
            assert all(libcatalog.KEY_KIND.get(k) == "discrete_off" for k in s["keys"])
        if s["cls"] in ("fan", "purifier"):
            assert "warmer" not in s["keys"]


# ============================================================ climate catalogue
def test_climate_catalogue_nz_order_and_rules():
    ents = cc.entries()
    brands = [e["brand"] for e in ents]
    assert brands[:4] == ["Panasonic", "Mitsubishi Electric", "Daikin", "Fujitsu"]
    order = libcatalog.NZ_ORDER["climate_off"]
    ranked = [order.index(b) for b in brands if b in order]
    assert ranked == sorted(ranked)              # same NZ order as the Heat pump / AC category
    assert cc.check() == []
    pana = ents[0]["candidates"]
    assert pana[0]["protocol"] == "PANASONIC_AC" and pana[0]["model"] == 6 and pana[0]["model_name"] == "RKR"
    assert [c["model"] for c in pana[:5]] == [6, 3, 2, 4, 5]
    assert ents[1]["candidates"][0]["protocol"] == "MITSUBISHI_AC"
    for e in ents:
        for c in e["candidates"]:
            assert cc.PRODUCT_MIN_C <= c["temp_min"] <= c["temp_max"] <= cc.PRODUCT_MAX_C
            assert {"heat", "cool", "auto", "dry", "fan_only"} <= set(c["features"])
    assert next(e for e in ents if e["brand"] == "Rinnai")["no_engine"]


def test_climate_bin_round_trip_and_golden():
    b = cc.pack()
    back = cc.unpack(b)
    for a, z in zip(cc.entries(), back):
        assert a["brand"] == z["brand"] and a["no_engine"] == z["no_engine"]
        for x, y in zip(a["candidates"], z["candidates"]):
            for k in y:
                assert x[k] == y[k]
    # golden vector: any change to the catalogue or the AXCL format must update this deliberately
    # (M1 close-out: device decode_type_t numbers and engine version 2.9.0 restored, reserved commit word 0)
    assert P.sha256(b) == "9ab1408b46864a4c87b091d41ca7c0166a5d1d242812c6cb3041b472987a4939"
    bad = bytearray(b)
    bad[40] ^= 1
    with pytest.raises(cc.ClimateError):
        cc.unpack(bytes(bad))


def test_climate_rejects_out_of_range_setpoints():
    ents = cc.entries()
    ents[0]["candidates"][0]["temp_max"] = 35
    with pytest.raises(cc.ClimateError):
        cc.pack(ents)


def test_header_parsers_on_a_synthetic_release():
    hdr = "enum decode_type_t {\n UNKNOWN = -1,\n UNUSED = 0,\n RC5,\n RC6,  // (2)\n NEC,\n kLast = NEC,\n};"
    assert cc.parse_decode_types(hdr) == {"UNKNOWN": -1, "UNUSED": 0, "RC5": 1, "RC6": 2, "NEC": 3, "kLast": 3}
    assert cc.parse_enum("enum x_t {\n A = 1,  // a\n B,\n C,\n};", "x_t") == {"A": 1, "B": 2, "C": 3}
    assert cc.parse_temp_constants("const float kFooMinTemp = 16.0;  // C") == {"kFooMinTemp": 16.0}


def test_optional_lgpl_archive_loader_handles_missing_and_present(tmp_path):
    assert cc.load_lgpl_archive(tmp_path / "missing_archive") is None
    arch = cc.load_lgpl_archive()
    if arch is not None:
        assert "vectors" in arch and "decode_type" in arch


# ============================================================ pack format
def test_pack_is_deterministic_and_within_budget(key):
    a, b = P.build(), P.build()
    assert a["manifest_bytes"] == b["manifest_bytes"]
    assert P.to_container(a) == P.to_container(b)
    s = P.build(key=key)
    assert s["shards"] == a["shards"]            # signing changes key_id / signature only
    bud = a["manifest"]["budget"]
    assert bud["installed_fs_bytes"] <= P.MAX_INSTALLED_BYTES
    assert bud["largest_shard"] <= P.SHARD_BYTES
    assert P.HOMEFS_BYTES - bud["peak_fs_bytes_update"] >= P.MIN_FREE_AFTER
    assert len(a["manifest_bytes"]) <= P.MAX_MANIFEST_BYTES
    assert all(len(v) <= P.SHARD_BYTES for v in a["shards"].values())


def test_recorded_size_matches_the_data():
    rec = json.loads(P.SIZE_RECORD.read_text(encoding="utf-8"))
    assert rec == json.loads(json.dumps(P.size_record()))


def test_manifest_golden_vector():
    files = {n: (n * 3).encode() for n in P.PAYLOAD_ORDER}
    m, _ = P.make_manifest("test-pack", "2026.1.2", files, {"library": {"crc32": "00000000"}, "sources": []})
    assert P.sha256(P.canonical(m)) == "55a518055ebd2ebb1a0f7e2c301e97671d4683a0c5b82af34f80a377674c47c7"


def test_container_round_trip_and_signature(signed, der):
    blob = P.to_container(signed)
    p = P.read_container(blob, der)
    assert p["files"] == signed["files"]
    assert p["manifest"]["key_id"] == P.key_id_of(der)
    assert p["manifest"]["climate"]["engine_version"] == cc.ENGINE["version"]
    with pytest.raises(P.PackError):
        P.read_container(blob, P.public_der(P.generate_key()))          # another key
    with pytest.raises(P.PackError):
        P.read_container(P.to_container(P.build()), der)                 # unsigned
    tampered = bytearray(blob)
    tampered[-10] ^= 0x55                                                # last shard byte
    with pytest.raises(P.PackError):
        P.read_container(bytes(tampered), der)
    m2 = json.loads(signed["manifest_bytes"])
    m2["version"] = "2026.12.1"
    forged = dict(signed, manifest=m2, manifest_bytes=P.canonical(m2))
    with pytest.raises(P.PackError):
        P.read_container(P.to_container(forged), der)                    # manifest edited after signing


def test_golden_round_trip_badges(signed):
    g = signed["manifest"]["golden"]
    assert 0 < g["round_trip_ok"] <= g["decoded_keys"]
    assert {"NEC", "Samsung32", "Sony", "RC5", "RC6"} <= set(g["library_tested"])
    assert not set(g["library_tested"]) & set(g["unverified"])


def test_index_points_at_brand_ranges(signed):
    sets = libpack.unpack(signed["files"]["entries.bin"])
    clim = cc.unpack(signed["files"]["climate.bin"])
    for r in P.read_index(signed["files"]["index.bin"]):
        if r["class"] == "climate":
            assert clim[r["first"]]["brand"] == r["brand"]
        else:
            rng = sets[r["first"]:r["first"] + r["count"]]
            assert rng and all(s["brand"] == r["brand"] and s["cls"] == r["class"] for s in rng)


def test_notice_carries_every_licence(signed):
    n = signed["files"]["NOTICE.txt"].decode("utf-8")
    for src in signed["manifest"]["sources"]:
        if src["source"] != "builtin":
            assert f"[{libcatalog.notice_label(src['source'])}]" in n
    assert "[axoltek-climate]" in n and "Apache-2.0" in n
    assert "MIT" in n and "CC0" in n
    assert "GPL-3.0" not in n and "LGPL-2.1" not in n
    assert "GNU GENERAL PUBLIC LICENSE" not in n
    assert "GNU LESSER GENERAL PUBLIC LICENSE" not in n


def test_manifest_rules_reject_hostile_ids(signed):
    m = json.loads(signed["manifest_bytes"])
    for bad in ("../x", ".hidden", "a/b", "x" * 30, ""):
        m2 = json.loads(json.dumps(m))
        m2["files"][0]["shards"][0]["id"] = bad
        with pytest.raises(P.PackError):
            P.check_manifest(m2)
    with pytest.raises(P.PackError):
        P.make_manifest("Bad Name", "2026.1.1", signed["files"], {"library": {"crc32": "0"}, "sources": []})
    with pytest.raises(P.PackError):
        P.make_manifest("ok", "v1", signed["files"], {"library": {"crc32": "0"}, "sources": []})


# ============================================================ install path (host model of home-pack.cpp)
def test_install_then_delta_update_keeps_unchanged_shards(signed, der, key):
    d = _dev(der)
    assert P.install(d.handle, signed)["status"] == "ok"
    assert d.installed_files("nz-core") == signed["files"]
    lst = d.handle({"cmd": "pack_list"})
    row = lst["packs"][0]
    assert row["version"] == P.NZ_CORE_VERSION and row["key_id"] == P.key_id_of(der)
    newer = P.build(version="2026.12.1", key=key, prev_version=P.NZ_CORE_VERSION)
    ops = []
    r = P.install(lambda q: (ops.append(q.get("op")), d.handle(q))[1], newer, row["shards"])
    assert r == {"status": "ok", "installed": "nz-core", "version": "2026.12.1"}
    assert ops.count("keep") == len(P.shard_list(newer["manifest"]))     # same payload: nothing re-sent
    assert not [k for k in d.fs if k.startswith((P.STAGING_ROOT, P.OLD_ROOT))]


def test_device_refusals(signed, der):
    plan = P.install_plan(signed)
    # no release key compiled in
    assert _dev(None).handle(plan[0])["status"] == "no_release_key"
    # serial only
    assert _dev(der).handle(plan[0], from_serial=False)["status"] == "serial_only"
    # another key
    assert P.install(_dev(P.public_der(P.generate_key())).handle, signed)["status"] == "bad_signature"
    # older firmware
    assert P.install(_dev(der, fw="2.9.8").handle, signed)["status"] == "needs_newer_firmware"
    # not enough room for the peak
    d = _dev(der, used=P.HOMEFS_BYTES - 700 * 1024)
    assert P.install(d.handle, signed)["status"] == "no_space"
    assert not d.fs
    # corrupted shard chunk: hash mismatch, staging discarded
    d = _dev(der)
    bad = [dict(q) for q in plan]
    k = next(i for i, q in enumerate(bad) if q.get("shard") == 2 and q.get("last"))
    raw = bytearray(base64.b64decode(bad[k]["chunk_b64"]))
    raw[0] ^= 1
    bad[k]["chunk_b64"] = base64.b64encode(bytes(raw)).decode()
    st = None
    for q in bad:
        st = d.handle(q)
        if st["status"] != "ok":
            break
    assert st["status"] == "sha256_mismatch" and not d.fs
    # out of order shard
    d = _dev(der)
    for q in plan[:8]:
        d.handle(q)
    skip = next(q for q in plan if q.get("shard") == 3 and q.get("seq") == 0)
    assert d.handle(skip)["status"] == "shard_out_of_order"
    # commit before all shards
    d = _dev(der)
    for q in plan:
        if q.get("op") == "put" and q.get("shard") is not None:
            break
        d.handle(q)
    assert d.handle({"cmd": "pack_install", "op": "commit"})["status"] == "incomplete"
    # name in begin differs from the signed manifest
    d = _dev(der)
    p0 = dict(plan[0], name="other")
    assert d.handle(p0)["status"] == "ok"
    st = None
    for q in plan[1:]:
        st = d.handle(q)
        if st["status"] != "ok" or "shards" in st:
            break
    assert st["status"] == "name_mismatch"
    # unsigned packs never leave the PC
    with pytest.raises(P.PackError):
        P.install_plan(P.build())


@pytest.mark.parametrize("step", ["after_old", "after_new"])
def test_power_loss_during_commit_keeps_a_usable_pack(signed, der, key, step):
    d = _dev(der)
    assert P.install(d.handle, signed)["status"] == "ok"
    newer = P.build(version="2026.12.1", key=key)
    d.crash_at = step
    r = P.install(d.handle, newer)
    assert r["status"] == "power_lost"
    d.crash_at = ""
    d.active = False                              # reboot: the PSRAM install state is gone
    rows = d.handle({"cmd": "pack_list"})["packs"]
    assert len(rows) == 1
    assert rows[0]["version"] == ("2026.11.21" if step == "after_old" else "2026.12.1")
    assert d.installed_files("nz-core") == signed["files"]
    assert not [k for k in d.fs if k.startswith(P.OLD_ROOT)]


def test_remove_and_abort(signed, der):
    d = _dev(der)
    P.install(d.handle, signed)
    assert d.handle({"cmd": "pack_remove", "name": "../x"})["status"] == "not_found"
    assert d.handle({"cmd": "pack_remove", "name": "nz-core"})["status"] == "ok"
    assert not d.fs
    plan = P.install_plan(signed)
    for q in plan[:4]:
        d.handle(q)
    assert d.handle({"cmd": "pack_remove", "name": "nz-core"})["status"] == "busy"
    assert d.handle({"cmd": "pack_install", "op": "abort"})["status"] == "ok"
    assert not d.fs


# ============================================================ firmware wiring


def test_release_key_is_read_from_the_platform_data_not_the_firmware(der, tmp_path):
    assert not hasattr(P, "render_key_header") and not hasattr(P, "HEADER_PATH")
    f = tmp_path / "release-public.spki.b64"
    f.write_text(base64.b64encode(der).decode("ascii") + "\n", encoding="ascii")
    assert P.release_key(f) == der
    assert P.release_key(tmp_path / "missing.b64") is None


def test_no_personal_context_in_r2_sources():
    texts = [(libdata.ROOT / "tools/axoltek/home/pack.py").read_text(encoding="utf-8"),
             (libdata.ROOT / "tools/axoltek/home/climate_catalog.py").read_text(encoding="utf-8")]
    _assert_no_personal_context(texts, libdata.ROOT)


def _private_leak_patterns(root):
    """Personal words live only in the maintainer's git-ignored deny-list, never in this file."""
    path = Path(os.environ.get("AXOLTEK_LEAK_PATTERNS_FILE") or (Path(root) / ".local-audit" / "leak-patterns.txt"))
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#") or "\t" not in line:
            continue
        try:
            out.append(re.compile(line.split("\t", 1)[1].strip(), re.I))
        except re.error:
            continue
    return out


_GENERIC_PERSONAL = re.compile(r"\b(owner's|my (?:family|home|house)|@(?:gmail|hotmail|outlook|yahoo)\.com)\b", re.I)


def _assert_no_personal_context(texts, root):
    pats = _private_leak_patterns(root)
    for t in texts:
        assert not _GENERIC_PERSONAL.search(t)
        for rx in pats:
            assert not rx.search(t), "private deny-list pattern matched (value not shown)"

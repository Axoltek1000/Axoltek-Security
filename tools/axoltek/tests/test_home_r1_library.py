# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""v2.9.8 R1 data stage: categorised universal-remote library (platform side).

Converters (Flipper universal / Flipper-IRDB / community JSON / HA tables), raw -> decoded IR,
licence filtering (ship allowlist, CC0 cutoff classification), safety rules (climate OFF-only, no
heat in fans) and the AXLB binary library format.
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from axoltek.home import bundle, codelib, import_haip, import_smartir, ircodes, irdecode, irframes, libcatalog as lc
from axoltek.home import libpack


def _frame(proto, a, c):
    p, b, d = ircodes.encode(proto, a, c)
    return (p, b, d), irframes.encode_frame(p, b, d)


def _prov(src="ha-irp", **kw):
    return lc.provenance(src, kw.pop("file", "x/y.ir"), kw.pop("commit", "abcdef1234567"), **kw)


# ============================================================ raw -> decoded
@pytest.mark.parametrize("proto,a,c", [("NEC", 4, 8), ("NEC", 0xC7EA, 0x17), ("Samsung32", 7, 2), ("Sony", 1, 21),
                                       ("Sony", 0x1A, 0x15), ("RC5", 0, 12), ("RC6", 0, 12), ("Kaseikyo48", 8, 0x3D),
                                       ("Sharp", 1, 0x16), ("JVC", 3, 0x17), ("LG28", 0x88, 0xC005), ("RCA", 0xF, 0x54)])
def test_decode_round_trips_every_device_protocol(proto, a, c):
    want, e = _frame(proto, a, c)
    p, b, d = want
    rpt = irframes.encode_frame(p, b, d, 1)
    assert irdecode.decode(e) == want
    assert irdecode.decode(e + [40000] + rpt) == want


def test_decode_tolerates_capture_jitter():
    want, e = _frame("NEC", 0x04, 0x08)
    jit = [x + (37 if i % 3 else -41) for i, x in enumerate(e)]
    assert irdecode.decode(jit) == want


def test_decode_never_merges_different_frames():
    _, a = _frame("NEC", 4, 8)
    _, b = _frame("NEC", 4, 9)
    assert irdecode.decode(a + [40000] + b) is None          # two different keys: stays raw


def test_decode_leaves_climate_frames_raw():
    off = lc.coolix_edges(0xB27BE0)
    assert len(off) == 199 and irdecode.decode(off) is None
    assert lc.edges_code(off, 38000, "climate_off") == {"raw": off, "carrier": 38000}


def test_raw_code_limits():
    with pytest.raises(ircodes.CodeError):
        lc.edges_code([500] * 601, 38000, "tv")              # > 512 edges for a non-climate class
    assert lc.is_raw(lc.edges_code([500] * 601, 38000, "climate_off"))


# ============================================================ Broadlink packets
def test_broadlink_trailing_gap_and_padding():
    want, e = _frame("NEC", 4, 8)
    body = bytearray()
    for x in e:
        v = int(round(x / import_smartir.BROADLINK_TICK_US))
        body += bytes([v]) if v < 256 else bytes([0, v >> 8, v & 0xFF])
    body += bytes([0x00, 0x0D, 0x05]) + bytes(12)            # long final gap, then zero padding
    pkt = bytes([0x26, 0, len(body) & 0xFF, len(body) >> 8]) + bytes(body)
    edges = import_smartir.broadlink_to_edges(base64.b64encode(pkt).decode())
    assert irdecode.decode(edges) == want
    # the classic exporter form (explicit terminator) still parses
    assert irdecode.decode(import_smartir.broadlink_to_edges(import_smartir.edges_to_broadlink(e))) == want


# ============================================================ HA tables (ast only)
HA_OK = '''
from enum import IntEnum
ADDR = 0xFB04
class LGTVCode(IntEnum):
    POWER = 0x08
    VOLUME_UP = 0x02
    NAV_UP = 0x40
    def to_command(self, repeat_count: int = 0):
        """doc"""
        return NECCommand(address=ADDR, command=self.value, repeat_count=repeat_count)
class Computed(IntEnum):
    POWER = 1
    def to_command(self):
        return _to_command(bytes(self.value))
class Pre(IntEnum):
    POWER = 1
    def to_command(self):
        return PioneerCommand(address=1, command=self.value, preamble_address=2)
'''


def test_haip_tables_are_parsed_not_executed(tmp_path):
    marker = tmp_path / "ran"
    src = f"open({str(marker)!r}, 'w').write('x')\nraise SystemExit(3)\n" + HA_OK
    tables, warns = import_haip.parse_source(src)
    assert not marker.exists()
    assert [t["enum"] for t in tables] == ["LGTVCode"]
    assert tables[0]["codes"]["POWER"] == ircodes.encode("NEC", 0x04, 0x08)    # 0xFB04 = 0x04 + inverse
    assert len(warns) == 2


def test_haip_rejects_odd_shapes():
    bad = "class X:\n    A = 1\n    def to_command(self):\n        return NECCommand(address=foo(), command=self.value)\n"
    assert import_haip.parse_source(bad)[0] == []
    assert import_haip.parse_source("def (:")[0] == []
    assert import_haip.parse_source("x" * (300 * 1024))[1] == ["file too large"]


def test_haip_class_map_excludes_heat_and_unlisted_files():
    assert lc.haip_class("infrared_protocols/codes/samsung/tv.py") == ("tv", "Samsung")
    assert lc.haip_class("infrared_protocols/codes/generic/led/generic_24_key.py") == ("light", "Generic LED")
    for heat in ("codes/dyson/am09.py", "codes/hob2hood/hood.py", "codes/alpha_bidet/jx2.py", "codes/generic/led/base.py"):
        assert lc.haip_class("infrared_protocols/" + heat) is None


def test_haip_climate_off_from_constants():
    lg = "_OFF_FRAME = 0x88C0051\n"
    cx = "class CoolixCode(IntEnum):\n    POWER_OFF = 0xB27BE0\n    SWING_TOGGLE = 0xB26BE0\n"
    sets = lc.haip_climate_off({"infrared_protocols/commands/lg_ac.py": lg,
                                "infrared_protocols/codes/coolix/climate.py": cx}, "c63d2b8e00fc")
    assert [list(s["keys"]) for s in sets] == [["power_off"], ["power_off"]]
    assert sets[0]["keys"]["power_off"] == {"proto": "LG28", "bits": 28, "data": 0x88C0051}
    assert all(lc.ship_set(s)[0] for s in sets)


# ============================================================ key names / converters
def test_key_names_are_exact_never_substring():
    assert lc.lib_key("Power") == "power" and lc.lib_key("Off") == "power_off" and lc.lib_key("ON") == "power_on"
    assert lc.lib_key("Vol_dn") == "vol_down" and lc.lib_key("Ch_next") == "ch_up" and lc.lib_key("FanPower+") == "speed_up"
    for n in ("Off_timer", "On_timer", "Heat_hi", "Cool_lo", "Dh"):
        assert lc.lib_key(n) not in ("power_off", "power_on", "power")
    # v2.9.8: the extra keys are appended to codelib.KEYS (device key ids), so the two are equal.
    assert lc.LIB_KEYS == tuple(codelib.KEYS) and codelib.KEYS[-len(lc.EXTRA_KEYS):] == lc.EXTRA_KEYS


def _ir(*entries):
    out = ["Filetype: IR library file", "Version: 1"]
    for name, body in entries:
        out += ["#", f"name: {name}"] + body
    return "\n".join(out) + "\n"


def _parsed(proto, a, c):
    return ["type: parsed", f"protocol: {proto}", f"address: {a:02X} 00 00 00", f"command: {c:02X} 00 00 00"]


def _raw(edges):
    return ["type: raw", "frequency: 38000", "duty_cycle: 0.33", "data: " + " ".join(map(str, edges))]


def test_flipper_universal_groups_and_decodes():
    _, nec = _frame("NEC", 0x40, 0x12)
    text = _ir(("Power", _parsed("SIRC", 1, 0x15)), ("Vol_up", _parsed("SIRC", 1, 0x12)),
               ("Power", _raw(nec)), ("Mute", _parsed("Kaseikyo", 1, 2)))
    st = {}
    sets = lc.from_flipper_universal(text, "tv", _prov("flipper-fw"), st)
    assert len(sets) == 2 and sets[0]["brand"] == lc.OTHER_BRAND and sets[0]["label"] == "TV code 1"
    assert sets[1]["keys"]["power"] == {"proto": "NEC", "bits": 32, "data": ircodes.encode("NEC", 0x40, 0x12)[2]}
    assert st["keys_undecodable"] == 1                          # Flipper Kaseikyo layout is not reproduced


def test_ac_universal_keeps_only_off_frames():
    off = lc.coolix_edges(0xB27BE0)
    text = _ir(("Off", _raw(off)), ("Cool_hi", _raw(off[:-2] + [600, 600])), ("Heat_hi", _raw(off[:51])),
               ("Off", _raw(off[:101])), ("Heat_lo", _raw(off[:53])))
    st = {}
    sets = lc.from_flipper_universal(text, "climate_off", _prov("flipper-fw"), st)
    assert [list(s["keys"]) for s in sets] == [["power_off"], ["power_off"]]
    assert st["climate_non_off_dropped"] == 3
    assert all(s["label"].startswith("Heat pump code") for s in sets)


def test_climate_toggle_is_not_an_off():
    text = _ir(("On_off", _raw(lc.coolix_edges(0xB2BF40))), ("Up_temp", _raw(lc.coolix_edges(0xB2BF50))))
    s = lc.from_flipper_file(text, "climate_off", "Panasonic", "CS-UE12", _prov("flipper-irdb", cc0_verified=True))[0]
    assert s["keys"] == {} and lc.ship_set(s) == (False, "no usable keys")


def test_smartir_media_climate_and_toggle_detection():
    _, on = _frame("Samsung32", 7, 2)
    b = import_smartir.edges_to_broadlink(on)
    doc = {"manufacturer": "Samsung", "supportedModels": ["UE40"], "commandsEncoding": "Base64",
           "commands": {"on": b, "off": b, "volumeUp": import_smartir.edges_to_broadlink(_frame("Samsung32", 7, 7)[1])}}
    s = lc.from_smartir(doc, "media_player", _prov("smartir"))[0]
    assert s["cls"] == "tv" and list(s["keys"]) == ["power", "vol_up"] and s["test"] == "power"
    clim = {"manufacturer": "Daikin", "commandsEncoding": "Base64",
            "commands": {"off": import_smartir.edges_to_broadlink(lc.coolix_edges(0xB27BE0)),
                         "heat": {"auto": {"21": b}}, "cool": {"auto": {"21": b}}}}
    c = lc.from_smartir(clim, "climate", _prov("smartir"))[0]
    assert c["cls"] == "climate_off" and list(c["keys"]) == ["power_off"] and lc.ship_set(c)[0]
    same = dict(clim, commands={"on": b, "off": b})
    assert lc.from_smartir(same, "climate", _prov("smartir"))[0]["keys"] == {}
    assert lc.smartir_media_class("Yamaha") == "av" and lc.smartir_media_class("Epson") == "projector"
    with pytest.raises(ValueError):
        lc.from_smartir(dict(doc, commandsEncoding="Raw", supportedController="Xiaomi"), "media_player", _prov("smartir"))


def test_rf_packets_in_json_are_rejected():
    rf = base64.b64encode(bytes([0xB2, 0, 4, 0, 1, 2, 3, 4])).decode()
    doc = {"manufacturer": "Westinghouse", "commandsEncoding": "Base64", "commands": {"off": rf, "default": {"low": rf}}}
    s = lc.from_smartir(doc, "fan", _prov("smartir"))[0]
    assert s["keys"] == {}


# ============================================================ ship decision (per set)
def _set(cls="tv", src="ha-irp", brand="Samsung", **prov):
    _, e = _frame("Samsung32", 7, 2)
    return lc.make_set(cls, brand, "", {"power": lc.edges_code(e, 38000, cls)}, _prov(src, **prov))


def test_ship_set_allowlist_and_provenance():
    assert lc.ship_set(_set()) == (True, "MIT")
    assert not lc.ship_set(_set(src="flipper-fw"))[0]
    assert "excluded" in lc.ship_set(_set(src="flipper-fw"))[1]
    assert lc.ship_set(_set(src="flipper-fw"), exclude_licences=())[0]
    s = _set()
    s["prov"]["source"] = "irdb-local"
    assert not lc.ship_set(s)[0]
    s["prov"]["source"] = "mystery"
    assert "allowlist" in lc.ship_set(s)[1]
    s = _set()
    s["prov"]["licence"] = "GPL-2.0-only"
    assert "licence" in lc.ship_set(s)[1]
    assert "commit" in lc.ship_set(_set(commit=""))[1]
    assert "2319685" in lc.ship_set(_set(src="flipper-irdb"))[1]
    assert lc.ship_set(_set(src="flipper-irdb", cc0_verified=True))[0]


def test_ship_set_safety_rules():
    s = _set(cls="fan", brand="Dyson")
    s["raw_names"] = ["Power", "Heat_up"]
    assert "G-HEAT" in lc.ship_set(s)[1]
    s = _set(cls="climate_off")
    assert s["keys"] == {}                                       # make_set drops everything but OFF
    s["keys"] = {"power_off": s.get("keys", {}).get("x") or {"proto": "NEC", "bits": 32, "data": 1},
                 "power_on": {"proto": "NEC", "bits": 32, "data": 2}}
    s["test"] = "power_off"
    assert "exactly one discrete OFF" in lc.ship_set(s)[1]
    s = _set()
    s["cls"] = "heater"
    assert not lc.ship_set(s)[0]


def test_bundle_ship_decision_rejects_unknown_sources():
    p = codelib.set_to_profile("samsung_tv_1", "tv1")
    assert bundle.ship_decision(p)[0]
    for src, lic, ok in (("ha-irp", "MIT", True), ("host-gen", "Apache-2.0", True),
                         ("flipper-fw", "GPL-3.0-only", False), ("ha-irp", "GPL-2.0-only", False),
                         ("irdb-local", "x", False), ("user-import", "x", False), ("smartir", "MIT", True)):
        p["provenance"] = {"source": src, "licence": lic}
        assert bundle.ship_decision(p)[0] is ok, src
    p["provenance"] = {"source": "mystery", "licence": "MIT"}
    assert bundle.ship_decision(p)[0] is False
    p["provenance"] = {"licence": "MIT"}
    assert bundle.ship_decision(p)[0] is False


# ============================================================ CC0 cutoff classification
def test_classify_irdb_tree_rules():
    head = {"TVs/A/new.ir": "b1", "TVs/A/old.ir": "b2", "TVs/A/copy.ir": "b3", "TVs/A/moved.ir": "b4",
            "_Converted_/x.ir": "b5", "TVs/A/side.ir": "b6", "README.md": "b7"}
    created = {"TVs/A/new.ir": "c_new", "TVs/A/side.ir": "c_side"}
    v = bundle.classify_irdb_tree(head, pre_paths={"TVs/A/old.ir", "Old/moved_src.ir"}, pre_blobs={"b3"},
                                  renames={"TVs/A/moved.ir": "Old/moved_src.ir"}, created=lambda p: created.get(p, ""),
                                  is_descendant=lambda c, base: c == "c_new")
    assert {p for p, r in v.items() if r["cc0"]} == {"TVs/A/new.ir"}
    assert "README.md" not in v
    assert "before 2319685" in v["TVs/A/side.ir"]["reason"] and "converted" in v["_Converted_/x.ir"]["reason"]
    assert "renamed" in v["TVs/A/moved.ir"]["reason"] and "content" in v["TVs/A/copy.ir"]["reason"]


@pytest.mark.skipif(shutil.which("git") is None, reason="git not available")
def test_classify_irdb_clone_on_a_real_history(tmp_path, monkeypatch):
    r = tmp_path / "irdb"
    r.mkdir()

    def git(*a):
        return subprocess.run(["git", "-C", str(r), "-c", "user.name=t", "-c", "user.email=t@t", "-c",
                               "commit.gpgsign=false", *a], capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q")
    (r / "TVs").mkdir()
    (r / "TVs" / "old.ir").write_text("Filetype: IR signals file\nVersion: 1\n# old\n")
    git("add", ".")
    git("commit", "-q", "-m", "pre")
    (r / "LICENSE").write_text("CC0")
    git("add", ".")
    git("commit", "-q", "-m", "relicence")
    cut = git("rev-parse", "HEAD")
    # distinct content (a near-copy of an old file would be caught by copy detection, on purpose)
    (r / "TVs" / "new.ir").write_text("".join(f"name: K{i}\ntype: parsed\nprotocol: NEC\n" for i in range(9)))
    (r / "TVs" / "old.ir").write_text("Filetype: IR signals file\nVersion: 1\n# old, edited later\n")
    (r / "TVs" / "copy.ir").write_text("Filetype: IR signals file\nVersion: 1\n# old\n")   # same blob as pre
    git("add", ".")
    git("commit", "-q", "-m", "post")
    monkeypatch.setattr(bundle, "FLIPPER_IRDB_CC0_FROM", cut)
    v = bundle.classify_irdb_clone(r)
    assert v["TVs/new.ir"]["cc0"] and v["TVs/new.ir"]["created"]
    assert not v["TVs/old.ir"]["cc0"] and not v["TVs/copy.ir"]["cc0"]
    assert "existed before" in v["TVs/old.ir"]["reason"]          # edited after the cutoff: still excluded


# ============================================================ catalogue order / sweep
def test_build_orders_nz_first_and_dedupes():
    def tv(brand, src, a, c, **kw):
        _, e = _frame("NEC", a, c)
        return lc.make_set("tv", brand, "m", {"power": lc.edges_code(e, 38000, "tv")}, _prov(src, **kw))

    sets = [tv("", "flipper-irdb", 1, 1, cc0_verified=True), tv("Akai", "smartir", 2, 2),
            tv("Zenith", "smartir", 3, 3), tv("Sony", "ha-irp", 4, 4),
            tv("samsung", "flipper-irdb", 5, 5, cc0_verified=True), tv("Samsung", "ha-irp", 5, 5),
            tv("", "smartir", 4, 4), tv("", "flipper-fw", 9, 9), tv("Bogus", "user-import", 6, 6)]
    st = {}
    out, exc = lc.build(sets, st)
    assert [s["brand"] for s in out] == ["Samsung", "Sony", "Akai", "Zenith", lc.OTHER_BRAND]
    assert out[0]["prov"]["source"] == "ha-irp"                  # better source wins a duplicate
    assert st == {"dup_sets_dropped": 1, "brandless_redundant_dropped": 1}
    assert {e["source"] for e in exc} == {"flipper-fw", "user-import"}
    assert len({s["id"] for s in out}) == len(out) and all(len(s["id"]) <= 32 for s in out)
    assert [x["brand"] for x in lc.sweep(out, "tv")] == ["Samsung", "Sony", "Akai", "Zenith", lc.OTHER_BRAND]


def test_builtin_sets_lead_and_keep_their_ids():
    out, exc = lc.build(lc.from_builtin())
    assert not exc and {s["id"] for s in out} == {s["id"] for s in codelib.SETS}
    assert out[0]["id"] == "samsung_tv_1"


def test_notices_and_provenance_name_every_source():
    out, exc = lc.build([
        _set(src="flipper-irdb", cc0_verified=True),
        _set(src="smartir", brand="LG"),
        _set(src="flipper-fw", brand="Sony"),
        _set(src="mystery", brand="X"),
    ])
    n = lc.notices(out)
    assert "CC0-1.0" in n and "MIT" in n and "mit-community.txt" in n and "GPL-3.0" not in n
    assert "smartir" not in n.lower()                    # v2.9.8 review: the upstream name is never shown
    csv = lc.provenance_csv(out, exc)
    assert csv.count("\n") == 5 and ",no," in csv and "abcdef1234567" in csv


# ============================================================ AXLB binary library
def _lib():
    sets = lc.from_builtin() + lc.haip_climate_off(
        {"infrared_protocols/codes/coolix/climate.py": "class C:\n    POWER_OFF = 0xB27BE0\n"}, "c63d2b8e00fc")
    _, e = _frame("Pioneer", 0xA5, 0x1C)
    sets.append(lc.make_set("av", "Pioneer", "VSX", {"power": lc.edges_code(e, 40000, "av")}, _prov("ha-irp")))
    return lc.build(sets)[0]


def test_libpack_round_trip():
    sets = _lib()
    blob = libpack.pack(sets)
    back = libpack.unpack(blob)
    assert len(back) == len(sets)
    for a, b in zip(sets, back):
        assert (a["cls"], a["brand"], a["label"], a["test"]) == (b["cls"], b["brand"], b["label"], b["test"])
        assert a["keys"] == b["keys"]
    clim = [b for b in back if b["cls"] == "climate_off"]
    assert clim and all(list(b["keys"]) == ["power_off"] for b in clim)
    assert back[0]["source"].startswith("builtin|Apache-2.0")


def test_libpack_rejects_tampering():
    blob = bytearray(libpack.pack(_lib()))
    with pytest.raises(libpack.LibPackError):
        libpack.unpack(bytes(blob[:-1]))
    blob[-1] ^= 1
    with pytest.raises(libpack.LibPackError):
        libpack.unpack(bytes(blob))
    with pytest.raises(libpack.LibPackError):
        libpack.unpack(b"NOPE" + bytes(40))


def test_libpack_size_report_adds_up():
    sets = _lib()
    r = libpack.size_report(sets)
    parts = ("header", "class_index", "brand_table", "source_table", "set_records", "key_records", "strings", "raw_area")
    assert sum(r[p] for p in parts) == r["total_bytes"] == len(libpack.pack(sets))
    assert r["decoded_keys"] + r["raw_keys"] == r["keys"] and r["raw_keys"] == 1
    assert set(r["per_class_files"]) == {s["cls"] for s in sets}


def test_catalog_json_is_schema_shaped():
    js = lc.to_json(_lib())
    json.dumps(js)
    c = next(x for x in js if x["class"] == "climate_off")
    assert c["profile_class"] == "climate" and c["keys"]["power_off"]["code_kind"] == "discrete_off"
    assert "raw_b64" in c["keys"]["power_off"]

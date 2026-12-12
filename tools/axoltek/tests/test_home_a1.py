# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Smart Home Assist release A1 (firmware v2.9.6): acceptance tests from
Smart Home Assist design (Wave A) for IR01, IR02/IR06, IR04, IR05, IR08, IR25.

* Unit (Python): schema, importers (Flipper .ir, Pronto, LIRC, IRDB CSV, climate JSON / Broadlink)
  round-trip fixtures, provenance filter (pre-2319685 Flipper-IRDB and IRDB data never shipped),
  packed RAW round trip, chunked home_put rejects bad SHA-256 and partial uploads.
* Host frame tests: IR01 stitching of Daikin / Mitsubishi / Panasonic climate frames through a
  model of the RMT receiver (tests/test_home_a1_ir_frames is folded in here).
* Firmware source tests: climate capture in PSRAM, Find-my-code never auto-advances and every send
  is a physical press with an explicit YES / NO (default NO), no G-HEAT find sets, LEFT-side text.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import random
import re
from pathlib import Path

import pytest

import gui_server
from axoltek.home import (bundle, codelib, import_common, import_flipper, import_irdb_csv, import_lirc,
                          import_pronto, import_smartir, importers, ircodes, irframes, menu_manifest, rawpack,
                          schema, txgate, upload)
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]
LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")


# ============================================================================ protocol table parity


def test_send_only_protocols_encode_and_are_not_mistaken():
    for proto, addr, cmd in (("Pioneer", 0x25, 0x18), ("Denon", 2, 0x5A), ("LegoPF", 0, 0x1234),
                             ("NECext", 0xC7EA, 0x1234)):
        p, bits, data = ircodes.encode(proto, addr, cmd)
        train = irframes.encode_frame(p, bits, data)
        assert len(train) % 2 == 1 and all(1 <= x <= 65535 for x in train)
    # NECext with an inverse-checked command is the same air frame as NEC (decodes as NEC)
    assert ircodes.encode("NECext", 0xC7EA, 0xE817)[0] == "NEC"


# ============================================================================ IR01 stitching
def _pd(hdr, nbits, mark, one, zero, seed):
    rnd = random.Random(seed)
    t = list(hdr)
    for _ in range(nbits):
        t += [mark, one if rnd.random() < 0.5 else zero]
    return t + [mark]


IDLE = 20000


def test_daikin_three_sections_are_captured_as_one_frame():
    pre = _pd([], 5, 430, 1280, 430, 1)                              # 5-bit preamble
    s1 = _pd([3500, 1700], 64, 430, 1280, 430, 2)
    s2 = _pd([3500, 1700], 64, 430, 1280, 430, 3)
    s3 = _pd([3500, 1700], 152, 430, 1280, 430, 4)
    train = pre + [25000] + s1 + [29000] + s2 + [29000] + s3
    edges, sections, gaps = irframes.simulate_rmt_capture(train, IDLE)
    assert sections == 4
    assert len(edges) == len(train)                                   # every edge kept, nothing clipped
    assert edges == train                                             # gaps stored verbatim as spaces
    assert gaps[1:] == [25000, 29000, 29000]
    assert len(edges) > 512                                           # would have been clipped before A1


def test_mitsubishi_two_by_144_bits_is_one_frame_of_more_than_512_edges():
    f = _pd([3400, 1750], 144, 450, 1300, 420, 7)
    train = f + [17100] + f                                           # repeat gap < idle: one RX callback
    edges, sections, _ = irframes.simulate_rmt_capture(train, IDLE)
    assert sections == 1 and edges == train and len(edges) == 583


def test_panasonic_ac_two_parts_with_10ms_gap():
    train = _pd([3456, 1728], 64, 432, 1296, 432, 8) + [10000] + _pd([3456, 1728], 152, 432, 1296, 432, 9)
    edges, sections, _ = irframes.simulate_rmt_capture(train, IDLE)
    assert sections == 1 and edges == train


def test_held_button_repeat_is_not_a_section_and_far_gap_is_not_joined():
    f = _pd([3000, 3000], 40, 500, 1500, 500, 11)
    edges, sections, _ = irframes.simulate_rmt_capture(f + [60000] + f, IDLE)
    assert sections == 1 and edges == f                               # a repeat of section 1
    g = _pd([3000, 3000], 30, 500, 1500, 500, 12)
    edges, sections, _ = irframes.simulate_rmt_capture(f + [200000] + g, IDLE)
    assert sections == 1 and edges == f                               # 200 ms > the 150 ms window


def test_stitch_caps_sections_and_edges():
    parts = [_pd([3500, 1700], 40, 430, 1280, 430, 20 + i) for i in range(6)]
    train = []
    for i, p in enumerate(parts):
        train += ([30000] if i else []) + p
    _edges, sections, _ = irframes.simulate_rmt_capture(train, IDLE)
    assert sections == irframes.C["IR_MAX_SECTIONS"]
    big = _pd([3500, 1700], 500, 430, 1280, 430, 30)                  # 1003 edges
    edges, sections, _ = irframes.simulate_rmt_capture(big + [30000] + big, IDLE)
    assert sections == 1 and len(edges) <= 1536                       # second part would not fit
    assert irframes.stitch_append([1], [1, 2], 100, 10) is None       # odd-length rule
    assert irframes.stitch_append([5, 6, 7], [1], 70000, 10)[3] == 65535   # gap clamped to 16 bits


def test_stitch_gap_from_callback_times():
    # done = end + idle; start of the next = done2 - idle - len2 -> gap = done2 - len2 - done1
    end1, gap, len2 = 1_000_000, 29_000, 50_000
    done1, done2 = end1 + IDLE, end1 + gap + len2 + IDLE
    assert irframes.stitch_gap_us(done1, done2, len2) == gap
    assert irframes.stitch_gap_us(done2, done1, len2) == -1
    assert irframes.stitch_joinable(150_000) and not irframes.stitch_joinable(150_001)


# ============================================================================ packed RAW


def test_rawpack_round_trip_and_strictness():
    rnd = random.Random(5)
    for n in (1, 3, 583, 1536):
        e = [rnd.randint(1, 65535) for _ in range(n)]
        assert rawpack.unpack(rawpack.pack(e)) == e
    climate = _pd([3400, 1750], 144, 450, 1300, 420, 3) * 2
    packed = rawpack.pack(climate)
    assert len(base64.b64decode(packed)) < 2 * len(climate) * 0.7   # delta + varint beats 2 B/edge
    with pytest.raises(rawpack.RawPackError):
        rawpack.pack([0])
    with pytest.raises(rawpack.RawPackError):
        rawpack.pack([1] * 1537)
    good = rawpack.pack([9000, 4500, 560])
    raw = base64.b64decode(good)
    for bad in ("!!!!", base64.b64encode(raw[:-1]).decode(), base64.b64encode(raw + b"\x00").decode()):
        with pytest.raises(rawpack.RawPackError):
            rawpack.unpack(bad)
    with pytest.raises(rawpack.RawPackError):
        rawpack.unpack(rawpack.pack([1] * 600), 512)


# ============================================================================ schema
def _tv(**kw):
    p = codelib.set_to_profile("samsung_tv_1", "tv_samsung")
    p.update(kw)
    return p


def test_schema_accepts_library_and_rejects_bad_codes():
    assert schema.validate_profile(schema.SAMPLE_PROFILE) == []
    assert schema.validate_profile(_tv()) == []
    p = _tv()
    p["buttons"][0]["code"] = {"proto": "Bogus", "bits": 32, "data": "0x1"}
    assert any("protocol" in e for e in schema.validate_profile(p))
    p = _tv()
    p["buttons"][0]["code"] = {"proto": "NEC", "bits": 20, "data": "0x1"}
    assert schema.validate_profile(p)
    p = _tv()
    p["buttons"][0]["code"] = {"raw_b64": rawpack.pack([9000, 4500, 560]), "raw_edges": 5}
    assert any("raw_edges does not match" in e for e in schema.validate_profile(p))
    p = _tv()
    p["buttons"][0]["code"] = {"raw_b64": rawpack.pack([500] * 513), "raw_edges": 513}
    assert schema.validate_profile(p)                                  # TV: 512 edge limit
    c = _tv(**{"class": "climate"})
    c["buttons"][0]["code"] = {"raw_b64": rawpack.pack([500] * 1535), "raw_edges": 1535}
    assert schema.validate_profile(c) == []                            # climate: 1536


# ============================================================================ importers (IR05 / IR25)
FLIPPER = """Filetype: IR signals file
Version: 1
#
name: Power
type: parsed
protocol: Samsung32
address: 07 00 00 00
command: 02 00 00 00
#
name: Vol_up
type: parsed
protocol: NEC
address: 04 00 00 00
command: 02 00 00 00
#
name: Mute
type: parsed
protocol: SIRC
address: 01 00 00 00
command: 14 00 00 00
#
name: Home
type: parsed
protocol: NECext
address: EA C7 00 00
command: 03 FC 00 00
#
name: Odd
type: raw
frequency: 38000
duty_cycle: 0.330000
data: 3400 1750 450 1300 450 420 450
#
name: Pana
type: parsed
protocol: Kaseikyo
address: 41 54 32 00
command: 1B 00 00 00
"""


def test_flipper_import_round_trip_and_unsupported_warning():
    r = importers.import_text("flipper", FLIPPER, "tv", "Lounge TV")
    assert len(r["profiles"]) == 1 and r["skipped"] == 1
    assert any("Kaseikyo" in w for w in r["warnings"])                # never guessed
    prof = r["profiles"][0]
    codes = {b["key"]: b["code"] for b in prof["buttons"]}
    assert codes["power"] == {"proto": "Samsung32", "bits": 32, "data": "0xE0E040BF"}
    assert codes["vol_up"]["data"] == "0x20DF40BF"
    assert codes["mute"] == {"proto": "Sony", "bits": 12, "data": "0x290"}
    assert codes["home"]["data"] == "0x57E3C03F"
    assert rawpack.unpack(codes["odd"]["raw_b64"]) == [3400, 1750, 450, 1300, 450, 420, 450]
    assert prof["transport"] == "ir" and prof["provenance"]["source"] == "user-import"
    out = import_flipper.export(prof)
    back = importers.import_text("flipper", out, "tv", "Lounge TV")["profiles"][0]
    assert [b["code"] for b in back["buttons"]] == [b["code"] for b in prof["buttons"]]


def test_flipper_parser_is_strict():
    for bad in ("not an ir file", "Filetype: IR signals file\nVersion: 2\n",
                "Filetype: IR signals file\nVersion: 1\ntype: raw\n",
                "Filetype: IR signals file\nVersion: 1\nname: a\ntype: raw\ntype: raw\n"):
        with pytest.raises(import_common.ImportError_):
            import_flipper.parse_entries(bad)
    with pytest.raises(import_common.ImportError_):
        import_flipper.parse_entries("Filetype: IR signals file\n" + "x" * (600 * 1024))


def test_pronto_round_trip():
    edges = [9000, 4500] + [560, 1690, 560, 560] * 16 + [560]
    text = "Power: " + ircodes.edges_to_pronto(edges, 38000)
    r = importers.import_text("pronto", text, "tv", "Pronto TV")
    code = r["profiles"][0]["buttons"][0]["code"]
    got = rawpack.unpack(code["raw_b64"])
    assert len(got) == len(edges) and all(abs(a - b) <= 30 for a, b in zip(got, edges))
    assert abs(code["carrier_hz"] - 38000) < 500
    again = import_pronto.export(r["profiles"][0]).split(": ", 1)[1].strip()
    assert ircodes.pronto_to_edges(again)[0] == got
    with pytest.raises(import_common.ImportError_):
        importers.import_text("pronto", "hello", "tv", "x")
    with pytest.raises(ircodes.CodeError):
        ircodes.pronto_to_edges("0100 006D 0001 0000 0010 0010")       # not a learned code


def test_lirc_raw_import():
    conf = """begin remote
  name  heatpump
  flags RAW_CODES
  frequency 38000
  begin raw_codes
    name KEY_POWER
      3400 1750 450 1300 450
      420 450
    name KEY_MODE
      3400 1750 450 420 450
  end raw_codes
end remote
begin remote
  name tv2
  begin codes
    KEY_POWER 0x1
  end codes
end remote
"""
    r = importers.import_text("lirc", conf, "climate", "Heat pump")
    keys = [b["key"] for b in r["profiles"][0]["buttons"]]
    assert keys == ["key_power", "key_mode"]
    assert rawpack.unpack(r["profiles"][0]["buttons"][0]["code"]["raw_b64"]) == [3400, 1750, 450, 1300, 450, 420, 450]
    assert any("decoded LIRC codes" in w for w in r["warnings"])


def test_irdb_csv_is_local_only_and_needs_the_licence_ack():
    csv = "functionname,protocol,device,subdevice,function\nPOWER,NEC1,4,-1,8\nVOL+,NECx2,7,7,7\nX,Weird,1,1,1\n"
    with pytest.raises(import_common.ImportError_):
        importers.import_text("irdb_csv", csv, "tv", "IRDB TV", licence_acknowledged=False)
    r = importers.import_text("irdb_csv", csv, "tv", "IRDB TV", licence_acknowledged=True)
    p = r["profiles"][0]
    assert p["provenance"]["source"] == "irdb-local" and "licence_notice" in r
    assert [b["code"]["data"] for b in p["buttons"]] == ["0x20DF10EF", "0xE0E0E01F"]
    assert r["skipped"] == 1
    out = bundle.shipped_bundle([p])
    assert out["profiles"] == [] and "local use only" in out["excluded"][0]["reason"]
    body, status = gui_server.home_api("/api/home/export", {"profile": p})
    assert status == 400 and body["reason"] == "licence"


def test_climate_json_with_broadlink_codes_round_trip_and_no_name_in_notice():
    e1 = _pd([3400, 1750], 144, 450, 1300, 420, 1)
    e2 = _pd([3400, 1750], 144, 450, 1300, 420, 2)
    doc = {"manufacturer": "Mitsubishi", "supportedModels": ["MSZ-AP"], "commandsEncoding": "Base64",
           "commands": {"off": import_smartir.edges_to_broadlink(e1),
                        "heat": {"auto": {"21": import_smartir.edges_to_broadlink(e2)}}}}
    r = importers.import_text("climate_json", json.dumps(doc), "climate", "")
    p = r["profiles"][0]
    assert [b["key"] for b in p["buttons"]] == ["off", "heat_auto_21"]
    got = rawpack.unpack(p["buttons"][0]["code"]["raw_b64"])
    assert len(got) == len(e1) and all(abs(a - b) <= 33 for a, b in zip(got, e1))   # 32.84 us ticks
    assert p["buttons"][0]["code_kind"] == "discrete_off" and not p["buttons"][0].get("off_verified")
    assert p["climate"]["engine"] == "scenes" and p["provenance"]["licence"] == "MIT"
    notices = bundle.shipped_bundle([p])["notices"]
    assert notices and all("SmartIR" not in n for n in notices)
    assert "SmartIR" not in json.dumps(p)


def test_importers_never_produce_radio_or_security_profiles():
    for cls in txgate.BANNED_CLASSES:
        with pytest.raises(import_common.ImportError_):
            importers.import_text("flipper", FLIPPER, cls, "x")
    r = importers.import_text("flipper", FLIPPER, "tv", "x")
    assert all(p["transport"] == "ir" for p in r["profiles"])
    bad = dict(r["profiles"][0], transport="subghz", subghz={"freq_mhz": 433.92})
    assert any("may only produce IR" in e for e in schema.validate_profile(bad))


def test_import_splits_more_than_64_buttons():
    lines = ["Filetype: IR signals file", "Version: 1"]
    for i in range(70):
        lines += ["#", f"name: K{i}", "type: parsed", "protocol: NEC", "address: 04 00 00 00",
                  f"command: {i:02X} 00 00 00"]
    r = importers.import_text("flipper", "\n".join(lines), "tv", "Big")
    assert [len(p["buttons"]) for p in r["profiles"]] == [64, 6]
    assert all(schema.validate_profile(p) == [] for p in r["profiles"])


# ============================================================================ provenance filter
def test_pre_2319685_flipper_irdb_files_are_excluded_from_shipped_bundles():
    order = ["aaaa111", "2319685", "bbbb222", "cccc333"]          # linear history, oldest first

    def desc(commit, base):
        return order.index(commit) >= order.index(base)

    assert bundle.classify_flipper_irdb_file(["aaaa111", "bbbb222"], desc) == "pre_cc0"   # created before
    assert bundle.classify_flipper_irdb_file(["bbbb222", "cccc333"], desc) == "cc0"
    assert bundle.classify_flipper_irdb_file(["2319685"], desc) == "cc0"
    assert bundle.classify_flipper_irdb_file([], desc) == "unknown"
    base = importers.import_text("flipper", FLIPPER, "tv", "x")["profiles"][0]

    def with_prov(src, **extra):
        p = json.loads(json.dumps(base))
        p["provenance"] = dict(import_common.provenance(src, **extra))
        return p

    pre = with_prov("flipper-irdb", commit="aaaa111", cc0_verified=False)
    post = with_prov("flipper-irdb", commit="bbbb222", cc0_verified=True)
    unk = with_prov("flipper-irdb")
    gpl = with_prov("flipper-fw")
    pre["id"], post["id"], unk["id"], gpl["id"] = "pre", "post", "unk", "gpl"
    out = bundle.shipped_bundle([pre, post, unk, gpl])
    assert [p["id"] for p in out["profiles"]] == ["post"]
    assert {e["id"] for e in out["excluded"]} == {"pre", "unk", "gpl"}
    assert all("GPL-3.0" not in n for n in out["notices"]) and any("CC0" in n for n in out["notices"])
    rows = {r["id"]: r for r in out["provenance"]}
    assert rows["pre"]["shipped"] is False and rows["gpl"]["shipped"] is False and rows["post"]["licence"] == "CC0-1.0"
    # the GUI import never marks a file CC0 itself (only the git-history check may)
    r = gui_server.home_api("/api/home/import", {"format": "flipper", "text": FLIPPER, "class": "tv",
                                                 "source": "flipper-irdb", "name": "x"})[0]
    assert r["profiles"][0]["provenance"]["cc0_verified"] is False and r["provenance"][0]["shipped"] is False


# ============================================================================ code library (IR06)


def test_codelib_has_no_heat_limit_or_security_sets_and_samsung_first():
    for s in codelib.SETS:
        assert s["cls"] in codelib.FIND_CLASSES
    for c in txgate.HEAT_CLASSES + txgate.LIMIT_CLASSES + txgate.BANNED_CLASSES:
        assert codelib.candidates(c) == []
    sam = codelib.candidates("tv", "Samsung")
    assert sam and sam[0]["id"] == "samsung_tv_1"
    k = codelib.key_code(sam[0], "power")
    assert k == {"proto": "Samsung32", "bits": 32, "data": "0xE0E040BF"}   # Samsung32 power toggle (2013 Samsung F-series vector)
    prof = codelib.set_to_profile("samsung_tv_1", "tv_samsung")
    keys = {b["key"] for b in prof["buttons"]}
    assert {"power", "vol_up", "vol_down", "mute", "input"} <= keys       # acceptance: vol, mute, input work
    assert prof["provenance"]["source"] == "builtin"
    assert len(codelib.candidates("tv")) == sum(1 for s in codelib.SETS if s["cls"] == "tv")
    # the old 9-brand power sweep codes are reproduced bit-exactly by the library encoders
    assert codelib.key_code(codelib.candidates("tv", "LG")[0], "power")["data"] == "0x20DF10EF"
    assert codelib.key_code(codelib.candidates("tv", "Sony")[0], "power")["data"] == "0xA90"
    assert codelib.key_code(codelib.candidates("tv", "Panasonic")[0], "power")["data"] == "0x40040100BCBD"
    assert codelib.key_code(codelib.candidates("projector", "Epson")[0], "power")["data"] == "0xC1AA09F6"


# ============================================================================ upload (home_put)
def test_chunked_upload_rejects_bad_sha_partial_and_out_of_order():
    prof = codelib.set_to_profile("samsung_tv_1", "tv_samsung")
    plan = upload.plan(prof, chunk_bytes=300)
    assert len(plan) > 3 and all(len(p["chunk_b64"]) <= upload.DEVICE_CHUNK_B64_MAX for p in plan)
    dev = upload.DeviceModel()
    assert upload.install(dev.put, prof) == {"status": "ok", "installed": "tv_samsung"}
    bad = json.loads(json.dumps(plan))
    bad[0]["sha256"] = hashlib.sha256(b"other").hexdigest()
    dev2 = upload.DeviceModel()
    replies = [dev2.put(p) for p in bad]
    assert replies[-1]["status"] == "sha256_mismatch" and dev2.installed == {}
    dev3 = upload.DeviceModel()
    for p in plan[:-1]:
        dev3.put(p)
    short = dict(plan[-1], chunk_b64="")                               # last flag, bytes missing
    assert dev3.put(short)["status"] == "partial_upload" and dev3.installed == {}
    dev4 = upload.DeviceModel()
    dev4.put(plan[0])
    assert dev4.put(plan[2])["status"] == "seq_out_of_order"
    assert dev4.put(plan[1])["status"] == "no_upload"                  # discarded: must restart at 0
    with pytest.raises(schema.ProfileError):
        upload.plan(dict(prof, **{"class": "alarm"}))


# ============================================================================ Find my code (IR02)


def test_gui_find_code_is_transmit_class_and_class_checked():
    assert gui_server.rf_transmit_kind("find_code", {"op": "start"}) == "find_code"
    assert gui_server.rf_transmit_kind("find_code", {"op": "status"}) == ""
    v = gui_server.DEVICE_FEATURE_VALIDATORS["find_code"]
    assert v({"op": "start", "class": "tv", "brand": "Samsung"}) == {"op": "start", "class": "tv", "brand": "Samsung"}
    for bad in ({"op": "start", "class": "heater"}, {"op": "start", "class": "garage"},
                {"op": "send"}, {"op": "answer"}, {"op": "start", "class": "tv", "brand": "Nope"}):
        with pytest.raises(gui_server.DeviceInputError):
            v(bad)
    with pytest.raises(gui_server.DeviceInputError):
        gui_server.DEVICE_FEATURE_VALIDATORS["home_install"]({"profile": {"id": "x"}})
    lib, status = gui_server.home_api("/api/home/library", {})
    assert status == 200 and any(c["class"] == "tv" and "Samsung" in c["brands"] for c in lib["classes"])


class _Fake(db.AxoltekDeviceBridge):
    def __init__(self):
        super().__init__("TEST_ONLY")
        self.sent = []
        self.dev = upload.DeviceModel()

    def send_rpc(self, payload, timeout_ms=0, serial_only=False, keepalive=False, **kw):
        self.sent.append((payload, serial_only))
        if payload.get("cmd") == "home_put":
            return self.dev.put(payload)
        return {"status": "ok", "find_code": {"phase": "pending"}}


def test_bridge_find_code_and_home_install():
    b = _Fake()
    with pytest.raises(ValueError):
        b._v29_payload("find_code", {"op": "start", "class": "heater"})
    assert b._v29_payload("find_code", {"op": "start", "class": "tv", "brand": "Samsung"}) == \
        {"cmd": "find_code", "op": "start", "class": "tv", "brand": "Samsung"}
    assert "find_code" in db.V29_SERIAL_ONLY_ACTIONS and "home_put" not in db.V29_RPC_COMMANDS
    out = b.execute_command("home_install", {"profile": codelib.set_to_profile("lg_tv_1", "tv_lg")})
    assert out["ok"] and out["result"]["installed"] == "tv_lg"
    assert all(s for _p, s in b.sent) and b.dev.installed["tv_lg"]["class"] == "tv"


# ============================================================================ menus / i18n / version
def test_menu_tables_in_sync():
    # A1 left the menu tables alone; v2.9.7 A2 (UX01) adds Home Remotes (4) and Rooms (5) before Back.
    assert menu_manifest.check_all() == []
    assert menu_manifest.transmit_table()[4] == (1, 2, 3, 4, 5)


def test_home_keys_in_every_locale():
    keys = [k for k in CATALOG if k.startswith("home.")]
    assert len(keys) >= 40
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    for k in set(re.findall(r'"(home\.[a-z_]+)"', src)):
        assert k in CATALOG, k
    for lang in LOCALES:
        data = json.loads((Path(LOCALE_DIR) / f"{lang}.json").read_text(encoding="utf-8"))
        missing = [k for k in keys if not data.get(k)]
        assert not missing, (lang, missing)
        for k in keys:
            assert set(re.findall(r"\{\w+\}", CATALOG[k])) == set(re.findall(r"\{\w+\}", data[k])), (lang, k)



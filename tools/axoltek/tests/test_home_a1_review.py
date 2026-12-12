# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Smart Home Assist A1 (firmware v2.9.6) review fixes: one test group per review finding.

Capture robustness (bounded stitch phase, immediate re-arm, header check, leaders, short repeat
codes) runs through the host model in axoltek.home.irframes, which mirrors captureIrSignal(); the
firmware side is checked from source. Profile / gate / licence / report / GUI fixes are unit tests.
"""
from __future__ import annotations

import json
import random
import re
from pathlib import Path

import pytest

import gui_server
from axoltek.home import bundle, codelib, importers, ircodes, irframes, schema, txgate
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf import capture_findings as cf

ROOT = Path(__file__).resolve().parents[3]
LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
IDLE = 20000


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def _pd(hdr, nbits, mark, one, zero, seed):
    rnd = random.Random(seed)
    t = list(hdr)
    for _ in range(nbits):
        t += [mark, one if rnd.random() < 0.5 else zero]
    return t + [mark]


def _profile(**over):
    p = json.loads(json.dumps(schema.SAMPLE_PROFILE))
    p.update(over)
    return p


# ============================================================ 1. stitch phase is bounded
def test_noise_blips_after_an_unknown_frame_do_not_extend_the_capture():
    f = _pd([3000, 3000], 40, 500, 1500, 500, 1)
    train = list(f)
    for _ in range(80):                      # 8 s of 1-edge blips, 100 ms apart
        train += [99_500, 500]
    r = irframes.simulate_rmt_capture_ex(train, IDLE)
    assert r["edges"] == f and r["sections"] == 1 and r["frames_seen"] == 1
    held = list(f)
    for _ in range(40):                      # a held button: full repeats every 110 ms for 4.4 s
        held += [110_000 - sum(f)] + f
    r = irframes.simulate_rmt_capture_ex(held, IDLE)
    # the model counts only callbacks inside IR_STITCH_MAX_MS (1.5 s) from the first section
    assert r["sections"] == 1 and 2 <= r["frames_seen"] <= 1 + 1500 // 110 + 1


# ============================================================ 2. immediate re-arm + header check
def test_late_rearm_cut_section_is_reported_not_stored():
    pre = _pd([], 5, 430, 1280, 430, 1)
    s1 = _pd([3500, 1700], 64, 430, 1280, 430, 2)
    s2 = _pd([3500, 1700], 64, 430, 1280, 430, 3)
    train = pre + [25000] + s1 + [29000] + s2
    ok = irframes.simulate_rmt_capture_ex(train, IDLE, rearm_us=1000)
    assert ok["edges"] == train and ok["sections"] == 3 and not ok["cut"]
    late = irframes.simulate_rmt_capture_ex(train, IDLE, rearm_us=12000)   # re-armed 12 ms late
    assert late["cut"] and late["edges"] == []
    assert irframes.stitch_header_like(pre, s1)
    assert not irframes.stitch_header_like(pre, s1[3:])      # starts on a data mark


# ============================================================ 3. leaders are kept
def test_daikin2_leader_is_prepended_with_its_gap():
    s1 = _pd([3500, 1728], 160, 430, 1280, 430, 5)
    s2 = _pd([3500, 1728], 152, 430, 1280, 430, 6)
    train = [10024, 25180] + s1 + [34000] + s2
    r = irframes.simulate_rmt_capture_ex(train, IDLE)
    assert r["edges"] == train and r["sections"] == 3 and r["gaps"][1:] == [25180, 34000]
    # a flicker blip (short mark) is never a leader; a decoded frame never gets one
    assert not irframes.leader_like([600])
    assert irframes.leader_like([10024])
    r = irframes.simulate_rmt_capture_ex(train, IDLE, decodes=True)
    assert r["edges"] == s1


def test_leader_between_sections_is_kept():
    s1 = _pd([3500, 1728], 64, 430, 1280, 430, 7)
    s2 = _pd([3500, 1728], 64, 430, 1280, 430, 8)
    train = s1 + [30000, 9000, 25000] + s2
    r = irframes.simulate_rmt_capture_ex(train, IDLE)
    assert r["edges"] == train and r["sections"] == 3 and r["frames_seen"] == 1


# ============================================================ 7. repeat codes after a RAW frame
def test_nec_repeat_codes_after_an_undecodable_frame_are_counted():
    f = [9000, 4500] + _pd([], 32, 560, 1690, 560, 11)            # NECext-like: no inverse check
    rpt = [9000, 2250, 560]
    gap1 = 108_000 - sum(f)
    gap2 = 108_000 - sum(rpt)
    train = f + [gap1] + rpt + [gap2] + rpt
    r = irframes.simulate_rmt_capture_ex(train, IDLE)
    assert r["edges"] == f and r["sections"] == 1 and r["frames_seen"] == 3


# ============================================================ 5. RAW frames / period kept


def test_schema_frames_and_period_limits():
    p = _profile()
    p["buttons"][0]["code"].update(frames=2, period_ms=110)
    assert schema.validate_profile(p) == []
    for bad in ({"frames": 0}, {"frames": 7}, {"frames": True}, {"period_ms": -1}, {"period_ms": 1001}):
        q = _profile()
        q["buttons"][0]["code"].update(bad)
        assert schema.validate_profile(q), bad
    js = schema.load_json_schema()
    code = js["properties"]["buttons"]["items"]["properties"]["code"]["properties"]
    assert code["frames"]["maximum"] == schema.MAX_FRAMES and code["period_ms"]["maximum"] == schema.MAX_PERIOD_MS


# ============================================================ 8. powers enforced on the device


def test_host_powers_rule_and_gate_parity():
    sock = _profile(**{"class": "socket", "powers": "heater"})
    assert not any("powers" in e for e in schema.validate_profile(sock))
    assert any("powers" in e for e in schema.validate_profile(_profile(**{"class": "tv", "powers": "heater"})))
    assert any("powers" in e for e in schema.validate_profile(_profile(**{"class": "socket", "powers": "garage"})))
    # a socket powering a heater is G-HEAT: ON from a non-physical origin is refused
    r = txgate.TxRequest(cls="socket", powers="heater", code_kind="toggle", origin="voice", physical_confirm=True)
    assert txgate.policy(r) and "heat_off_only" in txgate.policy(r)
    r = txgate.TxRequest(cls="socket", powers="gate", origin="physical", physical_confirm=True)
    assert "class_banned" in txgate.policy(r)


# ============================================================ 9. licence filter
LIRC = """begin remote
  name  x
  flags RAW_CODES
  frequency 38000
  begin raw_codes
    name KEY_POWER
      3400 1750 450 1300 450
  end raw_codes
end remote
"""


def test_default_source_imports_are_never_shipped():
    flip = "Filetype: IR signals file\nVersion: 1\n#\nname: Power\ntype: parsed\nprotocol: NEC\n" \
           "address: 04 00 00 00\ncommand: 08 00 00 00\n"
    edges = [9000, 4500] + [560, 1690, 560, 560] * 16 + [560]
    profs = [importers.import_text("lirc", LIRC, "tv", "Lounge")["profiles"][0],
             importers.import_text("pronto", "Power: " + ircodes.edges_to_pronto(edges, 38000), "tv", "P")["profiles"][0],
             importers.import_text("flipper", flip, "tv", "F")["profiles"][0]]
    for i, p in enumerate(profs):
        p["id"] = f"imp{i}"
        assert p["provenance"]["source"] == "user-import"
    out = bundle.shipped_bundle(profs)
    assert out["profiles"] == [] and len(out["excluded"]) == 3
    assert all("local use only" in e["reason"] for e in out["excluded"])
    learned = _profile()
    assert bundle.ship_decision(learned) == (True, "user's own codes")


# ============================================================ 12. tutorial divergence recorded
def test_tutorial_divergence_is_a_recorded_known_issue():
    cl = _read(ROOT / "docs" / "CHANGELOG.md")
    start = cl.index("## Known issues")
    sec = cl[start:cl.index(chr(10) + "## ", start + 3)]
    assert "Known issue (maintainer follow-up): tutorial divergence" in sec and "infrared.md" in sec


# ============================================================ 13. home_find report finding
def test_home_find_records_become_a_proper_finding():
    bound = {"type": "home_find", "id": "a1", "class": "tv", "brand": "Samsung", "set_id": "samsung_tv_1",
             "sends": 1, "result": "bound", "verdict": "IR-CONTROLLABLE", "outcome": "BOUND", "severity": "Info",
             "finding": "ir_unauthenticated_control"}
    f = cf.analysis_to_finding(bound)
    assert "line of sight" in f["title"] and f["assets"] == "Infrared-controlled TV (Samsung, set samsung_tv_1)"   # v2.9.8 review: plain class words
    assert "through a window" in f["description"] and "Home Remotes" in f["verification_steps"]
    assert f["evaluated"] == ""
    for legacy in ({"result": "stopped", "verdict": "NOT-REPRODUCED"},          # a 2.9.6 pre-review record
                   {"result": "stopped", "verdict": "NOT-EVALUATED", "outcome": "STOPPED"}):
        g = cf.analysis_to_finding(dict(bound, set_id="", **legacy))
        assert g["evaluated"] == "false" and "NOT-EVALUATED" in g["id"] and "not evaluated" in g["title"]
    none = cf.analysis_to_finding(dict(bound, result="not_found", verdict="NOT-REPRODUCED", outcome="NO_REACTION"))
    assert none["evaluated"] == "" and "no candidate" in none["title"]


# ============================================================ 15. 27-character device lines
_CALLS = ("hrCard(", "hrMessage(", "hrSendCard(", "hrAskYesNo(", "hrList(")


# ============================================================ 17. GUI option labels translated
def test_gui_option_labels_are_translated():
    page = gui_server.HTML if hasattr(gui_server, "HTML") else _read(ROOT / "tools" / "gui_server.py")
    src = _read(ROOT / "tools" / "gui_server.py")
    for key in ("home.cls_tv", "home.cls_climate", "home.cls_heater", "home.src_user", "home.src_flipper_fw",
                "home.fmt_lirc", "home.fmt_climate_json"):
        assert f'data-i18n="{key}"' in src, key
    assert 't("home." + "cls_" + c.class, c.label)' in src
    assert 'st.result === "expired"' in src
    new = [k for k in CATALOG if k.startswith(("home.cls_", "home.src_", "home.fmt_"))] + ["home.find_done_expired"]
    assert len(new) == 20   # v2.9.8 R1: + cls_climate_off, cls_purifier
    for lang in LOCALES:
        d = json.loads((LOCALE_DIR / f"{lang}.json").read_text(encoding="utf-8"))
        for k in new:
            assert d.get(k), (lang, k)
    assert page



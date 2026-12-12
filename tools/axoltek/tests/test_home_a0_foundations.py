# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Smart Home Assist release A0 foundations (Smart Home Assist design Wave A0).

P01 partition table (both builds) and homefs mount rules, P02 profile schema, P03 vault migration
NVS -> homefs, P04 PSRAM JSON, P05 menu manifest parity, P06 set_time + time_source, 3.19 region
gate, raw-persistence rules for security classes, report-model hooks, bridge / GUI / i18n.

Device firmware checks live with the firmware; these are host-side checks. Nothing is flashed and
no serial port is opened.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import gui_server
from axoltek.home import menu_manifest, raw_policy, region, report_log, schema
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]
_REAL_HOME = Path.home()   # captured at import: the conftest isolates HOME / USERPROFILE per test
LOCALES = ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")


# ============================================================================ P06 time


def test_bridge_set_time_always_sends_this_pcs_clock(monkeypatch):
    b = _FakeBridge()
    monkeypatch.setattr(db.time, "time", lambda: 1795000000.4)
    out = b.execute_command("set_time", {"epoch": 1})
    assert out["ok"]
    assert {"cmd": "set_time", "epoch": 1795000000} in b.sent
    assert "set_time" in db.V29_SERIAL_ONLY_ACTIONS


# ============================================================================ 3.19 region gate
def test_region_gate_host_model_cases():
    gate = region.RegionGate()
    assert gate.region == "NZ"
    # /rpc (Wi-Fi) change refused
    assert gate.request_change("EU", "http", "EU") == "serial_only" and gate.region == "NZ"
    # change without the physical confirm refused
    assert gate.request_change("EU", "serial", "EU") == "pending_physical_confirm"
    assert gate.physical_confirm(False) is False and gate.region == "NZ"
    # after a refused change, 868 MHz and 315 MHz are still refused in NZ
    assert gate.subghz_tx(868.3) and gate.subghz_tx(315.0)
    assert gate.subghz_tx(433.92) == ""
    # an RPC argument is not an override
    assert gate.subghz_tx(868.3, request_region="EU").startswith("region_mismatch")
    # typed confirm must match
    assert gate.request_change("EU", "serial", "eu") == "typed_confirm_required"
    # a successful change is logged and reaches the report model
    assert gate.request_change("EU", "serial", "EU") == "pending_physical_confirm"
    assert gate.physical_confirm(True, now=1795000000) is True and gate.region == "EU"
    assert gate.log[-1]["old_region"] == "NZ" and gate.log[-1]["severity"] == "Medium"
    rows = report_log.rows_from_device_records([dict(gate.log[-1], id="tx_region-9")])
    sec = report_log.build_section(rows)
    f = [x for x in sec["findings"] if x["type"] == "tx_region_changed"]
    assert f and f[0]["severity"] == "Medium"


def test_bridge_region_change_validation_and_pending_reply():
    b = _FakeBridge()
    with pytest.raises(ValueError):
        b._v29_payload("tx_region_set", {"region": "EU", "confirm": "NZ"})
    with pytest.raises(ValueError):
        b._v29_payload("tx_region_set", {"region": "XX", "confirm": "XX"})
    out = b.execute_command("tx_region_set", {"region": "eu", "confirm": "EU"})
    assert out["ok"] and out["result"]["status"] == "pending_physical_confirm"
    assert "tx_region_set" in db.V29_SERIAL_ONLY_ACTIONS and "homefs_format" in db.V29_SERIAL_ONLY_ACTIONS
    with pytest.raises(ValueError):
        b._v29_payload("homefs_format", {"confirm": "yes"})


def test_gui_region_validator_and_panel():
    v = gui_server.DEVICE_FEATURE_VALIDATORS
    assert v["tx_region_set"]({"region": "eu", "confirm": "EU"}) == {"region": "EU", "confirm": "EU"}
    for bad in ({"region": "EU", "confirm": "NZ"}, {"region": "ZZ", "confirm": "ZZ"}, {"region": "EU"},
                {"region": "EU", "confirm": "EU", "x": 1}):
        with pytest.raises(gui_server.DeviceInputError):
            v["tx_region_set"](bad)
    assert v["home_info"]({}) == {} and v["set_time"]({}) == {}
    assert "homefs_format" not in v                                                # USB serial tooling only
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    assert 'id="d295-home"' in src and 'data-onclick="d295RegionChange()"' in src
    ch = src[src.index("async function d295RegionChange()"):]
    ch = ch[:ch.index("\n}\n")]
    assert "String(typed.value || \"\") !== region" in ch and 'action: ' not in ch.split("d295HomeCall")[0]


# ============================================================================ raw persistence
EV1527_UNCLAIMED = {"type": "subghz", "transport": "subghz", "rf_class": "FIXED", "claimed": False,
                    "device_class": "doorbell", "pulses_us": [347, 1041, 1041, 347, 9871, 347, 1041]}
ROLLING_KEYFOB = {"type": "subghz", "transport": "subghz", "rf_class": "ROLLING", "claimed": True,
                  "device_class": "vehicle", "raw": [412, 418, 811, 823, 4111, 409, 799]}
KIDDE_INTERLINK = {"type": "subghz", "transport": "subghz", "rf_class": "FIXED", "claimed": True,
                   "device_class": "life_safety", "timings": [5023, 497, 1499, 503, 1493, 5011]}
FIXTURES = (EV1527_UNCLAIMED, ROLLING_KEYFOB, KIDDE_INTERLINK)


def _timing_patterns(rec):
    vals = next(v for k, v in rec.items() if k in raw_policy.RAW_KEYS)
    return [", ".join(str(x) for x in vals[i:i + 3]) for i in range(len(vals) - 2)] + \
           [",".join(str(x) for x in vals[i:i + 3]) for i in range(len(vals) - 2)]


@pytest.mark.parametrize("rec", FIXTURES, ids=["ev1527_unclaimed", "rolling_keyfob", "kidde_interlink"])
def test_raw_timings_never_persisted_for_security_rolling_or_unclaimed(rec, tmp_path):
    clean = raw_policy.sanitize_record(rec)
    assert clean["raw_withheld"] is True and clean["timings_hash"]
    assert clean["rf_class"] == rec["rf_class"] and clean["device_class"] == rec["device_class"]  # metadata kept
    assert not raw_policy.tx_record_allowed(rec)                                 # no TX API takes the record
    report_log.append_row(tmp_path, "homefs", dict(rec, state="ok"))
    eng = tmp_path
    (eng / "findings").mkdir()
    from axoltek.report.model import build_report_model
    model = build_report_model(eng)
    blobs = [json.dumps(clean), (eng / "assets" / report_log.LOG_NAME).read_text(encoding="utf-8"),
             json.dumps(model.get("home_assist"), default=str)]
    for pat in _timing_patterns(rec):
        for blob in blobs:
            assert pat not in blob, pat


def test_claimed_fixed_non_security_capture_keeps_its_timings():
    rec = {"transport": "subghz", "rf_class": "FIXED", "claimed": True, "device_class": "socket",
           "pulses_us": [350, 1050, 1050, 350]}
    assert raw_policy.sanitize_record(rec)["pulses_us"] == rec["pulses_us"]


# ============================================================================ P02 schema
def test_profile_schema_accepts_the_sample():
    assert schema.validate_profile(schema.SAMPLE_PROFILE) == []
    try:
        import jsonschema
    except ImportError:
        pytest.skip("jsonschema not installed")
    jsonschema.validate(schema.SAMPLE_PROFILE, schema.load_json_schema())


def _variant(**changes):
    p = json.loads(json.dumps(schema.SAMPLE_PROFILE))
    for k, v in changes.items():
        p[k] = v
    return p


@pytest.mark.parametrize("cls", ["access", "alarm", "garage", "gate", "vehicle", "lock", "life_safety"])
def test_profile_schema_rejects_security_classes(cls):
    errs = schema.validate_profile(_variant(**{"class": cls}))
    assert any("rejected at import" in e for e in errs)


def test_profile_schema_rejections():
    many = [{"key": f"k{i}", "code": {"proto": "NEC", "bits": 32, "data": "0x1"}} for i in range(65)]
    assert any("more than 64 buttons" in e for e in schema.validate_profile(_variant(buttons=many)))
    raw_tv = _variant(**{"class": "tv", "buttons": [{"key": "p", "code": {"raw_edges": 513}}]})
    assert any("more than 512 edges" in e for e in schema.validate_profile(raw_tv))
    raw_ac = _variant(buttons=[{"key": "p", "code": {"raw_edges": 1537}}])
    assert any("more than 1536 edges" in e for e in schema.validate_profile(raw_ac))
    assert any("carrier" in e for e in schema.validate_profile(_variant(ir={"carrier_hz": 70000})))
    lan = _variant(transport="lan", lan={"host": "8.8.8.8"})
    assert any("RFC1918" in e for e in schema.validate_profile(lan))
    assert not any("RFC1918" in e for e in schema.validate_profile(_variant(transport="lan", lan={"host": "192.168.1.20"})))
    sub = _variant(transport="subghz", subghz={"freq_mhz": 433.92}, provenance={"source": "flipper-irdb"})
    assert any("may only produce IR profiles" in e for e in schema.validate_profile(sub))
    heat_on = _variant(**{"class": "heater", "safety": {"unattended_on": True}})
    assert any("never be switched on unattended" in e for e in schema.validate_profile(heat_on))
    with pytest.raises(schema.ProfileError):
        schema.check_profile(_variant(**{"class": "garage"}))


# ============================================================================ P05 menu manifest
def test_menu_manifest_parity_with_every_copy():
    assert menu_manifest.check_all() == []
    assert menu_manifest.transmit_table()[4] == (1, 2, 3, 4, 5)  # v2.9.7 A2 (UX01): Home Remotes, Rooms
    m = menu_manifest.load()
    assert [len(menu["items"]) for menu in m["menus"]] == [len(r) for r in db.SUBMENU_ITEMS]


def test_menu_manifest_renderers():
    assert not hasattr(menu_manifest, "render_cpp_transmit")   # firmware-side renderer lives in the private repo
    assert menu_manifest.render_js_submenus().startswith("const AXOLTEK_SUBMENUS = [")
    assert json.loads(menu_manifest.render_python_submenu_items().split("=", 1)[1]) == [list(r) for r in db.SUBMENU_ITEMS]


# ============================================================================ i18n
def test_new_home_strings_in_catalogue_and_all_locales():
    keys = [k for k in CATALOG if k.startswith("dev295h.")]
    assert len(keys) >= 14
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    for k in re.findall(r'"(dev295h\.[a-z_]+)"', src):
        assert k in CATALOG, k
    for lang in LOCALES:
        data = json.loads((Path(LOCALE_DIR) / f"{lang}.json").read_text(encoding="utf-8"))
        missing = [k for k in keys if not data.get(k)]
        assert not missing, (lang, missing)
        for k in keys:   # placeholders survive translation
            assert set(re.findall(r"\{\w+\}", CATALOG[k])) == set(re.findall(r"\{\w+\}", data[k])), (lang, k)


# ============================================================================ report model hook
def test_report_model_has_home_assist_section(tmp_path):
    from axoltek.report.model import build_report_model
    (tmp_path / "findings").mkdir()
    empty = build_report_model(tmp_path)
    assert empty["home_assist"]["findings"] == []
    for row in report_log.rows_from_home_info({"homefs": {"state": "ok", "offset": "0x810000"},
                                               "vault": {"store": "homefs"},
                                               "tx_gate": {"refusals": 2, "last_reason": "class_banned: x"},
                                               "time": {"synced": False, "source": "none"}}):
        report_log.append_row(tmp_path, row.pop("kind"), row)
    report_log.append_row(tmp_path, "tx_region_changed", {"old_region": "NZ", "new_region": "NZ"})
    m = build_report_model(tmp_path)["home_assist"]
    types = {f["type"]: f["severity"] for f in m["findings"]}
    assert types["ota_not_supported"] == "Info" and types["tx_region_changed"] == "Info"
    assert m["tx_gate_refusals"] == 2 and m["time_unsynced"] is True and m["homefs"]["state"] == "ok"


# ---------------------------------------------------------------------------- test double
class _FakeBridge(db.AxoltekDeviceBridge):
    def __init__(self):
        super().__init__("TEST_ONLY")
        self.sent = []

    def send_rpc(self, payload, timeout_ms=2400, **kw):   # noqa: D401 - test double
        self.sent.append(dict(payload))
        cmd = payload.get("cmd")
        if cmd == "tx_region_set":
            return {"status": "pending_physical_confirm", "cmd": cmd, "tx_region": "NZ", "requested": payload["region"]}
        return {"status": "ok", "cmd": cmd}

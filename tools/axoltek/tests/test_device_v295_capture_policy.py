# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Firmware / platform v2.9.5: fixes found in live testing (2026-11-20).

a) Saved Remotes: per-entry Play / Delete / Back card, confirmed Clear All, delete RPC, no stale
   rmN_* NVS keys. b) Sub-GHz capture policy: 2-3 presses, FIXED only is playable, ROLLING /
   UNKNOWN kept as evidence only (no raw timings). c) Decoder label: PT2262/EV1527 only for a
   complete 24/25-bit frame. d) NFC NOTHING FOUND hint (125 kHz). e) USB re-attach after a VBUS
   replug. f) Every analysis record type (ir_teach included) and taught remotes survive a restart.

Host-side checks only (the device firmware is not part of this repository). Bridge and
GUI checks are pure: no serial port is opened and nothing reaches hardware.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import gui_server
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]
LOCALES = ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")


# ---- a) Saved Remotes: per-entry delete, confirmed Clear All, delete RPC, NVS cleanup -------


# ---- b) sub-GHz capture policy ---------------------------------------------------------


# ---- c) decoder label ----------------------------------------------------------------------


# ---- d) NFC hint -----------------------------------------------------------------------------


# ---- e) USB re-attach after a VBUS replug ------------------------------------------------------


# ---- f) analysis records and taught remotes survive a restart -----------------------------------


# ---- bridge ------------------------------------------------------------------------------------

def test_saved_remote_playable_rules():
    assert db.saved_remote_playable({"is_ir": False, "rf_class": "FIXED", "playable": True})
    assert not db.saved_remote_playable({"is_ir": False, "rf_class": "ROLLING"})
    assert not db.saved_remote_playable({"is_ir": False, "rf_class": "UNKNOWN"})
    assert not db.saved_remote_playable({"is_ir": False})                 # pre-v2.9.5 entry
    assert db.saved_remote_playable({"is_ir": True})
    assert not db.saved_remote_playable({"is_ir": True, "truncated": True})


class _FakeBridge(db.AxoltekDeviceBridge):
    def __init__(self, remotes):
        super().__init__("TEST_ONLY")
        self.remotes = remotes
        self.sent = []

    def send_rpc(self, payload, timeout_ms=2400, **kw):   # noqa: D401 - test double
        self.sent.append(dict(payload))
        cmd = payload.get("cmd")
        if cmd == "saved_vault_list":
            return {"status": "ok", "cmd": cmd, "remotes": self.remotes, "nfc_tags": []}
        if cmd == "play_saved_remote":
            return {"status": "ok", "cmd": cmd, "transmitted": True}
        if cmd == "delete_saved_remote":
            return {"status": "ok", "cmd": cmd, "deleted": True, "saved_remote_count": 0}
        return {"status": "ok", "cmd": cmd}


def test_bridge_refuses_to_play_rolling_or_unknown():
    for cls in ("ROLLING", "UNKNOWN", None):
        entry = {"slot": 0, "is_ir": False, "code_hex": "0xABC"}
        if cls:
            entry["rf_class"] = cls
        b = _FakeBridge([entry])
        out = b.execute_command("play_saved_remote", {"slot": 0})
        assert out["ok"] is False and out["reason"] == "not_replayable", cls
        assert not any(p["cmd"] == "play_saved_remote" for p in b.sent)    # radio never touched


def test_bridge_plays_fixed_and_lists_legacy_as_unknown():
    b = _FakeBridge([{"slot": 0, "is_ir": False, "rf_class": "FIXED", "playable": True, "code_hex": "0x1"},
                     {"slot": 1, "is_ir": False, "code_hex": "0x2"}])
    assert b.execute_command("play_saved_remote", {"slot": 0})["ok"] is True
    lst = b.execute_command("saved_vault_list", {})
    assert lst["remotes"][1]["rf_class"] == "UNKNOWN" and lst["remotes"][1]["playable"] is False


def test_bridge_delete_passes_slot_and_code():
    b = _FakeBridge([])
    out = b.execute_command("delete_saved_remote", {"slot": 2, "code_hex": "0xABC"})
    assert out["ok"] and out["deleted"]
    assert {"cmd": "delete_saved_remote", "slot": 2, "code_hex": "0xABC"} in b.sent


# ---- GUI -----------------------------------------------------------------------------------------

def test_gui_validators_and_delete_is_not_transmit_class():
    v = gui_server.DEVICE_FEATURE_VALIDATORS
    assert v["delete_saved_remote"]({"slot": 3, "code_hex": "0x1A2B"}) == {"slot": 3, "code_hex": "0x1A2B"}
    for bad in ({}, {"slot": 8}, {"slot": 1, "code_hex": "zz"}, {"slot": 1, "extra": 1}):
        with pytest.raises(gui_server.DeviceInputError):
            v["delete_saved_remote"](bad)
    assert v["saved_vault_list"]({}) == {}
    assert "delete_saved_remote" not in gui_server.RF_TRANSMIT_ACTIONS
    assert "play_saved_remote" in gui_server.RF_TRANSMIT_ACTIONS          # play keeps its gate


def test_gui_panel_has_per_entry_delete_and_gated_play():
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    assert 'id="d295-rem"' in src and 'data-onclick="d295RemLoad()"' in src
    load = src[src.index("async function d295RemLoad()"):src.index("async function d295RemDelete(")]
    assert "if (r.playable)" in load and 'action: "saved_vault_list"' in load
    dele = src[src.index("async function d295RemDelete("):src.index("async function d295RemPlay(")]
    assert "window.confirm(" in dele and 'action: "delete_saved_remote"' in dele and "code_hex" in dele
    play = src[src.index("async function d295RemPlay("):src.index("// v2.9.3: IR teach & test. The GUI only")]
    assert "rfConfirmTransmit(" in play and "rfTxFields(tok)" in play and "if (!r.playable)" in play
    for r in ("not_replayable", "invalid_slot", "slot_changed"):
        assert f"  {r}: [" in src


def test_new_strings_in_catalogue_and_all_locales():
    keys = [k for k in CATALOG if k.startswith("dev295.")]
    assert len(keys) >= 18
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    for k in re.findall(r'"(dev295\.[a-z_]+)"', src):
        assert k in CATALOG, k
    for lang in LOCALES:
        data = json.loads((Path(LOCALE_DIR) / f"{lang}.json").read_text(encoding="utf-8"))
        missing = [k for k in keys if not data.get(k)]
        assert not missing, (lang, missing)
        for k in keys:   # placeholders survive translation
            assert set(re.findall(r"\{\w+\}", CATALOG[k])) == set(re.findall(r"\{\w+\}", data[k])), (lang, k)

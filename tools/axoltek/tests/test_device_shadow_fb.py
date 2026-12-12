# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Device screen capture (v2.9.1) + tutorial runner, host side.

tutorial_shots treats a uniform / single-colour frame as a failed shot (no PNG written) unless the
SHOTLIST entry sets "allow_uniform": true, and the bridge reports where a capture came from.
"""
import configparser
import json
import re
import zlib
from pathlib import Path

import pytest

from axoltek.rf import device_bridge as db
from axoltek.rf.tutorial_shots import ShotlistError, png_single_colour, run_shotlist, uniform_reason, validate_shotlist

ROOT = Path(__file__).resolve().parents[3]


# ------------------------------------------------------------------ host: uniform frames fail
def _shot(name="home-shot.png", **extra):
    s = {"file": name, "steps": [{"rpc": "run_stop"}, {"capture": True}], "after": [{"rpc": "ui_input", "input": "back"}]}
    s.update(extra)
    return s


class _Bridge:
    def __init__(self, frame, w=4, h=2, uniform=None, source="panel"):
        self.cap = {"png": db.rgb565be_to_png(frame, w, h), "source": source}
        if uniform is not None:
            self.cap["uniform"] = uniform
        self.calls = []

    def request_run_stop(self):
        self.calls.append("stop")

    def _v29_rpc(self, action, params):
        self.calls.append((action, params))
        if action == "privacy_mode":
            return {"privacy_mode": params.get("on")}   # v2.9.3 review: device confirms

    def send_rpc(self, payload, timeout_ms=0, serial_only=False):
        self.calls.append(("send", payload, serial_only))

    def capture_screen(self):
        return dict(self.cap, privacy_mode=True)


WHITE = b"\xff\xff" * 8
MIXED = b"\xff\xff" * 7 + b"\xf8\x00"


def test_png_single_colour_decoder():
    assert png_single_colour(db.rgb565be_to_png(WHITE, 4, 2)) is True
    assert png_single_colour(db.rgb565be_to_png(MIXED, 4, 2)) is False
    assert png_single_colour(b"not a png") is None
    assert png_single_colour(b"") is None


def test_png_single_colour_handles_png_filters():
    # Hand-built 2x2 RGB PNG using the Sub (1) and Up (2) filters: all pixels (10, 20, 30).
    import struct
    raw = bytes([1, 10, 20, 30, 0, 0, 0]) + bytes([2, 0, 0, 0, 0, 0, 0])

    def chunk(tag, body):
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)
    png = (bytes((0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)) + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
    assert png_single_colour(png) is True


def test_uniform_flag_fails_the_shot_and_writes_nothing(tmp_path):
    br = _Bridge(MIXED, uniform=True)
    res = run_shotlist(br, {"shots": [_shot()]}, tmp_path, sleep=lambda s: None)
    assert res["written"] == []
    assert res["failed"][0]["file"] == "home-shot.png"
    assert res["failed"][0]["error"].startswith("uniform_frame") and "uniform:true" in res["failed"][0]["error"]
    assert not (tmp_path / "home-shot.png").exists()
    assert ("send", {"cmd": "ui_input", "input": "back"}, True) in br.calls  # after-steps still restore


def test_single_colour_image_fails_even_without_the_flag(tmp_path):
    res = run_shotlist(_Bridge(WHITE), {"shots": [_shot()]}, tmp_path, sleep=lambda s: None)
    assert res["written"] == [] and "single colour" in res["failed"][0]["error"]
    assert "source=panel" in res["failed"][0]["error"]
    assert not (tmp_path / "home-shot.png").exists()


def test_allow_uniform_opt_in_writes_the_png(tmp_path):
    res = run_shotlist(_Bridge(WHITE, uniform=True), {"shots": [_shot(allow_uniform=True)]}, tmp_path,
                       sleep=lambda s: None)
    assert res == {"written": ["home-shot.png"], "failed": []}
    assert (tmp_path / "home-shot.png").read_bytes()[:4] == bytes((0x89, 0x50, 0x4E, 0x47))


def test_real_frame_is_written(tmp_path):
    res = run_shotlist(_Bridge(MIXED, uniform=False, source="shadow"), {"shots": [_shot()]}, tmp_path,
                       sleep=lambda s: None)
    assert res == {"written": ["home-shot.png"], "failed": []}


def test_allow_uniform_must_be_boolean():
    with pytest.raises(ShotlistError):
        validate_shotlist({"shots": [_shot(allow_uniform="yes")]})


def test_uniform_reason():
    assert uniform_reason({"png": db.rgb565be_to_png(MIXED, 4, 2)}) is None
    assert uniform_reason({"png": db.rgb565be_to_png(MIXED, 4, 2), "uniform": True, "source": "shadow"}).endswith("(source=shadow)")


def test_shipped_shotlist_has_no_blanket_allow_uniform():
    shots = json.loads((ROOT / "docs" / "axoltek-tutorial" / "images" / "SHOTLIST.json").read_text(encoding="utf-8"))["shots"]
    validate_shotlist({"shots": shots})
    assert sum(1 for s in shots if s.get("allow_uniform") is True) == 0


def test_bridge_capture_reports_source(monkeypatch):
    import base64
    w, h = 2, 1
    frame = b"\xf8\x00\x00\x1f"
    br = db.AxoltekDeviceBridge.__new__(db.AxoltekDeviceBridge)
    import threading
    br._lock = threading.RLock()

    def fake(payload, timeout_ms=0, serial_only=False):
        assert serial_only is True
        if payload["op"] == "begin":
            return {"status": "ok", "w": w, "h": h, "crc32": f"{zlib.crc32(frame):08x}", "uniform": False,
                    "source": "shadow"}
        if payload["op"] == "chunk":
            return {"status": "ok", "rows": 1, "crc32": f"{zlib.crc32(frame):08x}",
                    "data": base64.b64encode(frame).decode()}
        return {"status": "ok"}
    monkeypatch.setattr(br, "send_rpc", fake, raising=False)
    out = br.capture_screen()
    assert out["source"] == "shadow" and out["uniform"] is False


